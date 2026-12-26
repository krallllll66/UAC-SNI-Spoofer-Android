// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

mod c6;
mod steady;

use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures::stream::{self, FuturesUnordered};
use futures::{FutureExt, Stream, StreamExt};
use route_support::direct_support::{
    assigned_masque_peer, cap_concurrency, connect_tcp, consumer_h2_candidates, direct_range_peers,
    dns_round_trip, embed_nat64, gateway_peers, host_has_ipv6, join_outcome, mark_ready, open_h3_carrier,
    open_scan_carrier_cached, record_log, serve, unique_scan_peers, Carrier, CarrierVerifier,
    Identity, ScanTunnel, StackHandle, NAT64_PREFIXES,
};
use route_support::error::{AetherError as CoreError, Result};
use route_support::{IpScan, MasqueTransport, ScanMode, StartOptions};
use tokio::sync::{mpsc, Notify, Semaphore};
use tokio::time::{timeout, Instant};

use crate::route::{
    assigned_wireguard_peer, record_serving, reply_limit, safe_failure_reason, still_answers,
    verify_live_wireguard, verify_plain, wireguard_endpoints, Key, Live,
};
use crate::switch::{
    ask, blames, carries, demoted_last, failed_last, repair_for, spare_order, swap_scope, went_silent, Relay,
    Repair, Spare, Swaps, FAILED,
};

const SCAN_LIMIT: Duration = Duration::from_secs(120);
const TCP_SLOT: Duration = Duration::from_millis(1_500);
const WIDE_TCP_SLOT: Duration = Duration::from_millis(800);
const H2_SLOT: Duration = Duration::from_secs(8);
const H3_SLOT: Duration = Duration::from_secs(4);
const DNS_SLOT: Duration = Duration::from_millis(2_400);
const LATE_TCP: usize = 64;

#[derive(Clone, Copy)]
struct Limits {
    tcp: Duration,
    second_tcp: Option<Duration>,
    h2: Duration,
    h3: Duration,
    dns: Duration,
}

const QUICK: Limits = Limits {
    tcp: Duration::from_secs(4),
    second_tcp: None,
    h2: H2_SLOT,
    h3: Duration::from_secs(10),
    dns: Duration::from_secs(4),
};
const PATIENT: Limits = Limits {
    tcp: Duration::from_secs(5),
    second_tcp: Some(Duration::from_millis(1_500)),
    h2: Duration::from_secs(20),
    h3: Duration::from_secs(10),
    dns: Duration::from_secs(8),
};
const WEAK_RTT: Duration = Duration::from_millis(800);
const SIGNS_FOR: Duration = Duration::from_secs(300);
const SIGNS_PER_LANE: usize = 16;
const BETTER_ROUTE_GRACE: Duration = Duration::from_millis(600);
const FRESH_FOR: Duration = Duration::from_secs(2);
const HELD_PER_LANE: usize = 2;
const BACKUPS: usize = 6;
const PLAIN_HEAD_START: Duration = Duration::from_secs(2);
const PLAIN_GRACE: Duration = Duration::from_millis(1_500);
const HARD_AFTER: usize = 3;
const PLAIN_AT_ONCE: usize = 2;
const SPARE_OPEN: Duration = Duration::from_secs(5);
const LISTED_SPARES: usize = 4;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum Lane {
    H2V4,
    H2V6,
    H3Scout,
    XHope,
    WireGuardC6,
}

impl Lane {
    const ALL: [Self; 5] = [Self::H2V4, Self::H2V6, Self::H3Scout, Self::XHope, Self::WireGuardC6];

    fn id(self) -> &'static str {
        match self {
            Self::H2V4 => "h2_v4",
            Self::H2V6 => "h2_v6",
            Self::H3Scout => "h3_scout",
            Self::XHope => "xhope",
            Self::WireGuardC6 => "wireguard_c6",
        }
    }
}

struct LaneProgress {
    state: &'static str,
    total: usize,
    checked: usize,
    answered: usize,
    current: Option<SocketAddr>,
    route: Option<(SocketAddr, u128)>,
    results: Vec<(SocketAddr, &'static str, u128)>,
    reasons: BTreeMap<&'static str, usize>,
    finished: bool,
    dirty: bool,
}

pub(crate) struct Board(Mutex<[LaneProgress; 5]>);

pub(crate) static BOARD: Board = Board::new();

impl Board {
    const fn new() -> Self {
        const IDLE: LaneProgress = LaneProgress {
            state: "waiting",
            total: 0,
            checked: 0,
            answered: 0,
            current: None,
            route: None,
            results: Vec::new(),
            reasons: BTreeMap::new(),
            finished: false,
            dirty: false,
        };
        Self(Mutex::new([IDLE; 5]))
    }

    fn reset(&self) {
        *self.0.lock().unwrap() = Self::new().0.into_inner().unwrap();
    }

    fn update(&self, lane: Lane, change: impl FnOnce(&mut LaneProgress)) {
        let mut lanes = self.0.lock().unwrap();
        let progress = &mut lanes[lane as usize];
        change(progress);
        progress.dirty = true;
    }

    fn plan(&self, lane: Lane, total: usize) {
        self.update(lane, |progress| {
            progress.total = total;
            progress.state = "testing";
        });
    }

    fn current(&self, lane: Lane, peer: SocketAddr) {
        self.update(lane, |progress| progress.current = Some(peer));
    }

    fn checked(&self, lane: Lane) {
        self.update(lane, |progress| progress.checked = (progress.checked + 1).min(progress.total));
    }

    fn result(&self, lane: Lane, peer: SocketAddr, result: &'static str, took: Duration) {
        self.update(lane, |progress| {
            progress.answered += usize::from(result == "ok");
            *progress.reasons.entry(result).or_default() += 1;
            progress.results.push((peer, result, took.as_millis()));
        });
    }

    fn found(&self, lane: Lane, peer: SocketAddr, median: Duration) {
        self.update(lane, |progress| {
            if progress.state != "validating" {
                progress.state = "available";
                progress.route = Some((peer, median.as_millis()));
            }
        });
    }

    fn route(&self, lane: Lane, state: &'static str, peer: SocketAddr, median: Duration) {
        self.update(lane, |progress| {
            progress.state = state;
            progress.route = Some((peer, median.as_millis()));
        });
    }

    fn rejected(&self, lane: Lane, next: Option<(SocketAddr, Duration)>) {
        self.update(lane, |progress| {
            progress.route = next.map(|(peer, median)| (peer, median.as_millis()));
            progress.state = match next {
                Some(_) => "available",
                None if progress.finished => "failed",
                None => "testing",
            };
        });
    }

    fn finish(&self, lane: Lane) {
        self.update(lane, |progress| {
            progress.finished = true;
            if progress.state == "testing" {
                progress.state = "failed";
            }
        });
        let lanes = self.0.lock().unwrap();
        let progress = &lanes[lane as usize];
        let reasons: Vec<_> = progress.reasons.iter().map(|(reason, count)| format!("{reason}={count}")).collect();
        record_log(format!(
            "Direct lane {} checked {}/{} [{}]",
            lane.id(), progress.checked, progress.total, reasons.join(" "),
        ));
    }

    fn skip(&self, lane: Lane) {
        self.update(lane, |progress| {
            progress.finished = true;
            progress.state = "skipped";
        });
    }

    fn stop_scanning(&self) {
        for lane in Lane::ALL {
            self.update(lane, |progress| if progress.state == "testing" { progress.state = "stopped" });
        }
    }

    pub(crate) fn take(&self) -> String {
        let mut text = String::new();
        let mut lanes = self.0.lock().unwrap();
        for lane in Lane::ALL {
            let progress = &mut lanes[lane as usize];
            if !std::mem::take(&mut progress.dirty) {
                continue;
            }
            let address = |peer: Option<SocketAddr>| peer.map_or_else(|| "-".into(), |peer| peer.to_string());
            let _ = writeln!(
                text, "lane {} {} {} {} {} {} {} {}",
                lane.id(), progress.state, progress.checked, progress.total, progress.answered,
                address(progress.current), address(progress.route.map(|(peer, _)| peer)),
                progress.route.map_or_else(|| "-".into(), |(_, ms)| ms.to_string()),
            );
            for (peer, result, ms) in std::mem::take(&mut progress.results) {
                let _ = writeln!(text, "peer {} {peer} {result} {ms}", lane.id());
            }
        }
        text
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Sign {
    slow_only: bool,
    lane: Lane,
    peer: SocketAddr,
    sni: Option<String>,
    scout: bool,
}

impl Sign {
    fn work<L>(&self, names: &[String]) -> Vec<Work<L>> {
        match (self.lane, &self.sni) {
            (Lane::H2V4 | Lane::H2V6, Some(name)) => known_h2_work(self.peer, name, names),
            _ => vec![Work::Open {
                peer: self.peer, sni: self.sni.clone(), scout: self.scout, first: self.in_list(), slow: false, known: true,
            }],
        }
    }

    fn in_list(&self) -> bool {
        self.lane != Lane::XHope || (self.sni.is_none() && !self.scout)
    }
}

struct Memory {
    signs: Vec<Sign>,
    weak: bool,
    at: Option<Instant>,
    told: bool,
}

struct Signs(Mutex<Memory>);

static SIGNS: Signs = Signs::new();

impl Signs {
    const fn new() -> Self {
        Self(Mutex::new(Memory { signs: Vec::new(), weak: false, at: None, told: false }))
    }

    fn recall(&self) -> (Vec<Sign>, bool) {
        let mut memory = self.0.lock().unwrap();
        memory.told = false;
        if !memory.at.is_some_and(|at| at.elapsed() < SIGNS_FOR) {
            memory.signs.clear();
            memory.weak = false;
        }
        memory.signs.sort_by_key(|sign| sign.slow_only);
        (memory.signs.clone(), memory.weak)
    }

    fn add(&self, sign: Sign) {
        let mut memory = self.0.lock().unwrap();
        memory.at = Some(Instant::now());
        memory.weak = true;
        if !std::mem::replace(&mut memory.told, true) {
            record_log(format!("Direct route search: signs of life via {} {}", sign.lane.id(), sign.peer));
        }
        let signs = &mut memory.signs;
        let full = signs.iter().filter(|known| known.lane == sign.lane).count() >= SIGNS_PER_LANE;
        if let Some(known) = signs.iter_mut().find(|known| (known.lane, known.peer) == (sign.lane, sign.peer)) {
            if known.slow_only {
                *known = sign;
            }
        } else if !full {
            signs.push(sign);
        } else if !sign.slow_only {
            if let Some(known) = signs.iter_mut().find(|known| known.lane == sign.lane && known.slow_only) {
                *known = sign;
            }
        }
    }

    fn found(&self, rtt: Duration) {
        let mut memory = self.0.lock().unwrap();
        memory.weak = rtt >= WEAK_RTT;
        memory.at = Some(Instant::now());
        if memory.weak {
            record_log(format!("Direct route search: weak line rtt_ms={}", rtt.as_millis()));
        } else {
            memory.signs.clear();
        }
    }
}

type Tunnel = ScanTunnel<Carrier>;

trait Net {
    type Line;
    fn tcp(&self, peer: SocketAddr) -> impl Future<Output = Result<()>>;
    fn open(&self, peer: SocketAddr, sni: Option<&str>, scout: bool) -> impl Future<Output = Result<Self::Line>>;
    fn ask(&self, line: &Self::Line, server: SocketAddr, limit: Duration) -> impl Future<Output = Option<Duration>>;
}

struct Cloudflare<'a> {
    identity: &'a Identity,
    options: &'a StartOptions,
    verifier: CarrierVerifier,
    failed: HashSet<IpAddr>,
}

impl Net for Cloudflare<'_> {
    type Line = Tunnel;

    async fn tcp(&self, peer: SocketAddr) -> Result<()> {
        connect_tcp(peer).await.map(drop)
    }

    async fn open(&self, peer: SocketAddr, sni: Option<&str>, scout: bool) -> Result<Tunnel> {
        match sni {
            Some(name) => open_scan_carrier_cached(self.identity, peer, None, &self.verifier, Some(name)).await,
            None => open_h3_carrier(self.identity, peer, self.options, scout).await,
        }
    }

    async fn ask(&self, line: &Tunnel, server: SocketAddr, limit: Duration) -> Option<Duration> {
        dns_round_trip(&line.stack, server, limit).await.ok()
    }
}

struct Gate {
    places: usize,
    held: AtomicUsize,
    freed: Notify,
}

impl Gate {
    fn new(places: usize) -> Arc<Self> {
        Arc::new(Self { places, held: AtomicUsize::new(0), freed: Notify::new() })
    }

    fn open(&self) -> bool {
        self.held.load(Ordering::Relaxed) < self.places
    }

    fn hold(self: &Arc<Self>) -> Slot {
        self.held.fetch_add(1, Ordering::Relaxed);
        Slot(self.clone())
    }
}

struct Slot(Arc<Gate>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.held.fetch_sub(1, Ordering::Relaxed);
        self.0.freed.notify_one();
    }
}

struct Shared<L = Tunnel> {
    tunnel: Arc<L>,
    peer: SocketAddr,
    sni: Option<String>,
}

impl<L> Clone for Shared<L> {
    fn clone(&self) -> Self {
        Self { tunnel: self.tunnel.clone(), peer: self.peer, sni: self.sni.clone() }
    }
}

enum Work<L = Tunnel> {
    Open {
        peer: SocketAddr,
        sni: Option<String>,
        scout: bool,
        first: bool,
        slow: bool,
        known: bool,
    },
    Reuse(Shared<L>),
}

struct Found<L = Tunnel> {
    shared: Shared<L>,
    relay: Option<Ipv6Addr>,
    replies: usize,
    median: Duration,
}

struct Ready<L = Tunnel> {
    lane: Lane,
    found: Found<L>,
    opened: Instant,
    _slot: Option<Slot>,
}

struct Trials {
    saved: Option<(Lane, SocketAddr)>,
    lanes: [usize; 5],
    addresses: HashSet<IpAddr>,
    count: usize,
}

impl Trials {
    fn new(saved: Option<(Lane, SocketAddr)>) -> Self {
        Self { saved, lanes: [0; 5], addresses: HashSet::new(), count: 0 }
    }

    fn knowing(mut self, failed: &HashSet<IpAddr>) -> Self {
        self.addresses.extend(failed);
        self
    }

    fn failed(&mut self, lane: Lane, peer: SocketAddr) {
        if self.saved == Some((lane, peer)) {
            self.saved = None;
        }
        self.lanes[lane as usize] += 1;
        self.addresses.insert(peer.ip());
        self.count += 1;
    }

    fn order(&self, lane: Lane, peer: SocketAddr) -> (bool, bool, usize) {
        (self.saved != Some((lane, peer)), self.addresses.contains(&peer.ip()), self.lanes[lane as usize])
    }
}

fn check_endpoints(wg_peer: SocketAddr, attempt: usize) -> [SocketAddr; 2] {
    let mut endpoints = wireguard_endpoints(wg_peer, attempt);
    if attempt % 2 == 1 {
        endpoints.reverse();
    }
    endpoints
}

impl Route for Ready {
    fn lane(&self) -> Lane {
        self.lane
    }

    fn peer(&self) -> SocketAddr {
        self.found.shared.peer
    }

    fn median(&self) -> Duration {
        self.found.median
    }

    fn alive(&self) -> bool {
        !self.found.shared.tunnel.task.is_finished()
    }

    fn can_be_plain(&self) -> bool {
        self.found.relay.is_none()
    }

    fn rank(&self) -> Rank {
        (self.found.relay.is_some(), Reverse(self.found.replies), self.found.median, self.lane, self.peer())
    }

    fn release(&mut self) {
        self._slot = None;
    }
}

impl Ready {
    async fn answers(&self) -> bool {
        carrier_answers(&self.found.shared.tunnel.stack, self.found.relay, self.found.median).await
    }
}

async fn carrier_answers(carrier: &Carrier, relay: Option<Ipv6Addr>, median: Duration) -> bool {
    match relay {
        Some(prefix) => {
            let server = SocketAddr::new(embed_nat64(prefix, Ipv4Addr::new(1, 1, 1, 1)).into(), 53);
            dns_round_trip(carrier, server, reply_limit(median)).await.is_ok()
        }
        None => still_answers(carrier, median).await,
    }
}

struct Context<'a, N> {
    net: &'a N,
    names: &'a [String],
    board: &'a Board,
    signs: &'a Signs,
    limits: Limits,
}

impl<N> Clone for Context<'_, N> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<N> Copy for Context<'_, N> {}

async fn measure<N: Net>(net: &N, line: &N::Line, limit: Duration) -> Option<(usize, Duration)> {
    let servers = [[1, 1, 1, 1], [8, 8, 8, 8]];
    let mut checks: FuturesUnordered<_> =
        servers.into_iter().map(|ip| net.ask(line, SocketAddr::from((ip, 53)), limit)).collect();
    while let Some(answer) = checks.next().await {
        let Some(rtt) = answer else { continue };
        let second = timeout(Duration::from_millis(400), checks.next()).await;
        return Some((1 + usize::from(matches!(second, Ok(Some(Some(_))))), rtt));
    }
    None
}

async fn find_relay<N: Net>(net: &N, line: &N::Line, limit: Duration) -> Option<(Ipv6Addr, Duration)> {
    let mut checks: FuturesUnordered<_> = NAT64_PREFIXES.into_iter().map(|prefix| async move {
        let server = SocketAddr::new(embed_nat64(prefix, Ipv4Addr::new(1, 1, 1, 1)).into(), 53);
        net.ask(line, server, limit).await.map(|rtt| (prefix, rtt))
    }).collect();
    while let Some(answer) = checks.next().await {
        if answer.is_some() {
            return answer;
        }
    }
    None
}

async fn beside<T>(slot: Duration, place: &mut Option<Slot>, work: impl Future<Output = T>) -> T {
    tokio::pin!(work);
    if let Ok(done) = timeout(slot, &mut work).await {
        return done;
    }
    *place = None;
    work.await
}

async fn probe<N: Net>(
    context: Context<'_, N>,
    lane: Lane,
    work: Work<N::Line>,
    share: Option<mpsc::Sender<Shared<N::Line>>>,
    mut place: Option<Slot>,
) -> Option<Found<N::Line>> {
    let started = Instant::now();
    let (peer, sni, scout, first, slow, known) = match &work {
        Work::Open { peer, sni, scout, first, slow, known } => (*peer, sni.clone(), *scout, *first, *slow, *known),
        Work::Reuse(shared) => (shared.peer, shared.sni.clone(), shared.sni.is_none(), false, false, false),
    };
    let limits = if known { PATIENT } else { context.limits };
    context.board.current(lane, peer);
    let outcome = async {
        let shared = match work {
            Work::Open { peer, sni, scout, .. } => {
                let (slot, limit) = if sni.is_some() { (H2_SLOT, limits.h2) } else { (H3_SLOT, limits.h3) };
                let opening = timeout(limit, context.net.open(peer, sni.as_deref(), scout));
                let tunnel = beside(slot, &mut place, opening).await
                    .map_err(|_| "timeout")?.map_err(|error| error.short_reason())?;
                Shared { tunnel: Arc::new(tunnel), peer, sni }
            }
            Work::Reuse(shared) => shared,
        };
        if lane == Lane::XHope {
            let relay = find_relay(context.net, &shared.tunnel, limits.dns);
            let (prefix, median) = beside(DNS_SLOT, &mut place, relay).await.ok_or("no_relay")?;
            return Ok(Found { shared, relay: Some(prefix), replies: 1, median });
        }
        let data = measure(context.net, &shared.tunnel, limits.dns);
        let (replies, median) = beside(DNS_SLOT, &mut place, data).await.ok_or("no_data")?;
        Ok(Found { shared, relay: None, replies, median })
    }.await;
    let life = match &outcome {
        Ok(found) if found.median >= WEAK_RTT => Some(false),
        Err("no_data" | "no_relay") => Some(false),
        Err("timeout") if slow => Some(true),
        _ => None,
    };
    if let Some(slow_only) = life {
        context.signs.add(Sign { slow_only, lane, peer, sni, scout });
    }
    if first {
        context.board.checked(lane);
    }
    match outcome {
        Ok(found) => {
            context.board.result(lane, peer, "ok", found.median);
            if let Some(share) = share {
                let _ = share.try_send(found.shared.clone());
            }
            Some(found)
        }
        Err(reason) => {
            context.board.result(lane, peer, reason, started.elapsed());
            None
        }
    }
}

async fn walk<N: Net>(
    context: Context<'_, N>,
    lane: Lane,
    feed: impl Stream<Item = Vec<Work<N::Line>>>,
    width: usize,
    share: Option<mpsc::Sender<Shared<N::Line>>>,
    found: mpsc::UnboundedSender<Ready<N::Line>>,
) {
    let gate = Gate::new(HELD_PER_LANE);
    let places = Gate::new(width);
    let mut ready = VecDeque::new();
    let mut later = VecDeque::new();
    let mut probes = FuturesUnordered::new();
    let mut feeding = true;
    tokio::pin!(feed);
    loop {
        while gate.open() && places.open() {
            let next = ready.pop_front().or_else(|| if feeding { None } else { later.pop_front() });
            let Some(work) = next else { break };
            probes.push(probe(context, lane, work, share.clone(), Some(places.hold())));
        }
        if !feeding && probes.is_empty() && ready.is_empty() && later.is_empty() {
            return;
        }
        tokio::select! {
            batch = feed.next(), if feeding => match batch {
                Some(batch) => {
                    let mut batch = batch.into_iter();
                    match batch.next() {
                        Some(work @ Work::Reuse(_)) => ready.push_front(work),
                        Some(work) => ready.push_back(work),
                        None => {}
                    }
                    later.extend(batch);
                }
                None => feeding = false,
            },
            Some(outcome) = probes.next(), if !probes.is_empty() => if let Some(route) = outcome {
                context.board.found(lane, route.shared.peer, route.median);
                let _ = found.send(Ready { lane, found: route, opened: Instant::now(), _slot: Some(gate.hold()) });
            },
            () = gate.freed.notified(), if !gate.open() => {}
            () = places.freed.notified(), if !places.open() => {}
        }
    }
}

fn h2_work<L>(index: usize, peer: SocketAddr, names: &[String], slow: bool) -> Vec<Work<L>> {
    (0..names.len().min(3)).map(|offset| Work::Open {
        peer,
        sni: Some(names[(index + offset) % names.len()].clone()),
        scout: false,
        first: offset == 0,
        slow,
        known: false,
    }).collect()
}

fn known_h2_work<L>(peer: SocketAddr, name: &String, names: &[String]) -> Vec<Work<L>> {
    std::iter::once(name).chain(names.iter().filter(|other| *other != name)).take(3).enumerate()
        .map(|(index, name)| Work::Open {
            peer, sni: Some(name.clone()), scout: false, first: index == 0, slow: false, known: true,
        }).collect()
}

#[derive(Clone)]
struct Saved {
    lane: Lane,
    peer: SocketAddr,
    sni: Option<String>,
}

impl Saved {
    fn new(options: &StartOptions, names: &[String]) -> Option<Self> {
        let peer = options.direct_preferred_peer.filter(|peer| usable(options, peer))?;
        let sni = options.pow_h2_sni.clone().filter(|name| names.contains(name));
        let (lane, sni) = match options.masque_transport {
            MasqueTransport::XHope => (Lane::XHope, sni),
            MasqueTransport::H3Stun => (Lane::H3Scout, None),
            _ => (if peer.is_ipv4() { Lane::H2V4 } else { Lane::H2V6 }, sni.or_else(|| names.first().cloned())),
        };
        Some(Self { lane, peer, sni })
    }

    fn unless_failed(options: &StartOptions, names: &[String], failed: &HashSet<IpAddr>) -> Option<Self> {
        Self::new(options, names).filter(|saved| !failed.contains(&saved.peer.ip()))
    }

    fn work(&self, names: &[String]) -> Vec<Work> {
        let open = |sni, scout| Work::Open { peer: self.peer, sni, scout, first: false, slow: false, known: true };
        match (self.lane, &self.sni) {
            (Lane::H2V4 | Lane::H2V6, Some(saved)) => known_h2_work(self.peer, saved, names),
            (Lane::XHope, Some(name)) => vec![open(Some(name.clone()), false)],
            (Lane::XHope, None) => vec![open(None, true)],
            _ => Vec::new(),
        }
    }
}

async fn reach<N: Net>(net: &N, peer: SocketAddr, second: Option<Duration>) -> Result<()> {
    let first = net.tcp(peer);
    let Some(after) = second else { return first.await };
    tokio::pin!(first);
    if let Ok(result) = timeout(after, &mut first).await {
        return result;
    }
    let second = net.tcp(peer);
    tokio::pin!(second);
    tokio::select! {
        result = &mut first => if result.is_ok() { result } else { second.await },
        result = &mut second => if result.is_ok() { result } else { first.await },
    }
}

fn h2_feed<'a, N: Net>(
    context: Context<'a, N>,
    lane: Lane,
    peers: Vec<SocketAddr>,
) -> impl Stream<Item = Vec<Work<N::Line>>> + 'a {
    let wide = peers.len() > 1_000;
    let slot = if wide { WIDE_TCP_SLOT } else { TCP_SLOT };
    let width = match cap_concurrency(64) {
        0..=4 => 16,
        5..=10 => 28,
        _ => 40,
    } * if wide { 2 } else { 1 };
    let places = Arc::new(Semaphore::new(width));
    let late = Arc::new(Semaphore::new(LATE_TCP));
    stream::iter(peers.into_iter().enumerate()).map(move |(index, peer)| {
        let (places, late) = (places.clone(), late.clone());
        async move {
            let place = places.acquire().await.expect("never closed");
            context.board.current(lane, peer);
            let started = Instant::now();
            let connect = timeout(context.limits.tcp, reach(context.net, peer, context.limits.second_tcp));
            tokio::pin!(connect);
            let mut result = timeout(slot, &mut connect).await;
            drop(place);
            if result.is_err() {
                if let Ok(_late) = late.try_acquire() {
                    result = Ok(connect.await);
                }
            }
            let failed = match result {
                Ok(Ok(Ok(()))) => {
                    let slow = started.elapsed() >= WEAK_RTT;
                    if started.elapsed() > slot {
                        let sni = (!context.names.is_empty()).then(|| context.names[index % context.names.len()].clone());
                        context.signs.add(Sign { slow_only: true, lane, peer, sni, scout: false });
                    }
                    return Some(h2_work(index, peer, context.names, slow));
                }
                Ok(Ok(Err(error))) => error.short_reason(),
                _ => "timeout",
            };
            context.board.checked(lane);
            context.board.result(lane, peer, failed, started.elapsed());
            None
        }
    }).buffer_unordered(width + LATE_TCP).filter_map(std::future::ready)
}

fn h2_peers(identity: &Identity, options: &StartOptions, family: IpScan, saved: Option<SocketAddr>) -> Vec<SocketAddr> {
    let assigned = assigned_masque_peer(identity).map(|peer| SocketAddr::new(peer.ip(), 443));
    let ranges = (options.scan_mode == ScanMode::Thorough && family.want_v4()).then(direct_range_peers);
    let peers = saved.into_iter()
        .chain(assigned)
        .chain(gateway_peers(options.scan_mode, family, false, false))
        .chain(ranges.into_iter().flatten());
    unique_scan_peers(peers, family).into_iter().filter(|peer| usable(options, peer)).collect()
}

fn h3_peers(
    identity: &Identity,
    options: &StartOptions,
    family: IpScan,
    saved: Option<SocketAddr>,
    complete: bool,
) -> Vec<SocketAddr> {
    let rest = (complete && family.want_v4()).then(|| consumer_h2_candidates(IpScan::V4, 1, None));
    let peers = saved.into_iter()
        .chain(assigned_masque_peer(identity))
        .chain(gateway_peers(options.scan_mode, family, true, false))
        .chain(rest.into_iter().flatten().map(|(ip, port)| SocketAddr::new(ip, port)));
    unique_scan_peers(peers, family).into_iter().filter(|peer| usable(options, peer)).collect()
}

fn usable(options: &StartOptions, peer: &SocketAddr) -> bool {
    Some(peer.ip()) != options.direct_retry_skip_ip
}

fn h3_feed<L>(peers: Vec<SocketAddr>, scout: bool) -> impl Stream<Item = Vec<Work<L>>> {
    stream::iter(peers).map(move |peer| {
        vec![Work::Open { peer, sni: None, scout, first: true, slow: false, known: false }]
    })
}

async fn run_lane(
    context: Context<'_, Cloudflare<'_>>,
    signs: &[Sign],
    lane: Lane,
    family: Option<IpScan>,
    share: Option<mpsc::Sender<Shared>>,
    mut shared: Option<mpsc::Receiver<Shared>>,
    found: mpsc::UnboundedSender<Ready>,
) {
    let Some(family) = family else {
        context.board.skip(lane);
        return;
    };
    let Context { net: &Cloudflare { identity, options, ref failed, .. }, board, names, .. } = context;
    let wanted = |peer: &SocketAddr| if peer.is_ipv4() { family.want_v4() } else { family.want_v6() };
    let saved = Saved::new(options, names).filter(|saved| saved.lane == lane && wanted(&saved.peer));
    let signs: Vec<_> = signs.iter().filter(|sign| {
        sign.lane == lane && wanted(&sign.peer) && usable(options, &sign.peer)
            && saved.as_ref().is_none_or(|saved| saved.peer != sign.peer)
    }).collect();
    let known = saved.iter().map(|saved| (saved.peer, saved.work(names)))
        .chain(signs.iter().map(|sign| (sign.peer, sign.work(names))));
    let (first, last) = demoted_last(known.collect(), failed);
    let (first, last) = (stream::iter(first), stream::iter(last));
    let started: HashSet<_> = signs.iter().filter(|sign| sign.in_list()).map(|sign| sign.peer).collect();
    let saved = saved.map(|saved| saved.peer);
    let scan = async {
        match lane {
            Lane::H2V4 | Lane::H2V6 => {
                let mut peers = failed_last(h2_peers(identity, options, family, saved), failed);
                board.plan(lane, peers.len());
                peers.retain(|peer| Some(*peer) != saved && !started.contains(peer));
                let feed = first.chain(h2_feed(context, lane, peers)).chain(last);
                walk(context, lane, feed, cap_concurrency(8), share, found).await;
            }
            Lane::H3Scout => {
                let mut peers = failed_last(h3_peers(identity, options, family, saved, true), failed);
                board.plan(lane, peers.len());
                peers.retain(|peer| !started.contains(peer));
                let feed = first.chain(h3_feed(peers, true)).chain(last);
                walk(context, lane, feed, cap_concurrency(16).max(6), share, found).await;
            }
            Lane::XHope => {
                let mut peers = failed_last(h3_peers(identity, options, family, saved, false), failed);
                board.plan(lane, peers.len());
                peers.retain(|peer| !started.contains(peer));
                let reused = stream::poll_fn(move |cx| match shared.as_mut() {
                    Some(shared) => shared.poll_recv(cx),
                    None => std::task::Poll::Ready(None),
                }).map(|shared| vec![Work::Reuse(shared)]);
                let feed = first.chain(stream::select(reused, h3_feed(peers, false))).chain(last);
                walk(context, lane, feed, cap_concurrency(8), share, found).await;
            }
            Lane::WireGuardC6 => {}
        }
    };
    let _ = timeout(SCAN_LIMIT, scan).await;
    board.finish(lane);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Check {
    WireGuard,
    Plain,
}

type Rank = (bool, Reverse<usize>, Duration, Lane, SocketAddr);

trait Route {
    fn lane(&self) -> Lane;
    fn peer(&self) -> SocketAddr;
    fn median(&self) -> Duration;
    fn alive(&self) -> bool;
    fn can_be_plain(&self) -> bool;
    fn rank(&self) -> Rank;
    fn release(&mut self);
}

struct Selected<R, L> {
    route: R,
    live: L,
    check: Check,
    rest: Vec<R>,
}

enum Winner<S, C> {
    Carrier(S),
    C6(C),
}

async fn select_route<R: Route, L, C, F: Future<Output = (R, Option<L>)>>(
    board: &Board,
    trials: &mut Trials,
    mut arrivals: mpsc::UnboundedReceiver<R>,
    scan: impl Future<Output = ()>,
    key: impl Future<Output = bool>,
    c6: impl Future<Output = Option<C>>,
    check: impl Fn(Check, usize, R) -> F,
) -> Option<Winner<Selected<R, L>, (C, Vec<R>)>> {
    let mut scan = Some(Box::pin(scan));
    let mut key = Some(Box::pin(key));
    let mut c6 = Some(Box::pin(c6));
    let mut has_key = false;
    if let std::task::Poll::Ready(found) = futures::poll!(key.as_mut().unwrap()) {
        has_key = found;
        key = None;
    }
    let mut pool: Vec<(R, bool)> = Vec::new();
    let mut checks = FuturesUnordered::new();
    let mut in_use: Vec<(Check, IpAddr)> = Vec::new();
    let (mut wireguard_failed, mut plain_failed) = (0, 0);
    let mut plain_from = (!has_key).then(Instant::now);
    let mut settled_at = None;
    let mut plain_route: Option<(R, L, Instant)> = None;
    loop {
        while let Ok(route) = arrivals.try_recv() {
            pool.push((route, false));
        }
        pool.retain(|(route, _)| {
            if !route.alive() {
                board.rejected(route.lane(), None);
            }
            route.alive()
        });
        let now = Instant::now();
        let wireguard_runs = in_use.iter().any(|(kind, _)| *kind == Check::WireGuard);
        if plain_route.as_ref().is_some_and(|(_, _, until)| !wireguard_runs || now >= *until) {
            let (route, live, _) = plain_route.take()?;
            let rest = pool.into_iter().filter(|(_, spent)| !spent).map(|(route, _)| route).collect();
            return Some(Winner::Carrier(Selected { route, live, check: Check::Plain, rest }));
        }
        if settled_at.is_none() && !pool.is_empty() {
            settled_at = Some(now + BETTER_ROUTE_GRACE);
        }
        let settled = scan.is_none()
            || settled_at.is_some_and(|at| now >= at)
            || pool.iter().any(|(route, _)| trials.saved == Some((route.lane(), route.peer())));
        while settled && plain_route.is_none() {
            let running = |kind| in_use.iter().filter(|(other, _)| *other == kind).count();
            let kinds = if wireguard_failed > plain_failed {
                [Check::Plain, Check::WireGuard]
            } else {
                [Check::WireGuard, Check::Plain]
            };
            let next = kinds.into_iter().find_map(|kind| {
                let open = match kind {
                    Check::WireGuard => has_key && running(kind) == 0,
                    Check::Plain => plain_from.is_some_and(|from| now >= from)
                        && running(kind) < if trials.count < HARD_AFTER { 1 } else { PLAIN_AT_ONCE },
                };
                let best = pool.iter().enumerate()
                    .filter(|(_, (route, spent))| open && match kind {
                        Check::WireGuard => !spent,
                        Check::Plain => route.can_be_plain(),
                    })
                    .min_by_key(|(_, (route, spent))| {
                        let shared = in_use.iter().any(|(_, ip)| *ip == route.peer().ip());
                        (*spent, shared, trials.order(route.lane(), route.peer()), route.rank())
                    });
                best.map(|(index, _)| (kind, index))
            });
            let Some((kind, index)) = next else { break };
            let (route, _) = pool.remove(index);
            let (lane, peer) = (route.lane(), route.peer());
            board.route(lane, "validating", peer, route.median());
            record_log(format!(
                "Direct lane {} checking {} over {peer}",
                lane.id(), match kind { Check::WireGuard => "WireGuard", Check::Plain => "plain" },
            ));
            in_use.push((kind, peer.ip()));
            if kind == Check::WireGuard {
                plain_from.get_or_insert(now + PLAIN_HEAD_START);
            }
            let work = check(kind, wireguard_failed, route);
            checks.push(async move { (kind, work.await) });
        }
        if checks.is_empty() && scan.is_none() && key.is_none() && c6.is_none() {
            return None;
        }
        let wake = [
            settled_at.filter(|_| !settled),
            plain_from.filter(|from| *from > now),
            plain_route.as_ref().map(|(_, _, until)| *until),
        ].into_iter().flatten().min();
        tokio::select! {
            biased;
            Some((kind, (mut route, live))) = checks.next(), if !checks.is_empty() => {
                let (lane, peer) = (route.lane(), route.peer());
                if let Some(index) = in_use.iter().position(|used| *used == (kind, peer.ip())) {
                    in_use.swap_remove(index);
                }
                match (kind, live) {
                    (Check::WireGuard, Some(live)) => {
                        while let Ok(route) = arrivals.try_recv() {
                            pool.push((route, false));
                        }
                        let rest = plain_route.into_iter().map(|(route, _, _)| route)
                            .chain(pool.into_iter().filter(|(_, spent)| !spent).map(|(route, _)| route))
                            .collect();
                        return Some(Winner::Carrier(Selected { route, live, check: kind, rest }));
                    }
                    (Check::Plain, Some(live)) => {
                        plain_route.get_or_insert((route, live, Instant::now() + PLAIN_GRACE));
                    }
                    (_, None) => {
                        match kind {
                            Check::WireGuard => wireguard_failed += 1,
                            Check::Plain => plain_failed += 1,
                        }
                        plain_from = Some(Instant::now());
                        board.result(lane, peer, "no_tunnel", Duration::ZERO);
                        trials.failed(lane, peer);
                        if kind == Check::WireGuard && route.can_be_plain() && route.alive() {
                            route.release();
                            pool.push((route, true));
                        }
                        let next = pool.iter().find(|(route, _)| route.lane() == lane);
                        board.rejected(lane, next.map(|(route, _)| (route.peer(), route.median())));
                    }
                }
            }
            found = async { c6.as_mut().unwrap().await }, if c6.is_some() => match found {
                Some(tunnel) => {
                    let rest = plain_route.into_iter().map(|(route, _, _)| route)
                        .chain(pool.into_iter().filter(|(_, spent)| !spent).map(|(route, _)| route))
                        .collect();
                    return Some(Winner::C6((tunnel, rest)));
                }
                None => c6 = None,
            },
            Some(route) = arrivals.recv() => pool.push((route, false)),
            found = async { key.as_mut().unwrap().await }, if key.is_some() => {
                key = None;
                has_key = found;
            }
            () = async { scan.as_mut().unwrap().await }, if scan.is_some() => scan = None,
            () = tokio::time::sleep_until(wake.unwrap_or(now)), if wake.is_some() => {}
        }
    }
}

async fn run_check(
    kind: Check,
    attempt: usize,
    ready: &Ready,
    key: &OnceLock<Identity>,
) -> Option<Live> {
    let shared = &ready.found.shared;
    if ready.opened.elapsed() > FRESH_FOR && !ready.answers().await {
        record_log(format!(
            "Direct probe {} {} stalled while it waited carrier_age_ms={}",
            ready.lane.id(), shared.peer, ready.opened.elapsed().as_millis(),
        ));
        return None;
    }
    if kind == Check::Plain {
        return verify_plain(&shared.tunnel.stack, shared.peer, ready.found.median).await.ok();
    }
    let wireguard = key.get()?;
    let wg_peer = assigned_wireguard_peer(&wireguard.assigned_endpoint);
    let endpoints = check_endpoints(wg_peer, attempt).map(|endpoint| {
        match (ready.found.relay, endpoint.ip()) {
            (Some(prefix), IpAddr::V4(ip)) => SocketAddr::new(embed_nat64(prefix, ip).into(), endpoint.port()),
            _ => endpoint,
        }
    });
    match verify_live_wireguard(&shared.tunnel.stack, wireguard, endpoints, shared.peer, ready.found.median).await {
        Ok(live) => Some(live),
        Err(error) => {
            record_log(format!(
                "Direct probe {} {} wireguard_or_https reason={} carrier_age_ms={}",
                ready.lane.id(), shared.peer, safe_failure_reason(&error), ready.opened.elapsed().as_millis(),
            ));
            None
        }
    }
}
fn spare_of(ready: &Ready) -> Spare {
    let sni = ready.found.shared.sni.clone();
    Spare { lane: ready.lane, peer: ready.peer(), sni, scout: ready.lane == Lane::H3Scout }
}

fn distinct_hosts(peers: Vec<SocketAddr>) -> impl Iterator<Item = SocketAddr> {
    let mut seen = HashSet::new();
    peers.into_iter().filter(move |peer| seen.insert(peer.ip())).take(LISTED_SPARES)
}

fn listed_spares(net: &Cloudflare<'_>, names: &[String], serving: Lane) -> Vec<Spare> {
    let Cloudflare { identity, options, .. } = *net;
    if !options.ip_scan.want_v4() {
        return Vec::new();
    }
    let h2 = distinct_hosts(h2_peers(identity, options, IpScan::V4, None)).enumerate()
        .filter(|_| !names.is_empty())
        .map(|(index, peer)| {
            Spare { lane: Lane::H2V4, peer, sni: Some(names[index % names.len()].clone()), scout: false }
        });
    let h3 = distinct_hosts(h3_peers(identity, options, IpScan::V4, None, false))
        .filter(|_| serving == Lane::XHope)
        .map(|peer| Spare { lane: Lane::XHope, peer, sni: None, scout: false });
    h2.chain(h3).collect()
}

async fn swap_carrier(
    net: &Cloudflare<'_>,
    relay: &Relay,
    stack: &StackHandle,
    plan: Vec<Spare>,
    limit: Duration,
) -> Option<(Tunnel, Spare)> {
    for spare in plan {
        let opened = timeout(SPARE_OPEN, net.open(spare.peer, spare.sni.as_deref(), spare.scout)).await;
        let fresh = match opened {
            Ok(Ok(fresh)) if relay.carry_over(&fresh.stack).is_ok() => fresh,
            _ => {
                record_log(format!("Direct route switch: {} {} did not open", spare.lane.id(), spare.peer));
                continue;
            }
        };
        if carries(&relay.tap, limit, || ask(stack)).await {
            return Some((fresh, spare));
        }
        record_log(format!("Direct route switch: {} {} carried nothing", spare.lane.id(), spare.peer));
    }
    None
}

async fn serve_route(
    net: &Cloudflare<'_>,
    names: &[String],
    source: &str,
    ready: Ready,
    live: Live,
    check: Check,
    backups: Vec<Spare>,
) -> Result<()> {
    let options = net.options;
    let mut current = spare_of(&ready);
    let Ready { lane, found, _slot, .. } = ready;
    let (_guard, stack, mut tunnel, relay) = live;
    let Shared { tunnel: carrier, peer, sni } = found.shared;
    let mut carrier = Arc::into_inner(carrier)
        .ok_or_else(|| CoreError::Other("Direct carrier is still in use".into()))?;
    record_log(format!("Direct IP {peer} {source} selected {} {}", found.median.as_millis(), lane.id()));
    if let Some(name) = sni {
        record_log(format!("Direct SNI selected {name}"));
    }
    if let Some(prefix) = found.relay {
        record_log(format!("Direct XHope inner hop uses translator {prefix}"));
    }
    record_serving(lane.id(), peer, check == Check::Plain);
    mark_ready();
    let limit = reply_limit(found.median);
    let mut watched = match repair_for(check == Check::Plain, relay.is_some()) {
        Repair::Swap => relay.as_ref(),
        Repair::Leave => None,
    };
    let mut swaps = Swaps::default();
    let proxy = serve(options.listen, stack.clone());
    tokio::pin!(proxy);
    let result = loop {
        let (relay, tunnel_stack) = (watched, &stack);
        let silent = async move {
            match relay {
                Some(relay) => went_silent(&relay.tap, limit, || ask(tunnel_stack)).await,
                None => std::future::pending().await,
            }
        };
        let ended = tokio::select! {
            result = &mut carrier.task => Some(join_outcome("Direct MASQUE carrier", result)),
            result = &mut tunnel => break join_outcome("Direct WireGuard tunnel", result),
            result = &mut proxy => break result,
            () = silent => None,
        };
        let Some(relay) = watched else {
            break ended.unwrap_or(Ok(()));
        };
        let closed = ended.is_some();
        let how = if closed { "closed" } else { "went silent" };
        record_log(format!(
            "Direct route switch: {} {} {how}, looking for a fresh carrier under the inner WireGuard",
            current.lane.id(), current.peer,
        ));
        let plan = spare_order(&current, &backups, listed_spares(net, names, current.lane), &FAILED.recall());
        let (plan, within) = swap_scope(closed, plan);
        let swapped = tokio::select! {
            result = &mut tunnel => break join_outcome("Direct WireGuard tunnel", result),
            result = &mut proxy => break result,
            swapped = timeout(within, swap_carrier(net, relay, &stack, plan, limit)) => swapped.ok().flatten(),
        };
        match swapped {
            Some((fresh, spare)) => {
                record_log(format!(
                    "Direct route switch: carrier swapped from {} {} to {} {}, connections kept",
                    current.lane.id(), current.peer, spare.lane.id(), spare.peer,
                ));
                let old_answers = !closed && spare.peer.ip() != current.peer.ip() && tokio::select! {
                    result = &mut tunnel => break join_outcome("Direct WireGuard tunnel", result),
                    result = &mut proxy => break result,
                    answers = carrier_answers(&carrier.stack, found.relay, found.median) => answers,
                };
                if blames(&current, &spare, closed, old_answers) {
                    FAILED.add(current.peer.ip());
                }
                record_serving(spare.lane.id(), spare.peer, false);
                carrier = fresh;
                current = spare;
                if !swaps.keep_watching() {
                    record_log(format!(
                        "Direct route switch: watching stopped after {} swaps, left to the health check",
                        swaps.count(),
                    ));
                    watched = None;
                }
            }
            None => {
                record_log("Direct route switch: no fresh carrier, left to the health check");
                if let Some(result) = ended {
                    break result;
                }
                let _ = relay.carry_over(&carrier.stack);
                watched = None;
            }
        }
    };
    tunnel.abort();
    result
}

fn families(options: &StartOptions, has_v6: bool) -> [Option<IpScan>; 4] {
    let v4 = options.ip_scan.want_v4();
    let v6 = options.ip_scan.want_v6() && has_v6;
    let any = match (v4, v6) {
        (true, true) => Some(IpScan::Both),
        (true, false) => Some(IpScan::V4),
        (false, true) => Some(IpScan::V6),
        (false, false) => None,
    };
    [v4.then_some(IpScan::V4), v6.then_some(IpScan::V6), any, any]
}

pub(crate) async fn connect(identity: &Identity, wireguard: Key, options: &StartOptions, names: &[String]) -> Result<()> {
    let net = Cloudflare { identity, options, verifier: CarrierVerifier::new(), failed: FAILED.recall() };
    let board = &BOARD;
    board.reset();
    let (signs, weak) = SIGNS.recall();
    let signs = &signs;
    record_log(format!("Direct route search: patient={weak} known_signs={}", signs.len()));
    let limits = if weak { PATIENT } else { QUICK };
    let context = Context { net: &net, names, board, signs: &SIGNS, limits };
    let has_v6 = options.ip_scan.want_v6() && host_has_ipv6().await;
    let [v4, v6, h3, xhope] = families(options, has_v6);
    let (found, arrivals) = mpsc::unbounded_channel();
    let (share, shared) = mpsc::channel(4);
    let scan = async move {
        tokio::join!(
            run_lane(context, signs, Lane::H2V4, v4, Some(share.clone()), None, found.clone()),
            run_lane(context, signs, Lane::H2V6, v6, Some(share.clone()), None, found.clone()),
            run_lane(context, signs, Lane::H3Scout, h3, Some(share), None, found.clone()),
            run_lane(context, signs, Lane::XHope, xhope, None, Some(shared), found),
        );
    };
    record_log("Direct startup stage=parallel_search");
    let started = Instant::now();
    let mut trials = Trials::new(
        Saved::unless_failed(options, names, &net.failed)
            .filter(|_| options.direct_preferred_verified).map(|saved| (saved.lane, saved.peer)),
    ).knowing(&net.failed);
    let key = &wireguard.identity;
    let has_key = wireguard.ready.shared();
    let c6 = c6::find(options, board, has_v6, has_key.clone(), key);
    let selected = select_route(board, &mut trials, arrivals, scan, has_key, c6, |kind, attempt, ready| async move {
        let live = run_check(kind, attempt, &ready, key).await;
        (ready, live)
    }).await;
    let (peer, winner, mut pool) = match selected {
        Some(Winner::Carrier(Selected { route: ready, live, check, rest })) => {
            let peer = ready.peer();
            board.route(ready.lane, "selected", peer, ready.median());
            SIGNS.found(ready.median());
            (peer, Winner::Carrier((ready, live, check)), rest)
        }
        Some(Winner::C6((won, rest))) => {
            board.route(Lane::WireGuardC6, "selected", won.peer, won.rtt);
            (won.peer, Winner::C6(won), rest)
        }
        None => {
            return Err(CoreError::DirectRoute {
                code: "no_route",
                detail: "every address of the four lanes was checked".into(),
            });
        }
    };
    board.stop_scanning();
    pool.sort_by_key(|route| {
        (route.peer().ip() == peer.ip(), trials.order(route.lane, route.peer()), route.rank())
    });
    for backup in pool.iter().take(BACKUPS) {
        let sni = backup.found.shared.sni.as_deref().unwrap_or("-");
        record_log(format!("Direct backup {} {} {sni}", backup.lane.id(), backup.peer()));
    }
    record_log(format!("Direct IP scan {}", pool.len() + 1));
    record_log(format!(
        "Direct route search: rejected={} elapsed_ms={}", trials.count, started.elapsed().as_millis(),
    ));
    let backups: Vec<_> = pool.iter().take(BACKUPS).map(spare_of).collect();
    pool.clear();
    match winner {
        Winner::Carrier((ready, live, check)) => serve_route(&net, names, "range", ready, live, check, backups).await,
        Winner::C6(won) => c6::serve_tunnel(&net, names, won, backups).await,
    }
}

pub(crate) async fn connect_known(
    identity: &Identity,
    wireguard: Key,
    options: &StartOptions,
    peer: SocketAddr,
) -> Result<()> {
    let net = Cloudflare { identity, options, verifier: CarrierVerifier::new(), failed: HashSet::new() };
    let board = Board::new();
    let (_, weak) = SIGNS.recall();
    let context = Context {
        net: &net, names: &[], board: &board, signs: &SIGNS, limits: if weak { PATIENT } else { QUICK },
    };
    let sni = options.direct_h2_sni.as_deref().filter(|name| *name != "auto");
    let (lane, plans) = if options.masque_transport == MasqueTransport::XHope {
        let plans = match sni {
            Some(name) => vec![(Some(name), false)],
            None => vec![(None, false), (None, true)],
        };
        (Lane::XHope, plans)
    } else {
        (Lane::H3Scout, vec![(None, true)])
    };
    record_log("Direct IP scan 1");
    let has_key = wireguard.ready.await;
    for (sni, scout) in plans {
        record_log(format!("Direct IP {peer} known https {}", lane.id()));
        let open = || async move {
            let work = Work::Open { peer, sni: sni.map(str::to_owned), scout, first: false, slow: false, known: false };
            let found = probe(context, lane, work, None, None).await?;
            Some(Ready { lane, found, opened: Instant::now(), _slot: None })
        };
        let Some(mut ready) = open().await else { continue };
        record_log(format!("Direct IP {peer} known wireguard {}", lane.id()));
        if has_key {
            if let Some(live) = run_check(Check::WireGuard, 0, &ready, &wireguard.identity).await {
                return serve_route(&net, &[], "known", ready, live, Check::WireGuard, Vec::new()).await;
            }
        }
        if !ready.can_be_plain() {
            continue;
        }
        if !ready.alive() || !ready.answers().await {
            let Some(again) = open().await else { continue };
            ready = again;
        }
        if let Some(live) = run_check(Check::Plain, 0, &ready, &wireguard.identity).await {
            return serve_route(&net, &[], "known", ready, live, Check::Plain, Vec::new()).await;
        }
    }
    record_log(format!("Direct IP {peer} known https_failed {}", lane.id()));
    Err(CoreError::DirectRoute { code: "known_route", detail: "the saved route did not answer".into() })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn peer(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn board_reports_each_result_once_and_counts_planned_addresses() {
        let board = Board::new();
        assert_eq!(board.take(), "");
        board.plan(Lane::H2V4, 2);
        for _ in 0..3 {
            board.checked(Lane::H2V4);
        }
        board.current(Lane::H2V4, peer("192.0.2.2:443"));
        board.result(Lane::H2V4, peer("192.0.2.1:443"), "timeout", Duration::from_millis(1500));
        assert_eq!(
            board.take(),
            "lane h2_v4 testing 2 2 0 192.0.2.2:443 - -\npeer h2_v4 192.0.2.1:443 timeout 1500\n",
        );
        assert_eq!(board.take(), "");
        board.result(Lane::XHope, peer("[2001:db8::1]:443"), "ok", Duration::from_millis(80));
        assert_eq!(
            board.take(),
            "lane xhope waiting 0 0 1 - - -\npeer xhope [2001:db8::1]:443 ok 80\n",
        );
    }

    #[test]
    fn rejected_carrier_returns_the_lane_to_its_scan_or_ends_it() {
        let board = Board::new();
        let (address, median) = (peer("192.0.2.1:443"), Duration::from_millis(70));
        let state = |lane: Lane| board.0.lock().unwrap()[lane as usize].state;
        board.plan(Lane::H3Scout, 5);
        board.found(Lane::H3Scout, address, median);
        assert_eq!(state(Lane::H3Scout), "available");
        board.route(Lane::H3Scout, "validating", address, median);
        board.found(Lane::H3Scout, peer("192.0.2.2:443"), median);
        assert_eq!(state(Lane::H3Scout), "validating");
        board.rejected(Lane::H3Scout, Some((peer("192.0.2.2:443"), median)));
        assert_eq!(state(Lane::H3Scout), "available");
        board.rejected(Lane::H3Scout, None);
        assert_eq!(state(Lane::H3Scout), "testing");
        board.found(Lane::H3Scout, address, median);
        board.finish(Lane::H3Scout);
        assert_eq!(state(Lane::H3Scout), "available");
        board.rejected(Lane::H3Scout, None);
        assert_eq!(state(Lane::H3Scout), "failed");
    }

    #[test]
    fn the_next_check_differs_from_the_failed_ones() {
        let saved = (Lane::H3Scout, peer("192.0.2.9:4500"));
        let mut trials = Trials::new(Some(saved));
        let mut routes = vec![
            (Lane::H3Scout, peer("192.0.2.1:443")),
            (Lane::H2V4, peer("192.0.2.2:443")),
            (Lane::H2V4, peer("192.0.2.9:443")),
            saved,
        ];
        routes.sort_by_key(|&(lane, peer)| trials.order(lane, peer));
        assert_eq!(routes.remove(0), saved);
        trials.failed(saved.0, saved.1);
        routes.sort_by_key(|&(lane, peer)| trials.order(lane, peer));
        assert_eq!(routes, [
            (Lane::H2V4, peer("192.0.2.2:443")),
            (Lane::H3Scout, peer("192.0.2.1:443")),
            (Lane::H2V4, peer("192.0.2.9:443")),
        ]);
        assert!(trials.order(saved.0, saved.1).0);
    }

    #[test]
    fn an_address_that_went_silent_is_not_the_saved_route_of_the_next_search() {
        let names: Vec<String> = ["a.test".to_owned()].into();
        let mut options = StartOptions::new(route_support::Protocol::Masque, "direct.toml");
        options.direct_preferred_peer = Some(peer("192.0.2.1:443"));
        options.masque_transport = MasqueTransport::H2;
        let silent: HashSet<IpAddr> = [peer("192.0.2.1:443").ip()].into();
        assert!(Saved::unless_failed(&options, &names, &HashSet::new()).is_some());
        assert!(Saved::unless_failed(&options, &names, &silent).is_none());

        let trials = Trials::new(None).knowing(&silent);
        let mut routes = vec![
            (Lane::H2V4, peer("192.0.2.1:443")),
            (Lane::H3Scout, peer("192.0.2.1:4500")),
            (Lane::H3Scout, peer("192.0.2.2:443")),
            (Lane::H2V4, peer("192.0.2.3:443")),
        ];
        routes.sort_by_key(|&(lane, peer)| trials.order(lane, peer));
        assert_eq!(routes[2..], [(Lane::H2V4, peer("192.0.2.1:443")), (Lane::H3Scout, peer("192.0.2.1:4500"))]);
        assert_eq!(trials.count, 0);
    }

    #[test]
    fn checks_rotate_the_wireguard_port() {
        let assigned = peer("192.0.2.1:2408");
        let first: Vec<_> = (0..6).map(|attempt| check_endpoints(assigned, attempt)[0]).collect();
        assert_eq!([first[0], first[2], first[4]], [assigned; 3]);
        let others: HashSet<_> = [first[1], first[3], first[5]].into();
        assert_eq!(others.len(), 3);
        assert!(!others.contains(&assigned));
    }

    #[test]
    fn lanes_follow_the_address_families_of_the_network() {
        let mut options = StartOptions::new(route_support::Protocol::Masque, "direct.toml");
        options.ip_scan = IpScan::Both;
        assert_eq!(families(&options, true), [Some(IpScan::V4), Some(IpScan::V6), Some(IpScan::Both), Some(IpScan::Both)]);
        assert_eq!(families(&options, false), [Some(IpScan::V4), None, Some(IpScan::V4), Some(IpScan::V4)]);
        options.ip_scan = IpScan::V6;
        assert_eq!(families(&options, false), [None; 4]);
    }

    #[test]
    fn every_address_gets_three_names_and_counts_once() {
        let names: Vec<String> = ["a.test", "b.test", "c.test", "d.test"].map(str::to_owned).into();
        let work: Vec<Work> = h2_work(3, peer("192.0.2.1:443"), &names, false);
        let plan: Vec<_> = work.iter().map(|work| match work {
            Work::Open { sni, first, .. } => (sni.as_deref().unwrap(), *first),
            Work::Reuse(_) => unreachable!(),
        }).collect();
        assert_eq!(plan, [("d.test", true), ("a.test", false), ("b.test", false)]);
    }

    #[test]
    fn the_saved_route_starts_first_in_its_own_lane() {
        let names: Vec<String> = ["a.test", "b.test", "c.test", "d.test"].map(str::to_owned).into();
        let mut options = StartOptions::new(route_support::Protocol::Masque, "direct.toml");
        assert!(Saved::new(&options, &names).is_none());
        options.direct_preferred_peer = Some(peer("192.0.2.1:443"));
        options.masque_transport = MasqueTransport::H2;
        options.pow_h2_sni = Some("c.test".into());
        let plan = |saved: &Saved| saved.work(&names).iter().map(|work| match work {
            Work::Open { sni, scout, first, .. } => (sni.clone(), *scout, *first),
            Work::Reuse(_) => unreachable!(),
        }).collect::<Vec<_>>();
        let saved = Saved::new(&options, &names).unwrap();
        assert_eq!(saved.lane, Lane::H2V4);
        assert_eq!(plan(&saved), [
            (Some("c.test".into()), false, true),
            (Some("a.test".into()), false, false),
            (Some("b.test".into()), false, false),
        ]);
        options.masque_transport = MasqueTransport::XHope;
        options.pow_h2_sni = None;
        options.direct_preferred_peer = Some(peer("[2001:db8::1]:500"));
        let saved = Saved::new(&options, &names).unwrap();
        assert_eq!((saved.lane, plan(&saved)), (Lane::XHope, vec![(None, true, false)]));
        options.direct_retry_skip_ip = Some(saved.peer.ip());
        assert!(Saved::new(&options, &names).is_none());
    }

    const OLD: Limits = Limits {
        tcp: TCP_SLOT, second_tcp: None, h2: H2_SLOT, h3: H3_SLOT, dns: DNS_SLOT,
    };

    #[derive(Clone, Copy)]
    enum Host {
        Dead,
        Blocked,
        Silent(u64),
        Alive(u64),
    }

    struct SimNet {
        hosts: std::collections::HashMap<(bool, SocketAddr), Host>,
        old: bool,
        opening: AtomicUsize,
        most: AtomicUsize,
    }

    struct Opening<'a>(&'a SimNet);

    impl Drop for Opening<'_> {
        fn drop(&mut self) {
            self.0.opening.fetch_sub(1, Ordering::Relaxed);
        }
    }

    impl Net for SimNet {
        type Line = Host;

        async fn tcp(&self, peer: SocketAddr) -> Result<()> {
            match self.hosts[&(true, peer)] {
                Host::Dead => std::future::pending().await,
                Host::Blocked => tokio::time::sleep(Duration::from_millis(50)).await,
                Host::Silent(rtt) | Host::Alive(rtt) => tokio::time::sleep(Duration::from_millis(rtt)).await,
            }
            Ok(())
        }

        async fn open(&self, peer: SocketAddr, sni: Option<&str>, _: bool) -> Result<Host> {
            let now = self.opening.fetch_add(1, Ordering::Relaxed) + 1;
            self.most.fetch_max(now, Ordering::Relaxed);
            let _opening = Opening(self);
            let host = self.hosts[&(sni.is_some(), peer)];
            let (Host::Silent(rtt) | Host::Alive(rtt)) = host else { std::future::pending().await };
            tokio::time::sleep(Duration::from_millis(rtt * if sni.is_some() { 5 } else { 3 })).await;
            Ok(host)
        }

        async fn ask(&self, line: &Host, _: SocketAddr, limit: Duration) -> Option<Duration> {
            let rtt = match line {
                Host::Alive(rtt) => Duration::from_millis(*rtt),
                _ => Duration::MAX,
            };
            let known = if self.old { Duration::from_millis(1_200) } else { limit };
            if rtt >= known {
                tokio::time::sleep(limit).await;
                return None;
            }
            tokio::time::sleep(rtt).await;
            Some(rtt)
        }
    }

    struct Scan {
        first: Option<(f64, SocketAddr)>,
        ended: f64,
        most: usize,
        sizes: (usize, usize),
    }

    async fn scan(old: bool, limits: Limits, signs: &Signs, host: impl Fn(Lane, usize) -> Host) -> Scan {
        let h2: Vec<_> = gateway_peers(ScanMode::Balanced, IpScan::V4, false, false);
        let h3 = unique_scan_peers(
            gateway_peers(ScanMode::Balanced, IpScan::V4, true, false).into_iter().chain(
                consumer_h2_candidates(IpScan::V4, 1, None).into_iter().map(|(ip, port)| SocketAddr::new(ip, port)),
            ),
            IpScan::V4,
        );
        let sizes = (h2.len(), h3.len());
        let hosts = h2.iter().enumerate().map(|(index, peer)| ((true, *peer), host(Lane::H2V4, index)))
            .chain(h3.iter().enumerate().map(|(index, peer)| ((false, *peer), host(Lane::H3Scout, index)))).collect();
        let net = SimNet { hosts, old, opening: AtomicUsize::new(0), most: AtomicUsize::new(0) };
        let names: Vec<String> = ["a.test", "b.test", "c.test", "d.test"].map(str::to_owned).into();
        let board = Board::new();
        let (known, _) = signs.recall();
        let context = Context { net: &net, names: &names, board: &board, signs, limits };
        let started: Vec<_> = known.iter().map(|sign| (sign.lane, sign.peer)).collect();
        let first = |lane| stream::iter(
            known.iter().filter(|sign| sign.lane == lane).map(|sign| sign.work(&names)).collect::<Vec<_>>(),
        );
        let left = |lane, peers: Vec<SocketAddr>| {
            peers.into_iter().filter(|peer| !started.contains(&(lane, *peer))).collect::<Vec<_>>()
        };
        let begun = Instant::now();
        let (found, mut arrivals) = mpsc::unbounded_channel();
        let lanes = async {
            tokio::join!(
                walk(context, Lane::H2V4, first(Lane::H2V4).chain(h2_feed(context, Lane::H2V4, left(Lane::H2V4, h2))), 8, None, found.clone()),
                walk(context, Lane::H3Scout, first(Lane::H3Scout).chain(h3_feed(left(Lane::H3Scout, h3), true)), 16, None, found),
            );
            begun.elapsed().as_secs_f64()
        };
        let mut first = None;
        let watch = async {
            while let Some(ready) = arrivals.recv().await {
                first.get_or_insert((begun.elapsed().as_secs_f64(), ready.found.shared.peer));
            }
        };
        let (ended, ()) = tokio::join!(lanes, watch);
        Scan { first, ended, most: net.most.load(Ordering::Relaxed), sizes }
    }

    #[tokio::test(start_paused = true)]
    async fn dead_addresses_do_not_make_the_first_search_slower() {
        let dead: fn(Lane, usize) -> Host = |_, _| Host::Dead;
        let networks: [(&str, fn(Lane, usize) -> Host); 5] = [
            ("all dead", dead),
            ("dead, one good in 60", |_, index| if index % 60 == 59 { Host::Alive(120) } else { Host::Dead }),
            ("a third blocked after TCP, one good in 60", |_, index| match index {
                index if index % 60 == 59 => Host::Alive(120),
                index if index % 3 == 0 => Host::Blocked,
                _ => Host::Dead,
            }),
            ("a third silent, one good in 60", |_, index| match index {
                index if index % 60 == 59 => Host::Alive(120),
                index if index % 3 == 0 => Host::Silent(120),
                _ => Host::Dead,
            }),
            ("dead, one slow (1.4 s) in 10, one good in 60", |_, index| match index {
                index if index % 60 == 59 => Host::Alive(120),
                index if index % 10 == 0 => Host::Alive(1_400),
                _ => Host::Dead,
            }),
        ];
        for (name, host) in networks {
            let old = scan(true, OLD, &Signs::new(), host).await;
            let new = scan(false, QUICK, &Signs::new(), host).await;
            let first = |scan: &Scan| scan.first.map_or("none".into(), |(at, _)| format!("{at:.1} s"));
            println!(
                "{name}: first carrier {} -> {}, whole list {:.1} -> {:.1} s, open at once {} -> {}, addresses {:?}",
                first(&old), first(&new), old.ended, new.ended, old.most, new.most, new.sizes,
            );
            assert!(new.ended <= old.ended + 9.0, "{name}");
            if let Some((at, _)) = old.first {
                assert!(new.first.unwrap().0 <= at + 0.1, "{name}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_line_finds_a_carrier() {
        for rtt in [100, 1_500, 3_000] {
            let host = move |_, index: usize| if index % 40 == 39 { Host::Alive(rtt) } else { Host::Dead };
            let old = scan(true, OLD, &Signs::new(), host).await;
            let new = scan(false, QUICK, &Signs::new(), host).await;
            println!("round trip {rtt} ms: first carrier {:?} -> {:?}", old.first, new.first);
            assert_eq!(old.first.is_some(), rtt < 1_200);
            assert!(new.first.is_some(), "{rtt}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_second_search_starts_with_what_was_alive() {
        let host = |lane, index: usize| match (lane, index) {
            (Lane::H2V4, 90) => Host::Alive(3_000),
            _ => Host::Dead,
        };
        let signs = Signs::new();
        assert!(!signs.recall().1);
        let first = scan(false, QUICK, &signs, host).await;
        assert!(first.first.is_none());
        let (known, weak) = signs.recall();
        assert!(weak);
        assert_eq!(known.len(), 1, "{known:?}");
        let second = scan(false, PATIENT, &signs, host).await;
        let (at, peer) = second.first.unwrap();
        println!("first search {:.1} s without a carrier, second search has it after {at:.1} s", first.ended);
        assert_eq!(peer, known[0].peer);
        assert!(at < 18.5, "{at}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_carrier_without_data_is_a_sign_of_life_and_a_filtered_address_is_not() {
        let signs = Signs::new();
        scan(false, QUICK, &signs, |_, index| if index % 2 == 0 { Host::Blocked } else { Host::Dead }).await;
        assert!(!signs.recall().1);
        scan(false, QUICK, &signs, |lane, index| match (lane, index) {
            (Lane::H2V4, 5) => Host::Silent(100),
            _ => Host::Dead,
        }).await;
        let (known, weak) = signs.recall();
        assert!(weak && known.len() == 1 && !known[0].slow_only, "{known:?}");
        signs.found(Duration::from_millis(90));
        assert_eq!(signs.recall(), (Vec::new(), false));
        signs.add(known[0].clone());
        tokio::time::advance(SIGNS_FOR).await;
        assert_eq!(signs.recall(), (Vec::new(), false));
    }

    #[derive(Clone, Copy, Debug)]
    struct Fake {
        lane: Lane,
        host: u8,
        wireguard: (u64, bool),
        plain: (u64, bool),
    }

    impl Fake {
        fn new(lane: Lane, host: u8, wireguard: (u64, bool), plain: (u64, bool)) -> Self {
            Self { lane, host, wireguard, plain }
        }
    }

    impl Route for Fake {
        fn lane(&self) -> Lane { self.lane }
        fn peer(&self) -> SocketAddr { SocketAddr::from(([192, 0, 2, self.host], 443)) }
        fn median(&self) -> Duration { Duration::from_millis(100) }
        fn alive(&self) -> bool { true }
        fn can_be_plain(&self) -> bool { self.lane != Lane::XHope }
        fn rank(&self) -> Rank { (false, Reverse(2), self.median(), self.lane, self.peer()) }
        fn release(&mut self) {}
    }

    struct Outcome {
        selected: Option<(u8, Check)>,
        c6_waiting: Option<Vec<u8>>,
        took: Duration,
        checks: Vec<(u128, Check, u8)>,
        most_wireguard: usize,
        most_plain: usize,
    }

    async fn simulate(carriers: &[(u64, Fake)], key: Option<u64>) -> Outcome {
        simulate_beside(carriers, key, (0, false)).await
    }

    async fn simulate_beside(carriers: &[(u64, Fake)], key: Option<u64>, c6: (u64, bool)) -> Outcome {
        let begun = tokio::time::Instant::now();
        let (found, arrivals) = mpsc::unbounded_channel();
        let scan = async move {
            for &(at, carrier) in carriers {
                tokio::time::sleep_until(begun + Duration::from_millis(at)).await;
                let _ = found.send(carrier);
            }
        };
        let key = async move {
            match key {
                Some(after) => { tokio::time::sleep(Duration::from_millis(after)).await; true }
                None => false,
            }
        };
        let running = Mutex::new((0usize, 0usize, 0usize, 0usize));
        let checks = Mutex::new(Vec::new());
        let c6 = async move {
            tokio::time::sleep(Duration::from_millis(c6.0)).await;
            c6.1.then_some(())
        };
        let selected = select_route(&Board::new(), &mut Trials::new(None), arrivals, scan, key, c6, |check, _, route: Fake| {
            let (running, checks) = (&running, &checks);
            async move {
                checks.lock().unwrap().push((begun.elapsed().as_millis(), check, route.host));
                let (took, passes) = {
                    let mut now = running.lock().unwrap();
                    match check {
                        Check::WireGuard => { now.0 += 1; now.2 = now.2.max(now.0); route.wireguard }
                        Check::Plain => { now.1 += 1; now.3 = now.3.max(now.1); route.plain }
                    }
                };
                tokio::time::sleep(Duration::from_millis(took)).await;
                let mut now = running.lock().unwrap();
                match check { Check::WireGuard => now.0 -= 1, Check::Plain => now.1 -= 1 }
                (route, passes.then_some(()))
            }
        }).await;
        let most = *running.lock().unwrap();
        let took = begun.elapsed();
        let (selected, c6_waiting) = match selected {
            Some(Winner::Carrier(selected)) => (Some((selected.route.host, selected.check)), None),
            Some(Winner::C6(((), rest))) => (None, Some(rest.iter().map(|route| route.host).collect())),
            None => (None, None),
        };
        Outcome {
            selected,
            c6_waiting,
            took,
            checks: checks.into_inner().unwrap(),
            most_wireguard: most.2,
            most_plain: most.3,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_healthy_network_uses_the_first_wireguard_check_alone() {
        let good = |lane, host| Fake::new(lane, host, (1_100, true), (900, true));
        let outcome = simulate(&[(300, good(Lane::H3Scout, 1)), (500, good(Lane::H2V4, 2))], Some(0)).await;
        assert_eq!(outcome.selected.unwrap().1, Check::WireGuard);
        assert!(outcome.took <= Duration::from_millis(2_100), "{:?}", outcome.took);
        assert_eq!(outcome.checks.len(), 1, "{:?}", outcome.checks);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_wireguard_that_works_still_wins_over_a_quick_plain_route() {
        let slow = |lane, host| Fake::new(lane, host, (3_200, true), (700, true));
        let outcome = simulate(&[(0, slow(Lane::H3Scout, 1)), (100, slow(Lane::H2V4, 2))], Some(0)).await;
        assert_eq!(outcome.selected.unwrap().1, Check::WireGuard);
        assert_eq!(outcome.most_plain, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_wireguard_gateway_leaves_a_fresh_carrier_as_the_route() {
        let carrier = |lane, host| Fake::new(lane, host, (8_000, false), (1_000, true));
        let outcome = simulate(&[(0, carrier(Lane::H3Scout, 1)), (200, carrier(Lane::H2V4, 2))], Some(0)).await;
        let (host, check) = outcome.selected.unwrap();
        assert_eq!(check, Check::Plain);
        assert_ne!(host, outcome.checks[0].2, "the plain check must not reuse the carrier under test");
        assert!(outcome.took <= Duration::from_millis(5_500), "{:?}", outcome.took);
    }

    #[tokio::test(start_paused = true)]
    async fn the_only_carrier_is_tried_both_ways() {
        let only = Fake::new(Lane::H2V4, 1, (3_000, false), (1_000, true));
        let outcome = simulate(&[(0, only)], Some(0)).await;
        assert_eq!(outcome.selected, Some((1, Check::Plain)));
        assert!(outcome.took <= Duration::from_millis(4_100), "{:?}", outcome.took);
    }

    #[tokio::test(start_paused = true)]
    async fn a_choking_network_is_searched_until_one_carrier_survives() {
        let lanes = [Lane::H3Scout, Lane::H2V4, Lane::XHope, Lane::H2V6];
        let mut carriers: Vec<_> = (0..12u8).map(|index| {
            let silent = Fake::new(lanes[usize::from(index) % 4], index + 1, (3_200, false), (4_000, false));
            (u64::from(index) * 400, silent)
        }).collect();
        carriers.push((5_000, Fake::new(Lane::H3Scout, 50, (900, true), (900, true))));
        let outcome = simulate(&carriers, Some(0)).await;
        assert_eq!(outcome.selected.unwrap().0, 50);
        assert!(outcome.took <= Duration::from_secs(30), "{:?}", outcome.took);
        assert_eq!(outcome.most_wireguard, 1, "WARP takes one handshake per key at a time");
        assert!(outcome.most_plain <= 2);
        let plain: Vec<_> = outcome.checks.iter().filter(|check| check.1 == Check::Plain).collect();
        assert!(plain.iter().all(|check| lanes[usize::from(check.2 - 1) % 4] != Lane::XHope || check.2 == 50), "{plain:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn no_wireguard_key_does_not_stop_the_connection() {
        let good = Fake::new(Lane::H2V4, 1, (1_000, true), (1_000, true));
        let outcome = simulate(&[(0, good)], None).await;
        assert_eq!(outcome.selected, Some((1, Check::Plain)));
        assert!(outcome.took <= Duration::from_millis(1_700), "{:?}", outcome.took);
        assert_eq!(outcome.most_wireguard, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_key_that_arrives_late_still_opens_the_wireguard_check() {
        let relay = Fake::new(Lane::XHope, 1, (1_000, true), (1_000, false));
        let outcome = simulate(&[(0, relay)], Some(6_000)).await;
        assert_eq!(outcome.selected, Some((1, Check::WireGuard)));
        assert_eq!(outcome.took, Duration::from_millis(7_000));
    }

    #[tokio::test(start_paused = true)]
    async fn a_search_without_any_working_carrier_ends() {
        assert!(simulate(&[], Some(0)).await.selected.is_none());
        let dead = |lane, host| Fake::new(lane, host, (3_000, false), (2_000, false));
        let outcome = simulate(&[(0, dead(Lane::H2V4, 1)), (0, dead(Lane::XHope, 2))], Some(0)).await;
        assert!(outcome.selected.is_none());
        assert_eq!(outcome.checks.len(), 3, "{:?}", outcome.checks);
    }

    #[tokio::test(start_paused = true)]
    async fn wireguard_c6_wins_when_it_is_proven_first() {
        let slow = |lane, host| Fake::new(lane, host, (3_200, true), (3_000, true));
        let carriers = [(0, slow(Lane::H3Scout, 1)), (100, slow(Lane::H2V4, 2))];
        let outcome = simulate_beside(&carriers, Some(0), (1_900, true)).await;
        assert_eq!((outcome.selected, outcome.took), (None, Duration::from_millis(1_900)));
        assert_eq!(outcome.checks[0].2, 2);
        assert_eq!(outcome.c6_waiting, Some(vec![1]));
    }

    #[tokio::test(start_paused = true)]
    async fn wireguard_c6_that_fails_or_is_slower_changes_nothing() {
        let good = |lane, host| Fake::new(lane, host, (1_100, true), (900, true));
        let carriers = [(300, good(Lane::H3Scout, 1)), (500, good(Lane::H2V4, 2))];
        let alone = simulate(&carriers, Some(0)).await;
        for c6 in [(5, false), (1_000, false), (30_000, false), (30_000, true)] {
            let outcome = simulate_beside(&carriers, Some(0), c6).await;
            assert_eq!((outcome.selected, outcome.took, outcome.checks), (alone.selected, alone.took, alone.checks.clone()), "{c6:?}");
        }
        let plain = simulate_beside(&carriers, None, (0, false)).await;
        assert_eq!(plain.selected.unwrap().1, Check::Plain);
    }

    #[tokio::test(start_paused = true)]
    async fn wireguard_c6_may_finish_when_every_carrier_has_failed() {
        let dead = Fake::new(Lane::XHope, 1, (3_000, false), (2_000, false));
        let outcome = simulate_beside(&[(0, dead)], Some(0), (9_000, true)).await;
        assert_eq!((outcome.c6_waiting, outcome.took), (Some(Vec::new()), Duration::from_secs(9)));
        assert!(simulate_beside(&[(0, dead)], Some(0), (9_000, false)).await.c6_waiting.is_none());
    }

    #[test]
    fn a_full_lane_pauses_until_a_carrier_is_released() {
        let gate = Gate::new(HELD_PER_LANE);
        let first = gate.hold();
        assert!(gate.open());
        let _second = gate.hold();
        assert!(!gate.open());
        drop(first);
        assert!(gate.open());
    }
}
