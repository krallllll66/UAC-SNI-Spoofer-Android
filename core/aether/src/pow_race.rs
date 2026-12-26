use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures::stream::FuturesUnordered;
use futures::{stream, StreamExt};
use tokio::sync::{mpsc, oneshot};

use super::{
    c6, ranked_h2_names, report, report_h2, report_h3_ready, silence, verify_h3_peer, wait_for_switch, xhope,
    Lane, RouteSwitch, PROBE_LIMIT,
};
use crate::app::{
    assigned_masque_peer, derive_sibling_path, forget_pow_h2_route, join_outcome, lastconn_path,
    load_or_provision_masque, masque_config_path, masque_quic_config, order_pow_snis,
    pow_h2_history, read_h2_file, remember_pow_h2_route, resolve_ech, run_masque, saved_h2_config,
    spawn_http_proxy, start_scan_tunnel_within, sync_masque_addresses, unique_scan_peers,
    IpScan, MasqueTransport, PowH2Route, ScanTunnel, StartOptions, SCAN_TUNNEL_STARTUP, TUNNEL_MTU,
};
use crate::{
    account::Identity,
    error::{AetherError, Result},
    ffi, lastconn, masque_h2, netstack, prober, quic, socks, sysprofile,
    tunnelping::{self, WebPayloadScore},
};

const IDENTITY_LIMIT: Duration = Duration::from_secs(24);
const SCAN_LIMIT: Duration = Duration::from_secs(90);
const TCP_LIMIT: Duration = Duration::from_millis(1_500);
const H3_SWEEP_LIMIT: Duration = Duration::from_secs(4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Limits {
    tcp: Duration,
    probe: Duration,
    h3_sweep: Duration,
}

impl Limits {
    const FAST: Self = Self { tcp: TCP_LIMIT, probe: PROBE_LIMIT, h3_sweep: H3_SWEEP_LIMIT };
    const SLOW: Self = Self {
        tcp: Duration::from_secs(4),
        probe: Duration::from_secs(15),
        h3_sweep: Duration::from_secs(8),
    };
}
const BETTER_ROUTE_GRACE: Duration = Duration::from_millis(1_200);
const CHECK_PAUSES: [Duration; 2] = [Duration::from_millis(300), Duration::from_secs(1)];
const CHECK_SAMPLES: usize = 3;
const CHECK_SAMPLE_LIMIT: Duration = Duration::from_secs(3);
const FRESH_FOR: Duration = Duration::from_secs(3);
const FLUSH_EVERY: Duration = Duration::from_millis(250);
const SPARE_AFTER: Duration = Duration::from_secs(2);
const NEW_PASS_AFTER: Duration = Duration::from_secs(1);
const SLOW_PASS_LIMIT: Duration = Duration::from_secs(30);

fn slow_pass_end(now: tokio::time::Instant, deadline: tokio::time::Instant) -> tokio::time::Instant {
    deadline.min(now + SLOW_PASS_LIMIT)
}

#[derive(serde::Serialize)]
struct ScanResult {
    peer: String,
    result: &'static str,
    ms: u64,
}

#[derive(Default)]
struct LaneProgress {
    total: usize,
    checked: usize,
    answered: usize,
    connected: usize,
    current: String,
    results: Vec<ScanResult>,
    reasons: BTreeMap<&'static str, usize>,
    dirty: bool,
}

#[derive(Default)]
pub(super) struct Progress {
    lanes: [Mutex<LaneProgress>; Lane::COUNT],
    carrying: Mutex<Option<Lane>>,
    wary: AtomicBool,
    checking: AtomicUsize,
    check_done: tokio::sync::Notify,
    serving: AtomicBool,
}

pub(super) struct Checking<'a>(&'a Progress);

impl Drop for Checking<'_> {
    fn drop(&mut self) {
        self.0.checking.fetch_sub(1, Ordering::Relaxed);
        self.0.check_done.notify_one();
    }
}

impl Progress {
    pub(super) fn check(&self) -> Checking<'_> {
        self.checking.fetch_add(1, Ordering::Relaxed);
        Checking(self)
    }

    async fn no_check(&self) {
        while self.checking.load(Ordering::Relaxed) != 0 {
            self.check_done.notified().await;
        }
    }

    fn update(&self, lane: Lane, change: impl FnOnce(&mut LaneProgress)) {
        let mut progress = self.lanes[lane as usize].lock().unwrap();
        change(&mut progress);
        progress.dirty = true;
    }

    pub(super) fn plan(&self, lane: Lane, total: usize) {
        self.update(lane, |progress| {
            progress.total = total;
            progress.checked = 0;
            progress.connected = 0;
            progress.reasons.clear();
        });
    }

    fn connected(&self, lane: Lane) {
        self.lanes[lane as usize].lock().unwrap().connected += 1;
    }

    fn slower_pass(&self, lane: Lane) -> Option<Limits> {
        let progress = self.lanes[lane as usize].lock().unwrap();
        let only_timeouts = !progress.reasons.is_empty()
            && progress.reasons.keys().all(|reason| *reason == "timeout");
        (!matches!(lane, Lane::XHope | Lane::WireGuardC6) && progress.connected == 0 && only_timeouts).then_some(Limits::SLOW)
    }

    pub(super) fn current(&self, lane: Lane, peer: SocketAddr) {
        self.update(lane, |progress| progress.current = peer.to_string());
    }

    pub(super) fn checked(&self, lane: Lane) {
        self.update(lane, |progress| progress.checked = (progress.checked + 1).min(progress.total));
    }

    pub(super) fn result(&self, lane: Lane, peer: SocketAddr, result: &'static str, took: Duration) {
        self.update(lane, |progress| {
            progress.answered += usize::from(result == "ok");
            *progress.reasons.entry(result).or_default() += 1;
            progress.results.push(ScanResult {
                peer: peer.to_string(),
                result,
                ms: took.as_millis() as u64,
            });
        });
    }

    fn carry(&self, lane: Option<Lane>) {
        *self.carrying.lock().unwrap() = lane;
    }

    fn speaks(&self, lane: Lane) -> bool {
        *self.carrying.lock().unwrap() != Some(lane)
    }

    fn report(&self, lane: Lane, state: &str, peer: Option<SocketAddr>, sni: Option<&str>) {
        if self.speaks(lane) && !self.serving.load(Ordering::Relaxed) {
            report(lane, state, peer, sni);
        }
    }

    fn flush(&self) {
        for event in self.scan_events() {
            ffi::emit_status("pow_scan", Some(event));
        }
    }

    fn scan_events(&self) -> Vec<String> {
        let mut events = Vec::new();
        for lane in Lane::ALL {
            let event = {
                let mut progress = self.lanes[lane as usize].lock().unwrap();
                if !std::mem::take(&mut progress.dirty) {
                    continue;
                }
                if self.serving.load(Ordering::Relaxed) {
                    progress.results.clear();
                    continue;
                }
                serde_json::json!({
                    "lane": lane.key(),
                    "checked": progress.checked,
                    "total": progress.total,
                    "ok": progress.answered,
                    "current": progress.current,
                    "results": std::mem::take(&mut progress.results),
                })
            };
            events.push(event.to_string());
        }
        events
    }

    fn summary(&self, lane: Lane) {
        let progress = self.lanes[lane as usize].lock().unwrap();
        if progress.total == 0 {
            return;
        }
        let reasons: Vec<_> = progress.reasons.iter().map(|(reason, count)| format!("{reason}={count}")).collect();
        ffi::record_log(format!(
            "Automatic {} summary: checked {}/{} [{}]",
            lane.key(), progress.checked, progress.total, reasons.join(" "),
        ));
    }

    pub(super) async fn publish<T>(&self, scan: impl std::future::Future<Output = T>) -> T {
        let ticker = async {
            loop {
                tokio::time::sleep(FLUSH_EVERY).await;
                self.flush();
            }
        };
        let output = tokio::select! {
            output = scan => output,
            () = ticker => unreachable!(),
        };
        self.flush();
        output
    }
}

pub(super) fn reason(error: &AetherError) -> &'static str {
    error.short_reason()
}

#[derive(Default)]
pub(super) struct Hints {
    proven: Mutex<VecDeque<xhope::Carrier>>,
    dead: Mutex<HashSet<xhope::Carrier>>,
    taken: Mutex<HashSet<xhope::Carrier>>,
}

impl Hints {
    fn push(&self, carrier: xhope::Carrier) {
        self.proven.lock().unwrap().push_back(carrier);
    }

    pub(super) fn pop(&self) -> Option<xhope::Carrier> {
        self.proven.lock().unwrap().pop_front()
    }

    fn take(&self, carrier: xhope::Carrier) {
        self.taken.lock().unwrap().insert(carrier);
    }

    fn is_spent(&self, carrier: &xhope::Carrier) -> bool {
        self.is_dead(carrier) || self.taken.lock().unwrap().contains(carrier)
    }

    pub(super) fn spent_wireguard(&self) -> HashSet<SocketAddr> {
        let (dead, taken) = (self.dead.lock().unwrap(), self.taken.lock().unwrap());
        dead.iter().chain(taken.iter()).filter_map(xhope::Carrier::wireguard_peer).collect()
    }

    fn forgive(&self) {
        self.dead.lock().unwrap().clear();
        self.taken.lock().unwrap().clear();
    }

    fn bury(&self, carrier: xhope::Carrier) {
        self.dead.lock().unwrap().insert(carrier);
    }

    fn is_dead(&self, carrier: &xhope::Carrier) -> bool {
        self.dead.lock().unwrap().contains(carrier)
    }
}

#[derive(Default)]
struct Rounds([(usize, bool); Lane::COUNT]);

impl Rounds {
    const LIMIT: usize = 24;

    fn start(&mut self, lane: Lane) -> bool {
        let (count, running) = &mut self.0[lane as usize];
        if *running || *count == Self::LIMIT {
            return false;
        }
        *count += 1;
        *running = true;
        true
    }

    fn finish(&mut self, lane: Lane) {
        self.0[lane as usize].1 = false;
    }

    fn idle(&mut self) {
        for (_, running) in &mut self.0 {
            *running = false;
        }
    }
}

struct Context {
    identity: Identity,
    ech: Option<Vec<u8>>,
    cache: String,
    names: Vec<String>,
    saved: Option<PowH2Route>,
    lanes: Vec<Lane>,
}

#[derive(Clone)]
pub(super) struct Route {
    pub(super) lane: Lane,
    pub(super) peer: SocketAddr,
    pub(super) sni: Option<String>,
}

impl Route {
    fn carrier(&self) -> xhope::Carrier {
        match &self.sni {
            _ if self.lane == Lane::WireGuardC6 => xhope::Carrier::wireguard(self.peer),
            Some(sni) => xhope::Carrier::h2(self.peer, sni.clone()),
            None => xhope::Carrier::h3_scout(self.peer),
        }
    }

    fn memory(&self) -> Option<Memory> {
        if self.lane == Lane::WireGuardC6 {
            return Some(Memory::WireGuard(self.peer));
        }
        Some(Memory::H2(PowH2Route { peer: self.peer, sni: self.sni.clone()? }))
    }
}

struct Masque {
    route: Route,
    tunnel: ScanTunnel<netstack::StackHandle>,
    verified: Instant,
}

enum Live {
    Masque(Masque),
    XHope(xhope::Candidate),
}

pub(super) struct Verified {
    live: Live,
    score: WebPayloadScore,
}

enum Memory {
    H2(PowH2Route),
    XHope(SocketAddr),
    WireGuard(SocketAddr),
}

impl Memory {
    fn remember(self, options: &StartOptions, context: &Context) {
        if let Self::H2(route) = self {
            lastconn::save(&context.cache, &route.peer.to_string(), options.masque_profile());
            remember_pow_h2_route(options, route);
        }
    }

    fn forget(self, options: &StartOptions) {
        match self {
            Self::H2(route) => forget_pow_h2_route(options, &route),
            Self::XHope(peer) => xhope::forget_route(options, peer),
            Self::WireGuard(peer) => c6::forget_route(options, peer),
        }
    }
}
impl Verified {
    fn lane(&self) -> Lane {
        match &self.live {
            Live::Masque(live) => live.route.lane,
            Live::XHope(_) => Lane::XHope,
        }
    }

    fn peer(&self) -> SocketAddr {
        match &self.live {
            Live::Masque(live) => live.route.peer,
            Live::XHope(live) => live.peer(),
        }
    }

    fn alive(&self) -> bool {
        match &self.live {
            Live::Masque(live) => !live.tunnel.task.is_finished(),
            Live::XHope(live) => live.alive(),
        }
    }

    fn stack(&self) -> &netstack::StackHandle {
        match &self.live {
            Live::Masque(live) => &live.tunnel.stack,
            Live::XHope(live) => live.stack(),
        }
    }

    fn carrier(&self) -> xhope::Carrier {
        match &self.live {
            Live::Masque(live) => live.route.carrier(),
            Live::XHope(live) => live.carrier().clone(),
        }
    }

    fn memory(&self) -> Option<Memory> {
        match &self.live {
            Live::Masque(live) => live.route.memory(),
            Live::XHope(live) => Some(Memory::XHope(live.peer())),
        }
    }

    fn rank(&self) -> (WebPayloadScore, Reverse<Lane>) {
        (self.score, Reverse(self.lane()))
    }
}

async fn open_route(
    context: &Context,
    options: &StartOptions,
    route: &Route,
    limits: Limits,
) -> Result<ScanTunnel<netstack::StackHandle>> {
    let identity = &context.identity;
    let (channels, internals) = quic::channels();
    let stack = netstack::spawn(
        &identity.ipv4, &identity.ipv6, TUNNEL_MTU, channels.inbound_rx, channels.outbound_tx,
    )?;
    let (addr_tx, addr_rx) = mpsc::channel(8);
    let (ready_tx, ready_rx) = oneshot::channel();
    let addresses = sync_masque_addresses(identity, stack.clone(), addr_rx);
    let mut selected = options.clone();
    selected.masque_transport = MasqueTransport::H3Stun;
    let mut h3 = masque_quic_config(identity, route.peer, context.ech.clone(), &selected);
    h3.quiet = true;
    let h2 = route.sni.as_ref().map(|sni| {
        let mut cfg = saved_h2_config(identity, route.peer);
        cfg.sni.clone_from(sni);
        cfg
    });
    let tunnel = async move {
        if let Some(cfg) = h2 {
            masque_h2::run_with_readiness(cfg, internals, Some(addr_tx), Some(ready_tx), false, None).await
        } else {
            quic::run(h3, internals, Some(addr_tx), Some(ready_tx)).await
        }
    };
    let startup = limits.probe.max(SCAN_TUNNEL_STARTUP);
    start_scan_tunnel_within(stack, channels.ctrl_tx, ready_rx, startup, async move {
        tokio::select! {
            biased;
            result = tunnel => result,
            result = addresses => result,
        }
    }).await
}

async fn web_check<F>(
    pauses: [Duration; CHECK_SAMPLES - 1],
    probe: impl Fn() -> F,
    report: impl Fn(String),
) -> Result<WebPayloadScore>
where
    F: std::future::Future<Output = Result<()>>,
{
    let started = tokio::time::Instant::now();
    let mut rtts = Vec::with_capacity(CHECK_SAMPLES);
    for sample in 1..=CHECK_SAMPLES {
        if sample > 1 {
            tokio::time::sleep(pauses[sample - 2]).await;
        }
        let start = tokio::time::Instant::now();
        let outcome = match tokio::time::timeout(CHECK_SAMPLE_LIMIT, probe()).await {
            Ok(Ok(())) => {
                let rtt = start.elapsed();
                rtts.push(rtt);
                format!("HTTP 204 RTT={}ms", rtt.as_millis())
            }
            Ok(Err(error)) => error.to_string(),
            Err(_) => "DNS/TCP/HTTP exchange timed out".into(),
        };
        report(format!("sample {sample}/{CHECK_SAMPLES}: {outcome}"));
    }
    let received = rtts.len();
    report(format!("{received}/{CHECK_SAMPLES} round trips in {}ms", started.elapsed().as_millis()));
    if received < 2 {
        return Err(AetherError::Masque("C IP payload: fewer than two HTTP round trips".into()));
    }
    rtts.sort_unstable();
    Ok(WebPayloadScore { replies: received, median_rtt: Reverse(rtts[received / 2]) })
}

async fn better_route_wait(progress: &Progress, lanes_done: impl std::future::Future<Output = ()>) {
    let _ = tokio::time::timeout(BETTER_ROUTE_GRACE, async {
        tokio::select! {
            () = progress.no_check() => {}
            () = lanes_done => {}
        }
    }).await;
}

fn saved_first(
    saved: Option<&PowH2Route>,
    want_v4: bool,
    hints: &Hints,
) -> VecDeque<(SocketAddr, String, bool)> {
    saved.into_iter()
        .filter(|saved| saved.peer.is_ipv4() == want_v4)
        .filter(|saved| !hints.is_spent(&xhope::Carrier::h2(saved.peer, saved.sni.clone())))
        .map(|saved| (saved.peer, saved.sni.clone(), false))
        .collect()
}

fn moves_on(old_answered: bool, spare_alive: bool) -> bool {
    spare_alive && !old_answered
}

fn old_answered(request_ok: bool, arrived_when_suspected: u64, arrived_now: u64) -> bool {
    request_ok || arrived_now != arrived_when_suspected
}

fn lane_time(serving: bool) -> Duration {
    if serving { silence::SpareSearches::LIMIT } else { SCAN_LIMIT }
}

fn switch_line(text: std::fmt::Arguments<'_>) -> String {
    format!("PoW route switch: {text}")
}

fn change_line(text: std::fmt::Arguments<'_>) -> String {
    format!("PoW route change: {text}")
}

const LEAVE_LIMIT: Duration = Duration::from_secs(90);

async fn other_route<R, S, E>(
    lanes: &[Lane],
    search: impl Fn(Lane) -> S,
    endure: impl Fn(R) -> E,
) -> Option<R>
where
    S: std::future::Future<Output = Option<R>>,
    E: std::future::Future<Output = Option<R>>,
{
    let look = async {
        let mut lanes: VecDeque<Lane> = lanes.iter().copied().collect();
        while let Some(lane) = lanes.pop_front() {
            let Some(route) = search(lane).await else { continue };
            let proven = endure(route).await;
            if proven.is_some() {
                return proven;
            }
            lanes.push_back(lane);
        }
        None
    };
    tokio::time::timeout(LEAVE_LIMIT, look).await.ok().flatten()
}

async fn endure(mut live: Masque, hints: &Hints) -> Option<Masque> {
    let lasted = tokio::select! {
        lasted = silence::lasts(&live.tunnel.stack) => lasted,
        _ = &mut live.tunnel.task => false,
    };
    ffi::record_log(format!(
        "Automatic {} {} {} beside the route in use",
        live.route.lane.key(), live.route.peer, if lasted { "lasted" } else { "did not last" },
    ));
    if !lasted {
        hints.bury(live.route.carrier());
    }
    lasted.then_some(live)
}

async fn prove(
    context: &Context,
    options: &StartOptions,
    progress: &Progress,
    route: Route,
    limits: Limits,
) -> Option<Verified> {
    let started = Instant::now();
    let opened = tokio::time::timeout(limits.probe, open_route(context, options, &route, limits)).await
        .unwrap_or_else(|_| Err(AetherError::Masque("candidate startup timed out".into())));
    prove_tunnel(progress, route, opened, started).await
}

pub(super) async fn prove_tunnel(
    progress: &Progress,
    route: Route,
    opened: Result<ScanTunnel<netstack::StackHandle>>,
    started: Instant,
) -> Option<Verified> {
    let outcome = async {
        let mut tunnel = opened?;
        progress.report(route.lane, "validating", Some(route.peer), route.sni.as_deref());
        let _checking = progress.check();
        let score = tokio::select! {
            result = web_check(CHECK_PAUSES, || tunnelping::http_probe(&tunnel.stack), |sample| {
                ffi::record_log(format!(
                    "Automatic {} {} {}: {sample}", route.lane.tunnel(), route.lane.key(), route.peer,
                ));
            }) => result?,
            _ = &mut tunnel.task => return Err(AetherError::Masque("candidate ended during web validation".into())),
        };
        if progress.wary.load(Ordering::Relaxed) {
            tokio::select! {
                result = silence::endures(&tunnel.stack) => result?,
                _ = &mut tunnel.task => return Err(AetherError::Masque("candidate ended under load".into())),
            }
        }
        Ok((tunnel, score))
    }.await;
    match outcome {
        Ok((tunnel, score)) => {
            progress.result(route.lane, route.peer, "ok", score.median_rtt.0);
            let live = Live::Masque(Masque { route, tunnel, verified: Instant::now() });
            Some(Verified { live, score })
        }
        Err(error) => {
            log::debug!("[pow] {} rejected {}: {error}", route.lane.key(), route.peer);
            progress.result(route.lane, route.peer, reason(&error), started.elapsed());
            None
        }
    }
}

fn sweep_width() -> usize {
    match sysprofile::cap_concurrency(64) {
        0..=4 => 16,
        5..=10 => 28,
        _ => 40,
    }
}

async fn scan_h2(
    context: &Context,
    options: &StartOptions,
    progress: &Progress,
    hints: &Hints,
    lane: Lane,
    limits: Limits,
) -> Option<Verified> {
    let family = lane.family();
    let names = &context.names;
    let assigned = assigned_masque_peer(&context.identity).map(masque_h2::h2_peer);
    let peers = unique_scan_peers(
        assigned.into_iter().chain(prober::xhope_gateway_peers(
            options.scan_mode, family, false, prober::zero_trust_mode(),
        )),
        family,
    );
    progress.plan(lane, peers.len());
    let sweep = stream::iter(peers.into_iter().enumerate()).map(|(index, peer)| async move {
        progress.current(lane, peer);
        let started = Instant::now();
        let failed = match tokio::time::timeout(limits.tcp, masque_h2::connect_tcp(peer)).await {
            Ok(Ok(_)) => {
                progress.connected(lane);
                return Some((index, peer));
            }
            Ok(Err(error)) => reason(&error),
            Err(_) => "timeout",
        };
        progress.checked(lane);
        progress.result(lane, peer, failed, started.elapsed());
        None
    }).buffer_unordered(sweep_width());
    tokio::pin!(sweep);

    let attempt = |peer: SocketAddr, sni: String, first: bool| async move {
        progress.current(lane, peer);
        let found = prove(context, options, progress, Route { lane, peer, sni: Some(sni.clone()) }, limits).await;
        if first {
            progress.checked(lane);
        }
        if found.is_some() {
            hints.push(xhope::Carrier::h2(peer, sni));
        }
        found
    };
    let is_spent = |peer: SocketAddr, sni: &str| hints.is_spent(&xhope::Carrier::h2(peer, sni.to_owned()));
    let mut ready = saved_first(context.saved.as_ref(), family.want_v4(), hints);
    let mut other_names = VecDeque::new();
    let mut probes = FuturesUnordered::new();
    let width = sysprofile::cap_concurrency(8);
    let mut sweeping = true;
    loop {
        while probes.len() < width {
            let next = ready.pop_front()
                .or_else(|| if sweeping { None } else { other_names.pop_front() });
            let Some((peer, sni, first)) = next else { break };
            probes.push(attempt(peer, sni, first));
        }
        if probes.is_empty() && !sweeping {
            return None;
        }
        tokio::select! {
            answer = sweep.next(), if sweeping => match answer {
                Some(Some((index, peer))) => {
                    for offset in 0..names.len().min(3) {
                        let sni = names[(index + offset) % names.len()].clone();
                        let first = offset == 0;
                        if first && !is_spent(peer, &sni) {
                            ready.push_back((peer, sni, true));
                        } else {
                            other_names.push_back((peer, sni, first));
                        }
                    }
                }
                Some(None) => {}
                None => sweeping = false,
            },
            Some(found) = probes.next(), if !probes.is_empty() => if found.is_some() {
                return found;
            },
        }
    }
}

fn h3_peers(identity: &Identity, options: &StartOptions, family: IpScan) -> Vec<SocketAddr> {
    let team = prober::zero_trust_mode();
    let rest = prober::consumer_h2_candidates(IpScan::V4, 1, None).into_iter()
        .filter(|_| !team && family.want_v4())
        .map(|(ip, port)| SocketAddr::new(ip, port));
    unique_scan_peers(
        assigned_masque_peer(identity).into_iter()
            .chain(prober::xhope_gateway_peers(options.scan_mode, family, true, team))
            .chain(rest),
        family,
    )
}

async fn scan_h3(
    context: &Context,
    options: &StartOptions,
    progress: &Progress,
    hints: &Hints,
    family: IpScan,
    limits: Limits,
) -> Option<Verified> {
    let lane = Lane::H3V4Stun;
    let (spent, mut peers): (Vec<_>, Vec<_>) = h3_peers(&context.identity, options, family).into_iter()
        .partition(|&peer| hints.is_spent(&xhope::Carrier::h3_scout(peer)));
    peers.extend(spent);
    progress.plan(lane, peers.len());
    let probes = stream::iter(peers).map(|peer| async move {
        progress.current(lane, peer);
        let started = Instant::now();
        let verdict = verify_h3_peer(
            &context.identity, options, context.ech.as_deref(), peer, limits.h3_sweep,
        ).await;
        progress.checked(lane);
        if let Err(error) = verdict {
            progress.result(lane, peer, reason(&error), started.elapsed());
            return None;
        }
        hints.push(xhope::Carrier::h3_scout(peer));
        prove(context, options, progress, Route { lane, peer, sni: None }, limits).await
    }).buffer_unordered(sysprofile::cap_concurrency(16).max(6));
    tokio::pin!(probes);
    while let Some(found) = probes.next().await {
        if found.is_some() {
            return found;
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
async fn run_lane(
    context: &Context,
    options: &StartOptions,
    progress: &Progress,
    hints: &Hints,
    lane: Lane,
    has_v6: bool,
    found: &mpsc::UnboundedSender<Verified>,
    serving: bool,
) {
    let want_v4 = options.ip_scan.want_v4();
    let want_v6 = options.ip_scan.want_v6() && has_v6;
    let enabled = match lane {
        Lane::H2V4 => want_v4,
        Lane::H2V6 => want_v6,
        Lane::H3V4Stun | Lane::XHope => want_v4 || want_v6,
        Lane::WireGuardC6 => c6::enabled(options) && (want_v4 || want_v6),
    };
    if !enabled {
        progress.report(lane, "skipped", None, None);
        return;
    }
    progress.report(lane, "testing", None, None);
    let deadline = tokio::time::Instant::now() + lane_time(serving);
    let pass = move |limits: Limits, deadline: tokio::time::Instant| async move {
        match lane {
            Lane::XHope => xhope::rank(
                &context.identity, options, context.ech.as_deref(), &context.names, deadline, progress, hints,
            ).await.map(|(candidate, score)| Verified { live: Live::XHope(candidate), score }),
            Lane::WireGuardC6 => {
                let family = if !want_v6 { IpScan::V4 } else if want_v4 { IpScan::Both } else { IpScan::V6 };
                tokio::time::timeout_at(deadline, c6::scan(options, progress, hints, family)).await.ok().flatten()
            }
            Lane::H2V4 | Lane::H2V6 => tokio::time::timeout_at(
                deadline, scan_h2(context, options, progress, hints, lane, limits),
            ).await.ok().flatten(),
            Lane::H3V4Stun => {
                let family = match (want_v4, want_v6) {
                    (true, true) => IpScan::Both,
                    (false, true) => IpScan::V6,
                    _ => IpScan::V4,
                };
                tokio::time::timeout_at(
                    deadline, scan_h3(context, options, progress, hints, family, limits),
                ).await.ok().flatten()
            }
        }
    };
    let mut result = pass(Limits::FAST, deadline).await;
    if result.is_none() && !serving && tokio::time::Instant::now() < deadline {
        if let Some(limits) = progress.slower_pass(lane) {
            progress.summary(lane);
            ffi::record_log(format!(
                "Automatic {}: nothing answered in time; one more pass with longer limits", lane.key(),
            ));
            result = pass(limits, slow_pass_end(tokio::time::Instant::now(), deadline)).await;
        }
    }
    progress.summary(lane);
    match result {
        Some(route) => {
            let sni = match &route.live {
                Live::Masque(live) => live.route.sni.clone(),
                Live::XHope(_) => None,
            };
            progress.report(lane, "available", Some(route.peer()), sni.as_deref());
            if lane != Lane::XHope {
                hints.take(route.carrier());
            }
            let _ = found.send(route);
        }
        None => progress.report(lane, "failed", None, None),
    }
}

struct HttpProxy<T>(Option<tokio::task::JoinHandle<T>>);

impl<T> HttpProxy<T> {
    async fn stop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
            let _ = task.await;
        }
    }
}

impl<T> Drop for HttpProxy<T> {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

fn announce(options: &StartOptions, context: &Context, route: &Route) {
    let peer = route.peer;
    if route.lane == Lane::WireGuardC6 {
        c6::remember_route(options, peer);
        ffi::record_log(format!("{} ready: {peer} after web validation", c6::LABEL));
        report(route.lane, "selected", Some(peer), None);
    } else if let Some(sni) = route.sni.clone() {
        let route = PowH2Route { peer, sni };
        lastconn::save(&context.cache, &peer.to_string(), options.masque_profile());
        report_h2(&route, "selected");
        ffi::record_log(format!("MASQUE H2 ready: {peer} with SNI {}", route.sni));
        remember_pow_h2_route(options, route);
        ffi::record_log(format!("Saved clean HTTP/2 address {peer}"));
    } else {
        lastconn::save(&derive_sibling_path(&context.cache, "h3-stun"), &peer.to_string(), options.masque_profile());
        report_h3_ready(peer);
    }
}

enum Move {
    Now(Masque),
    Beside(Masque),
    Back,
}

struct Serving {
    now: Mutex<Current>,
    changed: tokio::sync::Notify,
}

#[derive(Clone)]
struct Current {
    route: Route,
    carriers: socks::Carriers,
    old: Option<netstack::StackHandle>,
}

impl Serving {
    fn new(route: Route, carriers: socks::Carriers) -> Self {
        Self { now: Mutex::new(Current { route, carriers, old: None }), changed: tokio::sync::Notify::new() }
    }

    fn now(&self) -> Current {
        self.now.lock().unwrap().clone()
    }

    fn set(&self, route: &Route, carriers: &socks::Carriers, old: Option<&Left>) {
        *self.now.lock().unwrap() = Current {
            route: route.clone(),
            carriers: carriers.clone(),
            old: old.map(|old| old.live.tunnel.stack.clone()),
        };
        self.changed.notify_one();
    }
}

struct Left {
    live: Masque,
    carriers: socks::Carriers,
}

async fn left_ends(old: &mut Option<Left>) {
    match old {
        Some(left) => _ = (&mut left.live.tunnel.task).await,
        None => std::future::pending().await,
    }
}

async fn serve_masque(
    options: &StartOptions,
    context: &Context,
    live: Masque,
    switch: oneshot::Receiver<()>,
    serving: &Serving,
    moves: mpsc::Receiver<Move>,
) -> Result<()> {
    if live.verified.elapsed() > FRESH_FOR {
        silence::still_answers(&live.tunnel.stack).await?;
    }
    let listener = tokio::net::TcpListener::bind(options.listen).await?;
    announce(options, context, &live.route);
    let http = HttpProxy(spawn_http_proxy(&live.tunnel.stack, options));
    ffi::mark_ready();
    serve_moving(options, live, listener, http, switch, serving, moves).await
}

async fn serve_moving(
    options: &StartOptions,
    mut live: Masque,
    listener: tokio::net::TcpListener,
    mut http: HttpProxy<Result<()>>,
    switch: oneshot::Receiver<()>,
    serving: &Serving,
    mut moves: mpsc::Receiver<Move>,
) -> Result<()> {
    let door = socket2::SockRef::from(&listener).try_clone().map(std::net::TcpListener::from);
    let mut carriers = serving.now().carriers;
    let mut old: Option<Left> = None;
    let clients = socks::serve_listener_moving(listener, carriers.clone(), false);
    let switched = wait_for_switch(Some(switch));
    tokio::pin!(clients, switched);
    loop {
        let next = tokio::select! {
            result = &mut clients => return result,
            result = &mut live.tunnel.task => {
                if old.as_ref().is_none_or(|left| left.live.tunnel.task.is_finished()) {
                    return join_outcome(live.route.lane.tunnel(), result);
                }
                Move::Back
            }
            () = &mut switched => return Err(AetherError::NextMasqueRoute),
            Some(next) = moves.recv() => next,
            () = left_ends(&mut old) => {
                if let Some(left) = old.take() {
                    left.carriers.move_to(carriers.current());
                    ffi::record_log(switch_line(format_args!("{} is closed", left.live.route.peer)));
                }
                serving.set(&live.route, &carriers, None);
                continue;
            }
        };
        match next {
            Move::Now(next) => {
                carriers.move_to(next.tunnel.stack.clone());
                live = next;
            }
            Move::Beside(next) => {
                let door = door.as_ref().ok()
                    .and_then(|door| door.try_clone().ok())
                    .and_then(|door| tokio::net::TcpListener::from_std(door).ok());
                let Some(door) = door else {
                    ffi::record_log(change_line(format_args!(
                        "new connections cannot be moved; {} {} keeps serving", live.route.lane.title(), live.route.peer,
                    )));
                    serving.set(&live.route, &carriers, old.as_ref());
                    continue;
                };
                ffi::record_log(change_line(format_args!(
                    "{} {} keeps failing; new connections go over {} {}, which answered for 20 s beside it",
                    live.route.lane.title(), live.route.peer, next.route.lane.title(), next.route.peer,
                )));
                let new = socks::Carriers::new(next.tunnel.stack.clone());
                clients.set(socks::serve_listener_moving(door, new.clone(), false));
                old = Some(Left {
                    live: std::mem::replace(&mut live, next),
                    carriers: std::mem::replace(&mut carriers, new),
                });
            }
            Move::Back => {
                let Some(left) = old.take() else { continue };
                ffi::record_log(change_line(format_args!(
                    "{} {} does not answer any more; back on {} {}",
                    live.route.lane.title(), live.route.peer, left.live.route.lane.title(), left.live.route.peer,
                )));
                carriers.move_to(left.live.tunnel.stack.clone());
                live = left.live;
            }
        }
        serving.set(&live.route, &carriers, old.as_ref());
        report(live.route.lane, "selected", Some(live.route.peer), live.route.sni.as_deref());
        ffi::record_log(switch_line(format_args!("now serving on {}", live.route.peer)));
        http.stop().await;
        http = HttpProxy(spawn_http_proxy(&live.tunnel.stack, options));
    }
}

async fn next_finished<F>(scans: &mut FuturesUnordered<F>, progress: &Progress) -> Lane
where
    F: std::future::Future<Output = Lane>,
{
    if scans.is_empty() {
        return std::future::pending().await;
    }
    progress.publish(scans.select_next_some()).await
}

async fn race(options: &StartOptions, context: &Context) -> Option<Result<()>> {
    let progress = Progress::default();
    let hints = Hints::default();
    let (found, mut arrivals) = mpsc::unbounded_channel();
    let has_v6 = options.ip_scan.want_v6() && prober::host_has_ipv6().await;
    let search_as = |lane, serving| {
        let (progress, hints, found) = (&progress, &hints, &found);
        async move {
            run_lane(context, options, progress, hints, lane, has_v6, found, serving).await;
            lane
        }
    };
    let search = |lane| search_as(lane, false);
    let mut rounds = Rounds::default();
    let mut scans = FuturesUnordered::new();
    for &lane in &context.lanes {
        rounds.start(lane);
        scans.push(search(lane));
    }
    let mut pool: Vec<Verified> = Vec::new();
    let mut looked_for_better = false;
    let (mut proven, mut spare_after) = (false, SPARE_AFTER);
    loop {
        while let Ok(route) = arrivals.try_recv() {
            pool.push(route);
        }
        pool.retain(|route| {
            let alive = route.alive();
            if !alive {
                let lane = route.lane();
                report(lane, "failed", Some(route.peer()), None);
                hints.bury(route.carrier());
                if rounds.start(lane) {
                    scans.push(search(lane));
                }
            }
            alive
        });
        if pool.is_empty() {
            if scans.is_empty() {
                if proven {
                    progress.wary.store(false, Ordering::Relaxed);
                    tokio::time::sleep(NEW_PASS_AFTER).await;
                    hints.forgive();
                    for lane in context.lanes.iter().copied().filter(|&lane| rounds.start(lane)) {
                        scans.push(search(lane));
                    }
                }
                if scans.is_empty() {
                    return None;
                }
            }
            tokio::select! {
                biased;
                Some(route) = arrivals.recv() => pool.push(route),
                lane = next_finished(&mut scans, &progress) => rounds.finish(lane),
            }
            continue;
        }
        if !looked_for_better {
            looked_for_better = true;
            better_route_wait(&progress, async {
                while !scans.is_empty() {
                    let lane = next_finished(&mut scans, &progress).await;
                    rounds.finish(lane);
                }
            }).await;
            continue;
        }
        pool.sort_by_key(Verified::rank);
        let Some(route) = pool.pop() else { continue };
        let (lane, peer, score) = (route.lane(), route.peer(), route.score);
        let (carrier, stack) = (route.carrier(), route.stack().clone());
        let memory = route.memory();
        let (switch, receiver) = RouteSwitch::offer(true);
        ffi::record_log(format!(
            "Automatic trying {} {peer}: {}/3 replies, median {}ms",
            lane.key(), score.replies, score.median_rtt.0.as_millis(),
        ));
        ffi::emit_status("masque_peer_selected", None);
        proven = true;
        progress.carry(Some(lane));
        let backup = AtomicBool::new(!pool.is_empty());
        let mut released = false;
        let first = match &route.live {
            Live::Masque(live) => live.route.clone(),
            Live::XHope(_) => Route { lane, peer, sni: None },
        };
        let serving = Serving::new(first, socks::Carriers::new(stack.clone()));
        let (mover, moves) = mpsc::channel(1);
        let mut seeking = None;
        let mut searches = silence::SpareSearches::new();
        let judge = |spare: Verified, old: netstack::StackHandle, suspected: u64| async move {
            let request_ok = silence::still_answers(&old).await.is_ok();
            (old_answered(request_ok, suspected, old.arrived()), spare)
        };
        let mut judging = FuturesUnordered::new();
        let settle = |new: netstack::StackHandle, left: Route, kept: Route, beside: bool| {
            let serving = &serving;
            async move {
                let carried = if beside {
                    silence::carried_beside(|| new.arrived(), || serving.now().carriers.sent()).await
                } else {
                    silence::carried(|| new.arrived()).await
                };
                (carried, left, kept, beside)
            }
        };
        let mut settling = FuturesUnordered::new();
        let others: Vec<Lane> = context.lanes.iter().copied().filter(|lane| lane.keeps_spare()).collect();
        let find_other = || {
            let (progress, hints, others) = (&progress, &hints, &others);
            other_route(
                others,
                move |lane| async move {
                    let (found, mut arrived) = mpsc::unbounded_channel();
                    run_lane(context, options, progress, hints, lane, has_v6, &found, true).await;
                    match arrived.try_recv().ok()?.live {
                        Live::Masque(live) => Some(live),
                        Live::XHope(_) => None,
                    }
                },
                move |live| endure(live, hints),
            )
        };
        let mut leaving = FuturesUnordered::new();
        let look_back = |old: netstack::StackHandle, suspected: u64| async move {
            (silence::still_answers(&old).await.is_ok(), suspected)
        };
        let mut looking_back = FuturesUnordered::new();
        let result = {
            let serve = async {
                match route.live {
                    Live::Masque(live) => serve_masque(options, context, live, receiver, &serving, moves).await,
                    Live::XHope(live) => xhope::activate(options, live, receiver).await,
                }
            };
            let silent = silence::went_silent(
                || stack.arrived(), || backup.load(Ordering::Relaxed), || silence::ask(&stack),
            );
            let mut wants_spare = lane.keeps_spare() && !pool.iter().any(|spare| spare.lane() == lane);
            let spare_time = tokio::time::sleep(spare_after);
            let watch = || {
                let carriers = serving.now().carriers;
                async move {
                    silence::went_silent_serving(
                        || carriers.arrived(), || carriers.sent(), || carriers.uploaded(),
                        || async { silence::ask(&carriers.current()).await },
                    ).await
                }
            };
            let can_leave = || {
                let now = serving.now();
                now.route.lane == Lane::WireGuardC6 && now.old.is_none() && !others.is_empty()
            };
            let later = watch();
            let key = c6::register_through(options, stack.clone());
            let mut key_done = false;
            tokio::pin!(serve, silent, spare_time, later, key);
            loop {
                tokio::select! {
                    biased;
                    result = &mut serve => break result,
                    () = switch.wait_confirmed(), if !released => {
                        released = true;
                        scans.clear();
                        pool.clear();
                        rounds.idle();
                        progress.serving.store(true, Ordering::Relaxed);
                        if can_leave() {
                            switch.may_leave();
                        }
                    }
                    () = serving.changed.notified() => {
                        let now = serving.now();
                        progress.carry(Some(now.route.lane));
                        later.set(watch());
                        if released && leaving.is_empty() && can_leave() {
                            switch.may_leave();
                        }
                    }
                    () = switch.asked_to_leave(), if released && leaving.is_empty() => {
                        let route = serving.now().route;
                        ffi::record_log(format!(
                            "Automatic {} {} keeps failing; looking for another route beside it",
                            route.lane.key(), route.peer,
                        ));
                        leaving.push(find_other());
                    }
                    Some(found) = leaving.next(), if !leaving.is_empty() => {
                        let left = serving.now().route;
                        let moves = found.filter(|live: &Masque| !live.tunnel.task.is_finished()).is_some_and(|live| {
                            let (stack, kept) = (live.tunnel.stack.clone(), live.route.clone());
                            let sent = mover.try_send(Move::Beside(live)).is_ok();
                            if sent {
                                settling.push(settle(stack, left.clone(), kept, true));
                            }
                            sent
                        });
                        if !moves {
                            ffi::record_log(change_line(format_args!(
                                "no other route lasted; {} {} keeps serving", left.lane.title(), left.peer,
                            )));
                            if can_leave() {
                                switch.may_leave();
                            }
                        }
                    }
                    Some((old_answers, suspected)) = looking_back.next(), if !looking_back.is_empty() => {
                        let now = serving.now();
                        if old_answers && now.old.is_some() && now.carriers.arrived() == suspected {
                            let _ = mover.try_send(Move::Back);
                        }
                    }
                    () = &mut later, if released && (!searches.spent() || serving.now().old.is_some()) => {
                        later.set(watch());
                        let now = serving.now();
                        let lane = now.route.lane;
                        if let Some(old) = now.old {
                            if looking_back.is_empty() {
                                looking_back.push(look_back(old, now.carriers.arrived()));
                            }
                        } else if seeking.is_none() && judging.is_empty() && lane.keeps_spare()
                            && searches.start(tokio::time::Instant::now()) && rounds.start(lane)
                        {
                            ffi::record_log(format!(
                                "Automatic {} {} stopped answering while serving; looking for another route",
                                lane.key(), now.route.peer,
                            ));
                            seeking = Some(now.carriers.arrived());
                            scans.push(search_as(lane, true));
                        }
                    }
                    () = &mut key, if released && !key_done => key_done = true,
                    Some((old_answered, spare)) = judging.next(), if !judging.is_empty() => {
                        let spare: Verified = spare;
                        let left = serving.now().route;
                        let (lane, old, new) = (left.lane, left.peer, spare.peer());
                        if !moves_on(old_answered, spare.alive()) {
                            searches.found_nothing();
                            ffi::record_log(format!(
                                "Automatic {} {old} answers again; it keeps serving", lane.key(),
                            ));
                            continue;
                        }
                        let stack = spare.stack().clone();
                        let Live::Masque(live) = spare.live else { continue };
                        let kept = live.route.clone();
                        if mover.try_send(Move::Now(live)).is_ok() {
                            searches.moved();
                            ffi::record_log(switch_line(format_args!(
                                "{} {old} stayed silent; serving moves to {new}", lane.key(),
                            )));
                            if searches.spent() {
                                ffi::record_log(switch_line(format_args!(
                                    "this was the last move of this session; the route is no longer watched",
                                )));
                            }
                            settling.push(settle(stack, left, kept, false));
                        }
                    }
                    Some((carried, left, kept, beside)) = settling.next(), if !settling.is_empty() => {
                        let (left, kept): (Route, Route) = (left, kept);
                        if carried && serving.now().route.peer == kept.peer {
                            if !beside {
                                hints.bury(left.carrier());
                                if let Some(memory) = left.memory() {
                                    memory.forget(options);
                                }
                            }
                            if let Some(memory) = kept.memory() {
                                memory.remember(options, context);
                            }
                        }
                    }
                    () = &mut silent, if !released => {
                        ffi::record_log(format!("Automatic {} {peer} went silent", lane.key()));
                        break Err(AetherError::NextMasqueRoute);
                    }
                    () = &mut spare_time, if wants_spare && !released => {
                        wants_spare = false;
                        if rounds.start(lane) {
                            scans.push(search(lane));
                        }
                    }
                    Some(spare) = arrivals.recv() => {
                        if !released {
                            pool.push(spare);
                            backup.store(true, Ordering::Relaxed);
                            continue;
                        }
                        let Some(suspected) = seeking.take() else { continue };
                        scans.clear();
                        rounds.idle();
                        let now = serving.now();
                        if now.carriers.arrived() != suspected {
                            searches.found_nothing();
                            ffi::record_log(format!(
                                "Automatic {} {} answers again; it keeps serving", now.route.lane.key(), now.route.peer,
                            ));
                            continue;
                        }
                        judging.push(judge(spare, now.carriers.current(), suspected));
                    }
                    finished = next_finished(&mut scans, &progress) => {
                        rounds.finish(finished);
                        if released && arrivals.is_empty() && seeking.take().is_some() {
                            searches.found_nothing();
                            let route = serving.now().route;
                            ffi::record_log(format!(
                                "Automatic {} found no other route; {} keeps serving",
                                route.lane.key(), route.peer,
                            ));
                        }
                    }
                }
            }
        };
        progress.carry(None);
        spare_after = Duration::ZERO;
        progress.wary.store(true, Ordering::Relaxed);
        let was_ready = ffi::clear_ready();
        ffi::emit_status("masque_peer_released", None);
        if was_ready && switch.is_confirmed() {
            return Some(result);
        }
        hints.bury(carrier);
        if let Some(memory) = memory {
            memory.forget(options);
        }
        report(lane, "failed", Some(peer), None);
        if rounds.start(lane) {
            scans.push(search(lane));
        }
        let switching = matches!(result, Err(AetherError::NextMasqueRoute));
        if was_ready && !switching && scans.is_empty() && pool.is_empty() {
            return Some(result);
        }
        let error = result.err().map_or_else(|| "tunnel closed".into(), |error| error.to_string());
        ffi::record_log(format!("Automatic route {peer} ended: {error}"));
    }
}
async fn prepare(options: &StartOptions) -> Result<Context> {
    let path = masque_config_path(options);
    let (identity, ech) = tokio::time::timeout(IDENTITY_LIMIT, async {
        let identity = load_or_provision_masque(&path, false).await?;
        Ok::<_, AetherError>((identity, resolve_ech().await))
    }).await.map_err(|_| AetherError::Masque("automatic identity setup timed out".into()))??;
    let mut names = ranked_h2_names(options)?;
    let saved = pow_h2_history(options)
        .and_then(|(network, path)| read_h2_file(&path).saved_route(network, &names));
    order_pow_snis(&mut names, saved.as_ref().map(|route| route.sni.as_str()));
    Ok(Context { identity, ech, cache: lastconn_path(&path), names, saved, lanes: Lane::ALL.to_vec() })
}

pub(super) async fn connect(options: &StartOptions) -> Result<()> {
    masque_h2::use_extended_connect(false);
    ffi::emit_status("pow_auto_begin", None);
    let (identity, ech, cache) = match prepare(options).await {
        Ok(context) => {
            if let Some(result) = race(options, &context).await {
                return result;
            }
            (context.identity, context.ech, context.cache)
        }
        Err(error) => {
            ffi::record_log(format!("Automatic: MASQUE preparation failed: {error}"));
            let c6_key = c6::saved_identity(options);
            for lane in Lane::ALL {
                if lane != Lane::WireGuardC6 || c6_key.is_none() {
                    report(lane, "failed", None, None);
                }
            }
            let path = masque_config_path(options);
            if let Some(identity) = c6_key {
                let context = Context {
                    identity,
                    ech: None,
                    cache: lastconn_path(&path),
                    names: Vec::new(),
                    saved: None,
                    lanes: vec![Lane::WireGuardC6],
                };
                if let Some(result) = race(options, &context).await {
                    return result;
                }
            }
            let identity = load_or_provision_masque(&path, false).await?;
            (identity, resolve_ech().await, lastconn_path(&path))
        }
    };
    masque_h2::set_preferred(true);
    ffi::record_log("Automatic verified routes exhausted; starting full H2 scan");
    run_masque(identity, ech, options.listen, cache, options).await
}

pub(super) fn carriers_with_hints<'a>(
    planned: Vec<xhope::Carrier>,
    hints: &'a Hints,
) -> impl futures::Stream<Item = xhope::Carrier> + 'a {
    let state = (planned.into_iter(), VecDeque::new(), HashSet::new());
    stream::unfold(state, move |(mut planned, mut late, mut seen)| async move {
        loop {
            let carrier = match hints.pop().or_else(|| planned.next()) {
                Some(carrier) if hints.is_dead(&carrier) => {
                    late.push_back(carrier);
                    continue;
                }
                Some(carrier) => carrier,
                None => late.pop_front()?,
            };
            if seen.insert(carrier.clone()) {
                return Some((carrier, (planned, late, seen)));
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_counts_each_planned_address_once_and_keeps_reasons() {
        let progress = Progress::default();
        let peer = "192.0.2.1:443".parse().unwrap();
        progress.plan(Lane::H2V4, 2);
        for _ in 0..3 {
            progress.checked(Lane::H2V4);
        }
        progress.result(Lane::H2V4, peer, "timeout", Duration::from_millis(9));
        progress.result(Lane::H2V4, peer, "ok", Duration::from_millis(7));
        let lane = progress.lanes[Lane::H2V4 as usize].lock().unwrap();
        assert_eq!((lane.checked, lane.total, lane.answered), (2, 2, 1));
        assert_eq!(lane.reasons["timeout"], 1);
    }

    #[test]
    fn a_lane_with_only_timeouts_gets_one_pass_with_longer_limits() {
        let peer = "192.0.2.1:443".parse().unwrap();
        let timed_out = |lane| {
            let progress = Progress::default();
            progress.plan(lane, 2);
            for _ in 0..2 {
                progress.checked(lane);
                progress.result(lane, peer, "timeout", Duration::from_millis(1_500));
            }
            progress
        };
        let slow = timed_out(Lane::H2V4).slower_pass(Lane::H2V4).expect("a slower pass");
        assert_eq!(slow.tcp, Duration::from_secs(4));
        assert_eq!(slow.probe, Duration::from_secs(15));
        assert_eq!(slow.h3_sweep, Duration::from_secs(8));
        assert!(slow.probe < SCAN_LIMIT);
        assert!(timed_out(Lane::H3V4Stun).slower_pass(Lane::H3V4Stun).is_some());
        assert!(timed_out(Lane::XHope).slower_pass(Lane::XHope).is_none());
        assert!(timed_out(Lane::WireGuardC6).slower_pass(Lane::WireGuardC6).is_none());
        assert_eq!(
            (Limits::FAST.tcp, Limits::FAST.probe, Limits::FAST.h3_sweep),
            (Duration::from_millis(1_500), Duration::from_secs(7), Duration::from_secs(4)),
        );
    }

    #[test]
    fn the_slower_pass_is_short_and_stays_inside_the_lane_deadline() {
        let start = tokio::time::Instant::now();
        let deadline = start + SCAN_LIMIT;
        let early = start + Duration::from_secs(10);
        assert_eq!(slow_pass_end(early, deadline), early + Duration::from_secs(30));
        let late = start + Duration::from_secs(75);
        assert_eq!(slow_pass_end(late, deadline), deadline);
    }

    #[test]
    fn a_line_that_answers_keeps_the_fast_limits() {
        let peer = "192.0.2.1:443".parse().unwrap();
        let progress = Progress::default();
        progress.plan(Lane::H2V4, 2);
        progress.connected(Lane::H2V4);
        progress.result(Lane::H2V4, peer, "timeout", Duration::from_secs(7));
        progress.result(Lane::H2V4, peer, "timeout", Duration::from_millis(1_500));
        assert!(progress.slower_pass(Lane::H2V4).is_none());

        for verdict in ["rejected", "tls", "unreachable", "no_data", "ok"] {
            let progress = Progress::default();
            progress.plan(Lane::H3V4Stun, 2);
            progress.result(Lane::H3V4Stun, peer, "timeout", Duration::from_secs(4));
            progress.result(Lane::H3V4Stun, peer, verdict, Duration::from_millis(80));
            assert!(progress.slower_pass(Lane::H3V4Stun).is_none(), "{verdict}");
        }

        let progress = Progress::default();
        progress.plan(Lane::H2V6, 0);
        assert!(progress.slower_pass(Lane::H2V6).is_none());

        let progress = Progress::default();
        progress.plan(Lane::H2V4, 1);
        progress.connected(Lane::H2V4);
        progress.plan(Lane::H2V4, 1);
        progress.result(Lane::H2V4, peer, "timeout", Duration::from_millis(1_500));
        assert!(progress.slower_pass(Lane::H2V4).is_some());
    }

    #[test]
    fn rejected_gateways_are_not_reported_as_silent() {
        assert_eq!(reason(&AetherError::H2ConnectRejected(400)), "rejected");
        assert_eq!(reason(&AetherError::Masque("h2 connect-ip status 400 <html>".into())), "rejected");
        assert_eq!(reason(&AetherError::Other("verify timeout during the QUIC handshake".into())), "timeout");
        assert_eq!(reason(&AetherError::Masque("C IP payload: fewer than two HTTP round trips".into())), "no_data");
    }

    #[test]
    fn a_lane_searches_again_after_its_route_died_but_not_for_ever() {
        let mut rounds = Rounds::default();
        assert!(rounds.start(Lane::H2V4));
        assert!(!rounds.start(Lane::H2V4));
        for _ in 1..Rounds::LIMIT {
            rounds.finish(Lane::H2V4);
            assert!(rounds.start(Lane::H2V4));
        }
        rounds.finish(Lane::H2V4);
        assert!(!rounds.start(Lane::H2V4));
        assert!(rounds.start(Lane::H3V4Stun));
    }

    #[test]
    fn a_spare_is_searched_on_other_gateways_until_a_new_pass_begins() {
        let carrier = |peer: &str| xhope::Carrier::h3_scout(peer.parse().unwrap());
        let (used, dead) = (carrier("192.0.2.1:443"), carrier("192.0.2.2:443"));
        let hints = Hints::default();
        hints.take(used.clone());
        hints.bury(dead.clone());
        assert!(hints.is_spent(&used) && hints.is_spent(&dead));
        assert!(!hints.is_dead(&used) && hints.is_dead(&dead));
        assert!(!hints.is_spent(&carrier("192.0.2.3:443")));
        hints.forgive();
        assert!(!hints.is_spent(&used) && !hints.is_dead(&dead));
    }

    #[test]
    fn a_wireguard_server_that_died_or_is_in_use_is_left_out_of_the_next_search() {
        let peer = |text: &str| text.parse::<SocketAddr>().unwrap();
        let hints = Hints::default();
        hints.bury(xhope::Carrier::wireguard(peer("192.0.2.1:2408")));
        hints.take(xhope::Carrier::wireguard(peer("192.0.2.2:500")));
        hints.bury(xhope::Carrier::h3_scout(peer("192.0.2.3:443")));
        assert_eq!(hints.spent_wireguard(), HashSet::from([peer("192.0.2.1:2408"), peer("192.0.2.2:500")]));
        hints.forgive();
        assert!(hints.spent_wireguard().is_empty());
    }

    #[test]
    fn every_lane_has_its_own_place_and_only_lanes_without_a_shared_key_keep_a_spare() {
        for (place, lane) in Lane::ALL.into_iter().enumerate() {
            assert_eq!(lane as usize, place);
        }
        let keys: HashSet<_> = Lane::ALL.into_iter().map(Lane::key).collect();
        assert_eq!(keys.len(), Lane::COUNT);
        let spares: Vec<_> = Lane::ALL.into_iter().filter(|lane| lane.keeps_spare()).map(Lane::key).collect();
        assert_eq!(spares, ["h2_v4", "h2_v6", "h3_v4"]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_wait_for_a_better_route_lasts_only_while_one_is_in_its_check() {
        let progress = Progress::default();
        let begun = tokio::time::Instant::now();
        better_route_wait(&progress, std::future::pending()).await;
        assert_eq!(begun.elapsed(), Duration::ZERO);

        let check = progress.check();
        better_route_wait(&progress, std::future::pending()).await;
        assert_eq!(begun.elapsed(), BETTER_ROUTE_GRACE);

        let begun = tokio::time::Instant::now();
        let ends = async {
            tokio::time::sleep(Duration::from_millis(400)).await;
            drop(check);
            std::future::pending::<()>().await;
        };
        tokio::select! {
            () = better_route_wait(&progress, std::future::pending()) => {}
            () = ends => unreachable!(),
        }
        assert_eq!(begun.elapsed(), Duration::from_millis(400));

        let _check = progress.check();
        better_route_wait(&progress, async {}).await;
        assert_eq!(begun.elapsed(), Duration::from_millis(400));
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_route_gets_three_web_checks_with_a_short_pause() {
        use std::cell::{Cell, RefCell};
        let round_trip = Duration::from_millis(350);
        let lines = RefCell::new(Vec::new());
        let begun = tokio::time::Instant::now();
        let answers = || async {
            tokio::time::sleep(round_trip).await;
            Ok(())
        };
        let score = web_check(CHECK_PAUSES, answers, |line| lines.borrow_mut().push(line)).await.unwrap();
        assert_eq!((score.replies, score.median_rtt.0), (3, round_trip));
        assert_eq!(CHECK_PAUSES, [Duration::from_millis(300), Duration::from_secs(1)]);
        assert_eq!(begun.elapsed(), round_trip * 3 + Duration::from_millis(1_300));
        assert_eq!(*lines.borrow(), [
            "sample 1/3: HTTP 204 RTT=350ms",
            "sample 2/3: HTTP 204 RTT=350ms",
            "sample 3/3: HTTP 204 RTT=350ms",
            "3/3 round trips in 2350ms",
        ]);

        let asked = Cell::new(0);
        let route = |alive: [bool; 3]| {
            asked.set(0);
            let asked = &asked;
            move || {
                let answered = alive[asked.get()];
                asked.set(asked.get() + 1);
                async move {
                    if !answered {
                        std::future::pending::<()>().await;
                    }
                    Ok(())
                }
            }
        };
        let error = web_check(CHECK_PAUSES, route([true, false, false]), |_| {}).await.unwrap_err();
        assert_eq!(reason(&error), "no_data");
        assert_eq!(asked.get(), 3);
        assert_eq!(web_check(CHECK_PAUSES, route([true, false, true]), |_| {}).await.unwrap().replies, 2);
        let begun = tokio::time::Instant::now();
        let cut = || async move {
            if begun.elapsed() > Duration::from_millis(1_200) {
                std::future::pending::<()>().await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(())
        };
        assert_eq!(web_check(CHECK_PAUSES, cut, |_| {}).await.unwrap().replies, 2);
    }

    #[test]
    fn the_address_that_died_or_is_in_use_is_not_the_first_one_tried_again() {
        let saved = PowH2Route { peer: "192.0.2.1:443".parse().unwrap(), sni: "a.example".into() };
        let carrier = xhope::Carrier::h2(saved.peer, saved.sni.clone());
        let hints = Hints::default();
        let first: Vec<_> = saved_first(Some(&saved), true, &hints).into();
        assert_eq!(first, [(saved.peer, saved.sni.clone(), false)]);
        assert!(saved_first(Some(&saved), false, &hints).is_empty());
        assert!(saved_first(None, true, &hints).is_empty());

        hints.take(carrier.clone());
        assert!(saved_first(Some(&saved), true, &hints).is_empty());
        hints.forgive();
        hints.bury(carrier);
        assert!(saved_first(Some(&saved), true, &hints).is_empty());
    }

    #[test]
    fn serving_moves_only_to_a_living_route_while_the_old_one_is_still_silent() {
        assert!(moves_on(false, true));
        assert!(!moves_on(true, true));
        assert!(!moves_on(false, false));
    }

    #[derive(Debug, PartialEq, Clone, Copy)]
    struct Found(Lane, Duration);

    impl std::fmt::Debug for Lane {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(self.key())
        }
    }

    async fn leave(finds: &[Found]) -> (Option<Found>, usize, usize) {
        use std::cell::{Cell, RefCell};
        let left = RefCell::new(finds.to_vec());
        let (proofs, running, most) = (Cell::new(0), Cell::new(0), Cell::new(0));
        let search = |lane| {
            let left = &left;
            async move {
                tokio::time::sleep(Duration::from_secs(3)).await;
                let mut left = left.borrow_mut();
                let place = left.iter().position(|found| found.0 == lane)?;
                Some(left.remove(place))
            }
        };
        let endure = |found: Found| {
            let (proofs, running, most) = (&proofs, &running, &most);
            async move {
                proofs.set(proofs.get() + 1);
                running.set(running.get() + 1);
                most.set(most.get().max(running.get()));
                let begun = tokio::time::Instant::now();
                let lasted = silence::lasting(|| async move {
                    if begun.elapsed() >= found.1 {
                        std::future::pending::<()>().await;
                    }
                    true
                }).await;
                running.set(running.get() - 1);
                lasted.then_some(found)
            }
        };
        let found = other_route(&[Lane::H2V4, Lane::H2V6, Lane::H3V4Stun], search, endure).await;
        (found, proofs.get(), most.get())
    }

    const DIES: Duration = Duration::from_millis(4_500);
    const STAYS: Duration = Duration::from_secs(3_600);

    #[tokio::test(start_paused = true)]
    async fn a_route_that_passes_the_web_check_and_dies_seconds_later_is_not_used() {
        let good = Found(Lane::H3V4Stun, STAYS);
        assert_eq!(leave(&[Found(Lane::H2V4, DIES), Found(Lane::H2V6, DIES), good]).await.0, Some(good));
        let good = Found(Lane::H2V4, STAYS);
        assert_eq!(leave(&[Found(Lane::H2V4, DIES), good]).await, (Some(good), 2, 1));
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_chosen_when_no_route_lasts_and_the_search_has_an_end() {
        let begun = tokio::time::Instant::now();
        assert_eq!(leave(&[]).await, (None, 0, 0));
        assert_eq!(begun.elapsed(), Duration::from_secs(9));
        let all = [Found(Lane::H2V4, DIES), Found(Lane::H2V6, DIES), Found(Lane::H3V4Stun, DIES)];
        assert_eq!(leave(&all).await, (None, 3, 1));

        let begun = tokio::time::Instant::now();
        let (found, proofs, at_once) = leave(&all.repeat(20)).await;
        assert_eq!((found, at_once), (None, 1));
        assert!(proofs > 3, "{proofs}");
        assert_eq!(begun.elapsed(), Duration::from_secs(90));
    }

    fn tunnel(lane: Lane, address: &str) -> (Masque, mpsc::Receiver<Vec<u8>>, oneshot::Sender<()>) {
        let (down, inbound) = mpsc::channel::<Vec<u8>>(8);
        let (outbound, up) = mpsc::channel(64);
        let stack = netstack::spawn(address, "", 1400, inbound, outbound).unwrap();
        let (end, ended) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _down = down;
            let _ = ended.await;
            Ok(())
        });
        let route = Route { lane, peer: format!("{address}:443").parse().unwrap(), sni: None };
        let tunnel = ScanTunnel { stack, task, _control: mpsc::channel(1).0 };
        (Masque { route, tunnel, verified: Instant::now() }, up, end)
    }

    const IN_TIME: Duration = Duration::from_secs(5);

    struct Session {
        listen: SocketAddr,
        serving: std::sync::Arc<Serving>,
        moves: mpsc::Sender<Move>,
        task: tokio::task::JoinHandle<Result<()>>,
        _switch: oneshot::Sender<()>,
    }

    impl Session {
        async fn start(live: Masque) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let listen = listener.local_addr().unwrap();
            let carriers = socks::Carriers::new(live.tunnel.stack.clone());
            let serving = std::sync::Arc::new(Serving::new(live.route.clone(), carriers));
            let (moves, coming) = mpsc::channel(1);
            let (_switch, switch) = oneshot::channel();
            let now = serving.clone();
            let task = tokio::spawn(async move {
                let options = StartOptions::new(crate::app::Protocol::Masque, "masque.toml");
                serve_moving(&options, live, listener, HttpProxy(None), switch, &now, coming).await
            });
            Self { listen, serving, moves, task, _switch }
        }

        async fn client(&self) -> tokio::net::TcpStream {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut client = tokio::net::TcpStream::connect(self.listen).await.unwrap();
            client.write_all(&[5, 1, 0]).await.unwrap();
            client.read_exact(&mut [0u8; 2]).await.unwrap();
            client.write_all(&[5, 1, 0, 1, 203, 0, 113, 9, 0, 80]).await.unwrap();
            client
        }

        async fn move_on(&self, next: Move) {
            assert!(self.moves.try_send(next).is_ok());
            tokio::time::timeout(IN_TIME, self.serving.changed.notified()).await.expect("a move");
        }

        fn lane(&self) -> Lane {
            self.serving.now().route.lane
        }
    }

    async fn is_open(client: &mut tokio::net::TcpStream) -> bool {
        use tokio::io::AsyncReadExt;
        tokio::time::timeout(Duration::from_millis(200), client.read(&mut [0u8; 1])).await.is_err()
    }

    async fn went_up(up: &mut mpsc::Receiver<Vec<u8>>) -> bool {
        tokio::time::timeout(IN_TIME, up.recv()).await.is_ok_and(|packet| packet.is_some())
    }

    #[tokio::test]
    async fn new_clients_go_to_the_other_route_and_open_connections_stay_until_theirs_ends() {
        let (c6, mut up_c6, c6_ends) = tunnel(Lane::WireGuardC6, "198.18.0.1");
        let (h2, mut up_h2, _h2_ends) = tunnel(Lane::H2V4, "198.18.0.2");
        let session = Session::start(c6).await;
        let mut first = session.client().await;
        assert!(went_up(&mut up_c6).await);

        session.move_on(Move::Beside(h2)).await;
        assert!(session.lane() == Lane::H2V4 && session.serving.now().old.is_some());
        let mut second = session.client().await;
        assert!(went_up(&mut up_h2).await);
        assert!(is_open(&mut first).await, "the connection on C6 was cut by the move");

        drop(c6_ends);
        tokio::time::timeout(IN_TIME, session.serving.changed.notified()).await.expect("C6 is let go");
        assert!(!is_open(&mut first).await && is_open(&mut second).await);
        assert!(session.lane() == Lane::H2V4 && session.serving.now().old.is_none());
        assert!(!session.task.is_finished());
        session.task.abort();
    }

    #[tokio::test]
    async fn c6_serves_again_when_the_other_route_dies_or_is_given_back() {
        let (c6, mut up_c6, _c6_ends) = tunnel(Lane::WireGuardC6, "198.18.0.1");
        let session = Session::start(c6).await;
        let mut first = session.client().await;
        for dies in [true, false] {
            let (h2, _up_h2, h2_ends) = tunnel(Lane::H2V4, "198.18.0.2");
            session.move_on(Move::Beside(h2)).await;
            assert!(session.lane() == Lane::H2V4);
            let mut second = session.client().await;
            if dies {
                drop(h2_ends);
                tokio::time::timeout(IN_TIME, session.serving.changed.notified()).await.expect("back on C6");
            } else {
                session.move_on(Move::Back).await;
            }
            assert!(session.lane() == Lane::WireGuardC6 && session.serving.now().old.is_none());
            assert!(!is_open(&mut second).await && is_open(&mut first).await);
            while up_c6.try_recv().is_ok() {}
            let _third = session.client().await;
            assert!(went_up(&mut up_c6).await);
        }
        assert!(!session.task.is_finished());
        session.task.abort();
    }

    #[tokio::test]
    async fn the_route_that_was_left_stays_open_without_clients() {
        let (c6, mut up_c6, _c6_ends) = tunnel(Lane::WireGuardC6, "198.18.0.1");
        let (h2, _up_h2, h2_ends) = tunnel(Lane::H2V4, "198.18.0.2");
        let session = Session::start(c6).await;
        drop(session.client().await);
        session.move_on(Move::Beside(h2)).await;
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(session.serving.now().old.is_some());
        drop(h2_ends);
        tokio::time::timeout(IN_TIME, session.serving.changed.notified()).await.expect("back on C6");
        assert!(session.lane() == Lane::WireGuardC6 && !session.task.is_finished());
        while up_c6.try_recv().is_ok() {}
        let _client = session.client().await;
        assert!(went_up(&mut up_c6).await);
        session.task.abort();
    }

    #[tokio::test]
    async fn c6_dying_with_no_other_route_ends_the_session_as_before() {
        let (c6, _up, c6_ends) = tunnel(Lane::WireGuardC6, "198.18.0.1");
        let session = Session::start(c6).await;
        drop(c6_ends);
        let ended = tokio::time::timeout(IN_TIME, session.task).await.unwrap().unwrap();
        assert_eq!(ended.unwrap_err().to_string(), "other: WireGuard C6 stopped");
    }

    #[tokio::test]
    async fn a_silent_route_is_closed_at_once_as_before() {
        let (old, _up, _old_ends) = tunnel(Lane::H2V4, "198.18.0.1");
        let (new, mut up_new, _new_ends) = tunnel(Lane::H2V4, "198.18.0.2");
        let session = Session::start(old).await;
        let mut first = session.client().await;
        session.move_on(Move::Now(new)).await;
        assert!(!is_open(&mut first).await && session.serving.now().old.is_none());
        let _second = session.client().await;
        assert!(went_up(&mut up_new).await);
        session.task.abort();
    }

    #[test]
    fn the_lines_of_a_change_name_only_the_method() {
        let line = change_line(format_args!("{} keeps failing", Lane::WireGuardC6.title()));
        assert_eq!(line, "PoW route change: WireGuard C6 keeps failing");
        let names: Vec<_> = Lane::ALL.into_iter().map(Lane::title).collect();
        assert_eq!(names, ["MASQUE H2", "MASQUE H2", "MASQUE H3", "XHope", "WireGuard C6"]);
    }

    #[test]
    fn packets_on_the_old_route_keep_it_even_when_the_request_failed() {
        assert!(old_answered(true, 40, 40));
        assert!(old_answered(false, 40, 41));
        assert!(!old_answered(false, 40, 40));
    }

    #[test]
    fn a_search_while_serving_sends_no_scan_events_to_the_app() {
        let progress = Progress::default();
        let peer = "192.0.2.1:443".parse().unwrap();
        progress.plan(Lane::H2V4, 2);
        progress.result(Lane::H2V4, peer, "timeout", Duration::from_millis(9));
        assert_eq!(progress.scan_events().len(), 1);
        assert!(progress.scan_events().is_empty());

        progress.serving.store(true, Ordering::Relaxed);
        progress.report(Lane::H2V6, "available", Some(peer), None);
        progress.plan(Lane::H2V4, 2);
        progress.result(Lane::H2V4, peer, "timeout", Duration::from_millis(9));
        assert!(progress.scan_events().is_empty());
        assert!(progress.lanes[Lane::H2V4 as usize].lock().unwrap().results.is_empty());
    }

    #[test]
    fn a_search_while_serving_is_a_short_look() {
        assert_eq!(lane_time(true), Duration::from_secs(15));
        assert_eq!(lane_time(false), SCAN_LIMIT);
    }

    #[test]
    fn the_lines_of_a_move_are_not_steps_of_a_connect() {
        let line = switch_line(format_args!("now serving on {}", "192.0.2.1:443"));
        assert_eq!(line, "PoW route switch: now serving on 192.0.2.1:443");
        let steps = [
            "Key:", "Clean HTTP/2 list", "Trying saved clean address", "Saved clean address",
            "Every saved address failed", "Scanning ", "Saved clean HTTP/2 address", "Rejected ",
            "HTTP/2 selected", "MASQUE accepted", "MASQUE start", "Tunnel did not stay up", "MASQUE:",
            "No usable MASQUE", "MASQUE identity refused", "Certificate ", "This certificate was refused",
            "New certificate saved", "New MASQUE certificate issued", "Could not refresh the MASQUE certificate",
        ];
        assert!(steps.iter().all(|step| !line.starts_with(step)));
    }

    #[test]
    fn a_lane_can_search_again_after_every_search_was_dropped() {
        let mut rounds = Rounds::default();
        assert!(rounds.start(Lane::H2V4));
        assert!(!rounds.start(Lane::H2V4));
        rounds.idle();
        assert!(rounds.start(Lane::H2V4));
    }

    #[test]
    fn a_spare_search_does_not_speak_for_the_lane_in_use() {
        let progress = Progress::default();
        assert!(Lane::ALL.into_iter().all(|lane| progress.speaks(lane)));
        progress.carry(Some(Lane::H2V4));
        assert!(!progress.speaks(Lane::H2V4) && progress.speaks(Lane::H3V4Stun));
        progress.carry(None);
        assert!(progress.speaks(Lane::H2V4));
    }

    #[tokio::test]
    async fn a_new_round_leaves_dead_carriers_for_the_end() {
        let carrier = |peer: &str| xhope::Carrier::h3_scout(peer.parse().unwrap());
        let hints = Hints::default();
        hints.bury(carrier("192.0.2.1:443"));
        let planned = vec![carrier("192.0.2.1:443"), carrier("192.0.2.2:443")];
        let order: Vec<_> = carriers_with_hints(planned, &hints).map(|item| item.peer()).collect().await;
        assert_eq!(order, ["192.0.2.2:443".parse().unwrap(), "192.0.2.1:443".parse().unwrap()]);
    }

    #[tokio::test]
    async fn xhope_takes_proven_carriers_before_its_own_list_without_repeats() {
        let carrier = |peer: &str| xhope::Carrier::h3_scout(peer.parse().unwrap());
        let hints = Hints::default();
        hints.push(carrier("192.0.2.2:443"));
        let planned = vec![carrier("192.0.2.1:443"), carrier("192.0.2.2:443")];
        let order: Vec<_> = carriers_with_hints(planned, &hints).map(|item| item.peer()).collect().await;
        assert_eq!(order, ["192.0.2.2:443".parse().unwrap(), "192.0.2.1:443".parse().unwrap()]);
    }
}
