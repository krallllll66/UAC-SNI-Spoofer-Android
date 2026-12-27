// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

use std::path::PathBuf;

use route_support::direct_support::{
    check_direct_web, open_session_tunnel, port_moves, warp_config_path, wg_seeds_v4, ForwarderGuard, INNER_MTU, WG_PORTS,
    WG_SEEDS_V6,
};

use super::steady::{self, Running, TIMES};
use super::*;
use crate::route::data_limit;

const LANE: Lane = Lane::WireGuardC6;
const WIDTH: usize = 6;
const PORTS: usize = 4;
const PROOF_LIMIT: Duration = Duration::from_secs(6);
const SEARCH_LIMIT: Duration = Duration::from_secs(40);
const HELD_BACK: Duration = Duration::from_secs(6);
const FAILURE_COUNTS_FOR: Duration = Duration::from_secs(300);
const LEFT_COUNTS_FOR: Duration = Duration::from_secs(600);
const HELD_BACK_AFTER_LEAVING: Duration = Duration::from_secs(3);
const SHORT_SESSION: Duration = Duration::from_secs(60);

pub(super) struct Won {
    pub(super) peer: SocketAddr,
    pub(super) rtt: Duration,
    live: Live,
}

struct Memory {
    serving: Option<IpAddr>,
    short_sessions: usize,
    failed_at: Option<Instant>,
    left_at: Option<Instant>,
}

static MEMORY: Mutex<Memory> = Mutex::new(Memory::new());

impl Memory {
    const fn new() -> Self {
        Self { serving: None, short_sessions: 0, failed_at: None, left_at: None }
    }

    fn head_start(&mut self, skip: Option<IpAddr>, now: Instant) -> Duration {
        if skip.is_some() && skip == self.serving {
            self.serving = None;
            self.failed_at = Some(now);
        }
        let within = |at: Option<Instant>, limit| at.is_some_and(|at| now.duration_since(at) < limit);
        if within(self.failed_at, FAILURE_COUNTS_FOR) {
            HELD_BACK
        } else if within(self.left_at, LEFT_COUNTS_FOR) {
            HELD_BACK_AFTER_LEAVING
        } else {
            Duration::ZERO
        }
    }

    fn moved(&mut self, server: Option<IpAddr>, now: Instant) {
        self.left_at = server.is_none().then_some(now);
        self.serving = server;
    }

    fn ended(&mut self, lived: Duration, stale: bool, now: Instant) {
        self.short_sessions = if lived < SHORT_SESSION { self.short_sessions + 1 } else { 0 };
        if stale || self.short_sessions >= 2 {
            self.failed_at = Some(now);
        }
    }
}

struct Session {
    begun: Instant,
    stale: bool,
}

impl Drop for Session {
    fn drop(&mut self) {
        MEMORY.lock().unwrap().ended(self.begun.elapsed(), self.stale, Instant::now());
    }
}

fn saved_path(options: &StartOptions) -> PathBuf {
    PathBuf::from(warp_config_path(options)).with_file_name("wireguard-c6.txt")
}

fn servers(
    saved: Option<SocketAddr>,
    assigned: SocketAddr,
    family: Option<IpScan>,
    skip: Option<IpAddr>,
) -> Vec<SocketAddr> {
    let Some(family) = family else { return Vec::new() };
    let hosts: Vec<IpAddr> = wg_seeds_v4().into_iter().chain(WG_SEEDS_V6.iter().copied())
        .filter_map(|ip| ip.parse().ok()).collect();
    let ports = &WG_PORTS[..PORTS];
    let listed = (0..PORTS).flat_map(|wave| {
        hosts.iter().enumerate().map(move |(index, ip)| SocketAddr::new(*ip, ports[(index + wave) % PORTS]))
    });
    let mut seen = HashSet::new();
    saved.into_iter().chain([assigned]).chain(listed)
        .filter(|peer| if peer.is_ipv4() { family.want_v4() } else { family.want_v6() })
        .filter(|peer| Some(peer.ip()) != skip && seen.insert(*peer))
        .collect()
}

async fn search<T, F: Future<Output = std::result::Result<(Duration, T), &'static str>>>(
    board: &Board,
    peers: Vec<SocketAddr>,
    open: impl Fn(SocketAddr) -> F,
) -> Option<(SocketAddr, Duration, T)> {
    board.plan(LANE, peers.len());
    let open = &open;
    let mut tries = stream::iter(peers).map(|peer| async move {
        board.current(LANE, peer);
        let started = Instant::now();
        let outcome = open(peer).await;
        board.checked(LANE);
        match outcome {
            Ok((rtt, live)) => {
                board.result(LANE, peer, "ok", rtt);
                Some((peer, rtt, live))
            }
            Err(reason) => {
                board.result(LANE, peer, reason, started.elapsed());
                None
            }
        }
    }).buffer_unordered(WIDTH);
    while let Some(outcome) = tries.next().await {
        if outcome.is_some() {
            return outcome;
        }
    }
    None
}

async fn open(identity: &Identity, peer: SocketAddr) -> std::result::Result<(Duration, Live), &'static str> {
    let started = Instant::now();
    let (stack, tunnel) = open_session_tunnel(identity, peer, INNER_MTU, PROOF_LIMIT).await?;
    let mut guard = ForwarderGuard(vec![tunnel.abort_handle()]);
    let proof = started.elapsed();
    let through = stack.clone();
    let ping = tokio::spawn(async move {
        let begun = Instant::now();
        let connection = through.open_tcp(SocketAddr::from(([1, 1, 1, 1], 443))).await.ok()?;
        let took = begun.elapsed();
        connection.close().await;
        Some(took)
    });
    guard.0.push(ping.abort_handle());
    let (checked, detail) = check_direct_web(&stack, data_limit(proof)).await;
    let timing = format!(
        "proof_ms={} data_ms={} {detail}", proof.as_millis(), (started.elapsed() - proof).as_millis(),
    );
    if let Err(error) = checked {
        record_log(format!("Direct probe {peer} WireGuard C6 https reason={} {timing}", safe_failure_reason(&error)));
        return Err("no_tunnel");
    }
    record_log(format!("Direct WireGuard C6 verified via {peer} {timing}"));
    let rtt = if ping.is_finished() { ping.await.ok().flatten() } else { None };
    Ok((rtt.unwrap_or(proof), (guard, stack, tunnel, None)))
}

pub(super) async fn find(
    options: &StartOptions,
    board: &Board,
    has_v6: bool,
    key: impl Future<Output = bool>,
    identity: &OnceLock<Identity>,
) -> Option<Won> {
    let begun = Instant::now();
    let wait = MEMORY.lock().unwrap().head_start(options.direct_retry_skip_ip, begun);
    let family = families(options, has_v6)[Lane::H3Scout as usize];
    let identity = if family.is_some() && key.await { identity.get() } else { None };
    let Some(identity) = identity else {
        board.skip(LANE);
        return None;
    };
    if !wait.is_zero() {
        record_log(format!("Direct WireGuard C6 failed a short time ago; it starts {} s later", wait.as_secs()));
        tokio::time::sleep_until(begun + wait).await;
    }
    let path = saved_path(options);
    let saved = std::fs::read_to_string(&path).ok().and_then(|text| text.trim().parse().ok());
    let peers = servers(saved, assigned_wireguard_peer(&identity.assigned_endpoint), family, options.direct_retry_skip_ip);
    let won = timeout(SEARCH_LIMIT, search(board, peers, |peer| open(identity, peer))).await.ok().flatten();
    let Some((peer, rtt, live)) = won else {
        board.finish(LANE);
        return None;
    };
    if saved != Some(peer) {
        let _ = std::fs::write(&path, peer.to_string());
    }
    Some(Won { peer, rtt, live })
}

pub(super) async fn serve_tunnel(
    net: &Cloudflare<'_>,
    names: &[String],
    won: Won,
    backups: Vec<Spare>,
) -> Result<()> {
    let Won { peer, rtt, live: (_guard, stack, mut tunnel, _) } = won;
    record_log(format!("Direct IP {peer} range selected {} {}", rtt.as_millis(), LANE.id()));
    record_log(format!("Direct WireGuard C6 in use via {peer}: straight to WARP, no carrier around it"));
    record_serving(LANE.id(), peer, false);
    MEMORY.lock().unwrap().serving = Some(peer.ip());
    let mut session = Session { begun: Instant::now(), stale: false };
    mark_ready();
    let running = Running { peer, rtt, stack, tunnel: &mut tunnel, stale: &mut session.stale };
    let find = || Box::pin(steady::search(steady::candidates(net, names, &backups), |spare| steady::prove(net, spare, rtt)));
    let serves = |c6: bool| MEMORY.lock().unwrap().moved(c6.then_some(peer.ip()), Instant::now());
    steady::serve_c6(net.options.listen, running, port_moves, find, serves, &TIMES).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    #[test]
    fn the_first_servers_differ_in_address_and_port() {
        let assigned = peer("162.159.192.1:2408");
        let list = servers(Some(peer("188.114.97.1:500")), assigned, Some(IpScan::V4), None);
        assert_eq!(list[..2], [peer("188.114.97.1:500"), assigned]);
        assert_eq!(list.len(), wg_seeds_v4().len() * PORTS, "{list:?}");
        let first: HashSet<_> = list[..WIDTH].iter().map(|peer| peer.ip()).collect();
        let ports: HashSet<_> = list[..WIDTH].iter().map(|peer| peer.port()).collect();
        assert!(first.len() >= 4 && ports.len() >= 3, "{list:?}");
        assert!(list.iter().all(|peer| peer.is_ipv4()));

        let both = servers(None, assigned, Some(IpScan::Both), Some(assigned.ip()));
        assert!(both.iter().any(|peer| peer.is_ipv6()));
        assert!(both.iter().all(|peer| peer.ip() != assigned.ip()));
        assert!(servers(None, assigned, None, None).is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn silent_servers_do_not_hold_up_one_that_answers() {
        let assigned = peer("162.159.192.1:2408");
        let peers = servers(None, assigned, Some(IpScan::V4), None);
        let good = peers[3];
        let board = Board::new();
        let begun = Instant::now();
        let found = search(&board, peers.clone(), |peer| async move {
            if peer == good {
                tokio::time::sleep(Duration::from_millis(1_800)).await;
                return Ok((Duration::from_millis(90), ()));
            }
            tokio::time::sleep(PROOF_LIMIT).await;
            Err("timeout")
        }).await;
        assert_eq!(found, Some((good, Duration::from_millis(90), ())));
        assert_eq!(begun.elapsed(), Duration::from_millis(1_800));

        let begun = Instant::now();
        let none = search(&board, peers, |_| async {
            tokio::time::sleep(PROOF_LIMIT).await;
            Err::<(Duration, ()), _>("timeout")
        }).await;
        assert!(none.is_none() && begun.elapsed() < SEARCH_LIMIT, "{:?}", begun.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_line_that_drops_c6_lets_the_carriers_go_first() {
        let mut memory = Memory::new();
        let (server, other) = (peer("162.159.195.1:500").ip(), peer("162.159.198.2:443").ip());
        let now = Instant::now();
        assert_eq!(memory.head_start(None, now), Duration::ZERO);
        memory.serving = Some(server);
        assert_eq!(memory.head_start(Some(other), now), Duration::ZERO);
        assert_eq!(memory.head_start(Some(server), now), HELD_BACK);
        assert_eq!(memory.head_start(None, now + FAILURE_COUNTS_FOR), Duration::ZERO);

        let mut memory = Memory::new();
        memory.ended(Duration::from_secs(9), false, now);
        assert_eq!(memory.head_start(None, now), Duration::ZERO, "the user may just connect again");
        memory.ended(Duration::from_secs(9), false, now);
        assert_eq!(memory.head_start(None, now), HELD_BACK);

        let mut memory = Memory::new();
        memory.ended(Duration::from_secs(9), false, now);
        memory.ended(Duration::from_secs(600), false, now);
        memory.ended(Duration::from_secs(9), false, now);
        assert_eq!(memory.head_start(None, now), Duration::ZERO);
        memory.ended(Duration::from_secs(600), true, now);
        assert_eq!(memory.head_start(None, now), HELD_BACK);
    }

    #[tokio::test(start_paused = true)]
    async fn c6_waits_for_ten_minutes_after_a_steadier_route_took_over() {
        let server = peer("162.159.195.1:500").ip();
        let now = Instant::now();
        let mut memory = Memory::new();
        memory.serving = Some(server);
        memory.moved(None, now);
        memory.ended(Duration::from_secs(900), false, now);
        assert_eq!(memory.head_start(None, now), HELD_BACK_AFTER_LEAVING);
        assert_eq!(memory.head_start(Some(server), now + LEFT_COUNTS_FOR - Duration::from_secs(1)), HELD_BACK_AFTER_LEAVING);
        assert_eq!(memory.head_start(None, now + LEFT_COUNTS_FOR), Duration::ZERO);
        memory.moved(None, now);
        memory.moved(Some(server), now);
        assert_eq!(memory.head_start(None, now), Duration::ZERO);
        assert_eq!(memory.serving, Some(server));
    }

    #[tokio::test]
    async fn without_a_key_or_a_network_c6_is_skipped() {
        let mut options = StartOptions::new(route_support::Protocol::Masque, "direct.toml");
        let board = Board::new();
        let state = || board.0.lock().unwrap()[LANE as usize].state;
        assert!(find(&options, &board, false, std::future::ready(false), &OnceLock::new()).await.is_none());
        assert_eq!(state(), "skipped");
        board.reset();
        options.ip_scan = IpScan::V6;
        assert!(find(&options, &board, false, std::future::ready(true), &OnceLock::new()).await.is_none());
        assert_eq!(state(), "skipped");
    }
}
