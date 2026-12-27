// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

use std::collections::HashSet;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use route_support::direct_support::{Carrier, StackHandle, MAX_DATAGRAM_SIZE};
use route_support::error::{AetherError as CoreError, Result};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Notify};
use tokio::task::AbortHandle;
use tokio::time::{sleep, Instant};

use crate::race::Lane;

const KEEPALIVE_LEN: usize = 32;
const TICK: Duration = Duration::from_millis(100);
const FAILED_FOR: Duration = Duration::from_secs(30 * 60);
const FAILED_KEPT: usize = 32;
const SWAP_LIMIT: Duration = Duration::from_secs(12);
const CLOSED_LIMIT: Duration = Duration::from_secs(4);
const MAX_SWAPS: usize = 3;
const SWAP_GAP: Duration = Duration::from_secs(60);
const LONGEST_PAUSE: Duration = Duration::from_secs(60);
const WITNESSES: [[u8; 4]; 2] = [[1, 1, 1, 1], [8, 8, 8, 8]];

#[derive(Default)]
pub(crate) struct Tap {
    sent: AtomicU64,
    arrived: AtomicU64,
    sending: Notify,
}

impl Tap {
    pub(crate) fn sent(&self, len: usize) {
        if len > KEEPALIVE_LEN {
            self.sent.fetch_add(1, Ordering::Relaxed);
            self.sending.notify_one();
        }
    }

    pub(crate) fn arrived(&self) {
        self.arrived.fetch_add(1, Ordering::Relaxed);
    }

    fn counts(&self) -> (u64, u64) {
        (self.sent.load(Ordering::Relaxed), self.arrived.load(Ordering::Relaxed))
    }
}

async fn answered<F: Future>(tap: &Tap, seen: u64, limit: Duration, ask: impl Fn() -> F) -> bool {
    let asked = Instant::now();
    let question = async {
        ask().await;
        std::future::pending::<()>().await;
    };
    let verdict = async {
        loop {
            sleep(TICK).await;
            if tap.counts().1 != seen {
                return true;
            }
            if asked.elapsed() >= limit {
                return false;
            }
        }
    };
    tokio::select! {
        () = question => unreachable!(),
        answered = verdict => answered,
    }
}

pub(crate) async fn went_silent<F: Future>(tap: &Tap, limit: Duration, ask: impl Fn() -> F) {
    let mut pause = Duration::ZERO;
    loop {
        tap.sending.notified().await;
        let (sent, arrived) = tap.counts();
        sleep(limit).await;
        let (sent_now, arrived_now) = tap.counts();
        if arrived_now != arrived {
            pause = Duration::ZERO;
            continue;
        }
        if sent_now == sent {
            continue;
        }
        if !answered(tap, arrived, limit, &ask).await {
            return;
        }
        pause = next_pause(pause, limit);
        sleep(pause).await;
    }
}

fn next_pause(pause: Duration, limit: Duration) -> Duration {
    if pause.is_zero() { limit.min(LONGEST_PAUSE) } else { (pause * 2).min(LONGEST_PAUSE) }
}

pub(crate) async fn carries<F: Future>(tap: &Tap, limit: Duration, ask: impl Fn() -> F) -> bool {
    answered(tap, tap.counts().1, limit, ask).await
}

pub(crate) async fn ask(stack: &StackHandle) {
    for server in WITNESSES {
        let stack = stack.clone();
        tokio::spawn(async move {
            if let Ok(connection) = stack.open_tcp(SocketAddr::from((server, 443))).await {
                connection.close().await;
            }
        });
    }
}

pub(crate) struct Relay {
    socket: Arc<UdpSocket>,
    client: Arc<OnceLock<SocketAddr>>,
    peer: SocketAddr,
    pub(crate) tap: Arc<Tap>,
    task: Mutex<Option<AbortHandle>>,
}

impl Relay {
    pub(crate) async fn open(carrier: &Carrier, peer: SocketAddr) -> Result<(SocketAddr, Self)> {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
        let local = socket.local_addr()?;
        let relay = Self { socket, client: Arc::default(), peer, tap: Arc::default(), task: Mutex::new(None) };
        relay.carry_over(carrier)?;
        Ok((local, relay))
    }

    pub(crate) fn carry_over(&self, carrier: &Carrier) -> Result<()> {
        let (tx, mut rx) = mpsc::channel(32);
        let route = carrier.open(self.peer, self.socket.local_addr()?, tx)?;
        let (socket, client, tap, peer) = (self.socket.clone(), self.client.clone(), self.tap.clone(), self.peer);
        if let Some(old) = self.task.lock().unwrap().take() {
            old.abort();
        }
        let task = tokio::spawn(async move {
            let uplink = async {
                #[cfg(not(windows))]
                let mut packet = [0; MAX_DATAGRAM_SIZE + 1];
                #[cfg(windows)]
                let mut packet = crate::route::windows_relay_buffer();
                loop {
                    let (len, from) = socket.recv_from(&mut packet).await?;
                    if len <= MAX_DATAGRAM_SIZE && *client.get_or_init(|| from) == from {
                        tap.sent(len);
                        route.send(peer, &packet[..len]).await?;
                    }
                }
            };
            let downlink = async {
                while let Some((_, _, data)) = rx.recv().await {
                    tap.arrived();
                    if let Some(client) = client.get() {
                        socket.send_to(&data, client).await?;
                    }
                }
                Ok::<_, CoreError>(())
            };
            tokio::select! {
                result = uplink => result,
                result = downlink => result,
            }
        });
        *self.task.lock().unwrap() = Some(task.abort_handle());
        Ok(())
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().unwrap().take() {
            task.abort();
        }
    }
}

pub(crate) struct Failed(Mutex<Vec<(IpAddr, Instant)>>);

pub(crate) static FAILED: Failed = Failed::new();

impl Failed {
    pub(crate) const fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    pub(crate) fn add(&self, ip: IpAddr) {
        let mut failed = self.0.lock().unwrap();
        failed.retain(|(known, _)| *known != ip);
        if failed.len() >= FAILED_KEPT {
            failed.remove(0);
        }
        failed.push((ip, Instant::now()));
    }

    pub(crate) fn recall(&self) -> HashSet<IpAddr> {
        let mut failed = self.0.lock().unwrap();
        failed.retain(|(_, at)| at.elapsed() < FAILED_FOR);
        failed.iter().map(|(ip, _)| *ip).collect()
    }
}

pub(crate) fn failed_last(mut peers: Vec<SocketAddr>, failed: &HashSet<IpAddr>) -> Vec<SocketAddr> {
    peers.sort_by_key(|peer| failed.contains(&peer.ip()));
    peers
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Spare {
    pub(crate) lane: Lane,
    pub(crate) peer: SocketAddr,
    pub(crate) sni: Option<String>,
    pub(crate) scout: bool,
}

pub(crate) fn spare_order(
    current: &Spare,
    backups: &[Spare],
    mut listed: Vec<Spare>,
    failed: &HashSet<IpAddr>,
) -> Vec<Spare> {
    listed.sort_by_key(|spare| spare.lane != current.lane);
    let mut plan: Vec<Spare> = Vec::new();
    for spare in backups.iter().cloned().chain(listed) {
        let same = |known: &Spare| (known.lane, known.peer) == (spare.lane, spare.peer);
        if !same(current) && !plan.iter().any(same) {
            plan.push(spare);
        }
    }
    plan.sort_by_key(|spare| (spare.peer.ip() == current.peer.ip(), failed.contains(&spare.peer.ip())));
    plan.push(current.clone());
    plan
}

pub(crate) fn demoted_last<T>(known: Vec<(SocketAddr, T)>, failed: &HashSet<IpAddr>) -> (Vec<T>, Vec<T>) {
    let (last, first): (Vec<_>, Vec<_>) = known.into_iter().partition(|(peer, _)| failed.contains(&peer.ip()));
    let work = |known: Vec<(SocketAddr, T)>| known.into_iter().map(|(_, work)| work).collect();
    (work(first), work(last))
}

pub(crate) fn blames(old: &Spare, carried: &Spare, closed: bool, old_answers: bool) -> bool {
    old.peer.ip() != carried.peer.ip() && !closed && !old_answers
}

pub(crate) fn swap_scope(closed: bool, mut plan: Vec<Spare>) -> (Vec<Spare>, Duration) {
    if closed {
        plan.truncate(1);
        (plan, CLOSED_LIMIT)
    } else {
        (plan, SWAP_LIMIT)
    }
}

#[derive(Default)]
pub(crate) struct Swaps {
    count: usize,
    last: Option<Instant>,
}

impl Swaps {
    pub(crate) fn keep_watching(&mut self) -> bool {
        let now = Instant::now();
        let soon = self.last.replace(now).is_some_and(|last| now - last < SWAP_GAP);
        self.count += 1;
        !soon && self.count < MAX_SWAPS
    }

    pub(crate) fn count(&self) -> usize {
        self.count
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Repair {
    Swap,
    Leave,
}

pub(crate) fn repair_for(plain: bool, has_relay: bool) -> Repair {
    if !plain && has_relay { Repair::Swap } else { Repair::Leave }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use tokio::time::timeout;

    const LIMIT: Duration = Duration::from_millis(2_400);
    const LONG: Duration = Duration::from_secs(120);
    const DATA: usize = 120;

    fn peer(value: &str) -> SocketAddr {
        value.parse().unwrap()
    }

    fn spare(lane: Lane, address: &str) -> Spare {
        Spare { lane, peer: peer(address), sni: None, scout: false }
    }

    async fn traffic(tap: &Tap, every: Duration, dies: Duration) {
        let begun = Instant::now();
        loop {
            tap.sent(DATA);
            if begun.elapsed() < dies {
                tap.arrived();
            }
            sleep(every).await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_that_stops_answering_the_apps_is_noticed_in_a_few_seconds() {
        let tap = Tap::default();
        let begun = Instant::now();
        let dies = Duration::from_secs(20);
        tokio::select! {
            () = traffic(&tap, Duration::from_millis(300), dies) => unreachable!(),
            found = timeout(LONG, went_silent(&tap, LIMIT, || async {})) => assert!(found.is_ok()),
        }
        let took = begun.elapsed() - dies;
        assert!(took >= LIMIT && took <= Duration::from_secs(8), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn an_idle_route_is_never_asked_and_runs_no_timer() {
        let tap = Tap::default();
        let asked = Cell::new(0);
        let ask = || async { asked.set(asked.get() + 1) };
        let idle = async {
            loop {
                tap.sent(KEEPALIVE_LEN);
                sleep(Duration::from_secs(20)).await;
            }
        };
        let begun = Instant::now();
        tokio::select! {
            () = idle => unreachable!(),
            found = timeout(LONG, went_silent(&tap, LIMIT, ask)) => assert!(found.is_err()),
        }
        assert_eq!(asked.get(), 0);
        assert_eq!(begun.elapsed(), LONG);

        let watch = went_silent(&tap, LIMIT, ask);
        tokio::pin!(watch);
        let (done, real_wait) = tokio::sync::oneshot::channel::<()>();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            let _ = done.send(());
        });
        let begun = Instant::now();
        tokio::select! {
            () = &mut watch => unreachable!(),
            _ = real_wait => {}
        }
        assert_eq!(begun.elapsed(), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn a_healthy_busy_route_is_never_asked() {
        let tap = Tap::default();
        let asked = Cell::new(0);
        let ask = || async { asked.set(asked.get() + 1) };
        tokio::select! {
            () = traffic(&tap, Duration::from_millis(300), LONG * 2) => unreachable!(),
            found = timeout(LONG, went_silent(&tap, LIMIT, ask)) => assert!(found.is_err()),
        }
        assert_eq!(asked.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn one_lost_packet_or_the_last_packet_before_a_pause_is_not_silence() {
        let tap = Tap::default();
        let asked = Cell::new(0);
        let ask = || async { asked.set(asked.get() + 1) };
        let lonely = async {
            loop {
                tap.sent(DATA);
                sleep(Duration::from_secs(30)).await;
            }
        };
        tokio::select! {
            () = lonely => unreachable!(),
            found = timeout(LONG, went_silent(&tap, LIMIT, ask)) => assert!(found.is_err()),
        }
        assert_eq!(asked.get(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_server_on_a_working_route_costs_a_question_and_no_switch() {
        let tap = Tap::default();
        let asked = Cell::new(0);
        let ask = || async {
            asked.set(asked.get() + 1);
            sleep(Duration::from_millis(400)).await;
            tap.arrived();
        };
        let retries = async {
            loop {
                tap.sent(DATA);
                sleep(Duration::from_secs(1)).await;
            }
        };
        tokio::select! {
            () = retries => unreachable!(),
            found = timeout(Duration::from_secs(20), went_silent(&tap, LIMIT, ask)) => assert!(found.is_err()),
        }
        assert!(asked.get() >= 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_fresh_carrier_counts_only_when_something_comes_back_through_it() {
        let tap = Tap::default();
        tap.arrived();
        let begun = Instant::now();
        assert!(!carries(&tap, LIMIT, || async {}).await);
        assert!(begun.elapsed() >= LIMIT && begun.elapsed() < LIMIT + TICK * 2);

        let begun = Instant::now();
        let answer = || async {
            sleep(Duration::from_millis(700)).await;
            tap.arrived();
        };
        assert!(carries(&tap, LIMIT, answer).await);
        assert!(begun.elapsed() < Duration::from_secs(1), "{:?}", begun.elapsed());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_address_goes_to_the_end_and_is_forgiven_later() {
        let failed = Failed::new();
        assert!(failed.recall().is_empty());
        failed.add(peer("192.0.2.2:443").ip());
        failed.add(peer("192.0.2.2:8443").ip());
        let known = failed.recall();
        assert_eq!(known.len(), 1);
        let peers = ["192.0.2.2:443", "192.0.2.1:443", "192.0.2.2:4500", "192.0.2.3:443"].map(peer).to_vec();
        assert_eq!(
            failed_last(peers.clone(), &known),
            ["192.0.2.1:443", "192.0.2.3:443", "192.0.2.2:443", "192.0.2.2:4500"].map(peer),
        );
        assert_eq!(failed_last(peers.clone(), &HashSet::new()), peers);

        sleep(FAILED_FOR - Duration::from_secs(1)).await;
        assert_eq!(failed.recall().len(), 1);
        sleep(Duration::from_secs(1)).await;
        assert!(failed.recall().is_empty());

        for host in 0..=FAILED_KEPT as u8 {
            failed.add(IpAddr::from([192, 0, 2, host]));
        }
        let known = failed.recall();
        assert_eq!(known.len(), FAILED_KEPT);
        assert!(!known.contains(&IpAddr::from([192, 0, 2, 0])));
    }

    #[test]
    fn the_backups_of_the_race_come_first_and_the_failed_address_last() {
        let current = spare(Lane::H2V4, "192.0.2.1:443");
        let backups = [
            spare(Lane::H3Scout, "192.0.2.1:4500"),
            spare(Lane::H3Scout, "192.0.2.7:443"),
            spare(Lane::H2V4, "192.0.2.5:443"),
        ];
        let listed = vec![
            spare(Lane::H3Scout, "192.0.2.8:443"),
            spare(Lane::H2V4, "192.0.2.1:443"),
            spare(Lane::H2V4, "192.0.2.5:443"),
            spare(Lane::H2V4, "192.0.2.9:443"),
            spare(Lane::H2V4, "192.0.2.6:443"),
        ];
        let failed: HashSet<IpAddr> = [current.peer.ip(), peer("192.0.2.7:443").ip()].into();
        let plan: Vec<_> = spare_order(&current, &backups, listed, &failed)
            .into_iter().map(|spare| (spare.lane, spare.peer)).collect();
        assert_eq!(plan, [
            (Lane::H2V4, peer("192.0.2.5:443")),
            (Lane::H2V4, peer("192.0.2.9:443")),
            (Lane::H2V4, peer("192.0.2.6:443")),
            (Lane::H3Scout, peer("192.0.2.8:443")),
            (Lane::H3Scout, peer("192.0.2.7:443")),
            (Lane::H3Scout, peer("192.0.2.1:4500")),
            (Lane::H2V4, peer("192.0.2.1:443")),
        ]);
        assert_eq!(spare_order(&current, &[], Vec::new(), &failed), [current]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_one_way_sender_is_asked_about_more_and_more_rarely() {
        let tap = Tap::default();
        let asked = Cell::new(0);
        let ask = || async {
            asked.set(asked.get() + 1);
            sleep(Duration::from_millis(400)).await;
            tap.arrived();
        };
        let sender = async {
            loop {
                tap.sent(DATA);
                sleep(Duration::from_millis(500)).await;
            }
        };
        tokio::select! {
            () = sender => unreachable!(),
            found = timeout(Duration::from_secs(600), went_silent(&tap, LIMIT, ask)) => assert!(found.is_err()),
        }
        assert!((6..=16).contains(&asked.get()), "{}", asked.get());

        assert_eq!(next_pause(Duration::ZERO, LIMIT), LIMIT);
        assert_eq!(next_pause(LIMIT, LIMIT), LIMIT * 2);
        assert_eq!(next_pause(Duration::from_secs(40), LIMIT), LONGEST_PAUSE);
        assert_eq!(next_pause(LONGEST_PAUSE, LIMIT), LONGEST_PAUSE);
    }

    #[tokio::test(start_paused = true)]
    async fn real_traffic_ends_the_pause() {
        let tap = Tap::default();
        let begun = Instant::now();
        let alive = Duration::from_secs(300);
        let ask = || async {
            if begun.elapsed() < alive {
                tap.arrived();
            }
        };
        let apps = async {
            loop {
                tap.sent(DATA);
                if (Duration::from_secs(120)..alive).contains(&begun.elapsed()) {
                    tap.arrived();
                }
                sleep(Duration::from_millis(500)).await;
            }
        };
        tokio::select! {
            () = apps => unreachable!(),
            found = timeout(Duration::from_secs(600), went_silent(&tap, LIMIT, ask)) => assert!(found.is_ok()),
        }
        let took = begun.elapsed() - alive;
        assert!(took <= Duration::from_secs(8), "{took:?}");
    }

    #[test]
    fn an_address_counts_as_failed_only_when_another_address_carried_the_traffic() {
        let old = spare(Lane::H2V4, "192.0.2.1:443");
        let other = spare(Lane::H3Scout, "192.0.2.2:443");
        assert!(blames(&old, &other, false, false));
        assert!(!blames(&old, &other, false, true));
        assert!(!blames(&old, &other, true, false));
        assert!(!blames(&old, &old, false, false));
        assert!(!blames(&old, &spare(Lane::H3Scout, "192.0.2.1:4500"), false, false));
    }

    #[test]
    fn what_went_silent_is_kept_and_waits_behind_the_list() {
        let known = vec![(peer("192.0.2.1:443"), "saved"), (peer("192.0.2.2:443"), "sign"), (peer("192.0.2.1:4500"), "sign of it")];
        let failed: HashSet<IpAddr> = [peer("192.0.2.1:443").ip()].into();
        assert_eq!(demoted_last(known.clone(), &failed), (vec!["sign"], vec!["saved", "sign of it"]));
        assert_eq!(demoted_last(known.clone(), &HashSet::new()), (vec!["saved", "sign", "sign of it"], vec![]));
        let all: HashSet<IpAddr> = known.iter().map(|(peer, _)| peer.ip()).collect();
        assert_eq!(demoted_last(known.clone(), &all), (vec![], vec!["saved", "sign", "sign of it"]));
        let peers: Vec<_> = known.iter().map(|(peer, _)| *peer).collect();
        assert_eq!(failed_last(peers.clone(), &all), peers);
    }

    #[tokio::test(start_paused = true)]
    async fn watching_stops_after_three_swaps_or_two_within_a_minute() {
        let mut spread = Swaps::default();
        assert!(spread.keep_watching());
        sleep(SWAP_GAP).await;
        assert!(spread.keep_watching());
        sleep(SWAP_GAP * 10).await;
        assert!(!spread.keep_watching());
        assert_eq!(spread.count(), MAX_SWAPS);

        let mut quick = Swaps::default();
        assert!(quick.keep_watching());
        sleep(SWAP_GAP - Duration::from_secs(1)).await;
        assert!(!quick.keep_watching());
        assert_eq!(quick.count(), 2);
    }

    #[test]
    fn a_closed_carrier_gets_one_spare_and_four_seconds() {
        let plan = vec![spare(Lane::H2V4, "192.0.2.5:443"), spare(Lane::H3Scout, "192.0.2.8:443"), spare(Lane::H2V4, "192.0.2.1:443")];
        assert_eq!(swap_scope(true, plan.clone()), (plan[..1].to_vec(), Duration::from_secs(4)));
        assert_eq!(swap_scope(false, plan.clone()), (plan, Duration::from_secs(12)));
        assert_eq!(swap_scope(true, Vec::new()), (Vec::new(), Duration::from_secs(4)));
    }

    #[test]
    fn only_a_route_with_an_inner_wireguard_is_swapped() {
        assert_eq!(repair_for(false, true), Repair::Swap);
        assert_eq!(repair_for(true, false), Repair::Leave);
        assert_eq!(repair_for(true, true), Repair::Leave);
        assert_eq!(repair_for(false, false), Repair::Leave);
    }
}
