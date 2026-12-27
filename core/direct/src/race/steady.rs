// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

use route_support::direct_support::{serve_current, ForwarderGuard, TunnelExit, DIRECT_IDLE};
use std::sync::RwLock;
use tokio::time::{sleep, sleep_until, timeout_at};

use super::*;

const MOVES: usize = 6;
const WINDOW: Duration = Duration::from_secs(5 * 60);
const FIRST_REST: Duration = Duration::from_secs(10 * 60);
const LONGEST_REST: Duration = Duration::from_secs(60 * 60);
const SEARCH_LIMIT: Duration = Duration::from_secs(90);
const OPEN_LIMIT: Duration = Duration::from_secs(8);
const QUESTIONS: u32 = 10;
const QUESTION_GAP: Duration = Duration::from_secs(2);
const MAY_MISS: usize = 1;
const LAST: u32 = 3;
const SILENT_AFTER: usize = 3;

pub(super) struct Times {
    look: Duration,
    again: Duration,
    answer: Duration,
}

pub(super) const TIMES: Times = Times {
    look: Duration::from_secs(10),
    again: Duration::from_secs(10),
    answer: Duration::from_secs(4),
};

struct Restless {
    seen: u64,
    moves: VecDeque<Instant>,
    rest: Duration,
    rest_until: Option<Instant>,
}

impl Restless {
    fn new(total: u64) -> Self {
        Self { seen: total, moves: VecDeque::new(), rest: Duration::ZERO, rest_until: None }
    }

    fn due(&mut self, total: u64, now: Instant) -> bool {
        let fresh = total.saturating_sub(self.seen).min(MOVES as u64);
        self.seen = total;
        self.moves.extend((0..fresh).map(|_| now));
        while self.moves.len() > MOVES || self.moves.front().is_some_and(|at| now.duration_since(*at) >= WINDOW) {
            self.moves.pop_front();
        }
        self.moves.len() >= MOVES && self.rest_until.is_none_or(|until| now >= until)
    }

    fn rest(&mut self, now: Instant) -> Duration {
        self.rest = if self.rest.is_zero() { FIRST_REST } else { (self.rest * 2).min(LONGEST_REST) };
        self.rest_until = Some(now + self.rest);
        self.rest
    }
}

async fn endures<F: Future<Output = bool>>(ask: impl Fn() -> F) -> bool {
    let (ask, begun) = (&ask, Instant::now());
    let mut answers: FuturesUnordered<_> = (1..=QUESTIONS).map(|number| async move {
        sleep_until(begun + QUESTION_GAP * number).await;
        (number, ask().await)
    }).collect();
    let mut missed = 0;
    while let Some((number, answered)) = answers.next().await {
        if !answered {
            missed += 1;
            if missed > MAY_MISS || number > QUESTIONS - LAST {
                return false;
            }
        }
    }
    true
}

async fn web_answers(stack: &StackHandle, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    let mut asked: FuturesUnordered<_> = [[1, 1, 1, 1], [1, 0, 0, 1]].map(|server: [u8; 4]| {
        let stack = stack.clone();
        tokio::spawn(async move {
            let Ok(Ok(mut connection)) = timeout_at(until, stack.open_tcp(SocketAddr::from((server, 80)))).await else {
                return false;
            };
            let host = Ipv4Addr::from(server);
            let request = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            let mut head = Vec::new();
            if connection.send(request.into_bytes()).await.is_ok() {
                while head.len() < 5 {
                    let Ok(Some(chunk)) = timeout_at(until, connection.from_stack.recv()).await else { break };
                    head.extend_from_slice(&chunk);
                }
            }
            connection.close().await;
            head.starts_with(b"HTTP/")
        })
    }).into_iter().collect();
    while let Some(answer) = asked.next().await {
        if matches!(answer, Ok(true)) {
            return true;
        }
    }
    false
}

fn plan(backups: &[Spare], h3: Vec<Spare>, h2: Vec<Spare>, failed: &HashSet<IpAddr>) -> Vec<Spare> {
    let (mut h3, mut h2) = (h3.into_iter(), h2.into_iter());
    let listed = (0..LISTED_SPARES).flat_map(|_| [h3.next(), h2.next()]).flatten();
    let mut seen = HashSet::new();
    let mut plan: Vec<_> = backups.iter().cloned().chain(listed)
        .filter(|spare| matches!(spare.lane, Lane::H2V4 | Lane::H2V6 | Lane::H3Scout) && seen.insert((spare.lane as usize, spare.peer)))
        .collect();
    plan.sort_by_key(|spare| failed.contains(&spare.peer.ip()));
    plan
}

pub(super) fn candidates(net: &Cloudflare<'_>, names: &[String], backups: &[Spare]) -> Vec<Spare> {
    let Cloudflare { identity, options, .. } = *net;
    let saved = Saved::new(options, names)
        .map(|Saved { lane, peer, sni }| Spare { lane, peer, sni, scout: lane == Lane::H3Scout });
    let known: Vec<_> = backups.iter().cloned().chain(saved).collect();
    let h3 = if options.ip_scan.want_v4() {
        distinct_hosts(h3_peers(identity, options, IpScan::V4, None, true))
            .map(|peer| Spare { lane: Lane::H3Scout, peer, sni: None, scout: true }).collect()
    } else {
        Vec::new()
    };
    plan(&known, h3, listed_spares(net, names, Lane::WireGuardC6), &FAILED.recall())
}

pub(super) async fn search<T, F: Future<Output = Option<T>>>(
    plan: Vec<Spare>,
    prove: impl Fn(Spare) -> F,
) -> Option<T> {
    let tries = async {
        for spare in plan {
            let proven = prove(spare).await;
            if proven.is_some() {
                return proven;
            }
        }
        None
    };
    timeout(SEARCH_LIMIT, tries).await.ok().flatten()
}

pub(super) trait Carrying {
    fn ended(&mut self) -> impl Future<Output = Result<()>>;
}

pub(super) struct Held {
    carrier: Tunnel,
    _guard: ForwarderGuard,
    _idle: TunnelExit,
}

impl Carrying for Held {
    async fn ended(&mut self) -> Result<()> {
        join_outcome("Direct MASQUE carrier", (&mut self.carrier.task).await)
    }
}

pub(super) struct Proven<K> {
    spare: Spare,
    rtt: Duration,
    stack: StackHandle,
    line: K,
}

fn slowest(c6: Duration) -> Duration {
    (c6 * 3).max(c6 + Duration::from_millis(500))
}

pub(super) async fn prove(net: &Cloudflare<'_>, spare: Spare, c6: Duration) -> Option<Proven<Held>> {
    let Spare { lane, peer, ref sni, scout } = spare;
    let failed = |how: &str| record_log(format!("Direct probe {peer} {} beside WireGuard C6: {how}", lane.id()));
    let Ok(Ok(carrier)) = timeout(OPEN_LIMIT, net.open(peer, sni.as_deref(), scout)).await else {
        failed("did not open");
        return None;
    };
    let Some((_, rtt)) = measure(net, &carrier, QUICK.dns).await else {
        failed("carried nothing");
        return None;
    };
    if rtt > slowest(c6) {
        failed(&format!("too slow, {} ms", rtt.as_millis()));
        return None;
    }
    let (guard, stack, idle, _) = verify_plain(&carrier.stack, peer, rtt).await.ok()?;
    if !endures(|| web_answers(&stack, TIMES.answer)).await || carrier.task.is_finished() {
        failed("did not last");
        return None;
    }
    Some(Proven { spare, rtt, stack, line: Held { carrier, _guard: guard, _idle: idle } })
}

pub(super) struct Running<'a> {
    pub(super) peer: SocketAddr,
    pub(super) rtt: Duration,
    pub(super) stack: StackHandle,
    pub(super) tunnel: &'a mut TunnelExit,
    pub(super) stale: &'a mut bool,
}

async fn went_quiet(stack: &StackHandle, times: &Times) {
    loop {
        sleep(times.again).await;
        let (mut missed, mut arrived) = (0, stack.arrived());
        while !web_answers(stack, times.answer).await && stack.arrived() == std::mem::replace(&mut arrived, stack.arrived()) {
            missed += 1;
            if missed == SILENT_AFTER {
                return;
            }
        }
    }
}

fn record_move(from: (Lane, SocketAddr), to: (Lane, SocketAddr), rtt: Duration, why: &str) {
    let ((left, old), (lane, peer), ms) = (from, to, rtt.as_millis());
    record_log(format!(
        "Direct route switch: route moved from {} {old} to {} {peer} rtt_ms={ms}, {why}", left.id(), lane.id(),
    ));
    record_log(format!("Direct IP {peer} range selected {ms} {}", lane.id()));
    record_serving(lane.id(), peer, lane != Lane::WireGuardC6);
}

pub(super) async fn serve_c6<K: Carrying, F: Future<Output = Option<Proven<K>>>>(
    listen: SocketAddr,
    c6: Running<'_>,
    moves: impl Fn() -> u64,
    find: impl Fn() -> F,
    serves: impl Fn(bool),
    times: &Times,
) -> Result<()> {
    let Running { peer, rtt, stack, tunnel, stale } = c6;
    let c6 = (Lane::WireGuardC6, peer);
    let mut watch = Restless::new(moves());
    let current = Arc::new(RwLock::new(stack.clone()));
    let mut proxy = Box::pin(serve_current(listen, current.clone()));
    loop {
        let search = async {
            loop {
                while !watch.due(moves(), Instant::now()) || DIRECT_IDLE.load(Ordering::Relaxed) {
                    sleep(times.look).await;
                }
                if let Some(proven) = find().await {
                    return proven;
                }
                let rest = watch.rest(Instant::now());
                record_log(format!(
                    "Direct route switch: no steadier route than WireGuard C6 was found, it goes on; \
                     the next search is at least {} min away", rest.as_secs() / 60,
                ));
            }
        };
        let Proven { spare, rtt: new_rtt, stack: fresh, mut line } = tokio::select! {
            result = &mut *tunnel => {
                *stale = true;
                return join_outcome("Direct WireGuard C6", result);
            }
            result = &mut proxy => return result,
            proven = search => proven,
        };
        let new = (spare.lane, spare.peer);
        *current.write().unwrap() = fresh.clone();
        serves(false);
        record_move(c6, new, new_rtt, "a steadier one; open connections stay on the old one");

        let back = loop {
            let closed = tokio::select! {
                result = line.ended() => Some(result),
                () = went_quiet(&fresh, times) => None,
                result = &mut proxy => return result,
                _ = &mut *tunnel => break false,
            };
            let c6_answers = tokio::select! {
                answers = async { web_answers(&stack, times.answer).await || web_answers(&stack, times.answer).await } => answers,
                result = &mut proxy => return result,
            };
            if c6_answers {
                break true;
            }
            if let Some(result) = closed {
                return result;
            }
        };
        if !back {
            drop(stack);
            return tokio::select! {
                result = line.ended() => result,
                result = &mut proxy => result,
            };
        }
        FAILED.add(spare.peer.ip());
        *current.write().unwrap() = stack.clone();
        serves(true);
        record_move(new, c6, rtt, "because the new one did not last");
        watch.rest(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use route_support::direct_support::spawn_exit_stack;
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const MINUTE: Duration = Duration::from_secs(60);

    fn spare(lane: Lane, address: &str) -> Spare {
        Spare { lane, peer: address.parse().unwrap(), sni: None, scout: lane == Lane::H3Scout }
    }

    #[test]
    fn six_moves_in_five_minutes_start_one_search_and_each_rest_is_longer() {
        let begun = Instant::now();
        let mut watch = Restless::new(40);
        assert!(!watch.due(40, begun));
        for minute in 1..=5 {
            assert!(!watch.due(40 + u64::from(minute), begun + MINUTE * minute / 2), "{minute}");
        }
        let mut now = begun + MINUTE * 3;
        assert!(watch.due(46, now));

        let mut total = 46;
        for minutes in [10, 20, 40, 60, 60] {
            let rest = watch.rest(now);
            assert_eq!(rest, MINUTE * minutes);
            for _ in 0..minutes - 1 {
                now += MINUTE;
                total += 2;
                assert!(!watch.due(total, now), "it rests for {minutes} minutes");
            }
            now += MINUTE;
            total += 2;
            assert!(watch.due(total, now), "after {minutes} minutes");
        }
    }

    #[test]
    fn rare_moves_and_a_line_that_has_calmed_down_start_nothing() {
        let begun = Instant::now();
        let mut watch = Restless::new(0);
        for minute in 1..=60 {
            assert!(!watch.due(u64::from(minute), begun + MINUTE * minute));
        }
        let mut watch = Restless::new(0);
        assert!(watch.due(9, begun));
        watch.rest(begun);
        assert!(!watch.due(9, begun + MINUTE * 10));
        assert!(!watch.due(12, begun + MINUTE * 11));
    }

    async fn endures_when(answers: impl Fn(u32) -> bool) -> (bool, Duration, u32) {
        let (asked, begun) = (Cell::new(0), Instant::now());
        let lasted = endures(|| {
            asked.set(asked.get() + 1);
            let answer = answers(asked.get());
            async move {
                sleep(if answer { Duration::from_millis(200) } else { TIMES.answer }).await;
                answer
            }
        }).await;
        (lasted, begun.elapsed(), asked.get())
    }

    #[tokio::test(start_paused = true)]
    async fn a_route_must_answer_for_twenty_seconds() {
        let (lasted, took, asked) = endures_when(|_| true).await;
        assert!(lasted && asked == 10, "{asked}");
        assert!(took >= Duration::from_secs(20) && took < Duration::from_secs(21), "{took:?}");
        assert!(endures_when(|question| question != 4).await.0);
        assert!(!endures_when(|question| question != 2 && question != 5).await.0);
        for last in 8..=10 {
            assert!(!endures_when(|question| question != last).await.0, "{last}");
        }
        let (lasted, took, _) = endures_when(|question| question <= 2).await;
        assert!(!lasted && took < Duration::from_secs(13), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn the_search_takes_the_first_route_that_lasts_and_has_an_end() {
        let list = ["192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443"].map(|peer| spare(Lane::H3Scout, peer)).to_vec();
        let tried = RefCell::new(Vec::new());
        let found = search(list.clone(), |spare| {
            tried.borrow_mut().push(spare.peer);
            let good = tried.borrow().len() == 3;
            async move { endures_when(|question| good || question <= 2).await.0.then_some(spare.peer) }
        }).await;
        assert_eq!(found, Some(list[2].peer));

        let begun = Instant::now();
        let many = vec![list[0].clone(); 40];
        let found = search(many, |_| async {
            sleep(Duration::from_secs(12)).await;
            None::<()>
        }).await;
        assert!(found.is_none());
        assert_eq!(begun.elapsed(), SEARCH_LIMIT);
    }

    #[test]
    fn what_was_left_of_the_race_is_tried_first_and_what_failed_last() {
        let backups = [
            spare(Lane::XHope, "192.0.2.9:443"),
            spare(Lane::H2V4, "192.0.2.1:443"),
            spare(Lane::H3Scout, "192.0.2.2:443"),
        ];
        let h3 = ["192.0.2.2:443", "192.0.2.3:443", "192.0.2.4:443"].map(|peer| spare(Lane::H3Scout, peer)).to_vec();
        let h2 = ["192.0.2.1:443", "192.0.2.5:443"].map(|peer| spare(Lane::H2V4, peer)).to_vec();
        let order = |failed: &[&str]| -> Vec<String> {
            let failed = failed.iter().map(|ip| ip.parse().unwrap()).collect();
            plan(&backups, h3.clone(), h2.clone(), &failed).iter()
                .map(|spare| format!("{} {}", spare.lane.id(), spare.peer.ip())).collect()
        };
        assert_eq!(order(&[]), ["h2_v4 192.0.2.1", "h3_scout 192.0.2.2", "h3_scout 192.0.2.3", "h2_v4 192.0.2.5", "h3_scout 192.0.2.4"]);
        assert_eq!(order(&["192.0.2.1"]).last().unwrap(), "h2_v4 192.0.2.1");
    }

    const SHORT: Times = Times {
        look: Duration::from_millis(20),
        again: Duration::from_millis(50),
        answer: Duration::from_millis(400),
    };

    const A_WHILE: Duration = Duration::from_millis(1_500);

    struct Line(TunnelExit);

    impl Carrying for Line {
        async fn ended(&mut self) -> Result<()> {
            join_outcome("Direct MASQUE carrier", (&mut self.0).await)
        }
    }

    impl Drop for Line {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    struct FarLine {
        stack: StackHandle,
        tunnel: TunnelExit,
        silent: Arc<AtomicBool>,
    }

    fn far_answer(packet: &[u8], name: &str) -> Option<Vec<u8>> {
        let (ip, tcp) = packet.split_at_checked(20)?;
        let number = |at: usize| u32::from_be_bytes(tcp[at..at + 4].try_into().unwrap());
        let (seq, ack, flags) = (number(4), number(8), tcp[13]);
        let data = tcp.len() - usize::from(tcp[12] >> 4) * 4;
        let text = format!("HTTP/1.1 200 {name};");
        let (flags, seq, ack, body) = match flags {
            _ if flags & 0x04 != 0 => return None,
            _ if flags & 0x02 != 0 => (0x12, 1_000, seq.wrapping_add(1), ""),
            _ if data > 0 => (0x18, ack, seq.wrapping_add(data as u32), text.as_str()),
            _ if flags & 0x01 != 0 => (0x11, ack, seq.wrapping_add(1), ""),
            _ => return None,
        };
        let mut answer = vec![0x45, 0, 0, 40 + body.len() as u8, 0, 0, 0, 0, 64, 6, 0, 0];
        answer.extend_from_slice(&ip[16..20]);
        answer.extend_from_slice(&ip[12..16]);
        answer.extend_from_slice(&tcp[2..4]);
        answer.extend_from_slice(&tcp[..2]);
        answer.extend_from_slice(&seq.to_be_bytes());
        answer.extend_from_slice(&ack.to_be_bytes());
        answer.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        answer.extend_from_slice(body.as_bytes());
        Some(answer)
    }

    async fn far_line(name: &'static str) -> FarLine {
        let (inbound, packets) = mpsc::channel(256);
        let (outbound, mut sent) = mpsc::channel::<Vec<u8>>(256);
        let stack = spawn_exit_stack("10.9.0.2", "", 1280, packets, outbound).unwrap();
        let silent = Arc::new(AtomicBool::new(false));
        let cut = silent.clone();
        let tunnel = tokio::spawn(async move {
            while let Some(packet) = sent.recv().await {
                if let Some(answer) = far_answer(&packet, name).filter(|_| !cut.load(Ordering::Relaxed)) {
                    let _ = inbound.send(answer).await;
                }
            }
            Ok(())
        });
        FarLine { stack, tunnel, silent }
    }

    struct App(TcpStream);

    impl App {
        async fn open(listen: SocketAddr) -> std::io::Result<Self> {
            let mut socket = TcpStream::connect(listen).await?;
            socket.write_all(&[5, 1, 0]).await?;
            socket.read_exact(&mut [0; 2]).await?;
            socket.write_all(&[5, 1, 0, 1, 1, 1, 1, 1, 0, 80]).await?;
            socket.read_exact(&mut [0; 10]).await?;
            Ok(Self(socket))
        }

        async fn line(&mut self) -> Option<String> {
            self.0.write_all(b"?").await.ok()?;
            let mut text = Vec::new();
            while text.last() != Some(&b';') {
                text.push(timeout(Duration::from_secs(5), self.0.read_u8()).await.ok()?.ok()?);
            }
            String::from_utf8(text).unwrap().trim_end_matches(';').rsplit(' ').next().map(str::to_owned)
        }
    }

    async fn line_of_a_new_app(listen: SocketAddr) -> Option<String> {
        App::open(listen).await.ok()?.line().await
    }

    async fn new_apps_reach(listen: SocketAddr, name: &str) {
        let reached = async {
            while line_of_a_new_app(listen).await.as_deref() != Some(name) {
                sleep(Duration::from_millis(20)).await;
            }
        };
        timeout(Duration::from_secs(10), reached).await.unwrap_or_else(|_| panic!("new connections never reached {name}"));
    }

    #[test]
    fn a_much_slower_route_is_no_better_one() {
        assert_eq!(slowest(Duration::from_millis(90)), Duration::from_millis(590));
        assert_eq!(slowest(Duration::from_millis(400)), Duration::from_millis(1_200));
    }

    fn free_port() -> SocketAddr {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
    }

    fn proven(line: FarLine) -> Proven<Line> {
        let FarLine { stack, tunnel, .. } = line;
        Proven { spare: spare(Lane::H3Scout, "192.0.2.77:443"), rtt: Duration::from_millis(80), stack, line: Line(tunnel) }
    }

    async fn session<F: Future<Output = Option<Proven<Line>>>, S: Future<Output = ()>>(
        c6: &mut FarLine,
        moves: &AtomicU64,
        find: impl Fn() -> F,
        serves: impl Fn(bool),
        scene: impl FnOnce(SocketAddr) -> S,
    ) -> (Option<Result<()>>, bool) {
        let listen = free_port();
        let mut stale = false;
        let running = Running {
            peer: "192.0.2.6:500".parse().unwrap(), rtt: Duration::from_millis(90),
            stack: c6.stack.clone(), tunnel: &mut c6.tunnel, stale: &mut stale,
        };
        let ended = tokio::select! {
            result = serve_c6(listen, running, || moves.load(Ordering::Relaxed), find, serves, &SHORT) => Some(result),
            () = async { new_apps_reach(listen, "c6").await; scene(listen).await } => None,
            () = sleep(Duration::from_secs(20)) => panic!("the scene never ended"),
        };
        (ended, stale)
    }

    #[tokio::test]
    async fn a_proven_route_takes_the_new_connections_and_the_open_ones_stay() {
        let (mut c6, next) = (far_line("c6").await, RefCell::new(Some(far_line("masque").await)));
        let (moves, told) = (AtomicU64::new(3), RefCell::new(Vec::new()));
        let (ended, stale) = session(
            &mut c6, &moves,
            || async { next.borrow_mut().take().map(proven) },
            |serves| told.borrow_mut().push(serves),
            |listen| {
                let moves = &moves;
                async move {
                    let mut old = App::open(listen).await.unwrap();
                    assert_eq!(old.line().await.as_deref(), Some("c6"));
                    moves_by(moves, 6);
                    new_apps_reach(listen, "masque").await;
                    assert_eq!(old.line().await.as_deref(), Some("c6"), "an open connection stays where it is");
                    sleep(A_WHILE).await;
                    assert_eq!(old.line().await.as_deref(), Some("c6"), "C6 stays open behind the new route");
                    assert_eq!(line_of_a_new_app(listen).await.as_deref(), Some("masque"));
                }
            },
        ).await;
        assert!(ended.is_none() && !stale);
        assert_eq!(*told.borrow(), [false]);
        assert!(!c6.tunnel.is_finished());
    }

    fn moves_by(moves: &AtomicU64, more: u64) {
        moves.fetch_add(more, Ordering::Relaxed);
    }

    #[tokio::test]
    async fn c6_goes_on_untouched_during_a_search_that_finds_nothing() {
        let mut c6 = far_line("c6").await;
        let (moves, searches) = (AtomicU64::new(0), Cell::new(0));
        let (ended, stale) = session(
            &mut c6, &moves,
            || async {
                searches.set(searches.get() + 1);
                sleep(Duration::from_millis(400)).await;
                None
            },
            |_| panic!("nothing changes"),
            |listen| {
                let (moves, searches) = (&moves, &searches);
                async move {
                    let mut old = App::open(listen).await.unwrap();
                    moves_by(moves, 5);
                    sleep(Duration::from_millis(100)).await;
                    assert_eq!(searches.get(), 0);
                    moves_by(moves, 1);
                    for _ in 0..20 {
                        assert_eq!(old.line().await.as_deref(), Some("c6"));
                        assert_eq!(line_of_a_new_app(listen).await.as_deref(), Some("c6"));
                        sleep(Duration::from_millis(40)).await;
                    }
                    moves_by(moves, 20);
                    sleep(Duration::from_millis(200)).await;
                    assert_eq!(searches.get(), 1);
                }
            },
        ).await;
        assert!(ended.is_none() && !stale);
        assert!(!c6.tunnel.is_finished());
    }

    #[tokio::test]
    async fn c6_that_dies_during_the_search_ends_the_session_as_before() {
        let mut c6 = far_line("c6").await;
        let (moves, searching) = (AtomicU64::new(0), Cell::new(false));
        let kill = c6.tunnel.abort_handle();
        let (ended, stale) = session(
            &mut c6, &moves,
            || async {
                searching.set(true);
                std::future::pending().await
            },
            |_| panic!("nothing changes"),
            |_| {
                let (moves, searching) = (&moves, &searching);
                async move {
                    moves_by(moves, 6);
                    while !searching.get() {
                        sleep(Duration::from_millis(10)).await;
                    }
                    kill.abort();
                    sleep(Duration::from_secs(5)).await;
                }
            },
        ).await;
        assert!(matches!(ended, Some(Err(_))) && stale, "{ended:?}");
        assert!(searching.get());
    }

    #[tokio::test]
    async fn a_new_route_that_dies_gives_way_to_c6_again_and_no_app_is_refused() {
        for closes in [true, false] {
            let next = far_line("masque").await;
            let (kill, silent) = (next.tunnel.abort_handle(), next.silent.clone());
            let (mut c6, next) = (far_line("c6").await, RefCell::new(Some(next)));
            let (moves, told) = (AtomicU64::new(0), RefCell::new(Vec::new()));
            let (ended, _) = session(
                &mut c6, &moves,
                || async { next.borrow_mut().take().map(proven) },
                |serves| told.borrow_mut().push(serves),
                |listen| {
                    let moves = &moves;
                    async move {
                        moves_by(moves, 6);
                        while App::open(listen).await.expect("refused during the change").line().await.as_deref() != Some("masque") {}
                        sleep(A_WHILE).await;
                        if closes { kill.abort() } else { silent.store(true, Ordering::Relaxed) }
                        new_apps_reach(listen, "c6").await;
                        sleep(A_WHILE).await;
                        assert_eq!(line_of_a_new_app(listen).await.as_deref(), Some("c6"));
                    }
                },
            ).await;
            assert!(ended.is_none(), "closes={closes} {ended:?}");
            assert_eq!(*told.borrow(), [false, true], "closes={closes}");
        }
    }

    #[tokio::test]
    async fn after_the_change_only_the_new_route_can_end_the_session() {
        let next = far_line("masque").await;
        let kill_next = next.tunnel.abort_handle();
        let (mut c6, next) = (far_line("c6").await, RefCell::new(Some(next)));
        let (moves, kill_c6) = (AtomicU64::new(0), c6.tunnel.abort_handle());
        let (ended, stale) = session(
            &mut c6, &moves,
            || async { next.borrow_mut().take().map(proven) },
            |_| {},
            |listen| {
                let moves = &moves;
                async move {
                    moves_by(moves, 6);
                    new_apps_reach(listen, "masque").await;
                    kill_c6.abort();
                    sleep(Duration::from_millis(200)).await;
                    assert_eq!(line_of_a_new_app(listen).await.as_deref(), Some("masque"));
                    kill_next.abort();
                    sleep(Duration::from_secs(5)).await;
                }
            },
        ).await;
        assert!(matches!(ended, Some(Err(_))) && !stale, "{ended:?}");
    }
}
