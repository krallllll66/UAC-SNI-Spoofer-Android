// UAC Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover UAC Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use futures::stream::{FuturesUnordered, StreamExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

use crate::aethernoize::{self, AetherNoizeConfig};
use crate::error::{AetherError, Result};
use rand::{Rng, RngCore};

pub(crate) const DIRECT_CORE: bool = cfg!(all(feature = "direct-support", not(feature = "pow")));
pub static DIRECT_IDLE: AtomicBool = AtomicBool::new(false);

const TIMER_TICK: Duration = Duration::from_millis(250);
const MAX_PACKET: usize = 65536;
const VERIFY_RETRY_DELAYS: [Duration; 2] = [
    Duration::from_millis(750),
    Duration::from_millis(2_000),
];
const FRESH_FLOW_AT: [Duration; 3] = [
    Duration::from_millis(1_000),
    Duration::from_millis(2_500),
    Duration::from_millis(5_000),
];

const WG_MSG_TYPE_MIN: u8 = 1;
const WG_MSG_TYPE_MAX: u8 = 4;

const MAX_TRANSIENT_RECV_ERRORS: u32 = 64;
const TRANSIENT_RECV_BACKOFF: Duration = Duration::from_millis(50);

pub fn is_transient_socket_error(error: &std::io::Error) -> bool {
    use std::io::ErrorKind;

    matches!(
        error.kind(),
        ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
    )
}

struct TaskGuard(Vec<tokio::task::AbortHandle>);

impl Drop for TaskGuard {
    fn drop(&mut self) {
        for handle in self.0.drain(..) {
            handle.abort();
        }
    }
}

fn inject_client_id(pkt: &mut [u8], client_id: &[u8; 3]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[0] < WG_MSG_TYPE_MIN || pkt[0] > WG_MSG_TYPE_MAX {
        return;
    }
    pkt[1..4].copy_from_slice(client_id);
}

fn strip_client_id(pkt: &mut [u8]) {
    if pkt.len() < 4 {
        return;
    }
    if pkt[0] < WG_MSG_TYPE_MIN || pkt[0] > WG_MSG_TYPE_MAX {
        return;
    }
    pkt[1..4].copy_from_slice(&[0u8; 3]);
}

const HELLO_LEN: usize = 148;
const HELLO_ANSWER_LEN: usize = 92;
const COOKIE_LEN: usize = 64;
const SESSION_MARK: u8 = 0xC0;

struct Wire {
    client_id: [u8; 3],
    tag: Option<AtomicU32>,
}

impl Wire {
    fn new(client_id: [u8; 3], profile: &AetherNoizeConfig) -> Arc<Self> {
        Arc::new(Self { client_id, tag: profile.session_form.then(|| AtomicU32::new(0)) })
    }

    fn seal(&self, packet: &[u8]) -> Vec<u8> {
        let mut packet = packet.to_vec();
        let Some(tag) = &self.tag else {
            inject_client_id(&mut packet, &self.client_id);
            return packet;
        };
        if packet.len() < 32 || !(WG_MSG_TYPE_MIN..=WG_MSG_TYPE_MAX).contains(&packet[0]) {
            return packet;
        }
        let hello = packet[0] == 1 && packet.len() == HELLO_LEN;
        packet[0] |= SESSION_MARK;
        packet[7] = packet[4];
        packet[1..5].copy_from_slice(&tag.load(Ordering::Relaxed).to_be_bytes());
        if hello {
            let mut rng = rand::thread_rng();
            if packet[132..].iter().all(|byte| *byte == 0) {
                rng.fill_bytes(&mut packet[132..]);
            }
            packet.resize(HELLO_LEN + rng.gen_range(22..=142), 0);
            rng.fill_bytes(&mut packet[HELLO_LEN..]);
        }
        packet
    }

    fn begins_session(&self, packet: &[u8]) -> bool {
        self.tag.is_some() && packet.first() == Some(&(SESSION_MARK | 2))
    }

    fn open<'a>(&self, tunn: &mut Tunn, packet: &mut [u8], out: &'a mut [u8]) -> TunnResult<'a> {
        let Some(tag) = &self.tag else {
            strip_client_id(packet);
            return tunn.decapsulate(None, packet, out);
        };
        let kind = packet.first().map_or(0, |first| first ^ SESSION_MARK);
        if packet.len() < 32 || !(WG_MSG_TYPE_MIN..=WG_MSG_TYPE_MAX).contains(&kind) {
            return TunnResult::Err(WireGuardError::InvalidPacket);
        }
        let given = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
        packet[0] = kind;
        packet[4] = packet[7];
        packet[1..4].fill(0);
        packet[7] = 0;
        let length = match kind {
            1 => HELLO_LEN,
            2 => HELLO_ANSWER_LEN,
            3 => COOKIE_LEN,
            _ => packet.len(),
        };
        let result = tunn.decapsulate(None, &packet[..length.min(packet.len())], out);
        if kind == 2 && !matches!(result, TunnResult::Err(_)) {
            tag.store(given, Ordering::Relaxed);
        }
        result
    }
}

#[derive(Clone)]
pub struct WgConfig {
    pub local_private_key: [u8; 32],
    pub peer_public_key: [u8; 32],
    pub peer_endpoint: SocketAddr,
    pub local_ipv4: Ipv4Addr,
    pub local_ipv6: Ipv6Addr,
    pub client_id: [u8; 3],
    pub preshared_key: Option<[u8; 32]>,
    pub persistent_keepalive: Option<u16>,
    pub aethernoize: Arc<AetherNoizeConfig>,
}

pub struct WgTunnel {
    tunn: Arc<Mutex<Box<Tunn>>>,
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    pub obf_sent: Arc<Mutex<bool>>,
    pub aethernoize: Arc<AetherNoizeConfig>,
    wire: Arc<Wire>,
    pub local_ipv4: Ipv4Addr,
}

pub struct EstablishedSession {
    pub verified_ipv4_mtu: Option<usize>,
    tunn: Arc<Mutex<Box<Tunn>>>,
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    wire: Arc<Wire>,
}

async fn open_port(peer: SocketAddr) -> Result<UdpSocket> {
    let sock = UdpSocket::bind(if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
    crate::platform::protect_socket(&sock)?;
    #[cfg(windows)]
    crate::underlay::bind(&sock, peer.ip())?;
    sock.connect(peer).await?;
    Ok(sock)
}

struct Path(StdMutex<PathState>);

struct PathState {
    sock: Arc<UdpSocket>,
    last_valid: Instant,
    asked: Option<Instant>,
    searching: bool,
    greetings: VecDeque<[u8; 4]>,
}

impl Path {
    fn new(sock: Arc<UdpSocket>) -> Arc<Self> {
        let state =
            PathState { sock, last_valid: Instant::now(), asked: None, searching: false, greetings: VecDeque::new() };
        Arc::new(Self(StdMutex::new(state)))
    }

    fn sock(&self) -> Arc<UdpSocket> {
        self.0.lock().unwrap().sock.clone()
    }

    fn sock_to_ask(&self) -> Arc<UdpSocket> {
        let mut state = self.0.lock().unwrap();
        state.asked.get_or_insert_with(Instant::now);
        state.sock.clone()
    }

    fn answered(&self, sock: &Arc<UdpSocket>) {
        let (silent, new_port) = {
            let mut state = self.0.lock().unwrap();
            let silent = state.last_valid.elapsed();
            state.last_valid = Instant::now();
            state.asked = None;
            if !std::mem::take(&mut state.searching) {
                return;
            }
            let new_port = !Arc::ptr_eq(&state.sock, sock);
            if new_port {
                state.sock = sock.clone();
            }
            (silent, new_port)
        };
        if new_port {
            PORT_MOVES.fetch_add(1, Ordering::Relaxed);
        }
        crate::ffi::record_log(rescue_line(silent, new_port));
    }

    fn greets(&self, hello: &[u8]) {
        let mut state = self.0.lock().unwrap();
        if state.greetings.len() > NEW_PORTS {
            state.greetings.pop_front();
        }
        state.greetings.push_back(hello[4..8].try_into().expect("four bytes"));
    }

    fn takes_session(&self, answer: &[u8]) -> bool {
        let state = self.0.lock().unwrap();
        state.searching || !state.greetings.iter().any(|index| answer.get(8..12) == Some(&index[..]))
    }

    fn idle(&self) -> Duration {
        self.0.lock().unwrap().last_valid.elapsed()
    }
}

static PORT_MOVES: AtomicU64 = AtomicU64::new(0);

pub fn port_moves() -> u64 {
    PORT_MOVES.load(Ordering::Relaxed)
}

fn rescue_line(silent: Duration, new_port: bool) -> String {
    let port = if new_port { "goes on from a new port" } else { "the same port answers again" };
    format!("WireGuard C6 kept alive: {:.1} s of silence, {port}", silent.as_secs_f32())
}

struct Questions {
    local: Ipv4Addr,
    state: StdMutex<QuestionState>,
}

struct QuestionState {
    asked: usize,
    open: VecDeque<(Vec<u8>, Instant)>,
    answer_time: Duration,
}

impl QuestionState {
    fn learn(&mut self, took: Duration) {
        let took = took.min(Questions::MOST_PATIENCE / Questions::PATIENCE);
        self.answer_time = took.max((self.answer_time + took) / 2);
    }
}

impl Questions {
    const OPEN: usize = 32;
    const PATIENCE: u32 = 2;
    const MOST_PATIENCE: Duration = Duration::from_millis(1_600);

    fn new(local: Ipv4Addr) -> Arc<Self> {
        let state = QuestionState { asked: 0, open: VecDeque::new(), answer_time: Duration::ZERO };
        Arc::new(Self { local, state: StdMutex::new(state) })
    }

    fn next(&self) -> Vec<u8> {
        let mut state = self.state.lock().unwrap();
        state.asked = state.asked.wrapping_add(1);
        let question = match state.asked % 4 {
            1 => build_ping(self.local, Ipv4Addr::new(1, 1, 1, 1)),
            2 => build_dns_probe_to(self.local, Ipv4Addr::new(9, 9, 9, 9)),
            3 => build_dns_probe_to(self.local, Ipv4Addr::new(1, 1, 1, 1)),
            _ => build_ping(self.local, Ipv4Addr::new(8, 8, 8, 8)),
        };
        if state.open.len() == Self::OPEN {
            state.open.pop_front();
        }
        state.open.push_back((question.clone(), Instant::now()));
        question
    }

    fn answered_by(&self, packet: &[u8]) -> bool {
        let mut state = self.state.lock().unwrap();
        let answers = |question: &[u8]| matches_dns_probe(packet, question) || matches_ping(packet, question);
        let Some(at) = state.open.iter().position(|(question, _)| answers(question)) else { return false };
        let (_, asked) = state.open.remove(at).expect("it was just found");
        state.learn(asked.elapsed());
        true
    }

    fn patience(&self) -> Duration {
        (self.state.lock().unwrap().answer_time * Self::PATIENCE).min(Self::MOST_PATIENCE)
    }
}

struct Receiver {
    tunn: Arc<Mutex<Box<Tunn>>>,
    wire: Arc<Wire>,
    path: Arc<Path>,
    questions: Arc<Questions>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    received: Arc<AtomicU64>,
}

impl Receiver {
    async fn run(&self, sock: Arc<UdpSocket>) {
        let mut buf = vec![0u8; MAX_PACKET];
        let mut tmp = vec![0u8; MAX_PACKET];
        let mut transient_errors = 0u32;
        loop {
            match sock.recv(&mut buf).await {
                Ok(n) => {
                    transient_errors = 0;
                    let mut tunn = self.tunn.lock().await;
                    if self.wire.begins_session(&buf[..n]) && !self.path.takes_session(&buf[..n]) {
                        continue;
                    }
                    let opened = self.wire.open(&mut tunn, &mut buf[..n], &mut tmp);
                    if !matches!(opened, TunnResult::Err(_)) {
                        self.received.fetch_add(1, Ordering::Relaxed);
                    }
                    match opened {
                        TunnResult::Done => {
                            self.path.answered(&sock);
                        }
                        TunnResult::Err(e) => {
                            log::trace!("decapsulate error: {e:?}");
                        }
                        TunnResult::WriteToNetwork(pkt) => {
                            self.path.answered(&sock);
                            let pkt_vec = self.wire.seal(pkt);
                            drop(tunn);
                            let _ = sock.send(&pkt_vec).await;
                        }
                        TunnResult::WriteToTunnelV4(pkt, _)
                        | TunnResult::WriteToTunnelV6(pkt, _) => {
                            self.path.answered(&sock);
                            if self.questions.answered_by(pkt) {
                                continue;
                            }
                            let pkt_vec = pkt.to_vec();
                            drop(tunn);
                            let _ = self.inbound_tx.send(pkt_vec).await;
                        }
                    }
                }
                Err(e) => {
                    if is_transient_socket_error(&e) {
                        transient_errors += 1;
                        if transient_errors > MAX_TRANSIENT_RECV_ERRORS {
                            log::error!(
                                "recv error: {e}; giving up after {transient_errors} consecutive transient failures"
                            );
                            break;
                        }
                        log::debug!(
                            "transient recv error: {e}; keeping the tunnel and retrying"
                        );
                        tokio::time::sleep(TRANSIENT_RECV_BACKOFF).await;
                        continue;
                    }
                    log::error!("recv error: {e}");
                    break;
                }
            }
        }
    }
}

const ASK_AFTER: Duration = Duration::from_millis(750);
const ASK_AGAIN_AFTER: Duration = Duration::from_millis(450);
const NEW_PORT_AFTER: Duration = Duration::from_millis(1_250);
const HELLO_AFTER: Duration = Duration::from_millis(700);
const NEXT_PORT_AFTER: Duration = Duration::from_millis(550);
const NEW_PORTS: usize = 6;
const SLOW_PACE: u32 = 4;

struct Keeper {
    receiver: Arc<Receiver>,
    peer: SocketAddr,
    profile: Arc<AetherNoizeConfig>,
    silence: Option<Instant>,
    turn: Option<Instant>,
    asked: Instant,
    opened: usize,
    greeted: bool,
    hello: bool,
    newest_first: bool,
    ticked: Instant,
    ports: Vec<(Arc<UdpSocket>, TaskGuard)>,
}

impl Keeper {
    const GAP: Duration = Duration::from_secs(2);

    fn new(receiver: Arc<Receiver>, peer: SocketAddr, profile: Arc<AetherNoizeConfig>) -> Self {
        Self {
            receiver, peer, profile, silence: None, turn: None, asked: Instant::now(), opened: 0, greeted: false,
            hello: false, newest_first: false, ticked: Instant::now(), ports: Vec::new(),
        }
    }

    async fn tick(&mut self, buffer: &mut [u8]) {
        let silence = self.receiver.path.0.lock().unwrap().asked;
        if silence != self.silence {
            (self.silence, self.turn, self.opened, self.hello) = (silence, None, 0, false);
        }
        if std::mem::replace(&mut self.ticked, Instant::now()).elapsed() > Self::GAP {
            self.turn = None;
        }
        let Some(since) = silence else { return };
        let Some(turn) = self.turn else {
            if since.elapsed() >= ASK_AFTER {
                self.turn = Some(Instant::now());
                self.ask(buffer).await;
            }
            return;
        };
        let pace = if self.opened < NEW_PORTS { 1 } else { SLOW_PACE };
        let greets = self.opened > 0 && !self.greeted;
        let wait = if greets { HELLO_AFTER } else if self.opened > 0 { NEXT_PORT_AFTER } else { NEW_PORT_AFTER };
        let patience = if self.hello { Duration::ZERO } else { self.receiver.questions.patience() };
        if turn.elapsed() < (wait * pace).max(patience) {
            if self.asked.elapsed() >= ASK_AGAIN_AFTER * pace {
                self.ask(buffer).await;
            }
            return;
        }
        self.turn = Some(Instant::now());
        if !greets {
            match open_port(self.peer).await {
                Ok(sock) => self.search_on(Arc::new(sock)).await,
                Err(e) => log::debug!("[wg] no new port: {e}"),
            }
        }
        self.ask(buffer).await;
        let lost = self.opened > 0 && !self.greeted && self.receiver.tunn.lock().await.stats().0.is_none();
        if greets || lost {
            (self.greeted, self.hello) = (true, true);
            self.greet(buffer).await;
        }
    }

    fn newest(&self) -> Option<Arc<UdpSocket>> {
        self.ports.last().filter(|_| self.opened > 0).map(|(sock, _)| sock.clone())
    }

    async fn ask(&mut self, buffer: &mut [u8]) {
        self.asked = Instant::now();
        self.newest_first = !self.newest_first;
        let Receiver { tunn, wire, path, questions, .. } = &*self.receiver;
        for number in 0..4 {
            let newest = (number < 2) == self.newest_first;
            let mut tunn = tunn.lock().await;
            let Some(sock) = (if newest { self.newest() } else { Some(path.sock()) }) else { continue };
            if let Err(e) = send_dataplane_probe(&sock, &mut tunn, wire, &questions.next(), buffer).await {
                log::trace!("[wg] question not sent: {e}");
            }
        }
    }

    async fn search_on(&mut self, sock: Arc<UdpSocket>) {
        aethernoize::apply_obfuscation(&sock, self.peer, &self.profile).await;
        let present = {
            let mut state = self.receiver.path.0.lock().unwrap();
            if state.asked != self.silence {
                return;
            }
            state.searching = true;
            state.sock.clone()
        };
        self.opened += 1;
        self.greeted = false;
        log::debug!("[wg] {} is silent; trying a new port ({}/{NEW_PORTS})", self.peer, self.opened);
        let (receiver, listening) = (self.receiver.clone(), sock.clone());
        let task = tokio::spawn(async move { receiver.run(listening).await });
        if self.ports.len() == NEW_PORTS {
            let old = self.ports.iter().position(|(port, _)| !Arc::ptr_eq(port, &present)).unwrap_or(0);
            self.ports.remove(old);
        }
        self.ports.push((sock, TaskGuard(vec![task.abort_handle()])));
    }

    async fn greet(&self, buffer: &mut [u8]) {
        let Some(sock) = self.newest() else { return };
        let mut tunn = self.receiver.tunn.lock().await;
        if !self.receiver.path.0.lock().unwrap().searching {
            return;
        }
        if let TunnResult::WriteToNetwork(hello) = tunn.format_handshake_initiation(buffer, true) {
            self.receiver.path.greets(hello);
            let mut hello = self.receiver.wire.seal(hello);
            hello[1..5].fill(0);
            let _ = sock.send(&hello).await;
        }
    }
}

impl WgTunnel {
    pub async fn new(cfg: WgConfig, inbound_tx: mpsc::Sender<Vec<u8>>) -> Result<Self> {
        let sock = open_port(cfg.peer_endpoint).await?;

        let local_secret = StaticSecret::from(cfg.local_private_key);
        let peer_public = PublicKey::from(cfg.peer_public_key);
        let preshared = cfg.preshared_key;

        let tunn = Tunn::new(
            local_secret,
            peer_public,
            preshared,
            cfg.persistent_keepalive,
            0,
            None,
        )
        .map_err(|e| AetherError::Other(format!("wireguard tunnel init: {e}")))?;

        Ok(Self {
            tunn: Arc::new(Mutex::new(Box::new(tunn))),
            sock: Arc::new(sock),
            peer: cfg.peer_endpoint,
            inbound_tx,
            obf_sent: Arc::new(Mutex::new(false)),
            aethernoize: cfg.aethernoize.clone(),
            wire: Wire::new(cfg.client_id, &cfg.aethernoize),
            local_ipv4: cfg.local_ipv4,
        })
    }

    pub fn from_established(
        session: EstablishedSession,
        aethernoize: Arc<AetherNoizeConfig>,
        inbound_tx: mpsc::Sender<Vec<u8>>,
        local_ipv4: Ipv4Addr,
    ) -> Self {
        Self {
            tunn: session.tunn,
            sock: session.sock,
            peer: session.peer,
            inbound_tx,
            obf_sent: Arc::new(Mutex::new(true)),
            aethernoize,
            wire: session.wire,
            local_ipv4,
        }
    }

    pub async fn run(self, mut outbound_rx: mpsc::Receiver<Vec<u8>>) -> Result<()> {
        let sock = self.sock.clone();
        let path = Path::new(self.sock.clone());
        let path_w = path.clone();
        let path_t = path.clone();
        let path_h = path.clone();
        let tunn_w = self.tunn.clone();
        let tunn_t = self.tunn.clone();
        let tunn_h = self.tunn.clone();
        let obf_sent = self.obf_sent.clone();
        let post_hs_junk_sent = Arc::new(AtomicBool::new(false));
        let aethernoize = self.aethernoize.clone();
        let aethernoize_t = self.aethernoize.clone();
        let wire_w = self.wire.clone();
        let wire_t = self.wire.clone();
        let wire_h = self.wire.clone();
        let peer = self.peer;
        let local_ipv4 = self.local_ipv4;

        let started = Instant::now();
        let received = Arc::new(AtomicU64::new(0));
        let received_h = received.clone();
        let questions = Questions::new(local_ipv4);
        let receiver = Arc::new(Receiver {
            tunn: self.tunn.clone(), wire: self.wire.clone(), path, questions: questions.clone(),
            inbound_tx: self.inbound_tx.clone(), received,
        });
        let mut keeper =
            self.wire.tag.is_some().then(|| Keeper::new(receiver.clone(), peer, self.aethernoize.clone()));

        let recv_task = tokio::spawn(async move {
            receiver.run(sock.clone()).await;
            if !Arc::ptr_eq(&receiver.path.sock(), &sock) {
                std::future::pending::<()>().await;
            }
        });

        let send_task = tokio::spawn(async move {
            let mut out_buf = vec![0u8; MAX_PACKET];
            while let Some(ip_packet) = outbound_rx.recv().await {
                let mut tunn = tunn_w.lock().await;

                match tunn.encapsulate(&ip_packet, &mut out_buf) {
                    TunnResult::Done => {}
                    TunnResult::Err(e) => {
                        log::trace!("encapsulate error: {e:?}");
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        let pkt_vec = wire_w.seal(pkt);
                        drop(tunn);
                        let sock_w = path_w.sock_to_ask();

                        {
                            let mut sent = obf_sent.lock().await;
                            if !*sent {
                                *sent = true;
                                drop(sent);
                                aethernoize::apply_obfuscation(&sock_w, peer, &aethernoize).await;
                            }
                        }

                        let _ = sock_w.send(&pkt_vec).await;

                        if aethernoize.jc_after_hs > 0
                            && !post_hs_junk_sent.swap(true, Ordering::SeqCst)
                        {
                            let sock_clone = sock_w.clone();
                            let cfg_clone = aethernoize.clone();
                            tokio::spawn(async move {
                                aethernoize::send_post_handshake_junk(
                                    &sock_clone,
                                    peer,
                                    &cfg_clone,
                                )
                                .await;
                            });
                        }
                    }
                    TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {}
                }
            }
        });

        let timer_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(TIMER_TICK);
            let mut tmp = vec![0u8; MAX_PACKET];
            loop {
                interval.tick().await;
                if let Some(keeper) = &mut keeper {
                    keeper.tick(&mut tmp).await;
                }
                let mut tunn = tunn_t.lock().await;
                if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut tmp) {
                    let pkt_vec = wire_t.seal(pkt);
                    drop(tunn);
                    let sock_t = path_t.sock();

                    if aethernoize_t.is_enabled() {
                        let sock_j = sock_t.clone();
                        let cfg_j = aethernoize_t.clone();
                        tokio::spawn(async move {
                            aethernoize::send_keepalive_junk(&sock_j, &cfg_j).await;
                            let _ = sock_j.send(&pkt_vec).await;
                        });
                    } else {
                        let _ = sock_t.send(&pkt_vec).await;
                    }
                }
            }
        });

        let stale_timeout = wg_stale_timeout();
        let health_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(WG_HEALTHCHECK_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut awake = Awake::new(Instant::now());
            let mut outstanding = None;
            let mut last_tick = Instant::now();
            let mut out_buf = vec![0u8; MAX_PACKET];
            loop {
                interval.tick().await;

                let idle = path_h.idle();
                let expired = if DIRECT_CORE {
                    let now = Instant::now();
                    if now.duration_since(last_tick) > WG_HEALTHCHECK_INTERVAL * 2 {
                        outstanding = None;
                    }
                    last_tick = now;
                    let grace = if DIRECT_IDLE.load(Ordering::Relaxed) { 60 } else { 12 };
                    if idle < Duration::from_secs(grace) {
                        outstanding = None;
                        continue;
                    }
                    let failed = outstanding.is_some_and(|sent| now.duration_since(sent) >= stale_timeout);
                    outstanding.get_or_insert(now);
                    failed
                } else { awake.tick(Instant::now()) >= stale_timeout && idle >= stale_timeout };
                if expired {
                    log::warn!(
                        "[wg] no valid data from peer {} in {:?}; tunnel considered dead",
                        peer,
                        idle
                    );
                    return Err::<(), AetherError>(AetherError::Other(format!(
                        "tunnel stale: no valid data from peer {peer} for {} s; it lived {} s and received {} packets",
                        idle.as_secs(),
                        started.elapsed().as_secs(),
                        received_h.load(Ordering::Relaxed),
                    )));
                }

                let mut tunn = tunn_h.lock().await;
                if let Err(e) =
                    send_dataplane_probe(&path_h.sock_to_ask(), &mut tunn, &wire_h, &questions.next(), &mut out_buf)
                        .await
                {
                    log::trace!("[wg] health probe send failed: {e}");
                }
            }
        });

        let _guard = TaskGuard(vec![
            recv_task.abort_handle(),
            send_task.abort_handle(),
            timer_task.abort_handle(),
            health_task.abort_handle(),
        ]);

        let result = tokio::select! {
            _ = recv_task => {
                log::info!("tunnel receive task ended");
                Ok(())
            }
            _ = send_task => {
                log::info!("tunnel send task ended");
                Ok(())
            }
            _ = timer_task => {
                log::info!("tunnel timer task ended");
                Ok(())
            }
            r = health_task => {
                match r {
                    Ok(Err(e)) => Err(e),
                    Ok(Ok(())) => Ok(()),
                    Err(e) => Err(AetherError::Other(format!("health task panicked: {e}"))),
                }
            }
        };

        result
    }
}

const WG_HEALTHCHECK_INTERVAL: Duration = Duration::from_secs(3);

struct Awake {
    since: Instant,
    last: Instant,
}

impl Awake {
    fn new(now: Instant) -> Self {
        Self { since: now, last: now }
    }

    fn tick(&mut self, now: Instant) -> Duration {
        if now.duration_since(self.last) > WG_HEALTHCHECK_INTERVAL * 2 {
            self.since = now;
        }
        self.last = now;
        now.duration_since(self.since)
    }
}

fn wg_stale_timeout() -> Duration {
    let secs = std::env::var("AETHER_WG_STALE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(10);
    Duration::from_secs(secs)
}

fn build_dns_query() -> Vec<u8> {
    let id: u16 = rand::random();
    let mut q = Vec::with_capacity(32);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]);
    q.extend_from_slice(&[0x00, 0x01]);
    q.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["cloudflare", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0x00);
    q.extend_from_slice(&[0x00, 0x01]);
    q.extend_from_slice(&[0x00, 0x01]);
    q
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    if i < header.len() {
        sum += (header[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_dataplane_probe(src: Ipv4Addr) -> Vec<u8> {
    build_dns_probe_to(src, Ipv4Addr::new(9, 9, 9, 9))
}

fn build_dns_probe_to(src: Ipv4Addr, resolver: Ipv4Addr) -> Vec<u8> {
    let dns = build_dns_query();
    let udp_len = 8 + dns.len();
    let total_len = 20 + udp_len;
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    let id: u16 = rand::random();
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64);
    pkt.push(17);
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&resolver.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    let sport: u16 = rand::thread_rng().gen_range(20000..60000);
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&dns);
    pkt
}

async fn send_dataplane_probe(
    sock: &UdpSocket,
    tunn: &mut Tunn,
    wire: &Wire,
    probe: &[u8],
    out_buf: &mut [u8],
) -> Result<()> {
    match tunn.encapsulate(probe, out_buf) {
        TunnResult::WriteToNetwork(pkt) => {
            sock.send(&wire.seal(pkt)).await?;
        }
        TunnResult::Err(e) => {
            return Err(AetherError::Other(format!("dataplane encap: {e:?}")));
        }
        _ => {}
    }
    Ok(())
}

const PROBE_RESOLVERS: [Ipv4Addr; 4] = [
    Ipv4Addr::new(9, 9, 9, 9),
    Ipv4Addr::new(208, 67, 222, 222),
    Ipv4Addr::new(94, 140, 14, 14),
    Ipv4Addr::new(8, 8, 8, 8),
];

const DATAPLANE_REQUIRED_SUCCESSES: u32 = 2;
const DATAPLANE_PROBE_GAP: Duration = Duration::from_millis(600);

const PROBE_LADDER: &[usize] = &[1200, 1000, 800, 576];

const LADDER_STEP_BUDGET: Duration = Duration::from_millis(1_200);

pub static INNER_MTU_HINT: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(1200);

/// Largest inner packet proven to cross the tunnel, in bytes.
pub fn inner_mtu_hint() -> usize {
    INNER_MTU_HINT.load(Ordering::Relaxed)
}

/// ICMP echo id/seq for the full-size probe, so a reply can be recognised.
const LARGE_PROBE_ID: u16 = 0x4d47;

fn icmp_checksum(body: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < body.len() {
        sum += u16::from_be_bytes([body[i], body[i + 1]]) as u32;
        i += 2;
    }
    if i < body.len() {
        sum += (body[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_large_probe(src: Ipv4Addr, total_len: usize) -> Vec<u8> {
    let sequence = if DIRECT_CORE { total_len.max(60) as u16 } else { 1 };
    build_echo(src, Ipv4Addr::new(8, 8, 8, 8), LARGE_PROBE_ID, sequence, total_len)
}

fn build_ping(src: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
    build_echo(src, target, rand::random(), rand::random(), 84)
}

fn build_echo(src: Ipv4Addr, target: Ipv4Addr, id: u16, sequence: u16, total_len: usize) -> Vec<u8> {
    let total_len = total_len.max(60);
    let payload_len = total_len - 20 - 8;
    let mut icmp = Vec::with_capacity(8 + payload_len);
    icmp.push(8); // echo request
    icmp.push(0);
    icmp.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&sequence.to_be_bytes());
    // Deterministic filler: a fixed pattern keeps the packet incompressible
    // enough to be realistic without making the probe itself random.
    for i in 0..payload_len {
        icmp.push((i % 251) as u8);
    }
    let csum = icmp_checksum(&icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    let id: u16 = rand::random();
    pkt.extend_from_slice(&id.to_be_bytes());
    // Do not fragment: if the path cannot take this size we want it dropped,
    // not quietly split into pieces that hide the problem.
    pkt.extend_from_slice(&[0x40, 0x00]);
    pkt.push(64);
    pkt.push(1); // ICMP
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&target.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt.extend_from_slice(&icmp);
    pkt
}

/// True when `pkt` is the echo reply to [build_large_probe].
fn is_large_probe_reply(pkt: &[u8]) -> bool {
    if pkt.len() < 28 {
        return false;
    }
    if pkt[0] >> 4 != 4 || pkt[9] != 1 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if pkt.len() < ihl + 8 {
        return false;
    }
    let icmp = &pkt[ihl..];
    // type 0 = echo reply, and the id must be ours.
    icmp[0] == 0 && u16::from_be_bytes([icmp[4], icmp[5]]) == LARGE_PROBE_ID
}

fn matches_dns_probe(pkt: &[u8], query: &[u8]) -> bool {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 || pkt[9] != 17 || query[9] != 17 { return false; }
    let udp = usize::from(pkt[0] & 15) * 4;
    udp >= 20 && pkt.len() >= udp + 20
        && pkt[12..16] == query[16..20] && pkt[16..20] == query[12..16]
        && pkt[udp..udp + 2] == query[22..24] && pkt[udp + 2..udp + 4] == query[20..22]
        && pkt[udp + 8..udp + 10] == query[28..30] && pkt[udp + 10] & 0x80 != 0
}

fn matches_ping(pkt: &[u8], question: &[u8]) -> bool {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 1 || question[9] != 1 { return false; }
    let icmp = usize::from(pkt[0] & 15) * 4;
    icmp >= 20 && pkt.len() >= icmp + 8 && pkt[icmp] == 0
        && pkt[12..16] == question[16..20] && pkt[16..20] == question[12..16] && pkt[icmp + 4..icmp + 8] == question[24..28]
}

fn matches_size_probe(pkt: &[u8], size: usize, local: Ipv4Addr) -> bool {
    if !is_large_probe_reply(pkt) || pkt.len() != size || pkt[0] & 15 < 5
        || usize::from(u16::from_be_bytes([pkt[2], pkt[3]])) != size || pkt[6] & 0x3f != 0 || pkt[7] != 0 {
        return false;
    }
    let offset = usize::from(pkt[0] & 15) * 4;
    pkt[12..16] == [8, 8, 8, 8] && pkt[16..20] == local.octets()
        && u16::from_be_bytes([pkt[offset + 6], pkt[offset + 7]]) as usize == size
}

async fn verify_dataplane(
    sock: &UdpSocket,
    tunn: &mut Tunn,
    wire: &Wire,
    local_ipv4: Ipv4Addr,
    start: Instant,
    deadline: Instant,
    rotate_resolvers: bool,
) -> Result<(Duration, Option<usize>)> {
    // Resolver rotation adapted from Aether ae36140e.
    let mut resolvers = PROBE_RESOLVERS.into_iter().cycle();
    let mut new_probe = || if rotate_resolvers {
        build_dns_probe_to(local_ipv4, resolvers.next().unwrap())
    } else {
        build_dataplane_probe(local_ipv4)
    };
    let mut small_probe = new_probe();
    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];

    let mut successes: u32 = 0;
    // Stage 2 starts only after stage 1 is satisfied, so a large probe is never
    // blamed for a path that was broken for every packet size.
    let mut rung: Option<usize> = None;
    let mut large_probe: Vec<u8> = Vec::new();
    let mut rung_deadline = deadline;
    let mut last_probe_at = Instant::now();
    let small_deadline = if DIRECT_CORE || rotate_resolvers {
        deadline.min(last_probe_at + Duration::from_secs(3))
    } else {
        deadline
    };
    send_dataplane_probe(sock, tunn, wire, &small_probe, &mut out_buf).await?;
    let mut resend_at = last_probe_at + Duration::from_millis(700);

    loop {
        let now = Instant::now();
        if (DIRECT_CORE || rotate_resolvers) && rung.is_none() && now >= small_deadline {
            log::debug!("[wg] DNS probe did not answer; checking the session with HTTPS");
            return Ok((start.elapsed(), None));
        }
        if now >= deadline {
            if rung.is_some() {
                let floor = *PROBE_LADDER.last().unwrap_or(&576);
                if DIRECT_CORE || rotate_resolvers {
                    return Ok((start.elapsed(), None));
                }
                INNER_MTU_HINT.store(floor, Ordering::Relaxed);
                log::warn!(
                    "[wg] small probes passed but no rung of the size ladder round-tripped; \
                     clamping inner MTU to {floor} and keeping the tunnel"
                );
                return Ok((start.elapsed(), None));
            }
            log::debug!(
                "[wg] dataplane verify timed out ({}/{} confirmations)",
                successes,
                DATAPLANE_REQUIRED_SUCCESSES
            );
            return Err(AetherError::Other("dataplane timeout".into()));
        }

        // Current rung ran out of time: step down to the next smaller size.
        if rung.is_some() && now >= rung_deadline {
            let next = rung.map(|i| i + 1).unwrap_or(0);
            if let Some(&size) = PROBE_LADDER.get(next) {
                log::debug!("[wg] no round-trip at rung {next}; trying {size} bytes");
                rung = Some(next);
                large_probe = build_large_probe(local_ipv4, size);
                rung_deadline = now + LADDER_STEP_BUDGET;
                let _ =
                    send_dataplane_probe(sock, tunn, wire, &large_probe, &mut out_buf).await;
                last_probe_at = now;
                resend_at = now + Duration::from_millis(700);
                continue;
            }
            if DIRECT_CORE || rotate_resolvers {
                return Ok((start.elapsed(), None));
            }
            // Ladder exhausted: fall through to the shared deadline arm above,
            // which keeps the tunnel on the floor clamp.
            rung_deadline = deadline;
        }

        if now >= resend_at {
            if rung.is_none() && rotate_resolvers {
                small_probe = new_probe();
            }
            let probe: &[u8] = if rung.is_some() { &large_probe } else { &small_probe };
            let _ = send_dataplane_probe(sock, tunn, wire, probe, &mut out_buf).await;
            last_probe_at = now;
            resend_at = now + Duration::from_millis(700);
        }
        let phase_deadline = if rung.is_some() { deadline } else { small_deadline };
        let wait = phase_deadline
            .saturating_duration_since(now)
            .min(rung_deadline.saturating_duration_since(now))
            .min(resend_at.saturating_duration_since(now));

        tokio::select! {
            r = sock.recv(&mut recv_buf) => {
                let n = r?;
                match wire.open(tunn, &mut recv_buf[..n], &mut tmp_buf) {
                    TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
                        if let Some(index) = rung {
                            let valid = if DIRECT_CORE || rotate_resolvers { matches_size_probe(pkt, PROBE_LADDER[index], local_ipv4) }
                                else { is_large_probe_reply(pkt) };
                            if !valid {
                                continue;
                            }
                            let size = PROBE_LADDER[index];
                            if !DIRECT_CORE && !rotate_resolvers {
                                INNER_MTU_HINT.store(size, Ordering::Relaxed);
                            }
                            let elapsed = start.elapsed();
                            if index == 0 {
                                log::debug!(
                                    "[wg] dataplane ok in {elapsed:?} (full-size {size}-byte \
                                     round-trip)"
                                );
                            } else {
                                log::warn!(
                                    "[wg] path carries {size}-byte packets but not {}; inner MTU \
                                     clamped to {size}",
                                    PROBE_LADDER[0]
                                );
                            }
                            return Ok((elapsed, Some(size)));
                        }

                        if (DIRECT_CORE || rotate_resolvers) && !matches_dns_probe(pkt, &small_probe) { continue; }
                        successes += 1;
                        log::debug!(
                            "[wg] dataplane round-trip {}/{} confirmed in {:?}",
                            successes, DATAPLANE_REQUIRED_SUCCESSES, start.elapsed()
                        );
                        let next_at = Instant::now().max(last_probe_at + DATAPLANE_PROBE_GAP);
                        if successes >= DATAPLANE_REQUIRED_SUCCESSES {
                            let size = PROBE_LADDER[0];
                            rung = Some(0);
                            large_probe = build_large_probe(local_ipv4, size);
                            rung_deadline = next_at + LADDER_STEP_BUDGET;
                            log::debug!("[wg] small probes confirmed; testing {size} bytes");
                            let _ = send_dataplane_probe(
                                sock, tunn, wire, &large_probe, &mut out_buf,
                            ).await;
                        } else {
                            if rotate_resolvers {
                                small_probe = new_probe();
                            }
                            let _ = send_dataplane_probe(
                                sock, tunn, wire, &small_probe, &mut out_buf,
                            ).await;
                        }
                        last_probe_at = next_at;
                        resend_at = next_at + Duration::from_millis(700);
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        let _ = sock.send(&wire.seal(pkt)).await;
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(wait) => {}
        }
    }
}

pub async fn verify_endpoint(
    peer: SocketAddr,
    private_key: [u8; 32],
    peer_public: [u8; 32],
    client_id: [u8; 3],
    local_ipv4: Ipv4Addr,
    aethernoize: &AetherNoizeConfig,
    data_check: bool,
    timeout: Duration,
    keepalive: Option<u16>,
) -> Result<Duration> {
    let (elapsed, _session) = verify_endpoint_keep_session(
        peer,
        private_key,
        peer_public,
        client_id,
        local_ipv4,
        aethernoize,
        data_check,
        timeout,
        keepalive,
    )
    .await?;
    Ok(elapsed)
}

pub async fn verify_endpoint_keep_session(
    peer: SocketAddr,
    private_key: [u8; 32],
    peer_public: [u8; 32],
    client_id: [u8; 3],
    local_ipv4: Ipv4Addr,
    aethernoize: &AetherNoizeConfig,
    data_check: bool,
    timeout: Duration,
    keepalive: Option<u16>,
) -> Result<(Duration, EstablishedSession)> {
    verify_endpoint_session(
        peer, private_key, peer_public, client_id, local_ipv4,
        aethernoize, data_check, timeout, keepalive, false, None,
    ).await
}

pub async fn verify_endpoint_fresh_flows(
    peer: SocketAddr,
    private_key: [u8; 32],
    peer_public: [u8; 32],
    client_id: [u8; 3],
    local_ipv4: Ipv4Addr,
    aethernoize: &AetherNoizeConfig,
    data_check: bool,
    answer_within: Duration,
    timeout: Duration,
    keepalive: Option<u16>,
) -> Result<(Duration, EstablishedSession)> {
    let start = Instant::now();
    let answered = AtomicBool::new(false);
    let open_flow = || {
        verify_endpoint_session(
            peer, private_key, peer_public, client_id, local_ipv4,
            aethernoize, data_check, timeout.saturating_sub(start.elapsed()), keepalive, false, Some(&answered),
        )
    };
    let mut flows = FuturesUnordered::new();
    flows.push(open_flow());
    let mut openings = FRESH_FLOW_AT.into_iter().filter(|at| *at < answer_within);
    let mut next = openings.next();
    let mut failure = None;
    loop {
        let wait = next.unwrap_or(answer_within).saturating_sub(start.elapsed());
        tokio::select! {
            Some(result) = flows.next() => {
                match result {
                    Ok((_, session)) => return Ok((start.elapsed(), session)),
                    Err(AetherError::SlowerFlow) => {}
                    Err(error) => failure = Some(error),
                }
                if flows.is_empty() {
                    return Err(failure.unwrap_or(AetherError::SlowerFlow));
                }
            }
            _ = tokio::time::sleep(wait), if !answered.load(Ordering::Relaxed) => {
                if answered.load(Ordering::Relaxed) {
                    continue;
                }
                if next.is_none() {
                    return Err(AetherError::Other("verify timeout".into()));
                }
                log::info!("[*] no handshake with {peer} yet; trying a new source port as well");
                flows.push(open_flow());
                next = openings.next();
            }
        }
    }
}

pub async fn session_answers(session: &EstablishedSession, local_ipv4: Ipv4Addr, limit: Duration) -> bool {
    let mut tunn = session.tunn.lock().await;
    let deadline = tokio::time::Instant::now() + limit;
    let probe = build_dataplane_probe(local_ipv4);
    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];
    while tokio::time::Instant::now() < deadline {
        if send_dataplane_probe(&session.sock, &mut tunn, &session.wire, &probe, &mut out_buf).await.is_err() {
            return false;
        }
        let resend_at = deadline.min(tokio::time::Instant::now() + Duration::from_millis(700));
        while let Ok(received) = tokio::time::timeout_at(resend_at, session.sock.recv(&mut recv_buf)).await {
            let Ok(n) = received else { return false };
            match session.wire.open(&mut tunn, &mut recv_buf[..n], &mut tmp_buf) {
                TunnResult::WriteToTunnelV4(packet, _) if matches_dns_probe(packet, &probe) => {
                    let floor = *PROBE_LADDER.last().unwrap_or(&576);
                    INNER_MTU_HINT.store(session.verified_ipv4_mtu.unwrap_or(floor), Ordering::Relaxed);
                    return true;
                }
                TunnResult::WriteToNetwork(packet) => {
                    let _ = session.sock.send(&session.wire.seal(packet)).await;
                }
                _ => {}
            }
        }
    }
    false
}

const ENDURANCE_QUESTIONS: usize = 30;
const ENDURANCE_GAP: Duration = Duration::from_millis(10);
const ENDURANCE_LIMIT: Duration = Duration::from_secs(3);

pub async fn session_endures(session: &EstablishedSession, local_ipv4: Ipv4Addr) -> bool {
    use tokio::time::Instant;

    let mut tunn = session.tunn.lock().await;
    let mut resolvers = PROBE_RESOLVERS.into_iter().cycle();
    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];
    let mut asked = 0usize;
    let mut late: Vec<Vec<u8>> = Vec::new();
    let mut next = Instant::now();
    let mut deadline = None;
    loop {
        let now = Instant::now();
        if deadline.is_some_and(|deadline| now >= deadline) {
            return false;
        }
        if now >= next {
            let probe = build_dns_probe_to(local_ipv4, resolvers.next().unwrap());
            if let Err(e) = send_dataplane_probe(&session.sock, &mut tunn, &session.wire, &probe, &mut out_buf).await {
                log::debug!("[wg] endurance question was not sent: {e}");
            }
            asked += 1;
            next = now + if asked < ENDURANCE_QUESTIONS { ENDURANCE_GAP } else { Duration::from_millis(300) };
            if asked > ENDURANCE_QUESTIONS {
                deadline.get_or_insert(now + ENDURANCE_LIMIT);
                late.push(probe);
            }
        }
        let n = match tokio::time::timeout_at(next, session.sock.recv(&mut recv_buf)).await {
            Err(_) => continue,
            Ok(Ok(n)) => n,
            Ok(Err(e)) if is_transient_socket_error(&e) => {
                tokio::time::sleep(ENDURANCE_GAP).await;
                continue;
            }
            Ok(Err(_)) => return false,
        };
        match session.wire.open(&mut tunn, &mut recv_buf[..n], &mut tmp_buf) {
            TunnResult::WriteToTunnelV4(packet, _) if late.iter().any(|probe| matches_dns_probe(packet, probe)) => {
                return true;
            }
            TunnResult::WriteToNetwork(packet) => {
                let _ = session.sock.send(&session.wire.seal(packet)).await;
            }
            _ => {}
        }
    }
}

#[cfg(feature = "direct-support")]
pub async fn open_session_tunnel(
    identity: &crate::account::Identity,
    peer: SocketAddr,
    mtu: usize,
    limit: Duration,
) -> std::result::Result<(crate::netstack::StackHandle, tokio::task::JoinHandle<Result<()>>), &'static str> {
    let reason = |error: AetherError| error.short_reason();
    let local_ipv4: Ipv4Addr = identity.ipv4.parse().map_err(|_| "closed")?;
    let profile = AetherNoizeConfig::session();
    let (_, session) = verify_endpoint_keep_session(
        peer, identity.private_key_bytes().map_err(reason)?, identity.peer_public_key_bytes().map_err(reason)?,
        identity.client_id, local_ipv4, &profile, true, limit, Some(20),
    ).await.map_err(reason)?;
    if !session_endures(&session, local_ipv4).await {
        return Err("no_data");
    }
    let verified_mtu = session.verified_ipv4_mtu.or(Some(800));
    let (outbound_tx, outbound_rx) = mpsc::channel(crate::sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = mpsc::channel(crate::sysprofile::channel_capacity());
    let stack = crate::netstack::spawn_with_ipv4_mtu(
        &identity.ipv4, &identity.ipv6, mtu, inbound_rx, outbound_tx, verified_mtu,
    ).map_err(reason)?;
    let tunnel = WgTunnel::from_established(session, Arc::new(profile), inbound_tx, local_ipv4);
    Ok((stack, tokio::spawn(tunnel.run(outbound_rx))))
}

#[cfg(feature = "pow")]
pub(crate) async fn verify_forwarded_endpoint(
    peer: SocketAddr,
    identity: &crate::account::Identity,
    local_ipv4: Ipv4Addr,
    profile: &AetherNoizeConfig,
    timeout: Duration,
) -> Result<EstablishedSession> {
    let (_, session) = verify_endpoint_session(
        peer, identity.private_key_bytes()?, identity.peer_public_key_bytes()?,
        identity.client_id, local_ipv4, profile, true, timeout, Some(25), true, None,
    ).await?;
    Ok(session)
}

async fn verify_endpoint_session(
    peer: SocketAddr,
    private_key: [u8; 32],
    peer_public: [u8; 32],
    client_id: [u8; 3],
    local_ipv4: Ipv4Addr,
    aethernoize: &AetherNoizeConfig,
    data_check: bool,
    timeout: Duration,
    keepalive: Option<u16>,
    rotate_resolvers: bool,
    answered: Option<&AtomicBool>,
) -> Result<(Duration, EstablishedSession)> {
    log::trace!(
        "[wg] verify {} obf={} data_check={}",
        peer,
        aethernoize.is_enabled(),
        data_check
    );

    let sock = open_port(peer).await?;

    let start = Instant::now();
    let deadline = start + timeout;

    aethernoize::apply_obfuscation(&sock, peer, aethernoize).await;
    let wire = Wire::new(client_id, aethernoize);

    let local_secret = StaticSecret::from(private_key);
    let peer_pk = PublicKey::from(peer_public);

    let mut tunn = Tunn::new(
        local_secret,
        peer_pk,
        None,
        Some(keepalive.unwrap_or(25)),
        0,
        None,
    )
    .map_err(|e| AetherError::Other(format!("tunn init: {e}")))?;

    let mut out_buf = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut tmp_buf = vec![0u8; MAX_PACKET];

    let init_packet = match tunn.encapsulate(&[], &mut out_buf) {
        TunnResult::WriteToNetwork(pkt) => wire.seal(pkt),
        other => {
            log::warn!("[wg] unexpected encap result: {:?}", other);
            return Err(AetherError::Other("handshake init failed".into()));
        }
    };

    log::trace!("[wg] sending init {} bytes to {}", init_packet.len(), peer);
    sock.send(&init_packet).await?;

    let mut retry_index = 0usize;
    let mut timer = tokio::time::interval(TIMER_TICK);
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer.tick().await;

    let mut attempts = 0;
    loop {
        if Instant::now() >= deadline {
            log::trace!("[wg] timeout after {} recv attempts", attempts);
            return Err(AetherError::Other("verify timeout".into()));
        }

        let remaining = deadline.saturating_duration_since(Instant::now());

        tokio::select! {
            r = sock.recv(&mut recv_buf) => {
                attempts += 1;
                let n = r?;
                log::trace!("[wg] recv {} bytes (attempt {})", n, attempts);

                match wire.open(&mut tunn, &mut recv_buf[..n], &mut tmp_buf) {
                    TunnResult::Done => {
                        if (DIRECT_CORE || rotate_resolvers) && tunn.stats().0.is_none() {
                            continue;
                        }
                        if answered.is_some_and(|answered| answered.swap(true, Ordering::Relaxed)) {
                            return Err(AetherError::SlowerFlow);
                        }
                        let elapsed = start.elapsed();
                        log::trace!("[wg] handshake done in {:?}", elapsed);
                        if data_check {
                            let (dp_elapsed, verified_ipv4_mtu) = verify_dataplane(&sock, &mut tunn, &wire, local_ipv4, start, deadline, rotate_resolvers).await?;
                            return Ok((dp_elapsed, EstablishedSession {
                                verified_ipv4_mtu,
                                tunn: Arc::new(Mutex::new(Box::new(tunn))),
                                sock: Arc::new(sock),
                                peer,
                                wire,
                            }));
                        }
                        return Ok((elapsed, EstablishedSession {
                            verified_ipv4_mtu: None,
                            tunn: Arc::new(Mutex::new(Box::new(tunn))),
                            sock: Arc::new(sock),
                            peer,
                            wire,
                        }));
                    }
                    TunnResult::WriteToNetwork(pkt) => {
                        if answered.is_some_and(|answered| answered.swap(true, Ordering::Relaxed)) {
                            return Err(AetherError::SlowerFlow);
                        }
                        let pkt_vec = wire.seal(pkt);
                        log::trace!("[wg] sending response {} bytes", pkt_vec.len());
                        sock.send(&pkt_vec).await?;
                        if (DIRECT_CORE || rotate_resolvers) && tunn.stats().0.is_none() {
                            continue;
                        }
                        let elapsed = start.elapsed();
                        log::trace!("[wg] handshake success in {:?}", elapsed);
                        if data_check {
                            let (dp_elapsed, verified_ipv4_mtu) = verify_dataplane(&sock, &mut tunn, &wire, local_ipv4, start, deadline, rotate_resolvers).await?;
                            return Ok((dp_elapsed, EstablishedSession {
                                verified_ipv4_mtu,
                                tunn: Arc::new(Mutex::new(Box::new(tunn))),
                                sock: Arc::new(sock),
                                peer,
                                wire,
                            }));
                        }
                        return Ok((elapsed, EstablishedSession {
                            verified_ipv4_mtu: None,
                            tunn: Arc::new(Mutex::new(Box::new(tunn))),
                            sock: Arc::new(sock),
                            peer,
                            wire,
                        }));
                    }
                    TunnResult::Err(e) => {
                        log::trace!("[wg] decap error: {:?}", e);
                    }
                    other => {
                        log::trace!("[wg] unexpected decap: {:?}", other);
                    }
                }
            }
            _ = timer.tick() => {
                if answered.is_some_and(|answered| answered.load(Ordering::Relaxed)) {
                    return Err(AetherError::SlowerFlow);
                }
                if let Some(delay) = VERIFY_RETRY_DELAYS.get(retry_index) {
                    if start.elapsed() >= *delay {
                        retry_index += 1;
                        log::trace!(
                            "[wg] retransmitting init to {} after {:?} ({}/{})",
                            peer,
                            delay,
                            retry_index,
                            VERIFY_RETRY_DELAYS.len()
                        );
                        sock.send(&init_packet).await?;
                    }
                }

                match tunn.update_timers(&mut out_buf) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let pkt_vec = wire.seal(pkt);
                        log::trace!("[wg] timer generated {} byte handshake packet", pkt_vec.len());
                        sock.send(&pkt_vec).await?;
                    }
                    TunnResult::Err(e) => {
                        return Err(AetherError::Other(format!("handshake timer failed: {e:?}")));
                    }
                    _ => {}
                }
            }
            _ = tokio::time::sleep(remaining) => {
                log::trace!("[wg] sleep timeout");
                return Err(AetherError::Other("verify timeout".into()));
            }
        }
    }
}

pub const WG_PREFIXES_V4: &[&str] = &[
    "162.159.192.0/24",
    "162.159.195.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "162.159.193.0/24",
];

pub const WG_PREFIXES_V6: &[&str] = &[
    "2606:4700:d0::/64",
    "2606:4700:d1::/64",
    "2606:4700:100::/48",
];

pub const WG_ZT_PREFIXES_V4: &[&str] = &["162.159.193.0/24"];

pub const WG_ZT_PREFIXES_V6: &[&str] = &["2606:4700:100::/48"];

pub const WG_PORTS: &[u16] = &[
    2408, 500, 1701, 4500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942,
    943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371,
    2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

pub const WG_SEEDS_V4: &[&str] = &[
    "162.159.192.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
    "162.159.193.1",
];

pub const WG_SEEDS_V6: &[&str] = &[
    "2606:4700:d0::a29f:c001",
    "2606:4700:d1::a29f:c001",
    "2606:4700:d0::a29f:c301",
    "2606:4700:d0::bc72:6001",
];

pub fn wg_prefixes_v4() -> Vec<&'static str> {
    crate::prober::prioritize(WG_PREFIXES_V4, WG_ZT_PREFIXES_V4)
}

pub fn wg_prefixes_v6() -> Vec<&'static str> {
    crate::prober::prioritize(WG_PREFIXES_V6, WG_ZT_PREFIXES_V6)
}

#[cfg(feature = "direct-support")]
pub fn is_wireguard_gateway(ip: std::net::IpAddr) -> bool {
    WG_PREFIXES_V4.iter().chain(WG_PREFIXES_V6)
        .filter_map(|prefix| prefix.parse::<ipnet::IpNet>().ok())
        .any(|prefix| prefix.contains(&ip))
}

pub fn wg_seeds_v4() -> Vec<&'static str> {
    crate::prober::prioritize(WG_SEEDS_V4, &["162.159.193.1"])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    #[test]
    fn the_documented_zero_trust_wireguard_ingress_range_is_scanned() {
        assert!(WG_PREFIXES_V4.contains(&"162.159.193.0/24"));
        assert!(WG_PREFIXES_V6.contains(&"2606:4700:100::/48"));
    }

    #[test]
    fn the_size_ladder_walks_down_from_a_full_size_packet() {
        assert_eq!(PROBE_LADDER.first(), Some(&1200));
        for pair in PROBE_LADDER.windows(2) {
            assert!(
                pair[0] > pair[1],
                "the ladder must descend so the first success is the largest"
            );
        }
    }

    #[test]
    fn a_full_size_probe_is_exactly_the_requested_length() {
        let src = "172.16.0.2".parse().unwrap();
        for &size in PROBE_LADDER {
            let pkt = build_large_probe(src, size);
            assert_eq!(pkt.len(), size, "probe for {size} came out {}", pkt.len());
            assert_eq!(u16::from_be_bytes([pkt[2], pkt[3]]) as usize, size);
            assert_eq!(pkt[9], 1, "must be ICMP");
            // Don't-fragment, so a too-big packet is dropped rather than split.
            assert_eq!(pkt[6] & 0x40, 0x40);
        }
    }

    #[test]
    fn the_probe_ipv4_checksum_is_valid() {
        let pkt = build_large_probe("172.16.0.2".parse().unwrap(), 1200);
        // Summing a correct header including its checksum yields zero.
        assert_eq!(ipv4_checksum(&pkt[0..20]), 0);
    }

    #[test]
    fn an_echo_reply_to_our_probe_is_recognised() {
        let mut reply = build_large_probe("172.16.0.2".parse().unwrap(), 1200);
        reply[20] = 0; // echo request -> echo reply
        assert!(is_large_probe_reply(&reply));
    }

    #[test]
    fn a_dns_reply_must_match_the_query_socket_and_transaction() {
        let query = build_dataplane_probe(Ipv4Addr::new(172, 16, 0, 2));
        let mut reply = query.clone();
        reply[12..16].copy_from_slice(&query[16..20]);
        reply[16..20].copy_from_slice(&query[12..16]);
        reply[20..22].copy_from_slice(&query[22..24]);
        reply[22..24].copy_from_slice(&query[20..22]);
        reply[30] |= 0x80;
        assert!(matches_dns_probe(&reply, &query));
        reply[28] ^= 1;
        assert!(!matches_dns_probe(&reply, &query));
        assert!(!matches_dns_probe(&reply[..28], &query));
    }

    #[test]
    fn verified_mtu_is_bound_to_the_address_length_and_sequence() {
        let local = Ipv4Addr::new(172, 16, 0, 2);
        let mut reply = build_large_probe(local, 1000);
        reply[12..16].copy_from_slice(&[8, 8, 8, 8]);
        reply[16..20].copy_from_slice(&local.octets());
        reply[20] = 0;
        reply[26..28].copy_from_slice(&1000u16.to_be_bytes());
        assert!(matches_size_probe(&reply, 1000, local));
        assert!(!matches_size_probe(&reply, 1200, local));
        assert!(!matches_size_probe(&reply, 1000, Ipv4Addr::LOCALHOST));
        reply[27] ^= 1;
        assert!(!matches_size_probe(&reply, 1000, local));
    }

    #[test]
    fn unrelated_traffic_is_not_mistaken_for_a_probe_reply() {
        let src = "172.16.0.2".parse().unwrap();
        // Our own outgoing request is not a reply.
        assert!(!is_large_probe_reply(&build_large_probe(src, 1200)));
        // A reply carrying someone else's echo id is not ours.
        let mut foreign = build_large_probe(src, 1200);
        foreign[20] = 0;
        foreign[24] = 0x00;
        foreign[25] = 0x01;
        assert!(!is_large_probe_reply(&foreign));
        // A UDP packet, i.e. the small DNS probe's reply, must not count.
        assert!(!is_large_probe_reply(&build_dataplane_probe(src)));
        assert!(!is_large_probe_reply(&[]));
        assert!(!is_large_probe_reply(&[0x45, 0x00]));
    }

    #[test]
    fn the_documented_wireguard_ports_are_all_covered() {
        for port in [2408u16, 500, 1701, 4500] {
            assert!(WG_PORTS.contains(&port), "port {port} should be scanned");
        }
    }

    #[test]
    fn the_documented_default_wireguard_port_leads_the_sweep() {
        assert_eq!(
            WG_PORTS.first(),
            Some(&2408),
            "the primary sweep port is taken from the head of this list"
        );
    }

    #[test]
    fn the_documented_wireguard_fallback_ports_follow_the_default() {
        assert_eq!(&WG_PORTS[..4], &[2408, 500, 1701, 4500]);
    }

    #[test]
    fn the_consumer_range_leads_when_no_team_is_configured() {
        std::env::remove_var("AETHER_TEAM");
        assert_eq!(wg_prefixes_v4().first(), Some(&"162.159.192.0/24"));
        assert_eq!(wg_prefixes_v6().first(), Some(&"2606:4700:d0::/64"));
    }

    #[test]
    fn no_prefix_is_lost_when_the_zero_trust_range_is_promoted() {
        let promoted = crate::prober::prioritize(WG_PREFIXES_V4, WG_ZT_PREFIXES_V4);
        assert_eq!(promoted.len(), WG_PREFIXES_V4.len());
        for entry in WG_PREFIXES_V4 {
            assert!(promoted.contains(entry), "{entry} went missing");
        }
    }

    #[test]
    fn every_wireguard_prefix_parses() {
        for entry in WG_PREFIXES_V4 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<std::net::Ipv4Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
        for entry in WG_PREFIXES_V6 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<std::net::Ipv6Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
    }

    #[test]
    fn an_icmp_port_unreachable_is_treated_as_transient() {
        assert!(is_transient_socket_error(&Error::from(
            ErrorKind::ConnectionRefused
        )));
    }

    #[test]
    fn the_usual_transient_udp_errors_do_not_end_the_tunnel() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
            ErrorKind::Interrupted,
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
        ] {
            assert!(
                is_transient_socket_error(&Error::from(kind)),
                "{kind:?} should be transient"
            );
        }
    }

    #[test]
    fn a_broken_socket_is_still_fatal() {
        for kind in [
            ErrorKind::NotConnected,
            ErrorKind::AddrNotAvailable,
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidInput,
        ] {
            assert!(
                !is_transient_socket_error(&Error::from(kind)),
                "{kind:?} should be fatal"
            );
        }
    }

    #[tokio::test]
    async fn endpoint_verification_retransmits_a_lost_initial_handshake() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = server.local_addr().unwrap();
        let profile = aethernoize::from_profile("off");
        let verifier = tokio::spawn(async move {
            verify_endpoint(
                peer,
                [7u8; 32],
                [9u8; 32],
                [1u8, 2, 3],
                "172.16.0.2".parse().unwrap(),
                &profile,
                true,
                Duration::from_secs(4),
                None,
            )
            .await
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 2048];
        for _ in 0..3 {
            let n = tokio::time::timeout(Duration::from_secs(3), server.recv(&mut buf))
                .await
                .expect("handshake packet deadline")
                .expect("handshake packet");
            received.push(buf[..n].to_vec());
        }

        verifier.abort();
        let _ = verifier.await;

        assert_eq!(received.len(), 3);
        assert_eq!(received[0], received[1]);
        assert_eq!(received[1], received[2]);
    }

    const SERVER_TAG: [u8; 4] = [0x9a, 0x01, 0xfe, 0x33];

    pub(crate) async fn warp_server(silent: usize, delay: Duration) -> (SocketAddr, [u8; 32]) {
        warp_server_behind(silent, delay, false, usize::MAX).await
    }

    pub(crate) async fn warp_server_behind(
        silent: usize, delay: Duration, session_form: bool, limit: usize,
    ) -> (SocketAddr, [u8; 32]) {
        warp_server_on(Line { silent, delay, session_form, ..Line::passing(move |_, packets| packets <= limit) }).await
    }

    struct Line {
        silent: usize,
        delay: Duration,
        session_form: bool,
        passes: Box<dyn Fn(usize, usize) -> bool + Send>,
        one_session: bool,
        stun: Arc<AtomicU64>,
        unanswered: fn(&[u8]) -> bool,
        later: Duration,
        seen: Arc<Seen>,
    }

    #[derive(Default)]
    struct Seen {
        flows: AtomicU64,
        later_hellos: AtomicU64,
        inside: AtomicU64,
        live: AtomicBool,
    }

    impl Line {
        fn passing(passes: impl Fn(usize, usize) -> bool + Send + 'static) -> Self {
            Self {
                silent: 0, delay: Duration::ZERO, session_form: true, passes: Box::new(passes), one_session: false,
                stun: Arc::default(), unanswered: |_| false, later: Duration::ZERO, seen: Arc::default(),
            }
        }
    }

    async fn warp_server_on(line: Line) -> (SocketAddr, [u8; 32]) {
        let Line { silent, delay, session_form, passes, one_session, stun: all_stun, unanswered, later, seen } = line;
        let secret = StaticSecret::from([5u8; 32]);
        let public = PublicKey::from(&secret).to_bytes();
        let client = PublicKey::from(&StaticSecret::from([7u8; 32]));
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let address = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut flows: Vec<(SocketAddr, usize, usize)> = Vec::new();
            let mut sessions: Vec<Tunn> = Vec::new();
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else { continue };
                let number = flows.iter().position(|flow| flow.0 == from).unwrap_or_else(|| {
                    flows.push((from, 0, 0));
                    seen.flows.fetch_add(1, Ordering::Relaxed);
                    sessions.push(Tunn::new(secret.clone(), client, None, None, 1, None).unwrap());
                    flows.len() - 1
                });
                let (_, packets, stun) = &mut flows[number];
                let tunn = &mut sessions[if one_session { 0 } else { number }];
                *packets += 1;
                if !passes(number, *packets) {
                    continue;
                }
                let mut n = n;
                if session_form {
                    if buf[..2] == [0, 1] && buf[4..8] == [0x21, 0x12, 0xa4, 0x42] {
                        *stun += 1;
                        all_stun.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let hello = buf[0] == 0xC1;
                    if hello && number > 0 {
                        seen.later_hellos.fetch_add(1, Ordering::Relaxed);
                    }
                    let tag = if hello { [0; 4] } else { SERVER_TAG };
                    if (hello && one_session && number > 0) || *stun < 2 || buf[0] & 0xF0 != 0xC0 || buf[1..5] != tag || (hello && n <= 148) {
                        continue;
                    }
                    if hello {
                        assert!(buf[132..148] != [0; 16], "an empty cookie field gives the hello away");
                        n = 148;
                    }
                    buf[0] &= 0x0F;
                    buf[1..4].fill(0);
                    buf[4] = buf[7];
                    buf[7] = 0;
                } else {
                    strip_client_id(&mut buf[..n]);
                }
                let mut reply = match tunn.decapsulate(None, &buf[..n], &mut out) {
                    TunnResult::WriteToNetwork(reply) => reply.to_vec(),
                    TunnResult::WriteToTunnelV4(packet, _) => {
                        let mut packet = packet.to_vec();
                        seen.inside.fetch_add(1, Ordering::Relaxed);
                        if seen.live.load(Ordering::Relaxed) && unanswered(&packet) {
                            continue;
                        }
                        packet[12..20].rotate_left(4);
                        if packet[9] == 1 {
                            packet[20] = 0;
                        } else {
                            packet[20..24].rotate_left(2);
                            packet[30] |= 0x80;
                        }
                        match tunn.encapsulate(&packet, &mut out) {
                            TunnResult::WriteToNetwork(reply) => reply.to_vec(),
                            _ => continue,
                        }
                    }
                    _ => continue,
                };
                strip_client_id(&mut reply);
                *packets += 1;
                if !passes(number, *packets) {
                    continue;
                }
                if session_form {
                    if reply[0] == 2 {
                        reply.extend_from_slice(&[7; 40]);
                        let _ = socket.send_to(&[0xCF; 48], from).await;
                    }
                    reply[7] = reply[4];
                    reply[0] |= 0xC0;
                    reply[1..5].copy_from_slice(&SERVER_TAG);
                }
                let socket = socket.clone();
                let delay = if number > 0 { delay + later } else { delay };
                if number >= silent {
                    tokio::spawn(async move {
                        tokio::time::sleep(delay).await;
                        let _ = socket.send_to(&reply, from).await;
                    });
                }
            }
        });
        (address, public)
    }

    async fn proven_session(peer: SocketAddr, public: [u8; 32], profile: &str) -> Result<EstablishedSession> {
        verify_endpoint_keep_session(
            peer, [7u8; 32], public, [1u8, 2, 3], "172.16.0.2".parse().unwrap(),
            &aethernoize::from_profile(profile), true, Duration::from_secs(4), None,
        )
        .await
        .map(|(_, session)| session)
    }

    #[tokio::test]
    async fn the_session_form_connects_where_only_that_form_is_understood() {
        let (peer, public) = warp_server_behind(0, Duration::ZERO, true, usize::MAX).await;
        let session = proven_session(peer, public, aethernoize::SESSION_PROFILE).await.expect("a session");
        assert_eq!(session.wire.tag.as_ref().unwrap().load(Ordering::Relaxed).to_be_bytes(), SERVER_TAG);
        assert!(session_endures(&session, "172.16.0.2".parse().unwrap()).await);
        assert!(proven_session(peer, public, "off").await.is_err());
    }

    #[tokio::test]
    async fn the_plain_form_still_connects_and_the_session_form_does_not_there() {
        let (peer, public) = warp_server(0, Duration::from_millis(40)).await;
        let session = proven_session(peer, public, "balanced").await.expect("a session");
        assert!(session_endures(&session, "172.16.0.2".parse().unwrap()).await);
        assert!(proven_session(peer, public, aethernoize::SESSION_PROFILE).await.is_err());
    }

    #[tokio::test]
    async fn a_session_that_the_line_cuts_after_35_packets_does_not_endure() {
        let (peer, public) = warp_server_behind(0, Duration::ZERO, false, 35).await;
        let session = proven_session(peer, public, "off").await.expect("the first packets pass");
        let start = Instant::now();
        assert!(!session_endures(&session, "172.16.0.2".parse().unwrap()).await);
        assert!(start.elapsed() < Duration::from_secs(5), "{:?}", start.elapsed());
    }

    struct Running {
        outbound: mpsc::Sender<Vec<u8>>,
        inbound: mpsc::Receiver<Vec<u8>>,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    impl Running {
        async fn on(line: Line) -> Self {
            let (peer, public) = warp_server_on(line).await;
            let profile = aethernoize::from_profile(aethernoize::SESSION_PROFILE);
            let session = proven_session(peer, public, aethernoize::SESSION_PROFILE).await.expect("a session");
            let (inbound_tx, inbound) = mpsc::channel(256);
            let (outbound, outbound_rx) = mpsc::channel(256);
            let tunnel = WgTunnel::from_established(session, Arc::new(profile), inbound_tx, "172.16.0.2".parse().unwrap());
            Self { outbound, inbound, task: tokio::spawn(tunnel.run(outbound_rx)) }
        }

        async fn answers_after(&mut self) -> Duration {
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(9) {
                let question = build_dataplane_probe("172.16.0.2".parse().unwrap());
                self.outbound.send(question.clone()).await.unwrap();
                let until = tokio::time::Instant::now() + Duration::from_millis(300);
                while let Ok(Some(answer)) = tokio::time::timeout_at(until, self.inbound.recv()).await {
                    if matches_dns_probe(&answer, &question) {
                        return start.elapsed();
                    }
                }
            }
            panic!("no answer; the tunnel has ended: {}", self.task.is_finished());
        }

        async fn reach_the_cut(&mut self) {
            assert!(self.answers_after().await < Duration::from_millis(300));
            for _ in 0..80 {
                self.outbound.send(build_dataplane_probe("172.16.0.2".parse().unwrap())).await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn a_session_that_the_line_cuts_goes_on_from_a_new_port() {
        for one_session in [true, false] {
            let line = Line { one_session, ..Line::passing(|flow, packets| flow > 0 || packets <= 120) };
            let mut tunnel = Running::on(line).await;
            let moves = port_moves();
            tunnel.reach_the_cut().await;
            let took = tunnel.answers_after().await;
            assert!(port_moves() > moves);
            assert!((1_000..4_500).contains(&took.as_millis()), "one session: {one_session}, {took:?}");
            assert!(tunnel.answers_after().await < Duration::from_millis(300));
            assert!(logged("goes on from a new port"));
        }
    }

    fn logged(how: &str) -> bool {
        let log = unsafe { std::ffi::CStr::from_ptr(crate::ffi::aether_last_log()) }.to_string_lossy().into_owned();
        log.lines().any(|line| line.starts_with("WireGuard C6 kept alive: ") && line.ends_with(how))
    }

    #[test]
    fn the_line_of_a_rescue_says_how_long_and_how() {
        assert_eq!(
            rescue_line(Duration::from_millis(2_140), true),
            "WireGuard C6 kept alive: 2.1 s of silence, goes on from a new port"
        );
        assert_eq!(
            rescue_line(Duration::from_millis(3_000), false),
            "WireGuard C6 kept alive: 3.0 s of silence, the same port answers again"
        );
    }

    fn paused_for(pause: Duration) -> impl Fn(usize) -> bool + Send {
        let since = StdMutex::new(None::<Instant>);
        move |packets| packets <= 120 || since.lock().unwrap().get_or_insert_with(Instant::now).elapsed() > pause
    }

    #[tokio::test]
    async fn a_line_that_only_paused_keeps_the_port_that_answers() {
        let passes = paused_for(Duration::from_millis(2_600));
        let mut tunnel = Running::on(Line::passing(move |flow, packets| flow == 0 && passes(packets))).await;
        tunnel.reach_the_cut().await;
        assert!(tunnel.answers_after().await > Duration::from_millis(1_500));
        for _ in 0..5 {
            assert!(tunnel.answers_after().await < Duration::from_millis(300));
        }
        assert!(logged("the same port answers again"));
    }

    fn last_ack() -> Vec<u8> {
        let mut packet = build_dns_probe_to("172.16.0.2".parse().unwrap(), Ipv4Addr::new(142, 250, 1, 1));
        packet.truncate(40);
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[9] = 6;
        packet[32..34].copy_from_slice(&[0x50, 0x10]);
        packet
    }

    fn is_tcp(packet: &[u8]) -> bool {
        packet[9] == 6
    }

    #[tokio::test]
    async fn a_healthy_tunnel_stays_on_its_port_whatever_one_target_does() {
        for silent in [[8u8, 8, 8, 8], [1, 1, 1, 1], [9, 9, 9, 9]] {
            let unanswered: fn(&[u8]) -> bool = match silent[0] {
                8 => |packet| is_tcp(packet) || packet[16..20] == [8, 8, 8, 8],
                1 => |packet| is_tcp(packet) || packet[16..20] == [1, 1, 1, 1],
                _ => |packet| is_tcp(packet) || packet[16..20] == [9, 9, 9, 9],
            };
            let line = Line { unanswered, delay: Duration::from_millis(60), ..Line::passing(|_, _| true) };
            let seen = line.seen.clone();
            let tunnel = Running::on(line).await;
            seen.live.store(true, Ordering::Relaxed);
            for _ in 0..4 {
                tunnel.outbound.send(last_ack()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(2_300)).await;
            }
            assert_eq!(seen.flows.load(Ordering::Relaxed), 1, "{silent:?} did not answer, and the tunnel left its port");
        }
    }

    #[tokio::test]
    async fn the_tunnel_keeps_its_own_questions_to_itself() {
        let line = Line::passing(|_, _| true);
        let seen = line.seen.clone();
        let mut tunnel = Running::on(line).await;
        let before = seen.inside.load(Ordering::Relaxed);
        let packet = tokio::time::timeout(Duration::from_secs(7), tunnel.inbound.recv()).await;
        assert!(packet.is_err(), "the network stack got {packet:?}");
        let asked = seen.inside.load(Ordering::Relaxed) - before;
        assert!(asked <= 4, "{asked} questions in 7 s of rest");
    }

    #[tokio::test]
    async fn a_move_begins_no_new_session_where_the_server_takes_the_present_one() {
        let line = Line { one_session: true, delay: Duration::from_millis(60), ..Line::passing(|flow, packets| flow > 0 || packets <= 120) };
        let seen = line.seen.clone();
        let mut tunnel = Running::on(line).await;
        tunnel.reach_the_cut().await;
        tunnel.answers_after().await;
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        assert!(tunnel.answers_after().await < Duration::from_millis(400));
        assert_eq!(seen.flows.load(Ordering::Relaxed), 2);
        assert_eq!(seen.later_hellos.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_late_session_of_another_port_is_not_used_on_the_port_that_answers() {
        let seen = Arc::<Seen>::default();
        let greeted = seen.clone();
        let passes = move |flow, packets| flow > 0 || packets <= 120 || greeted.later_hellos.load(Ordering::Relaxed) > 0;
        let line = Line { later: Duration::from_millis(1_500), seen: seen.clone(), ..Line::passing(passes) };
        let mut tunnel = Running::on(line).await;
        tunnel.reach_the_cut().await;
        tunnel.answers_after().await;
        assert!(seen.later_hellos.load(Ordering::Relaxed) > 0, "no hello was on its way");
        for _ in 0..25 {
            assert!(tunnel.answers_after().await < Duration::from_millis(300));
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }

    #[tokio::test]
    async fn a_slow_line_reaches_a_server_that_forgot_the_session() {
        let line = Line { delay: Duration::from_millis(700), ..Line::passing(|flow, packets| flow > 1 || (flow == 0 && packets <= 120)) };
        let seen = line.seen.clone();
        let mut tunnel = Running::on(line).await;
        tokio::time::sleep(Duration::from_millis(1_500)).await;
        for _ in 0..100 {
            tunnel.outbound.send(build_dataplane_probe("172.16.0.2".parse().unwrap())).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(1_000)).await;
        while tunnel.inbound.try_recv().is_ok() {}
        let start = Instant::now();
        loop {
            assert!(!tunnel.task.is_finished(), "the tunnel ended after {:?}", start.elapsed());
            assert!(start.elapsed() < Duration::from_secs(8), "no data after {} ports", seen.flows.load(Ordering::Relaxed) - 1);
            tunnel.outbound.send(build_dataplane_probe("172.16.0.2".parse().unwrap())).await.unwrap();
            if tokio::time::timeout(Duration::from_millis(300), tunnel.inbound.recv()).await.is_ok() {
                break;
            }
        }
        assert!(seen.later_hellos.load(Ordering::Relaxed) >= 1);
    }

    #[tokio::test]
    async fn a_tunnel_without_a_session_greets_at_once() {
        let line = Line::passing(|flow, packets| flow > 0 || packets <= 120);
        let seen = line.seen.clone();
        let (peer, public) = warp_server_on(line).await;
        let session = proven_session(peer, public, aethernoize::SESSION_PROFILE).await.expect("a session");
        let (inbound_tx, _inbound) = mpsc::channel(256);
        let keeper_of = |tunn: Tunn| {
            let receiver = Receiver {
                tunn: Arc::new(Mutex::new(Box::new(tunn))), wire: session.wire.clone(), path: Path::new(session.sock.clone()),
                questions: Questions::new("172.16.0.2".parse().unwrap()), inbound_tx: inbound_tx.clone(), received: Arc::default(),
            };
            Keeper::new(Arc::new(receiver), peer, Arc::new(aethernoize::from_profile(aethernoize::SESSION_PROFILE)))
        };
        let fresh = Tunn::new(StaticSecret::from([7u8; 32]), PublicKey::from(public), None, None, 9, None).unwrap();
        let mut keeper = keeper_of(fresh);
        let mut buffer = vec![0u8; MAX_PACKET];
        keeper.receiver.path.sock_to_ask();
        let start = Instant::now();
        while seen.later_hellos.load(Ordering::Relaxed) == 0 && start.elapsed() < Duration::from_secs(4) {
            keeper.tick(&mut buffer).await;
            tokio::time::sleep(TIMER_TICK).await;
        }
        assert!(start.elapsed() < Duration::from_millis(2_700), "{:?}", start.elapsed());
        keeper.receiver.path.0.lock().unwrap().searching = false;
        keeper.receiver.path.0.lock().unwrap().asked = None;
        let opened = keeper.opened;
        keeper.search_on(session.sock.clone()).await;
        assert_eq!(keeper.opened, opened);
        assert!(!keeper.receiver.path.0.lock().unwrap().searching);
    }

    #[tokio::test]
    async fn a_line_that_loses_many_packets_begins_no_new_session() {
        let passes = |flow: usize, packets: usize| {
            packets <= if flow == 0 { 60 } else { 3 } || ((packets + flow) as u32).wrapping_mul(2_654_435_761) % 10 >= 4
        };
        let line = Line { one_session: true, delay: Duration::from_millis(80), ..Line::passing(passes) };
        let seen = line.seen.clone();
        let mut tunnel = Running::on(line).await;
        for _ in 0..60 {
            tunnel.outbound.send(build_dataplane_probe("172.16.0.2".parse().unwrap())).await.unwrap();
        }
        for _ in 0..24 {
            tunnel.outbound.send(build_dataplane_probe("172.16.0.2".parse().unwrap())).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert_eq!(seen.later_hellos.load(Ordering::Relaxed), 0);
        assert!(!tunnel.task.is_finished());
        assert!(tunnel.answers_after().await < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn the_answer_to_a_greeting_counts_only_while_the_tunnel_searches() {
        let path = Path::new(Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()));
        let answer_to = |index: [u8; 4]| {
            let mut packet = [0u8; HELLO_ANSWER_LEN];
            packet[0] = SESSION_MARK | 2;
            packet[8..12].copy_from_slice(&index);
            packet
        };
        let hello_of = |index: [u8; 4]| {
            let mut packet = [0u8; HELLO_LEN];
            packet[4..8].copy_from_slice(&index);
            packet
        };
        path.0.lock().unwrap().searching = true;
        path.greets(&hello_of([1, 0, 0, 0]));
        assert!(path.takes_session(&answer_to([1, 0, 0, 0])));
        path.answered(&path.sock());
        assert!(!path.takes_session(&answer_to([1, 0, 0, 0])));
        assert!(path.takes_session(&answer_to([2, 0, 0, 0])), "the hello that comes every two minutes");
        for index in 10..40 {
            path.greets(&hello_of([index, 0, 0, 0]));
        }
        assert_eq!(path.0.lock().unwrap().greetings.len(), NEW_PORTS + 1);
        assert!(!path.takes_session(&answer_to([39, 0, 0, 0])));
    }

    #[tokio::test]
    async fn after_a_sleep_the_server_is_asked_before_a_hello() {
        let line = Line { one_session: true, ..Line::passing(|flow, packets| flow > 0 || packets <= 60) };
        let seen = line.seen.clone();
        let (peer, public) = warp_server_on(line).await;
        let session = proven_session(peer, public, aethernoize::SESSION_PROFILE).await.expect("a session");
        let (inbound_tx, _inbound) = mpsc::channel(256);
        let receiver = Receiver {
            tunn: session.tunn.clone(), wire: session.wire.clone(), path: Path::new(session.sock.clone()),
            questions: Questions::new("172.16.0.2".parse().unwrap()), inbound_tx, received: Arc::default(),
        };
        let mut keeper = Keeper::new(Arc::new(receiver), peer, Arc::new(aethernoize::from_profile(aethernoize::SESSION_PROFILE)));
        let mut buffer = vec![0u8; MAX_PACKET];
        keeper.receiver.path.sock_to_ask();
        keeper.silence = keeper.receiver.path.0.lock().unwrap().asked;
        let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).expect("the computer runs longer than that");
        keeper.search_on(Arc::new(open_port(peer).await.unwrap())).await;
        (keeper.turn, keeper.ticked) = (Some(long_ago), long_ago);
        for _ in 0..3 {
            keeper.tick(&mut buffer).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(seen.later_hellos.load(Ordering::Relaxed), 0);
        assert!(!keeper.receiver.path.0.lock().unwrap().searching || keeper.turn.is_none(), "the present session was not asked first");
    }

    #[test]
    fn time_asleep_is_no_silence_of_the_server() {
        let start = Instant::now();
        let at = |seconds: u64| start + Duration::from_secs(seconds);
        let mut awake = Awake::new(start);
        assert_eq!(awake.tick(at(3)), Duration::from_secs(3));
        assert_eq!(awake.tick(at(6)), Duration::from_secs(6));
        assert_eq!(awake.tick(at(3_600)), Duration::ZERO);
        assert_eq!(awake.tick(at(3_603)), Duration::from_secs(3));
        assert_eq!(awake.tick(at(3_611)), Duration::ZERO, "it slept again");
    }

    #[test]
    fn an_answer_after_a_long_sleep_does_not_make_the_line_slow() {
        let questions = Questions::new("172.16.0.2".parse().unwrap());
        let question = build_ping("172.16.0.2".parse().unwrap(), Ipv4Addr::new(1, 1, 1, 1));
        let mut answer = question.clone();
        answer[12..20].rotate_left(4);
        answer[20] = 0;
        let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).expect("the computer runs longer than that");
        questions.state.lock().unwrap().open.push_back((question, long_ago));
        assert!(questions.answered_by(&answer));
        assert!(questions.state.lock().unwrap().answer_time < Duration::from_secs(1));
    }

    #[test]
    fn the_questions_know_their_answers_and_wait_longer_on_a_slow_line() {
        let answer_to = |question: &[u8]| {
            let mut packet = question.to_vec();
            packet[12..20].rotate_left(4);
            if packet[9] == 1 {
                packet[20] = 0;
            } else {
                packet[20..24].rotate_left(2);
                packet[30] |= 0x80;
            }
            packet
        };
        let questions = Questions::new("172.16.0.2".parse().unwrap());
        assert_eq!(questions.patience(), Duration::ZERO);
        let asked: Vec<_> = (0..4).map(|_| questions.next()).collect();
        let targets: std::collections::HashSet<_> = asked.iter().map(|question| (question[9], question[16])).collect();
        assert_eq!(targets.len(), 4, "every question has another target or kind");
        for question in &asked {
            assert!(!questions.answered_by(question), "a question is no answer");
            assert!(questions.answered_by(&answer_to(question)));
            assert!(!questions.answered_by(&answer_to(question)), "a second answer is not ours any more");
        }
        questions.next();
        assert!(!questions.answered_by(&answer_to(&build_ping("172.16.0.2".parse().unwrap(), Ipv4Addr::new(1, 1, 1, 1)))));

        let slow = questions.next();
        std::thread::sleep(Duration::from_millis(400));
        assert!(questions.answered_by(&answer_to(&slow)));
        assert!((800..1_600).contains(&questions.patience().as_millis()), "{:?}", questions.patience());
        for _ in 0..4 {
            assert!(questions.answered_by(&answer_to(&questions.next())));
        }
        assert!(questions.patience() < Duration::from_millis(100), "{:?}", questions.patience());
        for _ in 0..100 {
            questions.next();
        }
        assert_eq!(questions.state.lock().unwrap().open.len(), Questions::OPEN);
    }

    #[tokio::test]
    async fn stun_goes_out_only_at_the_beginning_of_a_port() {
        let line = Line::passing(|_, _| true);
        let stun = line.stun.clone();
        let mut tunnel = Running::on(line).await;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(7) {
            assert!(tunnel.answers_after().await < Duration::from_millis(300));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(stun.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_live_tunnel_keeps_the_session_form_and_says_why_it_ended() {
        let local: Ipv4Addr = "172.16.0.2".parse().unwrap();
        let Running { outbound: outbound_tx, inbound: mut inbound_rx, task: tunnel } =
            Running::on(Line::passing(|flow, packets| flow == 0 && packets <= 120)).await;
        let question = build_dataplane_probe(local);
        outbound_tx.send(question.clone()).await.unwrap();
        loop {
            let answer = tokio::time::timeout(Duration::from_secs(2), inbound_rx.recv()).await.expect("an answer").unwrap();
            if matches_dns_probe(&answer, &question) {
                break;
            }
        }
        for _ in 0..80 {
            outbound_tx.send(build_dataplane_probe(local)).await.unwrap();
        }
        let drain = tokio::spawn(async move { while inbound_rx.recv().await.is_some() {} });
        let ended = tokio::time::timeout(Duration::from_secs(40), tunnel).await.expect("the end").unwrap().unwrap_err().to_string();
        drain.abort();
        assert!(ended.contains("no valid data from peer") && ended.contains("received"), "{ended}");
    }

    #[cfg(feature = "direct-support")]
    fn warp_identity(public: [u8; 32]) -> crate::account::Identity {
        crate::account::Identity {
            device_id: String::new(),
            access_token: String::new(),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            cert_issued_at: 0,
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110::2".into(),
            wg_private_key: [7; 32],
            wg_peer_public_key: public,
            client_id: [1, 2, 3],
            organization: String::new(),
            gateway_proxy: String::new(),
            assigned_endpoint: String::new(),
            refused: false,
        }
    }

    #[cfg(feature = "direct-support")]
    #[tokio::test]
    async fn direct_opens_a_tunnel_in_the_session_form_only_where_it_lasts() {
        let limit = Duration::from_secs(5);
        let (peer, public) = warp_server_behind(0, Duration::ZERO, true, usize::MAX).await;
        let (stack, tunnel) = open_session_tunnel(&warp_identity(public), peer, 1200, limit).await.expect("a tunnel");
        assert!(!tunnel.is_finished());
        let (sender, mut receiver) = stack.open_udp().await.unwrap().into_split();
        let mut question = build_dns_query();
        question[2] |= 0x80;
        sender.send_to("8.8.8.8:53".parse().unwrap(), question).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(2), receiver.recv()).await.expect("an answer").is_some());
        tunnel.abort();

        let (peer, public) = warp_server_behind(0, Duration::ZERO, true, 37).await;
        assert_eq!(open_session_tunnel(&warp_identity(public), peer, 1200, limit).await.err(), Some("no_data"));
        let (peer, public) = warp_server(0, Duration::ZERO).await;
        let short = Duration::from_secs(1);
        assert_eq!(open_session_tunnel(&warp_identity(public), peer, 1200, short).await.err(), Some("timeout"));
    }

    async fn verify_on_fresh_flows(
        silent: usize, delay: Duration, answer_within: Duration, data_check: bool,
    ) -> (bool, Duration) {
        let (peer, public) = warp_server(silent, delay).await;
        let start = Instant::now();
        let result = verify_endpoint_fresh_flows(
            peer, [7u8; 32], public, [1u8, 2, 3], "172.16.0.2".parse().unwrap(),
            &aethernoize::from_profile("off"), data_check, answer_within, Duration::from_secs(10), None,
        )
        .await;
        (result.is_ok(), start.elapsed())
    }

    #[tokio::test]
    async fn a_silent_flow_gives_way_to_a_new_port() {
        let (connected, took) = verify_on_fresh_flows(2, Duration::ZERO, Duration::from_secs(10), false).await;
        assert!(connected && took < Duration::from_secs(4), "connected={connected} after {took:?}");
    }

    #[tokio::test]
    async fn the_late_answer_of_an_earlier_flow_counts() {
        let (connected, took) = verify_on_fresh_flows(0, Duration::from_millis(1_900), Duration::from_secs(10), false).await;
        assert!(connected && took < Duration::from_millis(2_600), "connected={connected} after {took:?}");
    }

    #[tokio::test]
    async fn the_limit_for_the_answer_does_not_cut_the_data_check() {
        let (connected, took) = verify_on_fresh_flows(0, Duration::from_millis(700), Duration::from_secs(1), true).await;
        assert!(connected && took > Duration::from_secs(1), "connected={connected} after {took:?}");
    }

    #[tokio::test]
    async fn a_session_that_waited_is_checked_with_a_new_question() {
        let (peer, public) = warp_server(0, Duration::from_millis(50)).await;
        let local: Ipv4Addr = "172.16.0.2".parse().unwrap();
        let (_, session) = verify_endpoint_keep_session(
            peer, [7u8; 32], public, [1u8, 2, 3], local, &aethernoize::from_profile("off"), true, Duration::from_secs(5), None,
        )
        .await
        .unwrap();
        assert!(session_answers(&session, local, Duration::from_secs(2)).await);
        assert!(session_answers(&session, local, Duration::from_secs(2)).await);
        let dead = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        session.sock.connect(dead.local_addr().unwrap()).await.unwrap();
        let start = Instant::now();
        assert!(!session_answers(&session, local, Duration::from_secs(1)).await);
        assert!(start.elapsed() < Duration::from_millis(1_500));
    }

    #[tokio::test]
    async fn fresh_flows_end_with_the_time_limit() {
        let (connected, took) = verify_on_fresh_flows(usize::MAX, Duration::ZERO, Duration::from_secs(2), false).await;
        assert!(!connected && took < Duration::from_millis(2_800), "connected={connected} after {took:?}");
    }
}
