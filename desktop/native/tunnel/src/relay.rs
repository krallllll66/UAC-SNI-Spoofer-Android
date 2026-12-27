use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use mio::net::{TcpStream, UdpSocket};
use mio::{Events, Interest, Poll, Token, Waker};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Checksum, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::wire::{HardwareAddress, IpCidr};

use crate::door::reset_on_close;
use crate::names::Names;
use crate::nets::Net;
use crate::packet::{self, Packet, Pieces, ACK, ICMP, ICMP6, RST, SYN, TCP, UDP};
use crate::protocol::{Mode, Policy, Udp};
use crate::resolve::{self, Known};

mod direct;
mod pings;

#[derive(Default)]
pub struct Batch {
    data: Vec<u8>,
    ends: Vec<usize>,
}

impl Batch {
    pub fn push(&mut self, packet: &[u8]) {
        self.data.extend_from_slice(packet);
        self.ends.push(self.data.len());
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    pub fn bytes(&self) -> usize {
        self.data.len()
    }
}

pub trait Link: Send {
    fn send(&mut self, size: usize, fill: &mut dyn FnMut(&mut [u8])) -> bool;
}

#[derive(Clone, Debug)]
pub struct Owner {
    pub id: u32,
    pub name: String,
    pub own: bool,
    pub helper: bool,
    pub paths: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum Found {
    Program(Owner),
    Nobody,
    Unreadable(u32),
}

impl Found {
    pub fn program(self) -> Option<Owner> {
        if let Found::Program(owner) = self { Some(owner) } else { None }
    }
}

pub trait Owners: Send {
    fn owner(&mut self, proto: u8, from: SocketAddr, to: SocketAddr) -> Found;

    fn still(&mut self, from: SocketAddr, id: u32) -> bool;

    fn is_own(&self, owner: &Owner) -> bool {
        owner.own
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Road {
    Tunnel,
    Direct,
    Drop,
}

#[derive(Clone, Debug, Default)]
pub struct Bypass {
    mode: Mode,
    paths: HashSet<String>,
}

impl Bypass {
    pub fn new(mode: Mode, paths: impl IntoIterator<Item = String>) -> Bypass {
        Bypass { mode, paths: paths.into_iter().map(|path| path.to_lowercase()).collect() }
    }

    pub fn is_on(&self) -> bool {
        self.mode != Mode::All
    }

    pub fn is_direct(&self, owner: &Option<Owner>) -> bool {
        let Some(owner) = owner.as_ref().filter(|owner| !owner.own && !owner.helper) else { return false };
        let listed = owner.paths.iter().any(|path| self.paths.contains(path));
        match self.mode {
            Mode::All => false,
            Mode::Except => listed,
            Mode::Only => !listed,
        }
    }

    pub fn road(&self, found: &Found) -> Road {
        match found {
            Found::Program(owner) if self.is_direct(&Some(owner.clone())) => Road::Direct,
            Found::Nobody if self.mode == Mode::Only => Road::Drop,
            _ => Road::Tunnel,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub index: u32,
    pub servers: Vec<SocketAddr>,
}

pub trait Outside: Send {
    fn connect(&mut self, to: SocketAddrV4) -> io::Result<std::net::TcpStream>;
    fn datagrams(&mut self) -> io::Result<std::net::UdpSocket>;
    fn network(&mut self) -> Option<Network>;
    fn public(&self) -> Vec<SocketAddr> {
        [[8, 8, 8, 8], [1, 1, 1, 1]].map(|ip| (ip, 53).into()).to_vec()
    }
    fn reach(&self, to: SocketAddrV4) -> SocketAddrV4 {
        to
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    Log(String),
    DoorDead,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub idle: Duration,
    pub half_closed: Duration,
    pub greeting: Duration,
    pub answer: Duration,
    pub datagrams: Duration,
    pub door_dead: Duration,
    pub connections: usize,
    pub of_one_program: usize,
    pub ping_idle: Duration,
    pub targets: usize,
    pub lanes_of_target: usize,
    pub lanes: usize,
    pub waiting: usize,
    pub waiting_age: Duration,
    pub direct: Duration,
    pub direct_each: Duration,
    pub direct_idle: Duration,
    pub direct_half_closed: Duration,
    pub names: Duration,
    pub summary: Duration,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            idle: Duration::from_secs(300),
            half_closed: Duration::from_secs(60),
            greeting: Duration::from_secs(5),
            answer: Duration::from_secs(130),
            datagrams: Duration::from_secs(60),
            door_dead: Duration::from_secs(15),
            connections: 4096,
            of_one_program: 1024,
            ping_idle: Duration::from_secs(15),
            targets: 32,
            lanes_of_target: 6,
            lanes: 96,
            waiting: 256,
            waiting_age: Duration::from_secs(20),
            direct: Duration::from_secs(20),
            direct_each: Duration::from_secs(5),
            direct_idle: Duration::from_secs(3600),
            direct_half_closed: Duration::from_secs(600),
            names: Duration::from_secs(5),
            summary: Duration::from_secs(60),
        }
    }
}

pub struct Setup {
    pub door: SocketAddr,
    pub policy: Policy,
    pub mtu: usize,
    pub dns4: Ipv4Addr,
    pub fake4: Net,
    pub net4: Net,
    pub limits: Limits,
    pub bypass: Bypass,
}

enum Order {
    Hold(Sender<()>),
    Flow(SocketAddr, Policy, Sender<()>),
    Split(Bypass, Sender<()>),
    Stop,
}

#[derive(Default)]
struct Shared {
    counts: [AtomicU64; 4],
    open: AtomicUsize,
    beat: AtomicU64,
}

#[derive(Clone)]
pub struct Inlet {
    batches: SyncSender<Batch>,
    waker: Arc<Waker>,
}

impl Inlet {
    pub fn push(&self, batch: Batch) -> bool {
        let sent = match self.batches.try_send(batch) {
            Ok(()) => true,
            Err(TrySendError::Full(batch)) => {
                let _ = self.waker.wake();
                self.batches.send(batch).is_ok()
            }
            Err(TrySendError::Disconnected(_)) => false,
        };
        sent && self.waker.wake().is_ok()
    }
}

pub struct Relay {
    inlet: Inlet,
    orders: Sender<Order>,
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Relay {
    pub fn start(setup: Setup, link: Box<dyn Link>, owners: Box<dyn Owners>, outside: Box<dyn Outside>, notice: Box<dyn Fn(Notice) + Send>) -> io::Result<Relay> {
        let poll = Poll::new()?;
        let waker = Arc::new(Waker::new(poll.registry(), WAKE)?);
        let (batches, incoming) = sync_channel(64);
        let (orders, ordered) = channel();
        let shared = Arc::new(Shared::default());
        let now = Instant::now();
        let turn = Turn {
            poll,
            incoming,
            ordered,
            names: Names::new(setup.fake4, 32_768),
            wire: Wire { link, shared: shared.clone(), full: false },
            owners,
            outside,
            notice,
            openings: Slab::default(),
            opening_by_ends: HashMap::new(),
            directs: Slab::default(),
            direct_by_source: HashMap::new(),
            questions: Slab::default(),
            known: Known::new(4096),
            network: None,
            preferred: None,
            answered: None,
            pathless: 0,
            seen: HashMap::new(),
            parts: Pieces::default(),
            links: Slab::default(),
            by_ends: HashMap::new(),
            ways: Slab::default(),
            by_source: HashMap::new(),
            targets: Slab::default(),
            lanes: Slab::default(),
            tunnel: None,
            tunnel_took: None,
            later: Vec::new(),
            pieces: Pieces::default(),
            timers: BTreeSet::new(),
            dirty: Vec::new(),
            held: false,
            waiting: VecDeque::new(),
            start: now,
            failing: None,
            told_dead: false,
            no_datagrams_until: None,
            told: HashMap::new(),
            programs: HashMap::new(),
            minute: Minute::default(),
            refusals: Refusals::default(),
            minute_since: now,
            shared: shared.clone(),
            setup,
        };
        let thread = std::thread::Builder::new().name("relay".into()).spawn(move || turn.run())?;
        Ok(Relay { inlet: Inlet { batches, waker }, orders, shared, thread: Some(thread) })
    }

    pub fn inlet(&self) -> Inlet {
        self.inlet.clone()
    }

    fn order(&self, order: Order) {
        let _ = self.orders.send(order);
        let _ = self.inlet.waker.wake();
    }

    pub fn hold(&self) {
        let (done, wait) = channel();
        self.order(Order::Hold(done));
        let _ = wait.recv_timeout(Duration::from_secs(5));
    }

    pub fn flow(&self, door: SocketAddr, policy: Policy) {
        let (done, wait) = channel();
        self.order(Order::Flow(door, policy, done));
        let _ = wait.recv_timeout(Duration::from_secs(5));
    }

    pub fn split(&self, bypass: Bypass) {
        let (done, wait) = channel();
        self.order(Order::Split(bypass, done));
        let _ = wait.recv_timeout(Duration::from_secs(5));
    }

    pub fn stats(&self) -> ([u64; 4], usize) {
        let counts = std::array::from_fn(|i| self.shared.counts[i].load(Ordering::Relaxed));
        (counts, self.shared.open.load(Ordering::Relaxed))
    }

    pub fn reset_stats(&self) {
        for count in &self.shared.counts {
            count.store(0, Ordering::Relaxed);
        }
    }

    pub fn beat(&self) -> u64 {
        self.shared.beat.load(Ordering::Relaxed)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.order(Order::Stop);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

const WAKE: Token = Token(0);
const LINK: usize = 0;
const WAY: usize = 1;
const WAY_DATA: usize = 2;
const LANE: usize = 3;
const TARGET: usize = 4;
const LATER: usize = 5;
const OPENING: usize = 6;
const DIRECT: usize = 7;
const QUESTION: usize = 8;
const KINDS: usize = 9;

fn token(place: usize, kind: usize) -> Token {
    Token(1 + place * KINDS + kind)
}

struct Slab<T> {
    items: Vec<Option<T>>,
    free: Vec<usize>,
}

impl<T> Default for Slab<T> {
    fn default() -> Slab<T> {
        Slab { items: Vec::new(), free: Vec::new() }
    }
}

impl<T> Slab<T> {
    fn next(&mut self) -> usize {
        self.free.pop().unwrap_or_else(|| {
            self.items.push(None);
            self.items.len() - 1
        })
    }

    fn get(&mut self, place: usize) -> Option<&mut T> {
        self.items.get_mut(place)?.as_mut()
    }

    fn take(&mut self, place: usize) -> Option<T> {
        let item = self.items.get_mut(place)?.take()?;
        self.free.push(place);
        Some(item)
    }

    fn places(&self) -> Vec<usize> {
        (0..self.items.len()).filter(|&place| self.items[place].is_some()).collect()
    }

    fn len(&self) -> usize {
        self.items.len() - self.free.len()
    }
}

struct Wire {
    link: Box<dyn Link>,
    shared: Arc<Shared>,
    full: bool,
}

impl Wire {
    fn send(&mut self, size: usize, fill: &mut dyn FnMut(&mut [u8])) {
        if self.link.send(size, fill) {
            self.shared.counts[2].fetch_add(1, Ordering::Relaxed);
            self.shared.counts[3].fetch_add(size as u64, Ordering::Relaxed);
        } else {
            self.full = true;
        }
    }

    fn packet(&mut self, packet: &[u8]) {
        self.send(packet.len(), &mut |room| room.copy_from_slice(packet));
    }

    fn refuse(&mut self, packet: &[u8]) {
        if let Some(answer) = packet::refuse(packet) {
            self.packet(&answer);
        }
    }
}

struct Card<'a> {
    incoming: Option<&'a [u8]>,
    wire: &'a mut Wire,
    mtu: usize,
}

struct Incoming<'a>(&'a [u8]);
struct Outgoing<'a>(&'a mut Wire);

impl smoltcp::phy::RxToken for Incoming<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

impl smoltcp::phy::TxToken for Outgoing<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, size: usize, f: F) -> R {
        let (mut f, mut result) = (Some(f), None);
        self.0.send(size, &mut |room| {
            if let Some(f) = f.take() {
                result = Some(f(room));
            }
        });
        result.unwrap_or_else(|| f.take().expect("not used yet")(&mut vec![0; size]))
    }
}

impl<'c> Device for Card<'c> {
    type RxToken<'a> = Incoming<'c> where Self: 'a;
    type TxToken<'a> = Outgoing<'a> where Self: 'a;

    fn receive(&mut self, _: smoltcp::time::Instant) -> Option<(Incoming<'c>, Outgoing<'_>)> {
        Some((Incoming(self.incoming.take()?), Outgoing(self.wire)))
    }

    fn transmit(&mut self, _: smoltcp::time::Instant) -> Option<Outgoing<'_>> {
        (!self.wire.full).then(|| Outgoing(self.wire))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        let mut sums = ChecksumCapabilities::default();
        sums.ipv4 = Checksum::Tx;
        sums.tcp = Checksum::Tx;
        caps.checksum = sums;
        caps
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Host {
    Name(Arc<str>),
    Ip(IpAddr),
}

fn socks_address(host: &Host, port: u16, into: &mut Vec<u8>) {
    match host {
        Host::Name(name) => {
            into.extend([3, name.len() as u8]);
            into.extend(name.as_bytes());
        }
        Host::Ip(IpAddr::V4(ip)) => {
            into.push(1);
            into.extend(ip.octets());
        }
        Host::Ip(IpAddr::V6(ip)) => {
            into.push(4);
            into.extend(ip.octets());
        }
    }
    into.extend(port.to_be_bytes());
}

fn read_socks_address(data: &[u8]) -> Option<(Host, u16, usize)> {
    let (host, end) = match *data.first()? {
        1 => (Host::Ip(<[u8; 4]>::try_from(data.get(1..5)?).ok()?.into()), 5),
        4 => (Host::Ip(<[u8; 16]>::try_from(data.get(1..17)?).ok()?.into()), 17),
        3 => {
            let end = 2 + usize::from(*data.get(1)?);
            (Host::Name(String::from_utf8_lossy(data.get(2..end)?).into()), end)
        }
        _ => return None,
    };
    let port = data.get(end..end + 2)?;
    Some((host, u16::from_be_bytes([port[0], port[1]]), end + 2))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Phase {
    Connect,
    Greeting,
    Answer,
    Open,
}

struct Talk {
    stream: TcpStream,
    phase: Phase,
    request: Vec<u8>,
    outgoing: Vec<u8>,
    answer: Vec<u8>,
    since: Instant,
    readable: bool,
}

enum Trouble {
    Door,
    Refused(u8),
}

impl Talk {
    fn new(door: SocketAddr, command: u8, host: &Host, port: u16, now: Instant) -> io::Result<Talk> {
        let stream = TcpStream::connect(door)?;
        let mut request = vec![5, command, 0];
        socks_address(host, port, &mut request);
        Ok(Talk { stream, phase: Phase::Connect, request, outgoing: Vec::new(), answer: Vec::new(), since: now, readable: false })
    }

    fn connected(stream: TcpStream, now: Instant) -> Talk {
        Talk { stream, phase: Phase::Open, request: Vec::new(), outgoing: Vec::new(), answer: Vec::new(), since: now, readable: true }
    }

    fn step(&mut self, now: Instant) -> Result<bool, Trouble> {
        loop {
            if !self.outgoing.is_empty() {
                match self.stream.write(&self.outgoing) {
                    Ok(n) => {
                        self.outgoing.drain(..n);
                        continue;
                    }
                    Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(_) => return Err(self.trouble()),
                }
            }
            match self.phase {
                Phase::Open => return Ok(true),
                Phase::Connect => {
                    if matches!(self.stream.take_error(), Err(_) | Ok(Some(_))) {
                        return Err(Trouble::Door);
                    }
                    if self.stream.peer_addr().is_err() {
                        return Ok(false);
                    }
                    let _ = self.stream.set_nodelay(true);
                    self.phase = Phase::Greeting;
                    self.outgoing = vec![5, 1, 0];
                }
                Phase::Greeting => {
                    if !self.read(2)? {
                        return Ok(false);
                    }
                    if self.answer != [5, 0] {
                        return Err(Trouble::Door);
                    }
                    self.answer.clear();
                    self.phase = Phase::Answer;
                    self.since = now;
                    self.outgoing = std::mem::take(&mut self.request);
                }
                Phase::Answer => {
                    if !self.read(5)? {
                        return Ok(false);
                    }
                    if self.answer[0] != 5 {
                        return Err(Trouble::Refused(0));
                    }
                    if self.answer[1] != 0 {
                        return Err(Trouble::Refused(self.answer[1]));
                    }
                    let size = match self.answer[3] {
                        1 => 10,
                        3 => 7 + usize::from(self.answer[4]),
                        4 => 22,
                        _ => return Err(Trouble::Refused(0)),
                    };
                    if !self.read(size)? {
                        return Ok(false);
                    }
                    self.phase = Phase::Open;
                }
            }
        }
    }

    fn trouble(&self) -> Trouble {
        if self.phase == Phase::Answer { Trouble::Refused(0) } else { Trouble::Door }
    }

    fn read(&mut self, size: usize) -> Result<bool, Trouble> {
        while self.answer.len() < size {
            if !self.readable {
                return Ok(false);
            }
            let mut buffer = [0; 270];
            let room = &mut buffer[..size - self.answer.len()];
            match self.stream.read(room) {
                Ok(0) => return Err(self.trouble()),
                Ok(n) => self.answer.extend(&buffer[..n]),
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.readable = false,
                Err(_) => return Err(self.trouble()),
            }
        }
        Ok(true)
    }

    fn deadline(&self, limits: &Limits) -> Option<Instant> {
        match self.phase {
            Phase::Connect | Phase::Greeting => Some(self.since + limits.greeting),
            Phase::Answer => Some(self.since + limits.answer),
            Phase::Open => None,
        }
    }
}

struct LinkUp {
    ends: (SocketAddr, SocketAddr),
    owner: Option<Owner>,
    direct: bool,
    interface: Interface,
    sockets: SocketSet<'static>,
    socket: SocketHandle,
    talk: Talk,
    readable: bool,
    writable: bool,
    told_end: bool,
    heard_end: bool,
    met: bool,
    ended: bool,
    tail: Option<Vec<u8>>,
    moved: Instant,
    timer: Option<Instant>,
    dirty: bool,
}

enum After {
    Stay,
    Gone,
    Trouble(Trouble),
}

impl LinkUp {
    fn pump(&mut self, now: Instant, clock: smoltcp::time::Instant, wire: &mut Wire, mtu: usize) -> After {
        if self.tail.is_some() {
            return self.pump_tail(now);
        }
        if self.talk.phase != Phase::Open {
            match self.talk.step(now) {
                Ok(false) => {}
                Ok(true) => {
                    self.moved = now;
                    self.readable = true;
                    self.writable = true;
                }
                Err(trouble) => {
                    self.abort(clock, wire, mtu);
                    return After::Trouble(trouble);
                }
            }
        }
        loop {
            let mut progress = false;
            let socket = self.sockets.get_mut::<tcp::Socket>(self.socket);
            if self.talk.phase == Phase::Open {
                let stream = &mut self.talk.stream;
                let mut broken = false;
                while self.writable && socket.can_recv() {
                    let result = socket.recv(|data| match stream.write(data) {
                        Ok(n) => (n, Ok(n)),
                        Err(error) => (0, Err(error)),
                    });
                    match result {
                        Ok(Ok(n)) if n > 0 => progress = true,
                        Ok(Err(error)) if error.kind() == ErrorKind::WouldBlock => self.writable = false,
                        Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => {}
                        _ => {
                            broken = true;
                            break;
                        }
                    }
                }
                while self.readable && !self.heard_end && socket.can_send() {
                    let result = socket.send(|room| match stream.read(room) {
                        Ok(n) => (n, Ok(n)),
                        Err(error) => (0, Err(error)),
                    });
                    match result {
                        Ok(Ok(0)) => {
                            self.heard_end = true;
                            socket.close();
                            progress = true;
                        }
                        Ok(Ok(_)) => progress = true,
                        Ok(Err(error)) if error.kind() == ErrorKind::WouldBlock => self.readable = false,
                        Ok(Err(error)) if error.kind() == ErrorKind::Interrupted => {}
                        _ => {
                            broken = true;
                            break;
                        }
                    }
                }
                if broken {
                    self.abort(clock, wire, mtu);
                    return After::Gone;
                }
                self.ended |= matches!(socket.state(), tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closing | tcp::State::TimeWait);
                if self.ended && !self.told_end && !socket.can_recv() {
                    self.told_end = true;
                    let _ = self.talk.stream.shutdown(Shutdown::Write);
                    progress = true;
                }
            }
            if progress {
                self.moved = now;
            }
            self.interface.poll(clock, &mut Card { incoming: None, wire, mtu }, &mut self.sockets);
            if !progress {
                break;
            }
        }
        let socket = self.sockets.get_mut::<tcp::Socket>(self.socket);
        let owes = self.ended && !self.told_end && socket.can_recv() && self.talk.phase == Phase::Open;
        if owes && matches!(socket.state(), tcp::State::TimeWait | tcp::State::Closed) {
            let mut tail = Vec::new();
            while socket.can_recv() && socket.recv(|data| (data.len(), tail.extend_from_slice(data))).is_ok() {}
            self.tail = Some(tail);
            return self.pump_tail(now);
        }
        match socket.state() {
            tcp::State::TimeWait => After::Gone,
            tcp::State::Closed => {
                if !(self.told_end && self.heard_end) {
                    reset_on_close(&self.talk.stream);
                }
                After::Gone
            }
            _ => After::Stay,
        }
    }

    fn pump_tail(&mut self, now: Instant) -> After {
        let Some(tail) = &mut self.tail else { return After::Gone };
        while self.writable && !tail.is_empty() {
            match self.talk.stream.write(tail) {
                Ok(n) if n > 0 => {
                    tail.drain(..n);
                    self.moved = now;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => self.writable = false,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                _ => {
                    reset_on_close(&self.talk.stream);
                    return After::Gone;
                }
            }
        }
        if !tail.is_empty() {
            return After::Stay;
        }
        self.told_end = true;
        let _ = self.talk.stream.shutdown(Shutdown::Write);
        After::Gone
    }

    fn abort(&mut self, clock: smoltcp::time::Instant, wire: &mut Wire, mtu: usize) {
        self.sockets.get_mut::<tcp::Socket>(self.socket).abort();
        self.interface.poll(clock, &mut Card { incoming: None, wire, mtu }, &mut self.sockets);
        reset_on_close(&self.talk.stream);
    }

    fn deadline(&self, limits: &Limits) -> Instant {
        let (idle, half_closed) = if self.direct { (limits.direct_idle, limits.direct_half_closed) } else { (limits.idle, limits.half_closed) };
        self.talk.deadline(limits).unwrap_or(self.moved + if self.told_end || self.heard_end || self.tail.is_some() { half_closed } else { idle })
    }
}

struct Way {
    from: SocketAddr,
    owner: Option<Owner>,
    checked: Instant,
    talk: Talk,
    data: Option<UdpSocket>,
    waiting: VecDeque<Vec<u8>>,
    refusable: Option<Vec<u8>>,
    hosts: Vec<(Host, SocketAddr)>,
    moved: Instant,
    timer: Option<Instant>,
}

impl Way {
    fn sender(&self, host: &Host, port: u16) -> Option<SocketAddr> {
        if let Some((_, to)) = self.hosts.iter().find(|(known, to)| known == host && to.port() == port) {
            return Some(*to);
        }
        let Host::Ip(ip) = host else { return None };
        let named = self.hosts.iter().rev().find(|(known, to)| matches!(known, Host::Name(_)) && to.port() == port);
        match named {
            Some((_, to)) => Some(*to),
            None if ip.is_ipv4() == self.from.is_ipv4() => Some(SocketAddr::new(*ip, port)),
            None => None,
        }
    }
}

#[derive(Default)]
struct Minute {
    names: u32,
    opened: u32,
    refused: u32,
    late: u32,
    pings: u32,
    answered: u32,
    direct: u32,
    direct_failed: u32,
    in_pieces: u32,
}

const REFUSALS: usize = 64;
const NAMED: usize = 3;

struct Refusal {
    port: u16,
    code: u8,
    count: u32,
    program: Option<String>,
}

#[derive(Default)]
struct Refusals {
    seen: Vec<Refusal>,
    others: u32,
}

impl Refusals {
    fn note(&mut self, port: u16, code: u8, program: Option<&str>) {
        if let Some(known) = self.seen.iter_mut().find(|known| known.port == port && known.code == code && known.program.as_deref() == program) {
            known.count += 1;
        } else if self.seen.len() < REFUSALS {
            self.seen.push(Refusal { port, code, count: 1, program: program.map(str::to_owned) });
        } else {
            self.others += 1;
        }
    }

    fn text(mut self) -> String {
        if self.seen.is_empty() {
            return String::new();
        }
        self.seen.sort_by(|a, b| b.count.cmp(&a.count));
        let rest = self.seen.iter().skip(NAMED).map(|refusal| refusal.count).sum::<u32>() + self.others;
        let named: Vec<String> = self.seen.iter().take(NAMED).map(Refusal::text).collect();
        let mut text = format!("; refused most: {}", named.join(", "));
        if rest > 0 {
            text.push_str(&format!(", and {rest} others"));
        }
        text
    }
}

impl Refusal {
    fn text(&self) -> String {
        let how = match self.code {
            0 => "engine closed".to_owned(),
            code => format!("answer {code}, {}", socks_answer(code)),
        };
        let program = self.program.as_deref().map(|program| format!(", asked by {program}")).unwrap_or_default();
        format!("{} x port {} ({how}{program})", self.count, self.port)
    }
}

fn socks_answer(code: u8) -> &'static str {
    match code {
        1 => "general failure",
        2 => "not allowed",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "time to live expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unknown",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    Rest,
    Next,
}

pub fn after_failed_read(error: &io::Error) -> Reading {
    if error.kind() == ErrorKind::WouldBlock { Reading::Rest } else { Reading::Next }
}

struct Turn {
    setup: Setup,
    poll: Poll,
    incoming: Receiver<Batch>,
    ordered: Receiver<Order>,
    names: Names,
    wire: Wire,
    owners: Box<dyn Owners>,
    outside: Box<dyn Outside>,
    notice: Box<dyn Fn(Notice) + Send>,
    openings: Slab<direct::Opening>,
    opening_by_ends: HashMap<(SocketAddr, SocketAddr), usize>,
    directs: Slab<direct::Direct>,
    direct_by_source: HashMap<SocketAddr, usize>,
    questions: Slab<direct::Question>,
    known: Known,
    network: Option<Network>,
    preferred: Option<(SocketAddr, Instant)>,
    answered: Option<Instant>,
    pathless: u64,
    seen: HashMap<SocketAddr, (Instant, Owner)>,
    parts: Pieces,
    links: Slab<LinkUp>,
    by_ends: HashMap<(SocketAddr, SocketAddr), usize>,
    ways: Slab<Way>,
    by_source: HashMap<SocketAddr, usize>,
    targets: Slab<pings::Target>,
    lanes: Slab<pings::Lane>,
    tunnel: Option<usize>,
    tunnel_took: Option<(Instant, Duration)>,
    later: Vec<(Instant, pings::Waiting)>,
    pieces: Pieces,
    timers: BTreeSet<(Instant, Token)>,
    dirty: Vec<usize>,
    held: bool,
    waiting: VecDeque<(Instant, (SocketAddr, SocketAddr), Vec<u8>, Option<Owner>)>,
    start: Instant,
    failing: Option<(Instant, u32)>,
    told_dead: bool,
    no_datagrams_until: Option<Instant>,
    told: HashMap<String, Instant>,
    programs: HashMap<(u8, u32), usize>,
    minute: Minute,
    refusals: Refusals,
    minute_since: Instant,
    shared: Arc<Shared>,
}

impl Turn {
    fn run(mut self) {
        let mut events = Events::with_capacity(1024);
        let mut rest = false;
        loop {
            self.shared.beat.fetch_add(1, Ordering::Relaxed);
            let now = Instant::now();
            let mut wait = Duration::from_millis(500);
            if let Some((due, _)) = self.timers.first() {
                wait = wait.min(due.saturating_duration_since(now));
            }
            if rest {
                wait = Duration::ZERO;
            } else if !wait.is_zero() {
                wait = wait.max(Duration::from_millis(1));
            }
            match self.poll.poll(&mut events, Some(wait)) {
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.tell("poll", format!("waiting for connections failed: {error}"));
                    std::thread::sleep(Duration::from_millis(10));
                }
                Ok(()) => {}
            }
            let before = now;
            let now = Instant::now();
            self.wire.full = false;
            if now - before > Duration::from_secs(5) {
                self.failing = None;
            }
            if now - self.minute_since >= self.setup.limits.summary {
                let Minute { names, opened, refused, late, pings, answered, direct, direct_failed, in_pieces } = std::mem::take(&mut self.minute);
                let refusals = std::mem::take(&mut self.refusals).text();
                self.minute_since = now;
                if names + opened + pings + in_pieces + refused > 0 {
                    let mut text = format!("the last minute: {names} names answered, {opened} connections, {refused} refused by the engine, {late} without its answer, {pings} pings, {answered} of them answered");
                    text.push_str(&refusals);
                    if in_pieces > 0 {
                        text.push_str(&format!("; large UDP datagrams of programs that came in pieces and were not carried: {in_pieces}"));
                    }
                    (self.notice)(Notice::Log(text));
                }
                if direct > 0 {
                    (self.notice)(Notice::Log(format!("the last minute past the tunnel: {direct} connections and UDP ports, {direct_failed} failed")));
                }
            }

            while let Ok(order) = self.ordered.try_recv() {
                match order {
                    Order::Hold(done) => {
                        self.held = true;
                        self.end_tunnel(now);
                        let _ = done.send(());
                    }
                    Order::Split(bypass, done) => {
                        self.set_bypass(bypass, now);
                        let _ = done.send(());
                    }
                    Order::Flow(door, policy, done) => {
                        if !self.held {
                            self.end_tunnel(now);
                        }
                        self.held = false;
                        self.setup.door = door;
                        self.setup.policy = policy;
                        self.failing = None;
                        self.told_dead = false;
                        self.no_datagrams_until = None;
                        for (since, _, data, owner) in std::mem::take(&mut self.waiting) {
                            if now.saturating_duration_since(since) > self.setup.limits.waiting_age {
                                continue;
                            }
                            if let Some(packet) = packet::parse(&data) {
                                self.segment(&data, &packet, owner, now);
                            }
                        }
                        let _ = done.send(());
                    }
                    Order::Stop => {
                        self.end_all(now);
                        return;
                    }
                }
            }
            for event in &events {
                let Some(number) = event.token().0.checked_sub(1) else { continue };
                let (place, kind) = (number / KINDS, number % KINDS);
                if kind == LINK {
                    if let Some(link) = self.links.get(place) {
                        let readable = event.is_readable() || event.is_read_closed() || event.is_error();
                        link.readable |= readable;
                        link.talk.readable |= readable;
                        link.writable |= event.is_writable() || event.is_error();
                        self.touch(place);
                    }
                } else if kind == LANE {
                    if let Some(lane) = self.lanes.get(place) {
                        lane.talk.readable |= event.is_readable() || event.is_read_closed() || event.is_error();
                        self.pump_lane(place, now);
                    }
                } else if kind == OPENING {
                    self.look_at_opening(place, now);
                } else if kind == DIRECT {
                    self.hear_direct(place, now);
                } else if kind == QUESTION {
                    self.hear_answer(place, now);
                } else {
                    if kind == WAY {
                        if let Some(way) = self.ways.get(place) {
                            way.talk.readable |= event.is_readable() || event.is_read_closed() || event.is_error();
                        }
                    }
                    self.pump_way(place, now);
                }
            }
            rest = true;
            for _ in 0..32 {
                let Ok(batch) = self.incoming.try_recv() else {
                    rest = false;
                    break;
                };
                let mut start = 0;
                for &end in &batch.ends {
                    self.packet(&batch.data[start..end], now);
                    start = end;
                }
            }
            while let Some(&(due, which)) = self.timers.first() {
                if due > now {
                    break;
                }
                self.timers.pop_first();
                let (place, kind) = ((which.0 - 1) / KINDS, (which.0 - 1) % KINDS);
                if kind == LANE {
                    if let Some(lane) = self.lanes.get(place) {
                        lane.timer = None;
                        self.pump_lane(place, now);
                    }
                } else if kind == TARGET {
                    self.look_at_target(place, now);
                } else if kind == LATER {
                    self.send_later(now);
                } else if kind == OPENING {
                    self.give_up_opening(place, now);
                } else if kind == DIRECT {
                    self.look_at_direct(place, now);
                } else if kind == QUESTION {
                    self.look_at_question(place, now);
                } else if kind == LINK {
                    if let Some(link) = self.links.get(place) {
                        link.timer = None;
                        self.touch(place);
                    }
                } else if let Some(way) = self.ways.get(place) {
                    way.timer = None;
                    self.pump_way(place, now);
                }
            }
            for place in std::mem::take(&mut self.dirty) {
                self.pump(place, now);
            }
            self.count_open();
        }
    }

    fn count_open(&self) {
        self.shared.open.store(self.links.len() + self.ways.len() + self.openings.len() + self.directs.len(), Ordering::Relaxed);
    }

    fn clock(&self, now: Instant) -> smoltcp::time::Instant {
        smoltcp::time::Instant::from_micros((now - self.start).as_micros() as i64)
    }

    fn touch(&mut self, place: usize) {
        if let Some(link) = self.links.get(place) {
            if !link.dirty {
                link.dirty = true;
                self.dirty.push(place);
            }
        }
    }

    fn tell(&mut self, matter: &str, text: String) {
        let now = Instant::now();
        if self.told.get(matter).is_some_and(|last| now - *last < Duration::from_secs(10)) {
            return;
        }
        if self.told.len() > 100 {
            self.told.clear();
        }
        self.told.insert(matter.to_owned(), now);
        (self.notice)(Notice::Log(text));
    }

    fn door_answers(&mut self) {
        self.failing = None;
    }

    fn door_fails(&mut self, now: Instant) {
        let (since, count) = self.failing.get_or_insert((now, 0));
        *count += 1;
        if *count >= 3 && now - *since >= self.setup.limits.door_dead && !self.told_dead {
            self.told_dead = true;
            (self.notice)(Notice::DoorDead);
        }
        self.tell("door", format!("the SOCKS port {} does not answer", self.setup.door.port()));
    }

    fn end_all(&mut self, now: Instant) {
        self.end_tunnel(now);
        self.end_direct(now);
        self.count_open();
    }

    fn end_tunnel(&mut self, now: Instant) {
        for place in self.links.places() {
            if self.links.get(place).is_some_and(|link| !link.direct) {
                self.end(place, now);
            }
        }
        for place in self.ways.places() {
            self.remove_way(place);
        }
        self.end_pings();
        self.count_open();
    }

    fn end(&mut self, place: usize, now: Instant) {
        let clock = self.clock(now);
        if let Some(link) = self.links.get(place) {
            link.abort(clock, &mut self.wire, self.setup.mtu);
        }
        self.remove(place);
    }

    fn packet(&mut self, data: &[u8], now: Instant) {
        self.shared.counts[0].fetch_add(1, Ordering::Relaxed);
        self.shared.counts[1].fetch_add(data.len() as u64, Ordering::Relaxed);
        let Some(packet) = packet::parse(data) else { return };
        if packet::is_for_many(packet.dst) || packet::is_for_many(packet.src) {
            return;
        }
        match packet.proto {
            ICMP | ICMP6 => self.ping(&packet, now),
            UDP if packet.fragment && self.setup.bypass.is_on() => self.part(&packet, now),
            UDP if packet.fragment => self.minute.in_pieces += u32::from(!self.held && packet.piece.is_some_and(|piece| piece.offset == 0)),
            _ if packet.fragment => {}
            TCP => self.segment(data, &packet, None, now),
            UDP => self.datagram(data, &packet, false, now),
            _ if packet.dst.is_ipv6() => self.wire.refuse(data),
            _ => {}
        }
    }

    fn host(&mut self, ip: IpAddr) -> Option<Host> {
        if self.setup.fake4.contains(ip) {
            return self.names.name_of(ip).map(Host::Name);
        }
        (ip != IpAddr::V4(self.setup.dns4)).then_some(Host::Ip(ip))
    }

    fn is_loop(&mut self, proto: u8, owner: &Option<Owner>, to: SocketAddr) -> bool {
        let Some(Owner { name: program, own: true, .. }) = owner else { return false };
        let what = if proto == TCP { "tcp" } else { "udp" };
        let to = if self.setup.fake4.contains(to.ip()) { format!("a name, port {}", to.port()) } else { format!("an address, port {}", to.port()) };
        self.tell(&format!("loop {program}"), format!("loop: {program} came into the tunnel ({what} to {to}) and was refused"));
        true
    }

    fn is_full(&mut self, proto: u8, owner: &Option<Owner>) -> bool {
        let (open, share, what) = if proto == TCP {
            (self.links.len() + self.openings.len(), 1, "connections")
        } else {
            (self.ways.len() + self.directs.len(), 4, "UDP ports")
        };
        let (all, one) = (self.setup.limits.connections / share, self.setup.limits.of_one_program / share);
        if open >= all {
            self.tell(&format!("many {what}"), format!("all programs together have more than {all} {what}"));
            return true;
        }
        let Some(Owner { id, name, .. }) = owner else { return false };
        if self.programs.get(&(proto, *id)).is_none_or(|count| *count < one) {
            return false;
        }
        self.tell(&format!("many {what} {name}"), format!("{name} has more than {one} {what}, new ones are refused"));
        true
    }

    fn count(&mut self, proto: u8, owner: &Option<Owner>) {
        if let Some(Owner { id, .. }) = owner {
            *self.programs.entry((proto, *id)).or_default() += 1;
        }
    }

    fn uncount(&mut self, proto: u8, owner: &Option<Owner>) {
        let Some(key) = owner.as_ref().map(|owner| (proto, owner.id)) else { return };
        if let Some(count) = self.programs.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.programs.remove(&key);
            }
        }
    }

    fn segment(&mut self, data: &[u8], packet: &Packet, mut owner: Option<Owner>, now: Instant) {
        let Some((from, to, flags)) = packet.tcp() else { return };
        if let Some(&place) = self.opening_by_ends.get(&(from, to)) {
            return self.repeat_opening(place, data, flags);
        }
        let place = match self.by_ends.get(&(from, to)) {
            Some(&place) => place,
            None => {
                if flags & (SYN | ACK | RST) != SYN {
                    return self.wire.refuse(data);
                }
                if let Some(owner) = &mut owner {
                    owner.own = self.owners.is_own(owner);
                }
                if self.setup.bypass.is_on() {
                    let found = match owner {
                        Some(owner) => Found::Program(owner),
                        None => self.find(TCP, from, to),
                    };
                    match self.setup.bypass.road(&found) {
                        Road::Direct => return self.open_direct(data, from, to, found.program(), now),
                        Road::Drop => return,
                        Road::Tunnel => owner = found.program(),
                    }
                }
                if self.held {
                    self.waiting.retain(|(_, ends, ..)| *ends != (from, to));
                    self.waiting.push_back((now, (from, to), data.to_vec(), owner));
                    if self.waiting.len() > self.setup.limits.waiting {
                        self.waiting.pop_front();
                    }
                    return;
                }
                if to.is_ipv6() && !self.setup.policy.ip6 {
                    return self.wire.refuse(data);
                }
                let owner = owner.or_else(|| self.owners.owner(TCP, from, to).program());
                if self.is_loop(TCP, &owner, to) || self.is_full(TCP, &owner) {
                    return self.wire.refuse(data);
                }
                let Some(host) = self.host(to.ip()) else { return self.wire.refuse(data) };
                let talk = Talk::new(self.setup.door, 1, &host, to.port(), now);
                match talk.and_then(|talk| self.open(from, to, talk, owner, false, now)) {
                    Ok(place) => place,
                    Err(error) => {
                        self.tell("open", format!("a connection to the SOCKS port could not be opened: {error}"));
                        return self.wire.refuse(data);
                    }
                }
            }
        };
        self.feed(place, data, now);
    }

    fn feed(&mut self, place: usize, data: &[u8], now: Instant) {
        let clock = self.clock(now);
        let link = self.links.get(place).expect("listed connections exist");
        let mut card = Card { incoming: Some(data), wire: &mut self.wire, mtu: self.setup.mtu };
        link.interface.poll_ingress_single(clock, &mut card, &mut link.sockets);
        let listens = link.sockets.get::<tcp::Socket>(link.socket).state() == tcp::State::Listen;
        if listens && link.met {
            reset_on_close(&link.talk.stream);
            return self.remove(place);
        }
        link.met |= !listens;
        self.touch(place);
    }

    fn open(&mut self, from: SocketAddr, to: SocketAddr, mut talk: Talk, owner: Option<Owner>, direct: bool, now: Instant) -> io::Result<usize> {
        let size = if self.links.len() < 1024 { 65_536 } else { 16_384 };
        let mut socket = tcp::Socket::new(tcp::SocketBuffer::new(vec![0; size]), tcp::SocketBuffer::new(vec![0; size]));
        socket.set_nagle_enabled(false);
        socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(90)));
        socket.listen(to).map_err(|_| ErrorKind::InvalidInput)?;

        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = crate::random();
        let mut card = Card { incoming: None, wire: &mut self.wire, mtu: self.setup.mtu };
        let mut interface = Interface::new(config, &mut card, smoltcp::time::Instant::ZERO);
        interface.update_ip_addrs(|list| {
            let _ = list.push(IpCidr::new(to.ip().into(), if to.is_ipv4() { 32 } else { 128 }));
        });
        let mut sockets = SocketSet::new(Vec::with_capacity(1));
        let socket = sockets.add(socket);

        let place = self.links.next();
        if let Err(error) = self.poll.registry().register(&mut talk.stream, token(place, LINK), Interest::READABLE | Interest::WRITABLE) {
            self.links.free.push(place);
            return Err(error);
        }
        self.count(TCP, &owner);
        self.links.items[place] = Some(LinkUp {
            ends: (from, to),
            owner,
            direct,
            interface,
            sockets,
            socket,
            talk,
            readable: direct,
            writable: direct,
            told_end: false,
            heard_end: false,
            met: false,
            ended: false,
            tail: None,
            moved: now,
            timer: None,
            dirty: false,
        });
        self.by_ends.insert((from, to), place);
        self.minute.opened += u32::from(!direct);
        Ok(place)
    }

    fn pump(&mut self, place: usize, now: Instant) {
        let clock = self.clock(now);
        let mtu = self.setup.mtu;
        let Some(link) = self.links.get(place) else { return };
        link.dirty = false;
        let before = link.talk.phase;
        if now >= link.deadline(&self.setup.limits) {
            link.abort(clock, &mut self.wire, mtu);
            match before {
                Phase::Connect | Phase::Greeting => self.door_fails(now),
                Phase::Answer => self.minute.late += 1,
                Phase::Open => {}
            }
            return self.remove(place);
        }
        let after = link.pump(now, clock, &mut self.wire, mtu);
        let greeted = matches!(before, Phase::Connect | Phase::Greeting) && matches!(link.talk.phase, Phase::Answer | Phase::Open);
        let mut due = link.deadline(&self.setup.limits);
        let free = link.tail.is_some().then_some(link.ends);
        if let Some(delay) = link.interface.poll_delay(clock, &link.sockets).filter(|_| free.is_none()) {
            due = due.min(now + Duration::from_micros(delay.total_micros()).max(Duration::from_millis(1)));
        }
        let old = std::mem::replace(&mut link.timer, Some(due));
        if old != Some(due) {
            if let Some(old) = old {
                self.timers.remove(&(old, token(place, LINK)));
            }
            self.timers.insert((due, token(place, LINK)));
        }
        if greeted {
            self.door_answers();
        }
        if let Some(ends) = free.filter(|ends| self.by_ends.get(ends) == Some(&place)) {
            self.by_ends.remove(&ends);
        }
        match after {
            After::Stay => {}
            After::Gone => self.remove(place),
            After::Trouble(Trouble::Refused(code)) => {
                self.minute.refused += 1;
                self.note_refusal(place, code);
                self.remove(place);
            }
            After::Trouble(Trouble::Door) => {
                self.door_fails(now);
                self.remove(place);
            }
        }
    }

    fn note_refusal(&mut self, place: usize, code: u8) {
        let Some(link) = self.links.get(place) else { return };
        let program = link.owner.as_ref().map(|owner| owner.name.as_str());
        self.refusals.note(link.ends.1.port(), code, program);
    }

    fn remove(&mut self, place: usize) {
        let Some(mut link) = self.links.take(place) else { return };
        if self.by_ends.get(&link.ends) == Some(&place) {
            self.by_ends.remove(&link.ends);
        }
        self.uncount(TCP, &link.owner);
        if let Some(due) = link.timer {
            self.timers.remove(&(due, token(place, LINK)));
        }
        let _ = self.poll.registry().deregister(&mut link.talk.stream);
    }

    fn datagram(&mut self, data: &[u8], packet: &Packet, in_pieces: bool, now: Instant) {
        let Some((from, to, payload)) = packet.udp() else { return };
        if to.port() == 53 {
            if let Some(answer) = self.names.answer(payload).filter(|_| !in_pieces) {
                self.minute.names += 1;
                self.wire.packet(&packet::udp(to, from, &answer));
            }
            return;
        }
        let mut owner = None;
        if self.setup.bypass.is_on() {
            self.check_port(from, to, now);
            let mut direct = self.direct_by_source.contains_key(&from);
            if !direct && !self.by_source.contains_key(&from) {
                let found = self.find_port(from, to, now);
                match self.setup.bypass.road(&found) {
                    Road::Direct => direct = true,
                    Road::Drop => return,
                    Road::Tunnel => {}
                }
                owner = found.program();
            }
            if direct {
                return self.direct_datagram(data, (from, to, payload), owner, now);
            }
        }
        if self.held || in_pieces {
            self.minute.in_pieces += u32::from(!self.held);
            return;
        }
        let policy = self.setup.policy;
        let closed = policy.udp == Udp::Off
            || to.is_ipv6() && !policy.ip6
            || to.port() == 443 && !policy.quic
            || self.no_datagrams_until.is_some_and(|until| now < until);
        if closed {
            return self.wire.refuse(data);
        }
        let Some(host) = self.host(to.ip()) else { return self.wire.refuse(data) };
        let place = match self.by_source.get(&from) {
            Some(&place) => place,
            None => {
                let owner = owner.or_else(|| self.owners.owner(UDP, from, to).program());
                if self.is_loop(UDP, &owner, to) || self.is_full(UDP, &owner) {
                    return self.wire.refuse(data);
                }
                let nobody = Host::Ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                let Ok(mut talk) = Talk::new(self.setup.door, 3, &nobody, 0, now) else { return self.wire.refuse(data) };
                let place = self.ways.next();
                if self.poll.registry().register(&mut talk.stream, token(place, WAY), Interest::READABLE | Interest::WRITABLE).is_err() {
                    self.ways.free.push(place);
                    return self.wire.refuse(data);
                }
                self.count(UDP, &owner);
                self.ways.items[place] = Some(Way {
                    from,
                    owner,
                    checked: now,
                    talk,
                    data: None,
                    waiting: VecDeque::new(),
                    refusable: Some(data.to_vec()),
                    hosts: Vec::new(),
                    moved: now,
                    timer: None,
                });
                self.by_source.insert(from, place);
                place
            }
        };
        let way = self.ways.get(place).expect("listed ways exist");
        let mut message = Vec::with_capacity(payload.len() + 262);
        message.extend([0, 0, 0]);
        socks_address(&host, to.port(), &mut message);
        message.extend(payload);
        match way.hosts.iter().position(|(known, address)| *known == host && *address == to) {
            Some(at) if at + 1 < way.hosts.len() => {
                let used = way.hosts.remove(at);
                way.hosts.push(used);
            }
            Some(_) => {}
            None => {
                if way.hosts.len() >= 256 {
                    way.hosts.remove(0);
                }
                way.hosts.push((host, to));
            }
        }
        way.moved = now;
        if way.waiting.len() < 64 {
            way.waiting.push_back(message);
        }
        self.pump_way(place, now);
    }

    fn pump_way(&mut self, place: usize, now: Instant) {
        let (limits, mtu) = (self.setup.limits, self.setup.mtu);
        let Some(way) = self.ways.get(place) else { return };
        let before = way.talk.phase;
        let deadline = way.talk.deadline(&limits).unwrap_or(way.moved + limits.datagrams);
        let mut trouble = (now >= deadline).then_some(Trouble::Refused(0));
        if trouble.is_none() && before != Phase::Open {
            match way.talk.step(now) {
                Ok(false) => {}
                Ok(true) => {
                    let port = read_socks_address(&way.talk.answer[3..]).map_or(0, |(_, port, _)| port);
                    let relay = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
                    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).and_then(|mut socket| {
                        socket.connect(relay)?;
                        self.poll.registry().register(&mut socket, token(place, WAY_DATA), Interest::READABLE)?;
                        Ok(socket)
                    });
                    match socket {
                        Ok(socket) if port != 0 => {
                            way.data = Some(socket);
                            way.refusable = None;
                        }
                        _ => trouble = Some(Trouble::Refused(0)),
                    }
                }
                Err(error) => trouble = Some(error),
            }
        }
        while trouble.is_none() && way.talk.phase == Phase::Open && way.talk.readable {
            match way.talk.stream.read(&mut [0; 64]) {
                Err(error) if error.kind() == ErrorKind::WouldBlock => way.talk.readable = false,
                Ok(n) if n > 0 => {}
                _ => trouble = Some(Trouble::Refused(0)),
            }
        }
        let (mut more, mut errors) = (false, 0);
        if let (None, Some(socket)) = (&trouble, &way.data) {
            while let Some(message) = way.waiting.pop_front() {
                let _ = socket.send(&message);
            }
            let mut buffer = [0; 65_536];
            let mut answers = Vec::new();
            for round in 1..=256 {
                more = round == 256;
                match socket.recv(&mut buffer) {
                    Ok(n) => {
                        let Some(message) = buffer.get(3..n).filter(|_| buffer[2] == 0) else { continue };
                        let Some((host, port, start)) = read_socks_address(message) else { continue };
                        if let Some(sender) = way.sender(&host, port) {
                            answers.extend(packet::udp_in_pieces(sender, way.from, &message[start..], mtu));
                        }
                    }
                    Err(error) => match after_failed_read(&error) {
                        Reading::Rest => {
                            more = false;
                            break;
                        }
                        Reading::Next => errors += 1,
                    },
                }
            }
            if !answers.is_empty() {
                way.moved = now;
            }
            for answer in &answers {
                self.wire.packet(answer);
            }
        }
        if errors == 256 {
            trouble = Some(Trouble::Refused(0));
        }
        let greeted = matches!(before, Phase::Connect | Phase::Greeting) && matches!(way.talk.phase, Phase::Answer | Phase::Open);
        if trouble.is_none() {
            let mut due = way.talk.deadline(&limits).unwrap_or(way.moved + limits.datagrams);
            if more {
                due = now + Duration::from_millis(1);
            }
            let old = std::mem::replace(&mut way.timer, Some(due));
            if old != Some(due) {
                if let Some(old) = old {
                    self.timers.remove(&(old, token(place, WAY)));
                }
                self.timers.insert((due, token(place, WAY)));
            }
        }
        if greeted {
            self.door_answers();
        }
        let Some(trouble) = trouble else { return };
        let refused = self.ways.get(place).and_then(|way| way.refusable.take());
        self.remove_way(place);
        if let Some(packet) = refused {
            self.wire.refuse(&packet);
            match trouble {
                Trouble::Door => self.door_fails(now),
                Trouble::Refused(code) => {
                    self.no_datagrams_until = Some(now + Duration::from_secs(30));
                    self.tell("udp", format!("the SOCKS port does not carry UDP (answer {code})"));
                }
            }
        }
    }

    fn remove_way(&mut self, place: usize) {
        let Some(mut way) = self.ways.take(place) else { return };
        self.by_source.remove(&way.from);
        self.uncount(UDP, &way.owner);
        if let Some(due) = way.timer {
            self.timers.remove(&(due, token(place, WAY)));
        }
        let _ = self.poll.registry().deregister(&mut way.talk.stream);
        if let Some(mut socket) = way.data.take() {
            let _ = self.poll.registry().deregister(&mut socket);
        }
    }
}
