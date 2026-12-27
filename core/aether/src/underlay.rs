use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr};
use std::fmt::Display;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::windows::io::AsRawSocket;
use std::sync::{LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant};

use futures::stream::{FuturesUnordered, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, ToSocketAddrs, UdpSocket};
use tokio::time::timeout;

use crate::socks::{build_dns_query, dns_response_matches, QTYPE_A};

const QTYPE_AAAA: u16 = 28;
const DNS_WAITS: [Duration; 3] =
    [Duration::from_millis(1_000), Duration::from_millis(1_500), Duration::from_millis(2_500)];
const DNS_TCP_LIMIT: Duration = Duration::from_secs(3);
const DNS_HEAD_START: Duration = Duration::from_millis(1_500);
const PUBLIC_DNS: [IpAddr; 3] = [
    IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
    IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
];
const PUBLIC_DNS_V6: [IpAddr; 3] = [
    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)),
    IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
    IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe)),
];
const PUBLIC_DNS_LIMIT: Duration = Duration::from_secs(5);
const DNS_MEMORY: std::ops::RangeInclusive<u32> = 60..=86_400;
const DNS_MEMORY_SIZE: usize = 500;
const OTHER_FAMILY_WAIT: Duration = Duration::from_millis(500);

#[derive(Clone, Debug, PartialEq)]
enum Binding {
    Unbound,
    NoNetwork,
    Adapter(Adapter),
}

#[derive(Clone, Debug, PartialEq)]
struct Adapter {
    index: u32,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    dns: Vec<SocketAddr>,
    public_dns: Vec<SocketAddr>,
}

static BINDING: LazyLock<RwLock<Binding>> =
    LazyLock::new(|| RwLock::new(from_environment(|name| std::env::var(name).unwrap_or_default())));

fn from_environment(value: impl Fn(&str) -> String) -> Binding {
    let index = match value("UAC_BIND_INDEX").as_str() {
        "" => return Binding::Unbound,
        index => index.parse().unwrap_or(-1),
    };
    parse(index, &value("UAC_BIND_IP4"), &value("UAC_BIND_IP6"), &value("UAC_BIND_DNS")).unwrap_or(Binding::NoNetwork)
}

fn current() -> Binding {
    BINDING.read().unwrap().clone()
}

pub(crate) fn is_bound() -> bool {
    *BINDING.read().unwrap() != Binding::Unbound
}

#[cfg_attr(feature = "pow", no_mangle)]
pub unsafe extern "C" fn aether_set_binding(
    index: i32,
    ip4: *const c_char,
    ip6: *const c_char,
    dns: *const c_char,
) -> i32 {
    let text = |value: *const c_char| match value.is_null() {
        true => Some(""),
        // SAFETY: the caller promises a valid string.
        false => unsafe { CStr::from_ptr(value) }.to_str().ok(),
    };
    let binding = (|| parse(index, text(ip4)?, text(ip6)?, text(dns)?))();
    let known = binding.is_some();
    *BINDING.write().unwrap() = binding.unwrap_or(Binding::NoNetwork);
    log::info!("[underlay] adapter {index}{}", if known { "" } else { " not understood, connections are refused" });
    if known { 0 } else { -1 }
}

fn parse(index: i32, ip4: &str, ip6: &str, dns: &str) -> Option<Binding> {
    fn address<T: std::str::FromStr>(text: &str) -> Option<Option<T>> {
        let text = text.split('%').next().unwrap_or("").trim();
        if text.is_empty() { Some(None) } else { text.parse().ok().map(Some) }
    }
    match index {
        0 => Some(Binding::Unbound),
        -1 => Some(Binding::NoNetwork),
        1.. => {
            let ipv4 = address(ip4)?;
            Some(Binding::Adapter(Adapter {
                index: index as u32,
                ipv4,
                ipv6: address(ip6)?,
                dns: dns.split(',').map(address::<IpAddr>).collect::<Option<Vec<_>>>()?
                    .into_iter().flatten().map(|ip| SocketAddr::new(ip, 53)).collect(),
                public_dns: if ipv4.is_some() { PUBLIC_DNS } else { PUBLIC_DNS_V6 }.map(|ip| SocketAddr::new(ip, 53)).to_vec(),
            }))
        }
        _ => None,
    }
}

fn is_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified(),
        IpAddr::V6(ip) => {
            ip.is_loopback() || ip.is_unicast_link_local() || ip.is_unique_local() || ip.is_unspecified()
        }
    }
}

fn unreachable(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::NetworkUnreachable, reason.to_string())
}

pub(crate) fn bind<T: AsRawSocket>(socket: &T, remote: IpAddr) -> io::Result<()> {
    if is_local(remote) {
        return Ok(());
    }
    match &*BINDING.read().unwrap() {
        Binding::Unbound => Ok(()),
        Binding::NoNetwork => Err(unreachable("no network below the tunnel")),
        Binding::Adapter(adapter) => adapter.hold(socket, remote),
    }
}

impl Adapter {
    fn hold<T: AsRawSocket>(&self, socket: &T, remote: IpAddr) -> io::Result<()> {
        let (level, present, value) = match remote {
            IpAddr::V4(_) => (IPPROTO_IP, self.ipv4.is_some(), self.index.to_be()),
            IpAddr::V6(_) => (IPPROTO_IPV6, self.ipv6.is_some(), self.index),
        };
        if !present {
            return Err(unreachable("the network has no address of this family"));
        }
        // SAFETY: the socket outlives the call and the pointer is to a live local of the given size.
        let result = unsafe {
            setsockopt(socket.as_raw_socket() as usize, level, UNICAST_IF, (&value as *const u32).cast(), 4)
        };
        if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
const UNICAST_IF: i32 = 31;

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const c_void, len: i32) -> i32;
}

pub(crate) struct TcpStream;

impl TcpStream {
    pub(crate) async fn connect(target: impl ToSocketAddrs + Display) -> io::Result<tokio::net::TcpStream> {
        if !is_bound() {
            return tokio::net::TcpStream::connect(target).await;
        }
        let text = target.to_string();
        if let Ok(address) = text.parse() {
            return connect_address(address).await;
        }
        let (host, port) = text.rsplit_once(':').ok_or(io::ErrorKind::InvalidInput)?;
        Self::connect_host(host, port.parse().map_err(|_| io::ErrorKind::InvalidInput)?).await
    }

    pub(crate) async fn connect_host(host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
        if !is_bound() {
            return tokio::net::TcpStream::connect((host, port)).await;
        }
        let mut failure = io::Error::from(io::ErrorKind::NotFound);
        for address in lookup(host, port).await? {
            match connect_address(address).await {
                Ok(stream) => return Ok(stream),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }
}

fn tcp_socket(remote: SocketAddr) -> io::Result<TcpSocket> {
    if remote.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }
}

async fn connect_address(remote: SocketAddr) -> io::Result<tokio::net::TcpStream> {
    let socket = tcp_socket(remote)?;
    bind(&socket, remote.ip())?;
    socket.connect(remote).await
}

pub(crate) fn connect_blocking(remote: &SocketAddr, limit: Duration) -> io::Result<std::net::TcpStream> {
    if !is_bound() {
        return std::net::TcpStream::connect_timeout(remote, limit);
    }
    let socket = socket2::Socket::new(socket2::Domain::for_address(*remote), socket2::Type::STREAM, None)?;
    bind(&socket, remote.ip())?;
    socket.connect_timeout(&(*remote).into(), limit)?;
    Ok(socket.into())
}

pub(crate) async fn send_direct(socket: &UdpSocket, host: &str, port: u16, data: &[u8]) {
    let Some(target) = lookup(host, port).await.ok().and_then(|found| found.first().copied()) else {
        log::debug!("[route] direct udp {host} did not resolve");
        return;
    };
    if bind(socket, target.ip()).is_ok() {
        let _ = socket.send_to(data, target).await;
    }
}

pub(crate) async fn lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let adapter = match current() {
        Binding::Unbound => return Ok(tokio::net::lookup_host((host, port)).await?.collect()),
        Binding::NoNetwork => None,
        Binding::Adapter(adapter) => Some(adapter),
    };
    if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let name = host.trim_end_matches('.');
    if name.eq_ignore_ascii_case("localhost") {
        return Ok(vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))]);
    }
    if !name.is_ascii() || name.len() > 253 || name.split('.').any(|label| !(1..=63).contains(&label.len())) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a DNS name"));
    }
    let adapter = adapter.ok_or_else(|| unreachable("no network below the tunnel"))?;
    let found = adapter.ask_both(name).await?;
    if found.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "the name has no address"));
    }
    Ok(found.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
}

impl Adapter {
    async fn ask_both(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        let v4 = async { if self.ipv4.is_some() { self.ask(name, QTYPE_A).await } else { Ok(Vec::new()) } };
        let v6 = async { if self.ipv6.is_some() { self.ask(name, QTYPE_AAAA).await } else { Ok(Vec::new()) } };
        tokio::pin!(v4, v6);
        let has_address = |answer: &io::Result<Vec<IpAddr>>| matches!(answer, Ok(found) if !found.is_empty());
        let (first, second) = tokio::select! {
            v4 = &mut v4 => {
                let rest = if has_address(&v4) { timeout(OTHER_FAMILY_WAIT, v6).await.unwrap_or(Ok(Vec::new())) } else { v6.await };
                (v4, rest)
            }
            v6 = &mut v6 => {
                let rest = if has_address(&v6) { timeout(OTHER_FAMILY_WAIT, v4).await.unwrap_or(Ok(Vec::new())) } else { v4.await };
                (rest, v6)
            }
        };
        match (first, second) {
            (Ok(mut found), Ok(more)) => {
                found.extend(more);
                Ok(found)
            }
            (Ok(found), Err(_)) | (Err(_), Ok(found)) if !found.is_empty() => Ok(found),
            (Err(error), _) | (_, Err(error)) => Err(error),
        }
    }

    async fn ask(&self, name: &str, kind: u16) -> io::Result<Vec<IpAddr>> {
        if !is_public_name(name) {
            return Ok(self.ask_own(name, kind).await?.found);
        }
        if let Some(found) = remembered(name, kind) {
            return Ok(found);
        }
        let own = self.ask_own(name, kind);
        tokio::pin!(own);
        let mut kept = match timeout(DNS_HEAD_START, &mut own).await {
            Ok(Ok(answer)) if answer.is_good(kind) => return Ok(answer.found),
            Ok(answer) => Some(answer),
            Err(_) => None,
        };
        let public = self.ask_public(name, kind);
        tokio::pin!(public);
        let mut asking = true;
        loop {
            tokio::select! {
                answer = &mut own, if kept.is_none() => match answer {
                    Ok(answer) if answer.is_good(kind) => return Ok(answer.found),
                    answer => kept = Some(answer),
                },
                answer = &mut public, if asking => match answer {
                    Some(answer) => {
                        remember(name, kind, &answer);
                        return Ok(answer.found);
                    }
                    None => asking = false,
                },
            }
            if !asking {
                if let Some(answer) = kept.take() {
                    return Ok(answer?.found);
                }
            }
        }
    }

    async fn ask_public(&self, name: &str, kind: u16) -> Option<Answer> {
        let (query, id) = &build_dns_query(name, kind);
        let mut answers: FuturesUnordered<_> = self.public_dns.iter()
            .map(|server| timeout(PUBLIC_DNS_LIMIT, self.ask_server_tcp(*server, query, *id, name, kind)))
            .collect();
        while let Some(answer) = answers.next().await {
            if let Ok(Ok(answer)) = answer {
                if answer.is_good(kind) {
                    return Some(answer);
                }
            }
        }
        None
    }

    async fn ask_own(&self, name: &str, kind: u16) -> io::Result<Answer> {
        let mut answers: FuturesUnordered<_> =
            self.dns.iter().map(|server| self.ask_server(*server, name, kind)).collect();
        let mut failure = unreachable("the network has no DNS server");
        while let Some(answer) = answers.next().await {
            match answer {
                Ok(found) => return Ok(found),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    fn hold_dns<T: AsRawSocket>(&self, socket: &T, server: IpAddr) -> io::Result<()> {
        if server.is_loopback() { Ok(()) } else { self.hold(socket, server) }
    }

    async fn ask_server(&self, server: SocketAddr, name: &str, kind: u16) -> io::Result<Answer> {
        let any = if server.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(any).await?;
        crate::platform::protect_socket(&socket)?;
        self.hold_dns(&socket, server.ip())?;
        socket.connect(server).await?;

        let (query, id) = build_dns_query(name, kind);
        let mut reply = [0u8; 4096];
        for wait in DNS_WAITS {
            socket.send(&query).await?;
            let answer = timeout(wait, async {
                loop {
                    let n = socket.recv(&mut reply).await?;
                    if dns_response_matches(&reply[..n], id, name, kind) {
                        return Ok::<_, io::Error>(n);
                    }
                }
            });
            let Ok(n) = answer.await else { continue };
            let reply = &reply[..n?];
            if reply[2] & 0x02 == 0 {
                return addresses(reply, kind);
            }
            return timeout(DNS_TCP_LIMIT, self.ask_server_tcp(server, &query, id, name, kind)).await?;
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    async fn ask_server_tcp(
        &self,
        server: SocketAddr,
        query: &[u8],
        id: u16,
        name: &str,
        kind: u16,
    ) -> io::Result<Answer> {
        let socket = tcp_socket(server)?;
        self.hold_dns(&socket, server.ip())?;
        let mut stream = socket.connect(server).await?;
        let mut message = (query.len() as u16).to_be_bytes().to_vec();
        message.extend_from_slice(query);
        stream.write_all(&message).await?;
        let mut reply = vec![0u8; stream.read_u16().await? as usize];
        stream.read_exact(&mut reply).await?;
        if !dns_response_matches(&reply, id, name, kind) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        addresses(&reply, kind)
    }
}

struct Answer {
    exists: bool,
    found: Vec<IpAddr>,
    lifetime: u32,
}

impl Answer {
    fn is_good(&self, kind: u16) -> bool {
        self.exists && self.found.iter().all(|ip| is_public(*ip)) && (!self.found.is_empty() || kind == QTYPE_AAAA)
    }
}

static MEMORY: LazyLock<Mutex<HashMap<(String, u16), (Vec<IpAddr>, Instant)>>> = LazyLock::new(Mutex::default);

fn remembered(name: &str, kind: u16) -> Option<Vec<IpAddr>> {
    let memory = MEMORY.lock().unwrap();
    let (found, until) = memory.get(&(name.to_ascii_lowercase(), kind))?;
    (Instant::now() < *until).then(|| found.clone())
}

fn remember(name: &str, kind: u16, answer: &Answer) {
    let lifetime = answer.lifetime.clamp(*DNS_MEMORY.start(), *DNS_MEMORY.end());
    let mut memory = MEMORY.lock().unwrap();
    if memory.len() >= DNS_MEMORY_SIZE {
        memory.clear();
    }
    let until = Instant::now() + Duration::from_secs(lifetime.into());
    memory.insert((name.to_ascii_lowercase(), kind), (answer.found.clone(), until));
}

fn is_public_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains('.') && ![".local", ".localhost", ".lan", ".internal", ".home.arpa"].iter().any(|end| name.ends_with(end))
}

fn is_public(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(is_local(ip.into()) || a == 0 || a >= 224 || (a == 100 && b & 0xc0 == 64) || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(ip) => match ip.segments() {
            [0x2001, 0x4188, 2, 0x600, ..] => false,
            [0x64, 0xff9b, 0, 0, 0, 0, ..] => true,
            [first, ..] => first & 0xe000 == 0x2000,
        },
    }
}

fn addresses(reply: &[u8], kind: u16) -> io::Result<Answer> {
    match reply[3] & 0x0f {
        0 => read_addresses(reply, kind)
            .map(|(found, lifetime)| Answer { exists: true, found, lifetime })
            .ok_or_else(|| io::ErrorKind::InvalidData.into()),
        3 => Ok(Answer { exists: false, found: Vec::new(), lifetime: 0 }),
        code => Err(io::Error::other(format!("the DNS server answered with code {code}"))),
    }
}

fn read_addresses(reply: &[u8], kind: u16) -> Option<(Vec<IpAddr>, u32)> {
    fn after_name(reply: &[u8], mut at: usize) -> Option<usize> {
        loop {
            match *reply.get(at)? {
                0 => return Some(at + 1),
                0xc0.. => return Some(at + 2),
                len => at += 1 + len as usize,
            }
        }
    }
    let count = u16::from_be_bytes([*reply.get(6)?, *reply.get(7)?]);
    let mut at = after_name(reply, 12)? + 4;
    let mut found = Vec::new();
    let mut lifetime = u32::MAX;
    for _ in 0..count {
        at = after_name(reply, at)?;
        let head = reply.get(at..at + 10)?;
        lifetime = lifetime.min(u32::from_be_bytes([head[4], head[5], head[6], head[7]]));
        let len = u16::from_be_bytes([head[8], head[9]]) as usize;
        at += 10;
        let data = reply.get(at..at + len)?;
        at += len;
        if u16::from_be_bytes([head[0], head[1]]) == kind {
            if let Ok(ip) = <[u8; 4]>::try_from(data) {
                found.push(IpAddr::from(ip));
            } else if let Ok(ip) = <[u8; 16]>::try_from(data) {
                found.push(IpAddr::from(ip));
            }
        }
    }
    Some((found, lifetime))
}

pub(crate) mod reqwest {
    pub(crate) use ::reqwest::{header, redirect};

    use super::{current, lookup, Binding};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    pub(crate) struct Client;

    impl Client {
        pub(crate) fn builder() -> ::reqwest::ClientBuilder {
            let builder = ::reqwest::Client::builder();
            let source = match current() {
                Binding::Unbound => return builder,
                Binding::NoNetwork => None,
                Binding::Adapter(adapter) => adapter.ipv4.map(IpAddr::from).or(adapter.ipv6.map(IpAddr::from)),
            };
            let source = source.unwrap_or(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
            builder.no_proxy().local_address(source).dns_resolver(Arc::new(Names))
        }
    }

    struct Names;

    impl ::reqwest::dns::Resolve for Names {
        fn resolve(&self, name: ::reqwest::dns::Name) -> ::reqwest::dns::Resolving {
            Box::pin(async move {
                let found = lookup(name.as_str(), 0).await?;
                Ok(Box::new(found.into_iter()) as ::reqwest::dns::Addrs)
            })
        }
    }
}
