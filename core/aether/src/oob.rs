use std::io;
use std::net::{IpAddr, SocketAddr};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::apifront::{ApiRequest, ApiResponse, ReadySession};
use crate::error::{AetherError, Result};

pub const API_EDGES: &[&str] = &[
    "104.16.24.84",
    "104.16.192.82",
    "2606:4700::6810:1854",
    "2606:4700::6810:c052",
];
const OOB_CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
#[cfg(not(target_os = "android"))]
const OOB_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(8);
#[cfg(target_os = "android")]
const OOB_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(4);

const TLS_VARIANTS: [crate::apifront::Fingerprint; 2] = [
    crate::apifront::Fingerprint::Modern,
    crate::apifront::Fingerprint::Oob,
];

static PREFERRED_VARIANT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(255);

fn ordered_variants() -> [crate::apifront::Fingerprint; 2] {
    #[cfg(target_os = "android")]
    let mut order = [
        crate::apifront::Fingerprint::Oob,
        crate::apifront::Fingerprint::Modern,
    ];
    #[cfg(not(target_os = "android"))]
    let mut order = TLS_VARIANTS;
    let forced = match std::env::var("AETHER_OOB_TLS").ok().as_deref().map(str::trim) {
        Some("12") | Some("tls12") | Some("1.2") => Some(
            order
                .iter()
                .position(|f| *f == crate::apifront::Fingerprint::Oob)
                .unwrap_or(1),
        ),
        Some("13") | Some("tls13") | Some("1.3") => Some(
            order
                .iter()
                .position(|f| *f == crate::apifront::Fingerprint::Modern)
                .unwrap_or(0),
        ),
        _ => None,
    };
    let first = forced.or_else(|| {
        let p = PREFERRED_VARIANT.load(std::sync::atomic::Ordering::SeqCst) as usize;
        let mapped = match p {
            0 => order
                .iter()
                .position(|f| *f == crate::apifront::Fingerprint::Modern),
            1 => order
                .iter()
                .position(|f| *f == crate::apifront::Fingerprint::Oob),
            _ => None,
        };
        mapped
    });
    if let Some(first) = first {
        order.swap(0, first);
    }
    order
}

#[cfg(windows)]
fn schannel_enabled() -> bool {
    let on = matches!(
        std::env::var("AETHER_OOB_SCHANNEL").ok().as_deref().map(str::trim),
        Some("1") | Some("on") | Some("true") | Some("yes")
    );
    let forced_builtin = matches!(
        std::env::var("AETHER_OOB_TLS").ok().as_deref().map(str::trim),
        Some("12") | Some("tls12") | Some("1.2") | Some("13") | Some("tls13") | Some("1.3")
    );
    (on || schannel_only()) && !forced_builtin
}

#[cfg(windows)]
fn schannel_only() -> bool {
    matches!(
        std::env::var("AETHER_OOB_TLS").ok().as_deref().map(str::trim),
        Some("schannel")
    )
}

fn exchange_timeout() -> Duration {
    std::env::var("AETHER_OOB_METHOD_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(1_000, 60_000)))
        .unwrap_or(OOB_EXCHANGE_TIMEOUT)
}

fn note(message: &str) {
    let line = format!("Key: {message}");
    log::info!("{line}");
    crate::ffi::record_log(line);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OobMethod {
    DisoobByte0Ttl1,
    OobInSni5Ttl1,
    OobByte0NoTtl,
    DisoobByte0Ttl1Andr,
    DisoobByte0Ttl1Split,
    DisoobByte0Ttl1Plain,
}

#[cfg(not(target_os = "android"))]
pub const METHOD_ORDER: [OobMethod; 3] = [
    OobMethod::DisoobByte0Ttl1,
    OobMethod::OobInSni5Ttl1,
    OobMethod::OobByte0NoTtl,
];

#[cfg(target_os = "android")]
pub const METHOD_ORDER: [OobMethod; 6] = [
    OobMethod::DisoobByte0Ttl1,
    OobMethod::OobInSni5Ttl1,
    OobMethod::OobByte0NoTtl,
    OobMethod::DisoobByte0Ttl1Plain,
    OobMethod::DisoobByte0Ttl1Andr,
    OobMethod::DisoobByte0Ttl1Split,
];

impl OobMethod {
    pub fn name(self) -> &'static str {
        match self {
            OobMethod::DisoobByte0Ttl1 => "disoob-byte0-ttl1",
            OobMethod::OobInSni5Ttl1 => "oob-insni+5-ttl1",
            OobMethod::OobByte0NoTtl => "oob-byte0-nottl",
            OobMethod::DisoobByte0Ttl1Andr => "disoob-byte0-ttl1-andr",
            OobMethod::DisoobByte0Ttl1Split => "disoob-byte0-ttl1-split",
            OobMethod::DisoobByte0Ttl1Plain => "disoob-byte0-ttl1-plain",
        }
    }

    fn index(self) -> u8 {
        METHOD_ORDER.iter().position(|m| *m == self).unwrap_or(0) as u8
    }

    fn uses_ttl1(self) -> bool {
        !matches!(self, OobMethod::OobByte0NoTtl)
    }

    fn sni_rel(self) -> Option<usize> {
        match self {
            OobMethod::OobInSni5Ttl1 => Some(5),
            _ => None,
        }
    }

    fn split_after_oob(self) -> bool {
        matches!(self, OobMethod::DisoobByte0Ttl1Split)
    }

    fn plain_ttl_desync(self) -> bool {
        matches!(self, OobMethod::DisoobByte0Ttl1Plain)
    }

    pub fn pause(self) -> Duration {
        #[cfg(target_os = "android")]
        {
            return if self.uses_ttl1() {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(30)
            };
        }
        #[cfg(not(target_os = "android"))]
        match self {
            OobMethod::DisoobByte0Ttl1 => Duration::from_millis(50),
            _ => Duration::from_millis(30),
        }
    }
}

fn wall_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

static PREFERRED: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(255);

pub fn ordered_methods() -> Vec<OobMethod> {
    if let Ok(raw) = std::env::var("AETHER_OOB_METHODS") {
        let picked: Vec<OobMethod> = raw
            .split(',')
            .filter_map(|name| METHOD_ORDER.iter().copied().find(|m| m.name() == name.trim()))
            .collect();
        if !picked.is_empty() {
            return picked;
        }
    }
    let preferred = PREFERRED.load(std::sync::atomic::Ordering::SeqCst) as usize;
    let mut out = Vec::with_capacity(METHOD_ORDER.len());
    if let Some(first) = METHOD_ORDER.get(preferred) {
        out.push(*first);
    }
    for m in METHOD_ORDER {
        if !out.contains(&m) {
            out.push(m);
        }
    }
    out
}

pub trait DesyncSocket {
    fn poll_oob_prefix(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        method: OobMethod,
        sni_host: &str,
    ) -> Poll<io::Result<usize>>;
}

impl DesyncSocket for TcpStream {
    fn poll_oob_prefix(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        method: OobMethod,
        sni_host: &str,
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.poll_write_ready(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            match self.try_io(Interest::WRITABLE, || oob_prefix_send(self, buf, method, sni_host)) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                other => return Poll::Ready(other),
            }
        }
    }
}

#[cfg(windows)]
const FALLBACK_TTL: u32 = 128;
#[cfg(not(windows))]
const FALLBACK_TTL: u32 = 64;

pub(crate) fn current_ttl(sock: &socket2::SockRef<'_>, v6: bool) -> u32 {
    let value = if v6 { sock.unicast_hops_v6() } else { sock.ttl_v4() };
    match value {
        Ok(ttl) if ttl > 0 && ttl < 256 => ttl,
        _ => FALLBACK_TTL,
    }
}

pub(crate) fn set_ttl(sock: &socket2::SockRef<'_>, v6: bool, ttl: u32) -> io::Result<()> {
    if v6 {
        let hops = sock.set_unicast_hops_v6(ttl);
        let _ = sock.set_ttl_v4(ttl);
        hops
    } else {
        sock.set_ttl_v4(ttl)
    }
}

fn find_sni(buf: &[u8], host: &str) -> Option<usize> {
    let name = host.as_bytes();
    if name.is_empty() || name.len() > buf.len() {
        return None;
    }
    buf.windows(name.len()).position(|w| w == name)
}

pub fn split_offset(buf: &[u8], method: OobMethod, sni_host: &str) -> usize {
    match method.sni_rel() {
        None => 0,
        Some(rel) => {
            let start = find_sni(buf, sni_host).unwrap_or(0);
            let off = start + rel;
            if off >= buf.len() {
                0
            } else {
                off
            }
        }
    }
}

fn send_all_now(sock: &socket2::SockRef<'_>, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    let sent = sock.send(data)?;
    if sent != data.len() {
        return Err(io::Error::other(format!(
            "oob: short prefix send ({sent} of {} bytes)",
            data.len()
        )));
    }
    Ok(())
}

fn oob_prefix_send(
    tcp: &TcpStream,
    buf: &[u8],
    method: OobMethod,
    sni_host: &str,
) -> io::Result<usize> {
    if buf.len() < 2 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "oob: hello too short"));
    }
    let sock = socket2::SockRef::from(tcp);
    let v6 = matches!(tcp.peer_addr()?, SocketAddr::V6(_));
    let off = split_offset(buf, method, sni_host);
    let saved = current_ttl(&sock, v6);
    let ttl1 = method.uses_ttl1();

    #[cfg(target_os = "android")]
    {
        let _ = sock.set_out_of_band_inline(false);
        let _ = tcp.set_nodelay(true);
        note(&format!(
            "t={} OOB {} prefix start: hello={} off={off} saved_ttl={saved} ttl1={ttl1} peer={:?}",
            wall_ms(),
            method.name(),
            buf.len(),
            tcp.peer_addr().ok()
        ));
    }

    if method.plain_ttl_desync() {
        set_ttl(&sock, v6, 1)?;
        #[cfg(target_os = "android")]
        {
            let got = current_ttl(&sock, v6);
            note(&format!(
                "t={} OOB {}: TTL set to 1 (readback={got}) plain-no-MSG_OOB",
                wall_ms(),
                method.name()
            ));
            if got != 1 {
                return Err(io::Error::other(format!(
                    "oob: TTL set to 1 failed (readback {got})"
                )));
            }
        }
        send_all_now(&sock, &buf[0..1])?;
        set_ttl(&sock, v6, saved)?;
        let now = current_ttl(&sock, v6);
        #[cfg(target_os = "android")]
        note(&format!(
            "t={} OOB {}: plain byte0 sent; TTL restored want={saved} readback={now}",
            wall_ms(),
            method.name()
        ));
        if now != saved {
            return Err(io::Error::other(format!(
                "oob: TTL not restored (is {now}, want {saved})"
            )));
        }
        let line = format!(
            "Key: OOB {} hello {} bytes, plain TTL1 byte0 (no MSG_OOB), resume=0, ttl {}",
            method.name(),
            buf.len(),
            current_ttl(&sock, v6)
        );
        log::info!("{line}");
        crate::ffi::record_log(line);
        return Ok(0);
    }

    if ttl1 {
        set_ttl(&sock, v6, 1)?;
        #[cfg(target_os = "android")]
        {
            let got = current_ttl(&sock, v6);
            note(&format!(
                "t={} OOB {}: TTL set to 1 (readback={got})",
                wall_ms(),
                method.name()
            ));
            if got != 1 {
                return Err(io::Error::other(format!(
                    "oob: TTL set to 1 failed (readback {got})"
                )));
            }
        }
    }
    let result = (|| {
        send_all_now(&sock, &buf[..off])?;
        let sent = sock.send_out_of_band(&buf[off..off + 1])?;
        if sent != 1 {
            return Err(io::Error::other("oob: urgent byte was not sent"));
        }
        #[cfg(target_os = "android")]
        note(&format!(
            "t={} OOB {}: sent prefix {} + urgent 1 byte (ttl1={ttl1})",
            wall_ms(),
            method.name(),
            off
        ));
        Ok(())
    })();
    if ttl1 {
        #[cfg(all(not(windows), not(target_os = "android")))]
        if result.is_ok() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let restored = set_ttl(&sock, v6, saved);
        result?;
        restored?;
        let now = current_ttl(&sock, v6);
        #[cfg(target_os = "android")]
        note(&format!(
            "t={} OOB {}: TTL restored want={saved} readback={now}",
            wall_ms(),
            method.name()
        ));
        if now != saved {
            return Err(io::Error::other(format!(
                "oob: TTL not restored (is {now}, want {saved})"
            )));
        }
    } else {
        result?;
    }

    let resume = if method.split_after_oob() && off == 0 {
        send_all_now(&sock, &buf[0..1])?;
        #[cfg(target_os = "android")]
        note(&format!(
            "t={} OOB {}: sent normal byte0 (split); resume=1",
            wall_ms(),
            method.name()
        ));
        1
    } else {
        off
    };

    let line = format!(
        "Key: OOB {} hello {} bytes, urgent byte at {off}, resume={resume}, ttl {}",
        method.name(),
        buf.len(),
        current_ttl(&sock, v6)
    );
    log::info!("{line}");
    crate::ffi::record_log(line);
    Ok(resume)
}

pub fn builtin_edges() -> Vec<SocketAddr> {
    API_EDGES
        .iter()
        .filter_map(|raw| raw.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 443))
        .collect()
}

fn spawn_handshake(
    set: &mut tokio::task::JoinSet<Result<ReadySession>>,
    host: &str,
    address: SocketAddr,
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
) {
    let host = host.to_string();
    set.spawn(async move {
        crate::apifront::open_oob_session_at(&host, address, method, fingerprint).await
    });
}

pub async fn open_session(
    host: &str,
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
) -> Result<ReadySession> {
    open_session_excluding(host, method, fingerprint, None).await
}

async fn open_session_excluding(
    host: &str,
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
    exclude: Option<SocketAddr>,
) -> Result<ReadySession> {
    let mut tried: Vec<SocketAddr> = exclude.into_iter().collect();
    let mut set: tokio::task::JoinSet<Result<ReadySession>> = tokio::task::JoinSet::new();
    note(&format!(
        "OOB method {} / {} started to {host} via {}",
        method.name(),
        fingerprint.label(),
        API_EDGES.join(", ")
    ));
    for address in builtin_edges() {
        if tried.contains(&address) {
            continue;
        }
        tried.push(address);
        spawn_handshake(&mut set, host, address, method, fingerprint);
    }
    let mut resolvers: tokio::task::JoinSet<(Vec<IpAddr>, String)> = tokio::task::JoinSet::new();
    {
        let host = host.to_string();
        resolvers.spawn(async move {
            crate::dns::resolve_a_parallel(&host, Duration::from_secs(4)).await
        });
    }
    {
        let host = host.to_string();
        resolvers.spawn(async move {
            (crate::dns::resolve_aaaa_doh(&host).await, "doh AAAA".to_string())
        });
    }
    let mut last: Option<AetherError> = None;
    let deadline = tokio::time::sleep(OOB_CONNECT_TIMEOUT);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            joined = resolvers.join_next(), if !resolvers.is_empty() => {
                if let Some(Ok((ips, source))) = joined {
                    for ip in ips.into_iter().filter(|ip| crate::dns::is_cloudflare_ip(*ip)) {
                        let address = SocketAddr::new(ip, 443);
                        if !tried.contains(&address) {
                            note(&format!("OOB: {host} also resolved to {ip} ({source})"));
                            tried.push(address);
                            spawn_handshake(&mut set, host, address, method, fingerprint);
                        }
                    }
                }
                if set.is_empty() && resolvers.is_empty() {
                    break;
                }
            }
            joined = set.join_next(), if !set.is_empty() => {
                match joined {
                    Some(Ok(Ok(session))) => {
                        set.abort_all();
                        resolvers.abort_all();
                        return Ok(session);
                    }
                    Some(Ok(Err(error))) => last = Some(error),
                    _ => {}
                }
                if set.is_empty() && resolvers.is_empty() {
                    break;
                }
            }
            _ = &mut deadline => {
                set.abort_all();
                resolvers.abort_all();
                last = Some(AetherError::Api(format!("OOB {} {host}: handshake timed out", method.name())));
                break;
            }
        }
    }
    Err(last.unwrap_or_else(|| {
        AetherError::Api(format!("OOB {} {host}: no API address answered", method.name()))
    }))
}

const ATTEMPT_PAUSE: Duration = Duration::from_secs(1);
const KEEP_IDLE: Duration = Duration::from_secs(60);

fn keep_idle() -> Duration {
    std::env::var("AETHER_OOB_KEEP_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.min(600_000)))
        .unwrap_or(KEEP_IDLE)
}

struct Kept {
    tls: crate::apifront::SessionTls,
    host: String,
    address: SocketAddr,
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
    route: &'static str,
    since: std::time::Instant,
}

static KEPT: std::sync::Mutex<Option<Kept>> = std::sync::Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Winner {
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
    address: SocketAddr,
}

static WINNER: std::sync::Mutex<Option<Winner>> = std::sync::Mutex::new(None);

fn take_kept() -> Option<Kept> {
    KEPT.lock().ok().and_then(|mut slot| slot.take())
}

fn park(kept: Kept) {
    if keep_idle().is_zero() {
        return;
    }
    if let Ok(mut slot) = KEPT.lock() {
        *slot = Some(kept);
    }
}

fn winner() -> Option<Winner> {
    WINNER.lock().ok().and_then(|slot| *slot)
}

fn record_winner(method: OobMethod, fingerprint: crate::apifront::Fingerprint, address: SocketAddr) {
    PREFERRED.store(method.index(), std::sync::atomic::Ordering::SeqCst);
    if let Some(index) = TLS_VARIANTS.iter().position(|f| *f == fingerprint) {
        PREFERRED_VARIANT.store(index as u8, std::sync::atomic::Ordering::SeqCst);
    }
    if let Ok(mut slot) = WINNER.lock() {
        *slot = Some(Winner { method, fingerprint, address });
    }
}

async fn open_session_one(
    host: &str,
    address: SocketAddr,
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
) -> Result<ReadySession> {
    tokio::time::timeout(
        OOB_CONNECT_TIMEOUT,
        crate::apifront::open_oob_session_at(host, address, method, fingerprint),
    )
    .await
    .map_err(|_| AetherError::Api(format!("OOB {} {address}: handshake timed out", method.name())))?
}

async fn exchange_and_keep(
    #[allow(unused_mut)] mut tls: crate::apifront::SessionTls,
    host: &str,
    address: SocketAddr,
    method: OobMethod,
    fingerprint: crate::apifront::Fingerprint,
    route: &'static str,
    request: &ApiRequest,
    reused: bool,
) -> Result<ApiResponse> {
    let started = std::time::Instant::now();

    #[cfg(target_os = "android")]
    {
        let _ = (host, reused);
        note(&format!(
            "t={} OOB {} / {} -> {} {} on fresh connection {address} (Connection:close, no keep-alive)",
            wall_ms(),
            method.name(),
            fingerprint.label(),
            request.method,
            request.path
        ));
        let outcome = tokio::time::timeout(
            exchange_timeout(),
            crate::apifront::exchange_close(tls, request, address, fingerprint, route),
        )
        .await;
        return match outcome {
            Ok(Ok(response)) => {
                record_winner(method, fingerprint, address);
                note(&format!(
                    "t={} OOB {} / {} {} {} answered {} in {} ms on a new connection {address} (closed)",
                    wall_ms(),
                    method.name(),
                    fingerprint.label(),
                    request.method,
                    request.path,
                    response.status,
                    started.elapsed().as_millis()
                ));
                Ok(response)
            }
            Ok(Err(error)) => {
                note(&format!(
                    "t={} OOB exchange with {address} failed after {} ms: {error}",
                    wall_ms(),
                    started.elapsed().as_millis()
                ));
                Err(error)
            }
            Err(_) => {
                note(&format!(
                    "t={} OOB exchange with {address} timed out after {} ms (0-byte risk)",
                    wall_ms(),
                    started.elapsed().as_millis()
                ));
                Err(AetherError::Api(format!("OOB exchange with {address} timed out")))
            }
        };
    }

    #[cfg(not(target_os = "android"))]
    {
    let outcome = tokio::time::timeout(
        exchange_timeout(),
        crate::apifront::exchange_keep_alive(&mut tls, request, address, fingerprint, route),
    )
    .await;
    match outcome {
        Ok(Ok((response, reusable))) => {
            record_winner(method, fingerprint, address);
            note(&format!(
                "OOB {} / {} {} {} answered {} in {} ms on {} connection {address}{}",
                method.name(),
                fingerprint.label(),
                request.method,
                request.path,
                response.status,
                started.elapsed().as_millis(),
                if reused { "the kept-alive" } else { "a new" },
                if reusable { " (kept open for the next request)" } else { " (server closed it)" }
            ));
            if reusable {
                park(Kept {
                    tls,
                    host: host.to_string(),
                    address,
                    method,
                    fingerprint,
                    route,
                    since: std::time::Instant::now(),
                });
            }
            Ok(response)
        }
        Ok(Err(error)) => Err(error),
        Err(_) => Err(AetherError::Api(format!("OOB exchange with {address} timed out"))),
    }
    }
}

pub async fn send_on(session: ReadySession, method: OobMethod, request: &ApiRequest) -> Result<ApiResponse> {
    let (tls, address, fingerprint, route) = session.into_parts();
    exchange_and_keep(tls, &request.host, address, method, fingerprint, route, request, false).await
}

async fn try_kept(request: &ApiRequest) -> Option<Result<(ApiResponse, OobMethod)>> {
    #[cfg(target_os = "android")]
    {
        let _ = request;
        if let Some(kept) = take_kept() {
            note(&format!(
                "t={} OOB android: dropping kept connection {} (fresh per request)",
                wall_ms(),
                kept.address
            ));
        }
        return None;
    }
    #[cfg(not(target_os = "android"))]
    {
    let kept = take_kept()?;
    let idle = kept.since.elapsed();
    if kept.host != request.host || idle > keep_idle() {
        note(&format!(
            "OOB: dropping the kept connection {} (idle {} ms)",
            kept.address,
            idle.as_millis()
        ));
        return None;
    }
    note(&format!(
        "OOB {} / {} -> {} {} on the kept-alive connection {} (idle {} ms, no new hello)",
        kept.method.name(),
        kept.fingerprint.label(),
        request.method,
        request.path,
        kept.address,
        idle.as_millis()
    ));
    let method = kept.method;
    let address = kept.address;
    match exchange_and_keep(
        kept.tls,
        &kept.host,
        kept.address,
        kept.method,
        kept.fingerprint,
        kept.route,
        request,
        true,
    )
    .await
    {
        Ok(response) => Some(Ok((response, method))),
        Err(error) => {
            note(&format!(
                "OOB kept connection {address} failed: {error}; opening a new one (winner combination first)"
            ));
            None
        }
    }
    }
}


fn variant_plan() -> Vec<Option<crate::apifront::Fingerprint>> {
    #[cfg(windows)]
    if schannel_only() {
        return vec![None];
    }
    let mut plan: Vec<Option<crate::apifront::Fingerprint>> =
        ordered_variants().into_iter().map(Some).collect();
    #[cfg(windows)]
    if schannel_enabled() {
        plan.push(None);
    }
    plan
}

async fn fetch_with_skip(
    method: OobMethod,
    request: &ApiRequest,
    skip: Option<(crate::apifront::Fingerprint, SocketAddr)>,
    first_attempt: &mut bool,
) -> Result<ApiResponse> {
    let mut last: Option<AetherError> = None;
    let mut builtin_stopped = false;
    for variant in variant_plan() {
        if builtin_stopped && variant.is_some() {
            continue;
        }
        if !*first_attempt {
            tokio::time::sleep(ATTEMPT_PAUSE).await;
        }
        *first_attempt = false;
        match variant {
            Some(fingerprint) => {
                let exclude = skip.filter(|(f, _)| *f == fingerprint).map(|(_, a)| a);
                let session = match open_session_excluding(&request.host, method, fingerprint, exclude).await {
                    Ok(session) => session,
                    Err(error) => {
                        builtin_stopped = true;
                        last = Some(last.unwrap_or(error));
                        continue;
                    }
                };
                note(&format!(
                    "OOB {} / {} -> {} {} via {}",
                    method.name(),
                    fingerprint.label(),
                    request.method,
                    request.path,
                    session.address
                ));
                match send_on(session, method, request).await {
                    Ok(response) => return Ok(response),
                    Err(error) => {
                        note(&format!(
                            "OOB {} / {} exchange failed: {error}",
                            method.name(),
                            fingerprint.label()
                        ));
                        last = Some(error);
                    }
                }
            }
            None => {
                #[cfg(windows)]
                match crate::oob_schannel::fetch(method, request).await {
                    Ok(response) => {
                        note(&format!(
                            "OOB {} / schannel answered {} ({} {})",
                            method.name(),
                            response.status,
                            request.method,
                            request.path
                        ));
                        PREFERRED.store(method.index(), std::sync::atomic::Ordering::SeqCst);
                        return Ok(response);
                    }
                    Err(crate::oob_schannel::Failure::Handshake(error))
                    | Err(crate::oob_schannel::Failure::Exchange(error)) => {
                        note(&format!("OOB {} / schannel failed: {error}", method.name()));
                        last = Some(error);
                    }
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| AetherError::Api(format!("OOB {}: no variant ran", method.name()))))
}

pub async fn fetch_with(method: OobMethod, request: &ApiRequest) -> Result<ApiResponse> {
    let mut first = true;
    fetch_with_skip(method, request, None, &mut first).await
}

pub async fn fetch(request: &ApiRequest) -> Result<(ApiResponse, OobMethod)> {
    if let Some(Ok(done)) = try_kept(request).await {
        return Ok(done);
    }
    let mut failures: Vec<String> = Vec::new();
    let mut skip: Option<Winner> = None;
    let mut first_attempt = true;
    if let Some(w) = winner() {
        if ordered_methods().contains(&w.method) {
            note(&format!(
                "OOB: new connection with the winner first: {} / {} via {}",
                w.method.name(),
                w.fingerprint.label(),
                w.address
            ));
            first_attempt = false;
            match open_session_one(&request.host, w.address, w.method, w.fingerprint).await {
                Ok(session) => {
                    note(&format!(
                        "OOB {} / {} -> {} {} via {}",
                        w.method.name(),
                        w.fingerprint.label(),
                        request.method,
                        request.path,
                        session.address
                    ));
                    match send_on(session, w.method, request).await {
                        Ok(response) => {
                            note(&format!(
                                "OOB method {} won ({} {} answered {} over {})",
                                w.method.name(),
                                request.method,
                                request.path,
                                response.status,
                                response.route
                            ));
                            return Ok((response, w.method));
                        }
                        Err(error) => {
                            note(&format!("OOB winner combination exchange failed: {error}"));
                            failures.push(format!("winner {}: {error}", w.method.name()));
                        }
                    }
                }
                Err(error) => {
                    note(&format!("OOB winner combination handshake failed: {error}"));
                    failures.push(format!("winner {}: {error}", w.method.name()));
                }
            }
            skip = Some(w);
        }
    }
    #[cfg(target_os = "android")]
    let mut skip_ttl1_rest = false;
    for method in ordered_methods() {
        #[cfg(target_os = "android")]
        if skip_ttl1_rest && method.uses_ttl1() {
            note(&format!(
                "OOB android: skipping {} (nottl already hung after handshake; TTL1 burns time)",
                method.name()
            ));
            failures.push(format!("{}: skipped after nottl 0-byte hang", method.name()));
            continue;
        }
        let skip_here = skip
            .filter(|w| w.method == method)
            .map(|w| (w.fingerprint, w.address));
        match fetch_with_skip(method, request, skip_here, &mut first_attempt).await {
            Ok(response) => {
                note(&format!(
                    "OOB method {} won ({} {} answered {} over {})",
                    method.name(),
                    request.method,
                    request.path,
                    response.status,
                    response.route
                ));
                return Ok((response, method));
            }
            Err(error) => {
                note(&format!("OOB method {} failed: {error}", method.name()));
                #[cfg(target_os = "android")]
                {
                    let msg = error.to_string();
                    if matches!(method, OobMethod::OobByte0NoTtl)
                        && (msg.contains("timed out")
                            || msg.contains("0-byte")
                            || msg.contains("exchange")
                            || msg.contains("first_byte"))
                    {
                        skip_ttl1_rest = true;
                        note(
                            "OOB android: nottl hung after handshake; skipping TTL1 methods so caller can use Worker relay",
                        );
                    }
                }
                failures.push(format!("{}: {error}", method.name()));
            }
        }
    }
    Err(AetherError::Api(format!(
        "all OOB methods failed ({})",
        failures.join("; ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_builtin_api_edges_cover_both_families_and_are_cloudflare() {
        let edges = builtin_edges();
        assert_eq!(edges.len(), API_EDGES.len());
        assert!(edges.iter().any(|a| a.is_ipv4()));
        assert!(edges.iter().any(|a| a.is_ipv6()));
        assert!(edges.iter().all(|a| crate::dns::is_cloudflare_ip(a.ip()) && a.port() == 443));
    }

    #[test]
    fn methods_are_tried_in_the_proven_order_and_split_where_the_test_did() {
        #[cfg(not(target_os = "android"))]
        assert_eq!(
            METHOD_ORDER.iter().map(|m| m.name()).collect::<Vec<_>>(),
            ["disoob-byte0-ttl1", "oob-insni+5-ttl1", "oob-byte0-nottl"]
        );
        #[cfg(target_os = "android")]
        assert_eq!(
            METHOD_ORDER.iter().map(|m| m.name()).collect::<Vec<_>>(),
            [
                "disoob-byte0-ttl1",
                "oob-insni+5-ttl1",
                "oob-byte0-nottl",
                "disoob-byte0-ttl1-plain",
                "disoob-byte0-ttl1-andr",
                "disoob-byte0-ttl1-split",
            ]
        );
        let hello = b"\x16\x03\x01....\x00\x18api.cloudflareclient.com....";
        let sni = find_sni(hello, "api.cloudflareclient.com").unwrap();
        assert_eq!(split_offset(hello, OobMethod::OobInSni5Ttl1, "api.cloudflareclient.com"), sni + 5);
        assert_eq!(split_offset(hello, OobMethod::DisoobByte0Ttl1, "api.cloudflareclient.com"), 0);
        assert_eq!(split_offset(hello, OobMethod::OobByte0NoTtl, "api.cloudflareclient.com"), 0);
        assert_eq!(split_offset(b"\x16\x03\x01xx", OobMethod::OobInSni5Ttl1, "nope.example"), 0);
    }

    async fn delivered(method: OobMethod) -> Vec<u8> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut got = Vec::new();
            stream.read_to_end(&mut got).await.unwrap();
            got
        });
        let tcp = TcpStream::connect(address).await.unwrap();
        tcp.set_nodelay(true).unwrap();
        let before = current_ttl(&socket2::SockRef::from(&tcp), false);
        let mut stream = crate::fragment::FragmentingStream::new(
            tcp,
            crate::fragment::FragmentConfig::disabled(),
        )
        .with_oob(method, "api.cloudflareclient.com");
        stream.write_all(HELLO).await.unwrap();
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let after = current_ttl(&socket2::SockRef::from(stream.get_ref()), false);
        assert_eq!(after, before, "{} left the TTL changed", method.name());
        drop(stream);
        server.await.unwrap()
    }

    const HELLO: &[u8] = b"\x16\x03\x01\x00\x40hello\x00\x18api.cloudflareclient.com-rest-of-hello";

    #[tokio::test]
    async fn every_method_delivers_the_hello_without_the_urgent_byte() {
        for method in METHOD_ORDER {
            if method.plain_ttl_desync() {
                continue;
            }
            assert_eq!(delivered(method).await, HELLO.to_vec(), "{}", method.name());
        }
    }
}
