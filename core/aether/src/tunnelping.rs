use std::cmp::Reverse;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::aethernoize::AetherNoizeConfig;
use crate::error::{AetherError, Result};
use crate::masque_h2;
use crate::netstack;
use crate::noize::NoizeConfig;
use crate::quic;
use crate::socks;
use crate::wireguard;

const PING_MTU: usize = 1280;
const HTTP_PROBE_HOST: &str = "www.gstatic.com";
const HTTP_PROBE_PATH: &str = "/generate_204";

struct AbortGuard<T>(tokio::task::JoinHandle<T>);

impl<T> Drop for AbortGuard<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn http_probe_port() -> u16 {
    std::env::var("AETHER_IRONCLAD_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(80)
}

pub(crate) async fn http_probe(stack: &netstack::StackHandle) -> Result<()> {
    let ip = socks::dns_resolve(stack, HTTP_PROBE_HOST).await?;
    let dst = SocketAddr::new(ip, http_probe_port());

    let conn = stack.open_tcp(dst).await?;
    let (sender, mut from_stack) = conn.into_split();

    let request = format!(
        "GET {HTTP_PROBE_PATH} HTTP/1.1\r\nHost: {HTTP_PROBE_HOST}\r\nConnection: close\r\nUser-Agent: aether-ironclad\r\n\r\n"
    );
    sender.send(request.into_bytes()).await?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    let mut buf = Vec::new();
    let mut timed_out = false;

    loop {
        match tokio::time::timeout_at(deadline, from_stack.recv()).await {
            Ok(Some(chunk)) => {
                buf.extend_from_slice(&chunk);
                if buf.windows(2).any(|w| w == b"\r\n") || buf.len() >= 128 {
                    break;
                }
            }
            Ok(None) => break,
            Err(_) => {
                timed_out = true;
                break;
            }
        }
    }

    sender.close().await;

    if timed_out {
        return Err(AetherError::Other("http probe response timeout".into()));
    }

    let response = String::from_utf8_lossy(&buf);
    let status_line = response.lines().next().unwrap_or("").trim();

    if http_status_code(status_line) == Some(204) {
        Ok(())
    } else {
        Err(AetherError::Other(format!(
            "unexpected http probe response: {status_line}"
        )))
    }
}

#[cfg(feature = "pow-diagnostics")]
pub(crate) async fn diagnostic_https_probe(stack: &netstack::StackHandle) -> Result<()> {
    let host = "speed.cloudflare.com";
    let ip = socks::dns_resolve(stack, host).await?;
    read_https_probe(stack, SocketAddr::new(ip, 443), host, "/__down?bytes=1", "*/*", &HttpTrace::default()).await
}

#[cfg(feature = "direct-support")]
async fn direct_https_probe(stack: &netstack::StackHandle, traces: &[HttpTrace; 2]) -> Result<()> {
    let cloudflare = read_https_probe(
        stack, "1.1.1.1:443".parse().unwrap(), "cloudflare-dns.com",
        "/dns-query?name=example.com&type=A", "application/dns-json", &traces[0],
    );
    let google = read_https_probe(
        stack, "8.8.8.8:443".parse().unwrap(), "dns.google",
        "/resolve?name=example.com&type=A", "application/json", &traces[1],
    );
    tokio::pin!(cloudflare, google);
    tokio::select! {
        result = &mut cloudflare => if result.is_ok() { result } else { google.await },
        result = &mut google => if result.is_ok() { result } else { cloudflare.await },
    }
}

#[cfg(feature = "direct-support")]
async fn direct_page(
    stack: &netstack::StackHandle,
    host: &'static str,
    path: &'static str,
    trace: &HttpTrace,
) -> Result<()> {
    trace.step("dns");
    let begun = Instant::now();
    let ip = socks::dns_resolve(stack, host).await;
    trace.looked_up(ip.is_ok(), begun.elapsed());
    match ip {
        Ok(ip) => read_https_probe(stack, SocketAddr::new(ip, 443), host, path, "*/*", trace).await,
        Err(error) => {
            let failed = Err(error);
            trace.finish(&failed);
            failed
        }
    }
}

#[cfg(feature = "direct-support")]
pub(crate) async fn direct_route_check(stack: &netstack::StackHandle, quiet: Duration) -> (Result<()>, String) {
    let by_ip = [HttpTrace::default(), HttpTrace::default()];
    let by_name = [HttpTrace::default(), HttpTrace::default()];
    let result = direct_route_steps(stack, quiet, &by_ip, &by_name).await;
    let detail = format!(
        "by_ip[{}; {}] by_name[{}; {}]",
        by_ip[0].render("1.1.1.1"), by_ip[1].render("8.8.8.8"),
        by_name[0].render("google"), by_name[1].render("cloudflare"),
    );
    (result, detail)
}

#[cfg(feature = "direct-support")]
const CHECK_CEILING: Duration = Duration::from_secs(12);

#[cfg(feature = "direct-support")]
async fn while_moving<T>(
    traces: &[HttpTrace; 2],
    quiet: Duration,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    let begun = tokio::time::Instant::now();
    let mut until = begun + quiet;
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = &mut work => return Some(result),
            () = tokio::time::sleep_until(until) => {}
        }
        let moved = traces.iter().filter_map(HttpTrace::moved).max().unwrap_or(begun);
        let next = (moved + quiet).min(begun + CHECK_CEILING.max(quiet * 2));
        if next <= until {
            return None;
        }
        until = next;
    }
}
#[cfg(feature = "direct-support")]
async fn direct_route_steps(
    stack: &netstack::StackHandle,
    quiet: Duration,
    by_ip: &[HttpTrace; 2],
    by_name: &[HttpTrace; 2],
) -> Result<()> {
    while_moving(by_ip, quiet, direct_https_probe(stack, by_ip))
        .await.ok_or_else(|| AetherError::Other("Direct HTTPS check timed out".into()))??;
    let second = async {
        let google = direct_page(stack, "www.google.com", "/robots.txt", &by_name[0]);
        let cloudflare = direct_page(stack, "www.cloudflare.com", "/cdn-cgi/trace", &by_name[1]);
        tokio::pin!(google, cloudflare);
        tokio::select! {
            result = &mut google => if result.is_ok() { result } else { cloudflare.await },
            result = &mut cloudflare => if result.is_ok() { result } else { google.await },
        }
    };
    while_moving(by_name, quiet, second)
        .await.ok_or_else(|| AetherError::Other("Direct route stalled after its first reply".into()))?
}

#[cfg(feature = "direct-support")]
pub(crate) async fn dns_over_https(
    stack: &netstack::StackHandle,
    server: SocketAddr,
    host: &str,
    query: &[u8],
) -> Result<Vec<u8>> {
    use base64::Engine;
    let question = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query);
    https_get(
        stack, server, host, &format!("/dns-query?dns={question}"), "application/dns-message", true,
        &HttpTrace::default(),
    ).await
}

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
#[derive(Default)]
pub(crate) struct HttpTrace(std::sync::Mutex<TraceState>);

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
#[derive(Default)]
struct TraceState {
    started: Option<Instant>,
    ended: Option<Duration>,
    step: &'static str,
    outcome: &'static str,
    lookup: Option<(bool, Duration)>,
    moved: Option<tokio::time::Instant>,
    sent: usize,
    received: usize,
}

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
impl HttpTrace {
    fn with<R>(&self, change: impl FnOnce(&mut TraceState) -> R) -> R {
        change(&mut self.0.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    fn step(&self, step: &'static str) {
        self.with(|state| {
            state.started.get_or_insert_with(Instant::now);
            state.step = step;
        });
    }

    #[cfg_attr(not(feature = "direct-support"), allow(dead_code))]
    fn looked_up(&self, found: bool, took: Duration) {
        self.with(|state| {
            state.lookup = Some((found, took));
            state.moved = Some(tokio::time::Instant::now());
        });
    }

    fn sent(&self, bytes: usize) {
        self.with(|state| state.sent += bytes);
    }

    fn received(&self, bytes: usize) {
        self.with(|state| {
            state.received += bytes;
            state.moved = Some(tokio::time::Instant::now());
        });
    }

    #[cfg_attr(not(feature = "direct-support"), allow(dead_code))]
    fn moved(&self) -> Option<tokio::time::Instant> {
        self.with(|state| state.moved)
    }

    fn finish<T>(&self, result: &Result<T>) {
        self.with(|state| {
            state.ended = Some(state.started.map_or(Duration::ZERO, |started| started.elapsed()));
            state.outcome = match result {
                Ok(_) => "ok",
                Err(error) => trace_error(error),
            };
        });
    }

    #[cfg_attr(not(feature = "direct-support"), allow(dead_code))]
    pub(crate) fn render(&self, label: &str) -> String {
        self.with(|state| {
            let Some(started) = state.started else {
                return format!("{label}=not_started");
            };
            let result = match state.ended {
                None => format!("cut@{}", state.step),
                Some(_) if state.outcome == "ok" => "ok".into(),
                Some(_) => format!("{}@{}", state.outcome, state.step),
            };
            let took = state.ended.unwrap_or_else(|| started.elapsed());
            let lookup = state.lookup.map_or_else(String::new, |(found, took)| {
                format!(" dns={}/{}ms", if found { "ok" } else { "failed" }, took.as_millis())
            });
            format!("{label}={result} {}ms{lookup} in={} out={}", took.as_millis(), state.received, state.sent)
        })
    }
}

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
fn trace_error(error: &AetherError) -> &'static str {
    match error {
        AetherError::Tls(_) => "tls_error",
        AetherError::Io(_) => "io_error",
        AetherError::Masque(message) if message.contains("unexpected status") => "bad_status",
        AetherError::Masque(message) if message.contains("ended early") => "short_reply",
        AetherError::Masque(message) if message.contains("stream closed") => "closed",
        AetherError::Other(message) if message.starts_with("dns timeout") => "dns_timeout",
        AetherError::Other(message) if message.starts_with("no A record") => "no_address",
        _ => "error",
    }
}

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
async fn read_https_probe(
    stack: &netstack::StackHandle,
    address: SocketAddr,
    host: &str,
    path: &str,
    accept: &str,
    trace: &HttpTrace,
) -> Result<()> {
    https_get(stack, address, host, path, accept, false, trace).await.map(|_| ())
}

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
async fn https_get(
    stack: &netstack::StackHandle,
    address: SocketAddr,
    host: &str,
    path: &str,
    accept: &str,
    whole: bool,
    trace: &HttpTrace,
) -> Result<Vec<u8>> {
    trace.step("tcp");
    let result = https_exchange(stack, address, host, path, accept, whole, trace).await;
    trace.finish(&result);
    result
}

#[cfg(any(feature = "pow-diagnostics", feature = "direct-support"))]
async fn https_exchange(
    stack: &netstack::StackHandle,
    address: SocketAddr,
    host: &str,
    path: &str,
    accept: &str,
    whole: bool,
    trace: &HttpTrace,
) -> Result<Vec<u8>> {
    use boring::ssl::{SslConnector, SslMethod, SslVersion};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    static CONNECTOR: std::sync::OnceLock<std::result::Result<SslConnector, String>> = std::sync::OnceLock::new();
    let connector = CONNECTOR.get_or_init(|| {
        let mut builder = SslConnector::builder(SslMethod::tls()).map_err(|error| error.to_string())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2)).map_err(|error| error.to_string())?;
        crate::tls::install_web_pki(&mut builder).map_err(|error| error.to_string())?;
        Ok(builder.build())
    }).as_ref().map_err(|error| AetherError::Tls(error.clone()))?;
    let config = connector.configure().map_err(|error| AetherError::Tls(error.to_string()))?;
    let (sender, mut packets) = stack.open_tcp(address).await?.into_split();
    trace.step("tls");

    let (socket, bridge) = tokio::io::duplex(16 * 1024);
    let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);
    let upload = async {
        let mut buffer = [0u8; 4096];
        loop {
            let count = bridge_read.read(&mut buffer).await?;
            if count == 0 { return Ok::<_, AetherError>(()); }
            trace.sent(count);
            sender.send(buffer[..count].to_vec()).await?;
        }
    };
    let download = async {
        while let Some(packet) = packets.recv().await {
            trace.received(packet.len());
            bridge_write.write_all(&packet).await?;
        }
        bridge_write.shutdown().await?;
        Ok::<_, AetherError>(())
    };
    let exchange = async {
        let mut tls = tokio_boring::connect(config, host, socket).await
            .map_err(|error| AetherError::Tls(format!("HTTPS probe {host}: {error}")))?;
        trace.step("request");
        let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nConnection: close\r\n\r\n");
        tls.write_all(request.as_bytes()).await?;
        tls.flush().await?;
        trace.step("reply");
        let mut tls = BufReader::new(tls).take(16 * 1024);
        let mut line = String::new();
        tls.read_line(&mut line).await?;
        if !line.ends_with("\r\n") || http_status_code(line.trim_end()) != Some(200) {
            return Err(AetherError::Masque("HTTPS probe returned an unexpected status".into()));
        }
        trace.step("headers");
        let mut length = None;
        loop {
            line.clear();
            if tls.read_line(&mut line).await? == 0 {
                return Err(AetherError::Masque("HTTPS probe headers ended early".into()));
            }
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':') {
                if name.eq_ignore_ascii_case("content-length") {
                    length = value.trim().parse::<usize>().ok();
                }
            }
        }
        let size = if whole {
            length.filter(|size| (1..=4_096).contains(size))
                .ok_or_else(|| AetherError::Masque("HTTPS reply has no usable length".into()))?
        } else { 1 };
        trace.step("body");
        let mut body = vec![0; size];
        tls.read_exact(&mut body).await?;
        Ok(body)
    };
    let bridge = async { tokio::try_join!(upload, download).map(|_| ()) };
    let result = tokio::select! {
        biased;
        result = exchange => result,
        result = bridge => Err(result.err().unwrap_or_else(|| AetherError::Masque("HTTPS probe stream closed".into()))),
    };
    sender.close().await;
    result
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct WebPayloadScore {
    pub replies: usize,
    pub median_rtt: Reverse<Duration>,
}

pub(crate) async fn validate_h3_payload(
    stack: &netstack::StackHandle,
    peer: SocketAddr,
) -> Result<WebPayloadScore> {
    validate_web_payload(stack, |message| {
        crate::app::h3_diagnostic(format!("{peer} C IP payload {message}"));
    }).await
}

pub(crate) async fn validate_web_payload(
    stack: &netstack::StackHandle,
    report: impl Fn(String),
) -> Result<WebPayloadScore> {
    const SAMPLES: usize = 3;
    let started = Instant::now();
    let mut rtts = Vec::with_capacity(SAMPLES);
    for sample in 1..=SAMPLES {
        if sample > 1 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let start = Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(3), http_probe(stack)).await;
        let outcome = match result {
            Ok(Ok(())) => {
                let rtt = start.elapsed();
                rtts.push(rtt);
                format!("HTTP 204 RTT={}ms", rtt.as_millis())
            }
            Ok(Err(error)) => error.to_string(),
            Err(_) => "DNS/TCP/HTTP exchange timed out".into(),
        };
        report(format!(
            "sample {sample}/{SAMPLES}: {outcome}"
        ));
    }
    let received = rtts.len();
    report(format!(
        "{received}/{SAMPLES} round trips in {}ms",
        started.elapsed().as_millis()
    ));
    if received < 2 {
        return Err(AetherError::Masque(
            "C IP payload: fewer than two HTTP round trips".into(),
        ));
    }
    rtts.sort_unstable();
    Ok(WebPayloadScore {
        replies: received,
        median_rtt: Reverse(rtts[received / 2]),
    })
}

fn http_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split(' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

pub struct MasquePingParams {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub noize: NoizeConfig,
    pub local_ipv4: Ipv4Addr,
    pub local_ipv4_str: String,
    pub local_ipv6_str: String,
}

pub async fn masque_http_ping(p: &MasquePingParams, timeout: Duration) -> Result<Duration> {
    let attempt = async {
        let (chans, internals) = quic::channels();
        let quic::Channels {
            outbound_tx,
            inbound_rx,
            ctrl_tx,
        } = chans;

        let stack = netstack::spawn(
            &p.local_ipv4_str,
            &p.local_ipv6_str,
            PING_MTU,
            inbound_rx,
            outbound_tx,
        )?;

        let (ready_tx, ready_rx) = oneshot::channel();

        let tunnel_task = if masque_h2::enabled() {
            let h2cfg = masque_h2::H2TunnelConfig {
                peer: masque_h2::h2_peer(p.peer),
                sni: p.sni.clone(),
                authority: p.authority.clone(),
                path: p.path.clone(),
                cert_pem: p.cert_pem.clone(),
                key_pem: p.key_pem.clone(),
                local_ipv4: p.local_ipv4,
                quiet: true,
                pin_endpoint: true,
                expected_pins: crate::consts::MASQUE_PINS
                    .iter()
                    .map(|p| p.to_vec())
                    .collect(),
            };
            AbortGuard(tokio::spawn(masque_h2::run(
                h2cfg,
                internals,
                None,
                Some(ready_tx),
            )))
        } else {
            let cfg = quic::TunnelConfig {
                peer: p.peer,
                sni: p.sni.clone(),
                authority: p.authority.clone(),
                path: p.path.clone(),
                cert_pem: p.cert_pem.clone(),
                key_pem: p.key_pem.clone(),
                ech_config_list: None,
                noize: p.noize.clone(),
                tls_curve_preset: crate::TlsCurvePreset::Chrome,
                local_ipv4: p.local_ipv4,
                quiet: true,
                experimental_h3: false,
                stun_opener: false,
            };
            AbortGuard(tokio::spawn(quic::run(
                cfg,
                internals,
                None,
                Some(ready_tx),
            )))
        };

        if ready_rx.await.is_err() {
            return Err(AetherError::Other(
                "tunnel exited before data-plane validation".into(),
            ));
        }

        let start = Instant::now();
        let result = http_probe(&stack).await.map(|()| start.elapsed());

        drop(ctrl_tx);
        drop(tunnel_task);
        result
    };

    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(rtt)) => Ok(rtt),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(AetherError::Other("ironclad http probe timeout".into())),
    }
}

pub struct WgPingParams {
    pub local_ipv4: Ipv4Addr,
    pub local_ipv6: Ipv6Addr,
    pub aethernoize: AetherNoizeConfig,
}

pub async fn wg_http_ping_established(
    session: wireguard::EstablishedSession,
    p: &WgPingParams,
    timeout: Duration,
) -> Result<Duration> {
    let attempt = async {
        let (outbound_tx, outbound_rx) =
            tokio::sync::mpsc::channel(crate::sysprofile::channel_capacity());
        let (inbound_tx, inbound_rx) =
            tokio::sync::mpsc::channel(crate::sysprofile::channel_capacity());

        let tunnel = wireguard::WgTunnel::from_established(
            session,
            std::sync::Arc::new(p.aethernoize.clone()),
            inbound_tx,
            p.local_ipv4,
        );

        let local_ipv4_str = p.local_ipv4.to_string();
        let local_ipv6_str = p.local_ipv6.to_string();
        let stack = netstack::spawn(
            &local_ipv4_str,
            &local_ipv6_str,
            PING_MTU,
            inbound_rx,
            outbound_tx,
        )?;

        let tunnel_task = AbortGuard(tokio::spawn(tunnel.run(outbound_rx)));

        let start = Instant::now();
        let result = http_probe(&stack).await.map(|()| start.elapsed());

        drop(tunnel_task);
        result
    };

    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(rtt)) => Ok(rtt),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(AetherError::Other("ironclad http probe timeout".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::{http_status_code, Duration, Reverse, WebPayloadScore};

    #[test]
    fn h3_score_prefers_reliability_then_latency() {
        let score = |replies, millis| WebPayloadScore {
            replies,
            median_rtt: Reverse(Duration::from_millis(millis)),
        };
        assert!(score(3, 500) > score(2, 150));
        assert!(score(3, 300) > score(3, 500));
    }

    #[test]
    fn reads_the_status_code_from_the_status_line() {
        assert_eq!(http_status_code("HTTP/1.1 204 No Content"), Some(204));
        assert_eq!(http_status_code("HTTP/1.1 200 OK"), Some(200));
        assert_eq!(http_status_code("HTTP/1.0 403 Forbidden"), Some(403));
    }

    #[test]
    fn a_header_that_merely_contains_204_is_not_a_success() {
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 204\r\n\r\n";
        let status_line = response.lines().next().unwrap().trim();
        assert_ne!(http_status_code(status_line), Some(204));
    }

    #[test]
    fn rejects_lines_that_are_not_http_status_lines() {
        assert_eq!(http_status_code(""), None);
        assert_eq!(http_status_code("204"), None);
        assert_eq!(http_status_code("GET / HTTP/1.1"), None);
        assert_eq!(http_status_code("HTTP/1.1 abc"), None);
    }

    #[cfg(feature = "direct-support")]
    mod direct_trace {
        use super::super::{direct_route_check, while_moving, HttpTrace, CHECK_CEILING};
        use crate::error::AetherError;
        use std::time::Duration;
        use tokio::sync::mpsc;

        #[test]
        fn each_request_shows_its_step_time_and_bytes() {
            assert_eq!(HttpTrace::default().render("google"), "google=not_started");

            let done = HttpTrace::default();
            done.step("tcp");
            done.sent(517);
            done.received(3_120);
            done.finish(&Ok(()));
            let text = done.render("1.1.1.1");
            assert!(text.starts_with("1.1.1.1=ok "), "{text}");
            assert!(text.ends_with("ms in=3120 out=517"), "{text}");

            let refused = HttpTrace::default();
            refused.step("dns");
            refused.looked_up(false, Duration::from_millis(40));
            refused.finish(&Err::<(), _>(AetherError::Other("dns timeout for www.google.com".into())));
            let text = refused.render("google");
            assert!(text.starts_with("google=dns_timeout@dns "), "{text}");
            assert!(text.contains(" dns=failed/40ms "), "{text}");

            let cut = HttpTrace::default();
            cut.step("dns");
            cut.looked_up(true, Duration::from_millis(180));
            cut.step("tcp");
            cut.step("tls");
            cut.sent(517);
            cut.received(1_400);
            let text = cut.render("cloudflare");
            assert!(text.starts_with("cloudflare=cut@tls "), "{text}");
            assert!(text.ends_with(" dns=ok/180ms in=1400 out=517"), "{text}");
        }

        #[tokio::test(start_paused = true)]
        async fn only_silence_ends_a_check() {
            let quiet = Duration::from_millis(500);
            let begun = tokio::time::Instant::now();
            let slow = [HttpTrace::default(), HttpTrace::default()];
            let answer = while_moving(&slow, quiet, async {
                for _ in 0..8 {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    slow[1].received(100);
                }
                7
            }).await;
            assert_eq!(answer, Some(7));
            assert_eq!(begun.elapsed(), Duration::from_millis(3_200));

            let begun = tokio::time::Instant::now();
            let cut = [HttpTrace::default(), HttpTrace::default()];
            let answer = while_moving(&cut, quiet, async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                cut[0].received(8_000);
                std::future::pending::<()>().await
            }).await;
            assert!(answer.is_none());
            assert_eq!(begun.elapsed(), Duration::from_millis(800));

            let begun = tokio::time::Instant::now();
            let trickle = [HttpTrace::default(), HttpTrace::default()];
            let answer = while_moving(&trickle, quiet, async {
                loop {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    trickle[0].received(1);
                }
            }).await;
            assert!(matches!(answer, None::<()>));
            assert!(begun.elapsed() <= CHECK_CEILING + quiet);

            let far = [HttpTrace::default(), HttpTrace::default()];
            let answer = while_moving(&far, Duration::from_secs(12), async {
                for _ in 0..4 {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    far[0].received(100);
                }
            }).await;
            assert_eq!(answer, Some(()));
        }
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn a_silent_path_reports_where_it_stopped() {
            let (_inbound, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
            let (outbound_tx, mut outbound) = mpsc::channel::<Vec<u8>>(64);
            let stack = crate::netstack::spawn("198.18.0.1", "fc00::1", 1280, inbound_rx, outbound_tx).unwrap();
            let sink = tokio::spawn(async move { while outbound.recv().await.is_some() {} });
            let (result, detail) = direct_route_check(&stack, Duration::from_millis(400)).await;
            drop(stack);
            sink.abort();
            assert!(result.unwrap_err().to_string().contains("timed out"));
            assert!(detail.starts_with("by_ip[1.1.1.1=cut@tcp "), "{detail}");
            assert!(detail.contains("; 8.8.8.8=cut@tcp "), "{detail}");
            assert!(detail.ends_with("by_name[google=not_started; cloudflare=not_started]"), "{detail}");
        }
    }
}
