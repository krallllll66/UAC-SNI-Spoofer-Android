// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use futures::StreamExt;
use route_support::direct_support::{
    apply_runtime_options, certificate_retry_peers, connect_tcp, direct_range_peers, dns_round_trip, establish_wg,
    is_wireguard_gateway, join_outcome, load_clean_h2, load_or_provision_masque, load_or_provision_warp,
    load_verified_masque_read_only, mark_ready, masque_config_path, masque_scan_peers,
    open_scan_carrier_cached, record_log, remember_clean_h2, serve, unique_scan_peers,
    use_extended_connect, warp_config_path, Carrier, CarrierStartupStage, CarrierStartupTrace,
    CarrierVerifier, ForwarderGuard, Identity, StackHandle, TunnelExit, INNER_MTU,
    MASQUE_SEEDS, MASQUE_PORTS, WG_PORTS,
};
use route_support::error::{AetherError as CoreError, Result};
use route_support::{initialize, EndpointDiscovery, IpScan, MasqueTransport, ScanMode, StartOptions};

use crate::race;
use crate::switch::Relay;

pub(crate) type Live = (ForwarderGuard, StackHandle, TunnelExit, Option<Relay>);

const MAX_PEERS: usize = 24;
const CHECKS_PER_SOURCE: usize = 2;
const BALANCED_RANGE_PEERS: usize = 192;

struct CandidateDiagnostic {
    peer: SocketAddr,
    source: &'static str,
    trace: Arc<CarrierStartupTrace>,
    started: Instant,
    outcome: &'static str,
    reason: &'static str,
}

impl CandidateDiagnostic {
    fn failure(&mut self, error: &CoreError) {
        self.outcome = "failed";
        self.reason = safe_failure_reason(error);
    }
}

impl Drop for CandidateDiagnostic {
    fn drop(&mut self) {
        let h2_failure = self
            .trace
            .h2_failure()
            .map_or_else(String::new, |(kind, code)| {
                let code = code.map_or_else(|| "none".into(), |value| value.to_string());
                format!(" h2_error={kind} h2_code={code}")
            });
        record_log(format!(
            "Direct candidate {} {} stage={} result={} elapsed_ms={} http_status={} reason={}{}",
            self.peer,
            self.source,
            self.trace.stage(),
            self.outcome,
            self.started.elapsed().as_millis(),
            self.trace.http_status(),
            self.reason,
            h2_failure,
        ));
    }
}

pub(crate) fn safe_failure_reason(error: &CoreError) -> &'static str {
    use std::io::ErrorKind;
    match error {
        CoreError::Io(error) => match error.kind() {
            ErrorKind::TimedOut => "socket_timeout",
            ErrorKind::ConnectionRefused => "connection_refused",
            ErrorKind::ConnectionReset => "connection_reset",
            ErrorKind::PermissionDenied => "permission_denied",
            _ => "socket_error",
        },
        CoreError::Tls(message) if message.contains("timed out") => "tls_timeout",
        CoreError::Tls(_) => "tls_error",
        CoreError::H2ConnectRejected(_) => "request_rejected",
        CoreError::Masque(message) if message == "candidate startup timed out" => "carrier_timeout",
        CoreError::Masque(message) if message.starts_with("h2 connect-ip status ") => {
            "request_rejected"
        }
        CoreError::Masque(message) if message.starts_with("send_request:") => "h2_request_failed",
        CoreError::Masque(message) if message.starts_with("await response:") => {
            "h2_response_failed"
        }
        CoreError::Masque(message) if message.contains("stalled") => "stalled",
        CoreError::Masque(_) => "masque_error",
        CoreError::Other(message) if message.contains("stalled") => "stalled",
        CoreError::Other(message)
            if message.contains("dataplane verify timed out")
                || message.contains("dataplane timeout") =>
        {
            "wireguard_data_timeout"
        }
        CoreError::Other(message)
            if message.contains("timeout") || message.contains("timed out") =>
        {
            "timeout"
        }
        CoreError::Cancelled => "cancelled",
        _ => "native_error",
    }
}

fn eligible_carriers(
    peers: impl IntoIterator<Item = SocketAddr>,
    skip_ip: Option<IpAddr>,
) -> impl Iterator<Item = SocketAddr> {
    peers
        .into_iter()
        .filter(move |peer| Some(peer.ip()) != skip_ip)
}

fn plan_carriers(
    known: impl IntoIterator<Item = SocketAddr>,
    sampled: impl IntoIterator<Item = SocketAddr>,
) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    let known = unique_scan_peers(known, IpScan::V4);
    let saved: std::collections::HashSet<_> = known.iter().copied().collect();
    let known: Vec<_> = known.into_iter().take(MAX_PEERS / 2).collect();
    let sampled = unique_scan_peers(sampled, IpScan::V4)
        .into_iter()
        .filter(|peer| !saved.contains(peer))
        .take(MAX_PEERS - known.len())
        .collect();
    (known, sampled)
}

fn record_check(peer: SocketAddr, source: &str, stage: &str) {
    record_log(format!("Direct IP {peer} {source} {stage}"));
}

fn range_candidates(mode: ScanMode) -> Vec<SocketAddr> {
    match mode {
        ScanMode::Balanced => {
            let peers = direct_range_peers();
            let count = peers.len().min(BALANCED_RANGE_PEERS);
            (0..count)
                .map(|index| peers[index * peers.len() / count])
                .collect()
        }
        ScanMode::Thorough => direct_range_peers(),
        _ => Vec::new(),
    }
}

async fn rank_ranges(peers: Vec<SocketAddr>) -> Vec<(SocketAddr, Duration)> {
    let total = peers.len();
    record_log(format!("Direct IP scan {total}"));
    let mut probes = futures::stream::iter(peers)
        .map(|peer| async move {
            let started = Instant::now();
            let result = tokio::time::timeout(Duration::from_millis(650), connect_tcp(peer)).await;
            matches!(result, Ok(Ok(_))).then(|| (peer, started.elapsed()))
        })
        .buffer_unordered(96);
    let mut reachable = Vec::new();
    let mut checked = 0;
    while let Some(result) = probes.next().await {
        reachable.extend(result);
        checked += 1;
        if checked % 128 == 0 || checked == total {
            record_log(format!("Direct IP sweep {checked}"));
        }
    }
    reachable.sort_unstable_by_key(|&(peer, elapsed)| (elapsed, peer));
    reachable
}

pub(crate) fn assigned_wireguard_peer(value: &str) -> SocketAddr {
    let value = value.trim();
    value.parse::<SocketAddr>().ok()
        .filter(|peer| peer.is_ipv4() && peer.port() != 0)
        .or_else(|| value.parse::<Ipv4Addr>().ok().map(|ip| SocketAddr::from((ip, WG_PORTS[0]))))
        .filter(|peer| is_wireguard_gateway(peer.ip()))
        .unwrap_or_else(|| SocketAddr::from(([162, 159, 192, 1], WG_PORTS[0])))
}

fn alternate_wireguard_peer(peer: SocketAddr, slot: usize) -> SocketAddr {
    let ports = &WG_PORTS[1..4];
    let port = ports.iter().cycle().skip(slot % ports.len()).copied()
        .find(|port| *port != peer.port()).unwrap();
    SocketAddr::new(peer.ip(), port)
}

pub(crate) fn wireguard_endpoints(peer: SocketAddr, slot: usize) -> [SocketAddr; 2] {
    [peer, alternate_wireguard_peer(peer, slot)]
}

fn handshake_limit(rtt: Duration) -> Duration {
    (rtt * 3).clamp(Duration::from_secs(4), Duration::from_secs(9))
}

pub(crate) fn data_limit(handshake: Duration) -> Duration {
    (handshake * 10).clamp(Duration::from_millis(3_500), Duration::from_secs(6))
        .max(handshake * 4).min(Duration::from_secs(12))
}

fn plain_limit(rtt: Duration) -> Duration {
    (rtt * 4).clamp(Duration::from_secs(4), Duration::from_secs(12))
}

pub(crate) fn reply_limit(rtt: Duration) -> Duration {
    (rtt * 3).clamp(Duration::from_millis(2_400), Duration::from_secs(8))
}

const PLAIN_AFTER: usize = 2;
const PLAIN_MTU: usize = 1280;

pub(crate) struct Key {
    pub(crate) identity: Arc<OnceLock<Identity>>,
    pub(crate) ready: Pin<Box<dyn Future<Output = bool> + Send>>,
}

const SAVED_KEY_LIMIT: Duration = Duration::from_secs(1);

async fn wireguard_key(load: impl Future<Output = Result<Identity>> + Send + 'static) -> Key {
    let identity = Arc::new(OnceLock::new());
    let slot = identity.clone();
    let request = tokio::spawn(async move {
        match load.await {
            Ok(found) => {
                record_log(format!(
                    "Direct WireGuard gateway {} assigned={}",
                    assigned_wireguard_peer(&found.assigned_endpoint), found.assigned_endpoint.trim(),
                ));
                slot.set(found).is_ok()
            }
            Err(error) => {
                record_log(format!("Direct WireGuard identity unavailable: {error}; plain routes only"));
                false
            }
        }
    });
    let mut ready: Pin<Box<dyn Future<Output = bool> + Send>> =
        Box::pin(async move { request.await.unwrap_or(false) });
    if let Ok(found) = tokio::time::timeout(SAVED_KEY_LIMIT, &mut ready).await {
        ready = Box::pin(std::future::ready(found));
    }
    Key { identity, ready }
}

pub(crate) fn record_serving(carrier: &str, peer: SocketAddr, plain: bool) {
    if plain {
        record_log(format!("Direct plain route in use via {carrier} {peer}: no inner WireGuard"));
    } else {
        record_log(format!("Direct WireGuard handshake and data validated via {carrier} {peer}"));
    }
}

pub(crate) async fn verify_plain(
    carrier: &Carrier,
    outer: SocketAddr,
    rtt: Duration,
) -> Result<Live> {
    let (stack, pump) = carrier.attach_stack(PLAIN_MTU)?;
    let mut guard = ForwarderGuard(vec![pump]);
    let started = Instant::now();
    let (checked, detail) = route_support::direct_support::check_direct_web(&stack, plain_limit(rtt)).await;
    let took = started.elapsed().as_millis();
    match checked {
        Ok(()) => {
            record_log(format!("Direct plain route verified over {outer} data_ms={took} {detail}"));

            let idle: TunnelExit = tokio::spawn(std::future::pending());
            guard.0.push(idle.abort_handle());
            Ok((guard, stack, idle, None))
        }
        Err(error) => {
            carrier.detach_stack();
            record_log(format!(
                "Direct probe {outer} plain reason={} data_ms={took} {detail}", safe_failure_reason(&error),
            ));
            Err(error)
        }
    }
}

pub(crate) async fn still_answers(carrier: &Carrier, rtt: Duration) -> bool {
    let ask = |server: [u8; 4]| Box::pin(dns_round_trip(carrier, SocketAddr::from((server, 53)), reply_limit(rtt)));
    futures::future::select_ok([ask([1, 1, 1, 1]), ask([8, 8, 8, 8])]).await.is_ok()
}

pub(crate) async fn verify_live_wireguard(
    carrier: &Carrier,
    identity: &Identity,
    endpoints: [SocketAddr; 2],
    outer: SocketAddr,
    rtt: Duration,
) -> Result<Live> {
    let mut last_error = CoreError::Other("WireGuard route verification failed".into());
    for endpoint in endpoints {
        let (local, relay) = Relay::open(carrier, endpoint).await?;
        let started = Instant::now();
        let result = tokio::time::timeout(
            handshake_limit(rtt),
            establish_wg(identity, local, INNER_MTU, false, 20, "Direct", false),
        ).await;
        let (stack, tunnel) = match result {
            Ok(Ok(tunnel)) => tunnel,
            failure => {
                last_error = match failure {
                    Ok(Err(error)) => error,
                    _ => CoreError::Other("Direct WireGuard handshake timed out".into()),
                };
                record_log(format!("Direct probe {outer} wireguard {endpoint} reason={}", safe_failure_reason(&last_error)));
                continue;
            }
        };
        let guard = ForwarderGuard(vec![tunnel.abort_handle()]);
        let handshake = started.elapsed();
        let (checked, detail) = route_support::direct_support::check_direct_web(&stack, data_limit(handshake)).await;
        let timing = format!(
            "handshake_ms={} data_ms={} {detail}",
            handshake.as_millis(), (started.elapsed() - handshake).as_millis(),
        );
        return match checked {
            Ok(()) => {
                record_log(format!("Direct WireGuard HTTPS verified via {endpoint} over {outer} {timing}"));
                Ok((guard, stack, tunnel, Some(relay)))
            }
            Err(error) => {
                record_log(format!("Direct probe {outer} https {endpoint} reason={} {timing}", safe_failure_reason(&error)));
                Err(error)
            }
        };
    }
    Err(last_error)
}

pub async fn run(options: StartOptions) -> Result<()> {
    if !options.listen.ip().is_loopback() || options.tun_fd.is_some() {
        return Err(CoreError::Other(
            "Direct WireGuard requires loopback SOCKS".into(),
        ));
    }

    apply_runtime_options(&options);
    initialize();
    record_log("Direct startup stage=masque_identity");
    let masque = match (&options.forced_peer, &options.masque_config_path) {
        (Some(_), Some(path)) => {
            let identity = load_verified_masque_read_only(path)?;
            record_log("Direct H2 identity source=verified_pow mode=read_only");
            identity
        }
        _ => load_or_provision_masque(&masque_config_path(&options), false).await?,
    };
    record_log("Direct startup stage=wireguard_identity");
    let warp_config = warp_config_path(&options);
    let wireguard = wireguard_key(async move { load_or_provision_warp(&warp_config).await }).await;
    use_extended_connect(false);
    let hints = options
        .endpoint_cache_path
        .as_deref()
        .map(load_clean_h2)
        .unwrap_or_default();
    let shared_hints = hints.len();
    let auto = options.direct_h2_sni.as_deref() == Some("auto");
    let saved_peers = if auto { Vec::new() } else { load_clean_h2(&options.config_path) }
        .into_iter()
        .chain(hints)
        .chain(certificate_retry_peers().into_iter().map(|(peer, _)| peer))
        .chain(
            MASQUE_SEEDS
                .iter()
                .filter_map(|ip| ip.parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 443))),
        );
    let skip_ip = options.direct_retry_skip_ip;
    let saved_h3 = matches!(options.masque_transport, MasqueTransport::H3Stun | MasqueTransport::XHope);
    let (known, sampled, range_peers) = if let Some(peer) = options.forced_peer {
        let known: Vec<_> = eligible_carriers([peer], skip_ip)
            .filter(|peer| if saved_h3 {
                MASQUE_PORTS.contains(&peer.port())
            } else {
                peer.port() == 443
            })
            .collect();
        if known.is_empty() {
            return Err(CoreError::Other(
                "Invalid remembered Direct peer".into(),
            ));
        }
        (known, Vec::new(), Vec::new())
    } else {
        let (known, sampled) = plan_carriers(
            eligible_carriers(saved_peers, skip_ip),
            eligible_carriers(
                masque_scan_peers(ScanMode::Turbo, &[443], IpScan::V4),
                skip_ip,
            ),
        );
        let range_peers = eligible_carriers(range_candidates(options.scan_mode), skip_ip).collect();
        (known, sampled, range_peers)
    };
    let rank_addresses = !range_peers.is_empty();
    record_log(format!(
        "Direct startup stage=carrier_search known={} sampled={} range={} shared_h2_hints={shared_hints}",
        known.len(),
        sampled.len(),
        range_peers.len(),
    ));
    let masque = &masque;
    let verifier = CarrierVerifier::new();
    let verifier = &verifier;
    let manual = options.direct_h2_sni.as_deref();
    let names = if auto { route_support::direct_support::direct_auto_names(&options)? } else { Vec::new() };
    if let Some(peer) = options.forced_peer.filter(|_| saved_h3) {
        return race::connect_known(masque, wireguard, &options, peer).await;
    }
    if auto && options.forced_peer.is_none() && options.endpoint_discovery == EndpointDiscovery::Fresh {
        return race::connect(masque, wireguard, &options, &names).await;
    }
    wireguard.ready.await;
    let wireguard = wireguard.identity.get();
    let validation = tokio::sync::Mutex::new(());
    let validation = &validation;
    let inner_failures = AtomicUsize::new(0);
    let inner_failures = &inner_failures;
    let attempt = |(peer, source, ping): (SocketAddr, &'static str, Option<Duration>), index: usize| {
        let sni = if auto { Some(names[index].as_str()) } else { manual };
        async move {
        let mut diagnostic = CandidateDiagnostic {
            peer,
            source,
            trace: Arc::new(CarrierStartupTrace::default()),
            started: Instant::now(),
            outcome: "interrupted",
            reason: "attempt_ended",
        };
        record_check(peer, source, "https");
        let mut carrier =
            open_scan_carrier_cached(masque, peer, Some(diagnostic.trace.clone()), verifier, sni)
                .await
                .inspect_err(|error| {
                    diagnostic.failure(error);
                    record_check(peer, source, "https_failed");
                })?;
        let rtt = diagnostic.started.elapsed() / 5;
        let _guard = validation.lock().await;
        record_check(peer, source, "wireguard");
        if let Some(name) = sni {
            if auto { record_log(format!("Direct SNI {name}")); }
        }
        diagnostic
            .trace
            .advance(CarrierStartupStage::WireGuardRelay);
        diagnostic
            .trace
            .advance(CarrierStartupStage::WireGuardValidation);
        let checked = match wireguard {
            Some(wireguard) => {
                let endpoints = wireguard_endpoints(assigned_wireguard_peer(&wireguard.assigned_endpoint), index);
                verify_live_wireguard(&carrier.stack, wireguard, endpoints, peer, rtt).await
            }
            None => Err(CoreError::Other("no WireGuard identity".into())),
        };
        let plain = checked.is_err();
        let checked = match checked {
            Err(error) if wireguard.is_none() || inner_failures.fetch_add(1, Ordering::Relaxed) + 1 >= PLAIN_AFTER => {
                if !still_answers(&carrier.stack, rtt).await {
                    if let Ok(again) = open_scan_carrier_cached(masque, peer, None, verifier, sni).await {
                        carrier = again;
                    }
                }
                verify_plain(&carrier.stack, peer, rtt).await.map_err(|_| error)
            }
            checked => checked,
        };
        let (guard, stack, tunnel, link) = checked.inspect_err(|error| {
            diagnostic.failure(error);
            record_check(peer, source, "wireguard_failed");
        })?;
        diagnostic.trace.advance(CarrierStartupStage::Ready);
        diagnostic.outcome = "passed";
        diagnostic.reason = "none";
        let relay = (guard, link);
        Ok::<_, CoreError>((peer, source, ping, carrier, relay, stack, tunnel, sni, plain))
        }
    };
    let probe = |candidate| attempt(candidate, 0);
    let warm = options.direct_preferred_peer.filter(|p| {
        p.is_ipv4()
            && p.port() == 443
            && Some(p.ip()) != skip_ip
            && !crate::switch::FAILED.recall().contains(&p.ip())
            && options.forced_peer.is_none()
            && options.scan_mode != ScanMode::Thorough
    });
    let selected = async {
    if auto {
        let mut pool = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for peer in warm.into_iter().chain(options.forced_peer) {
            if seen.insert(peer) { pool.push((peer, "known", None)); }
        }
        if rank_addresses {
            for (peer, ping) in rank_ranges(range_peers.clone()).await {
                if seen.insert(peer) { pool.push((peer, "range", Some(ping))); }
            }
        }
        for &peer in known.iter().chain(&sampled) {
            if seen.insert(peer) { pool.push((peer, "known", None)); }
        }
        if pool.is_empty() {
            return Err(CoreError::Other("No Direct HTTP/2 address".into()));
        }
        let width = pool.len().min(3);
        record_log(format!("Direct IP scan {}", pool.len()));
        record_log(format!("Direct SNI {} 0/4", names[0]));
        let mut checks = futures::stream::iter(0..names.len() * width)
            .map(|slot| {
                let index = slot / width;
                let candidate = pool[(index + slot % width) % pool.len()];
                let future = attempt(candidate, index);
                async move {
                    if index != 0 && slot < 4 { tokio::time::sleep(Duration::from_millis(350)).await; }
                    tokio::time::timeout(Duration::from_secs(28), future).await
                }
            })
            .buffer_unordered(4);
        let mut last_error = None;
        while let Some(outcome) = checks.next().await {
            match outcome {
                Ok(Ok(route)) => return Ok(route),
                Ok(Err(err)) => last_error = Some(err),
                Err(_) => {}
            }
        }
        return Err(last_error.unwrap_or_else(|| CoreError::Other("Direct SNI checks exhausted".into())));
    }
    let search = async {
    if warm.is_some() { tokio::time::sleep(Duration::from_millis(900)).await; }
    let mut last_error = None;
    let selected = if rank_addresses {
        let scan_started = Instant::now();
        let scanned = range_peers.len();
        let ranked = rank_ranges(range_peers).await;
        let validation_seconds = if options.scan_mode == ScanMode::Thorough {
            38
        } else {
            28
        };
        record_log(format!(
            "Direct range summary: tcp_checked={scanned} tcp_reachable={} elapsed_ms={} validation_budget_s={validation_seconds}",
            ranked.len(),
            scan_started.elapsed().as_millis(),
        ));
        let checks = futures::stream::iter(
            ranked
                .into_iter()
                .map(|(peer, ping)| (peer, "range", Some(ping))),
        )
        .map(|candidate| tokio::time::timeout(Duration::from_secs(28), probe(candidate)))
        .buffer_unordered(4);
        tokio::time::timeout(
            Duration::from_secs(validation_seconds),
            checks
                .filter_map(|result| std::future::ready(result.ok().and_then(Result::ok)))
                .next(),
        )
        .await
        .ok()
        .flatten()
    } else {
        None
    };
    let selected = match selected {
        Some(route) => route,
        None => {
            record_log(format!("Direct IP scan {}", known.len() + sampled.len()));
            let known_checks =
                futures::stream::iter(known.into_iter().map(|peer| (peer, "known", None)))
                    .map(probe)
                    .buffer_unordered(CHECKS_PER_SOURCE);
            let sampled_checks =
                futures::stream::iter(sampled.into_iter().map(|peer| (peer, "range", None)))
                    .map(probe)
                    .buffer_unordered(CHECKS_PER_SOURCE);
            let mut attempts = futures::stream::select(known_checks, sampled_checks);
            loop {
                match attempts.next().await {
                    Some(Ok(route)) => break route,
                    Some(Err(error)) => last_error = Some(error),
                    None => {
                        return Err(last_error.unwrap_or_else(|| {
                            CoreError::Other("No usable Direct WireGuard path".into())
                        }))
                    }
                }
            }
        }
    };
    Ok::<_, CoreError>(selected)
    };
    tokio::pin!(search);
    if let Some(peer) = warm {
        let remembered = probe((peer, "known", None));
        tokio::pin!(remembered);
        tokio::select! {
            result = &mut remembered => match result { Ok(route) => Ok(route), Err(_) => search.await },
            result = &mut search => match result { Ok(route) => Ok(route), Err(_) => remembered.await },
        }
    } else { search.await }
    }.await.map_err(|e| CoreError::DirectRoute {
        code: safe_failure_reason(&e), detail: e.to_string(),
    })?;
    let (peer, source, ping, mut carrier, _relay, stack, mut tunnel, selected_sni, plain) = selected;
    let ping = if Some(peer) != warm && rank_addresses && ping.is_none() {
        let start = Instant::now();
        tokio::time::timeout(Duration::from_millis(650), connect_tcp(peer))
            .await
            .ok()
            .and_then(Result::ok)
            .map(|_| start.elapsed())
    } else {
        ping
    };
    if let Some(ping) = ping {
        record_log(format!(
            "Direct IP {peer} {source} selected {}",
            ping.as_millis()
        ));
    } else {
        record_check(peer, source, "selected");
    }
    if !auto { remember_clean_h2(&options.config_path, peer); }
    if let Some(name) = selected_sni {
        record_log(format!("Direct SNI selected {name}"));
    }
    record_serving("H2", peer, plain);
    mark_ready();
    let result = tokio::select! {
        result = &mut carrier.task => join_outcome("Direct HTTP/2 carrier", result),
        result = &mut tunnel => join_outcome("Direct WireGuard tunnel", result),
        result = serve(options.listen, stack) => result,
    };
    tunnel.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use {route_support::direct_support::MAX_DATAGRAM_SIZE, tokio::net::UdpSocket};

    #[test]
    fn keeps_the_gateway_assigned_by_warp_when_the_port_is_omitted() {
        assert_eq!(assigned_wireguard_peer("162.159.193.22"), "162.159.193.22:2408".parse().unwrap());
        let explicit = assigned_wireguard_peer("162.159.193.22:500");
        assert_eq!(explicit, "162.159.193.22:500".parse().unwrap());
        assert_eq!(alternate_wireguard_peer(explicit, 0), "162.159.193.22:1701".parse().unwrap());
        assert_eq!(assigned_wireguard_peer(""), "162.159.192.1:2408".parse().unwrap());
    }

    #[test]
    fn a_website_address_is_replaced_by_a_public_wireguard_gateway() {
        let public = "162.159.192.1:2408".parse().unwrap();
        for address in ["162.159.143.174", "172.66.3.170", "104.16.192.82:2408", ""] {
            assert_eq!(assigned_wireguard_peer(address), public, "{address}");
        }
        for address in ["162.159.192.3:2408", "162.159.195.7:500", "188.114.97.1:4500"] {
            assert_eq!(assigned_wireguard_peer(address), address.parse().unwrap());
        }
    }

    #[test]
    fn a_slow_handshake_earns_more_patience_with_silence() {
        assert_eq!(data_limit(Duration::from_millis(80)), Duration::from_millis(3_500));
        assert_eq!(data_limit(Duration::from_millis(450)), Duration::from_millis(4_500));
        assert_eq!(data_limit(Duration::from_secs(1)), Duration::from_secs(6));
    }

    #[test]
    fn a_slow_line_gets_time_for_the_handshake_and_the_first_bytes() {
        for rtt in [1_500, 3_000].map(Duration::from_millis) {
            assert!(handshake_limit(rtt) >= Duration::from_secs(2) + rtt, "{rtt:?}");
            assert!(data_limit(rtt) >= rtt * 2 + Duration::from_secs(1), "{rtt:?}");
            assert!(plain_limit(rtt) >= rtt * 2 + Duration::from_secs(1), "{rtt:?}");
            assert!(reply_limit(rtt) >= rtt + Duration::from_millis(1_200), "{rtt:?}");
        }
        let quick = Duration::from_millis(150);
        assert_eq!(handshake_limit(quick), Duration::from_secs(4));
        assert_eq!(plain_limit(quick), Duration::from_secs(4));
        assert_eq!(reply_limit(quick), Duration::from_millis(2_400));
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_wireguard_key_does_not_hold_the_search() {
        let refused = wireguard_key(async { Err(CoreError::Api("blocked".into())) }).await;
        assert!(!refused.ready.await);
        let begun = tokio::time::Instant::now();
        let slow = wireguard_key(async {
            tokio::time::sleep(Duration::from_secs(40)).await;
            Err(CoreError::Api("blocked".into()))
        }).await;
        assert_eq!(begun.elapsed(), SAVED_KEY_LIMIT);
        assert!(slow.identity.get().is_none());
        assert!(!slow.ready.await);
        assert_eq!(begun.elapsed(), Duration::from_secs(40));
    }

    #[test]
    fn startup_trace_keeps_the_furthest_stage_and_a_safe_failure_reason() {
        let trace = CarrierStartupTrace::default();
        trace.advance(CarrierStartupStage::TlsHandshake);
        trace.advance(CarrierStartupStage::TcpConnect);
        assert_eq!(trace.stage(), "tls_handshake");
        assert_eq!(
            safe_failure_reason(&CoreError::Masque("h2 connect-ip status 400".into())),
            "request_rejected"
        );
    }

    #[test]
    fn retry_excludes_the_carrier_ip_on_every_port() {
        let failed = SocketAddr::from(([192, 0, 2, 1], 443));
        let same_ip = SocketAddr::from(([192, 0, 2, 1], 8443));
        let alternate = SocketAddr::from(([192, 0, 2, 2], 443));
        let peers = [failed, same_ip, alternate];
        assert_eq!(
            eligible_carriers(peers, Some(failed.ip())).collect::<Vec<_>>(),
            [alternate]
        );
        assert_eq!(eligible_carriers(peers, None).collect::<Vec<_>>(), peers);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a_datagram_that_is_too_big_does_not_end_the_wireguard_relay() {
        let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let too_big = vec![1; MAX_DATAGRAM_SIZE + 200];
        client.send_to(&too_big, relay.local_addr().unwrap()).await.unwrap();
        let error = relay.recv_from(&mut [0; MAX_DATAGRAM_SIZE + 1]).await.unwrap_err();
        assert_eq!(error.raw_os_error(), Some(10040));

        client.send_to(&too_big, relay.local_addr().unwrap()).await.unwrap();
        let (len, _) = relay.recv_from(&mut windows_relay_buffer()).await.unwrap();
        assert!(len > MAX_DATAGRAM_SIZE);
    }

    #[test]
    fn search_modes_scan_distinct_range_sizes() {
        assert!(range_candidates(ScanMode::Turbo).is_empty());
        let balanced = range_candidates(ScanMode::Balanced);
        let deep = range_candidates(ScanMode::Thorough);
        assert_eq!(balanced.len(), BALANCED_RANGE_PEERS);
        assert!(deep.len() > balanced.len());
        assert!(balanced.iter().all(|peer| deep.contains(peer)));
    }

    #[test]
    fn reserves_half_the_budget_for_distinct_range_addresses() {
        let peers = |prefix, count| {
            (1..=count).map(move |host| SocketAddr::from(([192, 0, prefix, host], 443)))
        };
        let (known, sampled) = plan_carriers(peers(2, 16), peers(2, 16).chain(peers(3, 24)));
        assert_eq!(known, peers(2, 12).collect::<Vec<_>>());
        assert_eq!(sampled, peers(3, 12).collect::<Vec<_>>());

        let (known, sampled) = plan_carriers(peers(2, 4), peers(3, 24));
        assert_eq!(known.len(), 4);
        assert_eq!(sampled.len(), 20);
    }
}

#[cfg(windows)]
pub(crate) fn windows_relay_buffer() -> Vec<u8> {
    vec![0; usize::from(u16::MAX)]
}
