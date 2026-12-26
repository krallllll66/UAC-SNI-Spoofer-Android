use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use futures::StreamExt;
use tokio::sync::{mpsc, oneshot};
use tokio::time::{timeout, timeout_at, Instant};

use super::race::{carriers_with_hints, reason, Hints, Progress};
use super::{ranked_h2_names, report, silence, wait_for_switch, Lane};
use crate::app::{
    assigned_masque_peer, derive_sibling_path, join_outcome, lastconn_path,
    load_or_provision_masque, masque_config_path, masque_quic_config, parse_local_v4,
    pow_h2_history, pow_h2_network, read_h2_file, resolve_ech, saved_h2_config, spawn_http_proxy,
    spawn_udp_forwarder, start_scan_tunnel, sync_masque_addresses, unique_scan_peers,
    EndpointDiscovery, ForwarderGuard, IpScan, MasqueTransport, ScanMode, ScanTunnel, StartOptions,
    TunnelExit, INNER_MTU, TUNNEL_MTU,
};
use crate::{
    account::{self, Identity},
    aethernoize, config,
    error::{AetherError, Result},
    ffi, lastconn, masque_h2,
    nat64::{embed, NAT64_PREFIXES},
    netstack, prober, quic, socks, sysprofile, tunnelping, wireguard,
};

const OUTER_TIMEOUT: Duration = Duration::from_secs(9);
const INNER_TIMEOUT: Duration = Duration::from_secs(7);
const NAT64_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct Carrier {
    peer: SocketAddr,
    mode: CarrierMode,
}

#[derive(Clone, PartialEq, Eq, Hash)]
enum CarrierMode {
    H3Scout,
    H3,
    H2(String),
    WireGuard,
}

impl Carrier {
    pub(super) fn h2(peer: SocketAddr, sni: String) -> Self {
        Self { peer, mode: CarrierMode::H2(sni) }
    }

    pub(super) fn h3_scout(peer: SocketAddr) -> Self {
        Self { peer, mode: CarrierMode::H3Scout }
    }

    pub(super) fn wireguard(peer: SocketAddr) -> Self {
        Self { peer, mode: CarrierMode::WireGuard }
    }

    pub(super) fn wireguard_peer(&self) -> Option<SocketAddr> {
        (self.mode == CarrierMode::WireGuard).then_some(self.peer)
    }

    #[cfg(test)]
    pub(super) fn peer(&self) -> SocketAddr {
        self.peer
    }

    fn sni(&self) -> Option<&str> {
        match &self.mode {
            CarrierMode::H2(name) => Some(name),
            _ => None,
        }
    }

    fn label(&self) -> &str {
        match self.mode {
            CarrierMode::H2(_) => "H2",
            _ => "H3",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct InnerRoute {
    edge: SocketAddr,
    dial: SocketAddr,
}

struct Inner {
    route: InnerRoute,
    stack: netstack::StackHandle,
    task: TunnelExit,
    _guard: ForwarderGuard,
}

pub(super) struct Candidate {
    carrier: Carrier,
    outer: ScanTunnel<netstack::StackHandle>,
    inner: Inner,
}

impl Candidate {
    pub(super) fn peer(&self) -> SocketAddr {
        self.carrier.peer
    }

    pub(super) fn alive(&self) -> bool {
        !self.outer.task.is_finished() && !self.inner.task.is_finished()
    }

    pub(super) fn carrier(&self) -> &Carrier {
        &self.carrier
    }

    pub(super) fn stack(&self) -> &netstack::StackHandle {
        &self.inner.stack
    }
}

fn cache_path(options: &StartOptions) -> String {
    derive_sibling_path(&lastconn_path(&options.config_path), "xhope")
}

fn cached(options: &StartOptions, names: &[String]) -> Option<(Carrier, SocketAddr)> {
    if options.endpoint_discovery != EndpointDiscovery::Cache || options.forced_peer.is_some() {
        return None;
    }
    let entry = lastconn::load(&cache_path(options))?;
    let mut fields = entry.profile.split('|');
    if fields.next()? != pow_h2_network(options)? {
        return None;
    }
    let mode = match fields.next()? {
        "h3-scout" => CarrierMode::H3Scout,
        "h3" => CarrierMode::H3,
        name if names.iter().any(|allowed| allowed == name) => CarrierMode::H2(name.into()),
        _ => return None,
    };
    Some((
        Carrier {
            peer: entry.peer.parse().ok()?,
            mode,
        },
        fields.next()?.parse().ok()?,
    ))
}

fn store_route(options: &StartOptions, candidate: &Candidate) {
    if let Some(network) = pow_h2_network(options).filter(|_| options.forced_peer.is_none()) {
        let mode = match &candidate.carrier.mode {
            CarrierMode::H3Scout => "h3-scout",
            CarrierMode::H3 => "h3",
            CarrierMode::H2(name) => name,
            CarrierMode::WireGuard => return,
        };
        lastconn::save(
            &cache_path(options),
            &candidate.peer().to_string(),
            &format!("{network}|{mode}|{}", candidate.inner.route.dial),
        );
    }
}

pub(super) fn forget_route(options: &StartOptions, peer: SocketAddr) {
    let path = cache_path(options);
    if lastconn::load(&path).is_some_and(|saved| saved.peer == peer.to_string()) {
        let _ = std::fs::remove_file(path);
    }
}

fn carrier_candidates(
    identity: &Identity,
    options: &StartOptions,
    names: &[String],
    family: IpScan,
    saved: Option<&Carrier>,
) -> Vec<Carrier> {
    let assigned = assigned_masque_peer(identity);
    let team = prober::zero_trust_mode();
    let h2 = |family| {
        prober::xhope_gateway_peers(options.scan_mode, family, false, team)
            .into_iter()
            .zip(names.iter().cycle())
            .map(|(peer, name)| Carrier {
                peer,
                mode: CarrierMode::H2(name.clone()),
            })
    };
    let h3 = |family| {
        let peers = prober::xhope_gateway_peers(options.scan_mode, family, true, team);
        peers
            .clone()
            .into_iter()
            .enumerate()
            .map(|(index, peer)| (index, peer, false))
            .chain(
                peers
                    .into_iter()
                    .enumerate()
                    .map(|(index, peer)| (index, peer, true)),
            )
            .map(|(index, peer, alternate)| Carrier {
                peer,
                mode: if (index % 4 == 3) == alternate {
                    CarrierMode::H3Scout
                } else {
                    CarrierMode::H3
                },
            })
    };
    let mut h2_v4 = family
        .want_v4()
        .then(|| h2(IpScan::V4))
        .into_iter()
        .flatten();
    let mut h2_v6 = family
        .want_v6()
        .then(|| h2(IpScan::V6))
        .into_iter()
        .flatten();
    let mut h3_v4 = family
        .want_v4()
        .then(|| h3(IpScan::V4))
        .into_iter()
        .flatten();
    let mut h3_v6 = family
        .want_v6()
        .then(|| h3(IpScan::V6))
        .into_iter()
        .flatten();
    let preferred_h2 = pow_h2_history(options)
        .and_then(|(network, path)| read_h2_file(&path).saved_route(network, names))
        .map(|route| Carrier {
            peer: route.peer,
            mode: CarrierMode::H2(route.sni),
        });
    let mut seen = std::collections::HashSet::new();
    let mut candidates = Vec::new();
    let mut push = |carrier: Carrier| {
        let permitted = if carrier.peer.is_ipv4() {
            family.want_v4()
        } else {
            family.want_v6()
        };
        if permitted && seen.insert(carrier.clone()) {
            candidates.push(carrier);
        }
    };
    if let Some(peer) = options.forced_peer {
        push(Carrier {
            peer,
            mode: CarrierMode::H3Scout,
        });
        for name in names.iter().take(3) {
            push(Carrier {
                peer,
                mode: CarrierMode::H2(name.clone()),
            });
        }
        push(Carrier {
            peer,
            mode: CarrierMode::H3,
        });
        return candidates;
    }
    for carrier in saved.cloned().into_iter().chain(preferred_h2) {
        push(carrier);
    }
    if let Some(peer) = assigned {
        push(Carrier {
            peer,
            mode: CarrierMode::H3Scout,
        });
        if let Some(name) = names.first() {
            push(Carrier {
                peer: masque_h2::h2_peer(peer),
                mode: CarrierMode::H2(name.clone()),
            });
        }
    }
    loop {
        let next = [h3_v4.next(), h2_v4.next(), h3_v6.next(), h2_v6.next()];
        if next.iter().all(Option::is_none) {
            break;
        }
        for carrier in next.into_iter().flatten() {
            push(carrier);
        }
    }
    candidates
}

async fn probe_outer(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    carrier: &Carrier,
    budget: Duration,
) -> Result<()> {
    if let Some(name) = carrier.sni() {
        let mut cfg = saved_h2_config(identity, carrier.peer);
        cfg.sni = name.to_owned();
        return masque_h2::verify_h2_data(&cfg, budget).await.map(|_| ());
    }
    let cfg = masque_quic_config(identity, carrier.peer, ech.map(<[u8]>::to_vec), options);
    let probe = quic::VerifyParams {
        peer: cfg.peer,
        sni: cfg.sni,
        authority: cfg.authority,
        path: cfg.path,
        cert_pem: cfg.cert_pem,
        key_pem: cfg.key_pem,
        ech_config_list: cfg.ech_config_list,
        noize: cfg.noize,
        tls_curve_preset: cfg.tls_curve_preset,
        timeout: budget,
        local_ipv4: cfg.local_ipv4,
    };
    match carrier.mode {
        CarrierMode::H3Scout => quic::verify_masque_data_with_stun(&probe).await.map(|_| ()),
        _ => quic::verify_masque(&probe).await.map(|_| ()),
    }
}

async fn open_outer(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    carrier: &Carrier,
) -> Result<ScanTunnel<netstack::StackHandle>> {
    let (channels, internals) = quic::channels();
    let mtu = if carrier.sni().is_some() {
        1500
    } else {
        TUNNEL_MTU
    };
    let stack = netstack::spawn(
        &identity.ipv4,
        &identity.ipv6,
        mtu,
        channels.inbound_rx,
        channels.outbound_tx,
    )?;
    let (addr_tx, addr_rx) = mpsc::channel(8);
    let (ready_tx, ready_rx) = oneshot::channel();
    let addresses = sync_masque_addresses(identity, stack.clone(), addr_rx);
    let mut selected = options.clone();
    selected.masque_transport = if carrier.mode == CarrierMode::H3Scout {
        MasqueTransport::H3Stun
    } else {
        MasqueTransport::H3
    };
    let mut h3 = masque_quic_config(identity, carrier.peer, ech.map(<[u8]>::to_vec), &selected);
    h3.quiet = true;
    let h2 = carrier.sni().map(|name| {
        let mut cfg = saved_h2_config(identity, carrier.peer);
        cfg.sni = name.to_owned();
        cfg
    });
    let tunnel = async move {
        if let Some(cfg) = h2 {
            masque_h2::run_with_readiness(
                cfg,
                internals,
                Some(addr_tx),
                Some(ready_tx),
                false,
                None,
            )
            .await
        } else {
            quic::run_unpublished(h3, internals, addr_tx, ready_tx).await
        }
    };
    start_scan_tunnel(stack, channels.ctrl_tx, ready_rx, async move {
        tokio::select! {
            result = tunnel => result,
            result = addresses => result,
        }
    })
    .await
}

fn inner_routes(
    assigned_endpoint: &str,
    prefixes: &[Ipv6Addr],
    preferred: Option<SocketAddr>,
) -> Vec<InnerRoute> {
    let assigned = assigned_endpoint.trim().parse::<IpAddr>().ok();
    let known = assigned.filter(|ip| {
        wireguard::wg_prefixes_v4()
            .into_iter()
            .chain(wireguard::wg_prefixes_v6())
            .filter_map(|prefix| prefix.parse::<ipnet::IpNet>().ok())
            .any(|prefix| prefix.contains(ip))
    });
    let seeds = wireguard::wg_seeds_v4()
        .into_iter()
        .filter_map(|host| host.parse::<IpAddr>().ok());
    let port = wireguard::WG_PORTS[0];
    let edges = unique_scan_peers(
        known
            .into_iter()
            .chain(seeds)
            .chain(assigned)
            .map(|ip| SocketAddr::new(ip, port)),
        IpScan::Both,
    );
    let mut direct = edges.iter().map(|&edge| InnerRoute { edge, dial: edge });
    let Some(edge) = edges.iter().copied().find(SocketAddr::is_ipv4) else {
        return direct.collect();
    };
    let IpAddr::V4(ip) = edge.ip() else {
        unreachable!()
    };
    let mut translated = prefixes.iter().map(|&prefix| InnerRoute {
        edge,
        dial: SocketAddr::new(embed(prefix, ip).into(), port),
    });
    let mut routes: Vec<_> = translated
        .next()
        .into_iter()
        .chain(direct.next())
        .chain(translated)
        .chain(direct)
        .collect();
    if let Some(index) = routes
        .iter()
        .position(|route| Some(route.dial) == preferred)
    {
        routes[..=index].rotate_right(1);
    }
    routes
}

async fn reachable_prefixes(outer: &netstack::StackHandle, identity: &Identity) -> Vec<Ipv6Addr> {
    let hash = identity.device_id.bytes().fold(0usize, |hash, byte| {
        hash.wrapping_mul(31).wrapping_add(byte.into())
    });
    let mut candidates = NAT64_PREFIXES;
    candidates.rotate_left(hash % NAT64_PREFIXES.len());
    futures::future::join_all(candidates.into_iter().map(|prefix| async move {
        let through = SocketAddr::new(embed(prefix, Ipv4Addr::new(1, 1, 1, 1)).into(), 443);
        match timeout(NAT64_TIMEOUT, outer.open_tcp(through)).await {
            Ok(Ok(connection)) => {
                connection.close().await;
                Some(prefix)
            }
            _ => None,
        }
    }))
    .await
    .into_iter()
    .flatten()
    .collect()
}

async fn open_inner(
    outer: &netstack::StackHandle,
    identity: &Identity,
    route: InnerRoute,
) -> Result<Inner> {
    ffi::record_log(format!("XHope inner hop {} via outer tunnel", route.dial));
    let (forwarder, mut guard) = spawn_udp_forwarder(outer, route.dial).await?;
    let ipv4 = parse_local_v4(&identity.ipv4);
    let profile = aethernoize::from_profile("off");
    let session =
        wireguard::verify_forwarded_endpoint(forwarder, identity, ipv4, &profile, INNER_TIMEOUT)
            .await?;
    let mtu = session.verified_ipv4_mtu;
    let (to_stack, inbound) = mpsc::channel(sysprofile::channel_capacity());
    let (from_stack, outbound) = mpsc::channel(sysprofile::channel_capacity());
    let stack = netstack::spawn_with_ipv4_mtu(
        &identity.ipv4,
        &identity.ipv6,
        INNER_MTU,
        inbound,
        from_stack,
        mtu,
    )?;
    let tunnel = wireguard::WgTunnel::from_established(session, profile.into(), to_stack, ipv4);
    let task = tokio::spawn(async move { tunnel.run(outbound).await });
    guard.0.push(task.abort_handle());
    Ok(Inner {
        route,
        stack,
        task,
        _guard: guard,
    })
}

async fn validate_inner(
    outer: &netstack::StackHandle,
    identity: &Identity,
    preferred: Option<SocketAddr>,
    carrier: &Carrier,
    deadline: Instant,
    progress: &Progress,
) -> Result<(Inner, tunnelping::WebPayloadScore)> {
    let prefixes = reachable_prefixes(outer, identity).await;
    let mut last_error = AetherError::NoCleanEndpoint;
    for route in inner_routes(&identity.assigned_endpoint, &prefixes, preferred) {
        let result = timeout_at(deadline, async {
            let mut inner = open_inner(outer, identity, route).await?;
            let _checking = progress.check();
            let score = tokio::select! {
                result = tunnelping::validate_web_payload(&inner.stack, |sample| {
                    ffi::record_log(format!("XHope {} → {}: {sample}", carrier.peer, route.dial));
                }) => result?,
                _ = &mut inner.task => return Err(AetherError::Other("XHope inner hop closed during validation".into())),
            };
            Ok((inner, score))
        }).await;
        match result {
            Ok(Ok(live)) => return Ok(live),
            Ok(Err(error)) => {
                ffi::record_log(format!("XHope inner hop {} failed: {error}", route.dial));
                last_error = error;
            }
            Err(_) => break,
        }
    }
    Err(last_error)
}

#[allow(clippy::too_many_arguments)]
async fn find(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    names: &[String],
    deadline: Instant,
    automatic: bool,
    progress: &Progress,
    hints: &Hints,
) -> Result<(Candidate, tunnelping::WebPayloadScore)> {
    let saved = cached(options, names);
    let family = if options.ip_scan.want_v6() && !prober::host_has_ipv6().await {
        if !options.ip_scan.want_v4() {
            return Err(AetherError::Other(
                "XHope has no IPv6 route on this network".into(),
            ));
        }
        IpScan::V4
    } else {
        options.ip_scan
    };
    let carriers = carrier_candidates(
        identity,
        options,
        names,
        family,
        saved.as_ref().map(|(carrier, _)| carrier),
    );
    let innermost = derive_sibling_path(&masque_config_path(options), "xhope-inner");
    let mut inner = config::load(&innermost)?;
    let mut pending = None;
    let (parallelism, probe_budget) = match (automatic, options.scan_mode) {
        (true, _) => (12, 5),
        (_, ScanMode::Turbo) => (20, 6),
        (_, ScanMode::Balanced) => (16, 6),
        (_, ScanMode::Thorough) => (20, 10),
        (_, ScanMode::Stealth) => (8, 8),
        (_, ScanMode::Ironclad) => (4, 15),
    };
    let probe_budget = Duration::from_secs(probe_budget);
    ffi::record_log(format!(
        "XHope {} gateway plan: {} candidates",
        family.label(),
        carriers.len()
    ));
    progress.plan(Lane::XHope, carriers.len());
    let probes = carriers_with_hints(carriers, hints)
        .map(|carrier| async move {
            progress.current(Lane::XHope, carrier.peer);
            let started = Instant::now();
            let result = timeout(
                probe_budget,
                probe_outer(identity, options, ech, &carrier, probe_budget),
            )
            .await;
            progress.checked(Lane::XHope);
            let verdict = match &result {
                Ok(Ok(())) => "ok",
                Ok(Err(error)) => reason(error),
                Err(_) => "timeout",
            };
            progress.result(Lane::XHope, carrier.peer, verdict, started.elapsed());
            (verdict == "ok").then_some(carrier)
        })
        .buffer_unordered(sysprofile::cap_concurrency(parallelism))
        .filter_map(std::future::ready);
    let attempts = probes
        .map(|carrier| async move {
            let outcome = timeout(OUTER_TIMEOUT, open_outer(identity, options, ech, &carrier))
                .await
                .map_err(|_| AetherError::Other("XHope outer startup timed out".into()))
                .and_then(|result| result);
            (carrier, outcome)
        })
        .buffer_unordered(3);
    tokio::pin!(attempts);
    let mut last_error = AetherError::NoCleanEndpoint;
    while let Ok(Some((carrier, started))) = timeout_at(deadline, attempts.next()).await {
        let mut outer = match started {
            Ok(outer) if !outer.task.is_finished() => outer,
            Ok(_) => continue,
            Err(error) => {
                ffi::record_log(format!(
                    "XHope outer {} {} failed: {error}",
                    carrier.label(),
                    carrier.peer
                ));
                last_error = error;
                continue;
            }
        };
        let attempt_deadline = deadline
            .min(Instant::now() + Duration::from_secs(if inner.is_some() { 23 } else { 29 }));
        let route = async {
            if inner.is_none() {
                ffi::record_log("XHope registering inner identity through the outer tunnel");
                let registered = account::provision_xhope(&outer.stack, &mut pending).await?;
                config::save(&innermost, &registered)?;
                inner = Some(registered);
                pending = None;
            }
            let inner = inner
                .as_ref()
                .expect("inner identity was loaded or registered");
            let preferred = saved.as_ref().map(|(_, peer)| *peer);
            report(Lane::XHope, "validating", Some(carrier.peer), carrier.sni());
            validate_inner(&outer.stack, inner, preferred, &carrier, attempt_deadline, progress).await
        };
        if !automatic {
            ffi::emit_status("masque_peer_selected", None);
        }
        let result = tokio::select! {
            result = timeout_at(attempt_deadline, route) => result
                .map_err(|_| AetherError::Other("XHope inner startup timed out".into())).and_then(|result| result),
            _ = &mut outer.task => Err(AetherError::Other("XHope outer tunnel closed during inner setup".into())),
        };
        match result {
            Ok((live, score)) => {
                if let Some(saved) = &mut inner {
                    let endpoint = live.route.edge.ip().to_string();
                    if saved.assigned_endpoint != endpoint {
                        saved.assigned_endpoint = endpoint;
                        if let Err(error) = config::save(&innermost, saved) {
                            log::warn!("XHope could not remember the inner address: {error}");
                        }
                    }
                }
                return Ok((
                    Candidate {
                        carrier,
                        outer,
                        inner: live,
                    },
                    score,
                ));
            }
            Err(error) => {
                ffi::record_log(format!(
                    "XHope {} {} rejected: {error}",
                    carrier.label(),
                    carrier.peer
                ));
                last_error = error;
                report(Lane::XHope, "testing", Some(carrier.peer), carrier.sni());
            }
        }
        if !automatic {
            ffi::emit_status("masque_peer_released", None);
        }
    }
    Err(last_error)
}

pub(super) async fn rank(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    names: &[String],
    deadline: Instant,
    progress: &Progress,
    hints: &Hints,
) -> Option<(Candidate, tunnelping::WebPayloadScore)> {
    match find(identity, options, ech, names, deadline, true, progress, hints).await {
        Ok(found) => Some(found),
        Err(error) => {
            ffi::record_log(format!("XHope found no validated two-hop route: {error}"));
            None
        }
    }
}

async fn serve(
    options: &StartOptions,
    mut candidate: Candidate,
    switch: Option<oneshot::Receiver<()>>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(options.listen).await?;
    if candidate.outer.task.is_finished() || candidate.inner.task.is_finished() {
        return Err(AetherError::Other(
            "XHope ended before the proxy could start".into(),
        ));
    }
    store_route(options, &candidate);
    let _http = ForwarderGuard(
        spawn_http_proxy(&candidate.inner.stack, options)
            .iter()
            .map(|task| task.abort_handle())
            .collect(),
    );
    report(
        Lane::XHope,
        "selected",
        Some(candidate.peer()),
        candidate.carrier.sni(),
    );
    ffi::record_log(format!(
        "XHope ready: outer {} {} → inner {}",
        candidate.carrier.label(),
        candidate.peer(),
        candidate.inner.route.dial
    ));
    ffi::mark_ready();
    tokio::select! {
        result = socks::serve_listener(listener, candidate.inner.stack.clone(), false) => result,
        result = &mut candidate.outer.task => join_outcome("XHope outer tunnel", result),
        result = &mut candidate.inner.task => join_outcome("XHope inner tunnel", result),
        () = wait_for_switch(switch) => Err(AetherError::NextMasqueRoute),
    }
}

pub(super) async fn activate(
    options: &StartOptions,
    candidate: Candidate,
    switch: oneshot::Receiver<()>,
) -> Result<()> {
    silence::still_answers(&candidate.inner.stack).await?;
    serve(options, candidate, Some(switch)).await
}

pub(crate) async fn connect(options: &StartOptions) -> Result<()> {
    if options.tun_fd.is_some() {
        return Err(AetherError::Other(
            "XHope requires the userspace SOCKS stack".into(),
        ));
    }
    masque_h2::use_extended_connect(false);
    let budget = match options.scan_mode {
        ScanMode::Turbo => 45,
        ScanMode::Balanced => 120,
        ScanMode::Thorough => 300,
        ScanMode::Stealth => 60,
        ScanMode::Ironclad => 180,
    };
    let deadline = Instant::now() + Duration::from_secs(budget);
    ffi::emit_status("pow_xhope_begin", None);
    ffi::record_log(format!(
        "XHope {} scan: up to {budget}s",
        options.scan_mode.label()
    ));
    let setup = async {
        let identity = load_or_provision_masque(&masque_config_path(options), false).await?;
        let ech = resolve_ech().await;
        let names = ranked_h2_names(options)?;
        Ok::<_, AetherError>((identity, ech, names))
    };
    let result = async {
        let (identity, ech, names) = timeout_at(deadline, setup)
            .await
            .map_err(|_| AetherError::Other("XHope outer identity setup timed out".into()))??;
        report(Lane::XHope, "testing", None, None);
        let progress = Progress::default();
        let hints = Hints::default();
        let (candidate, _) = progress
            .publish(find(&identity, options, ech.as_deref(), &names, deadline, false, &progress, &hints))
            .await?;
        serve(options, candidate, None).await
    }
    .await;
    if !ffi::clear_ready() {
        report(Lane::XHope, "failed", None, None);
    }
    ffi::emit_status("masque_peer_released", None);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat64_keeps_the_inner_port_and_the_plan_includes_direct_fallback() {
        let routes = inner_routes("162.159.193.1", &NAT64_PREFIXES[..2], None);
        assert_eq!(routes[0].edge, "162.159.193.1:2408".parse().unwrap());
        assert_eq!(
            routes[0].dial,
            "[2a00:1098:2b::1:a29f:c101]:2408".parse().unwrap()
        );
        assert_eq!(routes[1].dial, routes[0].edge);
        assert_ne!(routes[2].dial, routes[2].edge);
        let reordered = inner_routes("162.159.193.1", &NAT64_PREFIXES[..2], Some(routes[2].dial));
        assert_eq!(reordered[0].dial, routes[2].dial);
    }
}
