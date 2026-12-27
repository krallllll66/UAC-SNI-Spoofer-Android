use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::{stream, Stream, StreamExt};
use tokio::sync::{oneshot, Notify};

use super::{
    assigned_masque_peer, derive_sibling_path, masque_gateway_peers, masque_quic_config, pow_h2_snis,
    run_masque_tunnel, unique_scan_peers, EndpointDiscovery, IpScan, PowH2Route, ScanMode, StartOptions,
};
use crate::{account::Identity, consts, error::{AetherError, Result}, ffi, lastconn, prober, quic};

#[path = "pow_race.rs"]
mod race;
#[path = "pow_silence.rs"]
mod silence;
#[path = "pow_c6.rs"]
mod c6;
#[path = "xhope.rs"]
pub(super) mod xhope;

const PROBE_LIMIT: Duration = Duration::from_secs(7);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Lane {
    H2V4,
    H2V6,
    H3V4Stun,
    XHope,
    WireGuardC6,
}

impl Lane {
    const COUNT: usize = 5;
    const ALL: [Self; Self::COUNT] = [Self::H2V4, Self::H2V6, Self::H3V4Stun, Self::XHope, Self::WireGuardC6];

    fn key(self) -> &'static str {
        match self {
            Self::H2V4 => "h2_v4",
            Self::H2V6 => "h2_v6",
            Self::H3V4Stun => "h3_v4",
            Self::XHope => "xhope",
            Self::WireGuardC6 => "wg_c6",
        }
    }

    fn family(self) -> IpScan {
        match self {
            Self::H2V4 => IpScan::V4,
            Self::H2V6 => IpScan::V6,
            Self::H3V4Stun | Self::XHope | Self::WireGuardC6 => IpScan::Both,
        }
    }

    fn keeps_spare(self) -> bool {
        !matches!(self, Self::XHope | Self::WireGuardC6)
    }

    fn title(self) -> &'static str {
        match self {
            Self::H2V4 | Self::H2V6 => "MASQUE H2",
            Self::H3V4Stun => "MASQUE H3",
            Self::XHope => "XHope",
            Self::WireGuardC6 => c6::LABEL,
        }
    }

    fn tunnel(self) -> &'static str {
        match self {
            Self::WireGuardC6 => c6::LABEL,
            _ => "MASQUE",
        }
    }
}

#[derive(Default)]
struct Confirmation {
    done: AtomicBool,
    wake: Notify,
    leavable: AtomicBool,
    leave: Notify,
}

impl Confirmation {
    fn ask_to_leave(&self) -> bool {
        let taken = self.leavable.swap(false, Ordering::AcqRel);
        if taken {
            self.leave.notify_one();
        }
        taken
    }
}

struct ActiveRoute {
    next: Option<oneshot::Sender<()>>,
    confirmed: Arc<Confirmation>,
}

static ACTIVE_ROUTE: Mutex<Option<ActiveRoute>> = Mutex::new(None);

struct RouteSwitch(Arc<Confirmation>);

impl RouteSwitch {
    fn offer(has_backup: bool) -> (Self, oneshot::Receiver<()>) {
        let (sender, receiver) = oneshot::channel();
        let confirmed = Arc::new(Confirmation::default());
        *ACTIVE_ROUTE.lock().unwrap() = Some(ActiveRoute {
            next: has_backup.then_some(sender),
            confirmed: confirmed.clone(),
        });
        (Self(confirmed), receiver)
    }

    fn is_confirmed(&self) -> bool {
        self.0.done.load(Ordering::Acquire)
    }

    async fn wait_confirmed(&self) {
        while !self.is_confirmed() {
            self.0.wake.notified().await;
        }
    }

    fn may_leave(&self) {
        self.0.leavable.store(true, Ordering::Release);
    }

    async fn asked_to_leave(&self) {
        self.0.leave.notified().await;
    }
}

impl Drop for RouteSwitch {
    fn drop(&mut self) {
        ACTIVE_ROUTE.lock().unwrap().take();
    }
}

pub(crate) fn request_next_route() -> bool {
    let mut active = ACTIVE_ROUTE.lock().unwrap();
    let Some(route) = active.as_mut() else { return false };
    if route.confirmed.done.load(Ordering::Acquire) {
        return route.confirmed.ask_to_leave();
    }
    route.next.take().is_some_and(|sender| sender.send(()).is_ok())
}

pub(crate) fn confirm_route() {
    if let Some(route) = ACTIVE_ROUTE.lock().unwrap().as_mut() {
        route.next.take();
        route.confirmed.done.store(true, Ordering::Release);
        route.confirmed.wake.notify_one();
    }
}

pub(super) async fn connect(options: &StartOptions) -> Result<()> {
    race::connect(options).await
}

pub(super) async fn wait_for_switch(request: Option<oneshot::Receiver<()>>) {
    if let Some(request) = request {
        if request.await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

fn report(lane: Lane, state: &str, peer: Option<SocketAddr>, sni: Option<&str>) {
    ffi::emit_status("pow_auto_route", Some(serde_json::json!({
        "lane": lane.key(),
        "state": state,
        "peer": peer.map(|peer| peer.to_string()),
        "sni": sni,
    }).to_string()));
}

pub(super) fn report_h2(route: &PowH2Route, state: &str) {
    let lane = if route.peer.is_ipv4() { Lane::H2V4 } else { Lane::H2V6 };
    report(lane, state, Some(route.peer), Some(&route.sni));
}

pub(super) fn report_h3_ready(peer: SocketAddr) {
    ffi::record_log(format!("MASQUE H3 Scout ready: {peer} after web validation"));
    report(Lane::H3V4Stun, "selected", Some(peer), None);
}

fn h3_candidates(assigned: Option<SocketAddr>, scan_mode: ScanMode) -> Vec<SocketAddr> {
    let gateways = masque_gateway_peers();
    let first_per_port = std::iter::once(consts::QUIC_PORT)
        .chain(prober::MASQUE_ALT_PORTS.iter().copied())
        .filter_map(|port| gateways.iter().copied().find(|peer| peer.port() == port));
    let candidates = prober::masque_scan_peers(scan_mode, prober::MASQUE_PORTS, IpScan::V4);
    unique_scan_peers(
        assigned.into_iter().chain(first_per_port).chain(gateways.iter().copied()).chain(candidates),
        IpScan::V4,
    )
}

async fn verify_h3_peer(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    peer: SocketAddr,
    limit: Duration,
) -> Result<()> {
    let cfg = masque_quic_config(identity, peer, ech.map(<[u8]>::to_vec), options);
    let params = quic::VerifyParams {
        peer,
        sni: cfg.sni,
        authority: cfg.authority,
        path: cfg.path,
        cert_pem: cfg.cert_pem,
        key_pem: cfg.key_pem,
        ech_config_list: cfg.ech_config_list,
        noize: cfg.noize,
        tls_curve_preset: cfg.tls_curve_preset,
        timeout: limit,
        local_ipv4: cfg.local_ipv4,
    };
    let deadline = limit + Duration::from_millis(500);
    tokio::time::timeout(deadline, quic::verify_masque_data_with_stun(&params)).await
        .map_err(|_| AetherError::Masque(format!("probe timed out after {deadline:?}")))?
        .map(|_| ())
}

async fn probe_h3_peer(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    peer: SocketAddr,
) -> Option<SocketAddr> {
    report(Lane::H3V4Stun, "testing", Some(peer), None);
    ffi::record_log(format!("MASQUE H3 Scout probing {peer}"));
    match verify_h3_peer(identity, options, ech, peer, PROBE_LIMIT).await {
        Ok(()) => Some(peer),
        Err(error) => {
            ffi::record_log(format!("MASQUE H3 Scout rejected {peer}: {error}"));
            None
        }
    }
}

fn h3_probes<'a>(
    identity: &'a Identity,
    options: &'a StartOptions,
    ech: Option<&'a [u8]>,
    peers: Vec<SocketAddr>,
) -> impl Stream<Item = SocketAddr> + 'a {
    stream::iter(peers)
        .map(move |peer| probe_h3_peer(identity, options, ech, peer))
        .buffer_unordered(4)
        .filter_map(std::future::ready)
}

pub(super) async fn connect_h3_stun(
    identity: &Identity,
    options: &StartOptions,
    ech: Option<&[u8]>,
    lastconn_path: &str,
) -> Result<()> {
    if options.tun_fd.is_some() {
        return Err(AetherError::Other("MASQUE H3 Scout requires the userspace SOCKS stack".into()));
    }
    let cache_path = derive_sibling_path(lastconn_path, "h3-stun");
    let forced = options.forced_peer;
    let saved = if forced.is_none() && options.endpoint_discovery == EndpointDiscovery::Cache {
        lastconn::load(&cache_path)
            .and_then(|route| route.peer.parse::<SocketAddr>().ok())
            .filter(SocketAddr::is_ipv4)
    } else {
        None
    };
    let peers = if let Some(peer) = forced {
        if !peer.is_ipv4() {
            return Err(AetherError::Other("MASQUE H3 Scout requires an IPv4 gateway".into()));
        }
        vec![peer]
    } else {
        h3_candidates(assigned_masque_peer(identity), options.scan_mode)
            .into_iter().filter(|peer| Some(*peer) != saved).collect()
    };
    report(Lane::H3V4Stun, "testing", None, None);
    let saved_probe = stream::iter(saved)
        .then(|peer| probe_h3_peer(identity, options, ech, peer))
        .filter_map(std::future::ready);
    let probes = saved_probe.chain(h3_probes(identity, options, ech, peers));
    tokio::pin!(probes);
    let deadline = tokio::time::Instant::now() + options.scan_mode.scan_budget();
    let mut last_error = AetherError::NoCleanEndpoint;
    while let Ok(Some(peer)) = tokio::time::timeout_at(deadline, probes.next()).await {
        ffi::record_log(format!("MASQUE H3 Scout validating live traffic through {peer}"));
        report(Lane::H3V4Stun, "validating", Some(peer), None);
        ffi::emit_status("masque_peer_selected", None);
        let cfg = masque_quic_config(identity, peer, ech.map(<[u8]>::to_vec), options);
        let result = run_masque_tunnel(
            identity, cfg, options.listen, options, forced.is_none().then_some(cache_path.as_str()), None, None,
        ).await;
        let ready = ffi::clear_ready();
        ffi::emit_status("masque_peer_released", None);
        if ready {
            return result;
        }
        last_error = result.err().unwrap_or_else(|| AetherError::Masque("tunnel closed".into()));
        ffi::record_log(format!("MASQUE H3 Scout rejected {peer} during startup: {last_error}"));
    }
    report(Lane::H3V4Stun, "failed", None, None);
    ffi::record_log(format!("MASQUE H3 Scout finished without a validated gateway: {last_error}"));
    Err(last_error)
}

fn ranked_h2_names(options: &StartOptions) -> Result<Vec<String>> {
    let mut names = pow_h2_snis(options.pow_h2_sni.as_deref().unwrap_or("auto"))?;
    if names.len() > 1 {
        for name in &options.pow_h2_candidates {
            if let Ok(valid) = pow_h2_snis(name) {
                if valid.len() == 1 && !names.contains(&valid[0]) {
                    names.extend(valid);
                }
            }
        }
    }
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h3_stun_first_batch_includes_primary_and_alternate_ports() {
        let assigned = "162.159.198.2:443".parse().unwrap();
        let peers = h3_candidates(Some(assigned), ScanMode::Balanced);
        assert_eq!(peers.first(), Some(&assigned));
        let first = &peers[..4];
        assert!(first.iter().any(|peer| peer.port() == consts::QUIC_PORT));
        assert!(first.iter().any(|peer| peer.port() == 1701));
        assert!(first.iter().any(|peer| peer.port() == 8095));
        assert!(peers.iter().all(SocketAddr::is_ipv4));
    }

    static ONE_ROUTE: Mutex<()> = Mutex::new(());

    #[tokio::test(start_paused = true)]
    async fn a_serving_route_takes_one_request_to_leave_at_a_time() {
        let _alone = ONE_ROUTE.lock().unwrap_or_else(|gone| gone.into_inner());
        let asked = |switch: &RouteSwitch| {
            let confirmed = switch.0.clone();
            async move { tokio::time::timeout(Duration::from_secs(1), confirmed.leave.notified()).await.is_ok() }
        };
        let (switch, mut receiver) = RouteSwitch::offer(true);
        confirm_route();
        assert!(!request_next_route());
        switch.may_leave();
        assert!(request_next_route());
        assert!(!request_next_route());
        assert!(asked(&switch).await);
        assert!(!asked(&switch).await);
        switch.may_leave();
        assert!(request_next_route());
        assert!(asked(&switch).await);
        assert!(receiver.try_recv().is_err());

        let (switch, mut receiver) = RouteSwitch::offer(true);
        switch.may_leave();
        assert!(request_next_route());
        assert!(receiver.try_recv().is_ok());
        assert!(!asked(&switch).await);
        drop(switch);
        assert!(!request_next_route());
    }

    #[test]
    fn route_switch_is_one_shot_and_confirmation_disarms_it() {
        let _alone = ONE_ROUTE.lock().unwrap_or_else(|gone| gone.into_inner());
        {
            let (_switch, mut receiver) = RouteSwitch::offer(true);
            assert!(request_next_route());
            assert!(receiver.try_recv().is_ok());
            assert!(!request_next_route());
        }
        {
            let (switch, mut receiver) = RouteSwitch::offer(true);
            confirm_route();
            assert!(switch.is_confirmed());
            assert!(!request_next_route());
            assert_eq!(receiver.try_recv(), Err(oneshot::error::TryRecvError::Closed));
        }
        assert!(!request_next_route());
    }
}
