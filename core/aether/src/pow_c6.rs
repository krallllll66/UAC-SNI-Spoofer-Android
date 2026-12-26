use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use super::race::{prove_tunnel, reason, Hints, Progress, Route, Verified};
use super::Lane;
use crate::app::{
    lastconn_path, parse_local_v4, provision_account, verify_lasting_session, wg_keepalive_secs, IpScan, ScanTunnel,
    StartOptions, TUNNEL_MTU,
};
use crate::{
    account::{self, Identity},
    aethernoize::{AetherNoizeConfig, SESSION_PROFILE},
    config,
    error::Result,
    ffi, lastconn, netstack, prober, sysprofile,
    wg_prober::{self, WgProbe, WgScanMode, WgSeen},
    wireguard::{self, EstablishedSession, WgTunnel},
};

pub(super) const LABEL: &str = "WireGuard C6";
const LANE: Lane = Lane::WireGuardC6;
const SAVED_LIMIT: Duration = Duration::from_secs(3);
const REGISTER_AFTER: Duration = Duration::from_secs(5);
const REGISTER_LIMIT: Duration = Duration::from_secs(30);

pub(super) fn enabled(options: &StartOptions) -> bool {
    options.wireguard_config_path.is_some() && !prober::zero_trust_mode()
}

fn cache_path(options: &StartOptions) -> Option<String> {
    options.wireguard_config_path.as_deref().map(lastconn_path)
}

pub(super) fn remember_route(options: &StartOptions, peer: SocketAddr) {
    if let Some(path) = cache_path(options) {
        lastconn::save(&path, &peer.to_string(), SESSION_PROFILE);
    }
}

pub(super) fn forget_route(options: &StartOptions, peer: SocketAddr) {
    if let Some(path) = cache_path(options) {
        if lastconn::load(&path).is_some_and(|saved| saved.peer == peer.to_string()) {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn saved_route(options: &StartOptions) -> Option<SocketAddr> {
    lastconn::load(&cache_path(options)?).filter(|saved| saved.profile == SESSION_PROFILE)?.peer.parse().ok()
}

pub(super) fn saved_identity(options: &StartOptions) -> Option<Identity> {
    if !enabled(options) {
        return None;
    }
    config::load(options.wireguard_config_path.as_deref()?).ok().flatten()
}

async fn load_or_register(path: &str) -> Result<Identity> {
    if let Some(identity) = config::load(path)? {
        return Ok(identity);
    }
    ffi::record_log(format!("{LABEL}: no key saved, requesting one"));
    let identity = provision_account().await?;
    config::save(path, &identity)?;
    ffi::record_log(format!("{LABEL}: key saved"));
    Ok(identity)
}

pub(super) async fn register_through(options: &StartOptions, stack: netstack::StackHandle) {
    let Some(path) = options.wireguard_config_path.as_deref().filter(|_| enabled(options)) else { return };
    if !matches!(config::load(path), Ok(None)) {
        return;
    }
    tokio::time::sleep(REGISTER_AFTER).await;
    let mut pending = None;
    let outcome = tokio::time::timeout(REGISTER_LIMIT, account::provision_xhope(&stack, &mut pending)).await;
    ffi::record_log(match outcome {
        Ok(Ok(identity)) => match config::save(path, &identity) {
            Ok(()) => format!("{LABEL}: key saved through the tunnel"),
            Err(error) => format!("{LABEL}: the new key was not saved: {error}"),
        },
        Ok(Err(error)) => format!("{LABEL}: no key through the tunnel: {error}"),
        Err(_) => format!("{LABEL}: no key through the tunnel in time"),
    });
}

struct Client {
    identity: Identity,
    ipv4: Ipv4Addr,
    profile: AetherNoizeConfig,
}

impl Client {
    fn new(identity: Identity) -> Self {
        let ipv4 = parse_local_v4(&identity.ipv4);
        Self { identity, ipv4, profile: AetherNoizeConfig::session() }
    }

    fn open(&self, session: EstablishedSession) -> Result<ScanTunnel<netstack::StackHandle>> {
        let (to_stack, inbound) = mpsc::channel(sysprofile::channel_capacity());
        let (from_stack, outbound) = mpsc::channel(sysprofile::channel_capacity());
        let stack =
            netstack::spawn(&self.identity.ipv4, &self.identity.ipv6, TUNNEL_MTU, inbound, from_stack)?;
        let tunnel = WgTunnel::from_established(session, Arc::new(self.profile.clone()), to_stack, self.ipv4);
        let (control, _) = mpsc::channel(1);
        Ok(ScanTunnel { stack, task: tokio::spawn(tunnel.run(outbound)), _control: control })
    }

    async fn prove(&self, progress: &Progress, peer: SocketAddr, session: EstablishedSession) -> Option<Verified> {
        let route = Route { lane: LANE, peer, sni: None };
        prove_tunnel(progress, route, self.open(session), Instant::now()).await
    }

    async fn ask_saved(&self, progress: &Progress, peer: SocketAddr) -> Option<EstablishedSession> {
        progress.plan(LANE, 1);
        progress.current(LANE, peer);
        let started = Instant::now();
        let outcome =
            verify_lasting_session(peer, &self.identity, self.ipv4, &self.profile, true, SAVED_LIMIT).await;
        progress.checked(LANE);
        match outcome {
            Ok((_, session)) => Some(session),
            Err(error) => {
                progress.result(LANE, peer, reason(&error), started.elapsed());
                None
            }
        }
    }

    async fn hunt(
        &self, progress: &Progress, mode: WgScanMode, family: IpScan, excluded: &HashSet<SocketAddr>,
    ) -> Option<(SocketAddr, EstablishedSession)> {
        let (seen, mut events) = mpsc::unbounded_channel();
        let probe = WgProbe {
            private_key: Arc::new(self.identity.private_key_bytes().ok()?),
            peer_public_key: Arc::new(self.identity.peer_public_key_bytes().ok()?),
            client_id: self.identity.client_id,
            local_ipv4: self.ipv4,
            aethernoize: self.profile.clone(),
            data_check: true,
            ports: wireguard::WG_PORTS.to_vec(),
            ip: family,
            excluded: excluded.clone(),
            keepalive: wg_keepalive_secs(),
            cut_off: Some(Default::default()),
            seen: Some(seen),
        };
        let scan = wg_prober::hunt_best_wg_endpoint(&probe, mode);
        tokio::pin!(scan);
        let found = loop {
            tokio::select! {
                biased;
                Some(event) = events.recv() => note(progress, event),
                found = &mut scan => break found.ok()?,
            }
        };
        Some((SocketAddr::new(found.ip, found.port), found.session?))
    }
}

fn note(progress: &Progress, event: WgSeen) {
    match event {
        WgSeen::Planned(total) => progress.plan(LANE, total),
        WgSeen::Trying(peer) => progress.current(LANE, peer),
        WgSeen::Checked(peer, failed, took) => {
            progress.checked(LANE);
            if let Some(reason) = failed {
                progress.result(LANE, peer, reason, took);
            }
        }
    }
}

pub(super) async fn scan(
    options: &StartOptions, progress: &Progress, hints: &Hints, family: IpScan,
) -> Option<Verified> {
    let client = match load_or_register(options.wireguard_config_path.as_deref()?).await {
        Ok(identity) => Client::new(identity),
        Err(error) => {
            ffi::record_log(format!("{LABEL}: no key: {error}"));
            return None;
        }
    };
    let mut spent = hints.spent_wireguard();
    let in_family = |peer: &SocketAddr| if peer.is_ipv4() { family.want_v4() } else { family.want_v6() };
    if let Some(peer) = saved_route(options).filter(|peer| in_family(peer) && !spent.contains(peer)) {
        if let Some(session) = client.ask_saved(progress, peer).await {
            if let Some(found) = client.prove(progress, peer, session).await {
                return Some(found);
            }
        }
        spent.insert(peer);
    }
    for mode in [WgScanMode::Turbo, WgScanMode::Thorough] {
        while let Some((peer, session)) = client.hunt(progress, mode, family, &spent).await {
            if let Some(found) = client.prove(progress, peer, session).await {
                return Some(found);
            }
            spent.insert(peer);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::Protocol;
    use crate::wireguard::tests::warp_server_behind;

    fn warp_identity(public: [u8; 32]) -> Identity {
        Identity {
            device_id: "device".into(),
            access_token: "token".into(),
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

    fn options(name: &str) -> (StartOptions, std::path::PathBuf) {
        let folder = std::env::temp_dir().join(format!("uac-c6-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let mut options = StartOptions::new(Protocol::Masque, "masque.toml");
        options.wireguard_config_path = Some(folder.join("key.toml").to_string_lossy().into_owned());
        (options, folder)
    }

    #[test]
    fn the_lane_runs_only_with_a_key_file_of_its_own() {
        let (options, folder) = options("key");
        assert!(enabled(&options));
        assert!(saved_identity(&options).is_none());
        config::save(options.wireguard_config_path.as_deref().unwrap(), &warp_identity([5; 32])).unwrap();
        assert!(saved_identity(&options).is_some());
        let shared = StartOptions::new(Protocol::Masque, options.wireguard_config_path.clone().unwrap());
        assert!(!enabled(&shared) && saved_identity(&shared).is_none());
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn the_last_server_is_kept_until_it_dies() {
        let (options, folder) = options("last");
        let (first, other) = ("192.0.2.1:2408".parse().unwrap(), "192.0.2.2:500".parse().unwrap());
        assert_eq!(saved_route(&options), None);
        remember_route(&options, first);
        assert_eq!(saved_route(&options), Some(first));
        forget_route(&options, other);
        assert_eq!(saved_route(&options), Some(first));
        forget_route(&options, first);
        assert_eq!(saved_route(&options), None);
        lastconn::save(&cache_path(&options).unwrap(), &first.to_string(), "balanced");
        assert_eq!(saved_route(&options), None);
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[tokio::test]
    async fn the_last_server_gives_a_tunnel_that_carries_data_and_a_cut_line_gives_none() {
        let (peer, public) = warp_server_behind(0, Duration::ZERO, true, usize::MAX).await;
        let client = Client::new(warp_identity(public));
        let progress = Progress::default();
        let session = client.ask_saved(&progress, peer).await.expect("the saved server");
        let tunnel = client.open(session).unwrap();
        let udp = tunnel.stack.open_udp().await.unwrap();
        let arrived = async {
            while tunnel.stack.arrived() == 0 {
                udp.send_to("9.9.9.9:53".parse().unwrap(), b"0123456789abcdef".to_vec()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), arrived).await.expect("an answer through the tunnel");
        assert!(!tunnel.task.is_finished());

        let (cut, public) = warp_server_behind(0, Duration::ZERO, true, 35).await;
        assert!(Client::new(warp_identity(public)).ask_saved(&progress, cut).await.is_none());
    }
}
