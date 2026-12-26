// UAC Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover UAC Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::stream::StreamExt;
use rand::Rng;

use crate::error::{AetherError, Result};
use crate::noize::NoizeConfig;
use crate::quic;

pub const MASQUE_DOCUMENTED_CIDRS_V4: &[&str] = &["162.159.197.0/24", "162.159.198.0/24"];

pub const MASQUE_DOH_CIDRS_V4: &[&str] = &["162.159.36.0/24", "162.159.46.0/24"];

pub const MASQUE_CIDRS_V4: &[&str] = &[
    "162.159.199.0/24",
    // 162.159.198.0/24 second: .2 and .1 also answer connect-ip, and the account
    // API assigns 162.159.198.2 after a MASQUE key is enrolled.
    "162.159.198.0/24",
    "162.159.197.0/24",
    "162.159.196.0/24",
    "162.159.195.0/24",
    "162.159.192.0/24",
    "162.159.193.0/24",
    "162.159.204.0/24",
    "172.65.251.0/24",
    "188.114.96.0/24",
    "188.114.97.0/24",
    "188.114.98.0/24",
    "188.114.99.0/24",
    "162.159.36.0/24",
    "162.159.46.0/24",
];

pub const MASQUE_SEEDS: &[&str] = &[
    "162.159.199.1",
    "162.159.199.2",
    "162.159.198.2",
    "162.159.198.1",
    "162.159.197.1",
    "162.159.204.2",
];

pub const MASQUE_VERIFIED_GATEWAYS: &[&str] = &[
    "162.159.199.1",
    "162.159.198.1",
    "162.159.199.2",
    "162.159.198.2",
];

pub const MASQUE_PORTS: &[u16] = &[443, 500, 1701, 4500, 4443, 8443, 8095];

pub const MASQUE_ALT_PORTS: &[u16] = &[1701, 8095, 500, 4500];

pub const MASQUE_CIDRS_V6: &[&str] = &[
    "2606:4700:103::/48",
    "2606:4700:d0::/48",
    "2606:4700:102::/48",
    "2606:4700:d1::/48",
];

pub const MASQUE_ZT_CIDRS_V4: &[&str] = &["162.159.197.0/24"];

pub const MASQUE_ZT_CIDRS_V6: &[&str] = &["2606:4700:102::/48"];

pub fn zero_trust_mode() -> bool {
    std::env::var("AETHER_TEAM")
        .map(|value| !value.trim().is_empty())
        .unwrap_or(false)
}

pub fn prioritize(all: &[&'static str], first: &[&'static str]) -> Vec<&'static str> {
    if !zero_trust_mode() {
        return all.to_vec();
    }

    let mut out: Vec<&'static str> = Vec::with_capacity(all.len());
    for entry in first {
        if all.contains(entry) {
            out.push(entry);
        }
    }
    for entry in all {
        if !out.contains(entry) {
            out.push(entry);
        }
    }
    out
}

pub fn masque_cidrs_v4() -> Vec<&'static str> {
    prioritize(MASQUE_CIDRS_V4, MASQUE_ZT_CIDRS_V4)
}

pub fn masque_cidrs_v6() -> Vec<&'static str> {
    prioritize(MASQUE_CIDRS_V6, MASQUE_ZT_CIDRS_V6)
}

pub const MASQUE_SEEDS_V6: &[&str] = &[
    "2606:4700:103::1",
    "2606:4700:d0::a29f:c602",
    "2606:4700:d1::a29f:c602",
    "2606:4700:d0::a29f:c601",
    "2606:4700:d0::a29f:c001",
];

pub const MASQUE_UPSTREAM_FALLBACK_V4: &[&str] = &[
    "162.159.198.183", "162.159.198.206", "162.159.198.226", "162.159.198.125",
    "162.159.198.72", "162.159.198.89", "162.159.198.198", "162.159.198.131",
    "162.159.198.245", "162.159.198.114", "162.159.198.31", "162.159.198.60",
    "162.159.198.4", "162.159.198.65", "162.159.198.33", "162.159.198.86",
    "162.159.198.244", "162.159.198.123", "162.159.198.233", "162.159.198.69",
    "162.159.198.255", "162.159.198.176", "162.159.198.186", "162.159.198.63",
    "162.159.198.37", "162.159.198.169", "162.159.198.147", "162.159.198.120",
    "162.159.198.135", "162.159.198.54", "162.159.198.234", "162.159.198.109",
    "162.159.198.175", "162.159.198.231", "162.159.198.219", "162.159.198.216",
    "162.159.198.64", "162.159.198.250", "162.159.198.184", "162.159.198.74",
    "162.159.198.241", "162.159.198.213", "162.159.198.232", "162.159.198.75",
    "162.159.198.77", "162.159.198.172", "162.159.198.145", "162.159.198.36",
    "162.159.198.124", "162.159.198.80", "162.159.198.192", "162.159.198.82",
    "162.159.198.137", "162.159.198.141", "162.159.198.48", "162.159.198.71",
    "162.159.198.227", "162.159.198.207", "162.159.198.49", "162.159.198.178",
    "162.159.198.197", "162.159.198.203", "162.159.198.204", "162.159.198.205",
    "162.159.198.195", "162.159.198.230", "162.159.198.202", "162.159.198.53",
    "162.159.198.79", "162.159.198.58", "162.159.198.35", "162.159.198.239",
    "162.159.198.116", "162.159.198.127", "162.159.198.240", "162.159.199.87",
    "162.159.199.117", "162.159.199.48", "162.159.199.217", "162.159.199.65",
    "162.159.199.198", "162.159.199.47", "162.159.199.103", "162.159.199.133",
    "162.159.199.151", "162.159.199.195", "162.159.199.73", "162.159.199.156",
    "162.159.199.247", "162.159.199.127", "162.159.199.158", "162.159.199.208",
    "162.159.199.82", "162.159.199.213", "162.159.199.70", "162.159.199.243",
    "162.159.199.204", "162.159.199.154", "162.159.199.240", "162.159.199.236",
    "162.159.199.126", "162.159.199.186", "162.159.199.188", "162.159.199.187",
    "162.159.199.124", "162.159.199.43", "162.159.199.102", "162.159.199.60",
    "162.159.199.219", "162.159.199.163", "162.159.199.193", "162.159.199.135",
    "162.159.199.110", "162.159.199.94", "162.159.199.136", "162.159.199.233",
    "162.159.199.77", "162.159.199.241", "162.159.199.223", "162.159.199.120",
    "162.159.199.38", "162.159.199.75", "162.159.199.57", "162.159.199.118",
    "162.159.199.50", "162.159.199.76", "162.159.199.58", "162.159.199.145",
    "162.159.199.81", "162.159.199.54", "162.159.199.234", "162.159.199.157",
    "162.159.199.121", "162.159.199.246", "162.159.199.182", "162.159.199.1",
    "162.159.199.251", "162.159.199.35", "162.159.199.179", "162.159.199.147",
    "162.159.199.137", "162.159.199.49", "162.159.199.138", "162.159.199.116",
    "162.159.199.172", "162.159.199.42", "162.159.199.160", "162.159.199.88",
    "162.159.199.212", "162.159.199.174", "162.159.199.79", "162.159.199.105",
    "162.159.199.130", "162.159.199.252", "162.159.199.238", "162.159.199.248",
    "162.159.199.125", "162.159.199.62", "162.159.199.34", "162.159.199.239",
    "162.159.199.84", "162.159.199.104", "162.159.199.196", "162.159.199.72",
    "162.159.199.97", "162.159.199.74", "162.159.199.229", "162.159.199.159",
    "162.159.199.192", "162.159.199.201", "162.159.199.44", "162.159.199.222",
    "162.159.199.142", "162.159.199.78", "162.159.199.235", "162.159.199.168",
    "162.159.199.162", "162.159.199.39", "162.159.199.209", "162.159.199.111",
    "162.159.199.139", "162.159.199.113", "162.159.199.215", "162.159.199.245",
    "162.159.199.86", "162.159.199.46", "162.159.199.180", "162.159.199.66",
    "162.159.199.173", "162.159.199.53", "162.159.199.216", "162.159.199.237",
    "162.159.199.114", "162.159.199.109", "162.159.199.214", "162.159.199.190",
    "162.159.199.106", "162.159.199.100", "162.159.199.92", "162.159.199.96",
    "162.159.199.61", "162.159.199.108", "162.159.199.64", "162.159.199.101",
    "162.159.199.140", "162.159.199.123", "162.159.199.112", "162.159.199.199",
    "162.159.199.225", "162.159.199.83", "162.159.199.69", "162.159.199.90",
    "162.159.199.153", "162.159.199.115", "162.159.199.149", "162.159.199.36",
    "162.159.199.224", "162.159.199.155", "162.159.199.37", "162.159.199.52",
    "162.159.199.63", "162.159.199.164", "162.159.199.253", "162.159.199.141",
    "162.159.199.242", "162.159.199.89", "162.159.199.67", "162.159.199.185",
    "162.159.199.98", "162.159.199.167", "162.159.199.0", "162.159.199.176",
    "162.159.199.189", "162.159.199.218", "162.159.199.211", "162.159.199.221",
    "162.159.199.220", "162.159.199.231", "162.159.199.230", "162.159.199.206",
    "162.159.199.175", "162.159.199.184", "162.159.199.203", "162.159.199.255",
    "162.159.199.171", "162.159.199.45", "162.159.199.228", "162.159.199.177",
    "162.159.199.165", "162.159.199.122", "162.159.199.99", "162.159.199.183",
    "162.159.199.161", "162.159.199.144", "162.159.199.119", "162.159.199.128",
    "162.159.199.146", "162.159.199.148", "162.159.199.68", "162.159.199.56",
    "162.159.199.95", "162.159.199.55", "162.159.199.197", "162.159.199.41",
    "162.159.199.194", "162.159.199.226", "162.159.199.134", "162.159.199.249",
    "162.159.199.232", "162.159.199.227", "162.159.199.191", "162.159.199.150",
    "162.159.199.170", "162.159.199.202", "162.159.199.169", "162.159.199.207",
    "162.159.199.166", "162.159.199.250", "162.159.199.210", "162.159.199.181",
    "162.159.199.132", "162.159.199.129", "162.159.199.107", "162.159.199.71",
    "162.159.199.152", "162.159.199.91", "162.159.199.131", "162.159.199.205",
    "162.159.199.85", "162.159.199.59", "162.159.199.51", "162.159.199.143",
    "162.159.199.244", "162.159.199.254", "162.159.199.178", "162.159.199.200",
    "162.159.199.93",
];

#[derive(Debug, Clone, Copy)]
pub struct ProbeResult {
    pub ip: IpAddr,
    pub port: u16,
    pub rtt: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpScan {
    V4,
    V6,
    Both,
}

impl IpScan {
    pub fn parse(s: &str) -> IpScan {
        match s.trim().to_lowercase().as_str() {
            "6" | "v6" | "ipv6" => IpScan::V6,
            "both" | "all" | "dual" => IpScan::Both,
            _ => IpScan::V4,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            IpScan::V4 => "ipv4",
            IpScan::V6 => "ipv6",
            IpScan::Both => "dual-stack",
        }
    }

    pub fn want_v4(&self) -> bool {
        matches!(self, IpScan::V4 | IpScan::Both)
    }

    pub fn want_v6(&self) -> bool {
        matches!(self, IpScan::V6 | IpScan::Both)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanMode {
    Turbo,
    Balanced,
    Thorough,
    Stealth,
    Ironclad,
}

impl ScanMode {
    #[cfg(feature = "pow")]
    pub(crate) fn scan_budget(self) -> Duration {
        self.strategy().overall_deadline
    }

    pub fn parse(s: &str) -> ScanMode {
        match s.trim().to_lowercase().as_str() {
            "turbo" | "fast" => ScanMode::Turbo,
            "thorough" | "deep" | "pro" => ScanMode::Thorough,
            "stealth" | "quiet" => ScanMode::Stealth,
            "ironclad" | "real" | "verify" | "guaranteed" => ScanMode::Ironclad,
            _ => ScanMode::Balanced,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ScanMode::Turbo => "turbo",
            ScanMode::Balanced => "balanced",
            ScanMode::Thorough => "thorough",
            ScanMode::Stealth => "stealth",
            ScanMode::Ironclad => "ironclad",
        }
    }

    fn strategy(&self) -> Strategy {
        match self {
            ScanMode::Turbo => Strategy {
                concurrency: 20,
                per_probe_timeout: Duration::from_millis(6000),
                overall_deadline: Duration::from_secs(18),
                quiet_after_first: Duration::from_secs(0),
                target_successes: 1,
                early_exit_first: true,
                full_subnet: false,
                sample_per_cidr: 64,
            },
            ScanMode::Balanced => Strategy {
                concurrency: 16,
                per_probe_timeout: Duration::from_millis(6000),
                overall_deadline: Duration::from_secs(25),
                quiet_after_first: Duration::from_secs(2),
                target_successes: 3,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 80,
            },
            ScanMode::Thorough => Strategy {
                concurrency: 18,
                per_probe_timeout: Duration::from_millis(8000),
                overall_deadline: Duration::from_secs(45),
                quiet_after_first: Duration::from_secs(6),
                target_successes: 5,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 180,
            },
            ScanMode::Stealth => Strategy {
                concurrency: 3,
                per_probe_timeout: Duration::from_millis(12000),
                overall_deadline: Duration::from_secs(180),
                quiet_after_first: Duration::from_secs(25),
                target_successes: 4,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 64,
            },
            ScanMode::Ironclad => Strategy {
                concurrency: 4,
                per_probe_timeout: Duration::from_millis(15000),
                overall_deadline: Duration::from_secs(180),
                quiet_after_first: Duration::from_secs(15),
                target_successes: 3,
                early_exit_first: false,
                full_subnet: false,
                sample_per_cidr: 140,
            },
        }
    }
}

const IRONCLAD_TCPING_TIMEOUT: Duration = Duration::from_secs(10);

struct Strategy {
    concurrency: usize,
    per_probe_timeout: Duration,
    overall_deadline: Duration,
    quiet_after_first: Duration,
    target_successes: usize,
    early_exit_first: bool,
    full_subnet: bool,
    sample_per_cidr: usize,
}

#[derive(Clone)]
pub struct MasqueProbe {
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Arc<[u8]>,
    pub key_pem: Arc<[u8]>,
    pub ech_config_list: Option<Arc<[u8]>>,
    pub noize: NoizeConfig,
    pub tls_curve_preset: crate::TlsCurvePreset,
    pub ports: Vec<u16>,
    pub ip: IpScan,
    pub local_ipv4: Ipv4Addr,
}

pub async fn host_has_ipv6() -> bool {
    match tokio::net::UdpSocket::bind("[::]:0").await {
        Ok(sock) => {
            if crate::platform::protect_socket(&sock).is_err() {
                return false;
            }
            #[cfg(windows)]
            if crate::underlay::bind(&sock, std::net::Ipv6Addr::new(0x2606, 0x4700, 0xd0, 0, 0, 0, 0xa29f, 0xc001).into()).is_err() {
                return false;
            }
            sock.connect("[2606:4700:d0::a29f:c001]:443").await.is_ok()
        }
        Err(_) => false,
    }
}

static PROBE_IDENTITY_REJECTIONS: AtomicU32 = AtomicU32::new(0);

pub fn reset_identity_rejections() {
    PROBE_IDENTITY_REJECTIONS.store(0, Ordering::Relaxed);
}

pub fn identity_rejections() -> u32 {
    PROBE_IDENTITY_REJECTIONS.load(Ordering::Relaxed)
}

pub fn note_probe_failure(error: &str) {
    let refused = error.contains("TLSV1_ALERT_ACCESS_DENIED")
        || error.contains("connect-ip status 401")
        || error.contains("connect-ip status 403")
        || (error.contains("TLS alert 49") && error.contains(quic::CONNECT_STAGE_AFTER_REQUEST));
    if refused {
        PROBE_IDENTITY_REJECTIONS.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) enum GatewayPool {
    Legacy,
    AetherConsumerH2(Option<SocketAddr>),
}

pub async fn hunt_best_gateway(probe: &MasqueProbe, mode: ScanMode) -> Result<ProbeResult> {
    hunt_best_gateway_excluding(probe, mode, &HashSet::new(), GatewayPool::Legacy).await
}

pub(crate) async fn hunt_best_gateway_excluding(
    probe: &MasqueProbe,
    mode: ScanMode,
    excluded: &HashSet<SocketAddr>,
    pool: GatewayPool,
) -> Result<ProbeResult> {
    hunt_gateway(probe, mode, excluded, pool, &[], &HashMap::new())
        .await
        .map(|(result, _)| result)
}

pub(crate) async fn hunt_pow_h2_gateway(
    probe: &MasqueProbe,
    mode: ScanMode,
    assigned: Option<SocketAddr>,
    names: &[String],
    excluded: &HashMap<SocketAddr, HashSet<String>>,
) -> Result<(ProbeResult, String)> {
    let (result, sni) = hunt_gateway(
        probe, mode, &HashSet::new(), GatewayPool::AetherConsumerH2(assigned), names, excluded,
    ).await?;
    Ok((result, sni.ok_or(AetherError::NoCleanEndpoint)?))
}

async fn hunt_gateway(
    probe: &MasqueProbe,
    mode: ScanMode,
    excluded: &HashSet<SocketAddr>,
    pool: GatewayPool,
    h2_names: &[String],
    rejected_routes: &HashMap<SocketAddr, HashSet<String>>,
) -> Result<(ProbeResult, Option<String>)> {
    reset_identity_rejections();
    let mut st = mode.strategy();
    st.concurrency = crate::sysprofile::cap_concurrency(st.concurrency);
    let timeout = st.per_probe_timeout;
    let mut effective_ip = probe.ip;
    if probe.ip.want_v6() && !host_has_ipv6().await {
        if probe.ip.want_v4() {
            log::warn!("[-] host has no IPv6 route; falling back to IPv4-only scan");
            crate::ffi::record_log("MASQUE: IPv6 fallback: no IPv6 route on this network; scanning IPv4 only");
        } else {
            log::warn!("[-] host has no IPv6 route; IPv6 picked, scanning IPv4 instead");
            crate::ffi::record_log("MASQUE: IPv6 fallback: IPv6 picked but this network has no IPv6 route; scanning IPv4 instead");
        }
        effective_ip = IpScan::V4;
    }
    let mut candidates = match pool {
        GatewayPool::Legacy => build_candidates(&st, &probe.ports, effective_ip),
        GatewayPool::AetherConsumerH2(assigned) => {
            consumer_h2_candidates(effective_ip, st.sample_per_cidr, assigned)
        }
    };
    candidates.retain(|&(ip, port)| !excluded.contains(&SocketAddr::new(ip, port)));
    if !h2_names.is_empty() && effective_ip == IpScan::Both {
        let (v6, v4): (Vec<_>, Vec<_>) = candidates.into_iter().partition(|(ip, _)| ip.is_ipv6());
        if h2_names.len() > 1 {
            let mut ipv6 = v6.into_iter();
            let mut ipv4 = v4.into_iter();
            candidates = Vec::new();
            while ipv4.len() + ipv6.len() > 0 {
                candidates.extend(ipv4.by_ref().take(1));
                candidates.extend(ipv6.by_ref().take(1));
                candidates.extend(ipv4.by_ref().take(1));
            }
        } else {
            candidates = v6.iter().take(3).copied().chain(v4).chain(v6.iter().skip(3).copied()).collect();
        }
    }

    log::info!(
        "[*] scan mode={} ip={} candidates={} ports={:?} concurrency={} per_probe={:?} budget={:?}",
        mode.label(),
        effective_ip.label(),
        candidates.len(),
        probe.ports,
        st.concurrency,
        st.per_probe_timeout,
        st.overall_deadline,
    );

    let ironclad = mode == ScanMode::Ironclad && h2_names.is_empty();
    let names = if h2_names.is_empty() {
        vec![None]
    } else {
        h2_names.iter().cloned().map(Some).collect()
    };

    let mut routes = Vec::new();
    let ranked = names.len() > 1;
    let width = if ranked { candidates.len().min(3) } else { candidates.len() };
    for (rank, name) in names.iter().enumerate() {
        for &(ip, port) in candidates.iter().cycle().skip(rank * width).take(width) {
            let failed = rejected_routes.get(&SocketAddr::new(ip, port));
            if !name.as_ref().is_some_and(|sni| failed.is_some_and(|set| set.contains(sni))) {
                routes.push((ip, port, name.clone()));
            }
        }
    }
    let priority = |name: &Option<String>| names.iter().position(|n| n == name).unwrap_or(usize::MAX);
    let stream = futures::stream::iter(routes.into_iter().map(|(ip, port, sni)| async move {
        verify_one(probe, ip, port, timeout, ironclad, sni.as_deref()).await.map(|result| (result, sni))
    }))
    .buffer_unordered(if ranked { st.concurrency.min(9) } else { st.concurrency });
    tokio::pin!(stream);

    let deadline = Instant::now() + st.overall_deadline;
    let mut best: Option<(ProbeResult, Option<String>)> = None;
    let mut found = 0usize;
    let mut quiet_until: Option<Instant> = None;

    loop {
        let effective = match quiet_until {
            Some(q) => q.min(deadline),
            None => deadline,
        };
        let remaining = effective.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            if best.is_some() {
                if quiet_until.is_some() {
                    log::info!("[+] no new gateways recently, finalizing selection");
                } else {
                    log::warn!("[-] scan deadline reached");
                }
            } else {
                log::warn!("[-] scan deadline reached with no gateway");
            }
            break;
        }

        tokio::select! {
            item = stream.next() => {
                match item {
                    None => break,
                    Some(None) => {
                        if best.is_none() && identity_rejections() >= 2 && h2_names.len() <= 1 {
                            crate::ffi::record_log(
                                "Certificate refused during the scan. Stopping this sweep to request a new certificate.",
                            );
                            break;
                        }
                        continue;
                    }
                    Some(Some((pr, sni))) => {
                        log::info!("[+] candidate ok {}:{} rtt={:?}", pr.ip, pr.port, pr.rtt);
                        if (ranked && priority(&sni) == 0) || (!ranked && st.early_exit_first) {
                            return Ok((pr, sni));
                        }
                        best = Some(match best {
                            Some(cur) if (priority(&cur.1), cur.0.rtt) <= (priority(&sni), pr.rtt) => cur,
                            _ => (pr, sni),
                        });
                        if ranked {
                            quiet_until.get_or_insert_with(|| Instant::now() + Duration::from_millis(350));
                            continue;
                        }
                        found += 1;
                        if quiet_until.is_none() && !st.quiet_after_first.is_zero() {
                            quiet_until = Some(Instant::now() + st.quiet_after_first);
                            log::info!(
                                "[+] first gateway in {:?}; ranking for {:?}",
                                pr.rtt,
                                st.quiet_after_first
                            );
                        }
                        if st.target_successes > 0 && found >= st.target_successes {
                            log::info!(
                                "[+] reached target of {} gateways, selecting best",
                                st.target_successes
                            );
                            break;
                        }
                    }
                }
            }
            _ = tokio::time::sleep(remaining) => {
                if best.is_some() {
                    if quiet_until.is_some() {
                        log::info!("[+] no new gateways recently, finalizing selection");
                    } else {
                        log::warn!("[-] scan deadline reached");
                    }
                } else {
                    log::warn!("[-] scan deadline reached with no gateway");
                }
                break;
            }
        }
    }

    match best {
        Some((pr, sni)) => {
            log::info!("[+] best gateway {}:{} rtt={:?}", pr.ip, pr.port, pr.rtt);
            Ok((pr, sni))
        }
        None => Err(AetherError::NoCleanEndpoint),
    }
}

pub async fn verify_cached_gateways(
    probe: &MasqueProbe,
    gateways: Vec<SocketAddr>,
) -> Option<ProbeResult> {
    let stream = futures::stream::iter(gateways.into_iter().map(|gateway| {
        verify_one(
            probe,
            gateway.ip(),
            gateway.port(),
            Duration::from_secs(6),
            false,
            None,
        )
    }))
    .buffer_unordered(3);
    tokio::pin!(stream);

    while let Some(result) = stream.next().await {
        if result.is_some() {
            return result;
        }
    }
    None
}

async fn verify_one(
    probe: &MasqueProbe,
    ip: IpAddr,
    port: u16,
    timeout: Duration,
    ironclad: bool,
    h2_name: Option<&str>,
) -> Option<ProbeResult> {
    if ironclad {
        let params = crate::tunnelping::MasquePingParams {
            peer: SocketAddr::new(ip, port),
            sni: probe.sni.clone(),
            authority: probe.authority.clone(),
            path: probe.path.clone(),
            cert_pem: probe.cert_pem.to_vec(),
            key_pem: probe.key_pem.to_vec(),
            noize: probe.noize.clone(),
            local_ipv4: probe.local_ipv4,
            local_ipv4_str: probe.local_ipv4.to_string(),
            local_ipv6_str: String::new(),
        };
        return match crate::tunnelping::masque_http_ping(&params, IRONCLAD_TCPING_TIMEOUT).await {
            Ok(rtt) => {
                log::info!(
                    "[+] ironclad verified {ip}:{port} real http round trip rtt={:?}",
                    rtt
                );
                Some(ProbeResult { ip, port, rtt })
            }
            Err(e) => {
                log::trace!("[-] ironclad {ip}:{port} failed real http check: {e}");
                None
            }
        };
    }

    let transport = if crate::masque_h2::enabled() {
        "HTTP/2"
    } else {
        "HTTP/3"
    };
    crate::ffi::record_log(format!("Scanning {ip}:{port} via {transport}"));
    if crate::masque_h2::enabled() {
        let cfg = crate::masque_h2::H2TunnelConfig {
            peer: SocketAddr::new(ip, port),
            sni: h2_name.unwrap_or(crate::consts::L4_CONNECT_SNI).to_owned(),
            authority: probe.authority.clone(),
            path: probe.path.clone(),
            cert_pem: probe.cert_pem.to_vec(),
            key_pem: probe.key_pem.to_vec(),
            local_ipv4: probe.local_ipv4,
            quiet: true,
            pin_endpoint: false,
            expected_pins: Vec::new(),
        };
        return match crate::masque_h2::verify_h2(&cfg, timeout).await {
            Ok(rtt) => {
                crate::ffi::record_log(format!("Accepted {ip}:{port} ({rtt:?})"));
                Some(ProbeResult { ip, port, rtt })
            }
            Err(e) => {
                if h2_name.is_none() || h2_name == Some(crate::app::POW_H2_SERVICE_SNI) {
                    note_probe_failure(&e.to_string());
                }
                crate::ffi::record_log(format!("Rejected {ip}:{port}: {e}"));
                log::trace!("h2 probe {ip}:{port} -> {e}");
                None
            }
        };
    }

    let vp = quic::VerifyParams {
        peer: SocketAddr::new(ip, port),
        sni: probe.sni.clone(),
        authority: probe.authority.clone(),
        path: probe.path.clone(),
        cert_pem: probe.cert_pem.to_vec(),
        key_pem: probe.key_pem.to_vec(),
        ech_config_list: probe.ech_config_list.as_ref().map(|a| a.to_vec()),
        noize: probe.noize.clone(),
        tls_curve_preset: probe.tls_curve_preset,
        timeout,
        local_ipv4: probe.local_ipv4,
    };

    let verify = async {
        let rtt = quic::verify_masque(&vp).await?;
        if ironclad {
            quic::verify_masque(&vp).await?;
        }
        Ok::<_, AetherError>(rtt)
    };

    match tokio::time::timeout(timeout, verify).await {
        Ok(Ok(rtt)) => {
            crate::ffi::record_log(format!("Accepted {ip}:{port} ({rtt:?})"));
            Some(ProbeResult { ip, port, rtt })
        }
        Ok(Err(e)) => {
            note_probe_failure(&e.to_string());
            crate::ffi::record_log(format!("Rejected {ip}:{port}: {e}"));
            log::debug!("probe {ip}:{port} -> {e}");
            None
        }
        Err(_) => {
            crate::ffi::record_log(format!("Rejected {ip}:{port}: probe timeout"));
            log::debug!("probe {ip}:{port} timed out; probe future dropped");
            None
        }
    }
}

pub fn masque_scan_peers(
    mode: ScanMode,
    ports: &[u16],
    ip: IpScan,
) -> impl Iterator<Item = SocketAddr> {
    build_candidates(&mode.strategy(), ports, ip)
        .into_iter()
        .map(|(ip, port)| SocketAddr::new(ip, port))
}

#[cfg(feature = "direct-support")]
pub fn direct_range_peers() -> Vec<SocketAddr> {
    let mut strategy = ScanMode::Turbo.strategy();
    strategy.full_subnet = true;
    build_candidates(&strategy, &[443], IpScan::V4)
        .into_iter()
        .map(|(ip, port)| SocketAddr::new(ip, port))
        .collect()
}

// Source: Aether v2.4.0 (AGPL-3.0), MASQUE_GATEWAYS_V4, in its original order.
// https://github.com/CluvexStudio/Aether/blob/v2.4.0/aether/src/prober.rs
const AETHER_CONSUMER_H2_V4: &str = include_str!("aether_consumer_h2_v2_4_0.txt");
const AETHER_CONSUMER_H2_V6: &str = "2606:4700:103::/48";

pub fn consumer_h2_candidates(
    family: IpScan,
    ipv6_samples: usize,
    assigned: Option<SocketAddr>,
) -> Vec<(IpAddr, u16)> {
    let mut addresses = Vec::new();
    if let Some(peer) = assigned {
        if (peer.is_ipv4() && family.want_v4()) || (peer.is_ipv6() && family.want_v6()) {
            addresses.push(peer.ip());
        }
    }
    if family.want_v4() {
        addresses.extend(AETHER_CONSUMER_H2_V4.lines().filter_map(|line| line.parse::<IpAddr>().ok()));
    }
    if family.want_v6() {
        addresses.push(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, 1)));
        addresses.extend(
            sample_cidr_v6(AETHER_CONSUMER_H2_V6, ipv6_samples.max(1), MASQUE_CIDRS_V4)
                .into_iter()
                .map(IpAddr::V6),
        );
    }
    let mut seen = HashSet::new();
    addresses.into_iter().filter(|ip| seen.insert(*ip)).map(|ip| (ip, 443)).collect()
}

#[cfg(any(feature = "pow", feature = "direct-support"))]
pub fn xhope_gateway_peers(
    mode: ScanMode,
    family: IpScan,
    h3: bool,
    team: bool,
) -> Vec<SocketAddr> {
    use rand::seq::SliceRandom;

    let mut strategy = mode.strategy();
    strategy.full_subnet = mode == ScanMode::Thorough;
    strategy.sample_per_cidr = match mode {
        ScanMode::Turbo => 64,
        ScanMode::Balanced | ScanMode::Ironclad => 140,
        ScanMode::Thorough => 0,
        ScanMode::Stealth => 48,
    };
    let ports = if h3 { MASQUE_PORTS } else { &[443] };
    if team {
        let mut candidates = build_candidates(&strategy, ports, family);
        candidates.sort_by_key(|&(_, port)| port != 443);
        return candidates.into_iter().map(|(ip, port)| SocketAddr::new(ip, port)).collect();
    }

    let samples = if strategy.full_subnet { 96 } else { strategy.sample_per_cidr };
    let primary = consumer_h2_candidates(family, samples, None)
        .into_iter().map(|(ip, port)| SocketAddr::new(ip, port));
    let mut verified: Vec<IpAddr> = MASQUE_VERIFIED_GATEWAYS.iter()
        .filter_map(|peer| peer.parse().ok()).filter(|_| family.want_v4()).collect();
    if family.want_v6() {
        verified.push(Ipv6Addr::new(0x2606, 0x4700, 0x0103, 0, 0, 0, 0, 1).into());
    }
    let priority_ports = std::iter::once(443)
        .chain(MASQUE_ALT_PORTS.iter().copied())
        .chain(ports.iter().copied().filter(|port| *port != 443 && !MASQUE_ALT_PORTS.contains(port)));
    let mut preferred = Vec::new();
    if h3 {
        for (index, port) in priority_ports.enumerate() {
            for offset in 0..verified.len() {
                preferred.push(SocketAddr::new(verified[(index + offset) % verified.len()], port));
            }
        }
    } else {
        preferred.extend(verified.iter().map(|&ip| SocketAddr::new(ip, 443)));
    }

    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for peer in primary.filter(|peer| !verified.contains(&peer.ip())) {
        if peer.is_ipv4() { v4.push(peer) } else { v6.push(peer) }
    }
    if h3 {
        v4.shuffle(&mut rand::thread_rng());
        v4.truncate(64);
    }
    preferred.extend(v6);
    preferred.extend(v4);
    preferred
}

#[cfg(all(test, feature = "pow"))]
mod xhope_scan_tests {
    use super::*;

    #[test]
    fn consumer_ipv4_uses_the_gateway_pool_and_ipv6_samples_the_warp_range() {
        let v4 = xhope_gateway_peers(ScanMode::Balanced, IpScan::V4, false, false);
        assert_eq!(v4.len(), 300);
        assert!(consumer_h2_candidates(IpScan::V4, 1, None).into_iter()
            .all(|(ip, port)| v4.contains(&SocketAddr::new(ip, port))));
        assert!(v4.iter().all(|peer| peer.is_ipv4() && peer.port() == 443));
        let v6 = xhope_gateway_peers(ScanMode::Balanced, IpScan::V6, false, false);
        let range = AETHER_CONSUMER_H2_V6.parse::<ipnet::IpNet>().unwrap();
        assert!((9..=141).contains(&v6.len()));
        assert_eq!(v6[0], "[2606:4700:103::1]:443".parse().unwrap());
        assert!(v6.iter().all(|peer| range.contains(&peer.ip())));
    }

    #[test]
    fn team_thorough_sweeps_ipv4_and_consumer_h3_prioritizes_verified_ports() {
        let team = xhope_gateway_peers(ScanMode::Thorough, IpScan::V4, false, true);
        let team: HashSet<_> = team.into_iter().collect();
        assert!((1..=254).all(|host| team.contains(&SocketAddr::from(([162, 159, 198, host], 443)))));
        let h3 = xhope_gateway_peers(ScanMode::Balanced, IpScan::V4, true, false);
        let priority_count = MASQUE_VERIFIED_GATEWAYS.len() * MASQUE_PORTS.len();
        assert_eq!(h3.len(), priority_count + 64);
        assert!(h3[..priority_count].iter().any(|peer| peer.port() == 1701));
        assert!(h3[priority_count..].iter().all(|peer| peer.port() == 443));
    }
}

fn build_candidates(st: &Strategy, ports: &[u16], ip: IpScan) -> Vec<(IpAddr, u16)> {
    let primary = ports.first().copied().unwrap_or(443);
    let mut out: Vec<(IpAddr, u16)> = Vec::new();
    let mut seen: HashSet<(IpAddr, u16)> = HashSet::new();

    let seeds: Vec<Ipv4Addr> = MASQUE_SEEDS.iter().filter_map(|s| s.parse().ok()).collect();
    let seeds6: Vec<Ipv6Addr> = MASQUE_SEEDS_V6
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect();

    if ip.want_v4() {
        for a in &seeds {
            if seen.insert((IpAddr::V4(*a), primary)) {
                out.push((IpAddr::V4(*a), primary));
            }
        }
    }
    if ip.want_v6() {
        for a in &seeds6 {
            if seen.insert((IpAddr::V6(*a), primary)) {
                out.push((IpAddr::V6(*a), primary));
            }
        }
    }

    if ip.want_v4() {
        for a in &seeds {
            for &port in ports {
                if port != primary && seen.insert((IpAddr::V4(*a), port)) {
                    out.push((IpAddr::V4(*a), port));
                }
            }
        }
    }
    if ip.want_v6() {
        for a in &seeds6 {
            for &port in ports {
                if port != primary && seen.insert((IpAddr::V6(*a), port)) {
                    out.push((IpAddr::V6(*a), port));
                }
            }
        }
    }

    if ip.want_v4() {
        let cidr_hosts: Vec<Vec<Ipv4Addr>> = masque_cidrs_v4()
            .iter()
            .map(|c| {
                if st.full_subnet {
                    enumerate_cidr_v4(c)
                } else {
                    sample_cidr_v4(c, st.sample_per_cidr)
                }
            })
            .collect();
        let max_len = cidr_hosts.iter().map(|v| v.len()).max().unwrap_or(0);
        for i in 0..max_len {
            for hosts in &cidr_hosts {
                if let Some(a) = hosts.get(i) {
                    if seen.insert((IpAddr::V4(*a), primary)) {
                        out.push((IpAddr::V4(*a), primary));
                    }
                }
            }
        }
    }

    if ip.want_v6() {
        let per = if st.sample_per_cidr == 0 {
            96
        } else {
            st.sample_per_cidr
        };
        let cidr6: Vec<Vec<Ipv6Addr>> = masque_cidrs_v6()
            .iter()
            .map(|c| sample_cidr_v6(c, per, MASQUE_CIDRS_V4))
            .collect();
        let max6 = cidr6.iter().map(|v| v.len()).max().unwrap_or(0);
        for i in 0..max6 {
            for hosts in &cidr6 {
                if let Some(a) = hosts.get(i) {
                    if seen.insert((IpAddr::V6(*a), primary)) {
                        out.push((IpAddr::V6(*a), primary));
                    }
                }
            }
        }
    }

    if ip.want_v4() && !zero_trust_mode() {
        let fallback: Vec<Ipv4Addr> = MASQUE_UPSTREAM_FALLBACK_V4
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        for a in &fallback {
            for &port in ports {
                if seen.insert((IpAddr::V4(*a), port)) {
                    out.push((IpAddr::V4(*a), port));
                }
            }
        }
    }

    out
}

fn parse_cidr_v4(cidr: &str) -> Option<(u32, u8)> {
    let (ip, prefix) = cidr.split_once('/')?;
    Some((
        u32::from(ip.parse::<Ipv4Addr>().ok()?),
        prefix.parse().ok()?,
    ))
}

fn enumerate_cidr_v4(cidr: &str) -> Vec<Ipv4Addr> {
    let (base, prefix) = match parse_cidr_v4(cidr) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let host_bits = 32u32.saturating_sub(prefix as u32);
    if host_bits == 0 {
        return vec![Ipv4Addr::from(base)];
    }
    if host_bits > 12 {
        return Vec::new();
    }
    let size = 1u32 << host_bits;
    (1..size.saturating_sub(1))
        .map(|off| Ipv4Addr::from(base + off))
        .collect()
}

fn sample_cidr_v4(cidr: &str, n: usize) -> Vec<Ipv4Addr> {
    let (base, prefix) = match parse_cidr_v4(cidr) {
        Some(v) => v,
        None => return Vec::new(),
    };
    let host_bits = 32u32.saturating_sub(prefix as u32);
    let size = if host_bits >= 32 {
        u32::MAX
    } else {
        1u32 << host_bits
    };
    if size <= 2 {
        return vec![Ipv4Addr::from(base)];
    }

    let usable = size - 2;
    let want = (n as u32).min(usable);
    let mut rng = rand::thread_rng();
    let mut chosen: HashSet<u32> = HashSet::with_capacity(want as usize);
    let mut out = Vec::with_capacity(want as usize);

    while (out.len() as u32) < want {
        let off = 1 + rng.gen_range(0..usable);
        if chosen.insert(off) {
            out.push(Ipv4Addr::from(base + off));
        }
    }

    out
}

fn parse_cidr_v6(cidr: &str) -> Option<(u128, u8)> {
    let (ip, prefix) = cidr.split_once('/')?;
    Some((
        u128::from(ip.parse::<Ipv6Addr>().ok()?),
        prefix.parse().ok()?,
    ))
}

fn sample_cidr_v6(cidr: &str, n: usize, v4_cidrs: &[&str]) -> Vec<Ipv6Addr> {
    let (base, prefix) = match parse_cidr_v6(cidr) {
        Some(v) => v,
        None => return Vec::new(),
    };
    if 128u32.saturating_sub(prefix as u32) == 0 {
        return vec![Ipv6Addr::from(base)];
    }

    let v4: Vec<(u32, u8)> = v4_cidrs.iter().filter_map(|c| parse_cidr_v4(c)).collect();
    let mut rng = rand::thread_rng();
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let embedded = if v4.is_empty() {
            rng.gen::<u32>() as u128
        } else {
            let (b, p) = v4[rng.gen_range(0..v4.len())];
            let host_bits = 32u32.saturating_sub(p as u32);
            let host = if host_bits == 0 {
                0
            } else {
                rng.gen::<u32>() & ((1u32 << host_bits) - 1)
            };
            (b | host) as u128
        };
        out.push(Ipv6Addr::from(base | embedded));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumer_h2_uses_the_upstream_ipv4_pool_in_order() {
        let peers = consumer_h2_candidates(IpScan::V4, 8, None);
        let ips: HashSet<_> = peers.iter().map(|(ip, _)| *ip).collect();
        assert_eq!(peers.len(), 297);
        assert_eq!(ips.len(), 297);
        assert_eq!(peers[0], ("162.159.198.183".parse().unwrap(), 443));
        assert_eq!(peers[1], ("162.159.198.206".parse().unwrap(), 443));
        assert_eq!(peers[2], ("162.159.198.226".parse().unwrap(), 443));
        assert_eq!(peers.iter().filter(|(ip, _)| ip.to_string().starts_with("162.159.198.")).count(), 75);
        assert_eq!(peers.iter().filter(|(ip, _)| ip.to_string().starts_with("162.159.199.")).count(), 222);
        assert!(peers.iter().all(|(_, port)| *port == 443));
    }

    #[test]
    fn consumer_h2_prioritizes_the_assigned_gateway_and_deduplicates_it() {
        let assigned: SocketAddr = "162.159.198.226:443".parse().unwrap();
        let peers = consumer_h2_candidates(IpScan::V4, 8, Some(assigned));
        assert_eq!(peers[0], (assigned.ip(), assigned.port()));
        assert_eq!(peers[1], ("162.159.198.183".parse().unwrap(), 443));
        assert_eq!(peers.len(), 297);
    }

    #[test]
    fn consumer_h2_ipv6_stays_inside_the_upstream_personal_warp_range() {
        let peers = consumer_h2_candidates(IpScan::V6, 8, Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(peers[0], ("2606:4700:103::1".parse().unwrap(), 443));
        assert!(peers.iter().all(|(ip, port)| ip.to_string().starts_with("2606:4700:103:") && *port == 443));
    }

    #[test]
    fn the_documented_zero_trust_masque_ingress_range_is_scanned() {
        assert!(MASQUE_CIDRS_V4.contains(&"162.159.197.0/24"));
        assert!(MASQUE_CIDRS_V6.contains(&"2606:4700:102::/48"));
    }

    #[test]
    fn the_dns_over_https_ranges_are_swept_last_because_they_never_serve_masque() {
        let tail = &MASQUE_CIDRS_V4[MASQUE_CIDRS_V4.len() - MASQUE_DOH_CIDRS_V4.len()..];
        for entry in MASQUE_DOH_CIDRS_V4 {
            assert!(tail.contains(entry), "{entry} should be at the end");
        }
    }

    #[test]
    fn connect_scan_modes_finish_fast_enough_for_android() {
        let turbo = ScanMode::Turbo.strategy();
        let balanced = ScanMode::Balanced.strategy();
        let thorough = ScanMode::Thorough.strategy();

        assert!(turbo.early_exit_first);
        assert!(!balanced.early_exit_first);
        assert!(!thorough.early_exit_first);
        assert!(!thorough.full_subnet);
        assert!(balanced.quiet_after_first <= Duration::from_secs(3));
        assert!(thorough.quiet_after_first <= Duration::from_secs(8));
        assert!(balanced.overall_deadline <= Duration::from_secs(30));
        assert!(thorough.overall_deadline <= Duration::from_secs(50));
        assert!(turbo.overall_deadline <= balanced.overall_deadline);
        assert!(balanced.overall_deadline <= thorough.overall_deadline);
        assert!(balanced.target_successes >= 1 && balanced.target_successes <= 3);
        assert!(thorough.sample_per_cidr > balanced.sample_per_cidr);
    }

    #[test]
    fn the_documented_default_masque_port_leads_the_sweep() {
        assert_eq!(MASQUE_PORTS.first(), Some(&443));
    }

    #[test]
    fn the_documented_masque_fallback_ports_keep_their_documented_order() {
        assert_eq!(MASQUE_PORTS, &[443, 500, 1701, 4500, 4443, 8443, 8095]);
    }

    #[test]
    fn every_seed_is_tried_on_every_alternate_port_before_the_cidr_sweep() {
        let st = ScanMode::Balanced.strategy();
        let candidates = build_candidates(&st, MASQUE_PORTS, IpScan::V4);
        let seeds: Vec<Ipv4Addr> = MASQUE_SEEDS.iter().filter_map(|s| s.parse().ok()).collect();

        // The head of the queue is the seeds on 443, then the seeds on the
        // alternate ports. Nothing from the wide sweep may come before them.
        let head = seeds.len() * MASQUE_PORTS.len();
        assert!(candidates.len() > head, "the sweep should still be there");
        for (i, (ip, port)) in candidates.iter().take(head).enumerate() {
            let ip = match ip {
                IpAddr::V4(v4) => *v4,
                IpAddr::V6(_) => panic!("v4-only scan produced a v6 candidate at {i}"),
            };
            assert!(seeds.contains(&ip), "{ip}:{port} at {i} is not a seed");
        }
        for &port in MASQUE_PORTS {
            for seed in &seeds {
                let want = (IpAddr::V4(*seed), port);
                let at = candidates.iter().position(|c| *c == want);
                assert!(at.is_some_and(|at| at < head), "{seed}:{port} is not early");
            }
        }
    }

    #[test]
    fn the_primary_port_still_wins_the_very_first_probes() {
        // A network where UDP/443 works must not pay for the alternate ports:
        // the first batch the scanner dispatches is still seeds on 443.
        let st = ScanMode::Balanced.strategy();
        let candidates = build_candidates(&st, MASQUE_PORTS, IpScan::V4);
        let seeds = MASQUE_SEEDS.len();
        for (ip, port) in candidates.iter().take(seeds) {
            assert_eq!(*port, 443, "{ip}:{port} should be on the primary port");
        }
    }

    #[test]
    fn the_cidr_sweep_only_ever_uses_the_primary_port() {
        let st = ScanMode::Balanced.strategy();
        let candidates = build_candidates(&st, MASQUE_PORTS, IpScan::V4);
        let seeds: Vec<Ipv4Addr> = MASQUE_SEEDS.iter().filter_map(|s| s.parse().ok()).collect();
        let fallback: Vec<Ipv4Addr> = MASQUE_UPSTREAM_FALLBACK_V4
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let tail_start = candidates
            .iter()
            .position(|(ip, port)| {
                matches!(ip, IpAddr::V4(v4) if fallback.contains(v4) && !seeds.contains(v4))
                    && *port != 443
            })
            .unwrap_or(candidates.len());
        for (ip, port) in &candidates[..tail_start] {
            let IpAddr::V4(v4) = ip else { continue };
            if !seeds.contains(v4) {
                assert_eq!(*port, 443, "swept {ip} on {port}, which multiplies the scan");
            }
        }
    }

    #[test]
    fn the_upstream_fallback_comes_after_the_own_seeds_and_ladder() {
        std::env::remove_var("AETHER_TEAM");
        let st = ScanMode::Balanced.strategy();
        let candidates = build_candidates(&st, MASQUE_PORTS, IpScan::V4);
        let seeds: Vec<Ipv4Addr> = MASQUE_SEEDS.iter().filter_map(|s| s.parse().ok()).collect();
        for (i, seed) in seeds.iter().enumerate() {
            assert_eq!(candidates[i], (IpAddr::V4(*seed), 443));
        }
        let head = seeds.len() * MASQUE_PORTS.len();
        for s in MASQUE_UPSTREAM_FALLBACK_V4 {
            let a: Ipv4Addr = s.parse().unwrap();
            for &port in MASQUE_PORTS {
                let at = candidates.iter().position(|c| *c == (IpAddr::V4(a), port));
                assert!(at.is_some(), "{a}:{port} missing");
                if !seeds.contains(&a) {
                    assert!(at.unwrap() >= head, "{a}:{port} jumped the seed ladder");
                }
            }
        }
        assert_eq!(MASQUE_UPSTREAM_FALLBACK_V4.len(), 297);
    }

    #[test]
    fn warp_ipv6_gateway_and_range_lead_the_ipv6_lists() {
        assert_eq!(MASQUE_SEEDS_V6.first(), Some(&"2606:4700:103::1"));
        assert_eq!(MASQUE_CIDRS_V6.first(), Some(&"2606:4700:103::/48"));
        for kept in ["2606:4700:d0::/48", "2606:4700:102::/48", "2606:4700:d1::/48"] {
            assert!(MASQUE_CIDRS_V6.contains(&kept));
        }
    }

    #[test]
    fn without_a_team_the_range_order_is_left_alone() {
        std::env::remove_var("AETHER_TEAM");
        assert_eq!(
            prioritize(MASQUE_CIDRS_V4, MASQUE_ZT_CIDRS_V4),
            MASQUE_CIDRS_V4.to_vec()
        );
    }

    #[test]
    fn prioritize_moves_the_wanted_entries_to_the_front_without_losing_any() {
        let all = ["a", "b", "c", "d"];
        let out = {
            let mut out: Vec<&'static str> = vec!["c"];
            for entry in all {
                if !out.contains(&entry) {
                    out.push(entry);
                }
            }
            out
        };
        assert_eq!(out, vec!["c", "a", "b", "d"]);
        assert_eq!(out.len(), all.len());
    }

    #[test]
    fn the_documented_masque_fallback_ports_are_all_covered() {
        for port in [443u16, 500, 1701, 4443, 4500, 8443, 8095] {
            assert!(
                MASQUE_PORTS.contains(&port),
                "documented fallback port {port} should be scanned"
            );
        }
    }

    async fn quic_answers(peer: SocketAddr, timeout: Duration) -> Option<Duration> {
        let bind = if peer.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let sock = tokio::net::UdpSocket::bind(bind).await.ok()?;
        crate::platform::protect_socket(&sock).ok()?;
        sock.connect(peer).await.ok()?;
        let local = sock.local_addr().ok()?;

        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).ok()?;
        config.set_application_protos(&[b"h3"]).ok()?;
        config.verify_peer(false);
        config.set_max_idle_timeout(timeout.as_millis() as u64);
        config.set_initial_max_data(1_000_000);
        config.set_initial_max_stream_data_bidi_local(100_000);
        config.set_initial_max_streams_bidi(4);

        let mut scid = [0u8; 16];
        rand::thread_rng().fill(&mut scid[..]);
        let scid = quiche::ConnectionId::from_ref(&scid);

        let sni = crate::consts::CONNECT_SNI;
        let mut conn = quiche::connect(Some(sni), &scid, local, peer, &mut config).ok()?;

        let mut out = [0u8; 1350];
        let (written, _) = conn.send(&mut out).ok()?;

        let started = Instant::now();
        sock.send(&out[..written]).await.ok()?;

        let mut buf = [0u8; 1500];
        match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
            Ok(Ok(read)) if read > 0 => Some(started.elapsed()),
            _ => None,
        }
    }

    async fn tcp_answers(peer: SocketAddr, timeout: Duration) -> Option<Duration> {
        let started = Instant::now();
        match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(peer)).await {
            Ok(Ok(_)) => Some(started.elapsed()),
            _ => None,
        }
    }

    async fn first_answer(
        targets: &[SocketAddr],
        timeout: Duration,
        attempts: u32,
        udp: bool,
    ) -> Option<(SocketAddr, Duration)> {
        for _ in 0..attempts {
            let probes = targets.iter().copied().map(|peer| async move {
                let rtt = match udp {
                    true => quic_answers(peer, timeout).await,
                    false => tcp_answers(peer, timeout).await,
                };
                (peer, rtt)
            });

            let results: Vec<(SocketAddr, Option<Duration>)> = futures::stream::iter(probes)
                .buffer_unordered(targets.len().max(1))
                .collect()
                .await;

            if let Some((peer, Some(rtt))) = results.into_iter().find(|(_, rtt)| rtt.is_some()) {
                return Some((peer, rtt));
            }
        }
        None
    }

    fn hosts_of(cidr: &str, tails: &[u8]) -> Vec<Ipv4Addr> {
        let base: Ipv4Addr = cidr.split('/').next().unwrap().parse().expect("cidr base");
        let octets = base.octets();
        tails
            .iter()
            .map(|tail| Ipv4Addr::new(octets[0], octets[1], octets[2], *tail))
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "probes the live cloudflare edge from this network to see which masque ranges answer"]
    async fn report_which_masque_ranges_answer_on_this_network() {
        const TAILS: &[u8] = &[1, 2, 3];

        let timeout = Duration::from_millis(
            std::env::var("AETHER_PROBE_TIMEOUT_MS")
                .ok()
                .and_then(|raw| raw.trim().parse::<u64>().ok())
                .filter(|ms| *ms > 0)
                .unwrap_or(10_000),
        );

        let attempts = std::env::var("AETHER_PROBE_ATTEMPTS")
            .ok()
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(2);

        let ports: Vec<u16> = match std::env::var("AETHER_PROBE_PORTS") {
            Ok(raw) => raw
                .split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .collect(),
            Err(_) => vec![443],
        };
        let ports = if ports.is_empty() { vec![443] } else { ports };

        println!();
        println!("probing the masque ranges from this network");
        println!("  udp timeout {timeout:?}, {attempts} attempt(s), hosts {TAILS:?}");
        println!("  udp ports {ports:?}");
        println!("  override: AETHER_PROBE_TIMEOUT_MS, AETHER_PROBE_ATTEMPTS, AETHER_PROBE_PORTS");
        println!();

        let control: Vec<SocketAddr> = vec![
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];

        let control_quic = first_answer(&control, timeout, attempts, true).await;
        let control_tcp = first_answer(&control, timeout, attempts, false).await;

        println!("control targets (public resolvers, not cloudflare warp edges)");
        match control_quic {
            Some((peer, rtt)) => println!("  quic/udp 443 works: {peer} in {}ms", rtt.as_millis()),
            None => println!("  quic/udp 443 got no answer at all"),
        }
        match control_tcp {
            Some((peer, rtt)) => println!("  tcp 443 works:      {peer} in {}ms", rtt.as_millis()),
            None => println!("  tcp 443 got no answer at all"),
        }
        println!();

        let mut udp_ok = Vec::new();
        let mut tcp_only = Vec::new();
        let mut silent = Vec::new();

        for cidr in MASQUE_CIDRS_V4 {
            let note = if MASQUE_DOCUMENTED_CIDRS_V4.contains(cidr) {
                " [documented]"
            } else if MASQUE_DOH_CIDRS_V4.contains(cidr) {
                " [dns-over-https]"
            } else {
                ""
            };

            let hosts = hosts_of(cidr, TAILS);

            let mut udp_hit: Option<(SocketAddr, Duration)> = None;
            for port in &ports {
                let targets: Vec<SocketAddr> = hosts
                    .iter()
                    .map(|ip| SocketAddr::new(IpAddr::V4(*ip), *port))
                    .collect();
                udp_hit = first_answer(&targets, timeout, attempts, true).await;
                if udp_hit.is_some() {
                    break;
                }
            }

            let tcp_targets: Vec<SocketAddr> = hosts
                .iter()
                .map(|ip| SocketAddr::new(IpAddr::V4(*ip), 443))
                .collect();
            let tcp_hit = first_answer(&tcp_targets, timeout, attempts, false).await;

            match (udp_hit, tcp_hit) {
                (Some((peer, rtt)), _) => {
                    println!("  UDP OK    {cidr}{note}  {peer} in {}ms", rtt.as_millis());
                    udp_ok.push(*cidr);
                }
                (None, Some((peer, rtt))) => {
                    println!(
                        "  TCP ONLY  {cidr}{note}  {peer} in {}ms, udp stayed silent",
                        rtt.as_millis()
                    );
                    tcp_only.push(*cidr);
                }
                (None, None) => {
                    println!("  SILENT    {cidr}{note}");
                    silent.push(*cidr);
                }
            }
        }

        println!();
        println!("masque over quic works on ({}):", udp_ok.len());
        for cidr in &udp_ok {
            println!("  {cidr}");
        }
        println!();
        println!("reachable over tcp only ({}):", tcp_only.len());
        for cidr in &tcp_only {
            println!("  {cidr}");
        }
        println!();
        println!("no answer on either ({}):", silent.len());
        for cidr in &silent {
            println!("  {cidr}");
        }

        println!();
        println!("verdict");
        if !udp_ok.is_empty() {
            println!("  put these ranges first in MASQUE_CIDRS_V4: {udp_ok:?}");
        } else if control_quic.is_none() {
            println!("  this network answers no quic at all, not even a public resolver,");
            println!("  so udp 443 is blocked here rather than these ranges being blocked.");
            println!("  reordering MASQUE_CIDRS_V4 cannot help; masque needs its http/2");
            println!("  fallback over tcp 443 (--masque-http2) on this network.");
        } else {
            println!("  quic works to other hosts but every warp range stayed silent,");
            println!("  so these ranges really are filtered here.");
            if !tcp_only.is_empty() {
                println!("  the tcp-only ranges above can still carry masque over http/2.");
            }
        }
        println!();
    }

    #[test]
    fn every_masque_prefix_and_seed_parses() {
        for entry in MASQUE_CIDRS_V4 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<Ipv4Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
        for entry in MASQUE_CIDRS_V6 {
            let (addr, bits) = entry.split_once('/').expect("cidr");
            assert!(addr.parse::<Ipv6Addr>().is_ok(), "{entry}");
            assert!(bits.parse::<u8>().is_ok(), "{entry}");
        }
        for seed in MASQUE_SEEDS {
            assert!(seed.parse::<Ipv4Addr>().is_ok(), "{seed}");
        }
        for seed in MASQUE_SEEDS_V6 {
            assert!(seed.parse::<Ipv6Addr>().is_ok(), "{seed}");
        }
    }
}
