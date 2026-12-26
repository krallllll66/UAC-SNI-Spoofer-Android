#![allow(dead_code)]
// UAC Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover UAC Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use futures::StreamExt;

use crate::error::{AetherError, Result};
pub use crate::prober::{IpScan, ScanMode};
use crate::{
    account, aethernoize, config, consts, dns, lastconn, masque_h2, netstack, noize, prober, quic,
    socks, sysprofile, tls, tun, wg_prober, wireguard, zerotrust,
};

#[cfg(feature = "pow")]
#[path = "sni_probe.rs"]
mod sni_probe;
#[cfg(feature = "pow")]
#[path = "pow_auto.rs"]
pub(crate) mod pow_auto;

const TUNNEL_MTU: usize = 1280;
pub const INNER_MTU: usize = 1200;
const DEFAULT_CONFIG: &str = "aether.toml";
static INITIALIZED: std::sync::Once = std::sync::Once::new();

pub(crate) fn parse_local_v4(s: &str) -> Ipv4Addr {
    s.split('/')
        .next()
        .unwrap_or(s)
        .parse()
        .unwrap_or(Ipv4Addr::UNSPECIFIED)
}

#[derive(Debug, Clone)]
pub struct StartOptions {
    pub listen: SocketAddr,
    pub config_path: String,
    pub wireguard_config_path: Option<String>,
    pub masque_config_path: Option<String>,
    pub protocol: Protocol,
    pub forced_peer: Option<SocketAddr>,
    #[cfg(feature = "direct-support")]
    pub direct_retry_skip_ip: Option<std::net::IpAddr>,
    #[cfg(feature = "direct-support")]
    pub direct_preferred_peer: Option<SocketAddr>,
    #[cfg(feature = "direct-support")]
    pub direct_preferred_verified: bool,
    #[cfg(feature = "direct-support")]
    pub direct_h2_sni: Option<String>,
    pub scan_mode: ScanMode,
    pub ip_scan: IpScan,
    pub obfuscation_profile: Option<String>,
    pub obfuscation_parameters: Option<String>,
    pub retry_obfuscation_profiles: bool,
    pub endpoint_cache_path: Option<String>,
    pub endpoint_discovery: EndpointDiscovery,
    pub masque_transport: MasqueTransport,
    pub pow_masque_auto: bool,
    pub pow_h2_sni: Option<String>,
    pub pow_h2_network: Option<String>,
    pub pow_h2_candidates: Vec<String>,
    #[cfg(feature = "pow-diagnostics")]
    pub(crate) pow_diagnostic_round: Option<u8>,
    pub h2_carrier_peer: Option<SocketAddr>,
    pub h2_carrier_config: Option<String>,
    pub tls_curve_preset: TlsCurvePreset,
    pub wireguard_data_check: bool,
    pub tun_fd: Option<i32>,
    pub log_level: Option<String>,
    pub perf_profile: Option<String>,
    pub h2_fragmentation: Option<bool>,
    pub adaptive_shaping: bool,
    pub shaping_memory_path: Option<String>,
    pub dns_servers: Option<String>,
    pub route_block: Option<String>,
    pub route_direct: Option<String>,
    pub routes_file: Option<String>,
    pub team: Option<String>,
    pub access_client_id: Option<String>,
    pub access_client_secret: Option<String>,
    pub access_token: Option<String>,
    pub access_email: Option<String>,
    pub gateway: bool,
    pub upstream_proxy: Option<String>,
    pub http_proxy: Option<SocketAddr>,
    pub api_camo: String,
    pub renew_masque: bool,
    pub quic_tuned: bool,
    pub h2_large_windows: bool,
    pub h2_socket_tuning: bool,
    pub h2_speed_pick: bool,
    pub scan_once: bool,
    pub h2_tls_fingerprint: String,
    pub ip_scan_strict: bool,
    pub opener_recipe: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasqueTransport {
    H3,
    H2,
    H3Stun,
    H3Experimental,
    H3OverH2,
    XHope,
}

impl MasqueTransport {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_lowercase().as_str() {
            "h2" | "http2" | "http/2" => Self::H2,
            "h3-stun" => Self::H3Stun,
            "h3-experimental" => Self::H3Experimental,
            "h3-over-h2" => Self::H3OverH2,
            "xhope" | "xuop" => Self::XHope,
            _ => Self::H3,
        }
    }

    pub fn verifies_h3_payload(self) -> bool {
        matches!(self, Self::H3Experimental | Self::H3OverH2)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointDiscovery {
    Cache,
    Fresh,
    CleanOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsCurvePreset {
    Chrome,
    Compatibility,
}

impl TlsCurvePreset {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_lowercase().as_str() {
            "compatibility" | "compatible" => Self::Compatibility,
            _ => Self::Chrome,
        }
    }
}

impl EndpointDiscovery {
    pub fn parse(value: &str) -> Self {
        match value.trim().to_lowercase().as_str() {
            "fresh" | "fresh_scan" => Self::Fresh,
            "clean" | "saved" => Self::CleanOnly,
            _ => Self::Cache,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TunnelAddresses {
    pub ipv4: String,
    pub ipv6: String,
    pub gateway_proxy: String,
    pub organization: String,
}

fn address_host(raw: &str) -> String {
    raw.split('/')
        .next()
        .unwrap_or(raw)
        .trim()
        .to_string()
}

impl StartOptions {
    pub fn new(protocol: Protocol, config_path: impl Into<String>) -> Self {
        Self {
            listen: "127.0.0.1:1819".parse().unwrap(),
            config_path: config_path.into(),
            wireguard_config_path: None,
            masque_config_path: None,
            protocol,
            forced_peer: None,
            #[cfg(feature = "direct-support")]
            direct_retry_skip_ip: None,
            #[cfg(feature = "direct-support")]
            direct_preferred_peer: None,
            #[cfg(feature = "direct-support")]
            direct_preferred_verified: false,
            #[cfg(feature = "direct-support")]
            direct_h2_sni: None,
            scan_mode: ScanMode::Balanced,
            ip_scan: IpScan::V4,
            obfuscation_profile: None,
            obfuscation_parameters: None,
            retry_obfuscation_profiles: true,
            endpoint_cache_path: None,
            endpoint_discovery: EndpointDiscovery::Cache,
            masque_transport: MasqueTransport::H3,
            pow_masque_auto: false,
            pow_h2_sni: None,
            pow_h2_network: None,
            pow_h2_candidates: Vec::new(),
            #[cfg(feature = "pow-diagnostics")]
            pow_diagnostic_round: None,
            h2_carrier_peer: None,
            h2_carrier_config: None,
            tls_curve_preset: TlsCurvePreset::Chrome,
            wireguard_data_check: true,
            tun_fd: None,
            log_level: None,
            perf_profile: None,
            h2_fragmentation: None,
            adaptive_shaping: false,
            shaping_memory_path: None,
            dns_servers: None,
            route_block: None,
            route_direct: None,
            routes_file: None,
            team: None,
            access_client_id: None,
            access_client_secret: None,
            access_token: None,
            access_email: None,
            gateway: false,
            upstream_proxy: None,
            http_proxy: None,
            scan_once: false,
            api_camo: String::new(),
            renew_masque: false,
            quic_tuned: false,
            h2_large_windows: true,
            h2_socket_tuning: true,
            h2_speed_pick: true,
            h2_tls_fingerprint: "default".into(),
            ip_scan_strict: false,
            opener_recipe: None,
        }
    }

    fn masque_profile(&self) -> &str {
        self.obfuscation_profile.as_deref().unwrap_or("firewall")
    }

    fn wireguard_profile(&self) -> &str {
        self.obfuscation_profile.as_deref().unwrap_or("balanced")
    }
}

pub async fn run_cli() -> Result<()> {
    crate::cli::parse_and_apply()?;
    initialize();

    let base_config = std::env::var("AETHER_CONFIG").unwrap_or_else(|_| DEFAULT_CONFIG.to_string());
    let listen: SocketAddr = std::env::var("AETHER_SOCKS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| "127.0.0.1:1819".parse().unwrap());

    let protocol =
        if std::env::var("AETHER_PEER").is_ok() || std::env::var("AETHER_WG_PEER").is_ok() {
            match std::env::var("AETHER_PROTOCOL") {
                Ok(v) => Protocol::parse(&v),
                Err(_) => Protocol::Masque,
            }
        } else {
            select_protocol(&base_config).await
        };

    let forced_peer = match protocol {
        Protocol::Masque => std::env::var("AETHER_PEER").ok(),
        Protocol::WireGuard | Protocol::WarpInWarp => std::env::var("AETHER_WG_PEER")
            .ok()
            .or_else(|| std::env::var("AETHER_PEER").ok()),
        Protocol::Psiphon => None,
    }
    .map(|peer| {
        peer.parse()
            .map_err(|_| AetherError::Other(format!("bad peer address {peer}")))
    })
    .transpose()?;

    let mut options = StartOptions::new(protocol, base_config);
    options.listen = listen;
    options.wireguard_config_path = std::env::var("AETHER_WG_CONFIG").ok();
    options.masque_config_path = std::env::var("AETHER_MASQUE_CONFIG").ok();
    options.forced_peer = forced_peer;
    options.scan_mode = select_scan_mode().await;
    options.ip_scan = select_ip_version().await;
    options.obfuscation_profile = std::env::var("AETHER_NOIZE").ok();
    options.obfuscation_parameters = std::env::var("AETHER_NOIZE_PARAMETERS").ok();
    options.retry_obfuscation_profiles = std::env::var("AETHER_WG_NO_PROFILE_RETRY").is_err();
    options.wireguard_data_check = std::env::var("AETHER_WG_NO_DATA_CHECK").is_err();
    options.log_level = std::env::var("AETHER_LOG_LEVEL").ok();
    options.perf_profile = std::env::var("AETHER_PERF_PROFILE").ok();
    options.h2_fragmentation = Some(std::env::var("AETHER_MASQUE_H2_FRAGMENT").is_ok());
    options.dns_servers = std::env::var("AETHER_DNS").ok();
    options.route_block = std::env::var("AETHER_ROUTE_BLOCK").ok();
    options.route_direct = std::env::var("AETHER_ROUTE_DIRECT").ok();
    options.routes_file = std::env::var("AETHER_ROUTES_FILE").ok();
    options.team = std::env::var("AETHER_TEAM").ok();
    options.access_client_id = std::env::var("AETHER_ACCESS_CLIENT_ID").ok();
    options.access_client_secret = std::env::var("AETHER_ACCESS_CLIENT_SECRET").ok();
    options.access_token = std::env::var("AETHER_ACCESS_TOKEN").ok();
    options.access_email = std::env::var("AETHER_ACCESS_EMAIL").ok();
    options.gateway = std::env::var("AETHER_GATEWAY").is_ok();
    options.api_camo = std::env::var("AETHER_API_CAMO").unwrap_or_default();
    options.quic_tuned = std::env::var("AETHER_QUIC_TUNED").is_ok_and(|v| v.trim() == "1");
    options.endpoint_cache_path = std::env::var("AETHER_MASQUE_CACHE").ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let h2_flag = |key: &str| !matches!(std::env::var(key).ok().as_deref().map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("0" | "false" | "no" | "off"));
    options.h2_large_windows = h2_flag("AETHER_MASQUE_H2_LARGE_WINDOWS");
    options.h2_socket_tuning = h2_flag("AETHER_MASQUE_H2_SOCKET_TUNING");
    options.h2_speed_pick = h2_flag("AETHER_MASQUE_H2_SPEED_PICK");
    options.h2_tls_fingerprint = std::env::var("AETHER_MASQUE_H2_FINGERPRINT").unwrap_or_else(|_| "default".into());
    options.endpoint_discovery =
        EndpointDiscovery::parse(&std::env::var("AETHER_DISCOVERY").unwrap_or_default());
    options.scan_once = std::env::var("AETHER_SCAN_ONCE").is_ok_and(|v| {
        matches!(
            v.trim().to_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    });
    options.renew_masque = std::env::var("AETHER_RENEW_CERT").is_ok();
    if std::env::var("AETHER_PREPARE_ONLY").is_ok() {
        let addresses = prepare(&options).await?;
        println!(
            "{{\"ipv4\":\"{}\",\"ipv6\":\"{}\",\"gateway_proxy\":\"{}\",\"organization\":\"{}\"}}",
            addresses.ipv4, addresses.ipv6, addresses.gateway_proxy, addresses.organization
        );
        return Ok(());
    }

    if let Ok(carrier) = std::env::var("AETHER_H3_OVER_H2") {
        if options.protocol != Protocol::Masque
            || std::env::var_os("AETHER_H3_EXPERIMENTAL").is_some()
            || std::env::var_os("AETHER_MASQUE_HTTP2").is_some()
        {
            return Err(AetherError::Other(
                "--h3-over-h2 requires MASQUE and exclusive transport selection".into(),
            ));
        }
        let carrier = carrier.parse().map_err(|_| {
            AetherError::Other("--h3-over-h2 requires an IP address and port".into())
        })?;
        if options.forced_peer.is_none() {
            return Err(AetherError::Other("--h3-over-h2 requires an inner --peer".into()));
        }
        options.masque_transport = MasqueTransport::H3OverH2;
        options.h2_carrier_peer = Some(carrier);
        options.h2_carrier_config = std::env::var("AETHER_H3_CARRIER_CONFIG").ok();
        return start(options).await;
    }

    if std::env::var("AETHER_H3_EXPERIMENTAL").is_err() {
        select_masque_transport().await;
    }
    options.masque_transport = if std::env::var("AETHER_H3_EXPERIMENTAL").is_ok() {
        MasqueTransport::H3Experimental
    } else if std::env::var("AETHER_MASQUE_HTTP2").is_ok() {
        MasqueTransport::H2
    } else {
        MasqueTransport::H3
    };
    start(options).await
}

pub async fn start(options: StartOptions) -> Result<()> {
    #[cfg(feature = "pow-diagnostics")]
    if let Some(round) = options.pow_diagnostic_round {
        return crate::pow_diagnostics::run(&options, round).await;
    }
    apply_runtime_options(&options);
    initialize();
    crate::opener::use_for_session(options.opener_recipe.as_deref()).map_err(AetherError::Other)?;

    match options.protocol {
        Protocol::Masque if options.masque_transport == MasqueTransport::H3OverH2 => {
            run_h3_over_h2(&options).await
        }
        Protocol::Masque if options.masque_transport == MasqueTransport::XHope => {
            #[cfg(feature = "pow")]
            return pow_auto::xhope::connect(&options).await;
            #[cfg(not(feature = "pow"))]
            return Err(AetherError::Other("XHope requires the PoW core".into()));
        }
        Protocol::Masque => {
            masque_h2::set_preferred(options.masque_transport == MasqueTransport::H2);
            #[cfg(feature = "pow")]
            if options.pow_masque_auto && options.forced_peer.is_none() && options.tun_fd.is_none()
                && use_aether_consumer_h2_pool(&options)
            {
                return pow_auto::connect(&options).await;
            }
            let config_path = masque_config_path(&options);
            let identity = load_or_provision_masque(&config_path, false).await?;
            log::info!(
                "[+] identity ready: device={} ipv4={} ipv6={}",
                identity.device_id,
                identity.ipv4,
                identity.ipv6
            );
            let ech = resolve_ech().await;
            let lastconn_path = lastconn_path(&config_path);
            run_masque(identity, ech, options.listen, lastconn_path, &options).await
        }
        Protocol::WireGuard => {
            let config_path = warp_config_path(&options);
            let identity = load_or_provision_warp(&config_path).await?;
            log::info!(
                "[+] identity ready: device={} ipv4={} ipv6={}",
                identity.device_id,
                identity.ipv4,
                identity.ipv6
            );
            let lastconn_path = lastconn_path(&config_path);
            run_wireguard(identity, options.listen, lastconn_path, &options).await
        }
        Protocol::WarpInWarp => {
            let primary_path = warp_config_path(&options);
            let secondary_path = derive_sibling_path(&primary_path, "secondary");
            let primary = load_or_provision_warp(&primary_path).await?;
            let secondary = load_or_provision_warp(&secondary_path).await?;
            log::info!(
                "[+] outer device={} ipv4={} | inner device={} ipv4={}",
                primary.device_id,
                primary.ipv4,
                secondary.device_id,
                secondary.ipv4
            );
            let lastconn_path = gool_lastconn_path(&primary_path);
            run_gool(primary, secondary, options.listen, lastconn_path, &options).await
        }
        Protocol::Psiphon => {
            let upstream = options.upstream_proxy.as_deref().unwrap_or("127.0.0.1:1080");
            log::info!("[+] Psiphon upstream SOCKS proxy: {upstream}");
            run_psiphon(upstream, options.listen, &options).await
        }
    }
}

pub fn apply_runtime_options(options: &StartOptions) {
    fn set_optional(key: &str, value: &Option<String>) {
        match value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }

    if let Some(ref level) = options.log_level {
        std::env::set_var("AETHER_LOG_LEVEL", level);
    } else {
        std::env::remove_var("AETHER_LOG_LEVEL");
    }
    if let Some(ref profile) = options.perf_profile {
        std::env::set_var("AETHER_PERF_PROFILE", profile);
    } else {
        std::env::remove_var("AETHER_PERF_PROFILE");
    }
    if options.h2_fragmentation == Some(true) {
        std::env::set_var("AETHER_MASQUE_H2_FRAGMENT", "1");
    } else {
        std::env::remove_var("AETHER_MASQUE_H2_FRAGMENT");
    }
    crate::shaping::configure(options.adaptive_shaping, options.shaping_memory_path.as_deref());
    if options.quic_tuned {
        std::env::set_var("AETHER_QUIC_TUNED", "1");
    } else {
        std::env::remove_var("AETHER_QUIC_TUNED");
    }
    for (key, on) in [
        ("AETHER_MASQUE_H2_LARGE_WINDOWS", options.h2_large_windows),
        ("AETHER_MASQUE_H2_SOCKET_TUNING", options.h2_socket_tuning),
        ("AETHER_MASQUE_H2_SPEED_PICK", options.h2_speed_pick),
    ] {
        std::env::set_var(key, if on { "1" } else { "0" });
    }
    masque_h2::set_tls_fingerprint(&options.h2_tls_fingerprint);
    match options.api_camo.trim() {
        "auto" | "ech" | "fragment" | "external" | "doh" | "relay" | "oob" => {
            std::env::set_var("AETHER_API_CAMO", options.api_camo.trim())
        }
        _ => std::env::remove_var("AETHER_API_CAMO"),
    }
    crate::ffi::set_log_path(Some(core_log_path(&options.config_path)));

    set_optional("AETHER_NOIZE_PARAMETERS", &options.obfuscation_parameters);

    set_optional("AETHER_DNS", &options.dns_servers);
    set_optional("AETHER_ROUTE_BLOCK", &options.route_block);
    set_optional("AETHER_ROUTE_DIRECT", &options.route_direct);
    set_optional("AETHER_ROUTES_FILE", &options.routes_file);
    set_optional("AETHER_TEAM", &options.team);
    set_optional("AETHER_ACCESS_CLIENT_ID", &options.access_client_id);
    set_optional("AETHER_ACCESS_CLIENT_SECRET", &options.access_client_secret);
    set_optional("AETHER_ACCESS_TOKEN", &options.access_token);
    set_optional("AETHER_ACCESS_EMAIL", &options.access_email);
    std::env::remove_var("AETHER_TEAM_ENDPOINT");
    if options.gateway {
        std::env::set_var("AETHER_GATEWAY", "1");
    } else {
        std::env::remove_var("AETHER_GATEWAY");
    }
    socks::clear_gateway_proxy();
    socks::reload_routes();
    std::env::set_var("AETHER_SCAN", options.scan_mode.label());
}

pub async fn prepare(options: &StartOptions) -> Result<TunnelAddresses> {
    apply_runtime_options(options);
    initialize();

    let identity = match options.protocol {
        Protocol::Masque => {
            load_or_provision_masque(&masque_config_path(options), options.renew_masque).await?
        }
        Protocol::WireGuard => load_or_provision_warp(&warp_config_path(options)).await?,
        Protocol::WarpInWarp => {
            let primary_path = warp_config_path(options);
            let secondary_path = derive_sibling_path(&primary_path, "secondary");
            load_or_provision_warp(&secondary_path).await?
        }
        Protocol::Psiphon => {
            return Ok(TunnelAddresses {
                ipv4: "198.18.0.1".into(),
                ipv6: "fc00::1".into(),
                gateway_proxy: String::new(),
                organization: String::new(),
            });
        }
    };

    Ok(TunnelAddresses {
        ipv4: address_host(&identity.ipv4),
        ipv6: address_host(&identity.ipv6),
        gateway_proxy: identity.gateway_proxy,
        organization: identity.organization,
    })
}

pub fn initialize() {
    INITIALIZED.call_once(|| {
        let level = std::env::var("AETHER_LOG_LEVEL")
            .ok()
            .map(|value| value.trim().to_lowercase())
            .filter(|value| {
                matches!(
                    value.as_str(),
                    "error" | "warn" | "info" | "debug" | "trace"
                )
            })
            .unwrap_or_else(|| "info".to_string());
        let filter = format!("info,aether={level}");
        let _ = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(filter))
            .format_timestamp_millis()
            .try_init();
        install_netstack_panic_guard();
    });
}

fn install_netstack_panic_guard() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let from_netstack = info
            .location()
            .map(|l| l.file().contains("smoltcp"))
            .unwrap_or(false);
        if from_netstack {
            log::debug!("[netstack] recovered from a malformed segment: {info}");
        } else {
            default_hook(info);
        }
    }));
}

fn noize_config(profile: &str) -> noize::NoizeConfig {
    log::info!("[+] obfuscation profile: {profile}");
    noize::from_profile(profile)
}

fn aethernoize_config(profile: &str) -> aethernoize::AetherNoizeConfig {
    log::info!("[+] aethernoize profile: {profile}");
    aethernoize::from_profile(profile)
}

fn team_scope() -> Option<String> {
    zerotrust::TeamSettings::from_env().map(|settings| settings.team)
}

fn enrolled_teams(base: &str) -> Vec<String> {
    let dir_end = base
        .rfind(|c| c == '/' || c == '\\')
        .map(|i| i + 1)
        .unwrap_or(0);
    let dir = if dir_end == 0 { "." } else { &base[..dir_end] };
    let stem = match base[dir_end..].rfind('.') {
        Some(rel) => &base[dir_end..dir_end + rel],
        None => &base[dir_end..],
    };
    let prefix = format!("{stem}-team-");

    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return Vec::new(),
    };

    let mut teams: Vec<String> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let Some(rest) = name.strip_prefix(&prefix) else {
            continue;
        };
        let Some(team) = rest.strip_suffix(".toml") else {
            continue;
        };
        if team.is_empty() || team.ends_with("-secondary") || team.ends_with("-lastconn") {
            continue;
        }
        if !teams.iter().any(|known| known == team) {
            teams.push(team.to_string());
        }
    }
    teams.sort();
    teams
}

async fn enrol_zero_trust(base: &str) {
    let known = enrolled_teams(base);

    let prompt = match known.first() {
        Some(team) => format!(
            "\nZero Trust organization.\n  already enrolled: {}\nTeam name from \
             <team>.cloudflareaccess.com, or blank to reuse '{}': ",
            known.join(", "),
            team
        ),
        None => "\nZero Trust organization.\nTeam name from <team>.cloudflareaccess.com \
                 (blank to cancel): "
            .to_string(),
    };

    let answer = prompt_line(&prompt).await.unwrap_or_default();
    let answer = answer.trim().to_string();

    let team = if answer.is_empty() {
        match known.first() {
            Some(team) => team.clone(),
            None => {
                log::info!("[*] Zero Trust skipped; staying on personal WARP");
                return;
            }
        }
    } else {
        match zerotrust::normalize_team(&answer) {
            Some(team) => team,
            None => {
                log::warn!("[-] '{answer}' is not a usable team name");
                return;
            }
        }
    };

    std::env::set_var("AETHER_TEAM", &team);

    if known.iter().any(|enrolled| *enrolled == team) {
        log::info!("[+] reusing the saved enrolment for team {team}; no sign-in needed");
        return;
    }

    let needs_method = match zerotrust::TeamSettings::from_env() {
        Some(settings) => {
            !(settings.token.is_some() || settings.has_service_token() || settings.email.is_some())
        }
        None => {
            std::env::remove_var("AETHER_TEAM");
            return;
        }
    };

    if needs_method {
        let email = prompt_line("Email address for the one-time login code (blank to cancel): ")
            .await
            .unwrap_or_default();
        let email = email.trim().to_string();

        if email.is_empty() {
            log::warn!("[-] no email given; staying on personal WARP");
            std::env::remove_var("AETHER_TEAM");
            return;
        }

        std::env::set_var("AETHER_ACCESS_EMAIL", &email);
    }

    let settings = match zerotrust::TeamSettings::from_env() {
        Some(settings) => settings,
        None => {
            std::env::remove_var("AETHER_TEAM");
            return;
        }
    };

    match zerotrust::resolve_token(&settings).await {
        Ok(_) => log::info!("[+] signed in to team {team}; now pick the transport to use"),
        Err(error) => {
            log::error!("[-] Zero Trust sign-in failed: {error}");
            log::warn!("[-] staying on personal WARP");
            std::env::remove_var("AETHER_TEAM");
            std::env::remove_var("AETHER_ACCESS_EMAIL");
        }
    }
}

async fn provision_account() -> Result<account::Identity> {
    match zerotrust::TeamSettings::from_env() {
        Some(settings) => {
            log::info!(
                "[*] enrolling this device into the Zero Trust organization {} ({})",
                settings.team,
                settings.team_domain()
            );
            let identity =
                account::provision_team(consts::DEFAULT_MODEL, consts::DEFAULT_LOCALE, &settings)
                    .await?;
            Ok(account::refresh_profile(identity).await)
        }
        None => account::provision_wg(consts::DEFAULT_MODEL, consts::DEFAULT_LOCALE, None).await,
    }
}

async fn adopt_team_profile(identity: account::Identity) -> account::Identity {
    if team_scope().is_none() {
        return identity;
    }

    let identity = account::refresh_profile(identity).await;

    if !identity.gateway_proxy.is_empty() {
        if std::env::var("AETHER_GATEWAY").is_ok() {
            socks::set_gateway_proxy(&identity.gateway_proxy);
        } else {
            log::debug!(
                "[zerotrust] the organization offers a gateway proxy at {}; pass --gateway to route http through it",
                identity.gateway_proxy
            );
        }
    }

    if !identity.assigned_endpoint.is_empty() && std::env::var("AETHER_PEER").is_err() {
        let port = if std::env::var("AETHER_PROTOCOL")
            .map(|value| value == "wg" || value == "gool")
            .unwrap_or(false)
        {
            2408
        } else {
            443
        };
        let peer = format!("{}:{port}", identity.assigned_endpoint);
        if peer.parse::<SocketAddr>().is_ok() {
            log::info!("[+] the organization assigned endpoint {peer}; trying it before scanning");
            std::env::set_var("AETHER_TEAM_ENDPOINT", &peer);
        }
    }

    identity
}

pub fn warp_config_path(options: &StartOptions) -> String {
    if let Some(p) = options.wireguard_config_path.clone() {
        return p;
    }
    match team_scope() {
        Some(team) => derive_sibling_path(&options.config_path, &format!("team-{team}")),
        None => options.config_path.clone(),
    }
}

pub fn masque_config_path(options: &StartOptions) -> String {
    if let Some(p) = options.masque_config_path.clone() {
        return p;
    }
    match team_scope() {
        Some(team) => derive_sibling_path(&options.config_path, &format!("team-{team}")),
        None => options.config_path.clone(),
    }
}

fn derive_sibling_path(base: &str, suffix: &str) -> String {
    let dir_end = base
        .rfind(|c| c == '/' || c == '\\')
        .map(|i| i + 1)
        .unwrap_or(0);
    match base[dir_end..].rfind('.') {
        Some(rel) => {
            let dot = dir_end + rel;
            format!("{}-{}{}", &base[..dot], suffix, &base[dot..])
        }
        None => format!("{base}-{suffix}"),
    }
}

fn keep_saved_identity() -> bool {
    !matches!(
        std::env::var("AETHER_REPROVISION").as_deref(),
        Ok("0") | Ok("off") | Ok("false")
    )
}

pub async fn load_or_provision_warp(config_path: &str) -> Result<account::Identity> {
    if let Some(identity) = config::load(config_path)? {
        log::info!("[+] loaded existing warp identity from {config_path}");
        crate::ffi::record_log("Key: already saved, not requesting a new one");
        let identity = adopt_team_profile(identity).await;
        if !identity.refused {
            config::save(config_path, &identity)?;
            return Ok(identity);
        }
        if !keep_saved_identity() {
            return Ok(identity);
        }
        // Falling through re-registers. A refused identity cannot be repaired:
        // it would hand back a tunnel that handshakes and carries nothing.
        log::warn!("[*] registering a fresh WARP account to replace the refused identity");
    }

    log::info!("[+] no WARP identity found; provisioning an account");
    crate::ffi::record_log("Key: none saved, requesting one through the open address");
    let identity = provision_account().await?;
    let identity = adopt_team_profile(identity).await;
    config::save(config_path, &identity)?;
    log::info!("[+] provisioned and saved new warp identity to {config_path}");
    Ok(identity)
}

pub async fn load_or_provision_masque(
    config_path: &str,
    force_new_cert: bool,
) -> Result<account::Identity> {
    if force_new_cert {
        if let Some(identity) = config::load(config_path)? {
            if !identity.device_id.is_empty() && !identity.access_token.is_empty() {
                crate::ffi::record_log("Cert: requesting a new MASQUE certificate");
                match account::renew_masque_certificate(&identity).await {
                    Ok(enrollment) if enrollment.renewed => {
                        let identity = apply_masque_enrollment(identity, enrollment);
                        config::save(config_path, &identity)?;
                        crate::ffi::record_log("Cert: new certificate saved");
                        return Ok(identity);
                    }
                    Ok(_) => {
                        crate::ffi::record_log("Cert: the API kept the certificate already on disk");
                        return Ok(identity);
                    }
                    Err(error) => {
                        crate::ffi::record_log(format!("Cert: {error}"));
                        return Err(error);
                    }
                }
            }
        }
        crate::ffi::record_log("Cert: no key yet; getting a key and a certificate");
    }
    load_or_provision_masque_with(config_path, provision_account, |identity| async move {
        account::ensure_masque_enrolled(&identity).await
    })
    .await
}

async fn load_or_provision_masque_with<P, PF, E, EF>(
    config_path: &str,
    provision: P,
    enroll: E,
) -> Result<account::Identity>
where
    P: Fn() -> PF,
    PF: std::future::Future<Output = Result<account::Identity>>,
    E: Fn(account::Identity) -> EF,
    EF: std::future::Future<Output = Result<account::MasqueEnrollment>>,
{
    if let Some(identity) = config::load(config_path)? {
        log::info!("[+] loaded existing masque identity from {config_path}");
        let refused = if identity.has_masque_credentials() {
            let identity = adopt_team_profile(identity).await;
            if !identity.refused {
                config::save(config_path, &identity)?;
                return Ok(identity);
            }
            identity
        } else {
            log::info!("[+] masque identity needs a certificate; enrolling masque key");
            crate::ffi::record_log("Key: enrolling the MASQUE certificate on the saved account");
            match enroll(identity.clone()).await {
                Ok(enrollment) => {
                    let identity = apply_masque_enrollment(identity, enrollment);
                    config::save(config_path, &identity)?;
                    return Ok(identity);
                }
                Err(AetherError::IdentityRefused(reason)) => {
                    log::warn!("[-] the saved masque identity was refused: {reason}");
                    crate::ffi::record_log(
                        "The saved MASQUE registration was rejected; registering a fresh one",
                    );
                    account::Identity {
                        refused: true,
                        ..identity
                    }
                }
                Err(error) => return Err(error),
            }
        };

        if !keep_saved_identity() {
            return Ok(refused);
        }
        log::warn!("[*] registering a fresh masque account to replace the refused identity");
    }

    log::info!("[+] no masque identity found; provisioning dedicated masque account");
    let identity = provision().await?;
    config::save(config_path, &identity)?;
    let enrollment = enroll(identity.clone()).await?;
    let identity = apply_masque_enrollment(identity, enrollment);
    let identity = adopt_team_profile(identity).await;
    config::save(config_path, &identity)?;
    log::info!("[+] provisioned and saved new masque identity to {config_path}");
    Ok(identity)
}

fn apply_masque_enrollment(
    identity: account::Identity,
    enrollment: account::MasqueEnrollment,
) -> account::Identity {
    let assigned_endpoint = if enrollment.assigned_endpoint.is_empty() {
        identity.assigned_endpoint.clone()
    } else {
        enrollment.assigned_endpoint.clone()
    };

    account::Identity {
        cert_pem: enrollment.cert_pem,
        key_pem: enrollment.key_pem,
        cert_issued_at: enrollment.issued_at,
        assigned_endpoint,
        ..identity
    }
}

async fn select_peer(
    identity: &account::Identity,
    protocol: Protocol,
    options: &StartOptions,
) -> Result<SocketAddr> {
    if let Some(peer) = options.forced_peer {
        log::info!("[+] using forced peer {peer} (probe skipped)");
        return Ok(peer);
    }

    log::info!("[+] selected protocol: {}", protocol.label());

    match protocol {
        Protocol::Masque => {
            log::info!("[*] hunting for a working MASQUE gateway (deep connect-ip verification)");
            crate::ffi::record_log("Finding a verified MASQUE gateway");
            let probe = prober::MasqueProbe {
                sni: consts::CONNECT_SNI.to_string(),
                authority: quic::default_authority().to_string(),
                path: quic::default_path().to_string(),
                cert_pem: std::sync::Arc::from(identity.cert_pem.clone()),
                key_pem: std::sync::Arc::from(identity.key_pem.clone()),
                ech_config_list: None,
                noize: noize_config(options.masque_profile()),
                tls_curve_preset: options.tls_curve_preset,
                ports: prober::MASQUE_PORTS.to_vec(),
                ip: options.ip_scan,
                local_ipv4: parse_local_v4(&identity.ipv4),
            };

            if options.endpoint_discovery == EndpointDiscovery::Cache {
                let cached = cached_masque_gateways(options);
                if !cached.is_empty() {
                    crate::ffi::record_log(format!(
                        "Checking {} cached MASQUE gateway(s)",
                        cached.len()
                    ));
                    if let Some(best) = prober::verify_cached_gateways(&probe, cached).await {
                        cache_masque_gateway(options, best);
                        spawn_masque_cache_refresh(
                            probe.clone(),
                            options.endpoint_cache_path.clone(),
                        );
                        log::info!("[+] using cached MASQUE gateway {}:{}", best.ip, best.port);
                        return Ok(SocketAddr::new(best.ip, best.port));
                    }
                    crate::ffi::record_log(
                        "Cached gateways did not respond; starting a fresh scan",
                    );
                }
            }

            let best = match prober::hunt_best_gateway(&probe, options.scan_mode).await {
                Ok(best) => best,
                Err(error) if !masque_h2::enabled() => {
                    log::warn!(
                        "[-] HTTP/3 found no MASQUE gateway ({error}); retrying HTTP/2 with TLS fragmentation"
                    );
                    crate::ffi::record_log(
                        "HTTP/3 found no gateway; retrying HTTP/2 with TLS fragmentation",
                    );
                    enable_restricted_h2();
                    let mut h2_probe = probe.clone();
                    h2_probe.ports = masque_h2_ports(&probe.ports);
                    match prober::verify_cached_gateways(&h2_probe, masque_h2_gateway_peers()).await {
                        Some(best) => best,
                        None => {
                            masque_h2::clear_fallback();
                            crate::ffi::record_log(
                                "HTTP/2 found no gateway either; retrying HTTP/3",
                            );
                            return Err(error);
                        }
                    }
                }
                Err(error) => return Err(error),
            };
            cache_masque_gateway(options, best);
            if options.endpoint_discovery == EndpointDiscovery::Cache {
                spawn_masque_cache_refresh(probe.clone(), options.endpoint_cache_path.clone());
            }
            log::info!(
                "[+] selected MASQUE gateway {}:{} (rtt {:?})",
                best.ip,
                best.port,
                best.rtt
            );
            crate::ffi::record_log(format!(
                "Selected {}:{} ({:?})",
                best.ip, best.port, best.rtt
            ));
            Ok(SocketAddr::new(best.ip, best.port))
        }
        Protocol::WireGuard | Protocol::WarpInWarp => {
            log::info!("[*] hunting for a working WireGuard endpoint (handshake + data-plane verification)");
            let private_key = identity.private_key_bytes()?;
            let peer_public = identity.peer_public_key_bytes()?;

            let probe = wg_prober::WgProbe {
                private_key: std::sync::Arc::new(private_key),
                peer_public_key: std::sync::Arc::new(peer_public),
                client_id: identity.client_id.clone(),
                local_ipv4: identity
                    .ipv4
                    .parse()
                    .map_err(|_| AetherError::Other("invalid ipv4".into()))?,
                aethernoize: aethernoize_config(options.wireguard_profile()),
                data_check: options.wireguard_data_check,
                ports: wireguard::WG_PORTS.to_vec(),
                ip: options.ip_scan,
                excluded: HashSet::new(),
                keepalive: wg_keepalive_secs(),
                cut_off: None,
                seen: None,
            };

            let best = wg_prober::hunt_best_wg_endpoint(
                &probe,
                wg_prober::WgScanMode::parse(options.scan_mode.label()),
            )
            .await?;
            log::info!(
                "[+] selected WireGuard endpoint {}:{} (rtt {:?})",
                best.ip,
                best.port,
                best.rtt
            );
            Ok(SocketAddr::new(best.ip, best.port))
        }
        Protocol::Psiphon => {
            Err(AetherError::Other("psiphon gateway discovery is not applicable".into()))
        }
    }
}

async fn resolve_ech() -> Option<Vec<u8>> {
    match std::env::var("AETHER_ECH") {
        Ok(v) if v.eq_ignore_ascii_case("auto") => match dns::fetch_ech_config().await {
            Ok(raw) => {
                log::info!(
                    "[+] fetched ECHConfigList automatically ({} bytes)",
                    raw.len()
                );
                Some(raw)
            }
            Err(e) => {
                log::warn!("[-] ECH auto-fetch failed ({e}); continuing without ECH");
                None
            }
        },
        Ok(b64) if !b64.is_empty() => match tls::decode_ech_config_list(&b64) {
            Ok(v) => {
                log::info!("[+] using ECHConfigList from AETHER_ECH");
                Some(v)
            }
            Err(e) => {
                log::warn!("[-] bad AETHER_ECH: {e}; continuing without ECH");
                None
            }
        },
        _ => {
            log::info!("[+] ECH disabled (warp masque endpoint does not accept ECH); SNI sent in cleartext");
            None
        }
    }
}

fn lastconn_path(config_path: &str) -> String {
    derive_sibling_path(config_path, "lastconn")
}

fn clean_h2_path(config_path: &str) -> String {
    match Path::new(config_path).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir
            .join("uac-pow-clean-h2.json")
            .to_string_lossy()
            .into_owned(),
        _ => "uac-pow-clean-h2.json".to_string(),
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CleanH2List {
    peers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    routes: Vec<(String, PowH2Route)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PowH2Route {
    peer: SocketAddr,
    sni: String,
}

impl CleanH2List {
    fn saved_route(&self, network: &str, names: &[String]) -> Option<PowH2Route> {
        self.routes.iter()
            .find(|(key, route)| key == network && names.contains(&route.sni))
            .map(|(_, route)| route.clone())
    }

    fn remember_route(&mut self, network: &str, route: &PowH2Route) {
        self.routes.retain(|(key, saved)| key != network || saved.sni != route.sni);
        self.routes.insert(0, (network.to_owned(), route.clone()));
        self.routes.truncate(32);
    }
}

fn read_clean_h2(config_path: &str) -> CleanH2List {
    read_h2_file(&clean_h2_path(config_path))
}

fn read_h2_file(path: &str) -> CleanH2List {
    fs::read(path).ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

pub fn load_clean_h2(config_path: &str) -> Vec<SocketAddr> {
    read_clean_h2(config_path).peers
        .into_iter()
        .filter_map(|peer| peer.parse().ok())
        .collect()
}

fn write_clean_h2(config_path: &str, peers: &[SocketAddr]) {
    let mut list = read_clean_h2(config_path);
    list.peers = peers.iter().map(|peer| peer.to_string()).collect();
    write_clean_h2_list(config_path, &list);
}

fn write_clean_h2_list(config_path: &str, list: &CleanH2List) {
    write_h2_file(&clean_h2_path(config_path), list);
}

fn write_h2_file(path: &str, list: &CleanH2List) {
    if let Some(parent) = Path::new(&path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Ok(json) = serde_json::to_vec(list) {
        let temporary = format!("{path}.tmp");
        if fs::write(&temporary, json).is_ok() {
            let _ = fs::rename(&temporary, path);
        }
    }
}

pub fn remember_clean_h2(config_path: &str, peer: SocketAddr) {
    let mut peers = load_clean_h2(config_path);
    peers.retain(|saved| *saved != peer);
    peers.insert(0, peer);
    peers.truncate(16);
    write_clean_h2(config_path, &peers);
}

fn forget_clean_h2(config_path: &str, peer: SocketAddr) {
    let mut peers = load_clean_h2(config_path);
    let before = peers.len();
    peers.retain(|saved| *saved != peer);
    if peers.len() != before {
        write_clean_h2(config_path, &peers);
    }
}

fn gool_lastconn_path(config_path: &str) -> String {
    derive_sibling_path(config_path, "gool-lastconn")
}

fn core_log_path(config_path: &str) -> String {
    match Path::new(config_path).parent() {
        Some(dir) if !dir.as_os_str().is_empty() => {
            dir.join("aether-core.log").to_string_lossy().into_owned()
        }
        _ => "aether-core.log".to_string(),
    }
}

static MASQUE_IP_STRICT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
static MASQUE_V6_ROUTE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

fn masque_ip_ok(peer: &SocketAddr) -> bool {
    use std::sync::atomic::Ordering;
    match MASQUE_IP_STRICT.load(Ordering::Acquire) {
        1 => peer.is_ipv4(),
        2 => peer.is_ipv6() || !MASQUE_V6_ROUTE.load(Ordering::Acquire),
        _ => true,
    }
}

fn ip_scan_name(ip: prober::IpScan) -> &'static str {
    match ip {
        prober::IpScan::V4 => "v4",
        prober::IpScan::V6 => "v6",
        prober::IpScan::Both => "both",
    }
}

pub fn assigned_masque_peer(identity: &account::Identity) -> Option<SocketAddr> {
    let host = identity.assigned_endpoint.trim();
    if host.is_empty() {
        return None;
    }
    if let Ok(addr) = host.parse::<SocketAddr>() {
        return Some(addr);
    }
    format!("{host}:443").parse().ok()
}

fn use_aether_consumer_h2_pool(options: &StartOptions) -> bool {
    cfg!(feature = "pow")
        && options.masque_transport == MasqueTransport::H2
        && !prober::zero_trust_mode()
}

pub(crate) const POW_H2_SERVICE_SNI: &str = "consumer-masque.cloudflareclient.com";

fn pow_h2_snis(raw: &str) -> Result<Vec<String>> {
    let raw = raw.trim();
    let name = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
    if name == "auto" {
        return Ok(["chess.com", "chatgpt.com", POW_H2_SERVICE_SNI].map(str::to_owned).into());
    }
    let valid = name.len() <= 253 && name.rsplit_once('.').is_some_and(|(_, last)| {
        last.bytes().any(|byte| byte.is_ascii_alphabetic())
    }) && name.split('.').all(|part| {
        !part.is_empty() && part.len() <= 63
            && !part.starts_with('-') && !part.ends_with('-')
            && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    });
    if valid {
        Ok(vec![name])
    } else {
        Err(AetherError::Other("MASQUE H2 SNI must be a DNS hostname".into()))
    }
}

fn deferred_pow_sni(name: &str) -> bool {
    name.contains("cloudflare") || name.ends_with(".ir")
}

fn order_pow_snis(names: &mut [String], saved: Option<&str>) {
    names.sort_by_key(|name| {
        if name == "chess.com" {
            0
        } else if deferred_pow_sni(name) {
            3
        } else if Some(name.as_str()) == saved {
            1
        } else {
            2
        }
    });
}

#[cfg(feature = "direct-support")]
pub fn direct_auto_names(options: &StartOptions) -> Result<Vec<String>> {
    let mut names = pow_h2_snis("auto")?;
    for candidate in options.pow_h2_candidates.iter().take(128) {
        if let Ok(valid) = pow_h2_snis(candidate) {
            if valid.len() == 1 && !names.contains(&valid[0]) {
                names.extend(valid);
            }
        }
    }
    order_pow_snis(&mut names, options.pow_h2_sni.as_deref());
    Ok(names)
}

#[cfg(feature = "direct-support")]
pub async fn check_direct_web(stack: &netstack::StackHandle, quiet: Duration) -> (Result<()>, String) {
    crate::tunnelping::direct_route_check(stack, quiet).await
}

fn pow_h2_network(options: &StartOptions) -> Option<&str> {
    options.pow_h2_network.as_deref().filter(|key| {
        key.len() == 20 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

fn pow_h2_history(options: &StartOptions) -> Option<(&str, String)> {
    let network = pow_h2_network(options)?;
    let path = Path::new(&options.config_path).with_file_name("pow-h2-networks")
        .join(format!("{network}.json"));
    Some((network, path.to_string_lossy().into_owned()))
}

fn remember_pow_h2_route(options: &StartOptions, route: PowH2Route) {
    let Some((network, path)) = pow_h2_history(options) else { return };
    let mut list = read_h2_file(&path);
    list.remember_route(network, &route);
    let peer = route.peer.to_string();
    list.peers.retain(|saved| saved != &peer);
    list.peers.insert(0, peer);
    list.peers.truncate(16);
    write_h2_file(&path, &list);
}

fn forget_pow_h2_route(options: &StartOptions, route: &PowH2Route) {
    let Some((network, path)) = pow_h2_history(options) else { return };
    let mut list = read_h2_file(&path);
    let count = list.routes.len();
    list.routes.retain(|(key, saved)| key != network || saved != route);
    if list.routes.len() != count {
        if !list.routes.iter().any(|(_, saved)| saved.peer == route.peer) {
            list.peers.retain(|peer| peer != &route.peer.to_string());
        }
        write_h2_file(&path, &list);
    }
}

fn active_certificate_retry_peers(
    identity: &account::Identity,
    options: &StartOptions,
) -> Vec<(SocketAddr, &'static str)> {
    if use_aether_consumer_h2_pool(options) {
        assigned_masque_peer(identity)
            .map(|peer| SocketAddr::new(peer.ip(), 443))
            .filter(masque_ip_ok)
            .map(|peer| (peer, "account"))
            .into_iter()
            .collect()
    } else {
        certificate_retry_peers()
    }
}

fn masque_transport_label() -> &'static str {
    if masque_h2::enabled() {
        "HTTP/2"
    } else {
        "HTTP/3"
    }
}

fn enable_restricted_h2() {
    masque_h2::enable_fallback();
    std::env::set_var("AETHER_MASQUE_H2_FRAGMENT", "1");
    if std::env::var("AETHER_MASQUE_H2_FRAGMENT_SIZE").is_err() {
        std::env::set_var("AETHER_MASQUE_H2_FRAGMENT_SIZE", "8-24");
    }
    if std::env::var("AETHER_MASQUE_H2_FRAGMENT_DELAY").is_err() {
        std::env::set_var("AETHER_MASQUE_H2_FRAGMENT_DELAY", "5-15");
    }
    crate::ffi::record_log("HTTP/2 TLS ClientHello fragmentation enabled");
}

fn masque_h2_ports(base: &[u16]) -> Vec<u16> {
    let mut ports = base.to_vec();
    for extra in [2053_u16, 2083, 2087, 2096, 8880] {
        if !ports.contains(&extra) {
            ports.push(extra);
        }
    }
    ports
}

const IDENTITY_REJECTED_LIMIT: u32 = 2;

const GOOL_OUTER_PROFILE: &str = "balanced";

const MASQUE_H3_PROBE_LIMIT: usize = 12;

const MASQUE_H2_PROBE_LIMIT: usize = 4;

fn masque_gateway_peers() -> Vec<SocketAddr> {
    let mut out: Vec<SocketAddr> = Vec::new();
    let mut seen: HashSet<SocketAddr> = HashSet::new();

    let mut push = |out: &mut Vec<SocketAddr>, ip: Ipv4Addr, port: u16| {
        let peer = SocketAddr::new(IpAddr::V4(ip), port);
        if seen.insert(peer) {
            out.push(peer);
        }
    };

    let verified: Vec<Ipv4Addr> = prober::MASQUE_VERIFIED_GATEWAYS
        .iter()
        .filter_map(|entry| entry.parse().ok())
        .collect();

    for port in [1701_u16, 8095] {
        for ip in &verified {
            push(&mut out, *ip, port);
        }
    }

    for ip in &verified {
        push(&mut out, *ip, consts::QUIC_PORT);
    }

    for seed in prober::MASQUE_SEEDS {
        if let Ok(ip) = seed.parse::<Ipv4Addr>() {
            push(&mut out, ip, consts::QUIC_PORT);
        }
    }

    for cidr in prober::masque_cidrs_v4() {
        let network = cidr.split('/').next().unwrap_or(cidr);
        let Ok(base) = network.parse::<Ipv4Addr>() else {
            continue;
        };
        let o = base.octets();
        for host in [1u8, 2] {
            push(&mut out, Ipv4Addr::new(o[0], o[1], o[2], host), consts::QUIC_PORT);
        }
    }

    for port in [500_u16, 4500] {
        for ip in &verified {
            push(&mut out, *ip, port);
        }
    }

    out
}

fn masque_h2_gateway_peers() -> Vec<SocketAddr> {
    masque_gateway_peers()
        .into_iter()
        .filter(|peer| peer.port() == consts::QUIC_PORT)
        .collect()
}

pub fn certificate_retry_peers() -> Vec<(SocketAddr, &'static str)> {
    [
        "162.159.199.1:443",
        "162.159.199.2:443",
        "162.159.198.1:443",
        "162.159.198.2:443",
    ]
    .into_iter()
    .filter_map(|raw| raw.parse().ok())
    .map(|peer| (peer, "known gateway"))
    .collect()
}

async fn quick_verify_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    options: &StartOptions,
) -> Result<()> {
    let vp = quic::VerifyParams {
        peer,
        sni: consts::CONNECT_SNI.to_string(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: identity.cert_pem.clone(),
        key_pem: identity.key_pem.clone(),
        ech_config_list: None,
        noize: noize_config(options.masque_profile()),
        tls_curve_preset: options.tls_curve_preset,
        timeout: std::time::Duration::from_secs(5),
        local_ipv4: parse_local_v4(&identity.ipv4),
    };

    if masque_h2::enabled() {
        let cfg = masque_h2::H2TunnelConfig {
            peer: masque_h2::h2_peer(peer),
            sni: consts::L4_CONNECT_SNI.to_string(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: true,
            pin_endpoint: false,
            expected_pins: Vec::new(),
        };
        masque_h2::verify_h2(&cfg, std::time::Duration::from_secs(8)).await?;
        return Ok(());
    }

    quic::verify_masque(&vp).await?;
    Ok(())
}

enum PeerOutcome {
    Accepted,
    /// The edge answered and rejected our identity (4xx on the CONNECT).
    IdentityRejected,
    /// Transport-level failure: timeout, reset, TLS error.
    Unreachable,
}

async fn refresh_refused_masque_identity(
    identity: &account::Identity,
    options: &StartOptions,
) -> Option<account::Identity> {
    crate::ffi::record_log("MASQUE identity refused; requesting a fresh certificate");

    let enrollment = match account::renew_masque_certificate(identity).await {
        Ok(enrollment) => enrollment,
        Err(error) => {
            log::warn!("[-] could not re-enrol a MASQUE key: {error}");
            crate::ffi::record_log(format!("Could not refresh the MASQUE certificate: {error}"));
            return None;
        }
    };

    if !enrollment.renewed {
        crate::ffi::record_log("The MASQUE certificate could not be renewed right now");
        return None;
    }

    let refreshed = apply_masque_enrollment(identity.clone(), enrollment);
    if let Err(error) = config::save(&masque_config_path(options), &refreshed) {
        // Not fatal: the certificate is valid in memory and this connect can use
        // it. Only the next cold start pays for the lost write.
        log::warn!("[!] could not save the refreshed masque identity: {error}");
    }
    crate::ffi::record_log("New MASQUE certificate issued; retrying the gateways");
    Some(refreshed)
}

/// Turn an identity-rejection count into the user-facing failure.
fn identity_rejected_error(count: u32) -> AetherError {
    crate::ffi::record_log(format!(
        "{count} gateways rejected this device certificate for MASQUE; \
         the WARP registration needs refreshing"
    ));
    AetherError::Masque(
        "MASQUE identity rejected by every gateway that answered; \
         re-register the WARP device"
            .to_string(),
    )
}

const CERTIFICATE_ROUNDS: u32 = 8;

async fn accept_with_fresh_certificates(
    identity: &mut account::Identity,
    options: &StartOptions,
    peers: &[(SocketAddr, &'static str)],
    allow_scan: bool,
    excluded_h2: &HashSet<SocketAddr>,
) -> Result<SocketAddr> {
    for round in 1..=CERTIFICATE_ROUNDS {
        let Some(fresh) = refresh_refused_masque_identity(identity, options).await else {
            return Err(AetherError::Masque(
                "could not issue another MASQUE certificate".into(),
            ));
        };
        *identity = fresh;
        prober::reset_identity_rejections();
        let candidates: Vec<_> = peers.iter().copied()
            .filter(|(peer, _)| !masque_h2::enabled() || !excluded_h2.contains(peer))
            .collect();
        match dial_masque_pass(identity, &candidates, options).await {
            PassOutcome::Connected(peer) => return Ok(peer),
            PassOutcome::IdentityRejected(_) => {
                crate::ffi::record_log(format!(
                    "Certificate {round} was refused. Requesting another."
                ));
                continue;
            }
            PassOutcome::Exhausted => {
                if prober::identity_rejections() > 0 {
                    crate::ffi::record_log(format!(
                        "Certificate {round} was refused. Requesting another."
                    ));
                    continue;
                }
                if !allow_scan {
                    return Err(AetherError::Other(
                        "new certificate saved, but the known gateways did not answer".into(),
                    ));
                }
                crate::ffi::record_log(
                    "New certificate saved. The known gateways did not answer, so the scan continues with this certificate.",
                );
                prober::reset_identity_rejections();
                match hunt_masque_peer(identity, options.scan_mode, options.ip_scan, options, excluded_h2).await
                {
                    Ok(peer) => return Ok(peer),
                    Err(error) => {
                        if prober::identity_rejections() > 0 {
                            crate::ffi::record_log(
                                "This certificate was refused during the scan. Requesting another.",
                            );
                            continue;
                        }
                        return Err(error);
                    }
                }
            }
        }
    }
    Err(identity_rejected_error(CERTIFICATE_ROUNDS))
}

/// Result of dialling a whole candidate list with one transport.
enum PassOutcome {
    /// A gateway accepted the connect-ip CONNECT.
    Connected(SocketAddr),
    /// Enough gateways answered and refused the device certificate that the
    /// identity, not the peer list, is the problem. Carries the running count.
    IdentityRejected(u32),
    /// Every candidate failed at the transport level. Worth trying another way.
    Exhausted,
}

fn saved_h2_config(identity: &account::Identity, peer: SocketAddr) -> masque_h2::H2TunnelConfig {
    masque_h2::H2TunnelConfig {
        peer,
        sni: consts::L4_CONNECT_SNI.to_string(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: identity.cert_pem.clone(),
        key_pem: identity.key_pem.clone(),
        local_ipv4: parse_local_v4(&identity.ipv4),
        quiet: true,
        pin_endpoint: false,
        expected_pins: Vec::new(),
    }
}

const SPEED_PICK_TOP: usize = 3;

async fn speed_pick_saved_h2(
    identity: &account::Identity,
    peers: &[SocketAddr],
    config_path: &str,
) -> Vec<SocketAddr> {
    let top: Vec<SocketAddr> = peers.iter().take(SPEED_PICK_TOP).copied().collect();
    crate::ffi::record_log(format!(
        "Speed pick: racing {} saved clean address(es)",
        top.len()
    ));
    let runs = top.iter().map(|saved| {
        let peer = masque_h2::h2_peer(*saved);
        let cfg = saved_h2_config(identity, peer);
        let saved = *saved;
        async move {
            let result = masque_h2::verify_h2(&cfg, std::time::Duration::from_secs(6)).await;
            (saved, peer, result)
        }
    });
    let results = futures::future::join_all(runs).await;
    let mut ok: Vec<(SocketAddr, std::time::Duration)> = Vec::new();
    for (saved, peer, result) in results {
        match result {
            Ok(took) => {
                crate::ffi::record_log(format!(
                    "Speed pick: {peer} answered in {} ms",
                    took.as_millis()
                ));
                ok.push((saved, took));
            }
            Err(error) => {
                prober::note_probe_failure(&error.to_string());
                crate::ffi::record_log(format!("Saved clean address rejected {peer}: {error}"));
            }
        }
    }
    ok.sort_by_key(|(_, took)| *took);
    let winners: Vec<SocketAddr> = ok.into_iter().map(|(saved, _)| saved).collect();
    if !winners.is_empty() {
        let mut order = winners.clone();
        order.extend(peers.iter().copied().filter(|p| !winners.contains(p)));
        write_clean_h2(config_path, &order);
    }
    winners
}

async fn dial_saved_h2(
    identity: &account::Identity,
    peers: &[SocketAddr],
    config_path: &str,
) -> Option<SocketAddr> {
    if peers.is_empty() {
        return None;
    }
    crate::ffi::record_log(format!(
        "Clean HTTP/2 list: {} saved address(es)",
        peers.len()
    ));
    let mut skip: Vec<SocketAddr> = Vec::new();
    if masque_h2::speed_pick() && peers.len() >= 2 {
        let winners = speed_pick_saved_h2(identity, peers, config_path).await;
        if let Some(best) = winners.first() {
            let peer = masque_h2::h2_peer(*best);
            masque_h2::use_extended_connect(false);
            crate::ffi::record_log(format!("Saved clean address accepted {peer}"));
            return Some(peer);
        }
        skip.extend(peers.iter().take(SPEED_PICK_TOP).copied());
    }
    for peer in peers.iter().filter(|p| !skip.contains(p)) {
        let peer = masque_h2::h2_peer(*peer);
        crate::ffi::record_log(format!("Trying saved clean address {peer}"));
        let cfg = saved_h2_config(identity, peer);
        match masque_h2::verify_h2(&cfg, std::time::Duration::from_secs(8)).await {
            Ok(_) => {
                masque_h2::use_extended_connect(false);
                crate::ffi::record_log(format!("Saved clean address accepted {peer}"));
                return Some(peer);
            }
            Err(error) => {
                prober::note_probe_failure(&error.to_string());
                crate::ffi::record_log(format!("Saved clean address rejected {peer}: {error}"));
            }
        }
    }
    None
}

async fn dial_clean_edge_h2(identity: &account::Identity) -> Option<SocketAddr> {
    let peers = [
        "162.159.199.1:443",
        "162.159.198.1:443",
        "162.159.199.2:443",
        "162.159.198.2:443",
        "188.114.97.6:443",
    ];
    for raw in peers {
        let Ok(peer) = raw.parse::<SocketAddr>() else {
            continue;
        };
        crate::ffi::record_log(format!("Trying clean edge {peer} via HTTP/2"));
        let cfg = masque_h2::H2TunnelConfig {
            peer,
            sni: consts::L4_CONNECT_SNI.to_string(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: true,
            pin_endpoint: false,
            expected_pins: Vec::new(),
        };
        crate::ffi::record_log(format!("Trying clean edge {peer} via extended CONNECT"));
        match masque_h2::verify_h2_extended(&cfg, std::time::Duration::from_secs(6)).await {
            Ok(_) => {
                masque_h2::use_extended_connect(true);
                return Some(peer);
            }
            Err(error) => {
                crate::ffi::record_log(format!("Rejected {peer} via extended CONNECT: {error}"));
            }
        }
        match masque_h2::verify_h2(&cfg, std::time::Duration::from_secs(6)).await {
            Ok(_) => {
                masque_h2::use_extended_connect(false);
                return Some(peer);
            }
            Err(error) => {
                crate::ffi::record_log(format!("Rejected {peer} via HTTP/2: {error}"));
            }
        }
    }
    None
}

async fn dial_masque_pass(
    identity: &account::Identity,
    candidates: &[(SocketAddr, &'static str)],
    options: &StartOptions,
) -> PassOutcome {
    dial_masque_pass_from(identity, candidates, options, 0).await
}

async fn probe_known_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    source: &'static str,
    options: &StartOptions,
) -> (SocketAddr, PeerOutcome) {
    (
        peer,
        try_masque_peer(identity, peer, source, options).await,
    )
}

async fn dial_masque_pass_from(
    identity: &account::Identity,
    candidates: &[(SocketAddr, &'static str)],
    options: &StartOptions,
    mut identity_rejections: u32,
) -> PassOutcome {
    if candidates.is_empty() {
        return if identity_rejections > 0 {
            PassOutcome::IdentityRejected(identity_rejections)
        } else {
            PassOutcome::Exhausted
        };
    }

    let conc = crate::sysprofile::cap_concurrency(8).clamp(1, candidates.len());
    let mut in_flight = futures::stream::FuturesUnordered::new();
    let mut next = 0usize;

    while in_flight.len() < conc && next < candidates.len() {
        let (peer, source) = candidates[next];
        next += 1;
        in_flight.push(probe_known_masque_peer(identity, peer, source, options));
    }

    while let Some((peer, outcome)) = in_flight.next().await {
        match outcome {
            PeerOutcome::Accepted => return PassOutcome::Connected(peer),
            PeerOutcome::IdentityRejected => {
                identity_rejections += 1;
                if identity_rejections >= IDENTITY_REJECTED_LIMIT {
                    return PassOutcome::IdentityRejected(identity_rejections);
                }
            }
            PeerOutcome::Unreachable => {}
        }
        if next < candidates.len() {
            let (peer, source) = candidates[next];
            next += 1;
            in_flight.push(probe_known_masque_peer(identity, peer, source, options));
        }
    }

    if identity_rejections > 0 {
        PassOutcome::IdentityRejected(identity_rejections)
    } else {
        PassOutcome::Exhausted
    }
}

async fn try_known_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    source: &str,
    options: &StartOptions,
) -> bool {
    matches!(
        try_masque_peer(identity, peer, source, options).await,
        PeerOutcome::Accepted
    )
}

async fn try_masque_peer(
    identity: &account::Identity,
    peer: SocketAddr,
    source: &str,
    options: &StartOptions,
) -> PeerOutcome {
    let label = masque_transport_label();
    crate::ffi::record_log(format!("Trying {source} {peer} via {label}"));
    match quick_verify_masque_peer(identity, peer, options).await {
        Ok(()) => {
            crate::ffi::record_log(format!("Accepted {peer} via {label}"));
            PeerOutcome::Accepted
        }
            Err(error) => {
                crate::ffi::record_log(format!("Rejected {peer} via {label}: {error}"));
                if is_identity_rejection(&error) {
                    prober::note_probe_failure(&error.to_string());
                    PeerOutcome::IdentityRejected
                } else {
                    PeerOutcome::Unreachable
                }
            }
    }
}

fn is_identity_rejection(error: &AetherError) -> bool {
    let text = error.to_string();

    if let Some(rest) = text.split("connect-ip status ").nth(1) {
        if rest
            .split_whitespace()
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .is_some_and(|code| matches!(code, 401 | 403))
        {
            return true;
        }
    }

    if text.contains("TLSV1_ALERT_ACCESS_DENIED") {
        return true;
    }

    text.contains(quic::CONNECT_STAGE_AFTER_REQUEST) && text.contains("TLS alert 49")
}

async fn want_quick_reconnect(cached: &lastconn::LastConnection) -> bool {
    match std::env::var("AETHER_QUICK_RECONNECT").as_deref() {
        Ok("1") | Ok("true") | Ok("yes") | Ok("on") => return true,
        Ok("0") | Ok("false") | Ok("no") | Ok("off") => return false,
        _ => {}
    }

    let answer = prompt_line(&format!(
        "\nLast working gateway: {} (profile '{}')\nReconnect to it now without rescanning? [Y/n]: ",
        cached.peer, cached.profile
    ))
    .await;

    !matches!(answer.as_deref(), Some(a) if a.eq_ignore_ascii_case("n") || a.eq_ignore_ascii_case("no"))
}

fn masque_reconnect_delay() -> std::time::Duration {
    let secs = std::env::var("AETHER_MASQUE_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(2);
    std::time::Duration::from_secs(secs)
}

fn masque_startup_timeout() -> std::time::Duration {
    let secs = std::env::var("AETHER_MASQUE_STARTUP_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

async fn hunt_masque_peer(
    identity: &account::Identity,
    mode: prober::ScanMode,
    ip: prober::IpScan,
    options: &StartOptions,
    excluded_h2: &HashSet<SocketAddr>,
) -> Result<SocketAddr> {
    log::info!("[*] hunting for a working MASQUE gateway (CONNECT-IP verification)");
    let ports = if masque_h2::enabled() {
        vec![consts::QUIC_PORT]
    } else {
        prober::MASQUE_PORTS.to_vec()
    };
    crate::ffi::record_log(format!(
        "Scanning MASQUE gateways via {} ({})",
        masque_transport_label(),
        mode.label()
    ));
    let probe = prober::MasqueProbe {
        sni: consts::CONNECT_SNI.to_string(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: std::sync::Arc::from(identity.cert_pem.clone()),
        key_pem: std::sync::Arc::from(identity.key_pem.clone()),
        ech_config_list: None,
        noize: noize_config(options.masque_profile()),
        tls_curve_preset: options.tls_curve_preset,
        ports,
        ip,
        local_ipv4: parse_local_v4(&identity.ipv4),
    };

    let result = if masque_h2::enabled() {
        let pool = if use_aether_consumer_h2_pool(options) {
            crate::ffi::record_log("MASQUE H2: scanning Aether v2.4.0 personal WARP gateway pool");
            prober::GatewayPool::AetherConsumerH2(assigned_masque_peer(identity))
        } else {
            prober::GatewayPool::Legacy
        };
        prober::hunt_best_gateway_excluding(&probe, mode, excluded_h2, pool).await
    } else {
        prober::hunt_best_gateway(&probe, mode).await
    };
    let best = match result {
        Ok(best) => best,
        Err(error) if !masque_h2::enabled() => {
            log::warn!(
                "[-] HTTP/3 found no MASQUE gateway ({error}); retrying HTTP/2 with TLS fragmentation"
            );
            crate::ffi::record_log(format!(
                "HTTP/3 scan found no gateway ({error}); retrying HTTP/2 with TLS fragmentation"
            ));
            enable_restricted_h2();
            let mut h2_probe = probe.clone();
            h2_probe.ports = masque_h2_ports(&probe.ports);
            crate::ffi::record_log("Checking Cloudflare CDN anycast for HTTP/2");
            if let Some(best) = prober::verify_cached_gateways(
                &h2_probe,
                masque_gateway_peers()
                    .into_iter()
                    .filter(|peer| !excluded_h2.contains(peer))
                    .collect(),
            )
            .await
            {
                crate::ffi::record_log(format!(
                    "Selected {}:{} ({:?})",
                    best.ip, best.port, best.rtt
                ));
                return Ok(SocketAddr::new(best.ip, best.port));
            }
            masque_h2::clear_fallback();
            crate::ffi::record_log("HTTP/2 found no gateway either; retrying HTTP/3");
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    log::info!(
        "[+] selected MASQUE gateway {}:{} (rtt {:?})",
        best.ip,
        best.port,
        best.rtt
    );
    crate::ffi::record_log(format!(
        "Selected {}:{} ({:?})",
        best.ip, best.port, best.rtt
    ));
    Ok(SocketAddr::new(best.ip, best.port))
}

fn exclude_h2_bad_request(
    result: &Result<()>,
    peer: SocketAddr,
    excluded: &mut HashSet<SocketAddr>,
) -> bool {
    if !matches!(result, Err(AetherError::H2ConnectRejected(400))) {
        return false;
    }
    excluded.insert(peer);
    true
}

async fn run_pow_h2(
    mut identity: account::Identity,
    options: &StartOptions,
    lastconn_path: &str,
    names: &[String],
) -> Result<()> {
    const SAVED_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
    masque_h2::set_preferred(true);
    masque_h2::use_extended_connect(false);
    let forced = masque_h2::h2_peer_override().or(options.forced_peer).map(masque_h2::h2_peer);
    let saved_only = options.endpoint_discovery == EndpointDiscovery::CleanOnly;
    let auto = names.len() > 1;
    let mut names = names.to_vec();
    if auto {
        for raw in options.pow_h2_candidates.iter().take(128) {
            if let Ok(mut validated) = pow_h2_snis(raw) {
                if validated.len() == 1 && !names.contains(&validated[0]) {
                    names.push(validated.remove(0));
                }
            }
        }
    }
    let mut warm = VecDeque::new();
    if forced.is_some() || options.endpoint_discovery != EndpointDiscovery::Fresh {
        let memory = pow_h2_history(options)
            .map(|(_, path)| read_h2_file(&path)).unwrap_or_default();
        let saved = pow_h2_network(options)
            .and_then(|key| memory.saved_route(key, &names))
            .filter(|route| forced.map_or_else(|| masque_ip_ok(&route.peer), |peer| route.peer == peer));
        if auto {
            order_pow_snis(&mut names, saved.as_ref().map(|route| route.sni.as_str()));
        }
        let cached_peers = memory.peers.into_iter()
            .filter_map(|peer| peer.parse::<SocketAddr>().ok())
            .filter(masque_ip_ok);
        let fallback_limit = if saved_only { 16 } else { 1 };
        let peers: Vec<_> = forced.map(|peer| vec![peer]).unwrap_or_else(|| {
            saved.as_ref().map(|route| route.peer).into_iter().chain(cached_peers)
                .take(fallback_limit).collect()
        });
        for peer in peers {
            let limit = if forced.is_some() || saved_only { names.len() } else { 2 };
            for name in names.iter().take(limit) {
                let route = PowH2Route { peer, sni: name.clone() };
                if !warm.contains(&route) {
                    warm.push_back(route);
                }
            }
        }
        if auto && saved_only {
            warm.make_contiguous().sort_by_key(|route| deferred_pow_sni(&route.sni));
        }
    } else if auto {
        order_pow_snis(&mut names, None);
    }

    crate::ffi::record_log(format!("MASQUE H2: {} SNI candidates", names.len()));
    if !auto {
        crate::ffi::emit_status("sni_manual", Some(names[0].clone()));
    }
    let original = names.clone();
    let mut rejected = HashSet::new();
    let mut excluded = HashMap::<SocketAddr, HashSet<String>>::new();
    let mut certificate_rounds = 0;
    prober::reset_identity_rejections();
    loop {
        let mut selected = None;
        while let Some(route) = warm.pop_front() {
            if rejected.contains(&route.sni) {
                continue;
            }
            if auto {
                crate::ffi::emit_status("sni_check", Some(route.sni.clone()));
            }
            crate::ffi::record_log(format!("Trying saved H2 route {} with SNI {}", route.peer, route.sni));
            let mut cfg = saved_h2_config(&identity, route.peer);
            cfg.sni.clone_from(&route.sni);
            match masque_h2::verify_h2(&cfg, SAVED_BUDGET).await {
                Ok(_) => {
                    selected = Some(route);
                    break;
                }
                Err(error) => {
                    if route.sni == POW_H2_SERVICE_SNI {
                        prober::note_probe_failure(&error.to_string());
                    }
                    forget_pow_h2_route(options, &route);
                    excluded.entry(route.peer).or_default().insert(route.sni);
                }
            }
        }

        let mut auth_rejections = prober::identity_rejections();
        if selected.is_none() && forced.is_none() && !saved_only {
            if auto {
                names.retain(|name| !rejected.contains(name));
                if names.is_empty() {
                    return Err(AetherError::NoCleanEndpoint);
                }
                crate::ffi::emit_status("sni_check", Some(names[0].clone()));
            }
            let probe = prober::MasqueProbe {
                sni: names[0].clone(),
                authority: quic::default_authority().to_string(),
                path: quic::default_path().to_string(),
                cert_pem: std::sync::Arc::from(identity.cert_pem.clone()),
                key_pem: std::sync::Arc::from(identity.key_pem.clone()),
                ech_config_list: None,
                noize: noize_config(options.masque_profile()),
                tls_curve_preset: options.tls_curve_preset,
                ports: vec![443],
                ip: options.ip_scan,
                local_ipv4: parse_local_v4(&identity.ipv4),
            };
            let scanned = prober::hunt_pow_h2_gateway(
                &probe, options.scan_mode, assigned_masque_peer(&identity), &names, &excluded,
            ).await;
            auth_rejections += prober::identity_rejections();
            match scanned {
                Ok((result, sni)) => {
                    selected = Some(PowH2Route {
                        peer: SocketAddr::new(result.ip, result.port),
                        sni,
                    });
                }
                Err(error) if auth_rejections < 2 => {
                    return Err(error);
                }
                Err(_) => {}
            }
        }

        let Some(route) = selected else {
            if certificate_rounds >= CERTIFICATE_ROUNDS
                || auth_rejections < 2
                || forced.is_some() || saved_only
            {
                return Err(AetherError::NoCleanEndpoint);
            }
            let Some(fresh) = refresh_refused_masque_identity(&identity, options).await else {
                return Err(AetherError::Masque("could not issue another MASQUE certificate".into()));
            };
            identity = fresh;
            certificate_rounds += 1;
            excluded.clear();
            prober::reset_identity_rejections();
            continue;
        };
        crate::ffi::record_log(format!("Selected {} (SNI {})", route.peer, route.sni));
        #[cfg(feature = "pow")]
        if options.pow_masque_auto && forced.is_none() {
            pow_auto::report_h2(&route, "selected");
        }
        if auto {
            crate::ffi::emit_status("sni_check", Some(format!("{} · 0/4", route.sni)));
        }
        crate::ffi::emit_status("masque_peer_selected", None);
        let started_at = std::time::Instant::now();
        let result = run_masque_tunnel(
            &identity, masque_quic_config(&identity, route.peer, None, options), options.listen, options,
            forced.is_none().then_some(lastconn_path), Some(&route.sni), None,
        ).await;
        let was_ready = crate::ffi::clear_ready();
        #[cfg(feature = "pow")]
        if options.pow_masque_auto && !was_ready && forced.is_none() {
            pow_auto::report_h2(&route, "failed");
        }
        crate::ffi::emit_status("masque_peer_released", None);
        let error = result.err().unwrap_or_else(|| AetherError::Masque("tunnel closed".into()));
        crate::ffi::record_log(format!("MASQUE H2 {} (SNI {}) ended: {error}", route.peer, route.sni));
        crate::ffi::emit_status("connecting", Some(format!("MASQUE H2 path interrupted: {error}")));
        if auto {
            if was_ready {
                names.clone_from(&original);
                rejected.clear();
            } else {
                rejected.insert(route.sni.clone());
                crate::ffi::emit_status("sni_retry", Some(route.sni.clone()));
            }
        }
        if was_ready {
            certificate_rounds = 0;
            excluded.clear();
            prober::reset_identity_rejections();
        }
        if was_ready && started_at.elapsed() >= std::time::Duration::from_secs(30) {
            warm.push_front(route);
            tokio::time::sleep(masque_reconnect_delay()).await;
        } else {
            let peers = warm.iter().any(|candidate| candidate.peer == route.peer);
            if forced.is_some() || saved_only {
                if peers || (saved_only && !warm.is_empty()) {
                    continue;
                }
                return Err(error);
            }
            forget_pow_h2_route(options, &route);
            excluded.entry(route.peer).or_default().insert(route.sni);
        }
    }
}

async fn run_masque(
    mut identity: account::Identity,
    ech: Option<Vec<u8>>,
    listen: SocketAddr,
    lastconn_path: String,
    options: &StartOptions,
) -> Result<()> {
    let forced = options.forced_peer.map(|p| p.to_string());

    {
        use std::sync::atomic::Ordering;
        let strict = if options.ip_scan_strict {
            match options.ip_scan {
                prober::IpScan::V4 => 1,
                prober::IpScan::V6 => 2,
                prober::IpScan::Both => 3,
            }
        } else {
            0
        };
        MASQUE_IP_STRICT.store(strict, Ordering::Release);
        MASQUE_V6_ROUTE.store(true, Ordering::Release);
        crate::ffi::record_log(format!(
            "MASQUE: IP version {} ({})",
            ip_scan_name(options.ip_scan),
            if options.ip_scan_strict { "setting" } else { "auto" }
        ));
        if options.ip_scan_strict && options.ip_scan.want_v6() && !prober::host_has_ipv6().await {
            MASQUE_V6_ROUTE.store(false, Ordering::Release);
            crate::ffi::record_log(if options.ip_scan.want_v4() {
                "MASQUE: IPv6 fallback: this network has no IPv6 route; using IPv4 only"
            } else {
                "MASQUE: IPv6 fallback: IPv6 picked but this network has no IPv6 route; using IPv4 instead"
            });
        }
    }

    if options.masque_transport == MasqueTransport::H3Experimental {
        return run_experimental_h3(&identity, ech, listen, &lastconn_path, options).await;
    }
    if options.masque_transport == MasqueTransport::H3Stun {
        #[cfg(feature = "pow")]
        return pow_auto::connect_h3_stun(&identity, options, ech.as_deref(), &lastconn_path).await;
        #[cfg(not(feature = "pow"))]
        return Err(AetherError::Other("MASQUE H3 Scout requires the PoW core".into()));
    }
    if use_aether_consumer_h2_pool(options) {
        if let Some(raw) = &options.pow_h2_sni {
            let names = pow_h2_snis(raw)?;
            let result = run_pow_h2(identity, options, &lastconn_path, &names).await;
            if result.is_err() && names.len() > 1 {
                crate::ffi::emit_status("sni_failed", None);
            }
            return result;
        }
    }

    let upstream_h2_pool = use_aether_consumer_h2_pool(options);
    let mut quick_peer: Option<SocketAddr> = None;
    let mut known: Vec<(SocketAddr, &'static str)> = Vec::new();
    let mut seen: HashSet<SocketAddr> = HashSet::new();
    let mut excluded_h2 = HashSet::new();

    if forced.is_none() {
        if let Some(assigned) = std::env::var("AETHER_TEAM_ENDPOINT")
            .ok()
            .and_then(|value| value.parse::<SocketAddr>().ok())
        {
            if seen.insert(assigned) {
                known.push((assigned, "organization"));
            }
        }
        if !upstream_h2_pool && options.endpoint_discovery == EndpointDiscovery::Cache {
            if let Some(cached) = lastconn::load(&lastconn_path) {
                if let Ok(peer) = cached.peer.parse::<SocketAddr>() {
                    if want_quick_reconnect(&cached).await && masque_ip_ok(&peer) && seen.insert(peer) {
                        known.push((peer, "last working"));
                    }
                }
            }
        }
        if let Some(assigned) = assigned_masque_peer(&identity) {
            if masque_ip_ok(&assigned) && seen.insert(assigned) {
                known.push((assigned, "account"));
            }
        }
        if !upstream_h2_pool && options.endpoint_discovery == EndpointDiscovery::Cache {
            for gateway in cached_masque_gateways(options) {
                if seen.insert(gateway) {
                    known.push((gateway, "cached"));
                }
            }
        }

        crate::ffi::record_log(format!(
            "MASQUE start via {} with {} known gateway(s)",
            masque_transport_label(),
            known.len()
        ));

        let prefer_h2 = masque_h2::enabled();
        if prefer_h2 {
            masque_h2::set_preferred(true);
            masque_h2::use_extended_connect(false);
            let saved_limit = match (upstream_h2_pool, options.endpoint_discovery) {
                (true, EndpointDiscovery::Fresh) => 0,
                (true, EndpointDiscovery::Cache) => 1,
                _ => usize::MAX,
            };
            let saved: Vec<SocketAddr> = load_clean_h2(&options.config_path)
                .into_iter()
                .filter(|peer| masque_ip_ok(peer))
                .take(saved_limit)
                .collect();
            prober::reset_identity_rejections();
            if saved.is_empty() {
                if upstream_h2_pool && options.endpoint_discovery == EndpointDiscovery::CleanOnly {
                    return Err(AetherError::Other("no saved clean HTTP/2 addresses".into()));
                }
                crate::ffi::record_log(
                    "Clean HTTP/2 list is empty. Starting the HTTP/2 scan.",
                );
            } else if let Some(peer) =
                dial_saved_h2(&identity, &saved, &options.config_path).await
            {
                quick_peer = Some(peer);
            } else if prober::identity_rejections() > 0 {
                let saved_peers: Vec<(SocketAddr, &'static str)> = saved
                    .iter()
                    .copied()
                    .map(|peer| (peer, "saved clean"))
                    .collect();
                match accept_with_fresh_certificates(
                    &mut identity,
                    options,
                    &saved_peers,
                    options.endpoint_discovery != EndpointDiscovery::CleanOnly,
                    &HashSet::new(),
                )
                .await
                {
                    Ok(peer) => quick_peer = Some(peer),
                    Err(error) => {
                        if options.scan_once {
                            return Err(error);
                        }
                    }
                }
            } else if options.endpoint_discovery == EndpointDiscovery::CleanOnly {
                crate::ffi::record_log(
                    "Every saved address failed. Scan was not started because the mode is saved-only.",
                );
                return Err(AetherError::Other(
                    "saved clean IPs did not answer".into(),
                ));
            } else {
                if upstream_h2_pool {
                    excluded_h2.extend(saved.iter().copied());
                }
                crate::ffi::record_log(
                    "Every saved address failed. Starting the HTTP/2 scan.",
                );
            }
        }
        if !prefer_h2 {
            masque_h2::clear_fallback();
        }
        let port_1701: Vec<(SocketAddr, &'static str)> = [
            "162.159.192.1:1701",
            "162.159.192.2:1701",
            "162.159.193.1:1701",
            "188.114.97.1:1701",
            "188.114.97.6:1701",
            "162.159.199.1:1701",
            "162.159.198.1:1701",
            "162.159.199.2:1701",
            "162.159.198.2:1701",
        ]
        .into_iter()
        .filter_map(|raw| raw.parse::<SocketAddr>().ok())
        .map(|peer| (peer, "known gateway"))
        .collect();
        if prefer_h2 {
            crate::ffi::record_log("HTTP/2 selected; not spending the budget on UDP/1701 first");
        } else {
        crate::ffi::record_log("MASQUE: dialing known gateways on UDP/1701");
        match dial_masque_pass(&identity, &port_1701, options).await {
            PassOutcome::Connected(peer) => {
                crate::ffi::record_log(format!("MASQUE accepted {peer}"));
                quick_peer = Some(peer);
            }
            PassOutcome::IdentityRejected(_) => {
                match accept_with_fresh_certificates(&mut identity, options, &port_1701, false, &HashSet::new())
                    .await
                {
                    Ok(peer) => {
                        crate::ffi::record_log(format!("MASQUE accepted {peer}"));
                        quick_peer = Some(peer);
                    }
                    Err(error) => {
                        if options.scan_once {
                            return Err(error);
                        }
                    }
                }
            }
            PassOutcome::Exhausted => {
                crate::ffi::record_log("MASQUE: no known gateway accepted UDP/1701");
            }
        }
        }
        if quick_peer.is_none() && !prefer_h2 {
            crate::ffi::record_log("MASQUE: UDP/1701 did not answer; trying 188.114.97.6 on TCP/443");
            if let Some(peer) = dial_clean_edge_h2(&identity).await {
                crate::ffi::record_log(format!("MASQUE accepted {peer}"));
                quick_peer = Some(peer);
            }
        }
        if prefer_h2 && quick_peer.is_none() {
            masque_h2::set_preferred(true);
        }

        let mut h3_candidates = known.clone();
        let mut h3_seen = seen.clone();
        let gateway_peers = if masque_h2::enabled() {
            masque_h2_gateway_peers()
        } else {
            masque_gateway_peers()
        };
        let gateway_limit = if masque_h2::enabled() {
            MASQUE_H2_PROBE_LIMIT
        } else {
            MASQUE_H3_PROBE_LIMIT
        };
        for peer in gateway_peers.into_iter().take(gateway_limit) {
            if h3_seen.insert(peer) {
                h3_candidates.push((peer, "masque gateway"));
            }
        }

        let mut identity_rejections = 0u32;
        if quick_peer.is_none() && !upstream_h2_pool {
        match dial_masque_pass(&identity, &h3_candidates, options).await {
            PassOutcome::Connected(peer) => quick_peer = Some(peer),
            PassOutcome::IdentityRejected(count) if count >= IDENTITY_REJECTED_LIMIT => {
                let retry_peers = if masque_h2::enabled() {
                    certificate_retry_peers()
                } else {
                    h3_candidates.clone()
                };
                match accept_with_fresh_certificates(
                    &mut identity,
                    options,
                    &retry_peers,
                    !masque_h2::enabled(),
                    &HashSet::new(),
                )
                .await
                {
                    Ok(peer) => quick_peer = Some(peer),
                    Err(error) => {
                        let unanswered = error.to_string().contains("did not answer");
                        if options.scan_once && !unanswered {
                            return Err(error);
                        }
                    }
                }
            }
            PassOutcome::IdentityRejected(count) => identity_rejections = count,
            PassOutcome::Exhausted => {}
        }

        if quick_peer.is_none() && !masque_h2::enabled() {
            crate::ffi::record_log(
                "HTTP/3 did not accept a known gateway; switching to HTTP/2 with TLS fragmentation",
            );
            enable_restricted_h2();
            for peer in masque_h2_gateway_peers()
                .into_iter()
                .take(MASQUE_H2_PROBE_LIMIT)
            {
                if seen.insert(peer) {
                    known.push((peer, "masque gateway"));
                }
            }

            // Identity rejections carry over from the HTTP/3 pass: a 401/403 on
            // the CONNECT is a property of the certificate, not of the transport.
            match dial_masque_pass_from(&identity, &known, options, identity_rejections).await {
                PassOutcome::Connected(peer) => quick_peer = Some(peer),
                PassOutcome::IdentityRejected(_) => {
                    match accept_with_fresh_certificates(
                        &mut identity,
                        options,
                        &certificate_retry_peers(),
                        false,
                        &HashSet::new(),
                    )
                    .await
                    {
                        Ok(peer) => quick_peer = Some(peer),
                        Err(error) => {
                            if options.scan_once {
                                return Err(error);
                            }
                        }
                    }
                }
                PassOutcome::Exhausted => {}
            }

            if quick_peer.is_none() {
                masque_h2::clear_fallback();
            }
        }
        }
    }

    let mut last_good_peer: Option<SocketAddr> = None;

    loop {
        let peer = if let Some(p) = quick_peer.take() {
            p
        } else {
            let retried = match last_good_peer {
                Some(p) => {
                    log::info!("[*] retrying last known-good gateway {p} before rescanning");
                    if try_known_masque_peer(&identity, p, "last good", options).await {
                        Some(p)
                    } else {
                        log::warn!(
                            "[-] last known-good gateway {p} no longer responds; rescanning"
                        );
                        None
                    }
                }
                None => None,
            };

            match retried {
                Some(p) => p,
                None => match &forced {
                    Some(p) => match p.parse::<SocketAddr>() {
                        Ok(peer) => {
                            log::info!("[+] using forced peer {peer} (probe skipped)");
                            peer
                        }
                        Err(_) => return Err(AetherError::Other(format!("bad peer address {p}"))),
                    },
                    None => match hunt_masque_peer(
                        &identity,
                        options.scan_mode,
                        options.ip_scan,
                        options,
                        &excluded_h2,
                    )
                    .await
                    {
                        Ok(peer) => peer,
                        Err(_) if prober::identity_rejections() > 0 => {
                            let retry_peers = active_certificate_retry_peers(&identity, options);
                            match accept_with_fresh_certificates(
                                &mut identity,
                                options,
                                &retry_peers,
                                options.endpoint_discovery != EndpointDiscovery::CleanOnly,
                                &excluded_h2,
                            )
                            .await
                            {
                                Ok(peer) => peer,
                                Err(error) => {
                                    log::warn!("[-] no usable MASQUE gateway found: {error}");
                                    crate::ffi::record_log(format!(
                                        "No usable MASQUE gateway ({error}); staying on this method"
                                    ));
                                    if options.scan_once {
                                        return Err(error);
                                    }
                                    tokio::time::sleep(masque_reconnect_delay()).await;
                                    continue;
                                }
                            }
                        }
                        Err(e) => {
                            log::warn!(
                                "[-] no usable MASQUE gateway found: {e}; rescanning shortly"
                            );
                            crate::ffi::record_log(format!(
                                "No usable MASQUE gateway ({e}); retrying shortly"
                            ));
                            if options.scan_once {
                                return Err(e);
                            }
                            tokio::time::sleep(masque_reconnect_delay()).await;
                            continue;
                        }
                    },
                },
            }
        };

        log::info!("[+] using cloudflare edge {peer}");

        last_good_peer = Some(peer);

        #[cfg(all(target_os = "android", feature = "pow"))]
        let report_peer_setup = options.masque_transport == MasqueTransport::H2;
        #[cfg(all(target_os = "android", feature = "pow"))]
        if report_peer_setup {
            crate::ffi::emit_status("masque_peer_selected", None);
        }
        #[cfg(all(windows, feature = "pow"))]
        let report_peer_setup = options.masque_transport == MasqueTransport::H2;
        #[cfg(all(windows, feature = "pow"))]
        if report_peer_setup {
            crate::ffi::emit_status("masque_peer_selected", None);
        }
        let tunnel_result = run_masque_tunnel(
            &identity,
            masque_quic_config(&identity, peer, ech.clone(), options),
            listen,
            options,
            forced.is_none().then_some(lastconn_path.as_str()),
            None,
            None,
        )
        .await;
        #[cfg(feature = "pow")]
        if crate::ffi::clear_ready() {
            excluded_h2.clear();
        }
        #[cfg(all(target_os = "android", feature = "pow"))]
        if report_peer_setup {
            crate::ffi::emit_status("masque_peer_released", None);
        }
        #[cfg(all(windows, feature = "pow"))]
        if report_peer_setup {
            crate::ffi::emit_status("masque_peer_released", None);
        }
        if cfg!(feature = "pow")
            && exclude_h2_bad_request(&tunnel_result, masque_h2::h2_peer(peer), &mut excluded_h2)
        {
            forget_clean_h2(&options.config_path, peer);
            last_good_peer = None;
            if forced.is_some() || masque_h2::h2_peer_override().is_some() {
                return tunnel_result;
            }
            let detail = format!(
                "MASQUE H2: CONNECT-IP 400 from {peer} before validation; skipping it for this search"
            );
            crate::ffi::record_log(&detail);
            crate::ffi::emit_status("connecting", Some(detail));
            continue;
        }
        let reconnect_detail = match tunnel_result {
            Ok(()) => "MASQUE tunnel closed; reconnecting".to_string(),
            Err(e) => format!("MASQUE tunnel ended: {e}; reconnecting"),
        };
        log::warn!("[-] {reconnect_detail}");
        crate::ffi::record_log(&reconnect_detail);
        let startup_failed = reconnect_detail.contains("startup timed out")
            || reconnect_detail.contains("before validation");
        let keepalive_dead = reconnect_detail.contains("keepalive PONG");
        if startup_failed || keepalive_dead {
            forget_clean_h2(&options.config_path, peer);
            last_good_peer = None;
            crate::ffi::record_log(format!(
                "Tunnel did not stay up on {peer}. That address is no longer first; scanning for another."
            ));
        }
        if options.scan_once && !startup_failed && !keepalive_dead {
            return Err(AetherError::Other(reconnect_detail));
        }

        crate::ffi::emit_status("connecting", Some(reconnect_detail));

        tokio::time::sleep(masque_reconnect_delay()).await;
    }
}

async fn run_experimental_h3(
    identity: &account::Identity,
    ech: Option<Vec<u8>>,
    listen: SocketAddr,
    lastconn_path: &str,
    options: &StartOptions,
) -> Result<()> {
    if options.tun_fd.is_some() {
        return Err(AetherError::Other(
            "Experimental H3 requires the userspace SOCKS stack".into(),
        ));
    }
    let peers = if let Some(peer) = options.forced_peer {
        vec![peer]
    } else {
        let cached = (options.endpoint_discovery == EndpointDiscovery::Cache)
            .then(|| lastconn::load(lastconn_path))
            .flatten()
            .and_then(|last| last.peer.parse().ok());
        let v6_seeds = prober::MASQUE_SEEDS_V6
            .iter()
            .filter_map(|ip| ip.parse::<Ipv6Addr>().ok())
            .map(|ip| SocketAddr::new(ip.into(), consts::QUIC_PORT));
        let mut seen = HashSet::new();
        let observed_peer: SocketAddr = "162.159.198.2:1701".parse().unwrap();
        cached
            .into_iter()
            .chain([observed_peer])
            .chain(assigned_masque_peer(identity))
            .chain(v6_seeds.filter(|_| options.ip_scan.want_v6()))
            .chain(masque_gateway_peers())
            .filter(|peer| masque_ip_ok(peer) && seen.insert(*peer))
            .take(MASQUE_H3_PROBE_LIMIT)
            .collect()
    };

    for peer in peers {
        h3_diagnostic(format!("{peer} native QUIC/UDP attempt"));
        let result = run_masque_tunnel(
            identity,
            masque_quic_config(identity, peer, ech.clone(), options),
            listen,
            options,
            options.forced_peer.is_none().then_some(lastconn_path),
            None,
            None,
        )
        .await;
        if crate::ffi::clear_ready() {
            return result;
        }
        if let Err(error) = result {
            h3_diagnostic(format!("{peer} failed: {error}"));
        }
    }
    Err(AetherError::Other(
        "No native HTTP/3 gateway passed payload validation; see H3 diagnostics".into(),
    ))
}

pub(crate) fn h3_diagnostic(message: impl std::fmt::Display) {
    let line = format!("H3 diagnostic: {message}");
    log::info!("{line}");
    crate::ffi::record_log(line);
}

pub struct ScanTunnel<S> {
    pub stack: S,
    pub task: TunnelExit,
    _control: tokio::sync::mpsc::Sender<quic::Control>,
}

impl<S> Drop for ScanTunnel<S> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

const SCAN_TUNNEL_STARTUP: Duration = Duration::from_secs(12);

async fn start_scan_tunnel<S>(
    stack: S,
    control: tokio::sync::mpsc::Sender<quic::Control>,
    ready_rx: tokio::sync::oneshot::Receiver<()>,
    run: impl std::future::Future<Output = Result<()>> + Send + 'static,
) -> Result<ScanTunnel<S>> {
    start_scan_tunnel_within(stack, control, ready_rx, SCAN_TUNNEL_STARTUP, run).await
}

async fn start_scan_tunnel_within<S>(
    stack: S,
    control: tokio::sync::mpsc::Sender<quic::Control>,
    ready_rx: tokio::sync::oneshot::Receiver<()>,
    startup: Duration,
    run: impl std::future::Future<Output = Result<()>> + Send + 'static,
) -> Result<ScanTunnel<S>> {
    let mut running = ScanTunnel {
        stack,
        _control: control,
        task: tokio::spawn(run),
    };
    tokio::select! {
        result = &mut running.task => join_outcome("candidate tunnel", result)?,
        result = tokio::time::timeout(startup, ready_rx) => {
            if result.map_err(|_| AetherError::Masque("candidate startup timed out".into()))?.is_err() {
                join_outcome("candidate tunnel", (&mut running.task).await)?;
            }
        }
    }
    Ok(running)
}

pub async fn open_scan_carrier(
    identity: &account::Identity,
    peer: SocketAddr,
    trace: Option<std::sync::Arc<masque_h2::CarrierStartupTrace>>,
) -> Result<ScanTunnel<crate::h3_carrier::Carrier>> {
    open_scan_carrier_cached(identity, peer, trace, &tls::CarrierVerifier::new(), None).await
}

pub async fn open_scan_carrier_cached(
    identity: &account::Identity,
    peer: SocketAddr,
    trace: Option<std::sync::Arc<masque_h2::CarrierStartupTrace>>,
    verifier: &tls::CarrierVerifier,
    sni: Option<&str>,
) -> Result<ScanTunnel<crate::h3_carrier::Carrier>> {
    let mut cfg = saved_h2_config(identity, peer);
    if let Some(name) = sni {
        cfg.sni = name.to_owned();
    }
    cfg.pin_endpoint = true;
    cfg.expected_pins = consts::MASQUE_PINS.iter().map(|pin| pin.to_vec()).collect();
    match tls::authenticate_h2_carrier(peer, &cfg.sni, &cfg.cert_pem, &cfg.key_pem, verifier).await {
        Ok(pin) => cfg.expected_pins.push(pin.to_vec()),
        Err(error) => log::debug!("H2 carrier {peer} Web PKI: {error}"),
    }
    let (channels, internals) = quic::channels();
    let (addr_tx, addr_rx) = tokio::sync::mpsc::channel(8);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let carrier =
        crate::h3_carrier::Carrier::new(&identity.ipv4, &identity.ipv6, channels.outbound_tx);
    let receiver = carrier.clone();
    let run = async move {
        tokio::select! {
            biased;
            result = masque_h2::run_with_readiness(cfg, internals, Some(addr_tx), Some(ready_tx), false, trace.as_deref()) => result,
            result = receiver.receive(channels.inbound_rx, addr_rx) => result,
        }
    };
    start_scan_tunnel(carrier, channels.ctrl_tx, ready_rx, run).await
}

#[cfg(feature = "direct-support")]
pub async fn open_h3_carrier(
    identity: &account::Identity,
    peer: SocketAddr,
    options: &StartOptions,
    scout: bool,
) -> Result<ScanTunnel<crate::h3_carrier::Carrier>> {
    let mut cfg = masque_quic_config(identity, peer, None, options);
    cfg.stun_opener = scout;
    cfg.quiet = true;
    let (channels, internals) = quic::channels();
    let (addr_tx, addr_rx) = tokio::sync::mpsc::channel(8);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let carrier = crate::h3_carrier::Carrier::new(&identity.ipv4, &identity.ipv6, channels.outbound_tx);
    let receiver = carrier.clone();
    let run = async move {
        tokio::select! {
            biased;
            result = quic::run_unpublished(cfg, internals, addr_tx, ready_tx) => result,
            result = receiver.receive(channels.inbound_rx, addr_rx) => result,
        }
    };
    start_scan_tunnel(carrier, channels.ctrl_tx, ready_rx, run).await
}

async fn score_scan_inner(
    identity: &account::Identity,
    options: &StartOptions,
    peer: SocketAddr,
    carrier: &crate::h3_carrier::Carrier,
) -> Result<(
    crate::tunnelping::WebPayloadScore,
    ScanTunnel<netstack::StackHandle>,
)> {
    let mut cfg = masque_quic_config(identity, peer, None, options);
    cfg.quiet = true;
    let (channels, internals) = quic::channels();
    let stack = netstack::spawn(
        &identity.ipv4,
        &identity.ipv6,
        TUNNEL_MTU,
        channels.inbound_rx,
        channels.outbound_tx,
    )?;
    let (addr_tx, mut addr_rx) = tokio::sync::mpsc::channel::<quic::AssignedAddr>(8);
    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
    let mut v4 = identity
        .ipv4
        .split('/')
        .next()
        .and_then(|ip| ip.parse().ok())
        .map(|ip| (ip, 32));
    let mut v6 = identity
        .ipv6
        .split('/')
        .next()
        .and_then(|ip| ip.parse().ok())
        .map(|ip| (ip, 128));
    let address_stack = stack.clone();
    let addresses = async move {
        while let Some(address) = addr_rx.recv().await {
            match address.ip {
                IpAddr::V4(ip) => v4 = Some((ip, address.prefix)),
                IpAddr::V6(ip) => v6 = Some((ip, address.prefix)),
            }
            address_stack.set_addrs(v4, v6).await?;
        }
        Ok(())
    };
    let carrier = carrier.clone();
    let run = async move {
        tokio::select! {
            biased;
            result = quic::run_with_carrier(cfg, internals, Some(addr_tx), Some(ready_tx), Some(carrier)) => result,
            result = addresses => result,
        }
    };
    let mut inner = start_scan_tunnel(stack, channels.ctrl_tx, ready_rx, run).await?;
    let score = tokio::select! {
        score = crate::tunnelping::validate_h3_payload(&inner.stack, peer) => score?,
        result = &mut inner.task => {
            return Err(AetherError::Masque(format!("inner H3 ended during payload validation: {result:?}")));
        }
    };
    Ok((score, inner))
}

pub fn unique_scan_peers(peers: impl IntoIterator<Item = SocketAddr>, ip: IpScan) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    peers
        .into_iter()
        .filter(|peer| {
            (if peer.is_ipv4() {
                ip.want_v4()
            } else {
                ip.want_v6()
            }) && seen.insert(*peer)
        })
        .collect()
}

async fn run_h3_over_h2(options: &StartOptions) -> Result<()> {
    if options.tun_fd.is_some()
        || !options.listen.ip().is_loopback()
        || options.http_proxy.is_some()
        || options.route_direct.is_some()
        || options.routes_file.is_some()
        || options.gateway
    {
        return Err(AetherError::Other(
            "H3 over H2 requires loopback SOCKS without direct routes or a gateway proxy".into(),
        ));
    }

    let config_path = masque_config_path(options);
    let identity = load_or_provision_masque(&config_path, false).await?;
    let outer_identity = match &options.h2_carrier_config {
        Some(path) => load_or_provision_masque(path, false).await?,
        None => identity.clone(),
    };
    let use_cache = options.endpoint_discovery != EndpointDiscovery::Fresh;
    let clean_carriers = if use_cache {
        load_clean_h2(&config_path)
    } else {
        Vec::new()
    };
    let (budget, comparison_window, inner_budget, comparison_count) = match options.scan_mode {
        ScanMode::Turbo => (72, 4, 18, 2),
        ScanMode::Balanced => (100, 7, 24, 3),
        ScanMode::Thorough | ScanMode::Stealth | ScanMode::Ironclad => (155, 12, 31, 5),
    };
    let h2_peers = if let Some(peer) = options.h2_carrier_peer {
        vec![peer]
    } else {
        let family = if prober::host_has_ipv6().await {
            IpScan::Both
        } else {
            IpScan::V4
        };
        let assigned = assigned_masque_peer(&outer_identity)
            .map(|peer| SocketAddr::new(peer.ip(), consts::QUIC_PORT));
        let generated = (options.endpoint_discovery != EndpointDiscovery::CleanOnly)
            .then(|| prober::masque_scan_peers(options.scan_mode, &[consts::QUIC_PORT], family));
        let include_assigned = options.endpoint_discovery != EndpointDiscovery::CleanOnly;
        unique_scan_peers(
            clean_carriers
                .into_iter()
                .chain(assigned.filter(|_| include_assigned))
                .chain(generated.into_iter().flatten()),
            family,
        )
    };
    let h3_peers = if let Some(peer) = options.forced_peer {
        vec![peer]
    } else {
        let mut ports = prober::MASQUE_ALT_PORTS.to_vec();
        ports.extend(
            prober::MASQUE_PORTS
                .iter()
                .copied()
                .filter(|port| !prober::MASQUE_ALT_PORTS.contains(port)),
        );
        let assigned =
            assigned_masque_peer(&identity).map(|peer| SocketAddr::new(peer.ip(), ports[0]));
        let cached = if use_cache {
            cached_masque_gateways(options)
        } else {
            Vec::new()
        };
        unique_scan_peers(
            assigned
                .into_iter()
                .chain(cached)
                .chain(prober::masque_scan_peers(
                    options.scan_mode,
                    &ports,
                    options.ip_scan,
                )),
            options.ip_scan,
        )
    };
    let deadline = tokio::time::Instant::now() + Duration::from_secs(budget);
    h3_diagnostic(format!(
        "Encapsulated H3 scan ({})",
        options.scan_mode.label()
    ));
    for batch in h2_peers.chunks(3) {
        crate::ffi::record_log("H3 New Method: Scanning IP addresses");
        let carriers = futures::stream::iter(batch.iter().copied().map(|peer| {
            let outer_identity = &outer_identity;
            async move {
                match open_scan_carrier(outer_identity, peer, None).await {
                    Ok(carrier) => Some((peer, carrier)),
                    Err(error) => {
                        log::debug!("H2 carrier {peer} rejected: {error}");
                        None
                    }
                }
            }
        }))
        .buffer_unordered(3)
        .filter_map(std::future::ready)
        .collect::<Vec<_>>();
        let Ok(mut carriers) = tokio::time::timeout_at(deadline, carriers).await else {
            break;
        };
        if carriers.is_empty() {
            continue;
        }

        crate::ffi::record_log("H3 New Method: Testing tunnel traffic");
        let carrier_refs = &carriers;
        let peer_refs = &h3_peers;
        let mut attempts = futures::stream::iter((0..h3_peers.len()).flat_map(|offset| {
            let identity = &identity;
            carrier_refs
                .iter()
                .enumerate()
                .map(move |(index, (_, carrier))| async move {
                    let peer = peer_refs[(offset + index) % peer_refs.len()];
                    (
                        index,
                        peer,
                        score_scan_inner(identity, options, peer, &carrier.stack).await,
                    )
                })
        }))
        .buffer_unordered(3);
        let mut compare_until =
            deadline.min(tokio::time::Instant::now() + Duration::from_secs(inner_budget));
        let mut qualified = Vec::new();
        let mut qualified_ips = HashSet::new();
        while let Ok(Some((index, peer, result))) =
            tokio::time::timeout_at(compare_until, attempts.next()).await
        {
            match result {
                Ok((score, inner)) => {
                    h3_diagnostic(format!(
                        "{peer} via {} passed {}/3, median {} ms",
                        carriers[index].0,
                        score.replies,
                        score.median_rtt.0.as_millis(),
                    ));
                    if qualified.is_empty() {
                        crate::ffi::record_log("H3 New Method: Comparing responsive IPs");
                        compare_until = deadline.min(
                            tokio::time::Instant::now() + Duration::from_secs(comparison_window),
                        );
                    }
                    qualified.push((score, index, peer, inner));
                    qualified_ips.insert(peer.ip());
                    if qualified_ips.len() >= comparison_count {
                        break;
                    }
                }
                Err(error) => log::debug!("encapsulated H3 peer {peer} rejected: {error}"),
            }
        }
        drop(attempts);
        qualified.sort_by_key(|entry| std::cmp::Reverse(entry.0));
        let winner = qualified.into_iter().find(|(_, index, _, inner)| {
            !inner.task.is_finished() && !carriers[*index].1.task.is_finished()
        });
        if let Some((score, index, inner_peer, mut inner)) = winner {
            let (carrier_peer, mut carrier) = carriers.swap_remove(index);
            drop(carriers);
            h3_diagnostic(format!(
                "{inner_peer} C validated on encapsulated H3 over H2 via {carrier_peer}"
            ));
            crate::ffi::record_log(format!(
                "H3 New Method: Selected IP {} · {} ms",
                inner_peer.ip(),
                score.median_rtt.0.as_millis()
            ));
            crate::ffi::mark_ready();
            return tokio::select! {
                result = &mut carrier.task => join_outcome("H2 carrier", result),
                result = &mut inner.task => join_outcome("inner H3 tunnel", result),
                result = socks::serve(options.listen, inner.stack.clone()) => result,
            };
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }
    crate::ffi::record_log("H3 New Method: No usable IP found");
    Err(AetherError::Masque(
        "No encapsulated H3 path passed the payload scan".into(),
    ))
}

fn masque_quic_config(
    identity: &account::Identity,
    peer: SocketAddr,
    ech: Option<Vec<u8>>,
    options: &StartOptions,
) -> quic::TunnelConfig {
    quic::TunnelConfig {
        peer,
        sni: consts::CONNECT_SNI.to_string(),
        authority: quic::default_authority().to_string(),
        path: quic::default_path().to_string(),
        cert_pem: identity.cert_pem.clone(),
        key_pem: identity.key_pem.clone(),
        ech_config_list: ech,
        noize: noize_config(options.masque_profile()),
        tls_curve_preset: options.tls_curve_preset,
        local_ipv4: parse_local_v4(&identity.ipv4),
        quiet: false,
        experimental_h3: options.masque_transport.verifies_h3_payload(),
        stun_opener: options.masque_transport == MasqueTransport::H3Stun,
    }
}

fn sync_masque_addresses(
    identity: &account::Identity,
    stack: netstack::StackHandle,
    mut addresses: tokio::sync::mpsc::Receiver<quic::AssignedAddr>,
) -> impl std::future::Future<Output = Result<()>> + Send + 'static {
    let mut v4 = identity.ipv4.split('/').next().and_then(|ip| ip.parse().ok()).map(|ip| (ip, 32));
    let mut v6 = identity.ipv6.split('/').next().and_then(|ip| ip.parse().ok()).map(|ip| (ip, 128));
    async move {
        while let Some(address) = addresses.recv().await {
            match address.ip {
                IpAddr::V4(ip) => v4 = Some((ip, address.prefix)),
                IpAddr::V6(ip) => v6 = Some((ip, address.prefix)),
            }
            stack.set_addrs(v4, v6).await?;
        }
        Ok(())
    }
}

async fn run_masque_tunnel(
    identity: &account::Identity,
    cfg: quic::TunnelConfig,
    listen: SocketAddr,
    options: &StartOptions,
    lastconn_path: Option<&str>,
    pow_h2_sni: Option<&str>,
    next_route: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<()> {
    let peer = cfg.peer;
    let experimental_h3 = cfg.experimental_h3;
    let stun_opener = cfg.stun_opener;
    let ranked = next_route.is_some();
    let auto_sni = pow_h2_sni.filter(|_| !ranked && cfg!(feature = "pow") && options.tun_fd.is_none()
        && options.pow_h2_sni.as_deref().is_some_and(|s| s.trim().trim_end_matches('.').eq_ignore_ascii_case("auto")));
    let (chans, internals) = quic::channels();

    let quic::Channels {
        outbound_tx,
        inbound_rx,
        ctrl_tx,
    } = chans;

    let _ctrl = ctrl_tx;

    let (addr_tx, mut addr_rx) = tokio::sync::mpsc::channel::<quic::AssignedAddr>(8);
    let mut http_task = None;
    let mut probe_stack = None;
    let local_task = if let Some(fd) = options.tun_fd {
        tokio::spawn(async move { while addr_rx.recv().await.is_some() {} });
        log::info!("[+] Android TUN bridge active");
        tokio::spawn(tun::bridge(
            fd,
            parse_local_v4(&identity.ipv4),
            inbound_rx,
            outbound_tx,
        ))
    } else {
        let stack = netstack::spawn(
            &identity.ipv4,
            &identity.ipv6,
            TUNNEL_MTU,
            inbound_rx,
            outbound_tx,
        )?;
        if ranked || experimental_h3 || stun_opener || auto_sni.is_some() {
            probe_stack = Some(stack.clone());
        }
        let addresses = sync_masque_addresses(identity, stack.clone(), addr_rx);
        tokio::spawn(async move {
            if let Err(e) = addresses.await {
                log::warn!("[-] failed to sync edge address into netstack: {e}");
            }
        });
        http_task = spawn_http_proxy(&stack, options);
        tokio::spawn(async move {
            log::info!("[+] socks5 server listening on {listen}");
            socks::serve(listen, stack).await
        })
    };

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();

    let use_h2 = !experimental_h3 && !stun_opener && masque_h2::enabled();
    let mut tunnel_task = if use_h2 {
        let h2cfg = masque_h2::H2TunnelConfig {
            peer: masque_h2::h2_peer(peer),
            sni: pow_h2_sni.unwrap_or(consts::L4_CONNECT_SNI).to_owned(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: identity.cert_pem.clone(),
            key_pem: identity.key_pem.clone(),
            local_ipv4: parse_local_v4(&identity.ipv4),
            quiet: false,
            pin_endpoint: false,
            expected_pins: Vec::new(),
        };
        log::info!("[+] MASQUE transport: HTTP/2 (TCP) to {}", h2cfg.peer);
        tokio::spawn(masque_h2::run_with_readiness(
            h2cfg,
            internals,
            Some(addr_tx),
            Some(ready_tx),
            !ranked && auto_sni.is_none(),
            None,
        ))
    } else {
        let transport = if cfg.stun_opener { "MASQUE H3 Scout" } else { "QUIC" };
        log::info!("[+] MASQUE transport: HTTP/3 ({transport}) to {peer}");
        tokio::spawn(quic::run(cfg, internals, Some(addr_tx), Some(ready_tx)))
    };

    let startup_timeout = if experimental_h3 {
        quic::H3_STAGE_TIMEOUT * 2 + std::time::Duration::from_secs(2)
    } else {
        masque_startup_timeout()
    };
    let result = async {
        match tokio::time::timeout(startup_timeout, ready_rx).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                let message = match (&mut tunnel_task).await {
                    Ok(Ok(())) => "tunnel exited before validation".to_string(),
                    Ok(Err(error @ AetherError::H2ConnectRejected(400))) if cfg!(feature = "pow") => {
                        return Err(error);
                    }
                    Ok(Err(e)) => format!("tunnel failed before validation: {e}"),
                    Err(e) => format!("tunnel task join error: {e}"),
                };
                return Err(AetherError::Other(message));
            }
            Err(_) => {
                return Err(AetherError::Other(format!(
                    "tunnel startup timed out after {startup_timeout:?}"
                )));
            }
        }

        #[cfg(feature = "pow")]
        if let Some(name) = auto_sni {
            let stack = probe_stack.take().ok_or_else(|| AetherError::Other("Missing SNI probe stack".into()))?;
            tokio::select! {
                result = sni_probe::validate_active(&stack, name) => result?,
                result = &mut tunnel_task => return Err(AetherError::Other(format!("Tunnel ended during SNI check: {result:?}"))),
            }
            crate::ffi::mark_ready();
        }
        let validate_web = probe_stack.is_some();
        if let Some(stack) = probe_stack {
            let verify = async {
                if use_h2 {
                    crate::tunnelping::validate_web_payload(&stack, |message| {
                        crate::ffi::record_log(format!("Automatic MASQUE {peer}: {message}"));
                    }).await
                } else {
                    crate::tunnelping::validate_h3_payload(&stack, peer).await
                }
            };
            tokio::select! {
                result = verify => { result?; }
                result = &mut tunnel_task => {
                    return Err(AetherError::Other(format!(
                        "C IP payload: tunnel ended during validation: {result:?}"
                    )));
                }
            }
            if !use_h2 {
                h3_diagnostic(format!("{peer} C validated on native H3"));
            }
        }
        if let Some(path) = lastconn_path {
            lastconn::save(path, &peer.to_string(), options.masque_profile());
        }
        if validate_web {
            #[cfg(feature = "pow")]
            if ranked && use_h2 {
                if let Some(sni) = pow_h2_sni {
                    pow_auto::report_h2(&PowH2Route { peer, sni: sni.to_owned() }, "selected");
                }
            } else if stun_opener {
                pow_auto::report_h3_ready(peer);
            }
            crate::ffi::mark_ready();
        }
        if use_h2 {
            if let Some(sni) = pow_h2_sni {
                remember_pow_h2_route(options, PowH2Route { peer, sni: sni.to_owned() });
                crate::ffi::record_log(format!("MASQUE H2 ready: {peer} with SNI {sni}"));
            } else {
                remember_clean_h2(&options.config_path, peer);
            }
            crate::ffi::record_log(format!("Saved clean HTTP/2 address {peer}"));
        }
        let switch = async {
            if let Some(request) = next_route {
                if request.await.is_ok() {
                    return;
                }
            }
            std::future::pending::<()>().await;
        };
        let finished = tokio::select! {
            result = &mut tunnel_task => result,
            _ = switch => return Err(AetherError::NextMasqueRoute),
        };
        match finished {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(AetherError::Other(format!("tunnel exited: {e}"))),
            Err(e) => Err(AetherError::Other(format!("tunnel task join error: {e}"))),
        }
    }
    .await;
    if !tunnel_task.is_finished() {
        tunnel_task.abort();
        let _ = tunnel_task.await;
    }
    local_task.abort();
    let _ = local_task.await;
    if let Some(task) = http_task {
        task.abort();
        let _ = task.await;
    }
    result
}

fn wg_keepalive_secs() -> u16 {
    std::env::var("AETHER_WG_KEEPALIVE")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&v| v > 0)
        .unwrap_or(5)
}

fn wg_profile_candidates(
    primary: &str,
    manual: Option<&str>,
    retry_fallbacks: bool,
) -> Result<Vec<(String, aethernoize::AetherNoizeConfig)>> {
    if let Some(raw) = manual {
        let config = aethernoize::with_manual(primary, raw).map_err(AetherError::Other)?;
        return Ok(vec![("manual".to_string(), config)]);
    }
    let primary = primary.to_string();
    log::info!("[+] aethernoize primary profile: {primary}");

    let mut names = vec![aethernoize::SESSION_PROFILE.to_string(), primary.clone()];
    if retry_fallbacks {
        for fallback in ["balanced", "aggressive", "light", "off"] {
            if !names.iter().any(|n| n.eq_ignore_ascii_case(fallback)) {
                names.push(fallback.to_string());
            }
        }
    }

    Ok(names
        .into_iter()
        .map(|n| {
            let cfg = aethernoize::from_profile(&n);
            (n, cfg)
        })
        .collect())
}

fn wg_candidates(options: &StartOptions) -> Result<Vec<(String, aethernoize::AetherNoizeConfig)>> {
    let mut candidates = wg_profile_candidates(
        options.wireguard_profile(),
        options.obfuscation_parameters.as_deref(),
        options.retry_obfuscation_profiles,
    )?;
    if options.opener_recipe.is_some() {
        candidates.retain(|(_, profile)| profile.session_form);
    }
    Ok(candidates)
}

fn remembered_wg_form(options: &StartOptions, saved: &str) -> String {
    if options.opener_recipe.is_some() { aethernoize::SESSION_PROFILE } else { saved }.to_string()
}

const SCANNED_SESSION_LIMIT: std::time::Duration = std::time::Duration::from_millis(2_500);

async fn hunt_wg_peer_with_profile(
    identity: &account::Identity,
    mode_str: &str,
    ip: prober::IpScan,
    profile: aethernoize::AetherNoizeConfig,
    data_check: bool,
    excluded: &HashSet<SocketAddr>,
) -> Result<(SocketAddr, Option<wireguard::EstablishedSession>)> {
    let mode = wg_prober::WgScanMode::parse(mode_str);
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let probe = wg_prober::WgProbe {
        private_key: std::sync::Arc::new(private_key),
        peer_public_key: std::sync::Arc::new(peer_public),
        client_id: identity.client_id,
        local_ipv4: identity
            .ipv4
            .parse()
            .map_err(|_| AetherError::Other("invalid ipv4".into()))?,
        aethernoize: profile,
        data_check,
        ports: wireguard::WG_PORTS.to_vec(),
        ip,
        excluded: excluded.clone(),
        keepalive: wg_keepalive_secs(),
        cut_off: Some(Default::default()),
        seen: None,
    };

    let best = wg_prober::hunt_best_wg_endpoint(&probe, mode).await?;
    let peer = SocketAddr::new(best.ip, best.port);
    let session = match best.session {
        Some(session) if data_check => {
            if wireguard::session_answers(&session, probe.local_ipv4, SCANNED_SESSION_LIMIT).await {
                log::info!("[+] the session of the scan with {peer} still answers; keeping it");
                Some(session)
            } else {
                log::info!("[*] the session of the scan with {peer} no longer answers; a new one is needed");
                None
            }
        }
        _ => None,
    };
    Ok((peer, session))
}

type WgPeerFound = (SocketAddr, aethernoize::AetherNoizeConfig, String, Option<wireguard::EstablishedSession>);

const PLAIN_FORM_AFTER: std::time::Duration = std::time::Duration::from_secs(3);

async fn with_head_start<T>(
    first: impl std::future::Future<Output = Result<T>>,
    second: impl std::future::Future<Output = Result<T>>,
    head_start: std::time::Duration,
) -> Result<T> {
    tokio::pin!(first, second);
    if let Ok(result) = tokio::time::timeout(head_start, &mut first).await {
        return match result {
            Ok(found) => Ok(found),
            Err(_) => second.await,
        };
    }
    tokio::select! {
        result = &mut first => match result {
            Ok(found) => Ok(found),
            Err(_) => second.await,
        },
        result = &mut second => match result {
            Ok(found) => Ok(found),
            Err(_) => first.await,
        },
    }
}

async fn hunt_wg_peer(
    identity: &account::Identity,
    candidates: &[(String, aethernoize::AetherNoizeConfig)],
    mode_str: &str,
    ip: prober::IpScan,
    data_check: bool,
    excluded: &HashSet<SocketAddr>,
    plain_worked_last: bool,
) -> Result<WgPeerFound> {
    let (session_form, plain): (Vec<_>, Vec<_>) =
        candidates.iter().cloned().partition(|(_, profile)| profile.session_form);
    let hunt = |candidates| hunt_wg_peer_in_turn(identity, candidates, mode_str, ip, data_check, excluded);
    if session_form.is_empty() {
        return hunt(&plain).await;
    }
    let head_start = if plain_worked_last { std::time::Duration::ZERO } else { PLAIN_FORM_AFTER };
    with_head_start(hunt(&session_form), hunt(&plain), head_start).await
}

async fn hunt_wg_peer_in_turn(
    identity: &account::Identity,
    candidates: &[(String, aethernoize::AetherNoizeConfig)],
    mode_str: &str,
    ip: prober::IpScan,
    data_check: bool,
    excluded: &HashSet<SocketAddr>,
) -> Result<WgPeerFound> {
    let multi = candidates.len() > 1;
    for (name, profile) in candidates {
        log::info!(
            "[*] hunting for a working WireGuard endpoint (handshake + data-plane verification, aethernoize='{name}')"
        );
        match hunt_wg_peer_with_profile(
            identity,
            mode_str,
            ip,
            profile.clone(),
            data_check,
            excluded,
        )
        .await
        {
            Ok((peer, session)) => {
                log::info!(
                    "[+] selected WireGuard endpoint {peer} using aethernoize profile '{name}'"
                );
                return Ok((peer, profile.clone(), name.clone(), session));
            }
            Err(e) => {
                if multi {
                    log::warn!("[-] profile '{name}' found no data-plane endpoint: {e}; trying next profile");
                } else {
                    log::warn!("[-] profile '{name}' found no data-plane endpoint: {e}");
                }
            }
        }
    }
    Err(AetherError::NoCleanEndpoint)
}

fn wg_reconnect_delay() -> std::time::Duration {
    // Zero is ignored for the same reason as the MASQUE delay: it busy-spins.
    let secs = std::env::var("AETHER_WG_RECONNECT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(2);
    std::time::Duration::from_secs(secs)
}

fn wg_endpoint_cooldown() -> std::time::Duration {
    let secs = std::env::var("AETHER_WG_ENDPOINT_COOLDOWN_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(300);
    std::time::Duration::from_secs(secs)
}

fn wg_tunnel_validate_timeout() -> std::time::Duration {
    let secs = std::env::var("AETHER_WG_VALIDATE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(10);
    std::time::Duration::from_secs(secs)
}

async fn verify_lasting_session(
    peer: SocketAddr,
    identity: &account::Identity,
    local_ipv4: std::net::Ipv4Addr,
    profile: &aethernoize::AetherNoizeConfig,
    data_check: bool,
    answer_within: std::time::Duration,
) -> Result<(std::time::Duration, wireguard::EstablishedSession)> {
    let (rtt, session) = wireguard::verify_endpoint_fresh_flows(
        peer,
        identity.private_key_bytes()?,
        identity.peer_public_key_bytes()?,
        identity.client_id,
        local_ipv4,
        profile,
        data_check,
        answer_within,
        wg_tunnel_validate_timeout(),
        Some(wg_keepalive_secs()),
    )
    .await?;
    if data_check && !wireguard::session_endures(&session, local_ipv4).await {
        return Err(AetherError::Other(
            "data-plane: the line dropped everything after the first packets".into(),
        ));
    }
    Ok((rtt, session))
}

async fn run_wireguard(
    identity: account::Identity,
    listen: SocketAddr,
    lastconn_path: String,
    options: &StartOptions,
) -> Result<()> {
    let candidates = wg_candidates(options)?;

    let forced = options.forced_peer.map(|p| p.to_string());

    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;
    let ipv4: std::net::Ipv4Addr = identity
        .ipv4
        .parse()
        .map_err(|_| AetherError::Other("invalid ipv4".into()))?;

    let mut quick: Option<(SocketAddr, aethernoize::AetherNoizeConfig, String)> = None;
    let mut proven: Option<wireguard::EstablishedSession> = None;

    if forced.is_none() {
        if let Some(assigned) = std::env::var("AETHER_TEAM_ENDPOINT")
            .ok()
            .and_then(|value| value.parse::<SocketAddr>().ok())
        {
            log::info!("[*] verifying the endpoint the organization assigned: {assigned}");
            for (name, profile) in &candidates {
                match wireguard::verify_endpoint(
                    assigned,
                    private_key,
                    peer_public,
                    identity.client_id,
                    ipv4,
                    profile,
                    options.wireguard_data_check,
                    std::time::Duration::from_secs(8),
                    None,
                )
                .await
                {
                    Ok(rtt) => {
                        log::info!(
                            "[+] the assigned endpoint {assigned} works with profile '{name}' (rtt {rtt:?}); skipping the scan"
                        );
                        quick = Some((assigned, profile.clone(), name.clone()));
                        break;
                    }
                    Err(e) => {
                        log::debug!(
                            "[-] assigned endpoint {assigned} failed profile '{name}': {e}"
                        );
                    }
                }
            }
            if quick.is_none() {
                log::warn!(
                    "[-] the assigned endpoint {assigned} did not pass validation; falling back to scanning"
                );
            }
        }
    }

    let mut plain_worked_last = false;
    if forced.is_none() && quick.is_none() && options.obfuscation_parameters.is_none() {
        if let Some(cached) = lastconn::load(&lastconn_path) {
            let form = remembered_wg_form(options, &cached.profile);
            plain_worked_last = !aethernoize::from_profile(&form).session_form;
            if let Ok(peer) = cached.peer.parse::<SocketAddr>() {
                if want_quick_reconnect(&cached).await {
                    let profile = aethernoize::from_profile(&form);
                    log::info!("[*] verifying cached WireGuard endpoint {peer} before reuse");
                    match verify_lasting_session(
                        peer,
                        &identity,
                        ipv4,
                        &profile,
                        options.wireguard_data_check,
                        std::time::Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok((rtt, session)) => {
                            log::info!(
                                "[+] cached endpoint {peer} still works (rtt {:?}); skipping scan",
                                rtt
                            );
                            quick = Some((peer, profile, form));
                            proven = Some(session);
                        }
                        Err(e) => {
                            log::warn!(
                                "[-] cached endpoint {peer} no longer works ({e}); scanning fresh"
                            );
                        }
                    }
                }
            }
        }
    }

    let (mode_str, ip) = if forced.is_some() || quick.is_some() {
        (String::new(), prober::IpScan::V4)
    } else {
        (
            options.scan_mode.label().to_string(),
            options.ip_scan,
        )
    };

    let mut last_good: Option<(SocketAddr, aethernoize::AetherNoizeConfig, String)> = None;
    let mut consecutive_fails_on_peer: u32 = 0;
    let mut endpoint_cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
    const MAX_CONSECUTIVE_FAILS: u32 = 2;

    loop {
        let now = Instant::now();
        endpoint_cooldowns.retain(|_, until| *until > now);
        if consecutive_fails_on_peer >= MAX_CONSECUTIVE_FAILS {
            if let Some((peer, _, _)) = last_good.take() {
                let cooldown = wg_endpoint_cooldown();
                endpoint_cooldowns.insert(peer, now + cooldown);
                log::warn!(
                    "[-] endpoint {peer} failed {consecutive_fails_on_peer} times in a row; excluding it for {:?}",
                    cooldown
                );
            }
            consecutive_fails_on_peer = 0;
        }

        let (peer, profile, profile_name) = if let Some(q) = quick.take() {
            q
        } else {
            let retried = match &last_good {
                Some((p, profile, _)) => {
                    log::info!(
                        "[*] retrying last known-good WireGuard endpoint {p} before rescanning"
                    );
                    match verify_lasting_session(
                        *p,
                        &identity,
                        ipv4,
                        profile,
                        options.wireguard_data_check,
                        std::time::Duration::from_secs(6),
                    )
                    .await
                    {
                        Ok((_, session)) => {
                            proven = Some(session);
                            Some(last_good.clone().unwrap())
                        }
                        Err(e) => {
                            log::warn!("[-] last known-good endpoint {p} no longer responds ({e}); rescanning");
                            None
                        }
                    }
                }
                None => None,
            };

            match retried {
                Some(v) => v,
                None => {
                    if let Some(ref p) = forced {
                        let peer: SocketAddr = p
                            .parse()
                            .map_err(|_| AetherError::Other(format!("bad peer address {p}")))?;
                        log::info!("[+] using forced peer {peer} (probe skipped)");

                        let mut chosen = None;
                        for (name, profile) in &candidates {
                            log::info!(
                                "[*] testing forced peer {peer} with aethernoize profile '{name}'"
                            );
                            match wireguard::verify_endpoint(
                                peer,
                                private_key,
                                peer_public,
                                identity.client_id,
                                ipv4,
                                profile,
                                options.wireguard_data_check,
                                std::time::Duration::from_secs(10),
                                None,
                            )
                            .await
                            {
                                Ok(rtt) => {
                                    log::info!(
                                        "[+] profile '{}' passed handshake + data-plane (rtt {:?})",
                                        name,
                                        rtt
                                    );
                                    chosen = Some((peer, profile.clone(), name.clone()));
                                    break;
                                }
                                Err(e) => {
                                    log::warn!("[-] profile '{name}' failed on forced peer: {e}");
                                }
                            }
                        }
                        match chosen {
                            Some(v) => v,
                            None => return Err(AetherError::NoCleanEndpoint),
                        }
                    } else {
                        let excluded: HashSet<SocketAddr> =
                            endpoint_cooldowns.keys().copied().collect();
                        match hunt_wg_peer(
                            &identity,
                            &candidates,
                            &mode_str,
                            ip,
                            options.wireguard_data_check,
                            &excluded,
                            plain_worked_last,
                        )
                        .await
                        {
                            Ok((peer, profile, name, session)) => {
                                proven = session;
                                (peer, profile, name)
                            }
                            Err(e) => {
                                log::warn!("[-] no usable WireGuard endpoint found: {e}; rescanning shortly");
                                if options.scan_once {
                                    return Err(e);
                                }
                                tokio::time::sleep(wg_reconnect_delay()).await;
                                continue;
                            }
                        }
                    }
                }
            }
        };

        log::info!("[+] using cloudflare edge {peer}");

        let is_same_peer_as_before = last_good.as_ref().map(|(p, _, _)| *p) == Some(peer);
        if !is_same_peer_as_before {
            consecutive_fails_on_peer = 0;
        }
        last_good = Some((peer, profile.clone(), profile_name.clone()));

        let reason = match run_wireguard_tunnel(
            identity.clone(),
            peer,
            proven.take(),
            profile,
            listen,
            options,
            forced.is_none().then_some((lastconn_path.as_str(), profile_name.as_str())),
        )
        .await {
            Ok(()) => {
                log::warn!("[-] WireGuard tunnel closed; reconnecting");
                "closed".to_string()
            }
            Err(e) => {
                log::warn!("[-] WireGuard tunnel ended: {e}; reconnecting");
                e.to_string()
            }
        };
        consecutive_fails_on_peer += 1;
        if options.scan_once {
            return Err(wireguard_ended(&reason, &profile_name));
        }

        tokio::time::sleep(wg_reconnect_delay()).await;
    }
}

fn wireguard_ended(reason: &str, profile: &str) -> AetherError {
    let reason = reason.replace("other: ", "");
    AetherError::Other(format!("WireGuard tunnel ended ({profile}): {reason}"))
}

async fn run_wireguard_tunnel(
    identity: account::Identity,
    peer: SocketAddr,
    proven: Option<wireguard::EstablishedSession>,
    aethernoize: aethernoize::AetherNoizeConfig,
    listen: SocketAddr,
    options: &StartOptions,
    lastconn: Option<(&str, &str)>,
) -> Result<()> {
    let ipv4: std::net::Ipv4Addr = identity
        .ipv4
        .parse()
        .map_err(|_| AetherError::Other("invalid ipv4".into()))?;

    let session = if let Some(session) = proven {
        session
    } else {
        log::info!("[*] validating WireGuard tunnel with {peer} (handshake + data-plane) before exposing socks5...");
        let (validation_rtt, session) = verify_lasting_session(
            peer,
            &identity,
            ipv4,
            &aethernoize,
            options.wireguard_data_check,
            wg_tunnel_validate_timeout(),
        )
        .await
        .map_err(|e| AetherError::Other(format!("tunnel failed validation: {e}")))?;
        log::info!("[+] WireGuard endpoint validated in {validation_rtt:?}");
        session
    };

    let ipv6: std::net::Ipv6Addr = identity
        .ipv6
        .parse()
        .map_err(|_| AetherError::Other("invalid ipv6".into()))?;

    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

    let tunnel = wireguard::WgTunnel::from_established(
        session,
        std::sync::Arc::new(aethernoize),
        inbound_tx,
        ipv4,
    );
    let _ = ipv6;
    log::info!("[+] WireGuard live transport ready");

    let mut http_task = None;
    let local_task = if let Some(fd) = options.tun_fd {
        log::info!("[+] Android TUN bridge active");
        tokio::spawn(tun::bridge(fd, ipv4, inbound_rx, outbound_tx))
    } else {
        let stack = netstack::spawn(
            &identity.ipv4,
            &identity.ipv6,
            TUNNEL_MTU,
            inbound_rx,
            outbound_tx,
        )?;
        http_task = spawn_http_proxy(&stack, options);
        tokio::spawn(async move {
            log::info!("[+] socks5 server listening on {listen}");
            socks::serve(listen, stack).await
        })
    };

    crate::ffi::mark_ready();
    if let Some((path, profile)) = lastconn {
        lastconn::save(path, &peer.to_string(), profile);
    }

    let tunnel_result = tunnel.run(outbound_rx).await;
    if let Some(task) = &http_task {
        task.abort();
    }
    local_task.abort();
    let _ = local_task.await;

    match tunnel_result {
        Ok(()) => Ok(()),
        Err(e) => Err(AetherError::Other(format!("wireguard tunnel exited: {e}"))),
    }
}

pub type TunnelExit = tokio::task::JoinHandle<Result<()>>;

fn http_proxy_listen(options: &StartOptions) -> Option<SocketAddr> {
    // The config wins: on Android it is the only channel that exists, because
    // nothing can set an environment variable on our own already-running process.
    if let Some(addr) = options.http_proxy {
        return Some(addr);
    }
    let raw = std::env::var("AETHER_HTTP_PROXY").ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.parse::<SocketAddr>() {
        Ok(addr) => Some(addr),
        Err(_) => {
            log::warn!("[-] ignoring an unparsable http proxy address: {trimmed}");
            None
        }
    }
}

fn spawn_http_proxy(
    stack: &netstack::StackHandle,
    options: &StartOptions,
) -> Option<TunnelExit> {
    let listen = http_proxy_listen(options)?;
    let stack = stack.clone();
    Some(tokio::spawn(async move {
        log::info!("[+] http proxy listening on {listen}");
        socks::serve_http(listen, stack).await
    }))
}

pub async fn establish_wg(
    identity: &account::Identity,
    peer: SocketAddr,
    mtu: usize,
    obfuscate: bool,
    keepalive: u16,
    label: &'static str,
    data_check: bool,
) -> Result<(netstack::StackHandle, TunnelExit)> {
    let private_key = identity.private_key_bytes()?;
    let peer_public = identity.peer_public_key_bytes()?;

    let ipv4: std::net::Ipv4Addr = identity
        .ipv4
        .parse()
        .map_err(|_| AetherError::Other("invalid ipv4".into()))?;

    let profile = if obfuscate {
        aethernoize_config(GOOL_OUTER_PROFILE)
    } else {
        aethernoize::from_profile("off")
    };

    log::info!("[*] [{label}] validating WireGuard tunnel with {peer} (handshake + data-plane)...");
    let (_, session) = wireguard::verify_endpoint_keep_session(
        peer,
        private_key,
        peer_public,
        identity.client_id,
        ipv4,
        &profile,
        data_check,
        wg_tunnel_validate_timeout(),
        Some(keepalive),
    )
    .await
    .map_err(|e| AetherError::Other(format!("[{label}] tunnel failed validation: {e}")))?;
    if wireguard::DIRECT_CORE {
        log::info!("[+] [{label}] WireGuard handshake complete; starting HTTPS validation");
    } else {
        log::info!("[+] [{label}] wireguard tunnel validated (end-to-end data confirmed)");
    }

    let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
    let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

    let verified_mtu = if wireguard::DIRECT_CORE { session.verified_ipv4_mtu.or(Some(800)) } else { None };
    let tunnel = wireguard::WgTunnel::from_established(
        session,
        std::sync::Arc::new(profile),
        inbound_tx,
        ipv4,
    );
    let stack = netstack::spawn_with_ipv4_mtu(&identity.ipv4, &identity.ipv6, mtu, inbound_rx, outbound_tx, verified_mtu)?;

    let exit = tokio::spawn(async move {
        match tunnel.run(outbound_rx).await {
            Ok(()) => {
                log::warn!("[-] [{label}] wireguard tunnel closed");
                Ok(())
            }
            Err(e) => {
                log::warn!("[-] [{label}] wireguard tunnel exited: {e}");
                Err(AetherError::Other(format!("[{label}] {e}")))
            }
        }
    });

    Ok((stack, exit))
}

pub struct ForwarderGuard(pub Vec<tokio::task::AbortHandle>);

impl Drop for ForwarderGuard {
    fn drop(&mut self) {
        for handle in self.0.drain(..) {
            handle.abort();
        }
    }
}

async fn spawn_udp_forwarder(
    outer: &netstack::StackHandle,
    remote: SocketAddr,
) -> Result<(SocketAddr, ForwarderGuard)> {
    let sock = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = sock.local_addr()?;

    let udp = outer.open_udp().await?;
    let (udp_tx, mut udp_rx) = udp.into_split();

    let inner_peer: std::sync::Arc<tokio::sync::Mutex<Option<SocketAddr>>> =
        std::sync::Arc::new(tokio::sync::Mutex::new(None));

    let up_sock = sock.clone();
    let up_peer = inner_peer.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            match up_sock.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    if *up_peer.lock().await.get_or_insert(from) != from {
                        continue;
                    }
                    if udp_tx.send_to(remote, buf[..n].to_vec()).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });

    let down_sock = sock.clone();
    let down_peer = inner_peer.clone();
    let down_task = tokio::spawn(async move {
        while let Some((src, data)) = udp_rx.recv().await {
            if src != remote {
                continue;
            }
            let dst = *down_peer.lock().await;
            if let Some(dst) = dst {
                let _ = down_sock.send_to(&data, dst).await;
            }
        }
    });

    let guard = ForwarderGuard(vec![up_task.abort_handle(), down_task.abort_handle()]);

    Ok((local, guard))
}

async fn run_gool(
    primary: account::Identity,
    secondary: account::Identity,
    listen: SocketAddr,
    lastconn_path: String,
    options: &StartOptions,
) -> Result<()> {
    let mut last_peer: Option<SocketAddr> = None;
    let mut consecutive_fails: u32 = 0;
    const MAX_CONSECUTIVE_FAILS: u32 = 2;

    let mut cached_peer = if options.forced_peer.is_none() {
        load_cached_gool_peer(&lastconn_path, &primary, options).await
    } else {
        None
    };

    loop {
        let peer = if consecutive_fails < MAX_CONSECUTIVE_FAILS {
            if let Some(p) = last_peer.or(cached_peer) {
                Some(p)
            } else {
                None
            }
        } else {
            if let Some(p) = last_peer {
                log::warn!(
                    "[-] outer endpoint {p} failed {consecutive_fails} times in a row; blacklisting and rescanning"
                );
            }
            // A blacklisted peer must not come back via the cache on the next
            // iteration of this loop.
            cached_peer = None;
            None
        };

        let peer = match peer {
            Some(p) => p,
            None => {
                let p = match select_peer(&primary, Protocol::WireGuard, options).await {
                    Ok(p) => p,
                    Err(e) => {
                        log::warn!(
                            "[-] no usable outer WARP endpoint found: {e}; rescanning shortly"
                        );
                        if options.scan_once {
                            return Err(e);
                        }
                        tokio::time::sleep(wg_reconnect_delay()).await;
                        continue;
                    }
                };
                consecutive_fails = 0;
                p
            }
        };

        log::info!("[+] using cloudflare edge {peer} (outer)");
        last_peer = Some(peer);

        match run_warp_in_warp(
            primary.clone(),
            secondary.clone(),
            peer,
            listen,
            options,
            options.forced_peer.is_none().then_some(lastconn_path.as_str()),
        )
        .await {
            Ok(()) => log::warn!("[-] gool tunnel closed; reconnecting"),
            Err(e) => log::warn!("[-] gool tunnel ended: {e}; reconnecting"),
        }
        if options.scan_once {
            return Err(AetherError::Other("gool tunnel ended".into()));
        }
        consecutive_fails += 1;

        tokio::time::sleep(wg_reconnect_delay()).await;
    }
}

async fn load_cached_gool_peer(
    lastconn_path: &str,
    primary: &account::Identity,
    options: &StartOptions,
) -> Option<SocketAddr> {
    let cached = lastconn::load(lastconn_path)?;
    let peer = cached.peer.parse::<SocketAddr>().ok()?;

    if !want_quick_reconnect(&cached).await {
        return None;
    }

    let private_key = primary.private_key_bytes().ok()?;
    let peer_public = primary.peer_public_key_bytes().ok()?;
    let ipv4: std::net::Ipv4Addr = primary.ipv4.parse().ok()?;

    log::info!("[*] verifying cached outer WARP endpoint {peer} before reuse");
    crate::ffi::record_log(format!("Checking last working gateway {peer}"));

    let profile = aethernoize_config(GOOL_OUTER_PROFILE);

    match wireguard::verify_endpoint(
        peer,
        private_key,
        peer_public,
        primary.client_id,
        ipv4,
        &profile,
        options.wireguard_data_check,
        std::time::Duration::from_secs(6),
        None,
    )
    .await
    {
        Ok(rtt) => {
            log::info!("[+] cached outer endpoint {peer} still works (rtt {rtt:?}); skipping scan");
            crate::ffi::record_log(format!("Reusing gateway {peer} — scan skipped"));
            Some(peer)
        }
        Err(e) => {
            log::warn!("[-] cached outer endpoint {peer} no longer works ({e}); scanning fresh");
            crate::ffi::record_log("Last gateway is gone; scanning for a new one");
            None
        }
    }
}

async fn run_warp_in_warp(
    primary: account::Identity,
    secondary: account::Identity,
    peer: SocketAddr,
    listen: SocketAddr,
    options: &StartOptions,
    lastconn_path: Option<&str>,
) -> Result<()> {
    log::info!("[*] establishing outer WARP tunnel to {peer}...");
    let (outer_stack, mut outer_exit) = establish_wg(
        &primary,
        peer,
        TUNNEL_MTU,
        true,
        5,
        "outer",
        options.wireguard_data_check,
    )
    .await?;

    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;

    let (forwarder, _forwarder_guard) = spawn_udp_forwarder(&outer_stack, peer).await?;
    log::info!("[+] inner endpoint tunneled through outer warp via {forwarder}");

    log::info!("[*] establishing inner WARP tunnel (warp-in-warp)...");
    let mut http_task = None;
    let (mut inner_exit, mut local_task): (TunnelExit, TunnelExit) = if let Some(fd) =
        options.tun_fd
    {
        log::info!("[+] Android TUN bridge active for inner WARP tunnel");
        let secondary_private_key = secondary.private_key_bytes()?;
        let secondary_peer_public = secondary.peer_public_key_bytes()?;
        let secondary_ipv4: std::net::Ipv4Addr = secondary
            .ipv4
            .parse()
            .map_err(|_| AetherError::Other("invalid ipv4".into()))?;

        let profile = aethernoize::from_profile("off");
        log::info!(
            "[*] [inner] validating WireGuard tunnel with {forwarder} (handshake + data-plane)..."
        );
        let (_, session) = wireguard::verify_endpoint_keep_session(
            forwarder,
            secondary_private_key,
            secondary_peer_public,
            secondary.client_id,
            secondary_ipv4,
            &profile,
            options.wireguard_data_check,
            wg_tunnel_validate_timeout(),
            Some(20),
        )
        .await
        .map_err(|e| AetherError::Other(format!("[inner] tunnel failed validation: {e}")))?;
        log::info!("[+] [inner] wireguard tunnel validated (end-to-end data confirmed)");

        let (outbound_tx, outbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());
        let (inbound_tx, inbound_rx) = tokio::sync::mpsc::channel(sysprofile::channel_capacity());

        let tunnel = wireguard::WgTunnel::from_established(
            session,
            std::sync::Arc::new(profile),
            inbound_tx,
            secondary_ipv4,
        );

        let inner_exit = tokio::spawn(async move {
            tunnel
                .run(outbound_rx)
                .await
                .map_err(|e| AetherError::Other(format!("[inner] {e}")))
        });
        let local_task =
            tokio::spawn(tun::bridge(fd, secondary_ipv4, inbound_rx, outbound_tx));
        (inner_exit, local_task)
    } else {
        let (inner_stack, inner_exit) = establish_wg(
            &secondary,
            forwarder,
            INNER_MTU,
            false,
            20,
            "inner",
            options.wireguard_data_check,
        )
        .await?;
        log::info!("[+] socks5 server listening on {listen}");
        http_task = spawn_http_proxy(&inner_stack, options);
        let local_task = tokio::spawn(async move { socks::serve(listen, inner_stack).await });
        (inner_exit, local_task)
    };

    crate::ffi::mark_ready();
    if let Some(path) = lastconn_path {
        lastconn::save(path, &peer.to_string(), GOOL_OUTER_PROFILE);
    }

    let outcome = tokio::select! {
        result = &mut outer_exit => join_outcome("outer wireguard tunnel", result),
        result = &mut inner_exit => join_outcome("inner wireguard tunnel", result),
        result = &mut local_task => join_outcome("local tunnel bridge", result),
    };

    if let Some(task) = &http_task {
        task.abort();
    }
    outer_exit.abort();
    inner_exit.abort();
    local_task.abort();

    let _ = outer_exit.await;
    let _ = inner_exit.await;
    let _ = local_task.await;

    drop(outer_stack);

    outcome
}

pub fn join_outcome(
    what: &str,
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Result<()> {
    match result {
        Ok(Ok(())) => Err(AetherError::Other(format!("{what} stopped"))),
        Ok(Err(e)) => Err(e),
        Err(e) if e.is_cancelled() => Err(AetherError::Other(format!("{what} was cancelled"))),
        Err(e) => Err(AetherError::Other(format!("{what} panicked: {e}"))),
    }
}

/// PSIPHON mode: bridge Android TUN → upstream SOCKS5 proxy (tun2socks).
async fn run_psiphon(
    upstream: &str,
    _listen: SocketAddr,
    options: &StartOptions,
) -> Result<()> {
    let upstream_addr: SocketAddr = upstream
        .parse()
        .map_err(|e| AetherError::Other(format!("invalid upstream proxy {upstream}: {e}")))?;

    let tun_fd = options.tun_fd
        .ok_or_else(|| AetherError::Other("psiphon mode requires a TUN fd".into()))?;

    log::info!("[+] PSIPHON tun2socks: TUN fd={tun_fd} → upstream SOCKS5 {upstream_addr}");
    crate::ffi::emit_status("connected", None);

    crate::socks_upstream::serve(upstream_addr, tun_fd).await
}

async fn prompt_line(prompt: &str) -> Option<String> {
    use std::io::IsTerminal;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    if !std::io::stdin().is_terminal() {
        return None;
    }

    let mut stdout = tokio::io::stdout();
    let _ = stdout.write_all(prompt.as_bytes()).await;
    let _ = stdout.flush().await;

    let mut line = String::new();
    let mut reader = BufReader::new(tokio::io::stdin());
    match reader.read_line(&mut line).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim().to_string()),
    }
}

const SCAN_MODE_PROMPT: &str = "\nScan mode:\n  [1] turbo     (fast, first hit)\n  [2] balanced  (default)\n  [3] thorough  (deep, best ping)\n  [4] stealth   (quiet, patient)\n  [5] ironclad  (real tunnel + real HTTP check per candidate, guaranteed working)\nChoose [1-5] (default 2): ";

async fn select_scan_mode() -> prober::ScanMode {
    if let Ok(v) = std::env::var("AETHER_SCAN") {
        return prober::ScanMode::parse(&v);
    }

    let answer = prompt_line(SCAN_MODE_PROMPT).await;

    match answer.as_deref() {
        Some("1") => prober::ScanMode::Turbo,
        Some("3") => prober::ScanMode::Thorough,
        Some("4") => prober::ScanMode::Stealth,
        Some("5") => prober::ScanMode::Ironclad,
        _ => prober::ScanMode::Balanced,
    }
}

async fn select_scan_mode_str() -> String {
    if let Ok(v) = std::env::var("AETHER_SCAN") {
        return v;
    }

    let answer = prompt_line(SCAN_MODE_PROMPT).await;

    match answer.as_deref() {
        Some("1") => "turbo".to_string(),
        Some("3") => "thorough".to_string(),
        Some("4") => "stealth".to_string(),
        Some("5") => "ironclad".to_string(),
        _ => "balanced".to_string(),
    }
}

async fn select_protocol(base: &str) -> Protocol {
    if let Ok(v) = std::env::var("AETHER_PROTOCOL") {
        return Protocol::parse(&v);
    }

    loop {
        let zero_trust = match team_scope() {
            Some(team) => format!("  [4] Zero Trust: signed in to {team}, pick another team\n"),
            None => "  [4] Zero Trust: sign in to an organization (WARP for teams)\n".to_string(),
        };

        let answer = prompt_line(&format!(
            "\nProtocol:\n  [1] MASQUE (modern, QUIC/H3, default)\n  \
             [2] WireGuard (classic, faster)\n  [3] WARP-in-WARP / gool\n{zero_trust}\
             Choose [1-4] (default 1): "
        ))
        .await;

        match answer.as_deref() {
            Some("2") => return Protocol::WireGuard,
            Some("3") => return Protocol::WarpInWarp,
            Some("4") => {
                enrol_zero_trust(base).await;
                continue;
            }
            _ => return Protocol::Masque,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Masque,
    WireGuard,
    WarpInWarp,
    Psiphon,
}

impl Protocol {
    pub fn parse(s: &str) -> Protocol {
        match s.trim().to_lowercase().as_str() {
            "wg" | "wireguard" => Protocol::WireGuard,
            "gool" | "wiw" | "warp-in-warp" | "warpinwarp" => Protocol::WarpInWarp,
            "psiphon" => Protocol::Psiphon,
            _ => Protocol::Masque,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Protocol::Masque => "MASQUE",
            Protocol::WireGuard => "WireGuard",
            Protocol::WarpInWarp => "WARP-in-WARP (gool)",
            Protocol::Psiphon => "Psiphon",
        }
    }
}

async fn select_masque_transport() {
    if std::env::var("AETHER_MASQUE_HTTP2").is_ok() || std::env::var("AETHER_PEER").is_ok() {
        return;
    }

    let answer = prompt_line(
        "\nMASQUE transport:\n  [1] HTTP/3 (QUIC)  (default; fastest handshake, best on healthy UDP networks)\n  [2] HTTP/2 (TCP)   (looks like ordinary HTTPS; use if UDP/QUIC is blocked or throttled)\nChoose [1-2] (default 1): ",
    )
    .await;

    if matches!(answer.as_deref(), Some("2")) {
        std::env::set_var("AETHER_MASQUE_HTTP2", "1");
    }
}

async fn select_ip_version() -> prober::IpScan {
    if let Ok(v) = std::env::var("AETHER_IP") {
        return prober::IpScan::parse(&v);
    }

    let answer = prompt_line(
        "\nIP version to scan:\n  [1] IPv4 (default)\n  [2] IPv6\n  [3] Both\nChoose [1-3] (default 1): ",
    )
    .await;

    match answer.as_deref() {
        Some("2") => prober::IpScan::V6,
        Some("3") => prober::IpScan::Both,
        _ => prober::IpScan::V4,
    }
}

const MAX_CACHED_MASQUE_GATEWAYS: usize = 12;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedMasqueGateway {
    ip: String,
    port: u16,
    rtt_ms: u64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct MasqueGatewayCache {
    gateways: Vec<CachedMasqueGateway>,
}

fn cached_masque_gateways(options: &StartOptions) -> Vec<SocketAddr> {
    let Some(path) = options.endpoint_cache_path.as_deref() else {
        return Vec::new();
    };
    let Ok(contents) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(cache) = serde_json::from_str::<MasqueGatewayCache>(&contents) else {
        return Vec::new();
    };
    cache
        .gateways
        .into_iter()
        .filter_map(|entry| {
            entry
                .ip
                .parse::<IpAddr>()
                .ok()
                .map(|ip| (ip, entry.port, entry.rtt_ms))
        })
        .filter(|(ip, _, _)| {
            (ip.is_ipv4() && options.ip_scan.want_v4())
                || (ip.is_ipv6() && options.ip_scan.want_v6())
        })
        .take(MAX_CACHED_MASQUE_GATEWAYS)
        .map(|(ip, port, _)| SocketAddr::new(ip, port))
        .collect()
}

fn cache_masque_gateway(options: &StartOptions, gateway: prober::ProbeResult) {
    let Some(path) = options.endpoint_cache_path.as_deref() else {
        return;
    };
    let mut cache = fs::read_to_string(path)
        .ok()
        .and_then(|contents| serde_json::from_str::<MasqueGatewayCache>(&contents).ok())
        .unwrap_or_default();
    cache
        .gateways
        .retain(|entry| !(entry.ip == gateway.ip.to_string() && entry.port == gateway.port));
    cache.gateways.push(CachedMasqueGateway {
        ip: gateway.ip.to_string(),
        port: gateway.port,
        rtt_ms: gateway.rtt.as_millis().min(u128::from(u64::MAX)) as u64,
    });
    cache.gateways.sort_by_key(|entry| entry.rtt_ms);
    cache.gateways.truncate(MAX_CACHED_MASQUE_GATEWAYS);
    let Some(parent) = Path::new(path).parent() else {
        return;
    };
    if fs::create_dir_all(parent).is_err() {
        return;
    }
    if let Ok(json) = serde_json::to_vec(&cache) {
        let temporary = format!("{path}.tmp");
        if fs::write(&temporary, json).is_ok() {
            let _ = fs::rename(temporary, path);
        }
    }
}

const MASQUE_CACHE_WARM_ENOUGH: usize = 4;

fn masque_cache_needs_refresh(options: &StartOptions) -> bool {
    cached_masque_gateways(options).len() < MASQUE_CACHE_WARM_ENOUGH
}

fn spawn_masque_cache_refresh(probe: prober::MasqueProbe, cache_path: Option<String>) {
    let Some(path) = cache_path else { return };
    let options = StartOptions {
        endpoint_cache_path: Some(path),
        ip_scan: probe.ip,
        ..StartOptions::new(Protocol::Masque, String::new())
    };

    if !masque_cache_needs_refresh(&options) {
        log::debug!("[masque] gateway cache already warm; skipping background top-up");
        return;
    }

    tokio::spawn(async move {
        crate::ffi::record_log("Topping up the MASQUE gateway cache in the background");
        if let Ok(gateway) = prober::hunt_best_gateway(&probe, ScanMode::Stealth).await {
            cache_masque_gateway(&options, gateway);
            crate::ffi::record_log(format!("Cached gateway {}:{}", gateway.ip, gateway.port));
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_session_form_leads_the_wireguard_forms_and_the_plain_ones_stay() {
        let names: Vec<_> = wg_profile_candidates("balanced", None, true).unwrap()
            .into_iter().map(|(name, profile)| (name, profile.session_form)).collect();
        assert_eq!(names[0], ("stun-c0".to_string(), true));
        assert_eq!(names[1], ("balanced".to_string(), false));
        assert!(names[1..].iter().all(|(_, session_form)| !session_form));
        assert!(aethernoize::from_profile(&names[0].0).session_form);
        assert!(!aethernoize::from_profile("balanced").session_form);
        let manual = wg_profile_candidates("balanced", Some(r#"{"jc":2}"#), true).unwrap();
        assert!(manual.len() == 1 && !manual[0].1.session_form);
    }

    #[test]
    fn an_opener_of_the_user_is_the_only_wireguard_form() {
        let mut options = StartOptions::new(Protocol::WireGuard, "aether.toml");
        assert!(wg_candidates(&options).unwrap().len() > 1);
        options.opener_recipe = Some("hex: 00".into());
        let names: Vec<_> = wg_candidates(&options).unwrap().into_iter().map(|(name, _)| name).collect();
        assert_eq!(names, [aethernoize::SESSION_PROFILE]);
        assert_eq!(remembered_wg_form(&options, "balanced"), aethernoize::SESSION_PROFILE);
        options.opener_recipe = None;
        assert_eq!(remembered_wg_form(&options, "balanced"), "balanced");
    }

    #[test]
    fn the_end_of_wireguard_names_its_reason() {
        let error = AetherError::Other("wireguard tunnel exited: other: tunnel stale: no valid data".into());
        assert_eq!(
            wireguard_ended(&error.to_string(), "stun-c0").to_string(),
            "other: WireGuard tunnel ended (stun-c0): wireguard tunnel exited: tunnel stale: no valid data"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn the_second_form_starts_after_the_head_start_and_the_first_success_wins() {
        use std::time::Duration;
        async fn after(ms: u64, result: Result<&'static str>) -> Result<&'static str> {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            result
        }
        let failed = || Err(AetherError::NoCleanEndpoint);
        let head = Duration::from_secs(3);
        for (first, second, winner, took) in [
            (after(2_000, Ok("new")), after(0, Ok("old")), Some("new"), 2_000),
            (after(18_000, failed()), after(1_000, Ok("old")), Some("old"), 4_000),
            (after(500, failed()), after(1_000, Ok("old")), Some("old"), 1_500),
            (after(5_000, Ok("new")), after(1_000, failed()), Some("new"), 5_000),
            (after(5_000, failed()), after(4_000, Ok("old")), Some("old"), 7_000),
            (after(5_000, failed()), after(1_000, failed()), None, 5_000),
        ] {
            let start = tokio::time::Instant::now();
            let found = with_head_start(first, second, head).await.ok();
            assert_eq!((found, start.elapsed().as_millis() / 10 * 10), (winner, took));
        }
    }

    #[test]
    fn pow_auto_defers_cloudflare_and_ir_even_when_saved() {
        for saved in [None, Some("cloudflareinsights.com"), Some("a.b.ir")] {
            let mut names = ["chess.com", "first.net", "cloudflareinsights.com", "a.b.ir",
                "fair.org", "www.cloudflarestatus.com", "ir.example.net", "cloudflare.ir"].map(str::to_owned);
            order_pow_snis(&mut names, saved);
            assert_eq!(names, ["chess.com", "first.net", "fair.org", "ir.example.net",
                "cloudflareinsights.com", "a.b.ir", "www.cloudflarestatus.com", "cloudflare.ir"]);
        }
        let mut names = ["chess.com", "first.net", "site.ir", "saved.net"].map(str::to_owned);
        order_pow_snis(&mut names, Some("saved.net"));
        assert_eq!(names, ["chess.com", "saved.net", "first.net", "site.ir"]);
    }

    #[test]
    fn pow_h2_auto_uses_alternatives_and_validates_manual_names() {
        assert_eq!(
            pow_h2_snis("auto").unwrap(),
            ["chess.com", "chatgpt.com", "consumer-masque.cloudflareclient.com"]
        );
        assert_eq!(pow_h2_snis(" CDNJS.Cloudflare.COM. ").unwrap(), ["cdnjs.cloudflare.com"]);
        for invalid in ["", "*.example.com", "192.0.2.1", "https://example.com", "bad..example.com", "bad\\.example.com", "-bad.example.com"] {
            assert!(pow_h2_snis(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn pow_h2_memory_keeps_route_on_its_network_and_respects_the_name() {
        let legacy: CleanH2List = serde_json::from_str(r#"{"peers":["192.0.2.4:443"]}"#).unwrap();
        assert!(legacy.routes.is_empty());
        let route = PowH2Route { peer: "192.0.2.4:443".parse().unwrap(), sni: "chatgpt.com".into() };
        let mut list = legacy;
        list.remember_route("first-network", &route);
        assert_eq!(list.saved_route("first-network", &pow_h2_snis("auto").unwrap()), Some(route));
        assert_eq!(list.saved_route("other-network", &pow_h2_snis("auto").unwrap()), None);
        assert_eq!(list.saved_route("first-network", &pow_h2_snis("cdnjs.cloudflare.com").unwrap()), None);
    }

    use super::*;

    #[test]
    fn only_a_real_h2_400_excludes_a_peer_from_this_search() {
        let first = "192.0.2.1:443".parse().unwrap();
        let second = "192.0.2.2:443".parse().unwrap();
        let mut excluded = HashSet::new();
        assert!(!exclude_h2_bad_request(&Err(AetherError::H2ConnectRejected(403)), first, &mut excluded));
        assert!(!exclude_h2_bad_request(&Err(AetherError::Masque("h2 connect-ip status 400".into())), first, &mut excluded));
        assert!(exclude_h2_bad_request(&Err(AetherError::H2ConnectRejected(400)), first, &mut excluded));
        assert!(excluded.contains(&first));
        assert!(!excluded.contains(&second));
    }

    #[test]
    fn h3_scan_keeps_port_alternatives_and_respects_ip_family() {
        let peers = [
            "192.0.2.1:1701",
            "[2001:db8::1]:443",
            "192.0.2.1:1701",
            "192.0.2.1:443",
        ]
        .map(|peer| peer.parse().unwrap());
        assert_eq!(
            unique_scan_peers(peers, IpScan::V4),
            vec![peers[0], peers[3]]
        );
        assert_eq!(unique_scan_peers(peers, IpScan::V6), vec![peers[1]]);
        assert_eq!(
            unique_scan_peers(peers, IpScan::Both),
            vec![peers[0], peers[1], peers[3]]
        );
    }

    #[test]
    fn start_options_have_app_safe_defaults() {
        let options = StartOptions::new(Protocol::Masque, "/data/user/0/app/files/aether.toml");

        assert_eq!(options.listen, "127.0.0.1:1819".parse().unwrap());
        assert_eq!(options.scan_mode, ScanMode::Balanced);
        assert!(!options.scan_once);
        assert_eq!(options.ip_scan, IpScan::V4);
        assert_eq!(options.masque_profile(), "firewall");
        assert!(options.forced_peer.is_none());
        assert_eq!(options.endpoint_discovery, EndpointDiscovery::Cache);
    }

    #[test]
    fn cached_masque_gateways_are_persisted_and_filtered_by_ip_family() {
        let path = std::env::temp_dir().join(format!("aether-cache-{}.json", std::process::id()));
        let mut options = StartOptions::new(Protocol::Masque, "aether.toml");
        options.endpoint_cache_path = Some(path.to_string_lossy().into_owned());

        cache_masque_gateway(
            &options,
            prober::ProbeResult {
                ip: "162.159.198.1".parse().unwrap(),
                port: 443,
                rtt: Duration::from_millis(20),
            },
        );
        cache_masque_gateway(
            &options,
            prober::ProbeResult {
                ip: "2606:4700:d0::a29f:c602".parse().unwrap(),
                port: 443,
                rtt: Duration::from_millis(10),
            },
        );

        assert_eq!(
            cached_masque_gateways(&options),
            vec!["162.159.198.1:443".parse().unwrap()]
        );
        options.ip_scan = IpScan::Both;
        assert_eq!(cached_masque_gateways(&options).len(), 2);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn prepare_addresses_drop_cidr_suffixes() {
        assert_eq!(address_host("172.16.0.2/32"), "172.16.0.2");
        assert_eq!(address_host("2606:4700:110:8877::2/128"), "2606:4700:110:8877::2");
        assert_eq!(address_host(""), "");
    }

    #[test]
    fn gool_keeps_its_own_endpoint_cache() {
        let config = "/data/user/0/app/files/aether.toml";

        assert_eq!(
            gool_lastconn_path(config),
            "/data/user/0/app/files/aether-gool-lastconn.toml"
        );
        assert_ne!(gool_lastconn_path(config), lastconn_path(config));
    }

    #[test]
    fn the_gool_cache_is_not_read_back_as_a_team() {
        let team_config = "/data/user/0/app/files/aether-team-acme.toml";
        let cache = gool_lastconn_path(team_config);

        let name = cache.rsplit('/').next().unwrap();
        let team = name
            .strip_prefix("aether-team-")
            .and_then(|rest| rest.strip_suffix(".toml"))
            .expect("cache sits beside the team config");

        assert!(team.ends_with("-lastconn"), "got {team}");
    }

    #[test]
    fn the_gool_outer_tunnel_stays_obfuscated() {
        assert!(aethernoize::from_profile(GOOL_OUTER_PROFILE).is_enabled());
        assert_ne!(GOOL_OUTER_PROFILE, "off");
        assert_ne!(GOOL_OUTER_PROFILE, "none");
    }

    #[test]
    fn a_warm_gateway_cache_needs_no_background_scan() {
        let path = std::env::temp_dir().join(format!("aether-warm-{}.json", std::process::id()));
        let mut options = StartOptions::new(Protocol::Masque, "aether.toml");
        options.endpoint_cache_path = Some(path.to_string_lossy().into_owned());
        let _ = fs::remove_file(&path);

        // Empty cache: the next connect would have nothing to try, so scan.
        assert!(masque_cache_needs_refresh(&options));

        for host in 1..=MASQUE_CACHE_WARM_ENOUGH {
            cache_masque_gateway(
                &options,
                prober::ProbeResult {
                    ip: format!("162.159.198.{host}").parse().unwrap(),
                    port: 443,
                    rtt: Duration::from_millis(20),
                },
            );
        }

        assert!(
            !masque_cache_needs_refresh(&options),
            "a cache holding {MASQUE_CACHE_WARM_ENOUGH} gateways must not trigger another scan"
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn assigned_masque_peer_accepts_host_or_socket() {
        let mut identity = account::Identity {
            device_id: "device".into(),
            access_token: "token".into(),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            cert_issued_at: 0,
            ipv4: "172.16.0.2".into(),
            ipv6: String::new(),
            wg_private_key: [0u8; 32],
            wg_peer_public_key: [0u8; 32],
            client_id: [0u8; 3],
            organization: String::new(),
            gateway_proxy: String::new(),
            assigned_endpoint: "104.16.192.82".into(),
            refused: false,
        };
        assert_eq!(
            assigned_masque_peer(&identity),
            Some("104.16.192.82:443".parse().unwrap())
        );
        identity.assigned_endpoint = "162.159.198.139:8443".into();
        assert_eq!(
            assigned_masque_peer(&identity),
            Some("162.159.198.139:8443".parse().unwrap())
        );
        identity.assigned_endpoint.clear();
        assert_eq!(assigned_masque_peer(&identity), None);
    }

    #[test]
    fn http2_fallback_ports_keep_443_first() {
        let ports = masque_h2_ports(prober::MASQUE_PORTS);
        assert_eq!(ports.first(), Some(&443));
        assert!(ports.contains(&2053));
        assert!(ports.contains(&8880));
    }

    #[test]
    fn http2_anycast_peers_only_target_real_masque_gateways() {
        let peers = masque_gateway_peers();

        assert_eq!(peers.first(), Some(&"162.159.199.1:1701".parse().unwrap()));
        assert_eq!(peers.get(1), Some(&"162.159.198.1:1701".parse().unwrap()));
        assert!(peers.contains(&"162.159.198.2:443".parse().unwrap()));

        // Every /24 in the MASQUE list contributes its .1 and .2.
        assert!(peers.contains(&"162.159.192.1:443".parse().unwrap()));
        assert!(peers.contains(&"188.114.96.2:443".parse().unwrap()));
        assert!(peers.contains(&"172.65.251.1:443".parse().unwrap()));

        for peer in &peers {
            let text = peer.to_string();
            assert!(
                !text.starts_with("104."),
                "website CDN peer {text} must not be a MASQUE candidate"
            );
            assert!(
                !text.starts_with("172.64.")
                    && !text.starts_with("172.66.")
                    && !text.starts_with("172.67."),
                "website CDN peer {text} must not be a MASQUE candidate"
            );
        }
    }

    #[test]
    fn alt_port_ladder_follows_the_verified_gateways() {
        let peers = masque_gateway_peers();

        let index = |text: &str| {
            let want: SocketAddr = text.parse().unwrap();
            peers.iter().position(|p| *p == want)
        };

        let last_443 = index("162.159.198.1:443").expect("verified gateway on 443");
        let first_alt = index("162.159.199.1:1701").expect("verified gateway on 1701");
        let first_seed = index("162.159.197.1:443").expect("seed on 443");
        assert!(first_alt < last_443);
        assert!(first_alt < first_seed);

        // Port-major: the second gateway on 1701 comes before the first reaches
        // the next alternate port.
        assert!(index("162.159.198.1:1701").unwrap() < index("162.159.199.1:8095").unwrap());

        for &port in prober::MASQUE_ALT_PORTS {
            for gateway in ["162.159.199.1", "162.159.198.1"] {
                assert!(
                    index(&format!("{gateway}:{port}")).is_some(),
                    "{gateway}:{port} must be on the ladder"
                );
            }
        }

        // Ports left off the ladder must not cost a user-visible verify timeout
        // on the start path, even though the sweep may still reach them.
        for text in ["162.159.199.1:4443", "162.159.199.1:8443", "162.159.199.1:2408"] {
            assert!(index(text).is_none(), "{text} must not be on the ladder");
        }

        // The ladder must not outgrow the rungs the HTTP/3 pass will walk —
        // otherwise adding a gateway silently lengthens the user's wait.
        let ladder_end = index("162.159.197.1:443").expect("seed on 443");
        assert!(
            ladder_end <= MASQUE_H3_PROBE_LIMIT,
            "verified ladder spans {ladder_end} rungs, budget is {MASQUE_H3_PROBE_LIMIT}"
        );
    }

    /// The HTTP/2 pass must never dial a UDP-only port over TCP.
    #[test]
    fn http2_peers_stay_on_443() {
        let peers = masque_h2_gateway_peers();
        assert!(!peers.is_empty());
        for peer in &peers {
            assert_eq!(peer.port(), consts::QUIC_PORT, "{peer} is not a TCP port");
        }
        assert_eq!(peers.first(), Some(&"162.159.199.1:443".parse().unwrap()));
    }

    /// The gateway the enrollment response names must win over the stale
    /// WireGuard endpoint from registration.
    #[test]
    fn masque_enrollment_adopts_the_gateway_it_returns() {
        let identity = account::Identity {
            device_id: "device".into(),
            access_token: "token".into(),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            cert_issued_at: 0,
            ipv4: "172.16.0.2".into(),
            ipv6: String::new(),
            wg_private_key: [0u8; 32],
            wg_peer_public_key: [0u8; 32],
            client_id: [0u8; 3],
            organization: String::new(),
            gateway_proxy: String::new(),
            // What /reg hands back: a WireGuard endpoint on the website CDN.
            assigned_endpoint: "104.16.192.82".into(),
            refused: false,
        };

        let enrolled = apply_masque_enrollment(
            identity.clone(),
            account::MasqueEnrollment {
                cert_pem: b"cert".to_vec(),
                key_pem: b"key".to_vec(),
                issued_at: 42,
                renewed: true,
                assigned_endpoint: "162.159.198.2".into(),
            },
        );
        assert_eq!(enrolled.assigned_endpoint, "162.159.198.2");
        assert_eq!(enrolled.cert_issued_at, 42);
        assert_eq!(
            assigned_masque_peer(&enrolled),
            Some("162.159.198.2:443".parse().unwrap())
        );

        // No endpoint in the response: keep whatever we already had.
        let unchanged = apply_masque_enrollment(
            identity,
            account::MasqueEnrollment {
                cert_pem: b"cert".to_vec(),
                key_pem: b"key".to_vec(),
                issued_at: 7,
                renewed: false,
                assigned_endpoint: String::new(),
            },
        );
        assert_eq!(unchanged.assigned_endpoint, "104.16.192.82");
    }

    #[tokio::test]
    async fn a_failed_enrolment_does_not_cost_a_second_registration() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = std::env::temp_dir().join(format!(
            "aether-main-test-{}-register-once",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("aether.toml");
        let path = path.to_str().unwrap();

        let registrations = AtomicUsize::new(0);
        let enrolments = AtomicUsize::new(0);
        let provision = || async {
            registrations.fetch_add(1, Ordering::SeqCst);
            Ok(account::Identity {
                device_id: "device".into(),
                access_token: "token".into(),
                cert_pem: Vec::new(),
                key_pem: Vec::new(),
                cert_issued_at: 0,
                ipv4: "172.16.0.2".into(),
                ipv6: String::new(),
                wg_private_key: [1u8; 32],
                wg_peer_public_key: [2u8; 32],
                client_id: [0u8; 3],
                organization: String::new(),
                gateway_proxy: String::new(),
                assigned_endpoint: String::new(),
                refused: false,
            })
        };
        let enroll = |identity: account::Identity| {
            let attempt = enrolments.fetch_add(1, Ordering::SeqCst);
            async move {
                assert_eq!(identity.device_id, "device");
                if attempt == 0 {
                    return Err(AetherError::Other("enrolment timed out".into()));
                }
                Ok(account::MasqueEnrollment {
                    cert_pem: b"cert".to_vec(),
                    key_pem: b"key".to_vec(),
                    issued_at: account::now_unix(),
                    renewed: true,
                    assigned_endpoint: String::new(),
                })
            }
        };

        let first = load_or_provision_masque_with(path, &provision, &enroll).await;
        assert!(first.is_err(), "the first start fails at the enrolment");
        let saved = config::load(path).expect("load").expect("the registration is kept");
        assert_eq!(saved.device_id, "device");
        assert!(!saved.has_masque_credentials());

        let second = load_or_provision_masque_with(path, &provision, &enroll)
            .await
            .expect("the second start enrols on the saved registration");
        assert!(second.has_masque_credentials());
        assert_eq!(registrations.load(Ordering::SeqCst), 1);
        assert_eq!(enrolments.load(Ordering::SeqCst), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn only_401_and_403_count_as_identity_rejections() {
        assert!(is_identity_rejection(&AetherError::Other(
            "connect-ip status 403".to_string()
        )));
        assert!(is_identity_rejection(&AetherError::Masque(
            "h2 connect-ip status 401".to_string()
        )));

        assert!(!is_identity_rejection(&AetherError::Masque(
            "h2 connect-ip status 400".to_string()
        )));
        assert!(!is_identity_rejection(&AetherError::Other(
            "connect-ip status 404".to_string()
        )));
        assert!(!is_identity_rejection(&AetherError::Other(
            "closed before data-plane confirmation".to_string()
        )));
    }

    #[test]
    fn h2_connect_request_is_a_plain_connect() {
        let cfg = masque_h2::H2TunnelConfig {
            peer: "162.159.198.2:443".parse().unwrap(),
            sni: consts::CONNECT_SNI.to_string(),
            authority: "cloudflareaccess.com".to_string(),
            path: "/".to_string(),
            cert_pem: b"cert".to_vec(),
            key_pem: b"key".to_vec(),
            local_ipv4: "172.16.0.2".parse().unwrap(),
            quiet: true,
            pin_endpoint: false,
            expected_pins: Vec::new(),
        };

        let request = masque_h2::connect_request_for_test(&cfg).expect("request builds");
        assert_eq!(request.method(), http::Method::CONNECT);
        assert!(request.extensions().get::<h2::ext::Protocol>().is_none());
        assert_eq!(
            request.uri().authority().map(|a| a.as_str()),
            Some("cloudflareaccess.com:443")
        );
        assert_eq!(
            request.headers().get("cf-connect-proto").map(|v| v.as_bytes()),
            Some(consts::CF_CONNECT_PROTOCOL.as_bytes())
        );
        assert!(request.headers().get("capsule-protocol").is_none());
    }

    #[test]
    fn identity_rejection_is_distinguished_from_transport_failure() {
        assert!(!is_identity_rejection(&AetherError::Masque(
            "h2 connect-ip status 400".to_string()
        )));
        assert!(is_identity_rejection(&AetherError::Masque(
            "h2 connect-ip status 403".to_string()
        )));
        // 401 is the other genuine verdict on the identity.
        assert!(is_identity_rejection(&AetherError::Masque(
            "h2 connect-ip status 401".to_string()
        )));
        // 5xx is the edge failing, not our certificate.
        assert!(!is_identity_rejection(&AetherError::Masque(
            "h2 connect-ip status 502".to_string()
        )));
        assert!(!is_identity_rejection(&AetherError::Other(
            "h2 verify timeout".to_string()
        )));
        assert!(!is_identity_rejection(&AetherError::Tls(
            "h2 tls handshake: Connection reset by peer".to_string()
        )));
        assert!(is_identity_rejection(&AetherError::Other(
            "connect-ip status 403".to_string()
        )));

        assert!(is_identity_rejection(&AetherError::Masque(format!(
            "verify {}: TLS alert 49 (access_denied)",
            quic::CONNECT_STAGE_AFTER_REQUEST
        ))));
        assert!(is_identity_rejection(&AetherError::Masque(
            "await response: [TLSV1_ALERT_ACCESS_DENIED]".to_string()
        )));

        assert!(!is_identity_rejection(&AetherError::Masque(
            "verify never established: TLS alert 49 (access_denied)".to_string()
        )));

        // Other alerts at the same stage are not identity verdicts. 45 means the
        // certificate expired, which the expiry check already handles.
        assert!(!is_identity_rejection(&AetherError::Masque(format!(
            "verify {}: TLS alert 45 (certificate_expired)",
            quic::CONNECT_STAGE_AFTER_REQUEST
        ))));
    }

    #[test]
    fn h2_connect_request_over_l4_sni_is_a_plain_connect() {
        let cfg = masque_h2::H2TunnelConfig {
            peer: "162.159.196.1:443".parse().unwrap(),
            sni: consts::L4_CONNECT_SNI.to_string(),
            authority: quic::default_authority().to_string(),
            path: quic::default_path().to_string(),
            cert_pem: Vec::new(),
            key_pem: Vec::new(),
            local_ipv4: "172.16.0.2".parse().unwrap(),
            quiet: true,
            pin_endpoint: false,
            expected_pins: Vec::new(),
        };

        let request = masque_h2::connect_request_for_test(&cfg).expect("request builds");
        assert!(request.extensions().get::<h2::ext::Protocol>().is_none());
        assert_eq!(request.method(), http::Method::CONNECT);
        assert_eq!(request.uri().host(), Some(quic::default_authority()));
        assert_eq!(request.uri().port_u16(), Some(443));
        assert_eq!(
            request.headers().get("cf-connect-proto").map(|v| v.as_bytes()),
            Some(consts::CF_CONNECT_PROTOCOL.as_bytes())
        );
    }
}
