// UAC Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover UAC Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

mod account;
mod aethernoize;
mod apifront;
mod cli;
mod config;
mod consts;
mod dns;
#[cfg(feature = "direct-support")]
mod direct_dns;
pub mod error;
mod exitip;
pub(crate) mod ffi;
mod fragment;
mod h2_receive;
mod h2_transport;
mod h3_carrier;
mod lastconn;
mod masque;
mod masque_h2;
#[cfg(any(feature = "pow", feature = "direct-support"))]
mod nat64;
mod netstack;
mod noize;
mod oob;
#[cfg(windows)]
mod oob_schannel;
mod opener;
pub mod platform;
#[cfg(feature = "pow-diagnostics")]
mod pow_diagnostics;
mod prober;
mod quic;
mod relay;
mod routing;
mod shaping;
mod socks;
#[cfg(unix)]
pub(crate) mod socks_upstream;
#[cfg(not(unix))]
pub(crate) mod socks_upstream {
    use crate::error::{AetherError, Result};
    use std::net::SocketAddr;

    pub async fn serve(_upstream: SocketAddr, _tun_fd: i32) -> Result<()> {
        Err(AetherError::Other("psiphon mode requires a TUN fd".into()))
    }
}
mod sysprofile;
mod tls;
mod tun;
mod tunnelping;
#[cfg(windows)]
pub mod underlay;
mod wg_prober;
mod wireguard;
mod zerotrust;

#[path = "main.rs"]
mod app;

pub use app::{
    initialize, prepare, run_cli, start, EndpointDiscovery, IpScan, MasqueTransport, Protocol,
    ScanMode, StartOptions, TlsCurvePreset, TunnelAddresses,
};
pub use platform::{set_socket_protector, SocketProtector};

#[cfg(feature = "direct-support")]
pub mod direct_support {
    pub use crate::app::{check_direct_web, direct_auto_names};
    pub use crate::app::{
        apply_runtime_options, certificate_retry_peers, establish_wg, join_outcome, load_clean_h2,
        load_or_provision_masque, load_or_provision_warp, masque_config_path, open_scan_carrier_cached,
        assigned_masque_peer, open_h3_carrier, remember_clean_h2, unique_scan_peers, warp_config_path,
        ForwarderGuard, ScanTunnel, TunnelExit, INNER_MTU,
    };
    pub use crate::config::load_verified_masque_read_only;
    pub use crate::ffi::{
        aether_is_ready as is_ready, aether_is_running as is_running, aether_last_error as last_error,
        aether_last_log as last_log, aether_stop as stop, mark_ready, record_log, run_session,
    };
    pub use crate::account::Identity;
    pub use crate::h3_carrier::{dns_round_trip, Carrier};
    pub use crate::masque_h2::{connect_tcp, use_extended_connect, CarrierStartupStage, CarrierStartupTrace};
    pub use crate::nat64::{embed as embed_nat64, NAT64_PREFIXES};
    pub use crate::prober::{
        consumer_h2_candidates, direct_range_peers, host_has_ipv6, masque_scan_peers,
        xhope_gateway_peers as gateway_peers, MASQUE_PORTS, MASQUE_SEEDS,
    };
    pub use crate::sysprofile::cap_concurrency;
    pub use crate::quic::MAX_DATAGRAM_SIZE;
    pub use crate::tls::CarrierVerifier;
    pub use crate::netstack::spawn as spawn_exit_stack;
    pub use crate::netstack::StackHandle;
    pub use crate::socks::{serve, serve_current, serve_with_policy};
    pub use crate::wireguard::{
        is_wireguard_gateway, open_session_tunnel, port_moves, wg_seeds_v4, DIRECT_IDLE, WG_PORTS, WG_SEEDS_V6,
    };
}
