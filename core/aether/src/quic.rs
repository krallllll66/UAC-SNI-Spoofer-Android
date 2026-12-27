use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quiche::h3;
use quiche::h3::NameValue;
use rand::RngCore;
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot};

use crate::masque::{self, CapsuleParser};
use crate::noize::{self, NoizeConfig};
use crate::opener::{self, StunOpener};
use crate::tls::{self, TlsParams};
use crate::{consts, error::AetherError, error::Result};

#[path = "h3_rescue.rs"]
mod rescue;
use rescue::Rescue;

pub const MAX_DATAGRAM_SIZE: usize = 1350;
pub(crate) const H3_STAGE_TIMEOUT: Duration = Duration::from_secs(5);

fn net_queue() -> usize {
    crate::sysprofile::channel_capacity()
}

async fn bind_udp_fast(bind_addr: SocketAddr) -> Result<UdpSocket> {
    use socket2::{Domain, Socket, Type};
    let domain = if bind_addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let sock = Socket::new(domain, Type::DGRAM, None).map_err(AetherError::Io)?;
    sock.set_nonblocking(true).map_err(AetherError::Io)?;

    let buf_size = crate::sysprofile::udp_socket_buf_bytes();
    let _ = sock.set_recv_buffer_size(buf_size);
    let _ = sock.set_send_buffer_size(buf_size);

    sock.bind(&bind_addr.into()).map_err(AetherError::Io)?;
    // VPN/TUN mode routes 0.0.0.0/0 into the tunnel. Protect this socket so
    // MASQUE/QUIC handshakes leave on the real network instead of looping.
    crate::platform::protect_socket(&sock).map_err(AetherError::Io)?;
    UdpSocket::from_std(sock.into()).map_err(AetherError::Io)
}

#[derive(Debug, Clone)]
pub enum Control {
    Close,
}

#[derive(Debug, Clone)]
pub struct AssignedAddr {
    pub ip: IpAddr,
    pub prefix: u8,
}

#[derive(Debug, Clone)]
pub struct TunnelConfig {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ech_config_list: Option<Vec<u8>>,
    pub noize: NoizeConfig,
    pub tls_curve_preset: crate::TlsCurvePreset,
    pub local_ipv4: Ipv4Addr,
    pub quiet: bool,
    pub experimental_h3: bool,
    pub stun_opener: bool,
}

fn validation_timeout() -> Duration {
    let secs = std::env::var("AETHER_MASQUE_VALIDATE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(10);
    Duration::from_secs(secs)
}

fn data_check_enabled_for(value: Option<&str>) -> bool {
    matches!(value, Some("1") | Some("true") | Some("yes") | Some("on"))
}

fn quic_tuned_for(value: Option<&str>) -> bool {
    matches!(value.map(str::trim), Some("1") | Some("true") | Some("on"))
}

fn quic_tuned_enabled() -> bool {
    quic_tuned_for(std::env::var("AETHER_QUIC_TUNED").ok().as_deref())
}

struct Pacer {
    enabled: bool,
    held: Vec<u8>,
    held_len: usize,
    held_info: Option<quiche::SendInfo>,
}

const PACING_GRANULARITY: Duration = Duration::from_millis(1);

impl Pacer {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            held: if enabled { vec![0u8; MAX_DATAGRAM_SIZE] } else { Vec::new() },
            held_len: 0,
            held_info: None,
        }
    }

    fn due(&self) -> Option<Instant> {
        self.held_info.as_ref().map(|info| info.at)
    }

    fn not_yet(&self, at: Instant) -> bool {
        self.enabled && at > Instant::now() + PACING_GRANULARITY
    }
}

async fn sleep_until_opt(at: Option<Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending::<()>().await,
    }
}

fn data_check_enabled() -> bool {
    data_check_enabled_for(std::env::var("AETHER_MASQUE_DATA_CHECK").ok().as_deref())
}

const DATA_PROBE_REQUIRED_SUCCESSES: u32 = 2;

const PACKET_BATCH: usize = 32;

pub struct Channels {
    pub outbound_tx: mpsc::Sender<Vec<u8>>,
    pub inbound_rx: mpsc::Receiver<Vec<u8>>,
    pub ctrl_tx: mpsc::Sender<Control>,
}

pub fn channels() -> (Channels, Internals) {
    let (outbound_tx, outbound_rx) = mpsc::channel(net_queue());
    let (inbound_tx, inbound_rx) = mpsc::channel(net_queue());
    let (ctrl_tx, ctrl_rx) = mpsc::channel(16);

    (
        Channels {
            outbound_tx,
            inbound_rx,
            ctrl_tx,
        },
        Internals {
            outbound_rx,
            inbound_tx,
            ctrl_rx,
        },
    )
}

pub struct Internals {
    outbound_rx: mpsc::Receiver<Vec<u8>>,
    inbound_tx: mpsc::Sender<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Control>,
}

impl Internals {
    pub fn into_parts(
        self,
    ) -> (
        mpsc::Receiver<Vec<u8>>,
        mpsc::Sender<Vec<u8>>,
        mpsc::Receiver<Control>,
    ) {
        (self.outbound_rx, self.inbound_tx, self.ctrl_rx)
    }
}

pub(crate) type NetPacket = (SocketAddr, SocketAddr, Vec<u8>);

enum Network {
    Native {
        sock: Arc<UdpSocket>,
        stun: Option<StunOpener>,
        rescue: Option<Rescue>,
    },
    Carried(crate::h3_carrier::CarrierSocket),
}

impl Network {
    fn rescue(&mut self) -> Option<&mut Rescue> {
        match self {
            Self::Native { rescue, .. } => rescue.as_mut(),
            Self::Carried(_) => None,
        }
    }
}

fn bind_addr_for(peer: &SocketAddr) -> SocketAddr {
    if peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    }
}

fn random_scid() -> [u8; 16] {
    let mut scid = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut scid);
    scid
}

#[derive(Default)]
struct ReaderGuard {
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl ReaderGuard {
    fn push(&mut self, h: tokio::task::JoinHandle<()>) {
        self.handles.push(h);
    }
}

impl Drop for ReaderGuard {
    fn drop(&mut self) {
        for h in self.handles.drain(..) {
            h.abort();
        }
    }
}

fn spawn_reader(
    sock: Arc<UdpSocket>,
    local: SocketAddr,
    tx: mpsc::Sender<NetPacket>,
) -> tokio::task::JoinHandle<()> {
    #[cfg(windows)]
    crate::platform::ignore_icmp_errors(&*sock);
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, from)) => {
                    log::trace!("recv {n} bytes from {from}");
                    if tx.send((local, from, buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    log::debug!("recv error: {e}");
                    break;
                }
            }
        }
    })
}

fn carried_path(
    carrier: &crate::h3_carrier::Carrier,
    peer: SocketAddr,
    tx: mpsc::Sender<NetPacket>,
) -> Result<(SocketAddr, Network)> {
    let local = bind_addr_for(&peer);
    Ok((local, Network::Carried(carrier.open(peer, local, tx)?)))
}

pub async fn run(
    cfg: TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    run_with_carrier(cfg, internals, addr_tx, ready_tx, None).await
}

pub(crate) async fn run_with_carrier(
    cfg: TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
    carrier: Option<crate::h3_carrier::Carrier>,
) -> Result<()> {
    let publish_ready = !cfg.experimental_h3 && !cfg.stun_opener;
    run_session(cfg, internals, addr_tx, ready_tx, carrier, publish_ready).await
}

#[cfg(any(feature = "pow", feature = "direct-support"))]
pub(crate) async fn run_unpublished(
    cfg: TunnelConfig,
    internals: Internals,
    addr_tx: mpsc::Sender<AssignedAddr>,
    ready_tx: oneshot::Sender<()>,
) -> Result<()> {
    run_session(cfg, internals, Some(addr_tx), Some(ready_tx), None, false).await
}

async fn run_session(
    cfg: TunnelConfig,
    mut internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
    carrier: Option<crate::h3_carrier::Carrier>,
    publish_ready: bool,
) -> Result<()> {
    let peer = cfg.peer;
    let quiet = cfg.quiet;
    let data_check = !cfg.experimental_h3 && data_check_enabled();
    let tuned = quic_tuned_enabled();
    let mut pacer = Pacer::new(tuned);
    let probe_packet = masque::build_dns_probe_packet(cfg.local_ipv4);
    let mut ready_tx = ready_tx;
    let mut ready_fired = false;
    let mut validate_deadline: Option<Instant> = None;
    let mut validate_successes: u32 = 0;
    // Device packets discarded while the tunnel was still being accepted.
    let mut predelivery_drops: u64 = 0;

    let (net_tx, mut net_rx) = mpsc::channel::<NetPacket>(net_queue());
    let mut readers = ReaderGuard::default();
    let (local, mut network) = if let Some(carrier) = carrier.as_ref() {
        carried_path(carrier, peer, net_tx.clone())?
    } else {
        let sock = bind_udp_fast(bind_addr_for(&peer)).await?;
        #[cfg(windows)]
        crate::underlay::bind(&sock, peer.ip())?;
        if cfg.experimental_h3 {
            sock.connect(peer).await?;
        }
        let local = sock.local_addr()?;
        let sock = Arc::new(sock);
        readers.push(spawn_reader(sock.clone(), local, net_tx.clone()));
        let network = Network::Native {
            sock,
            stun: cfg.stun_opener.then(StunOpener::new),
            rescue: cfg.stun_opener.then(|| Rescue::new(net_tx.clone())),
        };
        (local, network)
    };

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &cfg.cert_pem,
        key_pem: &cfg.key_pem,
        curve_preset: cfg.tls_curve_preset,
        pin_endpoint: cfg.experimental_h3,
        expected_pins: consts::MASQUE_PINS,
    })?;
    if tuned {
        tls::apply_quic_tuning(&mut config);
        log_or_debug(
            quiet,
            format!(
                "[quic] tuned: cc=bbr2 pacing=on dgram_queue={}",
                tls::TUNED_DGRAM_QUEUE
            ),
        );
    } else {
        log_or_debug(quiet, "[quic] tuned: off".to_string());
    }

    let mut current_ech = cfg.ech_config_list.clone();

    let scid_bytes = random_scid();
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);

    let mut conn = quiche::connect(Some(&cfg.sni), &scid, local, peer, &mut config)?;

    if let Some(ref ech) = current_ech {
        tls::inject_ech(&mut conn, ech)?;
        log::info!("ech config injected ({} bytes)", ech.len());
    }

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;
    let mut capsules = CapsuleParser::new();
    let mut established_ever = false;
    let mut ech_retried = false;

    if let Network::Native { sock, stun, .. } = &mut network {
        if let Some(stun) = stun {
            stun.open(sock, peer).await;
        }
        noize::pre_handshake(sock, peer, &cfg.noize).await;
    }

    let mut send_buf = vec![0u8; MAX_DATAGRAM_SIZE];
    flush(&mut conn, &mut network, &mut send_buf, &mut pacer).await?;

    let mut out_buf = vec![0u8; 65535];
    let mut keepalive_interval = tokio::time::interval(Duration::from_secs(20));
    keepalive_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut probe_interval = tokio::time::interval(Duration::from_millis(700));
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut ctrl_open = true;
    let mut outbound_open = true;
    let started = Instant::now();
    let mut stage_deadline = started + H3_STAGE_TIMEOUT;
    let mut first_payload = false;

    loop {
        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if Instant::now() >= dl {
                    log::warn!(
                        "[-] masque data-plane validation timed out; edge {peer} accepts control but drops traffic"
                    );
                    let _ = conn.close(true, 0x00, b"validation-timeout");
                    return Err(AetherError::Masque(
                        "data-plane validation timeout (handshake ok, no traffic)".into(),
                    ));
                }
            }
        }

        let timeout = conn.timeout();
        let rescue_due = network.rescue().and_then(|rescue| rescue.due());

        tokio::select! {
            _ = keepalive_interval.tick() => {
                if conn.is_established() {
                    if cfg.experimental_h3 && ready_fired {
                        log_h3_path(peer, "live", &conn);
                    }
                    if let Err(e) = conn.send_ack_eliciting() {
                        log::debug!("keepalive ping failed: {e}");
                    }
                    if let Some(rescue) = network.rescue().filter(|_| ready_fired) {
                        rescue.asked(&conn);
                    }
                }
            }

            _ = tokio::time::sleep_until(stage_deadline.into()), if cfg.experimental_h3 && !ready_fired => {
                log_h3_path(peer, "timeout", &conn);
                let stage = if established_ever { "B CONNECT-IP" } else { "A QUIC handshake" };
                let _ = conn.close(false, 0, b"startup timeout");
                let _ = flush(&mut conn, &mut network, &mut send_buf, &mut pacer).await;
                return Err(AetherError::Masque(format!("{stage}: timed out after {H3_STAGE_TIMEOUT:?}")));
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if let Some(sid) = req_stream {
                    match masque::encode_ip_datagram(sid, &probe_packet) {
                        Ok(framed) => {
                            if let Err(e) = conn.dgram_send(&framed) {
                                log::trace!("data-plane probe send: {e}");
                            }
                        }
                        Err(e) => log::trace!("data-plane probe encode: {e}"),
                    }
                }
            }

            _ = sleep_until_opt(rescue_due), if rescue_due.is_some() => {
                if let Some(rescue) = network.rescue() {
                    rescue.step(&mut conn, peer, &mut send_buf).await;
                }
            }

            Some(packet) = net_rx.recv() => {
                if log::log_enabled!(log::Level::Trace) {
                    let (_, from, data) = &packet;
                    let mut hdr_buf = data.clone();
                    if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                        log::trace!("recv {} bytes type={:?} version=0x{:x} from {}", data.len(), hdr.ty, hdr.version, from);
                    }
                }
                take_in(&mut conn, &mut network, local, packet);

                for _ in 1..PACKET_BATCH {
                    match net_rx.try_recv() {
                        Ok(packet) => take_in(&mut conn, &mut network, local, packet),
                        Err(_) => break,
                    }
                }
            }

            ctrl = internals.ctrl_rx.recv(), if ctrl_open => {
                match ctrl {
                    Some(Control::Close) => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                    None => {
                        ctrl_open = false;
                        let _ = conn.close(true, 0x00, b"bye");
                    }
                }
            }

            pkt = internals.outbound_rx.recv(), if outbound_open => {
                match pkt {
                    Some(ip_packet) => {
                        let mut handed_over = false;
                        match (req_stream, ready_fired) {
                            (Some(sid), true) => match masque::encode_ip_datagram(sid, &ip_packet) {
                                Ok(framed) => match conn.dgram_send(&framed) {
                                    Ok(()) => handed_over = true,
                                    Err(e) => log::trace!("dgram_send: {e}"),
                                },
                                Err(e) => log::trace!("encap: {e}"),
                            },
                            _ => predelivery_drops += 1,
                        }
                        if let Some(rescue) = network.rescue().filter(|_| handed_over) {
                            rescue.asked(&conn);
                        }

                        if let (Some(sid), true) = (req_stream, ready_fired) {
                            for _ in 1..PACKET_BATCH {
                                match internals.outbound_rx.try_recv() {
                                    Ok(next) => match masque::encode_ip_datagram(sid, &next) {
                                        Ok(framed) => {
                                            if let Err(e) = conn.dgram_send(&framed) {
                                                log::trace!("dgram_send: {e}");
                                                break;
                                            }
                                        }
                                        Err(e) => log::trace!("encap: {e}"),
                                    },
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    None => {
                        outbound_open = false;
                        let _ = conn.close(true, 0x00, b"eof");
                    }
                }
            }

            _ = sleep_opt(timeout) => {
                conn.on_timeout();
            }

            _ = sleep_until_opt(pacer.due()), if pacer.due().is_some() => {}
        }

        if conn.is_established() && h3_conn.is_none() {
            established_ever = true;
            if cfg.experimental_h3 {
                stage_deadline = Instant::now() + H3_STAGE_TIMEOUT;
                crate::app::h3_diagnostic(format!(
                    "{peer} A QUIC handshake OK alpn={} elapsed={}ms",
                    String::from_utf8_lossy(conn.application_proto()),
                    started.elapsed().as_millis()
                ));
            }
            log_or_debug(
                quiet,
                format!(
                    "quic handshake established; alpn={}",
                    String::from_utf8_lossy(conn.application_proto())
                ),
            );
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config).map_err(|error| {
                if cfg.experimental_h3 {
                    AetherError::Masque(format!("B CONNECT-IP: could not initialize HTTP/3: {error}"))
                } else {
                    error.into()
                }
            })?;
            let headers = masque::connect_ip_request(&cfg.authority, &cfg.path);
            let sid = h3c.send_request(&mut conn, &headers, false).map_err(|error| {
                if cfg.experimental_h3 {
                    AetherError::Masque(format!("B CONNECT-IP: could not send request: {error}"))
                } else {
                    error.into()
                }
            })?;
            log_or_debug(quiet, format!("connect-ip request sent on stream {sid}"));
            req_stream = Some(sid);
            h3_conn = Some(h3c);
            if network.rescue().is_some() {
                while conn.scids_left() > 0 {
                    let id = random_scid();
                    if conn.new_scid(&quiche::ConnectionId::from_ref(&id), rand::random(), false).is_err() {
                        break;
                    }
                }
            }

            if data_check {
                validate_deadline = Some(Instant::now() + validation_timeout());
                log_or_debug(
                    quiet,
                    "[*] validating masque data-plane before exposing socks5".to_string(),
                );
            }
        }

        let mut connect_ip_ok = false;
        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            connect_ip_ok = poll_h3(
                &mut conn,
                h3c,
                sid,
                &mut capsules,
                &addr_tx,
                quiet,
                cfg.experimental_h3.then_some(peer),
            )
            .map_err(|error| {
                if cfg.experimental_h3 {
                    let stage = if ready_fired { "C IP payload" } else { "B CONNECT-IP" };
                    AetherError::Masque(format!("{stage}: {error}"))
                } else {
                    error
                }
            })?;
        }
        if connect_ip_ok && !data_check && !ready_fired {
            ready_fired = true;
            if publish_ready {
                crate::ffi::mark_ready();
            }
            if predelivery_drops > 0 {
                log_or_debug(
                    quiet,
                    format!(
                        "[*] dropped {predelivery_drops} device packet(s) queued before the edge accepted CONNECT-IP"
                    ),
                );
            }
            if let Some(tx) = ready_tx.take() {
                let _ = tx.send(());
            }
        }

        let got_data = drain_datagrams(&mut conn, req_stream, &internals.inbound_tx, &mut out_buf);
        if cfg.experimental_h3 && ready_fired && got_data && !first_payload {
            first_payload = true;
            log_h3_path(peer, "first IP datagram", &conn);
        }

        if got_data && !ready_fired {
            validate_successes += 1;
            log::debug!(
                "[*] masque data-plane round-trip {}/{} confirmed",
                validate_successes,
                DATA_PROBE_REQUIRED_SUCCESSES
            );
            if validate_successes >= DATA_PROBE_REQUIRED_SUCCESSES {
                ready_fired = true;
                validate_deadline = None;
                if publish_ready {
                    crate::ffi::mark_ready();
                }
                if predelivery_drops > 0 {
                    log_or_debug(
                        quiet,
                        format!(
                            "[*] dropped {predelivery_drops} device packet(s) queued before data-plane validation"
                        ),
                    );
                }
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(());
                }
                log_or_debug(
                    quiet,
                    "[+] masque tunnel validated (end-to-end data confirmed); exposing socks5"
                        .to_string(),
                );
            }
        }

        flush(&mut conn, &mut network, &mut send_buf, &mut pacer).await?;

        if conn.is_closed() {
            if !established_ever && !ech_retried && current_ech.is_some() {
                if let Some(retry) = tls::extract_ech_retry_configs(&mut conn) {
                    log::warn!(
                        "ech_required: retrying handshake with server retry_configs ({} bytes)",
                        retry.len()
                    );
                    ech_retried = true;
                    current_ech = Some(retry);

                    let scid_bytes = random_scid();
                    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
                    conn = quiche::connect(Some(&cfg.sni), &scid, local, peer, &mut config)?;
                    if let Some(ref ech) = current_ech {
                        tls::inject_ech(&mut conn, ech)?;
                    }

                    h3_conn = None;
                    req_stream = None;
                    capsules = CapsuleParser::new();
                    pacer.held_info = None;
                    flush(&mut conn, &mut network, &mut send_buf, &mut pacer).await?;
                    continue;
                }
            }

            if cfg.experimental_h3 {
                log_h3_path(peer, "closed", &conn);
                let stage = if ready_fired {
                    "C IP payload"
                } else if established_ever {
                    "B CONNECT-IP"
                } else {
                    "A QUIC handshake"
                };
                return Err(AetherError::Masque(format!(
                    "{stage}: {}",
                    verify_close_reason(&conn, req_stream.is_some())
                )));
            }
            log_or_debug(quiet, format!("connection closed: {:?}", conn.stats()));
            if let Some(e) = conn.peer_error() {
                log_or_debug(
                    quiet,
                    format!(
                        "peer closed: code=0x{:x} app={} reason={}",
                        e.error_code,
                        e.is_app,
                        String::from_utf8_lossy(&e.reason)
                    ),
                );
            }
            if let Some(e) = conn.local_error() {
                log_or_debug(
                    quiet,
                    format!(
                        "local closed: code=0x{:x} app={} reason={}",
                        e.error_code,
                        e.is_app,
                        String::from_utf8_lossy(&e.reason)
                    ),
                );
            }
            return Ok(());
        }
    }
}

fn log_h3_path(peer: SocketAddr, event: &str, conn: &quiche::Connection) {
    if let Some(path) = conn.path_stats().find(|path| path.active) {
        let stats = conn.stats();
        crate::app::h3_diagnostic(format!(
            "{peer} {event} quic_rtt={}ms quic_sent={} quic_lost={} quic_spurious_loss={} quic_recv={} datagram_tx={} datagram_rx={} datagram_lost={} datagram_max_payload={:?}",
            path.rtt.as_millis(),
            stats.sent,
            stats.lost,
            stats.spurious_lost,
            stats.recv,
            path.dgram_sent,
            path.dgram_recv,
            path.dgram_lost,
            conn.dgram_max_writable_len(),
        ));
    }
}

async fn sleep_opt(timeout: Option<Duration>) {
    match timeout {
        Some(d) => tokio::time::sleep(d).await,
        None => std::future::pending::<()>().await,
    }
}

fn log_or_debug(quiet: bool, msg: String) {
    if quiet {
        log::debug!("{msg}");
    } else {
        log::info!("{msg}");
    }
}

fn poll_h3(
    conn: &mut quiche::Connection,
    h3c: &mut h3::Connection,
    req_stream: u64,
    capsules: &mut CapsuleParser,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    quiet: bool,
    diagnostic_peer: Option<SocketAddr>,
) -> Result<bool> {
    let mut body = vec![0u8; 65535];
    let mut connect_ip_ok = false;

    loop {
        match h3c.poll(conn) {
            Ok((stream_id, h3::Event::Headers { list, .. })) => {
                if stream_id != req_stream {
                    continue;
                }
                for h in &list {
                    if h.name() == b":status" {
                        if let Some(peer) = diagnostic_peer {
                            crate::app::h3_diagnostic(format!(
                                "{peer} B CONNECT-IP status={}",
                                String::from_utf8_lossy(h.value())
                            ));
                        }
                        log_or_debug(
                            quiet,
                            format!("connect-ip status: {}", String::from_utf8_lossy(h.value())),
                        );
                        if h.value() == b"200" {
                            connect_ip_ok = true;
                        } else {
                            return Err(AetherError::Other(format!(
                                "connect-ip status {}",
                                String::from_utf8_lossy(h.value())
                            )));
                        }
                    }
                }
            }

            Ok((stream_id, h3::Event::Data)) => {
                if stream_id != req_stream {
                    continue;
                }
                while let Ok(n) = h3c.recv_body(conn, stream_id, &mut body) {
                    if n == 0 {
                        break;
                    }
                    capsules.push(&body[..n]);
                    drain_capsules(capsules, addr_tx)?;
                }
            }

            Ok((stream_id, h3::Event::Finished)) if diagnostic_peer.is_some() && stream_id == req_stream => {
                return Err(AetherError::Masque("CONNECT-IP stream finished".into()));
            }
            Ok((stream_id, h3::Event::Reset(code))) if diagnostic_peer.is_some() && stream_id == req_stream => {
                return Err(AetherError::Masque(format!("CONNECT-IP stream reset: {code}")));
            }
            Ok(_) => {}

            Err(h3::Error::Done) => break,
            Err(e) => return Err(AetherError::H3(e)),
        }
    }

    Ok(connect_ip_ok)
}

fn drain_capsules(capsules: &mut CapsuleParser, addr_tx: &Option<mpsc::Sender<AssignedAddr>>) -> Result<()> {
    loop {
        match capsules.next() {
            Ok(Some(masque::Capsule::AddressAssign(addrs))) => {
                for a in addrs {
                    if let Some(ip) = bytes_to_ip(a.ip_version, &a.address) {
                        log::info!("edge assigned {}/{}", ip, a.prefix_len);
                        if let Some(tx) = addr_tx {
                            let _ = tx.try_send(AssignedAddr {
                                ip,
                                prefix: a.prefix_len,
                            });
                        }
                    }
                }
            }
            Ok(Some(masque::Capsule::RouteAdvertisement(routes))) => {
                log::info!("received {} route advertisements", routes.len());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn bytes_to_ip(version: u8, bytes: &[u8]) -> Option<IpAddr> {
    match version {
        4 if bytes.len() == 4 => Some(IpAddr::V4([bytes[0], bytes[1], bytes[2], bytes[3]].into())),
        6 if bytes.len() == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(bytes);
            Some(IpAddr::V6(b.into()))
        }
        _ => None,
    }
}

fn drain_datagrams(
    conn: &mut quiche::Connection,
    req_stream: Option<u64>,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    buf: &mut [u8],
) -> bool {
    let sid = match req_stream {
        Some(s) => s,
        None => return false,
    };

    let mut delivered = false;
    loop {
        match conn.dgram_recv(buf) {
            Ok(n) => match masque::decode_ip_datagram(&buf[..n], sid) {
                Ok(Some(ip_packet)) => {
                    delivered = true;
                    match inbound_tx.try_send(ip_packet) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            log::trace!("inbound queue full, dropping datagram");
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => return delivered,
                    }
                }
                Ok(None) => {}
                Err(e) => log::trace!("decap: {e}"),
            },
            Err(quiche::Error::Done) => break,
            Err(e) => {
                log::trace!("dgram_recv: {e}");
                break;
            }
        }
    }
    delivered
}

async fn send_packet(
    network: &mut Network,
    data: &[u8],
    send_info: &quiche::SendInfo,
) -> Result<()> {
    match network {
        Network::Native { sock, stun, rescue } => {
            let sock = rescue.as_ref().and_then(Rescue::port).unwrap_or(sock);
            if let Some(stun) = stun {
                stun.before_packet(sock, send_info.to).await;
            }
            sock.send_to(data, send_info.to).await?;
        }
        Network::Carried(socket) => {
            socket.send(send_info.to, data).await?;
        }
    }
    Ok(())
}

async fn flush(
    conn: &mut quiche::Connection,
    network: &mut Network,
    out: &mut [u8],
    pacer: &mut Pacer,
) -> Result<()> {
    if pacer.enabled {
        return flush_paced(conn, network, out, pacer).await;
    }
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                send_packet(network, &out[..write], &send_info).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }

    Ok(())
}

async fn flush_paced(
    conn: &mut quiche::Connection,
    network: &mut Network,
    out: &mut [u8],
    pacer: &mut Pacer,
) -> Result<()> {
    if let Some(info) = pacer.held_info {
        if pacer.not_yet(info.at) && !conn.is_closed() {
            return Ok(());
        }
        pacer.held_info = None;
        let len = pacer.held_len;
        send_packet(network, &pacer.held[..len], &info).await?;
    }
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                if pacer.not_yet(send_info.at) && !conn.is_closed() {
                    pacer.held[..write].copy_from_slice(&out[..write]);
                    pacer.held_len = write;
                    pacer.held_info = Some(send_info);
                    break;
                }
                send_packet(network, &out[..write], &send_info).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(())
}

fn take_in(conn: &mut quiche::Connection, network: &mut Network, local: SocketAddr, (to, from, mut data): NetPacket) {
    let rescue = network.rescue();
    let before = rescue.as_ref().filter(|rescue| rescue.searching()).map(|_| conn.stats().recv);
    if let Err(e) = conn.recv(&mut data, quiche::RecvInfo { from, to: local }) {
        log::trace!("recv error: {e}");
    }
    if let Some(rescue) = rescue {
        if before.map_or(true, |before| conn.stats().recv != before) && rescue.heard(to) {
            let _ = conn.send_ack_eliciting();
        }
    }
}

pub fn default_authority() -> &'static str {
    "cloudflareaccess.com"
}

pub fn default_path() -> &'static str {
    "/"
}

pub fn default_sni() -> &'static str {
    consts::CONNECT_SNI
}

#[derive(Clone)]
pub struct VerifyParams {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub ech_config_list: Option<Vec<u8>>,
    pub noize: NoizeConfig,
    pub tls_curve_preset: crate::TlsCurvePreset,
    pub timeout: Duration,
    pub local_ipv4: Ipv4Addr,
}

pub async fn verify_masque(p: &VerifyParams) -> Result<Duration> {
    verify_masque_inner(p, data_check_enabled(), false).await
}

#[cfg(feature = "pow")]
pub(crate) async fn verify_masque_data_with_stun(p: &VerifyParams) -> Result<Duration> {
    verify_masque_inner(p, true, true).await
}

async fn verify_masque_inner(
    p: &VerifyParams,
    data_check: bool,
    stun_opener: bool,
) -> Result<Duration> {
    let bind: SocketAddr = if p.peer.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let sock = bind_udp_fast(bind).await?;
    #[cfg(windows)]
    crate::underlay::bind(&sock, p.peer.ip())?;
    sock.connect(p.peer).await?;
    let local = sock.local_addr()?;

    let mut config = tls::build_config(&TlsParams {
        cert_pem: &p.cert_pem,
        key_pem: &p.key_pem,
        curve_preset: p.tls_curve_preset,
        pin_endpoint: false,
        expected_pins: &[],
    })?;

    let scid_bytes = random_scid();
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    let mut conn = quiche::connect(Some(&p.sni), &scid, local, p.peer, &mut config)?;

    if let Some(ref ech) = p.ech_config_list {
        let _ = tls::inject_ech(&mut conn, ech);
    }

    let h3_config = h3::Config::new()?;
    let mut h3_conn: Option<h3::Connection> = None;
    let mut req_stream: Option<u64> = None;

    let probe_packet = masque::build_dns_probe_packet(p.local_ipv4);
    let mut connect_ip_ok = false;
    let mut last_probe = Instant::now();
    let mut dgram_buf = vec![0u8; 65535];
    let mut probe_successes: u32 = 0;

    let start = Instant::now();
    let deadline = start + p.timeout;

    if stun_opener {
        opener::send_stun(&sock, p.peer).await;
    }
    noize::pre_handshake(&sock, p.peer, &p.noize).await;

    flush_connected(&mut conn, &sock).await?;

    let mut buf = vec![0u8; 65535];

    loop {
        if Instant::now() >= deadline {
            return Err(AetherError::Other(format!(
                "verify timeout {}",
                verify_stage(&conn, req_stream.is_some())
            )));
        }

        let wait = match conn.timeout() {
            Some(t) => t.min(remaining(deadline)),
            None => remaining(deadline),
        };
        let wait = if connect_ip_ok {
            wait.min(Duration::from_millis(250))
        } else {
            wait
        };

        tokio::select! {
            r = sock.recv(&mut buf) => {
                match r {
                    Ok(n) => {
                        let mut hdr_buf = buf[..n].to_vec();
                        if let Ok(hdr) = quiche::Header::from_slice(&mut hdr_buf, quiche::MAX_CONN_ID_LEN) {
                            log::trace!("verify recv {} bytes type={:?} version=0x{:x} from {}", n, hdr.ty, hdr.version, p.peer);
                        }
                        let info = quiche::RecvInfo { from: p.peer, to: local };
                        if let Err(e) = conn.recv(&mut buf[..n], info) {
                            log::trace!("verify recv error from {}: {e}", p.peer);
                        }
                    }
                    Err(e) => return Err(AetherError::Io(e)),
                }
            }
            _ = tokio::time::sleep(wait) => {
                conn.on_timeout();
            }
        }

        if conn.is_established() && h3_conn.is_none() {
            let mut h3c = h3::Connection::with_transport(&mut conn, &h3_config)?;
            let headers = masque::connect_ip_request(&p.authority, &p.path);
            let sid = h3c.send_request(&mut conn, &headers, false)?;
            req_stream = Some(sid);
            h3_conn = Some(h3c);
        }

        if let (Some(h3c), Some(sid)) = (h3_conn.as_mut(), req_stream) {
            loop {
                match h3c.poll(&mut conn) {
                    Ok((stream_id, h3::Event::Headers { list, .. })) if stream_id == sid => {
                        for h in &list {
                            if h.name() == b":status" {
                                if h.value() == b"200" {
                                    if !data_check {
                                        // Hand the session back before leaving.
                                        // See `close_verify` for why this matters.
                                        close_verify(&mut conn, &sock).await;
                                        return Ok(start.elapsed());
                                    }
                                    connect_ip_ok = true;
                                    if let Some(sid) = req_stream {
                                        if let Ok(framed) =
                                            masque::encode_ip_datagram(sid, &probe_packet)
                                        {
                                            let _ = conn.dgram_send(&framed);
                                        }
                                    }
                                    last_probe = Instant::now();
                                } else {
                                    return Err(AetherError::Other(format!(
                                        "status {}",
                                        String::from_utf8_lossy(h.value())
                                    )));
                                }
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(h3::Error::Done) => break,
                    Err(e) => return Err(AetherError::H3(e)),
                }
            }
        }

        if connect_ip_ok {
            if last_probe.elapsed() >= Duration::from_millis(700) {
                if let Some(sid) = req_stream {
                    if let Ok(framed) = masque::encode_ip_datagram(sid, &probe_packet) {
                        let _ = conn.dgram_send(&framed);
                    }
                }
                last_probe = Instant::now();
            }

            if let Some(sid) = req_stream {
                loop {
                    match conn.dgram_recv(&mut dgram_buf) {
                        Ok(n) => {
                            if let Ok(Some(_)) = masque::decode_ip_datagram(&dgram_buf[..n], sid) {
                                probe_successes += 1;
                                if probe_successes >= DATA_PROBE_REQUIRED_SUCCESSES {
                                    close_verify(&mut conn, &sock).await;
                                    return Ok(start.elapsed());
                                }
                                if let Ok(framed) = masque::encode_ip_datagram(sid, &probe_packet) {
                                    let _ = conn.dgram_send(&framed);
                                }
                                last_probe = Instant::now();
                            }
                        }
                        Err(quiche::Error::Done) => break,
                        Err(_) => break,
                    }
                }
            }
        }

        flush_connected(&mut conn, &sock).await?;

        if conn.is_closed() {
            return Err(AetherError::Other(verify_close_reason(
                &conn,
                req_stream.is_some(),
            )));
        }
    }
}

fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

fn tls_alert_name(alert: u64) -> Option<&'static str> {
    Some(match alert {
        40 => "handshake_failure",
        42 => "bad_certificate",
        43 => "unsupported_certificate",
        44 => "certificate_revoked",
        45 => "certificate_expired",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        49 => "access_denied",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        112 => "unrecognized_name",
        116 => "certificate_required",
        120 => "no_application_protocol",
        _ => return None,
    })
}

/// Render a `CONNECTION_CLOSE` in terms of what it says about the failure.
fn describe_connection_error(err: &quiche::ConnectionError) -> String {
    let mut text = if err.is_app {
        format!("application error 0x{:x}", err.error_code)
    } else if (0x100..=0x1ff).contains(&err.error_code) {
        let alert = err.error_code - 0x100;
        match tls_alert_name(alert) {
            Some(name) => format!("TLS alert {alert} ({name})"),
            None => format!("TLS alert {alert}"),
        }
    } else {
        format!("transport error 0x{:x}", err.error_code)
    };

    let reason = String::from_utf8_lossy(&err.reason);
    let reason = reason.trim();
    if !reason.is_empty() {
        text.push_str(": ");
        text.push_str(reason);
    }
    text
}

pub const CONNECT_STAGE_AFTER_REQUEST: &str = "after the connect-ip request, before any :status";

fn verify_stage(conn: &quiche::Connection, connect_sent: bool) -> &'static str {
    if !conn.is_established() {
        "during the QUIC handshake"
    } else if connect_sent {
        CONNECT_STAGE_AFTER_REQUEST
    } else {
        "after the handshake, before the connect-ip request"
    }
}

fn verify_close_reason(conn: &quiche::Connection, connect_sent: bool) -> String {
    let stage = verify_stage(conn, connect_sent);

    let cause = if let Some(err) = conn.peer_error() {
        format!(
            "gateway sent CONNECTION_CLOSE ({})",
            describe_connection_error(err)
        )
    } else if let Some(err) = conn.local_error() {
        format!("closed locally ({})", describe_connection_error(err))
    } else if conn.is_timed_out() {
        "idle timeout, no CONNECTION_CLOSE".to_string()
    } else {
        "no CONNECTION_CLOSE frame".to_string()
    };

    format!("closed {stage}: {cause}")
}

async fn close_verify(conn: &mut quiche::Connection, sock: &UdpSocket) {
    let _ = conn.close(true, 0x00, b"verify-done");
    let _ = flush_connected(conn, sock).await;
}

async fn flush_connected(conn: &mut quiche::Connection, sock: &UdpSocket) -> Result<()> {
    let mut out = vec![0u8; MAX_DATAGRAM_SIZE];
    loop {
        match conn.send(&mut out) {
            Ok((write, _info)) => {
                sock.send(&out[..write]).await?;
            }
            Err(quiche::Error::Done) => break,
            Err(e) => return Err(AetherError::Quic(e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    #[tokio::test]
    async fn an_icmp_error_does_not_stop_the_reader() {
        let sock = Arc::new(bind_udp_fast("127.0.0.1:0".parse().unwrap()).await.unwrap());
        let local = sock.local_addr().unwrap();
        let closed = {
            let gone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            gone.local_addr().unwrap()
        };
        let (tx, mut rx) = mpsc::channel(4);
        let reader = spawn_reader(sock.clone(), local, tx);
        sock.send_to(b"nobody listens here", closed).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        let edge = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        edge.send_to(b"answer", local).await.unwrap();
        let received = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        assert_eq!(received.unwrap().expect("the reader ended").2, b"answer");
        reader.abort();
    }

    #[cfg(feature = "pow")]
    #[tokio::test]
    async fn stun_opens_both_the_probe_and_live_quic_socket() {
        async fn expect_stun_then_quic(socket: &UdpSocket) {
            let mut packet = [0; MAX_DATAGRAM_SIZE];
            let mut sources = Vec::new();
            for _ in 0..2 {
                let (len, from) = socket.recv_from(&mut packet).await.unwrap();
                assert_eq!(&packet[..2], &[0x00, 0x01]);
                assert_eq!(&packet[4..8], &[0x21, 0x12, 0xa4, 0x42]);
                assert_eq!(usize::from(u16::from_be_bytes([packet[2], packet[3]])) + 20, len);
                sources.push(from);
            }
            let (len, from) = socket.recv_from(&mut packet).await.unwrap();
            assert!(sources.iter().all(|source| *source == from));
            let header = quiche::Header::from_slice(&mut packet[..len], quiche::MAX_CONN_ID_LEN).unwrap();
            assert_eq!(header.ty, quiche::Type::Initial);
        }

        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = receiver.local_addr().unwrap();
        let keys = crate::account::generate_masque_keypair().unwrap();
        let params = VerifyParams {
            peer,
            sni: default_sni().into(),
            authority: default_authority().into(),
            path: default_path().into(),
            cert_pem: keys.cert_pem,
            key_pem: keys.key_pem,
            ech_config_list: None,
            noize: NoizeConfig::off(),
            tls_curve_preset: crate::TlsCurvePreset::Chrome,
            timeout: Duration::from_secs(10),
            local_ipv4: Ipv4Addr::LOCALHOST,
        };
        let check = tokio::time::timeout(Duration::from_secs(5), expect_stun_then_quic(&receiver));
        tokio::select! {
            result = check => result.expect("probe opener did not reach UDP receiver"),
            result = verify_masque_data_with_stun(&params) => panic!("probe exited early: {result:?}"),
        }

        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cfg = TunnelConfig {
            peer: receiver.local_addr().unwrap(),
            sni: params.sni,
            authority: params.authority,
            path: params.path,
            cert_pem: params.cert_pem,
            key_pem: params.key_pem,
            ech_config_list: params.ech_config_list,
            noize: params.noize,
            tls_curve_preset: params.tls_curve_preset,
            local_ipv4: params.local_ipv4,
            quiet: true,
            experimental_h3: false,
            stun_opener: true,
        };
        let (_channels, internals) = channels();
        let check = tokio::time::timeout(Duration::from_secs(5), expect_stun_then_quic(&receiver));
        tokio::select! {
            result = check => result.expect("live opener did not reach UDP receiver"),
            result = run(cfg, internals, None, None) => panic!("tunnel exited early: {result:?}"),
        }
    }

    #[derive(Default)]
    struct Line {
        silent: AtomicUsize,
        ports: Mutex<Vec<SocketAddr>>,
    }

    impl Line {
        fn passes(&self, port: SocketAddr) -> bool {
            let at = self.ports.lock().unwrap().iter().position(|known| *known == port);
            at.is_some_and(|at| at >= self.silent.load(Ordering::Relaxed))
        }

        fn opened(&self) -> usize {
            self.ports.lock().unwrap().len()
        }
    }

    async fn echo_server(socket: UdpSocket, line: Arc<Line>, keys: crate::account::MasqueKeyPair) {
        let local = socket.local_addr().unwrap();
        let mut config = tls::build_config(&TlsParams {
            cert_pem: &keys.cert_pem, key_pem: &keys.key_pem, curve_preset: crate::TlsCurvePreset::Chrome,
            pin_endpoint: false, expected_pins: &[],
        }).unwrap();
        let (mut buf, mut out) = (vec![0; 65535], vec![0; MAX_DATAGRAM_SIZE]);
        let mut session: Option<(quiche::Connection, Option<h3::Connection>)> = None;
        loop {
            let timeout = session.as_ref().and_then(|(conn, _)| conn.timeout()).unwrap_or(Duration::from_secs(60));
            match tokio::time::timeout(timeout, socket.recv_from(&mut buf)).await {
                Err(_) => session.iter_mut().for_each(|(conn, _)| conn.on_timeout()),
                Ok(received) => {
                    let (len, from) = received.unwrap();
                    if buf[..2] == [0, 1] && buf[4..8] == [0x21, 0x12, 0xa4, 0x42] {
                        let mut ports = line.ports.lock().unwrap();
                        if !ports.contains(&from) {
                            ports.push(from);
                        }
                        continue;
                    }
                    if !line.passes(from) {
                        continue;
                    }
                    let (conn, _) = session.get_or_insert_with(|| {
                        let id = random_scid();
                        (quiche::accept(&quiche::ConnectionId::from_ref(&id), None, local, from, &mut config).unwrap(), None)
                    });
                    let _ = conn.recv(&mut buf[..len], quiche::RecvInfo { from, to: local });
                }
            }
            let Some((conn, web)) = &mut session else { continue };
            if conn.is_established() && web.is_none() {
                *web = Some(h3::Connection::with_transport(conn, &h3::Config::new().unwrap()).unwrap());
            }
            if let Some(web) = web {
                while let Ok((stream, event)) = web.poll(conn) {
                    if matches!(event, h3::Event::Headers { .. }) {
                        web.send_response(conn, stream, &[h3::Header::new(b":status", b"200")], false).unwrap();
                    }
                }
            }
            while let Ok(len) = conn.dgram_recv(&mut buf) {
                let _ = conn.dgram_send(&buf[..len]);
            }
            while let Ok((len, info)) = conn.send(&mut out) {
                if line.passes(info.to) {
                    socket.send_to(&out[..len], info.to).await.unwrap();
                }
            }
        }
    }

    struct Tunnel {
        line: Arc<Line>,
        channels: Channels,
        task: tokio::task::JoinHandle<Result<()>>,
        _server: ReaderGuard,
    }

    impl Tunnel {
        async fn open() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (peer, line) = (socket.local_addr().unwrap(), Arc::new(Line::default()));
            let mut server = ReaderGuard::default();
            server.push(tokio::spawn(echo_server(socket, line.clone(), crate::account::generate_masque_keypair().unwrap())));
            let keys = crate::account::generate_masque_keypair().unwrap();
            let cfg = TunnelConfig {
                peer, sni: default_sni().into(), authority: default_authority().into(), path: default_path().into(),
                cert_pem: keys.cert_pem, key_pem: keys.key_pem, ech_config_list: None, noize: NoizeConfig::off(),
                tls_curve_preset: crate::TlsCurvePreset::Chrome, local_ipv4: Ipv4Addr::LOCALHOST,
                quiet: true, experimental_h3: false, stun_opener: true,
            };
            let (channels, internals) = channels();
            let (ready_tx, ready_rx) = oneshot::channel();
            let task = tokio::spawn(run(cfg, internals, None, Some(ready_tx)));
            tokio::time::timeout(Duration::from_secs(5), ready_rx).await.expect("the tunnel opens").unwrap();
            Self { line, channels, task, _server: server }
        }

        async fn answered_within(&mut self, limit: Duration) -> bool {
            while self.channels.inbound_rx.try_recv().is_ok() {}
            let mut packet = vec![0x45u8; 60];
            let end = Instant::now() + limit;
            while Instant::now() < end {
                packet[1] = packet[1].wrapping_add(1);
                self.channels.outbound_tx.send(packet.clone()).await.expect("the tunnel lives");
                if let Ok(Some(_)) = tokio::time::timeout(Duration::from_millis(100), self.channels.inbound_rx.recv()).await {
                    return true;
                }
            }
            false
        }
    }

    impl Drop for Tunnel {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[tokio::test]
    async fn an_h3_session_goes_on_from_a_new_port_when_its_flow_goes_silent() {
        let mut tunnel = Tunnel::open().await;
        assert!(tunnel.answered_within(Duration::from_secs(2)).await);
        assert_eq!(tunnel.line.opened(), 1);

        tunnel.line.silent.store(1, Ordering::Relaxed);
        assert!(tunnel.answered_within(Duration::from_secs(4)).await, "the session stayed silent");
        assert!(!tunnel.task.is_finished());
        assert!(tunnel.line.opened() >= 2);
        for _ in 0..5 {
            assert!(tunnel.answered_within(Duration::from_millis(500)).await);
        }
    }

    #[tokio::test]
    async fn new_ports_are_tried_until_one_gets_through() {
        let mut tunnel = Tunnel::open().await;
        assert!(tunnel.answered_within(Duration::from_secs(2)).await);
        tunnel.line.silent.store(3, Ordering::Relaxed);
        assert!(tunnel.answered_within(Duration::from_secs(5)).await, "the session stayed silent");
        assert!(tunnel.line.opened() >= 4);
    }

    #[tokio::test]
    async fn a_session_is_moved_only_once() {
        let mut tunnel = Tunnel::open().await;
        assert!(tunnel.answered_within(Duration::from_secs(2)).await);
        tunnel.line.silent.store(1, Ordering::Relaxed);
        assert!(tunnel.answered_within(Duration::from_secs(4)).await);
        let opened = tunnel.line.opened();
        tunnel.line.silent.store(opened, Ordering::Relaxed);
        assert!(!tunnel.answered_within(Duration::from_secs(4)).await);
        assert_eq!(tunnel.line.opened(), opened);
        assert!(!tunnel.task.is_finished());
    }

    #[tokio::test]
    async fn a_quiet_or_healthy_session_opens_no_port() {
        let mut tunnel = Tunnel::open().await;
        assert!(tunnel.answered_within(Duration::from_secs(2)).await);
        tokio::time::sleep(Duration::from_secs(3)).await;
        for _ in 0..10 {
            assert!(tunnel.answered_within(Duration::from_secs(1)).await);
        }
        assert_eq!(tunnel.line.opened(), 1);
    }

    #[tokio::test]
    async fn a_line_that_only_paused_keeps_its_port_and_its_rescue() {
        let mut tunnel = Tunnel::open().await;
        assert!(tunnel.answered_within(Duration::from_secs(2)).await);
        tunnel.line.silent.store(usize::MAX, Ordering::Relaxed);
        assert!(!tunnel.answered_within(Duration::from_secs(6)).await);
        let opened = tunnel.line.opened();
        assert!((2..=7).contains(&opened), "{opened} ports");
        tunnel.line.silent.store(0, Ordering::Relaxed);
        assert!(tunnel.answered_within(Duration::from_secs(4)).await);
        assert_eq!(tunnel.line.opened(), opened);
        tunnel.line.silent.store(opened, Ordering::Relaxed);
        assert!(tunnel.answered_within(Duration::from_secs(5)).await, "no second search");
    }

    #[tokio::test]
    async fn carrier_preserves_repeated_quic_sized_datagrams_and_filters_the_peer() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (client_ip_tx, server_ip_rx) = mpsc::channel(4);
            let (server_ip_tx, client_ip_rx) = mpsc::channel(4);
            let mtu = MAX_DATAGRAM_SIZE + 48;
            let client = crate::h3_carrier::Carrier::new("10.8.0.2", "", client_ip_tx);
            let (_addr_tx, addr_rx) = mpsc::channel(1);
            let client_rx = client.clone();
            let mut readers = ReaderGuard::default();
            readers.push(tokio::spawn(async move { let _ = client_rx.receive(client_ip_rx, addr_rx).await; }));
            let server = crate::netstack::spawn(
                "10.8.0.3", "", mtu, server_ip_rx, server_ip_tx,
            ).unwrap();
            let mut peer_udp = server.open_udp().await.unwrap();
            let stray = server.open_udp().await.unwrap();
            let peer = "10.8.0.3:49152".parse().unwrap();
            let (tx, mut rx) = mpsc::channel(4);
            let (local, mut network) = carried_path(&client, peer, tx).unwrap();
            let mut info = quiche::SendInfo { from: local, to: peer, at: Instant::now() };

            for sequence in 0..64u8 {
                let mut packet = vec![sequence; MAX_DATAGRAM_SIZE];
                send_packet(&mut network, &packet, &info).await.unwrap();
                let (client_addr, received) = peer_udp.from_stack.recv().await.unwrap();
                assert_eq!(received, packet);
                stray.send_to(client_addr, vec![0xa5]).await.unwrap();
                packet[0] ^= 0xff;
                peer_udp.send_to(client_addr, packet.clone()).await.unwrap();
                assert_eq!(rx.recv().await, Some((local, peer, packet)));
            }

            info.to.set_port(49153);
            assert!(send_packet(&mut network, b"wrong peer", &info).await.is_err());
        })
        .await
        .expect("carrier stalled or dropped a datagram");
    }

    #[test]
    fn quic_tuning_is_opt_in() {
        assert!(!quic_tuned_for(None));
        assert!(!quic_tuned_for(Some("")));
        assert!(!quic_tuned_for(Some("0")));
        assert!(quic_tuned_for(Some("1")));
        assert!(quic_tuned_for(Some("true")));
    }

    #[test]
    fn h3_data_validation_is_opt_in() {
        assert!(!data_check_enabled_for(None));
        assert!(data_check_enabled_for(Some("true")));
    }

    #[test]
    fn a_crypto_error_names_the_tls_alert() {
        let err = quiche::ConnectionError {
            is_app: false,
            error_code: 0x100 + 45,
            reason: Vec::new(),
        };

        assert_eq!(
            describe_connection_error(&err),
            "TLS alert 45 (certificate_expired)"
        );
    }

    /// An unnamed alert still reports its number rather than being swallowed.
    #[test]
    fn an_unknown_tls_alert_still_reports_its_number() {
        let err = quiche::ConnectionError {
            is_app: false,
            error_code: 0x100 + 99,
            reason: Vec::new(),
        };

        assert_eq!(describe_connection_error(&err), "TLS alert 99");
    }

    #[test]
    fn a_transport_error_is_not_mistaken_for_a_tls_alert() {
        let err = quiche::ConnectionError {
            is_app: false,
            error_code: 0x2,
            reason: Vec::new(),
        };

        assert_eq!(describe_connection_error(&err), "transport error 0x2");
    }

    #[test]
    fn an_application_error_is_labelled_as_application() {
        let err = quiche::ConnectionError {
            is_app: true,
            error_code: 0x101,
            reason: Vec::new(),
        };

        assert_eq!(describe_connection_error(&err), "application error 0x101");
    }

    #[test]
    fn the_reason_phrase_is_included_when_the_gateway_sends_one() {
        let err = quiche::ConnectionError {
            is_app: false,
            error_code: 0x100 + 48,
            reason: b"bad client cert".to_vec(),
        };

        assert_eq!(
            describe_connection_error(&err),
            "TLS alert 48 (unknown_ca): bad client cert"
        );
    }

    /// An empty or whitespace-only reason must not leave a dangling separator.
    #[test]
    fn an_empty_reason_phrase_adds_nothing() {
        let err = quiche::ConnectionError {
            is_app: false,
            error_code: 0x100 + 40,
            reason: b"   ".to_vec(),
        };

        assert_eq!(
            describe_connection_error(&err),
            "TLS alert 40 (handshake_failure)"
        );
    }

    #[test]
    fn the_diagnostically_important_alerts_are_named() {
        assert_eq!(tls_alert_name(45), Some("certificate_expired"));
        assert_eq!(tls_alert_name(48), Some("unknown_ca"));
        assert_eq!(tls_alert_name(40), Some("handshake_failure"));
        assert_eq!(tls_alert_name(116), Some("certificate_required"));
        assert_eq!(tls_alert_name(49), Some("access_denied"));
        assert_eq!(tls_alert_name(200), None);
    }
}
