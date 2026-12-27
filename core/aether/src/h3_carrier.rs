use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet, Ipv6Repr, UdpPacket, UdpRepr};
use tokio::sync::mpsc;

use crate::error::{AetherError, Result};
use crate::quic::{AssignedAddr, NetPacket, MAX_DATAGRAM_SIZE};

const FIRST_PORT: u16 = 49152;

#[derive(Clone)]
pub struct Carrier {
    state: Arc<State>,
    outbound: mpsc::Sender<Vec<u8>>,
}

struct State {
    addresses: RwLock<(Option<Ipv4Addr>, Option<Ipv6Addr>)>,
    routes: Mutex<Routes>,
    stack: RwLock<Option<mpsc::Sender<Vec<u8>>>>,
}

struct Routes {
    ports: HashMap<u16, Route>,
    next_port: u16,
}

struct Route {
    peer: SocketAddr,
    quic_local: SocketAddr,
    inbound: mpsc::Sender<NetPacket>,
}

pub struct CarrierSocket {
    carrier: Carrier,
    source_port: u16,
    peer: SocketAddr,
}

#[cfg(feature = "direct-support")]
const DNS_RESENDS: [std::time::Duration; 3] = [
    std::time::Duration::from_millis(1_200),
    std::time::Duration::from_millis(2_400),
    std::time::Duration::from_millis(4_800),
];

#[cfg(feature = "direct-support")]
pub async fn dns_round_trip(
    carrier: &Carrier,
    server: SocketAddr,
    limit: std::time::Duration,
) -> Result<std::time::Duration> {
    use tokio::time::{timeout_at, Instant};
    const NAME: &str = "example.com";
    const A: u16 = 1;
    let timed_out = || AetherError::Masque("carrier DNS probe timed out".into());
    let begun = Instant::now();
    let deadline = begun + limit;
    let (tx, mut rx) = mpsc::channel(4);
    let socket = carrier.open(server, "127.0.0.1:0".parse().unwrap(), tx)?;
    let mut resends = DNS_RESENDS.into_iter().filter(|after| *after < limit).map(|after| begun + after);
    let mut copies = Vec::new();
    loop {
        let (query, id) = crate::socks::build_dns_query(NAME, A);
        copies.push((id, Instant::now()));
        timeout_at(deadline, socket.send(server, &query)).await.map_err(|_| timed_out())??;
        let next = resends.next();
        while let Ok(reply) = timeout_at(next.unwrap_or(deadline), rx.recv()).await {
            let Some((_, _, reply)) = reply else {
                return Err(AetherError::Masque("carrier DNS probe closed".into()));
            };
            let answered = copies.iter().find(|(id, _)| crate::socks::dns_response_matches(&reply, *id, NAME, A));
            if let Some((_, sent)) = answered {
                return Ok(sent.elapsed());
            }
        }
        if next.is_none() {
            return Err(timed_out());
        }
    }
}
impl Carrier {
    pub(crate) fn new(ipv4: &str, ipv6: &str, outbound: mpsc::Sender<Vec<u8>>) -> Self {
        let addresses = (
            ipv4.split('/').next().and_then(|ip| ip.parse().ok()),
            ipv6.split('/').next().and_then(|ip| ip.parse().ok()),
        );
        Self {
            state: Arc::new(State {
                addresses: RwLock::new(addresses),
                routes: Mutex::new(Routes {
                    ports: HashMap::new(),
                    next_port: FIRST_PORT,
                }),
                stack: RwLock::new(None),
            }),
            outbound,
        }
    }

    pub fn open(
        &self,
        peer: SocketAddr,
        quic_local: SocketAddr,
        inbound: mpsc::Sender<NetPacket>,
    ) -> Result<CarrierSocket> {
        let mut routes = self.state.routes.lock();
        for _ in FIRST_PORT..=u16::MAX {
            let port = routes.next_port;
            routes.next_port = port.checked_add(1).unwrap_or(FIRST_PORT);
            if let std::collections::hash_map::Entry::Vacant(entry) = routes.ports.entry(port) {
                entry.insert(Route {
                    peer,
                    quic_local,
                    inbound,
                });
                return Ok(CarrierSocket {
                    carrier: self.clone(),
                    source_port: port,
                    peer,
                });
            }
        }
        Err(AetherError::Masque("carrier UDP ports exhausted".into()))
    }

    #[cfg(feature = "direct-support")]
    pub fn attach_stack(
        &self,
        mtu: usize,
    ) -> Result<(crate::netstack::StackHandle, tokio::task::AbortHandle)> {
        let (v4, v6) = *self.state.addresses.read();
        let v4 = v4.map_or_else(String::new, |ip| ip.to_string());
        let v6 = v6.map_or_else(String::new, |ip| ip.to_string());
        let (inbound, inbound_rx) = mpsc::channel(256);
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);
        let stack = crate::netstack::spawn(&v4, &v6, mtu, inbound_rx, outbound_tx)?;
        *self.state.stack.write() = Some(inbound);
        let outbound = self.outbound.clone();
        let pump = tokio::spawn(async move {
            while let Some(packet) = outbound_rx.recv().await {
                if outbound.send(packet).await.is_err() {
                    break;
                }
            }
        });
        Ok((stack, pump.abort_handle()))
    }

    #[cfg(feature = "direct-support")]
    pub fn detach_stack(&self) {
        *self.state.stack.write() = None;
    }

    fn address(&self, ipv4: bool) -> Option<IpAddr> {
        let addrs = self.state.addresses.read();
        if ipv4 {
            addrs.0.map(IpAddr::V4)
        } else {
            addrs.1.map(IpAddr::V6)
        }
    }

    pub(crate) async fn receive(
        &self,
        mut packets: mpsc::Receiver<Vec<u8>>,
        mut assignments: mpsc::Receiver<AssignedAddr>,
    ) -> Result<()> {
        let mut updates_open = true;
        loop {
            tokio::select! {
                biased;
                address = assignments.recv(), if updates_open => match address {
                    Some(address) => {
                        let mut addrs = self.state.addresses.write();
                        match address.ip {
                            IpAddr::V4(ip) => addrs.0 = Some(ip),
                            IpAddr::V6(ip) => addrs.1 = Some(ip),
                        }
                    }
                    None => updates_open = false,
                },
                packet = packets.recv() => match packet {
                    Some(packet) => self.forward(packet).await,
                    None => return Ok(()),
                },
            }
        }
    }

    async fn forward(&self, mut packet: Vec<u8>) {
        let route = decode_udp(&packet)
            .filter(|(_, local, _)| self.address(local.is_ipv4()) == Some(local.ip()))
            .and_then(|(peer, local, payload)| {
                self.state
                    .routes
                    .lock()
                    .ports
                    .get(&local.port())
                    .filter(|entry| entry.peer == peer)
                    .map(|entry| (entry.quic_local, entry.inbound.clone(), peer, payload))
            });
        let Some((quic_local, sender, peer, payload)) = route else {
            let stack = self.state.stack.read().clone();
            if let Some(stack) = stack {
                let _ = stack.send(packet).await;
            }
            return;
        };
        let len = payload.len();
        packet.copy_within(payload, 0);
        packet.truncate(len);
        let _ = sender.send((quic_local, peer, packet)).await;
    }
}

impl CarrierSocket {
    pub async fn send(&self, peer: SocketAddr, data: &[u8]) -> Result<()> {
        if peer != self.peer || data.len() > MAX_DATAGRAM_SIZE {
            return Err(AetherError::Masque("invalid carried QUIC send".into()));
        }
        let source = self
            .carrier
            .address(peer.is_ipv4())
            .ok_or_else(|| AetherError::Masque("carrier missing address for QUIC family".into()))?;
        let permit = self
            .carrier
            .outbound
            .reserve()
            .await
            .map_err(|_| AetherError::Masque("carrier send stream closed".into()))?;
        permit.send(encode_udp(
            SocketAddr::new(source, self.source_port),
            peer,
            data,
        ));
        Ok(())
    }
}

impl Drop for CarrierSocket {
    fn drop(&mut self) {
        self.carrier
            .state
            .routes
            .lock()
            .ports
            .remove(&self.source_port);
    }
}

fn encode_udp(source: SocketAddr, dest: SocketAddr, data: &[u8]) -> Vec<u8> {
    let caps = ChecksumCapabilities::default();
    let ip_header_len = if source.is_ipv4() { 20 } else { 40 };
    let udp_len = 8 + data.len();
    let mut packet = vec![0; ip_header_len + udp_len];
    let (header, udp) = packet.split_at_mut(ip_header_len);
    match (source.ip(), dest.ip()) {
        (IpAddr::V4(src_addr), IpAddr::V4(dst_addr)) => Ipv4Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        }
        .emit(&mut Ipv4Packet::new_unchecked(header), &caps),
        (IpAddr::V6(src_addr), IpAddr::V6(dst_addr)) => Ipv6Repr {
            src_addr,
            dst_addr,
            next_header: IpProtocol::Udp,
            payload_len: udp_len,
            hop_limit: 64,
        }
        .emit(&mut Ipv6Packet::new_unchecked(header)),
        _ => unreachable!("bound QUIC peer and source have the same IP family"),
    }
    UdpRepr {
        src_port: source.port(),
        dst_port: dest.port(),
    }
    .emit(
        &mut UdpPacket::new_unchecked(udp),
        &source.ip().into(),
        &dest.ip().into(),
        data.len(),
        |out| out.copy_from_slice(data),
        &caps,
    );
    packet
}

fn decode_udp(packet: &[u8]) -> Option<(SocketAddr, SocketAddr, std::ops::Range<usize>)> {
    let (source, dest, payload, header_len) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Udp
                || ip.more_frags()
                || ip.frag_offset() != 0
                || !ip.verify_checksum()
            {
                return None;
            }
            (
                IpAddr::V4(ip.src_addr()),
                IpAddr::V4(ip.dst_addr()),
                ip.payload(),
                ip.header_len() as usize,
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(packet).ok()?;
            if ip.next_header() != IpProtocol::Udp {
                return None;
            }
            (
                IpAddr::V6(ip.src_addr()),
                IpAddr::V6(ip.dst_addr()),
                ip.payload(),
                40,
            )
        }
        _ => return None,
    };
    let udp = UdpPacket::new_checked(payload).ok()?;
    if (udp.checksum() == 0 && source.is_ipv6())
        || (udp.checksum() != 0 && !udp.verify_checksum(&source.into(), &dest.into()))
    {
        return None;
    }
    let end = header_len + usize::from(udp.len());
    Some((
        SocketAddr::new(source, udp.src_port()),
        SocketAddr::new(dest, udp.dst_port()),
        header_len + 8..end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "direct-support")]
    use std::time::Duration;

    #[tokio::test]
    async fn ipv6_carrier_applies_send_backpressure_and_checks_its_receive_address() {
        let (outbound, mut sent) = mpsc::channel(1);
        let carrier = Carrier::new("", "fd00::2", outbound);
        let peer = "[fd00::3]:1701".parse().unwrap();
        let quic_local = "[::]:0".parse().unwrap();
        let (inbound, mut received) = mpsc::channel(1);
        let socket = carrier.open(peer, quic_local, inbound).unwrap();

        socket.send(peer, b"one").await.unwrap();
        let second = socket.send(peer, b"two");
        tokio::pin!(second);
        assert!(futures::poll!(&mut second).is_pending());

        let first = sent.recv().await.unwrap();
        let (source, dest, data) = decode_udp(&first).unwrap();
        assert_eq!(source.ip(), "fd00::2".parse::<IpAddr>().unwrap());
        assert_eq!(dest, peer);
        assert_eq!(&first[data], b"one");
        second.await.unwrap();
        let second = sent.recv().await.unwrap();
        assert_eq!(&second[decode_udp(&second).unwrap().2], b"two");

        let other = SocketAddr::new("fd00::4".parse().unwrap(), source.port());
        carrier.forward(encode_udp(peer, other, b"wrong IP")).await;
        assert!(received.try_recv().is_err());
        let mut invalid = encode_udp(peer, source, b"wrong checksum");
        *invalid.last_mut().unwrap() ^= 1;
        carrier.forward(invalid).await;
        assert!(received.try_recv().is_err());
        carrier.forward(encode_udp(peer, source, b"reply")).await;
        assert_eq!(
            received.try_recv().unwrap(),
            (quic_local, peer, b"reply".to_vec())
        );
    }

    #[cfg(feature = "direct-support")]
    async fn slow_carrier(delay: Option<Duration>, lose: usize, asked: Arc<Mutex<usize>>) -> Carrier {
        let server = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let edge = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        edge.connect(server.local_addr().unwrap()).await.unwrap();
        tokio::spawn(async move {
            let mut query = [0; 2_048];
            while let Ok((len, from)) = server.recv_from(&mut query).await {
                let count = { let mut asked = asked.lock(); *asked += 1; *asked };
                let Some(delay) = delay.filter(|_| count > lose) else { continue };
                let mut answer = query[..len].to_vec();
                answer[2] |= 0x80;
                let server = server.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = server.send_to(&answer, from).await;
                });
            }
        });
        let (outbound, mut sent) = mpsc::channel::<Vec<u8>>(16);
        let carrier = Carrier::new("10.8.0.2", "", outbound);
        let (inbound, packets) = mpsc::channel(16);
        let (addresses, assignments) = mpsc::channel(1);
        let receiver = carrier.clone();
        tokio::spawn(async move { let _keep = addresses; receiver.receive(packets, assignments).await });
        tokio::spawn(async move {
            let mut answer = [0; 2_048];
            loop {
                tokio::select! {
                    packet = sent.recv() => {
                        let Some(packet) = packet else { return };
                        let (source, dest, data) = decode_udp(&packet).unwrap();
                        let mut message = packet[data].to_vec();
                        message.extend(source.port().to_be_bytes());
                        let SocketAddr::V4(dest) = dest else { unreachable!() };
                        message.extend(dest.ip().octets());
                        edge.send(&message).await.unwrap();
                    }
                    Ok(len) = edge.recv(&mut answer) => {
                        let (message, route) = answer[..len].split_at(len - 6);
                        let port = u16::from_be_bytes([route[0], route[1]]);
                        let peer = SocketAddr::from(([route[2], route[3], route[4], route[5]], 53));
                        let _ = inbound.send(encode_udp(peer, SocketAddr::from(([10, 8, 0, 2], port)), message)).await;
                    }
                }
            }
        });
        carrier
    }

    #[cfg(feature = "direct-support")]
    #[tokio::test]
    async fn a_slow_answer_is_an_answer() {
        let server = SocketAddr::from(([1, 1, 1, 1], 53));
        let limit = Duration::from_secs(4);
        let ask = |delay: Option<u64>, lose| async move {
            let asked = Arc::new(Mutex::new(0));
            let carrier = slow_carrier(delay.map(Duration::from_millis), lose, asked.clone()).await;
            let begun = std::time::Instant::now();
            let rtt = dns_round_trip(&carrier, server, limit).await.ok().map(|rtt| rtt.as_millis());
            let asked = *asked.lock();
            println!("answer after {delay:?} ms, {lose} lost: rtt={rtt:?} took={} ms, sent {asked}", begun.elapsed().as_millis());
            (rtt, begun.elapsed(), asked)
        };
        let (quick, weak, weaker, lost, silent) =
            tokio::join!(ask(Some(100), 0), ask(Some(1_500), 0), ask(Some(3_000), 0), ask(Some(100), 1), ask(None, 0));
        assert!((90..600).contains(&quick.0.unwrap()), "{quick:?}");
        assert_eq!(quick.2, 1, "a quick line is asked once");
        assert!((1_450..2_100).contains(&weak.0.expect("1.5 s")), "{weak:?}");
        assert!((2_950..3_600).contains(&weaker.0.expect("3 s")), "{weaker:?}");
        assert!((90..600).contains(&lost.0.unwrap()), "{lost:?}");
        assert_eq!(silent.0, None);
        assert!((Duration::from_millis(3_900)..Duration::from_millis(4_800)).contains(&silent.1), "{silent:?}");
        assert_eq!(silent.2, 3);
    }

    #[cfg(feature = "direct-support")]
    #[tokio::test]
    async fn a_late_wireguard_answer_needs_more_than_four_seconds() {
        use boringtun::noise::{Tunn, TunnResult};
        use boringtun::x25519::{PublicKey, StaticSecret};
        async fn handshake(limit: Duration) -> Option<Duration> {
            let (ours, theirs) = ([7u8; 32], [9u8; 32]);
            let gateway = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = gateway.local_addr().unwrap();
            let client = PublicKey::from(&StaticSecret::from(ours));
            let gateway = tokio::spawn(async move {
                let mut tunn = Tunn::new(StaticSecret::from(theirs), client, None, None, 1, None).unwrap();
                let (mut packet, mut out) = ([0; 2_048], [0; 2_048]);
                for _ in 0..2 {
                    gateway.recv_from(&mut packet).await.unwrap();
                }
                let (len, from) = gateway.recv_from(&mut packet).await.unwrap();
                tokio::time::sleep(Duration::from_secs(3)).await;
                let TunnResult::WriteToNetwork(answer) = tunn.decapsulate(None, &packet[..len], &mut out) else {
                    panic!("no handshake response")
                };
                gateway.send_to(answer, from).await.unwrap();
                std::future::pending::<()>().await
            });
            let public = PublicKey::from(&StaticSecret::from(theirs)).to_bytes();
            let result = crate::wireguard::verify_endpoint(
                peer, ours, public, [0; 3], "172.16.0.2".parse().unwrap(),
                &crate::aethernoize::from_profile("off"), false, limit, Some(20),
            ).await;
            gateway.abort();
            result.ok()
        }
        let (short, long) = tokio::join!(handshake(Duration::from_secs(4)), handshake(Duration::from_secs(9)));
        println!("handshake over a 3 s line, two packets lost: limit 4 s {short:?}, limit 9 s {long:?}");
        assert!(short.is_none());
        assert!((Duration::from_millis(4_900)..Duration::from_millis(6_500)).contains(&long.unwrap()), "{long:?}");
    }

    #[tokio::test]
    async fn an_attached_stack_gets_the_packets_that_no_udp_route_claims() {
        let (outbound, _sent) = mpsc::channel(4);
        let carrier = Carrier::new("", "fd00::2", outbound);
        let peer: SocketAddr = "[fd00::3]:1701".parse().unwrap();
        let (inbound, mut received) = mpsc::channel(1);
        let socket = carrier.open(peer, "[::]:0".parse().unwrap(), inbound).unwrap();
        socket.send(peer, b"x").await.unwrap();
        let source = SocketAddr::new("fd00::2".parse().unwrap(), FIRST_PORT);
        let (stack, mut taken) = mpsc::channel(4);
        *carrier.state.stack.write() = Some(stack);

        carrier.forward(encode_udp(peer, source, b"reply")).await;
        assert!(received.try_recv().is_ok());
        assert!(taken.try_recv().is_err());
        let other = encode_udp(peer, SocketAddr::new(source.ip(), 50_000), b"dns");
        carrier.forward(other.clone()).await;
        assert_eq!(taken.try_recv().unwrap(), other);
        carrier.forward(vec![0x45, 0, 0, 20]).await;
        assert_eq!(taken.try_recv().unwrap(), vec![0x45, 0, 0, 20]);
    }
}
