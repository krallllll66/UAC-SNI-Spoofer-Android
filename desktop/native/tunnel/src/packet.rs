use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const ICMP6: u8 = 58;

pub struct Packet<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub payload: &'a [u8],
    pub fragment: bool,
    pub piece: Option<Piece>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Piece {
    pub id: u32,
    pub offset: usize,
    pub more: bool,
}

pub fn parse(data: &[u8]) -> Option<Packet<'_>> {
    match data.first()? >> 4 {
        4 => {
            let header = usize::from(data[0] & 15) * 4;
            let total = usize::from(u16_at(data, 2)?);
            if header < 20 || total < header || data.len() < total {
                return None;
            }
            let place = u16_at(data, 6)?;
            let piece = Piece { id: u32::from(u16_at(data, 4)?), offset: usize::from(place & 0x1fff) * 8, more: place & 0x2000 != 0 };
            Some(Packet {
                src: <[u8; 4]>::try_from(&data[12..16]).ok()?.into(),
                dst: <[u8; 4]>::try_from(&data[16..20]).ok()?.into(),
                proto: data[9],
                payload: &data[header..total],
                fragment: place & 0x3fff != 0,
                piece: (place & 0x3fff != 0).then_some(piece),
            })
        }
        6 => {
            let total = 40 + usize::from(u16_at(data, 4)?);
            if data.len() < total {
                return None;
            }
            let (mut proto, mut at, mut piece) = (data[6], 40, None);
            while matches!(proto, 0 | 43 | 44 | 60) {
                let extension = data.get(at..total).filter(|rest| rest.len() >= 8)?;
                let size = if proto == 44 { 8 } else { 8 + usize::from(extension[1]) * 8 };
                if proto == 44 && u16_at(extension, 2)? & 0xfff9 != 0 {
                    let (place, id) = (u16_at(extension, 2)?, u32::from(u16_at(extension, 4)?) << 16 | u32::from(u16_at(extension, 6)?));
                    piece = Some(Piece { id, offset: usize::from(place & 0xfff8), more: place & 1 != 0 });
                }
                proto = extension[0];
                at += size;
            }
            Some(Packet {
                src: <[u8; 16]>::try_from(&data[8..24]).ok()?.into(),
                dst: <[u8; 16]>::try_from(&data[24..40]).ok()?.into(),
                proto,
                payload: data.get(at..total)?,
                fragment: piece.is_some(),
                piece,
            })
        }
        _ => None,
    }
}

impl<'a> Packet<'a> {
    fn ports(&self) -> Option<(SocketAddr, SocketAddr)> {
        Some((SocketAddr::new(self.src, u16_at(self.payload, 0)?), SocketAddr::new(self.dst, u16_at(self.payload, 2)?)))
    }

    pub fn udp(&self) -> Option<(SocketAddr, SocketAddr, &'a [u8])> {
        let (src, dst) = self.ports()?;
        let length = usize::from(u16_at(self.payload, 4)?);
        (self.proto == UDP && length >= 8).then_some(())?;
        Some((src, dst, self.payload.get(8..length)?))
    }

    pub fn tcp(&self) -> Option<(SocketAddr, SocketAddr, u8)> {
        let (src, dst) = self.ports()?;
        (self.proto == TCP && self.payload.len() >= 20).then(|| (src, dst, self.payload[13]))
    }
}

pub const FIN: u8 = 1;
pub const SYN: u8 = 2;
pub const RST: u8 = 4;
pub const ACK: u8 = 16;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

pub fn is_for_many(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] >= 224 || ip.is_unspecified(),
        IpAddr::V6(ip) => ip.is_multicast() || ip.is_unspecified(),
    }
}

pub fn udp(src: SocketAddr, dst: SocketAddr, data: &[u8]) -> Vec<u8> {
    let mut packet = start(src.ip(), dst.ip(), UDP, 8 + data.len());
    packet.extend(src.port().to_be_bytes());
    packet.extend(dst.port().to_be_bytes());
    packet.extend(((8 + data.len()) as u16).to_be_bytes());
    packet.extend([0, 0]);
    packet.extend(data);
    finish(packet, 6)
}

pub fn udp_in_pieces(src: SocketAddr, dst: SocketAddr, data: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    split(udp(src, dst, data), mtu)
}

pub fn echo_request<'a>(packet: &Packet, message: &'a [u8]) -> Option<&'a [u8]> {
    let kind = match (packet.proto, packet.dst) {
        (ICMP, IpAddr::V4(_)) => 8,
        (ICMP6, IpAddr::V6(_)) => 128,
        _ => return None,
    };
    (message.len() >= 8 && message.len() <= BIGGEST && message[..2] == [kind, 0]).then(|| &message[4..])
}

pub fn echo_reply(from: IpAddr, to: IpAddr, data: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    let (proto, kind) = if from.is_ipv4() { (ICMP, 0) } else { (ICMP6, 129) };
    let mut packet = start(from, to, proto, 4 + data.len());
    packet.extend([kind, 0, 0, 0]);
    packet.extend(data);
    split(finish(packet, 2), mtu)
}

fn split(packet: Vec<u8>, mtu: usize) -> Vec<Vec<u8>> {
    if packet.len() <= mtu {
        return vec![packet];
    }
    let v4 = packet[0] >> 4 == 4;
    let (header, extra) = if v4 { (20, 0) } else { (40, 8) };
    let room = (mtu - header - extra) / 8 * 8;
    let id = crate::random() as u32;
    let body = &packet[header..];
    let piece = |(at, part): (usize, &[u8])| {
        let offset = (at * room) as u16;
        let more = at * room + part.len() < body.len();
        let mut piece = packet[..header].to_vec();
        if v4 {
            piece[2..4].copy_from_slice(&((20 + part.len()) as u16).to_be_bytes());
            piece[4..6].copy_from_slice(&(id as u16).to_be_bytes());
            piece[6..8].copy_from_slice(&(offset / 8 | u16::from(more) << 13).to_be_bytes());
            piece[10..12].fill(0);
            let sum = checksum(0, &piece);
            piece[10..12].copy_from_slice(&sum.to_be_bytes());
        } else {
            piece[4..6].copy_from_slice(&((8 + part.len()) as u16).to_be_bytes());
            piece[6] = 44;
            piece.extend([packet[6], 0]);
            piece.extend((offset | u16::from(more)).to_be_bytes());
            piece.extend(id.to_be_bytes());
        }
        piece.extend(part);
        piece
    };
    body.chunks(room).enumerate().map(piece).collect()
}

pub const BIGGEST: usize = 8 + 8192;
const STARTED: usize = 16;
const TOGETHER: Duration = Duration::from_secs(2);

#[derive(Default)]
pub struct Pieces(Vec<Started>);

struct Started {
    of: (IpAddr, IpAddr, u8, u32),
    data: Vec<u8>,
    since: Instant,
}

impl Pieces {
    pub fn add(&mut self, packet: &Packet, now: Instant) -> Option<Vec<u8>> {
        let piece = packet.piece?;
        let of = (packet.src, packet.dst, packet.proto, piece.id);
        self.0.retain(|started| now - started.since < TOGETHER);
        let known = self.0.iter().position(|started| started.of == of).map(|at| self.0.remove(at));
        let mut started = match known {
            Some(started) if piece.offset > 0 => started,
            _ => Started { of, data: Vec::new(), since: now },
        };
        if piece.offset != started.data.len() || piece.offset + packet.payload.len() > BIGGEST {
            return None;
        }
        started.data.extend(packet.payload);
        if !piece.more {
            return Some(started.data);
        }
        if self.0.len() >= STARTED {
            self.0.remove(0);
        }
        self.0.push(started);
        None
    }
}

pub fn refuse(data: &[u8]) -> Option<Vec<u8>> {
    let packet = parse(data)?;
    if packet.fragment || is_for_many(packet.dst) || is_for_many(packet.src) {
        return None;
    }
    match packet.proto {
        TCP => reset(&packet),
        ICMP | ICMP6 => None,
        _ if packet.dst.is_ipv4() => {
            let header = usize::from(data[0] & 15) * 4;
            let quoted = &data[..data.len().min(header + 8)];
            Some(unreachable(&packet, ICMP, 3, 3, quoted))
        }
        _ => Some(unreachable(&packet, ICMP6, 1, 4, &data[..data.len().min(1232)])),
    }
}

fn unreachable(packet: &Packet, proto: u8, kind: u8, code: u8, quoted: &[u8]) -> Vec<u8> {
    let mut answer = start(packet.dst, packet.src, proto, 8 + quoted.len());
    answer.extend([kind, code, 0, 0, 0, 0, 0, 0]);
    answer.extend(quoted);
    finish(answer, 2)
}

fn reset(packet: &Packet) -> Option<Vec<u8>> {
    let (src, dst, flags) = packet.tcp()?;
    if flags & RST != 0 {
        return None;
    }
    let segment = packet.payload;
    let number = |at: usize| u32::from_be_bytes([segment[at], segment[at + 1], segment[at + 2], segment[at + 3]]);
    let data = segment.len().checked_sub(usize::from(segment[12] >> 4) * 4)? as u32;
    let (seq, ack, answer_flags) = if flags & ACK != 0 {
        (number(8), 0, RST)
    } else {
        let taken = data + u32::from(flags & SYN != 0) + u32::from(flags & FIN != 0);
        (0, number(4).wrapping_add(taken), RST | ACK)
    };
    let mut answer = start(packet.dst, packet.src, TCP, 20);
    answer.extend(dst.port().to_be_bytes());
    answer.extend(src.port().to_be_bytes());
    answer.extend(seq.to_be_bytes());
    answer.extend(ack.to_be_bytes());
    answer.extend([5 << 4, answer_flags, 0, 0, 0, 0, 0, 0]);
    Some(finish(answer, 16))
}

fn start(src: IpAddr, dst: IpAddr, proto: u8, payload: usize) -> Vec<u8> {
    let mut packet = Vec::with_capacity(40 + payload);
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            packet.extend([0x45, 0]);
            packet.extend(((20 + payload) as u16).to_be_bytes());
            packet.extend([0, 0, 0x40, 0, 64, proto, 0, 0]);
            packet.extend(src.octets());
            packet.extend(dst.octets());
            let sum = checksum(0, &packet);
            packet[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            packet.extend([0x60, 0, 0, 0]);
            packet.extend((payload as u16).to_be_bytes());
            packet.extend([proto, 64]);
            packet.extend(src.octets());
            packet.extend(dst.octets());
        }
        _ => unreachable!("both ends of a packet have the same family"),
    }
    packet
}

fn finish(mut packet: Vec<u8>, at: usize) -> Vec<u8> {
    let (header, addresses, proto) = if packet[0] >> 4 == 4 { (20, 12, packet[9]) } else { (40, 8, packet[6]) };
    let length = (packet.len() - header) as u32;
    let pseudo = if proto == ICMP { 0 } else { add(length + u32::from(proto), &packet[addresses..header]) };
    let sum = match checksum(pseudo, &packet[header..]) {
        0 if proto == UDP => 0xffff,
        sum => sum,
    };
    packet[header + at..header + at + 2].copy_from_slice(&sum.to_be_bytes());
    packet
}

fn add(mut sum: u32, data: &[u8]) -> u32 {
    for pair in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
    }
    sum
}

fn checksum(start: u32, data: &[u8]) -> u16 {
    let mut sum = add(start, data);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}