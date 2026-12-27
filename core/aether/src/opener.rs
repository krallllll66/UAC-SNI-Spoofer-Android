// SPDX-License-Identifier: AGPL-3.0-only
// STUN opener adapted from CluvexStudio/Aether 88393a60b4976f334446ce59f125fa7426fa4ec7.

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rand::{Rng, RngCore};
use tokio::net::UdpSocket;

const REFRESH_AFTER: Duration = Duration::from_secs(15);
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
const STUN_FINGERPRINT_MASK: u32 = 0x5354_554e;
const PEER_REFLEXIVE_PRIORITY: u32 = 0x6e7f_1eff;

pub(crate) struct StunOpener {
    last_sent: Instant,
}

impl StunOpener {
    pub(crate) fn new() -> Self {
        Self { last_sent: Instant::now() }
    }

    pub(crate) async fn open(&mut self, sock: &UdpSocket, peer: SocketAddr) {
        send_stun(sock, peer).await;
        self.last_sent = Instant::now();
    }

    pub(crate) async fn before_packet(&mut self, sock: &UdpSocket, peer: SocketAddr) {
        let now = Instant::now();
        if now.duration_since(self.last_sent) >= REFRESH_AFTER {
            send_stun(sock, peer).await;
        }
        self.last_sent = now;
    }
}

pub(crate) async fn send_stun(sock: &UdpSocket, peer: SocketAddr) {
    for packet in CUSTOM.packets(peer) {
        let sent = match sock.peer_addr() {
            Ok(_) => sock.send(&packet).await,
            Err(_) => sock.send_to(&packet, peer).await,
        };
        if let Err(e) = sent {
            log::debug!("[opener] UDP opener packet was not sent: {e}");
        }
    }
}

fn connectivity_checks() -> [Vec<u8>; 2] {
    const ICE_CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rng = rand::thread_rng();
    let mut username = [b':'; 9];
    for (at, byte) in username.iter_mut().enumerate() {
        if at != 4 {
            *byte = ICE_CHARS[rng.gen_range(0..ICE_CHARS.len())];
        }
    }
    let mut tie_breaker = [0u8; 8];
    rng.fill_bytes(&mut tie_breaker);
    [
        connectivity_check(&username, &tie_breaker),
        connectivity_check(&username, &tie_breaker),
    ]
}

fn connectivity_check(username: &[u8], tie_breaker: &[u8; 8]) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut transaction = [0u8; 12];
    let mut integrity = [0u8; 20];
    rng.fill_bytes(&mut transaction);
    rng.fill_bytes(&mut integrity);

    let mut message = Vec::with_capacity(108);
    message.extend_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    message.extend_from_slice(&[0, 0]);
    message.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    message.extend_from_slice(&transaction);
    put_attribute(&mut message, 0x0006, username);
    put_attribute(&mut message, 0xc057, &[0, 1, 0, 10]);
    put_attribute(&mut message, 0x802a, tie_breaker);
    put_attribute(&mut message, 0x0024, &PEER_REFLEXIVE_PRIORITY.to_be_bytes());
    put_attribute(&mut message, 0x0008, &integrity);
    let length = (message.len() - 20 + 8) as u16;
    message[2..4].copy_from_slice(&length.to_be_bytes());
    let fingerprint = crc32(&message) ^ STUN_FINGERPRINT_MASK;
    put_attribute(&mut message, 0x8028, &fingerprint.to_be_bytes());
    message
}

fn put_attribute(message: &mut Vec<u8>, kind: u16, value: &[u8]) {
    message.extend_from_slice(&kind.to_be_bytes());
    message.extend_from_slice(&(value.len() as u16).to_be_bytes());
    message.extend_from_slice(value);
    message.resize(message.len().next_multiple_of(4), 0);
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
        })
    })
}

const MAX_PACKETS: usize = 12;
const MAX_PACKET_BYTES: usize = 1400;

static CUSTOM: CustomOpener = CustomOpener(RwLock::new(None));

struct CustomOpener(RwLock<Option<Arc<Vec<Recipe>>>>);

impl CustomOpener {
    fn set(&self, text: Option<&str>) -> Result<usize, String> {
        let recipes = text.map(parse).transpose()?;
        let count = recipes.as_ref().map_or(0, Vec::len);
        *self.0.write().unwrap_or_else(|poisoned| poisoned.into_inner()) = recipes.map(Arc::new);
        Ok(count)
    }

    fn packets(&self, peer: SocketAddr) -> Vec<Vec<u8>> {
        let recipes = self.0.read().unwrap_or_else(|poisoned| poisoned.into_inner()).clone();
        match recipes {
            Some(recipes) => recipes.iter().map(|recipe| render(recipe, peer)).collect(),
            None => connectivity_checks().into(),
        }
    }
}

pub(crate) fn use_for_session(text: Option<&str>) -> Result<(), String> {
    match CUSTOM.set(text)? {
        0 => {}
        count => log::info!("[opener] custom opener in use: {count} packet(s) before each handshake"),
    }
    Ok(())
}

pub(crate) type Recipe = Vec<Part>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Bytes(Vec<u8>),
    Random(usize, usize),
    Address,
    Digits,
    Letters,
}

pub(crate) fn parse(text: &str) -> Result<Vec<Recipe>, String> {
    let mut recipes = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if recipes.len() == MAX_PACKETS {
            return Err(format!("more than {MAX_PACKETS} packets"));
        }
        recipes.push(parse_packet(line).map_err(|reason| format!("line {}: {reason}", at + 1))?);
    }
    if recipes.is_empty() {
        return Err("no packets".into());
    }
    Ok(recipes)
}

fn parse_packet(line: &str) -> Result<Recipe, String> {
    let (kind, body) = line.split_once(':').ok_or("it does not begin with hex: or text:")?;
    let literal: fn(&str) -> Result<Vec<u8>, String> = match kind.trim().to_ascii_lowercase().as_str() {
        "hex" => hex_bytes,
        "text" => |text| Ok(text_bytes(text)),
        _ => return Err("it does not begin with hex: or text:".into()),
    };
    let mut recipe = Recipe::new();
    let mut rest = body.trim();
    while let Some((before, name, after)) = next_name(rest) {
        recipe.push(Part::Bytes(literal(before)?));
        recipe.push(named_part(name)?);
        rest = after;
    }
    recipe.push(Part::Bytes(literal(rest)?));
    recipe.retain(|part| *part != Part::Bytes(Vec::new()));

    let (least, most) = recipe.iter().map(Part::size).fold((0, 0), |sum, size| (sum.0 + size.0, sum.1 + size.1));
    if least == 0 {
        return Err("the packet is empty".into());
    }
    if most > MAX_PACKET_BYTES {
        return Err(format!("the packet is larger than {MAX_PACKET_BYTES} bytes"));
    }
    Ok(recipe)
}

fn next_name(text: &str) -> Option<(&str, &str, &str)> {
    let close = text.find('}')?;
    match text[..close].rfind('{') {
        Some(open) => Some((&text[..open], &text[open + 1..close], &text[close + 1..])),
        None => next_name(&text[close + 1..]).map(|(before, name, after)| {
            (&text[..close + 1 + before.len()], name, after)
        }),
    }
}

fn named_part(name: &str) -> Result<Part, String> {
    let unknown = || format!("{{{name}}} is unknown");
    let number = |digits: &str| -> Result<usize, String> {
        let plain = (1..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
        plain.then(|| digits.parse().ok()).flatten().ok_or_else(unknown)
    };
    match name {
        "ip" => Ok(Part::Address),
        "n" => Ok(Part::Digits),
        "w" => Ok(Part::Letters),
        _ => {
            if let Some(size) = name.strip_prefix('r') {
                return number(size).map(|size| Part::Random(size, size));
            }
            let (from, to) = name.strip_prefix('d').and_then(|sizes| sizes.split_once('-')).ok_or_else(unknown)?;
            let (from, to) = (number(from)?, number(to)?);
            Ok(Part::Random(from.min(to), from.max(to)))
        }
    }
}

fn hex_bytes(text: &str) -> Result<Vec<u8>, String> {
    let digits = text
        .replace("0x", "")
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ',' | ':' | '-'))
        .map(|c| c.to_digit(16).map(|digit| digit as u8).ok_or_else(|| format!("'{c}' is not a hex digit")))
        .collect::<Result<Vec<u8>, String>>()?;
    if digits.len() % 2 != 0 {
        return Err("a byte needs two hex digits".into());
    }
    Ok(digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect())
}

fn text_bytes(text: &str) -> Vec<u8> {
    let raw = text.as_bytes();
    let hex = |at: usize| raw.get(at).and_then(|b| (*b as char).to_digit(16)).map(|digit| digit as u8);
    let mut bytes = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        let (byte, length) = match (raw[at], raw.get(at + 1)) {
            (b'\\', Some(b'r')) => (b'\r', 2),
            (b'\\', Some(b'n')) => (b'\n', 2),
            (b'\\', Some(b'0')) => (0, 2),
            (b'\\', Some(b'\\')) => (b'\\', 2),
            (b'\\', Some(b'x')) => match (hex(at + 2), hex(at + 3)) {
                (Some(high), Some(low)) => (high << 4 | low, 4),
                _ => (b'\\', 1),
            },
            (byte, _) => (byte, 1),
        };
        bytes.push(byte);
        at += length;
    }
    bytes
}

impl Part {
    fn size(&self) -> (usize, usize) {
        match self {
            Part::Bytes(bytes) => (bytes.len(), bytes.len()),
            Part::Random(least, most) => (*least, *most),
            Part::Address => (7, 39),
            Part::Digits => (4, 4),
            Part::Letters => (8, 8),
        }
    }
}

fn render(recipe: &Recipe, peer: SocketAddr) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let mut packet = Vec::new();
    for part in recipe {
        match part {
            Part::Bytes(bytes) => packet.extend_from_slice(bytes),
            Part::Random(least, most) => {
                let start = packet.len();
                packet.resize(start + rng.gen_range(*least..=*most), 0);
                rng.fill_bytes(&mut packet[start..]);
            }
            Part::Address => packet.extend_from_slice(peer.ip().to_string().as_bytes()),
            Part::Digits => packet.extend_from_slice(rng.gen_range(1000..=9999).to_string().as_bytes()),
            Part::Letters => packet.extend((0..8).map(|_| rng.gen_range(b'a'..=b'z'))),
        }
    }
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer() -> SocketAddr {
        "162.159.192.1:2408".parse().unwrap()
    }

    fn one(text: &str) -> Vec<u8> {
        let recipes = parse(text).unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(recipes.len(), 1, "{text}");
        render(&recipes[0], peer())
    }

    #[test]
    fn a_hex_recipe_keeps_its_bytes_and_makes_new_random_ones_each_time() {
        let recipe = "hex: 000300742112a442 {r12} 0x00,20-00:20 {d2-5}";
        let (first, second) = (one(recipe), one(recipe));
        for packet in [&first, &second] {
            assert_eq!(packet[..8], [0x00, 0x03, 0x00, 0x74, 0x21, 0x12, 0xa4, 0x42]);
            assert_eq!(packet[20..24], [0x00, 0x20, 0x00, 0x20]);
            assert!((26..=29).contains(&packet.len()), "{}", packet.len());
        }
        assert_ne!(first[8..20], second[8..20]);
    }

    #[test]
    fn a_text_recipe_knows_its_escapes_and_names() {
        let packet = String::from_utf8(one(r"text: ITEM {n}@{ip} END\r\n{w}\x41\\n")).unwrap();
        let rest = packet.strip_prefix("ITEM ").unwrap();
        assert!(rest[..4].bytes().all(|b| b.is_ascii_digit()));
        let rest = rest[4..].strip_prefix("@162.159.192.1 END\r\n").unwrap();
        assert!(rest[..8].bytes().all(|b| b.is_ascii_lowercase()));
        assert_eq!(&rest[8..], "A\\n");
        assert_eq!(one(r"text: \0\x01config.bin\0"), b"\0\x01config.bin\0");
    }

    #[test]
    fn every_line_is_a_packet_and_blank_lines_are_not() {
        let recipes = parse("\r\n HEX: 00 \r\n\n text:a:b\n").unwrap();
        assert_eq!(recipes.iter().map(|r| render(r, peer())).collect::<Vec<_>>(), [b"\0".to_vec(), b"a:b".to_vec()]);
    }

    #[test]
    fn a_wrong_recipe_is_refused_with_its_line() {
        for (text, line) in [
            ("", 0), ("hello", 1), ("code: dtls", 1), ("hex:", 1), ("hex: 0", 1), ("hex: zz", 1), ("hex: 00 {x9}", 1),
            ("hex: 00\nhex: {r0}", 2), ("hex: {r1401}", 1), ("hex: 00 {r1400}", 1), ("hex: 00 {d1-1400}", 1),
            ("hex: {d0-9}", 1), ("hex: {r12", 1), ("hex: {r+1}", 1), ("hex: \u{6f1}\u{6f1}", 1),
        ] {
            let error = parse(text).expect_err(text);
            assert_eq!(error.contains(&format!("line {line}")), line > 0, "{text}: {error}");
        }
        assert!(parse(&"hex: 00\n".repeat(MAX_PACKETS)).is_ok());
        assert!(parse(&"hex: 00\n".repeat(MAX_PACKETS + 1)).is_err());
        assert_eq!(one("hex: {r1400}").len(), MAX_PACKET_BYTES);
    }

    #[test]
    fn a_session_without_an_opener_of_its_own_goes_back_to_stun() {
        let opener = CustomOpener(RwLock::new(None));
        assert_eq!(opener.packets(peer()).len(), 2);
        assert_eq!(opener.set(Some("hex: aabb")), Ok(1));
        assert_eq!(opener.packets(peer()), [vec![0xaa, 0xbb]]);
        assert!(opener.set(Some("hex: a")).is_err());
        assert_eq!(opener.packets(peer()), [vec![0xaa, 0xbb]]);
        assert_eq!(opener.set(None), Ok(0));
        let checks = opener.packets(peer());
        assert!(checks.len() == 2 && checks.iter().all(|check| check[4..8] == STUN_MAGIC_COOKIE.to_be_bytes()));
    }
}
