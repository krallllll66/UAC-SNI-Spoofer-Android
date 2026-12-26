pub const TRY_AGAIN: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
const OUT_OF_TURN: [u8; 6] = [23, 3, 3, 0, 1, 0];

const CHANGE_CIPHER: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const ROOT: [u8; 15] = [1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
const NO_LUCK: u8 = 2;

const MOST: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Tls,
    Http,
    Dns,
}

impl Kind {
    pub fn port(self) -> u16 {
        match self {
            Kind::Tls => 443,
            Kind::Http => 80,
            Kind::Dns => 53,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Useless;

pub struct Probe {
    kind: Kind,
    first: Vec<u8>,
    heard: Vec<u8>,
    talk: Vec<u8>,
    number: u16,
}

impl Probe {
    pub fn new(kind: Kind, host: &str, is_name: bool) -> Probe {
        Probe::with_page(kind, host, is_name, "/")
    }

    pub fn with_page(kind: Kind, host: &str, is_name: bool, page: &str) -> Probe {
        let number = crate::random() as u16;
        let first = match kind {
            Kind::Tls => hello(is_name.then_some(host)),
            Kind::Http => format!("HEAD {page} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n").into_bytes(),
            Kind::Dns => dns_question(number),
        };
        Probe { kind, first, heard: Vec::new(), talk: Vec::new(), number }
    }

    pub fn first(&self) -> &[u8] {
        &self.first
    }

    pub fn question(&mut self) -> Vec<u8> {
        match self.kind {
            Kind::Tls => OUT_OF_TURN.to_vec(),
            Kind::Http => self.first.clone(),
            Kind::Dns => {
                self.number = self.number.wrapping_add(1);
                dns_question(self.number)
            }
        }
    }

    pub fn opened(&mut self, data: &[u8]) -> Result<bool, Useless> {
        if self.kind != Kind::Tls {
            return Ok(self.answered(data)? && self.finished(&[])?);
        }
        self.keep(data)?;
        while let Some((kind, body)) = self.record()? {
            match kind {
                HANDSHAKE => self.talk.extend(body),
                CHANGE_CIPHER => continue,
                _ => return Err(Useless),
            }
            if self.talk.len() > MOST {
                return Err(Useless);
            }
            if hello_is_over(&self.talk)? {
                self.talk = Vec::new();
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub fn idle(&mut self, data: &[u8]) -> Result<(), Useless> {
        self.keep(data)?;
        if self.kind != Kind::Tls {
            return Err(Useless);
        }
        while let Some((kind, _)) = self.record()? {
            if kind != CHANGE_CIPHER {
                return Err(Useless);
            }
        }
        Ok(())
    }

    pub fn answered(&mut self, data: &[u8]) -> Result<bool, Useless> {
        self.keep(data)?;
        if self.kind == Kind::Http {
            let Some(line) = self.heard.get(..12) else { return Ok(false) };
            let status = line.strip_prefix(b"HTTP/1.").and_then(|rest| rest.strip_prefix(b"1 ").or(rest.strip_prefix(b"0 "))).ok_or(Useless)?;
            return if matches!(status, b"408" | b"502" | b"503" | b"504") { Err(Useless) } else { Ok(true) };
        }
        if self.kind == Kind::Dns {
            let Some(&[_, _, a, b, flags, more]) = self.heard.first_chunk::<6>() else { return Ok(false) };
            let right = u16::from_be_bytes([a, b]) == self.number && flags & 0xf8 == 0x80 && more & 15 != NO_LUCK;
            return if right { Ok(true) } else { Err(Useless) };
        }
        while let Some((kind, body)) = self.record()? {
            match (kind, &body[..]) {
                (CHANGE_CIPHER, _) => {}
                (ALERT, [2, code]) if *code != 0 => return Ok(true),
                _ => return Err(Useless),
            }
        }
        Ok(false)
    }

    pub fn finished(&mut self, data: &[u8]) -> Result<bool, Useless> {
        self.keep(data)?;
        if self.kind == Kind::Dns {
            let Some(&[high, low]) = self.heard.first_chunk::<2>() else { return Ok(false) };
            let end = 2 + usize::from(u16::from_be_bytes([high, low]));
            if end < 14 || self.heard.len() > end {
                return Err(Useless);
            }
            let whole = self.heard.len() == end;
            if whole {
                self.heard.clear();
            }
            return Ok(whole);
        }
        let Some(end) = self.heard.windows(4).position(|four| four == b"\r\n\r\n") else { return Ok(false) };
        let head = String::from_utf8_lossy(&self.heard[..end]).to_ascii_lowercase();
        let closes = head.lines().any(|line| line.strip_prefix("connection:").is_some_and(|value| value.contains("close")));
        let kept = head.starts_with("http/1.1") && !closes && self.heard.len() == end + 4;
        self.heard.clear();
        if kept { Ok(true) } else { Err(Useless) }
    }

    fn keep(&mut self, data: &[u8]) -> Result<(), Useless> {
        self.heard.extend(data);
        if self.heard.len() > MOST { Err(Useless) } else { Ok(()) }
    }

    fn record(&mut self) -> Result<Option<(u8, Vec<u8>)>, Useless> {
        let Some(&[kind, major, _, high, low]) = self.heard.first_chunk::<5>() else { return Ok(None) };
        let end = 5 + usize::from(u16::from_be_bytes([high, low]));
        if major != 3 || end > 5 + 16_640 {
            return Err(Useless);
        }
        let Some(body) = self.heard.get(5..end).map(<[u8]>::to_vec) else { return Ok(None) };
        self.heard.drain(..end);
        Ok(Some((kind, body)))
    }
}

fn hello_is_over(mut talk: &[u8]) -> Result<bool, Useless> {
    while let Some(&[kind, a, b, c]) = talk.first_chunk::<4>() {
        let end = 4 + (usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c));
        let Some(body) = talk.get(4..end) else { return Ok(false) };
        match kind {
            2 if body.get(2..34) == Some(&TRY_AGAIN) => return Ok(true),
            14 => return Ok(true),
            2 | 11 | 12 | 13 | 22 => {}
            _ => return Err(Useless),
        }
        talk = &talk[end..];
    }
    Ok(false)
}

fn dns_question(number: u16) -> Vec<u8> {
    sized(&[&number.to_be_bytes()[..], &ROOT].concat())
}

fn sized(body: &[u8]) -> Vec<u8> {
    [&(body.len() as u16).to_be_bytes()[..], body].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &sized(body)].concat()
}

fn hello(name: Option<&str>) -> Vec<u8> {
    let mut extensions = Vec::new();
    if let Some(name) = name {
        extensions.extend(extension(0, &sized(&[&[0][..], &sized(name.as_bytes())].concat())));
    }
    extensions.extend(extension(10, &sized(&[0, 29, 0, 23, 0, 24])));
    extensions.extend(extension(11, &[1, 0]));
    extensions.extend(extension(13, &sized(&[4, 3, 8, 4, 4, 1, 5, 3, 8, 5, 5, 1, 8, 6, 6, 1, 2, 1])));
    extensions.extend(extension(43, &[4, 3, 4, 3, 3]));
    extensions.extend(extension(51, &sized(&[])));
    let ciphers = [0x1301u16, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x9c, 0x9d, 0x2f, 0x35];
    let ciphers: Vec<u8> = ciphers.iter().flat_map(|cipher| cipher.to_be_bytes()).collect();
    let random: Vec<u8> = (0..4).flat_map(|_| crate::random().to_be_bytes()).collect();
    let body = [&[3, 3][..], &random, &[0], &sized(&ciphers), &[1, 0], &sized(&extensions)].concat();
    let message = [&[1, 0][..], &sized(&body)].concat();
    [&[HANDSHAKE, 3, 1][..], &sized(&message)].concat()
}
