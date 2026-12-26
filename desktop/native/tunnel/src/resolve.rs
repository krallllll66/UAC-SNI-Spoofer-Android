use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::nets::Net;

const HEADER: usize = 12;
const A: u16 = 1;
const CNAME: u16 = 5;
const SHORTEST: Duration = Duration::from_secs(5);
const LONGEST: Duration = Duration::from_secs(300);
const ADDRESSES: usize = 16;
const WIDE: u16 = 1232;

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Addresses(Vec<Ipv4Addr>, u32),
    Nothing,
    Useless,
    Cut,
}

pub fn question(id: u16, name: &str) -> Option<Vec<u8>> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    if name.len() > 253 || name.contains('\0') {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(label.len() as u8);
        query.extend(label.as_bytes());
    }
    query.extend([0, 0, 1, 0, 1]);
    Some(query)
}

pub fn wider(id: u16, question: &[u8]) -> Vec<u8> {
    let mut query = question.to_vec();
    query[..2].copy_from_slice(&id.to_be_bytes());
    query[HEADER - 1] = 1;
    query.extend([0, 0, 41]);
    query.extend(WIDE.to_be_bytes());
    query.extend([0; 6]);
    query
}

pub fn read(reply: &[u8], question: &[u8], ours: &[Net]) -> Option<Reply> {
    let end = HEADER + question.get(HEADER..)?.iter().position(|byte| *byte == 0)? + 5;
    let asked = question.get(HEADER..end)?;
    let fits = reply.len() >= end && reply[..2] == question[..2] && reply[2] & 0xf8 == 0x80 && reply[4..6] == [0, 1] && reply[HEADER..end].eq_ignore_ascii_case(asked);
    if !fits {
        return None;
    }
    match reply[3] & 15 {
        0 => {}
        3 => return Some(Reply::Nothing),
        _ => return Some(Reply::Useless),
    }
    let (mut addresses, mut ttl, mut at, mut inside) = (Vec::new(), u32::MAX, end, false);
    for _ in 0..u16::from_be_bytes([reply[6], reply[7]]) {
        let Some((kind, seconds, data, next)) = record(reply, at) else { break };
        at = next;
        if kind == A || kind == CNAME {
            ttl = ttl.min(seconds);
        }
        if let (A, Ok(ip)) = (kind, <[u8; 4]>::try_from(data)) {
            let ip = Ipv4Addr::from(ip);
            if ours.iter().any(|net| net.contains(ip.into())) {
                inside = true;
                continue;
            }
            if !ip.is_loopback() && !ip.is_unspecified() && ip.octets()[0] < 224 && addresses.len() < ADDRESSES {
                addresses.push(ip);
            }
        }
    }
    let cut = reply[2] & 2 != 0;
    Some(match addresses.is_empty() {
        false => Reply::Addresses(addresses, ttl),
        true if inside => Reply::Useless,
        true if cut => Reply::Cut,
        true => Reply::Nothing,
    })
}

fn record(reply: &[u8], mut at: usize) -> Option<(u16, u32, &[u8], usize)> {
    loop {
        match *reply.get(at)? {
            0 => break at += 1,
            size if size >= 0xc0 => break at += 2,
            size if size < 64 => at += 1 + usize::from(size),
            _ => return None,
        }
    }
    let head = reply.get(at..at + 10)?;
    let end = at + 10 + usize::from(u16::from_be_bytes([head[8], head[9]]));
    Some((u16::from_be_bytes([head[0], head[1]]), u32::from_be_bytes([head[4], head[5], head[6], head[7]]), reply.get(at + 10..end)?, end))
}

pub struct Known {
    names: HashMap<Arc<str>, (Instant, Vec<Ipv4Addr>)>,
    capacity: usize,
}

impl Known {
    pub fn new(capacity: usize) -> Known {
        Known { names: HashMap::new(), capacity }
    }

    pub fn get(&self, name: &str, now: Instant) -> Option<&[Ipv4Addr]> {
        self.names.get(name).filter(|(until, _)| now < *until).map(|(_, addresses)| &addresses[..])
    }

    pub fn put(&mut self, name: Arc<str>, addresses: Vec<Ipv4Addr>, ttl: u32, now: Instant) {
        if self.names.len() >= self.capacity {
            self.names.retain(|_, (until, _)| now < *until);
        }
        if self.names.len() >= self.capacity {
            self.names.clear();
        }
        let valid = Duration::from_secs(ttl.into()).clamp(SHORTEST, LONGEST);
        self.names.insert(name, (now + valid, addresses));
    }

    pub fn put_last(&mut self, name: &str, address: Ipv4Addr) {
        if let Some((_, addresses)) = self.names.get_mut(name) {
            if let Some(at) = addresses.iter().position(|known| *known == address) {
                addresses[at..].rotate_left(1);
            }
        }
    }

    pub fn clear(&mut self) {
        self.names.clear();
    }
}
