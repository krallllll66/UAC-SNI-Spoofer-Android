use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::nets::Net;

const A: u16 = 1;
const AAAA: u16 = 28;
const NO_SUCH_NAME: u8 = 3;
const TTL: u32 = 1;

const HOME: &[&str] = &["local", "lan", "home", "internal", "localdomain", "localhost", "home.arpa", "in-addr.arpa", "ip6.arpa", "use-application-dns.net"];
const WINDOWS_TEST: &str = "dns.msftncsi.com";

struct Slot {
    name: Arc<str>,
    newer: usize,
    older: usize,
}

const NONE: usize = usize::MAX;

pub struct Names {
    first: u32,
    capacity: usize,
    slots: Vec<Slot>,
    by_name: HashMap<Arc<str>, usize>,
    newest: usize,
    oldest: usize,
}

impl Names {
    pub fn new(net: Net, capacity: usize) -> Names {
        let IpAddr::V4(base) = net.ip else { unreachable!("fake addresses are IPv4") };
        let size = 1usize << (32 - net.len);
        let capacity = capacity.min(size - 2);
        let blocks = ((size - 1) / capacity).max(1);
        let block = crate::random() as usize % blocks;
        Names {
            first: u32::from(base) + 1 + (block * capacity) as u32,
            capacity,
            slots: Vec::new(),
            by_name: HashMap::new(),
            newest: NONE,
            oldest: NONE,
        }
    }

    pub fn name_of(&mut self, ip: IpAddr) -> Option<Arc<str>> {
        let IpAddr::V4(ip) = ip else { return None };
        let slot = u32::from(ip).checked_sub(self.first)? as usize;
        let name = self.slots.get(slot)?.name.clone();
        self.touch(slot);
        Some(name)
    }

    fn address(&mut self, name: &str) -> Ipv4Addr {
        let slot = match self.by_name.get(name) {
            Some(&slot) => {
                self.touch(slot);
                slot
            }
            None => {
                let name: Arc<str> = name.into();
                let slot = if self.slots.len() < self.capacity {
                    self.slots.push(Slot { name: name.clone(), newer: NONE, older: NONE });
                    self.slots.len() - 1
                } else {
                    let slot = self.oldest;
                    self.unlink(slot);
                    self.by_name.remove(&self.slots[slot].name);
                    self.slots[slot].name = name.clone();
                    slot
                };
                self.link(slot);
                self.by_name.insert(name, slot);
                slot
            }
        };
        Ipv4Addr::from(self.first + slot as u32)
    }

    fn touch(&mut self, slot: usize) {
        if self.newest != slot {
            self.unlink(slot);
            self.link(slot);
        }
    }

    fn link(&mut self, slot: usize) {
        self.slots[slot].newer = NONE;
        self.slots[slot].older = self.newest;
        match self.newest {
            NONE => self.oldest = slot,
            newest => self.slots[newest].newer = slot,
        }
        self.newest = slot;
    }

    fn unlink(&mut self, slot: usize) {
        let Slot { newer, older, .. } = self.slots[slot];
        match newer {
            NONE => self.newest = older,
            newer => self.slots[newer].older = older,
        }
        match older {
            NONE => self.oldest = newer,
            older => self.slots[older].newer = newer,
        }
    }

    pub fn answer(&mut self, query: &[u8]) -> Option<Vec<u8>> {
        if query.len() < 12 || query[2] & 0xf8 != 0 || query[4..6] != [0, 1] {
            return None;
        }
        let (name, end) = read_name(query)?;
        let question = query.get(end..end + 4)?;
        let kind = u16::from_be_bytes([question[0], question[1]]);

        let (name, odd) = name.map_or((String::new(), true), |name| (name, false));
        let test = name == WINDOWS_TEST;
        let home = odd || !name.contains('.') || HOME.iter().any(|end| name.strip_suffix(end).is_some_and(|rest| rest.is_empty() || rest.ends_with('.')));
        let address: Option<IpAddr> = match kind {
            _ if home => None,
            A if test => Some(Ipv4Addr::new(131, 107, 255, 255).into()),
            AAAA if test => Some(Ipv6Addr::new(0xfd3e, 0x4f5a, 0x5b81, 0, 0, 0, 0, 1).into()),
            A => Some(self.address(&name).into()),
            _ => None,
        };

        let mut reply = Vec::with_capacity(end + 4 + 28);
        reply.extend(&query[..2]);
        reply.extend([0x80 | query[2] & 1, 0x80 | if home { NO_SUCH_NAME } else { 0 }]);
        reply.extend([0, 1, 0, u8::from(address.is_some()), 0, 0, 0, 0]);
        reply.extend(&query[12..end + 4]);
        if let Some(address) = address {
            reply.extend([0xc0, 0x0c]);
            reply.extend(kind.to_be_bytes());
            reply.extend([0, 1]);
            reply.extend(TTL.to_be_bytes());
            match address {
                IpAddr::V4(ip) => {
                    reply.extend([0, 4]);
                    reply.extend(ip.octets());
                }
                IpAddr::V6(ip) => {
                    reply.extend([0, 16]);
                    reply.extend(ip.octets());
                }
            }
        }
        Some(reply)
    }
}

fn read_name(query: &[u8]) -> Option<(Option<String>, usize)> {
    let mut name = String::new();
    let mut odd = false;
    let mut at = 12;
    loop {
        let size = usize::from(*query.get(at)?);
        at += 1;
        if size == 0 {
            return Some(((!odd).then_some(name), at));
        }
        if size > 63 {
            return None;
        }
        let label = query.get(at..at + size)?;
        at += size;
        if name.len() + size + 1 > 253 {
            return None;
        }
        odd |= !label.iter().all(|&sign| sign.is_ascii_graphic() && sign != b'.');
        if !name.is_empty() {
            name.push('.');
        }
        name.extend(label.iter().map(|&sign| char::from(sign.to_ascii_lowercase())));
    }
}