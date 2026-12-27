use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

const OUTSIDE: &[&str] = &[
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
];

const WANTED: &[&str] = &["0.0.0.0/0", "2000::/3", "64:ff9b::/32"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Net {
    pub ip: IpAddr,
    pub len: u8,
}

impl fmt::Display for Net {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}/{}", self.ip, self.len)
    }
}

impl FromStr for Net {
    type Err = String;

    fn from_str(text: &str) -> Result<Net, String> {
        let wrong = || format!("{text:?} is not a network");
        let (ip, len) = text.split_once('/').ok_or_else(wrong)?;
        let ip: IpAddr = ip.parse().map_err(|_| wrong())?;
        let len: u8 = len.parse().map_err(|_| wrong())?;
        if len > width(ip) {
            return Err(wrong());
        }
        Ok(Net::new(ip, len))
    }
}

fn width(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 32 } else { 128 }
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u128::from(u32::from(ip)) << 96,
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn mask(len: u8) -> u128 {
    if len == 0 { 0 } else { u128::MAX << (128 - u32::from(len)) }
}

impl Net {
    pub fn new(ip: IpAddr, len: u8) -> Net {
        Net::from_bits(bits(ip) & mask(len), len, ip.is_ipv4())
    }

    fn from_bits(bits: u128, len: u8, v4: bool) -> Net {
        let ip = if v4 { IpAddr::V4(Ipv4Addr::from((bits >> 96) as u32)) } else { IpAddr::V6(Ipv6Addr::from(bits)) };
        Net { ip, len }
    }

    pub fn is_v4(&self) -> bool {
        self.ip.is_ipv4()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        ip.is_ipv4() == self.is_v4() && bits(ip) & mask(self.len) == bits(self.ip)
    }

    pub fn overlaps(&self, other: &Net) -> bool {
        self.contains(other.ip) || other.contains(self.ip)
    }

    fn without(self, holes: &[Net], left: &mut Vec<Net>) {
        if holes.iter().any(|hole| hole.len <= self.len && hole.contains(self.ip)) {
            return;
        }
        if !holes.iter().any(|hole| hole.overlaps(&self)) {
            left.push(self);
            return;
        }
        let half = 1u128 << (127 - u32::from(self.len));
        for start in [bits(self.ip), bits(self.ip) | half] {
            Net::from_bits(start, self.len + 1, self.is_v4()).without(holes, left);
        }
    }
}

pub fn is_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.octets()[0] >= 224,
        IpAddr::V6(ip) => ip.is_multicast(),
    }
}

pub fn is_outside(ip: IpAddr) -> bool {
    constants(OUTSIDE).iter().any(|net| net.contains(ip))
}

fn constants(list: &[&str]) -> Vec<Net> {
    list.iter().map(|text| text.parse().expect("written in this file")).collect()
}

pub fn default_routes() -> Vec<Net> {
    tunnel_routes(&constants(WANTED))
}

pub fn tunnel_routes(wanted: &[Net]) -> Vec<Net> {
    let holes = constants(OUTSIDE);
    let mut wanted = wanted.to_vec();
    wanted.sort_by_key(|net| net.len);
    let mut routes = Vec::new();
    for (index, net) in wanted.iter().enumerate() {
        if !wanted[..index].iter().any(|wider| wider.contains(net.ip)) {
            net.without(&holes, &mut routes);
        }
    }
    routes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addresses {
    pub ip4: Ipv4Addr,
    pub len: u8,
    pub dns4: Ipv4Addr,
    pub fake4: Net,
}

pub fn choose_addresses(ip4: Option<(Ipv4Addr, u8)>, dns4: Option<Ipv4Addr>, fake4: Option<Net>, used: &[Net]) -> Option<Addresses> {
    let free = |net: &Net| !used.iter().any(|other| other.overlaps(net));
    let fakes: Vec<Net> = fake4.into_iter().chain(constants(&["100.64.0.0/10", "198.19.0.0/16"])).collect();
    let fake4 = *fakes.iter().find(|net| free(net))?;

    let first = ip4.unwrap_or((Ipv4Addr::new(198, 18, 0, 1), 30));
    let others = [Ipv4Addr::new(172, 31, 255, 249), Ipv4Addr::new(10, 255, 255, 249), Ipv4Addr::new(192, 168, 254, 249)];
    let own = std::iter::once(first).chain(others.map(|address| (address, 30))).find(|&(address, len)| {
        let net = Net::new(address.into(), len);
        free(&net) && !net.overlaps(&fake4)
    })?;
    let next = Ipv4Addr::from(u32::from(own.0) + 1);
    let dns4 = dns4.filter(|dns| own == first && *dns != own.0).unwrap_or(next);
    Some(Addresses { ip4: own.0, len: own.1, dns4, fake4 })
}