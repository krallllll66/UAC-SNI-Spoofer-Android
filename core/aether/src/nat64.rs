use std::net::{Ipv4Addr, Ipv6Addr};

pub const NAT64_PREFIXES: [Ipv6Addr; 5] = [
    Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0),
    Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0),
    Ipv6Addr::new(0x2a01, 0x4f9, 0xc010, 0x3f02, 0x64, 0, 0, 0),
    Ipv6Addr::new(0x2602, 0xfc59, 0x11, 0x64, 0, 0, 0, 0),
    Ipv6Addr::new(0x2602, 0xfc59, 0xb0, 0x64, 0, 0, 0, 0),
];

pub fn embed(prefix: Ipv6Addr, address: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(prefix) | u128::from(u32::from(address)))
}
