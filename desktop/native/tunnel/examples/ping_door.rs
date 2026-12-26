#[path = "../tests/common/mod.rs"]
#[allow(unused_imports)]
mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use uac_tunnel::protocol::Udp;

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let door = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), arguments[0].parse().unwrap());
    let count: u16 = arguments[1].parse().unwrap();
    let mut pc = common::Pc::new(door, common::policy(Udp::Off));
    let hosts = &arguments[2..];
    let targets: Vec<IpAddr> = hosts.iter().map(|host| host.parse().unwrap_or_else(|_| pc.resolve(host).into())).collect();
    pc.others.clear();
    let mut times = vec![Vec::new(); hosts.len()];
    for round in 0..count {
        let start = Instant::now();
        targets.iter().for_each(|target| pc.ping(*target, round, &[0x61; 32]));
        let mut got: Vec<Option<u128>> = vec![None; hosts.len()];
        while start.elapsed() < Duration::from_secs(if round + 1 == count { 4 } else { 1 }) {
            pc.turn();
            for packet in std::mem::take(&mut pc.others) {
                let reply = uac_tunnel::packet::parse(&packet).unwrap();
                let number = u16::from_be_bytes([reply.payload[6], reply.payload[7]]);
                let at = targets.iter().position(|target| *target == reply.src).unwrap();
                let late = u128::from(round - number) * 1000;
                if late == 0 { got[at] = Some(start.elapsed().as_millis()) } else { times[at][usize::from(number)] = Some(start.elapsed().as_millis() + late) }
            }
        }
        times.iter_mut().zip(got).for_each(|(times, got)| times.push(got));
    }
    for (host, times) in hosts.iter().zip(times) {
        let mut sorted: Vec<u128> = times.iter().flatten().copied().collect();
        sorted.sort_unstable();
        let list: Vec<String> = times.iter().map(|time| time.map_or("-".into(), |time| time.to_string())).collect();
        println!("{host:22} {} of {count}, median {:?} ms: {}", sorted.len(), sorted.get(sorted.len() / 2), list.join(" "));
    }
}
