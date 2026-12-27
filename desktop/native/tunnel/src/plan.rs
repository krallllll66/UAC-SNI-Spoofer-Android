use std::path::Path;

use crate::nets;
use crate::win::filter::{self, Filters};
use crate::win::look::State;
use crate::win::process::is_administrator;
use crate::win::tunnel::{has_ip6, used_networks};
use crate::win::wintun::Wintun;

pub fn plan(dll: &Path) -> i32 {
    println!("administrator: {}", is_administrator());
    match Wintun::load(dll) {
        Ok(wintun) => println!("wintun.dll: ok, driver in Windows: {:?}", wintun.driver_version()),
        Err(failure) => println!("wintun.dll: {} ({})", failure.text, failure.code),
    }
    println!("filter engine: {:?}", Filters::is_there());
    let state = match State::read() {
        Ok(state) => state,
        Err(error) => {
            println!("the network cannot be read: {error}");
            return 1;
        }
    };
    for adapter in state.adapters.iter().filter(|adapter| adapter.up) {
        println!("adapter {}: kind {}, {} addresses, {} DNS servers, metric {}", adapter.index, adapter.kind, adapter.ips.len(), adapter.dns.len(), adapter.metric4);
    }
    println!("way out: adapter {:?}", state.way().map(|way| way.index));
    println!("VPN: adapter {:?}", state.vpn().map(|adapter| adapter.index));
    println!("IPv6 internet: {}", has_ip6(0));
    println!("addresses: {:?}", used_networks().map(|used| nets::choose_addresses(None, None, None, &used)));
    let routes: Vec<String> = nets::default_routes().iter().map(|route| route.to_string()).collect();
    println!("{} routes: {}", routes.len(), routes.join(" "));
    for rule in filter::rules(0, Vec::new(), filter::resolver()) {
        println!("filter {:2} {} {}", rule.weight, if rule.permit { "permit" } else { "block " }, rule.name);
    }
    0
}
