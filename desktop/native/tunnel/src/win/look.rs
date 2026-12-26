use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use super::net::{self, Adapter, Route};
use crate::protocol::ADAPTER_NAME;

const PPP: u32 = 23;
const VIRTUAL: u32 = 53;
const TUNNEL: u32 = 131;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub adapters: Vec<Adapter>,
    pub routes: BTreeSet<Route>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way {
    pub index: u32,
    pub ip: Ipv4Addr,
    pub gateway: Option<Ipv4Addr>,
}

fn is_ours(adapter: &Adapter) -> bool {
    [&adapter.name, &adapter.description].iter().any(|text| text.starts_with(ADAPTER_NAME))
}

impl State {
    pub fn read() -> io::Result<State> {
        let mut adapters = net::adapters()?;
        adapters.sort_by_key(|adapter| adapter.luid);
        for adapter in &mut adapters {
            adapter.ips.sort();
        }
        Ok(State { adapters, routes: net::routes()?.into_iter().collect() })
    }

    fn adapter(&self, luid: u64) -> Option<&Adapter> {
        self.adapters.iter().find(|adapter| adapter.luid == luid)
    }

    pub fn way(&self) -> Option<Way> {
        let defaults = self.routes.iter().filter(|route| route.net.is_v4() && route.net.len == 0);
        let ways = defaults.filter_map(|route| {
            let adapter = self.adapter(route.luid).filter(|adapter| adapter.up && !is_ours(adapter))?;
            let ip = adapter.ips.iter().find_map(|ip| if let IpAddr::V4(ip) = ip { Some(*ip) } else { None })?;
            let gateway = if let IpAddr::V4(via) = route.via { Some(via).filter(|via| !via.is_unspecified()) } else { None };
            Some((route.metric.saturating_add(adapter.metric4), Way { index: route.index, ip, gateway }))
        });
        ways.min_by_key(|(metric, _)| *metric).map(|(_, way)| way)
    }

    pub fn vpn(&self) -> Option<&Adapter> {
        let is_wide = |route: &&Route| route.net.is_v4() && route.net.len <= 3 && !crate::nets::is_multicast(route.net.ip);
        let defaults: BTreeSet<u64> = self.routes.iter().filter(|route| route.net.is_v4() && route.net.len == 0).map(|route| route.luid).collect();
        self.routes.iter().filter(is_wide).filter_map(|route| self.adapter(route.luid)).find(|adapter| {
            let text = format!("{} {}", adapter.name, adapter.description).to_lowercase();
            let named = ["vpn", "wintun", "wireguard", "tap-", "tunnel", "windscribe", "psiphon", "warp"].iter().any(|word| text.contains(word));
            adapter.up
                && match adapter.kind {
                    PPP => named || defaults.iter().any(|luid| *luid != adapter.luid),
                    VIRTUAL | TUNNEL => true,
                    _ => named,
                }
        })
    }

    fn lasting_routes(&self) -> BTreeSet<(u64, String, IpAddr)> {
        let lasting = self.routes.iter().filter(|route| route.net.is_v4() || route.net.len < 128);
        lasting.map(|route| (route.luid, route.net.to_string(), route.via)).collect()
    }

    pub fn small_differences(&self, now: &State) -> Vec<String> {
        let v6 = |adapter: &Adapter| adapter.ips.iter().filter(|ip| ip.is_ipv6()).copied().collect::<Vec<_>>();
        let pairs = self.adapters.iter().filter_map(|old| Some((old, now.adapter(old.luid)?)));
        pairs
            .flat_map(|(old, new)| {
                let metric = (old.metric4, old.metric6) != (new.metric4, new.metric6);
                [(metric, "metric"), (v6(old) != v6(new), "IPv6 addresses")].into_iter().filter(|(changed, _)| *changed).map(|(_, what)| format!("adapter {}: other {what}", old.index))
            })
            .collect()
    }

    pub fn differences(&self, now: &State) -> Vec<String> {
        let v4 = |adapter: &Adapter| adapter.ips.iter().filter(|ip| ip.is_ipv4()).copied().collect::<Vec<_>>();
        let dns = |adapter: &Adapter| adapter.dns.iter().copied().collect::<BTreeSet<_>>();
        let mut found = Vec::new();
        for adapter in &self.adapters {
            match now.adapter(adapter.luid) {
                None => found.push("an adapter is missing".to_owned()),
                Some(new) => {
                    let parts = [
                        ("its state", adapter.up != new.up),
                        ("its addresses", v4(adapter) != v4(new)),
                        ("its DNS servers", dns(adapter) != dns(new)),
                    ];
                    for (what, _) in parts.iter().filter(|(_, changed)| *changed) {
                        found.push(format!("adapter {}: {what} changed", adapter.index));
                    }
                }
            }
        }
        let new = now.adapters.iter().filter(|adapter| self.adapter(adapter.luid).is_none()).count();
        if new > 0 {
            found.push(format!("{new} new adapters"));
        }
        let (old, new) = (self.lasting_routes(), now.lasting_routes());
        let (gone, more) = (old.difference(&new).count(), new.difference(&old).count());
        if gone + more > 0 {
            found.push(format!("{gone} routes missing, {more} new"));
        }
        found
    }

    pub fn wait_for_same(&self, limit: Duration) -> Vec<String> {
        let mut last = vec!["the state cannot be read".to_owned()];
        let _ = net::patiently(limit, || {
            if let Ok(now) = State::read() {
                last = self.differences(&now);
            }
            if last.is_empty() { Ok(()) } else { Err(0) }
        });
        last
    }
}
