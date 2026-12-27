use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};

use super::filter::{self, Filters};
use super::outside::RealNetwork;
use super::owner::{native, Forms, Own, Table};
use super::wintun::{self, Adapter, Pump, Session, Wintun};
use super::{awake_ms, net, wide, Handle};
use crate::control::{Builder, Built, Tunnel};
use crate::nets::{self, Addresses, Net};
use crate::protocol::{Failure, Mode, Policy, Split, Start, ADAPTER_NAME};
use crate::relay::{Bypass, Limits, Notice, Relay, Setup};

const ADAPTER_ID: GUID = GUID::from_u128(0x7c1f8a52_3b0d_4c6e_9a47_d2e85b61f0c3);
const IP6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);

pub type Log = Rc<dyn Fn(String)>;

struct Turn(Handle);

impl Turn {
    fn take() -> Result<Turn, Failure> {
        let mutex = Handle::new(unsafe { CreateMutexW(std::ptr::null(), 0, wide(r"Global\UacTunnelHelper").as_ptr()) })
            .map_err(|error| Failure::windows("adapter", code_of(&error), "looking for another tunnel"))?;
        match unsafe { WaitForSingleObject(mutex.0, 5_000) } {
            WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(Turn(mutex)),
            _ => Err(Failure::new("adapter", ERROR_ALREADY_EXISTS, "another tunnel of this app is running")),
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        unsafe { ReleaseMutex(self.0 .0) };
    }
}

pub struct Workshop {
    pub dll: PathBuf,
    pub log: Log,
}

pub struct Real {
    routes: Routes,
    filters: Filters,
    pump: Pump,
    relay: Relay,
    _session: Session,
    _adapter: Adapter,
    _farewell: Farewell,
    _turn: Turn,
    own: Table,
    own_paths: Vec<String>,
    is_split: bool,
    forms: Forms,
    held: bool,
    built: Built,
    addresses: Addresses,
    door: SocketAddr,
    notices: Receiver<Notice>,
    beat: (u64, u64, u32),
    looked: u64,
    bad: u32,
}

struct Routes {
    luid: u64,
    nets: Vec<(Net, u32)>,
    log: Log,
}

impl Drop for Routes {
    fn drop(&mut self) {
        let codes: Vec<u32> = self.nets.iter().filter_map(|(route, _)| net::remove_route(self.luid, route).err()).collect();
        net::forget_names();
        (self.log)(match codes.first() {
            None => format!("removing {} routes: ok", self.nets.len()),
            Some(code) => format!("removing {} routes: {} errors, the first is {code}; they go with the adapter", self.nets.len(), codes.len()),
        });
    }
}

struct Farewell(Log);

impl Drop for Farewell {
    fn drop(&mut self) {
        net::forget_names();
        wintun::said().into_iter().for_each(|line| (self.0)(line));
        (self.0)("the adapter is closed".into());
    }
}

fn door(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

fn code_of(error: &std::io::Error) -> u32 {
    error.raw_os_error().unwrap_or(0) as u32
}

pub fn used_networks() -> Result<Vec<Net>, Failure> {
    let routes = net::routes().map_err(|error| Failure::windows("route", code_of(&error), "reading the routes"))?;
    let used = |net: &Net| net.is_v4() && net.len >= 8 && !nets::is_multicast(net.ip);
    Ok(routes.into_iter().map(|route| route.net).filter(used).collect())
}

pub fn has_ip6(except: u64) -> bool {
    let test: IpAddr = Ipv6Addr::new(0x2a00, 0x1450, 0, 0, 0, 0, 0, 1).into();
    net::routes().is_ok_and(|routes| routes.iter().any(|route| route.luid != except && route.net.contains(test)))
}

pub fn own_programs(paths: &[String]) -> Vec<String> {
    let ourselves = std::env::current_exe().ok().and_then(|path| path.file_name().map(|name| name.to_string_lossy().to_lowercase()));
    let wanted = |path: &&String| {
        let name = path.rsplit('\\').next().unwrap_or_default().to_lowercase();
        is_on_drive(path) && Some(name) != ourselves
    };
    paths.iter().filter(wanted).take(64).cloned().collect()
}

fn is_on_drive(path: &str) -> bool {
    let sign = path.as_bytes();
    let on_drive = sign.len() > 3 && sign[0].is_ascii_alphabetic() && &sign[1..3] == b":\\";
    on_drive && !path.contains('\0') && !path.split(['\\', '/']).any(|part| part == "." || part == "..")
}

pub fn bypass(split: &Split, forms: &mut Forms, log: &Log) -> Bypass {
    if split.mode == Mode::All {
        return Bypass::default();
    }
    let apps: Vec<String> = split.apps.iter().filter(|path| is_on_drive(path)).cloned().collect();
    let found = forms.of(&apps, native);
    log(format!("split {}: {} programs, {} of them found", split.mode.name(), split.apps.len(), found.len()));
    Bypass::new(split.mode, apps.into_iter().chain(found))
}

fn told<T>(log: &Log, step: &'static str, what: &str, result: Result<T, u32>) -> Result<T, Failure> {
    match result {
        Ok(value) => {
            log(format!("{what}: ok"));
            Ok(value)
        }
        Err(code) => {
            log(format!("{what}: Windows error {code}"));
            Err(Failure::windows(step, code, what))
        }
    }
}

fn noted<T>(log: &Log, what: &str, result: Result<T, Failure>) -> Result<T, Failure> {
    match &result {
        Ok(_) => log(format!("{what}: ok")),
        Err(failure) => log(format!("{what}: Windows error {}: {}", failure.code, failure.text)),
    }
    result
}

impl Workshop {
    fn adapter(&self, wintun: &Wintun) -> Result<(Adapter, Session, u64), Failure> {
        let random = GUID::from_u128(u128::from(crate::random()) << 64 | u128::from(crate::random()));
        let first = self.attempt(wintun, ADAPTER_ID);
        if first.is_ok() { first } else { self.attempt(wintun, random) }
    }

    fn attempt(&self, wintun: &Wintun, id: GUID) -> Result<(Adapter, Session, u64), Failure> {
        let adapter = wintun.create(ADAPTER_NAME, id);
        wintun::said().into_iter().for_each(|line| (self.log)(line));
        let adapter = noted(&self.log, "making the adapter", adapter)?;
        let session = noted(&self.log, "starting the adapter", adapter.start())?;
        let luid = adapter.luid();
        let ready = net::patiently(Duration::from_secs(5), || if net::is_up(luid)? { net::has_family(luid, true) } else { Err(0) });
        match told(&self.log, "adapter", "waiting for the adapter", ready) {
            Ok(()) => Ok((adapter, session, luid)),
            Err(failure) => {
                drop(session);
                Err(failure)
            }
        }
    }
}

impl Builder for Workshop {
    type Tunnel = Real;

    fn build(&mut self, start: &Start) -> Result<Real, Failure> {
        let log = self.log.clone();
        log(format!("uac-tunnel {}, Windows {}", env!("CARGO_PKG_VERSION"), super::windows_version()));
        let turn = noted(&log, "looking for another tunnel", Turn::take())?;
        let wintun = noted(&log, "loading wintun.dll", Wintun::load(&self.dll))?;
        let used = noted(&log, "reading the routes", used_networks())?;
        let addresses = nets::choose_addresses(start.ip4, start.dns4, start.fake4, &used)
            .ok_or_else(|| Failure::new("address", 0, "other adapters use all the addresses we could take"))?;

        let farewell = Farewell(log.clone());
        let (adapter, session, luid) = self.adapter(&wintun)?;
        let index = told(&log, "adapter", "the number of the adapter", net::index_of(luid))?;
        log(format!("adapter {index}, driver {:?}, address {}/{}", wintun.driver_version(), addresses.ip4, addresses.len));

        let mtu = u32::from(start.mtu);
        let ip4 = IpAddr::V4(addresses.ip4);
        told(&log, "address", "setting up IPv4", net::configure(luid, true, mtu))?;
        told(&log, "address", "the IPv4 address", net::add_address(luid, ip4, addresses.len))?;
        let ready = net::patiently(Duration::from_secs(5), || if net::has_address(luid, ip4) { Ok(()) } else { Err(0) });
        told(&log, "address", "waiting for the IPv4 address", ready)?;

        let outside6 = has_ip6(luid);
        log(format!("IPv6 internet beside the tunnel: {outside6}"));
        let ip6 = net::patiently(Duration::from_secs(if outside6 { 5 } else { 1 }), || net::has_family(luid, false))
            .and_then(|()| net::configure(luid, false, mtu))
            .and_then(|()| net::add_address(luid, IP6.into(), 126));
        let ip6 = told(&log, "address", "setting up IPv6", ip6);
        let has_ip6_part = ip6.is_ok();
        if let Err(failure) = ip6 {
            if outside6 {
                return Err(failure);
            }
            log("this PC has no IPv6 internet, so nothing can go past".into());
        }

        let own = Table::default();
        let (tell, notices) = channel();
        let mut forms = Forms::default();
        let setup = Setup {
            door: door(start.socks),
            policy: start.policy,
            mtu: usize::from(start.mtu),
            dns4: addresses.dns4,
            fake4: addresses.fake4,
            net4: Net::new(addresses.ip4.into(), addresses.len),
            limits: Limits::default(),
            bypass: bypass(&start.split, &mut forms, &log),
        };
        let is_split = setup.bypass.is_on();
        let notice = move |what| {
            let _ = tell.send(what);
        };
        let threads = |error: std::io::Error| Failure::new("relay", code_of(&error), error.to_string());
        let relay = Relay::start(setup, Box::new(session.clone()), Box::new(own.clone()), Box::new(RealNetwork::default()), Box::new(notice)).map_err(threads);
        let relay = noted(&log, "starting the relay", relay)?;
        let pump = noted(&log, "starting to read packets", Pump::start(session.clone(), relay.inlet()).map_err(threads))?;

        let way = told(&log, "dns", "setting the DNS server", net::set_dns(luid, index, addresses.dns4))?;
        log(format!("DNS server set by {way}"));
        let filters = guard(&own, &start.own, is_split, luid, &log)?;

        let mut routes = Routes { luid, nets: Vec::new(), log: log.clone() };
        for wanted in start.routes.as_deref().map_or_else(nets::default_routes, nets::tunnel_routes) {
            if !wanted.is_v4() && !has_ip6_part {
                continue;
            }
            net::add_route(luid, &wanted, 0).map_err(|code| {
                log(format!("route {wanted}: Windows error {code}"));
                Failure::windows("route", code, "adding a route")
            })?;
            routes.nets.push((wanted, 0));
        }
        for (last, wanted) in [(Net::new(Ipv4Addr::UNSPECIFIED.into(), 0), true), (Net::new(Ipv6Addr::UNSPECIFIED.into(), 0), has_ip6_part)] {
            if wanted && told(&log, "route", "adding the last way", net::add_route(luid, &last, net::LAST)).is_ok() {
                routes.nets.push((last, net::LAST));
            }
        }
        log(format!("adding {} routes: ok", routes.nets.len()));
        let _ = told(&log, "route", "putting the multicast routes last", net::put_multicast_last(luid));
        net::forget_names();
        if let Ok(state) = super::look::State::read() {
            let metric = |index: Option<u32>| state.adapters.iter().find(|adapter| Some(adapter.index) == index).map(|adapter| (adapter.metric4, adapter.metric6));
            let way = state.way().map(|way| way.index);
            log(format!("metrics: ours {:?}, the way out is adapter {way:?} with {:?}", metric(Some(index)), metric(way)));
        }

        let built = Built {
            index,
            luid,
            ip4: format!("{}/{}", addresses.ip4, addresses.len),
            dns4: addresses.dns4.to_string(),
            fake4: addresses.fake4.to_string(),
            ip6: has_ip6_part,
        };
        Ok(Real {
            beat: (relay.beat(), awake_ms(), 0),
            routes,
            filters,
            pump,
            relay,
            _session: session,
            _adapter: adapter,
            _farewell: farewell,
            _turn: turn,
            own,
            own_paths: start.own.clone(),
            is_split,
            forms,
            held: false,
            built,
            addresses,
            door: door(start.socks),
            notices,
            looked: awake_ms(),
            bad: 0,
        })
    }
}

fn guard(own: &Table, paths: &[String], is_split: bool, luid: u64, log: &Log) -> Result<Filters, Failure> {
    let paths = own_programs(paths);
    let ids: Vec<Vec<u8>> = paths.iter().filter_map(|path| filter::app_id(path).ok()).collect();
    log(format!("{} own programs, {} of them found", paths.len(), ids.len()));
    let mut rules = filter::rules(luid, ids, filter::resolver());
    if is_split {
        let helper = std::env::current_exe().map_err(|error| code_of(&error)).and_then(|path| filter::app_id(&path.to_string_lossy()));
        if let Ok(helper) = told(log, "filter", "the form of our own path", helper) {
            rules.push(filter::helper_rule(helper));
        }
    }
    let filters = noted(log, "setting the filters", Filters::new(&rules))?;
    *own.own.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Own::new(&paths);
    Ok(filters)
}

impl Real {
    fn repair(&self) -> Result<Option<String>, Failure> {
        let luid = self.built.luid;
        let there = net::routes().map_err(|error| Failure::windows("route", code_of(&error), "reading the routes"))?;
        let is_there = |wanted: &&(Net, u32)| there.iter().any(|route| route.luid == luid && route.net == wanted.0);
        let missing: Vec<&(Net, u32)> = self.routes.nets.iter().filter(|wanted| !is_there(wanted)).collect();
        if missing.is_empty() {
            return Ok(None);
        }
        net::add_address(luid, self.addresses.ip4.into(), self.addresses.len).map_err(|code| Failure::windows("address", code, "the address is gone"))?;
        if self.built.ip6 {
            net::add_address(luid, IP6.into(), 126).map_err(|code| Failure::windows("address", code, "the IPv6 address is gone"))?;
        }
        for (wanted, metric) in &missing {
            net::add_route(luid, wanted, *metric).map_err(|code| Failure::windows("route", code, "a route is gone"))?;
        }
        Ok(Some(format!("{} routes were gone and are back", missing.len())))
    }
}

impl Tunnel for Real {
    fn built(&self) -> Built {
        self.built.clone()
    }

    fn hold(&mut self) {
        self.held = true;
        self.relay.hold();
    }

    fn flow(&mut self, socks: u16, policy: Policy) {
        self.door = door(socks);
        self.held = false;
        self.relay.hold();
        while self.notices.try_recv().is_ok() {}
        self.relay.reset_stats();
        self.relay.flow(self.door, policy);
    }

    fn set_own(&mut self, own: &[String]) -> Result<(), Failure> {
        self.filters = guard(&self.own, own, self.is_split, self.built.luid, &self.routes.log)?;
        self.own_paths = own.to_vec();
        Ok(())
    }

    fn set_split(&mut self, split: &Split) -> Result<(), Failure> {
        let bypass = bypass(split, &mut self.forms, &self.routes.log);
        if bypass.is_on() != self.is_split {
            self.filters = guard(&self.own, &self.own_paths, bypass.is_on(), self.built.luid, &self.routes.log)?;
            self.is_split = bypass.is_on();
        }
        self.relay.split(bypass);
        if !self.held {
            self.relay.reset_stats();
        }
        Ok(())
    }

    fn stats(&self) -> ([u64; 4], usize) {
        self.relay.stats()
    }

    fn health(&mut self) -> Result<Vec<String>, Failure> {
        let mut lines = wintun::said();
        while let Ok(notice) = self.notices.try_recv() {
            match notice {
                Notice::Log(line) => lines.push(line),
                Notice::DoorDead => return Err(Failure::new("relay", 0, format!("nobody answers on the SOCKS port {}", self.door.port()))),
            }
        }
        if let Some(code) = self.pump.has_ended() {
            return Err(Failure::windows("adapter", code, "the adapter was disabled or removed"));
        }
        let now = awake_ms();
        let beat = self.relay.beat();
        if beat != self.beat.0 {
            self.beat = (beat, now, 0);
        } else if now - self.beat.1 >= 1_000 {
            self.beat = (beat, now, self.beat.2 + 1);
        }
        if self.beat.2 >= 10 {
            (self.routes.log)("the relay hangs, the helper ends itself".into());
            super::process::end_now(crate::run::HUNG);
        }
        if now - self.looked < 2_000 {
            return Ok(lines);
        }
        self.looked = now;
        if !self.built.ip6 && has_ip6(self.built.luid) {
            return Err(Failure::new("address", 0, "this network has IPv6 now, and the tunnel was built without it"));
        }
        let state = match net::is_up(self.built.luid) {
            Ok(true) => self.repair(),
            Ok(false) => Err(Failure::new("adapter", 0, "the adapter is not working")),
            Err(code) => return Err(Failure::windows("adapter", code, "the adapter is gone")),
        };
        match state {
            Ok(line) => {
                self.bad = 0;
                lines.extend(line);
            }
            Err(failure) => {
                self.bad += 1;
                if self.bad >= 4 {
                    return Err(failure);
                }
                lines.push(format!("{}: {} ({}), looking again", failure.step, failure.text, failure.code));
            }
        }
        Ok(lines)
    }
}
