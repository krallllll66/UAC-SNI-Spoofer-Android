use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_NOT_SUPPORTED, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::filter;
use super::process::Process;
use crate::packet::TCP;
use crate::relay::{Found, Owner, Owners};

#[derive(Default)]
pub struct Own {
    pub paths: Vec<String>,
    pub native: Vec<String>,
}

impl Own {
    pub fn new(paths: &[String]) -> Own {
        let native = paths.iter().filter_map(|path| filter::app_id(path).ok()).map(|id| filter::app_text(&id)).collect();
        Own { paths: paths.iter().map(|path| path.to_lowercase()).collect(), native }
    }
}

fn helper() -> &'static [String] {
    static HELPER: OnceLock<Vec<String>> = OnceLock::new();
    HELPER.get_or_init(|| Process::open(std::process::id()).map(|process| forms(&process)).unwrap_or_default())
}

fn forms(process: &Process) -> Vec<String> {
    let path = process.path().map(|path| path.to_string_lossy().to_lowercase());
    path.into_iter().chain(process.native_path().map(|path| path.to_lowercase())).collect()
}

#[derive(Default)]
pub struct Forms(HashMap<String, String>);

impl Forms {
    pub fn of(&mut self, paths: &[String], mut look: impl FnMut(&str) -> Option<String>) -> Vec<String> {
        let mut old = std::mem::take(&mut self.0);
        for path in paths {
            let key = path.to_lowercase();
            if self.0.contains_key(&key) {
                continue;
            }
            if let Some(form) = old.remove(&key).or_else(|| look(path)) {
                self.0.insert(key, form);
            }
        }
        self.0.values().cloned().collect()
    }
}

pub fn native(path: &str) -> Option<String> {
    filter::app_id(path).ok().map(|id| filter::app_text(&id))
}

const RECENT: Duration = Duration::from_millis(50);

pub type Rows4 = Result<Vec<MIB_UDPROW_OWNER_PID>, u32>;
pub type Rows6 = Result<Vec<MIB_UDP6ROW_OWNER_PID>, u32>;

#[derive(Clone, Default)]
pub struct Table {
    pub own: Arc<Mutex<Own>>,
    ports: Option<(Instant, Rows4, Rows6)>,
}

impl Owners for Table {
    fn owner(&mut self, proto: u8, from: SocketAddr, to: SocketAddr) -> Found {
        let id = match owner(proto, from, to) {
            Ok(Some(id)) => id,
            Ok(None) => return Found::Nobody,
            Err(code) => return Found::Unreadable(code),
        };
        let Some((process, path)) = Process::open(id).ok().and_then(|process| process.path().map(|path| (process, path))) else {
            return Found::Program(Owner { id, name: format!("process {id}"), own: false, helper: false, paths: Vec::new() });
        };
        let paths = forms(&process);
        let mut owner = Owner {
            id,
            name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            own: false,
            helper: paths.iter().any(|path| helper().contains(path)),
            paths,
        };
        owner.own = self.is_own(&owner);
        Found::Program(owner)
    }

    fn still(&mut self, from: SocketAddr, id: u32) -> bool {
        if self.ports.as_ref().is_none_or(|(since, ..)| since.elapsed() >= RECENT) {
            self.ports = Some((Instant::now(), udp4(), udp6()));
        }
        let Some((_, v4, v6)) = &self.ports else { return false };
        udp(v4, v6, from) == Ok(Some(id))
    }

    fn is_own(&self, owner: &Owner) -> bool {
        let own = self.own.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        owner.id == std::process::id() || owner.paths.iter().any(|path| own.paths.contains(path) || own.native.contains(path))
    }
}

pub fn owner(proto: u8, from: SocketAddr, to: SocketAddr) -> Result<Option<u32>, u32> {
    if proto != TCP {
        return udp(&udp4(), &udp6(), from);
    }
    let rows4 = || unsafe { table(|data, size| GetExtendedTcpTable(data, size, 0, u32::from(AF_INET), TCP_TABLE_OWNER_PID_ALL, 0)) };
    let rows6 = || unsafe { table(|data, size| GetExtendedTcpTable(data, size, 0, u32::from(AF_INET6), TCP_TABLE_OWNER_PID_ALL, 0)) };
    let first = if from.is_ipv4() { rows4().map(|rows| tcp4(&rows, from, to)) } else { Ok(None) };
    match first {
        Ok(Some(id)) => Ok(Some(id)),
        first => match rows6().map(|rows| tcp6(&rows, from, to)) {
            Ok(None) => first,
            second => second,
        },
    }
}

fn port(address: SocketAddr) -> u32 {
    u32::from(address.port().to_be())
}

fn wide(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

pub fn tcp4(rows: &[MIB_TCPROW_OWNER_PID], from: SocketAddr, to: SocketAddr) -> Option<u32> {
    let (IpAddr::V4(local), IpAddr::V4(remote)) = (from.ip(), to.ip()) else { return None };
    let wanted = (u32::from_ne_bytes(local.octets()), port(from), u32::from_ne_bytes(remote.octets()), port(to));
    let ends = |row: &MIB_TCPROW_OWNER_PID| (row.dwLocalAddr, row.dwLocalPort & 0xffff, row.dwRemoteAddr, row.dwRemotePort & 0xffff);
    rows.iter().find(|row| row.dwOwningPid != 0 && ends(row) == wanted).map(|row| row.dwOwningPid)
}

pub fn tcp6(rows: &[MIB_TCP6ROW_OWNER_PID], from: SocketAddr, to: SocketAddr) -> Option<u32> {
    let wanted = (wide(from.ip()), port(from), wide(to.ip()), port(to));
    let ends = |row: &MIB_TCP6ROW_OWNER_PID| (row.ucLocalAddr, row.dwLocalPort & 0xffff, row.ucRemoteAddr, row.dwRemotePort & 0xffff);
    rows.iter().find(|row| row.dwOwningPid != 0 && ends(row) == wanted).map(|row| row.dwOwningPid)
}

pub fn udp(v4: &Rows4, v6: &Rows6, from: SocketAddr) -> Result<Option<u32>, u32> {
    let in4 = v4.as_ref().map(|rows| find4(rows, from));
    let in6 = v6.as_ref().map(|rows| find6(rows, from));
    match (in4, in6) {
        (Ok(Some(id)), _) | (_, Ok(Some(id))) => Ok(Some(id)),
        (Err(code), _) | (_, Err(code)) => Err(*code),
        _ => Ok(None),
    }
}

fn udp4() -> Rows4 {
    unsafe { table(|data, size| GetExtendedUdpTable(data, size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0)) }
}

fn udp6() -> Rows6 {
    unsafe { table(|data, size| GetExtendedUdpTable(data, size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0)) }
}

fn find4(rows: &[MIB_UDPROW_OWNER_PID], from: SocketAddr) -> Option<u32> {
    let IpAddr::V4(ip) = from.ip() else { return None };
    let find = |wanted: u32| rows.iter().find(|row| row.dwLocalPort & 0xffff == port(from) && row.dwLocalAddr == wanted).map(|row| row.dwOwningPid);
    find(u32::from_ne_bytes(ip.octets())).or_else(|| find(0))
}

fn find6(rows: &[MIB_UDP6ROW_OWNER_PID], from: SocketAddr) -> Option<u32> {
    let find = |wanted: [u8; 16]| rows.iter().find(|row| row.dwLocalPort & 0xffff == port(from) && row.ucLocalAddr == wanted).map(|row| row.dwOwningPid);
    let any4 = || if from.is_ipv4() { find(wide(Ipv4Addr::UNSPECIFIED.into())) } else { None };
    find(wide(from.ip())).or_else(any4).or_else(|| find([0; 16]))
}

unsafe fn table<Row: Copy>(ask: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> Result<Vec<Row>, u32> {
    let mut room: Vec<u32> = vec![0; 16 * 1024];
    for _ in 0..5 {
        let mut size = (room.len() * 4) as u32;
        match ask(room.as_mut_ptr().cast(), &mut size) {
            NO_ERROR => {
                let count = (room[0] as usize).min((room.len() * 4 - 4) / size_of::<Row>());
                return Ok(std::slice::from_raw_parts(room.as_ptr().add(1).cast::<Row>(), count).to_vec());
            }
            ERROR_INSUFFICIENT_BUFFER => room.resize(size as usize / 4 + 4096, 0),
            ERROR_NOT_SUPPORTED => return Ok(Vec::new()),
            code => return Err(code),
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER)
}