use std::collections::HashMap;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::ptr::null;
use std::time::Duration;

use windows_sys::Win32::Foundation::{GlobalFree, ERROR_SUCCESS};
use windows_sys::Win32::NetworkManagement::Rras::{RasEnumEntriesW, ERROR_BUFFER_TOO_SMALL, RASENTRYNAMEW};
use windows_sys::Win32::Networking::WinHttp::{WinHttpGetIEProxyConfigForCurrentUser, WINHTTP_CURRENT_USER_IE_PROXY_CONFIG};
use windows_sys::Win32::Networking::WinInet::{
    InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, PROXY_TYPE_DIRECT, PROXY_TYPE_PROXY,
};
use windows_sys::Win32::System::Registry::REG_BINARY;

use crate::registry::{self, Key, Watch};

const RUN_ONCE_NAME: &str = "UacSniSpooferProxy";
const SINGLE: [&str; 4] = ["ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL"];
const LAN: [&str; 2] = ["DefaultConnectionSettings", "SavedLegacySettings"];

const BYPASS: &str = "localhost;127.*;10.*;192.168.*;169.254.*;\
172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;\
172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;<local>";

struct Block {
    counter: u32,
    flags: u32,
    server: String,
    bypass: String,
}

impl Block {
    fn decode(data: &[u8]) -> Option<Block> {
        let number = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?));
        let text = |at: usize| {
            let length = number(at)? as usize;
            Some((String::from_utf8_lossy(data.get(at + 4..(at + 4).checked_add(length)?)?).into_owned(), at + 4 + length))
        };
        let (server, next) = text(12)?;
        let (bypass, _) = text(next)?;
        Some(Block { counter: number(4)?, flags: number(8)?, server, bypass })
    }

    fn encode(&self) -> Vec<u8> {
        let mut data = Vec::new();
        for number in [0x46, self.counter, self.flags] {
            data.extend(u32::to_le_bytes(number));
        }
        for text in [&self.server, &self.bypass] {
            data.extend((text.len() as u32).to_le_bytes());
            data.extend(text.as_bytes());
        }
        data.extend([0; 4 + 32]);
        data
    }
}

#[derive(Clone, PartialEq)]
enum Unit {
    Single,
    Block(String),
}

impl Unit {
    fn name(&self) -> &str {
        match self {
            Unit::Single => "",
            Unit::Block(name) => name,
        }
    }
}

pub struct Scope {
    name: String,
    settings: String,
    saved: String,
    run_once: String,
    dial_ups: Option<String>,
}

impl Scope {
    pub fn user() -> Scope {
        Scope {
            name: String::new(),
            settings: "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings".to_string(),
            saved: "Software\\UacSniSpoofer\\SavedProxy".to_string(),
            run_once: "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce".to_string(),
            dial_ups: None,
        }
    }

    pub fn test(name: &str) -> Scope {
        let base = format!("Software\\UacWinTest\\{name}");
        Scope {
            name: format!(" {name}"),
            settings: format!("{base}\\Internet Settings"),
            saved: format!("{base}\\SavedProxy"),
            run_once: format!("{base}\\RunOnce"),
            dial_ups: Some(format!("{base}\\DialUps")),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn watch(&self) -> io::Result<Watch> {
        Watch::of(&self.settings)
    }

    pub fn lost(&self, port: u16) -> io::Result<Option<&'static str>> {
        let ours = format!("127.0.0.1:{port}");
        for unit in [Unit::Single, Unit::Block(LAN[0].to_string())] {
            match self.state(&unit)? {
                Some((true, server, _)) if server == ours => {}
                Some((true, server, _)) => return Ok(Some(if local_ports(&server).is_some() { "local" } else { "other" })),
                _ => return Ok(Some("off")),
            }
        }
        // An automatic configuration goes before the proxy.
        let script = Key::open(&self.settings)?.map_or(Ok(None), |key| key.text("AutoConfigURL"))?;
        Ok(script.filter(|address| !address.is_empty()).map(|_| "script"))
    }

    pub fn on(&self, port: u16, restore_command: &str) -> io::Result<()> {
        let server = format!("127.0.0.1:{port}");
        let memory = Key::create(&self.saved)?;
        let mut ours = memory.text("Servers")?.unwrap_or_default();
        if !contains(&ours, &server) {
            ours = if ours.is_empty() { server.clone() } else { format!("{ours};{server}") };
            memory.set_text("Servers", &ours)?;
        }

        let units = self.units()?;
        let remembered = self.remembered()?;
        let mut ports = Ports::default();
        for unit in &units {
            if self.is_ours(unit, |known| contains(&ours, known))? {
                continue;
            }
            if self.is_forgotten_copy_of_ours(unit)? {
                self.write_direct(unit)?;
            } else if remembered.iter().any(|(_, known)| known == unit) && self.leads_nowhere(unit, &mut ports)? {
                continue;
            }
            self.remember(unit)?;
        }
        Key::create(&self.run_once)?.set_text(RUN_ONCE_NAME, restore_command)?;
        memory.flush()?;

        for unit in &units {
            let done = self.write_ours(unit, &server);
            if matches!(unit, Unit::Single) || LAN.contains(&unit.name()) {
                done?;
            }
        }
        self.announce();
        self.check(&server)
    }

    pub fn off(&self, connected: bool) -> io::Result<bool> {
        let mut changed = false;
        let mut failed = None;
        let mut ports = Ports::default();
        if let Some(memory) = Key::open(&self.saved)? {
            let ours = memory.text("Servers")?.unwrap_or_default();
            for (child, unit) in self.remembered()? {
                if self.is_ours(&unit, |known| contains(&ours, known))? || connected && self.leads_nowhere(&unit, &mut ports)? {
                    changed = true;
                    failed = self.bring_back(&child, &unit).err().or(failed);
                    if connected && self.leads_nowhere(&unit, &mut ports)? {
                        failed = self.switch_off(&unit).err().or(failed);
                    }
                }
            }
        }
        if failed.is_none() {
            for unit in self.units()? {
                if self.is_forgotten_copy_of_ours(&unit)? {
                    changed = true;
                    failed = self.write_direct(&unit).err().or(failed);
                }
            }
        }
        if changed {
            self.announce();
        }
        match failed {
            // Keep the memory for the next try.
            Some(error) => Err(error),
            None => {
                if let Some(key) = Key::open(&self.run_once)? {
                    key.remove(RUN_ONCE_NAME)?;
                }
                registry::remove_tree(&self.saved)?;
                Ok(changed)
            }
        }
    }

    fn units(&self) -> io::Result<Vec<Unit>> {
        let mut names: Vec<String> = LAN.iter().map(|name| name.to_string()).collect();
        let blocks = Key::open(&self.connections())?.map_or(Ok(Vec::new()), |key| key.value_names())?;
        let dial_ups = match &self.dial_ups {
            Some(path) => Key::open(path)?.map_or(Ok(Vec::new()), |key| key.value_names())?,
            None => dial_up_names(),
        };
        for name in blocks.into_iter().chain(dial_ups) {
            if !name.is_empty() && !names.contains(&name) {
                names.push(name);
            }
        }
        Ok(std::iter::once(Unit::Single).chain(names.into_iter().map(Unit::Block)).collect())
    }

    fn connections(&self) -> String {
        format!("{}\\Connections", self.settings)
    }

    fn place<'a>(&self, unit: &'a Unit) -> (String, Vec<&'a str>) {
        match unit {
            Unit::Single => (self.settings.clone(), SINGLE.to_vec()),
            Unit::Block(name) => (self.connections(), vec![name]),
        }
    }

    fn state(&self, unit: &Unit) -> io::Result<Option<(bool, String, String)>> {
        let (path, _) = self.place(unit);
        let Some(key) = Key::open(&path)? else { return Ok(None) };
        Ok(match unit {
            Unit::Single => Some((
                key.number("ProxyEnable")? == Some(1),
                key.text("ProxyServer")?.unwrap_or_default(),
                key.text("ProxyOverride")?.unwrap_or_default(),
            )),
            Unit::Block(name) => key
                .raw(name)?
                .and_then(|(_, data)| Block::decode(&data))
                .map(|block| (block.flags & PROXY_TYPE_PROXY != 0, block.server, block.bypass)),
        })
    }

    fn is_ours(&self, unit: &Unit, known: impl Fn(&str) -> bool) -> io::Result<bool> {
        Ok(self.state(unit)?.is_some_and(|(_, server, _)| known(&server)))
    }

    fn leads_nowhere(&self, unit: &Unit, ports: &mut Ports) -> io::Result<bool> {
        let Some((true, server, _)) = self.state(unit)? else { return Ok(false) };
        Ok(local_ports(&server).is_some_and(|list| !list.into_iter().any(|address| ports.answers(address))))
    }

    fn is_forgotten_copy_of_ours(&self, unit: &Unit) -> io::Result<bool> {
        Ok(self.state(unit)?.is_some_and(|(on, server, bypass)| on && bypass == BYPASS && server.starts_with("127.0.0.1:")))
    }

    fn write_ours(&self, unit: &Unit, server: &str) -> io::Result<()> {
        let (path, _) = self.place(unit);
        let key = Key::create(&path)?;
        match unit {
            Unit::Single => {
                key.set_text("ProxyServer", server)?;
                key.set_text("ProxyOverride", BYPASS)?;
                key.remove("AutoConfigURL")?;
                key.set_number("ProxyEnable", 1)
            }
            Unit::Block(name) => self.write_block(&key, name, PROXY_TYPE_DIRECT | PROXY_TYPE_PROXY, server, BYPASS),
        }
    }

    fn write_direct(&self, unit: &Unit) -> io::Result<()> {
        let (path, _) = self.place(unit);
        let key = Key::create(&path)?;
        match unit {
            Unit::Single => {
                key.set_number("ProxyEnable", 0)?;
                key.remove("ProxyServer")?;
                key.remove("ProxyOverride")
            }
            Unit::Block(name) => self.write_block(&key, name, PROXY_TYPE_DIRECT, "", ""),
        }
    }

    fn switch_off(&self, unit: &Unit) -> io::Result<()> {
        let (path, _) = self.place(unit);
        let key = Key::create(&path)?;
        match unit {
            Unit::Single => key.set_number("ProxyEnable", 0),
            Unit::Block(name) => {
                let Some((kind, mut data)) = key.raw(name)? else { return Ok(()) };
                let Some(old) = Block::decode(&data) else { return Ok(()) };
                data[4..8].copy_from_slice(&old.counter.wrapping_add(1).to_le_bytes());
                data[8..12].copy_from_slice(&(old.flags & !PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT).to_le_bytes());
                key.set_raw(name, kind, &data)
            }
        }
    }

    fn write_block(&self, key: &Key, name: &str, flags: u32, server: &str, bypass: &str) -> io::Result<()> {
        let counter = key.raw(name)?.and_then(|(_, data)| Block::decode(&data)).map_or(0, |old| old.counter);
        let block = Block { counter: counter.wrapping_add(1), flags, server: server.to_string(), bypass: bypass.to_string() };
        key.set_raw(name, REG_BINARY, &block.encode())
    }

    fn remember(&self, unit: &Unit) -> io::Result<()> {
        let known = self.remembered()?;
        let child = match known.iter().find(|(_, old)| old == unit) {
            Some((child, _)) => child.clone(),
            None => (0..).map(|number: u32| number.to_string()).find(|name| known.iter().all(|(child, _)| child != name)).unwrap(),
        };
        let place = format!("{}\\{child}", self.saved);
        registry::remove_tree(&place)?;
        let entry = Key::create(&place)?;
        entry.set_text("Unit", unit.name())?;
        let copy = Key::create(&format!("{place}\\Values"))?;
        let (path, names) = self.place(unit);
        if let Some(key) = Key::open(&path)? {
            for name in names {
                if let Some((kind, data)) = key.raw(name)? {
                    copy.set_raw(name, kind, &data)?;
                }
            }
        }
        entry.set_number("Complete", 1)
    }

    fn bring_back(&self, child: &str, unit: &Unit) -> io::Result<()> {
        let Some(copy) = Key::open(&format!("{}\\{child}\\Values", self.saved))? else { return Ok(()) };
        let (path, names) = self.place(unit);
        let key = Key::create(&path)?;
        for name in names {
            match copy.raw(name)? {
                Some((kind, data)) => key.set_raw(name, kind, &data)?,
                None => key.remove(name)?,
            }
        }
        Ok(())
    }

    fn remembered(&self) -> io::Result<Vec<(String, Unit)>> {
        let mut units = Vec::new();
        let Some(memory) = Key::open(&self.saved)? else { return Ok(units) };
        for child in memory.children()? {
            if let Some(entry) = Key::open(&format!("{}\\{child}", self.saved))? {
                if entry.number("Complete")? == Some(1) {
                    let name = entry.text("Unit")?.unwrap_or_default();
                    units.push((child, if name.is_empty() { Unit::Single } else { Unit::Block(name) }));
                }
            }
        }
        Ok(units)
    }

    fn announce(&self) {
        if self.dial_ups.is_none() {
            unsafe {
                InternetSetOptionW(null(), INTERNET_OPTION_SETTINGS_CHANGED, null(), 0);
                InternetSetOptionW(null(), INTERNET_OPTION_REFRESH, null(), 0);
            }
        }
    }

    fn check(&self, server: &str) -> io::Result<()> {
        if self.dial_ups.is_some() {
            return Ok(());
        }
        let mut now: WINHTTP_CURRENT_USER_IE_PROXY_CONFIG = unsafe { zeroed() };
        if unsafe { WinHttpGetIEProxyConfigForCurrentUser(&mut now) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let text = |start: *mut u16| unsafe {
            if start.is_null() {
                return String::new();
            }
            let length = (0..).take_while(|&index| *start.add(index) != 0).count();
            let value = String::from_utf16_lossy(std::slice::from_raw_parts(start, length));
            GlobalFree(start.cast());
            value
        };
        let (proxy, _, _) = (text(now.lpszProxy), text(now.lpszProxyBypass), text(now.lpszAutoConfigUrl));
        if proxy == server {
            Ok(())
        } else {
            Err(io::Error::other(format!("Windows still reports the proxy \"{proxy}\"")))
        }
    }
}

fn local_ports(server: &str) -> Option<Vec<SocketAddr>> {
    let parts = server.split([';', ' ']).filter(|part| !part.is_empty());
    let ports: Option<Vec<SocketAddr>> = parts
        .map(|part| {
            let address = part.split_once('=').map_or(part, |(_, address)| address);
            let address = address.split_once("://").map_or(address, |(_, address)| address).trim_end_matches('/');
            let (host, port) = address.rsplit_once(':')?;
            let host: IpAddr = match host {
                "[::1]" => Ipv6Addr::LOCALHOST.into(),
                name if name.eq_ignore_ascii_case("localhost") => Ipv4Addr::LOCALHOST.into(),
                address => address.parse::<Ipv4Addr>().ok().filter(|address| address.is_loopback())?.into(),
            };
            Some(SocketAddr::new(host, port.parse().ok()?))
        })
        .collect();
    ports.filter(|ports| !ports.is_empty())
}

#[derive(Default)]
struct Ports(HashMap<SocketAddr, bool>);

impl Ports {
    fn answers(&mut self, address: SocketAddr) -> bool {
        let port = address.port();
        *self.0.entry(address).or_insert_with(|| {
            [address, SocketAddr::from((Ipv4Addr::LOCALHOST, port)), SocketAddr::from((Ipv6Addr::LOCALHOST, port))]
                .iter()
                .any(|address| TcpStream::connect_timeout(address, Duration::from_millis(500)).is_ok())
        })
    }
}

fn contains(list: &str, server: &str) -> bool {
    list.split(';').any(|known| known == server)
}

fn dial_up_names() -> Vec<String> {
    let mut entries: Vec<RASENTRYNAMEW> = vec![unsafe { zeroed() }; 32];
    loop {
        entries[0].dwSize = size_of::<RASENTRYNAMEW>() as u32;
        let mut size = (entries.len() * size_of::<RASENTRYNAMEW>()) as u32;
        let mut count = 0u32;
        match unsafe { RasEnumEntriesW(null(), null(), entries.as_mut_ptr(), &mut size, &mut count) } {
            ERROR_SUCCESS => {
                return entries[..(count as usize).min(entries.len())]
                    .iter()
                    .map(|entry| {
                        let name = entry.szEntryName;
                        let end = name.iter().position(|&unit| unit == 0).unwrap_or(name.len());
                        String::from_utf16_lossy(&name[..end])
                    })
                    .collect();
            }
            ERROR_BUFFER_TOO_SMALL => {
                let needed = size as usize / size_of::<RASENTRYNAMEW>() + 1;
                if needed <= entries.len() {
                    return Vec::new();
                }
                entries.resize(needed, unsafe { zeroed() });
            }
            _ => return Vec::new(),
        }
    }
}
