use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::process::CommandExt;
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_NO_DATA, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, RouterDiscoveryDisabled, AF_INET, AF_INET6, AF_UNSPEC, MIB_IPPROTO_NETMGMT, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_INET,
};

use super::{from_wide, system_folder, system_function, wide};
use crate::nets::Net;

fn done(code: u32) -> Result<(), u32> {
    if code == NO_ERROR { Ok(()) } else { Err(code) }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut address: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(ip) => {
            address.Ipv4.sin_family = AF_INET;
            address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
        }
        IpAddr::V6(ip) => {
            address.Ipv6.sin6_family = AF_INET6;
            address.Ipv6.sin6_addr.u.Byte = ip.octets();
        }
    }
    address
}

fn ip_of(address: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match address.si_family {
            AF_INET => Some(Ipv4Addr::from(address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes()).into()),
            AF_INET6 => Some(Ipv6Addr::from(address.Ipv6.sin6_addr.u.Byte).into()),
            _ => None,
        }
    }
}

unsafe fn ip_at(address: *const SOCKADDR) -> Option<IpAddr> {
    match address.as_ref()?.sa_family {
        AF_INET => Some(Ipv4Addr::from((*address.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr.to_ne_bytes()).into()),
        AF_INET6 => Some(Ipv6Addr::from((*address.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte).into()),
        _ => None,
    }
}

fn luid_of(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Route {
    pub luid: u64,
    pub index: u32,
    pub net: Net,
    pub via: IpAddr,
    pub metric: u32,
}

pub fn routes() -> io::Result<Vec<Route>> {
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        done(GetIpForwardTable2(AF_UNSPEC, &mut table)).map_err(|code| io::Error::from_raw_os_error(code as i32))?;
        let rows = std::slice::from_raw_parts((&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>(), (*table).NumEntries as usize);
        let routes = rows
            .iter()
            .filter_map(|row| {
                let net = Net::new(ip_of(&row.DestinationPrefix.Prefix)?, row.DestinationPrefix.PrefixLength);
                Some(Route { luid: row.InterfaceLuid.Value, index: row.InterfaceIndex, net, via: ip_of(&row.NextHop)?, metric: row.Metric })
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(routes)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    pub luid: u64,
    pub name: String,
    pub description: String,
    pub kind: u32,
    pub up: bool,
    pub ips: Vec<IpAddr>,
    pub dns: Vec<IpAddr>,
    pub metric4: u32,
    pub metric6: u32,
}

pub fn adapters() -> io::Result<Vec<Adapter>> {
    let mut room: Vec<u64> = vec![0; 4096];
    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    for _ in 0..5 {
        let mut size = (room.len() * 8) as u32;
        let code = unsafe { GetAdaptersAddresses(u32::from(AF_UNSPEC), flags, std::ptr::null(), room.as_mut_ptr().cast(), &mut size) };
        match code {
            NO_ERROR => return Ok(unsafe { read_adapters(room.as_ptr().cast()) }),
            ERROR_BUFFER_OVERFLOW => room.resize(size as usize / 8 + 1024, 0),
            ERROR_NO_DATA => return Ok(Vec::new()),
            code => return Err(io::Error::from_raw_os_error(code as i32)),
        }
    }
    Err(io::ErrorKind::OutOfMemory.into())
}

unsafe fn read_adapters(mut at: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<Adapter> {
    let mut adapters = Vec::new();
    while let Some(entry) = at.as_ref() {
        let (mut ips, mut dns) = (Vec::new(), Vec::new());
        let mut next = entry.FirstUnicastAddress;
        while let Some(address) = next.as_ref() {
            ips.extend(ip_at(address.Address.lpSockaddr));
            next = address.Next;
        }
        let mut next = entry.FirstDnsServerAddress;
        while let Some(address) = next.as_ref() {
            dns.extend(ip_at(address.Address.lpSockaddr));
            next = address.Next;
        }
        adapters.push(Adapter {
            index: match entry.Anonymous1.Anonymous.IfIndex {
                0 => entry.Ipv6IfIndex,
                index => index,
            },
            luid: entry.Luid.Value,
            name: from_wide(entry.FriendlyName),
            description: from_wide(entry.Description),
            kind: entry.IfType,
            up: entry.OperStatus == IfOperStatusUp,
            ips,
            dns,
            metric4: entry.Ipv4Metric,
            metric6: entry.Ipv6Metric,
        });
        at = entry.Next;
    }
    adapters
}

pub fn best_route(to: IpAddr) -> Result<u32, u32> {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        let mut source: SOCKADDR_INET = std::mem::zeroed();
        done(GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &sockaddr(to), 0, &mut row, &mut source))?;
        Ok(row.InterfaceIndex)
    }
}

pub fn is_up(luid: u64) -> Result<bool, u32> {
    unsafe {
        let mut row: MIB_IF_ROW2 = std::mem::zeroed();
        row.InterfaceLuid = luid_of(luid);
        done(GetIfEntry2(&mut row))?;
        Ok(row.OperStatus == IfOperStatusUp)
    }
}

pub fn index_of(luid: u64) -> Result<u32, u32> {
    let mut index = 0;
    done(unsafe { ConvertInterfaceLuidToIndex(&luid_of(luid), &mut index) })?;
    Ok(index)
}

pub fn guid_of(luid: u64) -> Result<GUID, u32> {
    let mut guid = GUID::from_u128(0);
    done(unsafe { ConvertInterfaceLuidToGuid(&luid_of(luid), &mut guid) })?;
    Ok(guid)
}

fn interface(luid: u64, v4: bool) -> Result<MIB_IPINTERFACE_ROW, u32> {
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        row.Family = if v4 { AF_INET } else { AF_INET6 };
        row.InterfaceLuid = luid_of(luid);
        done(GetIpInterfaceEntry(&mut row))?;
        Ok(row)
    }
}

pub fn has_family(luid: u64, v4: bool) -> Result<(), u32> {
    interface(luid, v4).map(drop)
}

pub fn configure(luid: u64, v4: bool, mtu: u32) -> Result<(), u32> {
    let mut row = interface(luid, v4)?;
    row.UseAutomaticMetric = false;
    row.Metric = 0;
    row.NlMtu = mtu;
    row.DadTransmits = 0;
    row.RouterDiscoveryBehavior = RouterDiscoveryDisabled;
    row.ManagedAddressConfigurationSupported = false;
    row.OtherStatefulConfigurationSupported = false;
    if v4 {
        row.SitePrefixLength = 0;
    }
    done(unsafe { SetIpInterfaceEntry(&mut row) })
}

pub fn add_address(luid: u64, ip: IpAddr, len: u8) -> Result<(), u32> {
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = luid_of(luid);
        row.Address = sockaddr(ip);
        row.OnLinkPrefixLength = len;
        row.DadState = IpDadStatePreferred;
        match CreateUnicastIpAddressEntry(&row) {
            ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
            code => done(code),
        }
    }
}

pub fn has_address(luid: u64, ip: IpAddr) -> bool {
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        row.InterfaceLuid = luid_of(luid);
        row.Address = sockaddr(ip);
        GetUnicastIpAddressEntry(&mut row) == NO_ERROR && row.DadState == IpDadStatePreferred
    }
}

fn route_row(luid: u64, net: &Net, metric: u32) -> MIB_IPFORWARD_ROW2 {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid_of(luid);
        row.DestinationPrefix.Prefix = sockaddr(net.ip);
        row.DestinationPrefix.PrefixLength = net.len;
        row.NextHop = sockaddr(if net.is_v4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() });
        row.Metric = metric;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row
    }
}

pub fn add_route(luid: u64, net: &Net, metric: u32) -> Result<(), u32> {
    match unsafe { CreateIpForwardEntry2(&route_row(luid, net, metric)) } {
        ERROR_OBJECT_ALREADY_EXISTS => Ok(()),
        code => done(code),
    }
}

pub fn remove_route(luid: u64, net: &Net) -> Result<(), u32> {
    match unsafe { DeleteIpForwardEntry2(&route_row(luid, net, 0)) } {
        ERROR_NOT_FOUND | ERROR_FILE_NOT_FOUND => Ok(()),
        code => done(code),
    }
}

pub const LAST: u32 = 9_000;

pub fn put_multicast_last(luid: u64) -> Result<(), u32> {
    let mut result = Ok(());
    for route in routes().map_err(|error| error.raw_os_error().unwrap_or(0) as u32)? {
        if route.luid == luid && crate::nets::is_multicast(route.net.ip) {
            let mut row = route_row(luid, &route.net, 0);
            row.NextHop = sockaddr(route.via);
            unsafe {
                if done(GetIpForwardEntry2(&mut row)).is_ok() {
                    row.Metric = LAST;
                    result = result.and(done(SetIpForwardEntry2(&row)));
                }
            }
        }
    }
    result
}

type SetDns = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

pub fn set_dns(luid: u64, index: u32, server: Ipv4Addr) -> Result<String, u32> {
    let mut first = 0;
    if let Some(function) = system_function("iphlpapi.dll", c"SetInterfaceDnsSettings") {
        let mut address = wide(server.to_string());
        unsafe {
            let function: SetDns = std::mem::transmute(function);
            let mut settings: DNS_INTERFACE_SETTINGS = std::mem::zeroed();
            settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            settings.Flags = u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_REGISTRATION_ENABLED);
            settings.NameServer = address.as_mut_ptr();
            settings.RegistrationEnabled = 0;
            first = function(guid_of(luid)?, &settings);
            if first == NO_ERROR {
                return Ok("the function of Windows".into());
            }
        }
    }
    let output = std::process::Command::new(system_folder().join("netsh.exe"))
        .args(["interface", "ipv4", "set", "dnsservers"])
        .arg(format!("name={index}"))
        .args(["source=static", &format!("address={server}"), "register=none", "validate=no"])
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|error| error.raw_os_error().unwrap_or(0) as u32)?;
    match (output.status.success(), first) {
        (true, _) => Ok(format!("netsh (the function of Windows said {first})")),
        (false, 0) => Err(output.status.code().unwrap_or(1) as u32),
        (false, first) => Err(first),
    }
}

pub fn forget_names() {
    if let Some(function) = system_function("dnsapi.dll", c"DnsFlushResolverCache") {
        unsafe { function() };
    }
}

pub fn patiently<T>(limit: Duration, mut attempt: impl FnMut() -> Result<T, u32>) -> Result<T, u32> {
    let end = Instant::now() + limit;
    loop {
        match attempt() {
            Err(_) if Instant::now() < end => std::thread::sleep(Duration::from_millis(50)),
            result => return result,
        }
    }
}
