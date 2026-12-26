use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::os::windows::io::{AsRawSocket, FromRawSocket};
use std::sync::Once;
use std::time::{Duration, Instant};

use windows_sys::Win32::Networking::WinSock::{
    connect, setsockopt, tcp_keepalive, WSAGetLastError, WSAIoctl, WSASocketW, AF_INET, INVALID_SOCKET, IPPROTO_IP, IP_UNICAST_IF, SIO_KEEPALIVE_VALS,
    SOCKADDR_IN, SOCK_STREAM, WSAEWOULDBLOCK, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED,
};

use super::look::State;
use crate::relay::{Network, Outside};

const FRESH: Duration = Duration::from_secs(1);

type Look = Box<dyn FnMut() -> Option<Network> + Send>;

pub struct RealNetwork {
    look: Look,
    local: Ipv4Addr,
    seen: Option<(Instant, Option<Network>)>,
}

impl Default for RealNetwork {
    fn default() -> RealNetwork {
        RealNetwork::with(Ipv4Addr::UNSPECIFIED, Box::new(|| State::read().ok().and_then(|state| find(&state))))
    }
}

impl RealNetwork {
    pub fn with(local: Ipv4Addr, look: Look) -> RealNetwork {
        RealNetwork { look, local, seen: None }
    }

    fn bind(&mut self, socket: &impl AsRawSocket) -> io::Result<()> {
        let network = self.network().ok_or_else(|| io::Error::other("there is no real network"))?;
        to_adapter(socket.as_raw_socket() as usize, network.index).map_err(io::Error::from_raw_os_error)
    }
}

pub fn find(state: &State) -> Option<Network> {
    let way = state.way()?;
    let dns = state.adapters.iter().filter(|adapter| adapter.index == way.index).flat_map(|adapter| &adapter.dns);
    let servers = dns.filter(|ip| matches!(ip, IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified())).map(|ip| SocketAddr::new(*ip, 53));
    Some(Network { index: way.index, servers: servers.collect() })
}

impl Outside for RealNetwork {
    fn connect(&mut self, to: SocketAddrV4) -> io::Result<TcpStream> {
        let stream = unconnected()?;
        self.bind(&stream)?;
        let _ = keep_alive(&stream);
        begin(&stream, to)?;
        Ok(stream)
    }

    fn datagrams(&mut self) -> io::Result<UdpSocket> {
        let socket = UdpSocket::bind((self.local, 0))?;
        self.bind(&socket)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }

    fn network(&mut self) -> Option<Network> {
        if self.seen.as_ref().is_none_or(|(since, _)| since.elapsed() >= FRESH) {
            self.seen = Some((Instant::now(), (self.look)()));
        }
        self.seen.as_ref().and_then(|(_, network)| network.clone())
    }
}

fn keep_alive(stream: &TcpStream) -> io::Result<()> {
    let times = tcp_keepalive { onoff: 1, keepalivetime: 120_000, keepaliveinterval: 10_000 };
    let (size, mut answered) = (size_of::<tcp_keepalive>() as u32, 0);
    let result = unsafe {
        WSAIoctl(stream.as_raw_socket() as _, SIO_KEEPALIVE_VALS, (&raw const times).cast(), size, std::ptr::null_mut(), 0, &mut answered, std::ptr::null_mut(), None)
    };
    if result == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() })) }
}
pub fn to_adapter(socket: usize, index: u32) -> Result<(), i32> {
    let index = index.to_be();
    unsafe {
        match setsockopt(socket as _, IPPROTO_IP, IP_UNICAST_IF, (&raw const index).cast(), 4) {
            0 => Ok(()),
            _ => Err(WSAGetLastError()),
        }
    }
}

pub fn unconnected() -> io::Result<TcpStream> {
    static OPENED: Once = Once::new();
    OPENED.call_once(|| drop(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))));
    let stream = unsafe {
        let handle = WSASocketW(i32::from(AF_INET), SOCK_STREAM, 0, std::ptr::null(), 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if handle == INVALID_SOCKET {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        TcpStream::from_raw_socket(handle as _)
    };
    stream.set_nonblocking(true)?;
    Ok(stream)
}

pub fn begin(stream: &TcpStream, to: SocketAddrV4) -> io::Result<()> {
    unsafe {
        let mut address: SOCKADDR_IN = std::mem::zeroed();
        address.sin_family = AF_INET;
        address.sin_port = to.port().to_be();
        address.sin_addr.S_un.S_addr = u32::from_ne_bytes(to.ip().octets());
        if connect(stream.as_raw_socket() as _, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32) == 0 {
            return Ok(());
        }
        match WSAGetLastError() {
            WSAEWOULDBLOCK => Ok(()),
            error => Err(io::Error::from_raw_os_error(error)),
        }
    }
}
