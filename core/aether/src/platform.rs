use std::io;
use std::sync::RwLock;

pub type SocketProtector = unsafe extern "C" fn(fd: i32) -> i32;

static SOCKET_PROTECTOR: RwLock<Option<SocketProtector>> = RwLock::new(None);

pub fn set_socket_protector(protector: Option<SocketProtector>) {
    *SOCKET_PROTECTOR.write().unwrap() = protector;
}

#[cfg(unix)]
pub(crate) fn protect_socket<T: std::os::fd::AsRawFd>(socket: &T) -> io::Result<()> {
    let Some(protector) = *SOCKET_PROTECTOR.read().unwrap() else {
        return Ok(());
    };

    // SAFETY: caller registered this function pointer and it remains valid until replaced.
    let protected = unsafe { protector(socket.as_raw_fd()) };
    if protected != 0 {
        Ok(())
    } else {
        Err(io::Error::other("Android VPN socket protection failed"))
    }
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn protect_socket<T>(_socket: &T) -> io::Result<()> {
    Ok(())
}

#[cfg(windows)]
pub(crate) fn protect_socket<T: std::os::windows::io::AsRawSocket>(socket: &T) -> io::Result<()> {
    let _ = windows_udp::disable(socket, windows_udp::SIO_UDP_NETRESET);
    Ok(())
}

#[cfg(windows)]
pub(crate) fn ignore_icmp_errors<T: std::os::windows::io::AsRawSocket>(socket: &T) {
    if let Err(error) = windows_udp::disable(socket, windows_udp::SIO_UDP_CONNRESET) {
        log::debug!("could not switch off UDP reset reports: {error}");
    }
}

#[cfg(windows)]
mod windows_udp {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::AsRawSocket;

    pub const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    pub const SIO_UDP_NETRESET: u32 = 0x9800_000F;

    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            socket: usize,
            code: u32,
            input: *const c_void,
            input_len: u32,
            output: *mut c_void,
            output_len: u32,
            returned: *mut u32,
            overlapped: *mut c_void,
            completion: *const c_void,
        ) -> i32;
    }

    pub fn disable<T: AsRawSocket>(socket: &T, report: u32) -> io::Result<()> {
        let off: i32 = 0;
        let mut returned = 0u32;
        // SAFETY: the socket outlives the call and both pointers are to live locals of the given size.
        let result = unsafe {
            WSAIoctl(
                socket.as_raw_socket() as usize,
                report,
                (&off as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut returned,
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        };
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn windows_accepts_both_udp_options() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        windows_udp::disable(&socket, windows_udp::SIO_UDP_CONNRESET).unwrap();
        windows_udp::disable(&socket, windows_udp::SIO_UDP_NETRESET).unwrap();
    }

    #[test]
    fn a_tcp_socket_passes_without_a_vpn_service() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        protect_socket(&listener).unwrap();
    }
}
