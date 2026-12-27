// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

use std::collections::HashMap;
use std::ffi::{c_char, c_void, CStr};
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::io::AsRawHandle;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use route_support::direct_support;
use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};
use tokio::runtime::Runtime;
use tokio::sync::{mpsc, Notify};

const BUFFER: u32 = 256 * 1024;
const MAX_MTU: usize = 4096;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

type Instance = (Runtime, NamedPipeServer);

struct Gate {
    name: String,
    pipe: Option<Instance>,
    stop: Arc<Notify>,
    closed: bool,
}

#[derive(Default)]
struct Gates {
    last: i64,
    open: HashMap<i64, Gate>,
}

static GATES: LazyLock<Mutex<Gates>> = LazyLock::new(Mutex::default);

fn gates() -> MutexGuard<'static, Gates> {
    GATES.lock().unwrap_or_else(PoisonError::into_inner)
}

#[link(name = "kernel32")]
extern "system" {
    fn GetNamedPipeClientProcessId(pipe: *mut c_void, pid: *mut u32) -> i32;
}

fn client_pid(pipe: &NamedPipeServer) -> Option<u32> {
    let mut pid = 0;
    let ok = unsafe { GetNamedPipeClientProcessId(pipe.as_raw_handle().cast(), &mut pid) };
    (ok != 0).then_some(pid)
}

fn is_closed(error: &io::Error) -> bool {
    matches!(error.raw_os_error(), Some(109 | 232 | 233))
}

fn create(name: &str, first: bool) -> io::Result<Instance> {
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let pipe = {
        let _context = runtime.enter();
        ServerOptions::new()
            .pipe_mode(PipeMode::Message)
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .in_buffer_size(BUFFER)
            .out_buffer_size(BUFFER)
            .create(name)?
    };
    Ok((runtime, pipe))
}

fn open(name: &str) -> io::Result<i64> {
    let pipe = Some(create(name, true)?);
    let mut gates = gates();
    gates.last += 1;
    let id = gates.last;
    gates.open.insert(id, Gate { name: name.to_owned(), pipe, stop: Arc::default(), closed: false });
    Ok(id)
}

async fn accept(pipe: &NamedPipeServer, pid: u32) -> io::Result<()> {
    loop {
        pipe.connect().await?;
        if client_pid(pipe) == Some(pid) {
            return Ok(());
        }
        pipe.disconnect()?;
    }
}

async fn receive(pipe: &NamedPipeServer, packet: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        pipe.readable().await?;
        match pipe.try_read(packet) {
            Ok(0) => return Ok(None),
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) if is_closed(&e) => return Ok(None),
            Err(e) => return Err(e),
        }
    }
}

async fn send(pipe: &NamedPipeServer, packet: &[u8]) -> io::Result<bool> {
    loop {
        pipe.writable().await?;
        match pipe.try_write(packet) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) if is_closed(&e) => return Ok(false),
            Err(e) => return Err(e),
        }
    }
}

fn parse_hello(message: &[u8]) -> Option<(Ipv4Addr, usize)> {
    let mut fields = std::str::from_utf8(message).ok()?.strip_prefix("IFCONFIG ")?.split(' ');
    let address: Ipv4Addr = fields.next()?.parse().ok()?;
    let mtu: usize = fields.next()?.parse().ok()?;
    (!address.is_unspecified() && fields.next().is_none()).then_some((address, mtu.clamp(576, MAX_MTU)))
}

async fn session(pipe: &NamedPipeServer, port: u16) -> route_support::error::Result<()> {
    let mut packet = vec![0u8; 65535];
    let hello = tokio::time::timeout(HELLO_TIMEOUT, receive(pipe, &mut packet))
        .await
        .map_err(io::Error::from)??;
    let Some(n) = hello else {
        return Ok(());
    };
    let Some((address, mtu)) = parse_hello(&packet[..n]) else {
        return Err(io::Error::from(ErrorKind::InvalidData).into());
    };

    let (incoming, rx) = mpsc::channel(64);
    let (tx, mut outgoing) = mpsc::channel(64);
    let stack = direct_support::spawn_exit_stack(&address.to_string(), "", mtu, rx, tx)?;
    let listen = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let receive = async {
        while let Some(n) = receive(pipe, &mut packet).await? {
            if incoming.send(packet[..n].to_vec()).await.is_err() {
                break;
            }
        }
        Ok(())
    };
    let transmit = async {
        while let Some(packet) = outgoing.recv().await {
            if !send(pipe, &packet).await? {
                break;
            }
        }
        Ok(())
    };
    tokio::select! {
        r = receive => r,
        r = transmit => r,
        r = direct_support::serve_with_policy(listen, stack, true) => r,
    }
}

fn serve((runtime, pipe): Instance, name: &str, stop: &Notify, pid: u32, port: i32) -> route_support::error::Result<Option<Instance>> {
    let port = u16::try_from(port).ok().filter(|port| *port != 0).ok_or_else(|| io::Error::from(ErrorKind::InvalidInput))?;
    let accepted = runtime.block_on(async {
        tokio::select! {
            r = accept(&pipe, pid) => r.map(|()| true),
            _ = stop.notified() => Ok(false),
        }
    })?;
    if !accepted {
        return Ok(None);
    }
    let next = create(name, false)?;
    let ended = runtime.block_on(async {
        tokio::select! {
            r = session(&pipe, port) => r.map(|()| true),
            _ = stop.notified() => Ok(false),
        }
    })?;
    Ok(ended.then_some(next))
}

#[no_mangle]
pub unsafe extern "C" fn direct_gate_pipe_open(name: *const c_char) -> i64 {
    if name.is_null() {
        return -1;
    }
    match unsafe { CStr::from_ptr(name) }.to_str() {
        Ok(name) => open(name).unwrap_or(-1),
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn direct_gate_pipe_serve(id: i64, pid: u32, port: i32) -> i32 {
    let taken = {
        let mut gates = gates();
        gates.open.get_mut(&id).and_then(|gate| Some((gate.pipe.take()?, gate.name.clone(), gate.stop.clone())))
    };
    let Some((pipe, name, stop)) = taken else {
        return -1;
    };
    let result = serve(pipe, &name, &stop, pid, port);
    let code = if result.is_ok() { 0 } else { -1 };
    let mut gates = gates();
    match (result, gates.open.get_mut(&id)) {
        (Ok(Some(next)), Some(gate)) if !gate.closed => gate.pipe = Some(next),
        (unused, _) => {
            let gone = gates.open.remove(&id);
            drop(gates);
            drop((unused, gone));
        }
    }
    code
}

#[no_mangle]
pub extern "C" fn direct_gate_pipe_close(id: i64) {
    let unused = {
        let mut gates = gates();
        match gates.open.get_mut(&id) {
            Some(gate) if gate.pipe.is_none() => {
                gate.closed = true;
                gate.stop.notify_one();
                None
            }
            _ => gates.open.remove(&id),
        }
    };
    drop(unused);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

    fn new_name() -> String {
        static LAST: AtomicU32 = AtomicU32::new(0);
        format!(r"\\.\pipe\uac-gate-test-{}-{}", std::process::id(), LAST.fetch_add(1, Ordering::Relaxed))
    }

    fn open_pipe(name: &str) -> i64 {
        let name = CString::new(name).unwrap();
        unsafe { direct_gate_pipe_open(name.as_ptr()) }
    }

    fn free_port() -> u16 {
        TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn serve_in_thread(id: i64, pid: u32, port: u16) -> JoinHandle<i32> {
        thread::spawn(move || direct_gate_pipe_serve(id, pid, port.into()))
    }

    fn client_runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap()
    }

    fn connect(name: &str) -> NamedPipeClient {
        ClientOptions::new().pipe_mode(PipeMode::Message).open(name).unwrap()
    }

    async fn next(client: &NamedPipeClient) -> Vec<u8> {
        let mut packet = vec![0u8; 65535];
        loop {
            client.readable().await.unwrap();
            match client.try_read(&mut packet) {
                Ok(n) => return packet[..n].to_vec(),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
        }
    }

    async fn put(client: &NamedPipeClient, message: &[u8]) {
        loop {
            client.writable().await.unwrap();
            match client.try_write(message) {
                Ok(n) => return assert_eq!(n, message.len()),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
        }
    }

    fn checksum(parts: &[&[u8]]) -> u16 {
        let bytes: Vec<u8> = parts.concat();
        let mut sum: u32 = bytes.chunks(2).map(|c| u32::from(c[0]) << 8 | u32::from(*c.get(1).unwrap_or(&0))).sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn answer(syn: &[u8]) -> Vec<u8> {
        let tcp = &syn[20..];
        let ack = u32::from_be_bytes(tcp[4..8].try_into().unwrap()) + 1;
        let mut out = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0];
        out.extend_from_slice(&syn[16..20]);
        out.extend_from_slice(&syn[12..16]);
        let sum = checksum(&[&out]);
        out[10..12].copy_from_slice(&sum.to_be_bytes());
        let mut reply = Vec::new();
        reply.extend_from_slice(&tcp[2..4]);
        reply.extend_from_slice(&tcp[0..2]);
        reply.extend_from_slice(&1000u32.to_be_bytes());
        reply.extend_from_slice(&ack.to_be_bytes());
        reply.extend_from_slice(&[0x50, 0x12, 0xff, 0xff, 0, 0, 0, 0]);
        let sum = checksum(&[&out[12..20], &[0, 6, 0, 20], &reply]);
        reply[16..18].copy_from_slice(&sum.to_be_bytes());
        out.extend_from_slice(&reply);
        out
    }

    #[test]
    fn a_socks_connection_crosses_the_pipe_packet_by_packet() {
        let (name, port) = (new_name(), free_port());
        let id = open_pipe(&name);
        assert!(id > 0);
        let server = serve_in_thread(id, std::process::id(), port);
        let runtime = client_runtime();
        runtime.block_on(async {
            let client = connect(&name);
            put(&client, b"IFCONFIG 10.9.0.5 1400").await;
            let browser = thread::spawn(move || {
                let began = Instant::now();
                let mut socket = loop {
                    match TcpStream::connect(("127.0.0.1", port)) {
                        Ok(socket) => break socket,
                        Err(e) => assert!(began.elapsed() < Duration::from_secs(5), "{e}"),
                    }
                };
                socket.write_all(&[5, 1, 0]).unwrap();
                let mut hello = [0u8; 2];
                socket.read_exact(&mut hello).unwrap();
                socket.write_all(&[5, 1, 0, 1, 10, 9, 0, 1, 0, 80]).unwrap();
                let mut reply = [0u8; 10];
                socket.read_exact(&mut reply).unwrap();
                reply[1]
            });
            let syn = next(&client).await;
            assert_eq!(syn.len(), usize::from(u16::from_be_bytes([syn[2], syn[3]])), "one message is one packet");
            assert_eq!(syn[12..16], [10, 9, 0, 5]);
            assert_eq!(syn[16..20], [10, 9, 0, 1]);
            assert_eq!(syn[33] & 0x3f, 0x02, "SYN");
            put(&client, &answer(&syn)).await;
            let ack = next(&client).await;
            assert_eq!(ack[33] & 0x3f, 0x10, "ACK");
            assert_eq!(browser.join().unwrap(), 0, "SOCKS success");
        });
        drop(runtime);
        assert_eq!(server.join().unwrap(), 0, "the closed pipe ends the stack");
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        direct_gate_pipe_close(id);
    }

    fn upload_until_the_pipe_closes(name: &str, port: u16) {
        let browsers = client_runtime().block_on(async {
            let client = connect(name);
            put(&client, b"IFCONFIG 10.9.0.5 1400").await;
            let browsers: Vec<_> = (0..8)
                .map(|_| {
                    thread::spawn(move || {
                        let began = Instant::now();
                        let mut socket = loop {
                            match TcpStream::connect(("127.0.0.1", port)) {
                                Ok(socket) => break socket,
                                Err(e) => assert!(began.elapsed() < Duration::from_secs(5), "{e}"),
                            }
                        };
                        socket.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
                        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                        let mut reply = [0u8; 12];
                        let talk = socket
                            .write_all(&[5, 1, 0])
                            .and_then(|()| socket.read_exact(&mut reply[..2]))
                            .and_then(|()| socket.write_all(&[5, 1, 0, 1, 10, 9, 0, 1, 0, 80]))
                            .and_then(|()| socket.read_exact(&mut reply[2..]));
                        let end = talk.and_then(|()| loop {
                            if let Err(e) = socket.write_all(&[7; 16384]) {
                                break Err::<(), _>(e);
                            }
                        });
                        end.unwrap_err().kind()
                    })
                })
                .collect();
            let (mut started, mut data) = (0, 0);
            while started < 8 || data < 40 {
                let packet = tokio::time::timeout(Duration::from_secs(10), next(&client)).await.expect("no traffic");
                if packet[33] & 0x3f == 0x02 {
                    put(&client, &answer(&packet)).await;
                    started += 1;
                } else if packet.len() > 500 {
                    data += 1;
                }
            }
            browsers
        });
        for browser in browsers {
            let end = browser.join().unwrap();
            assert!(!matches!(end, ErrorKind::TimedOut | ErrorKind::WouldBlock), "an upload hangs");
        }
    }

    #[test]
    fn a_pipe_closed_during_an_upload_is_a_normal_end() {
        let ends: Vec<i32> = (0..40)
            .map(|_| {
                let (name, port) = (new_name(), free_port());
                let id = open_pipe(&name);
                let server = serve_in_thread(id, std::process::id(), port);
                upload_until_the_pipe_closes(&name, port);
                let end = server.join().unwrap();
                direct_gate_pipe_close(id);
                end
            })
            .collect();
        assert_eq!(ends.iter().filter(|end| **end != 0).count(), 0, "of {}", ends.len());
    }

    #[test]
    fn openvpn_can_come_back_to_the_same_pipe() {
        let (name, port) = (new_name(), free_port());
        let id = open_pipe(&name);
        for round in 0..20 {
            let server = serve_in_thread(id, std::process::id(), port);
            upload_until_the_pipe_closes(&name, port);
            assert_eq!(server.join().unwrap(), 0, "round {round}");
        }
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
        direct_gate_pipe_close(id);
        assert_eq!(direct_gate_pipe_serve(id, 1, port.into()), -1);
        let again = open_pipe(&name);
        assert!(again > id, "the name is free after the end");
        direct_gate_pipe_close(again);
    }

    #[test]
    fn a_visitor_that_leaves_at_once_does_not_end_the_wait() {
        let (name, port) = (new_name(), free_port());
        let id = open_pipe(&name);
        client_runtime().block_on(async { drop(connect(&name)) });
        let server = serve_in_thread(id, std::process::id() + 1, port);
        thread::sleep(Duration::from_millis(200));
        assert!(!server.is_finished());
        direct_gate_pipe_close(id);
        assert_eq!(server.join().unwrap(), 0);
    }

    #[test]
    fn close_ends_a_pipe_nobody_opened() {
        let id = open_pipe(&new_name());
        let server = serve_in_thread(id, std::process::id(), free_port());
        thread::sleep(Duration::from_millis(100));
        let began = Instant::now();
        direct_gate_pipe_close(id);
        assert_eq!(server.join().unwrap(), 0);
        assert!(began.elapsed() < Duration::from_secs(1));
        direct_gate_pipe_close(id);
    }

    #[test]
    fn close_before_serve_frees_the_name() {
        let name = new_name();
        let id = open_pipe(&name);
        assert_eq!(open_pipe(&name), -1, "a second owner of the same name");
        direct_gate_pipe_close(id);
        assert_eq!(direct_gate_pipe_serve(id, 1, 1), -1);
        let again = open_pipe(&name);
        assert!(again > id);
        direct_gate_pipe_close(again);
    }

    #[test]
    fn another_process_is_not_served() {
        let (name, port) = (new_name(), free_port());
        let id = open_pipe(&name);
        let server = serve_in_thread(id, std::process::id() + 1, port);
        client_runtime().block_on(async {
            let client = connect(&name);
            let mut packet = [0u8; 64];
            let refused = async {
                loop {
                    if let Err(e) = client.readable().await {
                        return e;
                    }
                    match client.try_read(&mut packet) {
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(e) => return e,
                        Ok(n) => panic!("served {n} bytes"),
                    }
                }
            };
            tokio::time::timeout(Duration::from_secs(5), refused).await.expect("still connected");
        });
        assert!(!server.is_finished(), "the real OpenVPN can still come");
        direct_gate_pipe_close(id);
        assert_eq!(server.join().unwrap(), 0);
    }

    #[test]
    fn a_wrong_first_message_ends_the_stack() {
        let name = new_name();
        let id = open_pipe(&name);
        let server = serve_in_thread(id, std::process::id(), free_port());
        client_runtime().block_on(async {
            let client = connect(&name);
            put(&client, b"IFCONFIG 0.0.0.0 1500").await;
            assert_eq!(server.join().unwrap(), -1);
        });
    }

    #[test]
    fn reads_the_first_message() {
        let address = Ipv4Addr::new(10, 211, 1, 5);
        assert_eq!(parse_hello(b"IFCONFIG 10.211.1.5 1500"), Some((address, 1500)));
        assert_eq!(parse_hello(b"IFCONFIG 10.211.1.5 200"), Some((address, 576)));
        assert_eq!(parse_hello(b"IFCONFIG 10.211.1.5 9000"), Some((address, MAX_MTU)));
        for wrong in ["", "IFCONFIG", "IFCONFIG 10.211.1.5", "IFCONFIG ::1 1500", "IFCONFIG 10.211.1.5 1500 x"] {
            assert_eq!(parse_hello(wrong.as_bytes()), None, "{wrong}");
        }
    }
}
