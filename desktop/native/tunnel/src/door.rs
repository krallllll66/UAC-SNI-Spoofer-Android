use std::collections::HashMap;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Door {
    pub address: SocketAddr,
    shared: Arc<Shared>,
}

struct Shared {
    asked: Mutex<Vec<String>>,
    udp: AtomicBool,
    delay: AtomicU64,
    special: Mutex<HashMap<String, Option<Duration>>>,
    hijack: AtomicBool,
    mute: AtomicBool,
    open: AtomicUsize,
}

pub const LARGE: usize = 3000;

pub const LARGE6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x3000);

pub fn large_byte(at: usize) -> u8 {
    (at % 251) as u8
}

pub const DEAD: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
pub const ONLY_DNS: Ipv4Addr = Ipv4Addr::new(4, 2, 2, 3);

impl Door {
    pub fn open() -> io::Result<Door> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = listener.local_addr()?;
        let shared = Arc::new(Shared { asked: Mutex::default(), udp: AtomicBool::new(true), delay: AtomicU64::new(0), special: Mutex::default(), hijack: AtomicBool::new(false), mute: AtomicBool::new(false), open: AtomicUsize::new(0) });
        let door = Door { address, shared: shared.clone() };
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let shared = shared.clone();
                std::thread::spawn(move || {
                    shared.open.fetch_add(1, Ordering::SeqCst);
                    drop(serve(stream, &shared));
                    shared.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(door)
    }

    pub fn asked(&self) -> Vec<String> {
        self.shared.asked()
    }

    pub fn set_udp(&self, known: bool) {
        self.shared.udp.store(known, Ordering::SeqCst);
    }

    pub fn set_delay(&self, delay: Duration) {
        self.shared.delay.store(delay.as_millis() as u64, Ordering::SeqCst);
    }

    pub fn set_delay_of(&self, host: &str, delay: Option<Duration>) {
        self.shared.special.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).insert(host.into(), delay);
    }

    pub fn set_hijack(&self, hijack: bool) {
        self.shared.hijack.store(hijack, Ordering::SeqCst);
    }

    pub fn set_mute(&self, mute: bool) {
        self.shared.mute.store(mute, Ordering::SeqCst);
    }

    pub fn open_now(&self) -> usize {
        self.shared.open.load(Ordering::SeqCst)
    }
}

impl Shared {
    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
    }

    fn special(&self, host: &str) -> Option<Option<Duration>> {
        self.special.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(host).copied()
    }

    fn note(&self, what: String) {
        self.asked.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).push(what);
    }
}

fn bytes<const N: usize>(from: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    from.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn read_address(from: &mut impl Read) -> io::Result<(String, u16)> {
    let [kind] = bytes(from)?;
    let host = match kind {
        1 => Ipv4Addr::from(bytes::<4>(from)?).to_string(),
        4 => Ipv6Addr::from(bytes::<16>(from)?).to_string(),
        3 => {
            let [size] = bytes(from)?;
            let mut name = vec![0; usize::from(size)];
            from.read_exact(&mut name)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        _ => return Err(ErrorKind::InvalidData.into()),
    };
    Ok((host, u16::from_be_bytes(bytes(from)?)))
}

fn serve(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    stream.set_nodelay(true)?;
    if bytes(&mut stream)? != [5u8, 1, 0] {
        return Err(ErrorKind::InvalidData.into());
    }
    stream.write_all(&[5, 0])?;
    let [_, command, _] = bytes(&mut stream)?;
    let (host, port) = read_address(&mut stream)?;
    if command == 3 && shared.udp.load(Ordering::SeqCst) {
        return associate(stream, shared);
    }
    if command != 1 {
        return stream.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
    }
    shared.note(format!("{host}:{port}"));
    let starts = |word: &str| host.starts_with(word);
    let hijack = port == 53 && shared.hijack.load(Ordering::SeqCst);
    let special = shared.special(&host);
    if starts("refuse.") || port == 443 && (starts("only80.") || starts("closing.")) || port != 53 && starts("dns.") {
        return stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
    }
    if starts("silent.") {
        std::thread::sleep(Duration::from_secs(20));
        return Ok(());
    }
    let mut reply = vec![5, 0, 0, 3, 4];
    reply.extend(b"some\0\0");
    if starts("bye.") {
        reply.extend(b"bye");
        return stream.write_all(&reply);
    }
    stream.write_all(&reply)?;
    let mut buffer = vec![0; 256 * 1024];
    let is_dns = starts("dns.") || host == ONLY_DNS.to_string();
    if !hijack && (starts("dead.") || starts("10.255.") || host == DEAD.to_string() || special == Some(None) || port != 53 && is_dns) {
        while stream.read(&mut buffer)? > 0 {}
        return Ok(());
    }
    if starts("flood.") {
        while stream.write_all(&buffer).is_ok() {}
        return Ok(());
    }
    if starts("sink.") {
        while stream.read(&mut buffer)? > 0 {}
        return Ok(());
    }
    if starts("slow.") || starts("crawl.") {
        let (word, step) = if starts("slow.") { ("slow", 16 * 1024) } else { ("crawl", 2 * 1024) };
        stream.write_all(b"bye")?;
        stream.shutdown(Shutdown::Write)?;
        let mut total = 0;
        loop {
            match stream.read(&mut buffer[..step]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(error) => {
                    shared.note(format!("{word} broke after {total}"));
                    return Err(error);
                }
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        shared.note(format!("{word} got {total}"));
        return Ok(());
    }
    if starts("gone.") {
        let _ = stream.read(&mut buffer)?;
        reset_on_close(&stream);
        return Ok(());
    }
    let delay = |stream: &mut TcpStream| {
        if shared.mute.load(Ordering::SeqCst) {
            while stream.read(&mut [0; 100]).is_ok_and(|size| size > 0) {}
            return false;
        }
        std::thread::sleep(special.flatten().unwrap_or(Duration::from_millis(shared.delay.load(Ordering::SeqCst))));
        true
    };
    if port == 53 && (is_dns || hijack) {
        while let Ok(size) = bytes::<2>(&mut stream) {
            let mut question = vec![0; usize::from(u16::from_be_bytes(size))];
            stream.read_exact(&mut question)?;
            if !hijack && !delay(&mut stream) {
                return Ok(());
            }
            question[2] |= 0x80;
            stream.write_all(&[&size[..], &question[..5]].concat())?;
            std::thread::sleep(Duration::from_millis(if hijack { 0 } else { 2 }));
            stream.write_all(&question[5..])?;
        }
        return Ok(());
    }
    if port == 80 {
        let mut size = stream.read(&mut buffer)?;
        while buffer[..size].starts_with(b"HEAD ") {
            if !delay(&mut stream) {
                return Ok(());
            }
            let end = if starts("closing.") { "close" } else { "keep-alive" };
            stream.write_all(b"HTTP/1.1 301 Moved Permanently\r\nLocation: ")?;
            std::thread::sleep(Duration::from_millis(5));
            stream.write_all(format!("https://{host}/\r\nConnection: {end}\r\n\r\n").as_bytes())?;
            if starts("closing.") {
                return Ok(());
            }
            size = stream.read(&mut buffer)?;
            if size == 0 {
                return Ok(());
            }
        }
        return stream.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    }
    loop {
        match stream.read(&mut buffer) {
            Ok(0) => {
                stream.write_all(b"[end]")?;
                return stream.shutdown(Shutdown::Write);
            }
            Ok(n) if port == 443 && buffer[..n].starts_with(&[22, 3]) => {
                if !delay(&mut stream) {
                    return Ok(());
                }
                stream.write_all(&if starts("old.") { old_tls() } else { new_tls() })?;
                if stream.read(&mut buffer)? == 0 || starts("rude.") || !delay(&mut stream) {
                    return Ok(());
                }
                return stream.write_all(&[21, 3, 3, 0, 2, 2, 10]);
            }
            Ok(n) => stream.write_all(&buffer[..n])?,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn tls_record(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind, 3, 3][..], &(body.len() as u16).to_be_bytes(), body].concat()
}

fn tls_message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind, 0][..], &(body.len() as u16).to_be_bytes(), body].concat()
}

fn new_tls() -> Vec<u8> {
    let hello = [&[3, 3][..], &crate::probe::TRY_AGAIN, &[0, 0x13, 1, 0, 0, 12, 0, 43, 0, 2, 3, 4, 0, 51, 0, 2, 0, 29]].concat();
    [tls_record(22, &tls_message(2, &hello)), tls_record(20, &[1])].concat()
}

fn old_tls() -> Vec<u8> {
    let hello = [&[3, 3][..], &[7; 32], &[0, 0xc0, 0x2f, 0]].concat();
    let talk = [tls_message(2, &hello), tls_message(11, &[1; 3000]), tls_message(14, &[])].concat();
    [tls_record(22, &talk[..1000]), tls_record(22, &talk[1000..])].concat()
}

fn associate(mut stream: TcpStream, shared: &Shared) -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
    reply.extend(socket.local_addr()?.port().to_be_bytes());
    stream.write_all(&reply)?;
    socket.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut buffer = [0; 2000];
    while let Ok((n, from)) = socket.recv_from(&mut buffer) {
        let mut rest = buffer.get(3..n).unwrap_or_default();
        let (host, port) = read_address(&mut rest)?;
        let header = n - rest.len();
        shared.note(format!("udp {host}:{port}"));
        if host.starts_with("large.") || host == LARGE6.to_string() {
            let mut answer = buffer[..header].to_vec();
            answer.extend((0..LARGE).map(large_byte));
            socket.send_to(&answer, from)?;
            continue;
        }
        for _ in 0..if host.starts_with("burst.") { 900 } else { 1 } {
            socket.send_to(&buffer[..n], from)?;
        }
    }
    Ok(())
}

pub fn reset_on_close(stream: &impl AsRawSocket) {
    use windows_sys::Win32::Networking::WinSock::{setsockopt, LINGER, SOL_SOCKET, SO_LINGER};
    let linger = LINGER { l_onoff: 1, l_linger: 0 };
    let size = std::mem::size_of::<LINGER>() as i32;
    unsafe { setsockopt(stream.as_raw_socket() as usize, SOL_SOCKET, SO_LINGER, (&linger as *const LINGER).cast(), size) };
}
