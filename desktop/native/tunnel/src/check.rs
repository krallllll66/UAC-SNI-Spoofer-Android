use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::win::net::best_route;

const PAGES: [(&str, &str, Option<&str>); 3] = [
    ("cp.cloudflare.com", "/generate_204", None),
    ("www.gstatic.com", "/generate_204", None),
    ("www.msftconnecttest.com", "/connecttest.txt", Some("Microsoft Connect Test")),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Step {
    Time,
    Name,
    Route,
    Connect,
    Page,
}

type Bad = (Step, String);

pub fn check(index: u32, limit: Duration) -> i32 {
    let start = Instant::now();
    let end = start + limit;
    let (tell, answers) = channel();
    for (host, path, content) in PAGES {
        let tell = tell.clone();
        std::thread::spawn(move || tell.send((host, load(host, path, content, index, end))));
    }
    drop(tell);
    let mut worst: Bad = (Step::Time, "no answer in time".into());
    while let Ok((host, result)) = answers.recv_timeout(end.saturating_duration_since(Instant::now())) {
        match result {
            Ok(()) => {
                println!("{}", json!({"ok": true, "ms": start.elapsed().as_millis() as u64, "host": host}));
                return 0;
            }
            Err(bad) if bad.0 > worst.0 => worst = (bad.0, format!("{host}: {}", bad.1)),
            Err(_) => {}
        }
    }
    println!("{}", json!({"ok": false, "step": format!("{:?}", worst.0).to_lowercase(), "text": worst.1}));
    1
}

pub fn is_expected(answer: &str, content: Option<&str>) -> bool {
    let status = answer.strip_prefix("HTTP/1.").and_then(|rest| rest.get(2..5));
    match content {
        None => status == Some("204"),
        Some(content) => status == Some("200") && answer.contains(content),
    }
}

fn load(host: &str, path: &str, content: Option<&str>, index: u32, end: Instant) -> Result<(), Bad> {
    let left = || end.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
    let addresses: Vec<SocketAddr> = (host, 80).to_socket_addrs().map_err(|error| (Step::Name, error.to_string()))?.collect();
    let address = addresses.iter().find(|address| address.is_ipv4()).or(addresses.first()).ok_or((Step::Name, "no address".to_owned()))?;
    match best_route(address.ip()) {
        Ok(found) if found == index => {}
        Ok(found) => return Err((Step::Route, format!("the traffic goes to adapter {found}, not to {index}"))),
        Err(code) => return Err((Step::Route, format!("no way, Windows error {code}"))),
    }
    let mut stream = TcpStream::connect_timeout(address, left()).map_err(|error| (Step::Connect, error.to_string()))?;
    let page = |error: std::io::Error| (Step::Page, error.to_string());
    stream.set_read_timeout(Some(left())).map_err(page)?;
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).map_err(page)?;
    let mut answer = Vec::new();
    let mut buffer = [0; 2048];
    while answer.len() < 8192 {
        let count = stream.read(&mut buffer).map_err(page)?;
        answer.extend(&buffer[..count]);
        if is_expected(&String::from_utf8_lossy(&answer), content) {
            return Ok(());
        }
        if count == 0 {
            break;
        }
    }
    Err((Step::Page, format!("unexpected answer {:?}", String::from_utf8_lossy(&answer[..answer.len().min(12)]))))
}
