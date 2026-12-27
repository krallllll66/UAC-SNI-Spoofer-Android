use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::{bind_addr_for, bind_udp_fast, spawn_reader, NetPacket, ReaderGuard};
use crate::error::Result;
use crate::opener;

const SILENT_AFTER: Duration = Duration::from_millis(1_500);
const STEP: Duration = Duration::from_millis(400);
const NEW_PORTS: usize = 6;
const STEPS: usize = NEW_PORTS + 2;

struct Port {
    local: SocketAddr,
    sock: Arc<UdpSocket>,
    _reader: ReaderGuard,
}

impl Port {
    async fn open(peer: SocketAddr, packets: &mpsc::Sender<NetPacket>) -> Result<Self> {
        let sock = bind_udp_fast(bind_addr_for(&peer)).await?;
        #[cfg(windows)]
        crate::underlay::bind(&sock, peer.ip())?;
        let local = sock.local_addr()?;
        opener::send_stun(&sock, peer).await;
        let sock = Arc::new(sock);
        let mut reader = ReaderGuard::default();
        reader.push(spawn_reader(sock.clone(), local, packets.clone()));
        Ok(Self { local, sock, _reader: reader })
    }
}

pub(super) struct Rescue {
    packets: mpsc::Sender<NetPacket>,
    heard: Instant,
    silent_at: Option<Instant>,
    steps: usize,
    next: Instant,
    ports: Vec<Port>,
    moved_to: Option<usize>,
}

impl Rescue {
    pub(super) fn new(packets: mpsc::Sender<NetPacket>) -> Self {
        let now = Instant::now();
        Self { packets, heard: now, silent_at: None, steps: 0, next: now, ports: Vec::new(), moved_to: None }
    }

    pub(super) fn asked(&mut self, conn: &quiche::Connection) {
        if self.silent_at.is_none() {
            let rtt = conn.path_stats().find(|path| path.active).map_or(Duration::ZERO, |path| path.rtt);
            self.silent_at = Some(Instant::now() + SILENT_AFTER.max(rtt * 4));
        }
    }

    pub(super) fn due(&self) -> Option<Instant> {
        let silent_at = self.silent_at.filter(|_| self.moved_to.is_none() && self.steps < STEPS)?;
        Some(if self.steps == 0 { silent_at } else { self.next })
    }

    pub(super) fn searching(&self) -> bool {
        self.steps > 0 && self.steps < STEPS && self.moved_to.is_none()
    }

    pub(super) fn port(&self) -> Option<&UdpSocket> {
        let port = match self.moved_to {
            Some(at) => self.ports.get(at),
            None => self.ports.last().filter(|_| self.searching()),
        };
        port.map(|port| &*port.sock)
    }

    pub(super) async fn step(&mut self, conn: &mut quiche::Connection, peer: SocketAddr, out: &mut [u8]) {
        if self.steps == 0 {
            self.ports.clear();
        }
        self.steps += 1;
        self.next = Instant::now() + STEP;
        if self.steps <= NEW_PORTS {
            match Port::open(peer, &self.packets).await {
                Ok(port) => self.ports.push(port),
                Err(e) => log::debug!("[quic] no new port: {e}"),
            }
        }
        for port in &self.ports {
            if conn.send_ack_eliciting().is_err() {
                return;
            }
            let Ok((len, info)) = conn.send(out) else { return };
            let _ = port.sock.send_to(&out[..len], info.to).await;
        }
    }

    pub(super) fn heard(&mut self, local: SocketAddr) -> bool {
        let silence = self.heard.elapsed();
        self.heard = Instant::now();
        self.silent_at = None;
        if self.steps == 0 || self.moved_to.is_some() {
            return false;
        }
        self.steps = 0;
        self.moved_to = self.ports.iter().position(|port| port.local == local);
        crate::ffi::record_log(line(silence, self.moved_to.is_some()));
        true
    }
}

fn line(silence: Duration, new_port: bool) -> String {
    let port = if new_port { "goes on from a new port" } else { "the same port answers again" };
    format!("MASQUE H3 kept alive: {:.1} s of silence, {port}", silence.as_secs_f32())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_log_says_how_long_and_how() {
        assert_eq!(line(Duration::from_millis(1_640), true), "MASQUE H3 kept alive: 1.6 s of silence, goes on from a new port");
        assert_eq!(line(Duration::from_secs(3), false), "MASQUE H3 kept alive: 3.0 s of silence, the same port answers again");
    }
}
