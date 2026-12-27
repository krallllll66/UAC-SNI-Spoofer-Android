// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

pub(crate) async fn drive<T>(
    mut connection: h2::client::Connection<T, Bytes>,
    mut windows: watch::Receiver<Option<u32>>,
) -> Result<(), h2::Error>
where
    T: AsyncRead + AsyncWrite + Unpin,
{
    let mut updates_open = true;
    let mut pending = None;
    loop {
        tokio::select! {
            result = std::future::poll_fn(|cx| {
                if let Some(size) = pending {
                    if connection.set_initial_window_size(size).is_ok() {
                        connection.set_target_window_size(size.saturating_mul(2));
                        pending = None;
                    }
                }
                std::pin::Pin::new(&mut connection).poll(cx)
            }) => return result,
            changed = windows.changed(), if updates_open => {
                if changed.is_ok() { pending = *windows.borrow_and_update(); }
                else { updates_open = false; }
            }
        }
    }
}

pub(crate) fn pow_needs_ping(received_since_tick: u64, already_deferred: bool) -> bool {
    already_deferred || received_since_tick == 0 || received_since_tick >= 64 * 1024
}

pub(crate) static POW_IDLE: AtomicBool = AtomicBool::new(false);

pub(crate) const IDLE_KEEPALIVE: Duration = Duration::from_secs(60);

static IDLE_STRETCH_OFF: AtomicBool = AtomicBool::new(false);

pub(crate) fn pow_idle() -> bool {
    idle_applies(POW_IDLE.load(Ordering::Relaxed), idle_stretch_off())
}

fn idle_applies(idle: bool, stretch_off: bool) -> bool {
    idle && !stretch_off
}

fn idle_stretch_off() -> bool {
    IDLE_STRETCH_OFF.load(Ordering::Relaxed)
}

pub(crate) fn carrier_lost_after_ping(stretched_gap: bool) {
    if stretched_gap && !IDLE_STRETCH_OFF.swap(true, Ordering::Relaxed) {
        let message = "Idle keepalive: carrier lost after the long gap; keeping the short gap from now on";
        log::warn!("[h2] {message}");
        crate::ffi::record_log(message);
    }
}

pub(crate) fn pow_keepalive_gap(base: Duration, idle: bool, tcp_carrier: bool) -> Duration {
    if idle && tcp_carrier { base.max(IDLE_KEEPALIVE) } else { base }
}

pub(crate) fn pow_idle_skips_ping(
    base: Duration, idle: bool, tcp_carrier: bool, received_since_tick: u64, since_last_ping: Duration,
) -> bool {
    let gap = pow_keepalive_gap(base, idle, tcp_carrier);
    gap > base && received_since_tick == 0 && since_last_ping + base / 2 < gap
}

const PONG_EXTENSIONS: u32 = 2;

pub(crate) struct PongWatch {
    deadline: tokio::time::Instant,
    timeout: Duration,
    received: u64,
    extensions: u32,
}

impl PongWatch {
    pub(crate) fn new(now: tokio::time::Instant, timeout: Duration, received: u64) -> Self {
        Self { deadline: now + timeout, timeout, received, extensions: 0 }
    }

    pub(crate) fn deadline(&self) -> tokio::time::Instant {
        self.deadline
    }

    pub(crate) fn waited(&self) -> Duration {
        self.timeout * (1 + self.extensions)
    }

    pub(crate) fn expired(&mut self, now: tokio::time::Instant, received: u64) -> bool {
        if now < self.deadline {
            return false;
        }
        if received > self.received && self.extensions < PONG_EXTENSIONS {
            self.extensions += 1;
            self.received = received;
            self.deadline += self.timeout;
            return false;
        }
        true
    }
}

pub(crate) struct WindowTuner {
    current: u32,
    maximum: u32,
    low_samples: u8,
}

impl WindowTuner {
    pub(crate) fn new(initial: u32, maximum: u32) -> Self {
        Self { current: initial, maximum: maximum.max(initial), low_samples: 0 }
    }

    pub(crate) fn sample(
        &mut self, received: u64, elapsed: Duration, rtt: Duration, queue_waited: bool,
    ) -> Option<u32> {
        if received < 64 * 1024 || elapsed.is_zero() || rtt.is_zero() {
            self.low_samples = 0;
            return None;
        }
        let bdp = (received as u128).saturating_mul(rtt.as_micros()) / elapsed.as_micros().max(1);
        let desired = bdp.saturating_mul(3).clamp(256 * 1024, self.maximum as u128) as u32;
        let rounded = desired.saturating_add(65535) / 65536 * 65536;
        let next = rounded.clamp((self.current / 2).max(256 * 1024), self.current.saturating_mul(2).min(self.maximum));
        let difference = self.current.abs_diff(next);
        if difference < self.current / 4 || (queue_waited && next > self.current) {
            self.low_samples = 0;
            return None;
        }
        if next < self.current && !queue_waited {
            if received < (self.current / 2) as u64 {
                self.low_samples = 0;
                return None;
            }
            self.low_samples += 1;
            if self.low_samples < 3 {
                return None;
            }
        }
        self.low_samples = 0;
        self.current = next;
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bdp_windows_are_bounded_and_do_not_oscillate_or_grow_on_queue_pressure() {
        let mut tuner = WindowTuner::new(1024 * 1024, 4 * 1024 * 1024);
        assert_eq!(tuner.sample(0, Duration::from_secs(15), Duration::from_millis(100), false), None);
        assert_eq!(tuner.sample(1 << 30, Duration::from_secs(15), Duration::from_secs(1), true), None);
        assert_eq!(tuner.sample(1 << 30, Duration::from_secs(15), Duration::from_secs(1), false), Some(2 * 1024 * 1024));
        assert_eq!(tuner.sample(1 << 30, Duration::from_secs(15), Duration::from_secs(1), false), Some(4 * 1024 * 1024));
        assert_eq!(tuner.sample(1 << 30, Duration::from_secs(15), Duration::from_secs(1), false), None);
        for _ in 0..8 {
            tuner.sample(64 * 1024, Duration::from_secs(15), Duration::from_millis(50), true);
        }
        assert_eq!(tuner.current, 256 * 1024);
        assert_eq!(tuner.sample(16 * 1024 * 1024, Duration::from_secs(15), Duration::from_millis(100), false), Some(384 * 1024));
    }

    #[test]
    fn only_one_tick_can_be_replaced_by_a_recent_light_delivery() {
        assert!(!pow_needs_ping(2048, false));
        assert!(pow_needs_ping(0, false));
        assert!(pow_needs_ping(1024 * 1024, false));
        assert!(pow_needs_ping(2048, true));
    }

    #[test]
    fn only_an_idle_tcp_carrier_stretches_its_keepalive() {
        let base = Duration::from_secs(15);
        assert_eq!(pow_keepalive_gap(base, false, true), base);
        assert_eq!(pow_keepalive_gap(base, true, true), Duration::from_secs(60));
        assert_eq!(pow_keepalive_gap(base, true, false), base, "a UDP flow is forgotten within a minute");
        assert_eq!(pow_keepalive_gap(base, false, false), base);
        assert_eq!(pow_keepalive_gap(Duration::from_secs(90), true, true), Duration::from_secs(90));
    }

    #[test]
    fn a_loss_after_a_stretched_gap_ends_the_stretching_and_a_normal_loss_does_not() {
        let base = Duration::from_secs(15);
        carrier_lost_after_ping(false);
        assert!(!idle_stretch_off());
        let idle = idle_applies(true, idle_stretch_off());
        assert_eq!(pow_keepalive_gap(base, idle, true), Duration::from_secs(60));
        assert!(pow_idle_skips_ping(base, idle, true, 0, base));

        carrier_lost_after_ping(true);
        assert!(idle_stretch_off());
        let idle = idle_applies(true, idle_stretch_off());
        assert_eq!(pow_keepalive_gap(base, idle, true), base);
        assert!(!pow_idle_skips_ping(base, idle, true, 0, base));
        assert!(!pow_idle(), "the app's flag no longer stretches anything");
        carrier_lost_after_ping(false);
        assert!(idle_stretch_off(), "stays off for the rest of the process");
    }

    fn ping_times(idle: bool, tcp_carrier: bool, data_at: Option<u64>) -> Vec<u64> {
        let base = Duration::from_secs(15);
        let (mut last_ping, mut pings) = (0, Vec::new());
        for now in (15..=180).step_by(15) {
            let received = if data_at == Some(now) { 1024 * 1024 } else { 0 };
            let since = Duration::from_millis((now - last_ping) * 1000 - 5);
            if pow_idle_skips_ping(base, idle, tcp_carrier, received, since) { continue; }
            last_ping = now;
            pings.push(now);
        }
        pings
    }

    #[test]
    fn an_idle_tcp_carrier_pings_once_a_minute_and_data_ends_the_stretch() {
        assert_eq!(ping_times(false, true, None).len(), 12, "not idle: every tick");
        assert_eq!(ping_times(true, false, None).len(), 12, "UDP carrier: every tick");
        assert_eq!(ping_times(true, true, None), vec![60, 120, 180]);
        assert_eq!(ping_times(true, true, Some(30)), vec![30, 90, 150]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_dead_idle_carrier_is_still_given_up_at_the_pong_deadline() {
        let (base, timeout) = (Duration::from_secs(15), Duration::from_secs(20));
        let start = tokio::time::Instant::now();
        let mut ticks = tokio::time::interval_at(start + base, base);
        let pinged = loop {
            let now = ticks.tick().await;
            if !pow_idle_skips_ping(base, true, true, 0, now - start) { break now; }
        };
        assert_eq!(pinged - start, Duration::from_secs(60));
        let mut watch = PongWatch::new(pinged, timeout, 1000);
        assert!(!watch.expired(pinged + Duration::from_secs(19), 1000));
        assert!(watch.expired(pinged + timeout, 1000));
        assert_eq!(watch.deadline() - start, Duration::from_secs(80));
    }

    #[test]
    fn short_browsing_bursts_do_not_shrink_the_next_download_window() {
        let start = 4 * 1024 * 1024;
        let mut tuner = WindowTuner::new(start, start);
        let sample = Duration::from_secs(15);
        let rtt = Duration::from_millis(100);
        for _ in 0..4 {
            assert_eq!(tuner.sample(96 * 1024, sample, rtt, false), None);
        }
        assert_eq!(tuner.sample(14 * 1024 * 1024, sample, rtt, false), None);
        assert_eq!(tuner.current, start);
    }

    #[tokio::test]
    async fn window_updates_do_not_stop_the_connection_driver() {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (_request, mut response) = connection.accept().await.unwrap().unwrap();
            let mut send = response.send_response(http::Response::new(()), false).unwrap();
            send.send_data(Bytes::from(vec![7; 512 * 1024]), true).unwrap();
            drop(send); drop(response);
            while let Some(request) = connection.accept().await { request.unwrap(); }
        });
        let mut builder = h2::client::Builder::new(); builder.initial_window_size(4096);
        let (client, connection) = builder.handshake::<_, Bytes>(client_io).await.unwrap();
        let (windows, rx) = watch::channel(None);
        let driver = tokio::spawn(drive(connection, rx));
        let mut client = client.ready().await.unwrap();
        let (response, send) = client.send_request(http::Request::builder().uri("https://test.invalid/").body(()).unwrap(), true).unwrap();
        let mut body = response.await.unwrap().into_body();
        windows.send_replace(Some(128 * 1024));
        let received = tokio::time::timeout(Duration::from_secs(2), async {
            let mut total = 0;
            while let Some(chunk) = body.data().await {
                let chunk = chunk.unwrap(); assert!(chunk.iter().all(|v| *v == 7)); total += chunk.len();
                body.flow_control().release_capacity(chunk.len()).unwrap();
                windows.send_replace(Some(if total % 2 == 0 { 64 * 1024 } else { 128 * 1024 }));
            }
            total
        }).await.unwrap();
        assert_eq!(received, 512 * 1024);
        drop(body); drop(send); drop(client);
        tokio::time::timeout(Duration::from_secs(2), driver).await.unwrap().unwrap().unwrap();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn data_extends_a_missed_pong_twice_and_no_further() {
        let timeout = Duration::from_secs(20);
        let start = tokio::time::Instant::now();
        let mut watch = PongWatch::new(start, timeout, 1000);
        assert!(!watch.expired(start + Duration::from_secs(19), 5000), "before the deadline");
        assert!(!watch.expired(start + Duration::from_secs(20), 5000), "first extension");
        assert_eq!(watch.deadline(), start + Duration::from_secs(40));
        let mut stalled = PongWatch::new(start, timeout, 1000);
        assert!(!stalled.expired(start + Duration::from_secs(20), 5000));
        assert!(stalled.expired(start + Duration::from_secs(40), 5000));
        assert!(!watch.expired(start + Duration::from_secs(40), 9000), "second extension");
        assert!(watch.expired(start + Duration::from_secs(60), 20000), "no third extension");
        assert_eq!(watch.waited(), Duration::from_secs(60));
    }

    const FRAME_DATA: u8 = 0;
    const FRAME_HEADERS: u8 = 1;
    const FRAME_SETTINGS: u8 = 4;
    const FRAME_PING: u8 = 6;
    const FLAG_ACK: u8 = 1;

    async fn write_frame<W: AsyncWrite + Unpin>(io: &mut W, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        use tokio::io::AsyncWriteExt;
        let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
        frame.extend_from_slice(&[kind, flags]);
        frame.extend_from_slice(&stream.to_be_bytes());
        frame.extend_from_slice(payload);
        io.write_all(&frame).await.unwrap();
    }

    async fn slow_pong_edge(io: tokio::io::DuplexStream, send_data: bool, pong_delay: Duration) {
        use tokio::io::AsyncReadExt;
        let (mut reader, mut writer) = tokio::io::split(io);
        let (frames, mut received) = tokio::sync::mpsc::unbounded_channel();
        let reading = tokio::spawn(async move {
            let mut preface = [0u8; 24];
            if reader.read_exact(&mut preface).await.is_err() { return; }
            loop {
                let mut head = [0u8; 9];
                if reader.read_exact(&mut head).await.is_err() { return; }
                let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
                let mut payload = vec![0u8; length];
                if reader.read_exact(&mut payload).await.is_err() { return; }
                if frames.send((head[3], head[4], payload)).is_err() { return; }
            }
        });
        write_frame(&mut writer, FRAME_SETTINGS, 0, 0, &[]).await;
        let mut data = tokio::time::interval(Duration::from_secs(1));
        let mut streaming = false;
        let mut pong: Option<(tokio::time::Instant, Vec<u8>)> = None;
        loop {
            let pong_at = pong.as_ref().map_or_else(tokio::time::Instant::now, |(at, _)| *at);
            tokio::select! {
                frame = received.recv() => match frame {
                    Some((FRAME_SETTINGS, flags, _)) if flags & FLAG_ACK == 0 => {
                        write_frame(&mut writer, FRAME_SETTINGS, FLAG_ACK, 0, &[]).await;
                    }
                    Some((FRAME_HEADERS, _, _)) => {
                        write_frame(&mut writer, FRAME_HEADERS, 0x4, 1, &[0x88]).await;
                        streaming = send_data;
                    }
                    Some((FRAME_PING, flags, payload)) if flags & FLAG_ACK == 0 => {
                        pong = Some((tokio::time::Instant::now() + pong_delay, payload));
                    }
                    Some(_) => {}
                    None => break,
                },
                _ = data.tick(), if streaming => {
                    write_frame(&mut writer, FRAME_DATA, 0, 1, &[7u8; 100]).await;
                }
                _ = tokio::time::sleep_until(pong_at), if pong.is_some() => {
                    let (_, payload) = pong.take().unwrap();
                    write_frame(&mut writer, FRAME_PING, FLAG_ACK, 0, &payload).await;
                }
            }
        }
        reading.abort();
    }

    async fn keepalive_outcome(send_data: bool, pong_delay: Duration) -> (bool, Duration) {
        use std::sync::atomic::Ordering;
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let edge = tokio::spawn(slow_pong_edge(server_io, send_data, pong_delay));
        let (client, mut connection) = h2::client::Builder::new().handshake::<_, Bytes>(client_io).await.unwrap();
        let mut ping_pong = connection.ping_pong().unwrap();
        let driver = tokio::spawn(async move { let _ = connection.await; });
        let mut client = client.ready().await.unwrap();
        let (response, _request) = client.send_request(
            http::Request::builder().uri("https://test.invalid/").body(()).unwrap(), false,
        ).unwrap();
        let body = response.await.unwrap().into_body();
        let stats = std::sync::Arc::new(crate::h2_receive::ReceiveStats::default());
        let (inbound, mut packets) = tokio::sync::mpsc::channel(16);
        let (progress, _progress) = watch::channel(0);
        let receiver = tokio::spawn(crate::h2_receive::forward(
            body, inbound, |chunk| Ok(vec![chunk.to_vec()]), progress, 0, stats.clone(),
        ));
        let drain = tokio::spawn(async move { while packets.recv().await.is_some() {} });

        let started = tokio::time::Instant::now();
        ping_pong.send_ping(h2::Ping::opaque()).unwrap();
        let mut pong_watch = PongWatch::new(
            started, Duration::from_secs(20), stats.released_bytes.load(Ordering::Relaxed),
        );
        let alive = loop {
            let pong = tokio::time::timeout_at(
                pong_watch.deadline(), std::future::poll_fn(|cx| ping_pong.poll_pong(cx)),
            ).await;
            match pong {
                Ok(pong) => { pong.unwrap(); break true; }
                Err(_) => {
                    let received = stats.released_bytes.load(Ordering::Relaxed);
                    if pong_watch.expired(tokio::time::Instant::now(), received) { break false; }
                }
            }
        };
        let waited = started.elapsed();
        for task in [edge, driver, drain] { task.abort(); }
        receiver.abort();
        (alive, waited)
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_pong_does_not_kill_a_carrier_that_still_delivers_data() {
        let (alive, waited) = keepalive_outcome(true, Duration::from_secs(25)).await;
        assert!(alive, "data kept arriving, so the PONG gets more time");
        assert_eq!(waited, Duration::from_secs(25));
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_pong_still_kills_a_silent_carrier_at_the_deadline() {
        let (alive, waited) = keepalive_outcome(false, Duration::from_secs(25)).await;
        assert!(!alive, "no data and no PONG: the carrier is dead");
        assert_eq!(waited, Duration::from_secs(20));
    }

}
