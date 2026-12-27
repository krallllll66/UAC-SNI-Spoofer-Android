// UAC Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover UAC Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use futures::stream::FuturesUnordered;
use futures::StreamExt;
use tokio::sync::mpsc;
use tokio::time::{sleep, sleep_until, timeout, Instant};

use crate::error::{AetherError, Result};
use crate::netstack::{StackHandle, UdpSender};
use crate::socks::{build_dns_query, dns_response_matches, parse_dns_a, QTYPE_A};

const LIMIT: Duration = Duration::from_secs(5);
const HTTPS_AFTER: Duration = Duration::from_millis(900);
const RESOLVERS: [Ipv4Addr; 3] =
    [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(9, 9, 9, 9)];
const HTTPS_RESOLVERS: [(Ipv4Addr, &str); 2] =
    [(RESOLVERS[0], "cloudflare-dns.com"), (RESOLVERS[1], "dns.google")];
const QUESTIONS: [(u64, usize); 7] = [(0, 0), (250, 1), (700, 2), (1_000, 0), (1_600, 1), (2_600, 0), (3_200, 1)];

pub(crate) async fn resolve(stack: &StackHandle, name: &str) -> Result<IpAddr> {
    let (sender, mut packets) = stack.open_udp().await?.into_split();
    let (query, id) = build_dns_query(name, QTYPE_A);
    let search = async {
        let udp = over_udp(&sender, &mut packets, &query, id, name);
        let https = async {
            sleep(HTTPS_AFTER).await;
            over_https(stack, &query, id, name).await
        };
        tokio::select! {
            biased;
            answer = udp => answer,
            Some(answer) = https => answer,
        }
    };
    let answer = timeout(LIMIT, search).await
        .unwrap_or_else(|_| Err(AetherError::Other(format!("dns timeout for {name}"))));
    sender.close().await;
    answer
}

fn verdict(reply: &[u8], id: u16, name: &str) -> Option<Result<IpAddr>> {
    if !dns_response_matches(reply, id, name, QTYPE_A) {
        return None;
    }
    match (reply[3] & 0x0f, parse_dns_a(reply)) {
        (0, Some(ip)) => Some(Ok(ip)),
        (0 | 3, _) => Some(Err(AetherError::Other(format!("no A record for {name}")))),
        _ => None,
    }
}

async fn over_udp(
    sender: &UdpSender,
    packets: &mut mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    query: &[u8],
    id: u16,
    name: &str,
) -> Result<IpAddr> {
    let started = Instant::now();
    let mut questions = QUESTIONS.into_iter().peekable();
    loop {
        let next = questions.peek().copied();
        tokio::select! {
            biased;
            packet = packets.recv() => {
                let Some((_, reply)) = packet else {
                    return Err(AetherError::Other("dns channel closed".into()));
                };
                if let Some(answer) = verdict(&reply, id, name) {
                    return answer;
                }
            }
            () = sleep_until(started + Duration::from_millis(next.map_or(0, |(at, _)| at))), if next.is_some() => {
                let (_, resolver) = questions.next().unwrap();
                sender.send_to(SocketAddr::from((RESOLVERS[resolver], 53)), query.to_vec()).await?;
            }
        }
    }
}

async fn over_https(stack: &StackHandle, query: &[u8], id: u16, name: &str) -> Option<Result<IpAddr>> {
    let mut checks: FuturesUnordered<_> = HTTPS_RESOLVERS.into_iter().map(|(ip, host)| async move {
        let reply = crate::tunnelping::dns_over_https(stack, SocketAddr::from((ip, 443)), host, query).await.ok()?;
        verdict(&reply, id, name)
    }).collect();
    while let Some(answer) = checks.next().await {
        if answer.is_some() {
            return answer;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reply(name: &str, rcode: u8, address: Option<[u8; 4]>) -> (Vec<u8>, u16) {
        let (mut packet, id) = build_dns_query(name, QTYPE_A);
        packet[2] |= 0x80;
        packet[3] = rcode;
        if let Some(address) = address {
            packet[7] = 1;
            packet.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            packet.extend_from_slice(&address);
        }
        (packet, id)
    }

    #[test]
    fn an_address_or_a_missing_name_is_final() {
        let (packet, id) = reply("example.com", 0, Some([192, 0, 2, 7]));
        assert_eq!(verdict(&packet, id, "example.com").unwrap().unwrap(), IpAddr::from([192, 0, 2, 7]));
        let (packet, id) = reply("example.com", 3, None);
        assert!(verdict(&packet, id, "example.com").unwrap().is_err());
    }

    #[test]
    fn a_refusal_or_a_foreign_reply_leaves_the_question_open() {
        for rcode in [2, 5] {
            let (packet, id) = reply("example.com", rcode, None);
            assert!(verdict(&packet, id, "example.com").is_none());
        }
        let (packet, id) = reply("example.com", 0, Some([192, 0, 2, 7]));
        assert!(verdict(&packet, id.wrapping_add(1), "example.com").is_none());
        assert!(verdict(&packet, id, "example.org").is_none());
        assert!(verdict(&packet[..8], id, "example.com").is_none());
    }

    async fn look_up(answers: fn(usize, Ipv4Addr) -> bool) -> (Result<IpAddr>, Duration) {
        let (inbound, inbound_rx) = mpsc::channel::<Vec<u8>>(64);
        let (outbound_tx, mut outbound) = mpsc::channel::<Vec<u8>>(64);
        let stack = crate::netstack::spawn("198.18.0.1", "fc00::1", 1280, inbound_rx, outbound_tx).unwrap();
        let path = tokio::spawn(async move {
            let mut questions = 0;
            while let Some(packet) = outbound.recv().await {
                if packet[0] != 0x45 || packet[9] != 17 || packet[22..24] != [0, 53] {
                    continue;
                }
                questions += 1;
                let resolver = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
                if !answers(questions, resolver) {
                    continue;
                }
                let mut reply = packet.clone();
                reply[12..16].copy_from_slice(&packet[16..20]);
                reply[16..20].copy_from_slice(&packet[12..16]);
                reply[20..22].copy_from_slice(&packet[22..24]);
                reply[22..24].copy_from_slice(&packet[20..22]);
                reply[30] |= 0x80;
                reply[35] = 1;
                reply.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                let size = reply.len() as u16;
                reply[2..4].copy_from_slice(&size.to_be_bytes());
                reply[24..26].copy_from_slice(&(size - 20).to_be_bytes());
                reply[26..28].fill(0);
                reply[10..12].fill(0);
                let mut sum: u32 = reply[..20].chunks(2).map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]]))).sum();
                while sum >> 16 != 0 {
                    sum = (sum & 0xffff) + (sum >> 16);
                }
                reply[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
                let _ = inbound.send(reply).await;
            }
        });
        let started = Instant::now();
        let answer = resolve(&stack, "example.com").await;
        let took = started.elapsed();
        drop(stack);
        path.abort();
        (answer, took)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lost_questions_and_a_silent_resolver_do_not_stop_the_lookup() {
        let expected = IpAddr::from([192, 0, 2, 7]);
        let (answer, took) = look_up(|_, _| true).await;
        assert_eq!(answer.unwrap(), expected);
        assert!(took < Duration::from_millis(200), "{took:?}");
        let (answer, took) = look_up(|_, resolver| resolver != RESOLVERS[0]).await;
        assert_eq!(answer.unwrap(), expected);
        assert!(took < Duration::from_millis(700), "{took:?}");
        let (answer, took) = look_up(|question, _| question > 3).await;
        assert_eq!(answer.unwrap(), expected);
        assert!(took < Duration::from_millis(1_500), "{took:?}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_silent_path_fails_within_the_limit() {
        let (answer, took) = look_up(|_, _| false).await;
        assert!(answer.is_err());
        assert!(took < LIMIT + Duration::from_millis(500), "{took:?}");
    }

    #[test]
    fn questions_are_ordered_and_reach_every_resolver() {
        assert!(QUESTIONS.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert!(Duration::from_millis(QUESTIONS[QUESTIONS.len() - 1].0) < LIMIT);
        assert!((0..RESOLVERS.len()).all(|index| QUESTIONS.iter().any(|&(_, resolver)| resolver == index)));
    }
}
