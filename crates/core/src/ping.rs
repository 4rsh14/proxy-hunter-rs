//! Native ICMP ping (×N packets) with a guarded `ping` subprocess fallback.
//!
//! Primary path: unprivileged ICMP datagram sockets (`SOCK_DGRAM`,
//! IPPROTO_ICMP) — no root needed on Linux when
//! `net.ipv4.ping_group_range` allows it (verified open on this host: 0..2^31).
//! The socket is created with libc, made non-blocking, and driven through
//! tokio's `AsyncFd`. Fallback: the system `ping` binary — used only when
//! socket creation fails, so the tool still works on locked-down systems.
//! Either way: never panics; dead hosts report alive=false.

use crate::model::{PingResult, Proxy};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

static NEXT_ID: AtomicU32 = AtomicU32::new(0xC0DE);

fn next_id() -> u16 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed) as u16
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(last) = chunks.remainder().first() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_echo(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.push(8u8); // Echo Request
    buf.push(0u8);
    buf.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(payload);
    let cks = checksum(&buf);
    buf[2] = (cks >> 8) as u8;
    buf[3] = (cks & 0xff) as u8;
    buf
}

/// Parse an ICMP Echo Reply. Accepts the bare ICMP message (datagram socket
/// on Linux) or a full IPv4 packet (raw socket). Returns the sequence when
/// type/id match. IPv6 type 129 handled too.
fn parse_echo_reply(buf: &[u8], want_id: u16) -> Option<u16> {
    let icmp: &[u8] = if !buf.is_empty() && (buf[0] >> 4) == 4 {
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if buf.len() < ihl + 8 {
            return None;
        }
        &buf[ihl..]
    } else {
        buf
    };
    if icmp.len() < 8 {
        return None;
    }
    if icmp[0] != 0 && icmp[0] != 129 {
        return None; // not Echo Reply
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    if id != want_id {
        return None;
    }
    Some(u16::from_be_bytes([icmp[6], icmp[7]]))
}

#[cfg(unix)]
async fn ping_native(target: IpAddr, packets: usize, timeout: Duration) -> Option<Vec<f64>> {
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use tokio::io::unix::AsyncFd;

    let (family, proto) = if target.is_ipv4() {
        (libc::AF_INET, libc::IPPROTO_ICMP)
    } else {
        (libc::AF_INET6, libc::IPPROTO_ICMPV6)
    };
    let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM, proto) };
    if fd < 0 {
        return None; // caller falls back to subprocess
    }
    // Non-blocking, then wrap in AsyncFd. File owns the fd from here.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if flags >= 0 {
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let async_fd = AsyncFd::new(file).ok()?;
    let raw_fd = async_fd.get_ref().as_raw_fd();

    let id = next_id();
    let payload = b"proxy-hunter-rs";
    let mut rtts: HashMap<u16, f64> = HashMap::new();
    let mut sent_at: HashMap<u16, Instant> = HashMap::new();

    // Destination bytes (rebuilt per-send so no raw pointer crosses an await).
    let dest_bytes: Vec<u8> = match target {
        IpAddr::V4(v4) => {
            let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
            sa.sin_family = libc::AF_INET as u16;
            sa.sin_addr = libc::in_addr { s_addr: u32::from_ne_bytes(v4.octets()) };
            unsafe {
                std::slice::from_raw_parts(&sa as *const libc::sockaddr_in as *const u8, std::mem::size_of::<libc::sockaddr_in>()).to_vec()
            }
        }
        IpAddr::V6(v6) => {
            let mut sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            sa.sin6_family = libc::AF_INET6 as u16;
            sa.sin6_addr = libc::in6_addr { s6_addr: v6.octets() };
            unsafe {
                std::slice::from_raw_parts(&sa as *const libc::sockaddr_in6 as *const u8, std::mem::size_of::<libc::sockaddr_in6>()).to_vec()
            }
        }
    };

    for seq0 in 0..packets.min(u16::MAX as usize) {
        let seq = seq0 as u16;
        let pkt = build_echo(id, seq, payload);
        sent_at.insert(seq, Instant::now());
        let sent = unsafe {
            libc::sendto(
                raw_fd,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                dest_bytes.as_ptr() as *const libc::sockaddr,
                dest_bytes.len() as u32,
            )
        };
        if sent < 0 {
            continue;
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, async_fd.readable()).await {
                Ok(Ok(mut guard)) => {
                    let mut buf = [0u8; 2048];
                    loop {
                        let n = unsafe {
                            libc::recv(
                                raw_fd,
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                                libc::MSG_DONTWAIT,
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                        if let Some(rseq) = parse_echo_reply(&buf[..n as usize], id) {
                            if let Some(t) = sent_at.get(&rseq) {
                                rtts.entry(rseq)
                                    .or_insert_with(|| t.elapsed().as_secs_f64() * 1000.0);
                            }
                        }
                    }
                    guard.clear_ready();
                    break;
                }
                _ => break,
            }
        }
        // Early exit: got replies for everything sent so far is not required;
        // losses are recorded honestly. Continue sending remaining packets.
    }

    if rtts.is_empty() {
        None
    } else {
        Some(rtts.into_values().collect())
    }
}

#[cfg(not(unix))]
async fn ping_native(_t: IpAddr, _p: usize, _to: Duration) -> Option<Vec<f64>> {
    None
}

/// Fallback: system `ping` binary (only when the native socket is unavailable).
async fn ping_subprocess(host: &str, packets: usize, timeout_secs: u64) -> Option<Vec<f64>> {
    let flag = if host.contains(':') { "-6" } else { "-4" };
    let out = tokio::process::Command::new("ping")
        .args([
            "-n",
            flag,
            "-c",
            &packets.to_string(),
            "-W",
            &timeout_secs.to_string(),
            "--",
            host,
        ])
        .output()
        .await
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rtts = Vec::new();
    for line in text.lines() {
        if let Some(idx) = line.rfind("time=") {
            let rest = &line[idx + 5..];
            let num: String = rest
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(v) = num.parse::<f64>() {
                rtts.push(v);
            }
        }
    }
    if rtts.is_empty() {
        None
    } else {
        Some(rtts)
    }
}

pub async fn ping_one(proxy: &Proxy, packets: usize, timeout_secs: u64) -> PingResult {
    let packets = packets.max(1);
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let ip: Option<IpAddr> = proxy.host.parse().ok();

    let rtts: Option<Vec<f64>> = match ip {
        Some(addr) => match ping_native(addr, packets, timeout).await {
            Some(v) => Some(v),
            None => ping_subprocess(&proxy.host, packets, timeout_secs).await,
        },
        None => ping_subprocess(&proxy.host, packets, timeout_secs).await,
    };

    match rtts {
        Some(v) if !v.is_empty() => {
            let received = v.len();
            let min = v.iter().cloned().fold(f64::INFINITY, f64::min);
            let max = v.iter().cloned().fold(0.0f64, f64::max);
            let avg = v.iter().sum::<f64>() / received as f64;
            PingResult {
                proxy: proxy.clone(),
                packets_sent: packets,
                packets_received: received,
                loss_pct: (packets - received) as f64 / packets as f64 * 100.0,
                min_ms: Some(min),
                avg_ms: Some(avg),
                max_ms: Some(max),
                alive: true,
                error: None,
            }
        }
        _ => PingResult::dead(proxy.clone(), packets, None),
    }
}

/// Ping all hosts concurrently (bounded by `workers`). Progress is
/// best-effort via a non-blocking channel send.
pub async fn ping_concurrent(
    proxies: &[Proxy],
    packets: usize,
    timeout_secs: u64,
    workers: usize,
    progress: Option<mpsc::Sender<(usize, usize)>>,
) -> Vec<PingResult> {
    let total = proxies.len();
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(workers.max(1)));
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(total);
    for proxy in proxies {
        let proxy = proxy.clone();
        let progress = progress.clone();
        let counter = counter.clone();
        let sem2 = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem2.acquire_owned().await;
            let r = ping_one(&proxy, packets, timeout_secs).await;
            let done = counter.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some(tx) = progress {
                let _ = tx.try_send((done, total));
            }
            r
        }));
    }
    let mut out = Vec::with_capacity(total);
    for h in handles {
        if let Ok(r) = h.await {
            out.push(r);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_known_vector() {
        // RFC 1071 example: 00 01 f2 03 f4 f5 f6 f7 -> checksum 0x220d
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(checksum(&data), 0x220d);
    }

    #[test]
    fn echo_roundtrip_parse() {
        let mut reply = build_echo(0x1234, 7, b"hi");
        reply[0] = 0; // Echo Reply type
        let cks = checksum(&reply);
        reply[2] = (cks >> 8) as u8;
        reply[3] = (cks & 0xff) as u8;
        assert_eq!(parse_echo_reply(&reply, 0x1234), Some(7));
        assert_eq!(parse_echo_reply(&reply, 0x9999), None);
    }

    #[test]
    fn echo_with_ipv4_header_parse() {
        // Wrap the echo reply in a fake IPv4 header (ihl=5 -> 20 bytes).
        let mut reply = build_echo(0x4321, 3, b"xy");
        reply[0] = 0;
        let mut framed = vec![0x45u8];
        framed.extend(std::iter::repeat(0u8).take(19));
        framed.extend_from_slice(&reply);
        assert_eq!(parse_echo_reply(&framed, 0x4321), Some(3));
    }

    #[tokio::test]
    async fn ping_loopback() {
        let p = Proxy::new("127.0.0.1", 9, crate::Protocol::Http, "test");
        let r = ping_one(&p, 3, 2).await;
        assert_eq!(r.packets_sent, 3);
        if r.alive {
            assert!(r.avg_ms.unwrap() < 50.0);
        }
    }
}
