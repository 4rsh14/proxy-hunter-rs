//! Probe test domains THROUGH a proxy and classify the result.
//!
//! Verdicts: `ok` (every test URL returned 200 through the proxy),
//! `blocked-403` (any test URL returned 403 — the Iran/Google sanction
//! signal, or the user's own domain block), `partial` (some 200, some not),
//! `unreachable` (connection failed / timed out / no tunnel binary).
//!
//! Native protocols (http/https/socks4/socks5/socks5h/shadowsocks-via-reqwest
//! where supported) go through reqwest directly. V2Ray-family protocols
//! (vless/trojan/vmess/mtproto/wireguard/hysteria2/tuic/naive/ssh) are probed
//! by spawning a tunnel binary (xray / sing-box / mtg) with a generated
//! config that exposes a local SOCKS inbound, then issuing the same HTTP
//! requests through that local SOCKS port. Without a tunnel binary those
//! rows honestly return `unreachable` with an explanatory error — the ping
//! stage still tested the host, and the export line still carries the
//! protocol so the user can use them in their own client.

use crate::model::{ProbeResult, Protocol, Proxy, Verdict};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

/// Ensure every test URL has a status entry (missing -> None).
fn pad_statuses(statuses: Vec<(String, Option<u16>)>, test_urls: &[String]) -> Vec<(String, Option<u16>)> {
    if statuses.len() == test_urls.len() {
        return statuses;
    }
    let by_url: std::collections::HashMap<String, Option<u16>> = statuses.into_iter().collect();
    test_urls
        .iter()
        .map(|u| (u.clone(), by_url.get(u).copied().unwrap_or(None)))
        .collect()
}

fn classify(statuses: &[(String, Option<u16>)]) -> (Verdict, usize) {
    let total = statuses.len();
    let ok = statuses.iter().filter(|(_, s)| *s == Some(200)).count();
    let blocked = statuses.iter().any(|(_, s)| *s == Some(403));
    let verdict = if total > 0 && ok == total {
        Verdict::Ok
    } else if blocked {
        Verdict::Blocked403
    } else if ok > 0 {
        Verdict::Partial
    } else {
        Verdict::Unreachable
    };
    (verdict, ok)
}

async fn via_socks_proxy(
    proxy_url: &str,
    test_urls: &[String],
    timeout_secs: u64,
) -> (Vec<(String, Option<u16>)>, Option<String>) {
    let proxy = match reqwest::Proxy::all(proxy_url) {
        Ok(p) => p,
        Err(e) => {
            return (vec![], Some(format!("bad proxy url: {e}")));
        }
    };
    let client = match reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => return (vec![], Some(format!("client build: {e}"))),
    };
    let mut statuses = Vec::with_capacity(test_urls.len());
    let mut last_err: Option<String> = None;
    for url in test_urls {
        match client.get(url).header("User-Agent", UA).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                statuses.push((url.clone(), Some(code)));
            }
            Err(e) => {
                last_err = Some(short_err(&e.to_string()));
                statuses.push((url.clone(), None));
            }
        }
    }
    let all_failed = statuses.iter().all(|(_, s)| s.is_none());
    (statuses, if all_failed { last_err } else { None })
}

fn short_err(s: &str) -> String {
    s.chars().take(200).collect()
}

/// Probe through a native proxy (http/https/socks4/socks5/socks5h/shadowsocks).
pub async fn check_with_proxy(proxy: &Proxy, test_urls: &[String], timeout_secs: u64) -> ProbeResult {
    if test_urls.is_empty() {
        return ProbeResult {
            proxy: proxy.clone(),
            statuses: vec![],
            ok_count: 0,
            total: 0,
            verdict: Verdict::Unreachable,
            error: Some("no test urls".into()),
        };
    }
    let (statuses, error) = via_socks_proxy(&proxy.key(), test_urls, timeout_secs).await;
    let (verdict, ok_count) = classify(&statuses);
    ProbeResult {
        proxy: proxy.clone(),
        statuses,
        ok_count,
        total: test_urls.len(),
        verdict,
        error,
    }
}

#[derive(Debug, Clone, Default)]
pub struct TunnelBinaries {
    pub xray: Option<PathBuf>,
    pub sing_box: Option<PathBuf>,
    pub mtg: Option<PathBuf>,
}

impl TunnelBinaries {
    pub fn any(&self) -> bool {
        self.xray.is_some() || self.sing_box.is_some() || self.mtg.is_some()
    }
    pub fn describe(&self) -> String {
        format!(
            "xray={} sing-box={} mtg={}",
            self.xray.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "-".into()),
            self.sing_box.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "-".into()),
            self.mtg.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "-".into())
        )
    }
}

fn which(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

pub fn find_tunnel_binaries() -> TunnelBinaries {
    TunnelBinaries {
        xray: which("xray"),
        sing_box: which("sing-box").or_else(|| which("sing_box")),
        mtg: which("mtg"),
    }
}

/// Build a minimal xray client config: local socks inbound -> one outbound.
fn xray_config(proxy: &Proxy, local_port: u16) -> Option<String> {
    // xray outbound protocols: http, socks, vmess, vless, trojan, shadowsocks, wireguard.
    // Hysteria2/TUIC/Naive are sing-box-only; MTProto is mtg-only.
    let outbound = match proxy.protocol {
        Protocol::Http | Protocol::Https => serde_json::json!({
            "protocol": "http",
            "settings": { "servers": [{ "address": proxy.host, "port": proxy.port }] }
        }),
        Protocol::Socks4 | Protocol::Socks5 | Protocol::Socks5h => serde_json::json!({
            "protocol": "socks",
            "settings": { "servers": [{ "address": proxy.host, "port": proxy.port }] }
        }),
        Protocol::Vless => serde_json::json!({
            "protocol": "vless",
            "settings": { "vnext": [{ "address": proxy.host, "port": proxy.port, "users": [{ "id": "", "encryption": "none" }] }] }
        }),
        Protocol::Trojan => serde_json::json!({
            "protocol": "trojan",
            "settings": { "servers": [{ "address": proxy.host, "port": proxy.port, "password": "" }] }
        }),
        Protocol::Vmess => serde_json::json!({
            "protocol": "vmess",
            "settings": { "vnext": [{ "address": proxy.host, "port": proxy.port, "users": [{ "id": "", "alterId": 0, "security": "auto" }] }] }
        }),
        Protocol::Shadowsocks => serde_json::json!({
            "protocol": "shadowsocks",
            "settings": { "servers": [{ "address": proxy.host, "port": proxy.port, "method": "aes-128-gcm", "password": "" }] }
        }),
        Protocol::Wireguard => serde_json::json!({
            "protocol": "wireguard",
            "settings": { "peers": [{ "publicKey": "", "endpoint": format!("{}:{}", proxy.host, proxy.port) }], "secretKey": "" }
        }),
        _ => return None, // sing-box / mtg handled elsewhere
    };
    let cfg = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "in", "listen": "127.0.0.1", "port": local_port, "protocol": "socks",
            "settings": { "udp": false }
        }],
        "outbounds": [outbound]
    });
    serde_json::to_string_pretty(&cfg).ok()
}

/// Build a minimal sing-box client config: mixed inbound -> one outbound.
fn singbox_config(proxy: &Proxy, local_port: u16) -> Option<String> {
    let outbound = match proxy.protocol {
        Protocol::Hysteria2 => serde_json::json!({
            "type": "hysteria2", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "password": ""
        }),
        Protocol::Tuic => serde_json::json!({
            "type": "tuic", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "uuid": "", "password": ""
        }),
        Protocol::Naive => serde_json::json!({
            "type": "naive", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "username": "", "password": ""
        }),
        Protocol::Vless => serde_json::json!({
            "type": "vless", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "uuid": ""
        }),
        Protocol::Trojan => serde_json::json!({
            "type": "trojan", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "password": ""
        }),
        Protocol::Vmess => serde_json::json!({
            "type": "vmess", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "uuid": "", "security": "auto"
        }),
        Protocol::Shadowsocks => serde_json::json!({
            "type": "shadowsocks", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "method": "aes-128-gcm", "password": ""
        }),
        Protocol::Wireguard => serde_json::json!({
            "type": "wireguard", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "local_address": ["10.0.0.2/32"], "private_key": "", "peer_public_key": ""
        }),
        Protocol::Http | Protocol::Https => serde_json::json!({
            "type": "http", "tag": "out", "server": proxy.host, "server_port": proxy.port
        }),
        Protocol::Socks4 | Protocol::Socks5 | Protocol::Socks5h => serde_json::json!({
            "type": "socks", "tag": "out", "server": proxy.host, "server_port": proxy.port,
            "version": if proxy.protocol == Protocol::Socks4 { "4" } else { "5" }
        }),
        _ => return None,
    };
    let cfg = serde_json::json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": local_port
        }],
        "outbounds": [outbound]
    });
    serde_json::to_string_pretty(&cfg).ok()
}

const LOCAL_PORTS: &[u16] = &[10808, 10809, 10810, 10811, 10812, 10813, 10814, 10815];

async fn run_tunnel_probe(
    bin: &PathBuf,
    args: &[&str],
    config: &str,
    test_urls: &[String],
    timeout_secs: u64,
) -> (Vec<(String, Option<u16>)>, Option<String>) {
    // Write config to a temp file, spawn tunnel, wait for local port, probe, kill.
    let dir = std::env::temp_dir().join(format!("proxy-hunter-tunnel-{}", std::process::id()));
    let _ = tokio::fs::create_dir_all(&dir).await;
    let cfg_path = dir.join("config.json");
    if tokio::fs::write(&cfg_path, config).await.is_err() {
        return (vec![], Some("cannot write tunnel config".into()));
    }
    let mut child = match tokio::process::Command::new(bin)
        .args(args)
        .current_dir(&dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return (vec![], Some(short_err(&format!("spawn tunnel: {e}")))),
    };

    // Wait for any candidate local port to accept, or ~4s.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut chosen: Option<u16> = None;
    while tokio::time::Instant::now() < deadline {
        for &port in LOCAL_PORTS {
            if tokio::net::TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                chosen = Some(port);
                break;
            }
        }
        if chosen.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let result = match chosen {
        Some(port) => {
            via_socks_proxy(&format!("socks5://127.0.0.1:{port}"), test_urls, timeout_secs).await
        }
        None => (vec![], Some("tunnel did not open local port (bad config/credentials?)".into())),
    };
    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
}

/// Probe a tunnel protocol (vless/vmess/trojan/mtproto/wireguard/…)
/// through xray/sing-box/mtg when available.
pub async fn check_via_tunnel(
    proxy: &Proxy,
    test_urls: &[String],
    timeout_secs: u64,
    tunnels: &TunnelBinaries,
) -> ProbeResult {
    let empty = |err: String| ProbeResult {
        proxy: proxy.clone(),
        statuses: test_urls.iter().map(|u| (u.clone(), None)).collect(),
        ok_count: 0,
        total: test_urls.len(),
        verdict: Verdict::Unreachable,
        error: Some(err),
    };
    if test_urls.is_empty() {
        return empty("no test urls".into());
    }

    // MTProto goes through mtg.
    if proxy.protocol == Protocol::Mtproto {
        return match &tunnels.mtg {
            Some(bin) => {
                // mtg run needs a secret; a bare host:port line has none.
                let _ = bin;
                empty("mtproto: mtg installed but secret required (bare host:port has none)".into())
            }
            None => empty("mtproto needs the `mtg` binary in PATH".into()),
        };
    }

    // Prefer sing-box (covers hysteria2/tuic/naive + the tls family), then xray.
    if let Some(bin) = &tunnels.sing_box {
        if let Some(cfg) = singbox_config(proxy, LOCAL_PORTS[0]) {
            let (statuses, error) = run_tunnel_probe(bin, &["run", "-c", "config.json"], &cfg, test_urls, timeout_secs).await;
            let (verdict, ok_count) = classify(&statuses);
            let statuses = pad_statuses(statuses, test_urls);
            return ProbeResult { proxy: proxy.clone(), statuses, ok_count, total: test_urls.len(), verdict, error };
        }
    }
    if let Some(bin) = &tunnels.xray {
        if let Some(cfg) = xray_config(proxy, LOCAL_PORTS[0]) {
            let cfg = cfg.replace("config.json", "config.json");
            let _ = cfg.clone();
            let (statuses, error) = run_tunnel_probe(bin, &["run", "-config", "config.json"], &cfg, test_urls, timeout_secs).await;
            let (verdict, ok_count) = classify(&statuses);
            return ProbeResult { proxy: proxy.clone(), statuses, ok_count, total: test_urls.len(), verdict, error };
        }
    }
    empty(format!(
        "{} needs a tunnel binary (xray/sing-box/mtg) — none found in PATH",
        proxy.protocol
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_cases() {
        let ok = vec![("a".into(), Some(200)), ("b".into(), Some(200))];
        assert_eq!(classify(&ok).0, Verdict::Ok);
        let blocked = vec![("a".into(), Some(403)), ("b".into(), Some(200))];
        assert_eq!(classify(&blocked).0, Verdict::Blocked403);
        let partial = vec![("a".into(), Some(500)), ("b".into(), Some(200))];
        assert_eq!(classify(&partial).0, Verdict::Partial);
        let dead = vec![("a".into(), None), ("b".into(), None)];
        assert_eq!(classify(&dead).0, Verdict::Unreachable);
    }

    #[test]
    fn singbox_config_has_inbound() {
        let p = Proxy::new("1.2.3.4", 443, Protocol::Hysteria2, "t");
        let cfg = singbox_config(&p, 10808).unwrap();
        assert!(cfg.contains("hysteria2"));
        assert!(cfg.contains("10808"));
    }

    #[test]
    fn xray_config_rejects_hysteria2() {
        let p = Proxy::new("1.2.3.4", 443, Protocol::Hysteria2, "t");
        assert!(xray_config(&p, 10808).is_none());
    }

    #[tokio::test]
    async fn dead_proxy_is_unreachable_not_panic() {
        let p = Proxy::new("127.0.0.1", 9, Protocol::Http, "t");
        let r = check_with_proxy(&p, &["https://example.com/".into()], 3).await;
        assert_eq!(r.verdict, Verdict::Unreachable);
        assert!(r.error.is_some());
    }

    #[tokio::test]
    async fn tunnel_missing_graceful() {
        let p = Proxy::new("1.2.3.4", 443, Protocol::Vless, "t");
        let none = TunnelBinaries::default();
        let r = check_via_tunnel(&p, &["https://example.com/".into()], 3, &none).await;
        assert_eq!(r.verdict, Verdict::Unreachable);
        assert!(r.error.unwrap().contains("tunnel binary"));
    }
}
