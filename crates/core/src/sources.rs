//! Collect proxies from public lists: concurrent fetch, parse, per-source
//! progress. Also parses V2Ray subscription lines (vless://uuid@host:port?...,
//! vmess://base64, trojan://, ss://, hy2://, tuic://, mtproto://...) so
//! subscription feeds can be used directly as a source.
//!
//! Bare `host:port` lines from tunnels-repo feeds are labelled with the
//! feed's protocol. URI lines always keep their true protocol (the scheme
//! wins over the feed default) — that's how `vless://...` lines from a
//! mixed feed end up correctly classified.

use crate::model::{dedupe, Protocol, Proxy, Source};
use futures_util::StreamExt;
use std::collections::HashMap;
use tokio::sync::mpsc;

const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 proxy-hunter-rs/0.1";

fn s(name: &str, url: &str, protocol: Protocol) -> Source {
    Source::new(name, url, protocol)
}

/// 29 known public feeds (same set verified by the Python prototype).
pub fn default_sources() -> Vec<Source> {
    use Protocol::*;
    vec![
        s("thespeedx-http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", Http),
        s("thespeedx-socks4", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt", Socks4),
        s("thespeedx-socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", Socks5),
        s("monosans-http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt", Http),
        s("monosans-socks4", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks4.txt", Socks4),
        s("monosans-socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt", Socks5),
        s("mmpx12-http", "https://raw.githubusercontent.com/mmpx12/proxy-list/master/http.txt", Http),
        s("mmpx12-socks4", "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks4.txt", Socks4),
        s("mmpx12-socks5", "https://raw.githubusercontent.com/mmpx12/proxy-list/master/socks5.txt", Socks5),
        s("hookzof-socks5", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", Socks5),
        s("clarketm-http", "https://raw.githubusercontent.com/clarketm/proxy-list/master/proxy-list-raw.txt", Http),
        s("shiftytr-http", "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt", Http),
        s("jetkai-http", "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-http.txt", Http),
        s("jetkai-socks4", "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks4.txt", Socks4),
        s("jetkai-socks5", "https://raw.githubusercontent.com/jetkai/proxy-list/main/online-proxies/txt/proxies-socks5.txt", Socks5),
        s("proxylist-download-https", "https://www.proxy-list.download/api/v1/get?type=https&anon=elite", Https),
        s("proxylist-download-socks5", "https://www.proxy-list.download/api/v1/get?type=socks5", Socks5),
        s("proxyscrape-http", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all", Http),
        s("proxyscrape-socks4", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks4&timeout=10000&country=all&ssl=all&anonymity=all", Socks4),
        s("proxyscrape-socks5", "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=socks5&timeout=10000&country=all&ssl=all&anonymity=all", Socks5),
        s("roosterkid-https", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/HTTPS_RAW.txt", Https),
        s("roosterkid-socks5", "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt", Socks5),
        s("zaeem20-http", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/http.txt", Http),
        s("zaeem20-socks5", "https://raw.githubusercontent.com/Zaeem20/FREE_PROXIES_LIST/master/socks5.txt", Socks5),
        s("prxchk-http", "https://raw.githubusercontent.com/prxchk/proxy-list/main/http.txt", Http),
        s("proxifly-http", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/http/data.txt", Http),
        s("proxifly-socks5", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt", Socks5),
        s("hendrikbgr-http", "https://raw.githubusercontent.com/hendrikbgr/Free-Proxy-Repo/master/data/proxies.txt", Http),
        s("aliilapro-http", "https://raw.githubusercontent.com/ALIILAPRO/Proxy/main/http.txt", Http),
        // V2Ray subscription feeds (URI lines: vless/vmess/trojan/ss/hy2/tuic...).
        s("mahdibland-v2ray-sub", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt", Vless),
    ]
}

fn client(timeout_secs: u64) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(timeout_secs))
        .user_agent(UA)
        .build()
        .ok()
}

/// Fetch one source and parse its proxies. Never panics; [] on any error.
pub async fn fetch_source(source: &Source, timeout_secs: u64, client: &reqwest::Client) -> Vec<Proxy> {
    let resp = match client.get(&source.url).header("User-Agent", UA).send().await {
        Ok(r) => r,
        Err(_) => return vec![],
    };
    if !resp.status().is_success() {
        return vec![];
    }
    let text = match resp.text().await {
        Ok(t) => t,
        Err(_) => return vec![],
    };
    load_from_text(&text, &source.name, source.protocol)
}

/// Fetch all sources concurrently (bounded), dedupe, report per-source
/// progress as (name, count_from_source, ok) on the optional channel.
pub async fn collect(
    sources: Vec<Source>,
    timeout_secs: u64,
    workers: usize,
    progress: Option<mpsc::Sender<(String, usize, bool)>>,
) -> Vec<Proxy> {
    let Some(client) = client(timeout_secs) else {
        return vec![];
    };
    let client = std::sync::Arc::new(client);
    let total = sources.len();
    let mut results: Vec<(usize, Vec<Proxy>)> = Vec::with_capacity(total);
    let mut stream = futures_util::stream::iter(sources.into_iter().enumerate().collect::<Vec<_>>())
        .map(|(idx, src)| {
            let client = client.clone();
            let progress = progress.clone();
            async move {
                let proxies = fetch_source(&src, timeout_secs, &client).await;
                let ok = !proxies.is_empty();
                if let Some(tx) = &progress {
                    let _ = tx.try_send((src.name.clone(), proxies.len(), ok));
                }
                (idx, proxies)
            }
        })
        .buffer_unordered(workers.max(1));
    while let Some((idx, proxies)) = stream.next().await {
        results.push((idx, proxies));
    }
    results.sort_by_key(|(i, _)| *i);
    let mut merged: Vec<Proxy> = Vec::new();
    for (_, proxies) in results {
        merged.extend(proxies);
    }
    dedupe(merged)
}

pub fn load_from_text(text: &str, source: &str, default_protocol: Protocol) -> Vec<Proxy> {
    if text.is_empty() {
        return vec![];
    }
    // Subscription feeds are often base64 blobs. Heuristic: if the text has
    // no newlines with ':' but looks like base64, decode once and re-parse.
    let trimmed = text.trim();
    if !trimmed.contains('\n') && trimmed.len() > 40 && is_base64ish(trimmed) {
        if let Some(decoded) = b64_decode(trimmed) {
            if let Ok(s) = String::from_utf8(decoded) {
                let out = parse_lines(&s, source, default_protocol);
                if !out.is_empty() {
                    return out;
                }
            }
        }
    }
    parse_lines(text, source, default_protocol)
}

fn parse_lines(text: &str, source: &str, default_protocol: Protocol) -> Vec<Proxy> {
    let mut by_key: HashMap<String, Proxy> = HashMap::new();
    for line in text.lines() {
        if let Some(p) = parse_line(line, source, default_protocol) {
            by_key.entry(p.key()).or_insert(p);
        }
    }
    let mut out: Vec<Proxy> = by_key.into_values().collect();
    out.sort_by(|a, b| a.key().cmp(&b.key()));
    out
}

fn parse_line(line: &str, source: &str, default_protocol: Protocol) -> Option<Proxy> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    // Try URI parse first (handles vless://uuid@host:port?..., ss://..., etc).
    if let Some(p) = parse_uri_line(t, source) {
        return Some(p);
    }
    Proxy::parse(t, source, default_protocol)
}

/// Parse a V2Ray-family share URI into a Proxy (host/port/protocol).
/// Credentials/params are validated for shape only — probing tunnels builds
/// its own config from host:port (see probe module notes).
pub fn parse_uri_line(line: &str, source: &str) -> Option<Proxy> {
    let t = line.trim().split_whitespace().next()?;
    let (scheme, rest) = t.split_once("://")?;
    let protocol = Protocol::from_scheme(scheme)?;
    let rest = rest.split('#').next()?;
    let rest = rest.split('?').next()?;

    // vmess://base64(json) — decode and pull add/port.
    if protocol == Protocol::Vmess {
        if let Some(json_text) = b64_decode(rest).and_then(|b| String::from_utf8(b).ok()) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&json_text) {
                let add = v.get("add")?.as_str()?;
                let port = v.get("port")?.as_u64()? as u16;
                if port == 0 { return None; }
                return Some(Proxy::new(add, port, Protocol::Vmess, source.to_string()));
            }
        }
        return None;
    }

    // Everything else: [userinfo@]host:port
    let hostport = match rest.rfind('@') {
        Some(at) => &rest[at + 1..],
        None => rest,
    };
    let (host, port_str) = if let Some(stripped) = hostport.strip_prefix('[') {
        let end = stripped.find("]:")?;
        (&stripped[..end], &stripped[end + 2..])
    } else {
        let mut parts = hostport.rsplitn(2, ':');
        let p = parts.next()?;
        let h = parts.next()?;
        (h, p)
    };
    let host = host.trim();
    if host.is_empty() || !host.contains('.') && host != "localhost" {
        return None;
    }
    let port: u16 = port_str.trim().parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(Proxy::new(host, port, protocol, source.to_string()))
}

fn is_base64ish(s: &str) -> bool {
    !s.is_empty()
        && s.len() % 4 == 0
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=')
}

fn b64_decode(s: &str) -> Option<Vec<u8>> {
    // Minimal standard-alphabet decoder (no crate needed for subscription blobs).
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() || clean.len() % 4 != 0 {
        return None;
    }
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            b'=' => Some(0),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        if chunk.len() < 4 {
            return None;
        }
        let a = val(chunk[0])?;
        let b = val(chunk[1])?;
        let c = val(chunk[2])?;
        let d = val(chunk[3])?;
        let triple = ((a as u32) << 18) | ((b as u32) << 12) | ((c as u32) << 6) | d as u32;
        out.push((triple >> 16) as u8);
        if chunk[2] != b'=' {
            out.push((triple >> 8) as u8);
        }
        if chunk[3] != b'=' {
            out.push(triple as u8);
        }
    }
    Some(out)
}

pub fn load_from_file(path: impl AsRef<std::path::Path>) -> std::io::Result<Vec<Proxy>> {
    let path = path.as_ref();
    let text = std::fs::read_to_string(path)?;
    Ok(load_from_text(&text, &path.display().to_string(), Protocol::Http))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bare_and_scheme_lines() {
        let text = "1.2.3.4:8080\nsocks5://5.6.7.8:1080\n# comment\ngarbage\n9.9.9.9:notaport\n";
        let out = load_from_text(text, "t", Protocol::Http);
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn parse_vless_uri() {
        let p = parse_uri_line(
            "vless://550e8400-e29b-41d4-a716-446655440000@example.com:443?encryption=none&security=tls#node",
            "sub",
        )
        .unwrap();
        assert_eq!(p.protocol, Protocol::Vless);
        assert_eq!(p.host, "example.com");
        assert_eq!(p.port, 443);
    }

    #[test]
    fn parse_trojan_and_ss_and_hy2() {
        for (line, proto) in [
            ("trojan://pass@1.2.3.4:443", Protocol::Trojan),
            ("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@5.6.7.8:8388", Protocol::Shadowsocks),
            ("hy2://pass@9.9.9.9:8443", Protocol::Hysteria2),
            ("tuic://uuid:pass@2.2.2.2:443", Protocol::Tuic),
            ("mtproto://secret@3.3.3.3:443", Protocol::Mtproto),
        ] {
            let p = parse_uri_line(line, "s").unwrap_or_else(|| panic!("parse failed: {line}"));
            assert_eq!(p.protocol, proto, "{line}");
        }
    }

    #[test]
    fn b64_roundtrip() {
        // "vless://a@b:1" -> base64
        let encoded = "dmxlc3M6Ly9hQGI6MQ==";
        let decoded = b64_decode(encoded).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "vless://a@b:1");
    }

    #[test]
    fn default_sources_count() {
        assert!(default_sources().len() >= 29);
    }
}
