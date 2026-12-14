//! Shared data model for proxy-hunter-rs. Every crate imports from here.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::str::FromStr;

/// Every proxy protocol in the V2Ray/Xray + sing-box family.
/// Native = probed in-process (no binary). Tunnel = needs xray/sing-box/mtg
/// (see `probe` module) — the export line still carries the protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Https,
    Socks4,
    Socks5,
    Socks5h,
    Shadowsocks,
    Vless,
    Trojan,
    Vmess,
    Mtproto,
    Wireguard,
    Hysteria2,
    Tuic,
    Naive,
    Ssh,
    Tun,
    Direct,
}

impl Protocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Protocol::Http => "http",
            Protocol::Https => "https",
            Protocol::Socks4 => "socks4",
            Protocol::Socks5 => "socks5",
            Protocol::Socks5h => "socks5h",
            Protocol::Shadowsocks => "shadowsocks",
            Protocol::Vless => "vless",
            Protocol::Trojan => "trojan",
            Protocol::Vmess => "vmess",
            Protocol::Mtproto => "mtproto",
            Protocol::Wireguard => "wireguard",
            Protocol::Hysteria2 => "hysteria2",
            Protocol::Tuic => "tuic",
            Protocol::Naive => "naive",
            Protocol::Ssh => "ssh",
            Protocol::Tun => "tun",
            Protocol::Direct => "direct",
        }
    }

    /// All protocols, for GUI/TUI/CLI pickers.
    pub fn all() -> &'static [Protocol] {
        &[
            Protocol::Http,
            Protocol::Https,
            Protocol::Socks4,
            Protocol::Socks5,
            Protocol::Socks5h,
            Protocol::Shadowsocks,
            Protocol::Vless,
            Protocol::Trojan,
            Protocol::Vmess,
            Protocol::Mtproto,
            Protocol::Wireguard,
            Protocol::Hysteria2,
            Protocol::Tuic,
            Protocol::Naive,
            Protocol::Ssh,
            Protocol::Tun,
            Protocol::Direct,
        ]
    }

    /// Protocols with a native in-process probe. Everything else is probed
    /// through a tunnel binary (xray/sing-box/mtg) — see `probe` module.
    pub fn is_native(&self) -> bool {
        matches!(
            self,
            Protocol::Http
                | Protocol::Https
                | Protocol::Socks4
                | Protocol::Socks5
                | Protocol::Socks5h
                | Protocol::Shadowsocks
        )
    }

    /// Protocols that need an external tunnel binary to probe at all.
    pub fn needs_tunnel(&self) -> bool {
        matches!(
            self,
            Protocol::Vless
                | Protocol::Trojan
                | Protocol::Vmess
                | Protocol::Mtproto
                | Protocol::Wireguard
                | Protocol::Hysteria2
                | Protocol::Tuic
                | Protocol::Naive
                | Protocol::Ssh
        )
    }

    pub fn from_scheme(s: &str) -> Option<Protocol> {
        match s.to_ascii_lowercase().as_str() {
            "http" | "https-proxy" => Some(Protocol::Http),
            "https" => Some(Protocol::Https),
            "socks4" => Some(Protocol::Socks4),
            "socks5" | "socks" => Some(Protocol::Socks5),
            "socks5h" => Some(Protocol::Socks5h),
            "ss" | "shadowsocks" => Some(Protocol::Shadowsocks),
            "vless" => Some(Protocol::Vless),
            "trojan" => Some(Protocol::Trojan),
            "vmess" => Some(Protocol::Vmess),
            "mtproto" | "mt-proto" | "mt" => Some(Protocol::Mtproto),
            "wireguard" | "wg" => Some(Protocol::Wireguard),
            "hysteria2" | "hysteria" | "hy2" => Some(Protocol::Hysteria2),
            "tuic" => Some(Protocol::Tuic),
            "naive" | "naiveproxy" => Some(Protocol::Naive),
            "ssh" => Some(Protocol::Ssh),
            "tun" => Some(Protocol::Tun),
            "direct" => Some(Protocol::Direct),
            _ => None,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError(pub String);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for ParseError {}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Proxy {
    pub host: String,
    pub port: u16,
    pub protocol: Protocol,
    pub source: String,
}

impl Proxy {
    pub fn new(host: impl Into<String>, port: u16, protocol: Protocol, source: impl Into<String>) -> Proxy {
        Proxy {
            host: host.into().trim().to_ascii_lowercase(),
            port,
            protocol,
            source: source.into(),
        }
    }

    /// Dedupe key, e.g. `socks5://1.2.3.4:1080`.
    pub fn key(&self) -> String {
        format!("{}://{}:{}", self.protocol, self.host, self.port)
    }

    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// User-requested export line: `protocol: ip:port ping=X`
    /// ping is avg_ms formatted to 1 decimal, or `-` when unknown.
    pub fn export_line(&self, ping_ms: Option<f64>) -> String {
        let ping = match ping_ms {
            Some(v) => format!("{v:.1}"),
            None => "-".to_string(),
        };
        format!("{}: {} ping={}", self.protocol, self.address(), ping)
    }

    /// Parse one line from a proxy list. Handles:
    /// `scheme://host:port`, `scheme://user:pass@host:port`, `host:port`,
    /// `host:port:user:pass`, trailing labels/whitespace. Returns None if invalid.
    pub fn parse(line: &str, source: &str, default_protocol: Protocol) -> Option<Proxy> {
        let s = line.trim().trim_matches(|c| c == ',' || c == ';');
        if s.is_empty() || s.starts_with('#') || s.starts_with("//") {
            return None;
        }
        let s = s.split_whitespace().next()?;
        let s = s.trim().trim_matches(|c| c == ',' || c == ';');
        if s.is_empty() || s.starts_with('#') {
            return None;
        }

        let mut protocol = default_protocol;
        let mut rest = s;
        if let Some(idx) = s.find("://") {
            let (scheme, after) = s.split_at(idx);
            protocol = Protocol::from_scheme(scheme)?;
            rest = &after[3..];
            if let Some(at) = rest.rfind('@') {
                rest = &rest[at + 1..];
            }
            rest = rest.split('/').next()?;
        }

        let (host, port_str) = if let Some(stripped) = rest.strip_prefix('[') {
            let end = stripped.find("]:")?;
            (&stripped[..end], &stripped[end + 2..])
        } else {
            let mut parts = rest.split(':');
            let h = parts.next()?;
            let p = parts.next()?;
            (h, p)
        };
        let host = host.trim();
        let port_str = port_str.trim();
        if host.is_empty() || port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
            return None;
        }
        if !host.contains('.') && host != "localhost" {
            return None;
        }
        if !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')) {
            return None;
        }
        let port: u16 = port_str.parse().ok()?;
        if port == 0 {
            return None;
        }
        Some(Proxy::new(host, port, protocol, source.to_string()))
    }
}

impl FromStr for Proxy {
    type Err = ParseError;
    fn from_str(s: &str) -> Result<Proxy, ParseError> {
        Proxy::parse(s, "<str>", Protocol::Http)
            .ok_or_else(|| ParseError(format!("invalid proxy: {s}")))
    }
}

impl fmt::Display for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.key())
    }
}

/// One feed to collect from.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    pub name: String,
    pub url: String,
    pub protocol: Protocol,
}

impl Source {
    pub fn new(name: impl Into<String>, url: impl Into<String>, protocol: Protocol) -> Source {
        Source {
            name: name.into(),
            url: url.into(),
            protocol,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PingResult {
    pub proxy: Proxy,
    pub packets_sent: usize,
    pub packets_received: usize,
    pub loss_pct: f64,
    pub min_ms: Option<f64>,
    pub avg_ms: Option<f64>,
    pub max_ms: Option<f64>,
    pub alive: bool,
    pub error: Option<String>,
}

impl PingResult {
    pub fn dead(proxy: Proxy, packets: usize, error: Option<String>) -> PingResult {
        PingResult {
            proxy,
            packets_sent: packets,
            packets_received: 0,
            loss_pct: 100.0,
            min_ms: None,
            avg_ms: None,
            max_ms: None,
            alive: false,
            error,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Ok,
    Blocked403,
    Partial,
    Unreachable,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Ok => "ok",
            Verdict::Blocked403 => "blocked-403",
            Verdict::Partial => "partial",
            Verdict::Unreachable => "unreachable",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeResult {
    pub proxy: Proxy,
    /// HTTP status through the proxy for each test URL tried (key = url).
    pub statuses: Vec<(String, Option<u16>)>,
    pub ok_count: usize,
    pub total: usize,
    pub verdict: Verdict,
    pub error: Option<String>,
}

impl ProbeResult {
    pub fn google_ok(&self) -> bool {
        self.verdict == Verdict::Ok
    }
    pub fn blocked_403(&self) -> bool {
        self.verdict == Verdict::Blocked403
    }
}

/// One fully-tested proxy row (what every frontend renders/exports).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestedProxy {
    pub proxy: Proxy,
    pub ping: Option<PingResult>,
    pub probe: Option<ProbeResult>,
}

impl TestedProxy {
    pub fn avg_ms(&self) -> Option<f64> {
        self.ping.as_ref().and_then(|p| p.avg_ms)
    }
    pub fn alive(&self) -> bool {
        self.ping.as_ref().map(|p| p.alive).unwrap_or(true)
    }
    pub fn verdict(&self) -> Verdict {
        match &self.probe {
            Some(p) => p.verdict,
            None => Verdict::Unreachable,
        }
    }
    /// Export line in the user's format: `protocol: ip:port ping=X`
    pub fn export_line(&self) -> String {
        self.proxy.export_line(self.avg_ms())
    }
}

/// Dedupe by `Proxy::key`, first-seen order preserved (first source wins).
pub fn dedupe(proxies: Vec<Proxy>) -> Vec<Proxy> {
    let mut seen: HashSet<String> = HashSet::with_capacity(proxies.len());
    let mut out = Vec::with_capacity(proxies.len());
    for p in proxies {
        if seen.insert(p.key()) {
            out.push(p);
        }
    }
    out
}

/// Sort alive-first, then avg ping ascending; None ping last.
pub fn sort_by_ping(rows: &mut [TestedProxy]) {
    rows.sort_by(|a, b| {
        let ka = (a.avg_ms().is_none(), a.avg_ms().unwrap_or(f64::INFINITY));
        let kb = (b.avg_ms().is_none(), b.avg_ms().unwrap_or(f64::INFINITY));
        ka.partial_cmp(&kb).unwrap_or(std::cmp::Ordering::Equal)
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_variants() {
        let cases = [
            ("1.2.3.4:8080", ("1.2.3.4", 8080, Protocol::Http)),
            ("socks5://5.6.7.8:1080", ("5.6.7.8", 1080, Protocol::Socks5)),
            ("http://user:pass@9.9.9.9:3128", ("9.9.9.9", 3128, Protocol::Http)),
            ("  10.0.0.1:80  extra", ("10.0.0.1", 80, Protocol::Http)),
            ("example.com:8080", ("example.com", 8080, Protocol::Http)),
            ("vless://1.2.3.4:443", ("1.2.3.4", 443, Protocol::Vless)),
        ];
        for (line, expected) in cases {
            let p = Proxy::parse(line, "t", Protocol::Http).unwrap_or_else(|| panic!("parse failed: {line}"));
            assert_eq!((p.host.as_str(), p.port, p.protocol), expected, "{line}");
        }
    }

    #[test]
    fn parse_rejects_garbage() {
        for line in ["", "# comment", "noport", "host:notaport", "1.2.3.4:99999", "a b", "host:0"] {
            assert!(Proxy::parse(line, "t", Protocol::Http).is_none(), "{line:?}");
        }
    }

    #[test]
    fn export_line_format() {
        let p = Proxy::new("127.0.0.1", 10808, Protocol::Socks5, "test");
        assert_eq!(p.export_line(Some(42.5)), "socks5: 127.0.0.1:10808 ping=42.5");
        assert_eq!(p.export_line(None), "socks5: 127.0.0.1:10808 ping=-");
    }

    #[test]
    fn key_normalizes_case() {
        let a = Proxy::new("1.1.1.1", 80, Protocol::Http, "a");
        let b = Proxy::parse("HTTP://1.1.1.1:80", "b", Protocol::Http).unwrap();
        assert_eq!(a.key(), b.key());
        assert_ne!(a.key(), Proxy::new("1.1.1.1", 80, Protocol::Socks5, "c").key());
    }

    #[test]
    fn dedupe_keeps_first_source() {
        let a = Proxy::new("1.1.1.1", 80, Protocol::Http, "first");
        let b = Proxy::new("1.1.1.1", 80, Protocol::Http, "second");
        let c = Proxy::new("2.2.2.2", 80, Protocol::Http, "third");
        let out = dedupe(vec![a, b, c]);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].source, "first");
    }
}
