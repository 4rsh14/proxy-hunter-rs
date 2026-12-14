//! Scan pipeline: collect -> filter by protocol -> dedupe -> ping -> probe.
//! Frontends (GUI/TUI/CLI/server) all drive this through `run_scan` and
//! consume `ScanEvent`s; they never touch the network themselves.

use crate::model::{dedupe, sort_by_ping, Protocol, Proxy, Source, TestedProxy};
use crate::ping::ping_concurrent;
use crate::probe::{check_via_tunnel, check_with_proxy, find_tunnel_binaries};
use crate::sources::collect;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use tokio::sync::mpsc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSettings {
    pub sources: Vec<Source>,
    /// Only collect these protocols (empty = all).
    pub protocols: Vec<Protocol>,
    /// ICMP packets per host (user-chosen, default 10).
    pub packets: usize,
    /// Max unique proxies to process, 0 = all.
    pub limit: usize,
    pub ping_workers: usize,
    pub probe_workers: usize,
    /// Test domains/URLs for the 403 probe (user-entered bar).
    pub test_urls: Vec<String>,
    pub probe_timeout_secs: u64,
    pub ping_timeout_secs: u64,
}

impl Default for ScanSettings {
    fn default() -> Self {
        ScanSettings {
            sources: crate::sources::default_sources(),
            protocols: Vec::new(),
            packets: 10,
            limit: 500,
            ping_workers: 64,
            probe_workers: 32,
            test_urls: default_test_urls(),
            probe_timeout_secs: 10,
            ping_timeout_secs: 2,
        }
    }
}

/// Default test domains: YouTube + PageSpeed (the classic Iran-403 pair).
pub fn default_test_urls() -> Vec<String> {
    vec![
        "https://www.youtube.com/".to_string(),
        "https://pagespeed.web.dev/".to_string(),
    ]
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    SourceDone { name: String, count: usize, ok: bool },
    Collected { total: usize },
    PingProgress { done: usize, total: usize },
    Pinged { alive: usize, total: usize },
    ProbeProgress { done: usize, total: usize },
    Done { rows: Vec<TestedProxy> },
    Failed { error: String },
}

/// Handle to a running scan (for cancellation from UIs).
pub struct ScanHandle {
    pub rx: mpsc::Receiver<ScanEvent>,
    cancel: tokio::sync::watch::Sender<bool>,
}

impl ScanHandle {
    pub fn cancel(&self) {
        let _ = self.cancel.send(true);
    }
    pub fn is_cancelled(&self) -> bool {
        *self.cancel.borrow()
    }
}

fn normalize_test_url(u: &str) -> Option<String> {
    let t = u.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains("://") {
        Some(t.to_string())
    } else {
        Some(format!("https://{t}"))
    }
}

pub fn run_scan(settings: ScanSettings) -> ScanHandle {
    let (tx, rx) = mpsc::channel::<ScanEvent>(256);
    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    let cancel_handle = cancel_tx.clone();
    tokio::spawn(async move {
        if let Err(e) = run_inner(settings, tx.clone(), cancel_rx).await {
            let _ = tx.send(ScanEvent::Failed { error: e.to_string() }).await;
        }
    });
    ScanHandle { rx, cancel: cancel_handle }
}

async fn run_inner(
    settings: ScanSettings,
    tx: mpsc::Sender<ScanEvent>,
    mut cancelled: tokio::sync::watch::Receiver<bool>,
) -> anyhow::Result<()> {
    // 1) collect concurrently
    let (src_tx, mut src_rx) = mpsc::channel::<(String, usize, bool)>(64);
    let collect_task = tokio::spawn(async move {
        collect(settings.sources, 20, 8, Some(src_tx)).await
    });
    while let Some((name, count, ok)) = src_rx.recv().await {
        let _ = tx.send(ScanEvent::SourceDone { name, count, ok }).await;
        if *cancelled.borrow() {
            break;
        }
    }
    let proxies = collect_task.await.unwrap_or_default();

    // 2) filter by selected protocols + dedupe + limit
    let wanted: HashSet<Protocol> = settings.protocols.iter().copied().collect();
    let filtered: Vec<Proxy> = if wanted.is_empty() {
        proxies
    } else {
        proxies.into_iter().filter(|p| wanted.contains(&p.protocol)).collect()
    };
    let mut unique = dedupe(filtered);
    if settings.limit > 0 {
        unique.truncate(settings.limit);
    }
    let _ = tx.send(ScanEvent::Collected { total: unique.len() }).await;

    // 3) ICMP ping ×N (native; subprocess fallback inside ping module)
    let (ping_tx, mut ping_rx) = mpsc::channel::<(usize, usize)>(64);
    let ping_task = {
        let proxies_rc = unique.clone();
        let packets = settings.packets;
        let workers = settings.ping_workers;
        let timeout = settings.ping_timeout_secs;
        tokio::spawn(async move {
            ping_concurrent(&proxies_rc, packets, timeout, workers, Some(ping_tx)).await
        })
    };
    while let Some((done, total)) = ping_rx.recv().await {
        let _ = tx.send(ScanEvent::PingProgress { done, total }).await;
        if *cancelled.borrow() {
            break;
        }
    }
    let ping_results = ping_task.await.unwrap_or_default();

    let mut rows: Vec<TestedProxy> = ping_results
        .into_iter()
        .filter(|r| r.alive)
        .map(|r| {
            let proxy = r.proxy.clone();
            TestedProxy { proxy, ping: Some(r), probe: None }
        })
        .collect();
    sort_by_ping(&mut rows);
    let _ = tx.send(ScanEvent::Pinged { alive: rows.len(), total: unique.len() }).await;

    // 4) probe test domains through each alive proxy
    let test_urls: Vec<String> = settings
        .test_urls
        .iter()
        .filter_map(|u| normalize_test_url(u))
        .collect();
    if !test_urls.is_empty() && !rows.is_empty() {
        let tunnels = find_tunnel_binaries();
        let total = rows.len();
        let mut done = 0usize;
        let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(
            settings.probe_workers.max(1),
        ));
        let mut handles = Vec::with_capacity(total);
        for row in rows.iter_mut() {
            let permit = semaphore.clone().acquire_owned().await
                .map_err(|e| anyhow::anyhow!("semaphore closed: {e}"))?;
            let proxy = row.proxy.clone();
            let urls = test_urls.clone();
            let timeout = settings.probe_timeout_secs;
            let tunnels = tunnels.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let result = if proxy.protocol.is_native() {
                    check_with_proxy(&proxy, &urls, timeout).await
                } else {
                    // VLESS/VMess/Trojan/MTProto/WireGuard/…: tunnel binary if present.
                    check_via_tunnel(&proxy, &urls, timeout, &tunnels).await
                };
                (proxy.key(), result)
            }));
        }
        let mut by_key: std::collections::HashMap<String, crate::model::ProbeResult> =
            std::collections::HashMap::new();
        for h in handles {
            if let Ok((key, result)) = h.await {
                by_key.insert(key, result);
                done += 1;
                let _ = tx.send(ScanEvent::ProbeProgress { done, total }).await;
                if *cancelled.borrow() {
                    break;
                }
            }
        }
        for row in rows.iter_mut() {
            if let Some(pr) = by_key.remove(&row.proxy.key()) {
                row.probe = Some(pr);
            }
        }
    }

    sort_by_ping(&mut rows);
    let _ = tx.send(ScanEvent::Done { rows }).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_adds_https() {
        assert_eq!(normalize_test_url("youtube.com").as_deref(), Some("https://youtube.com"));
        assert_eq!(normalize_test_url("https://x.dev/a").as_deref(), Some("https://x.dev/a"));
        assert_eq!(normalize_test_url("  "), None);
    }

    #[test]
    fn defaults_pick_google_pair() {
        let s = ScanSettings::default();
        assert_eq!(s.packets, 10);
        assert_eq!(s.test_urls.len(), 2);
    }
}
