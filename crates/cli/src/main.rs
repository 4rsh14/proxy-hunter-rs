//! proxy-hunter-cli: collect -> ICMP ping -> probe -> export.
//! Progress goes to stderr; result rows go to stdout (or --output file).

use proxy_hunter_core::{
    check_via_tunnel, check_with_proxy, collect, dedupe, default_sources, default_test_urls,
    find_tunnel_binaries, load_from_file, ping_concurrent, run_scan, sort_by_ping, ProbeResult,
    Protocol, Proxy, ScanEvent, ScanSettings, Source, TestedProxy, Verdict, VERSION as CORE_VERSION,
};
use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Arc;
use tokio::sync::{mpsc, Semaphore};

const PROTOCOL_NAMES: &str =
    "http https socks4 socks5 socks5h shadowsocks vless trojan vmess mtproto wireguard hysteria2 tuic naive ssh tun direct";

const HELP: &str = r#"proxy-hunter-cli — collect proxies, ICMP-ping them, probe test
domains through each proxy, export the alive rows sorted by ping.

USAGE:
  proxy-hunter-cli [OPTIONS]

OPTIONS:
  --limit N            max unique proxies to ping (default 500; 0 = all)
  --packets N          ICMP packets per host (default 10)
  --protocol NAME      only keep this protocol; repeatable (default: all)
                       values: all http https socks4 socks5 socks5h shadowsocks
                       vless trojan vmess mtproto wireguard hysteria2 tuic
                       naive ssh tun direct
  --test-url URL       probe target fetched through each proxy; repeatable
                       (default: https://www.youtube.com/ and
                        https://pagespeed.web.dev/)
  --no-probe           skip the probe stage (export ping only)
  --only-ok            export only verdict=ok rows (needs the probe stage)
  --only-alive         export only hosts that answered ICMP ping (default)
  --format txt|json    output format (default txt)
  --output PATH        write results to PATH instead of stdout
  --source URL         extra proxy feed; repeatable, appended to the built-in
                       feeds (protocol guessed from the URL, else http)
  --file PATH          local proxy file; repeatable. When given, the built-in
                       feeds are skipped: file proxies (plus any --source
                       feeds) are pinged/probed directly.
  --workers N          parallel ping workers (default 64)
  --probe-workers N    parallel probe workers (default 32)
  --timeout SECS       per-request probe timeout in seconds (default 10)
  --help               show this help and exit
  --version            show version and exit

EXPORT FORMAT (txt, one line per row, sorted by avg ping low -> high):
  protocol: ip:port ping=X [verdict=V [label=STATUS ...]]
  e.g. socks5: 127.0.0.1:10808 ping=42.5
       http: 5.6.7.8:8080 ping=120.1 verdict=blocked-403 youtube=403 pagespeed=200
  ping is the average ICMP reply time in ms (1 decimal), or "-" if unknown.
  With --no-probe lines end at ping=X. Progress/diagnostics go to stderr,
  so stdout stays machine-readable (grep-friendly).

PROBE / TUNNELS:
  http/https/socks4/socks5/socks5h/shadowsocks are probed in-process.
  vless/vmess/trojan/mtproto/wireguard/hysteria2/tuic/naive/ssh need a tunnel
  binary in PATH (xray, sing-box, or mtg for mtproto); without one they are
  reported verdict=unreachable but still exported with protocol+ping.

EXIT CODES: 0 ok (even with 0 alive), 2 on scan failure or bad arguments.
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Format {
    Txt,
    Json,
}

struct Args {
    limit: usize,
    packets: usize,
    protocols: Vec<Protocol>,
    test_urls: Vec<String>,
    no_probe: bool,
    only_ok: bool,
    only_alive: bool,
    format: Format,
    output: Option<String>,
    sources_extra: Vec<String>,
    files: Vec<String>,
    workers: usize,
    probe_workers: usize,
    timeout: u64,
}

impl Default for Args {
    fn default() -> Self {
        Args {
            limit: 500,
            packets: 10,
            protocols: Vec::new(),
            test_urls: Vec::new(),
            no_probe: false,
            only_ok: false,
            only_alive: true,
            format: Format::Txt,
            output: None,
            sources_extra: Vec::new(),
            files: Vec::new(),
            workers: 64,
            probe_workers: 32,
            timeout: 10,
        }
    }
}

enum Parsed {
    Help,
    Version,
    Run(Args),
    Err(String),
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_args(argv: Vec<String>) -> Parsed {
    let mut args = Args::default();
    let mut protocols_all = false;
    let mut i = 0usize;
    while i < argv.len() {
        let tok = argv[i].clone();
        i += 1;
        if tok == "--" {
            if i < argv.len() {
                return Parsed::Err(format!("unexpected argument: {}", argv[i]));
            }
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            return Parsed::Err(format!("unexpected argument: {tok}"));
        }
        let (name, inline) = match tok.split_once('=') {
            Some((n, v)) => (n.to_string(), Some(v.to_string())),
            None => (tok.clone(), None),
        };
        if name == "--help" || name == "-h" {
            return Parsed::Help;
        }
        if name == "--version" || name == "-V" {
            return Parsed::Version;
        }
        if matches!(name.as_str(), "--no-probe" | "--only-ok" | "--only-alive") {
            let v = match &inline {
                None => true,
                Some(s) => match parse_bool(s) {
                    Some(b) => b,
                    None => return Parsed::Err(format!("{name}: bad boolean value: {s}")),
                },
            };
            match name.as_str() {
                "--no-probe" => args.no_probe = v,
                "--only-ok" => args.only_ok = v,
                _ => args.only_alive = v,
            }
            continue;
        }
        const VALUE_FLAGS: &[&str] = &[
            "--limit", "--packets", "--workers", "--probe-workers", "--timeout",
            "--protocol", "--test-url", "--source", "--file", "--output", "--format",
        ];
        if !VALUE_FLAGS.contains(&name.as_str()) {
            return Parsed::Err(format!("unknown argument: {name}"));
        }
        let value = match inline {
            Some(v) => v,
            None => {
                if i >= argv.len() {
                    return Parsed::Err(format!("{name} needs a value"));
                }
                let v = argv[i].clone();
                i += 1;
                v
            }
        };
        match name.as_str() {
            "--limit" => match value.parse::<usize>() {
                Ok(v) => args.limit = v,
                Err(_) => return Parsed::Err(format!("invalid --limit value: {value}")),
            },
            "--packets" => match value.parse::<usize>() {
                Ok(v) => args.packets = v,
                Err(_) => return Parsed::Err(format!("invalid --packets value: {value}")),
            },
            "--workers" => match value.parse::<usize>() {
                Ok(v) => args.workers = v,
                Err(_) => return Parsed::Err(format!("invalid --workers value: {value}")),
            },
            "--probe-workers" => match value.parse::<usize>() {
                Ok(v) => args.probe_workers = v,
                Err(_) => return Parsed::Err(format!("invalid --probe-workers value: {value}")),
            },
            "--timeout" => match value.parse::<u64>() {
                Ok(v) => args.timeout = v,
                Err(_) => return Parsed::Err(format!("invalid --timeout value: {value}")),
            },
            "--protocol" => {
                if value.eq_ignore_ascii_case("all") {
                    protocols_all = true;
                } else if let Some(p) = Protocol::from_scheme(&value) {
                    if !args.protocols.contains(&p) {
                        args.protocols.push(p);
                    }
                } else {
                    return Parsed::Err(format!(
                        "invalid --protocol value: {value} (expected: all {PROTOCOL_NAMES})"
                    ));
                }
            }
            "--test-url" => args.test_urls.push(value),
            "--source" => args.sources_extra.push(value),
            "--file" => args.files.push(value),
            "--output" => args.output = Some(value),
            "--format" => match value.as_str() {
                "txt" => args.format = Format::Txt,
                "json" => args.format = Format::Json,
                _ => return Parsed::Err(format!("invalid --format value: {value} (expected txt|json)")),
            },
            other => return Parsed::Err(format!("unknown argument: {other}")),
        }
    }
    if protocols_all {
        args.protocols.clear();
    }
    if args.packets == 0 {
        return Parsed::Err("--packets must be >= 1".into());
    }
    if args.workers == 0 {
        return Parsed::Err("--workers must be >= 1".into());
    }
    if args.probe_workers == 0 {
        return Parsed::Err("--probe-workers must be >= 1".into());
    }
    if args.timeout == 0 {
        return Parsed::Err("--timeout must be >= 1".into());
    }
    Parsed::Run(args)
}

/// Guess a feed's protocol from its URL (bare lines inherit it; URI lines
/// always keep their scheme).
fn guess_protocol(url: &str) -> Protocol {
    let u = url.to_ascii_lowercase();
    if u.contains("socks5h") {
        Protocol::Socks5h
    } else if u.contains("socks5") {
        Protocol::Socks5
    } else if u.contains("socks4") {
        Protocol::Socks4
    } else if u.contains("vless") {
        Protocol::Vless
    } else if u.contains("vmess") {
        Protocol::Vmess
    } else if u.contains("trojan") {
        Protocol::Trojan
    } else if u.contains("mtproto") || u.contains("mt-proto") {
        Protocol::Mtproto
    } else if u.contains("wireguard") {
        Protocol::Wireguard
    } else if u.contains("hysteria2") || u.contains("hy2") {
        Protocol::Hysteria2
    } else if u.contains("tuic") {
        Protocol::Tuic
    } else if u.contains("naive") {
        Protocol::Naive
    } else if u.contains("ssh") {
        Protocol::Ssh
    } else if u.contains("shadowsocks") {
        Protocol::Shadowsocks
    } else if u.contains("https") {
        Protocol::Https
    } else {
        Protocol::Http
    }
}

fn extra_name(idx: usize, url: &str) -> String {
    let host = url.split("://").nth(1).unwrap_or(url).split('/').next().unwrap_or("custom");
    let host: String = host.chars().take(32).collect();
    if host.is_empty() {
        format!("custom{}", idx + 1)
    } else {
        format!("extra-{host}")
    }
}

fn extra_sources(args: &Args) -> Vec<Source> {
    args.sources_extra
        .iter()
        .enumerate()
        .map(|(i, u)| Source::new(extra_name(i, u), u.clone(), guess_protocol(u)))
        .collect()
}

fn normalized_test_urls(args: &Args) -> Vec<String> {
    if args.no_probe {
        return Vec::new();
    }
    let raw: Vec<String> = if args.test_urls.is_empty() {
        default_test_urls()
    } else {
        args.test_urls.clone()
    };
    raw.iter()
        .filter_map(|u| {
            let t = u.trim();
            if t.is_empty() {
                None
            } else if t.contains("://") {
                Some(t.to_string())
            } else {
                Some(format!("https://{t}"))
            }
        })
        .collect()
}

/// Normal path: core pipeline over built-in feeds (+ any --source extras).
async fn run_pipeline(args: &Args) -> Result<Vec<TestedProxy>, String> {
    let mut settings = ScanSettings::default();
    let mut sources = default_sources();
    sources.extend(extra_sources(args));
    settings.sources = sources;
    settings.protocols = args.protocols.clone();
    settings.packets = args.packets;
    settings.limit = args.limit;
    settings.ping_workers = args.workers;
    settings.probe_workers = args.probe_workers;
    settings.test_urls = normalized_test_urls(args);
    settings.probe_timeout_secs = args.timeout;
    if !settings.test_urls.is_empty() {
        eprintln!("[probe] tunnels: {}", find_tunnel_binaries().describe());
    }
    let mut handle = run_scan(settings);
    let mut rows: Option<Vec<TestedProxy>> = None;
    while let Some(ev) = handle.rx.recv().await {
        match ev {
            ScanEvent::SourceDone { name, count, ok } => {
                if ok {
                    eprintln!("[source] {name}: {count} proxies");
                } else {
                    eprintln!("[source] {name}: FAIL (0)");
                }
            }
            ScanEvent::Collected { total } => eprintln!("[collect] {total} unique proxies"),
            ScanEvent::PingProgress { done, total } => {
                if done == total || done % 25 == 0 {
                    eprintln!("[ping] {done}/{total}");
                }
            }
            ScanEvent::Pinged { alive, total } => eprintln!("[ping] done: {alive} alive / {total}"),
            ScanEvent::ProbeProgress { done, total } => {
                if done == total || done % 10 == 0 {
                    eprintln!("[probe] {done}/{total}");
                }
            }
            ScanEvent::Done { rows: done_rows } => {
                rows = Some(done_rows);
                break;
            }
            ScanEvent::Failed { error } => return Err(format!("scan failed: {error}")),
        }
    }
    rows.ok_or_else(|| "scan ended without results".to_string())
}

/// File fast-path: ping/probe just the --file proxies (plus any --source
/// feeds), skipping the built-in feeds. Same rows, same sort.
async fn run_files(args: &Args) -> Result<Vec<TestedProxy>, String> {
    let mut proxies: Vec<Proxy> = Vec::new();
    for f in &args.files {
        let loaded = load_from_file(std::path::Path::new(f))
            .map_err(|e| format!("cannot read --file {f}: {e}"))?;
        eprintln!("[file] {f}: {} proxies", loaded.len());
        proxies.extend(loaded);
    }
    if !args.sources_extra.is_empty() {
        let collected = collect(extra_sources(args), 20, 8, None).await;
        eprintln!("[source] extra feeds: {} proxies", collected.len());
        proxies.extend(collected);
    }
    let filtered: Vec<Proxy> = if args.protocols.is_empty() {
        proxies
    } else {
        proxies.into_iter().filter(|p| args.protocols.contains(&p.protocol)).collect()
    };
    let mut unique = dedupe(filtered);
    if args.limit > 0 {
        unique.truncate(args.limit);
    }
    eprintln!("[collect] {} unique proxies", unique.len());

    let (ptx, mut prx) = mpsc::channel::<(usize, usize)>(256);
    let drain = tokio::spawn(async move {
        while let Some((done, total)) = prx.recv().await {
            if done == total || done % 25 == 0 {
                eprintln!("[ping] {done}/{total}");
            }
        }
    });
    let ping_results = ping_concurrent(&unique, args.packets, 2, args.workers, Some(ptx)).await;
    let _ = drain.await;
    let mut rows: Vec<TestedProxy> = ping_results
        .into_iter()
        .filter(|r| r.alive)
        .map(|r| {
            let proxy = r.proxy.clone();
            TestedProxy { proxy, ping: Some(r), probe: None }
        })
        .collect();
    eprintln!("[ping] done: {} alive / {}", rows.len(), unique.len());

    let test_urls = normalized_test_urls(args);
    if !test_urls.is_empty() && !rows.is_empty() {
        let tunnels = find_tunnel_binaries();
        eprintln!("[probe] tunnels: {}", tunnels.describe());
        let sem = Arc::new(Semaphore::new(args.probe_workers.max(1)));
        let mut handles = Vec::with_capacity(rows.len());
        for row in rows.iter() {
            let permit = sem
                .clone()
                .acquire_owned()
                .await
                .map_err(|e| format!("semaphore closed: {e}"))?;
            let proxy = row.proxy.clone();
            let urls = test_urls.clone();
            let timeout = args.timeout;
            let tunnels = tunnels.clone();
            handles.push(tokio::spawn(async move {
                let _permit = permit;
                let result = if proxy.protocol.is_native() {
                    check_with_proxy(&proxy, &urls, timeout).await
                } else {
                    check_via_tunnel(&proxy, &urls, timeout, &tunnels).await
                };
                (proxy.key(), result)
            }));
        }
        let mut by_key: HashMap<String, ProbeResult> = HashMap::new();
        let total = handles.len();
        let mut done = 0usize;
        for h in handles {
            if let Ok((key, result)) = h.await {
                by_key.insert(key, result);
                done += 1;
                if done == total || done % 10 == 0 {
                    eprintln!("[probe] {done}/{total}");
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
    Ok(rows)
}

fn status_label(url: &str) -> String {
    let u = url.to_ascii_lowercase();
    if u.contains("youtube") {
        "youtube".to_string()
    } else if u.contains("pagespeed") {
        "pagespeed".to_string()
    } else {
        let no_scheme = u.split("://").nth(1).unwrap_or(&u);
        let host = no_scheme.split('/').next().unwrap_or(no_scheme);
        host.strip_prefix("www.").unwrap_or(host).to_string()
    }
}

/// `protocol: ip:port ping=X` exactly, then ` verdict=V label=STATUS...`
/// only when the probe stage ran for this row.
fn txt_line(row: &TestedProxy) -> String {
    let mut line = row.export_line();
    if let Some(probe) = &row.probe {
        line.push_str(&format!(" verdict={}", probe.verdict));
        for (url, status) in &probe.statuses {
            let s = status.map(|c| c.to_string()).unwrap_or_else(|| "-".to_string());
            line.push_str(&format!(" {}={}", status_label(url), s));
        }
    }
    line
}

fn render(rows: &[TestedProxy], format: &Format) -> Result<String, String> {
    match format {
        Format::Txt => {
            let mut s = String::new();
            for r in rows {
                s.push_str(&txt_line(r));
                s.push('\n');
            }
            Ok(s)
        }
        Format::Json => serde_json::to_string_pretty(rows)
            .map(|s| format!("{s}\n"))
            .map_err(|e| format!("json encode: {e}")),
    }
}

async fn run(args: &Args) -> i32 {
    let result = if args.files.is_empty() {
        run_pipeline(args).await
    } else {
        run_files(args).await
    };
    let mut rows = match result {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("[!] {msg}");
            return 2;
        }
    };
    if args.only_alive {
        rows.retain(|r| r.alive());
    }
    if args.only_ok {
        rows.retain(|r| r.verdict() == Verdict::Ok);
    }
    sort_by_ping(&mut rows);
    let content = match render(&rows, &args.format) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("[!] {msg}");
            return 2;
        }
    };
    match &args.output {
        Some(path) => match std::fs::write(path, &content) {
            Ok(()) => {
                eprintln!("[out] wrote {} rows to {path}", rows.len());
                0
            }
            Err(e) => {
                eprintln!("[!] cannot write {path}: {e}");
                2
            }
        },
        None => {
            let mut so = std::io::stdout().lock();
            match so.write_all(content.as_bytes()) {
                Ok(()) => 0,
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => 0,
                Err(e) => {
                    eprintln!("[!] stdout: {e}");
                    2
                }
            }
        }
    }
}

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let args = match parse_args(argv) {
        Parsed::Help => {
            print!("{HELP}");
            return;
        }
        Parsed::Version => {
            println!(
                "proxy-hunter-cli {} (core {})",
                env!("CARGO_PKG_VERSION"),
                CORE_VERSION
            );
            return;
        }
        Parsed::Err(msg) => {
            eprintln!("error: {msg}\ntry --help for usage");
            std::process::exit(2);
        }
        Parsed::Run(a) => a,
    };
    std::process::exit(run(&args).await);
}
