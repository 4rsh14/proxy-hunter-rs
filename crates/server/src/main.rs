use proxy_hunter_core::{default_test_urls, run_scan, ScanEvent, ScanSettings, TestedProxy};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const MAX_BODY: usize = 64 * 1024;
const MAX_LOG: usize = 200;
const HELP: &str = "proxy-hunter-server\n\nUsage: proxy-hunter-server [OPTIONS]\n\nOptions:\n  --addr <ADDR>      Listen address (default 127.0.0.1:8787)\n  --packets <N>      Default ICMP packets per host (default 10)\n  --limit <N>        Default max proxies to process (default 500)\n  --help             Show this help\n";

#[derive(Clone, Copy)]
struct Defaults {
    packets: usize,
    limit: usize,
}

#[derive(Default)]
struct ScanState {
    state: String, // running | done | failed
    events_tail: Vec<String>,
    rows: Vec<Row>,
    stats: Stats,
    error: Option<String>,
}

#[derive(Clone, Default)]
struct Stats {
    collected: usize,
    alive: usize,
    ping_done: usize,
    ping_total: usize,
    probe_done: usize,
    probe_total: usize,
    sources_ok: usize,
    sources_total: usize,
}

#[derive(Clone)]
struct Row {
    export_line: String,
    ping_ms: Option<f64>,
    verdict: String,
    statuses: Vec<(String, Option<u16>)>,
    protocol: String,
    host: String,
    port: u16,
}

type Shared = Arc<Mutex<HashMap<String, Arc<Mutex<ScanState>>>>>;
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn row_from(t: &TestedProxy) -> Row {
    Row {
        export_line: t.export_line(),
        ping_ms: t.avg_ms(),
        verdict: t.verdict().as_str().to_string(),
        statuses: t.probe.as_ref().map(|p| p.statuses.clone()).unwrap_or_default(),
        protocol: t.proxy.protocol.as_str().to_string(),
        host: t.proxy.host.clone(),
        port: t.proxy.port,
    }
}

fn push_log(st: &mut ScanState, line: String) {
    st.events_tail.push(line);
    if st.events_tail.len() > MAX_LOG {
        let cut = st.events_tail.len() - MAX_LOG;
        st.events_tail.drain(..cut);
    }
}

fn snapshot_json(state: &ScanState) -> Value {
    let rows: Vec<Value> = state
        .rows
        .iter()
        .map(|r| {
            json!({
                "export_line": r.export_line,
                "ping_ms": r.ping_ms,
                "verdict": r.verdict,
                "statuses": r.statuses.iter().map(|(u, s)| json!([u, s])).collect::<Vec<_>>(),
                "protocol": r.protocol,
                "host": r.host,
                "port": r.port,
            })
        })
        .collect();
    json!({
        "state": state.state,
        "events_tail": state.events_tail,
        "rows": rows,
        "stats": {
            "collected": state.stats.collected,
            "alive": state.stats.alive,
            "ping_done": state.stats.ping_done,
            "ping_total": state.stats.ping_total,
            "probe_done": state.stats.probe_done,
            "probe_total": state.stats.probe_total,
            "sources_ok": state.stats.sources_ok,
            "sources_total": state.stats.sources_total,
        },
        "error": state.error,
    })
}

async fn drain_events(mut handle: proxy_hunter_core::ScanHandle, st: Arc<Mutex<ScanState>>) {
    while let Some(ev) = handle.rx.recv().await {
        let mut s = st.lock().await;
        match ev {
            ScanEvent::SourceDone { name, count, ok } => {
                s.stats.sources_total += 1;
                if ok {
                    s.stats.sources_ok += 1;
                }
                push_log(&mut s, format!("[source] {name}: {count} ({})", if ok { "ok" } else { "fail" }));
            }
            ScanEvent::Collected { total } => {
                s.stats.collected = total;
                push_log(&mut s, format!("Collected {total} unique proxies"));
            }
            ScanEvent::PingProgress { done, total } => {
                s.stats.ping_done = done;
                s.stats.ping_total = total;
                push_log(&mut s, format!("Ping {done}/{total}"));
            }
            ScanEvent::Pinged { alive, total } => {
                s.stats.alive = alive;
                if s.stats.ping_total == 0 {
                    s.stats.ping_total = total;
                }
                push_log(&mut s, format!("Pinged: {alive}/{total} alive"));
            }
            ScanEvent::ProbeProgress { done, total } => {
                s.stats.probe_done = done;
                s.stats.probe_total = total;
                push_log(&mut s, format!("Probe {done}/{total}"));
            }
            ScanEvent::Done { rows } => {
                s.stats.alive = rows.len();
                s.rows = rows.iter().map(row_from).collect();
                s.state = "done".into();
                let n = s.rows.len();
                push_log(&mut s, format!("Done: {n} alive proxies"));
            }
            ScanEvent::Failed { error } => {
                s.state = "failed".into();
                s.error = Some(error.clone());
                push_log(&mut s, format!("Failed: {error}"));
            }
        }
    }
    let mut s = st.lock().await;
    if s.state.is_empty() || s.state == "running" {
        // Channel closed without Done/Failed (e.g. cancelled mid-flight).
        if s.state != "done" && s.state != "failed" {
            s.state = "done".into();
        }
    }
}

async fn write_resp(stream: &mut TcpStream, status: u16, reason: &str, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn json_resp(stream: &mut TcpStream, status: u16, reason: &str, v: &Value) {
    let body = serde_json::to_vec(v).unwrap_or_default();
    let _ = write_resp(stream, status, reason, "application/json", &body).await;
}

fn parse_headers(head: &str) -> (String, String, usize) {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_uppercase();
    let path = parts.next().unwrap_or("/").to_string();
    let mut clen = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                clen = v.trim().parse().unwrap_or(0);
            }
        }
    }
    (method, path, clen)
}

fn parse_protocols(val: Option<&Value>) -> Vec<proxy_hunter_core::Protocol> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            if let Some(p) = proxy_hunter_core::Protocol::from_scheme(s) {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
    }
    out
}

async fn handle_conn(mut stream: TcpStream, scans: Shared, defaults: Defaults) {
    let _ = stream.set_nodelay(true);
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    // Read until header end.
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_BODY + 16384 {
            let _ = json_resp(&mut stream, 413, "Payload Too Large", &json!({"error": "headers too large"})).await;
            return;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let (method, raw_path, content_length) = parse_headers(&head);
    if content_length > MAX_BODY {
        let _ = json_resp(&mut stream, 413, "Payload Too Large", &json!({"error": "body too large"})).await;
        return;
    }
    let mut body: Vec<u8> = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(content_length);
    let path = raw_path.split('?').next().unwrap_or("/").to_string();

    match (method.as_str(), path.as_str()) {
        ("GET", "/") => {
            let _ = write_resp(&mut stream, 200, "OK", "text/html; charset=utf-8", INDEX_HTML.as_bytes()).await;
        }
        ("GET", "/health") => {
            let _ = json_resp(&mut stream, 200, "OK", &json!({"ok": true, "version": "0.1.0"})).await;
        }
        ("POST", "/api/scan") => {
            let req: Value = match serde_json::from_slice(&body) {
                Ok(v) => v,
                Err(e) => {
                    let _ = json_resp(&mut stream, 400, "Bad Request", &json!({"error": format!("invalid JSON: {e}")})).await;
                    return;
                }
            };
            {
                let map = scans.lock().await;
                for st in map.values() {
                    if st.lock().await.state == "running" {
                        let _ = json_resp(&mut stream, 409, "Conflict", &json!({"error": "a scan is already running"})).await;
                        return;
                    }
                }
            }
            let packets = req.get("packets").and_then(|v| v.as_u64()).map(|v| v as usize).filter(|&v| v > 0).unwrap_or(defaults.packets);
            let limit = req.get("limit").and_then(|v| v.as_u64()).map(|v| v as usize).unwrap_or(defaults.limit);
            let test_urls: Vec<String> = req
                .get("test_urls")
                .and_then(|v| v.as_array())
                .map(|a| a.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).filter(|s| !s.trim().is_empty()).collect())
                .filter(|v: &Vec<String>| !v.is_empty())
                .unwrap_or_else(default_test_urls);
            let protocols = parse_protocols(req.get("protocols"));

            let mut settings = ScanSettings::default();
            settings.packets = packets;
            settings.limit = limit;
            settings.test_urls = test_urls;
            settings.protocols = protocols;

            let id = NEXT_ID.fetch_add(1, Ordering::SeqCst).to_string();
            let st = Arc::new(Mutex::new(ScanState { state: "running".into(), ..Default::default() }));
            scans.lock().await.insert(id.clone(), st.clone());
            let handle = run_scan(settings);
            tokio::spawn(drain_events(handle, st));
            let _ = json_resp(&mut stream, 200, "OK", &json!({"scan_id": id})).await;
        }
        ("GET", p) if p.starts_with("/api/scan/") => {
            let rest = &p["/api/scan/".len()..];
            let (id, is_export) = if let Some(stripped) = rest.strip_suffix("/export") {
                (stripped.to_string(), true)
            } else {
                (rest.to_string(), false)
            };
            let found = { scans.lock().await.get(&id).cloned() };
            let Some(st) = found else {
                let _ = json_resp(&mut stream, 404, "Not Found", &json!({"error": "scan not found"})).await;
                return;
            };
            let snap = st.lock().await;
            if is_export {
                let mut out = String::new();
                for r in &snap.rows {
                    out.push_str(&format!("{} {}\n", r.export_line, r.verdict));
                }
                let _ = write_resp(&mut stream, 200, "OK", "text/plain; charset=utf-8", out.as_bytes()).await;
            } else {
                let _ = json_resp(&mut stream, 200, "OK", &snapshot_json(&snap)).await;
            }
        }
        _ => {
            let _ = json_resp(&mut stream, 404, "Not Found", &json!({"error": "not found"})).await;
        }
    }
}

fn parse_args() -> Result<(String, Defaults), i32> {
    let mut addr = "127.0.0.1:8787".to_string();
    let mut packets = 10usize;
    let mut limit = 500usize;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" => {
                print!("{HELP}");
                return Err(0);
            }
            "--addr" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--addr needs a value\n\n{HELP}");
                    return Err(2);
                }
                addr = args[i].clone();
            }
            "--packets" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--packets needs a value");
                    return Err(2);
                }
                packets = args[i].parse().map_err(|_| {
                    eprintln!("invalid --packets value: {}", args[i]);
                    2
                })?;
            }
            "--limit" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("--limit needs a value");
                    return Err(2);
                }
                limit = args[i].parse().map_err(|_| {
                    eprintln!("invalid --limit value: {}", args[i]);
                    2
                })?;
            }
            other => {
                eprintln!("unknown argument: {other}\n\n{HELP}");
                return Err(2);
            }
        }
        i += 1;
    }
    Ok((addr, Defaults { packets, limit }))
}

#[tokio::main]
async fn main() {
    let (addr, defaults) = match parse_args() {
        Ok(v) => v,
        Err(code) => std::process::exit(code),
    };
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("proxy-hunter-server: failed to bind {addr}: {e}");
            std::process::exit(2);
        }
    };
    println!("proxy-hunter-server listening on http://{addr}");
    let scans: Shared = Arc::new(Mutex::new(HashMap::new()));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\nshutting down");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _)) => {
                        let scans = scans.clone();
                        tokio::spawn(async move {
                            handle_conn(stream, scans, defaults).await;
                        });
                    }
                    Err(e) => eprintln!("accept error: {e}"),
                }
            }
        }
    }
}

const INDEX_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="description" content="proxy-hunter-rs local web interface: scan, ping and probe proxies, then download the export.">
<meta name="theme-color" content="#0e1217">
<title>Proxy Hunter · local web UI</title>
<style>
:root{--bg:#0e1217;--panel:#151a21;--panel2:#0f141a;--border:#303947;--text:#ecf1f7;--dim:#a0b0c0;--cyan:#42ddf4;--green:#5be59b;--red:#ff8768;--amber:#ffc353;--purple:#d795ff}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
header{position:sticky;top:0;z-index:10;background:rgba(14,18,23,.92);backdrop-filter:blur(8px);border-bottom:1px solid var(--border);padding:14px 20px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
header h1{font-size:20px;margin:0;color:var(--cyan)}
header .sub{color:var(--dim);font-size:13px}
main{max-width:1180px;margin:0 auto;padding:20px}
.card{background:var(--panel);border:1px solid var(--border);border-radius:14px;padding:16px 18px;margin-bottom:16px}
.card h2{margin:0 0 12px;font-size:15px;color:var(--cyan)}
label{display:block;font-size:12px;color:var(--dim);margin:0 0 5px;text-transform:uppercase;letter-spacing:.04em}
input[type=text],input[type=number]{background:var(--panel2);border:1px solid var(--border);border-radius:8px;color:var(--text);padding:8px 10px;width:100%}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}
.protos{display:flex;flex-wrap:wrap;gap:8px 14px;margin-top:4px}
.protos label{display:flex;align-items:center;gap:6px;text-transform:none;font-size:13px;color:var(--text);letter-spacing:0;cursor:pointer}
button{background:var(--cyan);color:#06202a;border:0;border-radius:8px;padding:10px 18px;font-weight:700;cursor:pointer;font-size:14px}
button:disabled{opacity:.5;cursor:wait}
button.secondary{background:transparent;color:var(--cyan);border:1px solid var(--cyan)}
button.secondary:disabled{color:var(--dim);border-color:var(--border)}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:14px}
#state{color:var(--dim);font-size:13px}
#state b{color:var(--amber)}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:var(--dim);font-weight:600;padding:8px;border-bottom:1px solid var(--border);font-size:12px;text-transform:uppercase}
td{padding:7px 8px;border-bottom:1px solid var(--border);vertical-align:top}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
.v-ok{color:var(--green);font-weight:700}
.v-blocked-403{color:var(--red);font-weight:700}
.v-partial{color:var(--amber);font-weight:700}
.v-unreachable{color:var(--purple);font-weight:700}
#log{background:var(--panel2);border:1px solid var(--border);border-radius:10px;padding:10px 12px;height:180px;overflow:auto;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;white-space:pre-wrap;color:var(--dim)}
.stats{display:flex;gap:18px;flex-wrap:wrap;color:var(--dim);font-size:13px}
.stats b{color:var(--text)}
footer{color:var(--dim);font-size:12px;text-align:center;padding:8px 0 24px}
a{color:var(--cyan)}
</style>
</head>
<body>
<header>
  <h1>Proxy Hunter</h1>
  <span class="sub">collect &middot; ping &middot; probe &middot; export &mdash; <span class="mono">protocol: ip:port ping=X</span></span>
</header>
<main>
  <section class="card">
    <h2>Scan controls</h2>
    <form id="controls">
      <div class="grid">
        <div><label for="packets">ICMP packets per host</label><input id="packets" type="number" min="1" max="100" value="10"></div>
        <div><label for="limit">Limit (0 = all)</label><input id="limit" type="number" min="0" value="500"></div>
        <div><label for="testUrls">Test domains (comma separated)</label><input id="testUrls" type="text" value="https://www.youtube.com/, https://pagespeed.web.dev/"></div>
      </div>
      <label style="margin-top:14px">Protocols</label>
      <div class="protos" id="protos"></div>
      <div class="row">
        <button id="start" type="submit">Start scan</button>
        <button id="download" class="secondary" type="button" disabled>Download export</button>
        <span id="state">idle</span>
      </div>
    </form>
  </section>
  <section class="card">
    <h2>Stats</h2>
    <div class="stats" id="stats"><span>collected <b>0</b></span><span>alive <b>0</b></span><span>ping <b>0/0</b></span><span>probe <b>0/0</b></span><span>sources <b>0/0</b></span></div>
  </section>
  <section class="card">
    <h2>Results</h2>
    <table><thead><tr><th>#</th><th>Export line</th><th>Ping (ms)</th><th>Verdict</th><th>Statuses</th></tr></thead><tbody id="rows"><tr><td colspan="5" style="color:var(--dim)">No results yet — start a scan.</td></tr></tbody></table>
  </section>
  <section class="card">
    <h2>Log</h2>
    <div id="log"></div>
  </section>
  <footer>&copy; 2026 Arshia (4rsh14)</footer>
</main>
<script>
(function(){
  var PROTOCOLS=["http","https","socks4","socks5","socks5h","shadowsocks","vless","trojan","vmess","mtproto","wireguard","hysteria2","tuic","naive","ssh","tun","direct"];
  var protosEl=document.getElementById("protos");
  PROTOCOLS.forEach(function(p){
    var l=document.createElement("label");
    var c=document.createElement("input");c.type="checkbox";c.value=p;c.checked=true;c.className="proto";
    l.appendChild(c);l.appendChild(document.createTextNode(p));protosEl.appendChild(l);
  });
  var startBtn=document.getElementById("start"), dlBtn=document.getElementById("download");
  var stateEl=document.getElementById("state"), logEl=document.getElementById("log");
  var rowsEl=document.getElementById("rows"), statsEl=document.getElementById("stats");
  var scanId=null, timer=null;
  function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];});}
  function render(d){
    if(d.state) stateEl.innerHTML="state: <b>"+esc(d.state)+"</b>"+(d.error?" — "+esc(d.error):"");
    var s=d.stats||{};
    statsEl.innerHTML="<span>collected <b>"+(s.collected||0)+"</b></span><span>alive <b>"+(s.alive||0)+"</b></span><span>ping <b>"+(s.ping_done||0)+"/"+(s.ping_total||0)+"</b></span><span>probe <b>"+(s.probe_done||0)+"/"+(s.probe_total||0)+"</b></span><span>sources <b>"+(s.sources_ok||0)+"/"+(s.sources_total||0)+"</b></span>";
    if(d.events_tail&&d.events_tail.length){logEl.textContent=d.events_tail.join("\n");logEl.scrollTop=logEl.scrollHeight;}
    var rows=d.rows||[];
    if(rows.length){
      var html="";
      rows.forEach(function(r,i){
        var ping=(r.ping_ms==null?"-":Number(r.ping_ms).toFixed(1));
        var st=(r.statuses||[]).map(function(x){return esc(x[0])+" → "+(x[1]==null?"—":x[1]);}).join("<br>");
        html+="<tr><td>"+(i+1)+"</td><td class=\"mono\">"+esc(r.export_line)+"</td><td>"+ping+"</td><td class=\"v-"+esc(r.verdict)+"\">"+esc(r.verdict)+"</td><td class=\"mono\">"+st+"</td></tr>";
      });
      rowsEl.innerHTML=html;
    }
    if(d.state==="done"||d.state==="failed"){
      startBtn.disabled=false;dlBtn.disabled=!rows.length;
      if(timer){clearInterval(timer);timer=null;}
    }
  }
  function poll(){
    if(!scanId)return;
    fetch("/api/scan/"+scanId).then(function(r){return r.json();}).then(render).catch(function(e){stateEl.textContent="poll error: "+e;});
  }
  document.getElementById("controls").addEventListener("submit",function(ev){
    ev.preventDefault();
    var packets=parseInt(document.getElementById("packets").value,10)||10;
    var limit=parseInt(document.getElementById("limit").value,10);
    if(isNaN(limit))limit=500;
    var urls=document.getElementById("testUrls").value.split(",").map(function(s){return s.trim();}).filter(Boolean);
    var checked=Array.prototype.map.call(document.querySelectorAll(".proto:checked"),function(c){return c.value;});
    var body={packets:packets,limit:limit,test_urls:urls,protocols:(checked.length===PROTOCOLS.length?null:checked)};
    startBtn.disabled=true;dlBtn.disabled=true;stateEl.textContent="starting…";
    fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})
      .then(function(r){return r.json().then(function(j){return {status:r.status,j:j};});})
      .then(function(res){
        if(res.status===409){stateEl.textContent="another scan is running";startBtn.disabled=false;return;}
        if(!res.j.scan_id)throw new Error(res.j.error||"no scan_id");
        scanId=res.j.scan_id;stateEl.textContent="running…";
        dlBtn.disabled=false;
        dlBtn.onclick=function(){var a=document.createElement("a");a.href="/api/scan/"+scanId+"/export";a.download="proxies.txt";document.body.appendChild(a);a.click();a.remove();};
        poll();timer=setInterval(poll,800);
      })
      .catch(function(e){stateEl.textContent="error: "+e;startBtn.disabled=false;});
  });
})();
</script>
</body>
</html>
"##;
