# proxy-hunter-rs

[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE) [![language: Rust](https://img.shields.io/badge/language-Rust-orange)](https://www.rust-lang.org/) [![platform: Linux · macOS · Windows](https://img.shields.io/badge/platform-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-lightgrey)](#build--test) [![project page](https://img.shields.io/badge/website-4rsh14.github.io%2Fproxy--hunter-42ddf4)](https://4rsh14.github.io/proxy-hunter/)

**Collect proxies from public lists all over the internet → remove duplicates → ping each host with the packet count *you* choose → keep only the ones that answered (lowest ping first) → probe through them to *your* test domains and flag the 403s.**

Built in Rust by **Arshia (4rsh14)**. One tested core library, four frontends:

| Frontend | Crate | Binary | Run |
|---|---|---|---|
| GUI (egui) | `proxy-hunter-gui` | `proxy-hunter-gui` | `cargo run -p proxy-hunter-gui --release` |
| TUI (ratatui) | `proxy-hunter-tui` | `proxy-hunter-tui` | `cargo run -p proxy-hunter-tui --release` |
| CLI | `proxy-hunter-cli` | `proxy-hunter` | `cargo run -p proxy-hunter-cli --release` |
| Web server (local page) | `proxy-hunter-server` | `proxy-hunter-server` | `cargo run -p proxy-hunter-server --release` → http://127.0.0.1:8787 |

Project page: https://4rsh14.github.io/proxy-hunter/ · Repo: https://github.com/4rsh14/proxy-hunter-rs · Author: https://4rsh14.github.io/

## Export format (exact)

One line per tested proxy — **protocol first, tested ip:port, measured ping**:

```
socks5: 127.0.0.1:10808 ping=42.5
http: 85.92.153.132:1080 ping=88.7 verdict=blocked-403
vless: 203.0.113.7:443 ping=151.2 verdict=ok
```

`ping=X` is the average ICMP round-trip in ms (1 decimal), or `-` when unknown.
Sorted lowest → highest ping. This is what every frontend (GUI click-copy, TUI
`e`, CLI stdout/`--output`, server download) produces.

## Protocols (all 17 V2Ray/Xray + sing-box family)

Selectable everywhere (GUI checkboxes, TUI list, CLI `--protocol`, server form):

`http` `https` `socks4` `socks5` `socks5h` `shadowsocks` `vless` `vmess` `trojan` `mtproto` `wireguard` `hysteria2` `tuic` `naive` `ssh` `tun` `direct`

- **Native probe (in-process):** http, https, socks4, socks5, socks5h, shadowsocks — via reqwest.
- **Tunnel probe:** vless/vmess/trojan/wireguard via **xray**, hysteria2/tuic/naive/vless/… via **sing-box**, mtproto via **mtg** — if the binary is in `PATH`, the app spawns it with a generated config exposing a local SOCKS port and probes through that. If not installed, those rows honestly report `unreachable` with *"needs a tunnel binary"* — ping still tested the host, and the export line still carries the protocol for use in your own client.
- **Subscription feeds:** `vless://uuid@host:port?...`, `vmess://base64-json`, `trojan://`, `ss://`, `hy2://`, `tuic://`, `mtproto://` lines parse directly (scheme always wins over the feed's default protocol).

## Your knobs

- **Packet count** — how many ICMP packets per host (default 10; GUI/TUI/CLI/server all expose it). Ping is **native Rust** (unprivileged ICMP datagram sockets; system `ping` only as fallback) — no Python, no subprocess-per-host.
- **Test-domain bar** — type the domains/URLs *you* want to check for 403 (defaults: `https://www.youtube.com/` + `https://pagespeed.web.dev/`). Bare domains get `https://` prepended.
- **Protocol filter** — pick which protocols to collect/test.
- **Limit & workers** — cap candidates, tune concurrency.

## Verdicts

| Verdict | Meaning |
|---|---|
| `ok` | Every test domain returned 200 through the proxy |
| `blocked-403` | A test domain returned 403 through the proxy (e.g. Iran/Google sanction block) |
| `partial` | Some test domains worked, others didn't |
| `unreachable` | Connection failed/timed out, or tunnel binary missing for that protocol |

Honest limits: ping = ICMP to the proxy *host* (a live host ≠ a working proxy
port — that's what the probe stage decides). Free proxies are flaky and
short-lived: thousands collected narrow to a handful of `ok`. Re-scan when you
need fresh ones.

## CLI quick start

```bash
cargo build --release -p proxy-hunter-cli
./target/release/proxy-hunter --limit 500 --packets 10 \
  --test-url https://www.youtube.com/ \
  --test-url https://pagespeed.web.dev/ \
  --only-ok --output exports/ok.txt

# socks only, 5 packets, no probe stage:
./target/release/proxy-hunter --protocol socks5 --packets 5 --no-probe

# your own list + your own domain:
./target/release/proxy-hunter --file mylist.txt --test-url example.com
```

Progress goes to **stderr**, results to **stdout** — pipe freely.
Flags: `--limit --packets --protocol --test-url --no-probe --only-ok
--format txt|json --output --source --file --workers --probe-workers
--timeout --help --version`.

## Architecture

```
crates/core      model + sources (30 feeds) + native ICMP ping + probe/tunnel + pipeline (ScanEvent stream)
crates/cli       hand-rolled flags, stderr progress, stdout results
crates/tui       ratatui + crossterm, owner theme, key-driven scan/export
crates/gui       eframe/egui window, owner theme (#0e1217/#42ddf4…), click-copy export lines
crates/server    std-only HTTP on tokio, JSON API, embedded themed page (no web framework)
```

All frontends drive the same `run_scan(ScanSettings) -> ScanEvent` pipeline;
none of them touch the network directly.

## Build & test

```bash
cargo test -p proxy-hunter-core   # 21 unit tests (parse, dedupe, ICMP loopback, verdicts, tunnel-missing)
cargo build --release             # everything
```

Runtime needs: Rust ≥ 1.74 (edition 2021), network access to the public
feeds, and optionally `xray` / `sing-box` / `mtg` in `PATH` for tunnel-protocol
probing. Unprivileged ICMP needs `net.ipv4.ping_group_range` open (default on
most distros; otherwise the `ping` fallback engages).

## License

MIT — © 2026 Arshia (4rsh14). Third-party crates/tools keep their own
licenses; see [LICENSES.md](./LICENSES.md).
