# Third-party licenses

proxy-hunter-rs is © 2026 Arshia (4rsh14), MIT (see `LICENSE`).

It is built on the following open-source libraries. Each keeps its own
license; summaries below — full texts ship with the crates / upstream repos.

| Crate / tool | License | Used for |
|---|---|---|
| tokio | MIT | async runtime, networking |
| reqwest | MIT / Apache-2.0 | HTTP fetching + native proxy probing |
| rustls, hyper, tower | MIT / Apache-2.0 / ISC | TLS + HTTP stack under reqwest |
| serde, serde_json | MIT / Apache-2.0 | (de)serialization, exports |
| url | MIT / Apache-2.0 | URL parsing |
| futures-util | MIT / Apache-2.0 | concurrent streams |
| libc | MIT / Apache-2.0 | ICMP datagram sockets (`ping`) |
| anyhow, thiserror | MIT / Apache-2.0 | error handling |
| eframe, egui | MIT / Apache-2.0 | GUI frontend |
| ratatui, crossterm | MIT | TUI frontend |
| clap (if present via deps) | MIT / Apache-2.0 | argument parsing (CLI hand-rolls flags) |

Optional external tunnel binaries (not bundled, invoked via PATH if present):

| Tool | License | Used for |
|---|---|---|
| Xray core (XTLS) | MPL-2.0 | VLESS/VMess/Trojan/Shadowsocks/WireGuard tunneling |
| sing-box (SagerNet) | GPL-3.0 | Hysteria2/TUIC/Naive + V2Ray-family tunneling |
| mtg (9seconds) | MIT | MTProto tunneling |

Proxy-list feeds are public community lists (GitHub raw files, proxyscrape,
proxy-list.download); their contents remain under their respective terms.
