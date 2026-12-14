//! proxy-hunter core: collect proxies from public lists, dedupe, ping,
//! classify by protocol, probe test domains (403 / ok), export.
//!
//! The ICMP ping path is native Rust (datagram ICMP sockets + in-process
//! parsing); the one exception is a guarded `ping` subprocess fallback for
//! environments where raw ICMP sockets are unavailable.

pub mod model;
pub mod ping;
pub mod pipeline;
pub mod probe;
pub mod sources;

pub use model::{
    dedupe, sort_by_ping, ParseError, PingResult, ProbeResult, Protocol, Proxy, Source,
    TestedProxy, Verdict,
};
pub use ping::{ping_one, ping_concurrent};
pub use pipeline::{ScanSettings, ScanEvent, ScanHandle, run_scan, default_test_urls};
pub use probe::{check_with_proxy, check_via_tunnel, find_tunnel_binaries, TunnelBinaries};
pub use sources::{collect, default_sources, load_from_file, load_from_text, fetch_source};

/// Crate version (workspace version).
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
