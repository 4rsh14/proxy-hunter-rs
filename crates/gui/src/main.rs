use eframe::egui;
use proxy_hunter_core::{
    default_sources, default_test_urls, find_tunnel_binaries, run_scan, sort_by_ping, Protocol,
    ScanEvent, ScanSettings, TestedProxy, TunnelBinaries, Verdict,
};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

const BG: egui::Color32 = egui::Color32::from_rgb(0x0e, 0x12, 0x17);
const PANEL: egui::Color32 = egui::Color32::from_rgb(0x15, 0x1a, 0x21);
const PANEL2: egui::Color32 = egui::Color32::from_rgb(0x0f, 0x14, 0x1a);
const BORDER: egui::Color32 = egui::Color32::from_rgb(0x30, 0x39, 0x47);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0xec, 0xf1, 0xf7);
const DIM: egui::Color32 = egui::Color32::from_rgb(0xa0, 0xb0, 0xc0);
const CYAN: egui::Color32 = egui::Color32::from_rgb(0x42, 0xdd, 0xf4);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x5b, 0xe5, 0x9b);
const RED: egui::Color32 = egui::Color32::from_rgb(0xff, 0x87, 0x68);
const AMBER: egui::Color32 = egui::Color32::from_rgb(0xff, 0xc3, 0x53);
const PURPLE: egui::Color32 = egui::Color32::from_rgb(0xd7, 0x95, 0xff);
const SELECTION_BG: egui::Color32 = egui::Color32::from_rgb(0x20, 0x39, 0x51);

fn theme() -> egui::Visuals {
    let mut v = egui::Visuals::dark();
    v.panel_fill = BG;
    v.window_fill = PANEL;
    v.extreme_bg_color = PANEL2;
    v.faint_bg_color = PANEL2;
    v.code_bg_color = PANEL2;
    v.override_text_color = Some(TEXT);
    v.hyperlink_color = CYAN;
    v.warn_fg_color = AMBER;
    v.error_fg_color = RED;
    v.selection.bg_fill = SELECTION_BG;
    v.selection.stroke = egui::Stroke::new(1.0_f32, CYAN);

    let w = &mut v.widgets;
    w.inactive.bg_fill = PANEL;
    w.inactive.weak_bg_fill = PANEL2;
    w.inactive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    w.inactive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.hovered.bg_fill = SELECTION_BG;
    w.hovered.weak_bg_fill = SELECTION_BG;
    w.hovered.bg_stroke = egui::Stroke::new(1.0_f32, CYAN);
    w.hovered.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.active.bg_fill = SELECTION_BG;
    w.active.weak_bg_fill = SELECTION_BG;
    w.active.bg_stroke = egui::Stroke::new(1.0_f32, CYAN);
    w.active.fg_stroke = egui::Stroke::new(1.0_f32, CYAN);
    w.open.bg_fill = PANEL2;
    w.open.weak_bg_fill = PANEL2;
    w.open.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    w.open.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    w.noninteractive.bg_fill = PANEL2;
    w.noninteractive.weak_bg_fill = PANEL2;
    w.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER);
    w.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    v
}

fn verdict_color(v: Verdict) -> egui::Color32 {
    match v {
        Verdict::Ok => GREEN,
        Verdict::Blocked403 => RED,
        Verdict::Partial => AMBER,
        Verdict::Unreachable => DIM,
    }
}

fn short_status(url: &str, code: Option<u16>) -> String {
    let label: String = if url.contains("youtube") {
        "yt".to_string()
    } else if url.contains("pagespeed") {
        "ps".to_string()
    } else {
        let host = url.split("://").nth(1).unwrap_or(url).split('/').next().unwrap_or("");
        let host = host.rsplit('@').next().unwrap_or(host).split(':').next().unwrap_or(host);
        let host = host.strip_prefix("www.").unwrap_or(host);
        host.split('.').next().unwrap_or(host).to_string()
    };
    format!("{}={}", label, code.map(|c| c.to_string()).unwrap_or_else(|| "-".to_string()))
}

fn frac(done: usize, total: usize) -> f32 {
    if total == 0 {
        0.0
    } else {
        (done as f32 / total as f32).clamp(0.0, 1.0)
    }
}

fn panel_frame(fill: egui::Color32) -> egui::Frame {
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, BORDER))
        .inner_margin(egui::Margin { left: 10, right: 10, top: 8, bottom: 8 })
}

fn spawn_scan(settings: ScanSettings, tx: mpsc::Sender<ScanEvent>, cancel: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.send(ScanEvent::Failed { error: format!("runtime: {e}") });
                return;
            }
        };
        runtime.block_on(async move {
            let mut handle = run_scan(settings);
            loop {
                tokio::select! {
                    ev = handle.rx.recv() => {
                        match ev {
                            Some(ev) => {
                                let last = matches!(ev, ScanEvent::Done { .. } | ScanEvent::Failed { .. });
                                if tx.send(ev).is_err() || last {
                                    break;
                                }
                            }
                            None => break,
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_millis(120)) => {
                        if cancel.load(Ordering::SeqCst) {
                            handle.cancel();
                        }
                    }
                }
            }
        });
    });
}

struct App {
    packets: usize,
    limit: usize,
    workers: usize,
    test_urls: String,
    protocol_on: Vec<bool>,
    running: bool,
    rx: Option<mpsc::Receiver<ScanEvent>>,
    cancel: Option<Arc<AtomicBool>>,
    rows: Vec<TestedProxy>,
    collected: usize,
    alive: usize,
    sources_done: usize,
    total_sources: usize,
    ping_done: usize,
    ping_total: usize,
    probe_done: usize,
    probe_total: usize,
    status: String,
    log: Vec<String>,
    tunnels: TunnelBinaries,
    probe_skipped: bool,
    copied: Option<String>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        cc.egui_ctx.set_visuals(theme());
        App {
            packets: 10,
            limit: 500,
            workers: 64,
            test_urls: default_test_urls().join(", "),
            protocol_on: vec![true; Protocol::all().len()],
            running: false,
            rx: None,
            cancel: None,
            rows: Vec::new(),
            collected: 0,
            alive: 0,
            sources_done: 0,
            total_sources: default_sources().len(),
            ping_done: 0,
            ping_total: 0,
            probe_done: 0,
            probe_total: 0,
            status: "idle — press Start".to_string(),
            log: Vec::new(),
            tunnels: find_tunnel_binaries(),
            probe_skipped: false,
            copied: None,
        }
    }

    fn log_line(&mut self, line: impl Into<String>) {
        self.log.push(line.into());
        if self.log.len() > 500 {
            let excess = self.log.len() - 500;
            self.log.drain(0..excess);
        }
    }

    fn counts(&self) -> (usize, usize, usize, usize) {
        let ok = self.rows.iter().filter(|r| r.verdict() == Verdict::Ok).count();
        let blocked = self.rows.iter().filter(|r| r.verdict() == Verdict::Blocked403).count();
        let partial = self.rows.iter().filter(|r| r.verdict() == Verdict::Partial).count();
        let unreachable = self.rows.iter().filter(|r| r.verdict() == Verdict::Unreachable).count();
        (ok, blocked, partial, unreachable)
    }

    fn start_scan(&mut self) {
        if self.running {
            return;
        }
        let selected: Vec<Protocol> = Protocol::all()
            .iter()
            .zip(self.protocol_on.iter())
            .filter(|(_, on)| **on)
            .map(|(p, _)| *p)
            .collect();
        if selected.is_empty() {
            self.status = "select at least one protocol".to_string();
            self.log_line("start aborted: no protocol selected");
            return;
        }
        let urls: Vec<String> = self
            .test_urls
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let probe_workers = (self.workers / 2).max(1);
        let mut settings = ScanSettings::default();
        settings.protocols = selected;
        settings.packets = self.packets;
        settings.limit = self.limit;
        settings.ping_workers = self.workers;
        settings.probe_workers = probe_workers;
        settings.test_urls = urls.clone();

        self.total_sources = settings.sources.len();
        self.rows.clear();
        self.collected = 0;
        self.alive = 0;
        self.sources_done = 0;
        self.ping_done = 0;
        self.ping_total = 0;
        self.probe_done = 0;
        self.probe_total = 0;
        self.copied = None;
        self.probe_skipped = urls.is_empty();
        self.status = "collecting…".to_string();
        self.log_line(format!(
            "scan start: packets={} limit={} ping_workers={} probe_workers={} protocols={} test_urls={}",
            settings.packets,
            settings.limit,
            settings.ping_workers,
            settings.probe_workers,
            settings.protocols.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(","),
            if urls.is_empty() { "(none, probe skipped)".to_string() } else { urls.join(", ") }
        ));

        let (tx, rx) = mpsc::channel::<ScanEvent>();
        let cancel = Arc::new(AtomicBool::new(false));
        self.rx = Some(rx);
        self.cancel = Some(cancel.clone());
        self.running = true;
        spawn_scan(settings, tx, cancel);
    }

    fn stop_scan(&mut self) {
        if let Some(c) = &self.cancel {
            c.store(true, Ordering::SeqCst);
        }
        if self.running {
            self.status = "stopping…".to_string();
            self.log_line("stop requested");
        }
    }

    fn export_rows(&mut self) {
        if self.rows.is_empty() {
            return;
        }
        let path = Path::new("exports").join("gui-export.txt");
        let mut out = String::new();
        for row in &self.rows {
            out.push_str(&format!("{} {}\n", row.export_line(), row.verdict()));
        }
        let result = std::fs::create_dir_all("exports").and_then(|_| std::fs::write(&path, &out));
        match result {
            Ok(()) => {
                self.status = format!("exported {} lines to {}", self.rows.len(), path.display());
            }
            Err(e) => {
                self.status = format!("export failed: {e}");
            }
        }
        let s = self.status.clone();
        self.log_line(s);
    }

    fn clear_results(&mut self) {
        if self.running {
            return;
        }
        self.rows.clear();
        self.collected = 0;
        self.alive = 0;
        self.sources_done = 0;
        self.ping_done = 0;
        self.ping_total = 0;
        self.probe_done = 0;
        self.probe_total = 0;
        self.copied = None;
        self.status = "cleared".to_string();
        self.log_line("cleared results");
    }

    fn handle_event(&mut self, ev: ScanEvent) {
        match ev {
            ScanEvent::SourceDone { name, count, ok } => {
                self.sources_done += 1;
                self.log_line(format!(
                    "source {name}: {count} proxies{}",
                    if ok { "" } else { " (empty/failed)" }
                ));
                self.status = format!("collecting… {}/{} sources", self.sources_done, self.total_sources);
            }
            ScanEvent::Collected { total } => {
                self.collected = total;
                self.ping_total = total;
                self.log_line(format!("collected {total} unique proxies"));
                self.status = "pinging…".to_string();
            }
            ScanEvent::PingProgress { done, total } => {
                self.ping_done = done;
                self.ping_total = total;
            }
            ScanEvent::Pinged { alive, total } => {
                self.alive = alive;
                self.collected = total;
                self.ping_done = total;
                self.log_line(format!("ping done: {alive}/{total} alive"));
                self.status = if self.probe_skipped {
                    "done (probe skipped)".to_string()
                } else {
                    "probing test domains…".to_string()
                };
            }
            ScanEvent::ProbeProgress { done, total } => {
                self.probe_done = done;
                self.probe_total = total;
            }
            ScanEvent::Done { mut rows } => {
                sort_by_ping(&mut rows);
                self.alive = rows.len();
                self.rows = rows;
                if self.probe_total > 0 {
                    self.probe_done = self.probe_total;
                }
                self.running = false;
                let (ok, blocked, partial, _) = self.counts();
                self.status = format!(
                    "done: {} alive · {ok} ok · {blocked} blocked-403 · {partial} partial",
                    self.alive
                );
                let s = self.status.clone();
                self.log_line(s);
            }
            ScanEvent::Failed { error } => {
                self.running = false;
                self.status = format!("failed: {error}");
                let s = self.status.clone();
                self.log_line(s);
            }
        }
    }

    fn drain_events(&mut self) {
        let Some(rx) = self.rx.take() else {
            return;
        };
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(ev) => self.handle_event(ev),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if disconnected {
            if self.running {
                self.running = false;
                self.status = "scan worker disconnected".to_string();
                self.log_line("scan worker disconnected");
            }
            self.cancel = None;
        } else if self.running {
            self.rx = Some(rx);
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();

        egui::TopBottomPanel::top("header")
            .frame(panel_frame(BG))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("proxy-hunter-rs").strong().size(22.0).color(CYAN));
                    ui.label(
                        egui::RichText::new(format!(
                            "collect · dedupe · ping ×{} · probe test domains (403)",
                            self.packets
                        ))
                        .color(DIM),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(egui::RichText::new("by Arshia (4rsh14)").strong().color(PURPLE));
                    });
                });
                egui::CollapsingHeader::new("About").show(ui, |ui| {
                    ui.label("proxy-hunter-rs GUI — collect proxies from public lists, dedupe, ICMP-ping each host, probe test domains through alive proxies (ok / blocked-403 / partial / unreachable).");
                    ui.label(egui::RichText::new("by Arshia (4rsh14)").color(PURPLE));
                    ui.horizontal(|ui| {
                        ui.label("Site:");
                        ui.hyperlink_to("4rsh14.github.io/proxy-hunter", "https://4rsh14.github.io/proxy-hunter/");
                    });
                    ui.label(egui::RichText::new("built with egui/eframe 0.31 (MIT / Apache-2.0)").color(DIM));
                });
            });

        egui::TopBottomPanel::top("controls")
            .frame(panel_frame(PANEL))
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Packets").strong());
                    ui.add(egui::DragValue::new(&mut self.packets).range(1..=50).speed(1.0));
                    ui.label(egui::RichText::new("(ICMP per host)").color(DIM));
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new("Limit").strong());
                    ui.add(egui::DragValue::new(&mut self.limit).range(0..=100_000).speed(10.0));
                    ui.label(egui::RichText::new("(0 = all)").color(DIM));
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new("Workers").strong());
                    ui.add(egui::DragValue::new(&mut self.workers).range(1..=512).speed(1.0));
                    ui.add_space(10.0);
                    let tunnel_color = if self.tunnels.any() { GREEN } else { DIM };
                    ui.label(egui::RichText::new(format!("tunnels: {}", self.tunnels.describe())).color(tunnel_color));
                });

                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Test domains:").strong());
                    ui.add(
                        egui::TextEdit::singleline(&mut self.test_urls)
                            .desired_width(420.0)
                            .hint_text("comma-separated test URLs"),
                    );
                    if self.test_urls.trim().is_empty() {
                        ui.label(egui::RichText::new("(empty = skip probe)").color(DIM));
                    }
                });

                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Protocols:").strong());
                    if ui.small_button("All").clicked() {
                        self.protocol_on.iter_mut().for_each(|b| *b = true);
                    }
                    if ui.small_button("None").clicked() {
                        self.protocol_on.iter_mut().for_each(|b| *b = false);
                    }
                    for (i, p) in Protocol::all().iter().enumerate() {
                        ui.checkbox(&mut self.protocol_on[i], p.as_str());
                    }
                });

                ui.horizontal(|ui| {
                    let start = egui::Button::new(
                        egui::RichText::new("Start").strong().color(BG),
                    )
                    .fill(CYAN)
                    .min_size(egui::vec2(90.0, 0.0));
                    if ui.add_enabled(!self.running, start).clicked() {
                        self.start_scan();
                    }
                    if ui.add_enabled(self.running, egui::Button::new("Stop")).clicked() {
                        self.stop_scan();
                    }
                    let status_color = if self.status.starts_with("failed") { RED } else { DIM };
                    ui.label(egui::RichText::new(&self.status).color(status_color));
                    if let Some(copied) = &self.copied {
                        ui.label(egui::RichText::new(format!("copied: {copied}")).color(GREEN).monospace());
                    }
                });

                ui.add_space(2.0);
                ui.add(
                    egui::ProgressBar::new(frac(self.sources_done, self.total_sources))
                        .text(format!("collect {}/{}", self.sources_done, self.total_sources))
                        .animate(self.running)
                        .desired_height(15.0)
                        .fill(CYAN),
                );
                ui.add(
                    egui::ProgressBar::new(frac(self.ping_done, self.ping_total))
                        .text(format!("ping {}/{}", self.ping_done, self.ping_total))
                        .animate(self.running)
                        .desired_height(15.0)
                        .fill(CYAN),
                );
                ui.add(
                    egui::ProgressBar::new(frac(self.probe_done, self.probe_total))
                        .text(format!("probe {}/{}", self.probe_done, self.probe_total))
                        .animate(self.running)
                        .desired_height(15.0)
                        .fill(CYAN),
                );
            });

        egui::TopBottomPanel::bottom("footer")
            .frame(panel_frame(PANEL))
            .show(ctx, |ui| {
                let (ok, blocked, partial, unreachable) = self.counts();
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(format!("collected: {}", self.collected)).color(DIM));
                    ui.label(egui::RichText::new(format!("alive: {}", self.alive)).color(TEXT));
                    ui.label(egui::RichText::new(format!("ok: {ok}")).color(GREEN));
                    ui.label(egui::RichText::new(format!("blocked-403: {blocked}")).color(RED));
                    ui.label(egui::RichText::new(format!("partial: {partial}")).color(AMBER));
                    ui.label(egui::RichText::new(format!("unreachable: {unreachable}")).color(DIM));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add_enabled(!self.running, egui::Button::new("Clear")).clicked() {
                            self.clear_results();
                        }
                        if ui.add_enabled(!self.rows.is_empty(), egui::Button::new("Export")).clicked() {
                            self.export_rows();
                        }
                    });
                });
            });

        egui::TopBottomPanel::bottom("logpanel")
            .frame(panel_frame(PANEL2))
            .show(ctx, |ui| {
                egui::CollapsingHeader::new(format!("Log ({})", self.log.len())).show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .max_height(150.0)
                        .auto_shrink([false, false])
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            if self.log.is_empty() {
                                ui.label(egui::RichText::new("(no log yet)").color(DIM));
                            }
                            for line in &self.log {
                                ui.label(egui::RichText::new(line).monospace().size(11.0).color(DIM));
                            }
                        });
                });
            });

        egui::CentralPanel::default()
            .frame(panel_frame(BG))
            .show(ctx, |ui| {
                if self.rows.is_empty() {
                    ui.vertical_centered(|ui| {
                        ui.add_space(40.0);
                        let text = if self.running {
                            "collecting…"
                        } else {
                            "No results yet — press Start."
                        };
                        ui.label(egui::RichText::new(text).color(DIM));
                    });
                    return;
                }

                let mut clicked_line: Option<String> = None;
                egui::ScrollArea::vertical().show(ui, |ui| {
                    egui::Grid::new("results")
                        .num_columns(6)
                        .striped(true)
                        .spacing([12.0, 4.0])
                        .show(ui, |ui| {
                            for h in ["#", "Export line", "Ping ms", "Loss", "Verdict", "Statuses"] {
                                ui.label(egui::RichText::new(h).strong().color(CYAN));
                            }
                            ui.end_row();

                            for (i, row) in self.rows.iter().enumerate() {
                                let line = row.export_line();
                                let ping_s = row
                                    .avg_ms()
                                    .map(|v| format!("{v:.1}"))
                                    .unwrap_or_else(|| "-".to_string());
                                let loss_s = row
                                    .ping
                                    .as_ref()
                                    .map(|p| format!("{:.0}%", p.loss_pct))
                                    .unwrap_or_else(|| "-".to_string());
                                let (verdict_s, verdict_c) = match &row.probe {
                                    Some(pr) => (pr.verdict.as_str().to_string(), verdict_color(pr.verdict)),
                                    None => {
                                        if self.probe_skipped {
                                            ("not probed".to_string(), DIM)
                                        } else {
                                            ("unreachable".to_string(), DIM)
                                        }
                                    }
                                };
                                let statuses_s = match &row.probe {
                                    Some(pr) => pr
                                        .statuses
                                        .iter()
                                        .map(|(u, c)| short_status(u, *c))
                                        .collect::<Vec<_>>()
                                        .join(" "),
                                    None => "-".to_string(),
                                };

                                let mut hit = false;
                                hit |= ui.selectable_label(false, egui::RichText::new(format!("{}", i + 1)).color(DIM)).clicked();
                                hit |= ui
                                    .selectable_label(false, egui::RichText::new(&line).monospace())
                                    .clicked();
                                hit |= ui.selectable_label(false, egui::RichText::new(ping_s).monospace()).clicked();
                                hit |= ui.selectable_label(false, egui::RichText::new(loss_s).monospace()).clicked();
                                hit |= ui
                                    .selectable_label(
                                        false,
                                        egui::RichText::new(verdict_s).strong().color(verdict_c),
                                    )
                                    .clicked();
                                hit |= ui.selectable_label(false, egui::RichText::new(statuses_s).monospace()).clicked();
                                ui.end_row();

                                if hit && clicked_line.is_none() {
                                    clicked_line = Some(line);
                                }
                            }
                        });
                });

                if let Some(line) = clicked_line {
                    ctx.copy_text(line.clone());
                    self.copied = Some(line.clone());
                    self.status = format!("copied: {line}");
                }
            });

        if self.running {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }
}

fn main() -> eframe::Result<()> {
    let no_display = std::env::var_os("DISPLAY").map_or(true, |v| v.is_empty())
        && std::env::var_os("WAYLAND_DISPLAY").map_or(true, |v| v.is_empty());
    if no_display {
        eprintln!(
            "proxy-hunter-gui: no display detected (DISPLAY and WAYLAND_DISPLAY are unset).\n\
             Run on a machine with X11/Wayland, e.g. DISPLAY=:0 cargo run -p proxy-hunter-gui"
        );
        std::process::exit(2);
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 720.0])
            .with_min_inner_size([800.0, 500.0]),
        ..Default::default()
    };
    eframe::run_native(
        "proxy-hunter-rs — Arshia (4rsh14)",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
