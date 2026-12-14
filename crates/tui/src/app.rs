use proxy_hunter_core::{default_test_urls, Protocol, ScanEvent, ScanSettings, TestedProxy, Verdict};
use std::collections::VecDeque;
use std::path::PathBuf;

pub const COLORS_BG: (u8, u8, u8) = (14, 18, 23);
pub const COLORS_PANEL: (u8, u8, u8) = (21, 26, 33);
pub const COLORS_BORDER: (u8, u8, u8) = (48, 57, 71);
pub const COLORS_TEXT: (u8, u8, u8) = (236, 241, 247);
pub const COLORS_DIM: (u8, u8, u8) = (160, 176, 192);
pub const COLORS_CYAN: (u8, u8, u8) = (66, 221, 244);
pub const COLORS_GREEN: (u8, u8, u8) = (91, 229, 155);
pub const COLORS_RED: (u8, u8, u8) = (255, 135, 104);
pub const COLORS_AMBER: (u8, u8, u8) = (255, 195, 83);
pub const COLORS_PURPLE: (u8, u8, u8) = (215, 149, 255);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanState {
    Idle,
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusField {
    Packets,
    Limit,
    Domains,
    Protocol,
    Probe,
}

impl FocusField {
    pub fn next(self) -> Self {
        match self {
            FocusField::Packets => FocusField::Limit,
            FocusField::Limit => FocusField::Domains,
            FocusField::Domains => FocusField::Protocol,
            FocusField::Protocol => FocusField::Probe,
            FocusField::Probe => FocusField::Packets,
        }
    }
    pub fn prev(self) -> Self {
        match self {
            FocusField::Packets => FocusField::Probe,
            FocusField::Limit => FocusField::Packets,
            FocusField::Domains => FocusField::Limit,
            FocusField::Protocol => FocusField::Domains,
            FocusField::Probe => FocusField::Protocol,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            FocusField::Packets => "packets",
            FocusField::Limit => "limit",
            FocusField::Domains => "test domains",
            FocusField::Protocol => "protocol filter",
            FocusField::Probe => "probe",
        }
    }
}

pub struct App {
    pub packets: usize,
    pub limit: usize,
    pub domains_text: String,
    pub protocol_index: usize, // 0 = ALL, 1..=17 = Protocol::all()[i-1]
    pub probe_on: bool,
    pub focus: FocusField,
    pub editing_text: bool,
    pub state: ScanState,
    pub rows: Vec<TestedProxy>,
    pub filtered_indices: Vec<usize>,
    pub selected: usize,
    pub only_ok: bool,
    pub filter_text: String,
    pub filtering: bool,
    pub log_lines: VecDeque<String>,
    pub ping_done: usize,
    pub ping_total: usize,
    pub probe_done: usize,
    pub probe_total: usize,
    pub collected: usize,
    pub status_msg: String,
}

impl Default for App {
    fn default() -> Self {
        let domains_text = default_test_urls().join(", ");
        let mut app = App {
            packets: 10,
            limit: 500,
            domains_text,
            protocol_index: 0,
            probe_on: true,
            focus: FocusField::Packets,
            editing_text: false,
            state: ScanState::Idle,
            rows: Vec::new(),
            filtered_indices: Vec::new(),
            selected: 0,
            only_ok: false,
            filter_text: String::new(),
            filtering: false,
            log_lines: VecDeque::new(),
            ping_done: 0,
            ping_total: 0,
            probe_done: 0,
            probe_total: 0,
            collected: 0,
            status_msg: "idle — press s to scan".into(),
        };
        app.log("ready. s=start x=cancel q=quit");
        app
    }
}

impl App {
    pub fn log(&mut self, msg: impl Into<String>) {
        self.log_lines.push_back(msg.into());
        while self.log_lines.len() > 200 {
            self.log_lines.pop_front();
        }
    }

    pub fn selected_protocol(&self) -> Option<Protocol> {
        if self.protocol_index == 0 {
            None
        } else {
            Protocol::all().get(self.protocol_index - 1).copied()
        }
    }

    pub fn protocol_label(&self) -> String {
        match self.selected_protocol() {
            None => "ALL (17)".to_string(),
            Some(p) => p.as_str().to_string(),
        }
    }

    pub fn focused_label(&self) -> String {
        if self.filtering {
            "row filter".to_string()
        } else if self.editing_text {
            "test domains (editing)".to_string()
        } else {
            self.focus.label().to_string()
        }
    }

    pub fn build_settings(&self) -> ScanSettings {
        let mut s = ScanSettings::default();
        s.packets = self.packets.max(1);
        s.limit = self.limit;
        s.protocols = match self.selected_protocol() {
            None => Vec::new(),
            Some(p) => vec![p],
        };
        if self.probe_on {
            let urls: Vec<String> = self
                .domains_text
                .split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect();
            s.test_urls = if urls.is_empty() { default_test_urls() } else { urls };
        } else {
            s.test_urls = Vec::new();
        }
        s
    }

    pub fn on_scan_starting(&mut self) {
        self.state = ScanState::Running;
        self.ping_done = 0;
        self.ping_total = 0;
        self.probe_done = 0;
        self.probe_total = 0;
        self.collected = 0;
        self.status_msg = "scanning…".into();
        self.log("scan started");
    }

    pub fn handle_event(&mut self, ev: ScanEvent) {
        match ev {
            ScanEvent::SourceDone { name, count, ok } => {
                if ok {
                    self.log(format!("source ok  {name}: {count}"));
                } else {
                    self.log(format!("source FAIL {name}: 0"));
                }
            }
            ScanEvent::Collected { total } => {
                self.collected = total;
                self.ping_total = total;
                self.log(format!("collected {total} unique proxies"));
            }
            ScanEvent::PingProgress { done, total } => {
                self.ping_done = done;
                self.ping_total = total;
            }
            ScanEvent::Pinged { alive, total } => {
                self.ping_total = total;
                self.ping_done = total;
                self.probe_total = alive;
                self.log(format!("ping done: {alive}/{total} alive"));
            }
            ScanEvent::ProbeProgress { done, total } => {
                self.probe_done = done;
                self.probe_total = total;
            }
            ScanEvent::Done { rows } => {
                self.rows = rows;
                self.state = ScanState::Done;
                self.recompute_filter();
                self.log(format!("done: {} rows", self.rows.len()));
                let n = self.rows.len();
                self.status_msg = format!("done — {n} alive rows");
            }
            ScanEvent::Failed { error } => {
                self.state = ScanState::Failed;
                self.log(format!("scan FAILED: {error}"));
                self.status_msg = format!("failed: {error}");
            }
        }
    }

    pub fn on_cancelled(&mut self) {
        if self.state == ScanState::Running {
            self.state = ScanState::Idle;
            self.status_msg = "cancelled".into();
            self.log("cancelled by user");
        }
    }

    pub fn recompute_filter(&mut self) {
        let needle = self.filter_text.trim().to_ascii_lowercase();
        let mut out = Vec::new();
        for (i, r) in self.rows.iter().enumerate() {
            if self.only_ok && r.verdict() != Verdict::Ok {
                continue;
            }
            if !needle.is_empty() {
                let hay = format!(
                    "{} {} {} {}",
                    r.proxy.protocol,
                    r.proxy.host,
                    r.proxy.port,
                    r.verdict()
                )
                .to_ascii_lowercase();
                if !hay.contains(&needle) {
                    continue;
                }
            }
            out.push(i);
        }
        self.filtered_indices = out;
        if self.selected >= self.filtered_indices.len() {
            self.selected = self.filtered_indices.len().saturating_sub(1);
        }
    }

    pub fn selected_row(&self) -> Option<&TestedProxy> {
        let idx = *self.filtered_indices.get(self.selected)?;
        self.rows.get(idx)
    }

    pub fn selected_export_line(&self) -> Option<String> {
        self.selected_row().map(|r| r.export_line())
    }

    pub fn move_selection(&mut self, delta: i32) {
        if self.filtered_indices.is_empty() {
            self.selected = 0;
            return;
        }
        let max = self.filtered_indices.len() - 1;
        let cur = self.selected as i32;
        let next = (cur + delta).clamp(0, max as i32);
        self.selected = next as usize;
    }

    pub fn selection_to(&mut self, pos: usize) {
        if self.filtered_indices.is_empty() {
            self.selected = 0;
        } else {
            self.selected = pos.min(self.filtered_indices.len() - 1);
        }
    }

    pub fn adjust_packets(&mut self, delta: i32) {
        let v = self.packets as i32 + delta;
        self.packets = v.clamp(1, 100) as usize;
    }

    pub fn adjust_limit(&mut self, delta: i32) {
        let step = match delta {
            d if d.abs() >= 10 => delta,
            d if d > 0 => 10,
            d if d < 0 => -10,
            _ => 0,
        };
        let v = self.limit as i32 + step;
        self.limit = v.clamp(0, 100_000) as usize;
    }

    pub fn cycle_protocol(&mut self, delta: i32) {
        let total = Protocol::all().len() + 1; // + ALL
        let cur = self.protocol_index as i32;
        let next = (cur + delta).rem_euclid(total as i32);
        self.protocol_index = next as usize;
    }

    pub fn export_path() -> PathBuf {
        PathBuf::from("exports").join("tui-export.txt")
    }

    pub fn export_lines(&self) -> Vec<String> {
        self.rows
            .iter()
            .map(|r| format!("{} verdict={}", r.export_line(), r.verdict()))
            .collect()
    }

    pub fn export_to_file(&mut self) -> Result<usize, String> {
        let path = Self::export_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let lines = self.export_lines();
        let mut content = String::new();
        for l in &lines {
            content.push_str(l);
            content.push('\n');
        }
        std::fs::write(&path, content).map_err(|e| e.to_string())?;
        let n = lines.len();
        self.status_msg = format!("exported {n} rows to {}", path.display());
        self.log(format!("exported {n} rows -> {}", path.display()));
        Ok(n)
    }
}
