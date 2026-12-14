use crate::app::{App, FocusField, ScanState, COLORS_BG, COLORS_BORDER, COLORS_CYAN, COLORS_DIM, COLORS_GREEN, COLORS_PANEL, COLORS_PURPLE, COLORS_RED, COLORS_TEXT, COLORS_AMBER};
use proxy_hunter_core::Verdict;
use ratatui::{
    layout::{Alignment, Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Gauge, Paragraph, Row, Table, TableState, Wrap},
    Frame,
};

fn rgb(c: (u8, u8, u8)) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

fn border_style(focused: bool) -> Style {
    if focused {
        Style::default().fg(rgb(COLORS_CYAN))
    } else {
        Style::default().fg(rgb(COLORS_BORDER))
    }
}

fn block(title: &str, focused: bool) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .title(title.to_string())
        .style(Style::default().bg(rgb(COLORS_PANEL)).fg(rgb(COLORS_BORDER)))
        .border_style(border_style(focused))
}

fn verdict_style(v: Verdict) -> Style {
    match v {
        Verdict::Ok => Style::default().fg(rgb(COLORS_GREEN)).add_modifier(Modifier::BOLD),
        Verdict::Blocked403 => Style::default().fg(rgb(COLORS_RED)).add_modifier(Modifier::BOLD),
        Verdict::Partial => Style::default().fg(rgb(COLORS_AMBER)),
        Verdict::Unreachable => Style::default().fg(rgb(COLORS_DIM)),
    }
}

fn gauge(label: &str, done: usize, total: usize, color: (u8, u8, u8)) -> Gauge<'static> {
    let pct = if total == 0 {
        0u16
    } else {
        ((done.saturating_mul(100)) / total).min(100) as u16
    };
    let text = if total == 0 {
        format!("{label}  —")
    } else {
        format!("{label}  {done}/{total}  {pct}%")
    };
    Gauge::default()
        .percent(pct)
        .label(text)
        .gauge_style(Style::default().fg(rgb(color)).bg(rgb(COLORS_PANEL)))
}

pub fn draw(frame: &mut Frame, app: &App) {
    let bg = Style::default().bg(rgb(COLORS_BG)).fg(rgb(COLORS_TEXT));
    frame.render_widget(ratatui::widgets::Block::default().style(bg), frame.area());

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // title
            Constraint::Length(1), // gauges
            Constraint::Min(8),    // body
            Constraint::Length(7), // log
            Constraint::Length(1), // help
        ])
        .split(frame.area());

    draw_title(frame, app, chunks[0]);
    draw_gauges(frame, app, chunks[1]);
    draw_body(frame, app, chunks[2]);
    draw_log(frame, app, chunks[3]);
    draw_help(frame, app, chunks[4]);
}

fn draw_title(frame: &mut Frame, app: &App, area: Rect) {
    let state_text = match app.state {
        ScanState::Idle => "idle",
        ScanState::Running => "scanning…",
        ScanState::Done => "done",
        ScanState::Failed => "failed",
    };
    let state_color = match app.state {
        ScanState::Idle => rgb(COLORS_DIM),
        ScanState::Running => rgb(COLORS_CYAN),
        ScanState::Done => rgb(COLORS_GREEN),
        ScanState::Failed => rgb(COLORS_RED),
    };
    let line = Line::from(vec![
        Span::styled(
            "proxy-hunter-rs TUI · Arshia (4rsh14)",
            Style::default().fg(rgb(COLORS_CYAN)).add_modifier(Modifier::BOLD),
        ),
        Span::styled("   ", Style::default()),
        Span::styled(state_text, Style::new().fg(state_color).add_modifier(Modifier::BOLD)),
        Span::styled(
            format!(
                "   focus:{}   rows:{}  shown:{}  selected:{}",
                app.focused_label(),
                app.rows.len(),
                app.filtered_indices.len(),
                app.selected + 1
            ),
            Style::default().fg(rgb(COLORS_DIM)),
        ),
        Span::styled(format!("   {}", app.status_msg), Style::default().fg(rgb(COLORS_TEXT))),
    ]);
    let p = Paragraph::new(line)
        .block(block("", false))
        .style(Style::default().bg(rgb(COLORS_PANEL)).fg(rgb(COLORS_TEXT)))
        .alignment(Alignment::Left);
    frame.render_widget(p, area);
}

fn draw_gauges(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(area);
    let ping = gauge("ping", app.ping_done, app.ping_total, COLORS_CYAN);
    let probe = gauge("probe", app.probe_done, app.probe_total, COLORS_PURPLE);
    frame.render_widget(ping, cols[0]);
    frame.render_widget(probe, cols[1]);
}

fn draw_body(frame: &mut Frame, app: &App, area: Rect) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Length(34), Constraint::Min(20)])
        .split(area);
    draw_settings(frame, app, cols[0]);
    draw_table(frame, app, cols[1]);
}

fn field_line(label: &str, value: &str, focused: bool) -> Line<'static> {
    let arrow = if focused { ">" } else { " " };
    let style = if focused {
        Style::default().fg(rgb(COLORS_CYAN)).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(rgb(COLORS_TEXT))
    };
    Line::from(vec![
        Span::styled(format!("{arrow} {label:<10} "), Style::default().fg(rgb(COLORS_DIM))),
        Span::styled(value.to_string(), style),
    ])
}

fn draw_settings(frame: &mut Frame, app: &App, area: Rect) {
    let f = app.focus;
    let domains_display = if app.editing_text {
        format!("{}_", app.domains_text)
    } else if app.domains_text.is_empty() {
        "(empty)".to_string()
    } else {
        app.domains_text.clone()
    };
    let mut lines: Vec<Line<'static>> = Vec::new();
    lines.push(field_line("packets", &app.packets.to_string(), f == FocusField::Packets && !app.filtering));
    lines.push(field_line("limit", &app.limit.to_string(), f == FocusField::Limit && !app.filtering));
    lines.push(field_line("domains", &domains_display, f == FocusField::Domains && !app.filtering));
    lines.push(field_line("protocol", &app.protocol_label(), f == FocusField::Protocol && !app.filtering));
    let probe_val = if app.probe_on { "ON" } else { "OFF" };
    lines.push(field_line("probe", probe_val, f == FocusField::Probe && !app.filtering));
    lines.push(Line::from(""));
    let filter_val = if app.filtering {
        format!("{}_", app.filter_text)
    } else if app.filter_text.is_empty() {
        "(none)".to_string()
    } else {
        app.filter_text.clone()
    };
    lines.push(field_line("filter /", &filter_val, app.filtering));
    let only_ok_val = if app.only_ok { "ON" } else { "off" };
    lines.push(Line::from(vec![
        Span::styled("   only-ok[p]  ", Style::default().fg(rgb(COLORS_DIM))),
        Span::styled(
            only_ok_val.to_string(),
            if app.only_ok {
                Style::default().fg(rgb(COLORS_GREEN))
            } else {
                Style::default().fg(rgb(COLORS_DIM))
            },
        ),
    ]));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "Tab/arrows switch field",
        Style::default().fg(rgb(COLORS_DIM)),
    )));
    lines.push(Line::from(Span::styled(
        "←/→ adjust · Enter edit text",
        Style::default().fg(rgb(COLORS_DIM)),
    )));
    lines.push(Line::from(Span::styled(
        "s start · x cancel · e export",
        Style::default().fg(rgb(COLORS_DIM)),
    )));

    let p = Paragraph::new(lines)
        .block(block("settings", !app.filtering))
        .style(Style::default().bg(rgb(COLORS_PANEL)).fg(rgb(COLORS_TEXT)))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, area);
}

fn draw_table(frame: &mut Frame, app: &App, area: Rect) {
    let header = Row::new(vec![
        Cell::from("#"),
        Cell::from("protocol"),
        Cell::from("ip:port"),
        Cell::from("ping(ms)"),
        Cell::from("loss%"),
        Cell::from("verdict"),
        Cell::from("test statuses"),
    ])
    .style(Style::default().fg(rgb(COLORS_CYAN)).add_modifier(Modifier::BOLD))
    .bottom_margin(0);

    let mut rows: Vec<Row<'static>> = Vec::new();
    for (vi, &orig_idx) in app.filtered_indices.iter().enumerate() {
        let Some(r) = app.rows.get(orig_idx) else { continue };
        let ping_s = r.avg_ms().map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into());
        let loss_s = r
            .ping
            .as_ref()
            .map(|p| format!("{:.0}", p.loss_pct))
            .unwrap_or_else(|| "-".into());
        let verdict = r.verdict();
        let statuses = match &r.probe {
            Some(pr) => pr
                .statuses
                .iter()
                .map(|(_u, s)| match s {
                    Some(code) => code.to_string(),
                    None => "—".to_string(),
                })
                .collect::<Vec<_>>()
                .join(" "),
            None => "—".to_string(),
        };
        let _ = vi;
        rows.push(
            Row::new(vec![
                Cell::from((orig_idx + 1).to_string()),
                Cell::from(r.proxy.protocol.as_str().to_string()),
                Cell::from(r.proxy.address()),
                Cell::from(ping_s),
                Cell::from(loss_s),
                Cell::from(Span::styled(verdict.as_str().to_string(), verdict_style(verdict))),
                Cell::from(statuses),
            ])
            .style(Style::default().fg(rgb(COLORS_TEXT))),
        );
    }

    let widths = [
        Constraint::Length(5),
        Constraint::Length(11),
        Constraint::Length(22),
        Constraint::Length(10),
        Constraint::Length(7),
        Constraint::Length(13),
        Constraint::Min(14),
    ];

    let mut state = TableState::default();
    if !app.filtered_indices.is_empty() {
        state.select(Some(app.selected.min(app.filtered_indices.len() - 1)));
    }

    let title = format!(
        "results {} rows · {} shown · only-ok:{}",
        app.rows.len(),
        app.filtered_indices.len(),
        if app.only_ok { "on" } else { "off" }
    );
    let table = Table::new(rows, widths)
        .header(header)
        .block(block(&title, app.filtering))
        .row_highlight_style(
            Style::default()
                .bg(rgb(COLORS_BORDER))
                .fg(rgb(COLORS_TEXT))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(table, area, &mut state);
}

fn draw_log(frame: &mut Frame, app: &App, area: Rect) {
    let lines: Vec<Line<'static>> = app
        .log_lines
        .iter()
        .rev()
        .take(6)
        .rev()
        .cloned()
        .map(|s| Line::from(Span::styled(s, Style::default().fg(rgb(COLORS_DIM)))))
        .collect();
    let p = Paragraph::new(lines)
        .block(block("log", false))
        .style(Style::default().bg(rgb(COLORS_PANEL)).fg(rgb(COLORS_TEXT)))
        .wrap(Wrap { trim: false });
    frame.render_widget(p, area);
}

fn draw_help(frame: &mut Frame, app: &App, area: Rect) {
    let help = if app.filtering {
        "filter mode: type to filter · Enter/Esc exit · ↑↓/jk move"
    } else if app.editing_text {
        "editing domains: type · Enter confirm · Esc cancel · Backspace delete"
    } else {
        "s start · x cancel · q quit · ↑↓/jk rows · c copy · e export · p only-ok · / filter · Tab field · ←→ adjust"
    };
    let colors = [
        (COLORS_CYAN, "s"), (COLORS_RED, "x"), (COLORS_AMBER, "q"),
    ];
    let _ = colors;
    let p = Paragraph::new(Line::from(Span::styled(
        help.to_string(),
        Style::default().fg(rgb(COLORS_DIM)),
    )))
    .style(Style::default().bg(rgb(COLORS_BG)).fg(rgb(COLORS_DIM)));
    frame.render_widget(p, area);

    // selected export line echoed in title/status already; keep help single line.
    let _ = app;
}
