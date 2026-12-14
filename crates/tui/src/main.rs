mod app;
mod ui;

use app::{App, FocusField, ScanState};
use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use proxy_hunter_core::{run_scan, ScanEvent, ScanHandle};
use ratatui::{backend::CrosstermBackend, Terminal};
use std::io::{self, Stdout, Write};
use std::panic;
use std::time::Duration;

fn osc52_copy(text: &str) -> bool {
    fn b64(data: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[((n >> 18) & 63) as usize] as char);
            out.push(T[((n >> 12) & 63) as usize] as char);
            out.push(if chunk.len() > 1 { T[((n >> 6) & 63) as usize] as char } else { '=' });
            out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
        }
        out
    }
    let mut out = io::stdout();
    let _ = write!(out, "\x1b]52;c;{}\x07", b64(text.as_bytes()));
    let _ = out.flush();
    true
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = execute!(stdout, LeaveAlternateScreen);
    let _ = stdout.flush();
}

fn install_panic_hook() {
    let orig = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        restore_terminal();
        orig(info);
    }));
}

fn adjust(app: &mut App, delta: i32) {
    match app.focus {
        FocusField::Packets => app.adjust_packets(delta),
        FocusField::Limit => app.adjust_limit(delta),
        FocusField::Protocol => app.cycle_protocol(delta),
        FocusField::Probe => {
            if delta != 0 {
                app.probe_on = !app.probe_on;
            }
        }
        FocusField::Domains => app.editing_text = true,
    }
}

fn handle_key(app: &mut App, handle: &mut Option<ScanHandle>, key: crossterm::event::KeyEvent) -> bool {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        return true;
    }
    if app.filtering {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => app.filtering = false,
            KeyCode::Backspace => {
                app.filter_text.pop();
                app.recompute_filter();
            }
            KeyCode::Char(c) => {
                app.filter_text.push(c);
                app.recompute_filter();
                app.selected = 0;
            }
            KeyCode::Up => app.move_selection(-1),
            KeyCode::Down => app.move_selection(1),
            KeyCode::PageDown => app.move_selection(10),
            KeyCode::PageUp => app.move_selection(-10),
            _ => {}
        }
        return false;
    }
    if app.editing_text {
        match key.code {
            KeyCode::Enter | KeyCode::Esc => app.editing_text = false,
            KeyCode::Backspace => {
                app.domains_text.pop();
            }
            KeyCode::Char(c) => app.domains_text.push(c),
            _ => {}
        }
        return false;
    }
    match key.code {
        KeyCode::Char('q') => return true,
        KeyCode::Char('s') => {
            if app.state == ScanState::Running {
                app.status_msg = "already scanning…".into();
            } else {
                let settings = app.build_settings();
                app.on_scan_starting();
                *handle = Some(run_scan(settings));
            }
        }
        KeyCode::Char('x') => {
            if let Some(h) = handle.take() {
                h.cancel();
            }
            app.on_cancelled();
        }
        KeyCode::Char('c') => match app.selected_export_line() {
            Some(line) => {
                if osc52_copy(&line) {
                    app.status_msg = format!("copied: {line}");
                    app.log(format!("copied {line}"));
                } else {
                    app.status_msg = "clipboard unavailable".into();
                }
            }
            None => app.status_msg = "clipboard unavailable (no row selected)".into(),
        },
        KeyCode::Char('e') => {
            if let Err(e) = app.export_to_file() {
                app.status_msg = format!("export failed: {e}");
                app.log(format!("export FAILED: {e}"));
            }
        }
        KeyCode::Char('p') => {
            app.only_ok = !app.only_ok;
            app.recompute_filter();
            app.status_msg = if app.only_ok {
                "probe-only-ok filter on".into()
            } else {
                "probe-only-ok filter off".into()
            };
        }
        KeyCode::Char('/') => app.filtering = true,
        KeyCode::Down | KeyCode::Char('j') => app.move_selection(1),
        KeyCode::Up | KeyCode::Char('k') => app.move_selection(-1),
        KeyCode::PageDown => app.move_selection(10),
        KeyCode::PageUp => app.move_selection(-10),
        KeyCode::Home => app.selection_to(0),
        KeyCode::End => app.selection_to(app.filtered_indices.len().saturating_sub(1)),
        KeyCode::Tab => app.focus = app.focus.next(),
        KeyCode::BackTab => app.focus = app.focus.prev(),
        KeyCode::Left => adjust(app, -1),
        KeyCode::Right => adjust(app, 1),
        KeyCode::Char('-') => adjust(app, -1),
        KeyCode::Char('+') | KeyCode::Char('=') => adjust(app, 1),
        KeyCode::Char(' ') => {
            if app.focus == FocusField::Probe {
                app.probe_on = !app.probe_on;
            } else {
                app.focus = app.focus.next();
            }
        }
        KeyCode::Enter => match app.focus {
            FocusField::Domains => app.editing_text = true,
            FocusField::Probe => app.probe_on = !app.probe_on,
            FocusField::Protocol => app.cycle_protocol(1),
            _ => {}
        },
        _ => {}
    }
    false
}

fn run_loop(terminal: &mut Terminal<CrosstermBackend<Stdout>>) -> io::Result<()> {
    let mut app = App::default();
    let mut handle: Option<ScanHandle> = None;

    loop {
        terminal.draw(|f| ui::draw(f, &app))?;

        if let Some(h) = handle.as_mut() {
            let mut finished = false;
            loop {
                match h.rx.try_recv() {
                    Ok(ev) => {
                        finished = matches!(ev, ScanEvent::Done { .. } | ScanEvent::Failed { .. });
                        app.handle_event(ev);
                        if finished {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if finished {
                handle = None;
            }
        }

        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if handle_key(&mut app, &mut handle, key) {
            break;
        }
    }
    Ok(())
}

fn main() {
    install_panic_hook();

    if let Err(e) = enable_raw_mode() {
        eprintln!("proxy-hunter-tui: needs a TTY ({e})");
        std::process::exit(2);
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            let _ = disable_raw_mode();
            eprintln!("proxy-hunter-tui: failed to start runtime: {e}");
            std::process::exit(2);
        }
    };
    // Enter the runtime so run_scan's tokio::spawn lands on the worker pool;
    // the UI loop itself only does non-blocking try_recv drains + 100ms polls.
    let _rt_guard = runtime.enter();

    let mut stdout = io::stdout();
    if let Err(e) = execute!(stdout, EnterAlternateScreen) {
        let _ = disable_raw_mode();
        eprintln!("proxy-hunter-tui: needs a TTY ({e})");
        std::process::exit(2);
    }

    let backend = CrosstermBackend::new(stdout);
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => {
            restore_terminal();
            eprintln!("proxy-hunter-tui: needs a TTY ({e})");
            std::process::exit(2);
        }
    };

    let result = run_loop(&mut terminal);
    restore_terminal();
    drop(_rt_guard);
    runtime.shutdown_background();
    if let Err(e) = result {
        eprintln!("proxy-hunter-tui: {e}");
        std::process::exit(1);
    }
}
