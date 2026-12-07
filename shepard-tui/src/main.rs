use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Cell, Gauge, List, ListItem, Paragraph, Row, Table, Tabs, Wrap},
    Frame, Terminal,
};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    env,
    fs::{self, File},
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

// Tokyo Night Palette
const TN_BG: Color = Color::Rgb(26, 27, 38);       // #1a1b26
const TN_SURFACE: Color = Color::Rgb(36, 40, 59);  // #24283b
const TN_FG: Color = Color::Rgb(192, 202, 245);    // #c0caf5
const TN_MUTED: Color = Color::Rgb(86, 95, 137);   // #565f89
const TN_BLUE: Color = Color::Rgb(122, 162, 247);  // #7aa2f7
const TN_CYAN: Color = Color::Rgb(125, 207, 255);  // #7dcfff
const TN_PURPLE: Color = Color::Rgb(187, 154, 247);// #bb9af7
const TN_GREEN: Color = Color::Rgb(158, 206, 106); // #9ece6a
const TN_AMBER: Color = Color::Rgb(224, 175, 104); // #e0af68
const TN_RED: Color = Color::Rgb(247, 118, 142);   // #f7768e

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Overview = 0,
    Sockets = 1,
    Logs = 2,
    Triage = 3,
}

#[derive(Clone)]
struct SocketEntry {
    proto: String,
    state: String,
    local: String,
    port: String,
    process: String,
    unexpected: bool,
}

#[derive(Default)]
struct TelemetryState {
    hostname: String,
    kernel: String,
    uptime: String,
    load_1m: f64,
    load_5m: f64,
    load_15m: f64,
    mem_used_pct: u16,
    mem_avail_mb: u64,
    root_df: String,
    failed_units: Vec<String>,
    sockets: Vec<SocketEntry>,
    auth_lines: Vec<String>,
    journal_lines: Vec<String>,
    journal_err_only: bool,
    baseline_notes: String,
    expected_ports: HashSet<String>,
    max_load_1m: f64,
    triage_input: String,
    triage_editing: bool,
    triage_output: Vec<String>,
    status_msg: String,
}

impl TelemetryState {
    fn new() -> Self {
        let mut expected_ports = HashSet::new();
        expected_ports.insert("22".to_string());

        let baseline_notes = fs::read_to_string("baseline.md")
            .or_else(|_| fs::read_to_string("baseline.md.example"))
            .unwrap_or_else(|_| {
                "No baseline.md found. Using default threshold: max_load_1m=2.0, expected_ports=[22]."
                    .to_string()
            });

        let mut state = Self {
            expected_ports,
            max_load_1m: 2.0,
            baseline_notes,
            triage_input: "/var/log/auth.log".to_string(),
            status_msg: "Ready".to_string(),
            ..Default::default()
        };
        state.refresh_all();
        state
    }

    fn refresh_all(&mut self) {
        self.refresh_system();
        self.refresh_failed_units();
        self.refresh_sockets();
        self.refresh_auth();
        self.refresh_journal();
        self.status_msg = "Telemetry refreshed".to_string();
    }

    fn refresh_system(&mut self) {
        self.hostname = run_cmd("uname", &["-n"]).unwrap_or_else(|_| "unknown".into());
        self.kernel = run_cmd("uname", &["-r"]).unwrap_or_else(|_| "unknown".into());
        self.uptime = run_cmd("uptime", &["-p"]).unwrap_or_else(|_| "n/a".into());

        if let Ok(loadavg) = fs::read_to_string("/proc/loadavg") {
            let parts: Vec<&str> = loadavg.split_whitespace().collect();
            if parts.len() >= 3 {
                self.load_1m = parts[0].parse().unwrap_or(0.0);
                self.load_5m = parts[1].parse().unwrap_or(0.0);
                self.load_15m = parts[2].parse().unwrap_or(0.0);
            }
        }

        if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
            let mut total_kb: u64 = 0;
            let mut avail_kb: u64 = 0;
            for line in meminfo.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    let num = v
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    match k.trim() {
                        "MemTotal" => total_kb = num,
                        "MemAvailable" => avail_kb = num,
                        _ => {}
                    }
                }
            }
            if total_kb > 0 {
                let used = total_kb.saturating_sub(avail_kb);
                self.mem_used_pct = ((used * 100) / total_kb).min(100) as u16;
                self.mem_avail_mb = avail_kb / 1024;
            }
        }

        self.root_df = run_cmd("df", &["-h", "/"])
            .ok()
            .and_then(|out| out.lines().nth(1).map(|s| s.to_string()))
            .unwrap_or_else(|| "n/a".into());
    }

    fn refresh_failed_units(&mut self) {
        self.failed_units.clear();
        if let Ok(out) = run_cmd(
            "systemctl",
            &["--failed", "--no-legend", "--no-pager", "--plain"],
        ) {
            for line in out.lines().filter(|l| !l.trim().is_empty()) {
                self.failed_units.push(line.trim().to_string());
            }
        }
    }

    fn refresh_sockets(&mut self) {
        self.sockets.clear();
        if let Ok(out) = run_cmd("ss", &["-tulnp"]) {
            for line in out.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 5 {
                    let local = cols[4].to_string();
                    let port = local.rsplit(':').next().unwrap_or("").to_string();
                    let process = if cols.len() >= 7 {
                        cols[6..].join(" ")
                    } else {
                        String::new()
                    };
                    let unexpected = !self.expected_ports.is_empty()
                        && !port.is_empty()
                        && !self.expected_ports.contains(&port);

                    self.sockets.push(SocketEntry {
                        proto: cols[0].to_string(),
                        state: cols[1].to_string(),
                        local,
                        port,
                        process,
                        unexpected,
                    });
                }
            }
        }
    }

    fn refresh_auth(&mut self) {
        self.auth_lines.clear();
        if let Ok(out) = run_cmd(
            "journalctl",
            &["-u", "ssh", "-u", "sshd", "-u", "sudo", "-n", "25", "--no-pager"],
        ) {
            if !out.trim().is_empty() {
                self.auth_lines = out.lines().map(String::from).collect();
                return;
            }
        }
        for fallback in ["/var/log/auth.log", "/var/log/secure"] {
            if let Ok(lines) = tail_file(Path::new(fallback), 25) {
                self.auth_lines = lines;
                return;
            }
        }
        self.auth_lines
            .push("No accessible auth journal or /var/log/auth.log found.".into());
    }

    fn refresh_journal(&mut self) {
        self.journal_lines.clear();
        let mut args = vec!["-n", "35", "--no-pager", "--output=short-iso"];
        if self.journal_err_only {
            args.extend(["-p", "3"]);
        }
        match run_cmd("journalctl", &args) {
            Ok(out) if !out.trim().is_empty() => {
                self.journal_lines = out.lines().map(String::from).collect();
            }
            Ok(_) => self.journal_lines.push("No matching journal entries.".into()),
            Err(err) => self.journal_lines.push(format!("journalctl error: {err}")),
        }
    }

    fn run_triage_target(&mut self) {
        self.triage_output.clear();
        let raw = self.triage_input.trim();
        if raw.is_empty() {
            self.triage_output.push("Enter a target path first.".into());
            return;
        }

        let expanded = if let Some(rest) = raw.strip_prefix("~/") {
            if let Ok(home) = env::var("HOME") {
                PathBuf::from(home).join(rest)
            } else {
                PathBuf::from(raw)
            }
        } else {
            PathBuf::from(raw)
        };

        let Ok(resolved) = fs::canonicalize(&expanded) else {
            self.triage_output
                .push(format!("[ERR] Path not found: {}", expanded.display()));
            return;
        };

        if !is_path_allowed(&resolved) {
            self.triage_output.push(
                "[DENIED] Path outside allowed triage roots (/tmp, /var/tmp, /var/log, $HOME)."
                    .into(),
            );
            return;
        }

        let Ok(meta) = fs::metadata(&resolved) else {
            self.triage_output
                .push(format!("[ERR] Cannot stat: {}", resolved.display()));
            return;
        };

        if !meta.is_file() {
            self.triage_output
                .push(format!("[ERR] Not a regular file: {}", resolved.display()));
            return;
        }

        self.triage_output
            .push(format!("Target : {}", resolved.display()));
        self.triage_output
            .push(format!("Size   : {} bytes", meta.len()));

        if let Ok(hash) = sha256_file(&resolved) {
            self.triage_output.push(format!("SHA256 : {hash}"));
        }

        let ext = resolved
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_lowercase();

        self.triage_output.push(String::new());
        if matches!(ext.as_str(), "pcap" | "pcapng" | "cap") {
            self.triage_output
                .push("--- PCAP Summary (tcpdump -nn -r) ---".into());
            match run_cmd("tcpdump", &["-nn", "-c", "25", "-r", &resolved.to_string_lossy()]) {
                Ok(out) => self.triage_output.extend(out.lines().map(String::from)),
                Err(e) => self.triage_output.push(format!("[ERR] tcpdump: {e}")),
            }
        } else {
            self.triage_output
                .push("--- Tail Preview (last 20 lines) ---".into());
            match tail_file(&resolved, 20) {
                Ok(lines) => self.triage_output.extend(lines),
                Err(e) => self.triage_output.push(format!("[ERR] Read failed: {e}")),
            }
        }
    }
}

fn run_cmd(bin: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("{bin}: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

fn is_path_allowed(resolved: &Path) -> bool {
    let mut roots = vec![
        PathBuf::from("/tmp"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/var/log"),
    ];
    if let Ok(home) = env::var("HOME") {
        roots.push(PathBuf::from(home));
    }
    roots
        .into_iter()
        .filter_map(|r| fs::canonicalize(r).ok())
        .any(|root| resolved == root || resolved.starts_with(&root))
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn tail_file(path: &Path, max_lines: usize) -> io::Result<Vec<String>> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let all: Vec<String> = reader.lines().map_while(Result::ok).collect();
    let start = all.len().saturating_sub(max_lines);
    Ok(all[start..].to_vec())
}

fn main() -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_app(&mut terminal);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn run_app(terminal: &mut Terminal<CrosstermBackend<io::Stdout>>) -> io::Result<()> {
    let mut state = TelemetryState::new();
    let mut tab = ActiveTab::Overview;
    let mut last_tick = Instant::now();

    loop {
        terminal.draw(|f| draw_ui(f, &state, tab))?;

        if event::poll(Duration::from_millis(200))? {
            if let Event::Key(key) = event::read()? {
                if key.kind != KeyEventKind::Press {
                    continue;
                }
                if state.triage_editing {
                    match key.code {
                        KeyCode::Enter => {
                            state.triage_editing = false;
                            state.run_triage_target();
                        }
                        KeyCode::Esc => state.triage_editing = false,
                        KeyCode::Backspace => {
                            state.triage_input.pop();
                        }
                        KeyCode::Char(c) => state.triage_input.push(c),
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') => return Ok(()),
                    KeyCode::Char('1') => tab = ActiveTab::Overview,
                    KeyCode::Char('2') => tab = ActiveTab::Sockets,
                    KeyCode::Char('3') => tab = ActiveTab::Logs,
                    KeyCode::Char('4') => tab = ActiveTab::Triage,
                    KeyCode::Tab => {
                        tab = match tab {
                            ActiveTab::Overview => ActiveTab::Sockets,
                            ActiveTab::Sockets => ActiveTab::Logs,
                            ActiveTab::Logs => ActiveTab::Triage,
                            ActiveTab::Triage => ActiveTab::Overview,
                        };
                    }
                    KeyCode::Char('r') => state.refresh_all(),
                    KeyCode::Char('e') if tab == ActiveTab::Logs => {
                        state.journal_err_only = !state.journal_err_only;
                        state.refresh_journal();
                    }
                    KeyCode::Char('i') | KeyCode::Enter if tab == ActiveTab::Triage => {
                        state.triage_editing = true;
                    }
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= Duration::from_secs(3) && !state.triage_editing {
            state.refresh_system();
            state.refresh_failed_units();
            state.refresh_sockets();
            last_tick = Instant::now();
        }
    }
}

fn styled_block<'a>(title: &'a str, border_color: Color) -> Block<'a> {
    Block::default()
        .title(Span::styled(
            format!(" {title} "),
            Style::default().fg(border_color).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .style(Style::default().bg(TN_BG).fg(TN_FG))
}

fn draw_ui(f: &mut Frame, state: &TelemetryState, tab: ActiveTab) {
    let root = f.area();
    f.render_widget(Block::default().style(Style::default().bg(TN_BG)), root);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(root);

    let titles = ["[1] Overview", "[2] Sockets", "[3] Auth & Journal", "[4] File & Log Triage"]
        .iter()
        .map(|t| Line::from(Span::styled(*t, Style::default().fg(TN_FG))))
        .collect::<Vec<_>>();

    let header = Tabs::new(titles)
        .block(styled_block("SHEPARD // COMMAND CENTER", TN_BLUE))
        .select(tab as usize)
        .style(Style::default().bg(TN_SURFACE).fg(TN_MUTED))
        .highlight_style(
            Style::default()
                .fg(TN_CYAN)
                .bg(TN_BG)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(header, chunks[0]);

    match tab {
        ActiveTab::Overview => draw_overview(f, chunks[1], state),
        ActiveTab::Sockets => draw_sockets(f, chunks[1], state),
        ActiveTab::Logs => draw_logs(f, chunks[1], state),
        ActiveTab::Triage => draw_triage(f, chunks[1], state),
    }

    let help = match tab {
        ActiveTab::Logs => "[1-4/Tab] View  [e] Toggle Err-Only  [r] Refresh  [q] Quit",
        ActiveTab::Triage => "[1-4/Tab] View  [Enter/i] Edit Path  [r] Refresh  [q] Quit",
        _ => "[1-4/Tab] View  [r] Refresh  [q] Quit",
    };
    let footer = Paragraph::new(Line::from(vec![
        Span::styled(format!(" {help}"), Style::default().fg(TN_MUTED)),
        Span::styled(
            format!("   |   {} ({})", state.hostname, state.status_msg),
            Style::default().fg(TN_PURPLE),
        ),
    ]))
    .style(Style::default().bg(TN_SURFACE));
    f.render_widget(footer, chunks[2]);
}

fn draw_overview(f: &mut Frame, area: Rect, state: &TelemetryState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(area);

    let left = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(3),
            Constraint::Min(6),
        ])
        .split(cols[0]);

    let load_color = if state.load_1m > state.max_load_1m {
        TN_RED
    } else {
        TN_GREEN
    };
    let sys_lines = vec![
        Line::from(vec![
            Span::styled("Host   : ", Style::default().fg(TN_MUTED)),
            Span::styled(&state.hostname, Style::default().fg(TN_CYAN)),
            Span::styled("   Kernel: ", Style::default().fg(TN_MUTED)),
            Span::raw(&state.kernel),
        ]),
        Line::from(vec![
            Span::styled("Uptime : ", Style::default().fg(TN_MUTED)),
            Span::raw(&state.uptime),
        ]),
        Line::from(vec![
            Span::styled("Load   : ", Style::default().fg(TN_MUTED)),
            Span::styled(
                format!("{:.2} / {:.2} / {:.2}", state.load_1m, state.load_5m, state.load_15m),
                Style::default().fg(load_color).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("  (max {:.1})", state.max_load_1m),
                Style::default().fg(TN_MUTED),
            ),
        ]),
        Line::from(vec![
            Span::styled("Root FS: ", Style::default().fg(TN_MUTED)),
            Span::raw(&state.root_df),
        ]),
    ];
    f.render_widget(
        Paragraph::new(sys_lines).block(styled_block("System Summary", TN_BLUE)),
        left[0],
    );

    let mem_color = if state.mem_used_pct >= 85 {
        TN_RED
    } else if state.mem_used_pct >= 70 {
        TN_AMBER
    } else {
        TN_GREEN
    };
    let gauge = Gauge::default()
        .block(styled_block("Memory Usage", TN_PURPLE))
        .gauge_style(Style::default().fg(mem_color).bg(TN_SURFACE))
        .percent(state.mem_used_pct)
        .label(format!("{}% used ({} MB free)", state.mem_used_pct, state.mem_avail_mb));
    f.render_widget(gauge, left[1]);

    let unexpected_count = state.sockets.iter().filter(|s| s.unexpected).count();
    let drift_lines = vec![
        Line::from(vec![
            Span::styled("Load Drift       : ", Style::default().fg(TN_MUTED)),
            if state.load_1m > state.max_load_1m {
                Span::styled("ALERT (above threshold)", Style::default().fg(TN_RED))
            } else {
                Span::styled("OK", Style::default().fg(TN_GREEN))
            },
        ]),
        Line::from(vec![
            Span::styled("Unexpected Ports : ", Style::default().fg(TN_MUTED)),
            if unexpected_count > 0 {
                Span::styled(
                    format!("{unexpected_count} outside allowlist"),
                    Style::default().fg(TN_AMBER),
                )
            } else {
                Span::styled("0", Style::default().fg(TN_GREEN))
            },
        ]),
        Line::from(""),
        Line::from(Span::styled("Baseline Notes:", Style::default().fg(TN_CYAN))),
        Line::from(state.baseline_notes.as_str()),
    ];
    f.render_widget(
        Paragraph::new(drift_lines)
            .wrap(Wrap { trim: true })
            .block(styled_block("Baseline Drift & Posture", TN_CYAN)),
        left[2],
    );

    let unit_items: Vec<ListItem> = if state.failed_units.is_empty() {
        vec![ListItem::new(Span::styled(
            "[OK] 0 failed systemd units",
            Style::default().fg(TN_GREEN),
        ))]
    } else {
        state
            .failed_units
            .iter()
            .map(|u| ListItem::new(Span::styled(u, Style::default().fg(TN_RED))))
            .collect()
    };
    let border = if state.failed_units.is_empty() {
        TN_GREEN
    } else {
        TN_RED
    };
    f.render_widget(
        List::new(unit_items).block(styled_block("Systemd Failed Units", border)),
        cols[1],
    );
}

fn draw_sockets(f: &mut Frame, area: Rect, state: &TelemetryState) {
    let rows: Vec<Row> = state
        .sockets
        .iter()
        .map(|s| {
            let style = if s.unexpected {
                Style::default().fg(TN_AMBER)
            } else {
                Style::default().fg(TN_FG)
            };
            let flag = if s.unexpected { "DRIFT" } else { "OK" };
            Row::new(vec![
                Cell::from(flag),
                Cell::from(s.proto.as_str()),
                Cell::from(s.state.as_str()),
                Cell::from(s.local.as_str()),
                Cell::from(s.port.as_str()),
                Cell::from(s.process.as_str()),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(7),
            Constraint::Length(7),
            Constraint::Length(10),
            Constraint::Length(24),
            Constraint::Length(8),
            Constraint::Min(20),
        ],
    )
    .header(
        Row::new(["Status", "Proto", "State", "Local Address", "Port", "Process"]).style(
            Style::default()
                .fg(TN_CYAN)
                .bg(TN_SURFACE)
                .add_modifier(Modifier::BOLD),
        ),
    )
    .block(styled_block("Listening Sockets (ss -tulnp)", TN_BLUE));
    f.render_widget(table, area);
}

fn draw_logs(f: &mut Frame, area: Rect, state: &TelemetryState) {
    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(area);

    let auth_items: Vec<ListItem> = state
        .auth_lines
        .iter()
        .map(|l| ListItem::new(Span::raw(l)))
        .collect();
    f.render_widget(
        List::new(auth_items).block(styled_block("Recent Auth & Sudo Events", TN_PURPLE)),
        panes[0],
    );

    let j_title = if state.journal_err_only {
        "Systemd Journal (Priority <= err)"
    } else {
        "Systemd Journal (All Recent)"
    };
    let j_items: Vec<ListItem> = state
        .journal_lines
        .iter()
        .map(|l| {
            let color = if l.contains("ERR") || l.contains("error") || l.contains("Failed") {
                TN_RED
            } else if l.contains("WARN") || l.contains("warn") {
                TN_AMBER
            } else {
                TN_FG
            };
            ListItem::new(Span::styled(l, Style::default().fg(color)))
        })
        .collect();
    f.render_widget(
        List::new(j_items).block(styled_block(j_title, TN_CYAN)),
        panes[1],
    );
}

fn draw_triage(f: &mut Frame, area: Rect, state: &TelemetryState) {
    let panes = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);

    let input_border = if state.triage_editing { TN_AMBER } else { TN_BLUE };
    let prompt_label = if state.triage_editing {
        "Target Path (typing - Enter to run, Esc to cancel)"
    } else {
        "Target Path (press Enter or i to edit)"
    };
    let input = Paragraph::new(state.triage_input.as_str())
        .style(Style::default().fg(TN_CYAN).bg(TN_SURFACE))
        .block(styled_block(prompt_label, input_border));
    f.render_widget(input, panes[0]);

    let out_lines: Vec<Line> = if state.triage_output.is_empty() {
        vec![Line::from(Span::styled(
            "Press Enter to edit path, then Enter again to hash (SHA-256) and inspect.",
            Style::default().fg(TN_MUTED),
        ))]
    } else {
        state
            .triage_output
            .iter()
            .map(|l| Line::from(l.as_str()))
            .collect()
    };
    f.render_widget(
        Paragraph::new(out_lines)
            .wrap(Wrap { trim: false })
            .block(styled_block("File Hash & Log / PCAP Triage Output", TN_GREEN)),
        panes[1],
    );
}
