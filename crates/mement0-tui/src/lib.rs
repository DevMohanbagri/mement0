use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use crossterm::cursor::Show;
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use crossterm::ExecutableCommand;
use mement0_core::{
    format_bytes, format_duration, format_relative_time, CommandDetail, CommandRecord, Config,
    SearchFilter, TxOpType, TxState,
};
use mement0_daemon::DaemonClient;
use mement0_store::Store;
use mement0_trace::{redo_transaction, undo_transaction, RollbackOpts};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap};
use ratatui::{Frame, Terminal};
use similar::{ChangeTag, TextDiff};
use std::io::{self, IsTerminal, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use std::time::{Duration, Instant};

const MAX_OSC52_B64_BYTES: usize = 74_994;
const CLIPBOARD_TIMEOUT: Duration = Duration::from_secs(1);

static TUI_ACTIVE: AtomicBool = AtomicBool::new(false);
static PANIC_HOOK_ONCE: Once = Once::new();

/// Sanitize untrusted strings before writing them to a terminal or TUI widget.
/// Replaces C0/C1 control characters (keeping `\n`/`\t` only when `allow_newlines` is true)
/// and Unicode bidirectional override/isolate characters with safe visible escapes.
pub fn sanitize_for_terminal(s: &str, allow_newlines: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let code = c as u32;
        if allow_newlines && (c == '\n' || c == '\t') {
            out.push(c);
        } else if code <= 0x1f || (0x7f..=0x9f).contains(&code) {
            out.push_str(&format!("\\x{:02x}", code));
        } else if matches!(
            code,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        ) {
            out.push_str(&format!("\\u{{{:04x}}}", code));
        } else {
            out.push(c);
        }
    }
    out
}

/// Format a UUIDv7 (or arbitrary UTF-8) transaction ID safely as a disambiguated prefix.
/// UUIDv7 has format `xxxxxxxx-xxxx-7xxx-yxxx-xxxxxxxxxxxx`, where sub-ms random bits start at
/// char 15, so taking 18 chars keeps the full timestamp + version + random bits while staying
/// directly usable as a prefix for `mement0 undo <prefix>`.
pub fn short_tx_id(tx_id: &str) -> String {
    tx_id.chars().take(18).collect()
}

fn restore_terminal() {
    let _ = disable_raw_mode();
    let mut stdout = io::stdout();
    let _ = stdout.execute(LeaveAlternateScreen);
    let _ = stdout.execute(Show);
    let _ = stdout.flush();
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> Result<Self> {
        PANIC_HOOK_ONCE.call_once(|| {
            let prev = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
                    restore_terminal();
                }
                prev(info);
            }));
        });

        enable_raw_mode()?;
        TUI_ACTIVE.store(true, Ordering::SeqCst);
        let mut stdout = io::stdout();
        if let Err(e) = stdout.execute(EnterAlternateScreen) {
            if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
                restore_terminal();
            }
            return Err(e.into());
        }
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if TUI_ACTIVE.swap(false, Ordering::SeqCst) {
            restore_terminal();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailTab {
    Output,
    FileDiff,
    Info,
}

impl DetailTab {
    fn index(self) -> usize {
        match self {
            DetailTab::Output => 0,
            DetailTab::FileDiff => 1,
            DetailTab::Info => 2,
        }
    }

    fn next(self) -> Self {
        match self {
            DetailTab::Output => DetailTab::FileDiff,
            DetailTab::FileDiff => DetailTab::Info,
            DetailTab::Info => DetailTab::Output,
        }
    }
}

#[derive(Debug, Clone)]
enum PendingConfirm {
    Undo {
        tx_id: String,
        files_count: usize,
        cmd_text: String,
    },
    Redo {
        tx_id: String,
        files_count: usize,
        cmd_text: String,
    },
}

struct App {
    cfg: Config,
    client: DaemonClient,
    query: String,
    cwd_prefix: Option<String>,
    limit: usize,
    searching: bool,
    failed_only: bool,
    changes_only: bool,
    results: Vec<CommandRecord>,
    list_state: ListState,
    selected_detail: Option<CommandDetail>,
    detail_diff_lines: Vec<Line<'static>>,
    detail_diff_loaded: bool,
    tab: DetailTab,
    scroll: u16,
    pending_confirm: Option<PendingConfirm>,
    status_msg: String,
}

impl App {
    fn new(
        cfg: Config,
        initial_query: Option<String>,
        cwd_prefix: Option<String>,
        failed_only: bool,
        changes_only: bool,
        limit: usize,
    ) -> Self {
        let client = DaemonClient::new(cfg.clone());
        let mut app = Self {
            cfg,
            client,
            query: initial_query.unwrap_or_default(),
            cwd_prefix,
            limit: limit.max(1),
            searching: false,
            failed_only,
            changes_only,
            results: Vec::new(),
            list_state: ListState::default(),
            selected_detail: None,
            detail_diff_lines: Vec::new(),
            detail_diff_loaded: false,
            tab: DetailTab::Output,
            scroll: 0,
            pending_confirm: None,
            status_msg:
                "Ready — press / to search, Tab to switch pane, y to copy, u/r to undo/redo".into(),
        };
        app.refresh_results();
        app
    }

    fn refresh_results(&mut self) {
        let filter = SearchFilter {
            query: if self.query.trim().is_empty() {
                None
            } else {
                Some(self.query.clone())
            },
            cwd_prefix: self.cwd_prefix.clone(),
            failed_only: self.failed_only,
            with_changes_only: self.changes_only,
            limit: self.limit,
        };
        match self.client.search_commands(filter) {
            Ok(rows) => {
                self.results = rows;
                if self.results.is_empty() {
                    self.list_state.select(None);
                    self.selected_detail = None;
                    self.detail_diff_lines.clear();
                    self.detail_diff_loaded = false;
                } else {
                    let idx = self
                        .list_state
                        .selected()
                        .unwrap_or(0)
                        .min(self.results.len() - 1);
                    self.list_state.select(Some(idx));
                    self.load_selected_detail();
                }
            }
            Err(e) => {
                self.status_msg = format!(
                    "Search error: {}",
                    sanitize_for_terminal(&e.to_string(), false)
                );
            }
        }
    }

    fn load_selected_detail(&mut self) {
        self.scroll = 0;
        self.detail_diff_lines.clear();
        self.detail_diff_loaded = false;
        let Some(idx) = self.list_state.selected() else {
            self.selected_detail = None;
            return;
        };
        let Some(rec) = self.results.get(idx) else {
            self.selected_detail = None;
            return;
        };
        match self.client.get_command_detail(rec.cmd_id) {
            Ok(detail) => {
                self.selected_detail = detail;
                if self.tab == DetailTab::FileDiff {
                    self.ensure_diff_loaded();
                }
            }
            Err(e) => {
                self.selected_detail = None;
                self.status_msg = format!(
                    "Detail load error: {}",
                    sanitize_for_terminal(&e.to_string(), false)
                );
            }
        }
    }

    fn ensure_diff_loaded(&mut self) {
        if self.detail_diff_loaded {
            return;
        }
        self.detail_diff_lines.clear();
        if let Some(ref d) = self.selected_detail {
            self.detail_diff_lines = build_tx_diff_lines(&self.cfg, d);
        }
        self.detail_diff_loaded = true;
    }

    fn set_tab(&mut self, tab: DetailTab) {
        self.tab = tab;
        self.scroll = 0;
        if self.tab == DetailTab::FileDiff {
            self.ensure_diff_loaded();
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.results.is_empty() {
            return;
        }
        let cur = self.list_state.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, (self.results.len() - 1) as isize) as usize;
        if Some(next) != self.list_state.selected() {
            self.list_state.select(Some(next));
            self.load_selected_detail();
        }
    }

    fn copy_selected_output(&mut self) {
        let Some(ref d) = self.selected_detail else {
            self.status_msg = "Nothing selected to copy".into();
            return;
        };
        let text = if d.clean_output.is_empty() {
            &d.record.cmd_text
        } else {
            &d.clean_output
        };
        match copy_to_clipboard(text) {
            Ok(()) => {
                self.status_msg =
                    format!("Copied {} to clipboard", format_bytes(text.len() as u64));
            }
            Err(e) => {
                self.status_msg = format!(
                    "Copy failed: {}",
                    sanitize_for_terminal(&e.to_string(), false)
                );
            }
        }
    }

    fn request_undo(&mut self) {
        let Some(ref d) = self.selected_detail else {
            return;
        };
        let Some(ref tx) = d.transaction else {
            self.status_msg = "Selected command has no tracked filesystem transaction".into();
            return;
        };
        self.pending_confirm = Some(PendingConfirm::Undo {
            tx_id: tx.tx_id.clone(),
            files_count: tx.files_count as usize,
            cmd_text: d.record.cmd_text.clone(),
        });
    }

    fn request_redo(&mut self) {
        let Some(ref d) = self.selected_detail else {
            return;
        };
        let Some(ref tx) = d.transaction else {
            self.status_msg = "Selected command has no tracked filesystem transaction".into();
            return;
        };
        self.pending_confirm = Some(PendingConfirm::Redo {
            tx_id: tx.tx_id.clone(),
            files_count: tx.files_count as usize,
            cmd_text: d.record.cmd_text.clone(),
        });
    }

    fn execute_confirmed(&mut self, action: PendingConfirm) {
        match action {
            PendingConfirm::Undo { tx_id, .. } => {
                let short = short_tx_id(&tx_id);
                match Store::open(&self.cfg)
                    .and_then(|s| undo_transaction(&s, &tx_id, &RollbackOpts::default()))
                {
                    Ok(report) if !report.conflicts.is_empty() => {
                        self.status_msg = format!(
                            "Undo blocked by {} drift conflict(s) (use `undo --force {}`)",
                            report.conflicts.len(),
                            short
                        );
                    }
                    Ok(report) => {
                        self.status_msg =
                            format!("Undid tx {} ({} actions)", short, report.actions.len());
                        self.refresh_results();
                    }
                    Err(e) => {
                        self.status_msg = format!(
                            "Undo failed: {}",
                            sanitize_for_terminal(&e.to_string(), false)
                        );
                    }
                }
            }
            PendingConfirm::Redo { tx_id, .. } => {
                let short = short_tx_id(&tx_id);
                match Store::open(&self.cfg)
                    .and_then(|s| redo_transaction(&s, &tx_id, &RollbackOpts::default()))
                {
                    Ok(report) if !report.conflicts.is_empty() => {
                        self.status_msg = format!(
                            "Redo blocked by {} drift conflict(s)",
                            report.conflicts.len()
                        );
                    }
                    Ok(report) => {
                        self.status_msg =
                            format!("Redid tx {} ({} actions)", short, report.actions.len());
                        self.refresh_results();
                    }
                    Err(e) => {
                        self.status_msg = format!(
                            "Redo failed: {}",
                            sanitize_for_terminal(&e.to_string(), false)
                        );
                    }
                }
            }
        }
    }
}

pub fn run_recall_tui(
    cfg: Config,
    initial_query: Option<String>,
    cwd_prefix: Option<String>,
    failed_only: bool,
    changes_only: bool,
    limit: usize,
) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!("mement0 recall TUI requires an interactive terminal (use --plain for non-interactive output)");
    }

    let _guard = TerminalGuard::enter()?;
    let stdout = io::stdout();
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(
        cfg,
        initial_query,
        cwd_prefix,
        failed_only,
        changes_only,
        limit,
    );
    run_event_loop(&mut terminal, &mut app)
}

fn is_plain_key(modifiers: KeyModifiers) -> bool {
    !modifiers.intersects(
        KeyModifiers::CONTROL
            | KeyModifiers::ALT
            | KeyModifiers::SUPER
            | KeyModifiers::HYPER
            | KeyModifiers::META,
    )
}

fn run_event_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> Result<()> {
    let mut dirty = true;
    loop {
        if dirty {
            terminal.draw(|f| draw_ui(f, app))?;
            dirty = false;
        }

        if event::poll(Duration::from_millis(250))? {
            match event::read()? {
                Event::Resize(_, _) => {
                    dirty = true;
                }
                Event::Key(key) => {
                    if key.kind != KeyEventKind::Press {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && key.code == KeyCode::Char('c')
                    {
                        break;
                    }

                    let plain = is_plain_key(key.modifiers);

                    if let Some(pending) = app.pending_confirm.take() {
                        if plain && key.code == KeyCode::Char('y') {
                            app.execute_confirmed(pending);
                        } else {
                            app.status_msg = "Cancelled.".into();
                        }
                        dirty = true;
                        continue;
                    }

                    if app.searching {
                        match key.code {
                            KeyCode::Esc | KeyCode::Enter => {
                                app.searching = false;
                                dirty = true;
                            }
                            KeyCode::Backspace => {
                                app.query.pop();
                                app.refresh_results();
                                dirty = true;
                            }
                            KeyCode::Char(c) if plain => {
                                app.query.push(c);
                                app.refresh_results();
                                dirty = true;
                            }
                            _ => {}
                        }
                        continue;
                    }

                    match key.code {
                        KeyCode::Esc => break,
                        KeyCode::Char('q') if plain => break,
                        KeyCode::Char('/') if plain => {
                            app.searching = true;
                            app.status_msg =
                                "Type to search full terminal output (Enter/Esc to finish)".into();
                            dirty = true;
                        }
                        KeyCode::Down => {
                            app.move_selection(1);
                            dirty = true;
                        }
                        KeyCode::Char('j') if plain => {
                            app.move_selection(1);
                            dirty = true;
                        }
                        KeyCode::Up => {
                            app.move_selection(-1);
                            dirty = true;
                        }
                        KeyCode::Char('k') if plain => {
                            app.move_selection(-1);
                            dirty = true;
                        }
                        KeyCode::PageDown => {
                            app.scroll = app.scroll.saturating_add(10);
                            dirty = true;
                        }
                        KeyCode::Char('J') if plain => {
                            app.scroll = app.scroll.saturating_add(10);
                            dirty = true;
                        }
                        KeyCode::PageUp => {
                            app.scroll = app.scroll.saturating_sub(10);
                            dirty = true;
                        }
                        KeyCode::Char('K') if plain => {
                            app.scroll = app.scroll.saturating_sub(10);
                            dirty = true;
                        }
                        KeyCode::Tab => {
                            app.set_tab(app.tab.next());
                            dirty = true;
                        }
                        KeyCode::Char('1') if plain => {
                            app.set_tab(DetailTab::Output);
                            dirty = true;
                        }
                        KeyCode::Char('2') if plain => {
                            app.set_tab(DetailTab::FileDiff);
                            dirty = true;
                        }
                        KeyCode::Char('3') if plain => {
                            app.set_tab(DetailTab::Info);
                            dirty = true;
                        }
                        KeyCode::Char('f') if plain => {
                            app.failed_only = !app.failed_only;
                            app.refresh_results();
                            dirty = true;
                        }
                        KeyCode::Char('c') if plain => {
                            app.changes_only = !app.changes_only;
                            app.refresh_results();
                            dirty = true;
                        }
                        KeyCode::Char('y') if plain => {
                            app.copy_selected_output();
                            dirty = true;
                        }
                        KeyCode::Char('u') if plain => {
                            app.request_undo();
                            dirty = true;
                        }
                        KeyCode::Char('r') if plain => {
                            app.request_redo();
                            dirty = true;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
    Ok(())
}

fn centered_rect(percent_x: u16, height: u16, area: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(1),
            Constraint::Length(height.min(area.height)),
            Constraint::Min(1),
        ])
        .split(area);
    let horiz = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1]);
    horiz[1]
}

fn draw_ui(f: &mut Frame<'_>, app: &mut App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(f.area());

    // 1. Search header bar
    let mut filter_tags = Vec::new();
    if app.failed_only {
        filter_tags.push("[FAILED]");
    }
    if app.changes_only {
        filter_tags.push("[FS CHANGES]");
    }
    let search_title = if app.searching {
        " mement0 recall — SEARCHING (Enter/Esc) "
    } else {
        " mement0 recall — Press / to search "
    };
    let search_text = format!(
        "> {}{}   ({} hits) {}",
        sanitize_for_terminal(&app.query, false),
        if app.searching { "_" } else { "" },
        app.results.len(),
        filter_tags.join(" ")
    );
    let search_bar = Paragraph::new(search_text).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(if app.searching {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::DarkGray)
            })
            .title(search_title),
    );
    f.render_widget(search_bar, chunks[0]);

    // 2. Main split: Timeline (left) | Detail (right)
    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(chunks[1]);

    let items: Vec<ListItem> = app
        .results
        .iter()
        .map(|cmd| {
            let (badge, badge_style) = match cmd.exit_code {
                Some(0) => ("✓", Style::default().fg(Color::Green)),
                Some(_) => ("✗", Style::default().fg(Color::Red)),
                None => ("·", Style::default().fg(Color::DarkGray)),
            };
            let rel = format_relative_time(cmd.started_at);
            let mut spans = vec![
                Span::styled(format!("{} ", badge), badge_style),
                Span::styled(format!("{:>8} ", rel), Style::default().fg(Color::DarkGray)),
                Span::raw(sanitize_for_terminal(&cmd.cmd_text, false)),
            ];
            if let Some(n) = cmd.tx_files_count {
                let (tag, col) = match cmd.tx_state {
                    Some(TxState::Reverted) => (format!(" [reverted {}]", n), Color::Magenta),
                    _ => (format!(" [Δ {}]", n), Color::Yellow),
                };
                spans.push(Span::styled(tag, Style::default().fg(col)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Unified Timeline "),
        )
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(40, 50, 70))
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(list, body[0], &mut app.list_state);

    // Right pane: Tabs + Content
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(4)])
        .split(body[1]);

    let titles = vec!["1: Output", "2: File Diff", "3: Info"];
    let tabs = Tabs::new(titles)
        .block(Block::default().borders(Borders::ALL).title(" Inspector "))
        .select(app.tab.index())
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    f.render_widget(tabs, right[0]);

    let detail_widget = match (&app.selected_detail, app.tab) {
        (None, _) => Paragraph::new(
            "No command selected.\n\nStart a session with `mement0 session` (or `eval \"$(mement0 init zsh)\"`) to record history.",
        )
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL)),
        (Some(detail), DetailTab::Output) => {
            let mut content = String::new();
            if detail.record.had_alt_screen {
                content.push_str("[Full-screen alt-screen TUI output suppressed]\n\n");
            }
            if detail.record.truncated {
                content.push_str("[Output exceeded capture cap; head + tail preserved]\n\n");
            }
            if detail.clean_output.is_empty() {
                content.push_str("(no captured stdout/stderr)");
            } else {
                content.push_str(&sanitize_for_terminal(&detail.clean_output, true));
            }
            Paragraph::new(content)
                .scroll((app.scroll, 0))
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL))
        }
        (Some(_), DetailTab::FileDiff) => {
            let lines = if app.detail_diff_lines.is_empty() {
                vec![Line::from(
                    "No tracked filesystem transaction linked to this command.",
                )]
            } else {
                app.detail_diff_lines.clone()
            };
            Paragraph::new(lines)
                .scroll((app.scroll, 0))
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL))
        }
        (Some(detail), DetailTab::Info) => {
            let r = &detail.record;
            let mut lines = vec![
                Line::from(format!("Command ID : {}", r.cmd_id)),
                Line::from(format!(
                    "Command    : {}",
                    sanitize_for_terminal(&r.cmd_text, false)
                )),
                Line::from(format!(
                    "Directory  : {}",
                    sanitize_for_terminal(&r.cwd, false)
                )),
                Line::from(format!(
                    "Exit Code  : {}",
                    r.exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "unknown".into())
                )),
                Line::from(format!(
                    "Duration   : {}",
                    r.duration_ms
                        .map(format_duration)
                        .unwrap_or_else(|| "-".into())
                )),
                Line::from(format!("Raw Output : {}", format_bytes(r.bytes_raw))),
                Line::from(format!(
                    "Session    : {}",
                    sanitize_for_terminal(&r.session_id, false)
                )),
                Line::from(format!(
                    "Flags      : alt_screen={}, truncated={}",
                    r.had_alt_screen, r.truncated
                )),
            ];
            if let Some(ref tx) = detail.transaction {
                lines.push(Line::from(""));
                lines.push(Line::from(format!(
                    "Tx ID      : {}",
                    sanitize_for_terminal(&tx.tx_id, false)
                )));
                lines.push(Line::from(format!("Tx Backend : {}", tx.backend.as_str())));
                lines.push(Line::from(format!("Tx State   : {}", tx.state.as_str())));
                lines.push(Line::from(format!("Files      : {}", tx.files_count)));
                lines.push(Line::from(format!(
                    "Saved CAS  : {}",
                    format_bytes(tx.bytes_saved)
                )));
            }
            Paragraph::new(lines)
                .scroll((app.scroll, 0))
                .wrap(Wrap { trim: false })
                .block(Block::default().borders(Borders::ALL))
        }
    };
    f.render_widget(detail_widget, right[1]);

    // 3. Footer status + key hints
    let footer = Paragraph::new(vec![
        Line::from(Span::styled(
            sanitize_for_terminal(&app.status_msg, false),
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            "[/] Search  [j/k] Select  [J/K] Scroll  [Tab] Pane  [y] Copy  [u] Undo  [r] Redo  [f] Failed  [c] Changes  [q] Quit",
            Style::default().fg(Color::DarkGray),
        )),
    ]);
    f.render_widget(footer, chunks[2]);

    // 4. Confirmation modal for destructive Undo/Redo actions
    if let Some(ref pending) = app.pending_confirm {
        let (verb, tx_id, files_count, cmd_text) = match pending {
            PendingConfirm::Undo {
                tx_id,
                files_count,
                cmd_text,
            } => ("Undo", tx_id, *files_count, cmd_text),
            PendingConfirm::Redo {
                tx_id,
                files_count,
                cmd_text,
            } => ("Redo", tx_id, *files_count, cmd_text),
        };
        let popup_area = centered_rect(64, 7, f.area());
        f.render_widget(Clear, popup_area);
        let msg = vec![
            Line::from(Span::styled(
                format!(
                    "Press 'y' to confirm {} of {} ({} files), any other key to cancel",
                    verb,
                    sanitize_for_terminal(&short_tx_id(tx_id), false),
                    files_count
                ),
                Style::default()
                    .fg(Color::Yellow)
                    .add_modifier(Modifier::BOLD),
            )),
            Line::from(""),
            Line::from(format!(
                "Command: {}",
                sanitize_for_terminal(cmd_text, false)
            )),
        ];
        let modal = Paragraph::new(msg).wrap(Wrap { trim: false }).block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Yellow))
                .title(format!(" Confirm {} ", verb)),
        );
        f.render_widget(modal, popup_area);
    }
}

fn build_tx_diff_lines(cfg: &Config, detail: &CommandDetail) -> Vec<Line<'static>> {
    let Some(ref tx) = detail.transaction else {
        return Vec::new();
    };
    let mut lines = vec![Line::from(Span::styled(
        format!(
            "Transaction {} [{} | {} | {} ops]",
            sanitize_for_terminal(&short_tx_id(&tx.tx_id), false),
            tx.backend.as_str(),
            tx.state.as_str(),
            detail.ops.len()
        ),
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    ))];
    lines.push(Line::from(""));

    let store = Store::open(cfg).ok();

    for op in &detail.ops {
        let (sym, color) = match op.op_type {
            TxOpType::Create | TxOpType::Mkdir => ("+", Color::Green),
            TxOpType::Delete | TxOpType::Rmdir => ("-", Color::Red),
            _ => ("~", Color::Yellow),
        };
        let safe_path = sanitize_for_terminal(&op.path, false);
        let label = match &op.old_path {
            Some(old) => format!(
                "{} {} {} -> {}",
                sym,
                op.op_type.as_str(),
                sanitize_for_terminal(old, false),
                safe_path
            ),
            None => format!("{} {} {}", sym, op.op_type.as_str(), safe_path),
        };
        lines.push(Line::from(Span::styled(label, Style::default().fg(color))));

        if let Some(ref s) = store {
            if matches!(
                op.op_type,
                TxOpType::Modify | TxOpType::Create | TxOpType::Delete
            ) {
                let old_bytes = op
                    .pre_blob_hash
                    .as_deref()
                    .and_then(|h| s.read_blob_by_hash(h).ok())
                    .unwrap_or_default();
                let new_bytes = op
                    .post_blob_hash
                    .as_deref()
                    .and_then(|h| s.read_blob_by_hash(h).ok())
                    .unwrap_or_default();

                if old_bytes.len() <= 256 * 1024
                    && new_bytes.len() <= 256 * 1024
                    && !old_bytes[..old_bytes.len().min(4096)].contains(&0)
                    && !new_bytes[..new_bytes.len().min(4096)].contains(&0)
                {
                    let old_s = String::from_utf8_lossy(&old_bytes);
                    let new_s = String::from_utf8_lossy(&new_bytes);
                    let diff = TextDiff::from_lines(old_s.as_ref(), new_s.as_ref());
                    for group in diff.grouped_ops(2) {
                        for d_op in group {
                            for ch in diff.iter_changes(&d_op) {
                                let (prefix, c) = match ch.tag() {
                                    ChangeTag::Delete => ("-", Color::Red),
                                    ChangeTag::Insert => ("+", Color::Green),
                                    ChangeTag::Equal => (" ", Color::DarkGray),
                                };
                                let txt =
                                    sanitize_for_terminal(ch.value().trim_end_matches('\n'), false);
                                lines.push(Line::from(Span::styled(
                                    format!("  {}{}", prefix, txt),
                                    Style::default().fg(c),
                                )));
                            }
                        }
                    }
                }
            }
        }
    }
    lines
}

fn try_clipboard_helper(bin: &str, args: &[&str], text: &str) -> bool {
    let Ok(mut child) = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };

    if let Some(mut stdin) = child.stdin.take() {
        let payload = text.as_bytes().to_vec();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
        });
    }

    let deadline = Instant::now() + CLIPBOARD_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

pub fn copy_to_clipboard(text: &str) -> Result<()> {
    // 1. Try Wayland clipboard helper only when WAYLAND_DISPLAY is active
    if std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        && try_clipboard_helper("wl-copy", &[], text)
    {
        return Ok(());
    }

    // 2. Try X11 clipboard helpers only when DISPLAY is active
    if std::env::var_os("DISPLAY").is_some_and(|v| !v.is_empty()) {
        for (bin, args) in [
            ("xclip", &["-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            if try_clipboard_helper(bin, args, text) {
                return Ok(());
            }
        }
    }

    // 3. Fallback: OSC 52 terminal clipboard escape sequence (TTYs only, capped at 74,994 b64 bytes)
    if !io::stdout().is_terminal() {
        return Err(anyhow!(
            "no native clipboard helper succeeded and stdout is not a TTY"
        ));
    }

    let encoded = B64.encode(text.as_bytes());
    if encoded.len() > MAX_OSC52_B64_BYTES {
        return Err(anyhow!(
            "clipboard payload exceeds OSC 52 limit ({} > {} base64 bytes); install wl-copy or xclip",
            encoded.len(),
            MAX_OSC52_B64_BYTES
        ));
    }

    let mut stdout = io::stdout();
    write!(stdout, "\x1b]52;c;{}\x07", encoded)?;
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_control_chars_and_bidi_overrides() {
        assert_eq!(
            sanitize_for_terminal("ok\x1b[31mred\r\n\t\x7f\u{009b}A\u{202e}evil", false),
            "ok\\x1b[31mred\\x0d\\x0a\\x09\\x7f\\x9bA\\u{202e}evil"
        );
        assert_eq!(
            sanitize_for_terminal("line1\n\tline2\x1b]0;pwn\x07", true),
            "line1\n\tline2\\x1b]0;pwn\\x07"
        );
    }

    #[test]
    fn short_tx_id_is_char_safe_and_disambiguates_uuidv7() {
        let u1 = "019582ab-cdef-7123-89ab-cdef01234567";
        let u2 = "019582ab-cdef-7456-89ab-cdef01234567";
        assert_eq!(short_tx_id(u1), "019582ab-cdef-7123");
        assert_ne!(short_tx_id(u1), short_tx_id(u2));
        assert!(u1.starts_with(&short_tx_id(u1)));

        // Non-ASCII multi-byte strings must never panic
        assert_eq!(short_tx_id("éééééééééééééééééééé"), "éééééééééééééééééé");
    }

    #[test]
    fn plain_key_rejects_ctrl_and_alt_modifiers() {
        assert!(is_plain_key(KeyModifiers::NONE));
        assert!(is_plain_key(KeyModifiers::SHIFT));
        assert!(!is_plain_key(KeyModifiers::CONTROL));
        assert!(!is_plain_key(KeyModifiers::ALT));
    }
}
