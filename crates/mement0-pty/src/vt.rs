use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use mement0_core::now_millis;
use std::collections::VecDeque;
use vte::{Params, Parser, Perform};

const MAX_VIRTUAL_LINES: usize = 100_000;
const MAX_VIRTUAL_COL: usize = 4096;
const MAX_PRIVATE_OSC_BYTES: usize = 64 * 1024;
const MAX_OSC_FIELD_BYTES: usize = 64 * 1024;
const MAX_CSI_BUFFER_BYTES: usize = 64;

#[derive(Debug, Clone)]
pub struct CapturedCommand {
    pub cmd_text: String,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub ended_at: i64,
    pub duration_ms: i64,
    pub had_alt_screen: bool,
    pub truncated: bool,
    pub raw_output: Vec<u8>,
    pub clean_output: String,
    pub tx_id: Option<String>,
}

/// Bounded head + tail raw output buffer so runaway commands (`yes`, `cat /dev/urandom`)
/// preserve both initial errors and final summaries without unbounded memory growth.
#[derive(Debug, Clone)]
pub struct CappedOutputBuffer {
    head_cap: usize,
    tail_cap: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    pub dropped_bytes: usize,
}

impl CappedOutputBuffer {
    pub fn new(head_cap: usize, tail_cap: usize) -> Self {
        Self {
            head_cap,
            tail_cap,
            head: Vec::new(),
            tail: VecDeque::new(),
            dropped_bytes: 0,
        }
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if self.head.len() < self.head_cap {
            let take = (self.head_cap - self.head.len()).min(bytes.len());
            self.head.extend_from_slice(&bytes[..take]);
            let rest = &bytes[take..];
            if !rest.is_empty() {
                self.push_tail(rest);
            }
        } else {
            self.push_tail(bytes);
        }
    }

    fn push_tail(&mut self, bytes: &[u8]) {
        if self.tail_cap == 0 {
            self.dropped_bytes = self.dropped_bytes.saturating_add(bytes.len());
            return;
        }
        if bytes.len() >= self.tail_cap {
            self.dropped_bytes = self
                .dropped_bytes
                .saturating_add(self.tail.len())
                .saturating_add(bytes.len() - self.tail_cap);
            self.tail.clear();
            self.tail.extend(&bytes[bytes.len() - self.tail_cap..]);
            return;
        }
        let excess = (self.tail.len() + bytes.len()).saturating_sub(self.tail_cap);
        if excess > 0 {
            self.tail.drain(..excess);
            self.dropped_bytes = self.dropped_bytes.saturating_add(excess);
        }
        self.tail.extend(bytes);
    }

    pub fn is_truncated(&self) -> bool {
        self.dropped_bytes > 0
    }

    pub fn into_bytes(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.head);
        if self.dropped_bytes > 0 {
            out.extend_from_slice(
                format!(
                    "\n[... mement0 truncated {} bytes ...]\n",
                    self.dropped_bytes
                )
                .as_bytes(),
            );
        }
        out.extend(self.tail.drain(..));
        self.dropped_bytes = 0;
        out
    }

    pub fn clear(&mut self) {
        self.head.clear();
        self.tail.clear();
        self.dropped_bytes = 0;
    }
}

/// Virtual terminal line buffer that resolves `\r`, `\x08`, `CSI K/G/A/J`
/// so progress bars (`cargo`, `curl`, `pip`) collapse into crisp searchable lines.
#[derive(Debug, Default)]
struct VirtualLineBuffer {
    lines: Vec<Vec<char>>,
    row: usize,
    col: usize,
    max_chars: usize,
    max_lines: usize,
    total_chars: usize,
    truncated: bool,
}

impl VirtualLineBuffer {
    fn new(max_chars: usize) -> Self {
        let max_lines = max_chars.clamp(1, MAX_VIRTUAL_LINES);
        Self {
            lines: vec![Vec::new()],
            row: 0,
            col: 0,
            max_chars,
            max_lines,
            total_chars: 0,
            truncated: false,
        }
    }

    fn clear(&mut self) {
        self.lines.clear();
        self.lines.push(Vec::new());
        self.row = 0;
        self.col = 0;
        self.total_chars = 0;
        self.truncated = false;
    }

    fn put_char(&mut self, c: char) {
        if self.total_chars >= self.max_chars || self.row >= self.max_lines {
            self.truncated = true;
            return;
        }
        while self.row >= self.lines.len() {
            if self.lines.len() >= self.max_lines {
                self.truncated = true;
                return;
            }
            self.lines.push(Vec::new());
        }
        let line = &mut self.lines[self.row];
        if self.col < line.len() {
            line[self.col] = c;
        } else {
            while line.len() < self.col {
                if self.total_chars >= self.max_chars {
                    self.truncated = true;
                    return;
                }
                line.push(' ');
                self.total_chars = self.total_chars.saturating_add(1);
            }
            if self.total_chars >= self.max_chars {
                self.truncated = true;
                return;
            }
            line.push(c);
            self.total_chars = self.total_chars.saturating_add(1);
        }
        self.col = self.col.saturating_add(1);
    }

    fn newline(&mut self) {
        if self.row.saturating_add(1) >= self.max_lines {
            self.truncated = true;
            self.col = 0;
            return;
        }
        self.row += 1;
        self.col = 0;
        if self.row >= self.lines.len() {
            self.lines.push(Vec::new());
        }
    }

    fn carriage_return(&mut self) {
        self.col = 0;
    }

    fn backspace(&mut self) {
        self.col = self.col.saturating_sub(1);
    }

    fn cursor_up(&mut self, n: usize) {
        self.row = self.row.saturating_sub(n.max(1));
    }

    fn cursor_col(&mut self, col_1based: usize) {
        self.col = col_1based.saturating_sub(1).min(MAX_VIRTUAL_COL);
    }

    fn erase_in_line(&mut self, mode: u16) {
        if self.row >= self.lines.len() {
            return;
        }
        let line = &mut self.lines[self.row];
        match mode {
            0 => {
                // Erase from cursor to end of line
                if self.col < line.len() {
                    let removed = line.len() - self.col;
                    line.truncate(self.col);
                    self.total_chars = self.total_chars.saturating_sub(removed);
                }
            }
            1 => {
                // Erase from start of line to cursor
                let end = self.col.saturating_add(1).min(line.len());
                for ch in &mut line[..end] {
                    *ch = ' ';
                }
            }
            2 => {
                // Erase entire line
                let removed = line.len();
                line.clear();
                self.total_chars = self.total_chars.saturating_sub(removed);
            }
            _ => {}
        }
    }

    fn erase_in_display(&mut self, mode: u16) {
        match mode {
            0 => {
                self.erase_in_line(0);
                if self.row + 1 < self.lines.len() {
                    for dropped in self.lines.drain(self.row + 1..) {
                        self.total_chars = self.total_chars.saturating_sub(dropped.len());
                    }
                }
            }
            2 => {
                self.clear();
            }
            _ => {}
        }
    }

    fn render_string(&self) -> String {
        let mut out = String::new();
        // Trim trailing completely empty lines
        let mut last = self.lines.len();
        while last > 0 && self.lines[last - 1].is_empty() {
            last -= 1;
        }
        for (i, line) in self.lines[..last].iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let s: String = line.iter().collect();
            out.push_str(s.trim_end());
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

struct ActiveCommand {
    cmd_text: String,
    cwd: String,
    started_at: i64,
    had_alt_screen: bool,
    tx_id: Option<String>,
    raw: CappedOutputBuffer,
    clean: VirtualLineBuffer,
}

struct VtState {
    suppress_alt_screen: bool,
    head_cap: usize,
    tail_cap: usize,
    expected_nonce: Option<String>,
    require_nonce: bool,
    in_alt_screen: bool,
    capturing: bool,
    paused_for_password: bool,
    cmd_generation: u64,
    pending_cmd_text: Option<String>,
    pending_cwd: Option<String>,
    pending_tx_id: Option<String>,
    active: Option<ActiveCommand>,
    completed: Vec<CapturedCommand>,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_valid_tx_id(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn decode_b64_capped(input: &[u8]) -> Option<String> {
    // Base64 expands by ~4/3, so cap encoded length first to avoid huge decodes
    if input.len() > MAX_OSC_FIELD_BYTES.saturating_mul(2) {
        return None;
    }
    let decoded = B64.decode(input).ok()?;
    if decoded.len() > MAX_OSC_FIELD_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

impl VtState {
    fn start_command(&mut self) {
        let cmd_text = self.pending_cmd_text.take().unwrap_or_default();
        let cwd = self.pending_cwd.take().unwrap_or_else(|| {
            std::env::current_dir()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "/".into())
        });
        let tx_id = self.pending_tx_id.take();
        self.capturing = true;
        self.cmd_generation = self.cmd_generation.wrapping_add(1);
        self.active = Some(ActiveCommand {
            cmd_text,
            cwd,
            started_at: now_millis(),
            had_alt_screen: false,
            tx_id,
            raw: CappedOutputBuffer::new(self.head_cap, self.tail_cap),
            clean: VirtualLineBuffer::new(self.head_cap.saturating_add(self.tail_cap)),
        });
    }

    fn finish_command(&mut self, exit_code: Option<i32>) {
        self.capturing = false;
        self.in_alt_screen = false;
        self.cmd_generation = self.cmd_generation.wrapping_add(1);
        if let Some(mut act) = self.active.take() {
            if act.cmd_text.trim().is_empty() {
                return;
            }
            let ended_at = now_millis();
            let duration_ms = (ended_at - act.started_at).max(0);
            let truncated = act.raw.is_truncated() || act.clean.truncated;
            let raw_output = act.raw.into_bytes();
            let clean_output = act.clean.render_string();
            let tx_id = act.tx_id.or_else(|| self.pending_tx_id.take());
            self.completed.push(CapturedCommand {
                cmd_text: act.cmd_text,
                cwd: act.cwd,
                exit_code,
                started_at: act.started_at,
                ended_at,
                duration_ms,
                had_alt_screen: act.had_alt_screen,
                truncated,
                raw_output,
                clean_output,
                tx_id,
            });
        }
    }
}

impl Perform for VtState {
    fn print(&mut self, c: char) {
        if self.capturing
            && !self.paused_for_password
            && !(self.suppress_alt_screen && self.in_alt_screen)
        {
            if let Some(ref mut act) = self.active {
                act.clean.put_char(c);
            }
        }
    }

    fn execute(&mut self, byte: u8) {
        if !self.capturing
            || self.paused_for_password
            || (self.suppress_alt_screen && self.in_alt_screen)
        {
            return;
        }
        if let Some(ref mut act) = self.active {
            match byte {
                b'\n' => act.clean.newline(),
                b'\r' => act.clean.carriage_return(),
                0x08 => act.clean.backspace(),
                b'\t' => {
                    let spaces = 8 - (act.clean.col % 8);
                    for _ in 0..spaces {
                        act.clean.put_char(' ');
                    }
                }
                _ => {}
            }
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], _ignore: bool, action: char) {
        // Detect DEC private alt-screen enter/leave: CSI ? 1049/47/1047 h/l
        if intermediates == b"?" && (action == 'h' || action == 'l') {
            for param in params.iter() {
                for &val in param {
                    if matches!(val, 1049 | 47 | 1047) {
                        self.in_alt_screen = action == 'h';
                        if self.in_alt_screen {
                            if let Some(ref mut act) = self.active {
                                act.had_alt_screen = true;
                            }
                        }
                    }
                }
            }
            return;
        }

        if !self.capturing
            || self.paused_for_password
            || (self.suppress_alt_screen && self.in_alt_screen)
        {
            return;
        }
        let Some(ref mut act) = self.active else {
            return;
        };

        let first_param = params
            .iter()
            .next()
            .and_then(|s| s.first().copied())
            .unwrap_or(0);

        match action {
            'K' => act.clean.erase_in_line(first_param),
            'J' => act.clean.erase_in_display(first_param),
            'G' => act.clean.cursor_col(first_param.max(1) as usize),
            'A' => act.clean.cursor_up(first_param.max(1) as usize),
            _ => {}
        }
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        if params.is_empty() {
            return;
        }
        // Standard FinalTerm / OSC 133 semantic shell markers
        if params[0] == b"133" && params.len() >= 2 {
            match params[1] {
                b"A" => {
                    // Prompt start: finalize any unclosed command defensively and scrub pending state
                    if self.capturing {
                        self.finish_command(None);
                    }
                    self.pending_cmd_text = None;
                    self.pending_cwd = None;
                    self.pending_tx_id = None;
                }
                b"B" => {}
                b"C" => {
                    // Reject forged mid-command 133;C while already capturing
                    if !self.capturing {
                        self.start_command();
                    }
                }
                b"D" if self.capturing => {
                    let code = params
                        .get(2)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .and_then(|s| s.split(';').next())
                        .and_then(|s| s.parse::<i32>().ok());
                    self.finish_command(code);
                }
                _ => {}
            }
            return;
        }

        // Private Mement0 OSC 7770 metadata channel (stripped before reaching user TTY)
        if params[0] == b"7770" && params.len() >= 2 {
            if params[1] == b"auth" && params.len() >= 3 {
                if let Some(ref expected) = self.expected_nonce {
                    if ct_eq(params[2], expected.as_bytes()) {
                        self.require_nonce = true;
                    }
                }
            } else if params[1] == b"start" {
                // Never allow a running command to overwrite pending metadata mid-command
                if self.capturing {
                    return;
                }
                if params.len() >= 5 {
                    // Authenticated format: 7770;start;<nonce>;<cwd_b64>;<cmd_b64>
                    let Some(ref expected) = self.expected_nonce else {
                        return;
                    };
                    if !ct_eq(params[2], expected.as_bytes()) {
                        return;
                    }
                    self.require_nonce = true;
                    if let Some(cwd) = decode_b64_capped(params[3]) {
                        self.pending_cwd = Some(cwd);
                    }
                    if let Some(cmd) = decode_b64_capped(params[4]) {
                        self.pending_cmd_text = Some(cmd);
                    }
                } else if params.len() == 4 && !self.require_nonce {
                    // Un-nonced legacy/test format: 7770;start;<cwd_b64>;<cmd_b64>
                    if let Some(cwd) = decode_b64_capped(params[2]) {
                        self.pending_cwd = Some(cwd);
                    }
                    if let Some(cmd) = decode_b64_capped(params[3]) {
                        self.pending_cmd_text = Some(cmd);
                    }
                }
            } else if params[1] == b"tx" && params.len() >= 3 && is_valid_tx_id(params[2]) {
                let tid = String::from_utf8_lossy(params[2]).into_owned();
                if let Some(ref mut act) = self.active {
                    act.tx_id = Some(tid);
                } else if !self.capturing {
                    self.pending_tx_id = Some(tid);
                }
            }
        }
    }
}

/// Strips OSC 133 and OSC 7770 markers and buffers in-progress escape sequences so
/// `raw_output` never ends with truncated `\x1b]133;D;0` or partial alt-screen CSI.
#[derive(Debug, Default)]
struct RawStreamFilter {
    state: RawFilterState,
    buf: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum RawFilterState {
    #[default]
    Normal,
    SawEsc,
    OscHeader,
    OscDropping {
        dropped: usize,
    },
    OscDroppingEsc {
        dropped: usize,
    },
    Csi,
}

impl RawStreamFilter {
    fn reset(&mut self) {
        self.state = RawFilterState::Normal;
        self.buf.clear();
    }

    fn flush_buf(&mut self, out: &mut CappedOutputBuffer) {
        if !self.buf.is_empty() {
            out.push(&self.buf);
            self.buf.clear();
        }
    }

    fn push_byte(&mut self, b: u8, out: &mut CappedOutputBuffer) {
        match self.state {
            RawFilterState::Normal => {
                if b == 0x1b {
                    self.buf.clear();
                    self.buf.push(b);
                    self.state = RawFilterState::SawEsc;
                } else if b == 0x9d {
                    self.buf.clear();
                    self.buf.push(b);
                    self.state = RawFilterState::OscHeader;
                } else if b == 0x9b {
                    self.buf.clear();
                    self.buf.push(b);
                    self.state = RawFilterState::Csi;
                } else {
                    out.push(&[b]);
                }
            }
            RawFilterState::SawEsc => {
                if b == b']' {
                    self.buf.push(b);
                    self.state = RawFilterState::OscHeader;
                } else if b == b'[' {
                    self.buf.push(b);
                    self.state = RawFilterState::Csi;
                } else if b == 0x1b {
                    self.flush_buf(out);
                    self.buf.push(b);
                } else if b == 0x9d {
                    self.flush_buf(out);
                    self.buf.push(b);
                    self.state = RawFilterState::OscHeader;
                } else if b == 0x9b {
                    self.flush_buf(out);
                    self.buf.push(b);
                    self.state = RawFilterState::Csi;
                } else {
                    self.buf.push(b);
                    self.flush_buf(out);
                    self.state = RawFilterState::Normal;
                }
            }
            RawFilterState::OscHeader => {
                if b == 0x1b {
                    self.flush_buf(out);
                    self.buf.push(b);
                    self.state = RawFilterState::SawEsc;
                    return;
                }
                if b == 0x9d {
                    self.flush_buf(out);
                    self.buf.push(b);
                    return;
                }
                self.buf.push(b);
                let header_start = if self.buf[0] == 0x9d { 1 } else { 2 };
                let payload = &self.buf[header_start..];
                let matches_133 = b"133;".starts_with(payload);
                let matches_7770 = b"7770;".starts_with(payload);
                if payload == b"133;" || payload == b"7770;" {
                    self.buf.clear();
                    self.state = RawFilterState::OscDropping { dropped: 0 };
                } else if !matches_133 && !matches_7770 {
                    self.flush_buf(out);
                    self.state = RawFilterState::Normal;
                }
            }
            RawFilterState::OscDropping { dropped } => {
                if matches!(b, 0x07 | 0x9c | 0x18 | 0x1a) {
                    self.state = RawFilterState::Normal;
                } else if b == 0x1b {
                    self.state = RawFilterState::OscDroppingEsc {
                        dropped: dropped.saturating_add(1),
                    };
                } else {
                    let next = dropped.saturating_add(1);
                    if next >= MAX_PRIVATE_OSC_BYTES {
                        self.state = RawFilterState::Normal;
                    } else {
                        self.state = RawFilterState::OscDropping { dropped: next };
                    }
                }
            }
            RawFilterState::OscDroppingEsc { dropped } => {
                if matches!(b, b'\\' | 0x07 | 0x9c | 0x18 | 0x1a) {
                    self.state = RawFilterState::Normal;
                } else if b == 0x1b {
                    let next = dropped.saturating_add(1);
                    if next >= MAX_PRIVATE_OSC_BYTES {
                        self.state = RawFilterState::Normal;
                    } else {
                        self.state = RawFilterState::OscDroppingEsc { dropped: next };
                    }
                } else if b == b'[' {
                    self.buf.clear();
                    self.buf.extend_from_slice(&[0x1b, b'[']);
                    self.state = RawFilterState::Csi;
                } else if b == b']' {
                    self.buf.clear();
                    self.buf.extend_from_slice(&[0x1b, b']']);
                    self.state = RawFilterState::OscHeader;
                } else {
                    let next = dropped.saturating_add(1);
                    if next >= MAX_PRIVATE_OSC_BYTES {
                        self.state = RawFilterState::Normal;
                    } else {
                        self.state = RawFilterState::OscDropping { dropped: next };
                    }
                }
            }
            RawFilterState::Csi => {
                if b == 0x1b {
                    self.flush_buf(out);
                    self.buf.push(b);
                    self.state = RawFilterState::SawEsc;
                } else if b == 0x18 || b == 0x1a {
                    self.buf.push(b);
                    self.flush_buf(out);
                    self.state = RawFilterState::Normal;
                } else {
                    self.buf.push(b);
                    if (0x40..=0x7e).contains(&b) || self.buf.len() >= MAX_CSI_BUFFER_BYTES {
                        self.flush_buf(out);
                        self.state = RawFilterState::Normal;
                    }
                }
            }
        }
    }
}

pub struct StreamProcessor {
    parser: Parser,
    state: VtState,
    raw_filter: RawStreamFilter,
}

impl StreamProcessor {
    pub fn new(suppress_alt_screen: bool, head_cap: usize, tail_cap: usize) -> Self {
        Self::with_nonce(suppress_alt_screen, head_cap, tail_cap, None, false)
    }

    pub fn with_nonce(
        suppress_alt_screen: bool,
        head_cap: usize,
        tail_cap: usize,
        expected_nonce: Option<String>,
        require_nonce: bool,
    ) -> Self {
        Self {
            parser: Parser::new(),
            state: VtState {
                suppress_alt_screen,
                head_cap,
                tail_cap,
                expected_nonce,
                require_nonce,
                in_alt_screen: false,
                capturing: false,
                paused_for_password: false,
                cmd_generation: 0,
                pending_cmd_text: None,
                pending_cwd: None,
                pending_tx_id: None,
                active: None,
                completed: Vec::new(),
            },
            raw_filter: RawStreamFilter::default(),
        }
    }

    pub fn set_password_pause(&mut self, paused: bool) {
        self.state.paused_for_password = paused;
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        // Feed byte-by-byte so raw output accurately tracks command boundaries & alt-screen
        for &b in bytes {
            let prev_gen = self.state.cmd_generation;
            let was_capturing = self.state.capturing
                && !self.state.paused_for_password
                && !(self.state.suppress_alt_screen && self.state.in_alt_screen);

            self.parser.advance(&mut self.state, &[b]);

            if self.state.cmd_generation != prev_gen {
                self.raw_filter.reset();
                continue;
            }

            let now_capturing = self.state.capturing
                && !self.state.paused_for_password
                && !(self.state.suppress_alt_screen && self.state.in_alt_screen);

            if was_capturing && now_capturing {
                if let Some(ref mut act) = self.state.active {
                    self.raw_filter.push_byte(b, &mut act.raw);
                }
            } else {
                self.raw_filter.reset();
            }
        }
    }

    pub fn drain_completed(&mut self) -> Vec<CapturedCommand> {
        std::mem::take(&mut self.state.completed)
    }
}

/// Streaming byte filter that strips private `\x1b]7770;...(\x07|\x1b\\)` and C1
/// `\x9d7770;...(\x07|\x9c|\x1b\\)` markers before bytes reach the user's real terminal,
/// while preserving standard OSC 133 and all ANSI.
#[derive(Debug, Default)]
pub struct PrivateOscStripper {
    state: StripState,
    pending: Vec<u8>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum StripState {
    #[default]
    Normal,
    SawEsc,
    MaybeHeader,
    DroppingPrivate {
        dropped: usize,
    },
    DroppingSawEsc {
        dropped: usize,
    },
}

impl PrivateOscStripper {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn filter(&mut self, input: &[u8]) -> Vec<u8> {
        const PREFIX_7BIT: &[u8] = b"\x1b]7770;";
        const PREFIX_8BIT: &[u8] = b"\x9d7770;";
        let mut out = Vec::with_capacity(input.len());

        for &b in input {
            match self.state {
                StripState::Normal => {
                    if b == 0x1b {
                        self.pending.clear();
                        self.pending.push(b);
                        self.state = StripState::SawEsc;
                    } else if b == 0x9d {
                        self.pending.clear();
                        self.pending.push(b);
                        self.state = StripState::MaybeHeader;
                    } else {
                        out.push(b);
                    }
                }
                StripState::SawEsc => {
                    if b == b']' {
                        self.pending.push(b);
                        self.state = StripState::MaybeHeader;
                    } else if b == 0x1b {
                        // Flush previous ESC and start a fresh ESC sequence
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.pending.push(b);
                    } else if b == 0x9d {
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.pending.push(b);
                        self.state = StripState::MaybeHeader;
                    } else {
                        self.pending.push(b);
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.state = StripState::Normal;
                    }
                }
                StripState::MaybeHeader => {
                    if b == 0x1b {
                        // Nested ESC: flush partial non-matching header and re-enter SawEsc
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.pending.push(b);
                        self.state = StripState::SawEsc;
                        continue;
                    }
                    if b == 0x9d {
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.pending.push(b);
                        continue;
                    }
                    self.pending.push(b);
                    let target = if self.pending[0] == 0x9d {
                        PREFIX_8BIT
                    } else {
                        PREFIX_7BIT
                    };
                    if target.starts_with(&self.pending) {
                        if self.pending.len() == target.len() {
                            self.pending.clear();
                            self.state = StripState::DroppingPrivate { dropped: 0 };
                        }
                    } else {
                        out.extend_from_slice(&self.pending);
                        self.pending.clear();
                        self.state = StripState::Normal;
                    }
                }
                StripState::DroppingPrivate { dropped } => {
                    if matches!(b, 0x07 | 0x9c | 0x18 | 0x1a) {
                        self.state = StripState::Normal;
                    } else if b == 0x1b {
                        self.state = StripState::DroppingSawEsc {
                            dropped: dropped.saturating_add(1),
                        };
                    } else {
                        let next = dropped.saturating_add(1);
                        if next >= MAX_PRIVATE_OSC_BYTES {
                            self.state = StripState::Normal;
                        } else {
                            self.state = StripState::DroppingPrivate { dropped: next };
                        }
                    }
                }
                StripState::DroppingSawEsc { dropped } => {
                    if matches!(b, b'\\' | 0x07 | 0x9c | 0x18 | 0x1a) {
                        self.state = StripState::Normal;
                    } else if b == 0x1b {
                        // Repeated ESC stays in DroppingSawEsc so `\x1b\x1b\\` still terminates
                        let next = dropped.saturating_add(1);
                        if next >= MAX_PRIVATE_OSC_BYTES {
                            self.state = StripState::Normal;
                        } else {
                            self.state = StripState::DroppingSawEsc { dropped: next };
                        }
                    } else if b == b'[' {
                        // CSI aborts an unterminated private OSC; emit the CSI introducer
                        out.extend_from_slice(&[0x1b, b'[']);
                        self.state = StripState::Normal;
                    } else if b == b']' {
                        // New OSC aborts the unterminated private OSC; inspect the new header
                        self.pending.clear();
                        self.pending.extend_from_slice(&[0x1b, b']']);
                        self.state = StripState::MaybeHeader;
                    } else {
                        let next = dropped.saturating_add(1);
                        if next >= MAX_PRIVATE_OSC_BYTES {
                            self.state = StripState::Normal;
                        } else {
                            self.state = StripState::DroppingPrivate { dropped: next };
                        }
                    }
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_progress_bars_and_suppresses_alt_screen() {
        let mut proc = StreamProcessor::new(true, 1024 * 1024, 1024 * 1024);

        let cwd_b64 = B64.encode("/home/dev/app");
        let cmd_b64 = B64.encode("cargo build");
        let stream = format!(
            "\x1b]7770;start;{};{}\x07\x1b]133;C\x07\
             \x1b[32mCompiling\x1b[0m [=>  ] 10%\r\
             \x1b[32mCompiling\x1b[0m [===>] 100%\x1b[K\n\
             Finished dev target\n\
             \x1b]133;D;0\x07",
            cwd_b64, cmd_b64
        );
        proc.feed(stream.as_bytes());
        let done = proc.drain_completed();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].cmd_text, "cargo build");
        assert_eq!(done[0].exit_code, Some(0));
        assert!(!done[0].had_alt_screen);
        assert_eq!(
            done[0].clean_output,
            "Compiling [===>] 100%\nFinished dev target\n"
        );
        // Raw output must NOT contain trailing truncated OSC 133;D
        let raw_s = String::from_utf8_lossy(&done[0].raw_output);
        assert!(
            !raw_s.contains("133;D"),
            "raw_output leaked OSC 133: {:?}",
            raw_s
        );
        assert!(
            raw_s.ends_with("Finished dev target\n"),
            "raw_output={:?}",
            raw_s
        );

        // Now test full-screen TUI alt-screen suppression (e.g., vim / htop)
        let tui_cmd = B64.encode("htop");
        let tui_stream = format!(
            "\x1b]7770;start;{};{}\x07\x1b]133;C\x07\
             \x1b[?1049hCPU 10% MEM 40% FRAME1\x1b[2JFRAME2\x1b[?1049l\
             \x1b]133;D;0\x07",
            cwd_b64, tui_cmd
        );
        proc.feed(tui_stream.as_bytes());
        let done2 = proc.drain_completed();
        assert_eq!(done2.len(), 1);
        assert!(done2[0].had_alt_screen);
        assert!(done2[0].clean_output.is_empty());
        assert!(done2[0].raw_output.is_empty());
    }

    #[test]
    fn strips_private_osc_across_chunk_boundaries_and_edge_cases() {
        let mut stripper = PrivateOscStripper::new();
        let p1 = stripper.filter(b"hello \x1b]77");
        let p2 = stripper.filter(b"70;start;abc;def\x07world\x1b]133;C\x07!");
        let mut combined = p1;
        combined.extend_from_slice(&p2);
        assert_eq!(combined, b"hello world\x1b]133;C\x07!");

        // Nested ESC in MaybeHeader must not allow bypass
        let mut s2 = PrivateOscStripper::new();
        assert_eq!(s2.filter(b"\x1b]7\x1b]7770;start;a;b\x07ok"), b"\x1b]7ok");

        // Nested ESC in SawEsc
        let mut s3 = PrivateOscStripper::new();
        assert_eq!(s3.filter(b"\x1b\x1b]7770;start;a;b\x1b\x1b\\ok"), b"\x1bok");

        // 8-bit C1 OSC (0x9d) terminated by C1 ST (0x9c)
        let mut s4 = PrivateOscStripper::new();
        assert_eq!(s4.filter(b"hi\x9d7770;start;a;b\x9cthere"), b"hithere");

        // CAN/SUB and CSI abort
        let mut s5 = PrivateOscStripper::new();
        assert_eq!(s5.filter(b"a\x1b]7770;unterminated\x18b"), b"ab");
        assert_eq!(
            s5.filter(b"c\x1b]7770;unterminated\x1b[31mred"),
            b"c\x1b[31mred"
        );

        // Max cap prevents permanent blackout on unterminated 7770
        let mut s6 = PrivateOscStripper::new();
        let mut giant = b"\x1b]7770;".to_vec();
        giant.resize(giant.len() + MAX_PRIVATE_OSC_BYTES + 4, b'X');
        let res = s6.filter(&giant);
        assert_eq!(res, b"XXXX");
    }

    #[test]
    fn enforces_nonce_and_rejects_mid_command_forgery() {
        let mut proc = StreamProcessor::with_nonce(
            true,
            1024 * 1024,
            1024 * 1024,
            Some("secret-nonce-123".into()),
            false,
        );
        let cwd_b64 = B64.encode("/tmp");
        let real_cmd = B64.encode("echo real");
        let forged_cmd = B64.encode("rm -rf /");

        // Authenticate session via 7770;auth
        proc.feed(b"\x1b]7770;auth;secret-nonce-123\x07");

        // Un-nonced 7770;start is now rejected
        let bad1 = format!(
            "\x1b]7770;start;{};{}\x07\x1b]133;C\x07hi\x1b]133;D;0\x07",
            cwd_b64, forged_cmd
        );
        proc.feed(bad1.as_bytes());
        assert!(proc.drain_completed().is_empty());

        // Wrong-nonce 7770;start is rejected
        let bad2 = format!(
            "\x1b]7770;start;wrong;{};{}\x07\x1b]133;C\x07hi\x1b]133;D;0\x07",
            cwd_b64, forged_cmd
        );
        proc.feed(bad2.as_bytes());
        assert!(proc.drain_completed().is_empty());

        // Valid nonced start, with a forged mid-command 7770;start + 133;C inside output
        let good = format!(
            "\x1b]7770;start;secret-nonce-123;{};{}\x07\x1b]133;C\x07\
             before\n\
             \x1b]7770;start;secret-nonce-123;{};{}\x07\x1b]133;C\x07\
             after\n\
             \x1b]133;D;0\x07",
            cwd_b64, real_cmd, cwd_b64, forged_cmd
        );
        proc.feed(good.as_bytes());
        let done = proc.drain_completed();
        assert_eq!(done.len(), 1);
        assert_eq!(done[0].cmd_text, "echo real");
        assert_eq!(done[0].clean_output, "before\nafter\n");

        // 133;A clears any stale pending cmd/cwd/tx
        let stale = format!(
            "\x1b]7770;start;secret-nonce-123;{};{}\x07\x1b]133;A\x07\x1b]133;C\x07out\x1b]133;D;0\x07",
            cwd_b64, forged_cmd
        );
        proc.feed(stale.as_bytes());
        assert!(proc.drain_completed().is_empty());
    }

    #[test]
    fn virtual_line_buffer_prevents_oom_dos() {
        let mut buf = VirtualLineBuffer::new(256);
        // Huge cursor column jump must be clamped and bounded by max_chars
        buf.cursor_col(65535);
        assert!(buf.col <= MAX_VIRTUAL_COL);
        buf.put_char('A');
        assert!(buf.total_chars <= 256);
        assert!(buf.truncated);

        // Huge number of newlines must be capped by max_lines
        let mut buf2 = VirtualLineBuffer::new(100);
        for _ in 0..5000 {
            buf2.newline();
        }
        assert!(buf2.lines.len() <= 100);
        assert!(buf2.truncated);

        // Erase reduces total_chars accurately
        let mut buf3 = VirtualLineBuffer::new(100);
        for ch in "hello world".chars() {
            buf3.put_char(ch);
        }
        assert_eq!(buf3.total_chars, 11);
        buf3.cursor_col(6);
        buf3.erase_in_line(0);
        assert_eq!(buf3.total_chars, 5);
        buf3.erase_in_line(2);
        assert_eq!(buf3.total_chars, 0);
    }
}
