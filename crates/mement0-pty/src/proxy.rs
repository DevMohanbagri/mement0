use crate::vt::{PrivateOscStripper, StreamProcessor};
use anyhow::{anyhow, Context, Result};
use mement0_core::{new_id, now_millis, CommandInsert, Config, PathMatcher, SessionInfo};
use mement0_daemon::DaemonClient;
use rustix::pty::{grantpt, openpt, ptsname, unlockpt, OpenptFlags};
use rustix::termios::{self, LocalModes, OptionalActions, Termios};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc;

const MAX_OUTBOUND_QUEUE: usize = 1024 * 1024; // 1 MiB bounded paste queue

static SIG_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_signal(sig: libc::c_int) {
    let fd = SIG_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let tag = match sig {
            libc::SIGWINCH => b'W',
            libc::SIGTERM => b'T',
            libc::SIGHUP => b'H',
            _ => return,
        };
        let b = [tag];
        unsafe {
            let _ = libc::write(fd, b.as_ptr() as *const libc::c_void, 1);
        }
    }
}

struct SignalGuard {
    pipe_fds: [RawFd; 2],
    old_winch: libc::sigaction,
    old_term: libc::sigaction,
    old_hup: libc::sigaction,
    old_pipe: libc::sigaction,
}

impl SignalGuard {
    fn install() -> Result<Self> {
        let mut pipe_fds = [-1i32; 2];
        if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } != 0 {
            return Err(anyhow!("pipe2 failed: {}", std::io::Error::last_os_error()));
        }

        SIG_WRITE_FD.store(pipe_fds[1], Ordering::Release);

        unsafe {
            let mut old_winch: libc::sigaction = std::mem::zeroed();
            let mut old_term: libc::sigaction = std::mem::zeroed();
            let mut old_hup: libc::sigaction = std::mem::zeroed();
            let mut old_pipe: libc::sigaction = std::mem::zeroed();

            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handle_signal as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;

            libc::sigaction(libc::SIGWINCH, &sa, &mut old_winch);
            libc::sigaction(libc::SIGTERM, &sa, &mut old_term);
            libc::sigaction(libc::SIGHUP, &sa, &mut old_hup);

            let mut sa_ign: libc::sigaction = std::mem::zeroed();
            sa_ign.sa_sigaction = libc::SIG_IGN;
            libc::sigemptyset(&mut sa_ign.sa_mask);
            sa_ign.sa_flags = 0;
            libc::sigaction(libc::SIGPIPE, &sa_ign, &mut old_pipe);

            Ok(Self {
                pipe_fds,
                old_winch,
                old_term,
                old_hup,
                old_pipe,
            })
        }
    }

    fn read_fd(&self) -> RawFd {
        self.pipe_fds[0]
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        SIG_WRITE_FD.store(-1, Ordering::Release);
        unsafe {
            libc::sigaction(libc::SIGWINCH, &self.old_winch, std::ptr::null_mut());
            libc::sigaction(libc::SIGTERM, &self.old_term, std::ptr::null_mut());
            libc::sigaction(libc::SIGHUP, &self.old_hup, std::ptr::null_mut());
            libc::sigaction(libc::SIGPIPE, &self.old_pipe, std::ptr::null_mut());
            libc::close(self.pipe_fds[0]);
            libc::close(self.pipe_fds[1]);
        }
    }
}

struct RawTermGuard {
    fd: RawFd,
    orig: Option<Termios>,
}

impl RawTermGuard {
    fn enter(fd: RawFd) -> Self {
        let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
        let orig = termios::tcgetattr(borrowed).ok();
        if let Some(ref saved) = orig {
            let mut raw = saved.clone();
            raw.make_raw();
            let _ = termios::tcsetattr(borrowed, OptionalActions::Now, &raw);
        }
        Self { fd, orig }
    }
}

impl Drop for RawTermGuard {
    fn drop(&mut self) {
        if let Some(ref saved) = self.orig {
            let borrowed = unsafe { BorrowedFd::borrow_raw(self.fd) };
            let _ = termios::tcsetattr(borrowed, OptionalActions::Now, saved);
        }
    }
}

#[derive(Debug, Clone)]
pub struct PtySessionOptions {
    pub shell: String,
    pub shell_args: Vec<String>,
}

fn generate_osc_nonce() -> String {
    let mut bytes = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            let mut hex = String::with_capacity(32);
            for b in bytes {
                hex.push_str(&format!("{:02x}", b));
            }
            return hex;
        }
    }
    format!("{}{}", new_id().replace('-', ""), new_id().replace('-', ""))
}

fn resolve_shell_executable(shell: &str) -> Result<CString> {
    if shell.contains('/') {
        return CString::new(shell).context("shell path contains NUL byte");
    }
    let path_var = std::env::var_os("PATH")
        .unwrap_or_else(|| std::ffi::OsString::from("/usr/local/bin:/usr/bin:/bin"));
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(shell);
        if is_executable_file(&candidate) {
            return CString::new(candidate.as_os_str().as_bytes())
                .context("resolved shell path contains NUL byte");
        }
    }
    Err(anyhow!("shell executable {:?} not found in PATH", shell))
}

fn is_executable_file(path: &Path) -> bool {
    std::fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn build_child_envp(
    session_id: &str,
    osc_nonce: &str,
    tmux_pane: Option<&str>,
) -> Result<Vec<CString>> {
    let mut env_c: Vec<CString> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let kb = k.as_bytes();
        if kb == b"MEMENT0_SESSION_ID"
            || kb == b"MEMENT0_WRAPPED_TMUX_PANE"
            || kb == b"MEMENT0_OSC_NONCE"
        {
            continue;
        }
        let mut entry = Vec::with_capacity(kb.len() + 1 + v.as_bytes().len());
        entry.extend_from_slice(kb);
        entry.push(b'=');
        entry.extend_from_slice(v.as_bytes());
        if let Ok(cs) = CString::new(entry) {
            env_c.push(cs);
        }
    }
    env_c.push(CString::new(format!("MEMENT0_SESSION_ID={}", session_id))?);
    env_c.push(CString::new(format!("MEMENT0_OSC_NONCE={}", osc_nonce))?);
    if let Some(pane) = tmux_pane {
        env_c.push(CString::new(format!("MEMENT0_WRAPPED_TMUX_PANE={}", pane))?);
    }
    Ok(env_c)
}

fn build_secret_matcher(patterns: &[String]) -> Option<PathMatcher> {
    match PathMatcher::new_case_insensitive(patterns) {
        Ok(m) => Some(m),
        Err(err) => {
            eprintln!(
                "mement0 warning: invalid recall.secret_cmd_patterns entry ({}); falling back to valid patterns",
                err
            );
            let valid: Vec<String> = patterns
                .iter()
                .filter(|p| PathMatcher::new_case_insensitive(&[(*p).clone()]).is_ok())
                .cloned()
                .collect();
            PathMatcher::new_case_insensitive(&valid).ok()
        }
    }
}

/// Spawn a zero-latency PTY proxy around the user's interactive shell, capturing
/// OSC 133 command boundaries and normalized/compressed output into `mement0d`.
pub fn run_pty_session(cfg: &Config, opts: &PtySessionOptions) -> Result<i32> {
    let stdin_fd = libc::STDIN_FILENO;
    let stdout_fd = libc::STDOUT_FILENO;
    let is_tty = unsafe { libc::isatty(stdin_fd) == 1 };

    let initial_ws = if is_tty {
        let borrowed = unsafe { BorrowedFd::borrow_raw(stdin_fd) };
        termios::tcgetwinsize(borrowed).ok()
    } else {
        None
    };

    let master_fd: OwnedFd =
        openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).context("openpt failed")?;
    grantpt(&master_fd).context("grantpt failed")?;
    unlockpt(&master_fd).context("unlockpt failed")?;

    let tty_name = ptsname(&master_fd, Vec::new())
        .context("ptsname failed")?
        .to_string_lossy()
        .into_owned();

    let slave_file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(&tty_name)
        .with_context(|| format!("opening PTY slave {}", tty_name))?;
    let slave_fd: OwnedFd = slave_file.into();

    if let Some(ws) = initial_ws {
        let _ = termios::tcsetwinsize(master_fd.as_fd(), ws);
    }

    let session_id = new_id();
    let osc_nonce = generate_osc_nonce();
    let tmux_pane = std::env::var("TMUX_PANE").ok();

    let sig_guard = SignalGuard::install()?;

    // Resolve shell executable, argv, and full envp BEFORE fork() (zero allocations in child!)
    let shell_exec_c = resolve_shell_executable(&opts.shell)?;
    let shell_arg0_c = CString::new(opts.shell.as_str())?;
    let mut argv_c: Vec<CString> = Vec::with_capacity(opts.shell_args.len() + 1);
    argv_c.push(shell_arg0_c);
    for a in &opts.shell_args {
        argv_c.push(CString::new(a.as_str())?);
    }
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(std::ptr::null());

    let envp_c = build_child_envp(&session_id, &osc_nonce, tmux_pane.as_deref())?;
    let mut envp_ptrs: Vec<*const libc::c_char> = envp_c.iter().map(|c| c.as_ptr()).collect();
    envp_ptrs.push(std::ptr::null());

    let master_raw = master_fd.as_raw_fd();
    let slave_raw = slave_fd.as_raw_fd();
    let sig_pipe_r = sig_guard.pipe_fds[0];
    let sig_pipe_w = sig_guard.pipe_fds[1];

    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        return Err(anyhow!("fork failed: {}", std::io::Error::last_os_error()));
    }
    if child_pid == 0 {
        // Child process: async-signal-safe setup only (no heap allocation, no putenv)
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::signal(libc::SIGTERM, libc::SIG_DFL);
            libc::signal(libc::SIGHUP, libc::SIG_DFL);
            libc::signal(libc::SIGWINCH, libc::SIG_DFL);

            libc::close(master_raw);
            libc::close(sig_pipe_r);
            libc::close(sig_pipe_w);
            libc::setsid();
            libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0);
            libc::dup2(slave_raw, libc::STDIN_FILENO);
            libc::dup2(slave_raw, libc::STDOUT_FILENO);
            libc::dup2(slave_raw, libc::STDERR_FILENO);
            if slave_raw > 2 {
                libc::close(slave_raw);
            }
            libc::execve(
                shell_exec_c.as_ptr(),
                argv_ptrs.as_ptr(),
                envp_ptrs.as_ptr(),
            );
            libc::_exit(127);
        }
    }

    // Parent: close slave fd copy so Linux delivers POLLHUP on master_fd when child exits
    drop(slave_fd);

    // Make master_raw non-blocking for deadlock-free outbound paste flushing
    unsafe {
        let flags = libc::fcntl(master_raw, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(master_raw, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    // Register session on local daemon
    let client = DaemonClient::new(cfg.clone());
    let _ = client.session_start(SessionInfo {
        session_id: session_id.clone(),
        tty_name: tty_name.clone(),
        tmux_pane,
        shell: opts.shell.clone(),
        pid: child_pid as u32,
        started_at: now_millis(),
        ended_at: None,
    });

    // Bounded non-blocking channel so giant output NEVER stalls PTY forwarding
    struct CaptureChunk {
        data: Vec<u8>,
        echo_off: bool,
    }
    let (tx, rx) = mpsc::sync_channel::<CaptureChunk>(256);

    let worker_cfg = cfg.clone();
    let worker_sid = session_id.clone();
    let worker_client = client.clone();
    let worker_nonce = osc_nonce;
    let capture_thread = std::thread::spawn(move || {
        let secret_matcher = build_secret_matcher(&worker_cfg.recall.secret_cmd_patterns);
        let mut proc = StreamProcessor::with_nonce(
            worker_cfg.recall.suppress_alt_screen,
            worker_cfg.storage.output_head_bytes,
            worker_cfg.storage.output_tail_bytes,
            Some(worker_nonce),
            false,
        );
        let mut seq: i64 = 0;

        while let Ok(chunk) = rx.recv() {
            if worker_cfg.recall.pause_on_echo_off {
                proc.set_password_pause(chunk.echo_off);
            }
            proc.feed(&chunk.data);
            for done in proc.drain_completed() {
                if let Some(ref sm) = secret_matcher {
                    if sm.is_str_match(&done.cmd_text) {
                        continue;
                    }
                }
                seq += 1;
                let _ = worker_client.record_command(CommandInsert {
                    session_id: worker_sid.clone(),
                    seq,
                    cmd_text: done.cmd_text,
                    cwd: done.cwd,
                    exit_code: done.exit_code,
                    started_at: done.started_at,
                    ended_at: Some(done.ended_at),
                    duration_ms: Some(done.duration_ms),
                    had_alt_screen: done.had_alt_screen,
                    truncated: done.truncated,
                    raw_output: done.raw_output,
                    clean_output: done.clean_output,
                    tx_id: done.tx_id,
                });
            }
        }
    });

    // Enter raw mode on outer stdin (restored cleanly on drop)
    let raw_guard = if is_tty {
        Some(RawTermGuard::enter(stdin_fd))
    } else {
        None
    };

    // NOTE: Never keep an open slave PTY fd in the parent, or Linux will not send POLLHUP
    // to master_fd when the child shell exits. On Linux, tcgetattr works directly on master_fd.
    let mut osc_stripper = PrivateOscStripper::new();
    let mut buf = [0u8; 64 * 1024];
    let mut stdin_open = true;
    let mut to_master: VecDeque<u8> = VecDeque::new();

    // Zero-latency poll loop
    loop {
        let master_events = libc::POLLIN
            | if !to_master.is_empty() {
                libc::POLLOUT
            } else {
                0
            };
        let poll_stdin_fd = if stdin_open && to_master.len() < MAX_OUTBOUND_QUEUE {
            stdin_fd
        } else {
            -1
        };

        let mut pfds = [
            libc::pollfd {
                fd: master_raw,
                events: master_events,
                revents: 0,
            },
            libc::pollfd {
                fd: poll_stdin_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: sig_guard.read_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];

        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 3, 250) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }

        // Handle self-pipe signals (SIGWINCH, SIGTERM, SIGHUP)
        if (pfds[2].revents & libc::POLLIN) != 0 {
            let mut drain = [0u8; 64];
            let mut saw_winch = false;
            let mut saw_term: Option<libc::c_int> = None;
            loop {
                let n = unsafe {
                    libc::read(
                        sig_guard.read_fd(),
                        drain.as_mut_ptr() as *mut _,
                        drain.len(),
                    )
                };
                if n > 0 {
                    for &tag in &drain[..n as usize] {
                        match tag {
                            b'W' => saw_winch = true,
                            b'T' => saw_term = Some(libc::SIGTERM),
                            b'H' => saw_term = Some(libc::SIGHUP),
                            _ => {}
                        }
                    }
                } else {
                    break;
                }
            }
            if saw_winch && is_tty {
                let borrowed_in = unsafe { BorrowedFd::borrow_raw(stdin_fd) };
                if let Ok(ws) = termios::tcgetwinsize(borrowed_in) {
                    let _ = termios::tcsetwinsize(master_fd.as_fd(), ws);
                }
            }
            if let Some(sig) = saw_term {
                unsafe {
                    libc::kill(-child_pid, sig);
                    libc::kill(child_pid, sig);
                }
                break;
            }
        }

        // Flush queued outbound bytes to master_fd without blocking
        if (pfds[0].revents & libc::POLLOUT) != 0
            && !to_master.is_empty()
            && !flush_nonblocking(master_raw, &mut to_master)
        {
            break;
        }

        // Forward user keystrokes stdin -> outbound queue -> pty_master
        if stdin_open && poll_stdin_fd >= 0 {
            if (pfds[1].revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                stdin_open = false;
            } else if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
                let max_read = (MAX_OUTBOUND_QUEUE - to_master.len()).min(buf.len());
                if max_read > 0 {
                    match read_retry_eintr(stdin_fd, &mut buf[..max_read]) {
                        ReadOutcome::Bytes(n) => {
                            to_master.extend(&buf[..n]);
                            if !flush_nonblocking(master_raw, &mut to_master) {
                                break;
                            }
                        }
                        ReadOutcome::WouldBlock => {}
                        ReadOutcome::Eof | ReadOutcome::Err => {
                            stdin_open = false;
                        }
                    }
                }
            }
        }

        // Forward shell output pty_master -> stdout immediately & async tee to capture thread
        if (pfds[0].revents & libc::POLLIN) != 0 {
            match read_retry_eintr(master_raw, &mut buf) {
                ReadOutcome::Bytes(n) => {
                    let slice = &buf[..n];
                    let visible = osc_stripper.filter(slice);
                    if !visible.is_empty() {
                        write_all_fd(stdout_fd, &visible);
                    }

                    // Pause capture whenever slave ECHO is disabled (canonical OR raw-mode password prompts)
                    let echo_off = termios::tcgetattr(master_fd.as_fd())
                        .map(|t| !t.local_modes.contains(LocalModes::ECHO))
                        .unwrap_or(false);

                    // Non-blocking try_send: drop chunk on overflow, NEVER stall terminal!
                    let _ = tx.try_send(CaptureChunk {
                        data: slice.to_vec(),
                        echo_off,
                    });
                }
                ReadOutcome::WouldBlock => {}
                ReadOutcome::Eof | ReadOutcome::Err => break,
            }
        } else if (pfds[0].revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
            break;
        }
    }

    // 1. Restore outer terminal FIRST before any blocking joins, waitpid, or IPC!
    drop(raw_guard);
    drop(sig_guard);
    drop(master_fd);

    // 3. Close capture channel (never blocks!) and join background worker
    drop(tx);
    let _ = capture_thread.join();

    // 4. Reap child process, retrying EINTR
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(child_pid, &mut status, 0) };
        if rc >= 0 {
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
    let exit_code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        0
    };

    let _ = client.session_end(session_id, now_millis());
    Ok(exit_code)
}

enum ReadOutcome {
    Bytes(usize),
    WouldBlock,
    Eof,
    Err,
}

fn read_retry_eintr(fd: RawFd, buf: &mut [u8]) -> ReadOutcome {
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n > 0 {
            return ReadOutcome::Bytes(n as usize);
        }
        if n == 0 {
            return ReadOutcome::Eof;
        }
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(libc::EAGAIN) => return ReadOutcome::WouldBlock,
            _ => return ReadOutcome::Err,
        }
    }
}

/// Returns `false` if the master PTY fd hit a fatal write error (e.g. EIO/EPIPE).
fn flush_nonblocking(fd: RawFd, queue: &mut VecDeque<u8>) -> bool {
    while !queue.is_empty() {
        let (front, _) = queue.as_slices();
        if front.is_empty() {
            queue.make_contiguous();
            continue;
        }
        let n = unsafe { libc::write(fd, front.as_ptr() as *const libc::c_void, front.len()) };
        if n > 0 {
            queue.drain(..n as usize);
        } else if n == 0 {
            return false;
        } else {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) => return true,
                _ => return false,
            }
        }
    }
    true
}

fn write_all_fd(fd: RawFd, mut data: &[u8]) {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n > 0 {
            data = &data[n as usize..];
        } else if n == 0 {
            break;
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
    }
}
