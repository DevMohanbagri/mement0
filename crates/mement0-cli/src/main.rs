use anyhow::{bail, Result};
use clap::{Parser, Subcommand, ValueEnum};
use mement0_core::config::WhatifScope;
use mement0_core::{
    classify_command, format_bytes, format_duration, format_relative_time, probe_system,
    CheckStatus, CommandAction, Config, SearchFilter, TxState,
};
use mement0_daemon::{run_daemon, DaemonClient};
use mement0_pty::{run_pty_session, PtySessionOptions};
use mement0_sandbox::{
    apply_changes, cleanup_scratch, format_change_summary, format_unified_diff, run_sandbox_init,
    run_whatif, WhatifOptions,
};
use mement0_store::Store;
use mement0_trace::{
    redo_transaction, run_trace, run_trace_init, undo_transaction, RollbackOpts, TraceOptions,
};
use mement0_tui::{copy_to_clipboard, run_recall_tui, sanitize_for_terminal, short_tx_id};
use std::ffi::OsString;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

const ZSH_INIT: &str = include_str!("../../../shell/mement0.zsh");
const BASH_INIT: &str = include_str!("../../../shell/mement0.bash");
const FISH_INIT: &str = include_str!("../../../shell/mement0.fish");

fn stdout_color_enabled() -> bool {
    io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn stderr_color_enabled() -> bool {
    io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none()
}

fn has_active_mement0_session() -> bool {
    std::env::var_os("MEMENT0_SESSION_ID").is_some_and(|v| !v.is_empty())
}

struct ScratchGuard(PathBuf);

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        cleanup_scratch(&self.0);
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "mement0",
    version,
    about = "Minority Report, Undo, Redo, Déjà Vu? — Linux terminal safety layer (whatif, undo/redo, recall)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ScopeArg {
    Workspace,
    Home,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
enum ShellArg {
    Zsh,
    Bash,
    Fish,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Diagnose Linux kernel, overlayfs, userns, seccomp_unotify, and reflink capabilities
    Doctor {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Run any shell command in an isolated unprivileged CoW sandbox, inspect diff, and apply or discard
    Whatif {
        /// Allow host network access inside the sandbox (disables CLONE_NEWNET)
        #[arg(long)]
        allow_net: bool,
        /// Overlay scope: workspace ($PWD) or home ($HOME)
        #[arg(long, value_enum)]
        scope: Option<ScopeArg>,
        /// Automatically apply changes without interactive prompt
        #[arg(short = 'y', long, conflicts_with = "no")]
        yes: bool,
        /// Automatically discard changes without interactive prompt
        #[arg(short = 'n', long)]
        no: bool,
        /// Force apply even if files changed externally or the sandboxed command exited non-zero
        #[arg(long)]
        force: bool,
        /// Force fuse-overlayfs fallback backend
        #[arg(long)]
        fuse: bool,
        /// Show full unified diff automatically before prompting
        #[arg(short = 'd', long)]
        diff: bool,
        /// Command to dry-run
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Execute a command under seccomp_unotify CoW tracing so its filesystem mutations are undoable
    Trace {
        /// Override recorded command display string
        #[arg(long)]
        cmd_display: Option<String>,
        /// Command to trace
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Roll back filesystem changes from the most recent (or specified) tracked command
    Undo {
        /// List recent tracked transactions instead of rolling back
        #[arg(short = 'l', long)]
        list: bool,
        /// Preview rollback actions without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Force rollback even when files were modified externally since the command
        #[arg(short = 'f', long)]
        force: bool,
        /// Include transactions from all terminal sessions (not just current session)
        #[arg(short = 'g', long)]
        global: bool,
        /// Maximum transactions to show with --list
        #[arg(long, default_value_t = 20)]
        limit: usize,
        /// Specific transaction ID (or prefix) to undo
        tx_id: Option<String>,
    },

    /// Re-apply a previously undone filesystem transaction
    Redo {
        /// Preview redo actions without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Force redo even if external drift is detected
        #[arg(short = 'f', long)]
        force: bool,
        /// Search across all terminal sessions
        #[arg(short = 'g', long)]
        global: bool,
        /// Specific reverted transaction ID (or prefix) to redo
        tx_id: Option<String>,
    },

    /// Search past terminal outputs and inspect the unified command + file-change timeline
    Recall {
        /// Optional full-text search query
        query: Option<String>,
        /// Filter to commands executed under this directory prefix
        #[arg(long)]
        cwd: Option<String>,
        /// Show only failed commands (non-zero exit code)
        #[arg(long)]
        failed: bool,
        /// Show only commands linked to filesystem transactions
        #[arg(long)]
        changes: bool,
        /// Maximum results to show
        #[arg(long, default_value_t = 30)]
        limit: usize,
        /// Force non-interactive plain CLI output instead of TUI
        #[arg(long)]
        plain: bool,
        /// Inspect full output for a specific command ID
        #[arg(long)]
        id: Option<i64>,
        /// Copy clean output of the top matching (or --id) command to clipboard
        #[arg(long)]
        copy: bool,
    },

    /// Start a zero-latency PTY capture session around an interactive shell
    Session {
        /// Shell binary to spawn (defaults to $SHELL or /bin/bash)
        #[arg(long)]
        shell: Option<String>,
        /// Extra arguments passed to the shell
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        shell_args: Vec<String>,
    },

    /// Run or manage the local single-writer mement0d user daemon
    Daemon {
        /// Exit automatically after this many idle seconds (0 = never)
        #[arg(long)]
        idle_timeout: Option<u64>,
        /// Stop a running daemon cleanly
        #[arg(long, conflicts_with = "status")]
        stop: bool,
        /// Check daemon health
        #[arg(long)]
        status: bool,
    },

    /// Run garbage collection and enforce configured disk quotas
    Gc {
        /// Compute reclaimable space without deleting anything
        #[arg(long)]
        dry_run: bool,
    },

    /// Print shell integration script (eval "$(mement0 init zsh)")
    Init {
        #[arg(value_enum)]
        shell: ShellArg,
    },

    /// Classify a shell command line for selective auto-undo tracking (exit 0 = track, 1 = bypass)
    Classify {
        #[arg(short = 'v', long)]
        verbose: bool,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },

    /// Internal single-threaded sandbox re-exec trampoline
    #[command(name = "__sandbox-init", hide = true)]
    SandboxInit { plan_path: PathBuf },

    /// Internal single-threaded seccomp_unotify re-exec trampoline
    #[command(name = "__trace-init", hide = true)]
    TraceInit {
        sock_fd: i32,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

fn main() {
    if let Err(err) = real_main() {
        let safe_err = sanitize_for_terminal(&format!("{:#}", err), true);
        if stderr_color_enabled() {
            eprintln!("\x1b[31mmement0 error:\x1b[0m {}", safe_err);
        } else {
            eprintln!("mement0 error: {}", safe_err);
        }
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    // Support multicall symlinks/hardlinks (`whatif`, `undo`, `redo`, `recall`),
    // while NEVER rewriting internal re-exec trampolines (`__sandbox-init`, `__trace-init`).
    let mut raw_args: Vec<OsString> = std::env::args_os().collect();
    let is_internal_trampoline = raw_args
        .get(1)
        .and_then(|s| s.to_str())
        .is_some_and(|s| matches!(s, "__sandbox-init" | "__trace-init"));
    if !is_internal_trampoline {
        if let Some(argv0) = raw_args.first().cloned() {
            if let Some(bin) = Path::new(&argv0).file_name().and_then(|s| s.to_str()) {
                if matches!(bin, "whatif" | "undo" | "redo" | "recall") {
                    raw_args.insert(1, OsString::from(bin));
                }
            }
        }
    }

    let cli = Cli::parse_from(raw_args);

    // Handle hidden single-threaded trampolines immediately BEFORE loading heavy state
    match cli.command {
        Commands::SandboxInit { plan_path } => {
            run_sandbox_init(&plan_path);
        }
        Commands::TraceInit { sock_fd, command } => {
            run_trace_init(sock_fd, &command);
        }
        other => dispatch_command(other),
    }
}

fn render_safe_summary(diff: &mement0_sandbox::SandboxDiff, color: bool) -> String {
    let raw = format_change_summary(diff, false);
    let safe = sanitize_for_terminal(&raw, true);
    if !color {
        return safe;
    }
    let mut out = String::with_capacity(safe.len() + 128);
    for (i, line) in safe.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.starts_with("  +") {
            out.push_str("\x1b[32m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else if line.starts_with("  -") {
            out.push_str("\x1b[31m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else if line.starts_with("  ~") || line.starts_with("  !") {
            out.push_str("\x1b[33m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(line);
        }
    }
    out
}

fn render_safe_unified_diff(
    diff: &mement0_sandbox::SandboxDiff,
    max_diff_bytes: u64,
    color: bool,
) -> Result<String> {
    let raw = format_unified_diff(diff, max_diff_bytes, false)?;
    let safe = sanitize_for_terminal(&raw, true);
    if !color {
        return Ok(safe);
    }
    let mut out = String::with_capacity(safe.len() + 256);
    for (i, line) in safe.split('\n').enumerate() {
        if i > 0 {
            out.push('\n');
        }
        if line.starts_with("--- ") || line.starts_with("+++ ") {
            out.push_str("\x1b[1m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else if line.starts_with("@@ ") {
            out.push_str("\x1b[36m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else if line.starts_with('+') {
            out.push_str("\x1b[32m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else if line.starts_with('-') {
            out.push_str("\x1b[31m");
            out.push_str(line);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(line);
        }
    }
    Ok(out)
}

fn dispatch_command(cmd: Commands) -> Result<()> {
    let cfg = Config::load()?;
    let stdout_color = stdout_color_enabled();
    let stderr_color = stderr_color_enabled();

    match cmd {
        Commands::Doctor { json } => {
            let report = probe_system(&cfg);
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "mement0 doctor (Linux {})\n",
                    sanitize_for_terminal(&report.kernel_release, false)
                );
                for c in &report.checks {
                    let badge = match (c.status, stdout_color) {
                        (CheckStatus::Pass, true) => "\x1b[32mPASS\x1b[0m",
                        (CheckStatus::Warn, true) => "\x1b[33mWARN\x1b[0m",
                        (CheckStatus::Fail, true) => "\x1b[31mFAIL\x1b[0m",
                        (CheckStatus::Pass, false) => "PASS",
                        (CheckStatus::Warn, false) => "WARN",
                        (CheckStatus::Fail, false) => "FAIL",
                    };
                    println!(
                        "  [{}] {:<34} {}",
                        badge,
                        sanitize_for_terminal(&c.name, false),
                        sanitize_for_terminal(&c.detail, false)
                    );
                    if let Some(ref hint) = c.hint {
                        println!("         hint: {}", sanitize_for_terminal(hint, false));
                    }
                }
                println!(
                    "\nData dir : {}",
                    sanitize_for_terminal(&cfg.data_dir().display().to_string(), false)
                );
                println!(
                    "Config   : {}",
                    sanitize_for_terminal(&Config::config_file_path().display().to_string(), false)
                );
            }
            if report.has_failures() {
                std::process::exit(2);
            }
            Ok(())
        }

        Commands::Whatif {
            allow_net,
            scope,
            yes,
            no,
            force,
            fuse,
            diff: show_diff,
            command,
        } => {
            let effective_allow_net = allow_net || cfg.whatif.allow_net_by_default;
            let effective_scope = match scope {
                Some(ScopeArg::Home) => WhatifScope::Home,
                Some(ScopeArg::Workspace) => WhatifScope::Workspace,
                None => cfg.whatif.scope,
            };

            if effective_allow_net {
                if stderr_color {
                    eprintln!(
                        "\x1b[33m[mement0 whatif] Warning: host network access enabled — remote/DB side effects cannot be rolled back.\x1b[0m"
                    );
                } else {
                    eprintln!(
                        "[mement0 whatif] Warning: host network access enabled — remote/DB side effects cannot be rolled back."
                    );
                }
            }

            let cwd = std::env::current_dir()?;
            let res = run_whatif(
                &cfg,
                &WhatifOptions {
                    command: command.clone(),
                    cwd,
                    allow_net: effective_allow_net,
                    scope: effective_scope,
                    force_fuse: fuse,
                },
            )?;
            let scratch_guard = ScratchGuard(res.scratch_dir.clone());

            if stderr_color {
                eprintln!(
                    "\n\x1b[1m[mement0 whatif]\x1b[0m backend={} exit={}",
                    sanitize_for_terminal(&res.backend_used, false),
                    res.exit_code
                );
            } else {
                eprintln!(
                    "\n[mement0 whatif] backend={} exit={}",
                    sanitize_for_terminal(&res.backend_used, false),
                    res.exit_code
                );
            }
            println!("{}", render_safe_summary(&res.diff, stdout_color));

            if res.diff.is_empty() {
                drop(scratch_guard);
                if res.exit_code != 0 {
                    std::process::exit(res.exit_code);
                }
                return Ok(());
            }

            if show_diff {
                println!(
                    "{}",
                    render_safe_unified_diff(
                        &res.diff,
                        cfg.whatif.max_diff_file_bytes,
                        stdout_color
                    )?
                );
            }

            if yes && res.exit_code != 0 && !force {
                if stderr_color {
                    eprintln!(
                        "\x1b[31m[mement0 whatif] Refusing to auto-apply changes with --yes because command exited with status {}. Re-run with --force to override.\x1b[0m",
                        res.exit_code
                    );
                } else {
                    eprintln!(
                        "[mement0 whatif] Refusing to auto-apply changes with --yes because command exited with status {}. Re-run with --force to override.",
                        res.exit_code
                    );
                }
                drop(scratch_guard);
                std::process::exit(res.exit_code);
            }

            let should_apply = if yes {
                true
            } else if no || !io::stdin().is_terminal() {
                false
            } else {
                prompt_whatif_action(&res.diff, cfg.whatif.max_diff_file_bytes, stdout_color)?
            };

            if should_apply {
                let store = Store::open(&cfg)?;
                let session_id = std::env::var("MEMENT0_SESSION_ID").ok();
                let cmd_str = command.join(" ");
                let report = apply_changes(
                    &store,
                    &res.diff,
                    &cmd_str,
                    session_id,
                    res.started_at_secs,
                    res.started_at_nanos,
                    force,
                )?;
                drop(scratch_guard);
                // Emit private OSC 7770 tx marker only inside a mement0 PTY session on a TTY
                if has_active_mement0_session() && io::stdout().is_terminal() {
                    print!("\x1b]7770;tx;{}\x07", report.tx_id);
                    let _ = io::stdout().flush();
                }
                let short = short_tx_id(&report.tx_id);
                if stdout_color {
                    println!(
                        "\x1b[32mApplied {} change(s).\x1b[0m Archived {} pre-images (undo via: undo {})",
                        report.applied_count,
                        format_bytes(report.bytes_archived),
                        sanitize_for_terminal(&short, false)
                    );
                } else {
                    println!(
                        "Applied {} change(s). Archived {} pre-images (undo via: undo {})",
                        report.applied_count,
                        format_bytes(report.bytes_archived),
                        sanitize_for_terminal(&short, false)
                    );
                }
            } else {
                drop(scratch_guard);
                println!("Discarded sandbox changes (real filesystem untouched).");
            }

            if res.exit_code != 0 {
                std::process::exit(res.exit_code);
            }
            Ok(())
        }

        Commands::Trace {
            cmd_display,
            command,
        } => {
            let store = Store::open(&cfg)?;
            let cwd = std::env::current_dir()?;
            let session_id = std::env::var("MEMENT0_SESSION_ID")
                .ok()
                .filter(|s| !s.is_empty());
            let res = run_trace(
                &cfg,
                &store,
                &TraceOptions {
                    command,
                    cwd,
                    session_id: session_id.clone(),
                    command_display: cmd_display,
                },
            )?;
            if let Some(ref tid) = res.tx_id {
                if session_id.is_some() && io::stdout().is_terminal() {
                    print!("\x1b]7770;tx;{}\x07", tid);
                    let _ = io::stdout().flush();
                }
            }
            if !res.skipped_files.is_empty() {
                if stderr_color {
                    eprintln!(
                        "\x1b[33m[mement0 undo] {} file(s) exceeded snapshot limits and cannot be restored.\x1b[0m",
                        res.skipped_files.len()
                    );
                } else {
                    eprintln!(
                        "[mement0 undo] {} file(s) exceeded snapshot limits and cannot be restored.",
                        res.skipped_files.len()
                    );
                }
            }
            if res.exit_code != 0 {
                std::process::exit(res.exit_code);
            }
            Ok(())
        }

        Commands::Undo {
            list,
            dry_run,
            force,
            global,
            limit,
            tx_id,
        } => {
            let store = Store::open(&cfg)?;
            let sess = if global {
                None
            } else {
                std::env::var("MEMENT0_SESSION_ID")
                    .ok()
                    .filter(|s| !s.is_empty())
            };

            if list {
                let txs = store.list_transactions(sess.as_deref(), limit)?;
                if txs.is_empty() {
                    println!("No tracked filesystem transactions found.");
                    return Ok(());
                }
                println!(
                    "{:<20} {:<10} {:<10} {:<6} {:<10} COMMAND",
                    "TX ID", "STATE", "WHEN", "FILES", "BACKEND"
                );
                for tx in txs {
                    let short = sanitize_for_terminal(&short_tx_id(&tx.tx_id), false);
                    let cmd_safe = sanitize_for_terminal(
                        tx.command_text.as_deref().unwrap_or("(unknown)"),
                        false,
                    );
                    println!(
                        "{:<20} {:<10} {:<10} {:<6} {:<10} {}",
                        short,
                        tx.state.as_str(),
                        format_relative_time(tx.created_at),
                        tx.files_count,
                        tx.backend.as_str(),
                        cmd_safe
                    );
                }
                return Ok(());
            }

            let target_id = match tx_id {
                Some(id) => id,
                None => {
                    let Some(latest) =
                        store.latest_tx_with_state(TxState::Committed, sess.as_deref())?
                    else {
                        println!("Nothing to undo.");
                        return Ok(());
                    };
                    latest.tx_id
                }
            };

            let report = undo_transaction(&store, &target_id, &RollbackOpts { dry_run, force })?;
            print_rollback_report("Undo", &report, stdout_color, stderr_color)?;
            Ok(())
        }

        Commands::Redo {
            dry_run,
            force,
            global,
            tx_id,
        } => {
            let store = Store::open(&cfg)?;
            let sess = if global {
                None
            } else {
                std::env::var("MEMENT0_SESSION_ID")
                    .ok()
                    .filter(|s| !s.is_empty())
            };

            let target_id = match tx_id {
                Some(id) => id,
                None => {
                    let Some(latest) =
                        store.latest_tx_with_state(TxState::Reverted, sess.as_deref())?
                    else {
                        println!("Nothing to redo.");
                        return Ok(());
                    };
                    latest.tx_id
                }
            };

            let report = redo_transaction(&store, &target_id, &RollbackOpts { dry_run, force })?;
            print_rollback_report("Redo", &report, stdout_color, stderr_color)?;
            Ok(())
        }

        Commands::Recall {
            query,
            cwd,
            failed,
            changes,
            limit,
            plain,
            id,
            copy,
        } => {
            let client = DaemonClient::new(cfg.clone());

            if let Some(cmd_id) = id {
                let Some(detail) = client.get_command_detail(cmd_id)? else {
                    bail!("command #{} not found", cmd_id);
                };
                if copy {
                    copy_to_clipboard(&detail.clean_output)?;
                    eprintln!("Copied clean output of command #{} to clipboard.", cmd_id);
                } else {
                    println!(
                        "#{} [exit={:?}] ({}) $ {}",
                        detail.record.cmd_id,
                        detail.record.exit_code,
                        sanitize_for_terminal(&detail.record.cwd, false),
                        sanitize_for_terminal(&detail.record.cmd_text, false)
                    );
                    if !detail.clean_output.is_empty() {
                        print!("{}", sanitize_for_terminal(&detail.clean_output, true));
                    }
                }
                return Ok(());
            }

            if !plain && !copy && io::stdin().is_terminal() && io::stdout().is_terminal() {
                return run_recall_tui(cfg, query, cwd, failed, changes, limit);
            }

            let rows = client.search_commands(SearchFilter {
                query,
                cwd_prefix: cwd,
                failed_only: failed,
                with_changes_only: changes,
                limit,
            })?;

            if rows.is_empty() {
                println!("No matching terminal history entries.");
                return Ok(());
            }

            if copy {
                if let Some(detail) = client.get_command_detail(rows[0].cmd_id)? {
                    copy_to_clipboard(&detail.clean_output)?;
                    eprintln!(
                        "Copied clean output of #{} (`{}`) to clipboard.",
                        rows[0].cmd_id,
                        sanitize_for_terminal(&rows[0].cmd_text, false)
                    );
                }
                return Ok(());
            }

            for r in rows {
                let status = match r.exit_code {
                    Some(0) => "OK",
                    Some(_) => "ERR",
                    None => "...",
                };
                let dur = r
                    .duration_ms
                    .map(format_duration)
                    .unwrap_or_else(|| "-".into());
                let tx_tag = r
                    .tx_files_count
                    .map(|n| format!(" [Δ {} files]", n))
                    .unwrap_or_default();
                println!(
                    "#{:<6} {:<3} {:>8} {:>7}  {}  $ {}{}",
                    r.cmd_id,
                    status,
                    format_relative_time(r.started_at),
                    dur,
                    sanitize_for_terminal(&r.cwd, false),
                    sanitize_for_terminal(&r.cmd_text, false),
                    tx_tag
                );
            }
            Ok(())
        }

        Commands::Session { shell, shell_args } => {
            let shell_path = shell
                .or_else(|| std::env::var("SHELL").ok())
                .unwrap_or_else(|| "/bin/bash".into());
            let code = run_pty_session(
                &cfg,
                &PtySessionOptions {
                    shell: shell_path,
                    shell_args,
                },
            )?;
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }

        Commands::Daemon {
            idle_timeout,
            stop,
            status,
        } => {
            let client = DaemonClient::new(cfg.clone());
            if stop {
                client.shutdown()?;
                println!("Stopped mement0d.");
                return Ok(());
            }
            if status {
                match client.ping() {
                    Ok(pid) => println!("mement0d running (pid={})", pid),
                    Err(_) => {
                        println!("mement0d is not running");
                        std::process::exit(1);
                    }
                }
                return Ok(());
            }
            run_daemon(&cfg, idle_timeout)
        }

        Commands::Gc { dry_run } => {
            let client = DaemonClient::new(cfg);
            let stats = client.run_gc(dry_run)?;
            let prefix = if dry_run { "[dry-run] " } else { "" };
            println!(
                "{}GC complete: pruned {} command(s), {} transaction(s), {} orphan blob(s), reclaimed {}.",
                prefix,
                stats.commands_pruned,
                stats.transactions_pruned,
                stats.blobs_deleted,
                format_bytes(stats.bytes_reclaimed)
            );
            Ok(())
        }

        Commands::Init { shell } => {
            match shell {
                ShellArg::Zsh => print!("{}", ZSH_INIT),
                ShellArg::Bash => print!("{}", BASH_INIT),
                ShellArg::Fish => print!("{}", FISH_INIT),
            }
            Ok(())
        }

        Commands::Classify { verbose, command } => {
            let joined = command.join(" ");
            match classify_command(&joined, &cfg.undo) {
                CommandAction::Track => {
                    if verbose {
                        println!("track");
                    }
                    Ok(())
                }
                CommandAction::Bypass(reason) => {
                    if verbose {
                        println!("bypass: {}", reason);
                    }
                    std::process::exit(1);
                }
            }
        }

        Commands::SandboxInit { .. } | Commands::TraceInit { .. } => unreachable!(),
    }
}

fn prompt_whatif_action(
    diff: &mement0_sandbox::SandboxDiff,
    max_diff_bytes: u64,
    color: bool,
) -> Result<bool> {
    loop {
        print!("\nApply these changes to real filesystem? [y]es / [N]o / [d]iff: ");
        io::stdout().flush()?;
        let mut line = String::new();
        let n = io::stdin().read_line(&mut line)?;
        if n == 0 {
            return Ok(false);
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "" | "n" | "no" | "q" | "quit" => return Ok(false),
            "d" | "diff" => {
                println!("{}", render_safe_unified_diff(diff, max_diff_bytes, color)?);
            }
            _ => println!("Please enter y, n, or d."),
        }
    }
}

fn print_rollback_report(
    verb: &str,
    report: &mement0_trace::RollbackReport,
    stdout_color: bool,
    stderr_color: bool,
) -> Result<()> {
    let short = sanitize_for_terminal(&short_tx_id(&report.tx_id), false);
    if !report.conflicts.is_empty() {
        if stderr_color {
            eprintln!(
                "\x1b[31m{} aborted due to {} external drift conflict(s) on tx {}:\x1b[0m",
                verb,
                report.conflicts.len(),
                short
            );
        } else {
            eprintln!(
                "{} aborted due to {} external drift conflict(s) on tx {}:",
                verb,
                report.conflicts.len(),
                short
            );
        }
        for c in &report.conflicts {
            eprintln!(
                "  - {}: {}",
                sanitize_for_terminal(&c.path, false),
                sanitize_for_terminal(&c.reason, false)
            );
        }
        eprintln!("Re-run with --force to override.");
        std::process::exit(3);
    }

    let prefix = if report.dry_run { "[dry-run] " } else { "" };
    println!(
        "{}{} transaction {} ({}):",
        prefix,
        verb,
        short,
        sanitize_for_terminal(report.command_text.as_deref().unwrap_or("unknown"), false)
    );
    for a in &report.actions {
        println!("  * {}", sanitize_for_terminal(a, false));
    }
    for s in &report.skipped {
        let safe_s = sanitize_for_terminal(s, false);
        if stdout_color {
            println!("  \x1b[33m! {}\x1b[0m", safe_s);
        } else {
            println!("  ! {}", safe_s);
        }
    }
    Ok(())
}
