# Mement0 — Architecture Plan & Engineering Reference

> **Status:** Implemented, security-hardened (P0 + P1 + key P2 audit pass complete), and verified on Linux `7.2.15` (`btrfs` + `userns` + `overlayfs userxattr` + Landlock + `seccomp_unotify` + `FICLONE`), with **0 compiler warnings** and **56/56 passing tests** (`cargo test --workspace`).
>
> **Purpose of This Document:** Authoritative context and architecture reference for future sessions, contributors, and add-on development—capturing the exact implemented workspace structure, locked-in design decisions, kernel/IPC protocols, storage schema, non-negotiable security invariants, and remaining optional enhancements.

---

## 1. Product Vision & Locked-In Design Decisions

**Mement0** (*Minority Report, Undo, Redo, Déjà Vu?*) is a **100% local, offline, deterministic, zero-AI** Linux-first safety layer for the terminal unifying three primitives on one shared Rust workspace and storage engine:

1. **`whatif <cmd>` (Instant Dry-Run Sandbox):** Runs commands inside unprivileged Linux namespaces (`user`, `mount`, `ipc`, optional `net`) with kernel `overlayfs (userxattr)` (fail-closed `fuse-overlayfs` fallback) + Linux Landlock write confinement. Displays a sanitized change summary and colored unified diff, then prompts `[y/N/d]` to atomically apply (automatically recording an `undo`-able transaction!) or discard.
2. **`undo` / `redo` (Real Ctrl+Z Outside Git):** Tracks filesystem mutations via a zero-read-overhead cBPF `seccomp_unotify` CoW supervisor, lazily snapshotting pre-images into a BLAKE3 Content-Addressed Store (instant zero-copy `FICLONE` reflinks on `btrfs`/`xfs`, Zstd level 3 fallback on `ext4`). Enforces BLAKE3 + metadata drift checks and symlink-safe restoration before mutating disk.
3. **`recall [query]` (Always-On Searchable History + Unified TUI):** Passively captures command boundaries (OSC 133 + nonce-authenticated private OSC 7770), exit codes, CWD, and normalized/compressed terminal output via a zero-latency PTY proxy (`vte` alt-screen suppression + `\r`/CSI line normalizer + `!ECHO` password pause), indexed in SQLite FTS5 `trigram` and browsable in a unified `ratatui` TUI alongside linked file diffs and confirmed inline `undo`/`redo`.

### Locked-In Architectural Decisions

| Decision Area | Locked Choice | Implementation Details |
| :--- | :--- | :--- |
| **Language & Distribution** | **Rust** (8-crate Cargo workspace, single multicall binary `mement0`) | Supports direct invocation (`mement0 whatif`) and multicall symlinks/hardlinks (`whatif`, `undo`, `redo`, `recall`). |
| **`undo` Tracking Model** | **Selective auto-tracking (`seccomp_unotify`)** keeping the interactive shell clean | Interactive shell never sets `PR_SET_NO_NEW_PRIVS`, so `sudo`, `podman`, `fusermount3`, `vim`, and `tmux` work natively. `MEMENT0_AUTO_UNDO=1` in Zsh wraps only safe simple commands (never `/bin/sh -c` on unexported vars/aliases). |
| **`whatif` Default Isolation** | **Workspace scope (`$PWD`) + `/tmp` overlay, offline by default (`CLONE_NEWNET`)** | `--scope=home` and `--allow-net` opt-in; Landlock ABI probe blocks writes/truncates outside overlaid roots; `/run/user/$UID` masked with empty read-only `tmpfs`; IPC env vars scrubbed. |
| **Multi-Tab Concurrency** | **Auto-started local user daemon (`mement0d`)** over Unix domain socket | Single SQLite WAL writer behind `$XDG_RUNTIME_DIR/mement0/daemon.sock` (`0600`, `flock`, mutual `SO_PEERCRED` auth, `setsid` double-fork detach, idle timeout) with direct-SQLite fallback on transport errors only. |
| **Terminal Capture Boundary** | **Transparent PTY proxy (`mement0 session`)** via `eval "$(mement0 init <shell>)"` | Auto-execs once per top-level interactive shell or new `tmux` pane (`MEMENT0_SESSION_ID` + `TMUX_PANE` guards). Works identically across Ghostty, Kitty, Alacritty, WezTerm, GNOME Terminal, and SSH. |
| **Full-Text Search Index** | **SQLite FTS5 `trigram` (`case_sensitive 0`)** | Enables grep-like substring matching (`ECONNREFUSED`, `server.rs:108`, hex IDs) for `>= 3` char queries, with escaped `LIKE` fallback for 1–2 char queries. |

---

## 2. System Architecture

```mermaid
flowchart TD
    User["User Terminal (Ghostty / Kitty / Alacritty / tmux)"] <--> PTY["mement0-pty (Non-Blocking PTY Proxy + OSC 133/7770 + vte)"]
    PTY <--> Shell["Interactive Shell (zsh / bash / fish + Nonce Hooks)"]

    Shell -->|"whatif cmd"| Sandbox["mement0-sandbox (userns + mountns + ipcns + netns + overlayfs + Landlock)"]
    Shell -->|"mement0 trace / auto-undo"| Tracer["mement0-trace (cBPF seccomp_unotify CoW Supervisor + Rollback)"]
    Shell -->|"recall / undo / redo"| CLI["mement0-cli & mement0-tui (ratatui Unified Timeline)"]

    PTY -->|"Bounded non-blocking channel"| Daemon["mement0d (Single-Writer Daemon, SO_PEERCRED + flock)"]
    Sandbox -->|"On [y] apply: archive pre-images + Tx"| Store["mement0-store (SQLite WAL + FTS5 trigram + CAS)"]
    Tracer -->|"Lazy CoW snapshot + FinalizeBlobTracker"| Store
    CLI <-->|"Postcard IPC (Unix Socket)"| Daemon
    Daemon --> Store
    Store --> CAS["CAS Blobs (0700 dirs, 0600 files: <hash>.raw | <hash>.zst)"]
    Daemon --> GC["Transactional Grace-Period GC"]
```

---

## 3. Repository & Crate Map (~17k LOC across 8 Crates)

```text
mement0/
├── Cargo.toml                              # Workspace manifest & pinned shared deps
├── README.md                               # Quick start, usage, Ubuntu AppArmor setup
├── docs/
│   ├── architecture_plan.md                # This living architecture & invariant reference
│   ├── releasing.md                        # GitHub Releases, crates.io, and AUR release checklist
│   └── walkthrough.md                      # Build, hardening, and test verification record
├── crates/
│   ├── mement0-core/src/
│   │   ├── config.rs         (428 lines)   # XDG config/data/cache/runtime, verified 0700 ensure_dirs
│   │   ├── classify.rs       (743 lines)   # Shell lexer & selective auto-undo command classifier
│   │   ├── doctor.rs         (523 lines)   # Live Linux kernel/userns/overlayfs/seccomp/FICLONE probes
│   │   ├── ignore.rs          (83 lines)   # GlobSet path & case-insensitive secret matchers
│   │   └── types.rs          (310 lines)   # Shared domain types, UUIDv7 IDs, formatting helpers
│   ├── mement0-store/src/
│   │   ├── cas.rs            (703 lines)   # Strict 64-hex CAS, single-open store, .raw/.zst codecs, FICLONE
│   │   ├── db.rs            (1023 lines)   # SQLite WAL + FTS5 trigram, prefix disambiguation, session isolation
│   │   └── gc.rs             (236 lines)   # Transactional grace-period GC & rollback-based dry-run
│   ├── mement0-sandbox/src/
│   │   ├── mountinfo.rs      (287 lines)   # /proc/self/mountinfo UTF-8 parser, 0700 non-nested scratch
│   │   ├── runner.rs        (1248 lines)   # Re-exec trampoline, namespaces, overlayfs, Landlock ABI, O_CLOEXEC status pipe
│   │   ├── diff.rs           (849 lines)   # Kernel + fuse-overlayfs (.wh.*) walker, symlink-safe diffs
│   │   └── apply.rs          (771 lines)   # Drift-checked atomic apply, deferred 0555 dir chmod, Tx recording
│   ├── mement0-trace/src/
│   │   ├── bpf.rs            (496 lines)   # Hand-assembled cBPF (denies foreign-arch, x32, io_uring_setup)
│   │   ├── supervisor.rs    (2630 lines)   # seccomp_unotify loop, symlink/rename/type-change net-delta, FinalizeBlobTracker
│   │   └── rollback.rs      (1051 lines)   # Symlink-safe undo/redo, full drift checks, pre-rename remapping
│   ├── mement0-pty/src/
│   │   ├── vt.rs            (1118 lines)   # vte parser, nonced OSC 7770/133, bounded VirtualLineBuffer, RawStreamFilter
│   │   └── proxy.rs          (644 lines)   # Non-blocking PTY proxy, self-pipe signals, pre-fork envp, !ECHO pause
│   ├── mement0-daemon/src/
│   │   ├── protocol.rs       (171 lines)   # Postcard framing, incremental read_frame, verify_peer_uid, DeadlineStream
│   │   ├── server.rs         (224 lines)   # mement0d loop, daemon.lock flock, umask(0o177) bind, post-reply GC
│   │   └── client.rs         (306 lines)   # Client SO_PEERCRED, setsid double-fork spawn, non-autostart ping/stop
│   ├── mement0-tui/src/
│   │   └── lib.rs           (1059 lines)   # ratatui timeline, live FTS5 search, lazy diffs, modal undo/redo, safe clipboard
│   └── mement0-cli/
│       ├── shell/
│       │   ├── mement0.zsh    (101 lines)   # Zsh PTY attach, nonced OSC 7770/133, safe ZLE auto-undo
│       │   ├── mement0.bash   (117 lines)   # Bash PTY attach, prefix+suffix PROMPT_COMMAND preserving $?
│       │   └── mement0.fish    (66 lines)   # Fish PTY attach, nonced OSC 7770/133, base64 fallback
│       ├── src/main.rs        (942 lines)   # Multicall CLI, trampolines, terminal sanitization, RAII ScratchGuard
│       └── tests/integration.rs (504 lines) # 8 live Linux kernel + security regression end-to-end tests
├── .github/workflows/
│   ├── ci.yml                               # x86_64 + aarch64 rustfmt, clippy, kernel tests, release check
│   └── release.yml                          # Tag-triggered static musl releases + optional crates.io publish
└── packaging/
    ├── apparmor/mement0        (15 lines)   # Ubuntu 24.04+ userns profile (root-owned paths only)
    ├── aur/
    │   ├── PKGBUILD                         # Arch Linux source build AUR package (`mement0`)
    │   └── mement0-bin/PKGBUILD             # Arch Linux prebuilt static binary AUR package (`mement0-bin`)
    └── nix/flake.nix          (31 lines)    # Nix package definition
```

### Core Crate Dependencies
- **Syscalls & Linux:** `rustix` (`fs`, `process`, `termios`, `pty`, `mount`, `event`, `net`, `thread`, `param`, `system`), `libc`
- **Hashing & Compression:** `blake3`, `zstd`
- **Storage & Search:** `rusqlite` (`bundled`, SQLite WAL + FTS5 `trigram`)
- **Terminal & TUI:** `vte`, `ratatui`, `crossterm`, `similar`
- **CLI, Config & IPC:** `clap` (`derive`), `serde`, `serde_json`, `toml`, `postcard`, `base64`, `globset`, `uuid` (`v7`, `v4`), `tempfile`, `dirs`, `anyhow`, `thiserror`

---

## 4. Unified Storage & IPC Specification

### On-Disk Layout (All Directories Enforced `0700`, All Blobs/DB/Temps `0600`)
- `~/.config/mement0/config.toml` — Optional TOML overrides (defaults work zero-config).
- `~/.local/share/mement0/state.db` — SQLite WAL (`PRAGMA auto_vacuum = INCREMENTAL` set *before* `WAL`, `foreign_keys = ON`, `busy_timeout = 5000`).
- `~/.local/share/mement0/blobs/<h0..2>/<h2..4>/<blake3_64hex>.{raw,zst}` — Content-addressed immutable blobs (`.raw` for zero-copy `FICLONE` reflinks, `.zst` for Zstd level 3; legacy unsuffixed fallback supported on read).
- `$XDG_RUNTIME_DIR/mement0/daemon.sock` (fallback: `<data_dir>/run/daemon.sock`, never unverified `/tmp`) + `daemon.lock` (`flock` exclusive lock).

### SQLite Tables (`crates/mement0-store/src/db.rs`)
- `sessions(session_id PK, tty_name, tmux_pane, shell, pid, started_at, ended_at)`
- `blobs(hash PK, size_uncompressed, size_stored, codec IN ('raw_reflink','zstd'), refcount, created_at, last_accessed_at)`
- `transactions(tx_id PK, session_id FK, command_text, backend IN ('whatif_apply','seccomp_trace'), state IN ('recording','applying','committed','rolling_back','reverted'), root_cwd, files_count, bytes_saved, created_at, reverted_at)`
- `tx_ops(op_id PK, tx_id FK, seq, op_type IN ('create','modify','delete','rename','mkdir','rmdir','chmod','symlink'), path, old_path, pre_blob_hash FK, post_blob_hash FK, pre_meta_json, post_meta_json, skipped_reason)`
- `commands(cmd_id PK, session_id FK, seq, cmd_text, cwd, exit_code, started_at, ended_at, duration_ms, had_alt_screen, truncated, raw_blob_hash FK, bytes_raw, tx_id FK)`
- `commands_fts` — `VIRTUAL TABLE ... USING fts5(cmd_text, cwd, clean_output, tokenize='trigram case_sensitive 0')`

---

## 5. Non-Negotiable Security & Correctness Invariants

Any future add-on or refactor **must preserve** these invariants established during our security hardening pass:

1. **No `fork()` in Multi-Threaded Code:** Always use single-threaded re-exec trampolines (`__sandbox-init`, `__trace-init`) or zero-allocation pre-prepared `envp`/`argv` + `execve` (never `putenv` or heap allocation after `fork`).
2. **Sandbox Confinement (`mement0-sandbox`):**
   - Never use an exit code as a setup-failure sentinel—use the `O_CLOEXEC` status pipe (`MEMENT0_SANDBOX_ERR_FD`).
   - Always probe Landlock ABI version (`REFER` v2, `TRUNCATE` v3, `IOCTL_DEV` v5), open rules with `O_PATH|O_CLOEXEC`, restrict PTY writes to own TTY only, mask `/run/user/$UID` with empty read-only `tmpfs`, scrub session IPC env vars, and **fail closed** (including in `run_fuse_overlay`).
   - Never put user-writable paths (like `/home/*/.cargo/bin/mement0`) in `packaging/apparmor/mement0`.
   - Defer directory `chmod` deepest-first after populating children (`0555` dir safety), strip SUID/SGID (`mode & 0o0777`), and never open non-regular files (FIFOs/sockets/devices) with `File::open`.
3. **Seccomp & Rollback (`mement0-trace`):**
   - Deny foreign-arch syscalls (`int 0x80` / AArch32), x32 ABI (`nr >= 0x40000000`), and `io_uring_setup` with `ENOSYS`.
   - Always validate `SECCOMP_IOCTL_NOTIF_ID_VALID` *after* `/proc/<pid>` lookups, use aligned `cmsghdr` buffers + `MSG_CMSG_CLOEXEC`, and enforce `max_file_size_bytes`/`max_tx_bytes` on both pre- and post-images.
   - In `rollback.rs`: reject `..` path traversal, never follow symlinks on `chmod` (`O_NOFOLLOW` + `fchmod`), remap pre-rename paths during `redo` preflight, track multi-op same-path transitions (`Delete`+`Symlink`), and defer `0555` directory modes deepest-first.
4. **CAS, SQLite, GC & Daemon (`mement0-store`, `mement0-daemon`, `mement0-core`):**
   - Validate 64-char lowercase hex hashes in `CasStore::blob_path`; single-open `O_RDONLY|O_NOFOLLOW|O_NONBLOCK` + `S_ISREG` in `store_file`; cap Zstd decompression + verify BLAKE3 digest on read/restore.
   - Never fall back to shared unverified `/tmp` paths; enforce `0700` dirs + `0600` blobs/temps; require `SO_PEERCRED` on **both** daemon accept and client connect; hold `daemon.lock` `flock` and bind with `umask(0o177)`.
   - GC must enforce a blob grace period (10 min), run inside `BEGIN IMMEDIATE` deleting DB rows (`DELETE ... RETURNING`) *before* unlinking disk blobs, use `i128` saturating age math, and never prune active transactions.
   - Escape all `LIKE` wildcards (`ESCAPE '\'`), reject ambiguous `tx_id` prefixes (`LIMIT 2`), and keep `latest_tx_with_state` strictly scoped to `session_id` unless `--global`.
5. **Shell, PTY, CLI & TUI (`shell/`, `mement0-pty`, `mement0-cli`, `mement0-tui`):**
   - Never rewrite Zsh commands containing unexported vars, substitutions, globs, or aliases into `/bin/sh -c`.
   - Authenticate private OSC 7770 with the per-session non-exported `MEMENT0_OSC_NONCE` (immediately `unset` from env), reject mid-command `7770;start`/`133;C`, and keep `VirtualLineBuffer` strictly bounded in rows & columns.
   - Sanitize all untrusted strings (`sanitize_for_terminal`) before printing in CLI or rendering in `ratatui`; use char-safe 18-char UUIDv7 `short_tx_id`; guard TUI `u`/`r` behind plain-key modifier checks + confirmation modal; install RAII + panic-hook terminal restoration; never inject multicall subcommand on `__sandbox-init`/`__trace-init`.

---

## 6. Build, Verification & Future Add-On Roadmap

### Standard Verification Commands
```bash
cd mement0
cargo test --workspace            # 56/56 tests (48 unit + 8 live Linux kernel integration tests)
./target/debug/mement0 doctor      # Live kernel/userns/overlayfs/seccomp/FICLONE capability check
cargo build --release -p mement0
```

### Optional Future Polish / Add-Ons (Deferred P2/Packaging)
- **Nix flake polish:** Move `flake.nix` to repo root with committed `flake.lock` for direct `nix run github:DevMohanbagri/mement0` support.
- **Transaction recovery CLI:** Add `mement0 undo --recover <tx_id>` to inspect/resume or clear transactions left in `applying`/`rolling_back` after a power loss or `SIGKILL`.
- **Linux kernel extensions:** Optional `CLONE_NEWPID` fork inside `whatif` trampoline + Landlock ABI v6 (`LANDLOCK_SCOPE_SIGNAL` / `SCOPE_ABSTRACT_UNIX_SOCKET`), and `openat2(RESOLVE_BENEATH)` dirfd traversal in `apply.rs` and `rollback.rs`.
- **Binary path preservation:** Store non-UTF-8 Unix paths and symlink targets losslessly (e.g., base64/raw bytes) end-to-end across SQLite and `TxOp`.
