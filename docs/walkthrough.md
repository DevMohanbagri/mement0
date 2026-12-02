# Walkthrough: Mement0 — Déjà Vu Undo & Safety Layer for the Linux Terminal

The complete 8-crate Rust workspace has been implemented, audited across 5 parallel slices, security-hardened (all P0 + P1 + key P2 findings resolved), and verified end-to-end on Linux `7.2.15` (`btrfs`). See [architecture_plan.md](./architecture_plan.md) for the complete architecture, schema, and security invariants.

---

## 1. What Was Built

| Component | Key Files | Capabilities Implemented |
| :--- | :--- | :--- |
| **Workspace & Config** | `Cargo.toml`, `crates/mement0-core/src/{config,classify,doctor,ignore,types}.rs` | Verified `0700` XDG config/data/cache/runtime directories (no shared `/tmp` fallbacks), shell-aware command classifier, case-insensitive secret & ignore glob matchers, and live Linux capability probes (`userns`, `overlayfs userxattr`, `tmpfs xattr`, `seccomp_unotify`, `FICLONE`) with `NamedTempFile` + `fsetxattr` and `EINTR`-safe `waitpid`. |
| **Unified Storage & CAS** | `crates/mement0-store/src/{cas,db,gc}.rs` | Strict 64-hex BLAKE3 Content-Addressed Store (`0700` dirs, `0600` blobs, single-open `O_NOFOLLOW|O_NONBLOCK` + `S_ISREG`, `.raw` `FICLONE` reflinks / `.zst` Zstd codecs, bounded decompression + BLAKE3 verify); SQLite WAL (`auto_vacuum = INCREMENTAL` before `WAL`) + FTS5 `trigram` schema with escaped `LIKE` & prefix disambiguation; transactional grace-period GC with rolled-back `dry_run`. |
| **`whatif` Sandbox Engine** | `crates/mement0-sandbox/src/{mountinfo,runner,diff,apply}.rs`, `packaging/apparmor/mement0` | Single-threaded re-exec trampoline (`__sandbox-init`), `O_CLOEXEC` status pipe (`MEMENT0_SANDBOX_ERR_FD`), unprivileged `CLONE_NEWUSER \| CLONE_NEWNS \| CLONE_NEWIPC \| CLONE_NEWNET`, identity-preserving UID/GID map, `/run/user/$UID` read-only empty `tmpfs` masking, session IPC env scrubbing, Landlock ABI probe (`REFER`/`TRUNCATE`/`IOCTL_DEV`, own-TTY-only PTY write, fail-closed), kernel `overlayfs (userxattr)` + fail-closed `fuse-overlayfs` fallback, `.wh.*` whiteout/opaque/special-file-safe diffing, and drift-checked atomic apply creating an `undo`-able transaction. |
| **`undo` / `redo` Engine** | `crates/mement0-trace/src/{bpf,supervisor,rollback}.rs` | Hand-assembled cBPF `SECCOMP_RET_USER_NOTIF` filter (zero read overhead; denies foreign-arch `int 0x80`/AArch32, x32 ABI, and `io_uring_setup` with `ENOSYS`; traps `fchmod`/`mknod`/`mknodat`), aligned `SCM_RIGHTS` + `MSG_CMSG_CLOEXEC` handshake, symlink/dotdot-aware path resolution, `openat2` flag parsing, file-type transitions, oversized file `mv` (`Rename`), chained directory renames, `FinalizeBlobTracker` post-image caps, and symlink-safe `O_NOFOLLOW` `fchmod` + deferred `0555` dir mode + pre-rename drift-checked `undo`/`redo`. |
| **PTY Proxy & Daemon** | `crates/mement0-pty/src/{vt,proxy}.rs`, `crates/mement0-daemon/src/{protocol,server,client}.rs` | Non-blocking `poll` PTY proxy (`POLLOUT` outbound queue, pre-fork `envp` + `execve`, `O_NOCTTY`, `SIGTERM`/`SIGHUP`/`SIGPIPE` self-pipe, `!ECHO` password pause), `vte` alt-screen suppressor, bounded `VirtualLineBuffer`, nonced OSC 7770/133 + hardened `PrivateOscStripper`/`RawStreamFilter`, and `mement0d` Unix socket daemon (`daemon.lock` `flock`, `umask(0o177)`, mutual `SO_PEERCRED`, incremental `read_frame`, `setsid` double-fork detach, post-reply GC, non-autostart `ping`/`stop`). |
| **Unified TUI, CLI & Shell Hooks** | `crates/mement0-tui/src/lib.rs`, `crates/mement0-cli/src/main.rs`, `shell/mement0.{zsh,bash,fish}`, `packaging/` | `ratatui` unified timeline + live FTS5 search + lazy CAS diff viewer + modal-confirmed `u`/`r` undo/redo + RAII/panic terminal restoration + gated/timed clipboard copy; multicall CLI (`mement0`, `whatif`, `undo`, `redo`, `recall`, hardlink fork-bomb safe) with terminal escape sanitization and 18-char UUIDv7 `short_tx_id`; hardened Zsh/Bash/Fish hooks + AUR/Nix/AppArmor packaging. |

---

## 2. Key Bugs Caught & Hardening Highlights

### Caught During Initial Live Kernel Verification
1. **PTY `POLLHUP` hang on child exit (`mement0-pty/src/proxy.rs`):** Keeping an open slave PTY FD in the parent prevented Linux from sending `POLLHUP` to `master_fd`. Fixed by calling `termios::tcgetattr(master_fd)` directly.
2. **Landlock `/tmp` write grant when `/tmp` wasn't overlaid (`mement0-sandbox/src/runner.rs`):** Restricted Landlock `/tmp` write rules strictly to when `mount_overlay("/tmp", ...)` actually succeeds.
3. **Zero-mutation `seccomp_unotify` exit (`mement0-trace/src/supervisor.rs`):** Added `poll(notif_fd)` before `SECCOMP_IOCTL_NOTIF_RECV` so commands making zero mutating syscalls exit immediately on `POLLHUP`.

### Caught During Full 5-Slice Security Audit & Fixed in Hardening Pass
1. **Zsh `MEMENT0_AUTO_UNDO=1` empty-variable hazard (`shell/mement0.zsh`):** Prevented rewriting commands containing `$VAR`/globs/aliases/leading spaces into `/bin/sh -c`; wrapped only safe resolved simple commands with `--cmd-display=${(q)line}` and chained existing `accept-line`.
2. **Unconfined `fuse-overlayfs` & `timeout(1)` exit-124 collision (`mement0-sandbox/src/runner.rs`):** Made `run_fuse_overlay` fail-closed and replaced the exit-124 sentinel with an `O_CLOEXEC` status pipe.
3. **AppArmor user-writable path (`packaging/apparmor/mement0`):** Removed `/home/*/.cargo/bin/mement0`, leaving only root-owned `/usr/bin/mement0` and `/usr/local/bin/mement0`.
4. **Daemon `/tmp` socket hijacking & GC in-flight blob race (`mement0-core`, `mement0-store`, `mement0-daemon`):** Eliminated unverified `/tmp` fallbacks, added mutual `SO_PEERCRED` + `daemon.lock` `flock`, and switched GC to transactional `BEGIN IMMEDIATE` + 10-minute grace period + `DELETE ... RETURNING` before unlinking disk blobs.
5. **BPF foreign-arch/x32 bypass & rollback multi-op/pre-rename drift (`mement0-trace`):** Denied non-native arch and x32 syscalls with `ENOSYS`, hardened symlink/chmod rollback safety, and added same-path multi-op + pre-rename remapping in undo/redo preflight checks.
6. **OSC spoofing, `VirtualLineBuffer` OOM, escape injection & hardlink fork-bomb (`mement0-pty`, `mement0-cli`, `mement0-tui`):** Added `MEMENT0_OSC_NONCE` auth, bounded row/col allocations, terminal control-char sanitization, TUI undo confirmation modal + panic-hook restoration, and trampoline multicall bypass.

---

## 3. Final Verification Results

### Full Workspace Build & Test Run (`cargo test --workspace`)
- **0 compiler errors, 0 compiler warnings** across all 8 crates.
- **56/56 tests passing** in `0.29s`:
  - `mement0-cli` live Linux kernel integration tests (**8/8 passed**): `doctor_probes_succeed`, `whatif_discard_leaves_real_fs_untouched_and_blocks_outside_writes`, `whatif_apply_creates_undoable_and_redoable_transaction`, `whatif_refuses_sudo_upfront`, `seccomp_trace_undo_redo_sed_rm_mv_and_drift_protection`, `pty_session_captures_osc133_into_fts5_recall_and_gc`, `shell_init_and_classify_work`, and `security_regressions_sandbox_cli_daemon_and_multicall` (verifying single-string `whatif "sudo ..."`, `--yes --no` conflict, `exit 124` status pipe, Landlock ABI v3 `truncate` blocking + `SSH_AUTH_SOCK` scrubbing, non-autostarting `daemon --status`/`--stop`, hardlinked `whatif` multicall non-recursion, and `%` wildcard rejection).
  - `mement0-sandbox`: **15/15 unit tests passed**
  - `mement0-trace`: **10/10 unit tests passed**
  - `mement0-store`: **8/8 unit tests passed**
  - `mement0-core`: **5/5 unit tests passed**
  - `mement0-pty`: **4/4 unit tests passed**
  - `mement0-daemon`: **3/3 unit tests passed**
  - `mement0-tui`: **3/3 unit tests passed**

### Live `mement0 doctor` Output on Host
```text
mement0 doctor (Linux 7.2.15-4-omarchy)

  [PASS] Linux Kernel                       7.2.15-4-omarchy (>= 5.11 supports unprivileged overlayfs userxattr)
  [PASS] Unprivileged User Namespaces       unshare(CLONE_NEWUSER | CLONE_NEWNS) succeeded
  [PASS] Unprivileged OverlayFS (userxattr) Native kernel overlayfs mount succeeded without root
  [PASS] Runtime Scratch xattr (tmpfs)      /run/user/1000/mement0 supports user.* xattrs (fast tmpfs scratch enabled)
  [WARN] fuse-overlayfs Fallback            fuse-overlayfs not installed (optional fallback when native overlayfs is unavailable)
  [PASS] seccomp_unotify CoW Tracer         SECCOMP_FILTER_FLAG_NEW_LISTENER available unprivileged
  [PASS] Copy-on-Write Reflinks (FICLONE)   Supported on ~/.local/share/mement0 (instant zero-copy snapshots enabled)
```
