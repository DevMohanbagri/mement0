# Mement0 — Minority Report, Undo, Redo, Déjà Vu?

[![CI](https://github.com/DevMohanbagri/mement0/actions/workflows/ci.yml/badge.svg)](https://github.com/DevMohanbagri/mement0/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)

**100% local, offline, deterministic, zero-AI** safety layer for the Linux terminal, unifying dry-run sandboxing (`whatif`), transactional rollback (`undo` / `redo`), and searchable terminal memory (`recall`) on one shared kernel and storage engine:

1. **`whatif <cmd>` — Instant Dry-Run Sandbox:** Runs commands inside unprivileged Linux namespaces (`user` + `mount` + `net`) with kernel `overlayfs` (`userxattr`, automatic `fuse-overlayfs` fallback) and Landlock write confinement. Shows a clean summary + colored unified diff of created, modified, and deleted files, then prompts `[y/N/d]` to atomically apply (recording an undoable transaction!) or discard.
2. **`undo` / `redo` — Transactional Ctrl+Z Outside Git:** Tracks filesystem mutations using a zero-read-overhead BPF `seccomp_unotify` CoW tracer, lazily snapshotting pre-images into a BLAKE3 Content-Addressed Store (with instant `FICLONE` reflinks on `btrfs`/`xfs`, Zstd fallback on `ext4`). Verifies `blake3` drift before every rollback so external edits are never silently clobbered.
3. **`recall [query]` — Always-On Searchable History + Unified TUI:** Passively captures command boundaries (OSC 133), exit codes, CWD, and compressed outputs via a zero-latency PTY proxy (`vte` alt-screen suppression for `vim`/`htop` + `\r` progress-bar normalization + `ECHO`-off password pause), indexed in SQLite FTS5 `trigram` and browsable in a unified `ratatui` timeline alongside linked file diffs.

### Why `Mement0` (with a zero) — and why "Minority Report, Undo, Redo, Déjà Vu?"

I originally wanted to call this project **Memento** (with an `o`), inspired by Christopher Nolan's film *Memento*—a story built around memory where every past event can only be trusted through concrete, verifiable artifacts. That mirrors what this tool does for your terminal: remembering prior filesystem states so you can cleanly revert mistakes (`undo`), verifying every file bit-for-bit with cryptographic hashes before touching disk, and keeping a searchable memory of what actually ran (`recall`).

Unfortunately, `memento` was already taken on crates.io, the Arch AUR, and several existing CLIs, leaving no clean way to claim it without package and `PATH` collisions—so **`Mement0`** (with a `0`) was the trade-off to keep the spirit of the name intact while staying conflict-free.

As for the tagline **"Minority Report, Undo, Redo, Déjà Vu?"**:
- **Minority Report (`whatif`):** See what a command will do *before* it actually happens—`whatif` runs it in an isolated kernel sandbox so you can inspect every file diff and stop mistakes before they ever touch real disk.
- **Undo (`undo`):** Revert a command that already ran—restoring deleted, modified, or renamed files from BLAKE3-verified local snapshots without silently clobbering newer edits.
- **Redo (`redo`):** Changed your mind after undoing? Re-apply a reverted transaction cleanly onto disk with the same drift checks.
- **Déjà Vu? (`recall`):** That sense that you have seen this exact error or command before—`recall` searches your captured terminal outputs and linked file changes verbatim, backed by verifiable local memory rather than guesswork.

---

## Quick Start

### 1. Build, Install & Check Host Capabilities

```bash
git clone https://github.com/DevMohanbagri/mement0.git
cd mement0
cargo install --path crates/mement0-cli
mement0 doctor
```

*(Optional multicall symlinks so `whatif`, `undo`, `redo`, and `recall` work even outside shell hooks:)*
```bash
for link in whatif undo redo recall; do
  ln -sf "$HOME/.cargo/bin/mement0" "$HOME/.cargo/bin/$link"
done
```

### 2. Enable Shell Integration

**Zsh (`~/.zshrc`):**
```zsh
eval "$(mement0 init zsh)"
# Optional: enable selective auto-undo tracking for mutating commands
export MEMENT0_AUTO_UNDO=1
```

**Bash (`~/.bashrc`):**
```bash
eval "$(mement0 init bash)"
# Optional: enable selective auto-undo wrappers for rm/mv/cp/sed/chmod/truncate
export MEMENT0_AUTO_UNDO=1
```

**Fish (`~/.config/fish/config.fish`):**
```fish
mement0 init fish | source
```

### 3. Daily Usage

```bash
# Dry-run destructive or complex commands before touching disk
whatif "sed -i 's/foo/bar/g' src/*.rs && rm -rf tmp/"
whatif --allow-net "curl -s https://example.com > index.html"

# Trace any command explicitly (or automatically with MEMENT0_AUTO_UNDO=1)
mement0 trace -- rm -rf old_assets/

# Inspect and roll back / re-apply filesystem transactions
undo --list
undo --dry-run
undo
redo

# Instant full-text search across past terminal outputs + linked file diffs
recall
recall "ECONNREFUSED"
recall --failed --plain
recall --copy "cargo test"

# Enforce disk quotas / reclaim unreferenced CAS blobs
mement0 gc --dry-run
mement0 gc
```

---

## Workspace Architecture

| Crate | Purpose |
| :--- | :--- |
| `mement0-core` | Config (`config.toml`), domain types, ignore/secret glob matcher, shell command classifier, `doctor` Linux capability probes |
| `mement0-store` | BLAKE3 + Zstd + `FICLONE` reflink CAS, SQLite WAL + FTS5 `trigram` schema, quota & refcount GC |
| `mement0-sandbox` | `whatif` engine: single-threaded namespace trampoline, kernel `overlayfs (userxattr)` + `fuse-overlayfs` fallback, Landlock write guard, diff & atomic transactional apply |
| `mement0-trace` | Hand-assembled cBPF `seccomp_unotify` CoW syscall supervisor, net-delta finalization, O(1) directory rename rollback, BLAKE3 drift-checked `undo`/`redo` |
| `mement0-pty` | Zero-latency `poll` PTY proxy, `SIGWINCH`/raw-mode guard, `ECHO`-off password pause, OSC 133 parser, `vte` alt-screen suppressor & `\r`/CSI normalizer |
| `mement0-daemon` | `mement0d` single-writer Unix socket IPC server (`SO_PEERCRED` auth, lazy auto-start, idle timeout, direct-SQLite fallback) |
| `mement0-tui` | `ratatui` unified timeline + live FTS5 search + CAS file-diff inspector + clipboard copy + inline `undo`/`redo` |
| `mement0` (`crates/mement0-cli`) | Single multicall binary (`mement0`, `whatif`, `undo`, `redo`, `recall`) |

## Documentation & Engineering Context

- [docs/architecture_plan.md](./docs/architecture_plan.md) — Complete system architecture, locked-in design decisions, crate/file map, SQLite/CAS schema, and security invariants.
- [docs/walkthrough.md](./docs/walkthrough.md) — Implementation summary, audit hardening changelog, and live Linux verification results (56/56 tests).

## Ubuntu 23.10+ / 24.04+ Note

Ubuntu enables `kernel.apparmor_restrict_unprivileged_userns = 1` by default. Install the bundled AppArmor profile to enable native kernel `overlayfs` in `whatif`:

```bash
sudo install -Dm644 packaging/apparmor/mement0 /etc/apparmor.d/mement0
sudo apparmor_parser -r /etc/apparmor.d/mement0
```

## Contributing & Security

- Contributions are welcome—see [CONTRIBUTING.md](./CONTRIBUTING.md).
- To report a security vulnerability in the sandbox, seccomp tracer, or storage layer, see [SECURITY.md](./SECURITY.md).

## License

Mement0 is free software licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**—see [LICENSE](./LICENSE). Anyone who distributes modified versions or offers Mement0 over a network must release the corresponding source code under the same AGPLv3 terms.
