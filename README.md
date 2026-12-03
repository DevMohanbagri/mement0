# Mement0 — Minority Report, Undo, Redo, Déjà Vu?

[![CI](https://github.com/DevMohanbagri/mement0/actions/workflows/ci.yml/badge.svg)](https://github.com/DevMohanbagri/mement0/actions/workflows/ci.yml)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](./LICENSE)

**A safety net and memory layer for the Linux terminal — 100% local, offline, and zero-AI.**

![Mement0 terminal demo showing whatif, undo/redo, and recall TUI](docs/demo.gif)

*[Watch full 1440p 60fps MP4](docs/demo.mp4) · Reproducible via `demo/render_demo.py` or `vhs demo/mement0.tape`*

Ever wish your terminal had a **preview button** before running a risky command, a real **Ctrl+Z** when you accidentally delete or overwrite files outside Git, and a **searchable memory** of every error message and output you've ever seen? That is what **Mement0** gives you in one fast, single-binary tool:

| Command | Think of it as... | What it does in plain English |
| :--- | :--- | :--- |
| **`whatif`** | **Minority Report** *(Preview the future)* | Runs a command in a safe, fake copy of your folder first. You see every file it would change or delete, then choose to **apply** or **cancel**—without ever risking your real files. |
| **`undo`** | **Ctrl+Z for your terminal** | Reverses file changes from a command that already ran—bringing back deleted, modified, or renamed files without overwriting newer edits. |
| **`redo`** | **Ctrl+Y** | Changed your mind after running `undo`? Cleanly re-applies the reverted changes. |
| **`recall`** | **Déjà Vu?** *(Searchable terminal memory)* | Searches every past command, its terminal output, and the exact file changes it made—all in one interactive screen. |

### Why `Mement0` (with a zero) — and why *"Minority Report, Undo, Redo, Déjà Vu?"*

I originally wanted to call this project **Memento** (with an `o`), inspired by Christopher Nolan's film *Memento*—a story built around memory where past events can only be trusted through concrete, verifiable artifacts. That mirrors what this tool does for your terminal: remembering prior file states so you can cleanly revert mistakes (`undo`), verifying every file bit-for-bit before touching disk, and keeping a searchable memory of what actually ran (`recall`).

Because `memento` was already taken on crates.io, the Arch AUR, and several existing CLIs, **`Mement0`** (with a `0`) keeps the spirit of the name while avoiding package and `PATH` collisions.

---

## Everyday Guide: How to Use Each Feature

### 1. Preview risky commands before they touch your files (`whatif`)

**When to use it:** You are about to bulk-edit files, run a complex cleanup command, or test an unfamiliar script from the internet—and you want to see what it will actually do before committing.

```bash
whatif "sed -i 's/old_url/new_url/g' docs/*.md && rm -rf old_drafts/"
```

**What happens step by step:**
1. Mement0 runs the command inside an isolated copy of your current folder (and blocks internet access by default for safety).
2. Your real files stay completely untouched while it runs.
3. Mement0 prints a clear list of every file that was created, modified, or deleted, and asks:
   ```text
   Apply these changes to real filesystem? [y]es / [N]o / [d]iff:
   ```
   - Type **`d`** to inspect the exact line-by-line diff.
   - Type **`y`** to apply the changes to your real folder *(Mement0 automatically saves a backup first, so even an applied `whatif` can be undone later!)*.
   - Type **`n`** (or just press **Enter**) to throw everything away—your folder stays 100% untouched.

**Handy everyday options:**
```bash
# Need internet access inside the preview (e.g., downloading a file)?
whatif --allow-net "curl -s https://example.com > index.html"

# Show the full line-by-line diff immediately before asking
whatif -d "sed -i 's/foo/bar/g' config.toml"

# Preview only—automatically discard changes without asking
whatif -n "./cleanup.sh"

# Allow the preview to cover your whole home folder instead of just the current directory
whatif --scope=home "./install-dotfiles.sh"
```

---

### 2. Undo and Redo accidental file changes (`undo` & `redo`)

**When to use it:** You just ran `rm`, `mv`, `sed`, or a script, realized it touched the wrong files, and those files aren't backed up in Git.

There are **three ways** a command becomes undoable:
1. **Any `whatif` command you apply with `y`** is automatically saved as an undoable change.
2. **Prefix any single command with `m0trace`** (or `mement0 trace --`):
   ```bash
   m0trace rm -rf old_assets/
   ```
3. **Turn on automatic protection** by adding `export MEMENT0_AUTO_UNDO=1` to your `~/.zshrc` or `~/.bashrc` *(see [Quick Start](#quick-start))*. Mement0 will quietly protect everyday file-changing commands while leaving `sudo`, `git`, `vim`, `docker`, and interactive tools completely untouched.

**How to roll back (or re-apply):**
```bash
# Undo the most recent tracked command in this terminal
undo

# Preview what `undo` would restore before touching any files
undo --dry-run

# See a list of recent undoable commands and their short IDs
undo --list

# Undo a specific older command using its ID from --list
undo 0195a3f1

# Look across all your terminal tabs/windows instead of just the current one
undo --global

# Changed your mind? Re-apply the command you just undid
redo
```

> **Built-in safety check:** If you manually edited a file *after* a command ran, Mement0 detects that the file has changed and refuses to silently overwrite your newer work. It tells you exactly which file conflicts and lets you decide whether to re-run with `undo --force`.

---

### 3. Search past commands, errors, and file changes (`recall`)

**When to use it:** You saw a useful command output or error message hours or weeks ago, closed the terminal tab, and want to find it again—without scrolling forever or re-running the command.

Once [shell integration](#2-connect-your-shell) is enabled, Mement0 quietly records your commands and their outputs in the background.

```bash
# Open the interactive terminal history & file-change browser
recall

# Jump straight to every command that printed a specific error or word
recall "ECONNREFUSED"

# Show only commands that failed (non-zero exit code)
recall --failed

# Show only commands that changed files on disk
recall --changes

# Print results directly in the terminal (great for piping or quick checks)
recall --failed --plain

# Copy the clean output of the top match directly to your clipboard
recall --copy "cargo test"
```

**Controls inside the interactive `recall` screen:**

| Key | Action |
| :--- | :--- |
| `/` | Start typing to search commands and outputs live |
| `↑` / `↓` or `j` / `k` | Move between commands in the timeline |
| `PageUp` / `PageDown` or `J` / `K` | Scroll long command output or diffs |
| `Tab` (or `1` / `2` / `3`) | Switch detail view: **Output**, **File Diff**, or **Info** |
| `f` | Toggle **Failed commands only** |
| `c` | Toggle **Commands with file changes only** |
| `y` | Copy the selected command's output to your clipboard |
| `u` / `r` | **Undo** or **Redo** a linked file change (asks for confirmation first) |
| `q` or `Esc` | Quit |

> **Privacy built in:** Mement0 automatically pauses recording whenever password input is hidden (such as `sudo` or `ssh` prompts), skips full-screen apps like `vim` and `htop`, filters secret-looking command patterns, and keeps all data strictly on your own disk.

---

### 4. Check system health & manage disk space (`doctor` & `gc`)

```bash
# Verify your Linux setup supports every feature (prints clear PASS/WARN/FAIL tips)
mement0 doctor

# See how much disk space can be freed without deleting anything
mement0 gc --dry-run

# Clean up old history and unreferenced snapshots
mement0 gc
```

By default, Mement0 manages its own storage automatically (**512 MiB** for terminal output history, **2 GiB** for undo snapshots, **90-day** retention). You can customize any limit or ignore pattern in `~/.config/mement0/config.toml`.

---

## Who Can Use Mement0? (Compatibility & Requirements)

Mement0 is built for **everyday Linux terminal users**—from beginners nervous about `rm`/`mv`/`sed`, to developers modifying files outside Git, to sysadmins working over SSH—with **no root (`sudo`) required** for daily use.

Because Mement0 uses native Linux kernel features directly (instead of slow virtual machines or containers), it requires a **modern Linux kernel**:

| Requirement | Supported / Details |
| :--- | :--- |
| **Operating System** | **Linux only** (desktops, laptops, servers, and **WSL2** on Windows with a modern Linux kernel). **Not supported on macOS or native Windows.** |
| **CPU Architecture** | **`x86_64`** (64-bit Intel/AMD) and **`aarch64`** (64-bit ARM). |
| **Linux Kernel** | **5.5+ minimum** · **5.11+ recommended** · **6.6+ optimal** *(see breakdown below)*. |
| **Shells** | Full integration for **Zsh**, **Bash**, and **Fish** (standalone CLI works in any shell). |
| **Terminal Emulators** | **Any Linux terminal**—Ghostty, Kitty, Alacritty, WezTerm, GNOME Terminal, Konsole, `tmux`, and SSH sessions. |
| **Filesystems** | Works on any standard Linux filesystem. **`btrfs` / `xfs`** get instant zero-copy snapshots (`FICLONE`); **`ext4`** and others automatically use fast Zstd compression. |

### Linux Kernel Version Breakdown

- **Linux 5.5+ *(minimum)*:** Required for `seccomp_unotify`, which powers `undo` / `redo` file tracking. Kernels older than 5.5 are not supported.
- **Linux 5.11+ *(recommended)*:** Enables native unprivileged `overlayfs (userxattr)` so `whatif` runs out of the box without root.
- **Linux 5.13+ *(recommended for full sandbox confinement)*:** Adds **Landlock LSM** to prevent `whatif` commands from writing outside your sandboxed folder (stronger truncation/ioctl rules kick in on 6.2+ / 6.10+). Also required if using the `fuse-overlayfs` fallback.
- **Linux 6.6+ *(optimal)*:** Adds `user.*` xattrs on `tmpfs`, allowing `whatif` to use fast in-memory RAM scratch space under `/run/user/$UID` (older kernels automatically fall back to disk cache).

**Known distro caveats:**
- **Ubuntu 23.10+ / 24.04+:** Restricts unprivileged user namespaces by default via AppArmor—install the bundled AppArmor profile in [Quick Start](#ubuntu-2310--2404-note) to enable native `whatif`.
- **Hardened / older Debian kernels:** Ensure unprivileged user namespaces are enabled (`kernel.unprivileged_userns_clone=1`).
- **NFS / FUSE folders:** Install optional `fuse-overlayfs` for automatic fallback when running `whatif` inside network or FUSE mounts.
- **Not sure about your machine?** Run `mement0 doctor` right after installing for a live `PASS` / `WARN` / `FAIL` check with exact fix hints.

---

## Quick Start

### 1. Install & Verify

#### Option A — Prebuilt Linux Binary (no Rust required)

Download the static Linux binary for your architecture (`x86_64` or `aarch64`) from [GitHub Releases](https://github.com/DevMohanbagri/mement0/releases/latest):

```bash
VERSION="v0.1.0"
ARCH="$(uname -m)" # x86_64 or aarch64
curl -LO "https://github.com/DevMohanbagri/mement0/releases/download/${VERSION}/mement0-${VERSION}-${ARCH}-unknown-linux-musl.tar.gz"
tar -xzf "mement0-${VERSION}-${ARCH}-unknown-linux-musl.tar.gz"
install -Dm755 "mement0-${VERSION}-${ARCH}-unknown-linux-musl/mement0" "$HOME/.local/bin/mement0"
mement0 doctor
```

#### Option B — Cargo (crates.io or from source)

If you have the [Rust toolchain](https://rustup.rs/) installed:

```bash
# From crates.io (once published)
cargo install mement0

# Or build directly from source
git clone https://github.com/DevMohanbagri/mement0.git
cd mement0
cargo install --path crates/mement0-cli

mement0 doctor
```

#### Option C — Arch Linux (AUR PKGBUILDs)

Ready-to-use Arch Linux `PKGBUILD`s are included for both source builds ([packaging/aur/PKGBUILD](./packaging/aur/PKGBUILD)) and prebuilt static binaries ([packaging/aur/mement0-bin/PKGBUILD](./packaging/aur/mement0-bin/PKGBUILD)). Once published to the AUR, install with your favorite helper (e.g. `yay -S mement0-bin` or `yay -S mement0`).

*(Optional: if installing into `~/.local/bin` or `~/.cargo/bin`, create standalone multicall symlinks so `whatif`, `undo`, `redo`, and `recall` also work outside shell hooks and in scripts:)*
```bash
BIN_DIR="$(dirname "$(command -v mement0)")"
for link in whatif undo redo recall; do
  ln -sf "$BIN_DIR/mement0" "$BIN_DIR/$link"
done
```

### 2. Connect Your Shell

Adding one line to your shell config sets up the `whatif`, `undo`, `redo`, `recall`, and `m0trace` commands and enables background terminal capture for `recall`.

**Zsh (`~/.zshrc`):**
```zsh
eval "$(mement0 init zsh)"
# Optional: automatically track safe file-mutating commands for `undo`
export MEMENT0_AUTO_UNDO=1
```

**Bash (`~/.bashrc`):**
```bash
eval "$(mement0 init bash)"
# Optional: automatically wrap rm/mv/cp/sed/chmod/truncate for `undo`
# (Use `command rm ...` anytime to bypass tracking)
export MEMENT0_AUTO_UNDO=1
```

**Fish (`~/.config/fish/config.fish`):**
```fish
mement0 init fish | source
```

Restart your terminal (or open a new tab) and you're ready to go.

### Ubuntu 23.10+ / 24.04+ Note

Ubuntu restricts unprivileged user namespaces by default (`kernel.apparmor_restrict_unprivileged_userns = 1`). Install the bundled AppArmor profile to enable native kernel `overlayfs` inside `whatif`:

```bash
sudo install -Dm644 packaging/apparmor/mement0 /etc/apparmor.d/mement0
sudo apparmor_parser -r /etc/apparmor.d/mement0
```

---

## Under the Hood: Tech Stack, Libraries & Architecture

For developers, systems engineers, and contributors who want to know how Mement0 achieves deterministic safety with zero cloud dependencies or AI:

### How Each Engine Works

1. **`whatif` Sandbox Engine (`mement0-sandbox`):**
   - Spawns a single-threaded re-exec trampoline (`__sandbox-init`) into unprivileged Linux namespaces (`CLONE_NEWUSER`, `CLONE_NEWNS`, `CLONE_NEWIPC`, and `CLONE_NEWNET` by default).
   - Mounts native kernel `overlayfs` with `userxattr` (with a fail-closed `fuse-overlayfs` fallback), masks `/run/user/$UID` with an empty read-only `tmpfs`, scrubs session IPC environment variables, and enforces Linux **Landlock LSM** write/truncate confinement (probing ABI versions dynamically).
   - Walks upperdir changes + `.wh.*` whiteouts safely, renders unified diffs, and on `[y]` atomically applies changes while recording a full `undo`-able transaction.
2. **`undo` / `redo` CoW Tracer & Rollback Engine (`mement0-trace`):**
   - Attaches a hand-assembled cBPF **`seccomp_unotify`** (`SECCOMP_RET_USER_NOTIF`) filter that intercepts mutating syscalls with **zero read overhead** (denying foreign-arch syscalls, x32 ABI, and `io_uring_setup` with `ENOSYS`).
   - Lazily snapshots pre-images into a **BLAKE3 Content-Addressed Store (CAS)**—using instant zero-copy **`FICLONE` reflinks** on `btrfs`/`xfs` and **Zstd** compression on `ext4`.
   - Performs BLAKE3 + metadata drift checks and symlink-safe (`O_NOFOLLOW`) restoration before writing to disk, with O(1) directory rename rollback.
3. **`recall` PTY Proxy, Full-Text Index & Daemon (`mement0-pty`, `mement0-daemon`, `mement0-store`, `mement0-tui`):**
   - Wraps interactive shells in a non-blocking `poll`-based **PTY proxy** that tracks command boundaries via **OSC 133** + nonce-authenticated private **OSC 7770**, suppresses alternate-screen apps (`vim`/`htop`) via **`vte`**, normalizes `\r`/CSI progress bars, and pauses capture on `!ECHO` password prompts.
   - Persists command outputs and file transactions through a single-writer local Unix domain socket daemon (`mement0d`, secured with `flock` and mutual `SO_PEERCRED` UID verification) backed by **SQLite WAL** and **FTS5 `trigram`** (`case_sensitive 0`) for fast grep-like substring search.

### Tech Stack & Core Libraries

| Layer | Technologies & Rust Crates | Role |
| :--- | :--- | :--- |
| **Language & Packaging** | **Rust** (Edition 2021, 8-crate Cargo workspace) | Single statically-oriented multicall binary (`mement0`, `whatif`, `undo`, `redo`, `recall`) |
| **Linux Kernel Primitives** | Namespaces (`user`/`mount`/`ipc`/`net`), `overlayfs (userxattr)`, `fuse-overlayfs`, **Landlock LSM**, cBPF **`seccomp_unotify`**, `FICLONE` reflinks, `SO_PEERCRED`, `flock` | Unprivileged sandboxing, write confinement, zero-read-overhead CoW tracing, zero-copy snapshots, and local IPC auth |
| **Syscall Bindings** | `rustix`, `libc` | Safe & low-level Linux syscall wrappers (PTY, termios, mounts, polling, sockets, seccomp, Landlock) |
| **Storage, Hashing & Search** | `rusqlite` (bundled **SQLite WAL** + **FTS5 `trigram`**), `blake3`, `zstd`, `uuid` (UUIDv7/v4) | Content-addressed blob store, bit-for-bit drift verification, fast compression, and substring full-text search |
| **Terminal, TUI & Diffing** | `ratatui`, `crossterm`, `vte`, `similar` | Interactive timeline TUI, VT/ANSI stream parsing & alt-screen suppression, colored unified diffs |
| **CLI, IPC & Config** | `clap` (`derive`), `postcard`, `serde`, `serde_json`, `toml`, `globset`, `base64`, `dirs`, `tempfile`, `anyhow`, `thiserror` | CLI parsing, compact binary Unix-socket IPC framing, `config.toml` & glob ignore/secret matching |

### Workspace Architecture

| Crate | Purpose |
| :--- | :--- |
| `mement0-core` | Config (`config.toml`), shared domain types, ignore/secret glob matcher, shell command classifier, `doctor` Linux capability probes |
| `mement0-store` | BLAKE3 + Zstd + `FICLONE` reflink CAS, SQLite WAL + FTS5 `trigram` schema, transactional grace-period quota GC |
| `mement0-sandbox` | `whatif` engine: single-threaded namespace trampoline, kernel `overlayfs (userxattr)` + `fuse-overlayfs` fallback, Landlock guard, diff & atomic transactional apply |
| `mement0-trace` | Hand-assembled cBPF `seccomp_unotify` CoW syscall supervisor, net-delta finalization, O(1) directory rename rollback, BLAKE3 drift-checked `undo`/`redo` |
| `mement0-pty` | Non-blocking `poll` PTY proxy, `SIGWINCH`/raw-mode guard, `!ECHO` password pause, nonced OSC 133/7770 parser, `vte` alt-screen suppressor & `\r`/CSI normalizer |
| `mement0-daemon` | `mement0d` single-writer Unix socket IPC server (`SO_PEERCRED` auth, `flock`, lazy auto-start, idle timeout, direct-SQLite fallback) |
| `mement0-tui` | `ratatui` unified timeline + live FTS5 search + CAS file-diff inspector + clipboard copy + modal-confirmed `undo`/`redo` |
| `mement0` (`crates/mement0-cli`) | Single multicall binary (`mement0`, `whatif`, `undo`, `redo`, `recall`) + shell init generators |

---

## Documentation & Engineering Context

- [docs/architecture_plan.md](./docs/architecture_plan.md) — Complete system architecture, locked-in design decisions, crate/file map, SQLite/CAS schema, and security invariants.
- [docs/walkthrough.md](./docs/walkthrough.md) — Implementation summary, 5-slice security audit hardening changelog, and live Linux verification results (56/56 tests).
- [docs/releasing.md](./docs/releasing.md) — Release checklist for GitHub Releases (`x86_64`/`aarch64` static binaries), crates.io, and Arch AUR (`mement0` & `mement0-bin`).

## Contributing & Security

- Contributions are welcome—see [CONTRIBUTING.md](./CONTRIBUTING.md).
- To report a security vulnerability in the sandbox, seccomp tracer, or storage layer, see [SECURITY.md](./SECURITY.md).

## License

Mement0 is free software licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**—see [LICENSE](./LICENSE). Anyone who distributes modified versions or offers Mement0 over a network must release the corresponding source code under the same AGPLv3 terms.
