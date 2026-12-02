# Contributing to Mement0

Thank you for your interest in contributing to **Mement0**!

## Core Principles

- **100% local, offline, deterministic, zero-AI:** No network telemetry, cloud sync, or LLM dependencies.
- **Linux-first safety & fail-closed security:** Never weaken namespace isolation, Landlock confinement, seccomp syscall filtering, `O_NOFOLLOW` / drift checks, or `0700`/`0600` storage permissions.
- **No silent data loss:** Every mutating apply/undo/redo path must verify BLAKE3 drift and preserve recoverability.

## Development Workflow

```bash
# Check formatting
cargo fmt --all -- --check

# Run lints (zero warnings allowed)
cargo clippy --workspace --all-targets -- -D warnings

# Run all unit and Linux kernel integration tests
cargo test --workspace

# Inspect host kernel capabilities
cargo run -p mement0 -- doctor
```

Read [docs/architecture_plan.md](./docs/architecture_plan.md) before modifying kernel trampolines, BPF filters, CAS storage, or shell hooks.

## Licensing

All contributions are licensed under the **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**—see [LICENSE](./LICENSE).
