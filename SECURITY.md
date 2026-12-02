# Security Policy

Mement0 operates directly on Linux kernel isolation primitives (`user` / `mount` / `net` namespaces, `overlayfs`, Landlock LSM, `seccomp_unotify`, PTY proxies, and local Unix domain sockets). Security issues are treated as top priority.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities (such as sandbox escapes, symlink/TOCTOU races, seccomp bypasses, OSC injection, or privilege escalation).

Instead, report vulnerabilities privately via GitHub's **Security Advisories** ("Report a vulnerability" under the **Security** tab of `DevMohanbagri/mement0`).

Include:
- Kernel version (`uname -a`) and filesystem (`df -T`), plus `mement0 doctor --json` output.
- Minimal reproduction steps or proof-of-concept command.
- Expected vs. observed security boundary behavior.

## Threat Model Summary

Mement0 protects against accidental destructive commands, unintended writes outside the sandbox, and malicious terminal output from untrusted programs running inside a traced or captured shell—without requiring root privileges or any network/cloud services. See [docs/architecture_plan.md](./docs/architecture_plan.md) for the complete list of security invariants.
