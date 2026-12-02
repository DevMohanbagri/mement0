use crate::apply::cleanup_scratch;
use crate::diff::{analyze_overlay_changes, SandboxDiff};
use crate::mountinfo::{
    choose_scratch_base, find_mount_for_path, is_overlay_incompatible_fs, is_path_mounted,
    parse_mountinfo,
};
use anyhow::{anyhow, bail, Context, Result};
use mement0_core::config::WhatifScope;
use mement0_core::{new_id, Config};
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::{FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const ERR_FD_ENV: &str = "MEMENT0_SANDBOX_ERR_FD";

const SESSION_IPC_ENV_VARS: &[&str] = &[
    "DBUS_SESSION_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "GPG_AGENT_INFO",
];

#[derive(Debug, Clone)]
pub struct WhatifOptions {
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub allow_net: bool,
    pub scope: WhatifScope,
    pub force_fuse: bool,
}

#[derive(Debug)]
pub struct WhatifResult {
    pub exit_code: i32,
    pub diff: SandboxDiff,
    pub scratch_dir: PathBuf,
    pub started_at_secs: i64,
    pub started_at_nanos: i64,
    pub backend_used: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPlan {
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub lower_root: PathBuf,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub tmp_upper: Option<PathBuf>,
    pub tmp_work: Option<PathBuf>,
    pub allow_net: bool,
    pub uid: u32,
    pub gid: u32,
    #[serde(default)]
    pub strict_landlock: bool,
}

/// Run a command inside an isolated unprivileged Linux sandbox (overlayfs + user/mount/ipc/net ns),
/// returning the captured `upperdir` diff and leaving the real filesystem untouched until
/// the caller invokes `apply_changes` or `cleanup_scratch`.
pub fn run_whatif(cfg: &Config, opts: &WhatifOptions) -> Result<WhatifResult> {
    if opts.command.is_empty() {
        bail!("no command provided to whatif");
    }

    // Refuse privileged commands upfront (including single-string `whatif "sudo ..."`)
    if let Some(first_cmd) = extract_first_command(&opts.command) {
        if matches!(first_cmd.as_str(), "sudo" | "su" | "doas" | "pkexec") {
            bail!(
                "`{}` cannot be dry-run inside an unprivileged sandbox because SUID privilege elevation is blocked inside user namespaces.",
                first_cmd
            );
        }
    }

    // Validate command arguments upfront for interior NULs
    for arg in &opts.command {
        if arg.as_bytes().contains(&0) {
            bail!("command contains invalid interior NUL byte");
        }
    }

    let cwd = fs::canonicalize(&opts.cwd)
        .with_context(|| format!("canonicalizing cwd {}", opts.cwd.display()))?;

    let (lower_root, effective_workspace_scope) = match opts.scope {
        WhatifScope::Home => match dirs::home_dir().and_then(|h| fs::canonicalize(h).ok()) {
            Some(home) if cwd.starts_with(&home) => (home, false),
            Some(home) => {
                eprintln!(
                    "\x1b[33m[mement0 whatif] Notice: cwd {} is outside $HOME ({}); falling back to workspace scope.\x1b[0m",
                    cwd.display(),
                    home.display()
                );
                (cwd.clone(), true)
            }
            None => (cwd.clone(), true),
        },
        WhatifScope::Workspace => (cwd.clone(), true),
    };

    let run_id = new_id();
    let scratch_base = choose_scratch_base(cfg, &lower_root)?;
    let scratch_dir = scratch_base.join(&run_id);
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&scratch_dir)
        .with_context(|| format!("creating scratch dir {}", scratch_dir.display()))?;

    let run_result = (|| -> Result<WhatifResult> {
        let upper_dir = scratch_dir.join("upper");
        let work_dir = scratch_dir.join("work");
        fs::create_dir_all(&upper_dir)?;
        fs::create_dir_all(&work_dir)?;

        // Also isolate /tmp if lower_root isn't under /tmp (which mounting /tmp would shadow!)
        // and scratch isn't inside /tmp
        let (tmp_upper, tmp_work) =
            if !lower_root.starts_with("/tmp") && !scratch_dir.starts_with("/tmp") {
                let tu = scratch_dir.join("tmp_upper");
                let tw = scratch_dir.join("tmp_work");
                fs::create_dir_all(&tu)?;
                fs::create_dir_all(&tw)?;
                (Some(tu), Some(tw))
            } else {
                (None, None)
            };

        // Determine whether to try native kernel overlayfs or jump straight to fuse-overlayfs
        let mounts = parse_mountinfo().unwrap_or_default();
        let lower_fs_incompatible = find_mount_for_path(&mounts, &lower_root)
            .map(|m| is_overlay_incompatible_fs(&m.fs_type))
            .unwrap_or(false);
        let use_fuse = opts.force_fuse || cfg.whatif.prefer_fuse_overlayfs || lower_fs_incompatible;

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let started_at_secs = now.as_secs() as i64;
        let started_at_nanos = now.subsec_nanos() as i64;

        let plan = SandboxPlan {
            command: opts.command.clone(),
            cwd: cwd.clone(),
            lower_root: lower_root.clone(),
            upper_dir: upper_dir.clone(),
            work_dir: work_dir.clone(),
            tmp_upper,
            tmp_work,
            allow_net: opts.allow_net,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
            strict_landlock: effective_workspace_scope,
        };

        let (exit_code, backend_used) = if !use_fuse {
            match run_native_overlay_trampoline(&scratch_dir, &plan) {
                Ok(code) => (code, "kernel-overlayfs".to_string()),
                Err(native_err) => {
                    // Attempt fuse-overlayfs fallback if available
                    if which_exists("fuse-overlayfs") {
                        eprintln!(
                            "\x1b[33m[mement0] native overlayfs unavailable ({}); falling back to fuse-overlayfs\x1b[0m",
                            native_err
                        );
                        let code = run_fuse_overlay(&scratch_dir, &plan)?;
                        (code, "fuse-overlayfs".to_string())
                    } else {
                        return Err(native_err);
                    }
                }
            }
        } else {
            let code = run_fuse_overlay(&scratch_dir, &plan)?;
            (code, "fuse-overlayfs".to_string())
        };

        let diff = analyze_overlay_changes(&lower_root, &upper_dir)?;

        Ok(WhatifResult {
            exit_code,
            diff,
            scratch_dir: scratch_dir.clone(),
            started_at_secs,
            started_at_nanos,
            backend_used,
        })
    })();

    if run_result.is_err() {
        cleanup_scratch(&scratch_dir);
    }

    run_result
}

fn create_status_pipe() -> Result<(File, OwnedFd, libc::c_int)> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error()).context("creating sandbox status pipe");
    }
    let read_file = unsafe { File::from_raw_fd(fds[0]) };
    let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    Ok((read_file, write_fd, fds[1]))
}

fn run_native_overlay_trampoline(scratch_dir: &Path, plan: &SandboxPlan) -> Result<i32> {
    let plan_file = scratch_dir.join("plan.json");
    let plan_bytes = serde_json::to_vec(plan)?;
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&plan_file)
            .with_context(|| format!("creating {}", plan_file.display()))?;
        f.write_all(&plan_bytes)?;
    }

    let (read_file, write_fd_guard, write_fd_raw) = create_status_pipe()?;

    let exe =
        std::env::current_exe().context("locating mement0 executable for sandbox trampoline")?;
    let mut cmd = Command::new(exe);
    cmd.arg("__sandbox-init")
        .arg(&plan_file)
        .env(ERR_FD_ENV, write_fd_raw.to_string())
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // Keep write-end inheritable across exec of __sandbox-init (read-end stays O_CLOEXEC)
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(write_fd_raw, libc::F_GETFD);
            if flags < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(write_fd_raw, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().context("spawning __sandbox-init trampoline")?;

    // Close parent's copy of write-end so EOF is delivered when child execs or exits
    drop(write_fd_guard);

    let mut err_buf = Vec::new();
    let _ = read_file.take(64 * 1024).read_to_end(&mut err_buf);

    let status = child
        .wait()
        .context("waiting for __sandbox-init trampoline")?;

    // Non-empty status pipe unambiguously signals sandbox setup failure;
    // 0-byte EOF means execvp succeeded (even if the real command exited 124!).
    if !err_buf.is_empty() {
        let msg = String::from_utf8_lossy(&err_buf);
        bail!("{}", msg.trim());
    }

    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

fn write_all_fd(fd: libc::c_int, mut data: &[u8]) {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        data = &data[n as usize..];
    }
}

/// Entry point for the single-threaded re-exec trampoline (`mement0 __sandbox-init <plan.json>`).
/// Executes `unshare` + UID/GID mapping + kernel `overlayfs (userxattr)` + `/run/user/$UID` masking
/// + Landlock confinement + `execvp`.
pub fn run_sandbox_init(plan_path: &Path) -> ! {
    let err_fd: Option<libc::c_int> = std::env::var(ERR_FD_ENV)
        .ok()
        .and_then(|s| s.parse::<libc::c_int>().ok())
        .filter(|&fd| fd >= 0);
    std::env::remove_var(ERR_FD_ENV);

    // Mark err_fd CLOEXEC immediately so successful execvp atomically closes it (0-byte EOF to parent)
    if let Some(fd) = err_fd {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }

    let fail_setup = |msg: String| -> ! {
        if let Some(fd) = err_fd {
            write_all_fd(fd, msg.as_bytes());
            unsafe {
                libc::close(fd);
            }
        } else {
            eprintln!("mement0 sandbox setup failed: {}", msg);
        }
        std::process::exit(124);
    };

    let plan_bytes = match fs::read(plan_path) {
        Ok(b) => b,
        Err(e) => fail_setup(format!("failed reading plan: {}", e)),
    };
    let plan: SandboxPlan = match serde_json::from_slice(&plan_bytes) {
        Ok(p) => p,
        Err(e) => fail_setup(format!("invalid plan json: {}", e)),
    };

    let (prog, argv) = match build_exec_args(&plan.command) {
        Ok(pair) => pair,
        Err(e) => fail_setup(format!("invalid command: {}", e)),
    };

    // 1. Enter unprivileged user + mount + ipc (+ optional net) namespaces
    let mut flags = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWIPC;
    if !plan.allow_net {
        flags |= libc::CLONE_NEWNET;
    }
    if unsafe { libc::unshare(flags) } != 0 {
        fail_setup(format!(
            "unshare(USER|NS|IPC{}) failed: {}",
            if plan.allow_net { "" } else { "|NET" },
            std::io::Error::last_os_error()
        ));
    }

    // 2. Identity-preserving UID/GID mapping (uid -> uid, NOT fake root 0)
    if let Err(e) = fs::write("/proc/self/setgroups", "deny") {
        fail_setup(format!("writing /proc/self/setgroups: {}", e));
    }
    if let Err(e) = fs::write(
        "/proc/self/uid_map",
        format!("{} {} 1\n", plan.uid, plan.uid),
    ) {
        fail_setup(format!("writing /proc/self/uid_map: {}", e));
    }
    if let Err(e) = fs::write(
        "/proc/self/gid_map",
        format!("{} {} 1\n", plan.gid, plan.gid),
    ) {
        fail_setup(format!("writing /proc/self/gid_map: {}", e));
    }

    // 3. Make mount propagation private so mounts never escape
    let root_c = CString::new("/").unwrap();
    if unsafe {
        libc::mount(
            std::ptr::null(),
            root_c.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        fail_setup(format!(
            "mount(/, MS_PRIVATE) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    // 4. Mount unprivileged kernel overlayfs (userxattr) onto lower_root
    if let Err(e) = mount_overlay(&plan.lower_root, &plan.upper_dir, &plan.work_dir) {
        fail_setup(format!(
            "overlayfs mount on {} failed: {}",
            plan.lower_root.display(),
            e
        ));
    }

    // 5. Mount isolated overlayfs on /tmp if configured
    let mut tmp_overlaid = false;
    if let (Some(ref tu), Some(ref tw)) = (&plan.tmp_upper, &plan.tmp_work) {
        if mount_overlay(Path::new("/tmp"), tu, tw).is_ok() {
            tmp_overlaid = true;
        }
    }

    // 6. Mask /run/user/$UID with an empty read-only tmpfs (after overlay mounts!)
    //    when it exists and does not contain plan.cwd or plan.lower_root
    let run_user_dir = PathBuf::from(format!("/run/user/{}", plan.uid));
    if fs::symlink_metadata(&run_user_dir)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
        && !plan.cwd.starts_with(&run_user_dir)
        && !plan.lower_root.starts_with(&run_user_dir)
    {
        let _ = mount_readonly_empty_tmpfs(&run_user_dir);
    }

    // 7. Scrub dangerous host session IPC environment variables
    for var in SESSION_IPC_ENV_VARS {
        std::env::remove_var(var);
    }

    // 8. CRITICAL: Re-chdir into plan.cwd AFTER mounting overlayfs so CWD dentry resolves inside overlay!
    if let Err(e) = std::env::set_current_dir(&plan.cwd) {
        fail_setup(format!(
            "chdir({}) after overlay mount failed: {}",
            plan.cwd.display(),
            e
        ));
    }

    // 9. Linux Landlock confinement: allow reads everywhere, restrict writes ONLY to
    //    overlaid roots, safe char devices, and this process's own PTY device(s).
    let mut writable_dirs = vec![plan.lower_root.clone()];
    if tmp_overlaid {
        writable_dirs.push(PathBuf::from("/tmp"));
    }
    if Path::new("/proc/self").exists() {
        writable_dirs.push(PathBuf::from("/proc/self"));
    }

    match apply_best_effort_landlock(&writable_dirs) {
        Ok(LandlockOutcome::Applied) => {}
        Ok(LandlockOutcome::Unsupported) => {}
        Err(e) => {
            if plan.strict_landlock {
                fail_setup(format!(
                    "Landlock confinement failed in workspace scope: {}",
                    e
                ));
            }
            eprintln!(
                "\x1b[33m[mement0 whatif] Warning: Landlock confinement failed: {}\x1b[0m",
                e
            );
        }
    }

    // 10. Exec target command directly (drops namespace CAP_SYS_ADMIN because euid != 0!)
    exec_prepared(prog, argv, err_fd, &plan.command[0]);
}

fn mount_readonly_empty_tmpfs(target: &Path) -> Result<()> {
    let fs_type = CString::new("tmpfs")?;
    let target_c = CString::new(target.as_os_str().as_bytes())?;
    let opts = CString::new("size=4k,mode=0500")?;
    let base_flags = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

    let rc = unsafe {
        libc::mount(
            fs_type.as_ptr(),
            target_c.as_ptr(),
            fs_type.as_ptr(),
            base_flags | libc::MS_RDONLY,
            opts.as_ptr() as *const libc::c_void,
        )
    };
    if rc == 0 {
        return Ok(());
    }

    // Fallback: mount rw then remount ro
    let rc2 = unsafe {
        libc::mount(
            fs_type.as_ptr(),
            target_c.as_ptr(),
            fs_type.as_ptr(),
            base_flags,
            opts.as_ptr() as *const libc::c_void,
        )
    };
    if rc2 != 0 {
        return Err(anyhow!("{}", std::io::Error::last_os_error()));
    }
    let _ = unsafe {
        libc::mount(
            std::ptr::null(),
            target_c.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_BIND | base_flags | libc::MS_RDONLY,
            std::ptr::null(),
        )
    };
    Ok(())
}

fn mount_overlay(lower: &Path, upper: &Path, work: &Path) -> Result<()> {
    let fs_type = CString::new("overlay")?;
    let target = CString::new(lower.as_os_str().as_bytes())?;
    let mut opts_bytes = Vec::new();
    opts_bytes.extend_from_slice(b"lowerdir=");
    opts_bytes.extend_from_slice(&escape_overlay_opt_bytes(
        lower.as_os_str().as_bytes(),
        true,
    ));
    opts_bytes.extend_from_slice(b",upperdir=");
    opts_bytes.extend_from_slice(&escape_overlay_opt_bytes(
        upper.as_os_str().as_bytes(),
        false,
    ));
    opts_bytes.extend_from_slice(b",workdir=");
    opts_bytes.extend_from_slice(&escape_overlay_opt_bytes(
        work.as_os_str().as_bytes(),
        false,
    ));
    opts_bytes.extend_from_slice(b",userxattr");
    let opts = CString::new(opts_bytes)?;

    let rc = unsafe {
        libc::mount(
            fs_type.as_ptr(),
            target.as_ptr(),
            fs_type.as_ptr(),
            0,
            opts.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(anyhow!("{}", std::io::Error::last_os_error()));
    }
    Ok(())
}

pub(crate) fn escape_overlay_opt_bytes(bytes: &[u8], escape_colon: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\\' | b',' => {
                out.push(b'\\');
                out.push(b);
            }
            b':' if escape_colon => {
                out.push(b'\\');
                out.push(b':');
            }
            _ => out.push(b),
        }
    }
    out
}

pub(crate) fn escape_overlay_opt(path: &Path, escape_colon: bool) -> String {
    let bytes = escape_overlay_opt_bytes(path.as_os_str().as_bytes(), escape_colon);
    String::from_utf8_lossy(&bytes).into_owned()
}

fn unmount_fuse(merged: &Path) -> Result<()> {
    let attempts: &[(&str, &[&str])] = &[
        ("fusermount3", &["-u"]),
        ("fusermount", &["-u"]),
        ("fusermount3", &["-uz"]),
        ("fusermount", &["-uz"]),
    ];

    let mut last_err = String::new();
    for (bin, args) in attempts {
        match Command::new(bin)
            .args(*args)
            .arg(merged)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(out) if out.status.success() => {
                if !is_path_mounted(merged) {
                    return Ok(());
                }
                last_err = format!("{} {:?} exited 0 but path is still mounted", bin, args);
            }
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                last_err = format!(
                    "{} {:?} failed (code {:?}): {}",
                    bin,
                    args,
                    out.status.code(),
                    stderr.trim()
                );
            }
            Err(e) => {
                last_err = format!("launching {}: {}", bin, e);
            }
        }
    }

    if !is_path_mounted(merged) {
        return Ok(());
    }

    bail!(
        "failed to unmount fuse-overlayfs at {} ({}); refusing to clean up scratch directory while still mounted",
        merged.display(),
        last_err
    );
}

unsafe fn write_proc_file_raw(path: *const libc::c_char, data: &[u8]) -> std::io::Result<()> {
    let fd = libc::open(path, libc::O_WRONLY | libc::O_CLOEXEC);
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut off = 0;
    while off < data.len() {
        let n = libc::write(
            fd,
            data[off..].as_ptr() as *const libc::c_void,
            data.len() - off,
        );
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            libc::close(fd);
            return Err(err);
        }
        off += n as usize;
    }
    libc::close(fd);
    Ok(())
}

fn run_fuse_overlay(scratch_dir: &Path, plan: &SandboxPlan) -> Result<i32> {
    // Fail closed if Landlock confinement is unavailable: we MUST NOT execute host commands unconfined.
    let landlock_abi = match probe_landlock_abi()? {
        Some(abi) => abi,
        None => {
            bail!(
                "refusing unconfined fuse-overlayfs dry-run: Linux Landlock filesystem confinement is unavailable on this kernel, so writes outside the FUSE merged tree cannot be blocked."
            );
        }
    };

    let merged = scratch_dir.join("merged");
    fs::create_dir_all(&merged)?;

    let opts = format!(
        "lowerdir={},upperdir={},workdir={}",
        escape_overlay_opt(&plan.lower_root, true),
        escape_overlay_opt(&plan.upper_dir, false),
        escape_overlay_opt(&plan.work_dir, false),
    );

    let mount_status = Command::new("fuse-overlayfs")
        .arg("-o")
        .arg(&opts)
        .arg(&merged)
        .status()
        .context("launching fuse-overlayfs")?;

    if !mount_status.success() {
        bail!(
            "fuse-overlayfs failed with status {:?}",
            mount_status.code()
        );
    }

    let rel_cwd = plan
        .cwd
        .strip_prefix(&plan.lower_root)
        .unwrap_or_else(|_| Path::new(""));
    let exec_cwd = merged.join(rel_cwd);

    // Prepare Landlock rules strictly restricting writes to `merged` + allowed dev nodes + own PTY
    let mut writable_dirs = vec![merged.clone()];
    if Path::new("/proc/self").exists() {
        writable_dirs.push(PathBuf::from("/proc/self"));
    }
    let prepared_rules = prepare_landlock_rules(landlock_abi, &writable_dirs)?;

    // Pre-build CStrings for userns identity mapping (zero allocations in pre_exec)
    let setgroups_p = CString::new("/proc/self/setgroups").unwrap();
    let uid_map_p = CString::new("/proc/self/uid_map").unwrap();
    let gid_map_p = CString::new("/proc/self/gid_map").unwrap();
    let deny_bytes = b"deny".to_vec();
    let uid_map_bytes = format!("{} {} 1\n", plan.uid, plan.uid).into_bytes();
    let gid_map_bytes = format!("{} {} 1\n", plan.gid, plan.gid).into_bytes();
    let allow_net = plan.allow_net;

    let mut cmd = if plan.command.len() == 1 {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(&plan.command[0]);
        c
    } else {
        let mut c = Command::new(&plan.command[0]);
        c.args(&plan.command[1..]);
        c
    };

    cmd.current_dir(&exec_cwd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    for var in SESSION_IPC_ENV_VARS {
        cmd.env_remove(var);
    }

    unsafe {
        cmd.pre_exec(move || {
            // Apply network (+ IPC) namespace isolation when !allow_net (fail closed if unavailable)
            let ns_flags = if !allow_net {
                libc::CLONE_NEWUSER | libc::CLONE_NEWNET | libc::CLONE_NEWIPC
            } else {
                libc::CLONE_NEWUSER | libc::CLONE_NEWIPC
            };

            if libc::unshare(ns_flags) == 0 {
                write_proc_file_raw(setgroups_p.as_ptr(), &deny_bytes)?;
                write_proc_file_raw(uid_map_p.as_ptr(), &uid_map_bytes)?;
                write_proc_file_raw(gid_map_p.as_ptr(), &gid_map_bytes)?;
            } else if !allow_net {
                return Err(std::io::Error::last_os_error());
            }

            // Enforce Landlock write confinement strictly to `merged` + safe dev nodes
            apply_prepared_landlock_raw(&prepared_rules)?;
            Ok(())
        });
    }

    let child_res = cmd.spawn();
    let status_res = match child_res {
        Ok(mut child) => child
            .wait()
            .context("waiting for command inside fuse-overlayfs"),
        Err(e) => Err(anyhow!(
            "refusing unconfined fuse-overlayfs dry-run: failed to apply {} isolation ({}). {}",
            if !plan.allow_net {
                "namespace (CLONE_NEWNET) / Landlock"
            } else {
                "Landlock"
            },
            e,
            if !plan.allow_net {
                "Install the AppArmor profile for unprivileged userns, or pass --allow-net if network isolation is not required."
            } else {
                "Ensure Linux Landlock LSM is enabled."
            }
        )),
    };

    // Always unmount fuse-overlayfs cleanly and verify unmount succeeded!
    let unmount_res = unmount_fuse(&merged);
    unmount_res?;

    let status = status_res?;
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

fn build_exec_args(cmd: &[String]) -> Result<(CString, Vec<CString>)> {
    if cmd.is_empty() {
        bail!("empty command");
    }
    if cmd.len() == 1 {
        let sh = CString::new("/bin/sh").context("invalid shell path")?;
        let flag = CString::new("-c").context("invalid shell flag")?;
        let script = CString::new(cmd[0].as_str()).context("command contains interior NUL byte")?;
        Ok((sh.clone(), vec![sh, flag, script]))
    } else {
        let prog =
            CString::new(cmd[0].as_str()).context("program name contains interior NUL byte")?;
        let mut argv = Vec::with_capacity(cmd.len());
        for arg in cmd {
            argv.push(
                CString::new(arg.as_str())
                    .context("command argument contains interior NUL byte")?,
            );
        }
        Ok((prog, argv))
    }
}

fn exec_prepared(
    prog: CString,
    argv: Vec<CString>,
    err_fd: Option<libc::c_int>,
    display_cmd: &str,
) -> ! {
    let mut ptrs: Vec<*const libc::c_char> = argv.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());

    unsafe {
        libc::execvp(prog.as_ptr(), ptrs.as_ptr());
    }
    let exec_err = std::io::Error::last_os_error();
    // Do not write execvp failure (e.g. ENOENT command-not-found) to err_fd so it is reported
    // as normal exit 127 rather than triggering fuse-overlayfs fallback.
    if let Some(fd) = err_fd {
        unsafe {
            libc::close(fd);
        }
    }
    eprintln!(
        "mement0 whatif: exec `{}` failed: {}",
        display_cmd, exec_err
    );
    std::process::exit(127);
}

fn which_exists(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn is_env_assignment(tok: &str) -> bool {
    let Some((name, _val)) = tok.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .enumerate()
            .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || (i > 0 && b.is_ascii_digit()))
}

fn split_leading_shell_tokens(s: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if !in_single && ch == '\\' {
            escaped = true;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = !in_single;
            continue;
        }
        if !in_single && ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_single && !in_double && (ch.is_ascii_whitespace() || matches!(ch, ';' | '|' | '&')) {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            if matches!(ch, ';' | '|' | '&') {
                break;
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

pub(crate) fn extract_first_command(command: &[String]) -> Option<String> {
    let owned_tokens;
    let tokens: &[String] = if command.len() == 1 {
        owned_tokens = split_leading_shell_tokens(&command[0]);
        &owned_tokens
    } else {
        command
    };

    let mut i = 0;
    while i < tokens.len() && is_env_assignment(&tokens[i]) {
        i += 1;
    }
    if i < tokens.len() {
        let base = tokens[i].rsplit('/').next().unwrap_or(&tokens[i]);
        if base == "env" {
            i += 1;
            while i < tokens.len() && (tokens[i].starts_with('-') || is_env_assignment(&tokens[i]))
            {
                i += 1;
            }
        }
    }
    tokens
        .get(i)
        .map(|s| s.rsplit('/').next().unwrap_or(s).to_string())
}

// --- Linux Landlock confinement (ABI v1..v5+) ---

const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
const SYS_LANDLOCK_ADD_RULE: libc::c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const ACCESS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_MAKE_REG: u64 = 1 << 8;
const ACCESS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_REFER: u64 = 1 << 13; // ABI >= 2
const ACCESS_TRUNCATE: u64 = 1 << 14; // ABI >= 3
const ACCESS_IOCTL_DEV: u64 = 1 << 15; // ABI >= 5

const ALL_WRITE_V1: u64 = ACCESS_WRITE_FILE
    | ACCESS_REMOVE_DIR
    | ACCESS_REMOVE_FILE
    | ACCESS_MAKE_CHAR
    | ACCESS_MAKE_DIR
    | ACCESS_MAKE_REG
    | ACCESS_MAKE_SOCK
    | ACCESS_MAKE_FIFO
    | ACCESS_MAKE_BLOCK
    | ACCESS_MAKE_SYM;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LandlockOutcome {
    Applied,
    Unsupported,
}

struct PreparedLandlockRule {
    path: CString,
    required: bool,
    allow_ioctl_dev: bool,
}

struct PreparedLandlock {
    handled_write: u64,
    rules: Vec<PreparedLandlockRule>,
}

fn probe_landlock_abi() -> Result<Option<i64>> {
    let abi = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi < 0 {
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or(0);
        if raw == libc::ENOSYS || raw == libc::EOPNOTSUPP {
            return Ok(None);
        }
        return Err(anyhow!("landlock ABI probe failed: {}", err));
    }
    Ok(Some(abi as i64))
}

fn handled_write_flags_for_abi(abi: i64) -> u64 {
    let mut handled = ALL_WRITE_V1;
    if abi >= 2 {
        handled |= ACCESS_REFER;
    }
    if abi >= 3 {
        handled |= ACCESS_TRUNCATE;
    }
    if abi >= 5 {
        handled |= ACCESS_IOCTL_DEV;
    }
    handled
}

fn collect_own_pts_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for fd in 0..=2 {
        let link = format!("/proc/self/fd/{}", fd);
        if let Ok(target) = fs::read_link(&link) {
            if target.parent() == Some(Path::new("/dev/pts")) {
                if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
                    if !name.is_empty()
                        && name.bytes().all(|b| b.is_ascii_digit())
                        && !paths.contains(&target)
                    {
                        paths.push(target);
                    }
                }
            }
        }
    }
    paths
}

fn prepare_landlock_rules(abi: i64, writable_dirs: &[PathBuf]) -> Result<PreparedLandlock> {
    let handled_write = handled_write_flags_for_abi(abi);
    let mut rules = Vec::new();

    for dir in writable_dirs {
        let c_path = CString::new(dir.as_os_str().as_bytes())
            .with_context(|| format!("invalid path for Landlock rule: {}", dir.display()))?;
        rules.push(PreparedLandlockRule {
            path: c_path,
            required: true,
            allow_ioctl_dev: true,
        });
    }

    // Safe device nodes: NEVER grant ALL_WRITE_OPS on /dev/pts!
    for (dev, allow_ioctl) in [
        ("/dev/null", true),
        ("/dev/zero", false),
        ("/dev/full", false),
        ("/dev/urandom", false),
        ("/dev/tty", true),
    ] {
        if Path::new(dev).exists() {
            rules.push(PreparedLandlockRule {
                path: CString::new(dev).unwrap(),
                required: false,
                allow_ioctl_dev: allow_ioctl,
            });
        }
    }

    // Grant file-write/ioctl ONLY to this process's own PTY device(s) under /dev/pts/N
    for pts in collect_own_pts_paths() {
        if let Ok(c_path) = CString::new(pts.as_os_str().as_bytes()) {
            rules.push(PreparedLandlockRule {
                path: c_path,
                required: false,
                allow_ioctl_dev: true,
            });
        }
    }

    Ok(PreparedLandlock {
        handled_write,
        rules,
    })
}

unsafe fn apply_prepared_landlock_raw(prepared: &PreparedLandlock) -> std::io::Result<()> {
    let attr = LandlockRulesetAttr {
        handled_access_fs: prepared.handled_write,
    };
    let ruleset_fd = libc::syscall(
        SYS_LANDLOCK_CREATE_RULESET,
        &attr as *const LandlockRulesetAttr,
        std::mem::size_of::<LandlockRulesetAttr>(),
        0u32,
    );
    if ruleset_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ruleset_fd = ruleset_fd as libc::c_int;

    let res = (|| -> std::io::Result<()> {
        for rule_spec in &prepared.rules {
            let fd = libc::open(rule_spec.path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC);
            if fd < 0 {
                let err = std::io::Error::last_os_error();
                if !rule_spec.required {
                    continue;
                }
                return Err(err);
            }

            let mut st: libc::stat = std::mem::zeroed();
            let fstat_rc = libc::fstat(fd, &mut st);
            if fstat_rc != 0 {
                let err = std::io::Error::last_os_error();
                libc::close(fd);
                if !rule_spec.required {
                    continue;
                }
                return Err(err);
            }

            let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
            let allowed = if is_dir {
                prepared.handled_write
            } else {
                let mut file_mask = ACCESS_WRITE_FILE | ACCESS_TRUNCATE;
                if rule_spec.allow_ioctl_dev {
                    file_mask |= ACCESS_IOCTL_DEV;
                }
                file_mask & prepared.handled_write
            };

            let rule = LandlockPathBeneathAttr {
                allowed_access: allowed,
                parent_fd: fd,
            };
            let rc = libc::syscall(
                SYS_LANDLOCK_ADD_RULE,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            );
            let add_err = if rc < 0 {
                Some(std::io::Error::last_os_error())
            } else {
                None
            };
            libc::close(fd);

            if let Some(err) = add_err {
                if rule_spec.required {
                    return Err(err);
                }
                // Even for optional dev nodes, fail if kernel rejected the rule with EINVAL/EPERM
                let raw = err.raw_os_error().unwrap_or(0);
                if raw != libc::ENOENT {
                    return Err(err);
                }
            }
        }

        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })();

    libc::close(ruleset_fd);
    res
}

/// Linux Landlock (ABI v1..v5+) write confinement so commands inside `whatif`
/// cannot mutate files outside the overlaid roots and safe device nodes.
fn apply_best_effort_landlock(writable_dirs: &[PathBuf]) -> Result<LandlockOutcome> {
    let Some(abi) = probe_landlock_abi()? else {
        return Ok(LandlockOutcome::Unsupported);
    };
    let prepared = prepare_landlock_rules(abi, writable_dirs)?;
    unsafe {
        apply_prepared_landlock_raw(&prepared).context("enforcing Landlock ruleset")?;
    }
    Ok(LandlockOutcome::Applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_overlay_opt_escapes_colon_only_for_lowerdir() {
        let p = Path::new(r"/tmp/dir:with,comma\slash");
        assert_eq!(escape_overlay_opt(p, true), r"/tmp/dir\:with\,comma\\slash");
        assert_eq!(escape_overlay_opt(p, false), r"/tmp/dir:with\,comma\\slash");
    }

    #[test]
    fn extract_first_command_detects_sudo_in_single_and_multi_arg_forms() {
        assert_eq!(
            extract_first_command(&["sudo".into(), "rm".into()]).as_deref(),
            Some("sudo")
        );
        assert_eq!(
            extract_first_command(&["/usr/bin/sudo rm -rf /".into()]).as_deref(),
            Some("sudo")
        );
        assert_eq!(
            extract_first_command(&["  FOO=1 BAR=2 sudo ls".into()]).as_deref(),
            Some("sudo")
        );
        assert_eq!(
            extract_first_command(&["env -i FOO=1 doas id".into()]).as_deref(),
            Some("doas")
        );
        assert_eq!(
            extract_first_command(&["'sudo' ls".into()]).as_deref(),
            Some("sudo")
        );
        assert_eq!(
            extract_first_command(&["echo sudo".into()]).as_deref(),
            Some("echo")
        );
    }

    #[test]
    fn build_exec_args_rejects_empty_and_nul() {
        assert!(build_exec_args(&[]).is_err());
        assert!(build_exec_args(&["echo\0hi".into()]).is_err());
        assert!(build_exec_args(&["echo".into(), "a\0b".into()]).is_err());
        let (prog, argv) = build_exec_args(&["echo hi".into()]).unwrap();
        assert_eq!(prog.to_str().unwrap(), "/bin/sh");
        assert_eq!(argv.len(), 3);
    }

    #[test]
    fn landlock_abi_flag_selection() {
        let v1 = handled_write_flags_for_abi(1);
        assert_eq!(v1 & ACCESS_REFER, 0);
        assert_eq!(v1 & ACCESS_TRUNCATE, 0);
        assert_eq!(v1 & ACCESS_IOCTL_DEV, 0);

        let v2 = handled_write_flags_for_abi(2);
        assert_ne!(v2 & ACCESS_REFER, 0);
        assert_eq!(v2 & ACCESS_TRUNCATE, 0);

        let v3 = handled_write_flags_for_abi(3);
        assert_ne!(v3 & ACCESS_REFER, 0);
        assert_ne!(v3 & ACCESS_TRUNCATE, 0);
        assert_eq!(v3 & ACCESS_IOCTL_DEV, 0);

        let v5 = handled_write_flags_for_abi(5);
        assert_ne!(v5 & ACCESS_REFER, 0);
        assert_ne!(v5 & ACCESS_TRUNCATE, 0);
        assert_ne!(v5 & ACCESS_IOCTL_DEV, 0);
    }
}
