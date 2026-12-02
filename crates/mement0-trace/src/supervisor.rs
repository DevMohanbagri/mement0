use crate::bpf::{
    build_fs_mutation_filter, SeccompNotif, SeccompNotifResp, SockFprog, OPEN_WRITE_MASK,
    SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_IOCTL_NOTIF_ID_VALID, SECCOMP_IOCTL_NOTIF_RECV,
    SECCOMP_IOCTL_NOTIF_SEND, SECCOMP_SET_MODE_FILTER, SECCOMP_USER_NOTIF_FLAG_CONTINUE,
};
use anyhow::{anyhow, bail, Context, Result};
use mement0_core::{
    new_id, now_millis, Config, FileMeta, PathMatcher, TransactionRecord, TxBackend, TxOp,
    TxOpType, TxState,
};
use mement0_store::{hash_file, Store, StoredBlob};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_REMOTE_PATH_BYTES: usize = 4096;
const RENAME_EXCHANGE_FLAG: u32 = 1 << 1;
const RENAME_WHITEOUT_FLAG: u32 = 1 << 2;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;

#[derive(Debug, Clone)]
pub struct TraceOptions {
    pub command: Vec<String>,
    pub cwd: PathBuf,
    pub session_id: Option<String>,
    pub command_display: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TraceResult {
    pub exit_code: i32,
    pub tx_id: Option<String>,
    pub files_recorded: usize,
    pub bytes_saved: u64,
    pub skipped_files: Vec<(PathBuf, String)>,
}

#[derive(Debug, Clone)]
enum PreEntry {
    NonExistent,
    File {
        blob: Option<StoredBlob>,
        meta: FileMeta,
        dev_ino: (u64, u64),
        skipped_reason: Option<String>,
    },
    Dir {
        meta: FileMeta,
        dev_ino: (u64, u64),
    },
    Symlink {
        meta: FileMeta,
        dev_ino: (u64, u64),
    },
    Special {
        skipped_reason: String,
    },
}

impl PreEntry {
    fn dev_ino(&self) -> Option<(u64, u64)> {
        match self {
            PreEntry::File { dev_ino, .. }
            | PreEntry::Dir { dev_ino, .. }
            | PreEntry::Symlink { dev_ino, .. } => Some(*dev_ino),
            PreEntry::NonExistent | PreEntry::Special { .. } => None,
        }
    }
}

#[derive(Debug, Clone)]
struct RenameEvent {
    old_path: PathBuf,
    new_path: PathBuf,
    old_dev_ino: Option<(u64, u64)>,
}

#[derive(Debug)]
enum PathRes {
    Resolved(PathBuf),
    Noop,
    Unresolved,
}

#[repr(C, align(16))]
struct AlignedCmsgBuf([u8; 64]);

/// Execute a command under `seccomp_unotify` CoW supervision, lazily snapshotting
/// touched pre-images into CAS and committing an undoable transaction on exit.
pub fn run_trace(cfg: &Config, store: &Store, opts: &TraceOptions) -> Result<TraceResult> {
    if opts.command.is_empty() {
        bail!("no command provided to trace");
    }

    let cwd = fs::canonicalize(&opts.cwd).unwrap_or_else(|_| opts.cwd.clone());
    let ignore_matcher = PathMatcher::new(&cfg.undo.ignore_globs)?;

    // Create SEQPACKET Unix socketpair with SOCK_CLOEXEC so neither end leaks by default
    let mut sv = [-1 as libc::c_int; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(anyhow!(
            "socketpair failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    let parent_sock = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    // Clear FD_CLOEXEC ONLY on child_sock so the trampoline inherits it across spawn
    let child_fd_flags = unsafe { libc::fcntl(child_sock.as_raw_fd(), libc::F_GETFD) };
    if child_fd_flags < 0 {
        return Err(anyhow!(
            "fcntl(F_GETFD) on child socket failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe {
        libc::fcntl(
            child_sock.as_raw_fd(),
            libc::F_SETFD,
            child_fd_flags & !libc::FD_CLOEXEC,
        )
    } != 0
    {
        return Err(anyhow!(
            "fcntl(F_SETFD) clearing FD_CLOEXEC on child socket failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    let exe =
        std::env::current_exe().context("locating mement0 executable for trace trampoline")?;
    let mut cmd = Command::new(exe);
    cmd.arg("__trace-init")
        .arg(child_sock.as_raw_fd().to_string())
        .arg("--")
        .args(&opts.command)
        .current_dir(&cwd)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = cmd.spawn().context("spawning __trace-init trampoline")?;
    // Parent no longer needs child_sock
    drop(child_sock);

    // Receive seccomp listener fd from child
    let notif_fd = match recv_fd(parent_sock.as_raw_fd()) {
        Ok(fd) => fd,
        Err(e) => {
            // Drop parent_sock and terminate child BEFORE waiting so child never deadlocks on ack!
            drop(parent_sock);
            let _ = child.kill();
            let _ = child.wait();
            return Err(e.context("receiving seccomp_unotify fd from tracee"));
        }
    };

    // Send 1-byte ack so tracee proceeds to execvp
    let ack = *b"G";
    let ack_rc = loop {
        let rc = unsafe { libc::send(parent_sock.as_raw_fd(), ack.as_ptr() as *const _, 1, 0) };
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };
    if ack_rc != 1 {
        let send_err = std::io::Error::last_os_error();
        drop(parent_sock);
        drop(notif_fd);
        let _ = child.kill();
        let _ = child.wait();
        return Err(anyhow!("sending ack to tracee failed: {}", send_err));
    }
    drop(parent_sock);

    // Supervision loop
    let mut pre_map: BTreeMap<PathBuf, PreEntry> = BTreeMap::new();
    let mut rename_events: Vec<RenameEvent> = Vec::new();
    let mut pre_bytes_budget: u64 = 0;
    let mut unresolved_syscalls: usize = 0;
    let mut reaped_status: Option<std::process::ExitStatus> = None;
    let mut consecutive_recv_errors: u32 = 0;

    loop {
        let mut pfd = libc::pollfd {
            fd: notif_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break;
        }
        if prc == 0 {
            if reaped_status.is_none() {
                if let Ok(Some(st)) = child.try_wait() {
                    reaped_status = Some(st);
                }
            }
            // Keep supervising until POLLHUP so descendants holding the seccomp filter
            // never fail with ENOSYS after the direct child exits.
            continue;
        }

        if (pfd.revents & libc::POLLIN) == 0 {
            if (pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                break;
            }
            continue;
        }

        let mut req = SeccompNotif::default();
        let rc = unsafe {
            libc::ioctl(
                notif_fd.as_raw_fd(),
                SECCOMP_IOCTL_NOTIF_RECV as _,
                &mut req as *mut SeccompNotif,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            match err.raw_os_error() {
                Some(libc::EINTR) | Some(libc::ENOENT) | Some(libc::EAGAIN) => {
                    consecutive_recv_errors = 0;
                    continue;
                }
                Some(libc::EBADF) | Some(libc::EPIPE) | Some(libc::ENOTTY) => break,
                _ => {
                    consecutive_recv_errors = consecutive_recv_errors.saturating_add(1);
                    if reaped_status.is_none() {
                        if let Ok(Some(st)) = child.try_wait() {
                            reaped_status = Some(st);
                        }
                    }
                    if reaped_status.is_some() || consecutive_recv_errors >= 16 {
                        break;
                    }
                    continue;
                }
            }
        }
        consecutive_recv_errors = 0;

        handle_notification(
            notif_fd.as_raw_fd(),
            &req,
            cfg,
            store,
            &ignore_matcher,
            &mut pre_map,
            &mut rename_events,
            &mut pre_bytes_budget,
            &mut unresolved_syscalls,
        );

        let resp = SeccompNotifResp {
            id: req.id,
            val: 0,
            error: 0,
            flags: SECCOMP_USER_NOTIF_FLAG_CONTINUE,
        };
        unsafe {
            libc::ioctl(
                notif_fd.as_raw_fd(),
                SECCOMP_IOCTL_NOTIF_SEND as _,
                &resp as *const SeccompNotifResp,
            );
        }
    }

    drop(notif_fd);
    let status = match reaped_status {
        Some(st) => st,
        None => child.wait().context("waiting for traced command")?,
    };
    let exit_code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1));

    if unresolved_syscalls > 0 {
        eprintln!(
            "[mement0 undo] warning: {} filesystem syscall(s) could not be resolved (e.g., Yama ptrace_scope or non-dumpable binary); some mutations may be untracked.",
            unresolved_syscalls
        );
    }

    // Finalize net state delta into an undoable transaction
    let cmd_text = opts
        .command_display
        .clone()
        .unwrap_or_else(|| opts.command.join(" "));

    let (tx_id, files_recorded, bytes_saved, skipped_files) = finalize_traced_tx(
        cfg,
        store,
        opts.session_id.clone(),
        &cmd_text,
        &cwd,
        &pre_map,
        &rename_events,
    )?;

    Ok(TraceResult {
        exit_code,
        tx_id,
        files_recorded,
        bytes_saved,
        skipped_files,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_notification(
    notif_fd: RawFd,
    req: &SeccompNotif,
    cfg: &Config,
    store: &Store,
    ignore_matcher: &PathMatcher,
    pre_map: &mut BTreeMap<PathBuf, PreEntry>,
    rename_events: &mut Vec<RenameEvent>,
    pre_bytes_budget: &mut u64,
    unresolved_syscalls: &mut usize,
) {
    let pid = req.pid;
    let nr = req.data.nr as libc::c_long;
    let args = req.data.args;

    let mut targets: Vec<PathBuf> = Vec::with_capacity(2);
    let mut rename_pair: Option<(PathBuf, PathBuf, u32)> = None;

    let mut push_res = |res: PathRes| -> Option<PathBuf> {
        match res {
            PathRes::Resolved(p) => {
                targets.push(p.clone());
                Some(p)
            }
            PathRes::Noop => None,
            PathRes::Unresolved => {
                *unresolved_syscalls = unresolved_syscalls.saturating_add(1);
                None
            }
        }
    };

    if nr == libc::SYS_openat {
        let flags = args[2] as i32;
        let follow = (flags & libc::O_NOFOLLOW) == 0
            && (flags & (libc::O_CREAT | libc::O_EXCL)) != (libc::O_CREAT | libc::O_EXCL);
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[0] as i32,
            args[1],
            follow,
            false,
        ));
    } else if nr == libc::SYS_openat2 {
        // openat2(dirfd, pathname, struct open_how *how, size_t size)
        let how_ptr = args[2];
        let how_size = args[3] as usize;
        if how_ptr != 0 && how_size >= 24 {
            let mut how_buf = [0u8; 24];
            if read_remote_exact(pid, how_ptr, &mut how_buf) {
                if !notif_id_is_valid(notif_fd, req.id) {
                    return;
                }
                let flags = u64::from_ne_bytes([
                    how_buf[0], how_buf[1], how_buf[2], how_buf[3], how_buf[4], how_buf[5],
                    how_buf[6], how_buf[7],
                ]);
                let resolve = u64::from_ne_bytes([
                    how_buf[16],
                    how_buf[17],
                    how_buf[18],
                    how_buf[19],
                    how_buf[20],
                    how_buf[21],
                    how_buf[22],
                    how_buf[23],
                ]);
                if (flags & (OPEN_WRITE_MASK as u64)) == 0 {
                    // Read-only openat2 -> skip snapshotting!
                    return;
                }
                let excl_creat = (libc::O_CREAT | libc::O_EXCL) as u64;
                let follow = (flags & (libc::O_NOFOLLOW as u64)) == 0
                    && (resolve & RESOLVE_NO_SYMLINKS) == 0
                    && (flags & excl_creat) != excl_creat;
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    args[0] as i32,
                    args[1],
                    follow,
                    false,
                ));
            } else if notif_id_is_valid(notif_fd, req.id) {
                *unresolved_syscalls = unresolved_syscalls.saturating_add(1);
                return;
            } else {
                return;
            }
        }
    } else if nr == libc::SYS_unlinkat || nr == libc::SYS_mkdirat || nr == libc::SYS_mknodat {
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[0] as i32,
            args[1],
            false,
            false,
        ));
    } else if nr == libc::SYS_fchmodat {
        // Raw Linux SYS_fchmodat takes 3 args (dfd, filename, mode) and always follows symlinks
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[0] as i32,
            args[1],
            true,
            false,
        ));
    } else if nr == 452 {
        // SYS_fchmodat2(dfd, filename, mode, flags)
        let flags = args[3] as i32;
        let follow = (flags & libc::AT_SYMLINK_NOFOLLOW) == 0;
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[0] as i32,
            args[1],
            follow,
            false,
        ));
    } else if nr == libc::SYS_symlinkat {
        // symlinkat(target, newdirfd, linkpath)
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[1] as i32,
            args[2],
            false,
            false,
        ));
    } else if nr == libc::SYS_linkat {
        // linkat(olddirfd, oldpath, newdirfd, newpath, flags): capture BOTH oldpath and newpath!
        let flags = args[4] as i32;
        let follow_old = (flags & libc::AT_SYMLINK_FOLLOW) != 0;
        let allow_empty_old = (flags & libc::AT_EMPTY_PATH) != 0;
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[0] as i32,
            args[1],
            follow_old,
            allow_empty_old,
        ));
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[2] as i32,
            args[3],
            false,
            false,
        ));
    } else if nr == libc::SYS_renameat || nr == libc::SYS_renameat2 {
        let rflags = if nr == libc::SYS_renameat2 {
            args[4] as u32
        } else {
            0
        };
        let old_p = push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[0] as i32,
            args[1],
            false,
            false,
        ));
        let new_p = push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            args[2] as i32,
            args[3],
            false,
            false,
        ));
        if let (Some(o), Some(n)) = (old_p, new_p) {
            rename_pair = Some((o, n, rflags));
        }
    } else if nr == libc::SYS_truncate {
        push_res(resolve_at_path(
            notif_fd,
            req.id,
            pid,
            libc::AT_FDCWD,
            args[0],
            true,
            false,
        ));
    } else if nr == libc::SYS_ftruncate || nr == libc::SYS_fchmod {
        push_res(resolve_proc_fd(notif_fd, req.id, pid, args[0] as i32));
    } else {
        #[cfg(target_arch = "x86_64")]
        {
            if nr == libc::SYS_open {
                let flags = args[1] as i32;
                let follow = (flags & libc::O_NOFOLLOW) == 0
                    && (flags & (libc::O_CREAT | libc::O_EXCL)) != (libc::O_CREAT | libc::O_EXCL);
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[0],
                    follow,
                    false,
                ));
            } else if nr == libc::SYS_creat || nr == libc::SYS_chmod {
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[0],
                    true,
                    false,
                ));
            } else if nr == libc::SYS_unlink
                || nr == libc::SYS_rmdir
                || nr == libc::SYS_mkdir
                || nr == libc::SYS_mknod
            {
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[0],
                    false,
                    false,
                ));
            } else if nr == libc::SYS_symlink {
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[1],
                    false,
                    false,
                ));
            } else if nr == libc::SYS_link {
                // link(oldpath, newpath): capture BOTH oldpath and newpath!
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[0],
                    false,
                    false,
                ));
                push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[1],
                    false,
                    false,
                ));
            } else if nr == libc::SYS_rename {
                let old_p = push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[0],
                    false,
                    false,
                ));
                let new_p = push_res(resolve_at_path(
                    notif_fd,
                    req.id,
                    pid,
                    libc::AT_FDCWD,
                    args[1],
                    false,
                    false,
                ));
                if let (Some(o), Some(n)) = (old_p, new_p) {
                    rename_pair = Some((o, n, 0));
                }
            }
        }
    }

    // Snapshot pre-entries for all resolved target paths first
    for path in targets {
        snapshot_path_if_needed(&path, cfg, store, ignore_matcher, pre_map, pre_bytes_budget);
    }

    // Handle rename tracking vs RENAME_EXCHANGE
    if let Some((old_p, new_p, rflags)) = rename_pair {
        if !should_ignore(cfg, ignore_matcher, &old_p)
            && !should_ignore(cfg, ignore_matcher, &new_p)
        {
            if (rflags & (RENAME_EXCHANGE_FLAG | RENAME_WHITEOUT_FLAG)) != 0 {
                // RENAME_EXCHANGE / RENAME_WHITEOUT: snapshot both subtrees cleanly (not a one-way rename!)
                snapshot_exchange_subtrees(
                    &old_p,
                    &new_p,
                    cfg,
                    store,
                    ignore_matcher,
                    pre_map,
                    pre_bytes_budget,
                );
            } else {
                let old_dev_ino = fs::symlink_metadata(&old_p)
                    .ok()
                    .map(|m| (m.dev(), m.ino()));
                rename_events.push(RenameEvent {
                    old_path: old_p,
                    new_path: new_p,
                    old_dev_ino,
                });
            }
        }
    }
}

fn snapshot_path_if_needed(
    path: &Path,
    cfg: &Config,
    store: &Store,
    ignore_matcher: &PathMatcher,
    pre_map: &mut BTreeMap<PathBuf, PreEntry>,
    pre_bytes_budget: &mut u64,
) {
    if should_ignore(cfg, ignore_matcher, path) {
        return;
    }
    if pre_map.contains_key(path) {
        return;
    }
    let entry = capture_pre_entry(path, cfg, store, pre_bytes_budget);
    pre_map.insert(path.to_path_buf(), entry);
}

fn snapshot_exchange_subtrees(
    old_p: &Path,
    new_p: &Path,
    cfg: &Config,
    store: &Store,
    ignore_matcher: &PathMatcher,
    pre_map: &mut BTreeMap<PathBuf, PreEntry>,
    pre_bytes_budget: &mut u64,
) {
    let mut rels: HashSet<PathBuf> = HashSet::new();
    collect_relative_paths(old_p, old_p, &mut rels, 0);
    collect_relative_paths(new_p, new_p, &mut rels, 0);

    for rel in rels {
        let p1 = old_p.join(&rel);
        let p2 = new_p.join(&rel);
        snapshot_path_if_needed(&p1, cfg, store, ignore_matcher, pre_map, pre_bytes_budget);
        snapshot_path_if_needed(&p2, cfg, store, ignore_matcher, pre_map, pre_bytes_budget);
    }
}

fn collect_relative_paths(root: &Path, cur: &Path, out: &mut HashSet<PathBuf>, depth: usize) {
    if depth > 64 {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(cur) else {
        return;
    };
    if !meta.file_type().is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(rel) = p.strip_prefix(root) {
            out.insert(rel.to_path_buf());
        }
        collect_relative_paths(root, &p, out, depth + 1);
    }
}

fn should_ignore(cfg: &Config, matcher: &PathMatcher, path: &Path) -> bool {
    if cfg.is_inside_mement0_dirs(path) {
        return true;
    }
    if path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev") {
        return true;
    }
    matcher.is_match(path)
}

fn capture_pre_entry(
    path: &Path,
    cfg: &Config,
    store: &Store,
    pre_bytes_budget: &mut u64,
) -> PreEntry {
    let Ok(raw_meta) = fs::symlink_metadata(path) else {
        return PreEntry::NonExistent;
    };
    let dev_ino = (raw_meta.dev(), raw_meta.ino());

    if raw_meta.file_type().is_dir() {
        let Ok(meta) = FileMeta::from_symlink_metadata(path, &raw_meta) else {
            return PreEntry::NonExistent;
        };
        return PreEntry::Dir { meta, dev_ino };
    }
    if raw_meta.file_type().is_symlink() {
        let Ok(meta) = FileMeta::from_symlink_metadata(path, &raw_meta) else {
            return PreEntry::Special {
                skipped_reason: "unreadable_symlink".to_string(),
            };
        };
        return PreEntry::Symlink { meta, dev_ino };
    }
    if raw_meta.file_type().is_file() {
        let Ok(meta) = FileMeta::from_symlink_metadata(path, &raw_meta) else {
            return PreEntry::NonExistent;
        };
        if meta.size > cfg.storage.max_file_size_bytes {
            let reason = format!("exceeds_max_file_size ({})", meta.size);
            return PreEntry::File {
                blob: None,
                meta,
                dev_ino,
                skipped_reason: Some(reason),
            };
        }
        if pre_bytes_budget.saturating_add(meta.size) > cfg.storage.max_tx_bytes {
            return PreEntry::File {
                blob: None,
                meta,
                dev_ino,
                skipped_reason: Some("exceeds_max_tx_bytes".to_string()),
            };
        }
        // Stage into CAS without registering in SQLite yet; we register ONLY blobs
        // actually referenced by committed tx_ops and clean up unused pre-images!
        match store.cas().store_file(path) {
            Ok(blob) => {
                if blob.size_uncompressed > cfg.storage.max_file_size_bytes {
                    if !blob.deduplicated {
                        let _ = store.cas().delete_blob_file(&blob.hash);
                    }
                    let reason = format!("exceeds_max_file_size ({})", blob.size_uncompressed);
                    return PreEntry::File {
                        blob: None,
                        meta,
                        dev_ino,
                        skipped_reason: Some(reason),
                    };
                }
                if pre_bytes_budget.saturating_add(blob.size_stored) > cfg.storage.max_tx_bytes {
                    if !blob.deduplicated {
                        let _ = store.cas().delete_blob_file(&blob.hash);
                    }
                    return PreEntry::File {
                        blob: None,
                        meta,
                        dev_ino,
                        skipped_reason: Some("exceeds_max_tx_bytes".to_string()),
                    };
                }
                *pre_bytes_budget = pre_bytes_budget.saturating_add(blob.size_stored);
                return PreEntry::File {
                    blob: Some(blob),
                    meta,
                    dev_ino,
                    skipped_reason: None,
                };
            }
            Err(e) => {
                return PreEntry::File {
                    blob: None,
                    meta,
                    dev_ino,
                    skipped_reason: Some(format!("snapshot_error: {}", e)),
                };
            }
        }
    }

    PreEntry::Special {
        skipped_reason: "unsupported_special_file".to_string(),
    }
}

#[derive(Debug)]
struct ComposedRename {
    orig_path: PathBuf,
    cur_path: PathBuf,
    chain_paths: Vec<PathBuf>,
    dev_ino: (u64, u64),
}

#[derive(Debug)]
enum PostKind {
    Missing,
    File(FileMeta),
    Dir(FileMeta),
    Symlink(FileMeta),
    Special,
}

fn inspect_post_kind(path: &Path) -> PostKind {
    let Ok(raw) = fs::symlink_metadata(path) else {
        return PostKind::Missing;
    };
    if raw.file_type().is_file() {
        match FileMeta::from_symlink_metadata(path, &raw) {
            Ok(m) => PostKind::File(m),
            Err(_) => PostKind::Special,
        }
    } else if raw.file_type().is_dir() {
        match FileMeta::from_symlink_metadata(path, &raw) {
            Ok(m) => PostKind::Dir(m),
            Err(_) => PostKind::Special,
        }
    } else if raw.file_type().is_symlink() {
        match FileMeta::from_symlink_metadata(path, &raw) {
            Ok(m) => PostKind::Symlink(m),
            Err(_) => PostKind::Special,
        }
    } else {
        PostKind::Special
    }
}

struct FinalizeBlobTracker {
    skipped_files: Vec<(PathBuf, String)>,
    blobs_to_register: BTreeMap<String, StoredBlob>,
    committed_bytes: u64,
}

impl FinalizeBlobTracker {
    fn new() -> Self {
        Self {
            skipped_files: Vec::new(),
            blobs_to_register: BTreeMap::new(),
            committed_bytes: 0,
        }
    }

    fn use_pre_blob(
        &mut self,
        path: &Path,
        blob: &Option<StoredBlob>,
        skipped_reason: &Option<String>,
    ) -> Option<String> {
        if let Some(ref b) = blob {
            if !self.blobs_to_register.contains_key(&b.hash) {
                self.committed_bytes = self.committed_bytes.saturating_add(b.size_stored);
                self.blobs_to_register.insert(b.hash.clone(), b.clone());
            }
            Some(b.hash.clone())
        } else {
            if let Some(ref r) = skipped_reason {
                self.skipped_files.push((path.to_path_buf(), r.clone()));
            }
            None
        }
    }

    fn store_post_image(
        &mut self,
        cfg: &Config,
        store: &Store,
        path: &Path,
        pmeta: &FileMeta,
    ) -> Option<String> {
        if pmeta.size > cfg.storage.max_file_size_bytes {
            self.skipped_files.push((
                path.to_path_buf(),
                format!("post_image_exceeds_max_file_size ({})", pmeta.size),
            ));
            return None;
        }
        if self.committed_bytes.saturating_add(pmeta.size) > cfg.storage.max_tx_bytes {
            self.skipped_files.push((
                path.to_path_buf(),
                "post_image_exceeds_max_tx_bytes".to_string(),
            ));
            return None;
        }
        match store.cas().store_file(path) {
            Ok(blob) => {
                if blob.size_uncompressed > cfg.storage.max_file_size_bytes {
                    if !blob.deduplicated && !self.blobs_to_register.contains_key(&blob.hash) {
                        let _ = store.cas().delete_blob_file(&blob.hash);
                    }
                    self.skipped_files.push((
                        path.to_path_buf(),
                        format!(
                            "post_image_exceeds_max_file_size ({})",
                            blob.size_uncompressed
                        ),
                    ));
                    return None;
                }
                let extra = if self.blobs_to_register.contains_key(&blob.hash) {
                    0
                } else {
                    blob.size_stored
                };
                if self.committed_bytes.saturating_add(extra) > cfg.storage.max_tx_bytes {
                    if !blob.deduplicated && !self.blobs_to_register.contains_key(&blob.hash) {
                        let _ = store.cas().delete_blob_file(&blob.hash);
                    }
                    self.skipped_files.push((
                        path.to_path_buf(),
                        "post_image_exceeds_max_tx_bytes".to_string(),
                    ));
                    return None;
                }
                let hash = blob.hash.clone();
                if !self.blobs_to_register.contains_key(&hash) {
                    self.committed_bytes = self.committed_bytes.saturating_add(blob.size_stored);
                    self.blobs_to_register.insert(hash.clone(), blob);
                }
                Some(hash)
            }
            Err(e) => {
                self.skipped_files
                    .push((path.to_path_buf(), format!("post_snapshot_error: {}", e)));
                None
            }
        }
    }
}

type FinalizedTx = (Option<String>, usize, u64, Vec<(PathBuf, String)>);

fn finalize_traced_tx(
    cfg: &Config,
    store: &Store,
    session_id: Option<String>,
    cmd_text: &str,
    cwd: &Path,
    pre_map: &BTreeMap<PathBuf, PreEntry>,
    rename_events: &[RenameEvent],
) -> Result<FinalizedTx> {
    let mut ops: Vec<TxOp> = Vec::new();
    let mut handled_paths: HashSet<PathBuf> = HashSet::new();
    let mut tracker = FinalizeBlobTracker::new();

    // Track pre-image CAS files newly written during this trace so unused ones are cleaned up
    let mut newly_created_pre_blobs: HashSet<String> = HashSet::new();
    for entry in pre_map.values() {
        if let PreEntry::File {
            blob: Some(ref b), ..
        } = entry
        {
            if !b.deduplicated {
                newly_created_pre_blobs.insert(b.hash.clone());
            }
        }
    }

    // 1. Compose rename chains (`mv a b; mv b c` -> `a -> c`) using kernel `(dev, ino)` identity
    let mut chains: Vec<ComposedRename> = Vec::new();
    for ev in rename_events {
        let Some(id) = ev.old_dev_ino else {
            continue;
        };
        if ev.old_path == ev.new_path {
            continue;
        }
        if let Some(ch) = chains
            .iter_mut()
            .find(|c| c.cur_path == ev.old_path && c.dev_ino == id)
        {
            if !ch.chain_paths.contains(&ev.old_path) {
                ch.chain_paths.push(ev.old_path.clone());
            }
            ch.cur_path = ev.new_path.clone();
        } else if pre_map.get(&ev.old_path).and_then(PreEntry::dev_ino) == Some(id) {
            chains.push(ComposedRename {
                orig_path: ev.old_path.clone(),
                cur_path: ev.new_path.clone(),
                chain_paths: vec![ev.old_path.clone()],
                dev_ino: id,
            });
        }
    }

    let mut accepted_dir_renames: Vec<(Vec<PathBuf>, PathBuf)> = Vec::new();
    let mut extra_post_rename_chmods: Vec<TxOp> = Vec::new();

    for ch in chains {
        if ch.orig_path == ch.cur_path {
            // Moved away and back to original path (`mv a b && mv b a`): still remap intermediate dir paths!
            if matches!(pre_map.get(&ch.orig_path), Some(PreEntry::Dir { .. })) {
                for mid in &ch.chain_paths {
                    if mid != &ch.orig_path && fs::symlink_metadata(mid).is_err() {
                        handled_paths.insert(mid.clone());
                    }
                }
                accepted_dir_renames.push((ch.chain_paths, ch.orig_path));
            }
            continue;
        }

        if handled_paths.contains(&ch.orig_path) || handled_paths.contains(&ch.cur_path) {
            continue;
        }

        let pre_new_missing = matches!(
            pre_map.get(&ch.cur_path),
            None | Some(PreEntry::NonExistent)
        );
        let post_old_missing = fs::symlink_metadata(&ch.orig_path).is_err();
        let Ok(post_new_raw) = fs::symlink_metadata(&ch.cur_path) else {
            continue;
        };
        if !pre_new_missing
            || !post_old_missing
            || (post_new_raw.dev(), post_new_raw.ino()) != ch.dev_ino
        {
            continue;
        }

        let post_meta = FileMeta::from_symlink_metadata(&ch.cur_path, &post_new_raw).ok();

        match pre_map.get(&ch.orig_path) {
            Some(PreEntry::Dir { meta: pre_meta, .. }) if post_new_raw.file_type().is_dir() => {
                if let Some(ref pm) = post_meta {
                    if pre_meta.mode != pm.mode {
                        extra_post_rename_chmods.push(TxOp {
                            op_id: 0,
                            tx_id: String::new(),
                            seq: 0,
                            op_type: TxOpType::Chmod,
                            path: ch.cur_path.to_string_lossy().into_owned(),
                            old_path: None,
                            pre_blob_hash: None,
                            post_blob_hash: None,
                            pre_meta: Some(pre_meta.clone()),
                            post_meta: Some(pm.clone()),
                            skipped_reason: None,
                        });
                    }
                }
                ops.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Rename,
                    path: ch.cur_path.to_string_lossy().into_owned(),
                    old_path: Some(ch.orig_path.to_string_lossy().into_owned()),
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(pre_meta.clone()),
                    post_meta,
                    skipped_reason: None,
                });
                handled_paths.insert(ch.orig_path.clone());
                handled_paths.insert(ch.cur_path.clone());
                for mid in &ch.chain_paths {
                    if fs::symlink_metadata(mid).is_err() {
                        handled_paths.insert(mid.clone());
                    }
                }
                accepted_dir_renames.push((ch.chain_paths, ch.cur_path));
            }

            Some(PreEntry::File {
                blob,
                meta: pre_meta,
                ..
            }) if post_new_raw.file_type().is_file() => {
                // Record O(1) Rename if pre-image was skipped due to size cap (preventing
                // `mv big_file new_name` data loss!) OR if file content & mode are unchanged.
                let use_rename = match (blob, &post_meta) {
                    (None, _) => true,
                    (Some(pb), Some(pm))
                        if pre_meta.mode == pm.mode && pre_meta.size == pm.size =>
                    {
                        hash_file(&ch.cur_path)
                            .map(|(h, _)| h == pb.hash)
                            .unwrap_or(false)
                    }
                    _ => false,
                };
                if use_rename {
                    ops.push(TxOp {
                        op_id: 0,
                        tx_id: String::new(),
                        seq: 0,
                        op_type: TxOpType::Rename,
                        path: ch.cur_path.to_string_lossy().into_owned(),
                        old_path: Some(ch.orig_path.to_string_lossy().into_owned()),
                        pre_blob_hash: None,
                        post_blob_hash: None,
                        pre_meta: Some(pre_meta.clone()),
                        post_meta,
                        skipped_reason: None,
                    });
                    handled_paths.insert(ch.orig_path.clone());
                    handled_paths.insert(ch.cur_path.clone());
                    for mid in &ch.chain_paths {
                        if fs::symlink_metadata(mid).is_err() {
                            handled_paths.insert(mid.clone());
                        }
                    }
                }
            }

            Some(PreEntry::Symlink { meta: pre_meta, .. })
                if post_new_raw.file_type().is_symlink() =>
            {
                let same_target = post_meta
                    .as_ref()
                    .map(|pm| pm.symlink_target == pre_meta.symlink_target)
                    .unwrap_or(false);
                if same_target {
                    ops.push(TxOp {
                        op_id: 0,
                        tx_id: String::new(),
                        seq: 0,
                        op_type: TxOpType::Rename,
                        path: ch.cur_path.to_string_lossy().into_owned(),
                        old_path: Some(ch.orig_path.to_string_lossy().into_owned()),
                        pre_blob_hash: None,
                        post_blob_hash: None,
                        pre_meta: Some(pre_meta.clone()),
                        post_meta,
                        skipped_reason: None,
                    });
                    handled_paths.insert(ch.orig_path.clone());
                    handled_paths.insert(ch.cur_path.clone());
                    for mid in &ch.chain_paths {
                        if fs::symlink_metadata(mid).is_err() {
                            handled_paths.insert(mid.clone());
                        }
                    }
                }
            }

            _ => {}
        }
    }

    // Remap nested paths touched before/during an accepted directory rename onto their final path
    let mut effective_pre_map: BTreeMap<PathBuf, PreEntry> = BTreeMap::new();
    for (chain_dirs, final_dir) in &accepted_dir_renames {
        for src_dir in chain_dirs {
            for (p, entry) in pre_map {
                if p != src_dir && p.starts_with(src_dir) && fs::symlink_metadata(p).is_err() {
                    if let Ok(rel) = p.strip_prefix(src_dir) {
                        let mapped = final_dir.join(rel);
                        effective_pre_map
                            .entry(mapped)
                            .or_insert_with(|| entry.clone());
                        handled_paths.insert(p.clone());
                    }
                }
            }
        }
    }
    for (p, entry) in pre_map {
        if handled_paths.contains(p) {
            continue;
        }
        effective_pre_map
            .entry(p.clone())
            .or_insert_with(|| entry.clone());
    }

    // 2. Compute net state delta (including all cross-type transitions!)
    let mut file_deletes = Vec::new();
    let mut dir_deletes = Vec::new();
    let mut dir_creates = Vec::new();
    let mut file_mutations = extra_post_rename_chmods;

    for (path, pre) in &effective_pre_map {
        let path_str = path.to_string_lossy().into_owned();
        let post = inspect_post_kind(path);

        match (pre, post) {
            // Created and deleted within same command (e.g., sed -i temp file) -> elide!
            (PreEntry::NonExistent, PostKind::Missing)
            | (PreEntry::NonExistent, PostKind::Special) => {}

            // New regular file created
            (PreEntry::NonExistent, PostKind::File(pmeta)) => {
                let post_hash = tracker.store_post_image(cfg, store, path, &pmeta);
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Create,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: post_hash,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // New directory created
            (PreEntry::NonExistent, PostKind::Dir(pmeta)) => {
                dir_creates.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Mkdir,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // New symlink created
            (PreEntry::NonExistent, PostKind::Symlink(pmeta)) => {
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Symlink,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Existing regular file deleted (or replaced by special node)
            (
                PreEntry::File {
                    blob,
                    meta,
                    skipped_reason,
                    ..
                },
                PostKind::Missing | PostKind::Special,
            ) => {
                let pre_hash = tracker.use_pre_blob(path, blob, skipped_reason);
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: pre_hash,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: skipped_reason.clone(),
                });
            }

            // Existing regular file -> regular file (check content & mode)
            (
                PreEntry::File {
                    blob,
                    meta,
                    skipped_reason,
                    ..
                },
                PostKind::File(pmeta),
            ) => {
                if let Some(ref pb) = blob {
                    let unchanged = if pmeta.size == meta.size
                        && pmeta.size <= cfg.storage.max_file_size_bytes
                    {
                        hash_file(path)
                            .map(|(h2, _)| h2 == pb.hash)
                            .unwrap_or(false)
                    } else {
                        false
                    };
                    if unchanged {
                        if meta.mode != pmeta.mode {
                            file_mutations.push(TxOp {
                                op_id: 0,
                                tx_id: String::new(),
                                seq: 0,
                                op_type: TxOpType::Chmod,
                                path: path_str,
                                old_path: None,
                                pre_blob_hash: None,
                                post_blob_hash: None,
                                pre_meta: Some(meta.clone()),
                                post_meta: Some(pmeta),
                                skipped_reason: None,
                            });
                        }
                    } else {
                        let pre_hash = tracker.use_pre_blob(path, blob, skipped_reason);
                        let post_hash = tracker.store_post_image(cfg, store, path, &pmeta);
                        file_mutations.push(TxOp {
                            op_id: 0,
                            tx_id: String::new(),
                            seq: 0,
                            op_type: TxOpType::Modify,
                            path: path_str,
                            old_path: None,
                            pre_blob_hash: pre_hash,
                            post_blob_hash: post_hash,
                            pre_meta: Some(meta.clone()),
                            post_meta: Some(pmeta),
                            skipped_reason: None,
                        });
                    }
                } else {
                    let changed = meta.size != pmeta.size
                        || meta.mtime_secs != pmeta.mtime_secs
                        || meta.mtime_nanos != pmeta.mtime_nanos;
                    if changed {
                        let _ = tracker.use_pre_blob(path, blob, skipped_reason);
                        file_mutations.push(TxOp {
                            op_id: 0,
                            tx_id: String::new(),
                            seq: 0,
                            op_type: TxOpType::Modify,
                            path: path_str,
                            old_path: None,
                            pre_blob_hash: None,
                            post_blob_hash: None,
                            pre_meta: Some(meta.clone()),
                            post_meta: Some(pmeta),
                            skipped_reason: skipped_reason.clone(),
                        });
                    } else if meta.mode != pmeta.mode {
                        file_mutations.push(TxOp {
                            op_id: 0,
                            tx_id: String::new(),
                            seq: 0,
                            op_type: TxOpType::Chmod,
                            path: path_str,
                            old_path: None,
                            pre_blob_hash: None,
                            post_blob_hash: None,
                            pre_meta: Some(meta.clone()),
                            post_meta: Some(pmeta),
                            skipped_reason: None,
                        });
                    }
                }
            }

            // Transition: File -> Symlink (e.g., `ln -sf target existing_file`)
            (
                PreEntry::File {
                    blob,
                    meta,
                    skipped_reason,
                    ..
                },
                PostKind::Symlink(pmeta),
            ) => {
                let pre_hash = tracker.use_pre_blob(path, blob, skipped_reason);
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str.clone(),
                    old_path: None,
                    pre_blob_hash: pre_hash,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: skipped_reason.clone(),
                });
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Symlink,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Transition: File -> Dir
            (
                PreEntry::File {
                    blob,
                    meta,
                    skipped_reason,
                    ..
                },
                PostKind::Dir(pmeta),
            ) => {
                let pre_hash = tracker.use_pre_blob(path, blob, skipped_reason);
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str.clone(),
                    old_path: None,
                    pre_blob_hash: pre_hash,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: skipped_reason.clone(),
                });
                dir_creates.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Mkdir,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Existing directory deleted
            (PreEntry::Dir { meta, .. }, PostKind::Missing | PostKind::Special) => {
                dir_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Rmdir,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: None,
                });
            }

            // Existing directory chmod
            (PreEntry::Dir { meta, .. }, PostKind::Dir(pmeta)) => {
                if meta.mode != pmeta.mode {
                    file_mutations.push(TxOp {
                        op_id: 0,
                        tx_id: String::new(),
                        seq: 0,
                        op_type: TxOpType::Chmod,
                        path: path_str,
                        old_path: None,
                        pre_blob_hash: None,
                        post_blob_hash: None,
                        pre_meta: Some(meta.clone()),
                        post_meta: Some(pmeta),
                        skipped_reason: None,
                    });
                }
            }

            // Transition: Dir -> File
            (PreEntry::Dir { meta, .. }, PostKind::File(pmeta)) => {
                let post_hash = tracker.store_post_image(cfg, store, path, &pmeta);
                dir_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Rmdir,
                    path: path_str.clone(),
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: None,
                });
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Create,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: post_hash,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Transition: Dir -> Symlink
            (PreEntry::Dir { meta, .. }, PostKind::Symlink(pmeta)) => {
                dir_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Rmdir,
                    path: path_str.clone(),
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: None,
                });
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Symlink,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Existing symlink deleted
            (PreEntry::Symlink { meta, .. }, PostKind::Missing | PostKind::Special) => {
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: None,
                });
            }

            // Existing symlink -> symlink
            (PreEntry::Symlink { meta, .. }, PostKind::Symlink(pmeta)) => {
                if meta.symlink_target != pmeta.symlink_target {
                    file_mutations.push(TxOp {
                        op_id: 0,
                        tx_id: String::new(),
                        seq: 0,
                        op_type: TxOpType::Symlink,
                        path: path_str,
                        old_path: None,
                        pre_blob_hash: None,
                        post_blob_hash: None,
                        pre_meta: Some(meta.clone()),
                        post_meta: Some(pmeta),
                        skipped_reason: None,
                    });
                }
            }

            // Transition: Symlink -> File (e.g., `sed -i` on a symlink)
            (PreEntry::Symlink { meta, .. }, PostKind::File(pmeta)) => {
                let post_hash = tracker.store_post_image(cfg, store, path, &pmeta);
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str.clone(),
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: None,
                });
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Create,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: post_hash,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Transition: Symlink -> Dir
            (PreEntry::Symlink { meta, .. }, PostKind::Dir(pmeta)) => {
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str.clone(),
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: Some(meta.clone()),
                    post_meta: None,
                    skipped_reason: None,
                });
                dir_creates.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Mkdir,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: None,
                });
            }

            // Special node (FIFO/socket/device) untouched vs replaced/removed
            (PreEntry::Special { .. }, PostKind::Special) => {}
            (PreEntry::Special { skipped_reason }, PostKind::Missing) => {
                tracker
                    .skipped_files
                    .push((path.clone(), skipped_reason.clone()));
                file_deletes.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Delete,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: None,
                    skipped_reason: Some(skipped_reason.clone()),
                });
            }
            (PreEntry::Special { skipped_reason }, PostKind::File(pmeta)) => {
                tracker
                    .skipped_files
                    .push((path.clone(), skipped_reason.clone()));
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Modify,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: Some(skipped_reason.clone()),
                });
            }
            (PreEntry::Special { skipped_reason }, PostKind::Dir(pmeta)) => {
                tracker
                    .skipped_files
                    .push((path.clone(), skipped_reason.clone()));
                dir_creates.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Mkdir,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: Some(skipped_reason.clone()),
                });
            }
            (PreEntry::Special { skipped_reason }, PostKind::Symlink(pmeta)) => {
                tracker
                    .skipped_files
                    .push((path.clone(), skipped_reason.clone()));
                file_mutations.push(TxOp {
                    op_id: 0,
                    tx_id: String::new(),
                    seq: 0,
                    op_type: TxOpType::Symlink,
                    path: path_str,
                    old_path: None,
                    pre_blob_hash: None,
                    post_blob_hash: None,
                    pre_meta: None,
                    post_meta: Some(pmeta),
                    skipped_reason: Some(skipped_reason.clone()),
                });
            }
        }
    }

    // Clean up any pre-image CAS files created during this trace that were NOT needed
    // (e.g., files opened O_RDWR without modifying bytes, or pure O(1) file `mv`s).
    for unused_hash in newly_created_pre_blobs {
        if !tracker.blobs_to_register.contains_key(&unused_hash) {
            let _ = store.cas().delete_blob_file(&unused_hash);
        }
    }

    // Topological ordering for both forward (redo) and reverse (undo) replay:
    // Forward order:
    //   1. Renames
    //   2. File/symlink deletes
    //   3. Dir deletes (deepest first -> reverse undo recreates shallowest dirs first!)
    //   4. Dir creates (shallowest first -> reverse undo removes deepest dirs first!)
    //   5. File creates / modifies / symlinks / chmods
    dir_deletes.sort_by(|a, b| {
        Path::new(&b.path)
            .components()
            .count()
            .cmp(&Path::new(&a.path).components().count())
    });
    dir_creates.sort_by_key(|a| Path::new(&a.path).components().count());

    ops.extend(file_deletes);
    ops.extend(dir_deletes);
    ops.extend(dir_creates);
    ops.extend(file_mutations);

    if ops.is_empty() {
        return Ok((None, 0, 0, tracker.skipped_files));
    }

    // Register ONLY the CAS blobs actually referenced by tx_ops!
    for blob in tracker.blobs_to_register.values() {
        store.register_blob(blob)?;
    }

    let tx_id = new_id();
    let tx = TransactionRecord {
        tx_id: tx_id.clone(),
        session_id: session_id.clone(),
        command_text: Some(cmd_text.to_string()),
        backend: TxBackend::SeccompTrace,
        state: TxState::Recording,
        root_cwd: cwd.to_string_lossy().into_owned(),
        files_count: ops.len() as u64,
        bytes_saved: tracker.committed_bytes,
        created_at: now_millis(),
        reverted_at: None,
    };
    store.create_transaction(&tx)?;

    for (idx, mut op) in ops.into_iter().enumerate() {
        op.tx_id = tx_id.clone();
        op.seq = (idx + 1) as i64;
        store.add_tx_op(&op)?;
    }

    let count = store.get_tx_ops(&tx_id)?.len();
    store.finalize_transaction(
        &tx_id,
        TxState::Committed,
        count as u64,
        tracker.committed_bytes,
    )?;

    if let Some(ref sid) = session_id {
        let _ = store.link_latest_command_to_tx(sid, &tx_id);
    }

    Ok((
        Some(tx_id),
        count,
        tracker.committed_bytes,
        tracker.skipped_files,
    ))
}

fn to_cstring_or_exit(s: &str, label: &str) -> CString {
    match CString::new(s) {
        Ok(c) => c,
        Err(_) => {
            eprintln!("mement0 trace: invalid interior NUL byte in {}", label);
            std::process::exit(125);
        }
    }
}

/// Entry point for the single-threaded re-exec trampoline (`mement0 __trace-init <sock_fd> -- <cmd...>`).
pub fn run_trace_init(sock_fd: RawFd, cmd: &[String]) -> ! {
    if cmd.is_empty() {
        eprintln!("mement0 __trace-init: missing command");
        std::process::exit(125);
    }

    // Validate command CStrings BEFORE installing the seccomp filter
    let (prog_c, argv_c): (CString, Vec<CString>) = if cmd.len() == 1 {
        let sh = to_cstring_or_exit("/bin/sh", "shell path");
        let dash_c = to_cstring_or_exit("-c", "shell flag");
        let script = to_cstring_or_exit(cmd[0].as_str(), "command string");
        let argv = vec![sh.clone(), dash_c, script];
        (sh, argv)
    } else {
        let p = to_cstring_or_exit(cmd[0].as_str(), "executable name");
        let argv = cmd
            .iter()
            .map(|s| to_cstring_or_exit(s.as_str(), "command argument"))
            .collect();
        (p, argv)
    };

    let filter = build_fs_mutation_filter();
    let Ok(filter_len) = u16::try_from(filter.len()) else {
        eprintln!("mement0 trace: BPF filter exceeds u16 length");
        std::process::exit(125);
    };
    let prog = SockFprog {
        len: filter_len,
        filter: filter.as_ptr(),
    };

    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        eprintln!(
            "mement0 trace: PR_SET_NO_NEW_PRIVS failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(125);
    }

    let notif_fd = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_NEW_LISTENER,
            &prog as *const SockFprog,
        )
    };
    if notif_fd < 0 {
        eprintln!(
            "mement0 trace: seccomp_unotify installation failed: {}",
            std::io::Error::last_os_error()
        );
        std::process::exit(125);
    }

    if let Err(e) = send_fd(sock_fd, notif_fd as RawFd) {
        eprintln!("mement0 trace: send_fd failed: {}", e);
        unsafe {
            libc::close(notif_fd as RawFd);
            libc::close(sock_fd);
        }
        std::process::exit(125);
    }

    // Wait for parent supervisor to acknowledge readiness
    let mut ack = [0u8; 1];
    let n = loop {
        let rc = unsafe { libc::recv(sock_fd, ack.as_mut_ptr() as *mut _, 1, 0) };
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break rc;
    };

    unsafe {
        libc::close(notif_fd as RawFd);
        libc::close(sock_fd);
    }

    if n != 1 || ack[0] != b'G' {
        eprintln!("mement0 trace: supervisor handshake aborted");
        std::process::exit(125);
    }

    let mut ptrs: Vec<*const libc::c_char> = argv_c.iter().map(|s| s.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    unsafe {
        libc::execvp(prog_c.as_ptr(), ptrs.as_ptr());
    }
    eprintln!(
        "mement0 trace: exec `{}` failed: {}",
        cmd[0],
        std::io::Error::last_os_error()
    );
    std::process::exit(127);
}

fn notif_id_is_valid(notif_fd: RawFd, notif_id: u64) -> bool {
    let id_val = notif_id;
    let rc = unsafe {
        libc::ioctl(
            notif_fd,
            SECCOMP_IOCTL_NOTIF_ID_VALID as _,
            &id_val as *const u64,
        )
    };
    rc == 0
}

fn resolve_at_path(
    notif_fd: RawFd,
    notif_id: u64,
    pid: u32,
    dirfd: i32,
    path_ptr: u64,
    follow_final: bool,
    allow_empty_path: bool,
) -> PathRes {
    if path_ptr == 0 {
        return PathRes::Noop;
    }
    let Some(raw_os) = read_remote_cstring(pid, path_ptr) else {
        return if notif_id_is_valid(notif_fd, notif_id) {
            PathRes::Unresolved
        } else {
            PathRes::Noop
        };
    };
    if !notif_id_is_valid(notif_fd, notif_id) {
        return PathRes::Noop;
    }

    if raw_os.is_empty() {
        if allow_empty_path {
            return resolve_proc_fd(notif_fd, notif_id, pid, dirfd);
        }
        return PathRes::Noop;
    }

    // Translate tracee-relative `/proc/self` and `/dev/fd` aliases to `/proc/<pid>`
    let raw_bytes = raw_os.as_bytes();
    let p = if raw_bytes == b"/proc/self" {
        PathBuf::from(format!("/proc/{}", pid))
    } else if let Some(rest) = raw_bytes.strip_prefix(b"/proc/self/") {
        PathBuf::from(format!("/proc/{}", pid)).join(OsStr::from_bytes(rest))
    } else if let Some(rest) = raw_bytes.strip_prefix(b"/dev/fd/") {
        PathBuf::from(format!("/proc/{}/fd", pid)).join(OsStr::from_bytes(rest))
    } else {
        PathBuf::from(&raw_os)
    };

    let abs = if p.is_absolute() {
        p
    } else if dirfd == libc::AT_FDCWD {
        let Ok(cwd) = fs::read_link(format!("/proc/{}/cwd", pid)) else {
            return if notif_id_is_valid(notif_fd, notif_id) {
                PathRes::Unresolved
            } else {
                PathRes::Noop
            };
        };
        if !notif_id_is_valid(notif_fd, notif_id) {
            return PathRes::Noop;
        }
        cwd.join(p)
    } else {
        if dirfd < 0 {
            return PathRes::Noop;
        }
        let base_res = fs::read_link(format!("/proc/{}/fd/{}", pid, dirfd));
        if !notif_id_is_valid(notif_fd, notif_id) {
            return PathRes::Noop;
        }
        match base_res {
            Ok(base) if base.is_absolute() => base.join(p),
            Ok(_) => return PathRes::Noop,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return PathRes::Unresolved;
            }
            Err(_) => return PathRes::Noop,
        }
    };

    // Re-verify notification validity after all /proc/<pid> lookups
    if !notif_id_is_valid(notif_fd, notif_id) {
        return PathRes::Noop;
    }

    PathRes::Resolved(resolve_real_path(&abs, follow_final))
}

fn resolve_proc_fd(notif_fd: RawFd, notif_id: u64, pid: u32, fd: i32) -> PathRes {
    if fd < 0 {
        return PathRes::Noop;
    }
    let link_res = fs::read_link(format!("/proc/{}/fd/{}", pid, fd));
    // Re-verify notification ID AFTER reading /proc/<pid>/fd/<fd>
    if !notif_id_is_valid(notif_fd, notif_id) {
        return PathRes::Noop;
    }
    match link_res {
        Ok(target) => {
            let bytes = target.as_os_str().as_bytes();
            if !target.is_absolute() || bytes.starts_with(b"/memfd:") {
                PathRes::Noop
            } else {
                PathRes::Resolved(resolve_real_path(&target, false))
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => PathRes::Unresolved,
        Err(_) => PathRes::Noop,
    }
}

fn ends_with_dot_or_dotdot(path: &Path) -> bool {
    let bytes = path.as_os_str().as_bytes();
    let trimmed = match bytes.iter().rposition(|&b| b != b'/') {
        Some(idx) => &bytes[..=idx],
        None => return true,
    };
    trimmed == b"." || trimmed == b".." || trimmed.ends_with(b"/.") || trimmed.ends_with(b"/..")
}

fn canonicalize_existing_prefix(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut acc = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                acc.push(Path::new("/"));
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(canon) = fs::canonicalize(&acc) {
                    acc = canon;
                }
                acc.pop();
                if acc.as_os_str().is_empty() {
                    acc.push(Path::new("/"));
                }
            }
            Component::Normal(name) => {
                let next = acc.join(name);
                if let Ok(canon) = fs::canonicalize(&next) {
                    acc = canon;
                } else {
                    acc = next;
                }
            }
            Component::Prefix(p) => acc.push(p.as_os_str()),
        }
    }
    acc
}

fn resolve_real_path(abs: &Path, follow_final: bool) -> PathBuf {
    if ends_with_dot_or_dotdot(abs) {
        return canonicalize_existing_prefix(abs);
    }

    if !follow_final {
        let Some(leaf) = abs.file_name() else {
            return canonicalize_existing_prefix(abs);
        };
        let parent = abs.parent().unwrap_or_else(|| Path::new("/"));
        return canonicalize_existing_prefix(parent).join(leaf);
    }

    if let Ok(canon) = fs::canonicalize(abs) {
        return canon;
    }

    // Target may not exist yet or may be a dangling symlink opened with O_CREAT
    let mut cur = match abs.file_name() {
        Some(leaf) => {
            let parent = abs.parent().unwrap_or_else(|| Path::new("/"));
            canonicalize_existing_prefix(parent).join(leaf)
        }
        None => return canonicalize_existing_prefix(abs),
    };

    for _ in 0..40 {
        let Ok(link_target) = fs::read_link(&cur) else {
            break;
        };
        let joined = if link_target.is_absolute() {
            link_target
        } else {
            cur.parent()
                .unwrap_or_else(|| Path::new("/"))
                .join(link_target)
        };
        if let Ok(canon) = fs::canonicalize(&joined) {
            return canon;
        }
        cur = match joined.file_name() {
            Some(leaf) => {
                let parent = joined.parent().unwrap_or_else(|| Path::new("/"));
                canonicalize_existing_prefix(parent).join(leaf)
            }
            None => canonicalize_existing_prefix(&joined),
        };
    }

    cur
}

fn read_remote_exact(pid: u32, mut addr: u64, mut out: &mut [u8]) -> bool {
    if addr == 0 {
        return false;
    }
    while !out.is_empty() {
        let page_rem = 4096usize - ((addr as usize) & 0xfff);
        let chunk_len = out.len().min(page_rem);
        let local = libc::iovec {
            iov_base: out.as_mut_ptr() as *mut libc::c_void,
            iov_len: chunk_len,
        };
        let remote = libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: chunk_len,
        };
        let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return false;
        }
        let read_n = n as usize;
        out = &mut out[read_n..];
        match addr.checked_add(read_n as u64) {
            Some(next) => addr = next,
            None => return out.is_empty(),
        }
    }
    true
}

fn read_remote_cstring(pid: u32, mut addr: u64) -> Option<OsString> {
    if addr == 0 {
        return None;
    }
    let mut acc: Vec<u8> = Vec::with_capacity(256);
    let mut page_buf = [0u8; 4096];

    while acc.len() < MAX_REMOTE_PATH_BYTES {
        let page_rem = 4096usize - ((addr as usize) & 0xfff);
        let to_read = page_rem.min(MAX_REMOTE_PATH_BYTES - acc.len());
        let local = libc::iovec {
            iov_base: page_buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: to_read,
        };
        let remote = libc::iovec {
            iov_base: addr as *mut libc::c_void,
            iov_len: to_read,
        };
        let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return None;
        }
        let slice = &page_buf[..n as usize];
        if let Some(nul_pos) = slice.iter().position(|&b| b == 0) {
            acc.extend_from_slice(&slice[..nul_pos]);
            return Some(OsString::from_vec(acc));
        }
        acc.extend_from_slice(slice);
        if (n as usize) < to_read {
            return None;
        }
        addr = addr.checked_add(n as u64)?;
    }

    // Fail closed if no explicit NUL terminator was found within PATH_MAX
    None
}

fn send_fd(sock: RawFd, fd: RawFd) -> Result<()> {
    let mut data = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    if cmsg_space > cmsg_buf.0.len() {
        bail!("AlignedCmsgBuf too small for SCM_RIGHTS");
    }

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null() {
            bail!("CMSG_FIRSTHDR returned null");
        }
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = cmsg_len as _;
        std::ptr::copy_nonoverlapping(
            &fd as *const RawFd as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<RawFd>(),
        );
        let n = loop {
            let rc = libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break rc;
        };
        if n != 1 {
            return Err(anyhow!(
                "sendmsg failed (n={}): {}",
                n,
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    let mut data = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr() as *mut libc::c_void,
        iov_len: 1,
    };

    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<RawFd>() as u32) } as usize;
    let expected_cmsg_len = unsafe { libc::CMSG_LEN(std::mem::size_of::<RawFd>() as u32) } as usize;
    let mut cmsg_buf = AlignedCmsgBuf([0u8; 64]);
    if cmsg_space > cmsg_buf.0.len() {
        bail!("AlignedCmsgBuf too small for SCM_RIGHTS");
    }

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_space as _;

    unsafe {
        let n = loop {
            let rc = libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC);
            if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break rc;
        };
        if n <= 0 {
            return Err(anyhow!(
                "recvmsg failed (n={}): {}",
                n,
                std::io::Error::last_os_error()
            ));
        }
        if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
            close_received_scm_fds(&msg);
            return Err(anyhow!("SCM_RIGHTS control message truncated (MSG_CTRUNC)"));
        }
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        if cmsg.is_null()
            || (*cmsg).cmsg_level != libc::SOL_SOCKET
            || (*cmsg).cmsg_type != libc::SCM_RIGHTS
        {
            return Err(anyhow!("no SCM_RIGHTS fd received"));
        }
        if ((*cmsg).cmsg_len as usize) != expected_cmsg_len {
            close_received_scm_fds(&msg);
            return Err(anyhow!(
                "unexpected SCM_RIGHTS cmsg_len={} (expected {})",
                (*cmsg).cmsg_len,
                expected_cmsg_len
            ));
        }
        let mut fd: RawFd = -1;
        std::ptr::copy_nonoverlapping(
            libc::CMSG_DATA(cmsg),
            &mut fd as *mut RawFd as *mut u8,
            std::mem::size_of::<RawFd>(),
        );
        if fd < 0 {
            return Err(anyhow!("received invalid fd"));
        }
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

unsafe fn close_received_scm_fds(msg: &libc::msghdr) {
    let mut cmsg = libc::CMSG_FIRSTHDR(msg);
    let hdr_len = libc::CMSG_LEN(0) as usize;
    let fd_size = std::mem::size_of::<RawFd>();
    while !cmsg.is_null() {
        if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
            let total_len = (*cmsg).cmsg_len as usize;
            if total_len >= hdr_len + fd_size {
                let data_ptr = libc::CMSG_DATA(cmsg);
                let count = (total_len - hdr_len) / fd_size;
                for i in 0..count {
                    let mut rfd: RawFd = -1;
                    std::ptr::copy_nonoverlapping(
                        data_ptr.add(i * fd_size),
                        &mut rfd as *mut RawFd as *mut u8,
                        fd_size,
                    );
                    if rfd >= 0 {
                        libc::close(rfd);
                    }
                }
            }
        }
        cmsg = libc::CMSG_NXTHDR(msg, cmsg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rollback::{redo_transaction, undo_transaction, RollbackOpts};
    use std::os::unix::fs::symlink;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(prefix: &str) -> Self {
            let p = std::env::temp_dir().join(format!("mement0-trace-{}-{}", prefix, new_id()));
            fs::create_dir_all(&p).unwrap();
            Self(fs::canonicalize(&p).unwrap_or(p))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn send_recv_fd_sets_cloexec_and_roundtrips() {
        let mut sv = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe {
                libc::socketpair(
                    libc::AF_UNIX,
                    libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                    0,
                    sv.as_mut_ptr(),
                )
            },
            0
        );
        let s0 = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let s1 = unsafe { OwnedFd::from_raw_fd(sv[1]) };

        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let r_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let w_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };

        send_fd(s0.as_raw_fd(), r_end.as_raw_fd()).unwrap();
        let received = recv_fd(s1.as_raw_fd()).unwrap();

        let flags = unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0 && (flags & libc::FD_CLOEXEC) != 0);

        unsafe {
            assert_eq!(
                libc::write(w_end.as_raw_fd(), b"Z".as_ptr() as *const _, 1),
                1
            );
        }
        let mut byte = [0u8; 1];
        unsafe {
            assert_eq!(
                libc::read(received.as_raw_fd(), byte.as_mut_ptr() as *mut _, 1),
                1
            );
        }
        assert_eq!(byte[0], b'Z');
    }

    #[test]
    fn read_remote_cstring_handles_page_boundaries_and_requires_nul() {
        let pid = std::process::id();
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        assert!(page_size >= 4096);

        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(ptr, libc::MAP_FAILED);
        let base = ptr as *mut u8;

        // 1. String crossing a page boundary into a valid second page
        let cross_off = page_size - 5;
        let payload = b"hello_across_page\0";
        unsafe {
            std::ptr::copy_nonoverlapping(payload.as_ptr(), base.add(cross_off), payload.len());
        }
        let got = read_remote_cstring(pid, unsafe { base.add(cross_off) } as u64);
        assert_eq!(got.as_deref(), Some(OsStr::new("hello_across_page")));

        // 2. 4096 bytes with NO NUL terminator must fail closed (`None`)
        let mut full = vec![b'x'; MAX_REMOTE_PATH_BYTES];
        if page_size * 2 >= MAX_REMOTE_PATH_BYTES {
            unsafe {
                std::ptr::copy_nonoverlapping(full.as_ptr(), base, full.len());
            }
            assert!(read_remote_cstring(pid, base as u64).is_none());
        }
        full.clear();

        // 3. String right before an unmapped PROT_NONE guard page:
        //    - NUL-terminated -> succeeds!
        //    - Unterminated before guard page -> returns None!
        unsafe {
            assert_eq!(
                libc::mprotect(
                    base.add(page_size) as *mut libc::c_void,
                    page_size,
                    libc::PROT_NONE
                ),
                0
            );
            let near_end = base.add(page_size - 8);
            let ok_end: [u8; 8] = *b"ok_end\0\0";
            std::ptr::copy_nonoverlapping(ok_end.as_ptr(), near_end, ok_end.len());
            assert_eq!(
                read_remote_cstring(pid, near_end as u64).as_deref(),
                Some(OsStr::new("ok_end"))
            );

            std::ptr::copy_nonoverlapping(b"no_nul!!".as_ptr(), near_end, 8);
            assert!(read_remote_cstring(pid, near_end as u64).is_none());

            libc::munmap(ptr, page_size * 2);
        }
    }

    #[test]
    fn resolve_real_path_handles_dotdot_across_symlinks_and_stow_targets() {
        let td = TestDir::new("resolve");
        let work = td.path();
        fs::create_dir_all(work.join("a")).unwrap();
        fs::create_dir_all(work.join("other/deep")).unwrap();
        fs::write(work.join("other/real.txt"), "real").unwrap();
        symlink(work.join("other/deep"), work.join("a/link_sub")).unwrap();

        // `a/link_sub/../real.txt` resolves to `other/real.txt`, NOT `a/real.txt`!
        let p = work.join("a/link_sub/../real.txt");
        assert_eq!(resolve_real_path(&p, false), work.join("other/real.txt"));
        assert_eq!(resolve_real_path(&p, true), work.join("other/real.txt"));

        // Stow-style dotfile symlink: `follow_final = true` -> real target; `false` -> symlink itself
        let link_file = work.join("stowed_conf");
        symlink("other/real.txt", &link_file).unwrap();
        assert_eq!(
            resolve_real_path(&link_file, true),
            work.join("other/real.txt")
        );
        assert_eq!(resolve_real_path(&link_file, false), link_file);

        // Dangling symlink with `follow_final = true` (e.g., `open(O_CREAT)`) -> resolves target path
        let dangling = work.join("dangling_conf");
        symlink("other/created_via_link.txt", &dangling).unwrap();
        assert_eq!(
            resolve_real_path(&dangling, true),
            work.join("other/created_via_link.txt")
        );
    }

    #[test]
    fn finalize_handles_type_transitions_oversized_mv_and_chained_dir_renames() {
        let td = TestDir::new("finalize");
        let root = td.path();
        let store = Store::open_paths(&root.join("state.db"), &root.join("blobs")).unwrap();
        let mut cfg = Config::default();
        cfg.storage.max_file_size_bytes = 64; // Tiny 64-byte cap to exercise oversized file mv & post-image cap

        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();

        // 1. File -> Symlink transition + Undo + Redo
        let f_to_sym = work.join("file_to_sym.txt");
        fs::write(&f_to_sym, "precious_file_v1").unwrap();
        let mut pre_map = BTreeMap::new();
        let mut budget = 0u64;
        pre_map.insert(
            f_to_sym.clone(),
            capture_pre_entry(&f_to_sym, &cfg, &store, &mut budget),
        );
        fs::remove_file(&f_to_sym).unwrap();
        symlink("some_target.txt", &f_to_sym).unwrap();

        let (tx1, count1, _, _) = finalize_traced_tx(
            &cfg,
            &store,
            None,
            "ln -sf some_target.txt file_to_sym.txt",
            &work,
            &pre_map,
            &[],
        )
        .unwrap();
        let tx1 = tx1.unwrap();
        assert_eq!(count1, 2);

        let r_undo = undo_transaction(&store, &tx1, &RollbackOpts::default()).unwrap();
        assert!(r_undo.conflicts.is_empty(), "{:?}", r_undo.conflicts);
        assert!(fs::symlink_metadata(&f_to_sym)
            .unwrap()
            .file_type()
            .is_file());
        assert_eq!(fs::read_to_string(&f_to_sym).unwrap(), "precious_file_v1");

        let r_redo = redo_transaction(&store, &tx1, &RollbackOpts::default()).unwrap();
        assert!(r_redo.conflicts.is_empty(), "{:?}", r_redo.conflicts);
        assert!(fs::symlink_metadata(&f_to_sym)
            .unwrap()
            .file_type()
            .is_symlink());

        // 2. Oversized file `mv` -> recorded as O(1) Rename (NEVER loses data on undo!)
        let big_src = work.join("big_video.bin");
        let big_dst = work.join("big_video_moved.bin");
        let big_payload = "B".repeat(256); // > 64-byte cap!
        fs::write(&big_src, &big_payload).unwrap();

        let mut pre_map2 = BTreeMap::new();
        let mut budget2 = 0u64;
        let pre_entry = capture_pre_entry(&big_src, &cfg, &store, &mut budget2);
        let old_id = pre_entry.dev_ino();
        pre_map2.insert(big_src.clone(), pre_entry);
        pre_map2.insert(big_dst.clone(), PreEntry::NonExistent);

        fs::rename(&big_src, &big_dst).unwrap();
        let renames2 = vec![RenameEvent {
            old_path: big_src.clone(),
            new_path: big_dst.clone(),
            old_dev_ino: old_id,
        }];

        let (tx2, count2, _, skipped2) = finalize_traced_tx(
            &cfg,
            &store,
            None,
            "mv big_video.bin big_video_moved.bin",
            &work,
            &pre_map2,
            &renames2,
        )
        .unwrap();
        let tx2 = tx2.unwrap();
        assert_eq!(count2, 1);
        assert!(skipped2.is_empty());

        let u2 = undo_transaction(&store, &tx2, &RollbackOpts::default()).unwrap();
        assert!(u2.conflicts.is_empty());
        assert_eq!(fs::read_to_string(&big_src).unwrap(), big_payload);
        assert!(!big_dst.exists());

        // 3. Chained directory rename + nested modification (`echo v2 > d1/f && mv d1 d2 && mv d2 d3`)
        let d1 = work.join("d1");
        let d2 = work.join("d2");
        let d3 = work.join("d3");
        fs::create_dir_all(&d1).unwrap();
        fs::write(d1.join("f.txt"), "v1").unwrap();

        let mut pre_map3 = BTreeMap::new();
        let mut budget3 = 0u64;
        pre_map3.insert(
            d1.join("f.txt"),
            capture_pre_entry(&d1.join("f.txt"), &cfg, &store, &mut budget3),
        );
        fs::write(d1.join("f.txt"), "v2").unwrap();

        let d1_pre = capture_pre_entry(&d1, &cfg, &store, &mut budget3);
        let d1_id = d1_pre.dev_ino();
        pre_map3.insert(d1.clone(), d1_pre);
        pre_map3.insert(d2.clone(), PreEntry::NonExistent);
        fs::rename(&d1, &d2).unwrap();

        pre_map3.insert(d3.clone(), PreEntry::NonExistent);
        fs::rename(&d2, &d3).unwrap();

        let renames3 = vec![
            RenameEvent {
                old_path: d1.clone(),
                new_path: d2.clone(),
                old_dev_ino: d1_id,
            },
            RenameEvent {
                old_path: d2.clone(),
                new_path: d3.clone(),
                old_dev_ino: d1_id,
            },
        ];

        let (tx3, _, _, _) = finalize_traced_tx(
            &cfg,
            &store,
            None,
            "echo v2 > d1/f.txt && mv d1 d2 && mv d2 d3",
            &work,
            &pre_map3,
            &renames3,
        )
        .unwrap();
        let tx3 = tx3.unwrap();

        let u3 = undo_transaction(&store, &tx3, &RollbackOpts::default()).unwrap();
        assert!(u3.conflicts.is_empty(), "{:?}", u3.conflicts);
        assert_eq!(fs::read_to_string(d1.join("f.txt")).unwrap(), "v1");
        assert!(!d2.exists() && !d3.exists());

        let r3 = redo_transaction(&store, &tx3, &RollbackOpts::default()).unwrap();
        assert!(r3.conflicts.is_empty(), "{:?}", r3.conflicts);
        assert_eq!(fs::read_to_string(d3.join("f.txt")).unwrap(), "v2");
        assert!(!d1.exists() && !d2.exists());
    }
}
