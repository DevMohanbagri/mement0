use crate::protocol::{
    read_frame, verify_peer_uid, write_frame, DaemonRequest, DaemonResponse, DeadlineStream,
};
use anyhow::{bail, Context, Result};
use mement0_core::Config;
use mement0_store::Store;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

struct UmaskGuard(libc::mode_t);

impl UmaskGuard {
    fn set(mask: libc::mode_t) -> Self {
        let prev = unsafe { libc::umask(mask) };
        Self(prev)
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            libc::umask(self.0);
        }
    }
}

fn probe_healthy_daemon(sock_path: &Path, expected_uid: u32) -> bool {
    let Ok(mut stream) = UnixStream::connect(sock_path) else {
        return false;
    };
    if !verify_peer_uid(&stream, expected_uid) {
        return false;
    }
    let mut dstream = DeadlineStream::new(&mut stream, Duration::from_millis(500));
    if write_frame(&mut dstream, &DaemonRequest::Ping).is_err() {
        return false;
    }
    matches!(read_frame(&mut dstream), Ok(DaemonResponse::Pong { .. }))
}

/// Run the single-writer local user daemon (`mement0d`) over an authenticated
/// `$XDG_RUNTIME_DIR/mement0/daemon.sock` Unix domain socket.
pub fn run_daemon(cfg: &Config, idle_timeout_secs: Option<u64>) -> Result<()> {
    cfg.ensure_dirs()?;
    let my_uid = unsafe { libc::geteuid() };
    let rt_dir = cfg.runtime_dir();
    let lock_path = rt_dir.join("daemon.lock");
    let sock_path = cfg.daemon_socket_path();

    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .mode(0o600)
        .open(&lock_path)
        .with_context(|| format!("opening daemon lock {}", lock_path.display()))?;
    let lock_meta = lock_file.metadata()?;
    if !lock_meta.file_type().is_file() || lock_meta.uid() != my_uid {
        bail!("invalid daemon lock file {}", lock_path.display());
    }
    if (lock_meta.mode() & 0o7777) != 0o600 {
        lock_file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            for _ in 0..10 {
                if probe_healthy_daemon(&sock_path, my_uid) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            bail!(
                "another mement0d holds {} but is not responding",
                lock_path.display()
            );
        }
        return Err(err).with_context(|| format!("locking {}", lock_path.display()));
    }

    // Check if another daemon is already healthy on this socket
    if fs::symlink_metadata(&sock_path).is_ok() {
        if probe_healthy_daemon(&sock_path, my_uid) {
            return Ok(());
        }
        let _ = fs::remove_file(&sock_path);
    }

    let listener = {
        let _umask = UmaskGuard::set(0o177);
        UnixListener::bind(&sock_path)
            .with_context(|| format!("binding daemon socket {}", sock_path.display()))?
    };
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
    let bound_meta = fs::symlink_metadata(&sock_path)
        .with_context(|| format!("inspecting bound socket {}", sock_path.display()))?;
    let bound_dev = bound_meta.dev();
    let bound_ino = bound_meta.ino();
    listener.set_nonblocking(true)?;

    let store = Store::open(cfg)?;
    let idle_limit = Duration::from_secs(idle_timeout_secs.unwrap_or(cfg.daemon.idle_timeout_secs));
    let mut last_activity = Instant::now();
    let mut cmds_since_gc: u64 = 0;

    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);

                if !verify_peer_uid(&stream, my_uid) {
                    let mut dstream = DeadlineStream::new(&mut stream, Duration::from_secs(1));
                    let _ = write_frame(
                        &mut dstream,
                        &DaemonResponse::Error("permission denied (uid mismatch)".into()),
                    );
                    continue;
                }
                last_activity = Instant::now();

                let mut should_shutdown = false;
                let mut run_gc_after_reply = false;
                {
                    let mut dstream = DeadlineStream::new(&mut stream, Duration::from_secs(5));
                    let req: DaemonRequest = match read_frame(&mut dstream) {
                        Ok(r) => r,
                        Err(_) => continue,
                    };

                    let resp = match req {
                        DaemonRequest::Ping => DaemonResponse::Pong {
                            pid: std::process::id(),
                        },
                        DaemonRequest::SessionStart(info) => match store.upsert_session(&info) {
                            Ok(()) => DaemonResponse::Ok,
                            Err(e) => DaemonResponse::Error(e.to_string()),
                        },
                        DaemonRequest::SessionEnd {
                            session_id,
                            ended_at,
                        } => match store.end_session(&session_id, ended_at) {
                            Ok(()) => DaemonResponse::Ok,
                            Err(e) => DaemonResponse::Error(e.to_string()),
                        },
                        DaemonRequest::RecordCommand(cmd) => match store.record_command(&cmd) {
                            Ok(id) => {
                                cmds_since_gc += 1;
                                if cfg.daemon.gc_interval_commands > 0
                                    && cmds_since_gc >= cfg.daemon.gc_interval_commands
                                {
                                    cmds_since_gc = 0;
                                    run_gc_after_reply = true;
                                }
                                DaemonResponse::CommandRecorded(id)
                            }
                            Err(e) => DaemonResponse::Error(e.to_string()),
                        },
                        DaemonRequest::SearchCommands(filter) => {
                            match store.search_commands(&filter) {
                                Ok(res) => DaemonResponse::SearchResults(res),
                                Err(e) => DaemonResponse::Error(e.to_string()),
                            }
                        }
                        DaemonRequest::GetCommandDetail(id) => match store.get_command_detail(id) {
                            Ok(d) => DaemonResponse::CommandDetail(d),
                            Err(e) => DaemonResponse::Error(e.to_string()),
                        },
                        DaemonRequest::ListTransactions { session_id, limit } => {
                            match store.list_transactions(session_id.as_deref(), limit) {
                                Ok(txs) => DaemonResponse::Transactions(txs),
                                Err(e) => DaemonResponse::Error(e.to_string()),
                            }
                        }
                        DaemonRequest::RunGc { dry_run } => {
                            match store.run_gc(&cfg.storage, dry_run) {
                                Ok(stats) => DaemonResponse::Gc(stats),
                                Err(e) => DaemonResponse::Error(e.to_string()),
                            }
                        }
                        DaemonRequest::Shutdown => {
                            should_shutdown = true;
                            DaemonResponse::Ok
                        }
                    };

                    let _ = write_frame(&mut dstream, &resp);
                }
                drop(stream);

                if run_gc_after_reply {
                    let _ = store.run_gc(&cfg.storage, false);
                }
                if should_shutdown {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if idle_limit.as_secs() > 0 && last_activity.elapsed() >= idle_limit {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    if let Ok(cur_meta) = fs::symlink_metadata(&sock_path) {
        if cur_meta.dev() == bound_dev && cur_meta.ino() == bound_ino {
            let _ = fs::remove_file(&sock_path);
        }
    }
    drop(lock_file);
    Ok(())
}
