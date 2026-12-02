use crate::protocol::{
    read_frame, verify_peer_uid, write_frame, DaemonRequest, DaemonResponse, DeadlineStream,
};
use anyhow::{anyhow, Result};
use mement0_core::{
    CommandDetail, CommandInsert, CommandRecord, Config, SearchFilter, SessionInfo,
    TransactionRecord,
};
use mement0_store::{GcStats, Store};
use std::fmt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

#[derive(Debug)]
struct UntrustedPeerError(String);

impl fmt::Display for UntrustedPeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UntrustedPeerError {}

/// Client for `mement0d` with lazy auto-start and transparent direct-SQLite fallback.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    cfg: Config,
}

impl DaemonClient {
    pub fn new(cfg: Config) -> Self {
        Self { cfg }
    }

    fn connect_and_verify(&self) -> Result<UnixStream> {
        Self::connect_and_verify_at(&self.cfg.daemon_socket_path())
    }

    fn connect_and_verify_at(sock_path: &Path) -> Result<UnixStream> {
        let stream = UnixStream::connect(sock_path)?;
        let my_uid = unsafe { libc::geteuid() };
        if !verify_peer_uid(&stream, my_uid) {
            return Err(anyhow::Error::new(UntrustedPeerError(
                "daemon socket peer uid mismatch".into(),
            )));
        }
        Ok(stream)
    }

    fn send_rpc_on_stream(mut stream: UnixStream, req: &DaemonRequest) -> Result<DaemonResponse> {
        let mut dstream = DeadlineStream::new(&mut stream, Duration::from_secs(3));
        write_frame(&mut dstream, req)?;
        read_frame(&mut dstream)
    }

    fn send_rpc_no_spawn(&self, req: &DaemonRequest) -> Result<DaemonResponse> {
        let stream = self.connect_and_verify()?;
        Self::send_rpc_on_stream(stream, req)
    }

    fn send_rpc_at(
        &self,
        sock_path: &Path,
        req: &DaemonRequest,
        allow_spawn: bool,
    ) -> Result<DaemonResponse> {
        let stream = match Self::connect_and_verify_at(sock_path) {
            Ok(s) => s,
            Err(e) if e.is::<UntrustedPeerError>() => return Err(e),
            Err(_) if allow_spawn && self.cfg.daemon.enabled => {
                self.try_spawn_daemon();
                let mut connected = None;
                for _ in 0..8 {
                    std::thread::sleep(Duration::from_millis(20));
                    match Self::connect_and_verify_at(sock_path) {
                        Ok(s) => {
                            connected = Some(s);
                            break;
                        }
                        Err(e) if e.is::<UntrustedPeerError>() => return Err(e),
                        Err(_) => {}
                    }
                }
                connected.ok_or_else(|| anyhow!("daemon unreachable"))?
            }
            Err(e) => return Err(e),
        };

        Self::send_rpc_on_stream(stream, req)
    }

    fn call_with_fallback<T, F, G>(&self, req: &DaemonRequest, extract: F, fallback: G) -> Result<T>
    where
        F: FnOnce(DaemonResponse) -> Result<T>,
        G: FnOnce(&Store) -> Result<T>,
    {
        self.call_with_fallback_at(&self.cfg.daemon_socket_path(), req, true, extract, fallback)
    }

    fn call_with_fallback_at<T, F, G>(
        &self,
        sock_path: &Path,
        req: &DaemonRequest,
        allow_spawn: bool,
        extract: F,
        fallback: G,
    ) -> Result<T>
    where
        F: FnOnce(DaemonResponse) -> Result<T>,
        G: FnOnce(&Store) -> Result<T>,
    {
        match self.send_rpc_at(sock_path, req, allow_spawn) {
            Ok(DaemonResponse::Error(e)) => Err(anyhow!(e)),
            Ok(resp) => extract(resp),
            Err(e) if e.is::<UntrustedPeerError>() => Err(e),
            Err(_) => {
                let store = Store::open(&self.cfg)?;
                fallback(&store)
            }
        }
    }

    fn try_spawn_daemon(&self) {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        let mut cmd = Command::new(exe);
        cmd.arg("daemon")
            .arg("--idle-timeout")
            .arg(self.cfg.daemon.idle_timeout_secs.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let pid = libc::fork();
                if pid < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if pid > 0 {
                    libc::_exit(0);
                }
                Ok(())
            });
        }
        if let Ok(mut child) = cmd.spawn() {
            let _ = child.wait();
        }
    }

    pub fn ping(&self) -> Result<u32> {
        match self.send_rpc_no_spawn(&DaemonRequest::Ping)? {
            DaemonResponse::Pong { pid } => Ok(pid),
            DaemonResponse::Error(e) => Err(anyhow!(e)),
            _ => Err(anyhow!("unexpected daemon response")),
        }
    }

    pub fn session_start(&self, info: SessionInfo) -> Result<()> {
        self.call_with_fallback(
            &DaemonRequest::SessionStart(info.clone()),
            |resp| match resp {
                DaemonResponse::Ok => Ok(()),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.upsert_session(&info),
        )
    }

    pub fn session_end(&self, session_id: String, ended_at: i64) -> Result<()> {
        self.call_with_fallback(
            &DaemonRequest::SessionEnd {
                session_id: session_id.clone(),
                ended_at,
            },
            |resp| match resp {
                DaemonResponse::Ok => Ok(()),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.end_session(&session_id, ended_at),
        )
    }

    pub fn record_command(&self, cmd: CommandInsert) -> Result<i64> {
        self.call_with_fallback(
            &DaemonRequest::RecordCommand(cmd.clone()),
            |resp| match resp {
                DaemonResponse::CommandRecorded(id) => Ok(id),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.record_command(&cmd),
        )
    }

    pub fn search_commands(&self, filter: SearchFilter) -> Result<Vec<CommandRecord>> {
        self.call_with_fallback(
            &DaemonRequest::SearchCommands(filter.clone()),
            |resp| match resp {
                DaemonResponse::SearchResults(rows) => Ok(rows),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.search_commands(&filter),
        )
    }

    pub fn get_command_detail(&self, cmd_id: i64) -> Result<Option<CommandDetail>> {
        self.call_with_fallback(
            &DaemonRequest::GetCommandDetail(cmd_id),
            |resp| match resp {
                DaemonResponse::CommandDetail(d) => Ok(d),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.get_command_detail(cmd_id),
        )
    }

    pub fn list_transactions(
        &self,
        session_id: Option<String>,
        limit: usize,
    ) -> Result<Vec<TransactionRecord>> {
        self.call_with_fallback(
            &DaemonRequest::ListTransactions {
                session_id: session_id.clone(),
                limit,
            },
            |resp| match resp {
                DaemonResponse::Transactions(txs) => Ok(txs),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.list_transactions(session_id.as_deref(), limit),
        )
    }

    pub fn run_gc(&self, dry_run: bool) -> Result<GcStats> {
        self.call_with_fallback(
            &DaemonRequest::RunGc { dry_run },
            |resp| match resp {
                DaemonResponse::Gc(stats) => Ok(stats),
                _ => Err(anyhow!("unexpected daemon response")),
            },
            |store| store.run_gc(&self.cfg.storage, dry_run),
        )
    }

    pub fn shutdown(&self) -> Result<()> {
        match self.send_rpc_no_spawn(&DaemonRequest::Shutdown) {
            Ok(DaemonResponse::Ok) => Ok(()),
            Ok(DaemonResponse::Error(e)) => Err(anyhow!(e)),
            Ok(_) => Err(anyhow!("unexpected daemon response")),
            Err(e) if e.is::<UntrustedPeerError>() => Err(e),
            Err(_) => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn no_spawn_ping_and_daemon_error_propagation() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.data_dir = Some(tmp.path().join("data"));
        cfg.daemon.enabled = true;

        let client = DaemonClient::new(cfg);
        let missing_sock = tmp.path().join("missing.sock");

        // No-spawn request fails cleanly without creating socket or spawning daemon
        assert!(client
            .send_rpc_at(&missing_sock, &DaemonRequest::Ping, false)
            .is_err());
        assert!(!missing_sock.exists());

        // Mock listener on isolated temp socket returning DaemonResponse::Error
        let sock_path = tmp.path().join("daemon.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _req: DaemonRequest = read_frame(&mut stream).unwrap();
                write_frame(&mut stream, &DaemonResponse::Error("boom".into())).unwrap();
            }
        });

        let res = client.call_with_fallback_at(
            &sock_path,
            &DaemonRequest::SearchCommands(SearchFilter::default()),
            false,
            |_| Ok(Vec::<CommandRecord>::new()),
            |_| Ok(Vec::<CommandRecord>::new()),
        );
        handle.join().unwrap();
        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("boom"));
    }
}
