use anyhow::{bail, Result};
use mement0_core::{
    CommandDetail, CommandInsert, CommandRecord, SearchFilter, SessionInfo, TransactionRecord,
};
use mement0_store::GcStats;
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024; // 32 MiB cap

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DaemonRequest {
    Ping,
    SessionStart(SessionInfo),
    SessionEnd {
        session_id: String,
        ended_at: i64,
    },
    RecordCommand(CommandInsert),
    SearchCommands(SearchFilter),
    GetCommandDetail(i64),
    ListTransactions {
        session_id: Option<String>,
        limit: usize,
    },
    RunGc {
        dry_run: bool,
    },
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::large_enum_variant)]
pub enum DaemonResponse {
    Ok,
    Pong { pid: u32 },
    CommandRecorded(i64),
    SearchResults(Vec<CommandRecord>),
    CommandDetail(Option<CommandDetail>),
    Transactions(Vec<TransactionRecord>),
    Gc(GcStats),
    Error(String),
}

pub(crate) fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let expected_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let mut len = expected_len;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    rc == 0 && len == expected_len && cred.uid != u32::MAX && cred.uid == expected_uid
}

pub(crate) struct DeadlineStream<'a> {
    stream: &'a mut UnixStream,
    deadline: Instant,
}

impl<'a> DeadlineStream<'a> {
    pub(crate) fn new(stream: &'a mut UnixStream, timeout: Duration) -> Self {
        Self {
            stream,
            deadline: Instant::now() + timeout,
        }
    }

    fn remaining(&self) -> io::Result<Duration> {
        let now = Instant::now();
        if now >= self.deadline {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "IPC connection deadline exceeded",
            ))
        } else {
            Ok(self.deadline - now)
        }
    }
}

impl<'a> Read for DeadlineStream<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        let _ = self.stream.set_read_timeout(Some(rem));
        self.stream.read(buf)
    }
}

impl<'a> Write for DeadlineStream<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let rem = self.remaining()?;
        let _ = self.stream.set_write_timeout(Some(rem));
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        let rem = self.remaining()?;
        let _ = self.stream.set_write_timeout(Some(rem));
        self.stream.flush()
    }
}

pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, msg: &T) -> Result<()> {
    let payload = postcard::to_allocvec(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        bail!("IPC frame exceeds max size ({} bytes)", payload.len());
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

pub fn read_frame<R: Read, T: for<'de> Deserialize<'de>>(reader: &mut R) -> Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        bail!("incoming IPC frame too large ({} bytes)", len);
    }
    let mut buf = Vec::with_capacity(len.min(64 * 1024));
    let n = reader.take(len as u64).read_to_end(&mut buf)?;
    if n != len {
        bail!("truncated IPC frame (expected {} bytes, got {})", len, n);
    }
    let msg = postcard::from_bytes(&buf)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn peer_cred_verification_checks_euid() {
        let (a, _b) = UnixStream::pair().unwrap();
        let my_uid = unsafe { libc::geteuid() };
        assert!(verify_peer_uid(&a, my_uid));
        assert!(!verify_peer_uid(&a, my_uid.wrapping_add(1)));
        assert!(!verify_peer_uid(&a, u32::MAX));
    }

    #[test]
    fn read_frame_rejects_oversized_and_truncated_frames() {
        // Oversized length prefix (32 MiB + 1) rejected immediately without allocation
        let oversized = (MAX_FRAME_BYTES as u32 + 1).to_le_bytes();
        let mut cursor = Cursor::new(oversized);
        assert!(read_frame::<_, DaemonResponse>(&mut cursor).is_err());

        // Truncated frame (claims 100 bytes, only 4 provided)
        let mut truncated = Vec::new();
        truncated.extend_from_slice(&100u32.to_le_bytes());
        truncated.extend_from_slice(&[1, 2, 3, 4]);
        let mut cursor2 = Cursor::new(truncated);
        assert!(read_frame::<_, DaemonResponse>(&mut cursor2).is_err());
    }
}
