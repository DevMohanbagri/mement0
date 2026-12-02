use serde::{Deserialize, Serialize};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub fn new_id() -> String {
    Uuid::now_v7().to_string()
}

pub fn now_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut val = bytes as f64;
    let mut unit = 0;
    while val >= 1024.0 && unit < UNITS.len() - 1 {
        val /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", val, UNITS[unit])
    }
}

pub fn format_relative_time(timestamp_ms: i64) -> String {
    let now = now_millis();
    let diff_secs = now.saturating_sub(timestamp_ms).max(0) / 1000;
    if diff_secs < 5 {
        "just now".to_string()
    } else if diff_secs < 60 {
        format!("{}s ago", diff_secs)
    } else if diff_secs < 3600 {
        format!("{}m ago", diff_secs / 60)
    } else if diff_secs < 86400 {
        format!("{}h ago", diff_secs / 3600)
    } else {
        format!("{}d ago", diff_secs / 86400)
    }
}

pub fn format_duration(duration_ms: i64) -> String {
    if duration_ms < 1000 {
        format!("{}ms", duration_ms.max(0))
    } else if duration_ms < 60_000 {
        format!("{:.2}s", duration_ms as f64 / 1000.0)
    } else {
        let secs = duration_ms / 1000;
        format!("{}m{}s", secs / 60, secs % 60)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlobCodec {
    RawReflink,
    Zstd,
}

impl BlobCodec {
    pub fn as_str(&self) -> &'static str {
        match self {
            BlobCodec::RawReflink => "raw_reflink",
            BlobCodec::Zstd => "zstd",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "raw_reflink" => Some(BlobCodec::RawReflink),
            "zstd" => Some(BlobCodec::Zstd),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxBackend {
    WhatifApply,
    SeccompTrace,
}

impl TxBackend {
    pub fn as_str(&self) -> &'static str {
        match self {
            TxBackend::WhatifApply => "whatif_apply",
            TxBackend::SeccompTrace => "seccomp_trace",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "whatif_apply" => Some(TxBackend::WhatifApply),
            "seccomp_trace" => Some(TxBackend::SeccompTrace),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxState {
    Recording,
    Applying,
    Committed,
    RollingBack,
    Reverted,
}

impl TxState {
    pub fn as_str(&self) -> &'static str {
        match self {
            TxState::Recording => "recording",
            TxState::Applying => "applying",
            TxState::Committed => "committed",
            TxState::RollingBack => "rolling_back",
            TxState::Reverted => "reverted",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "recording" => Some(TxState::Recording),
            "applying" => Some(TxState::Applying),
            "committed" => Some(TxState::Committed),
            "rolling_back" => Some(TxState::RollingBack),
            "reverted" => Some(TxState::Reverted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TxOpType {
    Create,
    Modify,
    Delete,
    Rename,
    Mkdir,
    Rmdir,
    Chmod,
    Symlink,
}

impl TxOpType {
    pub fn as_str(&self) -> &'static str {
        match self {
            TxOpType::Create => "create",
            TxOpType::Modify => "modify",
            TxOpType::Delete => "delete",
            TxOpType::Rename => "rename",
            TxOpType::Mkdir => "mkdir",
            TxOpType::Rmdir => "rmdir",
            TxOpType::Chmod => "chmod",
            TxOpType::Symlink => "symlink",
        }
    }

    pub fn from_db(s: &str) -> Option<Self> {
        match s {
            "create" => Some(TxOpType::Create),
            "modify" => Some(TxOpType::Modify),
            "delete" => Some(TxOpType::Delete),
            "rename" => Some(TxOpType::Rename),
            "mkdir" => Some(TxOpType::Mkdir),
            "rmdir" => Some(TxOpType::Rmdir),
            "chmod" => Some(TxOpType::Chmod),
            "symlink" => Some(TxOpType::Symlink),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub mode: u32,
    pub mtime_secs: i64,
    pub mtime_nanos: i64,
    pub size: u64,
    pub is_dir: bool,
    pub symlink_target: Option<String>,
}

impl FileMeta {
    pub fn from_symlink_metadata(path: &Path, meta: &Metadata) -> std::io::Result<Self> {
        let symlink_target = if meta.file_type().is_symlink() {
            Some(std::fs::read_link(path)?.to_string_lossy().into_owned())
        } else {
            None
        };
        Ok(Self {
            mode: meta.mode() & 0o7777,
            mtime_secs: meta.mtime(),
            mtime_nanos: meta.mtime_nsec(),
            size: meta.size(),
            is_dir: meta.file_type().is_dir(),
            symlink_target,
        })
    }

    pub fn from_path(path: &Path) -> std::io::Result<Self> {
        let meta = std::fs::symlink_metadata(path)?;
        Self::from_symlink_metadata(path, &meta)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionInfo {
    pub session_id: String,
    pub tty_name: String,
    pub tmux_pane: Option<String>,
    pub shell: String,
    pub pid: u32,
    pub started_at: i64,
    pub ended_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionRecord {
    pub tx_id: String,
    pub session_id: Option<String>,
    pub command_text: Option<String>,
    pub backend: TxBackend,
    pub state: TxState,
    pub root_cwd: String,
    pub files_count: u64,
    pub bytes_saved: u64,
    pub created_at: i64,
    pub reverted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxOp {
    pub op_id: i64,
    pub tx_id: String,
    pub seq: i64,
    pub op_type: TxOpType,
    pub path: String,
    pub old_path: Option<String>,
    pub pre_blob_hash: Option<String>,
    pub post_blob_hash: Option<String>,
    pub pre_meta: Option<FileMeta>,
    pub post_meta: Option<FileMeta>,
    pub skipped_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRecord {
    pub cmd_id: i64,
    pub session_id: String,
    pub seq: i64,
    pub cmd_text: String,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub duration_ms: Option<i64>,
    pub had_alt_screen: bool,
    pub truncated: bool,
    pub raw_blob_hash: Option<String>,
    pub bytes_raw: u64,
    pub tx_id: Option<String>,
    pub tx_files_count: Option<u64>,
    pub tx_state: Option<TxState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandInsert {
    pub session_id: String,
    pub seq: i64,
    pub cmd_text: String,
    pub cwd: String,
    pub exit_code: Option<i32>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub duration_ms: Option<i64>,
    pub had_alt_screen: bool,
    pub truncated: bool,
    pub raw_output: Vec<u8>,
    pub clean_output: String,
    pub tx_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandDetail {
    pub record: CommandRecord,
    pub raw_output: Vec<u8>,
    pub clean_output: String,
    pub transaction: Option<TransactionRecord>,
    pub ops: Vec<TxOp>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SearchFilter {
    pub query: Option<String>,
    pub cwd_prefix: Option<String>,
    pub failed_only: bool,
    pub with_changes_only: bool,
    pub limit: usize,
}
