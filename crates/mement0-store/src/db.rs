use crate::cas::{CasStore, StoredBlob};
use anyhow::{anyhow, bail, Context, Result};
use mement0_core::{
    now_millis, BlobCodec, CommandDetail, CommandInsert, CommandRecord, Config, FileMeta,
    SearchFilter, SessionInfo, TransactionRecord, TxBackend, TxOp, TxOpType, TxState,
};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::time::Duration;

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
    session_id   TEXT PRIMARY KEY,
    tty_name     TEXT NOT NULL,
    tmux_pane    TEXT,
    shell        TEXT NOT NULL,
    pid          INTEGER NOT NULL,
    started_at   INTEGER NOT NULL,
    ended_at     INTEGER
);

CREATE TABLE IF NOT EXISTS blobs (
    hash              TEXT PRIMARY KEY,
    size_uncompressed INTEGER NOT NULL,
    size_stored       INTEGER NOT NULL,
    codec             TEXT NOT NULL CHECK (codec IN ('raw_reflink', 'zstd')),
    refcount          INTEGER NOT NULL DEFAULT 1,
    created_at        INTEGER NOT NULL,
    last_accessed_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS transactions (
    tx_id        TEXT PRIMARY KEY,
    session_id   TEXT REFERENCES sessions(session_id) ON DELETE SET NULL,
    command_text TEXT,
    backend      TEXT NOT NULL CHECK (backend IN ('whatif_apply', 'seccomp_trace')),
    state        TEXT NOT NULL CHECK (state IN ('recording', 'applying', 'committed', 'rolling_back', 'reverted')),
    root_cwd     TEXT NOT NULL,
    files_count  INTEGER NOT NULL DEFAULT 0,
    bytes_saved  INTEGER NOT NULL DEFAULT 0,
    created_at   INTEGER NOT NULL,
    reverted_at  INTEGER
);

CREATE TABLE IF NOT EXISTS tx_ops (
    op_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_id          TEXT NOT NULL REFERENCES transactions(tx_id) ON DELETE CASCADE,
    seq            INTEGER NOT NULL,
    op_type        TEXT NOT NULL CHECK (op_type IN ('create', 'modify', 'delete', 'rename', 'mkdir', 'rmdir', 'chmod', 'symlink')),
    path           TEXT NOT NULL,
    old_path       TEXT,
    pre_blob_hash  TEXT REFERENCES blobs(hash),
    post_blob_hash TEXT REFERENCES blobs(hash),
    pre_meta_json  TEXT,
    post_meta_json TEXT,
    skipped_reason TEXT
);

CREATE TABLE IF NOT EXISTS commands (
    cmd_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id      TEXT NOT NULL REFERENCES sessions(session_id) ON DELETE CASCADE,
    seq             INTEGER NOT NULL,
    cmd_text        TEXT NOT NULL,
    cwd             TEXT NOT NULL,
    exit_code       INTEGER,
    started_at      INTEGER NOT NULL,
    ended_at        INTEGER,
    duration_ms     INTEGER,
    had_alt_screen  INTEGER NOT NULL DEFAULT 0,
    truncated       INTEGER NOT NULL DEFAULT 0,
    raw_blob_hash   TEXT REFERENCES blobs(hash),
    bytes_raw       INTEGER NOT NULL DEFAULT 0,
    tx_id           TEXT REFERENCES transactions(tx_id) ON DELETE SET NULL
);

CREATE VIRTUAL TABLE IF NOT EXISTS commands_fts USING fts5(
    cmd_text,
    cwd,
    clean_output,
    tokenize='trigram case_sensitive 0'
);

CREATE INDEX IF NOT EXISTS idx_commands_session_time ON commands(session_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_commands_started ON commands(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_commands_tx ON commands(tx_id) WHERE tx_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_tx_created ON transactions(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_tx_ops_tx ON tx_ops(tx_id, seq);
CREATE INDEX IF NOT EXISTS idx_blobs_lru ON blobs(last_accessed_at);
"#;

pub struct Store {
    pub(crate) conn: Connection,
    pub(crate) cas: CasStore,
}

impl Store {
    pub fn open(cfg: &Config) -> Result<Self> {
        cfg.ensure_dirs()?;
        Self::open_paths(&cfg.db_path(), &cfg.blobs_dir())
    }

    pub fn open_paths(db_path: &Path, blobs_dir: &Path) -> Result<Self> {
        if let Some(p) = db_path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let conn = Connection::open(db_path)
            .with_context(|| format!("opening SQLite db {}", db_path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.pragma_update(None, "auto_vacuum", "INCREMENTAL")?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA_SQL)
            .context("initializing mement0 SQLite schema")?;

        let cas = CasStore::new(blobs_dir.to_path_buf())?;
        Ok(Self { conn, cas })
    }

    pub fn cas(&self) -> &CasStore {
        &self.cas
    }

    // ---- Sessions ----

    pub fn upsert_session(&self, s: &SessionInfo) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT INTO sessions (session_id, tty_name, tmux_pane, shell, pid, started_at, ended_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(session_id) DO UPDATE SET
                tty_name = excluded.tty_name,
                tmux_pane = excluded.tmux_pane,
                ended_at = COALESCE(excluded.ended_at, sessions.ended_at)
            "#,
            params![
                s.session_id,
                s.tty_name,
                s.tmux_pane,
                s.shell,
                s.pid as i64,
                s.started_at,
                s.ended_at
            ],
        )?;
        Ok(())
    }

    pub fn end_session(&self, session_id: &str, ended_at: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE sessions SET ended_at = ?2 WHERE session_id = ?1",
            params![session_id, ended_at],
        )?;
        Ok(())
    }

    pub fn ensure_session_exists(&self, session_id: &str) -> Result<()> {
        self.conn.execute(
            r#"
            INSERT OR IGNORE INTO sessions (session_id, tty_name, tmux_pane, shell, pid, started_at)
            VALUES (?1, 'unknown', NULL, 'unknown', ?2, ?3)
            "#,
            params![session_id, std::process::id() as i64, now_millis()],
        )?;
        Ok(())
    }

    // ---- Blobs ----

    pub fn store_and_register_file(&self, path: &Path) -> Result<StoredBlob> {
        let blob = self.cas.store_file(path)?;
        self.register_blob(&blob)?;
        Ok(blob)
    }

    pub fn store_and_register_bytes(&self, data: &[u8]) -> Result<StoredBlob> {
        let blob = self.cas.store_bytes(data)?;
        self.register_blob(&blob)?;
        Ok(blob)
    }

    pub fn register_blob(&self, blob: &StoredBlob) -> Result<()> {
        let now = now_millis();
        self.conn.execute(
            r#"
            INSERT INTO blobs (hash, size_uncompressed, size_stored, codec, refcount, created_at, last_accessed_at)
            VALUES (?1, ?2, ?3, ?4, 1, ?5, ?5)
            ON CONFLICT(hash) DO UPDATE SET
                refcount = blobs.refcount + 1,
                last_accessed_at = excluded.last_accessed_at
            "#,
            params![
                blob.hash,
                blob.size_uncompressed as i64,
                blob.size_stored as i64,
                blob.codec.as_str(),
                now
            ],
        )?;
        Ok(())
    }

    pub fn get_blob_codec(&self, hash: &str) -> Result<BlobCodec> {
        let codec_str: String = self
            .conn
            .query_row(
                "SELECT codec FROM blobs WHERE hash = ?1",
                params![hash],
                |row| row.get(0),
            )
            .with_context(|| format!("blob {} not found in index", hash))?;
        BlobCodec::from_db(&codec_str).ok_or_else(|| anyhow!("invalid blob codec {}", codec_str))
    }

    pub fn read_blob_by_hash(&self, hash: &str) -> Result<Vec<u8>> {
        let codec = self.get_blob_codec(hash)?;
        self.cas.read_blob(hash, codec)
    }

    pub fn restore_blob_by_hash(
        &self,
        hash: &str,
        dst: &Path,
        meta: Option<&FileMeta>,
    ) -> Result<()> {
        let codec = self.get_blob_codec(hash)?;
        self.cas.restore_blob_to_path(hash, codec, dst, meta)
    }

    // ---- Transactions ----

    pub fn create_transaction(&self, tx: &TransactionRecord) -> Result<()> {
        if let Some(ref sid) = tx.session_id {
            self.ensure_session_exists(sid)?;
        }
        self.conn.execute(
            r#"
            INSERT INTO transactions (tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                tx.tx_id,
                tx.session_id,
                tx.command_text,
                tx.backend.as_str(),
                tx.state.as_str(),
                tx.root_cwd,
                tx.files_count as i64,
                tx.bytes_saved as i64,
                tx.created_at,
                tx.reverted_at
            ],
        )?;
        Ok(())
    }

    pub fn add_tx_op(&self, op: &TxOp) -> Result<i64> {
        let pre_meta = op
            .pre_meta
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        let post_meta = op
            .post_meta
            .as_ref()
            .map(serde_json::to_string)
            .transpose()?;
        self.conn.execute(
            r#"
            INSERT INTO tx_ops (tx_id, seq, op_type, path, old_path, pre_blob_hash, post_blob_hash, pre_meta_json, post_meta_json, skipped_reason)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            "#,
            params![
                op.tx_id,
                op.seq,
                op.op_type.as_str(),
                op.path,
                op.old_path,
                op.pre_blob_hash,
                op.post_blob_hash,
                pre_meta,
                post_meta,
                op.skipped_reason
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finalize_transaction(
        &self,
        tx_id: &str,
        state: TxState,
        files_count: u64,
        bytes_saved: u64,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE transactions SET state = ?2, files_count = ?3, bytes_saved = ?4 WHERE tx_id = ?1",
            params![tx_id, state.as_str(), files_count as i64, bytes_saved as i64],
        )?;
        Ok(())
    }

    pub fn update_tx_state(
        &self,
        tx_id: &str,
        state: TxState,
        reverted_at: Option<i64>,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE transactions SET state = ?2, reverted_at = ?3 WHERE tx_id = ?1",
            params![tx_id, state.as_str(), reverted_at],
        )?;
        Ok(())
    }

    pub fn delete_empty_transaction(&self, tx_id: &str) -> Result<()> {
        self.conn
            .execute("DELETE FROM transactions WHERE tx_id = ?1", params![tx_id])?;
        Ok(())
    }

    pub fn get_transaction(&self, tx_id_or_prefix: &str) -> Result<Option<TransactionRecord>> {
        let trimmed = tx_id_or_prefix.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let mut exact_stmt = self.conn.prepare(
            r#"
            SELECT tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at
            FROM transactions
            WHERE tx_id = ?1
            "#,
        )?;
        if let Some(row) = exact_stmt
            .query_row(params![trimmed], parse_tx_row)
            .optional()?
        {
            return Ok(Some(row));
        }

        let pattern = format!("{}%", escape_like(trimmed));
        let mut prefix_stmt = self.conn.prepare(
            r#"
            SELECT tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at
            FROM transactions
            WHERE tx_id LIKE ?1 ESCAPE '\'
            ORDER BY created_at DESC
            LIMIT 2
            "#,
        )?;
        let mut rows = prefix_stmt.query_map(params![pattern], parse_tx_row)?;
        let Some(first) = rows.next() else {
            return Ok(None);
        };
        let first = first?;
        if let Some(second) = rows.next() {
            let second = second?;
            bail!(
                "ambiguous transaction prefix `{}` matches multiple transactions ({}, {}); provide more characters",
                trimmed,
                first.tx_id,
                second.tx_id
            );
        }
        Ok(Some(first))
    }

    pub fn list_transactions(
        &self,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TransactionRecord>> {
        let limit_i64 = limit.min(10_000) as i64;
        let mut out = Vec::new();
        if let Some(sid) = session_id {
            let mut stmt = self.conn.prepare(
                r#"
                SELECT tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at
                FROM transactions
                WHERE session_id = ?1 AND state IN ('committed', 'reverted', 'applying', 'rolling_back')
                ORDER BY created_at DESC
                LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![sid, limit_i64], parse_tx_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                r#"
                SELECT tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at
                FROM transactions
                WHERE state IN ('committed', 'reverted', 'applying', 'rolling_back')
                ORDER BY created_at DESC
                LIMIT ?1
                "#,
            )?;
            let rows = stmt.query_map(params![limit_i64], parse_tx_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        Ok(out)
    }

    pub fn latest_tx_with_state(
        &self,
        state: TxState,
        session_id: Option<&str>,
    ) -> Result<Option<TransactionRecord>> {
        if let Some(sid) = session_id {
            let mut stmt = self.conn.prepare(
                r#"
                SELECT tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at
                FROM transactions
                WHERE state = ?1 AND session_id = ?2
                ORDER BY created_at DESC
                LIMIT 1
                "#,
            )?;
            return Ok(stmt
                .query_row(params![state.as_str(), sid], parse_tx_row)
                .optional()?);
        }
        let mut stmt = self.conn.prepare(
            r#"
            SELECT tx_id, session_id, command_text, backend, state, root_cwd, files_count, bytes_saved, created_at, reverted_at
            FROM transactions
            WHERE state = ?1
            ORDER BY created_at DESC
            LIMIT 1
            "#,
        )?;
        Ok(stmt
            .query_row(params![state.as_str()], parse_tx_row)
            .optional()?)
    }

    pub fn get_tx_ops(&self, tx_id: &str) -> Result<Vec<TxOp>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT op_id, tx_id, seq, op_type, path, old_path, pre_blob_hash, post_blob_hash, pre_meta_json, post_meta_json, skipped_reason
            FROM tx_ops
            WHERE tx_id = ?1
            ORDER BY seq ASC, op_id ASC
            "#,
        )?;
        let rows = stmt.query_map(params![tx_id], |row| {
            let op_type_str: String = row.get(3)?;
            let op_type = TxOpType::from_db(&op_type_str).ok_or_else(|| {
                invalid_text_col(3, format!("invalid tx op_type: {}", op_type_str))
            })?;
            let pre_meta_json: Option<String> = row.get(8)?;
            let post_meta_json: Option<String> = row.get(9)?;
            Ok(TxOp {
                op_id: row.get(0)?,
                tx_id: row.get(1)?,
                seq: row.get(2)?,
                op_type,
                path: row.get(4)?,
                old_path: row.get(5)?,
                pre_blob_hash: row.get(6)?,
                post_blob_hash: row.get(7)?,
                pre_meta: pre_meta_json.and_then(|j| serde_json::from_str(&j).ok()),
                post_meta: post_meta_json.and_then(|j| serde_json::from_str(&j).ok()),
                skipped_reason: row.get(10)?,
            })
        })?;
        let mut ops = Vec::new();
        for r in rows {
            ops.push(r?);
        }
        Ok(ops)
    }

    // ---- Commands & FTS5 Recall ----

    pub fn record_command(&self, cmd: &CommandInsert) -> Result<i64> {
        let tx = self.begin_immediate()?;

        self.ensure_session_exists(&cmd.session_id)?;

        let (raw_blob_hash, bytes_raw) = if !cmd.raw_output.is_empty() {
            let blob = self.store_and_register_bytes(&cmd.raw_output)?;
            (Some(blob.hash), cmd.raw_output.len() as u64)
        } else {
            (None, 0)
        };

        // Verify exact tx_id exists (not prefix LIKE)
        let valid_tx = match &cmd.tx_id {
            Some(tid) => self
                .conn
                .query_row(
                    "SELECT tx_id FROM transactions WHERE tx_id = ?1",
                    params![tid],
                    |r| r.get::<_, String>(0),
                )
                .optional()?,
            None => None,
        };

        self.conn.execute(
            r#"
            INSERT INTO commands (session_id, seq, cmd_text, cwd, exit_code, started_at, ended_at, duration_ms, had_alt_screen, truncated, raw_blob_hash, bytes_raw, tx_id)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            "#,
            params![
                cmd.session_id,
                cmd.seq,
                cmd.cmd_text,
                cmd.cwd,
                cmd.exit_code,
                cmd.started_at,
                cmd.ended_at,
                cmd.duration_ms,
                cmd.had_alt_screen as i64,
                cmd.truncated as i64,
                raw_blob_hash,
                bytes_raw as i64,
                valid_tx
            ],
        )?;
        let cmd_id = self.conn.last_insert_rowid();

        self.conn.execute(
            "INSERT INTO commands_fts (rowid, cmd_text, cwd, clean_output) VALUES (?1, ?2, ?3, ?4)",
            params![cmd_id, cmd.cmd_text, cmd.cwd, cmd.clean_output],
        )?;

        tx.commit()?;
        Ok(cmd_id)
    }

    pub fn link_latest_command_to_tx(&self, session_id: &str, tx_id: &str) -> Result<()> {
        self.conn.execute(
            r#"
            UPDATE commands
            SET tx_id = ?2
            WHERE cmd_id = (
                SELECT cmd_id FROM commands
                WHERE session_id = ?1
                ORDER BY started_at DESC, cmd_id DESC
                LIMIT 1
            ) AND tx_id IS NULL
            "#,
            params![session_id, tx_id],
        )?;
        Ok(())
    }

    pub fn search_commands(&self, filter: &SearchFilter) -> Result<Vec<CommandRecord>> {
        let limit = if filter.limit == 0 { 100 } else { filter.limit }.clamp(1, 10_000) as i64;
        let query_trimmed = filter
            .query
            .as_deref()
            .map(|q| q.trim().replace('\0', ""))
            .filter(|q| !q.is_empty());

        let mut sql = String::from(
            r#"
            SELECT c.cmd_id, c.session_id, c.seq, c.cmd_text, c.cwd, c.exit_code,
                   c.started_at, c.ended_at, c.duration_ms, c.had_alt_screen, c.truncated,
                   c.raw_blob_hash, c.bytes_raw, c.tx_id,
                   t.files_count, t.state
            FROM commands c
            LEFT JOIN transactions t ON t.tx_id = c.tx_id
            "#,
        );

        let mut conditions: Vec<String> = Vec::new();
        let mut bind_vals: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(ref q) = query_trimmed {
            if q.chars().count() >= 3 {
                // FTS5 trigram fast path (quote literal to avoid syntax errors on paths/colons/hyphens)
                let escaped = format!("\"{}\"", q.replace('"', "\"\""));
                sql.push_str(" JOIN commands_fts f ON f.rowid = c.cmd_id ");
                bind_vals.push(rusqlite::types::Value::Text(escaped));
                conditions.push(format!("commands_fts MATCH ?{}", bind_vals.len()));
            } else {
                // Short 1-2 char fallback via LIKE with escaped wildcards
                sql.push_str(" JOIN commands_fts f ON f.rowid = c.cmd_id ");
                let like = format!("%{}%", escape_like(q));
                bind_vals.push(rusqlite::types::Value::Text(like.clone()));
                let idx1 = bind_vals.len();
                bind_vals.push(rusqlite::types::Value::Text(like.clone()));
                let idx2 = bind_vals.len();
                bind_vals.push(rusqlite::types::Value::Text(like));
                let idx3 = bind_vals.len();
                conditions.push(format!(
                    "(f.cmd_text LIKE ?{} ESCAPE '\\' OR f.cwd LIKE ?{} ESCAPE '\\' OR f.clean_output LIKE ?{} ESCAPE '\\')",
                    idx1, idx2, idx3
                ));
            }
        }

        if let Some(ref cwd) = filter.cwd_prefix {
            let trimmed = cwd.trim();
            if !trimmed.is_empty() {
                let normalized = if trimmed == "/" {
                    "/"
                } else {
                    trimmed.trim_end_matches('/')
                };
                let prefix_like = if normalized == "/" {
                    "/%".to_string()
                } else {
                    format!("{}/%", escape_like(normalized))
                };
                bind_vals.push(rusqlite::types::Value::Text(normalized.to_string()));
                let exact_idx = bind_vals.len();
                bind_vals.push(rusqlite::types::Value::Text(prefix_like));
                let like_idx = bind_vals.len();
                conditions.push(format!(
                    "(c.cwd = ?{} OR c.cwd LIKE ?{} ESCAPE '\\')",
                    exact_idx, like_idx
                ));
            }
        }

        if filter.failed_only {
            conditions.push("c.exit_code IS NOT NULL AND c.exit_code != 0".into());
        }

        if filter.with_changes_only {
            conditions.push("c.tx_id IS NOT NULL".into());
        }

        if !conditions.is_empty() {
            sql.push_str(" WHERE ");
            sql.push_str(&conditions.join(" AND "));
        }

        sql.push_str(" ORDER BY c.started_at DESC, c.cmd_id DESC LIMIT ");
        bind_vals.push(rusqlite::types::Value::Integer(limit));
        sql.push_str(&format!("?{}", bind_vals.len()));

        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(bind_vals), parse_command_row)?;
        let mut results = Vec::new();
        for r in rows {
            results.push(r?);
        }
        Ok(results)
    }

    pub fn get_command_detail(&self, cmd_id: i64) -> Result<Option<CommandDetail>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT c.cmd_id, c.session_id, c.seq, c.cmd_text, c.cwd, c.exit_code,
                   c.started_at, c.ended_at, c.duration_ms, c.had_alt_screen, c.truncated,
                   c.raw_blob_hash, c.bytes_raw, c.tx_id,
                   t.files_count, t.state
            FROM commands c
            LEFT JOIN transactions t ON t.tx_id = c.tx_id
            WHERE c.cmd_id = ?1
            "#,
        )?;
        let Some(record) = stmt
            .query_row(params![cmd_id], parse_command_row)
            .optional()?
        else {
            return Ok(None);
        };

        let clean_output: String = self
            .conn
            .query_row(
                "SELECT clean_output FROM commands_fts WHERE rowid = ?1",
                params![cmd_id],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or_default();

        let raw_output = match &record.raw_blob_hash {
            Some(hash) => self.read_blob_by_hash(hash).unwrap_or_default(),
            None => Vec::new(),
        };

        let (transaction, ops) = match &record.tx_id {
            Some(tid) => {
                let tx = self.get_transaction(tid)?;
                let ops = self.get_tx_ops(tid)?;
                (tx, ops)
            }
            None => (None, Vec::new()),
        };

        Ok(Some(CommandDetail {
            record,
            raw_output,
            clean_output,
            transaction,
            ops,
        }))
    }

    pub fn total_commands_count(&self) -> Result<u64> {
        let c: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM commands", [], |r| r.get(0))?;
        u64::try_from(c).context("negative command count")
    }

    pub(crate) fn begin_immediate(&self) -> Result<ImmediateTxGuard<'_>> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        Ok(ImmediateTxGuard {
            conn: &self.conn,
            finished: false,
        })
    }
}

pub(crate) struct ImmediateTxGuard<'a> {
    conn: &'a Connection,
    finished: bool,
}

impl<'a> ImmediateTxGuard<'a> {
    pub(crate) fn commit(mut self) -> Result<()> {
        self.conn.execute_batch("COMMIT")?;
        self.finished = true;
        Ok(())
    }

    pub(crate) fn rollback(mut self) -> Result<()> {
        self.conn.execute_batch("ROLLBACK")?;
        self.finished = true;
        Ok(())
    }
}

impl<'a> Drop for ImmediateTxGuard<'a> {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.conn.execute_batch("ROLLBACK");
        }
    }
}

pub(crate) fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

fn invalid_text_col(col: usize, msg: String) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        col,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
    )
}

pub(crate) fn i64_to_u64_col(col: usize, val: i64) -> rusqlite::Result<u64> {
    u64::try_from(val).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Integer, Box::new(e))
    })
}

fn parse_tx_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransactionRecord> {
    let backend_s: String = row.get(3)?;
    let state_s: String = row.get(4)?;
    let backend = TxBackend::from_db(&backend_s)
        .ok_or_else(|| invalid_text_col(3, format!("invalid tx backend: {}", backend_s)))?;
    let state = TxState::from_db(&state_s)
        .ok_or_else(|| invalid_text_col(4, format!("invalid tx state: {}", state_s)))?;
    Ok(TransactionRecord {
        tx_id: row.get(0)?,
        session_id: row.get(1)?,
        command_text: row.get(2)?,
        backend,
        state,
        root_cwd: row.get(5)?,
        files_count: i64_to_u64_col(6, row.get(6)?)?,
        bytes_saved: i64_to_u64_col(7, row.get(7)?)?,
        created_at: row.get(8)?,
        reverted_at: row.get(9)?,
    })
}

fn parse_command_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CommandRecord> {
    let tx_state_s: Option<String> = row.get(15)?;
    let tx_state = tx_state_s
        .map(|s| {
            TxState::from_db(&s)
                .ok_or_else(|| invalid_text_col(15, format!("invalid tx state: {}", s)))
        })
        .transpose()?;
    let tx_files_count = row
        .get::<_, Option<i64>>(14)?
        .map(|v| i64_to_u64_col(14, v))
        .transpose()?;
    Ok(CommandRecord {
        cmd_id: row.get(0)?,
        session_id: row.get(1)?,
        seq: row.get(2)?,
        cmd_text: row.get(3)?,
        cwd: row.get(4)?,
        exit_code: row.get(5)?,
        started_at: row.get(6)?,
        ended_at: row.get(7)?,
        duration_ms: row.get(8)?,
        had_alt_screen: row.get::<_, i64>(9)? != 0,
        truncated: row.get::<_, i64>(10)? != 0,
        raw_blob_hash: row.get(11)?,
        bytes_raw: i64_to_u64_col(12, row.get(12)?)?,
        tx_id: row.get(13)?,
        tx_files_count,
        tx_state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_fts5_trigram_search_and_tx_link() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            Store::open_paths(&tmp.path().join("state.db"), &tmp.path().join("blobs")).unwrap();

        let tx = TransactionRecord {
            tx_id: mement0_core::new_id(),
            session_id: Some("sess-1".into()),
            command_text: Some("sed -i s/foo/bar/ src/main.rs".into()),
            backend: TxBackend::SeccompTrace,
            state: TxState::Committed,
            root_cwd: "/home/dev/app".into(),
            files_count: 1,
            bytes_saved: 42,
            created_at: now_millis(),
            reverted_at: None,
        };
        store.create_transaction(&tx).unwrap();

        let cmd_id = store
            .record_command(&CommandInsert {
                session_id: "sess-1".into(),
                seq: 1,
                cmd_text: "cargo test".into(),
                cwd: "/home/dev/app".into(),
                exit_code: Some(101),
                started_at: now_millis(),
                ended_at: Some(now_millis()),
                duration_ms: Some(1200),
                had_alt_screen: false,
                truncated: false,
                raw_output: b"\x1b[31merror[E0425]: ECONNREFUSED at src/main.rs:42\x1b[0m\n"
                    .to_vec(),
                clean_output: "error[E0425]: ECONNREFUSED at src/main.rs:42\n".into(),
                tx_id: Some(tx.tx_id.clone()),
            })
            .unwrap();

        // Substring trigram match works on error symbols and file:line!
        let hits = store
            .search_commands(&SearchFilter {
                query: Some("main.rs:42".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].cmd_id, cmd_id);
        assert_eq!(hits[0].tx_files_count, Some(1));

        let detail = store.get_command_detail(cmd_id).unwrap().unwrap();
        assert!(detail.clean_output.contains("ECONNREFUSED"));
        assert!(detail.transaction.is_some());
    }

    #[test]
    fn transaction_prefix_ambiguity_like_escape_and_session_isolation() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            Store::open_paths(&tmp.path().join("state.db"), &tmp.path().join("blobs")).unwrap();

        // Empty prefix rejected cleanly
        assert!(store.get_transaction("").unwrap().is_none());
        assert!(store.get_transaction("   ").unwrap().is_none());

        let mk_tx = |tx_id: &str, sid: &str, state: TxState| TransactionRecord {
            tx_id: tx_id.into(),
            session_id: Some(sid.into()),
            command_text: Some("touch a".into()),
            backend: TxBackend::SeccompTrace,
            state,
            root_cwd: "/tmp".into(),
            files_count: 1,
            bytes_saved: 10,
            created_at: now_millis(),
            reverted_at: None,
        };

        store
            .create_transaction(&mk_tx(
                "0190abcd-0000-7000-8000-000000000001",
                "s1",
                TxState::Committed,
            ))
            .unwrap();
        store
            .create_transaction(&mk_tx(
                "0190abcd-0000-7000-8000-000000000002",
                "s1",
                TxState::Applying,
            ))
            .unwrap();

        // Ambiguous prefix returns an error
        let ambig = store.get_transaction("0190abcd");
        assert!(ambig.is_err());

        // Unique prefix resolves cleanly
        let uniq = store
            .get_transaction("0190abcd-0000-7000-8000-000000000001")
            .unwrap()
            .unwrap();
        assert_eq!(uniq.tx_id, "0190abcd-0000-7000-8000-000000000001");

        // LIKE wildcards must NOT match arbitrary tx_ids
        assert!(store.get_transaction("%").unwrap().is_none());
        assert!(store.get_transaction("0190____").unwrap().is_none());

        // Session isolation: querying session s2 must NOT fall back to s1
        assert!(store
            .latest_tx_with_state(TxState::Committed, Some("s2"))
            .unwrap()
            .is_none());
        assert!(store
            .latest_tx_with_state(TxState::Committed, Some("s1"))
            .unwrap()
            .is_some());

        // Stuck 'applying' transactions must appear in list_transactions
        let listed = store.list_transactions(Some("s1"), 10).unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().any(|t| t.state == TxState::Applying));
    }

    #[test]
    fn search_like_escaping_cwd_boundary_and_nul_strip() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            Store::open_paths(&tmp.path().join("state.db"), &tmp.path().join("blobs")).unwrap();

        let now = now_millis();
        store
            .record_command(&CommandInsert {
                session_id: "s1".into(),
                seq: 1,
                cmd_text: "echo 100%".into(),
                cwd: "/home/dev/app".into(),
                exit_code: Some(0),
                started_at: now,
                ended_at: Some(now),
                duration_ms: Some(1),
                had_alt_screen: false,
                truncated: false,
                raw_output: Vec::new(),
                clean_output: String::new(),
                tx_id: None,
            })
            .unwrap();
        store
            .record_command(&CommandInsert {
                session_id: "s1".into(),
                seq: 2,
                cmd_text: "echo plain".into(),
                cwd: "/home/dev/app2".into(),
                exit_code: Some(0),
                started_at: now + 1,
                ended_at: Some(now + 1),
                duration_ms: Some(1),
                had_alt_screen: false,
                truncated: false,
                raw_output: Vec::new(),
                clean_output: String::new(),
                tx_id: None,
            })
            .unwrap();

        // '%' 1-char query should match only literal '%' and NOT 'plain'
        let pct_hits = store
            .search_commands(&SearchFilter {
                query: Some("%".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(pct_hits.len(), 1);
        assert_eq!(pct_hits[0].cmd_text, "echo 100%");

        // cwd_prefix boundary: /home/dev/app should match /home/dev/app, NOT /home/dev/app2
        let cwd_hits = store
            .search_commands(&SearchFilter {
                cwd_prefix: Some("/home/dev/app".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(cwd_hits.len(), 1);
        assert_eq!(cwd_hits[0].cwd, "/home/dev/app");

        // Embedded NUL in FTS5 query should not error
        let nul_hits = store
            .search_commands(&SearchFilter {
                query: Some("pla\0in".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(nul_hits.len(), 1);
    }
}
