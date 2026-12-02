use crate::db::{i64_to_u64_col, Store};
use anyhow::Result;
use mement0_core::{config::StorageConfig, now_millis};
use rusqlite::params;
use serde::{Deserialize, Serialize};

const BLOB_GC_GRACE_MS: i64 = 600_000; // 10-minute grace period for in-flight blobs

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GcStats {
    pub commands_pruned: u64,
    pub transactions_pruned: u64,
    pub blobs_deleted: u64,
    pub bytes_reclaimed: u64,
}

impl Store {
    pub fn run_gc(&self, cfg: &StorageConfig, dry_run: bool) -> Result<GcStats> {
        let mut stats = GcStats::default();
        let now = now_millis();
        let max_age_ms = (cfg.max_age_days as i128)
            .saturating_mul(86_400)
            .saturating_mul(1000);
        let cutoff_ms = (now as i128)
            .saturating_sub(max_age_ms)
            .clamp(i64::MIN as i128, i64::MAX as i128) as i64;
        let blob_cutoff_ms = now.saturating_sub(BLOB_GC_GRACE_MS);

        let tx_guard = self.begin_immediate()?;

        // 1. Prune commands older than max_age_days
        self.conn.execute(
            "DELETE FROM commands_fts WHERE rowid IN (SELECT cmd_id FROM commands WHERE started_at < ?1)",
            params![cutoff_ms],
        )?;
        let old_cmd_count = self.conn.execute(
            "DELETE FROM commands WHERE started_at < ?1",
            params![cutoff_ms],
        )?;
        stats.commands_pruned += old_cmd_count as u64;

        // 2. Enforce history_max_bytes quota (oldest commands first, after age pruning)
        let mut total_history_bytes: u64 = i64_to_u64_col(
            0,
            self.conn.query_row(
                "SELECT COALESCE(SUM(bytes_raw), 0) FROM commands",
                [],
                |r| r.get::<_, i64>(0),
            )?,
        )?;

        if total_history_bytes > cfg.history_max_bytes {
            let rows: Vec<(i64, u64)> = {
                let mut stmt = self.conn.prepare(
                    "SELECT cmd_id, bytes_raw FROM commands ORDER BY started_at ASC, cmd_id ASC",
                )?;
                let mapped =
                    stmt.query_map([], |r| Ok((r.get(0)?, i64_to_u64_col(1, r.get(1)?)?)))?;
                mapped.collect::<rusqlite::Result<Vec<_>>>()?
            };

            for (cid, bytes) in rows {
                if total_history_bytes <= cfg.history_max_bytes {
                    break;
                }
                total_history_bytes = total_history_bytes.saturating_sub(bytes);
                stats.commands_pruned += 1;
                self.conn
                    .execute("DELETE FROM commands_fts WHERE rowid = ?1", params![cid])?;
                self.conn
                    .execute("DELETE FROM commands WHERE cmd_id = ?1", params![cid])?;
            }
        }

        // 3. Prune old settled transactions beyond max_age_days or undo_max_bytes
        // Never prune active ('recording', 'applying', 'rolling_back') transactions!
        let old_tx_count = self.conn.execute(
            "DELETE FROM transactions WHERE created_at < ?1 AND state IN ('committed', 'reverted')",
            params![cutoff_ms],
        )?;
        stats.transactions_pruned += old_tx_count as u64;

        let mut total_tx_bytes: u64 = i64_to_u64_col(
            0,
            self.conn.query_row(
                "SELECT COALESCE(SUM(bytes_saved), 0) FROM transactions",
                [],
                |r| r.get::<_, i64>(0),
            )?,
        )?;

        if total_tx_bytes > cfg.undo_max_bytes {
            let rows: Vec<(String, u64)> = {
                let mut stmt = self.conn.prepare(
                    "SELECT tx_id, bytes_saved FROM transactions WHERE state IN ('committed', 'reverted') ORDER BY created_at ASC, tx_id ASC",
                )?;
                let mapped =
                    stmt.query_map([], |r| Ok((r.get(0)?, i64_to_u64_col(1, r.get(1)?)?)))?;
                mapped.collect::<rusqlite::Result<Vec<_>>>()?
            };

            for (tid, bytes) in rows {
                if total_tx_bytes <= cfg.undo_max_bytes {
                    break;
                }
                total_tx_bytes = total_tx_bytes.saturating_sub(bytes);
                stats.transactions_pruned += 1;
                self.conn
                    .execute("DELETE FROM transactions WHERE tx_id = ?1", params![tid])?;
            }
        }

        // 4. Mark-and-sweep unreferenced CAS blobs older than the grace period.
        // Delete DB rows FIRST inside the transaction and collect hashes via RETURNING.
        let deleted_blobs: Vec<(String, u64)> = {
            let mut stmt = self.conn.prepare(
                r#"
                DELETE FROM blobs
                WHERE created_at < ?1
                  AND NOT EXISTS (SELECT 1 FROM commands c WHERE c.raw_blob_hash = blobs.hash)
                  AND NOT EXISTS (SELECT 1 FROM tx_ops o WHERE o.pre_blob_hash = blobs.hash OR o.post_blob_hash = blobs.hash)
                RETURNING hash, size_stored
                "#,
            )?;
            let mapped = stmt.query_map(params![blob_cutoff_ms], |r| {
                Ok((r.get(0)?, i64_to_u64_col(1, r.get(1)?)?))
            })?;
            mapped.collect::<rusqlite::Result<Vec<_>>>()?
        };

        for (_, stored) in &deleted_blobs {
            stats.blobs_deleted += 1;
            stats.bytes_reclaimed = stats.bytes_reclaimed.saturating_add(*stored);
        }

        if dry_run {
            tx_guard.rollback()?;
            return Ok(stats);
        }

        tx_guard.commit()?;

        // Only unlink blob files AFTER SQLite commit succeeds
        for (hash, _) in deleted_blobs {
            let _ = self.cas.delete_blob_file(&hash);
        }

        if stats.commands_pruned > 0 || stats.blobs_deleted > 0 {
            let _ = self.conn.execute_batch(
                "INSERT INTO commands_fts(commands_fts) VALUES('optimize'); PRAGMA incremental_vacuum(200);",
            );
        }

        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mement0_core::{CommandInsert, TransactionRecord, TxBackend, TxState};

    #[test]
    fn gc_grace_period_dry_run_accuracy_and_overflow_safety() {
        let tmp = tempfile::tempdir().unwrap();
        let store =
            Store::open_paths(&tmp.path().join("state.db"), &tmp.path().join("blobs")).unwrap();

        // Store two orphan blobs: one fresh (within grace period), one old (> 10 min ago)
        let fresh_blob = store.store_and_register_bytes(b"fresh orphan").unwrap();
        let old_blob = store.store_and_register_bytes(b"old orphan").unwrap();
        let old_ts = now_millis() - BLOB_GC_GRACE_MS - 60_000;
        store
            .conn
            .execute(
                "UPDATE blobs SET created_at = ?2 WHERE hash = ?1",
                params![old_blob.hash, old_ts],
            )
            .unwrap();

        // Active 'recording' transaction older than max_age_days must NOT be pruned
        let active_tx = TransactionRecord {
            tx_id: mement0_core::new_id(),
            session_id: Some("s1".into()),
            command_text: Some("long running".into()),
            backend: TxBackend::SeccompTrace,
            state: TxState::Recording,
            root_cwd: "/tmp".into(),
            files_count: 0,
            bytes_saved: 0,
            created_at: 1, // ancient
            reverted_at: None,
        };
        store.create_transaction(&active_tx).unwrap();

        // Huge max_age_days must not overflow and wipe recent commands
        store
            .record_command(&CommandInsert {
                session_id: "s1".into(),
                seq: 1,
                cmd_text: "recent cmd".into(),
                cwd: "/tmp".into(),
                exit_code: Some(0),
                started_at: now_millis(),
                ended_at: Some(now_millis()),
                duration_ms: Some(1),
                had_alt_screen: false,
                truncated: false,
                raw_output: Vec::new(),
                clean_output: String::new(),
                tx_id: None,
            })
            .unwrap();

        let cfg = StorageConfig {
            max_age_days: u64::MAX,
            ..Default::default()
        };

        let dry = store.run_gc(&cfg, true).unwrap();
        assert_eq!(dry.commands_pruned, 0);
        assert_eq!(dry.transactions_pruned, 0);
        assert_eq!(dry.blobs_deleted, 1);
        assert_eq!(dry.bytes_reclaimed, old_blob.size_stored);

        // Both blobs still exist after dry-run
        assert!(store.read_blob_by_hash(&old_blob.hash).is_ok());
        assert!(store.read_blob_by_hash(&fresh_blob.hash).is_ok());

        // Real GC run deletes ONLY old_blob, keeps fresh_blob and active_tx and recent command
        let real = store.run_gc(&cfg, false).unwrap();
        assert_eq!(real.blobs_deleted, 1);
        assert_eq!(real.bytes_reclaimed, old_blob.size_stored);
        assert!(store.read_blob_by_hash(&old_blob.hash).is_err());
        assert!(store.read_blob_by_hash(&fresh_blob.hash).is_ok());
        assert!(store.get_transaction(&active_tx.tx_id).unwrap().is_some());
        assert_eq!(store.total_commands_count().unwrap(), 1);
    }
}
