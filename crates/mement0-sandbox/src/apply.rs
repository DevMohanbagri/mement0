use crate::diff::{ChangeKind, SandboxDiff};
use crate::mountinfo::is_path_mounted;
use anyhow::{bail, Context, Result};
use mement0_core::{
    new_id, now_millis, FileMeta, TransactionRecord, TxBackend, TxOp, TxOpType, TxState,
};
use mement0_store::Store;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ApplyReport {
    pub tx_id: String,
    pub applied_count: usize,
    pub bytes_archived: u64,
}

const COARSE_CLOCK_MARGIN_NS: i64 = 10_000_000; // 10ms margin for CLOCK_REALTIME_COARSE inode timestamps

fn subtract_coarse_margin(secs: i64, nanos: i64) -> (i64, i64) {
    if nanos >= COARSE_CLOCK_MARGIN_NS {
        (secs, nanos - COARSE_CLOCK_MARGIN_NS)
    } else {
        (
            secs.saturating_sub(1),
            nanos + 1_000_000_000 - COARSE_CLOCK_MARGIN_NS,
        )
    }
}

fn meta_modified_after(meta: &fs::Metadata, threshold_secs: i64, threshold_nanos: i64) -> bool {
    let mtime_after = meta.mtime() > threshold_secs
        || (meta.mtime() == threshold_secs && meta.mtime_nsec() > threshold_nanos);
    let ctime_after = meta.ctime() > threshold_secs
        || (meta.ctime() == threshold_secs && meta.ctime_nsec() > threshold_nanos);
    mtime_after || ctime_after
}

fn check_subtree_drift(
    dir: &Path,
    threshold_secs: i64,
    threshold_nanos: i64,
    drifted: &mut Vec<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta_modified_after(&meta, threshold_secs, threshold_nanos) {
            drifted.push(path.display().to_string());
        }
        if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
            check_subtree_drift(&path, threshold_secs, threshold_nanos, drifted);
        }
    }
}

/// Apply all changes from a `whatif` overlayfs run onto the real filesystem,
/// first verifying that `lowerdir` targets have not drifted externally since
/// `sandbox_started_at`, and archiving every touched pre-image into CAS
/// so the applied change is immediately undoable via `undo`.
pub fn apply_changes(
    store: &Store,
    diff: &SandboxDiff,
    command_text: &str,
    session_id: Option<String>,
    sandbox_started_at_secs: i64,
    sandbox_started_at_nanos: i64,
    force: bool,
) -> Result<ApplyReport> {
    if diff.is_empty() {
        bail!("no changes to apply");
    }

    // 1. Preflight external drift check (with 10ms coarse-clock margin)
    if !force {
        let (threshold_secs, threshold_nanos) =
            subtract_coarse_margin(sandbox_started_at_secs, sandbox_started_at_nanos);
        let mut drifted = Vec::new();
        for c in &diff.changes {
            match fs::symlink_metadata(&c.lower_path) {
                Ok(cur_meta) => {
                    if meta_modified_after(&cur_meta, threshold_secs, threshold_nanos) {
                        drifted.push(c.lower_path.display().to_string());
                    }
                    // For deleted or replaced directories, also verify no descendants were modified externally
                    if matches!(
                        c.kind,
                        ChangeKind::DeletedDir | ChangeKind::OpaqueReplacedDir
                    ) && !cur_meta.file_type().is_symlink()
                        && cur_meta.file_type().is_dir()
                    {
                        check_subtree_drift(
                            &c.lower_path,
                            threshold_secs,
                            threshold_nanos,
                            &mut drifted,
                        );
                    }
                }
                Err(_) if c.lower_meta.is_some() => {
                    drifted.push(format!("{} (deleted externally)", c.lower_path.display()));
                }
                Err(_) => {}
            }
        }
        if !drifted.is_empty() {
            drifted.sort();
            drifted.dedup();
            bail!(
                "External filesystem drift detected while whatif was running:\n  {}\nRe-run with --force to override.",
                drifted.join("\n  ")
            );
        }
    }

    // 2. Open an undoable transaction in Store (state = applying)
    let tx_id = new_id();
    let tx = TransactionRecord {
        tx_id: tx_id.clone(),
        session_id: session_id.clone(),
        command_text: Some(command_text.to_string()),
        backend: TxBackend::WhatifApply,
        state: TxState::Applying,
        root_cwd: diff.lower_root.to_string_lossy().into_owned(),
        files_count: 0,
        bytes_saved: 0,
        created_at: now_millis(),
        reverted_at: None,
    };
    store.create_transaction(&tx)?;

    let mut seq = 0i64;
    let mut applied_count = 0usize;
    let mut bytes_archived = 0u64;
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    // Order operations safely:
    // Pass 1: Opaque directory replacements (archive & remove existing lowerdir subtree; defer chmod to Pass 5)
    // Pass 2: Whiteout deletions (files/symlinks first, then directories deepest-first)
    // Pass 3: Created directories (shallowest-first; defer chmod to Pass 5 so 0555 dirs stay writable for Pass 4)
    // Pass 4: Created/Modified files & symlinks
    // Pass 5: Chmod-only changes & deferred directory modes (deepest-first)

    // Pass 1: Opaque directories
    for c in &diff.changes {
        if c.kind == ChangeKind::OpaqueReplacedDir {
            if fs::symlink_metadata(&c.lower_path).is_ok() {
                archive_and_remove_recursive(
                    store,
                    &tx_id,
                    &c.lower_path,
                    &mut seq,
                    &mut bytes_archived,
                )?;
            }
            fs::create_dir_all(&c.lower_path)?;
            if let Some(ref um) = c.upper_meta {
                deferred_dir_modes.push((c.lower_path.clone(), um.mode));
            }
            seq += 1;
            store.add_tx_op(&TxOp {
                op_id: 0,
                tx_id: tx_id.clone(),
                seq,
                op_type: TxOpType::Mkdir,
                path: c.lower_path.to_string_lossy().into_owned(),
                old_path: None,
                pre_blob_hash: None,
                post_blob_hash: None,
                pre_meta: None,
                post_meta: c.upper_meta.clone(),
                skipped_reason: None,
            })?;
            applied_count += 1;
        }
    }

    // Pass 2: Deletions (deepest paths first)
    let mut deletions: Vec<_> = diff
        .changes
        .iter()
        .filter(|c| {
            matches!(
                c.kind,
                ChangeKind::DeletedFile | ChangeKind::DeletedSymlink | ChangeKind::DeletedDir
            )
        })
        .collect();
    deletions.sort_by(|a, b| {
        b.rel_path
            .components()
            .count()
            .cmp(&a.rel_path.components().count())
    });

    for c in deletions {
        if fs::symlink_metadata(&c.lower_path).is_ok() {
            archive_and_remove_recursive(
                store,
                &tx_id,
                &c.lower_path,
                &mut seq,
                &mut bytes_archived,
            )?;
            applied_count += 1;
        }
    }

    // Pass 3: Created directories (shallowest first; defer restrictive modes to Pass 5)
    let mut mkdirs: Vec<_> = diff
        .changes
        .iter()
        .filter(|c| c.kind == ChangeKind::CreatedDir)
        .collect();
    mkdirs.sort_by_key(|c| c.rel_path.components().count());

    for c in mkdirs {
        fs::create_dir_all(&c.lower_path)?;
        if let Some(ref um) = c.upper_meta {
            deferred_dir_modes.push((c.lower_path.clone(), um.mode));
        }
        seq += 1;
        store.add_tx_op(&TxOp {
            op_id: 0,
            tx_id: tx_id.clone(),
            seq,
            op_type: TxOpType::Mkdir,
            path: c.lower_path.to_string_lossy().into_owned(),
            old_path: None,
            pre_blob_hash: None,
            post_blob_hash: None,
            pre_meta: None,
            post_meta: c.upper_meta.clone(),
            skipped_reason: None,
        })?;
        applied_count += 1;
    }

    // Pass 4: Created & modified files and symlinks
    for c in &diff.changes {
        match c.kind {
            ChangeKind::CreatedFile | ChangeKind::ModifiedFile => {
                let mut pre_blob_hash = None;
                let mut pre_meta = None;
                if let Ok(lm) = fs::symlink_metadata(&c.lower_path) {
                    pre_meta = FileMeta::from_symlink_metadata(&c.lower_path, &lm).ok();
                    if lm.file_type().is_file() {
                        let blob = store.store_and_register_file(&c.lower_path)?;
                        bytes_archived += blob.size_stored;
                        pre_blob_hash = Some(blob.hash);
                    } else if lm.file_type().is_dir() {
                        archive_and_remove_recursive(
                            store,
                            &tx_id,
                            &c.lower_path,
                            &mut seq,
                            &mut bytes_archived,
                        )?;
                    }
                }

                let post_blob = store.store_and_register_file(&c.upper_path)?;
                atomic_copy_file(&c.upper_path, &c.lower_path, c.upper_meta.as_ref())?;

                seq += 1;
                store.add_tx_op(&TxOp {
                    op_id: 0,
                    tx_id: tx_id.clone(),
                    seq,
                    op_type: if pre_meta.is_some() {
                        TxOpType::Modify
                    } else {
                        TxOpType::Create
                    },
                    path: c.lower_path.to_string_lossy().into_owned(),
                    old_path: None,
                    pre_blob_hash,
                    post_blob_hash: Some(post_blob.hash),
                    pre_meta,
                    post_meta: c.upper_meta.clone(),
                    skipped_reason: None,
                })?;
                applied_count += 1;
            }
            ChangeKind::CreatedSymlink | ChangeKind::ModifiedSymlink => {
                let mut pre_blob_hash = None;
                let mut pre_meta = None;
                if let Ok(lm) = fs::symlink_metadata(&c.lower_path) {
                    pre_meta = FileMeta::from_symlink_metadata(&c.lower_path, &lm).ok();
                    if lm.file_type().is_file() {
                        let blob = store.store_and_register_file(&c.lower_path)?;
                        bytes_archived += blob.size_stored;
                        pre_blob_hash = Some(blob.hash);
                    } else if lm.file_type().is_dir() {
                        archive_and_remove_recursive(
                            store,
                            &tx_id,
                            &c.lower_path,
                            &mut seq,
                            &mut bytes_archived,
                        )?;
                    }
                }
                let target = c
                    .upper_meta
                    .as_ref()
                    .and_then(|m| m.symlink_target.as_deref())
                    .context("missing symlink target")?;
                atomic_replace_symlink(target, &c.lower_path)?;

                seq += 1;
                store.add_tx_op(&TxOp {
                    op_id: 0,
                    tx_id: tx_id.clone(),
                    seq,
                    op_type: TxOpType::Symlink,
                    path: c.lower_path.to_string_lossy().into_owned(),
                    old_path: None,
                    pre_blob_hash,
                    post_blob_hash: None,
                    pre_meta,
                    post_meta: c.upper_meta.clone(),
                    skipped_reason: None,
                })?;
                applied_count += 1;
            }
            _ => {}
        }
    }

    // Pass 5: Chmod-only changes and deferred directory modes (deepest-first so read-only dirs don't block children)
    let mut chmods: Vec<_> = diff
        .changes
        .iter()
        .filter(|c| c.kind == ChangeKind::ChmodOnly)
        .collect();
    chmods.sort_by(|a, b| {
        b.rel_path
            .components()
            .count()
            .cmp(&a.rel_path.components().count())
    });

    for c in chmods {
        if let Some(ref um) = c.upper_meta {
            let pre_meta = FileMeta::from_path(&c.lower_path).ok();
            let safe_mode = if um.is_dir {
                um.mode & 0o1777
            } else {
                um.mode & 0o0777
            };
            fs::set_permissions(&c.lower_path, fs::Permissions::from_mode(safe_mode))?;
            seq += 1;
            store.add_tx_op(&TxOp {
                op_id: 0,
                tx_id: tx_id.clone(),
                seq,
                op_type: TxOpType::Chmod,
                path: c.lower_path.to_string_lossy().into_owned(),
                old_path: None,
                pre_blob_hash: None,
                post_blob_hash: None,
                pre_meta,
                post_meta: Some(um.clone()),
                skipped_reason: None,
            })?;
            applied_count += 1;
        }
    }

    deferred_dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
    for (dir_path, mode) in deferred_dir_modes {
        let safe_mode = mode & 0o1777;
        let _ = fs::set_permissions(&dir_path, fs::Permissions::from_mode(safe_mode));
    }

    store.finalize_transaction(
        &tx_id,
        TxState::Committed,
        applied_count as u64,
        bytes_archived,
    )?;

    if let Some(ref sid) = session_id {
        let _ = store.link_latest_command_to_tx(sid, &tx_id);
    }

    Ok(ApplyReport {
        tx_id,
        applied_count,
        bytes_archived,
    })
}

fn archive_and_remove_recursive(
    store: &Store,
    tx_id: &str,
    path: &Path,
    seq: &mut i64,
    bytes_archived: &mut u64,
) -> Result<()> {
    let raw_meta = fs::symlink_metadata(path)?;
    let file_meta = FileMeta::from_symlink_metadata(path, &raw_meta)?;

    if raw_meta.file_type().is_dir() {
        // Ensure writable so children can be removed cleanly
        if (file_meta.mode & 0o700) != 0o700 {
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(file_meta.mode | 0o700));
        }
        let mut children: Vec<PathBuf> = fs::read_dir(path)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            archive_and_remove_recursive(store, tx_id, &child, seq, bytes_archived)?;
        }
        fs::remove_dir(path)?;
        *seq += 1;
        store.add_tx_op(&TxOp {
            op_id: 0,
            tx_id: tx_id.to_string(),
            seq: *seq,
            op_type: TxOpType::Rmdir,
            path: path.to_string_lossy().into_owned(),
            old_path: None,
            pre_blob_hash: None,
            post_blob_hash: None,
            pre_meta: Some(file_meta),
            post_meta: None,
            skipped_reason: None,
        })?;
    } else if raw_meta.file_type().is_symlink() {
        fs::remove_file(path)?;
        *seq += 1;
        store.add_tx_op(&TxOp {
            op_id: 0,
            tx_id: tx_id.to_string(),
            seq: *seq,
            op_type: TxOpType::Delete,
            path: path.to_string_lossy().into_owned(),
            old_path: None,
            pre_blob_hash: None,
            post_blob_hash: None,
            pre_meta: Some(file_meta),
            post_meta: None,
            skipped_reason: None,
        })?;
    } else if raw_meta.file_type().is_file() {
        let blob = store.store_and_register_file(path)?;
        *bytes_archived += blob.size_stored;
        fs::remove_file(path)?;
        *seq += 1;
        store.add_tx_op(&TxOp {
            op_id: 0,
            tx_id: tx_id.to_string(),
            seq: *seq,
            op_type: TxOpType::Delete,
            path: path.to_string_lossy().into_owned(),
            old_path: None,
            pre_blob_hash: Some(blob.hash),
            post_blob_hash: None,
            pre_meta: Some(file_meta),
            post_meta: None,
            skipped_reason: None,
        })?;
    } else {
        // Special file (FIFO, socket, block/char device): NEVER open or pass to store_and_register_file
        fs::remove_file(path)?;
        *seq += 1;
        store.add_tx_op(&TxOp {
            op_id: 0,
            tx_id: tx_id.to_string(),
            seq: *seq,
            op_type: TxOpType::Delete,
            path: path.to_string_lossy().into_owned(),
            old_path: None,
            pre_blob_hash: None,
            post_blob_hash: None,
            pre_meta: Some(file_meta),
            post_meta: None,
            skipped_reason: Some("special file (FIFO/socket/device) cannot be archived".into()),
        })?;
    }

    Ok(())
}

fn atomic_replace_symlink(target: &str, dst: &Path) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".mement0-sym-{}", new_id()));
    symlink(target, &tmp).with_context(|| format!("creating temp symlink {}", tmp.display()))?;
    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("renaming temp symlink to {}", dst.display()));
    }
    fsync_dir(parent);
    Ok(())
}

fn fsync_dir(dir: &Path) {
    if let Ok(f) = fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

fn atomic_copy_file(src: &Path, dst: &Path, meta: Option<&FileMeta>) -> Result<()> {
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = parent.join(format!(".mement0-apply-{}", new_id()));

    let write_res = (|| -> Result<()> {
        let mut src_f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(src)
            .with_context(|| format!("opening source {}", src.display()))?;
        let mut dst_f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;

        if !mement0_core::doctor::try_reflink(&src_f, &dst_f) {
            std::io::copy(&mut src_f, &mut dst_f)
                .with_context(|| format!("copying {} to {}", src.display(), tmp.display()))?;
        }
        dst_f.sync_all()?;

        if let Some(m) = meta {
            // Mask SUID/SGID/sticky bits on regular files for safety
            let safe_mode = (m.mode & 0o0777) as libc::mode_t;
            if unsafe { libc::fchmod(dst_f.as_raw_fd(), safe_mode) } != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("fchmod {}", tmp.display()));
            }
            if (0..1_000_000_000).contains(&m.mtime_nanos) {
                let times = [
                    libc::timespec {
                        tv_sec: 0,
                        tv_nsec: libc::UTIME_OMIT,
                    },
                    libc::timespec {
                        tv_sec: m.mtime_secs,
                        tv_nsec: m.mtime_nanos,
                    },
                ];
                let _ = unsafe { libc::futimens(dst_f.as_raw_fd(), times.as_ptr()) };
            }
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    fsync_dir(parent);
    Ok(())
}

/// Safely remove overlayfs scratch directories even if sandboxed commands
/// created read-only directories (`chmod 0555`) inside `upperdir`.
/// Refuses to delete if a FUSE `merged` mountpoint inside `dir` is still mounted.
pub fn cleanup_scratch(dir: &Path) {
    if fs::symlink_metadata(dir).is_err() {
        return;
    }
    let merged = dir.join("merged");
    if fs::symlink_metadata(&merged).is_ok() && is_path_mounted(&merged) {
        eprintln!(
            "[mement0] refusing to clean up scratch dir {}: {} is still mounted",
            dir.display(),
            merged.display()
        );
        return;
    }
    make_writable_recursive(dir);
    let _ = fs::remove_dir_all(dir);

    // If parent was a one-shot `mement0-scratch-*` tempdir created as fallback, remove it if empty
    if let Some(parent) = dir.parent() {
        if let Some(name) = parent.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("mement0-scratch-") {
                let _ = fs::remove_dir(parent);
            }
        }
    }
}

fn make_writable_recursive(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if !meta.file_type().is_symlink() && meta.file_type().is_dir() {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    make_writable_recursive(&entry.path());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::analyze_overlay_changes;
    use mement0_core::Config;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    fn test_store(tmp: &Path) -> Store {
        let mut cfg = Config::default();
        cfg.storage.data_dir = Some(tmp.join("mement0-data"));
        Store::open(&cfg).unwrap()
    }

    #[test]
    fn deferred_readonly_dir_chmod_allows_populating_children() {
        let tmp = tempfile::tempdir().unwrap();
        let store = test_store(tmp.path());
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(&lower).unwrap();
        fs::create_dir_all(upper.join("ro_dir")).unwrap();
        fs::write(upper.join("ro_dir/file.txt"), "inside ro dir").unwrap();
        fs::set_permissions(upper.join("ro_dir"), fs::Permissions::from_mode(0o555)).unwrap();

        let diff = analyze_overlay_changes(&lower, &upper).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(1);

        let report = apply_changes(
            &store,
            &diff,
            "mkdir ro_dir",
            None,
            now.as_secs() as i64,
            now.subsec_nanos() as i64,
            false,
        )
        .unwrap();
        assert!(report.applied_count >= 2);
        assert_eq!(
            fs::read_to_string(lower.join("ro_dir/file.txt")).unwrap(),
            "inside ro dir"
        );
        let applied_mode = fs::symlink_metadata(lower.join("ro_dir")).unwrap().mode() & 0o7777;
        assert_eq!(applied_mode, 0o555);

        // Restore permissions so tempdir cleans up
        fs::set_permissions(lower.join("ro_dir"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(upper.join("ro_dir"), fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn modified_symlink_archives_preexisting_regular_file() {
        let tmp = tempfile::tempdir().unwrap();
        let store = test_store(tmp.path());
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(&lower).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::write(lower.join("target"), "important pre-image").unwrap();
        symlink("/some/dest", upper.join("target")).unwrap();

        let diff = analyze_overlay_changes(&lower, &upper).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(1);

        let report = apply_changes(
            &store,
            &diff,
            "ln -sf /some/dest target",
            None,
            now.as_secs() as i64,
            now.subsec_nanos() as i64,
            false,
        )
        .unwrap();
        assert!(report.bytes_archived > 0);
        let meta = fs::symlink_metadata(lower.join("target")).unwrap();
        assert!(meta.file_type().is_symlink());
        assert_eq!(
            fs::read_link(lower.join("target")).unwrap(),
            Path::new("/some/dest")
        );
    }

    #[test]
    fn drift_detection_catches_external_deletion_and_subtree_modification() {
        let tmp = tempfile::tempdir().unwrap();
        let store = test_store(tmp.path());
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(lower.join("dir")).unwrap();
        fs::write(lower.join("a.txt"), "orig").unwrap();
        fs::write(lower.join("dir/nested.txt"), "nested").unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::write(upper.join("a.txt"), "modified").unwrap();
        fs::write(upper.join(".wh.dir"), "").unwrap();

        let diff = analyze_overlay_changes(&lower, &upper).unwrap();
        let started =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap() + Duration::from_secs(1);

        // 1. Externally delete a.txt -> must detect drift
        fs::remove_file(lower.join("a.txt")).unwrap();
        let err = apply_changes(
            &store,
            &diff,
            "cmd",
            None,
            started.as_secs() as i64,
            started.subsec_nanos() as i64,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("deleted externally"));

        // 2. Recreate a.txt with old mtime, and externally modify dir/nested.txt -> must detect subtree drift
        fs::write(lower.join("a.txt"), "orig").unwrap();
        let old_ts = started.as_secs() as i64 - 10;
        let _ = mement0_store::cas::set_mtime(&lower.join("a.txt"), old_ts, 0);
        // Touch dir/nested.txt with current time, and set started_at slightly before now
        let past_started =
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap() - Duration::from_secs(1);
        fs::write(lower.join("dir/nested.txt"), "external change").unwrap();
        let err2 = apply_changes(
            &store,
            &diff,
            "cmd",
            None,
            past_started.as_secs() as i64,
            past_started.subsec_nanos() as i64,
            false,
        )
        .unwrap_err();
        assert!(err2.to_string().contains("nested.txt"));
    }

    #[test]
    fn atomic_copy_file_strips_suid_sgid() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("dst");
        fs::write(&src, "hello").unwrap();
        let meta = FileMeta {
            mode: 0o6755, // SUID + SGID + 0755
            mtime_secs: 1_700_000_000,
            mtime_nanos: 0,
            size: 5,
            is_dir: false,
            symlink_target: None,
        };
        atomic_copy_file(&src, &dst, Some(&meta)).unwrap();
        let applied_mode = fs::symlink_metadata(&dst).unwrap().mode() & 0o7777;
        assert_eq!(applied_mode, 0o0755);
    }
}
