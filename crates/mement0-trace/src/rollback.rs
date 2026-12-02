use anyhow::{anyhow, bail, Context, Result};
use mement0_core::{now_millis, FileMeta, TxOp, TxOpType, TxState};
use mement0_store::{hash_file, Store};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct RollbackOpts {
    pub dry_run: bool,
    pub force: bool,
}

#[derive(Debug, Clone)]
pub struct DriftConflict {
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RollbackReport {
    pub tx_id: String,
    pub command_text: Option<String>,
    pub dry_run: bool,
    pub actions: Vec<String>,
    pub skipped: Vec<String>,
    pub conflicts: Vec<DriftConflict>,
}

fn validate_op_path(path_str: &str) -> Result<&Path> {
    if path_str.is_empty() || path_str.as_bytes().contains(&0) {
        bail!("invalid empty or NUL-containing path in transaction op");
    }
    let p = Path::new(path_str);
    if !p.is_absolute() {
        bail!("non-absolute path `{}` in transaction op", path_str);
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir) {
            bail!(
                "path traversal (`..`) rejected in transaction op path `{}`",
                path_str
            );
        }
    }
    Ok(p)
}

/// Set permissions strictly without following a final-component symlink, stripping SUID/SGID/sticky.
fn safe_set_mode_nofollow(path: &Path, mode: u32) -> Result<()> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("lstat before chmod on {}", path.display()))?;
    if meta.file_type().is_symlink() {
        bail!(
            "refusing to chmod symlink `{}` (possible symlink swap)",
            path.display()
        );
    }
    let clean_mode = (mode & 0o0777) as libc::mode_t;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| anyhow!("interior NUL in path {}", path.display()))?;

    let mut flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    if meta.file_type().is_dir() {
        flags |= libc::O_DIRECTORY;
    }
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(anyhow!(
            "open(O_NOFOLLOW) failed for chmod on {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let rc = unsafe { libc::fchmod(fd, clean_mode) };
    let err = if rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::close(fd);
    }
    if let Some(e) = err {
        return Err(anyhow!(
            "fchmod({:o}) failed on {}: {}",
            clean_mode,
            path.display(),
            e
        ));
    }
    Ok(())
}

/// Ensure a directory exists without accepting a symlinked directory target.
fn ensure_real_dir_all(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!(
                "refusing directory operation on symlink `{}`",
                path.display()
            );
        }
        if !meta.file_type().is_dir() {
            bail!(
                "expected directory at `{}`, found non-directory",
                path.display()
            );
        }
        return Ok(());
    }
    // Check ancestors for unexpected symlink swap on existing leaf parent
    if let Some(parent) = path.parent() {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                bail!(
                    "refusing to create directory under symlinked parent `{}`",
                    parent.display()
                );
            }
        }
    }
    fs::create_dir_all(path).with_context(|| format!("creating directory {}", path.display()))
}

fn remove_file_checked(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!("removing `{}`: {}", path.display(), e)),
    }
}

fn remove_dir_checked(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            bail!("refusing rmdir on symlink `{}`", path.display());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(anyhow!("lstat `{}`: {}", path.display(), e)),
        Ok(_) => {}
    }
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!("removing directory `{}`: {}", path.display(), e)),
    }
}

/// Apply deferred directory permissions deepest-first so read-only (`0555`) directories
/// never block restoring child files or creating subdirectories inside them.
fn apply_deferred_dir_modes(mut dir_modes: Vec<(PathBuf, u32)>) -> Result<()> {
    dir_modes.sort_by_key(|a| std::cmp::Reverse(a.0.components().count()));
    for (dir, mode) in dir_modes {
        if fs::symlink_metadata(&dir).is_ok() {
            safe_set_mode_nofollow(&dir, mode)?;
        }
    }
    Ok(())
}

/// Undo a committed transaction by replaying its `tx_ops` in reverse order,
/// verifying via BLAKE3 and metadata checks that files have not drifted externally.
pub fn undo_transaction(store: &Store, tx_id: &str, opts: &RollbackOpts) -> Result<RollbackReport> {
    let tx = store
        .get_transaction(tx_id)?
        .with_context(|| format!("transaction `{}` not found", tx_id))?;

    if tx.state != TxState::Committed {
        bail!(
            "transaction `{}` is in state `{}` (cannot undo)",
            tx.tx_id,
            tx.state.as_str()
        );
    }

    let ops = store.get_tx_ops(&tx.tx_id)?;

    // Validate all paths upfront before mutating anything
    for op in &ops {
        validate_op_path(&op.path)?;
        if let Some(ref old_p) = op.old_path {
            validate_op_path(old_p)?;
        }
    }

    let mut conflicts = Vec::new();

    // 1. Preflight BLAKE3 + metadata drift check (unless --force)
    if !opts.force {
        let mut removed_by_earlier_undo_op: HashSet<&str> = HashSet::new();
        for op in ops.iter().rev() {
            if op.skipped_reason.is_some() {
                continue;
            }
            check_undo_drift(op, &removed_by_earlier_undo_op, &mut conflicts);
            match op.op_type {
                TxOpType::Create | TxOpType::Mkdir | TxOpType::Symlink | TxOpType::Rename => {
                    removed_by_earlier_undo_op.insert(op.path.as_str());
                }
                _ => {}
            }
        }
        if !conflicts.is_empty() {
            return Ok(RollbackReport {
                tx_id: tx.tx_id,
                command_text: tx.command_text,
                dry_run: opts.dry_run,
                actions: Vec::new(),
                skipped: Vec::new(),
                conflicts,
            });
        }
    }

    let mut actions = Vec::new();
    let mut skipped = Vec::new();
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    if !opts.dry_run {
        store.update_tx_state(&tx.tx_id, TxState::RollingBack, None)?;
    }

    // 2. Apply inverse operations in reverse sequence order
    let apply_res: Result<()> = (|| {
        for op in ops.iter().rev() {
            if let Some(ref reason) = op.skipped_reason {
                skipped.push(format!("{} (skipped during capture: {})", op.path, reason));
                continue;
            }
            let p = Path::new(&op.path);

            match op.op_type {
                TxOpType::Create => {
                    actions.push(format!("remove created file {}", op.path));
                    if !opts.dry_run {
                        remove_file_checked(p)?;
                    }
                }
                TxOpType::Modify => {
                    actions.push(format!("restore modified file {}", op.path));
                    if !opts.dry_run {
                        if let Some(ref hash) = op.pre_blob_hash {
                            store.restore_blob_by_hash(hash, p, op.pre_meta.as_ref())?;
                        }
                    }
                }
                TxOpType::Delete => {
                    if let Some(ref pm) = op.pre_meta {
                        if let Some(ref target) = pm.symlink_target {
                            actions
                                .push(format!("restore deleted symlink {} -> {}", op.path, target));
                            if !opts.dry_run {
                                if let Some(parent) = p.parent() {
                                    ensure_real_dir_all(parent)?;
                                }
                                remove_file_checked(p)?;
                                symlink(target, p)?;
                            }
                            continue;
                        }
                    }
                    actions.push(format!("restore deleted file {}", op.path));
                    if !opts.dry_run {
                        if let Some(ref hash) = op.pre_blob_hash {
                            store.restore_blob_by_hash(hash, p, op.pre_meta.as_ref())?;
                        }
                    }
                }
                TxOpType::Mkdir => {
                    actions.push(format!("remove created dir {}", op.path));
                    if !opts.dry_run {
                        remove_dir_checked(p)?;
                    }
                }
                TxOpType::Rmdir => {
                    actions.push(format!("recreate deleted dir {}", op.path));
                    if !opts.dry_run {
                        ensure_real_dir_all(p)?;
                        // Keep writable (0700) until children are restored, then apply exact mode deepest-first
                        let _ = safe_set_mode_nofollow(p, 0o700);
                        if let Some(ref pm) = op.pre_meta {
                            deferred_dir_modes.push((p.to_path_buf(), pm.mode));
                        }
                    }
                }
                TxOpType::Rename => {
                    if let Some(ref old_p) = op.old_path {
                        actions.push(format!("rename {} -> {}", op.path, old_p));
                        if !opts.dry_run {
                            if let Some(parent) = Path::new(old_p).parent() {
                                ensure_real_dir_all(parent)?;
                            }
                            fs::rename(p, old_p).with_context(|| {
                                format!("renaming `{}` back to `{}`", op.path, old_p)
                            })?;
                        }
                    }
                }
                TxOpType::Chmod => {
                    if let Some(ref pm) = op.pre_meta {
                        actions.push(format!(
                            "restore mode {:o} on {}",
                            pm.mode & 0o0777,
                            op.path
                        ));
                        if !opts.dry_run {
                            if pm.is_dir {
                                // Ensure writable while restoring children if dir was made read-only
                                if (pm.mode & 0o700) != 0o700 {
                                    deferred_dir_modes.push((p.to_path_buf(), pm.mode));
                                } else {
                                    safe_set_mode_nofollow(p, pm.mode)?;
                                }
                            } else {
                                safe_set_mode_nofollow(p, pm.mode)?;
                            }
                        }
                    }
                }
                TxOpType::Symlink => {
                    if let Some(ref pm) = op.pre_meta {
                        if let Some(ref old_target) = pm.symlink_target {
                            actions.push(format!("restore symlink {} -> {}", op.path, old_target));
                            if !opts.dry_run {
                                remove_file_checked(p)?;
                                symlink(old_target, p)?;
                            }
                        } else if let Some(ref hash) = op.pre_blob_hash {
                            actions.push(format!("restore file replacing symlink {}", op.path));
                            if !opts.dry_run {
                                remove_file_checked(p)?;
                                store.restore_blob_by_hash(hash, p, Some(pm))?;
                            }
                        }
                    } else {
                        actions.push(format!("remove created symlink {}", op.path));
                        if !opts.dry_run {
                            remove_file_checked(p)?;
                        }
                    }
                }
            }
        }

        if !opts.dry_run {
            apply_deferred_dir_modes(deferred_dir_modes)?;
        }
        Ok(())
    })();

    if let Err(e) = apply_res {
        return Err(e.context(format!(
            "undo failed mid-way on tx `{}` (state remains `rolling_back`; inspect files before retrying)",
            tx.tx_id
        )));
    }

    if !opts.dry_run {
        store.update_tx_state(&tx.tx_id, TxState::Reverted, Some(now_millis()))?;
    }

    Ok(RollbackReport {
        tx_id: tx.tx_id,
        command_text: tx.command_text,
        dry_run: opts.dry_run,
        actions,
        skipped,
        conflicts,
    })
}

/// Redo a reverted transaction by replaying its `tx_ops` in forward order,
/// verifying via BLAKE3 and metadata checks that files haven't drifted since the undo.
pub fn redo_transaction(store: &Store, tx_id: &str, opts: &RollbackOpts) -> Result<RollbackReport> {
    let tx = store
        .get_transaction(tx_id)?
        .with_context(|| format!("transaction `{}` not found", tx_id))?;

    if tx.state != TxState::Reverted {
        bail!(
            "transaction `{}` is in state `{}` (cannot redo; must be reverted)",
            tx.tx_id,
            tx.state.as_str()
        );
    }

    let ops = store.get_tx_ops(&tx.tx_id)?;

    for op in &ops {
        validate_op_path(&op.path)?;
        if let Some(ref old_p) = op.old_path {
            validate_op_path(old_p)?;
        }
    }

    let mut conflicts = Vec::new();

    if !opts.force {
        let mut removed_by_earlier_redo_op: HashSet<&str> = HashSet::new();
        let mut pending_redo_renames: Vec<(&Path, &Path)> = Vec::new();
        for op in &ops {
            if op.skipped_reason.is_some() {
                continue;
            }
            check_redo_drift(
                op,
                &removed_by_earlier_redo_op,
                &pending_redo_renames,
                &mut conflicts,
            );
            match op.op_type {
                TxOpType::Delete | TxOpType::Rmdir => {
                    removed_by_earlier_redo_op.insert(op.path.as_str());
                }
                TxOpType::Rename => {
                    if let Some(ref old_p) = op.old_path {
                        removed_by_earlier_redo_op.insert(old_p.as_str());
                        pending_redo_renames.push((Path::new(&op.path), Path::new(old_p)));
                    }
                }
                _ => {}
            }
        }
        if !conflicts.is_empty() {
            return Ok(RollbackReport {
                tx_id: tx.tx_id,
                command_text: tx.command_text,
                dry_run: opts.dry_run,
                actions: Vec::new(),
                skipped: Vec::new(),
                conflicts,
            });
        }
    }

    let mut actions = Vec::new();
    let mut skipped = Vec::new();
    let mut deferred_dir_modes: Vec<(PathBuf, u32)> = Vec::new();

    if !opts.dry_run {
        store.update_tx_state(&tx.tx_id, TxState::Applying, None)?;
    }

    let apply_res: Result<()> = (|| {
        for op in &ops {
            if let Some(ref reason) = op.skipped_reason {
                skipped.push(format!("{} (skipped during capture: {})", op.path, reason));
                continue;
            }
            let p = Path::new(&op.path);

            match op.op_type {
                TxOpType::Create | TxOpType::Modify => {
                    actions.push(format!("re-apply file {}", op.path));
                    if !opts.dry_run {
                        if let Some(ref hash) = op.post_blob_hash {
                            store.restore_blob_by_hash(hash, p, op.post_meta.as_ref())?;
                        }
                    }
                }
                TxOpType::Delete => {
                    actions.push(format!("re-delete {}", op.path));
                    if !opts.dry_run {
                        remove_file_checked(p)?;
                    }
                }
                TxOpType::Mkdir => {
                    actions.push(format!("re-create dir {}", op.path));
                    if !opts.dry_run {
                        ensure_real_dir_all(p)?;
                        let _ = safe_set_mode_nofollow(p, 0o700);
                        if let Some(ref pm) = op.post_meta {
                            deferred_dir_modes.push((p.to_path_buf(), pm.mode));
                        }
                    }
                }
                TxOpType::Rmdir => {
                    actions.push(format!("re-remove dir {}", op.path));
                    if !opts.dry_run {
                        remove_dir_checked(p)?;
                    }
                }
                TxOpType::Rename => {
                    if let Some(ref old_p) = op.old_path {
                        actions.push(format!("re-rename {} -> {}", old_p, op.path));
                        if !opts.dry_run {
                            if let Some(parent) = p.parent() {
                                ensure_real_dir_all(parent)?;
                            }
                            fs::rename(old_p, p).with_context(|| {
                                format!("re-renaming `{}` to `{}`", old_p, op.path)
                            })?;
                        }
                    }
                }
                TxOpType::Chmod => {
                    if let Some(ref pm) = op.post_meta {
                        actions.push(format!(
                            "re-apply mode {:o} on {}",
                            pm.mode & 0o0777,
                            op.path
                        ));
                        if !opts.dry_run {
                            if pm.is_dir {
                                deferred_dir_modes.push((p.to_path_buf(), pm.mode));
                            } else {
                                safe_set_mode_nofollow(p, pm.mode)?;
                            }
                        }
                    }
                }
                TxOpType::Symlink => {
                    if let Some(ref pm) = op.post_meta {
                        if let Some(ref target) = pm.symlink_target {
                            actions.push(format!("re-create symlink {} -> {}", op.path, target));
                            if !opts.dry_run {
                                remove_file_checked(p)?;
                                if let Some(parent) = p.parent() {
                                    ensure_real_dir_all(parent)?;
                                }
                                symlink(target, p)?;
                            }
                        }
                    }
                }
            }
        }

        if !opts.dry_run {
            apply_deferred_dir_modes(deferred_dir_modes)?;
        }
        Ok(())
    })();

    if let Err(e) = apply_res {
        return Err(e.context(format!(
            "redo failed mid-way on tx `{}` (state remains `applying`; inspect files before retrying)",
            tx.tx_id
        )));
    }

    if !opts.dry_run {
        store.update_tx_state(&tx.tx_id, TxState::Committed, None)?;
    }

    Ok(RollbackReport {
        tx_id: tx.tx_id,
        command_text: tx.command_text,
        dry_run: opts.dry_run,
        actions,
        skipped,
        conflicts,
    })
}

fn check_undo_drift(
    op: &TxOp,
    removed_by_earlier_undo_op: &HashSet<&str>,
    conflicts: &mut Vec<DriftConflict>,
) {
    let p = Path::new(&op.path);
    match op.op_type {
        TxOpType::Create | TxOpType::Modify => {
            let Some(ref expected) = op.post_blob_hash else {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason:
                        "post-image hash missing (skipped during capture); use --force to proceed"
                            .into(),
                });
                return;
            };
            match fs::symlink_metadata(p) {
                Ok(m) if !m.file_type().is_file() => {
                    conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "path is no longer a regular file (replaced externally)".into(),
                    });
                }
                Ok(_) => match hash_file(p) {
                    Ok((actual, _)) if &actual == expected => {}
                    Ok(_) => conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "file was modified externally after this command".into(),
                    }),
                    Err(_) => conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "file could not be read for drift verification".into(),
                    }),
                },
                Err(_) => conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "file was deleted or moved externally after this command".into(),
                }),
            }
        }
        TxOpType::Delete => {
            if !removed_by_earlier_undo_op.contains(op.path.as_str())
                && fs::symlink_metadata(p).is_ok()
            {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "a new entry now exists at the deleted path".into(),
                });
            }
        }
        TxOpType::Mkdir => match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => conflicts.push(DriftConflict {
                path: op.path.clone(),
                reason: "created directory was replaced by a symlink or non-directory".into(),
            }),
            Err(_) => conflicts.push(DriftConflict {
                path: op.path.clone(),
                reason: "created directory no longer exists".into(),
            }),
        },
        TxOpType::Rmdir => {
            if !removed_by_earlier_undo_op.contains(op.path.as_str())
                && fs::symlink_metadata(p).is_ok()
            {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "a new entry now exists where the deleted directory was".into(),
                });
            }
        }
        TxOpType::Chmod => {
            let expected_mode = op.post_meta.as_ref().map(|m| m.mode & 0o0777);
            match FileMeta::from_path(p) {
                Ok(cur) => {
                    if cur.symlink_target.is_some() {
                        conflicts.push(DriftConflict {
                            path: op.path.clone(),
                            reason: "path was replaced by a symlink after chmod".into(),
                        });
                    } else if let Some(exp) = expected_mode {
                        if (cur.mode & 0o0777) != exp {
                            conflicts.push(DriftConflict {
                                path: op.path.clone(),
                                reason: format!(
                                    "mode changed externally (expected {:o}, found {:o})",
                                    exp,
                                    cur.mode & 0o0777
                                ),
                            });
                        }
                    }
                }
                Err(_) => conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "chmod target no longer exists".into(),
                }),
            }
        }
        TxOpType::Rename => {
            if fs::symlink_metadata(p).is_err() {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "renamed target no longer exists at expected location".into(),
                });
            }
            if let Some(ref old_p) = op.old_path {
                if fs::symlink_metadata(old_p).is_ok() {
                    conflicts.push(DriftConflict {
                        path: old_p.clone(),
                        reason: "original rename source path is now occupied".into(),
                    });
                }
            }
        }
        TxOpType::Symlink => {
            if let Some(expected_target) = op
                .post_meta
                .as_ref()
                .and_then(|m| m.symlink_target.as_ref())
            {
                let cur = FileMeta::from_path(p).ok().and_then(|m| m.symlink_target);
                if cur.as_ref() != Some(expected_target) {
                    conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "symlink target changed externally".into(),
                    });
                }
            }
        }
    }
}

fn remap_through_pending_renames(path: &Path, renames: &[(&Path, &Path)]) -> PathBuf {
    let mut cur = path.to_path_buf();
    for &(new_root, old_root) in renames.iter().rev() {
        if let Ok(rel) = cur.strip_prefix(new_root) {
            cur = if rel.as_os_str().is_empty() {
                old_root.to_path_buf()
            } else {
                old_root.join(rel)
            };
        }
    }
    cur
}

fn check_redo_drift(
    op: &TxOp,
    removed_by_earlier_redo_op: &HashSet<&str>,
    pending_redo_renames: &[(&Path, &Path)],
    conflicts: &mut Vec<DriftConflict>,
) {
    let remapped = remap_through_pending_renames(Path::new(&op.path), pending_redo_renames);
    let p = remapped.as_path();
    match op.op_type {
        TxOpType::Modify | TxOpType::Delete => {
            if let Some(expected_sym) = op.pre_meta.as_ref().and_then(|m| m.symlink_target.as_ref())
            {
                let cur = FileMeta::from_path(p).ok().and_then(|m| m.symlink_target);
                if cur.as_ref() != Some(expected_sym) {
                    conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "symlink changed or removed externally since undo".into(),
                    });
                }
                return;
            }
            if let Some(ref expected) = op.pre_blob_hash {
                match fs::symlink_metadata(p) {
                    Ok(m) if !m.file_type().is_file() => conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "path is no longer a regular file since undo".into(),
                    }),
                    Ok(_) => match hash_file(p) {
                        Ok((actual, _)) if &actual == expected => {}
                        Ok(_) => conflicts.push(DriftConflict {
                            path: op.path.clone(),
                            reason: "file was modified externally since undo".into(),
                        }),
                        Err(_) => conflicts.push(DriftConflict {
                            path: op.path.clone(),
                            reason: "file could not be read since undo".into(),
                        }),
                    },
                    Err(_) => conflicts.push(DriftConflict {
                        path: op.path.clone(),
                        reason: "file was removed externally since undo".into(),
                    }),
                }
            }
        }
        TxOpType::Create | TxOpType::Mkdir => {
            if !removed_by_earlier_redo_op.contains(op.path.as_str())
                && fs::symlink_metadata(p).is_ok()
            {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "path already exists before redo".into(),
                });
            }
        }
        TxOpType::Rmdir => match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_dir() && !m.file_type().is_symlink() => {}
            Ok(_) => conflicts.push(DriftConflict {
                path: op.path.clone(),
                reason: "directory was replaced by a symlink or non-directory since undo".into(),
            }),
            Err(_) => conflicts.push(DriftConflict {
                path: op.path.clone(),
                reason: "directory was removed externally since undo".into(),
            }),
        },
        TxOpType::Chmod => {
            let expected_mode = op.pre_meta.as_ref().map(|m| m.mode & 0o0777);
            match FileMeta::from_path(p) {
                Ok(cur) => {
                    if cur.symlink_target.is_some() {
                        conflicts.push(DriftConflict {
                            path: op.path.clone(),
                            reason: "path was replaced by a symlink since undo".into(),
                        });
                    } else if let Some(exp) = expected_mode {
                        if (cur.mode & 0o0777) != exp {
                            conflicts.push(DriftConflict {
                                path: op.path.clone(),
                                reason: format!(
                                    "mode changed externally since undo (expected {:o}, found {:o})",
                                    exp,
                                    cur.mode & 0o0777
                                ),
                            });
                        }
                    }
                }
                Err(_) => conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "chmod target missing before redo".into(),
                }),
            }
        }
        TxOpType::Rename => {
            if let Some(ref old_p) = op.old_path {
                if fs::symlink_metadata(old_p).is_err() {
                    conflicts.push(DriftConflict {
                        path: old_p.clone(),
                        reason: "source path missing for redo rename".into(),
                    });
                }
            }
            if fs::symlink_metadata(p).is_ok() {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "destination path occupied before redo rename".into(),
                });
            }
        }
        TxOpType::Symlink => {
            if let Some(ref pm) = op.pre_meta {
                if let Some(ref old_sym) = pm.symlink_target {
                    let cur = FileMeta::from_path(p).ok().and_then(|m| m.symlink_target);
                    if cur.as_ref() != Some(old_sym) {
                        conflicts.push(DriftConflict {
                            path: op.path.clone(),
                            reason: "original symlink changed externally since undo".into(),
                        });
                    }
                } else if let Some(ref hash) = op.pre_blob_hash {
                    match hash_file(p) {
                        Ok((actual, _)) if &actual == hash => {}
                        _ => conflicts.push(DriftConflict {
                            path: op.path.clone(),
                            reason: "original file changed externally since undo".into(),
                        }),
                    }
                }
            } else if !removed_by_earlier_redo_op.contains(op.path.as_str())
                && fs::symlink_metadata(p).is_ok()
            {
                conflicts.push(DriftConflict {
                    path: op.path.clone(),
                    reason: "symlink path already exists before redo".into(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mement0_core::{new_id, TransactionRecord, TxBackend};
    use std::os::unix::fs::PermissionsExt;

    fn make_temp_store() -> (PathBuf, Store) {
        let dir = std::env::temp_dir().join(format!("mement0-rb-test-{}", new_id()));
        fs::create_dir_all(&dir).unwrap();
        let store = Store::open_paths(&dir.join("state.db"), &dir.join("blobs")).unwrap();
        (dir, store)
    }

    #[test]
    fn chmod_rollback_rejects_symlink_swap_and_never_touches_target() {
        let (root, store) = make_temp_store();
        let victim = root.join("secret.key");
        let work_file = root.join("app.sh");
        fs::write(&victim, "PRIVATE").unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&work_file, "#!/bin/sh\n").unwrap();
        fs::set_permissions(&work_file, fs::Permissions::from_mode(0o755)).unwrap();

        let tx_id = new_id();
        store
            .create_transaction(&TransactionRecord {
                tx_id: tx_id.clone(),
                session_id: None,
                command_text: Some("chmod 755 app.sh".into()),
                backend: TxBackend::SeccompTrace,
                state: TxState::Committed,
                root_cwd: root.to_string_lossy().into_owned(),
                files_count: 1,
                bytes_saved: 0,
                created_at: now_millis(),
                reverted_at: None,
            })
            .unwrap();
        store
            .add_tx_op(&TxOp {
                op_id: 0,
                tx_id: tx_id.clone(),
                seq: 1,
                op_type: TxOpType::Chmod,
                path: work_file.to_string_lossy().into_owned(),
                old_path: None,
                pre_blob_hash: None,
                post_blob_hash: None,
                pre_meta: Some(FileMeta {
                    mode: 0o644,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                    size: 10,
                    is_dir: false,
                    symlink_target: None,
                }),
                post_meta: Some(FileMeta {
                    mode: 0o755,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                    size: 10,
                    is_dir: false,
                    symlink_target: None,
                }),
                skipped_reason: None,
            })
            .unwrap();

        // Attacker swaps app.sh for a symlink to secret.key!
        fs::remove_file(&work_file).unwrap();
        symlink(&victim, &work_file).unwrap();

        // Normal undo detects drift conflict
        let rep = undo_transaction(&store, &tx_id, &RollbackOpts::default()).unwrap();
        assert!(!rep.conflicts.is_empty());
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Even --force MUST refuse to chmod the symlink target!
        let err = undo_transaction(
            &store,
            &tx_id,
            &RollbackOpts {
                dry_run: false,
                force: true,
            },
        );
        assert!(err.is_err());
        assert_eq!(
            fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restores_readonly_0555_directory_and_child_file_cleanly() {
        let (root, store) = make_temp_store();
        let ro_dir = root.join("ro_dir");
        let child = ro_dir.join("inside.txt");
        let blob = store.store_and_register_bytes(b"precious content").unwrap();

        let tx_id = new_id();
        store
            .create_transaction(&TransactionRecord {
                tx_id: tx_id.clone(),
                session_id: None,
                command_text: Some("rm -rf ro_dir".into()),
                backend: TxBackend::SeccompTrace,
                state: TxState::Committed,
                root_cwd: root.to_string_lossy().into_owned(),
                files_count: 2,
                bytes_saved: blob.size_stored,
                created_at: now_millis(),
                reverted_at: None,
            })
            .unwrap();

        // Forward order: delete child first (seq 1), rmdir ro_dir second (seq 2)
        store
            .add_tx_op(&TxOp {
                op_id: 0,
                tx_id: tx_id.clone(),
                seq: 1,
                op_type: TxOpType::Delete,
                path: child.to_string_lossy().into_owned(),
                old_path: None,
                pre_blob_hash: Some(blob.hash),
                post_blob_hash: None,
                pre_meta: Some(FileMeta {
                    mode: 0o644,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                    size: 16,
                    is_dir: false,
                    symlink_target: None,
                }),
                post_meta: None,
                skipped_reason: None,
            })
            .unwrap();
        store
            .add_tx_op(&TxOp {
                op_id: 0,
                tx_id: tx_id.clone(),
                seq: 2,
                op_type: TxOpType::Rmdir,
                path: ro_dir.to_string_lossy().into_owned(),
                old_path: None,
                pre_blob_hash: None,
                post_blob_hash: None,
                pre_meta: Some(FileMeta {
                    mode: 0o555,
                    mtime_secs: 0,
                    mtime_nanos: 0,
                    size: 0,
                    is_dir: true,
                    symlink_target: None,
                }),
                post_meta: None,
                skipped_reason: None,
            })
            .unwrap();

        let rep = undo_transaction(&store, &tx_id, &RollbackOpts::default()).unwrap();
        assert!(rep.conflicts.is_empty(), "{:?}", rep.conflicts);
        assert_eq!(fs::read_to_string(&child).unwrap(), "precious content");
        assert_eq!(
            fs::metadata(&ro_dir).unwrap().permissions().mode() & 0o777,
            0o555
        );

        let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_parent_dir_traversal_in_op_path() {
        assert!(validate_op_path("/home/dev/../etc/passwd").is_err());
        assert!(validate_op_path("relative/path").is_err());
        assert!(validate_op_path("").is_err());
        assert!(validate_op_path("/home/dev/ok.txt").is_ok());
    }
}
