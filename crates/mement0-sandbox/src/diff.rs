use anyhow::{bail, Context, Result};
use mement0_core::{format_bytes, FileMeta};
use mement0_store::hash_file;
use similar::{ChangeTag, TextDiff};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    CreatedFile,
    ModifiedFile,
    DeletedFile,
    CreatedDir,
    DeletedDir,
    OpaqueReplacedDir,
    CreatedSymlink,
    ModifiedSymlink,
    DeletedSymlink,
    ChmodOnly,
}

impl ChangeKind {
    pub fn symbol(&self) -> &'static str {
        match self {
            ChangeKind::CreatedFile | ChangeKind::CreatedDir | ChangeKind::CreatedSymlink => "+",
            ChangeKind::ModifiedFile | ChangeKind::ModifiedSymlink | ChangeKind::ChmodOnly => "~",
            ChangeKind::DeletedFile | ChangeKind::DeletedDir => "-",
            ChangeKind::DeletedSymlink => "-",
            ChangeKind::OpaqueReplacedDir => "!",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ChangeKind::CreatedFile => "created",
            ChangeKind::ModifiedFile => "modified",
            ChangeKind::DeletedFile => "deleted",
            ChangeKind::CreatedDir => "mkdir",
            ChangeKind::DeletedDir => "rmdir",
            ChangeKind::OpaqueReplacedDir => "replaced dir",
            ChangeKind::CreatedSymlink => "symlink+",
            ChangeKind::ModifiedSymlink => "symlink~",
            ChangeKind::DeletedSymlink => "symlink-",
            ChangeKind::ChmodOnly => "chmod",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SandboxChange {
    pub kind: ChangeKind,
    /// Path relative to the overlay root
    pub rel_path: PathBuf,
    /// Real filesystem path in lowerdir
    pub lower_path: PathBuf,
    /// Scratch filesystem path in upperdir
    pub upper_path: PathBuf,
    pub lower_meta: Option<FileMeta>,
    pub upper_meta: Option<FileMeta>,
}

#[derive(Debug, Clone)]
pub struct SandboxDiff {
    pub lower_root: PathBuf,
    pub upper_root: PathBuf,
    pub changes: Vec<SandboxChange>,
}

impl SandboxDiff {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

struct DirPermGuard {
    path: PathBuf,
    orig_mode: u32,
}

impl Drop for DirPermGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.orig_mode));
    }
}

fn read_dir_with_perm_fallback(dir: &Path) -> Result<(Vec<fs::DirEntry>, Option<DirPermGuard>)> {
    let mut guard = None;
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let meta = fs::symlink_metadata(dir)
                .with_context(|| format!("stat unreadable upper dir {}", dir.display()))?;
            if !meta.file_type().is_dir() {
                return Err(e).with_context(|| format!("reading upper dir {}", dir.display()));
            }
            let orig_mode = meta.mode() & 0o7777;
            fs::set_permissions(dir, fs::Permissions::from_mode(orig_mode | 0o500)).with_context(
                || format!("temporarily making upper dir {} readable", dir.display()),
            )?;
            guard = Some(DirPermGuard {
                path: dir.to_path_buf(),
                orig_mode,
            });
            fs::read_dir(dir).with_context(|| format!("reading upper dir {}", dir.display()))?
        }
        Err(e) => {
            return Err(e).with_context(|| format!("reading upper dir {}", dir.display()));
        }
    };

    let mut entries = Vec::new();
    for entry in rd {
        entries.push(entry.with_context(|| format!("iterating upper dir {}", dir.display()))?);
    }
    Ok((entries, guard))
}

fn record_whiteout(
    rel: PathBuf,
    lower_path: PathBuf,
    upper_path: PathBuf,
    changes: &mut Vec<SandboxChange>,
) {
    let Ok(lm) = fs::symlink_metadata(&lower_path) else {
        return;
    };
    let lower_meta = FileMeta::from_symlink_metadata(&lower_path, &lm).ok();
    let kind = if lm.file_type().is_dir() {
        ChangeKind::DeletedDir
    } else if lm.file_type().is_symlink() {
        ChangeKind::DeletedSymlink
    } else if lm.file_type().is_file() {
        ChangeKind::DeletedFile
    } else {
        eprintln!(
            "[mement0 diff] skipping deleted special file (FIFO/socket/device): {}",
            rel.display()
        );
        return;
    };
    changes.push(SandboxChange {
        kind,
        rel_path: rel,
        lower_path,
        upper_path,
        lower_meta,
        upper_meta: None,
    });
}

/// Inspect an overlayfs `upperdir` against `lowerdir` without following symlinks.
pub fn analyze_overlay_changes(lower_root: &Path, upper_root: &Path) -> Result<SandboxDiff> {
    let mut changes = Vec::new();
    if fs::symlink_metadata(upper_root).is_ok() {
        walk_upper(lower_root, upper_root, Path::new(""), &mut changes)?;
    }
    // Sort deterministically by relative path
    changes.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(SandboxDiff {
        lower_root: lower_root.to_path_buf(),
        upper_root: upper_root.to_path_buf(),
        changes,
    })
}

fn walk_upper(
    lower_root: &Path,
    upper_root: &Path,
    rel_dir: &Path,
    changes: &mut Vec<SandboxChange>,
) -> Result<()> {
    let cur_upper = upper_root.join(rel_dir);
    let (entries, _perm_guard) = read_dir_with_perm_fallback(&cur_upper)?;

    for entry in entries {
        let name = entry.file_name();
        let name_bytes = name.as_bytes();

        // Skip internal AUFS/fuse-overlayfs metadata markers (e.g. .wh..wh..opq, .wh..wh.plnk)
        if name_bytes.starts_with(b".wh..wh.") {
            continue;
        }

        // Detect fuse-overlayfs whiteout files (`.wh.<name>`)
        if let Some(target_bytes) = name_bytes.strip_prefix(b".wh.") {
            if target_bytes.is_empty() {
                continue;
            }
            let target_name = OsStr::from_bytes(target_bytes);
            let target_rel = if rel_dir.as_os_str().is_empty() {
                PathBuf::from(target_name)
            } else {
                rel_dir.join(target_name)
            };
            let upper_path = cur_upper.join(&name);
            let lower_path = lower_root.join(&target_rel);
            record_whiteout(target_rel, lower_path, upper_path, changes);
            continue;
        }

        let rel = if rel_dir.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_dir.join(&name)
        };
        let upper_path = upper_root.join(&rel);
        let lower_path = lower_root.join(&rel);

        let u_raw_meta = fs::symlink_metadata(&upper_path)
            .with_context(|| format!("lstat {}", upper_path.display()))?;
        let l_raw_meta = fs::symlink_metadata(&lower_path).ok();

        // 1. OverlayFS kernel whiteout: character device 0:0
        if is_overlay_whiteout(&u_raw_meta) {
            record_whiteout(rel, lower_path, upper_path, changes);
            continue;
        }

        let upper_meta = FileMeta::from_symlink_metadata(&upper_path, &u_raw_meta)?;
        let lower_meta = l_raw_meta
            .as_ref()
            .and_then(|lm| FileMeta::from_symlink_metadata(&lower_path, lm).ok());

        // 2. Directory in upperdir
        if u_raw_meta.file_type().is_dir() {
            let opaque = is_opaque_dir(&upper_path);
            if opaque
                && l_raw_meta
                    .as_ref()
                    .map(|m| m.file_type().is_dir())
                    .unwrap_or(false)
            {
                changes.push(SandboxChange {
                    kind: ChangeKind::OpaqueReplacedDir,
                    rel_path: rel.clone(),
                    lower_path: lower_path.clone(),
                    upper_path: upper_path.clone(),
                    lower_meta: lower_meta.clone(),
                    upper_meta: Some(upper_meta.clone()),
                });
                // Any files created inside the opaque dir are new relative to empty replaced dir
                walk_created_subtree(lower_root, upper_root, &rel, changes)?;
                continue;
            }

            if l_raw_meta.is_none() {
                changes.push(SandboxChange {
                    kind: ChangeKind::CreatedDir,
                    rel_path: rel.clone(),
                    lower_path: lower_path.clone(),
                    upper_path: upper_path.clone(),
                    lower_meta: None,
                    upper_meta: Some(upper_meta),
                });
                walk_created_subtree(lower_root, upper_root, &rel, changes)?;
                continue;
            } else if let Some(ref lm_raw) = l_raw_meta {
                if !lm_raw.file_type().is_dir() {
                    // Replaced a file/symlink/special file with a real directory.
                    // CRITICAL: do NOT descend into walk_upper (which would traverse through a lower symlink-to-dir).
                    changes.push(SandboxChange {
                        kind: ChangeKind::OpaqueReplacedDir,
                        rel_path: rel.clone(),
                        lower_path: lower_path.clone(),
                        upper_path: upper_path.clone(),
                        lower_meta,
                        upper_meta: Some(upper_meta),
                    });
                    walk_created_subtree(lower_root, upper_root, &rel, changes)?;
                    continue;
                } else if let Some(ref lm) = lower_meta {
                    if lm.mode != upper_meta.mode {
                        // Directory copied up with a permission change
                        changes.push(SandboxChange {
                            kind: ChangeKind::ChmodOnly,
                            rel_path: rel.clone(),
                            lower_path: lower_path.clone(),
                            upper_path: upper_path.clone(),
                            lower_meta: Some(lm.clone()),
                            upper_meta: Some(upper_meta),
                        });
                    }
                }
                // Otherwise: unchanged ancestor copy-up dir; recurse into children without emitting noise!
            }

            walk_upper(lower_root, upper_root, &rel, changes)?;
            continue;
        }

        // 3. Symlink in upperdir
        if u_raw_meta.file_type().is_symlink() {
            let kind = match &lower_meta {
                None => ChangeKind::CreatedSymlink,
                Some(lm) => {
                    if l_raw_meta
                        .as_ref()
                        .map(|m| m.file_type().is_symlink())
                        .unwrap_or(false)
                        && lm.symlink_target == upper_meta.symlink_target
                    {
                        continue; // No-op
                    }
                    ChangeKind::ModifiedSymlink
                }
            };
            changes.push(SandboxChange {
                kind,
                rel_path: rel,
                lower_path,
                upper_path,
                lower_meta,
                upper_meta: Some(upper_meta),
            });
            continue;
        }

        // 4. Regular file in upperdir
        if u_raw_meta.file_type().is_file() {
            match (&l_raw_meta, &lower_meta) {
                (None, _) => {
                    changes.push(SandboxChange {
                        kind: ChangeKind::CreatedFile,
                        rel_path: rel,
                        lower_path,
                        upper_path,
                        lower_meta: None,
                        upper_meta: Some(upper_meta),
                    });
                }
                (Some(lm_raw), _) if !lm_raw.file_type().is_file() => {
                    // Lower entry is a dir, symlink, or special file (FIFO/socket/device):
                    // NEVER open/hash lower_path!
                    changes.push(SandboxChange {
                        kind: ChangeKind::ModifiedFile,
                        rel_path: rel,
                        lower_path,
                        upper_path,
                        lower_meta,
                        upper_meta: Some(upper_meta),
                    });
                }
                (Some(_), Some(lm)) => {
                    // Compare content hash to distinguish real edit from chmod-only or no-op copy-up
                    let content_same = if lm.size == upper_meta.size {
                        match (hash_file(&lower_path), hash_file(&upper_path)) {
                            (Ok((h1, _)), Ok((h2, _))) => h1 == h2,
                            _ => false,
                        }
                    } else {
                        false
                    };

                    if !content_same {
                        changes.push(SandboxChange {
                            kind: ChangeKind::ModifiedFile,
                            rel_path: rel,
                            lower_path,
                            upper_path,
                            lower_meta,
                            upper_meta: Some(upper_meta),
                        });
                    } else if lm.mode != upper_meta.mode {
                        changes.push(SandboxChange {
                            kind: ChangeKind::ChmodOnly,
                            rel_path: rel,
                            lower_path,
                            upper_path,
                            lower_meta,
                            upper_meta: Some(upper_meta),
                        });
                    }
                }
                (Some(_), None) => {
                    changes.push(SandboxChange {
                        kind: ChangeKind::ModifiedFile,
                        rel_path: rel,
                        lower_path,
                        upper_path,
                        lower_meta: None,
                        upper_meta: Some(upper_meta),
                    });
                }
            }
            continue;
        }

        // 5. Special file in upperdir (FIFO, socket, block/char device)
        eprintln!(
            "[mement0 diff] skipping unsupported special file (FIFO/socket/device): {}",
            rel.display()
        );
    }

    Ok(())
}

fn walk_created_subtree(
    lower_root: &Path,
    upper_root: &Path,
    rel_dir: &Path,
    changes: &mut Vec<SandboxChange>,
) -> Result<()> {
    let cur = upper_root.join(rel_dir);
    let (entries, _perm_guard) = read_dir_with_perm_fallback(&cur)?;
    for entry in entries {
        let name = entry.file_name();
        if name.as_bytes().starts_with(b".wh.") {
            continue;
        }
        let rel = rel_dir.join(&name);
        let upper_path = upper_root.join(&rel);
        let lower_path = lower_root.join(&rel);
        let raw_meta = fs::symlink_metadata(&upper_path)
            .with_context(|| format!("lstat {}", upper_path.display()))?;
        if is_overlay_whiteout(&raw_meta) {
            continue;
        }
        let upper_meta = FileMeta::from_symlink_metadata(&upper_path, &raw_meta)?;
        if raw_meta.file_type().is_dir() {
            changes.push(SandboxChange {
                kind: ChangeKind::CreatedDir,
                rel_path: rel.clone(),
                lower_path,
                upper_path,
                lower_meta: None,
                upper_meta: Some(upper_meta),
            });
            walk_created_subtree(lower_root, upper_root, &rel, changes)?;
        } else if raw_meta.file_type().is_symlink() {
            changes.push(SandboxChange {
                kind: ChangeKind::CreatedSymlink,
                rel_path: rel,
                lower_path,
                upper_path,
                lower_meta: None,
                upper_meta: Some(upper_meta),
            });
        } else if raw_meta.file_type().is_file() {
            changes.push(SandboxChange {
                kind: ChangeKind::CreatedFile,
                rel_path: rel,
                lower_path,
                upper_path,
                lower_meta: None,
                upper_meta: Some(upper_meta),
            });
        } else {
            eprintln!(
                "[mement0 diff] skipping unsupported special file (FIFO/socket/device): {}",
                rel.display()
            );
        }
    }
    Ok(())
}

pub fn is_overlay_whiteout(meta: &fs::Metadata) -> bool {
    (meta.mode() & libc::S_IFMT) == libc::S_IFCHR && meta.rdev() == 0
}

pub fn is_opaque_dir(path: &Path) -> bool {
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        for attr in [
            "user.overlay.opaque",
            "trusted.overlay.opaque",
            "user.fuseoverlayfs.opaque",
        ] {
            let c_attr = CString::new(attr).unwrap();
            let mut buf = [0u8; 8];
            let len = unsafe {
                libc::lgetxattr(
                    c_path.as_ptr(),
                    c_attr.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if len > 0 && &buf[..len as usize] == b"y" {
                return true;
            }
        }
    }

    // Also detect fuse-overlayfs/OCI opaque marker `.wh..wh..opq`
    let marker = path.join(".wh..wh..opq");
    match fs::symlink_metadata(&marker) {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            if let Ok(meta) = fs::symlink_metadata(path) {
                if meta.file_type().is_dir() {
                    let orig_mode = meta.mode() & 0o7777;
                    if fs::set_permissions(path, fs::Permissions::from_mode(orig_mode | 0o500))
                        .is_ok()
                    {
                        let _guard = DirPermGuard {
                            path: path.to_path_buf(),
                            orig_mode,
                        };
                        return fs::symlink_metadata(&marker).is_ok();
                    }
                }
            }
            false
        }
        Err(_) => false,
    }
}

pub fn format_change_summary(diff: &SandboxDiff, color: bool) -> String {
    if diff.changes.is_empty() {
        return "No filesystem changes detected.".to_string();
    }

    let mut created = 0usize;
    let mut modified = 0usize;
    let mut deleted = 0usize;
    let mut lines = Vec::new();

    for c in &diff.changes {
        let (ansi, reset) = if color {
            match c.kind {
                ChangeKind::CreatedFile | ChangeKind::CreatedDir | ChangeKind::CreatedSymlink => {
                    ("\x1b[32m", "\x1b[0m")
                }
                ChangeKind::DeletedFile | ChangeKind::DeletedDir | ChangeKind::DeletedSymlink => {
                    ("\x1b[31m", "\x1b[0m")
                }
                _ => ("\x1b[33m", "\x1b[0m"),
            }
        } else {
            ("", "")
        };

        match c.kind {
            ChangeKind::CreatedFile | ChangeKind::CreatedDir | ChangeKind::CreatedSymlink => {
                created += 1;
            }
            ChangeKind::DeletedFile | ChangeKind::DeletedDir | ChangeKind::DeletedSymlink => {
                deleted += 1;
            }
            _ => modified += 1,
        }

        let extra = match c.kind {
            ChangeKind::CreatedFile => c
                .upper_meta
                .as_ref()
                .map(|m| format!(" ({})", format_bytes(m.size)))
                .unwrap_or_default(),
            ChangeKind::ModifiedFile => {
                let s1 = c.lower_meta.as_ref().map(|m| m.size).unwrap_or(0);
                let s2 = c.upper_meta.as_ref().map(|m| m.size).unwrap_or(0);
                format!(" ({} -> {})", format_bytes(s1), format_bytes(s2))
            }
            ChangeKind::ChmodOnly => {
                let m1 = c.lower_meta.as_ref().map(|m| m.mode).unwrap_or(0);
                let m2 = c.upper_meta.as_ref().map(|m| m.mode).unwrap_or(0);
                format!(" ({:o} -> {:o})", m1, m2)
            }
            ChangeKind::CreatedSymlink | ChangeKind::ModifiedSymlink => c
                .upper_meta
                .as_ref()
                .and_then(|m| m.symlink_target.as_ref())
                .map(|t| format!(" -> {}", t))
                .unwrap_or_default(),
            _ => String::new(),
        };

        lines.push(format!(
            "  {}{:<2} {:<12} {}{}{}",
            ansi,
            c.kind.symbol(),
            c.kind.label(),
            c.rel_path.display(),
            extra,
            reset
        ));
    }

    let header = format!(
        "Summary ({}): +{} created, ~{} modified, -{} deleted",
        diff.lower_root.display(),
        created,
        modified,
        deleted
    );
    format!("{}\n{}", header, lines.join("\n"))
}

pub fn format_unified_diff(diff: &SandboxDiff, max_file_bytes: u64, color: bool) -> Result<String> {
    let mut out = String::new();
    let is_regular_no_follow = |p: &Path| {
        fs::symlink_metadata(p)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    };

    for c in &diff.changes {
        match c.kind {
            ChangeKind::ModifiedFile | ChangeKind::CreatedFile | ChangeKind::DeletedFile => {
                let old_bytes =
                    if c.kind != ChangeKind::CreatedFile && is_regular_no_follow(&c.lower_path) {
                        read_capped(&c.lower_path, max_file_bytes)?
                    } else {
                        Some(Vec::new())
                    };
                let new_bytes =
                    if c.kind != ChangeKind::DeletedFile && is_regular_no_follow(&c.upper_path) {
                        read_capped(&c.upper_path, max_file_bytes)?
                    } else {
                        Some(Vec::new())
                    };

                let (Some(old_b), Some(new_b)) = (old_bytes, new_bytes) else {
                    out.push_str(&format!(
                        "\n--- {}\n(skipped diff: file exceeds {})\n",
                        c.rel_path.display(),
                        format_bytes(max_file_bytes)
                    ));
                    continue;
                };

                if is_binary(&old_b) || is_binary(&new_b) {
                    out.push_str(&format!(
                        "\n--- a/{0}\n+++ b/{0}\n[binary file: {1} -> {2}]\n",
                        c.rel_path.display(),
                        format_bytes(old_b.len() as u64),
                        format_bytes(new_b.len() as u64)
                    ));
                    continue;
                }

                let old_s = String::from_utf8_lossy(&old_b);
                let new_s = String::from_utf8_lossy(&new_b);
                let text_diff = TextDiff::from_lines(old_s.as_ref(), new_s.as_ref());

                if color {
                    out.push_str(&format!(
                        "\n\x1b[1m--- a/{0}\n+++ b/{0}\x1b[0m\n",
                        c.rel_path.display()
                    ));
                } else {
                    out.push_str(&format!("\n--- a/{0}\n+++ b/{0}\n", c.rel_path.display()));
                }

                for group in text_diff.grouped_ops(3) {
                    if let (Some(first), Some(last)) = (group.first(), group.last()) {
                        let old_start = first.old_range().start + 1;
                        let old_len = last.old_range().end - first.old_range().start;
                        let new_start = first.new_range().start + 1;
                        let new_len = last.new_range().end - first.new_range().start;
                        if color {
                            out.push_str(&format!(
                                "\x1b[36m@@ -{},{} +{},{} @@\x1b[0m\n",
                                old_start, old_len, new_start, new_len
                            ));
                        } else {
                            out.push_str(&format!(
                                "@@ -{},{} +{},{} @@\n",
                                old_start, old_len, new_start, new_len
                            ));
                        }
                    }
                    for op in group {
                        for change in text_diff.iter_changes(&op) {
                            let (sign, ansi) = match change.tag() {
                                ChangeTag::Delete => ("-", "\x1b[31m"),
                                ChangeTag::Insert => ("+", "\x1b[32m"),
                                ChangeTag::Equal => (" ", ""),
                            };
                            if color && !ansi.is_empty() {
                                out.push_str(ansi);
                                out.push_str(sign);
                                out.push_str(change.value());
                                if !change.value().ends_with('\n') {
                                    out.push('\n');
                                }
                                out.push_str("\x1b[0m");
                            } else {
                                out.push_str(sign);
                                out.push_str(change.value());
                                if !change.value().ends_with('\n') {
                                    out.push('\n');
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

pub(crate) fn read_capped(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if !meta.file_type().is_file() {
        bail!("refusing to read non-regular file {}", path.display());
    }
    if meta.len() > max_bytes {
        return Ok(None);
    }
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let fd_meta = f.metadata()?;
    if !fd_meta.file_type().is_file() {
        bail!("refusing to read non-regular file {}", path.display());
    }
    let cap = (meta.len().min(max_bytes) as usize).min(64 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let limit = max_bytes.saturating_add(1);
    f.take(limit).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Ok(None);
    }
    Ok(Some(buf))
}

pub fn is_binary(data: &[u8]) -> bool {
    let check_len = data.len().min(8192);
    data[..check_len].contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn fuse_whiteout_and_opaque_markers_detected() {
        let tmp = tempfile::tempdir().unwrap();
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(lower.join("sub")).unwrap();
        fs::create_dir_all(lower.join("replaced")).unwrap();
        fs::write(lower.join("victim.txt"), "bye").unwrap();
        fs::write(lower.join("sub/old.txt"), "old").unwrap();
        fs::write(lower.join("replaced/legacy.txt"), "legacy").unwrap();
        symlink("target", lower.join("oldlink")).unwrap();

        fs::create_dir_all(upper.join("replaced")).unwrap();
        // fuse-overlayfs whiteouts
        fs::write(upper.join(".wh.victim.txt"), "").unwrap();
        fs::write(upper.join(".wh.sub"), "").unwrap();
        fs::write(upper.join(".wh.oldlink"), "").unwrap();
        // internal metadata file must be ignored
        fs::write(upper.join(".wh..wh.plnk"), "").unwrap();
        // opaque dir marker + new file inside replaced dir
        fs::write(upper.join("replaced/.wh..wh..opq"), "").unwrap();
        fs::write(upper.join("replaced/fresh.txt"), "new").unwrap();

        let diff = analyze_overlay_changes(&lower, &upper).unwrap();
        let kinds: Vec<(String, ChangeKind)> = diff
            .changes
            .iter()
            .map(|c| (c.rel_path.to_string_lossy().into_owned(), c.kind))
            .collect();

        assert!(kinds.contains(&("victim.txt".into(), ChangeKind::DeletedFile)));
        assert!(kinds.contains(&("sub".into(), ChangeKind::DeletedDir)));
        assert!(kinds.contains(&("oldlink".into(), ChangeKind::DeletedSymlink)));
        assert!(kinds.contains(&("replaced".into(), ChangeKind::OpaqueReplacedDir)));
        assert!(kinds.contains(&("replaced/fresh.txt".into(), ChangeKind::CreatedFile)));
        // Ensure internal metadata files were not emitted
        assert!(!kinds.iter().any(|(p, _)| p.contains(".wh.")));
    }

    #[test]
    fn lower_symlink_to_dir_replaced_by_real_dir_does_not_traverse_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tmp.path().join("outside");
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "outside-secret").unwrap();
        fs::create_dir_all(&lower).unwrap();
        symlink(&outside, lower.join("linkdir")).unwrap();

        fs::create_dir_all(upper.join("linkdir")).unwrap();
        fs::write(upper.join("linkdir/secret.txt"), "new-inside").unwrap();

        let diff = analyze_overlay_changes(&lower, &upper).unwrap();
        let replaced = diff
            .changes
            .iter()
            .find(|c| c.rel_path == Path::new("linkdir"))
            .unwrap();
        assert_eq!(replaced.kind, ChangeKind::OpaqueReplacedDir);

        // Child must be CreatedFile (with lower_meta == None), NOT ModifiedFile against outside/secret.txt!
        let child = diff
            .changes
            .iter()
            .find(|c| c.rel_path == Path::new("linkdir/secret.txt"))
            .unwrap();
        assert_eq!(child.kind, ChangeKind::CreatedFile);
        assert!(child.lower_meta.is_none());
    }

    #[test]
    fn read_capped_refuses_symlinks_and_enforces_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real.txt");
        let link = tmp.path().join("link.txt");
        fs::write(&real, "0123456789").unwrap();
        symlink(&real, &link).unwrap();

        // Must refuse symlinks
        assert!(read_capped(&link, 1024).is_err());

        // Regular file within cap
        assert_eq!(read_capped(&real, 10).unwrap().unwrap(), b"0123456789");

        // Regular file exceeding cap returns Ok(None)
        assert!(read_capped(&real, 5).unwrap().is_none());
    }

    #[test]
    fn unreadable_upper_dir_is_traversed_and_restored() {
        let tmp = tempfile::tempdir().unwrap();
        let lower = tmp.path().join("lower");
        let upper = tmp.path().join("upper");
        fs::create_dir_all(&lower).unwrap();
        fs::create_dir_all(upper.join("locked")).unwrap();
        fs::write(upper.join("locked/f.txt"), "hi").unwrap();
        fs::set_permissions(upper.join("locked"), fs::Permissions::from_mode(0o000)).unwrap();

        let diff = analyze_overlay_changes(&lower, &upper).unwrap();
        assert!(diff
            .changes
            .iter()
            .any(|c| c.rel_path == Path::new("locked/f.txt") && c.kind == ChangeKind::CreatedFile));

        // Restore permissions so tempdir cleans up cleanly
        let mode_after = fs::symlink_metadata(upper.join("locked")).unwrap().mode() & 0o7777;
        assert_eq!(mode_after, 0o000);
        fs::set_permissions(upper.join("locked"), fs::Permissions::from_mode(0o700)).unwrap();
    }
}
