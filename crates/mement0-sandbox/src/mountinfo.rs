use anyhow::{bail, Result};
use mement0_core::Config;
use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct MountEntry {
    pub mount_point: PathBuf,
    pub fs_type: String,
    pub options: String,
}

pub fn parse_mountinfo() -> Result<Vec<MountEntry>> {
    let text = fs::read_to_string("/proc/self/mountinfo")?;
    let mut entries = Vec::new();
    for line in text.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let left_parts: Vec<&str> = left.split(' ').collect();
        let right_parts: Vec<&str> = right.split(' ').collect();
        if left_parts.len() < 5 || right_parts.is_empty() {
            continue;
        }
        let mount_point = PathBuf::from(unescape_mount_path(left_parts[4]));
        let fs_type = right_parts[0].to_string();
        let options = right_parts.get(2).copied().unwrap_or("").to_string();
        entries.push(MountEntry {
            mount_point,
            fs_type,
            options,
        });
    }
    Ok(entries)
}

pub fn find_mount_for_path<'a>(entries: &'a [MountEntry], path: &Path) -> Option<&'a MountEntry> {
    entries
        .iter()
        .filter(|m| path.starts_with(&m.mount_point))
        .max_by_key(|m| m.mount_point.as_os_str().len())
}

pub fn is_overlay_incompatible_fs(fs_type: &str) -> bool {
    fs_type.starts_with("fuse.")
        || matches!(
            fs_type,
            "nfs" | "nfs4" | "fuse" | "fuseblk" | "cifs" | "smb3" | "ecryptfs"
        )
}

/// Returns true if `path` currently appears to be an active mount point
/// (either listed in `/proc/self/mountinfo` or on a different device than its parent).
pub fn is_path_mounted(path: &Path) -> bool {
    let canon = fs::canonicalize(path).ok();
    if let Ok(entries) = parse_mountinfo() {
        for entry in &entries {
            if entry.mount_point == path {
                return true;
            }
            if let Some(ref c) = canon {
                if &entry.mount_point == c {
                    return true;
                }
            }
        }
    }
    if let (Ok(meta), Some(parent)) = (fs::symlink_metadata(path), path.parent()) {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if meta.dev() != pmeta.dev() {
                return true;
            }
        }
    }
    false
}

fn verify_private_dir(path: &Path, expected_uid: u32) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    !meta.file_type().is_symlink()
        && meta.file_type().is_dir()
        && meta.uid() == expected_uid
        && (meta.mode() & 0o077) == 0
}

fn paths_overlap(a: &Path, b: &Path) -> bool {
    if a.starts_with(b) || b.starts_with(a) {
        return true;
    }
    if let (Ok(ca), Ok(cb)) = (fs::canonicalize(a), fs::canonicalize(b)) {
        if ca.starts_with(&cb) || cb.starts_with(&ca) {
            return true;
        }
    }
    false
}

enum ScratchCandidate {
    Existing(PathBuf),
    Temp(tempfile::TempDir),
}

impl ScratchCandidate {
    fn persist(self) -> PathBuf {
        match self {
            ScratchCandidate::Existing(p) => p,
            ScratchCandidate::Temp(td) => td.keep(),
        }
    }
}

/// Choose a scratch directory base that is NOT nested inside `lower_root`
/// (and does not contain `lower_root`), is strictly private (`0700`, owned by euid,
/// not a symlink), and prefers a filesystem supporting `user.*` xattrs for
/// unprivileged overlayfs `userxattr`.
pub fn choose_scratch_base(cfg: &Config, lower_root: &Path) -> Result<PathBuf> {
    let _ = cfg.ensure_dirs();
    let uid = unsafe { libc::geteuid() };

    let mut fallback_without_xattr: Option<ScratchCandidate> = None;

    // 1. Try user-private cache/runtime scratch directories first
    let private_candidates = [
        cfg.cache_dir().join("scratch"),
        cfg.runtime_dir().join("scratch"),
    ];

    for cand in private_candidates {
        if paths_overlap(&cand, lower_root) {
            continue;
        }
        if fs::symlink_metadata(&cand).is_err() {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            if builder.create(&cand).is_err() {
                continue;
            }
        }
        if !verify_private_dir(&cand, uid) || paths_overlap(&cand, lower_root) {
            continue;
        }
        if supports_user_xattr(&cand) {
            return Ok(cand);
        }
        if fallback_without_xattr.is_none() {
            fallback_without_xattr = Some(ScratchCandidate::Existing(cand));
        }
    }

    // 2. Fall back to unpredictable 0700 temp directories in /var/tmp and /tmp
    //    (NEVER predictable /var/tmp/mement0-{uid} or /tmp/mement0-{uid})
    for parent in [Path::new("/var/tmp"), Path::new("/tmp")] {
        let Ok(td) = tempfile::Builder::new()
            .prefix("mement0-scratch-")
            .tempdir_in(parent)
        else {
            continue;
        };
        if !verify_private_dir(td.path(), uid) || paths_overlap(td.path(), lower_root) {
            continue;
        }
        if supports_user_xattr(td.path()) {
            return Ok(td.keep());
        }
        if fallback_without_xattr.is_none() {
            fallback_without_xattr = Some(ScratchCandidate::Temp(td));
        }
    }

    if let Some(fallback) = fallback_without_xattr {
        return Ok(fallback.persist());
    }

    bail!(
        "no safe, non-overlapping scratch directory available for overlay root {}",
        lower_root.display()
    );
}

pub fn supports_user_xattr(dir: &Path) -> bool {
    let Ok(probe) = tempfile::NamedTempFile::new_in(dir) else {
        return false;
    };
    let c_name = CString::new("user.mement0.test").unwrap();
    let ok = unsafe {
        libc::fsetxattr(
            probe.as_file().as_raw_fd(),
            c_name.as_ptr(),
            b"1".as_ptr() as *const libc::c_void,
            1,
            0,
        ) == 0
    };
    drop(probe);
    ok
}

pub(crate) fn unescape_mount_path(raw: &str) -> OsString {
    let mut out = Vec::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let oct_bytes = &bytes[i + 1..i + 4];
            if oct_bytes.iter().all(|b| (b'0'..=b'7').contains(b)) {
                if let Ok(oct) = std::str::from_utf8(oct_bytes) {
                    if let Ok(val) = u8::from_str_radix(oct, 8) {
                        out.push(val);
                        i += 4;
                        continue;
                    }
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    OsString::from_vec(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn unescape_mount_path_preserves_utf8_and_spaces() {
        // "/mnt/café dir" where 'é' is UTF-8 0xC3 0xA9 (\303\251) and space is \040
        let raw = r"/mnt/caf\303\251\040dir";
        let decoded = unescape_mount_path(raw);
        assert_eq!(decoded.to_str().unwrap(), "/mnt/café dir");

        // Non-UTF-8 raw byte \377 should survive intact in OsString
        let raw_non_utf8 = r"/mnt/bin\377name";
        let decoded_bytes = unescape_mount_path(raw_non_utf8);
        assert_eq!(decoded_bytes.as_bytes(), b"/mnt/bin\xffname");
    }

    #[test]
    fn fuse_subtypes_are_overlay_incompatible() {
        assert!(is_overlay_incompatible_fs("fuse.sshfs"));
        assert!(is_overlay_incompatible_fs("fuse.s3fs"));
        assert!(is_overlay_incompatible_fs("fuse.encfs"));
        assert!(is_overlay_incompatible_fs("fuse.rclone"));
        assert!(is_overlay_incompatible_fs("fuse"));
        assert!(is_overlay_incompatible_fs("fuseblk"));
        assert!(!is_overlay_incompatible_fs("ext4"));
        assert!(!is_overlay_incompatible_fs("btrfs"));
        assert!(!is_overlay_incompatible_fs("tmpfs"));
    }

    #[test]
    fn choose_scratch_base_rejects_overlap_and_symlink_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_home = tmp.path().join("home");
        fs::create_dir_all(&fake_home).unwrap();

        let mut cfg = Config::default();
        // Even if lower_root is "/", choose_scratch_base must refuse overlapping fallback
        let res = choose_scratch_base(&cfg, Path::new("/"));
        assert!(res.is_err());

        // Normal workspace inside temp dir succeeds and is private (0700)
        cfg.storage.data_dir = Some(tmp.path().join("data"));
        let workspace = tmp.path().join("ws");
        fs::create_dir_all(&workspace).unwrap();
        let base = choose_scratch_base(&cfg, &workspace).unwrap();
        assert!(!paths_overlap(&base, &workspace));
        let uid = unsafe { libc::geteuid() };
        assert!(verify_private_dir(&base, uid));
        // Clean up if a mement0-scratch-* tempdir was created
        if base
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.starts_with("mement0-scratch-"))
            .unwrap_or(false)
        {
            let _ = fs::remove_dir_all(&base);
        }
    }
}
