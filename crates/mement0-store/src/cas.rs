use anyhow::{bail, Context, Result};
use mement0_core::doctor::try_reflink;
use mement0_core::{BlobCodec, FileMeta};
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub const DEFAULT_MAX_BLOB_DECOMPRESS_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB

#[derive(Debug, Clone)]
pub struct StoredBlob {
    pub hash: String,
    pub size_uncompressed: u64,
    pub size_stored: u64,
    pub codec: BlobCodec,
    pub deduplicated: bool,
}

#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

struct TempPathGuard(Option<PathBuf>);

impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_ref().expect("temp path active")
    }

    fn disarm(&mut self) -> PathBuf {
        self.0.take().expect("temp path active")
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn validate_blob_hash(hash: &str) -> Result<()> {
    if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("invalid CAS blob hash: expected 64 lowercase hex characters");
    }
    Ok(())
}

fn codec_ext(codec: BlobCodec) -> &'static str {
    match codec {
        BlobCodec::Zstd => "zst",
        BlobCodec::RawReflink => "raw",
    }
}

fn open_0600_new(path: &Path, read: bool) -> std::io::Result<File> {
    OpenOptions::new()
        .read(read)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

fn ensure_dir_0700(dir: &Path) -> Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating CAS directory {}", dir.display()))?;
    let meta = fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting CAS directory {}", dir.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        bail!("CAS directory {} is not a real directory", dir.display());
    }
    if (meta.permissions().mode() & 0o7777) != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("setting 0700 permissions on {}", dir.display()))?;
    }
    Ok(())
}

pub fn hash_bytes(data: &[u8]) -> String {
    blake3::hash(data).to_hex().to_string()
}

pub fn hash_file(path: &Path) -> Result<(String, u64)> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    hash_reader(&mut file)
}

fn hash_reader<R: Read>(reader: &mut R) -> Result<(String, u64)> {
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hasher.finalize().to_hex().to_string(), total))
}

impl CasStore {
    pub fn new(root: PathBuf) -> Result<Self> {
        ensure_dir_0700(&root)?;
        Ok(Self { root })
    }

    pub fn blob_path(&self, hash: &str) -> Result<PathBuf> {
        validate_blob_hash(hash)?;
        Ok(self.root.join(&hash[0..2]).join(&hash[2..4]).join(hash))
    }

    fn blob_path_for_codec(&self, hash: &str, codec: BlobCodec) -> Result<PathBuf> {
        validate_blob_hash(hash)?;
        Ok(self.root.join(&hash[0..2]).join(&hash[2..4]).join(format!(
            "{}.{}",
            hash,
            codec_ext(codec)
        )))
    }

    fn ensure_shard_dirs(&self, hash: &str) -> Result<PathBuf> {
        validate_blob_hash(hash)?;
        let h1 = self.root.join(&hash[0..2]);
        ensure_dir_0700(&h1)?;
        let h2 = h1.join(&hash[2..4]);
        ensure_dir_0700(&h2)?;
        Ok(h2)
    }

    fn find_existing_blob(&self, hash: &str) -> Result<Option<(PathBuf, BlobCodec, u64)>> {
        for codec in [BlobCodec::Zstd, BlobCodec::RawReflink] {
            let p = self.blob_path_for_codec(hash, codec)?;
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_file() {
                    return Ok(Some((p, codec, meta.len())));
                }
            }
        }
        Ok(None)
    }

    fn resolve_existing_blob_path(&self, hash: &str, codec: BlobCodec) -> Result<PathBuf> {
        let primary = self.blob_path_for_codec(hash, codec)?;
        if fs::symlink_metadata(&primary).is_ok() {
            return Ok(primary);
        }
        // Backward compatibility with legacy `<hash>` blobs without codec extension
        let legacy = self.blob_path(hash)?;
        if fs::symlink_metadata(&legacy).is_ok() {
            return Ok(legacy);
        }
        Ok(primary)
    }

    fn commit_temp_blob(
        &self,
        tmp: &mut TempPathGuard,
        hash: &str,
        codec: BlobCodec,
    ) -> Result<(BlobCodec, u64, bool)> {
        let dst = self.blob_path_for_codec(hash, codec)?;
        match fs::hard_link(tmp.path(), &dst) {
            Ok(()) => {
                let len = fs::symlink_metadata(&dst)?.len();
                Ok((codec, len, false))
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if let Some((_, existing_codec, existing_len)) = self.find_existing_blob(hash)? {
                    return Ok((existing_codec, existing_len, true));
                }
                let len = fs::symlink_metadata(&dst)?.len();
                Ok((codec, len, true))
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EPERM)
                ) =>
            {
                if let Some((_, existing_codec, existing_len)) = self.find_existing_blob(hash)? {
                    return Ok((existing_codec, existing_len, true));
                }
                let tmp_path = tmp.disarm();
                if let Err(re) = fs::rename(&tmp_path, &dst) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(re.into());
                }
                let len = fs::symlink_metadata(&dst)?.len();
                Ok((codec, len, false))
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn store_bytes(&self, data: &[u8]) -> Result<StoredBlob> {
        let hash = hash_bytes(data);
        let size_uncompressed = data.len() as u64;
        let parent = self.ensure_shard_dirs(&hash)?;
        if let Some((_, codec, size_stored)) = self.find_existing_blob(&hash)? {
            return Ok(StoredBlob {
                hash,
                size_uncompressed,
                size_stored,
                codec,
                deduplicated: true,
            });
        }

        let compressed = zstd::bulk::compress(data, 3)?;
        let mut tmp =
            TempPathGuard::new(parent.join(format!(".{}.tmp.{}", hash, mement0_core::new_id())));
        {
            let mut f = open_0600_new(tmp.path(), false)?;
            f.write_all(&compressed)?;
            f.sync_all()?;
        }

        let (codec, size_stored, deduplicated) =
            self.commit_temp_blob(&mut tmp, &hash, BlobCodec::Zstd)?;

        Ok(StoredBlob {
            hash,
            size_uncompressed,
            size_stored,
            codec,
            deduplicated,
        })
    }

    pub fn store_file(&self, src_path: &Path) -> Result<StoredBlob> {
        // Single-open with O_NOFOLLOW | O_NONBLOCK to prevent TOCTOU, symlink, and FIFO DoS
        let mut src_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(src_path)
            .with_context(|| format!("opening {}", src_path.display()))?;

        let src_meta = src_file
            .metadata()
            .with_context(|| format!("fstat {}", src_path.display()))?;
        if !src_meta.file_type().is_file() {
            bail!("refusing to store non-regular file {}", src_path.display());
        }

        // Clear O_NONBLOCK now that we verified S_ISREG
        let fd = src_file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error()).context("fcntl(F_GETFL)");
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error()).context("fcntl(F_SETFL)");
        }

        // Fast path: zero-copy FICLONE reflink on btrfs/xfs when >= 4 KiB
        if src_meta.len() >= 4096 {
            let mut tmp = TempPathGuard::new(
                self.root
                    .join(format!(".staging.{}", mement0_core::new_id())),
            );
            let mut dst_file = open_0600_new(tmp.path(), true)?;
            if try_reflink(&src_file, &dst_file) {
                dst_file.sync_all()?;
                dst_file.seek(SeekFrom::Start(0))?;
                // Hash the immutable 0600 temp clone to derive authoritative digest
                let (hash, size_uncompressed) = hash_reader(&mut dst_file)?;
                drop(dst_file);

                self.ensure_shard_dirs(&hash)?;
                if let Some((_, codec, size_stored)) = self.find_existing_blob(&hash)? {
                    return Ok(StoredBlob {
                        hash,
                        size_uncompressed,
                        size_stored,
                        codec,
                        deduplicated: true,
                    });
                }

                let (codec, size_stored, deduplicated) =
                    self.commit_temp_blob(&mut tmp, &hash, BlobCodec::RawReflink)?;
                return Ok(StoredBlob {
                    hash,
                    size_uncompressed,
                    size_stored,
                    codec,
                    deduplicated,
                });
            }
            drop(dst_file);
        }

        // Standard path: single-pass BLAKE3 hash + Zstd level 3 compression into 0600 staging file
        let mut tmp = TempPathGuard::new(
            self.root
                .join(format!(".staging.{}", mement0_core::new_id())),
        );
        let (hash, size_uncompressed) = {
            let out = open_0600_new(tmp.path(), false)?;
            let mut encoder = zstd::stream::write::Encoder::new(out, 3)?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = [0u8; 64 * 1024];
            let mut total = 0u64;
            loop {
                let n = src_file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                encoder.write_all(&buf[..n])?;
                total += n as u64;
            }
            let out = encoder.finish()?;
            out.sync_all()?;
            (hasher.finalize().to_hex().to_string(), total)
        };

        self.ensure_shard_dirs(&hash)?;
        if let Some((_, codec, size_stored)) = self.find_existing_blob(&hash)? {
            return Ok(StoredBlob {
                hash,
                size_uncompressed,
                size_stored,
                codec,
                deduplicated: true,
            });
        }

        let (codec, size_stored, deduplicated) =
            self.commit_temp_blob(&mut tmp, &hash, BlobCodec::Zstd)?;

        Ok(StoredBlob {
            hash,
            size_uncompressed,
            size_stored,
            codec,
            deduplicated,
        })
    }

    pub fn read_blob(&self, hash: &str, codec: BlobCodec) -> Result<Vec<u8>> {
        self.read_blob_capped(hash, codec, DEFAULT_MAX_BLOB_DECOMPRESS_BYTES)
    }

    pub fn read_blob_capped(
        &self,
        hash: &str,
        codec: BlobCodec,
        max_bytes: u64,
    ) -> Result<Vec<u8>> {
        validate_blob_hash(hash)?;
        let p = self.resolve_existing_blob_path(hash, codec)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&p)
            .with_context(|| format!("reading CAS blob {}", p.display()))?;

        let cap = max_bytes.saturating_add(1);
        let mut out = Vec::new();
        match codec {
            BlobCodec::RawReflink => {
                file.take(cap).read_to_end(&mut out)?;
            }
            BlobCodec::Zstd => {
                let decoder = zstd::stream::read::Decoder::new(file)?;
                decoder.take(cap).read_to_end(&mut out)?;
            }
        }
        if out.len() as u64 > max_bytes {
            bail!(
                "CAS blob {} exceeds maximum decompressed size ({} bytes)",
                hash,
                max_bytes
            );
        }
        let actual = hash_bytes(&out);
        if actual != hash {
            bail!(
                "CAS integrity mismatch for blob {}: expected {}, got {}",
                hash,
                hash,
                actual
            );
        }
        Ok(out)
    }

    pub fn restore_blob_to_path(
        &self,
        hash: &str,
        codec: BlobCodec,
        dst: &Path,
        meta: Option<&FileMeta>,
    ) -> Result<()> {
        validate_blob_hash(hash)?;
        let blob_p = self.resolve_existing_blob_path(hash, codec)?;
        let parent = dst
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let mut tmp =
            TempPathGuard::new(parent.join(format!(".mement0-restore-{}", mement0_core::new_id())));

        {
            let mut out = open_0600_new(tmp.path(), true)?;
            let src = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&blob_p)
                .with_context(|| format!("opening CAS blob {}", blob_p.display()))?;

            let mut hasher = blake3::Hasher::new();
            let mut buf = [0u8; 64 * 1024];

            match codec {
                BlobCodec::RawReflink => {
                    if try_reflink(&src, &out) {
                        out.seek(SeekFrom::Start(0))?;
                        loop {
                            let n = out.read(&mut buf)?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                        }
                    } else {
                        let mut reader = src;
                        loop {
                            let n = reader.read(&mut buf)?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                            out.write_all(&buf[..n])?;
                        }
                    }
                }
                BlobCodec::Zstd => {
                    let mut decoder = zstd::stream::read::Decoder::new(src)?;
                    let mut total = 0u64;
                    loop {
                        let n = decoder.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        total = total.saturating_add(n as u64);
                        if total > DEFAULT_MAX_BLOB_DECOMPRESS_BYTES {
                            bail!(
                                "CAS blob {} exceeds maximum decompressed size ({} bytes)",
                                hash,
                                DEFAULT_MAX_BLOB_DECOMPRESS_BYTES
                            );
                        }
                        hasher.update(&buf[..n]);
                        out.write_all(&buf[..n])?;
                    }
                }
            }

            let actual = hasher.finalize().to_hex().to_string();
            if actual != hash {
                bail!(
                    "CAS integrity mismatch restoring {}: expected {}, got {}",
                    hash,
                    hash,
                    actual
                );
            }

            out.sync_all()?;

            if let Some(m) = meta {
                let safe_mode = (m.mode & 0o0777) as libc::mode_t;
                if unsafe { libc::fchmod(out.as_raw_fd(), safe_mode) } != 0 {
                    return Err(std::io::Error::last_os_error())
                        .context("setting restored file permissions");
                }
                let _ = set_mtime_fd(out.as_raw_fd(), m.mtime_secs, m.mtime_nanos);
            }
        }

        let tmp_path = tmp.disarm();
        if let Err(e) = fs::rename(&tmp_path, dst) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e.into());
        }
        if let Ok(dir_f) = File::open(parent) {
            let _ = dir_f.sync_all();
        }

        Ok(())
    }

    pub fn delete_blob_file(&self, hash: &str) -> Result<bool> {
        validate_blob_hash(hash)?;
        let mut removed = false;
        for p in [
            self.blob_path_for_codec(hash, BlobCodec::Zstd)?,
            self.blob_path_for_codec(hash, BlobCodec::RawReflink)?,
            self.blob_path(hash)?,
        ] {
            match fs::remove_file(&p) {
                Ok(()) => removed = true,
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(removed)
    }
}

fn validate_nanos(nanos: i64) -> std::io::Result<()> {
    if !(0..1_000_000_000).contains(&nanos) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("mtime nanoseconds out of range: {}", nanos),
        ));
    }
    Ok(())
}

fn set_mtime_fd(fd: std::os::unix::io::RawFd, secs: i64, nanos: i64) -> std::io::Result<()> {
    validate_nanos(nanos)?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: nanos,
        },
    ];
    let rc = unsafe { libc::futimens(fd, times.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn set_mtime(path: &Path, secs: i64, nanos: i64) -> std::io::Result<()> {
    validate_nanos(nanos)?;
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "interior nul"))?;
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: nanos,
        },
    ];
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt};

    #[test]
    fn cas_dedup_and_restore_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::new(tmp.path().join("blobs")).unwrap();

        let src = tmp.path().join("sample.txt");
        let payload = "hello mement0 time travel\n".repeat(300);
        fs::write(&src, &payload).unwrap();

        let b1 = cas.store_file(&src).unwrap();
        assert!(!b1.deduplicated);
        let b2 = cas.store_file(&src).unwrap();
        assert!(b2.deduplicated);
        assert_eq!(b1.hash, b2.hash);
        assert_eq!(b1.codec, b2.codec);

        // Verify 0600 permissions on stored blob and 0700 on shard dirs
        let blob_p = cas.resolve_existing_blob_path(&b1.hash, b1.codec).unwrap();
        let blob_meta = fs::symlink_metadata(&blob_p).unwrap();
        assert_eq!(blob_meta.permissions().mode() & 0o7777, 0o600);
        let shard_meta = fs::symlink_metadata(blob_p.parent().unwrap()).unwrap();
        assert_eq!(shard_meta.permissions().mode() & 0o7777, 0o700);

        // Verify read_blob integrity and roundtrip
        let bytes = cas.read_blob(&b1.hash, b1.codec).unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), payload);

        let dst = tmp.path().join("restored.txt");
        cas.restore_blob_to_path(&b1.hash, b1.codec, &dst, None)
            .unwrap();
        assert_eq!(fs::read_to_string(&dst).unwrap(), payload);
    }

    #[test]
    fn cas_rejects_invalid_hashes_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::new(tmp.path().join("blobs")).unwrap();

        for bad in [
            "",
            "abc",
            "../../etc/passwd",
            "/etc/passwd",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "000000000000000000000000000000000000000000000000000000000000000g",
        ] {
            assert!(cas.blob_path(bad).is_err(), "expected err for {:?}", bad);
            assert!(cas.read_blob(bad, BlobCodec::Zstd).is_err());
            assert!(cas.delete_blob_file(bad).is_err());
        }

        // Symlink source rejected by O_NOFOLLOW
        let real = tmp.path().join("real.txt");
        fs::write(&real, "secret").unwrap();
        let link = tmp.path().join("link.txt");
        symlink(&real, &link).unwrap();
        assert!(cas.store_file(&link).is_err());
    }

    #[test]
    fn cas_codec_dedup_bytes_vs_file_and_suid_strip() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::new(tmp.path().join("blobs")).unwrap();

        let payload = b"codec dedup test payload ".repeat(300);
        let src = tmp.path().join("big.bin");
        fs::write(&src, &payload).unwrap();

        let b_file = cas.store_file(&src).unwrap();
        let b_bytes = cas.store_bytes(&payload).unwrap();
        assert!(b_bytes.deduplicated);
        assert_eq!(b_bytes.hash, b_file.hash);
        assert_eq!(b_bytes.codec, b_file.codec);
        assert_eq!(b_bytes.size_stored, b_file.size_stored);

        // Verify restore strips SUID/SGID bits
        let dst = tmp.path().join("restored_mode.bin");
        let meta = FileMeta {
            mode: 0o4755,
            mtime_secs: 1_700_000_000,
            mtime_nanos: 123_456_789,
            size: payload.len() as u64,
            is_dir: false,
            symlink_target: None,
        };
        cas.restore_blob_to_path(&b_file.hash, b_file.codec, &dst, Some(&meta))
            .unwrap();
        let restored_mode = fs::symlink_metadata(&dst).unwrap().mode() & 0o7777;
        assert_eq!(restored_mode, 0o0755);
    }

    #[test]
    fn cas_detects_corruption_and_decompression_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let cas = CasStore::new(tmp.path().join("blobs")).unwrap();
        let data = b"integrity check test data".repeat(20);
        let b = cas.store_bytes(&data).unwrap();
        assert_eq!(b.codec, BlobCodec::Zstd);

        // Bounded decompression cap rejects oversized payload
        assert!(cas.read_blob_capped(&b.hash, b.codec, 10).is_err());

        // Tamper with compressed file -> BLAKE3 mismatch or decode error
        let blob_p = cas.resolve_existing_blob_path(&b.hash, b.codec).unwrap();
        let tampered = zstd::bulk::compress(b"tampered payload", 3).unwrap();
        fs::write(&blob_p, tampered).unwrap();
        assert!(cas.read_blob(&b.hash, b.codec).is_err());
        assert!(cas
            .restore_blob_to_path(&b.hash, b.codec, &tmp.path().join("out.txt"), None)
            .is_err());
    }
}
