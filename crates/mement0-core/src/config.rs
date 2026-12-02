use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
#[derive(Default)]
pub struct Config {
    pub storage: StorageConfig,
    pub whatif: WhatifConfig,
    pub undo: UndoConfig,
    pub recall: RecallConfig,
    pub daemon: DaemonConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub data_dir: Option<PathBuf>,
    pub history_max_bytes: u64,
    pub undo_max_bytes: u64,
    pub max_age_days: u64,
    pub max_file_size_bytes: u64,
    pub max_tx_bytes: u64,
    pub max_output_capture_bytes: usize,
    pub output_head_bytes: usize,
    pub output_tail_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WhatifScope {
    Workspace,
    Home,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WhatifConfig {
    pub allow_net_by_default: bool,
    pub scope: WhatifScope,
    pub prefer_fuse_overlayfs: bool,
    pub max_diff_file_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UndoMode {
    SelectiveAuto,
    ExplicitOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UndoConfig {
    pub mode: UndoMode,
    pub ignore_globs: Vec<String>,
    pub bypass_commands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RecallConfig {
    pub suppress_alt_screen: bool,
    pub pause_on_echo_off: bool,
    pub secret_cmd_patterns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DaemonConfig {
    pub enabled: bool,
    pub idle_timeout_secs: u64,
    pub gc_interval_commands: u64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            data_dir: None,
            history_max_bytes: 512 * 1024 * 1024,   // 512 MiB
            undo_max_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB
            max_age_days: 90,
            max_file_size_bytes: 100 * 1024 * 1024, // 100 MiB
            max_tx_bytes: 500 * 1024 * 1024,        // 500 MiB
            max_output_capture_bytes: 10 * 1024 * 1024, // 10 MiB
            output_head_bytes: 2 * 1024 * 1024,     // 2 MiB head
            output_tail_bytes: 8 * 1024 * 1024,     // 8 MiB tail
        }
    }
}

impl Default for WhatifConfig {
    fn default() -> Self {
        Self {
            allow_net_by_default: false,
            scope: WhatifScope::Workspace,
            prefer_fuse_overlayfs: false,
            max_diff_file_bytes: 2 * 1024 * 1024, // 2 MiB inline diff limit
        }
    }
}

impl Default for UndoConfig {
    fn default() -> Self {
        Self {
            mode: UndoMode::SelectiveAuto,
            ignore_globs: vec![
                "**/.git/objects/**".into(),
                "**/.git/index.lock".into(),
                "**/target/**".into(),
                "**/node_modules/**".into(),
                "**/.cache/**".into(),
                "**/__pycache__/**".into(),
                "/proc/**".into(),
                "/sys/**".into(),
                "/dev/**".into(),
                "/run/**".into(),
            ],
            bypass_commands: vec![
                "sudo",
                "doas",
                "su",
                "pkexec",
                "passwd",
                "mount",
                "umount",
                "podman",
                "docker",
                "distrobox",
                "bwrap",
                "flatpak",
                "fusermount",
                "fusermount3",
                "vim",
                "nvim",
                "vi",
                "nano",
                "emacs",
                "hx",
                "helix",
                "htop",
                "btop",
                "top",
                "less",
                "more",
                "man",
                "tmux",
                "screen",
                "zellij",
                "ssh",
                "mosh",
                "sftp",
                "fzf",
                "lazygit",
                "git",
                "jj",
                "hg",
                "cd",
                "pushd",
                "popd",
                "export",
                "unset",
                "alias",
                "unalias",
                "source",
                ".",
                "exec",
                "exit",
                "logout",
                "fg",
                "bg",
                "jobs",
                "wait",
                "history",
                "set",
                "setopt",
                "shopt",
                "ulimit",
                "umask",
                "hash",
                "rehash",
                "type",
                "which",
                "whence",
                "clear",
                "reset",
                "ls",
                "ll",
                "la",
                "pwd",
                "cat",
                "bat",
                "rg",
                "grep",
                "fd",
                "tree",
                "head",
                "tail",
                "wc",
                "stat",
                "file",
                "du",
                "df",
                "ps",
                "pgrep",
                "whatif",
                "undo",
                "redo",
                "recall",
                "mement0",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
        }
    }
}

impl Default for RecallConfig {
    fn default() -> Self {
        Self {
            suppress_alt_screen: true,
            pause_on_echo_off: true,
            secret_cmd_patterns: vec![
                "*SECRET*".into(),
                "*PASSWORD*".into(),
                "*API_KEY*".into(),
                "*TOKEN=*".into(),
                "pass *".into(),
                "gpg *".into(),
                "age *".into(),
                "openssl *".into(),
                "ssh-keygen*".into(),
            ],
        }
    }
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            idle_timeout_secs: 600,
            gc_interval_commands: 100,
        }
    }
}

impl Config {
    pub fn load() -> Result<Self> {
        let cfg_path = Self::config_file_path();
        if cfg_path.exists() {
            let text = std::fs::read_to_string(&cfg_path)
                .with_context(|| format!("reading config {}", cfg_path.display()))?;
            let cfg: Config = toml::from_str(&text)
                .with_context(|| format!("parsing config {}", cfg_path.display()))?;
            Ok(cfg)
        } else {
            Ok(Self::default())
        }
    }

    pub fn config_dir() -> PathBuf {
        if let Some(p) = env_non_empty("MEMENT0_CONFIG_DIR") {
            return p;
        }
        if let Some(d) = dirs::config_dir() {
            return d.join("mement0");
        }
        if let Some(h) = dirs::home_dir() {
            return h.join(".config").join("mement0");
        }
        PathBuf::from("/nonexistent-mement0-home/.config/mement0")
    }

    pub fn config_file_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    pub fn data_dir(&self) -> PathBuf {
        if let Some(p) = env_non_empty("MEMENT0_DATA_DIR") {
            return p;
        }
        if let Some(ref custom) = self.storage.data_dir {
            return custom.clone();
        }
        if let Some(d) = dirs::data_local_dir() {
            return d.join("mement0");
        }
        if let Some(h) = dirs::home_dir() {
            return h.join(".local").join("share").join("mement0");
        }
        PathBuf::from("/nonexistent-mement0-home/.local/share/mement0")
    }

    pub fn cache_dir(&self) -> PathBuf {
        if let Some(p) = env_non_empty("MEMENT0_CACHE_DIR") {
            return p;
        }
        if let Some(d) = dirs::cache_dir() {
            return d.join("mement0");
        }
        if let Some(h) = dirs::home_dir() {
            return h.join(".cache").join("mement0");
        }
        PathBuf::from("/nonexistent-mement0-home/.cache/mement0")
    }

    pub fn runtime_dir(&self) -> PathBuf {
        if let Some(p) = env_non_empty("MEMENT0_RUNTIME_DIR") {
            return p;
        }
        if let Some(d) = dirs::runtime_dir() {
            return d.join("mement0");
        }
        self.data_dir().join("run")
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir().join("state.db")
    }

    pub fn blobs_dir(&self) -> PathBuf {
        self.data_dir().join("blobs")
    }

    pub fn daemon_socket_path(&self) -> PathBuf {
        self.runtime_dir().join("daemon.sock")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            self.data_dir(),
            self.blobs_dir(),
            self.cache_dir(),
            self.runtime_dir(),
        ] {
            ensure_secure_dir(&dir)?;
        }
        Ok(())
    }

    pub fn is_inside_mement0_dirs(&self, path: &Path) -> bool {
        let norm = normalize_lexical(path);
        for dir in [
            self.data_dir(),
            self.cache_dir(),
            self.runtime_dir(),
            Self::config_dir(),
        ] {
            let norm_dir = normalize_lexical(&dir);
            if norm.starts_with(&norm_dir) {
                return true;
            }
            if let Ok(canon_dir) = std::fs::canonicalize(&dir) {
                if norm.starts_with(&canon_dir) {
                    return true;
                }
            }
        }
        false
    }
}

fn env_non_empty(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn ensure_secure_dir(dir: &Path) -> Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .with_context(|| format!("creating directory {}", dir.display()))?;
        }
        Err(e) => {
            return Err(e).with_context(|| format!("stat directory {}", dir.display()));
        }
    }

    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("inspecting directory {}", dir.display()))?;
    if meta.file_type().is_symlink() {
        bail!("security error: directory {} is a symlink", dir.display());
    }
    if !meta.file_type().is_dir() {
        bail!("security error: {} is not a directory", dir.display());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let my_uid = unsafe { libc::geteuid() };
        if meta.uid() != my_uid {
            bail!(
                "security error: directory {} is owned by uid {} (expected {})",
                dir.display(),
                meta.uid(),
                my_uid
            );
        }
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .with_context(|| format!("opening directory {} securely", dir.display()))?;
        let fd_meta = dir_file
            .metadata()
            .with_context(|| format!("fstat directory {}", dir.display()))?;
        if fd_meta.uid() != my_uid {
            bail!(
                "security error: directory {} ownership changed (uid {}, expected {})",
                dir.display(),
                fd_meta.uid(),
                my_uid
            );
        }
        if (fd_meta.mode() & 0o7777) != 0o700 {
            dir_file
                .set_permissions(std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("setting 0700 permissions on {}", dir.display()))?;
        }
    }

    Ok(())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match stack.last() {
                Some(Component::Normal(_)) => {
                    stack.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => stack.push(comp),
            },
            c => stack.push(c),
        }
    }
    if stack.is_empty() {
        PathBuf::from(".")
    } else {
        stack.iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn ensure_dirs_enforces_0700_and_rejects_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.storage.data_dir = Some(tmp.path().join("data"));
        // Use config with explicit data_dir; override env? Avoid mutating global env in parallel tests!
        // Instead verify ensure_secure_dir directly and is_inside_mement0_dirs with lexical '..'.
        let d = tmp.path().join("secure_dir");
        ensure_secure_dir(&d).unwrap();
        let meta = std::fs::symlink_metadata(&d).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o700);

        // Relax permissions and verify ensure_secure_dir restores 0700
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        ensure_secure_dir(&d).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&d).unwrap().permissions().mode() & 0o7777,
            0o700
        );

        // Symlink must fail closed
        let link = tmp.path().join("link_dir");
        symlink(&d, &link).unwrap();
        assert!(ensure_secure_dir(&link).is_err());

        // Lexical '..' normalization in is_inside_mement0_dirs
        let inside_via_dotdot = cfg.data_dir().join("blobs/../state.db");
        assert!(cfg.is_inside_mement0_dirs(&inside_via_dotdot));
        let escaped = cfg.data_dir().join("../outside.txt");
        assert!(!cfg.is_inside_mement0_dirs(&escaped));
        assert!(cfg.is_inside_mement0_dirs(&Config::config_dir().join("config.toml")));
    }
}
