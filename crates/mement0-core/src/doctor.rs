use crate::config::Config;
use serde::{Deserialize, Serialize};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub kernel_release: String,
    pub kernel_major: u32,
    pub kernel_minor: u32,
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }
}

pub fn probe_system(cfg: &Config) -> DoctorReport {
    let kernel_release = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let (kernel_major, kernel_minor) = parse_kernel_version(&kernel_release);

    let mut checks = Vec::new();

    // 1. Kernel version check
    checks.push(if (kernel_major, kernel_minor) >= (5, 11) {
        DoctorCheck {
            name: "Linux Kernel".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} (>= 5.11 supports unprivileged overlayfs userxattr)",
                kernel_release
            ),
            hint: None,
        }
    } else if (kernel_major, kernel_minor) >= (5, 5) {
        DoctorCheck {
            name: "Linux Kernel".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "{} (< 5.11; whatif will use fuse-overlayfs fallback)",
                kernel_release
            ),
            hint: Some(
                "Install fuse-overlayfs or upgrade to Linux >= 5.11 for native overlayfs.".into(),
            ),
        }
    } else {
        DoctorCheck {
            name: "Linux Kernel".into(),
            status: CheckStatus::Fail,
            detail: format!(
                "{} (< 5.5; seccomp_unotify CONTINUE requires >= 5.5)",
                kernel_release
            ),
            hint: Some("Upgrade Linux kernel to >= 5.11.".into()),
        }
    });

    // 2. Unprivileged user namespaces
    checks.push(probe_userns());

    // 3. Unprivileged overlayfs (userxattr)
    checks.push(probe_overlayfs(cfg));

    // 4. tmpfs user.* xattr support (Linux >= 6.6)
    checks.push(probe_runtime_xattr(cfg));

    // 5. fuse-overlayfs fallback
    checks.push(probe_fuse_overlayfs());

    // 6. seccomp_unotify support
    checks.push(probe_seccomp_unotify());

    // 7. FICLONE reflink support on data_dir
    checks.push(probe_reflink(cfg));

    DoctorReport {
        kernel_release,
        kernel_major,
        kernel_minor,
        checks,
    }
}

pub fn parse_kernel_version(release: &str) -> (u32, u32) {
    let mut parts = release.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| {
            s.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
                .parse::<u32>()
                .ok()
        })
        .unwrap_or(0);
    (major, minor)
}

fn waitpid_retry(pid: libc::pid_t) -> libc::c_int {
    let mut status: libc::c_int = 0;
    loop {
        let rc = unsafe { libc::waitpid(pid, &mut status, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return -1;
        }
        if libc::WIFEXITED(status) {
            return libc::WEXITSTATUS(status);
        }
        return 99;
    }
}

fn find_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let candidate = dir.join(bin);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && (meta.permissions().mode() & 0o111) != 0 {
                return true;
            }
        }
    }
    false
}

fn probe_userns() -> DoctorCheck {
    let apparmor_restrict =
        fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .map(|s| s.trim() == "1")
            .unwrap_or(false);

    // Fork a tiny child to test unshare(CLONE_NEWUSER) without allocating after fork
    let rc = unsafe {
        let pid = libc::fork();
        if pid < 0 {
            -1
        } else if pid == 0 {
            let res = libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS);
            libc::_exit(if res == 0 { 0 } else { 1 });
        } else {
            waitpid_retry(pid)
        }
    };

    if rc == 0 {
        DoctorCheck {
            name: "Unprivileged User Namespaces".into(),
            status: CheckStatus::Pass,
            detail: "unshare(CLONE_NEWUSER | CLONE_NEWNS) succeeded".into(),
            hint: None,
        }
    } else if apparmor_restrict {
        DoctorCheck {
            name: "Unprivileged User Namespaces".into(),
            status: CheckStatus::Warn,
            detail: "Blocked by kernel.apparmor_restrict_unprivileged_userns=1".into(),
            hint: Some(
                "Install mement0's AppArmor profile (packaging/apparmor/mement0) or use fuse-overlayfs fallback."
                    .into(),
            ),
        }
    } else {
        DoctorCheck {
            name: "Unprivileged User Namespaces".into(),
            status: CheckStatus::Warn,
            detail: "unshare(CLONE_NEWUSER) denied by kernel/sysctl".into(),
            hint: Some(
                "Enable kernel.unprivileged_userns_clone=1 or install fuse-overlayfs for whatif."
                    .into(),
            ),
        }
    }
}

fn probe_overlayfs(cfg: &Config) -> DoctorCheck {
    if let Err(e) = cfg.ensure_dirs() {
        return DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Warn,
            detail: format!("Could not prepare cache dir: {}", e),
            hint: None,
        };
    }
    let tmp = match tempfile::tempdir_in(cfg.cache_dir()) {
        Ok(t) => t,
        Err(e) => {
            return DoctorCheck {
                name: "Unprivileged OverlayFS (userxattr)".into(),
                status: CheckStatus::Warn,
                detail: format!("Could not create temp probe dir: {}", e),
                hint: None,
            };
        }
    };

    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    let work = tmp.path().join("work");
    let merged = tmp.path().join("merged");
    for d in [&lower, &upper, &work, &merged] {
        if let Err(e) = fs::create_dir_all(d) {
            return DoctorCheck {
                name: "Unprivileged OverlayFS (userxattr)".into(),
                status: CheckStatus::Warn,
                detail: format!("Could not create probe subdir: {}", e),
                hint: None,
            };
        }
    }

    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };
    let Ok(uid_map) = CString::new(format!("{} {} 1\n", uid, uid)) else {
        return DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Warn,
            detail: "Invalid uid_map string".into(),
            hint: None,
        };
    };
    let Ok(gid_map) = CString::new(format!("{} {} 1\n", gid, gid)) else {
        return DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Warn,
            detail: "Invalid gid_map string".into(),
            hint: None,
        };
    };
    let deny = CString::new("deny").expect("static string");
    let setgroups_p = CString::new("/proc/self/setgroups").expect("static string");
    let uid_map_p = CString::new("/proc/self/uid_map").expect("static string");
    let gid_map_p = CString::new("/proc/self/gid_map").expect("static string");
    let fs_type = CString::new("overlay").expect("static string");
    let Ok(target) = CString::new(merged.as_os_str().as_bytes()) else {
        return DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Warn,
            detail: "Cache path contains interior NUL".into(),
            hint: None,
        };
    };
    let Ok(opts) = CString::new(format!(
        "lowerdir={},upperdir={},workdir={},userxattr",
        lower.display(),
        upper.display(),
        work.display()
    )) else {
        return DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Warn,
            detail: "Overlay mount options contain interior NUL".into(),
            hint: None,
        };
    };

    let rc = unsafe {
        let pid = libc::fork();
        if pid < 0 {
            -1
        } else if pid == 0 {
            if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
                libc::_exit(10);
            }
            let write_file = |path: *const libc::c_char, data: &CString| {
                let fd = libc::open(path, libc::O_WRONLY);
                if fd >= 0 {
                    let _ = libc::write(
                        fd,
                        data.as_ptr() as *const libc::c_void,
                        data.as_bytes().len(),
                    );
                    libc::close(fd);
                }
            };
            write_file(setgroups_p.as_ptr(), &deny);
            write_file(uid_map_p.as_ptr(), &uid_map);
            write_file(gid_map_p.as_ptr(), &gid_map);

            let res = libc::mount(
                fs_type.as_ptr(),
                target.as_ptr(),
                fs_type.as_ptr(),
                0,
                opts.as_ptr() as *const libc::c_void,
            );
            libc::_exit(if res == 0 { 0 } else { 20 });
        } else {
            waitpid_retry(pid)
        }
    };

    if rc == 0 {
        DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Pass,
            detail: "Native kernel overlayfs mount succeeded without root".into(),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "Unprivileged OverlayFS (userxattr)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Native overlayfs probe failed (code {}); will fall back to fuse-overlayfs",
                rc
            ),
            hint: Some("Check user namespaces or install fuse-overlayfs.".into()),
        }
    }
}

fn probe_runtime_xattr(cfg: &Config) -> DoctorCheck {
    if let Err(e) = cfg.ensure_dirs() {
        return DoctorCheck {
            name: "Runtime Scratch xattr (tmpfs)".into(),
            status: CheckStatus::Warn,
            detail: format!("Cannot prepare runtime dir: {}", e),
            hint: None,
        };
    }
    let rt = cfg.runtime_dir();
    let test_file = match tempfile::NamedTempFile::new_in(&rt) {
        Ok(f) => f,
        Err(e) => {
            return DoctorCheck {
                name: "Runtime Scratch xattr (tmpfs)".into(),
                status: CheckStatus::Warn,
                detail: format!("Cannot write to {}: {}", rt.display(), e),
                hint: None,
            };
        }
    };

    let c_name = CString::new("user.mement0.probe").expect("static string");
    let val = b"1";
    let res = unsafe {
        libc::fsetxattr(
            test_file.as_file().as_raw_fd(),
            c_name.as_ptr(),
            val.as_ptr() as *const libc::c_void,
            val.len(),
            0,
        )
    };
    drop(test_file);

    if res == 0 {
        DoctorCheck {
            name: "Runtime Scratch xattr (tmpfs)".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "{} supports user.* xattrs (fast tmpfs scratch enabled)",
                rt.display()
            ),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "Runtime Scratch xattr (tmpfs)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "{} lacks user.* xattrs (kernels < 6.6); using disk cache scratch",
                rt.display()
            ),
            hint: None,
        }
    }
}

fn probe_fuse_overlayfs() -> DoctorCheck {
    let found = find_in_path("fuse-overlayfs");
    let dev_fuse = Path::new("/dev/fuse").exists();

    if found && dev_fuse {
        DoctorCheck {
            name: "fuse-overlayfs Fallback".into(),
            status: CheckStatus::Pass,
            detail: "fuse-overlayfs and /dev/fuse available".into(),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "fuse-overlayfs Fallback".into(),
            status: CheckStatus::Warn,
            detail: "fuse-overlayfs not installed (optional fallback when native overlayfs is unavailable)".into(),
            hint: Some("Optional: install fuse-overlayfs for NFS/FUSE lowerdir fallback.".into()),
        }
    }
}

fn probe_seccomp_unotify() -> DoctorCheck {
    // Minimal 1-instruction BPF program returning SECCOMP_RET_ALLOW (0x7fff0000)
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_RET: u16 = 0x06;
    const BPF_K: u16 = 0x00;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

    let filter = [SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    }];
    let prog = SockFprog {
        len: 1,
        filter: filter.as_ptr(),
    };

    let rc = unsafe {
        let pid = libc::fork();
        if pid < 0 {
            -1
        } else if pid == 0 {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                libc::_exit(10);
            }
            let fd = libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_NEW_LISTENER,
                &prog as *const SockFprog,
            );
            if fd >= 0 {
                libc::close(fd as libc::c_int);
                libc::_exit(0);
            } else {
                libc::_exit(20);
            }
        } else {
            waitpid_retry(pid)
        }
    };

    if rc == 0 {
        DoctorCheck {
            name: "seccomp_unotify CoW Tracer".into(),
            status: CheckStatus::Pass,
            detail: "SECCOMP_FILTER_FLAG_NEW_LISTENER available unprivileged".into(),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "seccomp_unotify CoW Tracer".into(),
            status: CheckStatus::Fail,
            detail: format!("seccomp_unotify probe failed (code {})", rc),
            hint: Some("Requires Linux >= 5.5 with CONFIG_SECCOMP_FILTER=y.".into()),
        }
    }
}

/// Linux FICLONE ioctl number: _IOW(0x94, 9, int) = 0x40049409
pub const FICLONE_IOCTL: libc::c_ulong = 0x4004_9409;

pub fn try_reflink(src: &File, dst: &File) -> bool {
    let res = unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE_IOCTL as _, src.as_raw_fd()) };
    res == 0
}

fn probe_reflink(cfg: &Config) -> DoctorCheck {
    if let Err(e) = cfg.ensure_dirs() {
        return DoctorCheck {
            name: "Copy-on-Write Reflinks (FICLONE)".into(),
            status: CheckStatus::Warn,
            detail: format!("Cannot prepare data dir: {}", e),
            hint: None,
        };
    }
    let dir = cfg.data_dir();

    let supported = (|| -> std::io::Result<bool> {
        let mut src = tempfile::NamedTempFile::new_in(&dir)?;
        src.write_all(&[0xABu8; 4096])?;
        src.flush()?;
        let dst = tempfile::NamedTempFile::new_in(&dir)?;
        Ok(try_reflink(src.as_file(), dst.as_file()))
    })()
    .unwrap_or(false);

    if supported {
        DoctorCheck {
            name: "Copy-on-Write Reflinks (FICLONE)".into(),
            status: CheckStatus::Pass,
            detail: format!(
                "Supported on {} (instant zero-copy snapshots enabled)",
                dir.display()
            ),
            hint: None,
        }
    } else {
        DoctorCheck {
            name: "Copy-on-Write Reflinks (FICLONE)".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Not supported on {} (using Zstd streaming CAS fallback)",
                dir.display()
            ),
            hint: None,
        }
    }
}
