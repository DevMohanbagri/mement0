//! Hand-assembled Linux cBPF seccomp filter for `SECCOMP_RET_USER_NOTIF`.
//!
//! Zero userspace overhead for 99.5% of syscalls (read, write, stat, mmap, futex,
//! openat(O_RDONLY), etc.). Traps ONLY filesystem-mutating syscalls and disables
//! `io_uring_setup` (returning ENOSYS so tools cleanly fall back to standard syscalls).

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotif {
    pub id: u64,
    pub pid: u32,
    pub flags: u32,
    pub data: SeccompData,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SeccompNotifResp {
    pub id: u64,
    pub val: i64,
    pub error: i32,
    pub flags: u32,
}

const _: () = assert!(std::mem::size_of::<SeccompData>() == 64);
const _: () = assert!(std::mem::size_of::<SeccompNotif>() == 80);
const _: () = assert!(std::mem::size_of::<SeccompNotifResp>() == 24);

pub const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
pub const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;

pub const SECCOMP_USER_NOTIF_FLAG_CONTINUE: u32 = 1 << 0;

// Linux UAPI ioctls: _IOWR('!', 0, SeccompNotif), _IOWR('!', 1, SeccompNotifResp), _IOW('!', 2, u64)
pub const SECCOMP_IOCTL_NOTIF_RECV: libc::c_ulong = 0xC050_2100;
pub const SECCOMP_IOCTL_NOTIF_SEND: libc::c_ulong = 0xC018_2101;
pub const SECCOMP_IOCTL_NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
#[cfg(target_arch = "x86_64")]
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
#[cfg(target_arch = "x86_64")]
const OFFSET_ARG1_LO: u32 = 24;
const OFFSET_ARG2_LO: u32 = 32;

// Write-mutating open flags: O_WRONLY (1) | O_RDWR (2) | O_CREAT (0x40) | O_TRUNC (0x200)
pub(crate) const OPEN_WRITE_MASK: u32 =
    (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u32;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;

#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

fn stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

/// Build the cBPF filter program trapping mutating filesystem syscalls.
pub fn build_fs_mutation_filter() -> Vec<SockFilter> {
    // We build a clean linear dispatcher with 3 return blocks at the end:
    //   [len-3]: RET ALLOW
    //   [len-2]: RET USER_NOTIF
    //   [len-1]: RET ERRNO(ENOSYS)
    let mut ops: Vec<SockFilter> = Vec::with_capacity(48);

    // Collect always-notify syscalls for this arch
    let mut always_notify: Vec<u32> = vec![
        libc::SYS_openat2 as u32,
        libc::SYS_unlinkat as u32,
        libc::SYS_mkdirat as u32,
        libc::SYS_mknodat as u32,
        libc::SYS_renameat as u32,
        libc::SYS_renameat2 as u32,
        libc::SYS_truncate as u32,
        libc::SYS_ftruncate as u32,
        libc::SYS_fchmod as u32,
        libc::SYS_fchmodat as u32,
        libc::SYS_symlinkat as u32,
        libc::SYS_linkat as u32,
    ];

    // fchmodat2 (452 on Linux >= 6.6 x86_64/aarch64)
    always_notify.push(452);

    #[cfg(target_arch = "x86_64")]
    {
        always_notify.extend_from_slice(&[
            libc::SYS_creat as u32,
            libc::SYS_unlink as u32,
            libc::SYS_rmdir as u32,
            libc::SYS_mkdir as u32,
            libc::SYS_mknod as u32,
            libc::SYS_rename as u32,
            libc::SYS_chmod as u32,
            libc::SYS_symlink as u32,
            libc::SYS_link as u32,
        ]);
    }

    // Helper: compute layout first so relative jumps are exact
    // Block 0 (arch check): 2 instructions
    //   0: LD arch
    //   1: JEQ AUDIT_ARCH -> +0 else -> ENOSYS (reject compat 32-bit int 0x80 / AArch32)
    // Block 1: LD nr (1 instr) + x32 ABI check on x86_64 (1 instr: JGE 0x4000_0000 -> ENOSYS)
    // Block 2: io_uring_setup -> ENOSYS (1 instr)
    // Block 3: openat conditional check (3 instrs):
    //   JEQ SYS_openat -> +0 else -> +2
    //   LD arg2_lo
    //   JSET OPEN_WRITE_MASK -> NOTIF else -> ALLOW
    // Block 4 (x86_64 only): open conditional check (4 instrs):
    //   LD nr
    //   JEQ SYS_open -> +0 else -> +2
    //   LD arg1_lo
    //   JSET OPEN_WRITE_MASK -> NOTIF else -> ALLOW
    // Block 5: LD nr (1 instr) + N * JEQ(sys -> NOTIF)
    // Block 6 (tail):
    //   idx_allow:  RET SECCOMP_RET_ALLOW
    //   idx_notif:  RET SECCOMP_RET_USER_NOTIF
    //   idx_enosys: RET SECCOMP_RET_ERRNO | ENOSYS

    #[cfg(target_arch = "x86_64")]
    let (x32_check_len, open_block_len) = (1usize, 4usize);
    #[cfg(not(target_arch = "x86_64"))]
    let (x32_check_len, open_block_len) = (0usize, 0usize);

    let total_prefix = 2 + 1 + x32_check_len + 1 + 3 + open_block_len + 1 + always_notify.len();
    let idx_allow = total_prefix;
    let idx_notif = total_prefix + 1;
    let idx_enosys = total_prefix + 2;

    let rel = |from: usize, target: usize| -> u8 {
        let delta = target
            .checked_sub(from + 1)
            .expect("forward jump required in BPF");
        u8::try_from(delta).expect("BPF jump offset fits u8")
    };

    // Block 0: Architecture check (reject foreign-arch compat syscalls with ENOSYS)
    ops.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARCH));
    let cur = ops.len();
    ops.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        AUDIT_ARCH,
        0,
        rel(cur, idx_enosys),
    ));

    // Block 1: Load syscall nr and block x32 ABI syscalls on x86_64
    ops.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    #[cfg(target_arch = "x86_64")]
    {
        let cur = ops.len();
        ops.push(jump(
            BPF_JMP | BPF_JGE | BPF_K,
            X32_SYSCALL_BIT,
            rel(cur, idx_enosys),
            0,
        ));
    }

    // Block 2: Block io_uring_setup cleanly with ENOSYS so tools fall back to openat/unlinkat
    let cur = ops.len();
    ops.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_io_uring_setup as u32,
        rel(cur, idx_enosys),
        0,
    ));

    // Block 3: openat(dirfd, path, flags, mode) -> notify only if write/create/trunc flag set
    ops.push(jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        libc::SYS_openat as u32,
        0,
        2,
    ));
    ops.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG2_LO));
    let cur = ops.len();
    ops.push(jump(
        BPF_JMP | BPF_JSET | BPF_K,
        OPEN_WRITE_MASK,
        rel(cur, idx_notif),
        rel(cur, idx_allow),
    ));

    // Block 4 (x86_64): legacy open(path, flags, mode)
    #[cfg(target_arch = "x86_64")]
    {
        ops.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
        ops.push(jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_open as u32, 0, 2));
        ops.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_ARG1_LO));
        let cur = ops.len();
        ops.push(jump(
            BPF_JMP | BPF_JSET | BPF_K,
            OPEN_WRITE_MASK,
            rel(cur, idx_notif),
            rel(cur, idx_allow),
        ));
    }

    // Block 5: Always-notify filesystem mutation syscalls
    ops.push(stmt(BPF_LD | BPF_W | BPF_ABS, OFFSET_NR));
    for sys in always_notify {
        let cur = ops.len();
        ops.push(jump(BPF_JMP | BPF_JEQ | BPF_K, sys, rel(cur, idx_notif), 0));
    }

    // Block 6: Return labels
    assert_eq!(ops.len(), idx_allow);
    ops.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    assert_eq!(ops.len(), idx_notif);
    ops.push(stmt(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF));
    assert_eq!(ops.len(), idx_enosys);
    ops.push(stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_ERRNO | (libc::ENOSYS as u32),
    ));

    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_bpf(prog: &[SockFilter], data: &SeccompData) -> u32 {
        let raw = unsafe {
            std::slice::from_raw_parts(
                data as *const SeccompData as *const u8,
                std::mem::size_of::<SeccompData>(),
            )
        };
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < prog.len() {
            let ins = prog[pc];
            match ins.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    let off = ins.k as usize;
                    assert!(off + 4 <= raw.len() && off.is_multiple_of(4));
                    acc = u32::from_ne_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc += 1 + if acc == ins.k {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                0x35 => {
                    // BPF_JMP | BPF_JGE | BPF_K
                    pc += 1 + if acc >= ins.k {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    pc += 1 + if (acc & ins.k) != 0 {
                        ins.jt as usize
                    } else {
                        ins.jf as usize
                    };
                }
                c if c == (BPF_RET | BPF_K) => return ins.k,
                other => panic!("unsupported BPF instruction code {:#x} at pc={}", other, pc),
            }
        }
        panic!("BPF program fell off the end without RET");
    }

    #[test]
    fn bpf_filter_constructs_cleanly() {
        let prog = build_fs_mutation_filter();
        assert!(prog.len() > 15 && prog.len() < 128);
    }

    #[test]
    fn bpf_native_allow_notify_and_io_uring_enosys() {
        let prog = build_fs_mutation_filter();
        let ret_enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);

        // Read-only syscalls -> ALLOW
        for nr in [libc::SYS_read, libc::SYS_write, libc::SYS_close] {
            let d = SeccompData {
                nr: nr as i32,
                arch: AUDIT_ARCH,
                ..Default::default()
            };
            assert_eq!(eval_bpf(&prog, &d), SECCOMP_RET_ALLOW);
        }

        // openat(O_RDONLY) -> ALLOW; openat(O_WRONLY | O_CREAT) & openat(O_RDONLY | O_TRUNC) -> NOTIF
        let mut openat_ro = SeccompData {
            nr: libc::SYS_openat as i32,
            arch: AUDIT_ARCH,
            ..Default::default()
        };
        openat_ro.args[2] = libc::O_RDONLY as u64;
        assert_eq!(eval_bpf(&prog, &openat_ro), SECCOMP_RET_ALLOW);

        for write_flag in [
            libc::O_WRONLY,
            libc::O_RDWR,
            libc::O_CREAT,
            libc::O_TRUNC,
            libc::O_RDONLY | libc::O_TRUNC,
        ] {
            let mut d = openat_ro;
            d.args[2] = write_flag as u64;
            assert_eq!(eval_bpf(&prog, &d), SECCOMP_RET_USER_NOTIF);
        }

        // Always-notify syscalls -> USER_NOTIF
        for nr in [
            libc::SYS_openat2,
            libc::SYS_unlinkat,
            libc::SYS_mkdirat,
            libc::SYS_mknodat,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_truncate,
            libc::SYS_ftruncate,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            452,
            libc::SYS_symlinkat,
            libc::SYS_linkat,
        ] {
            let d = SeccompData {
                nr: nr as i32,
                arch: AUDIT_ARCH,
                ..Default::default()
            };
            assert_eq!(
                eval_bpf(&prog, &d),
                SECCOMP_RET_USER_NOTIF,
                "syscall {} should trap to USER_NOTIF",
                nr
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            let mut open_ro = SeccompData {
                nr: libc::SYS_open as i32,
                arch: AUDIT_ARCH,
                ..Default::default()
            };
            open_ro.args[1] = libc::O_RDONLY as u64;
            assert_eq!(eval_bpf(&prog, &open_ro), SECCOMP_RET_ALLOW);

            open_ro.args[1] = (libc::O_WRONLY | libc::O_CREAT) as u64;
            assert_eq!(eval_bpf(&prog, &open_ro), SECCOMP_RET_USER_NOTIF);

            for nr in [
                libc::SYS_creat,
                libc::SYS_unlink,
                libc::SYS_rmdir,
                libc::SYS_mkdir,
                libc::SYS_mknod,
                libc::SYS_rename,
                libc::SYS_chmod,
                libc::SYS_symlink,
                libc::SYS_link,
            ] {
                let d = SeccompData {
                    nr: nr as i32,
                    arch: AUDIT_ARCH,
                    ..Default::default()
                };
                assert_eq!(eval_bpf(&prog, &d), SECCOMP_RET_USER_NOTIF);
            }
        }

        // io_uring_setup -> ENOSYS
        let uring = SeccompData {
            nr: libc::SYS_io_uring_setup as i32,
            arch: AUDIT_ARCH,
            ..Default::default()
        };
        assert_eq!(eval_bpf(&prog, &uring), ret_enosys);
    }

    #[test]
    fn bpf_rejects_foreign_arch_and_x32_syscalls_with_enosys() {
        let prog = build_fs_mutation_filter();
        let ret_enosys = SECCOMP_RET_ERRNO | (libc::ENOSYS as u32);

        // Foreign architectures (AUDIT_ARCH_I386 = 0x4000_0003, AUDIT_ARCH_ARM = 0x4000_0028, 0)
        for foreign_arch in [0x4000_0003u32, 0x4000_0028u32, 0u32, AUDIT_ARCH ^ 1] {
            for nr in [0, 1, 5, 10, 38, libc::SYS_openat as i32] {
                let d = SeccompData {
                    nr,
                    arch: foreign_arch,
                    ..Default::default()
                };
                assert_eq!(
                    eval_bpf(&prog, &d),
                    ret_enosys,
                    "foreign arch {:#x} nr={} must return ENOSYS",
                    foreign_arch,
                    nr
                );
            }
        }

        // x32 ABI syscalls on x86_64 (__X32_SYSCALL_BIT = 0x4000_0000)
        #[cfg(target_arch = "x86_64")]
        {
            for nr in [
                X32_SYSCALL_BIT as i32,
                (X32_SYSCALL_BIT | (libc::SYS_read as u32)) as i32,
                (X32_SYSCALL_BIT | (libc::SYS_openat as u32)) as i32,
                (X32_SYSCALL_BIT | (libc::SYS_unlink as u32)) as i32,
                (X32_SYSCALL_BIT | 512) as i32,
                -1i32,
            ] {
                let d = SeccompData {
                    nr,
                    arch: AUDIT_ARCH,
                    ..Default::default()
                };
                assert_eq!(
                    eval_bpf(&prog, &d),
                    ret_enosys,
                    "x32/high-bit nr={:#x} must return ENOSYS",
                    nr as u32
                );
            }
        }
    }
}
