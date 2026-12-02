use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output, Stdio};

fn mement0_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mement0")
}

struct TestEnv {
    root: tempfile::TempDir,
}

impl TestEnv {
    fn new() -> Self {
        let root = tempfile::tempdir().expect("create test tempdir");
        fs::create_dir_all(root.path().join("data")).unwrap();
        fs::create_dir_all(root.path().join("cache")).unwrap();
        fs::create_dir_all(root.path().join("config")).unwrap();
        fs::create_dir_all(root.path().join("runtime")).unwrap();
        fs::create_dir_all(root.path().join("work")).unwrap();
        fs::create_dir_all(root.path().join("outside")).unwrap();
        Self { root }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        let _ = self.cmd().args(["daemon", "--stop"]).output();
    }
}

impl TestEnv {
    fn work_dir(&self) -> std::path::PathBuf {
        self.root.path().join("work")
    }

    fn outside_dir(&self) -> std::path::PathBuf {
        self.root.path().join("outside")
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(mement0_bin());
        c.env("MEMENT0_DATA_DIR", self.root.path().join("data"))
            .env("MEMENT0_CACHE_DIR", self.root.path().join("cache"))
            .env("MEMENT0_CONFIG_DIR", self.root.path().join("config"))
            .env("MEMENT0_RUNTIME_DIR", self.root.path().join("runtime"))
            .env_remove("MEMENT0_SESSION_ID")
            .current_dir(self.work_dir());
        c
    }
}

fn assert_ok(out: &Output, label: &str) {
    if !out.status.success() {
        panic!(
            "{} failed (status={:?})\n--- stdout ---\n{}\n--- stderr ---\n{}",
            label,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn doctor_probes_succeed() {
    let env = TestEnv::new();
    let out = env.cmd().args(["doctor", "--json"]).output().unwrap();
    assert_ok(&out, "mement0 doctor --json");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let checks = json["checks"].as_array().unwrap();
    assert!(checks.len() >= 6);
    for c in checks {
        assert_ne!(
            c["status"].as_str(),
            Some("fail"),
            "doctor check failed: {:?}",
            c
        );
    }
}

#[test]
fn whatif_discard_leaves_real_fs_untouched_and_blocks_outside_writes() {
    let env = TestEnv::new();
    let work = env.work_dir();
    fs::write(work.join("keep.txt"), "original\n").unwrap();
    fs::write(work.join("delete_me.txt"), "precious\n").unwrap();
    fs::create_dir_all(work.join("sub")).unwrap();
    fs::write(work.join("sub/nested.txt"), "nested\n").unwrap();

    let outside_target = env.outside_dir().join("escaped.txt");
    let script = format!(
        "echo modified > keep.txt && rm delete_me.txt && echo new > created.txt && rm -rf sub && (touch {} 2>/dev/null || true)",
        outside_target.display()
    );

    let out = env
        .cmd()
        .args(["whatif", "--no", "--diff", &script])
        .output()
        .unwrap();
    assert_ok(&out, "whatif --no");

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("keep.txt"), "stdout={}", stdout);
    assert!(stdout.contains("delete_me.txt"), "stdout={}", stdout);
    assert!(stdout.contains("created.txt"), "stdout={}", stdout);

    // Real filesystem MUST be 100% untouched
    assert_eq!(
        fs::read_to_string(work.join("keep.txt")).unwrap(),
        "original\n"
    );
    assert_eq!(
        fs::read_to_string(work.join("delete_me.txt")).unwrap(),
        "precious\n"
    );
    assert!(work.join("sub/nested.txt").exists());
    assert!(!work.join("created.txt").exists());
    // Landlock must have prevented writing outside the overlaid workspace!
    assert!(
        !outside_target.exists(),
        "Landlock should block writes outside overlaid workspace"
    );
}

#[test]
fn whatif_apply_creates_undoable_and_redoable_transaction() {
    let env = TestEnv::new();
    let work = env.work_dir();
    fs::write(work.join("a.txt"), "v1\n").unwrap();
    fs::write(work.join("b.txt"), "gone soon\n").unwrap();

    // Ensure mtime is slightly in the past so drift check has clean resolution
    std::thread::sleep(std::time::Duration::from_millis(20));

    let out = env
        .cmd()
        .args([
            "whatif",
            "--yes",
            "echo v2 > a.txt && rm b.txt && echo brand_new > c.txt",
        ])
        .output()
        .unwrap();
    assert_ok(&out, "whatif --yes");

    assert_eq!(fs::read_to_string(work.join("a.txt")).unwrap(), "v2\n");
    assert!(!work.join("b.txt").exists());
    assert_eq!(
        fs::read_to_string(work.join("c.txt")).unwrap(),
        "brand_new\n"
    );

    // Undo the applied whatif transaction!
    let undo_out = env.cmd().args(["undo"]).output().unwrap();
    assert_ok(&undo_out, "undo after whatif --yes");

    assert_eq!(fs::read_to_string(work.join("a.txt")).unwrap(), "v1\n");
    assert_eq!(
        fs::read_to_string(work.join("b.txt")).unwrap(),
        "gone soon\n"
    );
    assert!(!work.join("c.txt").exists());

    // Redo it!
    let redo_out = env.cmd().args(["redo"]).output().unwrap();
    assert_ok(&redo_out, "redo after undo");

    assert_eq!(fs::read_to_string(work.join("a.txt")).unwrap(), "v2\n");
    assert!(!work.join("b.txt").exists());
    assert_eq!(
        fs::read_to_string(work.join("c.txt")).unwrap(),
        "brand_new\n"
    );
}

#[test]
fn whatif_refuses_sudo_upfront() {
    let env = TestEnv::new();
    let out = env
        .cmd()
        .args(["whatif", "sudo", "echo", "hi"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("sudo"), "stderr={}", stderr);
}

#[test]
fn seccomp_trace_undo_redo_sed_rm_mv_and_drift_protection() {
    let env = TestEnv::new();
    let work = env.work_dir();

    // 0. Zero-mutation command should exit immediately without hanging
    let noop = env.cmd().args(["trace", "echo", "hello"]).output().unwrap();
    assert_ok(&noop, "trace echo hello");
    assert_eq!(String::from_utf8_lossy(&noop.stdout).trim(), "hello");

    // 1. Recursive rm -rf -> undo -> redo
    fs::create_dir_all(work.join("assets/icons")).unwrap();
    fs::write(work.join("assets/logo.txt"), "LOGO_DATA\n").unwrap();
    fs::write(work.join("assets/icons/home.svg"), "<svg/>").unwrap();
    fs::set_permissions(
        work.join("assets/logo.txt"),
        fs::Permissions::from_mode(0o640),
    )
    .unwrap();

    let rm_out = env
        .cmd()
        .args(["trace", "rm", "-rf", "assets"])
        .output()
        .unwrap();
    assert_ok(&rm_out, "trace rm -rf assets");
    assert!(!work.join("assets").exists());

    let undo_rm = env.cmd().args(["undo"]).output().unwrap();
    assert_ok(&undo_rm, "undo rm -rf");
    assert_eq!(
        fs::read_to_string(work.join("assets/logo.txt")).unwrap(),
        "LOGO_DATA\n"
    );
    assert_eq!(
        fs::read_to_string(work.join("assets/icons/home.svg")).unwrap(),
        "<svg/>"
    );
    assert_eq!(
        fs::metadata(work.join("assets/logo.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );

    let redo_rm = env.cmd().args(["redo"]).output().unwrap();
    assert_ok(&redo_rm, "redo rm -rf");
    assert!(!work.join("assets").exists());

    // 2. O(1) directory rename (`mv`) -> undo -> redo
    fs::create_dir_all(work.join("big_dir")).unwrap();
    fs::write(work.join("big_dir/file.txt"), "inside big dir\n").unwrap();
    let mv_out = env
        .cmd()
        .args(["trace", "mv", "big_dir", "renamed_dir"])
        .output()
        .unwrap();
    assert_ok(&mv_out, "trace mv big_dir renamed_dir");
    assert!(!work.join("big_dir").exists());
    assert!(work.join("renamed_dir/file.txt").exists());

    assert_ok(&env.cmd().args(["undo"]).output().unwrap(), "undo mv");
    assert!(work.join("big_dir/file.txt").exists());
    assert!(!work.join("renamed_dir").exists());

    assert_ok(&env.cmd().args(["redo"]).output().unwrap(), "redo mv");
    assert!(work.join("renamed_dir/file.txt").exists());

    // 3. `sed -i` (temp-file atomic replace) + external drift conflict protection!
    fs::write(work.join("app.conf"), "mode=dev\nport=8080\n").unwrap();
    let sed_out = env
        .cmd()
        .args(["trace", "sed", "-i", "s/dev/prod/g", "app.conf"])
        .output()
        .unwrap();
    assert_ok(&sed_out, "trace sed -i");
    assert_eq!(
        fs::read_to_string(work.join("app.conf")).unwrap(),
        "mode=prod\nport=8080\n"
    );

    // Simulate external editor modifying app.conf after the traced command!
    fs::write(work.join("app.conf"), "mode=staging\nport=9090\n").unwrap();

    let blocked_undo = env.cmd().args(["undo"]).output().unwrap();
    assert_eq!(
        blocked_undo.status.code(),
        Some(3),
        "undo MUST refuse with exit 3 on external drift; stderr={}",
        String::from_utf8_lossy(&blocked_undo.stderr)
    );
    // File must remain untouched!
    assert_eq!(
        fs::read_to_string(work.join("app.conf")).unwrap(),
        "mode=staging\nport=9090\n"
    );

    // Now force undo -> restores pre-sed version cleanly!
    let forced_undo = env.cmd().args(["undo", "--force"]).output().unwrap();
    assert_ok(&forced_undo, "undo --force");
    assert_eq!(
        fs::read_to_string(work.join("app.conf")).unwrap(),
        "mode=dev\nport=8080\n"
    );
}

#[test]
fn pty_session_captures_osc133_into_fts5_recall_and_gc() {
    let env = TestEnv::new();
    let cwd_b64 = B64.encode(env.work_dir().to_string_lossy().as_bytes());
    let cmd1_b64 = B64.encode("cargo test");
    let cmd2_b64 = B64.encode("htop");

    // Script simulates shell OSC 133 + 7770 hooks, progress bars, error output, and alt-screen TUI
    let script = format!(
        concat!(
            "printf '\\033]7770;start;{cwd};{c1}\\007\\033]133;C\\007'\n",
            "printf 'Building [=>  ] 20%%\\rBuilding [===>] 100%%\\033[K\\n'\n",
            "printf '\\033[31merror: ECONNREFUSED at src/server.rs:108\\033[0m\\n'\n",
            "printf '\\033]133;D;101\\007'\n",
            "printf '\\033]7770;start;{cwd};{c2}\\007\\033]133;C\\007'\n",
            "printf '\\033[?1049hSECRET_TUI_FRAME_SPAM\\033[?1049l'\n",
            "printf '\\033]133;D;0\\007'\n",
            "exit 0\n"
        ),
        cwd = cwd_b64,
        c1 = cmd1_b64,
        c2 = cmd2_b64
    );

    let out = env
        .cmd()
        .args(["session", "--shell", "/bin/bash", "--", "-c", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_ok(&out, "mement0 session");

    // Verify private OSC 7770 was stripped from visible stdout!
    let visible = String::from_utf8_lossy(&out.stdout);
    assert!(
        !visible.contains("7770;start;"),
        "private OSC 7770 leaked to stdout: {:?}",
        visible
    );

    // Search via FTS5 trigram substring (`server.rs:108`)!
    let recall = env
        .cmd()
        .args(["recall", "--plain", "server.rs:108"])
        .output()
        .unwrap();
    assert_ok(&recall, "mement0 recall --plain server.rs:108");
    let r_out = String::from_utf8_lossy(&recall.stdout);
    assert!(r_out.contains("cargo test"), "recall stdout={}", r_out);
    assert!(r_out.contains("ERR"), "recall stdout={}", r_out);

    // Verify alt-screen TUI frame spam was NOT indexed!
    let tui_search = env
        .cmd()
        .args(["recall", "--plain", "SECRET_TUI_FRAME_SPAM"])
        .output()
        .unwrap();
    assert_ok(&tui_search, "recall alt-screen check");
    assert!(
        String::from_utf8_lossy(&tui_search.stdout).contains("No matching"),
        "alt-screen spam should be suppressed!"
    );

    // Verify `mement0 gc` and `mement0 daemon --stop` work cleanly
    let gc = env.cmd().args(["gc", "--dry-run"]).output().unwrap();
    assert_ok(&gc, "mement0 gc --dry-run");
    let _ = env.cmd().args(["daemon", "--stop"]).output();
}

#[test]
fn shell_init_and_classify_work() {
    let env = TestEnv::new();
    for sh in ["zsh", "bash", "fish"] {
        let out = env.cmd().args(["init", sh]).output().unwrap();
        assert_ok(&out, &format!("init {}", sh));
        assert!(String::from_utf8_lossy(&out.stdout).contains("whatif"));
    }

    let track = env
        .cmd()
        .args(["classify", "-v", "rm -rf build/"])
        .output()
        .unwrap();
    assert!(track.status.success());

    let bypass = env
        .cmd()
        .args(["classify", "-v", "sudo pacman -Syu"])
        .output()
        .unwrap();
    assert!(!bypass.status.success());
    assert!(String::from_utf8_lossy(&bypass.stdout).contains("bypass"));
}

#[test]
fn security_regressions_sandbox_cli_daemon_and_multicall() {
    let env = TestEnv::new();
    let work = env.work_dir();

    // 1. Single-string `whatif "sudo ..."` is refused upfront
    let sudo_str = env
        .cmd()
        .args(["whatif", "sudo echo pwn"])
        .output()
        .unwrap();
    assert!(!sudo_str.status.success());
    assert!(String::from_utf8_lossy(&sudo_str.stderr).contains("sudo"));

    // 2. Conflicting `whatif --yes --no` is rejected cleanly by Clap
    let conflict = env
        .cmd()
        .args(["whatif", "--yes", "--no", "echo hi"])
        .output()
        .unwrap();
    assert!(!conflict.status.success());

    // 3. Command exiting 124 (like GNU timeout) propagates 124 cleanly without bogus setup error
    let exit124 = env
        .cmd()
        .args(["whatif", "--no", "exit 124"])
        .output()
        .unwrap();
    assert_eq!(exit124.status.code(), Some(124));
    assert!(
        !String::from_utf8_lossy(&exit124.stderr).contains("overlayfs mount failed"),
        "stderr={}",
        String::from_utf8_lossy(&exit124.stderr)
    );

    // 4. Landlock blocks truncate(2) outside workspace & scrubs SSH_AUTH_SOCK inside whatif
    let outside_file = env.outside_dir().join("protected.txt");
    fs::write(&outside_file, "must_survive_truncate\n").unwrap();
    let probe_script = format!(
        "truncate -s 0 {} 2>/dev/null || true; printf 'SOCK=%s\\n' \"$SSH_AUTH_SOCK\"",
        outside_file.display()
    );
    let ll = env
        .cmd()
        .env("SSH_AUTH_SOCK", "/run/user/1000/ssh-agent.sock")
        .args(["whatif", "--no", &probe_script])
        .output()
        .unwrap();
    assert_ok(&ll, "whatif landlock truncate + env scrub");
    assert_eq!(
        fs::read_to_string(&outside_file).unwrap(),
        "must_survive_truncate\n",
        "Landlock ABI v3 must block truncate(2) outside overlaid workspace"
    );
    assert!(
        String::from_utf8_lossy(&ll.stdout).contains("SOCK=\n"),
        "SSH_AUTH_SOCK must be scrubbed inside sandbox; stdout={}",
        String::from_utf8_lossy(&ll.stdout)
    );

    // 5. `daemon --status` and `daemon --stop` do NOT auto-start a stopped mement0d
    let st = env.cmd().args(["daemon", "--status"]).output().unwrap();
    assert!(
        !st.status.success(),
        "stopped daemon --status should exit non-zero"
    );
    assert!(!env.root.path().join("runtime/daemon.sock").exists());

    let stop = env.cmd().args(["daemon", "--stop"]).output().unwrap();
    assert!(stop.status.success());
    assert!(!env.root.path().join("runtime/daemon.sock").exists());

    // 6. Hardlink multicall (`whatif` hard-linked to `mement0`) does NOT fork-bomb!
    let hardlink = env.root.path().join("whatif");
    if fs::hard_link(mement0_bin(), &hardlink).is_ok() {
        let mut hc = Command::new(&hardlink);
        hc.env("MEMENT0_DATA_DIR", env.root.path().join("data"))
            .env("MEMENT0_CACHE_DIR", env.root.path().join("cache"))
            .env("MEMENT0_CONFIG_DIR", env.root.path().join("config"))
            .env("MEMENT0_RUNTIME_DIR", env.root.path().join("runtime"))
            .env_remove("MEMENT0_SESSION_ID")
            .current_dir(&work)
            .args(["--no", "echo multicall_ok > mc.txt"]);
        let out = hc.output().unwrap();
        assert_ok(&out, "hardlinked whatif multicall");
        assert!(!work.join("mc.txt").exists());
    }

    // 7. UUIDv7 8-char colliding prefix + `%` wildcard are rejected instead of rolling back wrong tx
    fs::write(work.join("f1.txt"), "1").unwrap();
    fs::write(work.join("f2.txt"), "2").unwrap();
    assert_ok(
        &env.cmd().args(["trace", "rm", "f1.txt"]).output().unwrap(),
        "trace rm f1",
    );
    assert_ok(
        &env.cmd().args(["trace", "rm", "f2.txt"]).output().unwrap(),
        "trace rm f2",
    );

    let wild = env.cmd().args(["undo", "%"]).output().unwrap();
    assert!(
        !wild.status.success(),
        "LIKE wildcard `%` must not match transactions"
    );
    assert!(!work.join("f1.txt").exists() && !work.join("f2.txt").exists());
}
