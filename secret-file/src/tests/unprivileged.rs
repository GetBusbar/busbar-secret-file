// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Reruns a file-mode test without root, which bypasses file modes.

use std::os::unix::fs::{chown, MetadataExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::Command;

const RERUN: &str = "BUSBAR_SECRET_FILE_UNPRIVILEGED_RERUN";
const NOBODY: u32 = 65534;

/// Returns false unless this process is root, judged by the owner of `created`, a file it just made.
/// As root, runs `test` in an unprivileged child, asserts that it passed there and returns true.
pub(super) fn reran_without_root(created: &Path, test: &str) -> bool {
    if std::fs::metadata(created).expect("the created file").uid() != 0 {
        return false;
    }
    assert!(
        std::env::var_os(RERUN).is_none(),
        "the unprivileged rerun still creates files as root"
    );
    let made = Command::new("mktemp")
        .args(["-d", "/tmp/busbar-secret-file-rerun-XXXXXX"])
        .output()
        .expect("run mktemp");
    assert!(made.status.success(), "mktemp: {}", made.status);
    let dir = Path::new(std::str::from_utf8(&made.stdout).unwrap().trim_end());
    // The target dir may sit under a path only root can traverse, so the child runs a copy. `cp` writes
    // it: a write handle in this process could leak into a concurrent fork and fail the exec as busy.
    let binary = dir.join("test");
    let copied = Command::new("cp")
        .arg(std::env::current_exe().expect("the test binary"))
        .arg(&binary)
        .status()
        .expect("run cp");
    assert!(copied.success(), "cp: {copied}");
    for path in [dir, binary.as_path()] {
        chown(path, Some(NOBODY), Some(NOBODY)).expect("hand the copy to the unprivileged user");
    }
    let child = Command::new(&binary)
        .args(["--exact", test])
        .env(RERUN, "1")
        // The inherited TMPDIR may be writable by root only.
        .env("TMPDIR", dir)
        .uid(NOBODY)
        .gid(NOBODY)
        .output();
    let _ = std::fs::remove_dir_all(dir);
    let child = child.expect("spawn the unprivileged rerun");
    let stdout = String::from_utf8_lossy(&child.stdout);
    // A name that matches no test also exits 0, so the one pass is asserted too.
    assert!(
        child.status.success() && stdout.contains("1 passed"),
        "the unprivileged rerun failed ({}):\n{stdout}\n{}",
        child.status,
        String::from_utf8_lossy(&child.stderr)
    );
    true
}
