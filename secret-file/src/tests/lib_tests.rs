// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `file` source's every fail-closed branch, with 1.5.5's texts (moved with the source from
//! busbar's `plugin-loader/src/builtin_secret.rs`).

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// The instance settings as the door judges them (`validate`, `open`, `refresh`).
fn instance_settings(bytes: &[u8]) -> Result<(), String> {
    crate::migrate::settle(bytes).map_err(|fail| {
        assert_eq!(fail.code(), busbar_plugin_sdk::fail::refused::R_CONFIG);
        fail.text().to_owned()
    })
}

/// An owned process-unique private 0700 temporary directory that removes itself and all
/// contents on drop, so parallel tests stay isolated and non-Linux directory permission checks
/// do not see a 01777 system temp directory or leak leftover directories.
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "busbar-secret-file-t-{tag}-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(dir)
    }

    #[cfg(unix)]
    fn new_short_for_socket() -> Self {
        static CTR: AtomicU64 = AtomicU64::new(0);
        let name = format!(
            "bsf-{}-{}",
            std::process::id(),
            CTR.fetch_add(1, Ordering::SeqCst)
        );
        let candidate = std::env::temp_dir().join(&name);
        let dir = if candidate.join("s").as_os_str().len() < 100 {
            candidate
        } else {
            std::path::PathBuf::from("/tmp").join(&name)
        };
        std::fs::create_dir_all(&dir).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(dir)
    }

    fn path(&self, name: &str) -> std::path::PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn path(p: &std::path::Path) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    m.insert("path".into(), p.to_string_lossy().into_owned().into());
    m
}

/// A reference's settings resolved to the file's bytes: the reference judged, then the file read.
fn resolve(settings: serde_json::Map<String, serde_json::Value>) -> SecretResult<SecureVec> {
    resolve_path(&reference_path(settings)?)
}

/// A path as a refusal names it.
fn shown(path: &str) -> String {
    Shown(path).to_string()
}

#[test]
fn a_file_resolves_byte_for_byte_untrimmed() {
    let dir = TempDir::new("ok");
    let p = dir.path("secret");
    std::fs::write(&p, b"file-secret\n").unwrap();
    assert_eq!(
        resolve(path(&p)).expect("resolves").as_slice(),
        b"file-secret\n"
    );
    std::fs::write(&p, [0u8, 0xff, 0x10]).unwrap();
    assert!(
        resolve(path(&p)).expect("resolves").as_slice() == [0u8, 0xff, 0x10],
        "binary keeps resolving"
    );
}

/// AS 1.5.5 (`crates/busbar/src/config/secret.rs` `resolve_builtin`): an EMPTY file is refused, and
/// a whitespace-only one RESOLVES, its bytes untouched.
#[test]
fn an_empty_file_is_refused_and_a_blank_one_resolves_as_in_1_5_5() {
    let dir = TempDir::new("empty");
    let p = dir.path("secret");
    std::fs::write(&p, b"").unwrap();
    let e = resolve(path(&p)).expect_err("refused");
    let d = p.display();
    assert_eq!(
        e.message,
        format!(
            "secret file:{d} resolved to an EMPTY file; a secret must be non-empty (fail-closed)"
        )
    );
    assert_eq!(e.kind, SecretErrorKind::Invalid);
    std::fs::write(&p, b" \n\t").unwrap();
    assert!(
        resolve(path(&p))
            .expect("a blank file resolves, as in 1.5.5")
            .as_slice()
            == b" \n\t"
    );
    let _ = std::fs::remove_file(&p);
}

#[test]
fn a_missing_file_is_not_found_naming_the_path() {
    let dir = TempDir::new("missing");
    let p = dir.path("secret");
    let e = resolve(path(&p)).expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::NotFound);
    assert!(
        e.message
            .starts_with(&format!("secret file:{} cannot resolve: ", p.display())),
        "{}",
        e.message
    );
}

#[test]
fn a_large_file_resolves_whole_as_1_5_5_read_it() {
    let dir = TempDir::new("large");
    let p = dir.path("secret");
    let large: Vec<u8> = (0..3 * 1024 * 1024 + 7)
        .map(|i| b'a' + (i % 26) as u8)
        .collect();
    std::fs::write(&p, &large).unwrap();
    assert_eq!(resolve(path(&p)).expect("resolves").as_slice(), large);
}

#[cfg(unix)]
#[test]
fn a_device_node_is_refused_and_never_read() {
    let e = read_file("/dev/zero").expect_err("refused");
    assert_eq!(
        e.message,
        "secret file:/dev/zero cannot resolve: the path is not a regular file (it is a device \
         node or fifo); a `file:` secret must name a regular file holding the credential bytes \
         (fail-closed)"
    );
    assert_eq!(e.kind, SecretErrorKind::Invalid);
}

/// The refusal a file above the secret kind's answer bound reads as: the path, never the content.
fn over_bound_text(p: &str) -> String {
    format!(
        "secret file:{p} cannot resolve: the file is larger than {HARD_MAX_BYTES} bytes, the most \
         a secret may hold (fail-closed)"
    )
}

#[test]
fn a_file_above_the_answer_bound_is_refused_naming_the_path() {
    let dir = TempDir::new("over");
    let p = dir.path("secret");
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(HARD_MAX_BYTES + 1).unwrap();
    drop(f);
    let e = resolve(path(&p)).expect_err("refused");
    assert_eq!(e.message, over_bound_text(&p.display().to_string()));
    assert_eq!(e.kind, SecretErrorKind::Invalid);
}

/// NEGATIVE CONTROL for the bound: a file of exactly `HARD_MAX_BYTES` resolves whole.
#[test]
fn a_file_at_the_answer_bound_resolves_whole() {
    let dir = TempDir::new("at-bound");
    let p = dir.path("secret");
    let f = std::fs::File::create(&p).unwrap();
    f.set_len(HARD_MAX_BYTES).unwrap();
    drop(f);
    let got = resolve(path(&p));
    let got = got.expect("a file at the bound resolves");
    assert_eq!(got.len() as u64, HARD_MAX_BYTES);
    assert!(got.iter().all(|&byte| byte == 0), "the file's bytes, whole");
}

/// The bound leaves room for the framing: a file at `HARD_MAX_BYTES` answers as one VALUE record
/// that still fits the reply cap the plugin advertises (`max_out`).
#[test]
fn a_value_at_the_answer_bound_fits_the_advertised_reply_cap() {
    let framed = busbar_plugin_sdk::records::record_size(MAX_SECRET_LEN).expect("no overflow");
    assert!(
        framed as u64 <= MAX_REPLY_BYTES,
        "{framed} bytes framed exceed the {MAX_REPLY_BYTES}-byte reply cap"
    );
}

#[cfg(unix)]
#[test]
fn a_fifo_is_refused_at_once_never_waited_on() {
    let dir = TempDir::new("fifo");
    let fifo = dir.path("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success(), "mkfifo made the fifo");
    let (tx, rx) = std::sync::mpsc::channel();
    let at = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_file(at.to_str().unwrap()).map(|_| ()));
    });
    let answered = rx.recv_timeout(std::time::Duration::from_secs(5));
    let e = answered
        .expect("the open answered without waiting for a writer")
        .expect_err("a fifo is refused");
    assert_eq!(e.kind, SecretErrorKind::Invalid);
    assert!(
        e.message
            .contains("is not a regular file (it is a device node or fifo)"),
        "{}",
        e.message
    );
}

#[test]
fn a_directory_is_refused_as_not_a_regular_file() {
    let dir = TempDir::new("dir");
    let d = dir.path("sub");
    std::fs::create_dir_all(&d).unwrap();
    let e = resolve(path(&d)).expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Invalid);
    assert!(
        e.message
            .contains("is not a regular file (it is a directory)"),
        "{}",
        e.message
    );
}

#[cfg(unix)]
#[test]
fn a_symlink_to_a_regular_file_still_resolves() {
    let dir = TempDir::new("symlink");
    let (target, link) = (dir.path("target"), dir.path("link"));
    std::fs::write(&target, b"via-link").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert_eq!(
        resolve(path(&link)).expect("resolves").as_slice(),
        b"via-link"
    );
}

/// A reference names its file and nothing else: a missing or blank `path` is refused with the
/// missing-path text, and any other setting (a typo, a key meant for another source, a key carrying
/// newlines, named escaped) is refused naming it, ahead of a missing or blank path. Every refusal
/// is INVALID.
#[test]
fn a_reference_other_than_one_path_is_refused_invalid() {
    fn extra(key: &str) -> String {
        format!(
            "secret module 'file' does not take settings.{key}; a reference names only \
             settings.path (fail-closed)"
        )
    }
    let missing = "secret module 'file' requires settings.path naming the file \
                   (e.g. `{ file: /run/secrets/x }` or `{ module: file, settings: { path: /run/secrets/x } }`)";
    for (settings, expected) in [
        (serde_json::json!({}), missing.to_owned()),
        (serde_json::json!({"path":"  "}), missing.to_owned()),
        (serde_json::json!({"path":"\t\n"}), missing.to_owned()),
        (
            serde_json::json!({"path":"/run/secrets/x","key":"X"}),
            extra("key"),
        ),
        (serde_json::json!({"paht":"/x"}), extra("paht")),
        (serde_json::json!({"path":"  ","key":"X"}), extra("key")),
        (serde_json::json!({"a\n\nb":1}), extra("a\\n\\nb")),
    ] {
        let serde_json::Value::Object(settings) = settings else {
            unreachable!("fixture settings are an object");
        };
        let e = resolve(settings).expect_err("refused");
        assert_eq!(e.kind, SecretErrorKind::Invalid, "{expected}");
        assert_eq!(e.message, expected);
    }
}

#[test]
fn settings_that_are_not_an_object_are_invalid() {
    assert!(settings_of(b"").unwrap().is_empty());
    let e = settings_of(b"[1]").unwrap_err();
    assert_eq!(e.kind, SecretErrorKind::Invalid);
}

/// A PATH THE OPERATOR GOT WRONG IS A CONFIG ERROR, NOT AN OUTAGE (App. A B.2; the contract's
/// `SecretErrorKind` taxonomy): a path through a regular file, a directory, an over-long or
/// NUL-bearing name read as `Invalid`; only a transient I/O failure is `Unavailable`, and anything
/// else defaults to the config kind.
#[test]
fn an_io_error_is_classified_config_or_transient_by_its_kind() {
    use std::io::{Error, ErrorKind};
    for kind in [
        ErrorKind::NotADirectory,
        ErrorKind::IsADirectory,
        ErrorKind::InvalidFilename,
        ErrorKind::InvalidInput,
        ErrorKind::Unsupported,
    ] {
        assert_eq!(
            io_refusal("/p", &Error::from(kind)).kind,
            SecretErrorKind::Invalid,
            "{kind:?}"
        );
    }
    for kind in [
        ErrorKind::Interrupted,
        ErrorKind::TimedOut,
        ErrorKind::UnexpectedEof,
        ErrorKind::WouldBlock,
        ErrorKind::ResourceBusy,
        ErrorKind::StaleNetworkFileHandle,
        ErrorKind::NetworkDown,
        ErrorKind::NetworkUnreachable,
        ErrorKind::HostUnreachable,
        ErrorKind::ConnectionRefused,
        ErrorKind::ConnectionReset,
        ErrorKind::ConnectionAborted,
        ErrorKind::NotConnected,
        ErrorKind::OutOfMemory,
    ] {
        assert_eq!(
            io_refusal("/p", &Error::from(kind)).kind,
            SecretErrorKind::Unavailable,
            "{kind:?}"
        );
    }
    #[cfg(unix)]
    {
        for errno in [libc::EMFILE, libc::ENFILE, libc::EIO] {
            assert_eq!(
                io_refusal("/p", &Error::from_raw_os_error(errno)).kind,
                SecretErrorKind::Unavailable,
                "errno {errno}"
            );
        }
    }
    assert_eq!(
        io_refusal("/p", &Error::from(ErrorKind::NotFound)).kind,
        SecretErrorKind::NotFound
    );
    assert_eq!(
        io_refusal("/p", &Error::from(ErrorKind::PermissionDenied)).kind,
        SecretErrorKind::Denied
    );
}

/// A file whose reported length no allocation can hold (a sparse 8 TiB file) is refused at the
/// answer bound, naming the path, before any buffer is sized from its length; it never aborts.
#[cfg(target_os = "linux")]
#[test]
fn a_length_no_allocation_can_hold_is_refused_not_an_abort() {
    let dir = TempDir::new("huge");
    let at = dir.path("sparse");
    let file = std::fs::File::create(&at).unwrap();
    file.set_len(1 << 43).expect("a sparse file of that length");
    drop(file);
    let e = resolve(path(&at)).expect_err("refused");
    assert_eq!(e.message, over_bound_text(&at.display().to_string()));
}

#[cfg(target_os = "linux")]
#[test]
fn a_file_longer_than_its_stated_length_resolves_whole() {
    let long = "x".repeat(40 * 1024);
    // The shell waits in its own `read` on a pipe this test holds open: it starts no process of its
    // own, so killing it leaves none behind.
    let argv = ["/bin/sh", "-c", "read wait", "sh", &long];
    let mut expected = Vec::new();
    for arg in argv {
        expected.extend_from_slice(arg.as_bytes());
        expected.push(0);
    }
    let mut child = std::process::Command::new(argv[0])
        .args(&argv[1..])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("sh runs");
    let at = std::path::PathBuf::from(format!("/proc/{}/cmdline", child.id()));

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::fs::read(&at).map_or(true, |b| b != expected) && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let stated = std::fs::metadata(&at).map(|m| (m.is_file(), m.len()));
    let read = resolve(path(&at));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(
        stated.expect("the child's cmdline"),
        (true, 0),
        "a regular file stating length 0"
    );
    let read = read.expect("the cmdline resolves");
    assert_eq!(
        read.len(),
        expected.len(),
        "resolved whole, nothing dropped"
    );
    assert_eq!(read.as_slice(), expected, "resolved byte for byte");
}

/// The refusal names the path ONCE (before `cannot resolve: `), not again in the cause (sibling
/// review 2026-10-25).
#[test]
fn a_non_regular_file_refusal_names_the_path_once() {
    let dir = TempDir::new("dir-once");
    let d = dir.path("sub");
    std::fs::create_dir_all(&d).unwrap();
    let e = resolve(path(&d)).expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Invalid);
    assert_eq!(
        e.message.matches(d.to_str().unwrap()).count(),
        1,
        "{}",
        e.message
    );
}

/// The source takes no instance settings: none or an empty object opens it, and a setting is
/// refused naming it.
#[test]
fn instance_settings_are_none_and_a_setting_is_refused_naming_it() {
    assert_eq!(instance_settings(b""), Ok(()));
    assert_eq!(instance_settings(b"{}"), Ok(()));
    assert_eq!(
        instance_settings(br#"{"path":"/x"}"#),
        Err(
            "secret module 'file' takes no settings; remove settings.path (each reference \
             names its file in its own settings.path)"
                .to_string()
        )
    );
    for bad in [&b"[1]"[..], b"null", b"\"x\""] {
        assert_eq!(
            instance_settings(bad),
            Err("settings: must be a JSON object".to_string()),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_eq!(
        instance_settings(b"{"),
        Err("settings: EOF while parsing an object at line 1 column 1".to_string())
    );
    // codeaudit round 1: a setting key carrying control characters is named escaped, so the refusal stays one line.
    assert_eq!(
        instance_settings(b"{\"a\\nb\\u001b\":1}"),
        Err(
            "secret module 'file' takes no settings; remove settings.a\\nb\\u{1b} (each reference \
             names its file in its own settings.path)"
                .to_string()
        )
    );
}

/// Root opens anything, so a 0o000 path would not be denied. `libc::geteuid` is unsafe and this
/// crate forbids unsafe, so read the effective uid off the owner of a file just created.
#[cfg(unix)]
fn running_as_root() -> bool {
    let dir = TempDir::new("euid-probe");
    let probe = dir.path("probe");
    std::fs::write(&probe, b"x").unwrap();
    std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&probe).unwrap()) == 0
}

#[cfg(unix)]
#[test]
fn an_unopenable_directory_is_refused_as_a_directory() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("dir-denied");
    let d = dir.path("sub");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o000)).unwrap();
    let e = resolve(path(&d));
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
    let e = e.expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Invalid, "{}", e.message);
    assert!(
        e.message
            .contains("is not a regular file (it is a directory)"),
        "{}",
        e.message
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_regular_file_is_refused_as_denied() {
    use std::os::unix::fs::PermissionsExt;
    if running_as_root() {
        return;
    }
    let dir = TempDir::new("file-denied");
    let f = dir.path("secret");
    std::fs::write(&f, b"s3cret").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
    let denied = std::fs::File::open(&f).expect_err("0o000 is unreadable");
    let e = resolve(path(&f));
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    let e = e.expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Denied, "{}", e.message);
    assert_eq!(
        e.message,
        format!("secret file:{} cannot resolve: {denied}", f.display())
    );
}

/// A reader that is interrupted once before each chunk it yields, as an EINTR during `read(2)`.
struct Interrupting {
    data: &'static [u8],
    interrupt_next: bool,
}

impl std::io::Read for Interrupting {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.interrupt_next {
            self.interrupt_next = false;
            return Err(std::io::Error::from(std::io::ErrorKind::Interrupted));
        }
        self.interrupt_next = true;
        let n = self.data.len().min(out.len()).min(3);
        out[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

/// An interrupted read is retried: the secret resolves whole, byte for byte.
#[test]
fn an_interrupted_read_is_retried_and_resolves_whole() {
    let mut r = Interrupting {
        data: b"interrupted-secret",
        interrupt_next: true,
    };
    let got = read_bounded(&mut r, 0, "/p/eintr").expect("resolves");
    assert_eq!(got.as_slice(), b"interrupted-secret");
}

/// A reader yielding `left` copies of one byte, in whatever sizes it is asked for, then either the
/// end or an I/O error.
struct Repeat {
    left: usize,
    byte: u8,
    then_err: bool,
}

impl std::io::Read for Repeat {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return if self.then_err {
                Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
            } else {
                Ok(0)
            };
        }
        let n = self.left.min(out.len());
        out[..n].fill(self.byte);
        self.left -= n;
        Ok(n)
    }
}

/// The mid-read bound: a reader that reports length 0 is refused one byte past the limit,
/// naming the path.
#[test]
fn a_reader_past_the_bound_mid_read_is_refused_naming_the_path() {
    let mut r = Repeat {
        left: MAX_SECRET_LEN + 1,
        byte: b'z',
        then_err: false,
    };
    let e = read_bounded(&mut r, 0, "/p/over").expect_err("refused");
    assert_eq!(e.message, over_bound_text("/p/over"));
    assert_eq!(e.kind, SecretErrorKind::Invalid);
}

/// NEGATIVE CONTROL for the mid-read bound: exactly the limit against a stated length of 0
/// resolves whole.
#[test]
fn a_reader_at_the_bound_mid_read_resolves_whole() {
    let mut r = Repeat {
        left: MAX_SECRET_LEN,
        byte: b'q',
        then_err: false,
    };
    let got = read_bounded(&mut r, 0, "/p/at").expect("resolves");
    assert_eq!(got.len(), MAX_SECRET_LEN);
    assert!(got.iter().all(|&byte| byte == b'q'));
}

/// An I/O error after some bytes is refused with the io text, kind by [`io_refusal`].
#[test]
fn a_reader_failing_mid_read_is_refused_with_the_io_text() {
    let mut r = Repeat {
        left: 20_000,
        byte: b'e',
        then_err: true,
    };
    let e = read_bounded(&mut r, 0, "/p/err").expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Unavailable);
    assert_eq!(
        e.message,
        format!(
            "secret file:/p/err cannot resolve: {}",
            std::io::Error::from(std::io::ErrorKind::TimedOut)
        )
    );
}

/// A stated length smaller than the data forces the growth branch; every byte survives it.
#[test]
fn a_reader_longer_than_its_hint_grows_and_resolves_whole() {
    let data: Vec<u8> = (0..100_000_u32).map(|i| (i % 251) as u8).collect();
    let got = read_bounded(&mut data.as_slice(), 10, "/p/grow").expect("resolves");
    assert_eq!(got.len(), data.len());
    assert_eq!(got.as_slice(), data);
}

/// RED (codeaudit secret-file LOW): a fifo (or device node) the process may not open is refused as
/// not a regular file (INVALID), as an openable one is, not DENIED "Permission denied"; the path's
/// type is judged before the open, so the open (and any device driver's open) never happens.
/// RED before the fix: it answered DENIED. As root the open succeeds and the answer is the same.
#[cfg(unix)]
#[test]
fn an_unopenable_fifo_is_refused_as_not_a_regular_file() {
    use std::os::unix::fs::PermissionsExt;
    let dir = TempDir::new("fifo-denied");
    let fifo = dir.path("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo runs");
    assert!(made.success(), "mkfifo made the fifo");
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o000)).unwrap();
    let e = resolve(path(&fifo));
    let e = e.expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Invalid, "{}", e.message);
    assert_eq!(
        e.message,
        format!(
            "secret file:{} cannot resolve: the path is not a regular file (it is a device node or \
             fifo); a `file:` secret must name a regular file holding the credential bytes \
             (fail-closed)",
            fifo.display()
        )
    );
}

/// RED (codeaudit secret-file LOW): a path carrying control characters (a YAML block scalar's
/// kept newline, a pasted CR or ESC) is named ESCAPED in every refusal, so the refusal stays one
/// well-formed line and shows why the path did not match, as an unknown setting key already is.
#[test]
fn a_path_with_control_characters_is_named_escaped_in_a_well_formed_refusal() {
    let dir = TempDir::new("ctl-missing");
    let missing = dir.path("missing");
    let raw = format!("{}\n\u{1b}[2J\r\u{2028}\u{2029}", missing.display());
    let mut settings = serde_json::Map::new();
    settings.insert("path".into(), raw.into());
    let e = resolve(settings).expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::NotFound, "{}", e.message);
    assert!(
        !e.message
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')),
        "{:?}",
        e.message
    );
    assert!(
        e.message.starts_with(&format!(
            "secret file:{}\\n\\u{{1b}}[2J\\r\\u{{2028}}\\u{{2029}} cannot resolve: ",
            missing.display()
        )),
        "{:?}",
        e.message
    );

    // A file name holding a newline exists only where the filesystem allows one (not Windows).
    #[cfg(unix)]
    {
        let empty = dir.path("ctl-empty\n");
        std::fs::write(&empty, b"").unwrap();
        let e = resolve(path(&empty)).expect_err("refused");
        assert_eq!(e.kind, SecretErrorKind::Invalid, "{}", e.message);
        assert!(e.message.contains("EMPTY"), "{:?}", e.message);
        assert!(!e.message.chars().any(char::is_control), "{:?}", e.message);
    }

    let over = over_bound("/run/secrets/x\n");
    assert!(
        !over.message.chars().any(char::is_control),
        "{:?}",
        over.message
    );
}

/// RED (codeaudit secret-file NIT): a unix socket is refused (INVALID, never opened) as what it
/// is, not misnamed "a device node or fifo".
#[cfg(unix)]
#[test]
fn a_socket_is_refused_as_a_socket() {
    let dir = TempDir::new_short_for_socket();
    let sock = dir.path("s");
    assert!(
        sock.as_os_str().len() < 104,
        "socket path {:?} must fit platform sun_path limit",
        sock
    );
    let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind the socket");
    let e = resolve(path(&sock));
    drop(listener);
    let e = e.expect_err("refused");
    assert_eq!(e.kind, SecretErrorKind::Invalid, "{}", e.message);
    assert!(
        e.message.contains("is not a regular file (it is a socket)"),
        "{}",
        e.message
    );
}

/// A non-blank path is opened exactly as written: a name with leading and trailing spaces names
/// that file, never its trimmed spelling (the blank check trims; the open must not).
#[test]
fn a_non_blank_path_is_opened_untrimmed() {
    let dir = TempDir::new("untrimmed");
    let spaced = dir.path(" key ");
    std::fs::write(&spaced, b"spaced").unwrap();
    std::fs::write(dir.path("key"), b"trimmed").unwrap();
    let got = resolve(path(&spaced));
    assert_eq!(got.expect("resolves").as_slice(), b"spaced");
}

/// The map-free reading of a reference's raw settings answers exactly what the SDK's map then
/// [`reference_path`] answer: the same path, or the same refusal kind and text, for every shape.
#[test]
fn the_borrowed_reference_reading_matches_the_map_reading_for_every_shape() {
    let corpus: &[&[u8]] = &[
        br#"{"path":"/run/secrets/x"}"#,
        br#" { "path" : "/run/secrets/x" } "#,
        br#"{"path":"A","path":"B"}"#,
        br#"{"path":1,"path":"B"}"#,
        br#"{"path":"A","path":1}"#,
        br#"{"path":"A","other":1}"#,
        br#"{"zeta":1,"alpha":2,"path":"A"}"#,
        br#"{"path":"A"}"#,
        br#"{"path":" spaced "}"#,
        br#"{"path":"  "}"#,
        br#"{"path":"\t\n"}"#,
        br#"{"path":""}"#,
        br#"{"path":null}"#,
        br#"{"path":["A"]}"#,
        br#"{"path":{"x":"A"}}"#,
        br#"{"a\n\nb":1}"#,
        br#"{}"#,
        b"",
        b"[]",
        b"\"path\"",
        b"null",
        br#"{"path":"A"} x"#,
        br#"{"path":"A",}"#,
        br#"{"path":"A""#,
        br#"{"path":"\ud800"}"#,
        b"{\"path\":\"\xff\"}",
        b"{\"path\":\"/p/\\u00e4\\n\"}",
        br#"{"path":"A","x":1e400}"#,
        br#"{"path":"/p/\"q\"/\\b"}"#,
    ];
    for bytes in corpus {
        let map = settings_of(bytes).and_then(reference_path);
        let fast = reference(bytes).map(Cow::into_owned);
        match (map, fast) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{:?}", String::from_utf8_lossy(bytes)),
            (Err(a), Err(b)) => {
                assert_eq!(a.kind, b.kind, "{:?}", String::from_utf8_lossy(bytes));
                assert_eq!(a.message, b.message, "{:?}", String::from_utf8_lossy(bytes));
            }
            (a, b) => panic!(
                "{:?}: map {:?} vs borrowed {:?}",
                String::from_utf8_lossy(bytes),
                a.map_err(|e| e.message),
                b.map_err(|e| e.message)
            ),
        }
    }
}

/// The plain `{"path":"P"}` is read without copying the path: it is borrowed from the settings
/// bytes themselves.
#[test]
fn a_plain_reference_borrows_its_path_from_the_settings_bytes() {
    let bytes = br#"{"path":"/run/secrets/x"}"#;
    match reference(bytes).expect("names the path") {
        Cow::Borrowed(path) => {
            assert_eq!(path, "/run/secrets/x");
            assert!(bytes.as_ptr_range().contains(&path.as_ptr()), "borrowed");
        }
        Cow::Owned(path) => panic!("copied {path:?}"),
    }
}

/// An escaped path is decoded as an owned string. A plain path can borrow even with an escaped key.
#[test]
fn an_escaped_reference_answers_the_decoded_path() {
    assert!(matches!(
        sole_path(br#"{"path":"/p/\"q\"/\\b"}"#),
        Some(Cow::Owned(path)) if path == "/p/\"q\"/\\b"
    ));
    // The key `path` with its `t` written as a JSON unicode escape (backslash, `u0074`).
    let escaped_key = [&br#"{"pa\"#[..], br#"u0074h":"/run/secrets/x"}"#].concat();
    assert!(
        escaped_key.windows(2).any(|w| w == br"\u"),
        "the key holds the escape"
    );
    assert!(matches!(
        sole_path(&escaped_key),
        Some(Cow::Borrowed("/run/secrets/x"))
    ));
}

/// The one-buffer `shown` names every path exactly as the per-character build it replaced did.
#[test]
fn a_shown_path_matches_the_per_character_escape() {
    let per_char = |path: &str| -> String {
        path.chars()
            .map(|c| {
                if c.is_control() {
                    c.escape_debug().to_string()
                } else {
                    c.to_string()
                }
            })
            .collect()
    };
    for path in [
        "",
        "/run/secrets/x",
        "/p/\u{e4}\u{1F600} \"q\" \\b",
        "/p/a\nb\r\t\u{1b}[2J\u{0}\u{7f}\u{85}",
        "\u{200b}\u{feff}/x",
    ] {
        assert_eq!(shown(path), per_char(path), "{path:?}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_open_pins_target_before_reopening_for_read() {
    let dir = TempDir::new("pin");
    let target = dir.path("pin-target");
    let link = dir.path("pin-link");
    std::fs::write(&target, b"pinned-secret").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let link_str = link.to_str().unwrap();
    let (mut file, md) = open_regular_after_pin(link_str, || {
        // Swap the path to point at a device node between the type check and read-open.
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/dev/zero", &link).unwrap();
    })
    .expect("reopens the originally pinned regular file");
    let bytes = read_bounded(&mut file, md.len(), link_str).expect("reads pinned bytes");
    assert_eq!(bytes.as_slice(), b"pinned-secret");
}

#[test]
fn linux_missing_procfs_reports_explicit_unavailable_prerequisite() {
    for kind in [
        std::io::ErrorKind::NotFound,
        std::io::ErrorKind::NotADirectory,
    ] {
        let err = procfs_reopen_error("/run/secrets/db", &std::io::Error::from(kind));
        assert_eq!(err.kind, SecretErrorKind::Unavailable, "{}", err.message);
        assert!(err.message.contains("/proc/self/fd"), "{}", err.message);
        assert!(err.message.contains("procfs"), "{}", err.message);
        assert_eq!(
            err.message.matches("/run/secrets/db").count(),
            1,
            "{}",
            err.message
        );
    }
    let denied = procfs_reopen_error(
        "/run/secrets/db",
        &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    );
    assert_eq!(denied.kind, SecretErrorKind::Denied, "{}", denied.message);

    #[cfg(target_os = "linux")]
    {
        let dir = TempDir::new("missing-procfs");
        let target = dir.path("target");
        std::fs::write(&target, b"secret-bytes").unwrap();
        let target_str = target.to_str().unwrap();
        let missing_proc = dir.path("no-proc-fd");
        let err = open_regular_with_proc_dir(target_str, missing_proc.to_str().unwrap(), || {})
            .expect_err("reopening without /proc/self/fd must fail explicitly");
        assert_eq!(err.kind, SecretErrorKind::Unavailable, "{}", err.message);
        assert!(err.message.contains("/proc/self/fd"), "{}", err.message);
        assert!(err.message.contains("procfs"), "{}", err.message);
        assert_eq!(
            err.message.matches(target_str).count(),
            1,
            "{}",
            err.message
        );
    }
}

#[cfg(unix)]
#[test]
fn non_linux_open_rejects_world_writable_directories_and_allows_private_directories() {
    use std::os::unix::fs::PermissionsExt;

    let guard_dir = TempDir::new("non-linux-guard");
    let root = guard_dir.path("root");
    let private_dir = root.join("private");
    let group_dir = root.join("group");
    let world_dir = root.join("world");
    let sticky_dir = root.join("sticky");
    let nested_under_world = world_dir.join("sub");
    std::fs::create_dir_all(&private_dir).unwrap();
    std::fs::create_dir_all(&group_dir).unwrap();
    std::fs::create_dir_all(&world_dir).unwrap();
    std::fs::create_dir_all(&sticky_dir).unwrap();
    std::fs::create_dir_all(&nested_under_world).unwrap();

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(&group_dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    std::fs::set_permissions(&world_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::set_permissions(&sticky_dir, std::fs::Permissions::from_mode(0o1777)).unwrap();
    std::fs::set_permissions(&nested_under_world, std::fs::Permissions::from_mode(0o700)).unwrap();

    let private_file = private_dir.join("ok");
    let group_file = group_dir.join("bad");
    let world_file = world_dir.join("bad");
    let sticky_file = sticky_dir.join("bad");
    let nested_file = nested_under_world.join("bad");
    let link_to_world = private_dir.join("link");
    std::fs::write(&private_file, b"private-secret").unwrap();
    std::fs::write(&group_file, b"group-secret").unwrap();
    std::fs::write(&world_file, b"world-secret").unwrap();
    std::fs::write(&sticky_file, b"sticky-secret").unwrap();
    std::fs::write(&nested_file, b"nested-secret").unwrap();
    std::os::unix::fs::symlink(&world_file, &link_to_world).unwrap();

    let (mut file, md) =
        open_regular_non_linux(private_file.to_str().unwrap()).expect("private dir opens");
    let bytes =
        read_bounded(&mut file, md.len(), private_file.to_str().unwrap()).expect("reads bytes");
    assert_eq!(bytes.as_slice(), b"private-secret");

    for bad in [
        &group_file,
        &world_file,
        &sticky_file,
        &nested_file,
        &link_to_world,
    ] {
        let err = open_regular_non_linux(bad.to_str().unwrap())
            .expect_err("group- or world-writable directory or ancestor must be refused");
        assert_eq!(err.kind, SecretErrorKind::Invalid, "{}", err.message);
        assert!(err.message.contains("world-writable"), "{}", err.message);
    }
}

#[test]
fn offline_resolution_flag_matches_dropped_in_feature() {
    use busbar_plugin_sdk::typed::secret::Secret;
    assert_eq!(
        <crate::door::File as Secret>::OFFLINE,
        !cfg!(feature = "dropped-in")
    );
}

#[test]
fn concurrent_file_truncation_is_refused_as_unavailable() {
    use std::io::Write as _;

    let dir = TempDir::new("truncated-mid-read");
    let p = dir.path("secret");
    let mut writer = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&p)
        .unwrap();
    writer.write_all(&vec![b'x'; 128 * 1024]).unwrap();
    writer.flush().unwrap();

    let mut reader = std::fs::File::open(&p).unwrap();
    let initial_md = reader.metadata().unwrap();
    let mut truncated = false;
    let err = read_regular_file(&mut reader, &initial_md, p.to_str().unwrap(), || {
        if !truncated {
            truncated = true;
            writer.set_len(0).unwrap();
        }
    })
    .expect_err("truncated file must fail closed as unavailable");
    assert_eq!(err.kind, SecretErrorKind::Unavailable, "{}", err.message);
    assert!(err.message.contains("truncated"), "{}", err.message);
}

#[test]
fn concurrent_truncate_and_regrow_is_refused_as_unavailable() {
    use std::io::{Seek as _, Write as _};

    let dir = TempDir::new("truncate-regrow");
    let p = dir.path("secret");
    let mut writer = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&p)
        .unwrap();
    writer.write_all(&vec![b'a'; 128 * 1024]).unwrap();
    writer.flush().unwrap();

    let mut reader = std::fs::File::open(&p).unwrap();
    let initial_md = reader.metadata().unwrap();
    let writer = std::cell::RefCell::new(writer);
    let mut truncated = false;
    let mut regrown = false;
    let err = read_regular_file_with_hooks(
        &mut reader,
        &initial_md,
        p.to_str().unwrap(),
        || {
            if !truncated {
                truncated = true;
                // Truncate after the first chunk so the next read observes premature EOF.
                writer.borrow_mut().set_len(0).unwrap();
            }
        },
        || {
            if !regrown {
                regrown = true;
                // Regrow to >= initial_len after premature EOF and before metadata validation.
                let mut w = writer.borrow_mut();
                w.seek(std::io::SeekFrom::Start(0)).unwrap();
                w.write_all(&vec![b'b'; 128 * 1024]).unwrap();
                w.flush().unwrap();
            }
        },
    )
    .expect_err("truncate-then-regrow must fail closed as unavailable");
    assert_eq!(err.kind, SecretErrorKind::Unavailable, "{}", err.message);
    assert!(err.message.contains("truncated"), "{}", err.message);
}

#[test]
fn concurrent_in_place_rewrite_is_refused_as_unavailable() {
    use std::io::{Seek as _, Write as _};

    let dir = TempDir::new("in-place-rewrite");
    let p = dir.path("secret");
    let mut writer = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&p)
        .unwrap();
    writer.write_all(&vec![b'a'; 128 * 1024]).unwrap();
    writer.flush().unwrap();

    let mut reader = std::fs::File::open(&p).unwrap();
    let initial_md = reader.metadata().unwrap();
    let mut rewritten = false;
    let err = read_regular_file(&mut reader, &initial_md, p.to_str().unwrap(), || {
        if !rewritten {
            rewritten = true;
            // Overwrite with different bytes of identical total length between reads.
            writer.seek(std::io::SeekFrom::Start(0)).unwrap();
            writer.write_all(&vec![b'b'; 128 * 1024]).unwrap();
            writer.flush().unwrap();
        }
    })
    .expect_err("concurrent in-place rewrite must fail closed as unavailable");
    assert_eq!(err.kind, SecretErrorKind::Unavailable, "{}", err.message);
}

#[cfg(unix)]
#[test]
fn non_linux_metadata_error_is_propagated() {
    let dir = TempDir::new("meta-err-file");
    let f = dir.path("file");
    std::fs::write(&f, b"secret").unwrap();
    let child = f.join("child");
    let err = open_regular_non_linux(child.to_str().unwrap())
        .expect_err("NotADirectory metadata error must propagate");
    assert_eq!(err.kind, SecretErrorKind::Invalid, "{}", err.message);
}

#[test]
fn denied_and_unavailable_map_to_expected_sdk_fail_status_and_codes() {
    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::types::Status;

    let denied: Fail = SecretModuleError::new(SecretErrorKind::Denied, "denied").into();
    assert_eq!(denied.status(), Status::REFUSED);
    assert_eq!(denied.code(), refused::R_DENIED);
    assert_eq!(denied.text(), "denied");

    let unavailable: Fail =
        SecretModuleError::new(SecretErrorKind::Unavailable, "unavailable").into();
    assert_eq!(unavailable.status(), Status::FAILED);
    assert_eq!(unavailable.code(), failed::F_UNAVAILABLE);
    assert_eq!(unavailable.text(), "unavailable");
}
