// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `file` SECRET SOURCE for busbar's `kind: secret` plugin family, on the MIN-3 SDK (`busbar-plugin-sdk`).
//! This crate is the LOGIC and its header ([`PLUGIN`], from `plugin!`); the dropped-in `cdylib` is the sibling
//! `busbar-secret-file-plugin` crate, which exports the same header as `busbar_plugin` (`export!`).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::borrow::Cow;

use busbar_plugin_sdk::secure::{SecureVec, Tail};

mod migrate;
mod refusal;

pub(crate) use refusal::{SecretErrorKind, SecretModuleError, SecretResult};

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod door;

/// The word config names this source by: its module alias and its reference sugar
/// (`{ file: X }`), spelled here, never by the contract.
pub(crate) const WORD: &str = "file";

/// The settings key the sugar's value lands under (`{ file: X }` → `settings.path`).
pub(crate) const KEY: &str = "path";

/// The SDK's reply cap, also advertised to the host.
const MAX_REPLY_BYTES: u64 = 16 << 20;

/// The file body limit leaves room for record framing. An oversized file gets a refusal naming its path.
const HARD_MAX_BYTES: u64 = MAX_REPLY_BYTES - 64;

/// [`HARD_MAX_BYTES`] as a length.
const MAX_SECRET_LEN: usize = HARD_MAX_BYTES as usize;

/// `path` as a refusal names it: control characters (a kept newline, a CR, an ESC) escaped, so
/// the refusal stays one well-formed line; any other path reads exactly as written. Written
/// straight into the refusal's own text (runs of plain characters as whole slices), never through
/// an intermediate `String`.
struct Shown<'a>(&'a str);

impl std::fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut plain = 0;
        for (at, c) in self.0.char_indices() {
            if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') {
                f.write_str(&self.0[plain..at])?;
                std::fmt::Display::fmt(&c.escape_debug(), f)?;
                plain = at + c.len_utf8();
            }
        }
        f.write_str(&self.0[plain..])
    }
}

/// The refusal a file above [`MAX_SECRET_LEN`] reads as: the path and the bound, never the content.
fn over_bound(path: &str) -> SecretModuleError {
    let path = Shown(path);
    SecretModuleError::invalid(format!(
        "secret file:{path} cannot resolve: the file is larger than {HARD_MAX_BYTES} bytes, the \
         most a secret may hold (fail-closed)"
    ))
}

/// The refusal of a path that is not a regular file: INVALID, naming the path once.
fn not_regular(path: &str, md: &std::fs::Metadata) -> SecretModuleError {
    let file_type = md.file_type();
    #[cfg(unix)]
    let socket = std::os::unix::fs::FileTypeExt::is_socket(&file_type);
    #[cfg(not(unix))]
    let socket = false;
    let kind = if file_type.is_dir() {
        "a directory"
    } else if socket {
        "a socket"
    } else {
        "a device node or fifo"
    };
    let path = Shown(path);
    SecretModuleError::invalid(format!(
        "secret file:{path} cannot resolve: the path is not a regular file (it is {kind}); a \
         `file:` secret must name a regular file holding the credential bytes (fail-closed)"
    ))
}

/// Map a failure reopening an already-pinned `O_PATH` descriptor through `/proc/self/fd`:
/// `NotFound` / `NotADirectory` means procfs is unavailable in this environment (not that the
/// secret file itself is missing), so report the missing `/proc/self/fd` prerequisite explicitly.
#[cfg(any(test, target_os = "linux"))]
fn procfs_reopen_error(path: &str, e: &std::io::Error) -> SecretModuleError {
    if matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    ) {
        SecretModuleError::new(
            SecretErrorKind::Unavailable,
            format!(
                "secret file:{} cannot resolve: descriptor-pinned open requires procfs at \
                 /proc/self/fd ({e})",
                Shown(path)
            ),
        )
    } else {
        io_refusal(path, e)
    }
}

/// Pin `path` with `O_PATH` (following symlinks without running a device open or blocking on a
/// FIFO), check that the pinned descriptor is a regular file, then reopen that exact pinned object
/// through `proc_fd_dir` (`/proc/self/fd` in production). `after_pin` runs between pinning and
/// reopening for race tests.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[cfg(target_os = "linux")]
mod proc_fd {
    pub(super) fn open_regular_with_proc_dir(
        path: &str,
        proc_fd_dir: &str,
        after_pin: impl FnOnce(),
    ) -> crate::SecretResult<(std::fs::File, std::fs::Metadata)> {
        use std::io::Write as _;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let mut pin_options = std::fs::OpenOptions::new();
        pin_options.read(true).custom_flags(libc::O_PATH);
        let pinned = pin_options
            .open(path)
            .map_err(|e| crate::io_refusal(path, &e))?;
        let pinned_md = pinned.metadata().map_err(|e| crate::io_refusal(path, &e))?;
        if !pinned_md.is_file() {
            return Err(crate::not_regular(path, &pinned_md));
        }
        after_pin();

        let mut fd_buf = [0u8; 512];
        let mut cursor = std::io::Cursor::new(&mut fd_buf[..]);
        if write!(cursor, "{proc_fd_dir}/{}", pinned.as_raw_fd()).is_err() {
            return Err(crate::io_refusal(
                path,
                &std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "procfs descriptor path exceeds bounded buffer",
                ),
            ));
        }
        let len = usize::try_from(cursor.position()).unwrap_or(fd_buf.len());
        let fd_path = std::str::from_utf8(&fd_buf[..len]).map_err(|_| {
            crate::io_refusal(
                path,
                &std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "procfs descriptor path is not valid UTF-8",
                ),
            )
        })?;

        let mut read_options = std::fs::OpenOptions::new();
        read_options
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
        let file = read_options
            .open(fd_path)
            .map_err(|e| crate::procfs_reopen_error(path, &e))?;
        let md = file.metadata().map_err(|e| crate::io_refusal(path, &e))?;
        if !md.is_file() {
            return Err(crate::not_regular(path, &md));
        }
        Ok((file, md))
    }
}

#[cfg(all(target_os = "linux", test))]
use proc_fd::open_regular_with_proc_dir;

#[cfg(all(target_os = "linux", test))]
fn open_regular_after_pin(
    path: &str,
    after_pin: impl FnOnce(),
) -> SecretResult<(std::fs::File, std::fs::Metadata)> {
    proc_fd::open_regular_with_proc_dir(path, "/proc/self/fd", after_pin)
}

#[cfg(target_os = "linux")]
fn open_regular(path: &str) -> SecretResult<(std::fs::File, std::fs::Metadata)> {
    proc_fd::open_regular_with_proc_dir(path, "/proc/self/fd", || {})
}

/// On non-Linux Unix, the kernel provides no safe descriptor-pinned reopen without `unsafe`.
/// Refuse any path whose immediate parent is group- or world-writable or whose ancestor chain
/// contains a non-sticky group- or world-writable directory (including a symlink target's
/// directory chain), and open the canonicalized final path with `O_NOFOLLOW` so a last-component
/// symlink swap is refused. (Because this crate enforces `#![forbid(unsafe_code)]`, callers with
/// distinct same-host UIDs on non-Linux systems still rely on directory permissions rather than
/// `geteuid()` checks.)
#[cfg(all(unix, any(test, not(target_os = "linux"))))]
fn ensure_trusted_parent_dirs(path: &str) -> SecretResult<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    fn check_dir_chain(raw_path: &str, target: &std::path::Path) -> SecretResult<()> {
        let abs = if target.is_absolute() {
            target.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| io_refusal(raw_path, &e))?
                .join(target)
        };
        let mut current = abs.parent();
        let mut immediate = true;
        while let Some(dir) = current {
            let md = std::fs::metadata(dir).map_err(|e| io_refusal(raw_path, &e))?;
            let mode = md.permissions().mode();
            if (mode & 0o022) != 0 && (immediate || (mode & 0o1000) == 0) {
                return Err(SecretModuleError::invalid(format!(
                    "secret file:{} cannot resolve: refusing non-pinned open inside \
                     group- or world-writable directory (fail-closed)",
                    Shown(raw_path)
                )));
            }
            immediate = false;
            current = dir.parent();
        }
        Ok(())
    }

    let raw = std::path::Path::new(path);
    check_dir_chain(path, raw)?;
    let canonical = std::fs::canonicalize(raw).map_err(|e| io_refusal(path, &e))?;
    if canonical != raw {
        check_dir_chain(path, &canonical)?;
    }
    Ok(canonical)
}

#[cfg(all(unix, any(test, not(target_os = "linux"))))]
fn open_regular_non_linux(path: &str) -> SecretResult<(std::fs::File, std::fs::Metadata)> {
    use std::os::unix::fs::OpenOptionsExt;

    let io = |e: std::io::Error| io_refusal(path, &e);
    let pre_md = std::fs::metadata(path).map_err(io)?;
    if !pre_md.is_file() {
        return Err(not_regular(path, &pre_md));
    }
    let canonical = ensure_trusted_parent_dirs(path)?;
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW);
    let file = options.open(&canonical).map_err(io)?;
    let md = file.metadata().map_err(io)?;
    if !md.is_file() {
        return Err(not_regular(path, &md));
    }
    Ok((file, md))
}

#[cfg(all(unix, not(target_os = "linux")))]
fn open_regular(path: &str) -> SecretResult<(std::fs::File, std::fs::Metadata)> {
    open_regular_non_linux(path)
}

#[cfg(not(unix))]
fn open_regular(path: &str) -> SecretResult<(std::fs::File, std::fs::Metadata)> {
    let io = |e: std::io::Error| io_refusal(path, &e);
    let pre_md = std::fs::metadata(path).map_err(io)?;
    if !pre_md.is_file() {
        return Err(not_regular(path, &pre_md));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    let file = options.open(path).map_err(io)?;
    let md = file.metadata().map_err(io)?;
    if !md.is_file() {
        return Err(not_regular(path, &md));
    }
    Ok((file, md))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    mtime_nsec: (i64, i64),
    #[cfg(unix)]
    ctime_nsec: (i64, i64),
}

impl FileStamp {
    fn from_metadata(md: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt as _;
        Self {
            len: md.len(),
            modified: md.modified().ok(),
            #[cfg(unix)]
            mtime_nsec: (md.mtime(), md.mtime_nsec()),
            #[cfg(unix)]
            ctime_nsec: (md.ctime(), md.ctime_nsec()),
        }
    }
}

/// Read `path` whole (like `std::fs::read`), once the OPENED handle is a regular
/// file (its `fstat`, not whatever the path named before the open). On Linux, `open_regular`
/// pins the target with `O_PATH` and reopens via `/proc/self/fd`, closing the TOCTOU window so
/// no device driver sees an open and an unopenable non-regular path reads as what it is rather
/// than DENIED. On non-Linux Unix and non-Unix, no descriptor-pinned reopen is available, so
/// `open_regular` performs a metadata precheck (plus parent-directory trust checks on non-Linux
/// Unix) and re-checks the opened handle via `fstat` before reading; a concurrent pathname
/// replacement between precheck and open can still open the replacement before rejection.
fn read_file(path: &str) -> SecretResult<SecureVec> {
    let (mut file, md) = open_regular(path)?;
    read_regular_file(&mut file, &md, path, || {})
}

fn read_regular_file(
    file: &mut std::fs::File,
    initial_md: &std::fs::Metadata,
    path: &str,
    after_first_read: impl FnMut(),
) -> SecretResult<SecureVec> {
    read_regular_file_with_hooks(file, initial_md, path, after_first_read, || {})
}

fn read_regular_file_with_hooks(
    file: &mut std::fs::File,
    initial_md: &std::fs::Metadata,
    path: &str,
    after_first_read: impl FnMut(),
    mut after_eof: impl FnMut(),
) -> SecretResult<SecureVec> {
    let initial_len = initial_md.len();
    if initial_len > HARD_MAX_BYTES {
        return Err(over_bound(path));
    }
    let buf = read_bounded_with(file, initial_len, path, after_first_read)?;
    after_eof();
    if initial_md.is_file() && (buf.len() as u64) < initial_len {
        return Err(SecretModuleError::new(
            SecretErrorKind::Unavailable,
            format!(
                "secret file:{} truncated during read (expected {initial_len} bytes, read {} bytes)",
                Shown(path),
                buf.len()
            ),
        ));
    }
    let after_md = file.metadata().map_err(|e| io_refusal(path, &e))?;
    if FileStamp::from_metadata(&after_md) != FileStamp::from_metadata(initial_md)
        || (initial_len > 0 && (buf.len() as u64) != after_md.len())
    {
        return Err(SecretModuleError::new(
            SecretErrorKind::Unavailable,
            format!(
                "secret file:{} modified during read; use atomic rename replacement for updates",
                Shown(path)
            ),
        ));
    }
    if initial_md.is_file() {
        use std::io::Seek as _;
        file.seek(std::io::SeekFrom::Start(0))
            .map_err(|e| io_refusal(path, &e))?;
        let verify = read_bounded_with(file, buf.len() as u64, path, || {})?;
        if verify.as_slice() != buf.as_slice() {
            return Err(SecretModuleError::new(
                SecretErrorKind::Unavailable,
                format!(
                    "secret file:{} modified during read; use atomic rename replacement for updates",
                    Shown(path)
                ),
            ));
        }
    }
    Ok(buf)
}

/// The least a buffer grows by once a reader outruns the length it stated.
const GROW: usize = 8192;

/// The most one read is lent. Each read wipes the part of its loan it did not fill, so a reader that
/// returns short reads (FUSE, 9p) would otherwise re-zero the whole rest of a large buffer per read.
const READ_MAX: usize = 1 << 16;

/// The bounded, wiped read loop of [`read_file`], over any reader: `hint` is the length the opened
/// handle stated. It sizes the ONE buffer the bytes are read straight into, plus the byte the
/// end-of-file read lands in; a reader may yield more or fewer bytes than it. Each read is lent at
/// most [`READ_MAX`] bytes of that buffer, never a separate chunk: a file that keeps its stated length
/// is read into exactly one zeroizing allocation and copied nowhere. A reader that outruns it moves
/// its live bytes into a fresh, larger block and wipes the old one whole, so no generation of the
/// buffer is freed holding file bytes.
#[cfg(test)]
fn read_bounded(r: &mut impl std::io::Read, hint: u64, path: &str) -> SecretResult<SecureVec> {
    read_bounded_with(r, hint, path, || {})
}

fn read_bounded_with(
    r: &mut impl std::io::Read,
    hint: u64,
    path: &str,
    mut after_first_read: impl FnMut(),
) -> SecretResult<SecureVec> {
    let io = |e: std::io::Error| io_refusal(path, &e);
    let overflow = |_| io(std::io::ErrorKind::OutOfMemory.into());
    let limit = MAX_SECRET_LEN + 1;

    // Include an extra byte to detect when the file runs past its stated length or the limit.
    let first = usize::try_from(hint)
        .unwrap_or(MAX_SECRET_LEN)
        .saturating_add(1)
        .min(limit);
    let mut buf = SecureVec::with_capacity(first).map_err(overflow)?;
    let mut notified = false;
    loop {
        let len = buf.len();
        if len == MAX_SECRET_LEN {
            // Probe for trailing bytes using a one-byte wiping buffer rather than allocating and
            // copying another 16 MiB block solely for the overflow check.
            let mut probe = SecureVec::with_capacity(1).map_err(overflow)?;
            let n = loop {
                match probe
                    .read_into(1, Tail::Wipe, |lent| r.read(lent))
                    .map_err(overflow)?
                {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(io(e)),
                    Ok(n) => break n,
                }
            };
            if !notified {
                after_first_read();
            }
            if n > 0 {
                return Err(over_bound(path));
            }
            break;
        }
        if buf.capacity() == len && len > limit / 2 {
            // Probe one byte before allocating and copying a full `limit`-sized block so streams
            // ending right at a near-limit capacity boundary never trigger a ~16 MiB copy on EOF.
            let mut probe = SecureVec::with_capacity(1).map_err(overflow)?;
            let n = loop {
                match probe
                    .read_into(1, Tail::Wipe, |lent| r.read(lent))
                    .map_err(overflow)?
                {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(io(e)),
                    Ok(n) => break n,
                }
            };
            if !notified {
                notified = true;
                after_first_read();
            }
            if n == 0 {
                break;
            }
            let mut grown = SecureVec::with_capacity(limit).map_err(overflow)?;
            grown.extend(&buf).map_err(overflow)?;
            grown.extend(&probe).map_err(overflow)?;
            buf = grown;
            continue;
        }
        let room = match buf.capacity() - len {
            0 => GROW,
            available => available,
        }
        .min(limit - len)
        .min(READ_MAX);
        let n = match buf
            .read_into(room, Tail::Wipe, |lent| r.read(lent))
            .map_err(overflow)?
        {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(io(e)),
            Ok(n) => n,
        };
        if !notified {
            notified = true;
            after_first_read();
        }
        if n == 0 {
            break;
        }
        if buf.len() > MAX_SECRET_LEN {
            return Err(over_bound(path));
        }
    }
    Ok(buf)
}

/// The refusal an I/O error reads as: its code, and a text naming the path and the cause.
fn io_refusal(path: &str, e: &std::io::Error) -> SecretModuleError {
    use std::io::ErrorKind as K;
    #[cfg(unix)]
    let outage_errno = matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::EIO)
    );
    #[cfg(not(unix))]
    let outage_errno = false;
    let kind = match e.kind() {
        _ if outage_errno => SecretErrorKind::Unavailable,
        K::NotFound => SecretErrorKind::NotFound,
        K::PermissionDenied => SecretErrorKind::Denied,
        K::Interrupted
        | K::TimedOut
        | K::UnexpectedEof
        | K::WouldBlock
        | K::ResourceBusy
        | K::StaleNetworkFileHandle
        | K::NetworkDown
        | K::NetworkUnreachable
        | K::HostUnreachable
        | K::ConnectionRefused
        | K::ConnectionReset
        | K::ConnectionAborted
        | K::NotConnected
        | K::OutOfMemory => SecretErrorKind::Unavailable,
        _ => SecretErrorKind::Invalid,
    };
    let path = Shown(path);
    SecretModuleError::new(kind, format!("secret file:{path} cannot resolve: {e}"))
}

/// The path a reference's raw settings bytes name.
///
/// The shape core's binder lets through, `{"path":"P"}`, is read without building a settings map.
/// Unescaped paths are borrowed from the request. Other shapes are read by [`settings_of`] and
/// [`reference_path`] for the existing validation and refusal text.
///
/// # Errors
/// As [`settings_of`] and [`reference_path`].
pub(crate) fn reference(bytes: &[u8]) -> SecretResult<Cow<'_, str>> {
    match sole_path(bytes) {
        Some(path) if !path.trim_start().is_empty() => Ok(path),
        Some(_) => Err(missing_path()),
        None => reference_path(settings_of(bytes)?).map(Cow::Owned),
    }
}

/// `bytes` as one JSON object whose every member is `"path"` with a string value. Returns the
/// last value, as serde_json's map would, borrowing it when it needs no escape decoding.
/// `None` for any other input.
fn sole_path(bytes: &[u8]) -> Option<Cow<'_, str>> {
    use serde::de::{Deserializer as _, Error as _, MapAccess, Visitor};

    #[derive(serde::Deserialize)]
    struct JsonString<'a>(#[serde(borrow)] Cow<'a, str>);

    struct Sole;
    impl<'de> Visitor<'de> for Sole {
        type Value = Cow<'de, str>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an object naming only settings.path")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut path = None;
            while let Some(JsonString(key)) = map.next_key()? {
                if key != KEY {
                    return Err(A::Error::custom("another setting"));
                }
                let JsonString(value) = map.next_value()?;
                path = Some(value);
            }
            path.ok_or_else(|| A::Error::custom("no settings.path"))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let path = de.deserialize_map(Sole).ok()?;
    de.end().ok()?;
    Some(path)
}

/// A settings object read as JSON: no bytes at all are no settings, and anything that is not an object is
/// INVALID (the text says why).
///
/// # Errors
/// Malformed JSON, or a JSON value that is not an object.
pub(crate) fn settings_of(
    bytes: &[u8],
) -> SecretResult<serde_json::Map<String, serde_json::Value>> {
    if bytes.is_empty() {
        return Ok(serde_json::Map::new());
    }
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(serde_json::Value::Object(map)) => Ok(map),
        Ok(_) => Err(SecretModuleError::invalid(
            "settings: must be a JSON object",
        )),
        Err(e) => Err(SecretModuleError::invalid(format!("settings: {e}"))),
    }
}

/// The refusal of a reference with no (or a blank, or a non-string) `settings.path`.
fn missing_path() -> SecretModuleError {
    SecretModuleError::invalid(
        "secret module 'file' requires settings.path naming the file \
         (e.g. `{ file: /run/secrets/x }` or `{ module: file, settings: { path: /run/secrets/x } }`)",
    )
}

fn reference_path(
    mut settings: serde_json::Map<String, serde_json::Value>,
) -> SecretResult<String> {
    if let Some(other) = settings.keys().find(|k| k.as_str() != KEY) {
        let other = other.escape_debug();
        return Err(SecretModuleError::invalid(format!(
            "secret module 'file' does not take settings.{other}; a reference names only \
             settings.path (fail-closed)"
        )));
    }
    match settings.remove(KEY) {
        Some(serde_json::Value::String(path)) if !path.trim_start().is_empty() => Ok(path),
        _ => Err(missing_path()),
    }
}

/// Read the file `path` names, refusing an empty one (the resolve after the reference is judged).
pub(crate) fn resolve_path(path: &str) -> SecretResult<SecureVec> {
    match read_file(path) {
        Ok(bytes) if bytes.is_empty() => Err(SecretModuleError::invalid(format!(
            "secret file:{} resolved to an EMPTY file; a secret must be non-empty \
             (fail-closed)",
            Shown(path)
        ))),

        r => r,
    }
}

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/wiping_tests.rs"]
mod wiping_tests;

#[cfg(test)]
#[path = "tests/schema_tests.rs"]
mod schema_tests;

/// The plugin header: the kind trait, its describe and the stamp (`plugin!`), which the linked build registers
/// and the dropped-in cdylib exports.
pub use door::PLUGIN;
