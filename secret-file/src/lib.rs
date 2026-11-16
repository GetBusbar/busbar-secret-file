// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Local-file backend for busbar's `kind: secret` plugin family.
//! Exports [`PLUGIN`] for static registration; the sibling cdylib crate re-exports it as `busbar_plugin`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(test)]
use std::borrow::Cow;

#[cfg(test)]
use busbar_plugin_sdk::secure::SecureVec;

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

/// Module alias and reference sugar keyword (`{ file: X }`).
pub(crate) const WORD: &str = "file";

/// Reference settings key populated by sugar (`{ file: X }` -> `settings.path`).
pub(crate) const KEY: &str = "path";

const MAX_REPLY_BYTES: u64 = 16 << 20;

/// File body limit reserving headroom for wire record framing.
const HARD_MAX_BYTES: u64 = MAX_REPLY_BYTES - 64;

const MAX_SECRET_LEN: usize = HARD_MAX_BYTES as usize;

/// Formats a path with control and line-separator characters escaped so refusals stay single-line.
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

/// Maps `/proc/self/fd` reopen failures: `NotFound`/`NotADirectory` means procfs is missing,
/// not that the secret file is absent.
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

/// Pins `path` with `O_PATH`, verifies it is a regular file, and reopens via `proc_fd_dir`
/// (`/proc/self/fd`) to prevent device/FIFO opens and path-swap TOCTOU races.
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

/// Symlinks followed before a path is refused as a loop; the Linux kernel's own cap.
#[cfg(all(unix, any(test, not(target_os = "linux"))))]
const MAX_LINK_HOPS: usize = 40;

/// Resolves `path` one component at a time and returns its canonical form, refusing it when any
/// directory it looks a name up in is group/world-writable. A sticky one is allowed unless the name
/// is a symlink or the file itself. Non-Linux lacks safe `O_PATH` reopen under `forbid(unsafe_code)`.
#[cfg(all(unix, any(test, not(target_os = "linux"))))]
fn ensure_trusted_parent_dirs(path: &str) -> SecretResult<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Component, Path, PathBuf};

    /// Stacks the components of `of` so that its first one pops first.
    fn stack(pending: &mut Vec<OsString>, of: &Path) {
        pending.extend(
            of.components()
                .rev()
                .filter(|c| *c != Component::CurDir)
                .map(|c| c.as_os_str().to_owned()),
        );
    }

    let io = |e: std::io::Error| io_refusal(path, &e);
    let raw = Path::new(path);
    let mut pending = Vec::new();
    stack(&mut pending, raw);
    if !raw.is_absolute() {
        stack(&mut pending, &std::env::current_dir().map_err(io)?);
    }
    // Always canonical, so `..` is its parent.
    let mut resolved = PathBuf::from("/");
    let mut hops = 0;
    while let Some(name) = pending.pop() {
        if name == "/" {
            resolved = PathBuf::from("/");
            continue;
        }
        if name == ".." {
            resolved.pop();
            continue;
        }
        let mode = std::fs::metadata(&resolved)
            .map_err(io)?
            .permissions()
            .mode();
        let entry = resolved.join(&name);
        let is_link = std::fs::symlink_metadata(&entry)
            .map_err(io)?
            .file_type()
            .is_symlink();
        let link_or_file = is_link || pending.is_empty();
        if (mode & 0o022) != 0 && (link_or_file || (mode & 0o1000) == 0) {
            return Err(SecretModuleError::invalid(format!(
                "secret file:{} cannot resolve: refusing non-pinned open inside \
                 group- or world-writable directory (fail-closed)",
                Shown(path)
            )));
        }
        if !is_link {
            resolved = entry;
            continue;
        }
        hops += 1;
        if hops > MAX_LINK_HOPS {
            return Err(io(std::io::Error::from_raw_os_error(libc::ELOOP)));
        }
        stack(&mut pending, &std::fs::read_link(&entry).map_err(io)?);
    }
    Ok(resolved)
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

/// What an in-place write moves. Not ctime: replacing the path by rename unlinks the opened inode,
/// which moves its ctime and leaves its bytes alone.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
    #[cfg(unix)]
    mtime_nsec: (i64, i64),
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
        }
    }
}

/// Reads `path` only after verifying via `fstat` that the opened handle is a regular file.
/// Linux pins via `O_PATH` + `/proc/self/fd`; other platforms precheck metadata and re-check `fstat`.
const GROW: usize = 8192;

/// Max bytes lent per read; each read wipes its unfilled tail, so uncapped loans would re-zero
/// the rest of a large buffer on short reads (e.g. FUSE, 9p).
const READ_MAX: usize = 1 << 16;

mod cold {
    use std::borrow::Cow;

    use crate::{SecretErrorKind, SecretModuleError, SecretResult, Shown, HARD_MAX_BYTES};

    #[cold]
    pub(super) fn over_bound(path: &str) -> SecretModuleError {
        let path = Shown(path);
        SecretModuleError::invalid(format!(
            "secret file:{path} cannot resolve: the file is larger than {HARD_MAX_BYTES} bytes, \
             the most a secret may hold (fail-closed)"
        ))
    }

    #[cold]
    pub(super) fn truncated(path: &str, expected: u64, read: usize) -> SecretModuleError {
        SecretModuleError::new(
            SecretErrorKind::Unavailable,
            format!(
                "secret file:{} truncated during read (expected {expected} bytes, read {read} bytes)",
                Shown(path)
            ),
        )
    }

    #[cold]
    pub(super) fn modified(path: &str) -> SecretModuleError {
        SecretModuleError::new(
            SecretErrorKind::Unavailable,
            format!(
                "secret file:{} modified during read; use atomic rename replacement for updates",
                Shown(path)
            ),
        )
    }

    #[cold]
    pub(super) fn empty_file(path: &str) -> SecretModuleError {
        SecretModuleError::invalid(format!(
            "secret file:{} resolved to an EMPTY file; a secret must be non-empty \
             (fail-closed)",
            Shown(path)
        ))
    }

    #[cold]
    #[cfg(any(test, not(windows)))]
    pub(super) fn not_absolute(path: &str) -> SecretModuleError {
        SecretModuleError::invalid(format!(
            "secret file:{} cannot resolve: settings.path must be an absolute path starting \
             with '/' (fail-closed)",
            Shown(path)
        ))
    }

    #[cold]
    #[cfg(any(test, windows))]
    pub(super) fn not_absolute_windows(path: &str) -> SecretModuleError {
        SecretModuleError::invalid(format!(
            "secret file:{} cannot resolve: settings.path must be an absolute path with a \
             drive letter (e.g. 'C:\\...') (fail-closed)",
            Shown(path)
        ))
    }

    #[cold]
    #[cfg(any(test, windows))]
    pub(super) fn contains_parent_traversal(path: &str) -> SecretModuleError {
        SecretModuleError::invalid(format!(
            "secret file:{} cannot resolve: settings.path must not contain '..' path \
             traversal segments (fail-closed)",
            Shown(path)
        ))
    }

    #[cold]
    pub(super) fn contains_nul(path: &str) -> SecretModuleError {
        SecretModuleError::invalid(format!(
            "secret file:{} cannot resolve: settings.path must not contain a NUL byte \
             (fail-closed)",
            Shown(path)
        ))
    }

    #[cold]
    pub(super) fn reference_fallback(bytes: &[u8]) -> SecretResult<Cow<'static, str>> {
        crate::reference_path(crate::settings_of(bytes)?).map(Cow::Owned)
    }
}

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
mod read_path {
    use std::borrow::Cow;

    use busbar_plugin_sdk::secure::{SecureVec, Tail};

    use crate::{SecretResult, GROW, HARD_MAX_BYTES, KEY, MAX_SECRET_LEN, READ_MAX};

    pub(super) fn read_file(path: &str) -> SecretResult<SecureVec> {
        let (mut file, md) = crate::open_regular(path)?;
        read_regular_file(&mut file, &md, path, || {})
    }

    pub(super) fn read_regular_file(
        file: &mut std::fs::File,
        initial_md: &std::fs::Metadata,
        path: &str,
        after_first_read: impl FnMut(),
    ) -> SecretResult<SecureVec> {
        read_regular_file_with_hooks(file, initial_md, path, after_first_read, || {})
    }

    pub(super) fn read_regular_file_with_hooks(
        file: &mut std::fs::File,
        initial_md: &std::fs::Metadata,
        path: &str,
        after_first_read: impl FnMut(),
        mut after_eof: impl FnMut(),
    ) -> SecretResult<SecureVec> {
        let initial_len = initial_md.len();
        if initial_len > HARD_MAX_BYTES {
            return Err(crate::cold::over_bound(path));
        }
        let buf = read_bounded_with(file, initial_len, path, after_first_read)?;
        after_eof();
        let after_md = file.metadata().map_err(|e| crate::io_refusal(path, &e))?;
        let stamp_unchanged = crate::FileStamp::from_metadata(&after_md)
            == crate::FileStamp::from_metadata(initial_md);
        if initial_md.is_file() && (buf.len() as u64) < initial_len {
            // Pseudo-files such as sysfs entries report a fixed st_size (e.g. 4096) with 0 blocks
            // and consistently return fewer bytes. Accept them only when metadata and a second
            // bounded read match identically; real files or mutated handles still fail closed.
            #[cfg(unix)]
            let pseudo_file = {
                use std::os::unix::fs::MetadataExt as _;
                initial_md.blocks() == 0 && after_md.blocks() == 0
            };
            #[cfg(not(unix))]
            let pseudo_file = false;
            if pseudo_file && stamp_unchanged && verify_matches(file, &buf, path)? {
                return Ok(buf);
            }
            return Err(crate::cold::truncated(path, initial_len, buf.len()));
        }
        if !stamp_unchanged || (initial_len > 0 && (buf.len() as u64) != after_md.len()) {
            return Err(crate::cold::modified(path));
        }
        if initial_md.is_file() && !verify_matches(file, &buf, path)? {
            return Err(crate::cold::modified(path));
        }
        Ok(buf)
    }

    /// Re-reads `file` from offset 0 in chunks of at most `READ_MAX` into a single wiping buffer,
    /// returning `Ok(true)` iff the bytes match `expected` exactly and hit EOF immediately after.
    fn verify_matches(file: &mut std::fs::File, expected: &[u8], path: &str) -> SecretResult<bool> {
        use std::io::{Read as _, Seek as _};

        file.seek(std::io::SeekFrom::Start(0))
            .map_err(|e| crate::io_refusal(path, &e))?;
        let io = |e: std::io::Error| crate::io_refusal(path, &e);
        let overflow = |_| io(std::io::ErrorKind::OutOfMemory.into());
        let chunk_cap = expected.len().clamp(1, READ_MAX);
        let mut chunk = SecureVec::with_capacity(chunk_cap).map_err(overflow)?;
        let mut offset = 0usize;
        while offset < expected.len() {
            let want = (expected.len() - offset).min(chunk_cap);
            chunk.clear();
            let n = match chunk
                .read_into(want, Tail::Wipe, |lent| file.read(lent))
                .map_err(overflow)?
            {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io(e)),
                Ok(n) => n,
            };
            if n == 0 || chunk.as_slice() != &expected[offset..offset + n] {
                return Ok(false);
            }
            offset += n;
        }
        let trailing = probe_one(file, path)?;
        Ok(trailing.is_empty())
    }

    /// Reads at most one byte into its own wiping buffer, repeating an interrupted read; empty at EOF.
    fn probe_one(r: &mut impl std::io::Read, path: &str) -> SecretResult<SecureVec> {
        let io = |e: std::io::Error| crate::io_refusal(path, &e);
        let overflow = |_| io(std::io::ErrorKind::OutOfMemory.into());
        let mut probe = SecureVec::with_capacity(1).map_err(overflow)?;
        loop {
            match probe
                .read_into(1, Tail::Wipe, |lent| r.read(lent))
                .map_err(overflow)?
            {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(io(e)),
                Ok(_) => return Ok(probe),
            }
        }
    }

    pub(super) fn read_bounded_with(
        r: &mut impl std::io::Read,
        hint: u64,
        path: &str,
        mut after_first_read: impl FnMut(),
    ) -> SecretResult<SecureVec> {
        let io = |e: std::io::Error| crate::io_refusal(path, &e);
        let overflow = |_| io(std::io::ErrorKind::OutOfMemory.into());
        let limit = MAX_SECRET_LEN + 1;

        // Extra byte detects streams exceeding their stated length or the limit.
        let first = usize::try_from(hint)
            .unwrap_or(MAX_SECRET_LEN)
            .saturating_add(1)
            .min(limit);
        let mut buf = SecureVec::with_capacity(first).map_err(overflow)?;
        let mut notified = false;
        loop {
            let len = buf.len();
            if len == MAX_SECRET_LEN {
                // Probe for trailing bytes in a 1-byte wiping buffer instead of copying ~16 MiB.
                let probe = probe_one(r, path)?;
                if !notified {
                    after_first_read();
                }
                if !probe.is_empty() {
                    return Err(crate::cold::over_bound(path));
                }
                break;
            }
            if buf.capacity() == len && len > limit / 2 {
                // Probe 1 byte at near-limit capacity boundaries to avoid a ~16 MiB copy on EOF.
                let probe = probe_one(r, path)?;
                if !notified {
                    notified = true;
                    after_first_read();
                }
                if probe.is_empty() {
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
                return Err(crate::cold::over_bound(path));
            }
        }
        Ok(buf)
    }

    #[cfg(any(test, not(windows)))]
    pub(super) fn validate_unix_path(path: &str) -> SecretResult<()> {
        if path.trim_start().is_empty() {
            return Err(crate::missing_path());
        }
        if !path.starts_with('/') {
            return Err(crate::cold::not_absolute(path));
        }
        if path.contains('\0') {
            return Err(crate::cold::contains_nul(path));
        }
        Ok(())
    }

    #[cfg(any(test, windows))]
    fn is_windows_drive_absolute(path: &str) -> bool {
        matches!(
            path.as_bytes(),
            [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic()
        )
    }

    #[cfg(any(test, windows))]
    fn has_parent_dir_segment(path: &str) -> bool {
        path.split(['\\', '/']).any(|segment| segment == "..")
    }

    #[cfg(any(test, windows))]
    pub(super) fn validate_windows_path(path: &str) -> SecretResult<()> {
        if path.trim_start().is_empty() {
            return Err(crate::missing_path());
        }
        if !is_windows_drive_absolute(path) {
            return Err(crate::cold::not_absolute_windows(path));
        }
        if path.contains('\0') {
            return Err(crate::cold::contains_nul(path));
        }
        if has_parent_dir_segment(path) {
            return Err(crate::cold::contains_parent_traversal(path));
        }
        Ok(())
    }

    pub(super) fn validate_path(path: &str) -> SecretResult<()> {
        #[cfg(not(windows))]
        {
            validate_unix_path(path)
        }
        #[cfg(windows)]
        {
            validate_windows_path(path)
        }
    }

    /// Extracts `settings.path`, borrowing unescaped `{"path":"..."}` inputs without building a map.
    pub(crate) fn reference(bytes: &[u8]) -> SecretResult<Cow<'_, str>> {
        match sole_path(bytes) {
            Some(path) => {
                validate_path(&path)?;
                Ok(path)
            }
            None => crate::cold::reference_fallback(bytes),
        }
    }

    /// Fast-path parser for objects containing only `"path"` string entries (last value wins).
    pub(super) fn sole_path(bytes: &[u8]) -> Option<Cow<'_, str>> {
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

    /// Reads `path` and refuses empty files (fail-closed).
    pub(crate) fn resolve_path(path: &str) -> SecretResult<SecureVec> {
        match read_file(path) {
            Ok(bytes) if bytes.is_empty() => Err(crate::cold::empty_file(path)),
            r => r,
        }
    }
}

pub(crate) use read_path::{reference, resolve_path};

#[cfg(test)]
use read_path::{
    read_bounded_with, read_file, read_regular_file, read_regular_file_with_hooks, sole_path,
};

/// Reads up to `MAX_SECRET_LEN` into a single wiping [`SecureVec`] without copying unless the
/// reader outruns `hint`, in which case old buffers are wiped on drop.
#[cfg(test)]
fn read_bounded(r: &mut impl std::io::Read, hint: u64, path: &str) -> SecretResult<SecureVec> {
    read_bounded_with(r, hint, path, || {})
}

fn io_refusal(path: &str, e: &std::io::Error) -> SecretModuleError {
    use std::io::ErrorKind as K;
    #[cfg(unix)]
    let outage_errno = matches!(
        e.raw_os_error(),
        Some(libc::EMFILE | libc::ENFILE | libc::EIO | libc::EHOSTDOWN)
    );
    #[cfg(target_os = "linux")]
    let outage_errno = outage_errno || e.raw_os_error() == Some(libc::EREMOTEIO);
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

/// Parses raw settings JSON; empty input yields an empty map and non-objects are refused.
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
        Some(serde_json::Value::String(path)) => {
            read_path::validate_path(&path)?;
            Ok(path)
        }
        _ => Err(missing_path()),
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

/// Plugin descriptor registered statically or exported by the cdylib wrapper.
pub use door::PLUGIN;
