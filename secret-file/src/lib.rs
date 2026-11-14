// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `file` SECRET SOURCE for busbar's `kind: secret` plugin family, on the secret kind's memory
//! ABI (`busbar_contract::abi::secret`). This crate is the LOGIC and its door ([`door::door`]); the
//! dropped-in `cdylib` is the sibling `busbar-secret-file-plugin` crate, which exports the same door
//! as `busbar_plugin_door`.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]

use std::borrow::Cow;

use busbar_contract::abi::mechanism::check::HARD_MAX_BYTES;
use busbar_contract::abi::sdk::cred::Held;
use busbar_contract::secret::{SecretErrorKind, SecretModuleError, SecretResult};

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

/// Where a reference names its value, as a refusal of instance settings says it (the SDK's
/// `takes_no_settings`, at `validate`, `open` and `refresh` alike).
pub(crate) const NAMES: &str = "file in its own settings.path";

/// The plugin's name (the manifest name).
pub const NAME: &str = "busbar-secret-file";

/// The plugin's `declares` section (its `declares.json`), as a linked build reads it beside a
/// dropped-in copy's signed one: this source reads the disk (`"disk": true`), so the host resolves
/// it only at config time, on its bounded disk lane.
pub const DECLARES: &str = include_str!("../declares.json");

/// The most bytes one secret may answer: the secret kind's answer bound (busbar-contract
/// `abi/mechanism/check.rs`), which the read refuses itself so the refusal names the path.
const MAX: usize = HARD_MAX_BYTES as usize;

/// `path` as a refusal names it: control characters (a kept newline, a CR, an ESC) escaped, so
/// the refusal stays one well-formed line; any other path reads exactly as written. Written
/// straight into the refusal's own text (runs of plain characters as whole slices), never through
/// an intermediate `String`.
struct Shown<'a>(&'a str);

impl std::fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut plain = 0;
        for (at, c) in self.0.char_indices() {
            if c.is_control() {
                f.write_str(&self.0[plain..at])?;
                std::fmt::Display::fmt(&c.escape_debug(), f)?;
                plain = at + c.len_utf8();
            }
        }
        f.write_str(&self.0[plain..])
    }
}

/// [`Shown`] as an owned text (the tests' view of it).
#[cfg(test)]
fn shown(path: &str) -> String {
    Shown(path).to_string()
}

/// The refusal a file above [`MAX`] reads as: the path and the bound, never the content.
fn over_bound(path: &str) -> SecretModuleError {
    let path = Shown(path);
    SecretModuleError::invalid(format!(
        "secret file:{path} cannot resolve: the file is larger than {HARD_MAX_BYTES} bytes, the \
         most a secret may hold (fail-closed)"
    ))
}

/// What a path that is not a regular file is refused as (an `Other` error, so [`io_refusal`] makes
/// it `Invalid` and names the path once, before `cannot resolve: `).
fn not_regular(md: &std::fs::Metadata) -> std::io::Error {
    #[cfg(unix)]
    let socket = std::os::unix::fs::FileTypeExt::is_socket(&md.file_type());
    #[cfg(not(unix))]
    let socket = false;
    let kind = if md.is_dir() {
        "a directory"
    } else if socket {
        "a socket"
    } else {
        "a device node or fifo"
    };
    std::io::Error::other(format!(
        "the path is not a regular file (it is {kind}); a `file:` secret must name a regular file \
         holding the credential bytes (fail-closed)"
    ))
}

/// Read `path` whole (like `std::fs::read`), once the OPENED handle is a regular
/// file (its `fstat`, not whatever the path named before the open). A path that already names
/// something else (a directory, a device node, a fifo) is refused before it is opened, so an
/// unopenable one reads as what it is, not DENIED, and no device driver sees an open. `seen`
/// observes each buffer holding file bytes ([`read_bounded`]).
fn read_file(path: &str, seen: impl FnMut(&[u8])) -> SecretResult<Held<Vec<u8>>> {
    let io = |e: std::io::Error| io_refusal(path, &e);
    if let Some(md) = std::fs::metadata(path).ok().filter(|md| !md.is_file()) {
        return Err(io(not_regular(&md)));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    let mut file = options.open(path).map_err(io)?;
    let md = file.metadata().map_err(io)?;
    if !md.is_file() {
        return Err(io(not_regular(&md)));
    }
    if md.len() > HARD_MAX_BYTES {
        return Err(over_bound(path));
    }
    read_bounded(&mut file, md.len(), path, seen)
}

/// The least a buffer grows by once a reader outruns the length it stated.
const GROW: usize = 8192;

/// The bounded, wiped read loop of [`read_file`], over any reader: `hint` is the length the opened
/// handle stated. It sizes the ONE buffer the bytes are read straight into, plus the byte the
/// end-of-file read lands in; a reader may yield more or fewer bytes than it. There is no separate
/// read chunk: a file that keeps its stated length is read into exactly one zeroizing allocation
/// and copied nowhere. `seen` is shown every buffer that holds file bytes, as it holds them (the
/// wipe tests' probe; [`resolve_path`]'s callers pass a no-op).
fn read_bounded(
    r: &mut impl std::io::Read,
    hint: u64,
    path: &str,
    mut seen: impl FnMut(&[u8]),
) -> SecretResult<Held<Vec<u8>>> {
    use zeroize::Zeroizing;

    let io = |e: std::io::Error| io_refusal(path, &e);

    let len = usize::try_from(hint).unwrap_or(MAX).saturating_add(1);
    let mut buf: Vec<u8> = Vec::new();
    buf.try_reserve_exact(len).map_err(|e| io(e.into()))?;
    // Initialized, since the reader writes into a slice: every byte the wipe covers is defined.
    // Zeroed to its exact length before it is wiping, so it never grows (LINT-RULES LR-117).
    buf.resize(len, 0);
    let mut buf = Zeroizing::new(buf);
    let mut filled = 0;
    loop {
        if filled == buf.len() {
            // Outgrown (the reader yielded more than it stated): a bigger zeroizing buffer, the
            // bytes so far copied over, the old one wiped as it drops. `MAX + 1` is room enough to
            // see a reader run past the bound.
            let want = filled.saturating_mul(2).max(filled + GROW).min(MAX + 1);
            // Zeroed to its exact size first, then the bytes copied in: it never grows (LR-117).
            let mut bigger: Vec<u8> = Vec::new();
            bigger.try_reserve_exact(want).map_err(|e| io(e.into()))?;
            bigger.resize(want, 0);
            bigger[..filled].copy_from_slice(&buf[..filled]);
            let bigger = Zeroizing::new(bigger);
            seen(&bigger[..filled]);
            buf = bigger;
        }
        let n = match r.read(&mut buf[filled..]) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r.map_err(io)?,
        };
        if n == 0 {
            break;
        }
        filled += n;
        seen(&buf[..filled]);
        if filled > MAX {
            return Err(over_bound(path));
        }
    }
    // Only the length shrinks: the capacity past it holds zeros, and the `Held` wipes all of it.
    buf.truncate(filled);
    Ok(Held::new(std::mem::take(&mut *buf)))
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
        | K::WouldBlock
        | K::ResourceBusy
        | K::StaleNetworkFileHandle
        | K::NetworkDown
        | K::NetworkUnreachable
        | K::HostUnreachable
        | K::ConnectionReset
        | K::ConnectionAborted
        | K::NotConnected
        | K::OutOfMemory => SecretErrorKind::Unavailable,
        _ => SecretErrorKind::Invalid,
    };
    let path = Shown(path);
    SecretModuleError::new(kind, format!("secret file:{path} cannot resolve: {e}"))
}

/// Resolve `settings` (`{ path: PATH }`) to the file's bytes, untouched, in a zeroizing [`Held`]
/// (no getter: it reaches the host only through the SDK's `resolve` answer).
///
/// # Errors
/// Fail-closed: a missing, unreadable, empty, non-regular or over-bound file is refused, and so
/// is a missing or blank `path` or a reference naming any setting but `path`. The text names the
/// path, never the content.
#[cfg(test)]
pub(crate) fn resolve(
    settings: &serde_json::Map<String, serde_json::Value>,
) -> SecretResult<Held<Vec<u8>>> {
    let path = reference_path(settings)?;
    resolve_path(path, |_| ())
}

/// The path a reference's raw settings bytes name, judged exactly as
/// [`busbar_contract::abi::sdk::secret::settings_of`] then [`reference_path`] judge them.
///
/// The common shape, `{"path":"P"}`, is read straight off the bytes by serde_json's own parser
/// into a path borrowed from them: no map, no key or value `String`, nothing copied (an escaped
/// path is the one owned case). Every other shape (no settings, another key, a non-string `path`,
/// malformed JSON) takes the SDK's map and [`reference_path`] unchanged, so its answer and refusal
/// text are theirs, byte for byte.
///
/// # Errors
/// As [`settings_of`](busbar_contract::abi::sdk::secret::settings_of) and [`reference_path`].
pub(crate) fn reference(bytes: &[u8]) -> SecretResult<Cow<'_, str>> {
    if let Some(path) = sole_path(bytes) {
        if path.trim().is_empty() {
            return Err(missing_path());
        }
        return Ok(path);
    }
    let settings = busbar_contract::abi::sdk::secret::settings_of(bytes)?;
    reference_path(&settings).map(|p| Cow::Owned(p.to_owned()))
}

/// `bytes` as exactly one JSON object whose every member is `"path"` with a string value (the last
/// one when repeated, as serde_json's map keeps it): that string. `None` for any other input.
fn sole_path(bytes: &[u8]) -> Option<Cow<'_, str>> {
    use serde::de::{Deserializer as _, Error as _, MapAccess, Visitor};
    use std::fmt;

    /// A map key: whether it is exactly [`KEY`] (compared in place, never copied).
    struct IsKey;
    impl Visitor<'_> for IsKey {
        type Value = bool;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string key")
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<bool, E> {
            Ok(v == KEY)
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for IsKey {
        type Value = bool;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
            d.deserialize_str(self)
        }
    }

    /// A string value, borrowed from the input when it holds no escape.
    struct Text;
    impl<'de> Visitor<'de> for Text {
        type Value = Cow<'de, str>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string")
        }
        fn visit_borrowed_str<E: serde::de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Cow::Borrowed(v))
        }
        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Cow::Owned(v.to_owned()))
        }
    }
    impl<'de> serde::de::DeserializeSeed<'de> for Text {
        type Value = Cow<'de, str>;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            d.deserialize_str(self)
        }
    }

    /// The object: every member `"path"` with a string, at least one.
    struct Sole;
    impl<'de> Visitor<'de> for Sole {
        type Value = Cow<'de, str>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object naming only settings.path")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut path = None;
            while let Some(is_key) = map.next_key_seed(IsKey)? {
                if !is_key {
                    return Err(A::Error::custom("another setting"));
                }
                path = Some(map.next_value_seed(Text)?);
            }
            path.ok_or_else(|| A::Error::custom("no settings.path"))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let path = de.deserialize_map(Sole).ok()?;
    de.end().ok()?;
    Some(path)
}

/// The refusal of a reference with no (or a blank, or a non-string) `settings.path`.
fn missing_path() -> SecretModuleError {
    SecretModuleError::invalid(
        "secret module 'file' requires settings.path naming the file \
         (e.g. `{ file: /run/secrets/x }` or `{ module: file, settings: { path: /run/secrets/x } }`)",
    )
}

pub(crate) fn reference_path(
    settings: &serde_json::Map<String, serde_json::Value>,
) -> SecretResult<&str> {
    if let Some(other) = settings.keys().find(|k| k.as_str() != KEY) {
        let other = other.escape_debug();
        return Err(SecretModuleError::invalid(format!(
            "secret module 'file' does not take settings.{other}; a reference names only \
             settings.path (fail-closed)"
        )));
    }
    match settings.get(KEY).and_then(|v| v.as_str()) {
        Some(p) if !p.trim().is_empty() => Ok(p),
        _ => Err(missing_path()),
    }
}

/// Read the file `path` names, refusing an empty one (the resolve after the reference is judged).
pub(crate) fn resolve_path(path: &str, seen: impl FnMut(&[u8])) -> SecretResult<Held<Vec<u8>>> {
    match read_file(path, seen) {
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

/// The plugin ABI entry and generated registration constant.
pub use door::{door, MACRO_DOOR};
