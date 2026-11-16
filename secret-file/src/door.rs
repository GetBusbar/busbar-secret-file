// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Typed `Secret` implementation for the `file` source; core owns caching, TTL, zeroizing, and audit.
//! Reference validation and `{ file: X }` sugar are declared via `REF_SCHEMA` and `SUGAR`.

use busbar_plugin_sdk::typed::secret::{Role, Secret, Sugar, Value};
use busbar_plugin_sdk::typed::{Ctx, Describe, Fail, Plugin};

/// Empty-object instance schema; this source takes no instance settings.
pub(crate) const INSTANCE_SCHEMA: &str =
    r#"{"type":"object","maxProperties":0,"additionalProperties":false}"#;

/// Reference schema on Unix requiring an absolute (`^/`), NUL-free `path`.
#[cfg(any(test, not(windows)))]
pub(crate) const UNIX_REF_SCHEMA: &str = r#"{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string","pattern":"^/[^\\u0000]*$"}}}"#;

/// Reference schema on Windows requiring a drive-letter absolute (`C:\...` or `C:/...`),
/// NUL-free `path` without `..` traversal segments.
#[cfg(any(test, windows))]
pub(crate) const WINDOWS_REF_SCHEMA: &str = r#"{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string","pattern":"^[A-Za-z]:[\\\\/][^\\u0000]*$","not":{"pattern":"[\\\\/]\\.\\.(?:$|[\\\\/])"}}}}"#;

/// Reference schema for the current target platform.
#[cfg(not(windows))]
pub(crate) const REF_SCHEMA: &str = UNIX_REF_SCHEMA;

/// Reference schema for the current target platform.
#[cfg(windows)]
pub(crate) const REF_SCHEMA: &str = WINDOWS_REF_SCHEMA;

const RESOLVE_CEILING_US: u64 = 10_000_000;

/// Only compiled-in builds may declare offline resolution; core rejects dropped-in images that do.
pub(crate) const fn resolves_offline(dropped_in: bool) -> bool {
    !dropped_in
}

/// Stateless `file` secret source plugin instance.
#[derive(Debug)]
pub struct File;

impl Plugin for File {
    const SCHEMA: &'static str = INSTANCE_SCHEMA;

    fn open(_cx: Ctx<'_>, settings: &[u8]) -> Result<Self, Fail> {
        crate::migrate::settle(settings).map(|()| File)
    }

    fn describe(d: &mut Describe<'_>) {
        d.max_out(crate::MAX_REPLY_BYTES);
    }
}

impl Secret for File {
    type Pending = ();
    const REF_SCHEMA: &'static str = REF_SCHEMA;
    const CEILING_US: u64 = RESOLVE_CEILING_US;
    const OFFLINE: bool = resolves_offline(cfg!(feature = "dropped-in"));
    const SUGAR: Option<Sugar> = Some(Sugar {
        word: crate::WORD,
        key: crate::KEY,
        shown: "",
        names: "the file to read",
        role: Role::Path,
        alias: true,
    });

    fn resolve(
        &self,
        _cx: Ctx<'_>,
        reference: &[u8],
        out: &mut Value<'_>,
    ) -> Result<Option<()>, Fail> {
        // Read the file while an unescaped path can still borrow from the reference.
        let path = crate::reference(reference)?;
        out.put(&crate::resolve_path(&path)?)?;
        Ok(None)
    }
}

busbar_plugin_sdk::typed_plugin!(Secret, File, former_names: "file");
