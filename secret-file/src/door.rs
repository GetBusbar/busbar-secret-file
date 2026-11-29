// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the `file` source on the typed secret kind (`busbar_plugin_sdk::typed::secret::Secret`, IF §8.2). `resolve` reads the
//! file a reference names and answers it as the one VALUE record. Custody (caching, TTL, zeroizing the cached
//! copy, audit, cycles) is core's; this plugin keeps no cache, redacts nothing and retries nothing.
//!
//! The reference check 1.5.x ran as a pure `check` slot is declared instead: D_REF_SCHEMA states it and core's
//! binder validates every reference with it at `--validate`, boot and apply, before anything resolves. The
//! shorthand `{ file: X }` is declared as one D_SUGAR item.

use busbar_plugin_sdk::typed::secret::{Role, Secret, Sugar, Value};
use busbar_plugin_sdk::typed::{Ctx, Describe, Fail, Plugin};

/// The JSON Schema of this plugin's own instance settings: none (an empty object). Core validates the bag
/// against it before `open`.
pub(crate) const INSTANCE_SCHEMA: &str =
    r#"{"type":"object","maxProperties":0,"additionalProperties":false}"#;

/// The JSON Schema of one reference's `settings`, exactly what `resolve` receives (IF §8.2): `path`, absolute
/// with no NUL.
pub(crate) const REF_SCHEMA: &str = r#"{"type":"object","required":["path"],"additionalProperties":false,"properties":{"path":{"type":"string","pattern":"^/[^\\u0000]*$"}}}"#;

/// The wall-clock ceiling of one `resolve` (a read of a local file, up to the bound), in microseconds.
const RESOLVE_CEILING_US: u64 = 10_000_000;

/// One instance: every reference names its own path, so there is nothing to hold.
#[derive(Debug)]
pub struct File;

impl Plugin for File {
    const SCHEMA: &'static str = INSTANCE_SCHEMA;

    /// The settings are judged (and converted: nothing) by `migrate::settle`; `check` is this too. No endpoint:
    /// this source dials nothing.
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
    /// No operator instance settings and no network: core may resolve its references at `--validate`. Only the
    /// image compiled into busbar may say so; core refuses a dropped-in image that does.
    const OFFLINE: bool = !cfg!(feature = "dropped-in");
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
