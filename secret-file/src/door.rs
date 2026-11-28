// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE KIND IMPL: the `file` source on the secret kind (`busbar_plugin_sdk::Secret`, IF §8.2). `resolve` reads the
//! file a reference names and answers it as the one VALUE record. Custody (caching, TTL, zeroizing the cached
//! copy, audit, cycles) is core's; this plugin keeps no cache, redacts nothing and retries nothing.
//!
//! The reference check 1.5.x ran as a pure `check` slot is declared instead: D_REF_SCHEMA states it and core's
//! binder validates every reference with it at `--validate`, boot and apply, before anything resolves. The
//! shorthand `{ file: X }` is declared as one D_SUGAR item.

use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{record_size, tag, Full, Records, Reply, Writer};
use busbar_plugin_sdk::{secret, Secret};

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

impl Open for File {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(crate::migrate::settle)?;
        Ok(File)
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: this source dials nothing.
        crate::migrate::settle(config)
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(INSTANCE_SCHEMA)
            .max_out(crate::MAX_REPLY_BYTES)
            .ceiling_us(secret::M_RESOLVE, RESOLVE_CEILING_US)
            .item_text(secret::tag::D_REF_SCHEMA, REF_SCHEMA);
        // No operator instance settings and no network: core may resolve its references at `--validate`. Only
        // the image compiled into busbar may state it; core refuses a dropped-in image that does
        // (`describe.resolves_offline`), so the `dropped-in` build leaves it out.
        #[cfg(not(feature = "dropped-in"))]
        secret::resolves_offline(d);
        secret::sugar(
            d,
            secret::SUGAR_ROLE_PATH,
            secret::SUGAR_ALIAS,
            crate::WORD,
            crate::KEY,
            "",
            "the file to read",
        );
    }
}

impl Secret for File {
    async fn resolve(&self, _h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
        // Read the file while an unescaped path can still borrow from the request.
        reference.with(|request| {
            let path = crate::reference(settings(request))?;
            let material = crate::resolve_path(&path)?;
            let mut reply = Reply::with_capacity(record_size(material.len()).ok_or(Full)?);
            reply.put(secret::tag::VALUE, &material)?;
            Ok(reply)
        })
    }
}

busbar_plugin_sdk::plugin!(Secret, File, former_names: "file");

/// The reference's `settings` object inside a resolve request: the request is one CONFIG record whose body is
/// the object (IF 8.2, the loader's `encode_reference`), not the bare object. No leading CONFIG record is no
/// settings at all, which the callers refuse (fail-closed).
fn settings(request: &[u8]) -> &[u8] {
    Records::new(request)
        .next()
        .and_then(Result::ok)
        .filter(|rec| rec.tag == tag::CONFIG)
        .map_or(&b""[..], |rec| rec.body)
}
