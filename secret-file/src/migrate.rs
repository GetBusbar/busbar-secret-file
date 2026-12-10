// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THIS PLUGIN'S MIGRATION (ABI-MIN3-INTERFACE §7.2 round 31, MIGRATE-ON-BOOT): there is nothing to convert, and
//! this module is where that is stated and enforced, called from `open` and `check` on every load path.
//!
//! The file source keeps no data: it reads the operator's files and writes nothing, so it has no marker to read
//! and nothing newer than itself to refuse. Its instance settings never had an older shape: 1.5.x took none
//! (`takes_no_settings`) and 1.6 takes none. So `open` converts nothing, answers no CONFIG through
//! `Open::settled` (the bag was canonical), and the `[[migrate]]` conformance cases (`testing/conformance/cases.toml`)
//! hold `{}` as a fixed point. A reference's own `settings.path` is judged by core against D_REF_SCHEMA, never
//! here (§8.2).

use busbar_plugin_sdk::fail::{refused, Fail};

use crate::{settings_of, KEY, WORD};

/// `open` and `check` over the bag core hands them: accepts every shape this plugin has ever accepted (none, or
/// an empty object, as 1.5.x's `takes_no_settings` judged it) and refuses the rest, naming the setting.
///
/// # Errors
/// REFUSED R_CONFIG: malformed JSON, a JSON value that is not an object, or an object naming any setting.
pub(crate) fn settle(config: &[u8]) -> Result<(), Fail> {
    if matches!(config, b"" | b"{}") {
        return Ok(());
    }
    let why = match settings_of(config) {
        Ok(settings) => match settings.keys().next() {
            None => return Ok(()),
            Some(key) => {
                let key = key.escape_debug();
                format!(
                    "secret module '{WORD}' takes no settings; remove settings.{key} (each \
                     reference names its file in its own settings.{KEY})"
                )
            }
        },
        Err(e) => e.message,
    };
    Err(Fail::refused_because(refused::R_CONFIG, why))
}
