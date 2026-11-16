// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Instance-settings migration for `file`: stateless and takes no settings, so `{}` is a fixed point.

use busbar_plugin_sdk::fail::{refused, Fail};

use crate::{settings_of, KEY, WORD};

/// Accepts empty input or `{}` and refuses any other settings payload with `R_CONFIG`.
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
