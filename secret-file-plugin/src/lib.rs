// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `file` secret source as a droppable `kind: secret` plugin: the logic crate re-exported whole,
//! and its door (`busbar_secret_file::door`) exported as this image's ONE symbol,
//! `busbar_plugin_door` (`export_door!`). The logic crate forbids `unsafe` and exports nothing, so a
//! build that links it carries no door symbol.
//!
//! This crate is `deny`, not `forbid`: the export macro's `#[unsafe(no_mangle)]` is the one
//! reviewed exemption (a `forbid` cannot be lifted for it). No other `unsafe` exists here.

#![deny(unsafe_code)]

pub use busbar_secret_file::{door, DECLARES, MACRO_DOOR, NAME};

/// The exported door, behind `dropped-in` (the cdylib build only): the macro's `#[no_mangle]` symbol is
/// the one exemption.
#[cfg(feature = "dropped-in")]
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
mod exported {
    #[expect(
        unsafe_code,
        reason = "boot: export_door! emits the one reviewed #[unsafe(no_mangle)] symbol"
    )]
    busbar_contract::export_door!(busbar_secret_file::door);
}
