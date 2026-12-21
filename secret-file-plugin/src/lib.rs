// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable cdylib wrapper exporting `busbar_secret_file::PLUGIN` as `busbar_plugin`.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_secret_file::PLUGIN;

// Export `busbar_plugin` only for cdylib builds; linked builds register `&PLUGIN` directly.
// `export!` expands `#[unsafe(no_mangle)]` inside the SDK macro, keeping this crate unsafe-free.
#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_secret_file::PLUGIN);
