// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The release image is built `-p busbar-secret-file-plugin --features dropped-in`: the feature must reach the
//! logic crate, whose describe decides whether D_RESOLVES_OFFLINE is stated.

#[test]
fn the_dropped_in_feature_reaches_the_logic_crate() {
    let manifest = include_str!("../Cargo.toml");
    let line = manifest
        .lines()
        .find(|l| l.trim_start().starts_with("dropped-in ="))
        .expect("the plugin manifest declares the dropped-in feature");
    assert!(
        line.contains("\"busbar-secret-file/dropped-in\""),
        "dropped-in must forward busbar-secret-file/dropped-in: {line}"
    );
}
