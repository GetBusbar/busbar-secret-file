// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every resolve: a value, every refusal) was recorded from the image before its port
//! to the typed interface, and the image must answer exactly it. A changed byte fails here with the transcript.

mod golden;

/// The fixture directory: a fixed path, so the paths the answers name are the same on every run.
const DIR: &str = "/tmp/busbar-secret-file-golden";

/// One reference per answer the source gives.
const REFS: [&[u8]; 8] = [
    br#"{"path":"/tmp/busbar-secret-file-golden/value"}"#,
    br#"{"path":"/tmp/busbar-secret-file-golden/empty"}"#,
    br#"{"path":"/tmp/busbar-secret-file-golden/missing"}"#,
    br#"{"path":"/tmp/busbar-secret-file-golden"}"#,
    br#"{"path":" "}"#,
    br#"{"path":"/tmp/x","other":1}"#,
    b"[1]",
    b"{}",
];

#[test]
fn the_wire_is_the_recorded_golden() {
    std::fs::create_dir_all(DIR).expect("the fixture directory");
    std::fs::write(format!("{DIR}/value"), "file s3cret\n").expect("the value file");
    std::fs::write(format!("{DIR}/empty"), "").expect("the empty file");
    let _ = std::fs::remove_file(format!("{DIR}/missing"));
    let plugin = &busbar_secret_file::PLUGIN;
    let mut wire = golden::secret(plugin, b"{}", &REFS, |_| Vec::new());
    wire += &golden::secret(plugin, br#"{"x":1}"#, &[], |_| Vec::new());
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
