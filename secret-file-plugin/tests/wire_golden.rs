// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every resolve: a value, every refusal) was recorded from the image before its port
//! to the typed interface, and the image must answer exactly it. A changed byte fails here with the transcript.

// The transcript is the dropped-in image's: the linked row also states D_RESOLVES_OFFLINE (`secret-file` `Secret::OFFLINE`),
// so the golden holds only with `--features dropped-in` (CI tests `--all-features`).
#![cfg(feature = "dropped-in")]

mod golden;

/// The path embedded in the recorded refusal messages.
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
    // Keep the recorded path width so the TLV lengths and padding stay identical.
    let fixture = std::process::Command::new("mktemp")
        .args(["-d", "/tmp/busbar-secret-file-XXXXXX"])
        .output()
        .expect("run mktemp");
    assert!(fixture.status.success());
    let dir = std::str::from_utf8(&fixture.stdout).unwrap().trim_end();
    assert_eq!(dir.len(), DIR.len());
    std::fs::write(format!("{dir}/value"), "file s3cret\n").expect("the value file");
    std::fs::write(format!("{dir}/empty"), "").expect("the empty file");
    let inputs = REFS.map(|r| std::str::from_utf8(r).unwrap().replace(DIR, dir));
    let refs = inputs.each_ref().map(String::as_bytes);
    let plugin = &busbar_secret_file::PLUGIN;
    let mut wire = golden::secret(plugin, b"{}", &refs, |_| Vec::new());
    wire += &golden::secret(plugin, br#"{"x":1}"#, &[], |_| Vec::new());
    std::fs::remove_dir_all(dir).expect("remove the private fixture");
    // Only substitute the literal fixture path in the expected hex transcript.
    let hex_path = |path: &str| {
        path.as_bytes().iter().fold(String::new(), |mut hex, b| {
            use std::fmt::Write;
            write!(hex, "{b:02x}").unwrap();
            hex
        })
    };
    let expected = include_str!("wire_golden.txt").replace(&hex_path(DIR), &hex_path(dir));
    assert!(
        wire == std::hint::black_box(expected),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0);
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn denied_and_unavailable_sdk_boundary_assertions() {
    use busbar_plugin_sdk::fail::{failed, refused, Fail};
    use busbar_plugin_sdk::records::{tag, FailRec, Records};
    use busbar_plugin_sdk::types::Status;

    let unavailable = Fail::failed_because(failed::F_UNAVAILABLE, "transient backend error");
    assert_eq!(unavailable.status(), Status::FAILED);
    assert_eq!(unavailable.code(), failed::F_UNAVAILABLE);

    let denied_fail = Fail::refused_because(refused::R_DENIED, "permission denied");
    assert_eq!(denied_fail.status(), Status::REFUSED);
    assert_eq!(denied_fail.code(), refused::R_DENIED);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!(
            "busbar-secret-file-denied-wire-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let denied_file = dir.join("unreadable");
        std::fs::write(&denied_file, b"secret").unwrap();
        std::fs::set_permissions(&denied_file, std::fs::Permissions::from_mode(0o000)).unwrap();

        if std::fs::File::open(&denied_file).is_err() {
            let ref_json = format!(r#"{{"path":"{}"}}"#, denied_file.display());
            let log = golden::secret(
                &busbar_secret_file::PLUGIN,
                b"{}",
                &[ref_json.as_bytes()],
                |_| Vec::new(),
            );
            let resolve_line = log
                .lines()
                .find(|line| line.starts_with("resolve.0 "))
                .expect("resolve.0 wire line");
            let mut parts = resolve_line.split_whitespace();
            let _label = parts.next().unwrap();
            let status: u32 = parts.next().unwrap().parse().unwrap();
            let wire_bytes = decode_hex(parts.next().unwrap());
            assert_eq!(status, Status::REFUSED.0);
            let recs: Vec<_> = Records::new(&wire_bytes)
                .map(|r| r.expect("valid wire record"))
                .collect();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].tag, tag::FAIL);
            let (head, detail) = recs[0].pod_tail::<FailRec>().expect("FAIL record");
            assert_eq!(
                (head.status, head.code),
                (Status::REFUSED.0, refused::R_DENIED)
            );
            assert!(
                std::str::from_utf8(detail)
                    .unwrap()
                    .contains("cannot resolve:"),
                "unexpected fail detail: {:?}",
                std::str::from_utf8(detail)
            );
        }

        let _ = std::fs::set_permissions(&denied_file, std::fs::Permissions::from_mode(0o600));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
