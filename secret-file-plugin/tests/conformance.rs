// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `file` secret source over the IF §14 conformance suites (`busbar-plugin-test`): the secret suite runs the
//! generic cases and the kind's contract cases (C-SUGAR, C-SECRET-REF) against this plugin's own static (linked)
//! and, when CI sets `BUSBAR_PLUGIN_CDYLIB` to the release cdylib it built in its own step, that image through
//! admit; `suites::migrate` holds the round-31 shape (this plugin has no old format, so `{}` is a fixed point and
//! any setting is refused). Each reference is the `settings` object a SourceReference carries, verbatim.

use std::path::{Path, PathBuf};

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_secret_file_plugin::PLUGIN;

/// The value the present file holds.
const VALUE: &[u8] = b"s3cr3t-file-conformance";

/// One per-process temp directory holding the fixtures.
fn dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-secret-file-conformance-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    dir
}

/// `{"path": <path>}`, the reference a SourceReference for this plugin carries (`path` is absolute).
fn reference(path: &Path) -> Vec<u8> {
    let settings = serde_json::json!({ "path": path.to_str().expect("a UTF-8 temp path") });
    serde_json::to_vec(&settings).expect("the reference serializes")
}

#[test]
fn the_secret_suite_holds_for_this_plugin() {
    let dir = dir();
    let present = dir.join("set");
    // Never created: a well-formed reference naming nothing, which the suite requires to be REFUSED R_NOT_FOUND.
    let absent = reference(&dir.join("busbar-suite-no-such-secret-7f3a"));
    std::fs::write(&present, VALUE).expect("the present fixture");
    let known = [(reference(&present), VALUE.to_vec())];
    let known: Vec<(&[u8], &[u8])> = known
        .iter()
        .map(|(r, v)| (r.as_slice(), v.as_slice()))
        .collect();

    suites::secret(
        &PLUGIN,
        b"{}",
        FakeNeeds::new(),
        &known,
        &[absent.as_slice()],
    );

    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn an_empty_bag_is_canonical_and_a_fixed_point() {
    suites::migrate(
        &PLUGIN,
        b"{}",
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn a_setting_is_refused_as_config() {
    suites::migrate(
        &PLUGIN,
        br#"{"path":"/x"}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

#[test]
fn native_resolve_refuses_an_empty_path_without_backend_io() {
    use busbar_plugin_test::suites::harness::Harness;
    use busbar_plugin_test::{CallCx, PortError};
    use std::time::{Duration, Instant};

    let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("native secret admission");
    let port = harness
        .open_secret("file-native", b"{}")
        .expect("native open");
    let result = harness.block_on(port.resolve(
        CallCx {
            deadline: Instant::now() + Duration::from_secs(10),
            request_id: 1,
            stack: Default::default(),
        },
        br#"{"path":""}"#,
    ));
    assert!(matches!(
        result,
        Err(PortError::Refused {
            code: refused::R_INVALID,
            ..
        })
    ));
    assert!(harness.seen().is_empty());
}
