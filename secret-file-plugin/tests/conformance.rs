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
    let present = reference(&present);

    suites::secret(
        &PLUGIN,
        b"{}",
        FakeNeeds::new(),
        &[(present.as_slice(), VALUE)],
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
    use busbar_plugin_test::{call_cx, PortError};
    use std::time::Duration;

    let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("native secret admission");
    let port = harness
        .open_secret("file-native", b"{}")
        .expect("native open");
    let result =
        harness.block_on(port.resolve(call_cx(Duration::from_secs(10)), br#"{"path":""}"#));
    assert!(matches!(
        result,
        Err(PortError::Refused {
            code: refused::R_INVALID,
            ..
        })
    ));
    assert!(harness.seen().is_empty());
}

/// The 1.5 shorthand `{ file: <path> }` names this plugin by its former name `file`: the header declares it
/// (`former_names: "file"`, as busbar-secret-env declares `env`), so the registry resolves the word `file` to
/// this plugin's identity. Without the declaration no admitted secret module answers to `file` and the engine
/// refuses the sample config's `signing_key: { file: .. }`.
#[test]
fn the_former_name_file_is_declared_and_resolves_to_this_plugin() {
    use busbar_plugin_test::suites::harness::Harness;

    let harness = Harness::admit(&PLUGIN, FakeNeeds::new()).expect("native secret admission");
    assert_eq!(
        harness.registry().identity_of("file").as_deref(),
        Some(harness.identity()),
        "the word `file` must resolve to the admitted secret-file plugin"
    );
    assert_eq!(
        harness
            .registry()
            .identity_of("busbar-secret-file")
            .as_deref(),
        Some(harness.identity())
    );
}

/// D_RESOLVES_OFFLINE is stated only by the image linked into busbar: core refuses a dropped-in image that
/// states it (`describe.resolves_offline`), so the `dropped-in` image must leave it out.
#[test]
fn only_the_linked_image_states_resolves_offline() {
    use busbar_plugin_test::suites::harness::Harness;

    let harness = match Harness::admit(&PLUGIN, FakeNeeds::new()) {
        Ok(harness) => harness,
        Err(refusal) => panic!("the image was refused at admission: {refusal:?}"),
    };
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image is described");
    assert_eq!(
        described.resolves_offline(),
        !cfg!(feature = "dropped-in"),
        "dropped-in feature: {}",
        cfg!(feature = "dropped-in")
    );
}

/// The release image is built `-p busbar-secret-file-plugin --features dropped-in`: the feature must reach the
/// logic crate, whose describe decides whether D_RESOLVES_OFFLINE is stated.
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
