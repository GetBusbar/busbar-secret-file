// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `INSTANCE_SCHEMA` gives the verdict of `settle`, and `REF_SCHEMA` gives the same
//! verdict as the runtime reference parser (including absolute-only and NUL-free paths).

use crate::door::{INSTANCE_SCHEMA, REF_SCHEMA, UNIX_REF_SCHEMA, WINDOWS_REF_SCHEMA};
use crate::read_path::{validate_unix_path, validate_windows_path};

fn validator(schema: &str) -> jsonschema::Validator {
    let schema: serde_json::Value = serde_json::from_str(schema).expect("schema JSON");
    jsonschema::validator_for(&schema).expect("valid schema")
}

#[test]
fn the_instance_schema_and_the_settings_check_give_one_verdict() {
    let validator = validator(INSTANCE_SCHEMA);
    let cases: &[(&str, bool)] = &[
        (r#"{}"#, true),
        (r#"null"#, false),
        (r#"[]"#, false),
        (r#""""#, false),
        (r#"{"path":"example"}"#, false),
    ];
    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        assert_eq!(
            crate::migrate::settle(text.as_bytes()).is_ok(),
            accepted,
            "settle: {text}"
        );
    }
    assert!(crate::migrate::settle(b"").is_ok(), "no settings at all");
}

const UNIX_CASES: &[(&str, bool)] = &[
    (r#"{"path":"/run/secrets/x"}"#, true),
    (r#"{"path":"/"}"#, true),
    (r#"{"path":"/dir with space/ key "}"#, true),
    (r#"{"path":"relative"}"#, false),
    (r#"{"path":"C:\\b\\smoke\\service\\signing.key"}"#, false),
    (r#"{"path":""}"#, false),
    (r#"{"path":"  "}"#, false),
    (r#"{"path":"/a\u0000b"}"#, false),
    (r#"{}"#, false),
    (r#"{"path":"/x","key":"y"}"#, false),
    (r#"{"paht":"/x"}"#, false),
    (r#"{"path":5}"#, false),
    (r#"{"path":null}"#, false),
    (r#"[]"#, false),
];

const WINDOWS_CASES: &[(&str, bool)] = &[
    (r#"{"path":"C:\\b\\smoke\\service\\signing.key"}"#, true),
    (r#"{"path":"c:\\b\\smoke\\service\\signing.key"}"#, true),
    (r#"{"path":"C:/b/smoke/service/signing.key"}"#, true),
    (r#"{"path":"C:\\"}"#, true),
    (r#"{"path":"C:/"}"#, true),
    (r#"{"path":"C:\\dir with space\\ key "}"#, true),
    (r#"{"path":"C:\\secrets\\..data\\key"}"#, true),
    (r#"{"path":"C:\\secrets\\foo..bar"}"#, true),
    (r#"{"path":"relative"}"#, false),
    (r#"{"path":"C:foo"}"#, false),
    (r#"{"path":"C:"}"#, false),
    (r#"{"path":"\\foo"}"#, false),
    (r#"{"path":"/foo"}"#, false),
    (r#"{"path":"\\\\host\\share\\foo"}"#, false),
    (r#"{"path":"//host/share/foo"}"#, false),
    (r#"{"path":"\\\\?\\C:\\foo"}"#, false),
    (r#"{"path":"\\\\.\\C:\\foo"}"#, false),
    (r#"{"path":"1:\\foo"}"#, false),
    (r#"{"path":" C:\\foo"}"#, false),
    (r#"{"path":"C:\\a\\..\\b"}"#, false),
    (r#"{"path":"C:/a/../b"}"#, false),
    (r#"{"path":"C:\\a\\.."}"#, false),
    (r#"{"path":"C:\\.."}"#, false),
    (r#"{"path":"C:\\a\u0000b"}"#, false),
    (r#"{"path":""}"#, false),
    (r#"{"path":"  "}"#, false),
    (r#"{}"#, false),
    (r#"{"path":"C:\\x","key":"y"}"#, false),
    (r#"{"paht":"C:\\x"}"#, false),
    (r#"{"path":5}"#, false),
    (r#"{"path":null}"#, false),
    (r#"[]"#, false),
];

fn parse_with_validator(text: &str, validate: fn(&str) -> crate::SecretResult<()>) -> bool {
    let Ok(map) = crate::settings_of(text.as_bytes()) else {
        return false;
    };
    if map.keys().any(|k| k.as_str() != crate::KEY) {
        return false;
    }
    match map.get(crate::KEY) {
        Some(serde_json::Value::String(path)) => validate(path).is_ok(),
        _ => false,
    }
}

#[test]
fn the_reference_schema_accepts_and_refuses_the_check_corpus() {
    let validator = validator(REF_SCHEMA);
    #[cfg(not(windows))]
    let cases = UNIX_CASES;
    #[cfg(windows)]
    let cases = WINDOWS_CASES;

    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        assert_eq!(
            crate::reference(text.as_bytes()).is_ok(),
            accepted,
            "reference: {text}"
        );
        if accepted {
            let path = crate::reference(text.as_bytes()).expect("a valid reference reads");
            assert_eq!(path, value["path"].as_str().expect("a string path"));
        }
    }
}

#[test]
fn unix_reference_schema_and_validator_agree() {
    let validator = validator(UNIX_REF_SCHEMA);
    for &(text, accepted) in UNIX_CASES {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "unix schema: {text}");
        assert_eq!(
            parse_with_validator(text, validate_unix_path),
            accepted,
            "unix validator: {text}"
        );
    }
}

#[test]
fn windows_reference_schema_and_validator_agree() {
    let validator = validator(WINDOWS_REF_SCHEMA);
    for &(text, accepted) in WINDOWS_CASES {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(
            validator.is_valid(&value),
            accepted,
            "windows schema: {text}"
        );
        assert_eq!(
            parse_with_validator(text, validate_windows_path),
            accepted,
            "windows validator: {text}"
        );
    }
}
