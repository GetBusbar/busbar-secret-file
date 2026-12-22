// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `INSTANCE_SCHEMA` gives the verdict of `settle`, and pins where `REF_SCHEMA` is
//! deliberately stricter than the runtime reference parser (relative and NUL-bearing paths).

use crate::door::{INSTANCE_SCHEMA, REF_SCHEMA};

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

#[test]
fn the_reference_schema_accepts_and_refuses_the_check_corpus() {
    let validator = validator(REF_SCHEMA);
    // (text, schema accepts, runtime parser accepts). The two shapes only the runtime accepts are
    // the README's Security section: core's binder enforces D_REF_SCHEMA, direct `resolve` does not
    // require an absolute path, and a NUL path then fails at open.
    let cases: &[(&str, bool, bool)] = &[
        (r#"{"path":"/run/secrets/x"}"#, true, true),
        (r#"{"path":"/"}"#, true, true),
        (r#"{"path":"/dir with space/ key "}"#, true, true),
        (r#"{"path":"relative"}"#, false, true),
        (r#"{"path":""}"#, false, false),
        (r#"{"path":"  "}"#, false, false),
        (r#"{"path":"/a\u0000b"}"#, false, true),
        (r#"{}"#, false, false),
        (r#"{"path":"/x","key":"y"}"#, false, false),
        (r#"{"paht":"/x"}"#, false, false),
        (r#"{"path":5}"#, false, false),
        (r#"{"path":null}"#, false, false),
        (r#"[]"#, false, false),
    ];
    for &(text, schema_accepts, runtime_accepts) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), schema_accepts, "schema: {text}");
        assert_eq!(
            crate::reference(text.as_bytes()).is_ok(),
            runtime_accepts,
            "reference: {text}"
        );
        if schema_accepts {
            let path = crate::reference(text.as_bytes()).expect("a valid reference reads");
            assert_eq!(path, value["path"].as_str().expect("a string path"));
        }
    }
}
