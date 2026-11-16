// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The schemas this plugin declares (describe's D_SCHEMA and D_REF_SCHEMA), held against what the code does: the
//! instance schema and `takes_no_settings` give one verdict, and the reference schema is the 1.5.x `check` rules
//! (C-SECRET-REF's plugin arm, IF §8.2: the same corpus, the same verdict through core's binder).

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

/// The reference corpus: what a reference may say, and the verdict `--validate` must give it.
#[test]
fn the_reference_schema_accepts_and_refuses_the_check_corpus() {
    let validator = validator(REF_SCHEMA);
    let cases: &[(&str, bool)] = &[
        (r#"{"path":"/run/secrets/x"}"#, true),
        (r#"{"path":"/"}"#, true),
        (r#"{"path":"/dir with space/ key "}"#, true),
        (r#"{"path":"relative"}"#, false),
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
    for &(text, accepted) in cases {
        let value: serde_json::Value = serde_json::from_str(text).expect("case JSON");
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        if accepted {
            // Whatever the schema lets through, `resolve` reads as the path it names.
            let path = crate::reference(text.as_bytes()).expect("a valid reference reads");
            assert_eq!(path, value["path"].as_str().expect("a string path"));
        }
    }
}
