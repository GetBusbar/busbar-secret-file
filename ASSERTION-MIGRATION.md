# Test ledger: the MIN-3 port

The 1.5.x tests drove this plugin through the old loader dispatcher (`Frame`, `Plugin::call`, `load_dropped`,
`SecretRows`), the Statement rendering and the contract's door macros. MIN-3 removes all of that surface; a test now
reaches the plugin only through `busbar-plugin-test` (rule 1b, no `unsafe`: every crate root forbids `unsafe_code`) or the wire golden recorder.

| Old test or file | Disposition |
|---|---|
| `conformance.rs` (linked and dropped-in transcripts equal) | `testing/conformance/cases.toml`: data busbar-release's `busbar-plugin-conformance` runner drives the release cdylib with (CI job `conformance-kind`); `secret-file-plugin/tests/wire_golden.rs` pins the image's wire byte for byte |
| `unopened_resolve.rs`, `root_linked_sources.rs` | dropped: they drove the deleted dispatcher and core's `SecretRows`; unopened/closed/stale handling is the SDK's generic cases (C-STALE, C-CLOSE-PARKED, C-SLOT-STALE) and custody is core's |
| `declares.rs`, `declares.json` | dropped: the MIN-3 interface has no declares section (the packer refuses a declares file; the image's own header and describe are the metadata) |
| `settings_schema.rs`, `settings_schema_tests.rs` | `src/tests/schema_tests.rs`: the instance schema and `settle` give one verdict |
| `sugar.rs`, `door_tests.rs` (Statement rewrites) | dropped with the Statement: the shorthand is one D_SUGAR item, held by the secret suite's C-SUGAR arm |
| 1.5.x `check` corpus | `schema_tests.rs::the_reference_schema_accepts_and_refuses_the_check_corpus` (D_REF_SCHEMA; C-SECRET-REF's plugin arm). 1.5.x accepted a relative path; D_REF_SCHEMA is absolute-only (IF §8.2), a stated tightening |
| `wipe_probe.rs` (own `unsafe` allocator), `wiping_tests.rs` | `src/tests/wiping_tests.rs`: the bounded reader's allocation shape (no read lent more than `READ_MAX`, the final growth capped at the read limit). The freed-block canary scans need the SDK test host's `Watch`, which a plugin without a busbar dev-dependency cannot reach; they are open for owner decision (see that file's header) |
| `benches/resolve.rs` | dropped: it measured the old dispatcher path; the request path is core's cache now |
| `lib_tests.rs` | kept: every fail-closed read branch and refusal text. Removed: the "first buffer no allocation can hold" test (the buffer is now clamped to the bound before it is sized, so it cannot occur) |
| `tests/root/mod.rs`, `build.rs`, `source_scan_needles.json` | untouched: inert in this repo, consumed by core's assembly harness (W2) |

Nothing here was run locally (no builds on the Mac); CI runs it.
