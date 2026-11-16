# Test ledger: the MIN-3 port

The 1.5.x tests drove this plugin through the old loader dispatcher (`Frame`, `Plugin::call`, `load_dropped`,
`SecretRows`), the Statement rendering and the contract's door macros. MIN-3 removes all of that surface; a test now
reaches the plugin only through `busbar-plugin-test` (rule 1b, no `unsafe`, R131 in `tests/abi_scan.rs`).

| Old test or file | Disposition |
|---|---|
| `conformance.rs` (linked and dropped-in transcripts equal) | `secret-file-plugin/tests/conformance.rs`: `suites::secret` runs the linked static and, with `BUSBAR_PLUGIN_CDYLIB`, the release cdylib through admit |
| `unopened_resolve.rs`, `root_linked_sources.rs` | dropped: they drove the deleted dispatcher and core's `SecretRows`; unopened/closed/stale handling is the SDK's generic cases (C-STALE, C-CLOSE-PARKED, C-SLOT-STALE) and custody is core's |
| `declares.rs` | dropped: it needed the loader's `Declares`; `declares.json`'s `disk` fact stays pinned by `the_declares_section_states_the_disk_need` in `src/tests/lib_tests.rs` |
| `settings_schema.rs`, `settings_schema_tests.rs` | `src/tests/schema_tests.rs`: the instance schema and `settle` give one verdict |
| `sugar.rs`, `door_tests.rs` (Statement rewrites) | dropped with the Statement: the shorthand is one D_SUGAR item, held by the secret suite's C-SUGAR arm |
| 1.5.x `check` corpus | `schema_tests.rs::the_reference_schema_accepts_and_refuses_the_check_corpus` (D_REF_SCHEMA; C-SECRET-REF's plugin arm). 1.5.x accepted a relative path; D_REF_SCHEMA is absolute-only (IF §8.2), a stated tightening |
| `wipe_probe.rs` (own `unsafe` allocator), `wiping_tests.rs` | `src/tests/wiping_tests.rs` on the SDK's `Watch` allocator: resolved value, every outgrown buffer generation, failed and over-bound reads, plus a negative control and the one-buffer check |
| `benches/resolve.rs` | dropped: it measured the old dispatcher path; the request path is core's cache now |
| `lib_tests.rs` | kept: every fail-closed read branch and refusal text. Removed: the "first buffer no allocation can hold" test (the buffer is now clamped to the bound before it is sized, so it cannot occur) |
| `tests/root/mod.rs`, `build.rs`, `source_scan_needles.json` | untouched: inert in this repo, consumed by core's assembly harness (W2) |

Nothing here was run locally (no builds on the Mac); CI runs it.
