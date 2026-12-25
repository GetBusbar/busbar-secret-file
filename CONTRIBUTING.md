# Contributing to busbar-secret-file

Thanks for your interest in improving `busbar-secret-file`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `secret-file/` holds the plugin's logic and `secret-file-plugin/` is the thin `cdylib` that packages it as a droppable `kind: secret` plugin. busbar itself is a git dependency
pinned to the tag named in `.busbar-ref`. That tag, `engine-green`, is the fleet's permanent pin and moves on purpose:
CI resolves it to one exact commit at the start of each pipeline and builds against that commit, and the commit
recorded in `Cargo.lock` is the last render and may lag the tag. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the commit it resolves from the tag in `.busbar-ref`. It runs formatting,
strict Clippy, dependency checks and this repository's ordinary Rust tests: the unit tests in
`secret-file/src/tests/` and the in-process wire golden (`secret-file-plugin/tests/wire_golden.rs`), which
drives the `PLUGIN` header through its real entries. No Rust test loads the cdylib, and `cargo test` does not
read [`testing/conformance/cases.toml`](testing/conformance/cases.toml): a separate CI conformance job runs
those cases against the release cdylib.

Keep product assertions in this repository. Exercise both the linked and the dropped-in image and retain negative
cases that distinguish a refused input or failed operation from success. There is no shared kind
script or generated host adapter. Configure any real service backends and existing test-only
features in this repository's registry entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo build --release --locked -p busbar-secret-file-plugin --lib --features dropped-in
cargo test --release --workspace --locked --all-features
# Conformance against the release cdylib runs separately in the conformance runner with BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_secret_file_plugin.so".
```

The README's Tests section names any live backend the full suite needs. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
