# busbar-secret-file

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
![Plugin kind](https://img.shields.io/badge/kind-secret-2ea043)

The `file` secret source for [Busbar](https://getbusbar.com): a `kind: secret` plugin (name
`busbar-secret-file`, alias `file`) that resolves a secret reference `{ file: /path }` to the exact
bytes of the regular file at that path. It is linked into the default Busbar 1.6.0 distribution and
also ships as a droppable signed plugin tarball for core-only builds.

| kind | alias | crates | Busbar | license |
|---|---|---|---|---|
| `secret` | `file` | `busbar-secret-file` (logic), `busbar-secret-file-plugin` (cdylib) | plugin 1.6.0; SDK `busbar-plugin-sdk` 1.6.0-rc.2 (pinned in `.busbar-ref`) | Apache-2.0 |

## Installation

**Default distribution.** The `busbar` 1.6.0 binary links this plugin in. `{ file: ... }` references
work out of the box; no `plugins:` block and no `plugins.enabled: true` are needed.

**Core-only / minimal builds.** A build without the linked plugin resolves `{ file: ... }` only once the
signed `.tar.gz` is dropped into `plugins.dir`:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar 1.6.0 verifies first-party tarballs automatically: the ECDSA P-256 plugin root keys compiled into
the binary verify the signed keys document carried in the tarball, which names the plugin release signer,
and a first-party tarball is admitted only with that signer's release seal. Confirm with
`busbar --list-plugins` and `busbar --validate`. See `docs/plugins.md` and `docs/verify.md` in the
Busbar 1.6.0 source.

## Configuration

A secret reference names one file. The shorthand is the plugin's declared sugar for the explicit module
form (note: Busbar core currently trims trailing whitespace and refuses whitespace-only files for the
`{ file: ... }` shorthand, while `{ module: file, ... }` is returned untrimmed):

```yaml
# Shorthand. A provider's `api_key` is one field that takes a secret reference.
providers:
  openai:
    api_key: { file: /run/secrets/openai-api-key }
```

```yaml
# Explicit form (untrimmed by core):
providers:
  openai:
    api_key: { module: file, settings: { path: /run/secrets/openai-api-key } }
```

### Reference settings

| Key | Type | Required | Constraint |
|---|---|---|---|
| `path` | string | yes | Absolute path (`^/` on Unix; drive-letter path like `C:\...` or `C:/...` without `..` traversal segments on Windows), no NUL byte, not blank. No other key is accepted. |

### Instance settings

None. The source needs no top-level `secrets:` entry. If one is present, `secrets.file.settings` must be
absent or `{}`. Any setting is refused with `R_CONFIG`, naming the key, by the plugin's `open` and
`check` (for example: `secret module 'file' takes no settings; remove settings.path`).

## Behavior

- **Untouched bytes.** The plugin returns the file's content exactly as read: no trimming, and a trailing
  newline is part of the secret. A whitespace-only file is returned as read by the plugin (note: Busbar
  core currently trims trailing whitespace and refuses whitespace-only files when using the `{ file: ... }`
  shorthand; use `{ module: file, settings: { path: ... } }` if trailing whitespace or whitespace-only
  values must be preserved verbatim).
- **Symlinks are followed.** This matters for Kubernetes, which projects secrets as symlinks into a
  `..data/` directory.
- **Reference validation.** The plugin declares the schema for one reference (`D_REF_SCHEMA`:
  `path` only, absolute, no NUL). At the pinned engine, core reads `D_REF_SCHEMA` but does not validate
  references against it; `resolve` enforces the absolute-path, non-blank, NUL-free, and single-key rules
  fail-closed before touching the filesystem.
- **Offline resolution (linked build only).** The linked build declares that it resolves offline
  (`D_RESOLVES_OFFLINE`), so core may resolve its references at `--validate`. The dropped-in image
  (`--features dropped-in`) leaves this out, because core refuses that declaration from any image not
  compiled into its binary.
- **Declared disk need.** `secret-file/Cargo.toml` declares `needs = ["filesystem"]` under
  `[package.metadata.busbar]`. A test asserts this.
- **Bounds.** A file is limited to `HARD_MAX_BYTES` = 16 MiB less 64 bytes (16,777,152 bytes),
  which leaves room for the reply's record framing. The limit is not configurable. The plugin advertises
  a 16 MiB reply cap and declares a 10 s ceiling for one `resolve`. That value is advisory: the host
  clamps declared ceilings to its own range and enforces a separate watchdog limit.
- **No custody.** The plugin keeps no cache and redacts nothing. It retries nothing except a read
  interrupted by a signal (`EINTR`), which it repeats in place. Caching, TTL, audit
  and zeroizing the cached copy are core's job.

### Errors

Every refusal about a file names its path with control characters escaped, so it stays one
well-formed line. Refusals of the settings themselves (malformed or non-object settings, a missing
`path`, an unexpected key) name no path. No refusal ever includes the file's content.

| Condition | Result |
|---|---|
| `path` missing, blank or not a string | `INVALID` (`requires settings.path naming the file`) |
| `path` is not a platform-valid absolute path (does not start with `/` on Unix; or on Windows is relative, drive-relative like `C:foo`, root-relative like `\foo`/`/foo`, UNC/device namespace like `\\host\share`, or contains `..` traversal segments) or contains a NUL byte | `INVALID` |
| Any key other than `path` (checked before the missing-path check) | `INVALID`, naming the key (escaped) |
| Settings are not a JSON object | `INVALID` |
| File missing | `NOT_FOUND` |
| Permission denied | `DENIED` |
| Transient I/O (`EMFILE`, `ENFILE`, `EIO`, timeouts, network-filesystem errors such as `EHOSTDOWN`, out of memory), premature EOF, or concurrent in-place modification/truncation during read | `UNAVAILABLE` |
| Empty file | `INVALID` (`resolved to an EMPTY file`) |
| Directory, device node, fifo or socket (including one the process may not open) | `INVALID`, naming the file type |
| File larger than `HARD_MAX_BYTES`, at open or during the read | `INVALID`, naming the path and the bound |
| Linux: reopening the pinned descriptor through `/proc/self/fd` fails with `NotFound` or `NotADirectory` | `UNAVAILABLE`, naming the missing procfs prerequisite (other reopen errors map as above, e.g. permission denied → `DENIED`) |
| Non-Linux Unix: the directory holding the file, or any symlink on the way to it, is group- or world-writable, or any other directory on the way is group- or world-writable and not sticky | `INVALID` (`refusing non-pinned open inside group- or world-writable directory (fail-closed)`) |

## Security

- **Fail-closed & atomic updates.** `resolve` itself enforces the reference rules fail-closed before any
  filesystem access: a relative path, blank path, NUL byte, or extra key is refused `INVALID`.
  Every unexpected file type, size overrun or I/O failure (other than an interrupted read, which is
  repeated) is refused. Concurrent in-place writes or truncation during a read are detected on a
  best-effort basis from the opened handle's length, modification time, and a second bounded chunked
  verification read, and refused `UNAVAILABLE`; because coarse filesystem timestamps or rapid
  repeated writes can still race with in-place overwrites, operators must rotate secret files via
  atomic rename replacement for snapshot-consistent updates. A rename during a read does not disturb
  it: that `resolve` returns the whole value it opened, and the next one returns the new value.
  Nothing falls back to a default or a partial value.
- **No device or fifo side effects.** On Linux the path is pinned with `O_PATH`, which follows symlinks
  without running a device driver's open or blocking on a fifo. The pinned descriptor is checked to be a
  regular file. That exact object is then reopened for reading through `/proc/self/fd` with
  `O_NONBLOCK | O_NOCTTY`, which closes the gap between checking the path and opening it.
- **Non-Linux Unix.** No safe descriptor-pinned reopen is available there, so the plugin checks the
  file type before the open. It then follows the path one component at a time, through every symlink (at
  most 40), and checks each directory on the way. A directory that holds a symlink or the file itself must
  not be group- or world-writable, sticky or not; any other directory may be only if it is sticky. Otherwise
  the path is refused (`refusing non-pinned open inside group- or world-writable directory (fail-closed)`).
  It opens the resulting symlink-free path with `O_NONBLOCK | O_NOCTTY | O_NOFOLLOW` and re-checks that the
  opened handle is a regular file.
- **Wiped buffers.** Bytes are read straight into one zeroizing buffer, sized from the opened handle's
  length and lent at most 64 KiB per read, and verified with a bounded 64 KiB zeroizing chunk buffer. If
  a reader outruns its stated length, the bytes move into a larger buffer and the old one is wiped whole,
  so no freed buffer is left holding secret bytes.
- **No `unsafe`.** Both crates use `#![forbid(unsafe_code)]`. The only exported symbol,
  `busbar_plugin`, is emitted by the SDK's `export!` macro behind the `dropped-in` feature.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Build

```bash
cargo build --release --locked -p busbar-secret-file-plugin --lib --features dropped-in
```

`dropped-in` puts the `busbar_plugin` symbol into the cdylib. A Busbar build that links the logic crate
registers its `PLUGIN` header directly and carries no export symbol.

## Tests

```bash
cargo test --workspace --locked --all-features
```

`--all-features` turns on `dropped-in`, which the wire golden test requires; without it that test is
compiled out. No live backend is needed. The tests cover:

- **Unit tests** (`secret-file/src/tests/`): every fail-closed read branch and refusal text, the
  reference and instance schemas, and the bounded reader's allocation shape.
- **Wire golden** (`secret-file-plugin/tests/wire_golden.rs`, only with `--features dropped-in`): pins
  the dropped-in image's wire output byte for byte.
- **Conformance cases** (`testing/conformance/cases.toml`): describe items (sugar, reference schema, no
  offline claim in the dropped-in image), `open`, resolve and migrate cases. `cargo test` does not run
  them; CI runs them separately against the release cdylib (`BUSBAR_PLUGIN_CDYLIB`).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
