<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-secret-file

First-party signed kind:secret plugin cdylib: the file secret source (`{ file: /path }`), packaged as a droppable busbar plugin. busbar links it in the default build; a build without it resolves `{ file: /path }` only when the signed tarball is dropped into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `secret` | `file` | `busbar-secret-file-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-secret-file` is a `kind: secret` busbar plugin. It resolves a secret reference `{ file: PATH }`
to the bytes of the regular file at `PATH`, untouched.

It needs the disk, so the host resolves it at config time on its disk lane. It is linked in busbar's
default build and also ships as a droppable cdylib for builds without it.

## Config

Configured under the `file` module name. A secret reference is `{ file: /run/secrets/x }`, the sugar for
`{ module: file, settings: { path: ... } }`; it resolves to the bytes of the regular file named by `path`, untouched (a trailing newline is part of the secret).

A reference names `path` and nothing else: a missing or blank `path` fails INVALID, and so does
any other setting, named in the refusal (escaped, so a key carrying newlines or control characters still makes one well-formed line). A missing file fails NOT_FOUND, an unreadable one DENIED, a transient I/O failure UNAVAILABLE; an empty file, a directory (on every platform, including one the process may not open) and a device node, fifo or socket (including one the process may not open; such a path is refused before it is opened) fail INVALID, and so does a file over `HARD_MAX_BYTES` (16 MiB less the 64 bytes kept for the reply's record framing; not configurable), refused naming the path. A refusal names the path with any control characters escaped, so it stays one well-formed line. The open follows symlinks (Kubernetes projects secrets as symlinks into a `..data/` directory). The bytes are read into wiped buffers. The crate declares the disk need (`needs = ["filesystem"]` under `[package.metadata.busbar]` in `secret-file/Cargo.toml`), and the host resolves it only at config time. No refusal carries the secret.

The source takes no instance settings (`secrets.file.settings`): none or `{}` opens it, and any
setting is refused naming it, at `validate`, `open` and `refresh` alike.

The plugin declares the schema of one reference (D_REF_SCHEMA: `path` and nothing else, an absolute
path with no NUL), and core checks every reference against it at `--validate`, boot and apply, without
filesystem I/O. A well-formed reference to a missing file passes this check; `resolve` judges the file
and its value.

## Differences from 1.5.5

busbar 1.5.5 resolved `file:` in core (`crates/busbar/src/config/secret.rs` `resolve_builtin`, a
plain `std::fs::read`). Valid references naming an absolute path behave as they did there: a regular file resolves to its
bytes whole and untouched, a whitespace-only file is returned as read (Busbar refuses it at admission, core D-blank-secrets), an empty file is refused, a missing file and a
missing or blank `path` keep 1.5.5's texts. Only relative paths and invalid references are answered differently:

- **A relative path is refused.** 1.5.5 read a relative `path` against the process's working
  directory; the declared reference schema admits only an absolute path, so core refuses a relative
  one before anything resolves (a stated tightening, see `ASSERTION-MIGRATION.md`).
- **A setting other than `path` is refused, naming it.** 1.5.5 read `settings.path` and ignored
  every other key, so a typo (`{ module: file, settings: { pth: ... } }`) or a key meant for
  another source passed silently. It is refused before the missing-path check.
- **A directory is refused as a directory.** 1.5.5 answered the OS error (`Is a directory`, or
  `Permission denied` for one the process may not open); the refusal now says the path names a
  directory, not a file, on every platform.
- **A device node or fifo is refused without being opened.** 1.5.5 opened and read it: a fifo
  blocked the config thread until a writer appeared, `/dev/zero` read without bound, `/dev/null`
  answered EMPTY, and opening a device ran its driver's open (and close) side effects. The path's
  type is now judged before the open, so none of that happens, and one the process may not open
  is refused for what it is rather than as `Permission denied`.
- **A file over `HARD_MAX_BYTES` (16 MiB less 64 bytes) is refused, naming the path.** 1.5.5 read any length into memory; the
  secret kind's answer bound (`HARD_MAX_BYTES`) caps it, and the read stops there.

## Build

```bash
cargo build --release -p busbar-secret-file-plugin --features dropped-in
```

`dropped-in` puts the `busbar_plugin` symbol (`export!`) in the cdylib; a build that links the logic
crate as a row carries no export symbol. Only the linked row states D_RESOLVES_OFFLINE (core resolves
its references at `--validate`); `dropped-in` also reaches the logic crate and leaves it out, since core
refuses a dropped-in image that states it.

## Tests

```bash
cargo test --workspace --locked
```

## License

Apache-2.0. See [LICENSE](LICENSE).
