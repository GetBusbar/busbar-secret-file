// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! No freed block holds file bytes: a resolved value, every outgrown generation of the read buffer, and the
//! buffers of a failed or refused read are wiped before they are freed. The SDK's `Watch` (feature `test-support`) is this
//! unit-test binary's allocator (SDK-SAFE-TEST-HOST §3.4): armed with a canary, it scans every block freed
//! for it, in `dealloc`.

use busbar_plugin_sdk::ffi::test_watch::Watch;

use super::*;

#[global_allocator]
static WATCH: Watch = Watch::new();

const CANARY: &[u8] = b"CANARY-FILE-VALUE-7a2c";

/// A reader yielding `left` bytes of the canary, repeated, then either the end or an I/O error.
struct Canary {
    at: usize,
    left: usize,
    then_err: bool,
}

impl Canary {
    fn of(left: usize, then_err: bool) -> Self {
        Self {
            at: 0,
            left,
            then_err,
        }
    }
}

impl std::io::Read for Canary {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return if self.then_err {
                Err(std::io::ErrorKind::TimedOut.into())
            } else {
                Ok(0)
            };
        }
        let n = self.left.min(out.len());
        for (i, byte) in out[..n].iter_mut().enumerate() {
            *byte = CANARY[(self.at + i) % CANARY.len()];
        }
        self.at += n;
        self.left -= n;
        Ok(n)
    }
}

/// NEGATIVE CONTROL: the probe does see a block freed unwiped.
#[test]
fn an_unwiped_block_is_seen_by_the_probe() {
    let unwiped = CANARY.to_vec();
    let freed = WATCH.armed(CANARY, || drop(unwiped));
    assert!(freed.blocks_containing_canary >= 1, "{freed:?}");
}

#[test]
fn a_resolved_file_is_wiped_before_it_is_freed() {
    let at = std::env::temp_dir().join(format!("busbar-secret-file-wiping-{}", std::process::id()));
    std::fs::write(&at, CANARY).expect("the canary file");
    let path = at.to_str().expect("a UTF-8 temp path").to_owned();

    let mut resolved = None;
    let freed = WATCH.armed(CANARY, || {
        let held = resolve_path(&path).expect("the file resolves");
        assert!(held.as_slice() == CANARY, "the actual file resolves");
        resolved = Some(held.len());
        drop(held);
    });

    std::fs::remove_file(at).expect("the canary file goes");
    assert_eq!(resolved, Some(CANARY.len()));
    assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
}

#[test]
fn growing_reads_wipe_every_old_buffer_and_the_resolved_value() {
    let mut len = 0;
    let freed = WATCH.armed_here(CANARY, || {
        let held = read_bounded(&mut Canary::of(40_000, false), 0, "/growing")
            .expect("the reader resolves");
        len = held.len();
        drop(held);
    });
    assert_eq!(len, 40_000);
    // The first buffer was outgrown at least twice, so at least three blocks were allocated.
    assert!(
        freed.allocs >= 3,
        "the read actually outgrew a buffer: {freed:?}"
    );
    assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
}

#[test]
fn a_read_failure_wipes_all_bytes_already_read() {
    let mut kind = None;
    let freed = WATCH.armed_here(CANARY, || {
        let error = read_bounded(&mut Canary::of(40_000, true), 0, "/failing")
            .expect_err("the reader fails after yielding material");
        kind = Some(error.kind);
    });
    assert_eq!(kind, Some(SecretErrorKind::Unavailable));
    assert!(freed.allocs >= 3, "the failed read also grew: {freed:?}");
    assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
}

#[test]
fn a_read_past_the_bound_wipes_all_bytes_already_read() {
    let mut kind = None;
    let freed = WATCH.armed(CANARY, || {
        let error = read_bounded(&mut Canary::of(MAX_SECRET_LEN + 1, false), 0, "/over-bound")
            .expect_err("the reader is refused at the bound");
        kind = Some(error.kind);
    });
    assert_eq!(kind, Some(SecretErrorKind::Invalid));
    assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
}

/// A file that keeps its stated length is read straight into ONE allocation (no read chunk, no regrowth).
#[test]
fn a_stated_length_reads_into_one_buffer() {
    let mut got = None;
    let freed = WATCH.armed_here(b"", || {
        got = Some(read_bounded(
            &mut Canary::of(20_000, false),
            20_000,
            "/p/one",
        ));
    });
    assert_eq!(freed.allocs, 1, "one buffer held the bytes: {freed:?}");
    assert_eq!(got.expect("ran").expect("resolves").len(), 20_000);
}

/// No read is lent more than `READ_MAX` bytes, however large the stated length: each read wipes the
/// part of its loan it did not fill, so a short-reading filesystem must not re-zero the whole buffer
/// per read.
#[test]
fn no_read_is_lent_more_than_the_read_cap() {
    struct Widest<R> {
        inner: R,
        widest: usize,
    }
    impl<R: std::io::Read> std::io::Read for Widest<R> {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.widest = self.widest.max(out.len());
            let n = out.len().min(READ_MAX / 4);
            self.inner.read(&mut out[..n])
        }
    }

    let stated = 2 * READ_MAX;
    let mut reader = Widest {
        inner: Canary::of(stated, false),
        widest: 0,
    };
    let held = read_bounded(&mut reader, stated as u64, "/short-reads").expect("resolves");
    assert_eq!(held.len(), stated);
    assert_eq!(reader.widest, READ_MAX, "every loan is capped at READ_MAX");
}

#[test]
fn growth_near_the_read_limit_caps_the_allocation() {
    use std::io::Read as _;

    let mut reader = std::io::repeat(0xa5).take(HARD_MAX_BYTES);
    let held = read_bounded(&mut reader, HARD_MAX_BYTES - 1, "/growing")
        .expect("the reader resolves at the bound");
    assert_eq!(held.len(), MAX_SECRET_LEN);
    assert_eq!(held.capacity(), MAX_SECRET_LEN + 1);
}
