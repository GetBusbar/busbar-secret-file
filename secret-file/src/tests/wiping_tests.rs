// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The bounded reader's allocation behavior: no read is lent more than `READ_MAX` bytes, and growth near the
//! read limit caps the allocation. The freed-block wipe checks (an allocator that scans every freed block for a
//! canary) need the SDK test host's `Watch`, which is not available to a plugin without a busbar dev-dependency;
//! they are listed for owner decision in the conversion inventory (the repository's conversion inventory, items marked c).

use super::*;

const CANARY: &[u8] = b"CANARY-FILE-VALUE-7a2c";

/// A reader yielding `left` bytes of the canary, repeated, then the end.
struct Canary {
    at: usize,
    left: usize,
}

impl Canary {
    fn of(left: usize) -> Self {
        Self { at: 0, left }
    }
}

impl std::io::Read for Canary {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Ok(0);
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
        inner: Canary::of(stated),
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
    assert_eq!(held.capacity(), MAX_SECRET_LEN);

    let mut over = std::io::repeat(0xa5).take(HARD_MAX_BYTES + 1);
    let err = read_bounded(&mut over, HARD_MAX_BYTES - 1, "/growing-over")
        .expect_err("1-byte probe must detect overflow past HARD_MAX_BYTES");
    assert_eq!(err.kind, SecretErrorKind::Invalid, "{}", err.message);
}

#[test]
fn probing_a_near_limit_capacity_boundary_does_not_grow_on_eof() {
    use std::io::Read as _;

    // hint = HARD_MAX_BYTES - 2 preallocates MAX_SECRET_LEN - 1 bytes (above limit / 2).
    // Ending right at that boundary must probe EOF in 1 byte without allocating a ~16 MiB copy.
    let hint = HARD_MAX_BYTES - 2;
    let mut at_boundary = std::io::repeat(0x5a).take(HARD_MAX_BYTES - 1);
    let held = read_bounded(&mut at_boundary, hint, "/near-eof").expect("EOF at capacity boundary");
    assert_eq!(held.len(), MAX_SECRET_LEN - 1);
    assert_eq!(held.capacity(), MAX_SECRET_LEN - 1);
    drop(held);

    let mut at_limit = std::io::repeat(0x5a).take(HARD_MAX_BYTES);
    let held = read_bounded(&mut at_limit, hint, "/near-limit").expect("grows cleanly to limit");
    assert_eq!(held.len(), MAX_SECRET_LEN);
    drop(held);

    let mut over = std::io::repeat(0x5a).take(HARD_MAX_BYTES + 1);
    let err = read_bounded(&mut over, hint, "/near-over").expect_err("overflow past bound");
    assert_eq!(err.kind, SecretErrorKind::Invalid, "{}", err.message);
}
