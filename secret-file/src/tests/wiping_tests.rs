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
    assert_eq!(held.capacity(), MAX_SECRET_LEN + 1);
}

/// A reader longer than the bound is refused at the bound (the wipe of what it already read is a `c` item).
#[test]
fn a_read_past_the_bound_is_refused_invalid() {
    let error = read_bounded(&mut Canary::of(MAX_SECRET_LEN + 1), 0, "/over-bound")
        .expect_err("the reader is refused at the bound");
    assert_eq!(error.kind, SecretErrorKind::Invalid);
}

/// A reader that fails after yielding material is refused unavailable.
#[test]
fn a_read_failure_is_refused_unavailable() {
    struct Failing(Canary);
    impl std::io::Read for Failing {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            match self.0.read(out)? {
                0 => Err(std::io::ErrorKind::TimedOut.into()),
                n => Ok(n),
            }
        }
    }
    let error = read_bounded(&mut Failing(Canary::of(40_000)), 0, "/failing")
        .expect_err("the reader fails after yielding material");
    assert_eq!(error.kind, SecretErrorKind::Unavailable);
}

/// The reader grows past a too-small hint and still resolves whole.
#[test]
fn a_growing_read_resolves_whole() {
    let held = read_bounded(&mut Canary::of(40_000), 0, "/growing").expect("the reader resolves");
    assert_eq!(held.len(), 40_000);
}
