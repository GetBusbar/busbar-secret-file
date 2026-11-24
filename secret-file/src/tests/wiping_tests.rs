// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for bounded read-loan sizing and near-limit allocation caps.
//! Freed-block canary wipe verification runs in CI via `testing/conformance/cases.toml`
//! (`[[resolve]]` with `observe = { wipe = true }` and `{canary}`).

use super::*;

const CANARY: &[u8] = b"CANARY-FILE-VALUE-7a2c";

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
fn a_hint_at_the_read_limit_is_the_only_allocation() {
    use std::io::Read as _;

    let mut reader = std::io::repeat(0xa5).take(HARD_MAX_BYTES);
    let held = read_bounded(&mut reader, HARD_MAX_BYTES - 1, "/hinted")
        .expect("the reader resolves at the bound");
    assert_eq!(held.len(), MAX_SECRET_LEN);
    assert_eq!(held.capacity(), MAX_SECRET_LEN);

    let mut over = std::io::repeat(0xa5).take(HARD_MAX_BYTES + 1);
    let err = read_bounded(&mut over, HARD_MAX_BYTES - 1, "/hinted-over")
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
    assert_eq!(
        held.capacity(),
        MAX_SECRET_LEN + 1,
        "growth is capped at the read limit"
    );
    drop(held);

    let mut over = std::io::repeat(0x5a).take(HARD_MAX_BYTES + 1);
    let err = read_bounded(&mut over, hint, "/near-over").expect_err("overflow past bound");
    assert_eq!(err.kind, SecretErrorKind::Invalid, "{}", err.message);
}

#[test]
fn a_probe_interrupted_by_a_signal_is_repeated() {
    /// Interrupts the first read made once `at` bytes are out, recording how much it was lent.
    struct InterruptedAt {
        inner: Canary,
        at: usize,
        lent: Option<usize>,
    }
    impl std::io::Read for InterruptedAt {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            if self.inner.at == self.at && self.lent.is_none() {
                self.lent = Some(out.len());
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.inner.read(out)
        }
    }

    // The probe at the secret limit, then the one at a full buffer just below it, at EOF and not.
    for (hint, at, len) in [
        (HARD_MAX_BYTES, MAX_SECRET_LEN, MAX_SECRET_LEN),
        (HARD_MAX_BYTES - 2, MAX_SECRET_LEN - 1, MAX_SECRET_LEN - 1),
        (HARD_MAX_BYTES - 2, MAX_SECRET_LEN - 1, MAX_SECRET_LEN),
    ] {
        let mut reader = InterruptedAt {
            inner: Canary::of(len),
            at,
            lent: None,
        };
        let held = read_bounded(&mut reader, hint, "/interrupted-probe").expect("resolves");
        assert_eq!(held.len(), len);
        assert_eq!(reader.lent, Some(1), "the interrupted read was the probe");
    }
}
