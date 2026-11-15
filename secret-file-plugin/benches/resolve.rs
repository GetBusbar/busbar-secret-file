// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The resolve path through the linked door, driven through the safe test host
//! (`busbar_plugin_test`: the loader's real dispatcher and crossing, no `unsafe`): `resolve` of a
//! file into the host's buffer (a short token, a 4 KiB PEM-sized file, a missing file) and
//! `check` of a reference. Reports ns/op percentiles, and allocations/bytes per call (host and
//! door; each call's loans are built before it is timed or counted) from the facade's watching
//! global allocator. Run with `cargo bench -p busbar-secret-file-plugin --bench resolve`.

use std::hint::black_box;
use std::time::Instant;

use busbar_contract::abi::mechanism::call::{Outcome, BLOB_JSON};
use busbar_contract::abi::secret::{self, CheckIn, ResolveIn};
use busbar_plugin_test::{Called, Host, Image, Loans, Opened, Secret, Watch};

#[global_allocator]
static GLOBAL: Watch = Watch::new();

/// The host buffer each resolve is lent, in bytes.
const BUF: usize = 8192;

/// One resolve of `settings` into a fresh host buffer of [`BUF`] bytes.
fn resolve_loans(settings: &[u8]) -> Loans<ResolveIn> {
    let mut i = Loans::<ResolveIn>::new();
    i.settings(settings, BLOB_JSON);
    let _ = i.secret_buf(BUF);
    i
}

/// One check of `settings`.
fn check_loans(settings: &[u8]) -> Loans<CheckIn> {
    let mut i = Loans::<CheckIn>::new();
    i.settings(settings, BLOB_JSON);
    i
}

fn resolve(t: &mut Opened<Secret>, loans: Loans<ResolveIn>) -> Outcome {
    match t.call::<{ secret::slot::RESOLVE }>(loans) {
        Called::Ready(a) => a.outcome(),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("the file door never answers resolve SHORT");
        }
    }
}

fn check(t: &mut Opened<Secret>, loans: Loans<CheckIn>) -> Outcome {
    match t.call::<{ secret::slot::CHECK }>(loans) {
        Called::Ready(a) => a.outcome(),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("the file door never answers check SHORT");
        }
    }
}

fn measure<L>(
    name: &str,
    expect: Outcome,
    mut lend: impl FnMut() -> L,
    mut cross: impl FnMut(L) -> Outcome,
) {
    const WARM: usize = 5_000;
    const BATCH: usize = 16;
    const SAMPLES: usize = 5_000;
    for _ in 0..WARM {
        assert_eq!(black_box(cross(lend())), expect, "{name}");
    }
    let mut ns = Vec::with_capacity(SAMPLES);
    let (mut allocs, mut bytes) = (0_usize, 0_usize);
    for _ in 0..SAMPLES {
        let batch: Vec<L> = (0..BATCH).map(|_| lend()).collect();
        let t = Instant::now();
        for loans in batch {
            black_box(cross(loans));
        }
        ns.push(t.elapsed().as_nanos() as f64 / BATCH as f64);
        let batch: Vec<L> = (0..BATCH).map(|_| lend()).collect();
        let freed = GLOBAL.armed(&[], || {
            for loans in batch {
                black_box(cross(loans));
            }
        });
        allocs += freed.allocs;
        bytes += freed.alloc_bytes;
    }
    let calls = (SAMPLES * BATCH) as f64;
    let allocs = allocs as f64 / calls;
    let bytes = bytes as f64 / calls;
    ns.sort_by(f64::total_cmp);
    let pct = |p: f64| ns[((ns.len() as f64 * p) as usize).min(ns.len() - 1)];
    println!(
        "{name:<30} p50 {:>8.1} ns  p99 {:>8.1} ns  p999 {:>8.1} ns  allocs/call {allocs:.2}  bytes/call {bytes:.1}",
        pct(0.50),
        pct(0.99),
        pct(0.999),
    );
}

fn main() {
    let dir = std::env::temp_dir().join(format!("busbar-secret-file-bench-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("bench dir");
    let token = dir.join("token");
    let pem = dir.join("pem");
    std::fs::write(&token, b"s3cr3t-file-bench-value-0123456789abcdef").expect("token");
    std::fs::write(&pem, vec![b'k'; 4096]).expect("pem");
    let settings = |p: &std::path::Path| {
        format!(r#"{{"path":"{}"}}"#, p.to_str().expect("utf-8 temp dir")).into_bytes()
    };
    let token_s = settings(&token);
    let pem_s = settings(&pem);
    let missing_s = settings(&dir.join("missing"));

    // OPEN with no settings, as the raw bench opened it (an empty settings slice lends no blob).
    let host = Host::new(busbar_contract::services::test_caller_binding());
    let mut t = host
        .open(
            Image::<Secret>::linked(busbar_secret_file_plugin::door),
            "file",
            b"",
        )
        .expect("the linked file door opens");

    measure(
        "resolve token (40 B)",
        Outcome::Ready,
        || resolve_loans(&token_s),
        |l| resolve(&mut t, l),
    );
    measure(
        "resolve pem (4 KiB)",
        Outcome::Ready,
        || resolve_loans(&pem_s),
        |l| resolve(&mut t, l),
    );
    measure(
        "resolve missing (NOT_FOUND)",
        Outcome::Failed,
        || resolve_loans(&missing_s),
        |l| resolve(&mut t, l),
    );
    measure(
        "check ok",
        Outcome::Ready,
        || check_loans(&token_s),
        |l| check(&mut t, l),
    );
    drop(t);
    let _ = std::fs::remove_dir_all(&dir);
}
