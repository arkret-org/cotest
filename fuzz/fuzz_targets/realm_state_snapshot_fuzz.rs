//! P5.1 — libFuzzer target for the authority snapshot and commit parsers.
//!
//! Splits the input across the three `fuzz_*` entry points so libFuzzer
//! exercises the signed typed snapshot, one `StreamCommit` and its shape rule,
//! and a returned stream tail with its contiguity walk. Output is discarded —
//! ordinary validation rejection is accepted, while caught panics are raised
//! again so libFuzzer records the reproducing input as a finding.
#![no_main]

#[path = "../../src/fuzz/mod.rs"]
pub mod fuzz;

use fuzz::realm_state_snapshot_fuzz::{
    fuzz_realm_state_snapshot, fuzz_stream_commit, fuzz_stream_scan_outcome,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let (selector, payload) = data.split_first().expect("non-empty checked above");
    let result = match selector % 3 {
        0 => fuzz_realm_state_snapshot(payload),
        1 => fuzz_stream_commit(payload),
        _ => fuzz_stream_scan_outcome(payload),
    };
    result.expect("snapshot or commit validator panicked");
});
