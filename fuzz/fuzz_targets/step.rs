// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! `step` on signed documents: never panics, is deterministic, and does not depend on the
//! order of its inputs (its documented contract).
#![no_main]

use libfuzzer_sys::fuzz_target;
use weft_verifier::{VerifierState, cbor::Limits, step};
use weft_verifier_fuzz::{anchors, documents, facts};

fuzz_target!(|data: &[u8]| {
    let docs = documents(data);
    let inputs: Vec<&[u8]> = docs.iter().map(Vec::as_slice).collect();
    let (anchors, facts) = (anchors(), facts());
    let state = VerifierState::default();
    let first = step(&state, &anchors, &facts, &inputs, &Limits::DEFAULT);
    let reversed: Vec<&[u8]> = inputs.iter().rev().copied().collect();
    let second = step(&state, &anchors, &facts, &reversed, &Limits::DEFAULT);
    assert_eq!(first, second, "the result depends on the input order");
    // The next round on the same inputs, from the state the first one left.
    let _ = step(&first.0, &anchors, &facts, &inputs, &Limits::DEFAULT);
});
