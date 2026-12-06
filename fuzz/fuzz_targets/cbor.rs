// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! CBOR: decoding never panics, and whatever decodes encodes back to the same bytes (the
//! decoder accepts only canonical CBOR, docs/03).
#![no_main]

use libfuzzer_sys::fuzz_target;
use weft_verifier::cbor::{self, Limits};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = cbor::decode(data, &Limits::DEFAULT) {
        let encoded = cbor::encode(&value).expect("a decoded value encodes");
        assert_eq!(encoded, data, "decode accepted non-canonical CBOR");
    }
});
