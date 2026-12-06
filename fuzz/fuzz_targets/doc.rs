// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Document parsing (payloads after the signature check) never panics.
#![no_main]

use libfuzzer_sys::fuzz_target;
use weft_verifier::{
    cbor::{self, Limits},
    doc,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(value) = cbor::decode(data, &Limits::DEFAULT) {
        let _ = doc::parse(&value);
    }
});
