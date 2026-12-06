// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Shared harness for the fuzz targets: the fuzzer's bytes become documents signed by a few
//! fixed keys, so mutations reach the document checks behind the signature check.
//!
//! Input format: frames of `[signer: u8][length: u16 little endian][payload]`. Signer
//! `0..=2` signs the payload with key 1 (the trust anchor), 2 or 3; signer 3 passes the payload
//! on unchanged as a whole `COSE_Sign1` message (bad signatures, broken framing).

use ed25519_dalek::{Signer, SigningKey};
use weft_verifier::{
    DeviceFacts, TrustAnchor,
    cbor::{self, Value},
    cose,
    crypto::{Algorithm, PublicKey},
};

/// The tenant of every document and of the device.
pub const TENANT: &str = "acme";
/// At most this many documents per input.
pub const MAX_DOCS: usize = 16;

/// A signing key and its public half.
pub struct Key {
    /// Signs.
    pub sk: SigningKey,
    /// As the verifier sees it.
    pub pk: PublicKey,
}

/// The key with seed `n` (1 is the trust anchor).
#[must_use]
pub fn key(n: u8) -> Key {
    let sk = SigningKey::from_bytes(&[n; 32]);
    let pk = PublicKey {
        alg: Algorithm::Ed25519,
        bytes: sk.verifying_key().to_bytes().to_vec(),
    };
    Key { sk, pk }
}

/// The device trusts key 1.
#[must_use]
pub fn anchors() -> Vec<TrustAnchor> {
    vec![TrustAnchor {
        tenant: TENANT.into(),
        key: key(1).pk,
    }]
}

/// A device with labels, a trusted time, and `app` installed (so absent deployments remove).
#[must_use]
pub fn facts() -> DeviceFacts {
    DeviceFacts {
        tenant: TENANT.into(),
        labels: [("site", "vienna"), ("line", "3")]
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect(),
        trusted_time: 1_800_000_000,
        installed: [("app".into(), [7; 32]), ("os".into(), [8; 32])]
            .into_iter()
            .collect(),
        ..DeviceFacts::default()
    }
}

/// Signs raw payload bytes as a `COSE_Sign1` message.
#[must_use]
pub fn sign_bytes(k: &Key, payload: &[u8]) -> Vec<u8> {
    let Ok(protected) = cose::protected_header(k.pk.alg.cose_id(), &k.pk.key_id()) else {
        return Vec::new();
    };
    let Ok(tbs) = cose::sig_structure(&protected, payload) else {
        return Vec::new();
    };
    let signature = k.sk.sign(&tbs).to_bytes();
    cose::encode_sign1(&protected, payload, &signature).unwrap_or_default()
}

/// Splits fuzzer bytes into documents.
#[must_use]
pub fn documents(mut data: &[u8]) -> Vec<Vec<u8>> {
    let keys = [key(1), key(2), key(3)];
    let mut out = Vec::new();
    while out.len() < MAX_DOCS {
        let [signer, lo, hi, rest @ ..] = data else {
            break;
        };
        let len = usize::from(u16::from_le_bytes([*lo, *hi])).min(rest.len());
        let (payload, tail) = rest.split_at(len);
        data = tail;
        out.push(match keys.get(usize::from(signer % 4)) {
            Some(k) => sign_bytes(k, payload),
            None => payload.to_vec(),
        });
    }
    out
}

/// One frame of the input format, for seeds.
#[must_use]
pub fn frame(signer: u8, payload: &Value) -> Vec<u8> {
    let payload = cbor::encode(payload).unwrap_or_default();
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut out = vec![signer];
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    out
}
