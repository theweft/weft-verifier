// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Test helpers: keys, document builders and signing (signing never lives in the verifier).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    dead_code,
    missing_docs,
    clippy::assert_is_empty,
    clippy::cloned_ref_to_slice_refs
)]

use ed25519_dalek::{Signer, SigningKey};
use weft_verifier::{
    DeviceFacts, TrustAnchor,
    cbor::{self, Value},
    cose,
    crypto::{Algorithm, PublicKey},
};

pub const TENANT: &str = "acme";

/// Default scope profile names to priorities (authoring tools do this, not the verifier).
pub fn prio(name: &str) -> i64 {
    use weft_verifier::rights::default_profile as p;
    i64::from(match name {
        "fleet" => p::FLEET,
        "group" => p::GROUP,
        "site" => p::SITE,
        "device" => p::DEVICE,
        "local" => p::LOCAL,
        other => other.parse().expect("scope name or number"),
    })
}
pub const NOW: u64 = 1_800_000_000;

pub struct Key {
    pub sk: SigningKey,
    pub pk: PublicKey,
}

pub fn key(seed: u8) -> Key {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let pk = PublicKey {
        alg: Algorithm::Ed25519,
        bytes: sk.verifying_key().to_bytes().to_vec(),
    };
    Key { sk, pk }
}

pub fn anchor(k: &Key) -> TrustAnchor {
    TrustAnchor {
        tenant: TENANT.into(),
        key: k.pk.clone(),
    }
}

/// Signs `payload` as a `COSE_Sign1` message.
pub fn sign(k: &Key, payload: &Value) -> Vec<u8> {
    let payload = cbor::encode(payload).unwrap();
    let protected = cose::protected_header(k.pk.alg.cose_id(), &k.pk.key_id()).unwrap();
    let tbs = cose::sig_structure(&protected, &payload).unwrap();
    let signature = k.sk.sign(&tbs).to_bytes();
    cose::encode_sign1(&protected, &payload, &signature).unwrap()
}

pub fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| Value::text(s)).collect())
}

pub fn labels(pairs: &[(&str, &str)]) -> Value {
    Value::Map(
        pairs
            .iter()
            .map(|(k, v)| (Value::text(k), Value::text(v)))
            .collect(),
    )
}

pub struct Grant<'a> {
    pub actions: &'a [&'a str],
    pub scopes: &'a [&'a str],
    pub components: &'a [&'a str],
    pub grantable: &'a [&'a str],
    pub labels: &'a [(&'a str, &'a str)],
    pub not_before: u64,
    pub not_after: u64,
}

impl Default for Grant<'_> {
    fn default() -> Self {
        Grant {
            actions: &["config.write", "deploy", "delegate"],
            scopes: &["0", "65535"],
            components: &["*"],
            grantable: &[],
            labels: &[],
            not_before: 0,
            not_after: u64::MAX >> 1,
        }
    }
}

pub fn delegation(subject: &Key, grant: &Grant<'_>) -> Value {
    let mut doc = delegation_without_grantable(subject, grant);
    if !grant.grantable.is_empty()
        && let Value::Map(entries) = &mut doc
        && let Some((_, Value::Map(rights))) = entries
            .iter_mut()
            .find(|(k, _)| k.as_text() == Some("rights"))
    {
        rights.push((Value::text("grantable"), texts(grant.grantable)));
    }
    doc
}

fn delegation_without_grantable(subject: &Key, grant: &Grant<'_>) -> Value {
    Value::map([
        ("v", Value::Int(1)),
        ("type", Value::text("delegation")),
        ("tenant", Value::text(TENANT)),
        ("issued_at", Value::Int(1)),
        (
            "subject",
            Value::map([
                ("alg", Value::Int(subject.pk.alg.cose_id())),
                ("key", Value::Bytes(subject.pk.bytes.clone())),
            ]),
        ),
        (
            "rights",
            Value::map([
                ("actions", texts(grant.actions)),
                (
                    "priorities",
                    Value::Array(vec![
                        Value::Int(grant.scopes.iter().map(|s| prio(s)).min().unwrap()),
                        Value::Int(grant.scopes.iter().map(|s| prio(s)).max().unwrap()),
                    ]),
                ),
                ("components", texts(grant.components)),
                ("labels", labels(grant.labels)),
                (
                    "not_before",
                    Value::Int(i64::try_from(grant.not_before).unwrap()),
                ),
                (
                    "not_after",
                    Value::Int(i64::try_from(grant.not_after).unwrap()),
                ),
            ]),
        ),
    ])
}

pub struct Frag<'a> {
    pub scope: &'a str,
    pub component: &'a str,
    pub selector: &'a [(&'a str, &'a str)],
    pub version: i64,
    pub values: Value,
    pub locks: &'a [&'a [&'a str]],
}

pub fn config(f: &Frag<'_>) -> Value {
    let locks = Value::Array(f.locks.iter().map(|path| texts(path)).collect());
    Value::map([
        ("v", Value::Int(1)),
        ("type", Value::text("config")),
        ("tenant", Value::text(TENANT)),
        ("issued_at", Value::Int(1)),
        ("priority", Value::Int(prio(f.scope))),
        ("component", Value::text(f.component)),
        ("selector", labels(f.selector)),
        ("version", Value::Int(f.version)),
        ("values", f.values.clone()),
        ("locks", locks),
    ])
}

pub fn deployment(scope: &str, component: &str, version: i64, artifact: [u8; 32]) -> Value {
    Value::map([
        ("v", Value::Int(1)),
        ("type", Value::text("deployment")),
        ("tenant", Value::text(TENANT)),
        ("issued_at", Value::Int(1)),
        ("priority", Value::Int(prio(scope))),
        ("component", Value::text(component)),
        ("version", Value::Int(version)),
        ("artifact", Value::Bytes(artifact.to_vec())),
    ])
}

/// A deployment with an activation policy.
pub fn gated_deployment(
    scope: &str,
    component: &str,
    version: i64,
    artifact: [u8; 32],
    activation: Value,
) -> Value {
    let mut doc = deployment(scope, component, version, artifact);
    if let Value::Map(entries) = &mut doc {
        entries.push((Value::text("activation"), activation));
    }
    doc
}

/// A deployment giving its component permission grants.
pub fn granted_deployment(
    scope: &str,
    component: &str,
    version: i64,
    artifact: [u8; 32],
    grants: &[&str],
) -> Value {
    let mut doc = deployment(scope, component, version, artifact);
    if let Value::Map(entries) = &mut doc {
        entries.push((Value::text("grants"), texts(grants)));
    }
    doc
}

/// A deployment saying the component should not be installed.
pub fn absent_deployment(scope: &str, component: &str, version: i64) -> Value {
    let mut doc = deployment(scope, component, version, [0; 32]);
    if let Value::Map(entries) = &mut doc {
        entries.retain(|(k, _)| k.as_text() != Some("artifact"));
        entries.push((Value::text("absent"), Value::Bool(true)));
    }
    doc
}

/// A UTC time window gate (minutes after midnight).
pub fn window(from: i64, to: i64) -> Value {
    Value::map([
        ("gate", Value::text("window")),
        ("from", Value::Int(from)),
        ("to", Value::Int(to)),
    ])
}

pub fn revocation(target: &Key) -> Value {
    Value::map([
        ("v", Value::Int(1)),
        ("type", Value::text("revocation")),
        ("tenant", Value::text(TENANT)),
        ("issued_at", Value::Int(1)),
        ("key_id", Value::Bytes(target.pk.key_id().to_vec())),
    ])
}

pub fn facts(device_labels: &[(&str, &str)]) -> DeviceFacts {
    DeviceFacts {
        tenant: TENANT.into(),
        labels: device_labels
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
        trusted_time: NOW,
        ..DeviceFacts::default()
    }
}

pub fn digest(bytes: &[u8]) -> [u8; 32] {
    weft_verifier::crypto::sha256(bytes)
}
