// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Writes a starting corpus of valid document sets to `corpus/<target>/`: delegations with
//! grantable patterns, deployments with grants, activation policies and `absent`, configs and a
//! revocation. Mutations of valid documents reach far deeper than random bytes.

use std::{fs, path::Path};

use weft_verifier::cbor::Value;
use weft_verifier_fuzz::{Key, TENANT, frame, key};

fn texts(items: &[&str]) -> Value {
    Value::Array(items.iter().map(|s| Value::text(s)).collect())
}

fn delegation(subject: &Key, components: &[&str], grantable: &[&str]) -> Value {
    let mut rights = vec![
        (
            Value::text("actions"),
            texts(&["config.write", "deploy", "delegate"]),
        ),
        (
            Value::text("priorities"),
            Value::Array(vec![Value::Int(0), Value::Int(65535)]),
        ),
        (Value::text("components"), texts(components)),
        (
            Value::text("labels"),
            Value::Map(vec![(Value::text("site"), Value::text("vienna"))]),
        ),
        (Value::text("not_before"), Value::Int(0)),
        (Value::text("not_after"), Value::Int(i64::MAX >> 1)),
    ];
    if !grantable.is_empty() {
        rights.push((Value::text("grantable"), texts(grantable)));
    }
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
        ("rights", Value::Map(rights)),
    ])
}

fn deployment(priority: i64, component: &str, version: i64, extra: Vec<(&str, Value)>) -> Value {
    let mut entries = vec![
        (Value::text("v"), Value::Int(1)),
        (Value::text("type"), Value::text("deployment")),
        (Value::text("tenant"), Value::text(TENANT)),
        (Value::text("issued_at"), Value::Int(1)),
        (Value::text("priority"), Value::Int(priority)),
        (Value::text("component"), Value::text(component)),
        (Value::text("version"), Value::Int(version)),
    ];
    entries.extend(extra.into_iter().map(|(k, v)| (Value::text(k), v)));
    Value::Map(entries)
}

fn config(priority: i64, component: &str) -> Value {
    Value::map([
        ("v", Value::Int(1)),
        ("type", Value::text("config")),
        ("tenant", Value::text(TENANT)),
        ("issued_at", Value::Int(1)),
        ("priority", Value::Int(priority)),
        ("component", Value::text(component)),
        (
            "selector",
            Value::Map(vec![(Value::text("line"), Value::text("3"))]),
        ),
        ("version", Value::Int(1)),
        ("values", Value::map([("rate", Value::Int(5))])),
        ("locks", Value::Array(vec![texts(&["rate"])])),
    ])
}

fn window(from: i64, to: i64) -> Value {
    Value::map([
        ("gate", Value::text("window")),
        ("from", Value::Int(from)),
        ("to", Value::Int(to)),
    ])
}

fn main() {
    let (k2, k3) = (key(2), key(3));
    let artifact = |b: u8| Value::Bytes(vec![b; 32]);
    let grants = || texts(&["hw:led.status", "pub:tel/pump/*"]);
    let gated = || {
        Value::Array(vec![
            window(120, 240),
            Value::map([("gate", Value::text("no_inhibitors"))]),
        ])
    };
    // Signer 0 is the trust anchor (key 1), 1 is key 2, 2 is key 3.
    let sets: Vec<Vec<Vec<u8>>> = vec![
        vec![frame(
            0,
            &deployment(100, "app", 1, vec![("artifact", artifact(1))]),
        )],
        vec![frame(
            0,
            &deployment(
                100,
                "app",
                2,
                vec![("artifact", artifact(2)), ("grants", grants())],
            ),
        )],
        vec![frame(
            0,
            &deployment(
                100,
                "os",
                3,
                vec![("artifact", artifact(3)), ("activation", gated())],
            ),
        )],
        vec![frame(
            0,
            &deployment(100, "app", 4, vec![("absent", Value::Bool(true))]),
        )],
        vec![
            frame(
                0,
                &delegation(&k2, &["app/*", "app"], &["hw:*", "pub:tel/*"]),
            ),
            frame(
                1,
                &deployment(
                    200,
                    "app",
                    1,
                    vec![("artifact", artifact(4)), ("grants", grants())],
                ),
            ),
        ],
        vec![
            frame(0, &delegation(&k2, &["*"], &["hw:*"])),
            frame(1, &delegation(&k3, &["app"], &["hw:led.*", "net:*"])),
            frame(
                2,
                &deployment(
                    300,
                    "app",
                    1,
                    vec![("artifact", artifact(5)), ("grants", grants())],
                ),
            ),
            frame(
                0,
                &deployment(100, "app", 9, vec![("absent", Value::Bool(true))]),
            ),
        ],
        vec![
            frame(0, &delegation(&k2, &["*"], &[])),
            frame(1, &config(200, "app")),
            frame(0, &config(100, "app")),
            frame(
                0,
                &Value::map([
                    ("v", Value::Int(1)),
                    ("type", Value::text("revocation")),
                    ("tenant", Value::text(TENANT)),
                    ("issued_at", Value::Int(2)),
                    ("key_id", Value::Bytes(k3.pk.key_id().to_vec())),
                ]),
            ),
        ],
    ];
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    for target in ["step", "doc", "cbor"] {
        fs::create_dir_all(root.join(target)).expect("corpus directory");
    }
    for (i, set) in sets.iter().enumerate() {
        fs::write(root.join("step").join(format!("seed-{i}")), set.concat()).expect("write");
        for (j, f) in set.iter().enumerate() {
            let payload = f.get(3..).unwrap_or_default();
            for target in ["doc", "cbor"] {
                fs::write(root.join(target).join(format!("seed-{i}-{j}")), payload).expect("write");
            }
        }
    }
    println!("wrote {} seed sets to {}", sets.len(), root.display());
}
