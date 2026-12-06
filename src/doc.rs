// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Signed document types and their strict decoding.
//!
//! Every document is a CBOR map with text keys. Unknown fields, missing fields and wrong types
//! are errors: the verifier never guesses.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use crate::{
    cbor::Value,
    crypto::{Algorithm, KeyId, PublicKey},
    rights::{Action, Priority, Rights, pattern_is_valid},
};

/// Document format version understood by this verifier.
pub const FORMAT_VERSION: i64 = 1;

/// Most alternatives an activation policy may list.
pub const MAX_GATES: usize = 8;

/// Longest gate name, in bytes.
pub const MAX_GATE_NAME: usize = 64;

/// Most permission grants one deployment may carry.
pub const MAX_GRANTS: usize = 64;

/// Longest grant, in bytes.
pub const MAX_GRANT: usize = 256;

/// Fields common to all documents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Tenant the document belongs to.
    pub tenant: String,
    /// Signing time, seconds since the Unix epoch. Accepted documents raise the trusted time floor.
    pub issued_at: u64,
}

/// A decoded document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Doc {
    /// Delegates rights to another key.
    Delegation {
        /// Common fields.
        header: Header,
        /// The key receiving the rights.
        subject: PublicKey,
        /// Declared rights; effective rights are intersected with the issuer's.
        rights: Rights,
    },
    /// A configuration fragment.
    Config {
        /// Common fields.
        header: Header,
        /// Targeting and versioning.
        target: Target,
        /// Partial configuration values (a map; JSON Merge Patch semantics).
        values: Value,
        /// Paths that only the lock owners (or holders of the lock-override right) may change.
        locks: BTreeSet<Vec<String>>,
    },
    /// Which artifact a component should run.
    Deployment {
        /// Common fields.
        header: Header,
        /// Targeting and versioning.
        target: Target,
        /// SHA-256 of the artifact; `None` for an absent deployment, which removes the
        /// component (CBOR: `absent: true` instead of `artifact`).
        artifact: Option<[u8; 32]>,
        /// Permission grants for the component (weft-design docs/08): opaque to the verifier,
        /// which only checks that the signer may grant them; each in the component pattern
        /// syntax. Empty for an absent deployment.
        grants: BTreeSet<String>,
        /// When the installed artifact may take effect (reboot, restart): deterministic CBOR of a
        /// list of alternatives, any one of which opens the gate, each a map naming its `gate`.
        /// `None`: as soon as it is installed. The verifier checks only this shape; the executor
        /// evaluates the gates, which need live device state.
        activation: Option<Vec<u8>>,
    },
    /// Revokes a key. Only trust anchors may revoke (format version 1).
    Revocation {
        /// Common fields.
        header: Header,
        /// The revoked key.
        key_id: KeyId,
    },
}

/// Targeting and versioning shared by config fragments and deployments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// Precedence of the change (higher wins; names live in the tenant's scope profile).
    pub priority: Priority,
    /// Component the document applies to.
    pub component: String,
    /// Devices must carry all these labels.
    pub selector: BTreeMap<String, String>,
    /// Monotonic version per (kind, priority, issuer, component).
    pub version: u64,
}

impl Doc {
    /// The common fields.
    pub fn header(&self) -> &Header {
        match self {
            Doc::Delegation { header, .. }
            | Doc::Config { header, .. }
            | Doc::Deployment { header, .. }
            | Doc::Revocation { header, .. } => header,
        }
    }
}

/// Why a document payload was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DocError {
    /// Not a map, or a field has the wrong type.
    Type,
    /// A required field is missing.
    Missing,
    /// A field this format version does not define.
    UnknownField,
    /// Unsupported format version or document type.
    Version,
    /// A field value is out of range or invalid.
    Invalid,
}

/// Decodes a document payload.
///
/// # Errors
///
/// Returns [`DocError`] for anything that is not exactly a valid document.
///
/// @relation(VER-005, scope=function)
pub fn parse(value: &Value) -> Result<Doc, DocError> {
    let mut obj = Obj::new(value)?;
    if obj.req("v")?.as_int() != Some(FORMAT_VERSION) {
        return Err(DocError::Version);
    }
    let kind = text(obj.req("type")?)?;
    let header = Header {
        tenant: non_empty(text(obj.req("tenant")?)?)?,
        issued_at: uint(obj.req("issued_at")?)?,
    };
    let doc = match kind.as_str() {
        "delegation" => {
            let subject = public_key(obj.req("subject")?)?;
            let rights = rights(obj.req("rights")?, &header.tenant)?;
            Doc::Delegation {
                header,
                subject,
                rights,
            }
        }
        "config" => {
            let target = target(&mut obj)?;
            let values = obj.req("values")?.clone();
            check_config_values(&values, 0)?;
            if !matches!(values, Value::Map(_)) {
                return Err(DocError::Type);
            }
            let locks = match obj.opt("locks") {
                None => BTreeSet::new(),
                Some(v) => array(v)?
                    .iter()
                    .map(|path| {
                        let path = array(path)?
                            .iter()
                            .map(text)
                            .collect::<Result<Vec<_>, _>>()?;
                        if path.is_empty() {
                            Err(DocError::Invalid)
                        } else {
                            Ok(path)
                        }
                    })
                    .collect::<Result<_, _>>()?,
            };
            Doc::Config {
                header,
                target,
                values,
                locks,
            }
        }
        "deployment" => {
            let target = target(&mut obj)?;
            let artifact = match (obj.opt("artifact"), obj.opt("absent")) {
                (Some(a), None) => Some(fixed::<32>(a)?),
                (None, Some(Value::Bool(true))) => None,
                (None, None) => return Err(DocError::Missing),
                _ => return Err(DocError::Invalid),
            };
            let grants = match obj.opt("grants") {
                None => BTreeSet::new(),
                Some(v) => grants(v)?,
            };
            if artifact.is_none() && !grants.is_empty() {
                return Err(DocError::Invalid);
            }
            let activation = obj.opt("activation").map(activation).transpose()?;
            Doc::Deployment {
                header,
                target,
                artifact,
                grants,
                activation,
            }
        }
        "revocation" => Doc::Revocation {
            header,
            key_id: fixed::<16>(obj.req("key_id")?)?,
        },
        _ => return Err(DocError::Version),
    };
    obj.finish()?;
    Ok(doc)
}

fn target(obj: &mut Obj<'_>) -> Result<Target, DocError> {
    let priority = priority(obj.req("priority")?)?;
    let component = non_empty(text(obj.req("component")?)?)?;
    if component.contains('*') {
        return Err(DocError::Invalid);
    }
    let selector = match obj.opt("selector") {
        None => BTreeMap::new(),
        Some(v) => string_map(v)?,
    };
    let version = uint(obj.req("version")?)?;
    Ok(Target {
        priority,
        component,
        selector,
        version,
    })
}

/// An activation policy: 1 to [`MAX_GATES`] alternatives, each a map with a non-empty text
/// `gate` of at most [`MAX_GATE_NAME`] bytes; other fields belong to the gate. Returned as
/// deterministic CBOR, so equal policies are equal bytes.
///
/// @relation(VER-029, scope=function)
fn activation(value: &Value) -> Result<Vec<u8>, DocError> {
    let gates = array(value)?;
    if gates.is_empty() || gates.len() > MAX_GATES {
        return Err(DocError::Invalid);
    }
    for gate in gates {
        let Value::Map(_) = gate else {
            return Err(DocError::Type);
        };
        let name = gate.get("gate").ok_or(DocError::Missing)?;
        let name = name.as_text().ok_or(DocError::Type)?;
        if name.is_empty() || name.len() > MAX_GATE_NAME {
            return Err(DocError::Invalid);
        }
    }
    crate::cbor::encode(value).map_err(|_| DocError::Invalid)
}

/// Permission grants: 1 to [`MAX_GRANTS`] distinct strings of at most [`MAX_GRANT`] bytes, each a
/// valid pattern.
///
/// @relation(VER-030, scope=function)
fn grants(value: &Value) -> Result<BTreeSet<String>, DocError> {
    let items = array(value)?;
    if items.is_empty() || items.len() > MAX_GRANTS {
        return Err(DocError::Invalid);
    }
    let mut out = BTreeSet::new();
    for item in items {
        let g = text(item)?;
        if g.len() > MAX_GRANT || !pattern_is_valid(&g) || !out.insert(g) {
            return Err(DocError::Invalid);
        }
    }
    Ok(out)
}

fn public_key(value: &Value) -> Result<PublicKey, DocError> {
    let mut obj = Obj::new(value)?;
    let alg = obj.req("alg")?.as_int().ok_or(DocError::Type)?;
    let alg = Algorithm::from_cose_id(alg).ok_or(DocError::Invalid)?;
    let bytes = obj.req("key")?.as_bytes().ok_or(DocError::Type)?.to_vec();
    obj.finish()?;
    Ok(PublicKey { alg, bytes })
}

fn rights(value: &Value, tenant: &str) -> Result<Rights, DocError> {
    let mut obj = Obj::new(value)?;
    let actions = array(obj.req("actions")?)?
        .iter()
        .map(|v| Action::parse(&text(v)?).ok_or(DocError::Invalid))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let [min_priority, max_priority] = array(obj.req("priorities")?)? else {
        return Err(DocError::Invalid);
    };
    let (min_priority, max_priority) = (priority(min_priority)?, priority(max_priority)?);
    if min_priority > max_priority {
        return Err(DocError::Invalid);
    }
    let components = array(obj.req("components")?)?
        .iter()
        .map(|v| {
            let p = text(v)?;
            if pattern_is_valid(&p) {
                Ok(p)
            } else {
                Err(DocError::Invalid)
            }
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    let grantable = match obj.opt("grantable") {
        None => BTreeSet::new(),
        Some(v) => array(v)?
            .iter()
            .map(|v| {
                let p = text(v)?;
                if pattern_is_valid(&p) && p.len() <= MAX_GRANT {
                    Ok(p)
                } else {
                    Err(DocError::Invalid)
                }
            })
            .collect::<Result<BTreeSet<_>, _>>()?,
    };
    let labels = match obj.opt("labels") {
        None => BTreeMap::new(),
        Some(v) => string_map(v)?,
    };
    let not_before = uint(obj.req("not_before")?)?;
    let not_after = uint(obj.req("not_after")?)?;
    obj.finish()?;
    Ok(Rights {
        tenant: String::from(tenant),
        actions,
        min_priority,
        max_priority,
        components,
        grantable,
        labels,
        not_before,
        not_after,
    })
}

/// Configuration values: maps must have text keys all the way down.
fn check_config_values(value: &Value, depth: usize) -> Result<(), DocError> {
    let child = depth.checked_add(1).ok_or(DocError::Invalid)?;
    match value {
        Value::Map(entries) => entries.iter().try_for_each(|(k, v)| {
            if k.as_text().is_none() {
                return Err(DocError::Type);
            }
            check_config_values(v, child)
        }),
        Value::Array(items) => items.iter().try_for_each(|v| check_config_values(v, child)),
        _ => Ok(()),
    }
}

fn text(value: &Value) -> Result<String, DocError> {
    value.as_text().map(String::from).ok_or(DocError::Type)
}

fn non_empty(s: String) -> Result<String, DocError> {
    if s.is_empty() {
        Err(DocError::Invalid)
    } else {
        Ok(s)
    }
}

fn uint(value: &Value) -> Result<u64, DocError> {
    let i = value.as_int().ok_or(DocError::Type)?;
    u64::try_from(i).map_err(|_| DocError::Invalid)
}

fn priority(value: &Value) -> Result<Priority, DocError> {
    Priority::try_from(uint(value)?).map_err(|_| DocError::Invalid)
}

fn array(value: &Value) -> Result<&[Value], DocError> {
    value.as_array().ok_or(DocError::Type)
}

fn fixed<const N: usize>(value: &Value) -> Result<[u8; N], DocError> {
    let bytes = value.as_bytes().ok_or(DocError::Type)?;
    <[u8; N]>::try_from(bytes).map_err(|_| DocError::Invalid)
}

fn string_map(value: &Value) -> Result<BTreeMap<String, String>, DocError> {
    let Value::Map(entries) = value else {
        return Err(DocError::Type);
    };
    entries
        .iter()
        .map(|(k, v)| Ok((text(k)?, text(v)?)))
        .collect()
}

/// A map being consumed field by field; [`Obj::finish`] rejects fields nobody asked for.
struct Obj<'a> {
    entries: &'a [(Value, Value)],
    used: Vec<bool>,
}

impl<'a> Obj<'a> {
    fn new(value: &'a Value) -> Result<Self, DocError> {
        let Value::Map(entries) = value else {
            return Err(DocError::Type);
        };
        Ok(Obj {
            entries,
            used: alloc::vec![false; entries.len()],
        })
    }

    fn opt(&mut self, key: &str) -> Option<&'a Value> {
        let entries = self.entries;
        for ((k, v), used) in entries.iter().zip(self.used.iter_mut()) {
            if k.as_text() == Some(key) {
                *used = true;
                return Some(v);
            }
        }
        None
    }

    fn req(&mut self, key: &str) -> Result<&'a Value, DocError> {
        self.opt(key).ok_or(DocError::Missing)
    }

    /// @relation(VER-005, scope=function)
    fn finish(self) -> Result<(), DocError> {
        if self.used.iter().all(|u| *u) {
            Ok(())
        } else {
            Err(DocError::UnknownField)
        }
    }
}
