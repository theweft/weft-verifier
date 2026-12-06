// SPDX-FileCopyrightText: 2026 The weft authors
// SPDX-License-Identifier: MIT

//! Rights carried by delegations, and the narrowing rule.
//!
//! The effective rights of a delegated key are the *intersection* of its issuer's rights and
//! the rights the delegation declares. Narrowing therefore holds by construction: a delegation
//! can never grant more than its issuer has, whatever it claims.
//!
//! Precedence is a plain number ([`Priority`], higher wins). Names such as "fleet" or "site"
//! belong to the tenant's scope profile in authoring tools; the verifier never sees them.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
};

/// Precedence of a configuration fragment or deployment. Higher wins.
pub type Priority = u16;

/// Suggested default scope profile. Tenants may define any other mapping.
pub mod default_profile {
    use super::Priority;

    /// Whole fleet of a tenant.
    pub const FLEET: Priority = 10;
    /// A group of devices selected by labels.
    pub const GROUP: Priority = 20;
    /// A site.
    pub const SITE: Priority = 30;
    /// A single device.
    pub const DEVICE: Priority = 40;
    /// Changes made on site (technician, local UI).
    pub const LOCAL: Priority = 50;
}

/// Things a key may be allowed to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Action {
    /// Sign configuration fragments.
    ConfigWrite,
    /// Sign deployments (which artifact a component runs).
    Deploy,
    /// Delegate (a subset of) its own rights to other keys.
    Delegate,
    /// Change configuration fields locked by other issuers.
    OverrideLocks,
}

impl Action {
    /// All actions.
    pub const ALL: [Action; 4] = [
        Action::ConfigWrite,
        Action::Deploy,
        Action::Delegate,
        Action::OverrideLocks,
    ];

    /// Parses the document representation.
    pub fn parse(s: &str) -> Option<Action> {
        match s {
            "config.write" => Some(Action::ConfigWrite),
            "deploy" => Some(Action::Deploy),
            "delegate" => Some(Action::Delegate),
            "locks.override" => Some(Action::OverrideLocks),
            _ => None,
        }
    }
}

/// What a key may do, for whom, and when.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rights {
    /// The tenant these rights belong to.
    pub tenant: String,
    /// Allowed actions.
    pub actions: BTreeSet<Action>,
    /// Lowest priority the key may sign at (inclusive).
    pub min_priority: Priority,
    /// Highest priority the key may sign at (inclusive).
    pub max_priority: Priority,
    /// Component patterns: `*` (all), `prefix/*`, or an exact component name.
    pub components: BTreeSet<String>,
    /// Patterns of the permission grants the key may put into deployments (opaque strings to
    /// the verifier, weft-design docs/08), in the same syntax as `components`. Empty: none.
    pub grantable: BTreeSet<String>,
    /// Required device labels: documents must select at least these labels with these values.
    pub labels: BTreeMap<String, String>,
    /// Valid from (seconds since the Unix epoch, inclusive).
    pub not_before: u64,
    /// Valid until (seconds since the Unix epoch, inclusive).
    pub not_after: u64,
}

impl Rights {
    /// Unrestricted rights within one tenant (held by trust anchors).
    pub fn full(tenant: &str) -> Rights {
        Rights {
            tenant: String::from(tenant),
            actions: Action::ALL.into_iter().collect(),
            min_priority: Priority::MIN,
            max_priority: Priority::MAX,
            components: [String::from("*")].into_iter().collect(),
            grantable: [String::from("*")].into_iter().collect(),
            labels: BTreeMap::new(),
            not_before: 0,
            not_after: u64::MAX,
        }
    }

    /// The intersection of two sets of rights, or `None` if nothing remains.
    ///
    /// @relation(VER-009, scope=function)
    pub fn intersect(&self, other: &Rights) -> Option<Rights> {
        if self.tenant != other.tenant {
            return None;
        }
        let actions: BTreeSet<Action> =
            self.actions.intersection(&other.actions).copied().collect();
        let min_priority = self.min_priority.max(other.min_priority);
        let max_priority = self.max_priority.min(other.max_priority);
        let components = intersect_patterns(&self.components, &other.components);
        // May end up empty: the key then grants nothing, but keeps its other rights.
        let grantable = intersect_patterns(&self.grantable, &other.grantable);
        let mut labels = self.labels.clone();
        for (k, v) in &other.labels {
            match labels.get(k) {
                Some(existing) if existing != v => return None, // contradictory requirements
                _ => {
                    labels.insert(k.clone(), v.clone());
                }
            }
        }
        let not_before = self.not_before.max(other.not_before);
        let not_after = self.not_after.min(other.not_after);
        if actions.is_empty()
            || min_priority > max_priority
            || components.is_empty()
            || not_before > not_after
        {
            return None;
        }
        Some(Rights {
            tenant: self.tenant.clone(),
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

    /// Whether these rights may grant every one of `grants` (each covered by a grantable
    /// pattern).
    ///
    /// @relation(VER-030, scope=function)
    pub fn may_grant<'g>(&self, mut grants: impl Iterator<Item = &'g String>) -> bool {
        grants.all(|g| self.grantable.iter().any(|p| pattern_covers(p, g)))
    }

    /// Whether these rights allow `action` at `priority` on `component` for a document
    /// selecting `selector`, at time `now`.
    pub fn allows(
        &self,
        action: Action,
        priority: Priority,
        component: &str,
        selector: &BTreeMap<String, String>,
        now: u64,
    ) -> bool {
        self.actions.contains(&action)
            && (self.min_priority..=self.max_priority).contains(&priority)
            && self
                .components
                .iter()
                .any(|p| pattern_matches(p, component))
            && self.labels.iter().all(|(k, v)| selector.get(k) == Some(v))
            && self.is_valid_at(now)
    }

    /// Whether `now` lies in the validity window.
    ///
    /// @relation(VER-010, scope=function)
    pub fn is_valid_at(&self, now: u64) -> bool {
        self.not_before <= now && now <= self.not_after
    }
}

/// The patterns both sets cover: for each pair, the narrower one if one covers the other.
fn intersect_patterns(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for x in a {
        for y in b {
            if pattern_covers(x, y) {
                out.insert(y.clone());
            } else if pattern_covers(y, x) {
                out.insert(x.clone());
            }
        }
    }
    out
}

/// Characters a pattern's prefix may end with before its `*`.
const SEPARATORS: [char; 3] = ['/', ':', '.'];

fn is_prefix(prefix: &str) -> bool {
    prefix.ends_with(SEPARATORS)
}

/// Whether `pattern` matches the name `component` (a component or a grant). A pattern is `*`
/// (everything), a prefix ending in `/`, `:` or `.` followed by `*` (everything below it), or an
/// exact name.
pub fn pattern_matches(pattern: &str, component: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some("") => true,
        Some(prefix) if is_prefix(prefix) => component.starts_with(prefix),
        _ => pattern == component,
    }
}

/// Whether every name matched by `inner` is also matched by `outer`.
pub fn pattern_covers(outer: &str, inner: &str) -> bool {
    match (outer.strip_suffix('*'), inner.strip_suffix('*')) {
        (Some(""), _) => true,
        (Some(o), Some(i)) if is_prefix(o) => i.starts_with(o),
        (Some(o), None) if is_prefix(o) => inner.starts_with(o),
        _ => outer == inner,
    }
}

/// Whether a pattern is well-formed.
pub fn pattern_is_valid(pattern: &str) -> bool {
    !pattern.is_empty()
        && match pattern.strip_suffix('*') {
            Some(prefix) => (prefix.is_empty() || is_prefix(prefix)) && !prefix.contains('*'),
            None => !pattern.contains('*'),
        }
}
