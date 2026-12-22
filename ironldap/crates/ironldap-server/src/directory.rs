//! The in-memory directory: entries keyed by normalized DN, and the operations that change them.

use std::collections::BTreeMap;

use ironldap_pdu::{Change, LdapResult, ModifyOperation, PartialAttribute, ResultCode};

use crate::{PASSWORD_ATTRIBUTE, dn};

/// An entry: its DN as it was added, and its attributes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub dn: String,
    pub attributes: Vec<PartialAttribute>,
}

impl Entry {
    /// The URLs of a referral object ([RFC 3296]): an entry of class `referral` with `ref` values; `None` for
    /// other entries.
    ///
    /// [RFC 3296]: https://www.rfc-editor.org/rfc/rfc3296
    pub(crate) fn referral_urls(&self) -> Option<Vec<String>> {
        let is_referral = self
            .values("objectClass")
            .iter()
            .any(|v| v.eq_ignore_ascii_case(b"referral"));
        let urls: Vec<String> = self
            .values("ref")
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect();
        (is_referral && !urls.is_empty()).then_some(urls)
    }

    /// The values of `attribute` (no regard to case); empty when the entry has none.
    pub fn values(&self, attribute: &str) -> &[Vec<u8>] {
        self.attribute(attribute).map_or(&[], |a| a.values.as_slice())
    }

    pub(crate) fn attribute(&self, attribute: &str) -> Option<&PartialAttribute> {
        self.attributes
            .iter()
            .find(|a| a.attr_type.eq_ignore_ascii_case(attribute))
    }

    fn attribute_mut(&mut self, attribute: &str) -> Option<&mut PartialAttribute> {
        self.attributes
            .iter_mut()
            .find(|a| a.attr_type.eq_ignore_ascii_case(attribute))
    }

    fn remove_attribute(&mut self, attribute: &str) -> bool {
        let before = self.attributes.len();
        self.attributes.retain(|a| !a.attr_type.eq_ignore_ascii_case(attribute));
        self.attributes.len() != before
    }

    /// Adds `value` to `attribute`; `false` when the attribute already has it.
    fn add_value(&mut self, attribute: &str, value: &[u8]) -> bool {
        match self.attribute_mut(attribute) {
            Some(existing) if existing.values.iter().any(|v| values_equal(v, value)) => false,
            Some(existing) => {
                existing.values.push(value.to_vec());
                true
            }
            None => {
                self.attributes.push(PartialAttribute::new(attribute, [value]));
                true
            }
        }
    }

    /// Removes `value` from `attribute`, and the attribute when it has no value left; `false` when it was not
    /// there.
    fn remove_value(&mut self, attribute: &str, value: &[u8]) -> bool {
        let Some(existing) = self.attribute_mut(attribute) else {
            return false;
        };
        let before = existing.values.len();
        existing.values.retain(|v| !values_equal(v, value));
        let removed = existing.values.len() != before;
        if existing.values.is_empty() {
            self.remove_attribute(attribute);
        }
        removed
    }
}

/// Values compare without regard to ASCII case, as most Active Directory string syntaxes do.
pub(crate) fn values_equal(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// The entries of the server, keyed by normalized DN.
#[derive(Debug, Clone, Default)]
pub struct Directory {
    entries: BTreeMap<String, Entry>,
    naming_contexts: Vec<String>,
    /// The update sequence number of the last change, as `highestCommittedUSN`.
    usn: u64,
    /// For each entry (by key), the USN of the last change of each attribute (by lowercase name).
    changes: BTreeMap<String, BTreeMap<String, u64>>,
    /// The deleted entries, in the order of their deletion.
    tombstones: Vec<Tombstone>,
    /// For each entry (by key), the values added to and removed from its linked attributes, in order.
    link_changes: BTreeMap<String, Vec<LinkChange>>,
    /// For each entry (by key), its previous passwords, the latest last.
    password_history: BTreeMap<String, Vec<Vec<u8>>>,
    /// The shortest time to live of a dynamic object, in seconds; `None` for [`MIN_TTL`].
    min_ttl: Option<u32>,
}

/// Where a dynamic object ([RFC 2589]) keeps when it expires, in seconds since the Unix epoch (Active Directory
/// keeps a time there). Searches do not show it; they construct `entryTTL` from it.
///
/// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
pub(crate) const TIME_TO_DIE_ATTRIBUTE: &str = "msDS-Entry-Time-To-Die";

/// The shortest time to live of a dynamic object, and the one a new object gets when it asks for none: Active
/// Directory's `DynamicObjectMinTTL` and `DynamicObjectDefaultTTL` defaults.
const MIN_TTL: u32 = 900;
const DEFAULT_TTL: u32 = 86_400;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The attributes whose values DirSync can return one by one (`LDAP_DIRSYNC_INCREMENTAL_VALUES`): forward
/// links. This server knows `member`.
pub(crate) const LINKED_ATTRIBUTES: [&str; 1] = ["member"];

/// A value added to (`present`) or removed from a linked attribute, with the USN of the change.
#[derive(Debug, Clone)]
struct LinkChange {
    attribute: String,
    value: Vec<u8>,
    present: bool,
    usn: u64,
}

/// The values of one linked attribute that changed: those added, then those removed.
#[derive(Debug, Default)]
pub(crate) struct ValueChanges {
    pub(crate) added: Vec<Vec<u8>>,
    pub(crate) removed: Vec<Vec<u8>>,
}

/// What remains of a deleted entry: for DirSync, its object classes and the USN of its deletion; for
/// `LDAP_SERVER_SHOW_DELETED`, the deleted object as a domain controller shows it.
#[derive(Debug, Clone)]
pub(crate) struct Tombstone {
    pub(crate) entry: Entry,
    pub(crate) usn: u64,
    /// The deleted object: `CN=<name>\0ADEL:<guid>,CN=Deleted Objects,<naming context>`, with the entry's
    /// attributes (but its password), `isDeleted: TRUE` and `lastKnownParent`. `None` once restored.
    pub(crate) deleted: Option<Entry>,
}

/// Whether the entry is a dynamic object ([RFC 2589]).
///
/// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
fn is_dynamic(entry: &Entry) -> bool {
    entry
        .values("objectClass")
        .iter()
        .any(|class| class.eq_ignore_ascii_case(b"dynamicObject"))
}

/// Applies the `entryTTL` a client wrote to `entry`, or `default` when it wrote none, at least `min`. A dynamic
/// object keeps when it expires in place of its `entryTTL`, which searches construct.
fn set_ttl(entry: &mut Entry, min: u32, default: Option<u32>) -> Result<(), LdapResult> {
    let written = entry
        .values("entryTTL")
        .first()
        .map(|v| String::from_utf8_lossy(v).parse::<u32>());
    if written.is_some() && !is_dynamic(entry) {
        return Err(error(
            ResultCode::OBJECT_CLASS_VIOLATION,
            "entryTTL needs the dynamicObject class",
        ));
    }
    let ttl = match written {
        Some(Ok(ttl)) => ttl.max(min),
        Some(Err(_)) => return Err(error(ResultCode::INVALID_ATTRIBUTE_SYNTAX, "entryTTL is not a number")),
        None => match default.filter(|_| is_dynamic(entry)) {
            Some(ttl) => ttl,
            None => return Ok(()),
        },
    };
    entry.remove_attribute("entryTTL");
    entry.remove_attribute(TIME_TO_DIE_ATTRIBUTE);
    entry.add_value(TIME_TO_DIE_ATTRIBUTE, (now() + u64::from(ttl)).to_string().as_bytes());
    Ok(())
}

/// The time to live left to a dynamic object, in seconds, for its constructed `entryTTL`.
pub(crate) fn entry_ttl(entry: &Entry) -> Option<u64> {
    let dies = entry.values(TIME_TO_DIE_ATTRIBUTE).first()?.clone();
    let dies = String::from_utf8(dies).ok()?.parse::<u64>().ok()?;
    Some(dies.saturating_sub(now()))
}

fn error(code: ResultCode, message: impl Into<String>) -> LdapResult {
    LdapResult::new(code, message)
}

fn key_of(dn: &str) -> Result<String, LdapResult> {
    dn::normalize(dn).ok_or_else(|| error(ResultCode::INVALID_DN_SYNTAX, format!("invalid DN: {dn}")))
}

impl Directory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the shortest time to live of a dynamic object (Active Directory's `DynamicObjectMinTTL`, 900 seconds
    /// by default), so that tests can see objects expire.
    #[must_use]
    pub fn with_dynamic_object_min_ttl(mut self, seconds: u32) -> Self {
        self.min_ttl = Some(seconds.max(1));
        self
    }

    fn min_ttl(&self) -> u32 {
        self.min_ttl.unwrap_or(MIN_TTL)
    }

    /// Whether a dynamic object has expired.
    pub(crate) fn has_expired(&self) -> bool {
        self.entries.values().any(|entry| entry_ttl(entry) == Some(0))
    }

    /// Deletes the dynamic objects that have expired, and what lies below them.
    pub(crate) fn remove_expired(&mut self) {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry_ttl(entry) == Some(0))
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            let mut doomed: Vec<String> = self.subtree(&key).map(|(k, _)| k.to_owned()).collect();
            // Deepest first.
            doomed.sort_by_key(|k| core::cmp::Reverse(dn::rdns(k).len()));
            for key in doomed {
                self.remove(&key);
            }
        }
    }

    /// Adds a naming context: an entry with no parent, such as `DC=example,DC=com`.
    pub fn with_naming_context<S: Into<String>, V: Into<Vec<u8>>>(
        mut self,
        dn: impl Into<String>,
        attributes: impl IntoIterator<Item = (S, Vec<V>)>,
    ) -> Self {
        let dn = dn.into();
        self.naming_contexts.push(dn.clone());
        self.insert(dn, attributes);
        self
    }

    /// Adds an entry, whose parent need not exist; replaces an entry with the same DN.
    pub fn with_entry<S: Into<String>, V: Into<Vec<u8>>>(
        mut self,
        dn: impl Into<String>,
        attributes: impl IntoIterator<Item = (S, Vec<V>)>,
    ) -> Self {
        self.insert(dn.into(), attributes);
        self
    }

    fn insert<S: Into<String>, V: Into<Vec<u8>>>(
        &mut self,
        dn: String,
        attributes: impl IntoIterator<Item = (S, Vec<V>)>,
    ) {
        let attributes = attributes
            .into_iter()
            .map(|(name, values)| PartialAttribute::new(name, values))
            .collect();
        let key = dn::normalize(&dn).unwrap_or_else(|| dn.to_ascii_lowercase());
        let entry = Entry { dn, attributes };
        self.touch_all(&key, &entry);
        self.entries.insert(key, entry);
    }

    /// Records a change of `attributes` of the entry at `key`, with a new USN.
    fn touch<'a>(&mut self, key: &str, attributes: impl IntoIterator<Item = &'a str>) {
        self.usn += 1;
        let usn = self.usn;
        let changes = self.changes.entry(key.to_owned()).or_default();
        for attribute in attributes {
            changes.insert(attribute.to_ascii_lowercase(), usn);
        }
    }

    /// Records the creation of an entry: every attribute changes.
    fn touch_all(&mut self, key: &str, entry: &Entry) {
        self.changes.remove(key);
        self.link_changes.remove(key);
        let names: Vec<String> = entry.attributes.iter().map(|a| a.attr_type.clone()).collect();
        self.touch(key, names.iter().map(String::as_str));
        let empty = Entry {
            dn: String::new(),
            attributes: Vec::new(),
        };
        self.touch_links(key, &empty, entry);
    }

    /// Records, with the current USN, the values of linked attributes that `after` has and `before` had not,
    /// and the other way around.
    fn touch_links(&mut self, key: &str, before: &Entry, after: &Entry) {
        let usn = self.usn;
        for attribute in LINKED_ATTRIBUTES {
            let (old, new) = (before.values(attribute), after.values(attribute));
            let added = new.iter().filter(|v| !old.iter().any(|o| values_equal(o, v)));
            let removed = old.iter().filter(|v| !new.iter().any(|n| values_equal(n, v)));
            let changes: Vec<LinkChange> = added
                .map(|v| (v, true))
                .chain(removed.map(|v| (v, false)))
                .map(|(value, present)| LinkChange {
                    attribute: attribute.to_owned(),
                    value: value.clone(),
                    present,
                    usn,
                })
                .collect();
            if !changes.is_empty() {
                self.link_changes.entry(key.to_owned()).or_default().extend(changes);
            }
        }
    }

    /// The values of `attribute` (linked) of the entry at `key` added or removed after `usn`: for each value,
    /// its last change counts.
    pub(crate) fn value_changes(&self, key: &str, attribute: &str, usn: u64) -> ValueChanges {
        let mut last: Vec<&LinkChange> = Vec::new();
        for change in self.link_changes.get(key).into_iter().flatten() {
            if change.usn <= usn || !change.attribute.eq_ignore_ascii_case(attribute) {
                continue;
            }
            last.retain(|c| !values_equal(&c.value, &change.value));
            last.push(change);
        }
        let mut changes = ValueChanges::default();
        for change in last {
            if change.present {
                changes.added.push(change.value.clone());
            } else {
                changes.removed.push(change.value.clone());
            }
        }
        changes
    }

    /// The highest USN: every change so far.
    pub fn highest_usn(&self) -> u64 {
        self.usn
    }

    /// The USN at which `attribute` of the entry at `key` last changed.
    pub(crate) fn changed_at(&self, key: &str, attribute: &str) -> Option<u64> {
        self.changes.get(key)?.get(attribute).copied()
    }

    /// The attributes of the entry at `key` that changed after `usn` (lowercase names).
    pub(crate) fn changed_attributes(&self, key: &str, usn: u64) -> Vec<&str> {
        self.changes
            .get(key)
            .map(|changes| {
                changes
                    .iter()
                    .filter(|&(_, &changed)| changed > usn)
                    .map(|(name, _)| name.as_str())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The entries deleted after `usn`.
    pub(crate) fn tombstones_after(&self, usn: u64) -> impl Iterator<Item = &Tombstone> {
        self.tombstones.iter().filter(move |t| t.usn > usn)
    }

    /// The nearest referral object at the normalized DN `key` or above it: its key and its URLs.
    pub(crate) fn referral_above(&self, key: &str) -> Option<(&str, Vec<String>)> {
        let mut current = Some(key);
        while let Some(at) = current {
            if let Some((key, entry)) = self.entries.get_key_value(at)
                && let Some(urls) = entry.referral_urls()
            {
                return Some((key.as_str(), urls));
            }
            current = dn::parent(at);
        }
        None
    }

    /// The naming contexts, as the rootDSE lists them.
    pub fn naming_contexts(&self) -> &[String] {
        &self.naming_contexts
    }

    /// Whether `password` is the entry's password or one of its `length - 1` previous ones: the password
    /// history of Active Directory, which counts the current password.
    pub(crate) fn in_password_history(&self, dn: &str, password: &[u8], length: usize) -> bool {
        let Some(key) = dn::normalize(dn) else {
            return false;
        };
        let current = self
            .entries
            .get(&key)
            .and_then(|e| e.values(PASSWORD_ATTRIBUTE).first().cloned());
        let previous = self.password_history.get(&key).map(Vec::as_slice).unwrap_or_default();
        current
            .into_iter()
            .chain(previous.iter().rev().take(length.saturating_sub(1)).cloned())
            .take(length)
            .any(|old| old == password)
    }

    /// Keeps `password`, which a change replaced, in the entry's history.
    pub(crate) fn remember_password(&mut self, dn: &str, password: Vec<u8>) {
        if let Some(key) = dn::normalize(dn) {
            self.password_history.entry(key).or_default().push(password);
        }
    }

    /// The entry `dn`, if it exists.
    pub fn get(&self, dn: &str) -> Option<&Entry> {
        self.entries.get(&dn::normalize(dn)?)
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(crate) fn entry_by_key(&self, key: &str) -> Option<&Entry> {
        self.entries.get(key)
    }

    /// The entries at or below the normalized DN `base`, with their keys, in key order.
    pub(crate) fn subtree<'a>(&'a self, base: &'a str) -> impl Iterator<Item = (&'a str, &'a Entry)> + 'a {
        self.entries
            .iter()
            .filter(move |(key, _)| dn::is_under(key, base))
            .map(|(key, entry)| (key.as_str(), entry))
    }

    /// The deepest existing entry above `key`, for the `matchedDN` of a `noSuchObject` result.
    pub(crate) fn matched_dn(&self, key: &str) -> String {
        let mut current = dn::parent(key);
        while let Some(parent) = current {
            if let Some(entry) = self.entries.get(parent) {
                return entry.dn.clone();
            }
            current = dn::parent(parent);
        }
        String::new()
    }

    pub(crate) fn no_such_object(&self, key: &str, dn: &str) -> LdapResult {
        let mut result = error(ResultCode::NO_SUCH_OBJECT, format!("no such object: {dn}"));
        result.matched_dn = self.matched_dn(key);
        result
    }

    /// The Add operation: the parent must exist, unless the entry is below no other entry.
    pub fn add(&mut self, dn: &str, attributes: Vec<PartialAttribute>) -> Result<(), LdapResult> {
        let key = key_of(dn)?;
        if key.is_empty() {
            return Err(error(ResultCode::UNWILLING_TO_PERFORM, "cannot add the rootDSE"));
        }
        if self.entries.contains_key(&key) {
            return Err(error(ResultCode::ENTRY_ALREADY_EXISTS, format!("{dn} already exists")));
        }
        if let Some(parent) = dn::parent(&key)
            && !self.entries.contains_key(parent)
        {
            return Err(self.no_such_object(parent, dn));
        }
        let mut entry = Entry {
            dn: dn.to_owned(),
            attributes: Vec::new(),
        };
        for attribute in attributes {
            if attribute.values.is_empty() {
                return Err(error(
                    ResultCode::CONSTRAINT_VIOLATION,
                    format!("{} has no value", attribute.attr_type),
                ));
            }
            for value in &attribute.values {
                if !entry.add_value(&attribute.attr_type, value) {
                    return Err(error(
                        ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
                        format!("duplicate value of {}", attribute.attr_type),
                    ));
                }
            }
        }
        // The naming attribute holds the RDN's value.
        if let Some((attr, value)) = dn::rdns(dn).first().and_then(|rdn| rdn_value(rdn)) {
            entry.add_value(&attr, value.as_bytes());
        }
        set_ttl(&mut entry, self.min_ttl(), Some(DEFAULT_TTL))?;
        self.touch_all(&key, &entry);
        self.entries.insert(key, entry);
        Ok(())
    }

    /// A TTL refresh ([RFC 2589]): the dynamic object at `dn` expires `ttl` seconds from now, at least
    /// the shortest time to live; returns the time to live granted. An object that is not dynamic is an object class violation.
    ///
    /// [RFC 2589]: https://www.rfc-editor.org/rfc/rfc2589
    pub(crate) fn refresh_ttl(&mut self, dn: &str, ttl: u32) -> Result<u32, LdapResult> {
        let key = key_of(dn)?;
        let min_ttl = self.min_ttl();
        let Some(entry) = self.entries.get_mut(&key) else {
            return Err(self.no_such_object(&key, dn));
        };
        if !is_dynamic(entry) {
            return Err(error(
                ResultCode::OBJECT_CLASS_VIOLATION,
                format!("{dn} is not a dynamic object"),
            ));
        }
        let ttl = ttl.max(min_ttl);
        entry
            .attributes
            .retain(|a| !a.attr_type.eq_ignore_ascii_case(TIME_TO_DIE_ATTRIBUTE));
        entry.add_value(TIME_TO_DIE_ATTRIBUTE, (now() + u64::from(ttl)).to_string().as_bytes());
        Ok(ttl)
    }

    /// The Delete operation: only a leaf can be deleted.
    pub fn delete(&mut self, dn: &str) -> Result<(), LdapResult> {
        let key = key_of(dn)?;
        if !self.entries.contains_key(&key) {
            return Err(self.no_such_object(&key, dn));
        }
        if self.subtree(&key).any(|(k, _)| k != key) {
            return Err(error(ResultCode::NOT_ALLOWED_ON_NON_LEAF, format!("{dn} has children")));
        }
        self.remove(&key);
        Ok(())
    }

    /// The Delete operation with the tree delete control: the entry and everything below it, deepest first.
    pub fn delete_tree(&mut self, dn: &str) -> Result<(), LdapResult> {
        let key = key_of(dn)?;
        if !self.entries.contains_key(&key) {
            return Err(self.no_such_object(&key, dn));
        }
        let mut keys: Vec<String> = self.subtree(&key).map(|(k, _)| k.to_owned()).collect();
        keys.sort_by_key(|k| core::cmp::Reverse(dn::rdns(k).len()));
        for key in keys {
            self.remove(&key);
        }
        Ok(())
    }

    /// The number of objects, live or deleted, whose `nTSecurityDescriptor` the SID `owner` (its bytes) owns:
    /// their quota usage.
    pub(crate) fn owned_by(&self, owner: &[u8]) -> usize {
        let owns = |entry: &Entry| {
            entry
                .values("nTSecurityDescriptor")
                .first()
                .and_then(|descriptor| descriptor_owner(descriptor))
                .is_some_and(|sid| sid == owner)
        };
        self.entries.values().filter(|e| owns(e)).count() + self.deleted().filter(|e| owns(e)).count()
    }

    /// The number of entries in the subtree of `dn`, itself included: 0 when there is no such entry.
    pub fn subtree_len(&self, dn: &str) -> usize {
        match key_of(dn) {
            Ok(key) if self.entries.contains_key(&key) => self.subtree(&key).count(),
            _ => 0,
        }
    }

    /// A tree delete of at most `limit` objects (`LDAP_SERVER_TREE_DELETE_EX_OID`): the whole subtree when it is
    /// that small; otherwise `limit` of its deepest objects, never `dn` itself, and `adminLimitExceeded` so that
    /// the client deletes again.
    pub fn delete_tree_limited(&mut self, dn: &str, limit: usize) -> Result<(), LdapResult> {
        let key = key_of(dn)?;
        if !self.entries.contains_key(&key) {
            return Err(self.no_such_object(&key, dn));
        }
        let mut keys: Vec<String> = self.subtree(&key).map(|(k, _)| k.to_owned()).collect();
        if keys.len() <= limit {
            return self.delete_tree(dn);
        }
        // The deepest first: each object goes after everything under it.
        keys.sort_by_key(|k| core::cmp::Reverse(dn::rdns(k).len()));
        for key in keys.into_iter().filter(|k| *k != key).take(limit) {
            self.remove(&key);
        }
        Err(error(
            ResultCode::ADMIN_LIMIT_EXCEEDED,
            "00002141: SvcErr: DSID-..., problem 5003 (WILL_NOT_PERFORM): the tree delete is not finished",
        ))
    }

    /// The entries changed after `usn` (added, modified or renamed), with their keys.
    pub(crate) fn changed_since(&self, usn: u64) -> impl Iterator<Item = (&str, &Entry)> {
        self.changes
            .iter()
            .filter(move |(_, attributes)| attributes.values().any(|changed| *changed > usn))
            .filter_map(|(key, _)| Some((key.as_str(), self.entries.get(key)?)))
    }

    /// The deleted objects that have not been restored.
    pub(crate) fn deleted(&self) -> impl Iterator<Item = &Entry> {
        self.tombstones.iter().filter_map(|t| t.deleted.as_ref())
    }

    /// Restores the deleted object at `deleted_dn` as `dn` ([MS-ADTS] 3.1.1.5.3.7): its parent must exist and
    /// `dn` must be free. The other `changes` then apply to the restored entry; when they fail, it stays deleted.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub fn undelete(&mut self, deleted_dn: &str, dn: &str, changes: &[Change]) -> Result<(), LdapResult> {
        let key = key_of(deleted_dn)?;
        let Some(index) = self.tombstones.iter().position(|t| {
            t.deleted
                .as_ref()
                .is_some_and(|d| dn::normalize(&d.dn).as_deref() == Some(key.as_str()))
        }) else {
            return Err(error(
                ResultCode::NO_SUCH_OBJECT,
                format!("no deleted object {deleted_dn}"),
            ));
        };
        let attributes: Vec<PartialAttribute> = self.tombstones[index]
            .deleted
            .iter()
            .flat_map(|d| d.attributes.iter())
            .filter(|a| {
                !["isDeleted", "lastKnownParent"]
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&a.attr_type))
            })
            .filter(|a| {
                !dn::rdns(&key)
                    .first()
                    .and_then(|rdn| dn::split_rdn(rdn))
                    .is_some_and(|(attr, _)| attr.eq_ignore_ascii_case(&a.attr_type))
            })
            .cloned()
            .collect();
        // One modify operation: all of it, or nothing.
        let mut restored = self.clone();
        restored.add(dn, attributes)?;
        if let Some(tombstone) = restored.tombstones.get_mut(index) {
            tombstone.deleted = None;
        }
        if !changes.is_empty() {
            restored.modify(dn, changes)?;
        }
        *self = restored;
        Ok(())
    }

    /// The DN of the deleted object of the entry at `key`, whose objectGUID is `guid`: under the `CN=Deleted
    /// Objects` container of its naming context.
    fn deleted_dn(&self, key: &str, dn: &str, guid: &[u8]) -> String {
        let context = self
            .naming_contexts
            .iter()
            .filter(|nc| dn::normalize(nc).is_some_and(|nc| dn::is_under(key, &nc)))
            .max_by_key(|nc| nc.len())
            .cloned()
            .unwrap_or_default();
        let rdn = dn::rdns(dn).first().copied().unwrap_or_default().to_owned();
        let guid = ironldap_pdu::ad::guid_string(guid).unwrap_or_default();
        format!("{rdn}\\0ADEL:{guid},CN=Deleted Objects,{context}")
    }

    /// Removes the entry at `key`, leaving a tombstone.
    fn remove(&mut self, key: &str) {
        if let Some(entry) = self.entries.remove(key) {
            self.changes.remove(key);
            self.link_changes.remove(key);
            self.password_history.remove(key);
            self.usn += 1;
            // A tombstone keeps the DN and the object classes ([MS-ADTS] 3.1.1.5.5.1.1 keeps more).
            let mut kept = vec![PartialAttribute::new("isDeleted", ["TRUE"])];
            kept.extend(entry.attribute("objectClass").cloned());
            // The deleted object keeps the entry's objectGUID, or one this server makes from the USN.
            let guid = match entry.values("objectGUID").first() {
                Some(guid) if guid.len() == 16 => guid.clone(),
                _ => [[0u8; 8], self.usn.to_be_bytes()].concat(),
            };
            let mut attributes: Vec<PartialAttribute> = entry
                .attributes
                .iter()
                .filter(|a| {
                    !a.attr_type.eq_ignore_ascii_case("userPassword") && !a.attr_type.eq_ignore_ascii_case("objectGUID")
                })
                .cloned()
                .collect();
            attributes.push(PartialAttribute::new("objectGUID", [guid.clone()]));
            attributes.push(PartialAttribute::new("isDeleted", ["TRUE"]));
            if let Some(parent) = dn::rdns(&entry.dn)
                .get(1..)
                .map(|rest| rest.join(","))
                .filter(|parent| !parent.is_empty())
            {
                attributes.push(PartialAttribute::new("lastKnownParent", [parent]));
            }
            let deleted = Entry {
                dn: self.deleted_dn(key, &entry.dn, &guid),
                attributes,
            };
            self.tombstones.push(Tombstone {
                entry: Entry {
                    dn: entry.dn,
                    attributes: kept,
                },
                usn: self.usn,
                deleted: Some(deleted),
            });
        }
    }

    /// The Modify operation: every change applies, or none.
    pub fn modify(&mut self, dn: &str, changes: &[Change]) -> Result<(), LdapResult> {
        self.modify_permissive(dn, changes, false)
    }

    /// The Modify operation; when `permissive` (Active Directory's permissive modify control), adding a value
    /// the attribute has and deleting one it lacks are not errors.
    pub fn modify_permissive(&mut self, dn: &str, changes: &[Change], permissive: bool) -> Result<(), LdapResult> {
        let key = key_of(dn)?;
        let Some(entry) = self.entries.get(&key) else {
            return Err(self.no_such_object(&key, dn));
        };
        let mut entry = entry.clone();
        for change in changes {
            let attribute = &change.modification;
            let name = attribute.attr_type.as_str();
            match change.operation {
                ModifyOperation::Add => {
                    for value in &attribute.values {
                        if !entry.add_value(name, value) && !permissive {
                            return Err(error(
                                ResultCode::ATTRIBUTE_OR_VALUE_EXISTS,
                                format!("{name} already has this value"),
                            ));
                        }
                    }
                }
                ModifyOperation::Delete if attribute.values.is_empty() => {
                    if !entry.remove_attribute(name) && !permissive {
                        return Err(error(ResultCode::NO_SUCH_ATTRIBUTE, format!("no attribute {name}")));
                    }
                }
                ModifyOperation::Delete => {
                    for value in &attribute.values {
                        if !entry.remove_value(name, value) && !permissive {
                            return Err(error(
                                ResultCode::NO_SUCH_ATTRIBUTE,
                                format!("{name} has no such value"),
                            ));
                        }
                    }
                }
                ModifyOperation::Replace => {
                    entry.remove_attribute(name);
                    for value in &attribute.values {
                        entry.add_value(name, value);
                    }
                }
                ModifyOperation::Increment => {
                    let parse = |v: &[u8]| core::str::from_utf8(v).ok().and_then(|s| s.trim().parse::<i64>().ok());
                    let by = match attribute.values.as_slice() {
                        [by] => parse(by),
                        _ => None,
                    }
                    .ok_or_else(|| error(ResultCode::INVALID_ATTRIBUTE_SYNTAX, "increment needs one integer"))?;
                    let Some(existing) = entry.attribute_mut(name) else {
                        return Err(error(ResultCode::NO_SUCH_ATTRIBUTE, format!("no attribute {name}")));
                    };
                    for value in &mut existing.values {
                        let current = parse(value).ok_or_else(|| {
                            error(ResultCode::CONSTRAINT_VIOLATION, format!("{name} is not an integer"))
                        })?;
                        *value = current.saturating_add(by).to_string().into_bytes();
                    }
                }
            }
        }
        set_ttl(&mut entry, self.min_ttl(), None)?;
        // The modify must not remove the RDN's value (an entry built in code may never have had it).
        let had_rdn = self
            .entries
            .get(&key)
            .is_some_and(|before| missing_rdn(before).is_none());
        if had_rdn && let Some(attr) = missing_rdn(&entry) {
            return Err(error(ResultCode::NOT_ALLOWED_ON_RDN, format!("{attr} holds the RDN")));
        }
        self.touch(&key, changes.iter().map(|c| c.modification.attr_type.as_str()));
        if let Some(before) = self.entries.get(&key).cloned() {
            self.touch_links(&key, &before, &entry);
        }
        self.entries.insert(key, entry);
        Ok(())
    }

    /// The Modify DN operation: renames the entry and moves it, with its subtree, under `new_superior`.
    pub fn modify_dn(
        &mut self,
        dn: &str,
        new_rdn: &str,
        delete_old_rdn: bool,
        new_superior: Option<&str>,
    ) -> Result<(), LdapResult> {
        let key = key_of(dn)?;
        let Some(entry) = self.entries.get(&key) else {
            return Err(self.no_such_object(&key, dn));
        };
        // One RDN: a comma would put the entry under another parent, which may not exist.
        let Some((new_attr, new_value)) = rdn_value(new_rdn).filter(|_| dn::rdns(new_rdn).len() == 1) else {
            return Err(error(ResultCode::INVALID_DN_SYNTAX, format!("invalid RDN: {new_rdn}")));
        };
        let old_rdns = dn::rdns(&entry.dn);
        let superior = match new_superior {
            Some(superior) => {
                let superior_key = key_of(superior)?;
                if !superior_key.is_empty() && !self.entries.contains_key(&superior_key) {
                    return Err(self.no_such_object(&superior_key, superior));
                }
                if dn::is_under(&superior_key, &key) {
                    return Err(error(
                        ResultCode::UNWILLING_TO_PERFORM,
                        "cannot move an entry below itself",
                    ));
                }
                superior.to_owned()
            }
            None => old_rdns.get(1..).map(|rest| rest.join(",")).unwrap_or_default(),
        };
        let new_dn = if superior.is_empty() {
            new_rdn.to_owned()
        } else {
            format!("{new_rdn},{superior}")
        };
        let new_key = key_of(&new_dn)?;
        if new_key != key && self.entries.contains_key(&new_key) {
            return Err(error(
                ResultCode::ENTRY_ALREADY_EXISTS,
                format!("{new_dn} already exists"),
            ));
        }

        let mut entry = entry.clone();
        let old_rdn = old_rdns.first().and_then(|rdn| rdn_value(rdn));
        if delete_old_rdn && let Some((old_attr, old_value)) = &old_rdn {
            entry.remove_value(old_attr, old_value.as_bytes());
        }
        entry.add_value(&new_attr, new_value.as_bytes());

        let moved: Vec<String> = self
            .subtree(&key)
            .map(|(k, _)| k.to_owned())
            .filter(|k| *k != key)
            .collect();
        for child_key in moved {
            if let Some(mut child) = self.entries.remove(&child_key) {
                let depth = dn::rdns(&child_key).len() - dn::rdns(&key).len();
                let child_rdns = dn::rdns(&child.dn)[..depth].join(",");
                child.dn = format!("{child_rdns},{new_dn}");
                let new_child_key = key_of(&child.dn)?;
                if let Some(changes) = self.changes.remove(&child_key) {
                    self.changes.insert(new_child_key.clone(), changes);
                }
                if let Some(changes) = self.link_changes.remove(&child_key) {
                    self.link_changes.insert(new_child_key.clone(), changes);
                }
                if let Some(history) = self.password_history.remove(&child_key) {
                    self.password_history.insert(new_child_key.clone(), history);
                }
                self.entries.insert(new_child_key, child);
            }
        }
        self.entries.remove(&key);
        if let Some(changes) = self.changes.remove(&key) {
            self.changes.insert(new_key.clone(), changes);
        }
        if let Some(changes) = self.link_changes.remove(&key) {
            self.link_changes.insert(new_key.clone(), changes);
        }
        if let Some(history) = self.password_history.remove(&key) {
            self.password_history.insert(new_key.clone(), history);
        }
        // A rename changes the naming attribute (this server keeps no `name`); DirSync shows the entry under its
        // new DN.
        let mut renamed = vec![new_attr];
        renamed.extend(old_rdn.map(|(attr, _)| attr));
        self.touch(&new_key, renamed.iter().map(String::as_str));
        entry.dn = new_dn;
        self.entries.insert(new_key, entry);
        Ok(())
    }

    /// The Compare operation.
    pub fn compare(&self, dn: &str, attribute: &str, value: &[u8]) -> Result<bool, LdapResult> {
        let key = key_of(dn)?;
        let Some(entry) = self.entries.get(&key) else {
            return Err(self.no_such_object(&key, dn));
        };
        let Some(found) = entry.attribute(attribute) else {
            return Err(error(
                ResultCode::NO_SUCH_ATTRIBUTE,
                format!("no attribute {attribute}"),
            ));
        };
        Ok(found.values.iter().any(|v| values_equal(v, value)))
    }
}

/// The attribute of an RDN and its value, escapes decoded.
fn rdn_value(rdn: &str) -> Option<(String, String)> {
    let (attr, value) = dn::split_rdn(rdn)?;
    Some((attr.to_owned(), dn::unescape(value)?))
}

/// The attribute of the entry's RDN when the entry lacks the RDN's value; `None` when it holds it.
fn missing_rdn(entry: &Entry) -> Option<String> {
    let rdns = dn::rdns(&entry.dn);
    let (attr, value) = rdn_value(rdns.first()?)?;
    let held = entry.values(&attr).iter().any(|v| values_equal(v, value.as_bytes()));
    (!held).then_some(attr)
}

/// The owner SID of a self-relative security descriptor ([MS-DTYP] 2.4.6): `OffsetOwner`, then the SID's
/// length from its `SubAuthorityCount`.
///
/// [MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
fn descriptor_owner(descriptor: &[u8]) -> Option<&[u8]> {
    let offset: [u8; 4] = descriptor.get(4..8)?.try_into().ok()?;
    let start = usize::try_from(u32::from_le_bytes(offset)).ok()?;
    if start == 0 {
        return None;
    }
    let count = usize::from(*descriptor.get(start + 1)?);
    descriptor.get(start..start + 8 + 4 * count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory() -> Directory {
        Directory::new()
            .with_naming_context("DC=x", [("objectClass", vec!["domain"])])
            .with_entry("CN=Bob,DC=x", [("cn", vec!["Bob"]), (PASSWORD_ATTRIBUTE, vec!["old"])])
    }

    fn change(operation: ModifyOperation, attribute: &str, value: &str) -> Change {
        Change::new(operation, PartialAttribute::new(attribute, [value]))
    }

    /// The naming attribute holds the RDN's value without its escapes, and any escaping finds the entry.
    #[test]
    fn escaped_names() {
        let mut directory = directory();
        let class = vec![PartialAttribute::new("objectClass", ["user"])];
        directory.add("CN=Smith\\, John,DC=x", class).unwrap();
        let found = directory.get("cn=smith\\2c john,DC=x").unwrap();
        assert_eq!(found.values("cn"), [b"Smith, John".to_vec()]);
        directory
            .modify_dn("CN=Smith\\, John,DC=x", "CN=Doe\\, John", true, None)
            .unwrap();
        let found = directory.get("CN=Doe\\, John,DC=x").unwrap();
        assert_eq!(found.values("cn"), [b"Doe, John".to_vec()]);
    }

    /// A new RDN is one RDN.
    #[test]
    fn new_rdn_with_a_comma() {
        let error = directory().modify_dn("CN=Bob,DC=x", "CN=Bob,OU=Nowhere", true, None);
        assert_eq!(error.unwrap_err().result_code, ResultCode::INVALID_DN_SYNTAX);
    }

    /// The password history follows a rename and ends with the entry.
    #[test]
    fn password_history_follows_the_entry() {
        let mut directory = directory();
        directory.remember_password("CN=Bob,DC=x", b"old".to_vec());
        let new = change(ModifyOperation::Replace, PASSWORD_ATTRIBUTE, "new");
        directory.modify("CN=Bob,DC=x", &[new]).unwrap();
        directory.modify_dn("CN=Bob,DC=x", "CN=Rob", true, None).unwrap();
        assert!(directory.in_password_history("CN=Rob,DC=x", b"old", 2));
        directory.delete("CN=Rob,DC=x").unwrap();
        let class = vec![PartialAttribute::new("objectClass", ["user"])];
        directory.add("CN=Rob,DC=x", class).unwrap();
        assert!(!directory.in_password_history("CN=Rob,DC=x", b"old", 2));
    }

    /// A restore whose other changes fail restores nothing.
    #[test]
    fn undelete_is_atomic() {
        let mut directory = directory();
        directory.delete("CN=Bob,DC=x").unwrap();
        let deleted = directory.deleted().next().unwrap().dn.clone();
        let bad = change(ModifyOperation::Delete, "description", "none");
        assert!(directory.undelete(&deleted, "CN=Bob,DC=x", &[bad]).is_err());
        assert!(directory.get("CN=Bob,DC=x").is_none());
        directory.undelete(&deleted, "CN=Bob,DC=x", &[]).unwrap();
        assert!(directory.get("CN=Bob,DC=x").is_some());
    }
}
