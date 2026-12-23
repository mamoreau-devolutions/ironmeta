//! A ready-made [`MessageFilter`] for a proxy: rules on operations, DN subtrees, attributes and controls.
//!
//! A [`Policy`] answers each request it refuses with `insufficientAccessRights` (or `unavailableCriticalExtension`
//! for a critical control it refuses), removes what it hides from the responses, and forwards the rest
//! unchanged. Wrap it in a closure to log or to add rules of your own: [`Policy::check`] gives its verdict.
//!
//! The rules reach inside Active Directory's batch requests (`LDAP_SERVER_BATCH_REQUEST_OID`): every batched
//! request must pass them, as if sent alone, or the whole batch is refused, and the entries of a batch response
//! are filtered like those of a search. The DN of a TTL refresh must lie in the allowed subtrees too.
//!
//! A policy sees only the messages the relay sees: once a client's bind sets up a SASL security layer (NTLM or
//! Kerberos with sealing, the default without TLS), its messages are encrypted end to end and pass the proxy
//! unseen. A proxy that enforces rules must refuse that traffic (`RelayOptions::allow_sasl_layer` false), or
//! terminate the binds itself.

use ironldap_pdu::ad::Asq;
use ironldap_pdu::controls::{ASSERTION_OID, SortRequest};
use ironldap_pdu::extended::{
    BatchResponse, CANCEL_OID, LDAP_SERVER_BATCH_REQUEST_OID, LDAP_SERVER_FAST_BIND_OID, LDAP_TTL_REFRESH_OID,
    START_TLS_OID, WHO_AM_I_OID, decode_batch_request, decode_ttl_refresh_request,
};
use ironldap_pdu::{
    Control, DecodeResult, ExtendedRequest, ExtendedResponse, Filter, LdapMessage, LdapResult, LdapUrl,
    PartialAttribute, ProtocolOp, ResultCode, SearchResultReference, SearchScope, ValueRange,
};

use crate::relay::{Direction, MessageFilter, Verdict, result_mut};

/// An operation a [`Policy`] may refuse.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Operation {
    Bind,
    Search,
    Modify,
    Add,
    Delete,
    ModifyDn,
    Compare,
    /// An extended operation, by OID.
    Extended(String),
}

/// Rules a proxy applies to the messages it relays. The default allows everything.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    /// Refuse adds, modifies, deletes, renames and every extended operation but StartTLS and "Who am I?".
    pub read_only: bool,
    /// Operations refused.
    pub denied_operations: Vec<Operation>,
    /// When not empty, the DNs requests may name: these entries and their subtrees. A search must have its base
    /// there (or read the rootDSE); entries elsewhere are removed from the results, and so are values that name
    /// them (a `manager` or `memberOf` pointing elsewhere), as do matched DNs and referrals. A DN the proxy cannot
    /// place (`<GUID=…>`, `<SID=…>`, also before a DN) is refused, and so is an extended operation the policy does
    /// not know.
    pub subtrees: Vec<String>,
    /// Attributes hidden from the client (with the attributes that hold the same links, [`LINKED_ATTRIBUTES`]): removed from entries, and refused in filters, compares, writes, sort
    /// keys and attribute scoped queries. While attributes are hidden, requests may not name attributes by OID,
    /// use `anr`, or use an extensible match without an attribute ([`Policy::conceals`]); nor may they carry the
    /// assertion, matched values, pre-read or post-read controls.
    pub hidden_attributes: Vec<String>,
    /// Controls refused, by OID: a request with one of them critical is refused, a non-critical one is removed.
    pub denied_controls: Vec<String>,
}

impl MessageFilter for Policy {
    fn filter(&mut self, direction: Direction, message: &LdapMessage) -> Verdict {
        self.check(direction, message)
    }
}

/// Attributes of Active Directory that hold the same links seen from either end, or derived from them: hiding one
/// hides the others, or a client would read from one what another hides. Group membership is in `member`, its
/// back-link `memberOf`, their transitive forms, and the groups of a user's token.
pub const LINKED_ATTRIBUTES: &[&[&str]] = &[
    &[
        "member",
        "memberOf",
        "msds-memberTransitive",
        "msds-memberOfTransitive",
        "tokenGroups",
        "tokenGroupsGlobalAndUniversal",
        "tokenGroupsNoGCAcceptable",
        "msds-tokenGroupNames",
        "msds-tokenGroupNamesGlobalAndUniversal",
        "msds-tokenGroupNamesNoGCAcceptable",
    ],
    &["manager", "directReports"],
    &["managedBy", "managedObjects"],
];

/// Active Directory's replication metadata of link values: constructed attributes that list the values of every link of
/// the entry (`member`, `manager`, ...) with the DNs they name, as XML or, with `;binary`, a structure ([MS-ADTS]
/// 3.1.1.4.5.13).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
const LINK_METADATA: &[&str] = &["msDS-ReplValueMetaData", "msDS-ReplValueMetaDataExt"];

/// The extended operations that name no entry, or whose entries the policy checks.
const PLACED_EXTENDED_OPERATIONS: &[&str] = &[
    START_TLS_OID,
    WHO_AM_I_OID,
    CANCEL_OID,
    LDAP_SERVER_FAST_BIND_OID,
    LDAP_SERVER_BATCH_REQUEST_OID,
    LDAP_TTL_REFRESH_OID,
];

/// The controls that test or return attributes the policy does not look for: assertion ([RFC 4528]), matched values
/// ([RFC 3876]), pre-read and post-read ([RFC 4527]).
///
/// [RFC 3876]: https://www.rfc-editor.org/rfc/rfc3876
/// [RFC 4527]: https://www.rfc-editor.org/rfc/rfc4527
/// [RFC 4528]: https://www.rfc-editor.org/rfc/rfc4528
const REVEALING_CONTROLS: &[&str] = &[ASSERTION_OID, "1.2.826.0.1.3344810.2.3", PRE_READ_OID, POST_READ_OID];

const PRE_READ_OID: &str = "1.3.6.1.1.13.1";
const POST_READ_OID: &str = "1.3.6.1.1.13.2";

fn refused(reason: &str) -> Verdict {
    Verdict::Deny(LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS, reason))
}

impl Policy {
    /// `true` when the policy has no rules, and lets everything through.
    pub fn is_empty(&self) -> bool {
        !self.read_only
            && self.denied_operations.is_empty()
            && self.subtrees.is_empty()
            && self.hidden_attributes.is_empty()
            && self.denied_controls.is_empty()
    }

    /// The verdict of the rules on a message.
    pub fn check(&self, direction: Direction, message: &LdapMessage) -> Verdict {
        match direction {
            Direction::ClientToServer => self.request(message),
            Direction::ServerToClient => self.response(message),
        }
    }

    fn request(&self, message: &LdapMessage) -> Verdict {
        let verdict = self.single_request(message);
        let ProtocolOp::ExtendedRequest(request) = &message.protocol_op else {
            return verdict;
        };
        if request.request_name != LDAP_SERVER_BATCH_REQUEST_OID {
            return verdict;
        }
        let (outer, mut changed) = match verdict {
            Verdict::Forward => (message.clone(), false),
            Verdict::Rewrite(rewritten) => (rewritten, true),
            other => return other,
        };
        let Ok(batched) = decode_batch_request(request) else {
            return refused("the proxy cannot read this batch");
        };
        let mut messages = Vec::with_capacity(batched.len());
        for inner in batched {
            // A batch in a batch could hide its requests from the checks below.
            if let ProtocolOp::ExtendedRequest(_) = inner.protocol_op {
                return refused("the proxy does not allow extended operations in a batch");
            }
            match self.single_request(&inner) {
                Verdict::Forward => messages.push(inner),
                Verdict::Rewrite(rewritten) => {
                    changed = true;
                    messages.push(rewritten);
                }
                Verdict::Deny(result) => return Verdict::Deny(result),
                Verdict::Drop | Verdict::Disconnect => return refused("the proxy does not allow this batch"),
            }
        }
        if !changed {
            return Verdict::Forward;
        }
        let Ok(batch) = ExtendedRequest::batch(&messages) else {
            return refused("the proxy cannot rewrite this batch");
        };
        let mut rewritten = outer;
        rewritten.protocol_op = ProtocolOp::ExtendedRequest(batch);
        Verdict::Rewrite(rewritten)
    }

    /// The verdict on one request, without looking into the requests a batch holds.
    fn single_request(&self, message: &LdapMessage) -> Verdict {
        let op = &message.protocol_op;
        let operation = match op {
            ProtocolOp::BindRequest(_) => Some(Operation::Bind),
            ProtocolOp::SearchRequest(_) => Some(Operation::Search),
            ProtocolOp::ModifyRequest(_) => Some(Operation::Modify),
            ProtocolOp::AddRequest(_) => Some(Operation::Add),
            ProtocolOp::DelRequest(_) => Some(Operation::Delete),
            ProtocolOp::ModifyDnRequest(_) => Some(Operation::ModifyDn),
            ProtocolOp::CompareRequest(_) => Some(Operation::Compare),
            ProtocolOp::ExtendedRequest(request) => Some(Operation::Extended(request.request_name.clone())),
            _ => None,
        };
        let Some(operation) = operation else {
            // Abandon and unbind requests.
            return Verdict::Forward;
        };
        if self.denied_operations.contains(&operation) {
            return refused("the proxy does not allow this operation");
        }
        if self.read_only {
            let write = match &operation {
                Operation::Modify | Operation::Add | Operation::Delete | Operation::ModifyDn => true,
                Operation::Extended(oid) => oid != START_TLS_OID && oid != WHO_AM_I_OID,
                _ => false,
            };
            if write {
                return refused("the proxy is read-only");
            }
        }

        // The DNs the request names, and the attributes it reads or writes.
        let ttl_refresh = match op {
            ProtocolOp::ExtendedRequest(request) if request.request_name == LDAP_TTL_REFRESH_OID => {
                match decode_ttl_refresh_request(request) {
                    Ok((name, _)) => Some(name),
                    Err(_) => return refused("the proxy cannot read this request"),
                }
            }
            _ => None,
        };
        let mut dns: Vec<&str> = ttl_refresh.as_deref().into_iter().collect();
        let mut attributes: Vec<&str> = Vec::new();
        match op {
            ProtocolOp::SearchRequest(search) => {
                let root_dse = search.base_object.is_empty() && search.scope == SearchScope::BaseObject;
                if !root_dse {
                    dns.push(&search.base_object);
                }
                filter_attributes(&search.filter, &mut attributes);
            }
            ProtocolOp::ModifyRequest(modify) => {
                dns.push(&modify.object);
                attributes.extend(modify.changes.iter().map(|c| c.modification.attr_type.as_str()));
            }
            ProtocolOp::AddRequest(add) => {
                dns.push(&add.entry);
                attributes.extend(add.attributes.iter().map(|a| a.attr_type.as_str()));
            }
            ProtocolOp::DelRequest(delete) => dns.push(&delete.entry),
            ProtocolOp::ModifyDnRequest(rename) => {
                dns.push(&rename.entry);
                if let Some(superior) = &rename.new_superior {
                    dns.push(superior);
                }
            }
            ProtocolOp::CompareRequest(compare) => {
                dns.push(&compare.entry);
                attributes.push(&compare.ava.attribute_desc);
            }
            _ => {}
        }
        // A server goes by the `<GUID=...>` or `<SID=...>` before a DN (`<GUID=...>;CN=a,OU=Sales,...`), not by the DN.
        if !self.subtrees.is_empty()
            && !dns
                .iter()
                .all(|dn| !dn.trim_start().starts_with('<') && self.in_subtrees(dn))
        {
            return refused("the proxy does not allow this part of the directory");
        }
        // A new RDN of several (`CN=a,OU=HR`) would name another place than the superior checked above, and its
        // attributes are written.
        if let ProtocolOp::ModifyDnRequest(rename) = op {
            let new_rdn = rdns(&rename.new_rdn).filter(|rdns| rdns.len() == 1);
            if new_rdn.is_none() && !(self.subtrees.is_empty() && self.hidden_attributes.is_empty()) {
                return refused("the proxy cannot read the new name of this rename");
            }
            let mut names = new_rdn
                .iter()
                .flatten()
                .flat_map(|rdn| rdn.split('+'))
                .map(|ava| ava.split('=').next().unwrap_or_default());
            if names.any(|name| self.conceals(name)) {
                return refused("the proxy hides an attribute this request names");
            }
        }
        // An operation the policy does not know can name any entry (the Password Modify operation names a user).
        if !self.subtrees.is_empty()
            && let Operation::Extended(oid) = &operation
            && !PLACED_EXTENDED_OPERATIONS.contains(&oid.as_str())
        {
            return refused("the proxy cannot tell which part of the directory this operation reaches");
        }
        if !self.hidden_attributes.is_empty()
            && message
                .controls
                .iter()
                .any(|c| REVEALING_CONTROLS.contains(&c.control_type.as_str()))
        {
            return refused("the proxy hides attributes that a control of this request can reveal");
        }
        // Their answer is an entry in a response control, whose values the policy does not check.
        if !self.subtrees.is_empty()
            && message
                .controls
                .iter()
                .any(|c| [PRE_READ_OID, POST_READ_OID].contains(&c.control_type.as_str()))
        {
            return refused("the proxy cannot check the entry that a control of this request returns");
        }
        // Controls that name attributes: a sort (with a virtual list view, a sort on a hidden attribute finds its
        // values) and an attribute scoped query (which reads the entries a hidden DN-valued attribute names). Every
        // one: which of two the server takes is its business.
        let Ok(in_controls) = control_attributes(&message.controls) else {
            return refused("the proxy cannot read a control of this request");
        };
        attributes.extend(in_controls.iter().map(String::as_str));
        if attributes.iter().any(|attribute| self.conceals(attribute)) {
            return refused("the proxy hides an attribute this request names");
        }

        let denied = |control: &&Control| self.denied_controls.iter().any(|oid| oid == &control.control_type);
        if message.controls.iter().filter(denied).any(|c| c.criticality) {
            return Verdict::Deny(LdapResult::new(
                ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                "the proxy does not allow a control of this request",
            ));
        }
        if message.controls.iter().any(|c| denied(&c)) {
            let mut rewritten = message.clone();
            rewritten.controls.retain(|c| !denied(&c));
            return Verdict::Rewrite(rewritten);
        }
        Verdict::Forward
    }

    fn response(&self, message: &LdapMessage) -> Verdict {
        let entry = match &message.protocol_op {
            ProtocolOp::SearchResultEntry(entry) => entry,
            // The name is optional (RFC 4511 section 4.12): only its value tells a batch response then.
            ProtocolOp::ExtendedResponse(response) if is_batch(response) => {
                return self.batch_response(message, response);
            }
            ProtocolOp::SearchResultReference(reference) => return self.references(message, &reference.uris),
            _ => return self.scrub_result(message),
        };
        if !self.subtrees.is_empty() && !entry.object_name.is_empty() && !self.in_subtrees(&entry.object_name) {
            return Verdict::Drop;
        }
        // A server may name an attribute as the request did, by OID: `conceals` drops those too.
        let elsewhere = |a: &PartialAttribute| a.values.iter().any(|v| self.names_elsewhere(&a.attr_type, v));
        if !entry
            .attributes
            .iter()
            .any(|a| self.conceals(&a.attr_type) || elsewhere(a))
        {
            return Verdict::Forward;
        }
        let mut rewritten = message.clone();
        if let ProtocolOp::SearchResultEntry(entry) = &mut rewritten.protocol_op {
            entry.attributes.retain(|a| !self.conceals(&a.attr_type));
            // An attribute whose every value named an entry elsewhere goes too, but not one that came empty (as all
            // do with `typesOnly`), nor a range that others follow: without it, the client would stop there.
            entry.attributes.retain_mut(|attribute| {
                if attribute.values.is_empty() {
                    return true;
                }
                let name = &attribute.attr_type;
                attribute.values.retain(|v| !self.names_elsewhere(name, v));
                !attribute.values.is_empty()
                    || ValueRange::parse_description(name).is_some_and(|(_, range)| range.high.is_some())
            });
        }
        Verdict::Rewrite(rewritten)
    }

    /// Keeps the continuation references whose URL names a DN in the allowed subtrees; drops the message when
    /// none is left.
    fn references(&self, message: &LdapMessage, uris: &[String]) -> Verdict {
        if self.subtrees.is_empty() {
            return Verdict::Forward;
        }
        let kept: Vec<String> = uris.iter().filter(|uri| self.url_in_subtrees(uri)).cloned().collect();
        if kept.len() == uris.len() {
            return Verdict::Forward;
        }
        if kept.is_empty() {
            return Verdict::Drop;
        }
        let mut rewritten = message.clone();
        rewritten.protocol_op = ProtocolOp::SearchResultReference(SearchResultReference { uris: kept });
        Verdict::Rewrite(rewritten)
    }

    /// Removes from a result the DNs outside the allowed subtrees: the `matchedDN` of an error (which Active
    /// Directory repeats in its diagnostic message, after `best match of:`), and the URLs of a referral. A referral
    /// with no URL left becomes `insufficientAccessRights`.
    fn scrub_result(&self, message: &LdapMessage) -> Verdict {
        if self.subtrees.is_empty() {
            return Verdict::Forward;
        }
        let mut rewritten = message.clone();
        let Some(result) = result_mut(&mut rewritten.protocol_op) else {
            return Verdict::Forward;
        };
        let mut changed = false;
        if !result.matched_dn.is_empty() && !self.in_subtrees(&result.matched_dn) {
            let lowercase = result.diagnostic_message.to_ascii_lowercase();
            if let Some(start) = lowercase.find("best match of") {
                result.diagnostic_message.truncate(start);
                let kept = result.diagnostic_message.trim_end_matches([',', ' ', '\n', '\t']).len();
                result.diagnostic_message.truncate(kept);
            }
            result.diagnostic_message = result.diagnostic_message.replace(result.matched_dn.as_str(), "");
            result.matched_dn.clear();
            changed = true;
        }
        if let Some(urls) = &mut result.referral {
            let before = urls.len();
            urls.retain(|url| self.url_in_subtrees(url));
            if urls.len() != before {
                changed = true;
                if urls.is_empty() {
                    *result = LdapResult::new(
                        ResultCode::INSUFFICIENT_ACCESS_RIGHTS,
                        "the proxy does not allow this part of the directory",
                    );
                }
            }
        }
        if changed {
            Verdict::Rewrite(rewritten)
        } else {
            Verdict::Forward
        }
    }

    /// `true` when a value of `attribute` in a response is a DN outside the subtrees, such as a `manager`,
    /// `memberOf` or `managedBy` naming an entry the client may not see. Active Directory does not say which
    /// attributes hold DNs, so a value counts as one when it reads as a DN of at least two RDNs whose types are
    /// all naming attributes (`CN`, `OU`, `DC`, `O`, ...), in any of the forms of [`dn_in_value`].
    /// [`LINK_METADATA`] counts whole: it names the other end of every link.
    /// `objectCategory` is spared: it names a class in the schema, which every client may read.
    fn names_elsewhere(&self, attribute: &str, value: &[u8]) -> bool {
        const NAMING: &[&str] = &["cn", "ou", "dc", "o", "c", "l", "st", "street", "uid"];
        if self.subtrees.is_empty() || attribute.eq_ignore_ascii_case("objectCategory") {
            return false;
        }
        if is_link_metadata(attribute) {
            return true;
        }
        let Ok(value) = core::str::from_utf8(value) else {
            return false;
        };
        let dn = dn_in_value(value);
        // `CN=Smith\\, John,OU=HR,...` has a comma in a value.
        let Some(rdns) = rdns(dn) else {
            return false;
        };
        let is_dn = rdns.len() >= 2
            && rdns.iter().all(|rdn| {
                rdn.split_once('=')
                    .is_some_and(|(name, _)| NAMING.iter().any(|naming| name.trim().eq_ignore_ascii_case(naming)))
            });
        is_dn && !self.in_subtrees(dn)
    }

    /// `true` when the LDAP URL `url` names a DN in the allowed subtrees.
    fn url_in_subtrees(&self, url: &str) -> bool {
        LdapUrl::parse(url).is_ok_and(|url| self.in_subtrees(&url.dn))
    }

    /// Filters the entries of a batch response as those of a search; a response the proxy cannot read is
    /// replaced by an error, so that nothing passes unfiltered.
    fn batch_response(&self, message: &LdapMessage, response: &ExtendedResponse) -> Verdict {
        if response.response_value.is_none() {
            return self.scrub_result(message);
        }
        let unreadable = || {
            Verdict::Deny(LdapResult::new(
                ResultCode::OPERATIONS_ERROR,
                "the proxy cannot read this batch response",
            ))
        };
        let Ok(batch) = BatchResponse::decode(response) else {
            return unreadable();
        };
        let mut changed = false;
        let mut messages = Vec::with_capacity(batch.messages.len());
        for inner in batch.messages {
            // A batch response holds no batch response: only search entries are filtered.
            if let ProtocolOp::ExtendedResponse(_) = inner.protocol_op {
                return unreadable();
            }
            match self.response(&inner) {
                Verdict::Forward => messages.push(inner),
                Verdict::Rewrite(rewritten) => {
                    changed = true;
                    messages.push(rewritten);
                }
                Verdict::Drop | Verdict::Deny(_) | Verdict::Disconnect => changed = true,
            }
        }
        // The result of the batch itself may name a DN too.
        if !changed {
            return self.scrub_result(message);
        }
        let Ok(value) = (BatchResponse { messages }).encode_value() else {
            return unreadable();
        };
        let mut rewritten = message.clone();
        if let ProtocolOp::ExtendedResponse(response) = &mut rewritten.protocol_op {
            response.response_value = Some(value);
        }
        match self.scrub_result(&rewritten) {
            Verdict::Forward => Verdict::Rewrite(rewritten),
            scrubbed => scrubbed,
        }
    }

    /// `true` when a request may not name `attribute`: a hidden attribute or, while attributes are hidden, one
    /// the proxy cannot tell apart from them. Active Directory takes an attribute by its OID (`2.5.4.20` or
    /// `OID.2.5.4.20` for `telephoneNumber`), and `anr` matches the attributes the schema marks for ambiguous name
    /// resolution, so both are refused; so is an extensible match without an attribute (named `""` here), which
    /// would match every attribute, and `msDS-ReplValueMetaData`, which lists the values of every link attribute.
    pub fn conceals(&self, attribute: &str) -> bool {
        if self.hidden_attributes.is_empty() {
            return false;
        }
        let name = attribute.split(';').next().unwrap_or_default();
        let oid = name
            .get(..4)
            .filter(|prefix| prefix.eq_ignore_ascii_case("oid."))
            .map_or(name, |_| name.get(4..).unwrap_or_default());
        self.is_hidden(name)
            || is_link_metadata(name)
            || name.is_empty()
            || name.eq_ignore_ascii_case("anr")
            || oid.starts_with(|c: char| c.is_ascii_digit())
    }

    /// `true` when `attribute` (with or without options such as `;range=0-1499`) is hidden: one of
    /// [`Policy::hidden_attributes`], or an attribute that holds the same links as one of them ([`LINKED_ATTRIBUTES`]), such as
    /// `memberOf` when `member` is hidden.
    pub fn is_hidden(&self, attribute: &str) -> bool {
        let name = attribute.split(';').next().unwrap_or_default();
        self.hidden_attributes.iter().any(|hidden| {
            hidden.eq_ignore_ascii_case(name)
                || LINKED_ATTRIBUTES.iter().any(|group| {
                    group.iter().any(|a| a.eq_ignore_ascii_case(hidden))
                        && group.iter().any(|a| a.eq_ignore_ascii_case(name))
                })
        })
    }

    /// `true` when `dn` is one of [`Policy::subtrees`] or below one.
    pub fn in_subtrees(&self, dn: &str) -> bool {
        // An extended DN (`<GUID=…>;<SID=…>;dn`) as entries carry it: its last part is the DN.
        let dn = match dn.rsplit_once(">;") {
            Some((_, dn)) => dn,
            None => dn,
        };
        if dn.starts_with('<') {
            return false;
        }
        // RDN by RDN: a comma inside a value (`CN=a\\,OU=Sales`) does not start a new RDN.
        let Some(dn) = rdns(dn) else {
            return false;
        };
        self.subtrees
            .iter()
            .any(|subtree| rdns(subtree).is_some_and(|subtree| !subtree.is_empty() && dn.ends_with(&subtree)))
    }
}

/// The attributes that the sorts and the attribute scoped queries among `controls` name.
fn control_attributes(controls: &[Control]) -> DecodeResult<Vec<String>> {
    let mut attributes = Vec::new();
    for control in controls {
        if control.is::<SortRequest>()
            && let Some(sort) = control.value_as::<SortRequest>()?
        {
            attributes.extend(sort.keys.into_iter().map(|key| key.attribute_type));
        }
        if control.is::<Asq>()
            && let Some(asq) = control.value_as::<Asq>()?
        {
            attributes.push(asq.source_attribute);
        }
    }
    Ok(attributes)
}

fn is_batch(response: &ExtendedResponse) -> bool {
    match &response.response_name {
        Some(name) => name == LDAP_SERVER_BATCH_REQUEST_OID,
        None => {
            response.response_value.is_some()
                && BatchResponse::decode(response).is_ok_and(|batch| !batch.messages.is_empty())
        }
    }
}

fn is_link_metadata(attribute: &str) -> bool {
    let name = attribute.split(';').next().unwrap_or_default();
    LINK_METADATA.iter().any(|a| a.eq_ignore_ascii_case(name))
}

/// The DN in an attribute value of Active Directory, without what may come before it: a link's time to live
/// (`<TTL=60>,dn`, or `<TTL=60,dn>` as [MS-ADTS] 3.1.1.3.1.2.4 writes it), a binary value or a string
/// (`B:4:0AFF:dn`, `S:3:abc:dn`), and the GUID and SID of the extended form (`<GUID=…>;<SID=…>;dn`). A value in none
/// of these forms comes back as it is.
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
fn dn_in_value(value: &str) -> &str {
    let without_ttl = || {
        let (prefix, rest) = value.split_at_checked(5)?;
        let digits = rest.find(|c: char| !c.is_ascii_digit()).filter(|&digits| digits > 0)?;
        let rest = rest.get(digits..)?;
        if !prefix.eq_ignore_ascii_case("<TTL=") {
            return None;
        }
        rest.strip_prefix(">,")
            .or_else(|| rest.strip_prefix(',')?.strip_suffix('>'))
    };
    let without_prefix = || {
        let (len, rest) = value
            .strip_prefix("B:")
            .or_else(|| value.strip_prefix("S:"))?
            .split_once(':')?;
        let len = len
            .parse::<usize>()
            .ok()
            .filter(|_| len.bytes().all(|b| b.is_ascii_digit()))?;
        // The length is a number of characters. Servers may not agree on what those are outside ASCII: UTF-16 code
        // units, code points or bytes all do, since missing the DN would let it through.
        rest.match_indices(':').find_map(|(at, _)| {
            let (text, dn) = rest.split_at_checked(at)?;
            let is_end = at == len || text.chars().count() == len || text.encode_utf16().count() == len;
            dn.strip_prefix(':').filter(|_| is_end)
        })
    };
    let dn = without_ttl().or_else(without_prefix).unwrap_or(value);
    dn.rsplit_once(">;").map_or(dn, |(_, dn)| dn)
}

/// One form for every way to write the same DN, itself a DN: compare those. `None` for a malformed DN.
pub fn normalize_dn(dn: &str) -> Option<String> {
    rdns(dn).map(|rdns| rdns.join(","))
}

/// The RDNs of a DN (RFC 4514), each in lowercase with the spaces around its separators removed, for comparisons:
/// an escaped separator is written `\\xx` (so `\\,` and `\\2C` compare equal), any other escape as its byte.
/// `None` for a malformed DN (a dangling or bad escape, or not UTF-8 once unescaped).
fn rdns(dn: &str) -> Option<Vec<String>> {
    let bytes = dn.as_bytes();
    let mut rdns = Vec::new();
    let mut rdn: Vec<u8> = Vec::new();
    // Unescaped spaces not yet known to be inside a value, and whether the last byte was a separator.
    let mut spaces = 0;
    let mut after_separator = true;
    let mut i = 0;
    let literal = |rdn: &mut Vec<u8>, spaces: &mut usize, after_separator: &mut bool, bytes: &[u8]| {
        if !*after_separator {
            rdn.extend(core::iter::repeat_n(b' ', *spaces));
        }
        *spaces = 0;
        *after_separator = false;
        rdn.extend_from_slice(bytes);
    };
    while let Some(&byte) = bytes.get(i) {
        match byte {
            b'\\' => {
                let next = *bytes.get(i + 1)?;
                let (value, used) = if next.is_ascii_hexdigit() {
                    let pair = bytes.get(i + 1..i + 3)?;
                    if !pair.iter().all(u8::is_ascii_hexdigit) {
                        return None;
                    }
                    (u8::from_str_radix(core::str::from_utf8(pair).ok()?, 16).ok()?, 3)
                } else if b" \"#+,;<=>\\".contains(&next) {
                    (next, 2)
                } else {
                    return None;
                };
                if matches!(value, b',' | b'=' | b'+' | b';' | b'\\') {
                    literal(
                        &mut rdn,
                        &mut spaces,
                        &mut after_separator,
                        format!("\\{value:02x}").as_bytes(),
                    );
                } else {
                    literal(&mut rdn, &mut spaces, &mut after_separator, &[value]);
                }
                i += used;
            }
            b' ' => {
                spaces += 1;
                i += 1;
            }
            b'=' | b'+' => {
                spaces = 0;
                after_separator = true;
                rdn.push(byte);
                i += 1;
            }
            b',' => {
                spaces = 0;
                after_separator = true;
                rdns.push(String::from_utf8(core::mem::take(&mut rdn)).ok()?.to_lowercase());
                i += 1;
            }
            _ => {
                literal(&mut rdn, &mut spaces, &mut after_separator, &[byte]);
                i += 1;
            }
        }
    }
    if !rdn.is_empty() || !rdns.is_empty() {
        rdns.push(String::from_utf8(rdn).ok()?.to_lowercase());
    }
    Some(rdns)
}

/// The attributes a filter tests.
fn filter_attributes<'a>(filter: &'a Filter, out: &mut Vec<&'a str>) {
    match filter {
        Filter::And(filters) | Filter::Or(filters) => {
            for filter in filters {
                filter_attributes(filter, out);
            }
        }
        Filter::Not(filter) => filter_attributes(filter, out),
        Filter::EqualityMatch(ava)
        | Filter::GreaterOrEqual(ava)
        | Filter::LessOrEqual(ava)
        | Filter::ApproxMatch(ava) => out.push(&ava.attribute_desc),
        Filter::Substrings(substrings) => out.push(&substrings.attr_type),
        Filter::Present(attribute) => out.push(attribute),
        // Without an attribute, an extensible match tries every attribute.
        Filter::ExtensibleMatch(assertion) => out.push(assertion.attr_type.as_deref().unwrap_or_default()),
    }
}

#[cfg(test)]
mod tests {
    use ironldap_pdu::AttributeValueAssertion;
    use ironldap_pdu::{
        Change, CompareRequest, DelRequest, ExtendedRequest, ModifyOperation, ModifyRequest, PartialAttribute,
        SearchRequest, SearchResultEntry,
    };

    use super::*;

    /// A comma escaped inside a value does not start an RDN: `CN=evil\\,OU=Sales,DC=example,DC=com` is a child
    /// of the domain, not of `OU=Sales`.
    #[test]
    fn subtrees_compare_rdn_by_rdn() {
        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        for outside in [
            "CN=evil\\,OU=Sales,DC=example,DC=com",
            "CN=evil\\2COU=Sales,DC=example,DC=com",
            "CN=evil\\2cOU=Sales,DC=example,DC=com",
            "OU=Sales\\,DC=example,DC=com",
            "DC=example,DC=com",
            "CN=x,OU=Sales,DC=example,DC=com\\",
            "CN=x\\zz,OU=Sales,DC=example,DC=com",
        ] {
            assert!(!policy.in_subtrees(outside), "{outside}");
        }
        for inside in [
            "OU=Sales,DC=example,DC=com",
            "cn=Bob , ou = sales,dc=EXAMPLE, dc=com",
            "CN=Smith\\, Bob,OU=Sales,DC=example,DC=com",
            "CN=a\\20b,OU=Sales,DC=example,DC=com",
            "<GUID=1234>;CN=a,OU=Sales,DC=example,DC=com",
        ] {
            assert!(policy.in_subtrees(inside), "{inside}");
        }
    }

    fn request(op: ProtocolOp) -> LdapMessage {
        LdapMessage::new(1, op)
    }

    /// What reaches past the subtrees: a GUID before a DN inside them, an operation that names entries in a way
    /// the policy does not know, and a value naming an entry elsewhere whose name has a comma.
    #[test]
    fn subtrees_have_no_way_around() {
        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        let check = |message: &LdapMessage| code(&policy.check(Direction::ClientToServer, message));
        let hidden = search("<GUID=1234>;CN=a,OU=Sales,DC=example,DC=com", Filter::default());
        assert_eq!(check(&hidden), DENIED);
        let extended = |oid: &str| request(ProtocolOp::ExtendedRequest(ExtendedRequest::new(oid, None)));
        assert_eq!(check(&extended("1.3.6.1.4.1.4203.1.11.1")), DENIED);
        assert_eq!(check(&extended(WHO_AM_I_OID)), None);

        let entry = |member: &str| {
            request(ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=Group,OU=Sales,DC=example,DC=com"),
                attributes: vec![PartialAttribute::new("member", [member])],
            }))
        };
        let outside = entry("CN=Smith\\, John,OU=HR,DC=example,DC=com");
        let Verdict::Rewrite(rewritten) = policy.check(Direction::ServerToClient, &outside) else {
            panic!("a member elsewhere goes through");
        };
        assert!(matches!(rewritten.protocol_op, ProtocolOp::SearchResultEntry(entry) if entry.attributes.is_empty()));
        let inside = entry("CN=Smith\\, John,OU=Sales,DC=example,DC=com");
        assert_eq!(policy.check(Direction::ServerToClient, &inside), Verdict::Forward);
    }

    /// A rename whose new RDN leaves the subtree, or writes a hidden attribute.
    #[test]
    fn new_rdn_is_checked() {
        let check = |policy: &Policy, new_rdn: &str| {
            let rename = request(ProtocolOp::ModifyDnRequest(ironldap_pdu::ModifyDnRequest {
                entry: String::from("CN=a,OU=Sales,DC=example,DC=com"),
                new_rdn: String::from(new_rdn),
                delete_old_rdn: true,
                new_superior: None,
            }));
            code(&policy.check(Direction::ClientToServer, &rename))
        };
        let subtrees = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        assert_eq!(check(&subtrees, "CN=b"), None);
        assert_eq!(check(&subtrees, "CN=Smith\\, John"), None);
        assert_eq!(check(&subtrees, "CN=b,OU=HR"), DENIED);
        let hidden = Policy {
            hidden_attributes: vec![String::from("employeeID")],
            ..Policy::default()
        };
        assert_eq!(check(&hidden, "CN=b"), None);
        assert_eq!(check(&hidden, "employeeID=7"), DENIED);
        assert_eq!(check(&hidden, "CN=b + EmployeeID=7"), DENIED);
        assert_eq!(check(&Policy::default(), "employeeID=7"), None);
    }

    /// Controls that test or return attributes are refused while some are hidden.
    #[test]
    fn controls_do_not_reveal_hidden_attributes() {
        let policy = Policy {
            hidden_attributes: vec![String::from("telephoneNumber")],
            ..Policy::default()
        };
        for oid in REVEALING_CONTROLS {
            let message =
                search("DC=example,DC=com", Filter::default()).with_controls(vec![Control::new(*oid, false, None)]);
            assert_eq!(
                code(&policy.check(Direction::ClientToServer, &message)),
                DENIED,
                "{oid}"
            );
        }
    }

    fn search(base: &str, filter: Filter) -> LdapMessage {
        request(ProtocolOp::SearchRequest(SearchRequest::new(
            base,
            SearchScope::WholeSubtree,
            filter,
        )))
    }

    fn code(verdict: &Verdict) -> Option<ResultCode> {
        match verdict {
            Verdict::Deny(result) => Some(result.result_code),
            _ => None,
        }
    }

    const DENIED: Option<ResultCode> = Some(ResultCode::INSUFFICIENT_ACCESS_RIGHTS);

    #[test]
    fn operations_and_read_only() {
        let policy = Policy {
            read_only: true,
            denied_operations: vec![Operation::Compare],
            ..Policy::default()
        };
        let check = |op| code(&policy.check(Direction::ClientToServer, &request(op)));
        assert_eq!(
            check(ProtocolOp::DelRequest(DelRequest {
                entry: String::from("CN=x")
            })),
            DENIED
        );
        let compare = CompareRequest {
            entry: String::from("CN=x"),
            ava: AttributeValueAssertion::new("cn", "x"),
        };
        assert_eq!(check(ProtocolOp::CompareRequest(compare)), DENIED);
        assert_eq!(
            check(ProtocolOp::ExtendedRequest(ExtendedRequest::new(
                "1.3.6.1.4.1.4203.1.11.1",
                None
            ))),
            DENIED
        );
        assert_eq!(check(ProtocolOp::ExtendedRequest(ExtendedRequest::who_am_i())), None);
        assert_eq!(check(ProtocolOp::ExtendedRequest(ExtendedRequest::start_tls())), None);
        let read = search("DC=example,DC=com", Filter::default());
        assert_eq!(policy.check(Direction::ClientToServer, &read), Verdict::Forward);
    }

    #[test]
    fn subtrees() {
        let policy = Policy {
            subtrees: vec![String::from("OU=Sales, DC=Example,DC=com")],
            ..Policy::default()
        };
        let check = |message: &LdapMessage| code(&policy.check(Direction::ClientToServer, message));
        assert_eq!(check(&search("ou=sales,dc=example,dc=com", Filter::default())), None);
        assert_eq!(
            check(&search("CN=Bob,OU=Sales,DC=example,DC=com", Filter::default())),
            None
        );
        assert_eq!(check(&search("DC=example,DC=com", Filter::default())), DENIED);
        assert_eq!(
            check(&search("OU=NotSales,DC=example,DC=com", Filter::default())),
            DENIED
        );
        assert_eq!(check(&search("<GUID=00>", Filter::default())), DENIED);
        // The rootDSE stays readable.
        let root = request(ProtocolOp::SearchRequest(SearchRequest::new(
            "",
            SearchScope::BaseObject,
            Filter::default(),
        )));
        assert_eq!(check(&root), None);

        let entry = |dn: &str| {
            LdapMessage::new(
                1,
                ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: dn.to_owned(),
                    attributes: Vec::new(),
                }),
            )
        };
        assert_eq!(
            policy.check(Direction::ServerToClient, &entry("CN=Alice,OU=Sales,DC=example,DC=com")),
            Verdict::Forward
        );
        assert_eq!(
            policy.check(
                Direction::ServerToClient,
                &entry("<GUID=1>;CN=Alice,OU=Sales,DC=example,DC=com")
            ),
            Verdict::Forward
        );
        assert_eq!(
            policy.check(Direction::ServerToClient, &entry("CN=Admin,DC=example,DC=com")),
            Verdict::Drop
        );
    }

    #[test]
    fn hidden_attributes() {
        let policy = Policy {
            hidden_attributes: vec![String::from("telephoneNumber")],
            ..Policy::default()
        };
        let check = |message: &LdapMessage| code(&policy.check(Direction::ClientToServer, message));
        let probe = Filter::And(vec![Filter::default(), Filter::eq("TelephoneNumber", "555*")]);
        assert_eq!(check(&search("DC=example,DC=com", probe)), DENIED);
        let modify = ModifyRequest {
            object: String::from("CN=x"),
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("telephoneNumber;binary", ["1"]),
            )],
        };
        assert_eq!(check(&request(ProtocolOp::ModifyRequest(modify))), DENIED);

        // The same attribute by OID, ambiguous name resolution, extensible matches without an attribute.
        for filter in [
            "(2.5.4.20=555*)",
            "(OID.2.5.4.20=555*)",
            "(anr=555)",
            "(:caseIgnoreMatch:=555)",
        ] {
            assert_eq!(
                check(&search("DC=example,DC=com", filter.parse().unwrap())),
                DENIED,
                "{filter}"
            );
        }
        assert_eq!(check(&search("DC=example,DC=com", "(cn=Bob)".parse().unwrap())), None);
        assert!(
            !Policy::default().conceals("2.5.4.20"),
            "without hidden attributes, nothing is concealed"
        );

        // Sort keys and attribute scoped queries name attributes too.
        let sorted = |attribute: &str| {
            let sort = SortRequest {
                keys: vec![ironldap_pdu::controls::SortKey::new(attribute)],
            };
            search("DC=example,DC=com", Filter::default()).with_controls([Control::from_value(&sort, true).unwrap()])
        };
        assert_eq!(check(&sorted("telephoneNumber")), DENIED);
        assert_eq!(check(&sorted("cn")), None);
        let asq = Asq {
            source_attribute: String::from("TELEPHONENUMBER"),
        };
        let scoped = search("CN=Group,DC=example,DC=com", Filter::default())
            .with_controls([Control::from_value(&asq, true).unwrap()]);
        assert_eq!(check(&scoped), DENIED);
        let garbled = search("DC=example,DC=com", Filter::default()).with_controls([Control {
            control_type: String::from(ironldap_pdu::controls::SORT_REQUEST_OID),
            criticality: true,
            control_value: Some(vec![0x04]),
        }]);
        assert_eq!(check(&garbled), DENIED);

        let entry = LdapMessage::new(
            1,
            ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=x"),
                attributes: vec![
                    PartialAttribute::new("cn", ["x"]),
                    PartialAttribute::new("telephonenumber", ["555"]),
                    PartialAttribute::new("2.5.4.20", ["555"]),
                ],
            }),
        );
        let Verdict::Rewrite(rewritten) = policy.check(Direction::ServerToClient, &entry) else {
            panic!()
        };
        let ProtocolOp::SearchResultEntry(entry) = rewritten.protocol_op else {
            panic!()
        };
        assert_eq!(entry.attributes, [PartialAttribute::new("cn", ["x"])]);
    }

    #[test]
    fn controls() {
        let policy = Policy {
            denied_controls: vec![String::from("1.2.840.113556.1.4.417")],
            ..Policy::default()
        };
        let control = |critical| Control {
            control_type: String::from("1.2.840.113556.1.4.417"),
            criticality: critical,
            control_value: None,
        };
        let other = Control {
            control_type: String::from("1.2.840.113556.1.4.319"),
            criticality: false,
            control_value: None,
        };
        let critical = search("DC=example,DC=com", Filter::default()).with_controls([control(true)]);
        assert_eq!(
            code(&policy.check(Direction::ClientToServer, &critical)),
            Some(ResultCode::UNAVAILABLE_CRITICAL_EXTENSION)
        );
        let optional = search("DC=example,DC=com", Filter::default()).with_controls([control(false), other.clone()]);
        let Verdict::Rewrite(rewritten) = policy.check(Direction::ClientToServer, &optional) else {
            panic!()
        };
        assert_eq!(rewritten.controls, [other]);
    }

    /// The rules apply to every request of a batch, and to the entries of its response: a batch cannot slip a
    /// write, a hidden attribute or a DN past them.
    #[test]
    fn batches() {
        use ironldap_pdu::AddRequest;

        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            hidden_attributes: vec![String::from("telephoneNumber")],
            denied_operations: vec![Operation::Delete],
            denied_controls: vec![String::from("1.2.840.113556.1.4.417")],
            ..Policy::default()
        };
        let batch = |ops: Vec<LdapMessage>| request(ProtocolOp::ExtendedRequest(ExtendedRequest::batch(&ops).unwrap()));
        let check = |message: &LdapMessage| policy.check(Direction::ClientToServer, message);
        let add = |dn: &str, attribute: &str| {
            request(ProtocolOp::AddRequest(AddRequest {
                entry: dn.to_owned(),
                attributes: vec![PartialAttribute::new(attribute, ["x"])],
            }))
        };
        let inside = "CN=Bob,OU=Sales,DC=example,DC=com";

        let allowed = batch(vec![add(inside, "cn"), search(inside, Filter::default())]);
        assert_eq!(check(&allowed), Verdict::Forward);
        assert_eq!(
            code(&check(&batch(vec![add("CN=Bob,DC=example,DC=com", "cn")]))),
            DENIED
        );
        assert_eq!(code(&check(&batch(vec![add(inside, "telephoneNumber")]))), DENIED);
        let delete = request(ProtocolOp::DelRequest(DelRequest {
            entry: inside.to_owned(),
        }));
        assert_eq!(code(&check(&batch(vec![add(inside, "cn"), delete]))), DENIED);
        assert_eq!(code(&check(&batch(vec![allowed]))), DENIED, "a batch in a batch");
        let garbled = request(ProtocolOp::ExtendedRequest(ExtendedRequest::new(
            LDAP_SERVER_BATCH_REQUEST_OID,
            Some(vec![0x04, 0x01]),
        )));
        assert_eq!(code(&check(&garbled)), DENIED);

        // A denied control that is not critical goes from the batched request.
        let control = Control {
            control_type: String::from("1.2.840.113556.1.4.417"),
            criticality: false,
            control_value: None,
        };
        let Verdict::Rewrite(rewritten) = check(&batch(vec![add(inside, "cn").with_controls([control])])) else {
            panic!()
        };
        let ProtocolOp::ExtendedRequest(rewritten) = rewritten.protocol_op else {
            panic!()
        };
        assert_eq!(decode_batch_request(&rewritten).unwrap(), [add(inside, "cn")]);

        // TTL refreshes name a DN too.
        let refresh = |dn: &str| request(ProtocolOp::ExtendedRequest(ExtendedRequest::ttl_refresh(dn, 900)));
        assert_eq!(check(&refresh(inside)), Verdict::Forward);
        assert_eq!(code(&check(&refresh("CN=Admin,DC=example,DC=com"))), DENIED);

        // The entries of a batch response: those elsewhere go, hidden attributes too.
        let entry = |dn: &str| {
            LdapMessage::new(
                2,
                ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: dn.to_owned(),
                    attributes: vec![
                        PartialAttribute::new("cn", ["x"]),
                        PartialAttribute::new("telephoneNumber", ["555"]),
                    ],
                }),
            )
        };
        let done = LdapMessage::new(2, ProtocolOp::SearchResultDone(LdapResult::success()));
        let response = |messages: Vec<LdapMessage>| {
            LdapMessage::new(
                1,
                ProtocolOp::ExtendedResponse(ExtendedResponse {
                    result: LdapResult::success(),
                    response_name: Some(LDAP_SERVER_BATCH_REQUEST_OID.to_owned()),
                    response_value: Some((BatchResponse { messages }).encode_value().unwrap()),
                }),
            )
        };
        let answer = response(vec![entry(inside), entry("CN=Admin,DC=example,DC=com"), done.clone()]);
        let Verdict::Rewrite(filtered) = policy.check(Direction::ServerToClient, &answer) else {
            panic!()
        };
        let ProtocolOp::ExtendedResponse(filtered) = filtered.protocol_op else {
            panic!()
        };
        let mut kept = entry(inside);
        if let ProtocolOp::SearchResultEntry(entry) = &mut kept.protocol_op {
            entry.attributes.truncate(1);
        }
        assert_eq!(BatchResponse::decode(&filtered).unwrap().messages, [kept, done.clone()]);
        assert_eq!(
            policy.check(Direction::ServerToClient, &response(vec![done])),
            Verdict::Forward
        );
        // The name of a response is optional: without it, the entries are filtered all the same. The result of the batch
        // may name a DN too.
        let mut unnamed = answer;
        if let ProtocolOp::ExtendedResponse(response) = &mut unnamed.protocol_op {
            response.response_name = None;
            response.result.matched_dn = String::from("CN=Admin,DC=example,DC=com");
        }
        let Verdict::Rewrite(filtered) = policy.check(Direction::ServerToClient, &unnamed) else {
            panic!()
        };
        let ProtocolOp::ExtendedResponse(filtered) = filtered.protocol_op else {
            panic!()
        };
        assert_eq!(BatchResponse::decode(&filtered).unwrap().messages.len(), 2);
        assert_eq!(filtered.result.matched_dn, "");
        let mut unreadable = response(Vec::new());
        if let ProtocolOp::ExtendedResponse(response) = &mut unreadable.protocol_op {
            response.response_value = Some(vec![0x04, 0x01]);
        }
        assert_eq!(
            code(&policy.check(Direction::ServerToClient, &unreadable)),
            Some(ResultCode::OPERATIONS_ERROR)
        );
    }

    /// The server chooses which of two sort controls it takes: both are checked.
    #[test]
    fn every_sort_is_checked() {
        use ironldap_pdu::controls::SortKey;

        let policy = Policy {
            hidden_attributes: vec![String::from("telephoneNumber")],
            ..Policy::default()
        };
        let control = |attribute: &str| {
            let sort = SortRequest {
                keys: vec![SortKey::new(attribute)],
            };
            Control::from_value(&sort, false).unwrap()
        };
        let base = "DC=example,DC=com";
        for (second, expected) in [("sn", None), ("telephoneNumber", DENIED)] {
            let message = search(base, Filter::default()).with_controls([control("cn"), control(second)]);
            assert_eq!(
                code(&policy.check(Direction::ClientToServer, &message)),
                expected,
                "{second}"
            );
        }
    }

    /// The length before a DN with a string counts characters, of a kind that servers may not agree on.
    #[test]
    fn lengths_of_strings_before_a_dn() {
        for value in [
            "S:3:a:b:CN=x",
            "S:4:é😀:CN=x",
            "S:2:é😀:CN=x",
            "S:3:é😀:CN=x",
            "S:6:é😀:CN=x",
            "B:4:0AFF:CN=x",
        ] {
            assert_eq!(dn_in_value(value) == "CN=x", value != "S:4:é😀:CN=x", "{value}");
        }
        assert_eq!(dn_in_value("S:+3:abc:CN=x"), "S:+3:abc:CN=x");
    }

    /// Entries name no DN outside the subtrees in their values: those values go, and an attribute left without
    /// values with them; other values, and the schema class in `objectCategory`, stay.
    #[test]
    fn dn_values_elsewhere() {
        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        let entry = |attributes: Vec<PartialAttribute>| {
            LdapMessage::new(
                1,
                ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: String::from("CN=Bob,OU=Sales,DC=example,DC=com"),
                    attributes,
                }),
            )
        };
        let category = "CN=Person,CN=Schema,CN=Configuration,DC=example,DC=com";
        let kept = vec![
            PartialAttribute::new("cn", ["Bob"]),
            PartialAttribute::new("description", ["a=b, c=d", "CN=Bob"]),
            PartialAttribute::new("objectCategory", [category]),
            PartialAttribute::new("memberOf", ["CN=Team,OU=Sales,DC=example,DC=com"]),
        ];
        assert_eq!(
            policy.check(Direction::ServerToClient, &entry(kept.clone())),
            Verdict::Forward
        );
        let mut attributes = kept.clone();
        attributes[3] = PartialAttribute::new(
            "memberOf",
            [
                "CN=Team,OU=Sales,DC=example,DC=com",
                "CN=Domain Admins,CN=Users,DC=example,DC=com",
                "<GUID=1>;<SID=S-1-5>;CN=Other,OU=IT,DC=example,DC=com",
            ],
        );
        attributes.push(PartialAttribute::new("manager", ["cn=Boss, ou=IT, dc=example, dc=com"]));
        assert_eq!(
            policy.check(Direction::ServerToClient, &entry(attributes)),
            Verdict::Rewrite(entry(kept))
        );
        // Without subtrees, values are not looked at.
        let open = Policy::default();
        let attributes = vec![PartialAttribute::new("manager", ["CN=Boss,OU=IT,DC=example,DC=com"])];
        assert_eq!(
            open.check(Direction::ServerToClient, &entry(attributes)),
            Verdict::Forward
        );
    }

    /// The other forms Active Directory writes DNs in: with a binary value or a string before the DN, and with the time
    /// to live of a link; and the replication metadata, which names the other end of every link.
    #[test]
    fn dn_values_elsewhere_in_other_forms() {
        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        let entry = |attributes: Vec<PartialAttribute>| {
            LdapMessage::new(
                1,
                ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: String::from("CN=Bob,OU=Sales,DC=example,DC=com"),
                    attributes,
                }),
            )
        };
        let inside = "CN=Al,OU=Sales,DC=example,DC=com";
        let kept = vec![
            PartialAttribute::new("cn", ["Bob"]),
            PartialAttribute::new("binary", [format!("B:4:0AFF:{inside}")]),
            PartialAttribute::new("string", [format!("S:3:a:b:{inside}")]),
            PartialAttribute::new("member", [format!("<TTL=60>,{inside}"), format!("<TTL=60,{inside}>")]),
            PartialAttribute::new("description", ["B:side", "S:1", "<TTL=x>,CN=a,OU=b"]),
        ];
        assert_eq!(
            policy.check(Direction::ServerToClient, &entry(kept.clone())),
            Verdict::Forward
        );
        let outside = "CN=Eve,OU=IT,DC=example,DC=com";
        for (name, value) in [
            ("binary", format!("B:4:0AFF:{outside}")),
            ("string", format!("S:3:a:b:{outside}")),
            ("member", format!("<TTL=60>,{outside}")),
            ("member", format!("<TTL=60,{outside}>")),
            ("member", format!("<TTL=60>,<GUID=1>;<SID=S-1-5>;{outside}")),
            (
                "msDS-ReplValueMetaData",
                format!("<pszObjectDn>{outside}</pszObjectDn>"),
            ),
            ("msds-replvaluemetadata;binary", outside.replace('=', "=\0")),
        ] {
            let mut attributes = kept.clone();
            attributes.push(PartialAttribute::new(name, [value.as_str()]));
            assert_eq!(
                policy.check(Direction::ServerToClient, &entry(attributes)),
                Verdict::Rewrite(entry(kept.clone())),
                "{name} {value}"
            );
        }
    }

    /// The entry a pre-read or post-read control returns is in a control, where nothing would check its values.
    #[test]
    fn read_controls_are_refused_with_subtrees() {
        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        for oid in [PRE_READ_OID, POST_READ_OID] {
            let mut message = search("OU=Sales,DC=example,DC=com", Filter::present("cn"));
            message.controls.push(Control::new(oid, false, None));
            assert_eq!(
                code(&policy.check(Direction::ClientToServer, &message)),
                DENIED,
                "{oid}"
            );
        }
    }

    /// Removing values keeps what is empty for another reason: the attributes of a `typesOnly` search, and a range
    /// whose values are all elsewhere, without which the client would not ask for the next one.
    #[test]
    fn empty_attributes_stay() {
        let entry = |attributes: Vec<PartialAttribute>| {
            LdapMessage::new(
                1,
                ProtocolOp::SearchResultEntry(SearchResultEntry {
                    object_name: String::from("CN=Bob,OU=Sales,DC=example,DC=com"),
                    attributes,
                }),
            )
        };
        let empty = |name: &str| PartialAttribute::new(name, Vec::<Vec<u8>>::new());
        let hiding = Policy {
            hidden_attributes: vec![String::from("mail")],
            ..Policy::default()
        };
        assert_eq!(
            hiding.check(
                Direction::ServerToClient,
                &entry(vec![empty("cn"), empty("mail"), empty("sn")])
            ),
            Verdict::Rewrite(entry(vec![empty("cn"), empty("sn")]))
        );
        let placed = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        let outside = ["CN=Eve,OU=IT,DC=example,DC=com"];
        let range = |name: &str| entry(vec![empty("member"), PartialAttribute::new(name, outside)]);
        assert_eq!(
            placed.check(Direction::ServerToClient, &range("member;range=0-1499")),
            Verdict::Rewrite(entry(vec![empty("member"), empty("member;range=0-1499")]))
        );
        assert_eq!(
            placed.check(Direction::ServerToClient, &range("member;range=1500-*")),
            Verdict::Rewrite(entry(vec![empty("member")]))
        );
    }

    /// Responses name no DN outside the subtrees: not in an error's matched DN or its Active Directory
    /// diagnostic, not in referrals or continuation references.
    #[test]
    fn responses_name_no_dn_elsewhere() {
        use ironldap_pdu::SearchResultReference;

        let policy = Policy {
            subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
            ..Policy::default()
        };
        let respond = |op: ProtocolOp| policy.check(Direction::ServerToClient, &LdapMessage::new(1, op));
        let missing = LdapResult {
            matched_dn: String::from("DC=example,DC=com"),
            ..LdapResult::new(
                ResultCode::NO_SUCH_OBJECT,
                "0000208D: NameErr: DSID-0310028F, problem 2001 (NO_OBJECT), data 0, best match of:\n\t'DC=example,DC=com'\n",
            )
        };
        let Verdict::Rewrite(scrubbed) = respond(ProtocolOp::SearchResultDone(missing)) else {
            panic!()
        };
        let ProtocolOp::SearchResultDone(result) = scrubbed.protocol_op else {
            panic!()
        };
        assert_eq!(result.matched_dn, "");
        assert_eq!(
            result.diagnostic_message,
            "0000208D: NameErr: DSID-0310028F, problem 2001 (NO_OBJECT), data 0"
        );
        let inside = LdapResult {
            matched_dn: String::from("OU=Sales,DC=example,DC=com"),
            ..LdapResult::new(ResultCode::NO_SUCH_OBJECT, "")
        };
        assert_eq!(respond(ProtocolOp::DelResponse(inside)), Verdict::Forward);

        // Referrals keep their URLs in the subtrees; with none left, the result is a refusal.
        let referral = |urls: &[&str]| LdapResult {
            referral: Some(urls.iter().map(|u| (*u).to_owned()).collect()),
            ..LdapResult::new(ResultCode::REFERRAL, "")
        };
        let Verdict::Rewrite(kept) = respond(ProtocolOp::ModifyResponse(referral(&[
            "ldap://a/OU=Sales,DC=example,DC=com",
            "ldap://b/DC=other,DC=com",
        ]))) else {
            panic!()
        };
        let ProtocolOp::ModifyResponse(result) = kept.protocol_op else {
            panic!()
        };
        assert_eq!(
            result.referral,
            Some(vec![String::from("ldap://a/OU=Sales,DC=example,DC=com")])
        );
        let Verdict::Rewrite(refused) = respond(ProtocolOp::ModifyResponse(referral(&["ldap://b/DC=other,DC=com"])))
        else {
            panic!()
        };
        let ProtocolOp::ModifyResponse(result) = refused.protocol_op else {
            panic!()
        };
        assert_eq!(result.result_code, ResultCode::INSUFFICIENT_ACCESS_RIGHTS);
        assert_eq!(result.referral, None);

        let reference = |uris: &[&str]| {
            ProtocolOp::SearchResultReference(SearchResultReference {
                uris: uris.iter().map(|u| (*u).to_owned()).collect(),
            })
        };
        assert_eq!(
            respond(reference(&["ldap://b/CN=Configuration,DC=example,DC=com??base"])),
            Verdict::Drop
        );
        assert_eq!(
            respond(reference(&["ldap://a/OU=West,OU=Sales,DC=example,DC=com"])),
            Verdict::Forward
        );
        assert_eq!(respond(reference(&["not a url"])), Verdict::Drop);
    }

    /// Hiding an attribute hides the attributes that hold the same links.
    #[test]
    fn linked_attributes() {
        let policy = Policy {
            hidden_attributes: vec![String::from("Member")],
            ..Policy::default()
        };
        for attribute in ["member", "memberOf;range=0-*", "TOKENGROUPS", "msds-memberOfTransitive"] {
            assert!(policy.is_hidden(attribute), "{attribute}");
        }
        // The replication metadata lists the values of `member` with everything else.
        for attribute in [
            "msDS-ReplValueMetaData",
            "msds-replvaluemetadata;binary",
            "msDS-ReplValueMetaDataExt",
        ] {
            assert!(policy.conceals(attribute), "{attribute}");
        }
        assert!(!policy.is_hidden("manager"));
        let filter = "(memberOf:1.2.840.113556.1.4.1941:=CN=Admins,DC=example,DC=com)";
        let probe = search("DC=example,DC=com", filter.parse().unwrap());
        assert_eq!(code(&policy.check(Direction::ClientToServer, &probe)), DENIED);
        let managers = Policy {
            hidden_attributes: vec![String::from("directReports")],
            ..Policy::default()
        };
        assert!(managers.is_hidden("manager") && !managers.is_hidden("member"));
    }
}
