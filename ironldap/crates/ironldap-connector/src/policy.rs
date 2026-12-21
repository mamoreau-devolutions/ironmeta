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
use ironldap_pdu::controls::SortRequest;
use ironldap_pdu::extended::{
    BatchResponse, LDAP_SERVER_BATCH_REQUEST_OID, LDAP_TTL_REFRESH_OID, START_TLS_OID, WHO_AM_I_OID,
    decode_batch_request, decode_ttl_refresh_request,
};
use ironldap_pdu::{
    Control, ExtendedRequest, ExtendedResponse, Filter, LdapMessage, LdapResult, ProtocolOp, ResultCode, SearchScope,
    find_control,
};

use crate::relay::{Direction, MessageFilter, Verdict};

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
    /// there (or read the rootDSE); entries elsewhere are removed from the results. A DN the proxy cannot place
    /// (`<GUID=…>`, `<SID=…>`) is refused.
    pub subtrees: Vec<String>,
    /// Attributes hidden from the client: removed from entries, and refused in filters, compares, writes, sort
    /// keys and attribute scoped queries. While attributes are hidden, requests may not name attributes by OID,
    /// use `anr`, or use an extensible match without an attribute ([`Policy::conceals`]).
    pub hidden_attributes: Vec<String>,
    /// Controls refused, by OID: a request with one of them critical is refused, a non-critical one is removed.
    pub denied_controls: Vec<String>,
}

impl MessageFilter for Policy {
    fn filter(&mut self, direction: Direction, message: &LdapMessage) -> Verdict {
        self.check(direction, message)
    }
}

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
        if !self.subtrees.is_empty() && !dns.iter().all(|dn| self.in_subtrees(dn)) {
            return refused("the proxy does not allow this part of the directory");
        }
        // Controls that name attributes: a sort (with a virtual list view, a sort on a hidden attribute finds its
        // values) and an attribute scoped query (which reads the entries a hidden DN-valued attribute names).
        let sort = find_control::<SortRequest>(&message.controls);
        let asq = find_control::<Asq>(&message.controls);
        let (Ok(sort), Ok(asq)) = (sort, asq) else {
            return refused("the proxy cannot read a control of this request");
        };
        attributes.extend(
            sort.iter()
                .flat_map(|sort| sort.keys.iter().map(|k| k.attribute_type.as_str())),
        );
        attributes.extend(asq.as_ref().map(|asq| asq.source_attribute.as_str()));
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
            ProtocolOp::ExtendedResponse(response)
                if response.response_name.as_deref() == Some(LDAP_SERVER_BATCH_REQUEST_OID) =>
            {
                return self.batch_response(message, response);
            }
            _ => return Verdict::Forward,
        };
        if !self.subtrees.is_empty() && !entry.object_name.is_empty() && !self.in_subtrees(&entry.object_name) {
            return Verdict::Drop;
        }
        if !entry.attributes.iter().any(|a| self.is_hidden(&a.attr_type)) {
            return Verdict::Forward;
        }
        let mut rewritten = message.clone();
        if let ProtocolOp::SearchResultEntry(entry) = &mut rewritten.protocol_op {
            entry.attributes.retain(|a| !self.is_hidden(&a.attr_type));
        }
        Verdict::Rewrite(rewritten)
    }

    /// Filters the entries of a batch response as those of a search; a response the proxy cannot read is
    /// replaced by an error, so that nothing passes unfiltered.
    fn batch_response(&self, message: &LdapMessage, response: &ExtendedResponse) -> Verdict {
        if response.response_value.is_none() {
            return Verdict::Forward;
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
        if !changed {
            return Verdict::Forward;
        }
        let Ok(value) = (BatchResponse { messages }).encode_value() else {
            return unreadable();
        };
        let mut rewritten = message.clone();
        if let ProtocolOp::ExtendedResponse(response) = &mut rewritten.protocol_op {
            response.response_value = Some(value);
        }
        Verdict::Rewrite(rewritten)
    }

    /// `true` when a request may not name `attribute`: a hidden attribute or, while attributes are hidden, one
    /// the proxy cannot tell apart from them. Active Directory takes an attribute by its OID (`2.5.4.20` or
    /// `OID.2.5.4.20` for `telephoneNumber`), and `anr` matches the attributes the schema marks for ambiguous name
    /// resolution, so both are refused; so is an extensible match without an attribute (named `""` here), which
    /// would match every attribute.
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
            || name.is_empty()
            || name.eq_ignore_ascii_case("anr")
            || oid.starts_with(|c: char| c.is_ascii_digit())
    }

    /// `true` when `attribute` (with or without options such as `;range=0-1499`) is hidden.
    pub fn is_hidden(&self, attribute: &str) -> bool {
        let name = attribute.split(';').next().unwrap_or_default();
        self.hidden_attributes
            .iter()
            .any(|hidden| hidden.eq_ignore_ascii_case(name))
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
        let dn = normalize(dn);
        self.subtrees.iter().any(|subtree| {
            let subtree = normalize(subtree);
            dn == subtree || dn.ends_with(&format!(",{subtree}"))
        })
    }
}

/// A DN in lowercase, without the spaces around its separators, for comparisons.
fn normalize(dn: &str) -> String {
    dn.split(',')
        .map(|rdn| {
            rdn.split('=')
                .map(str::trim)
                .collect::<Vec<_>>()
                .join("=")
                .to_lowercase()
        })
        .collect::<Vec<_>>()
        .join(",")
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

    fn request(op: ProtocolOp) -> LdapMessage {
        LdapMessage::new(1, op)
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
        let mut unreadable = response(Vec::new());
        if let ProtocolOp::ExtendedResponse(response) = &mut unreadable.protocol_op {
            response.response_value = Some(vec![0x04, 0x01]);
        }
        assert_eq!(
            code(&policy.check(Direction::ServerToClient, &unreadable)),
            Some(ResultCode::OPERATIONS_ERROR)
        );
    }
}
