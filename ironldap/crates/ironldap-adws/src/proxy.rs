//! What a proxy between a client and a server lets through: requests and custom actions, by the rules of a [`Policy`].
//!
//! Only messages whose action is known go on. They are the ones of the client, but for the address of the server.

use ironldap_connector::{Direction, Policy, Verdict};
use ironldap_core::{DecodeError, DecodeResult};
use ironldap_pdu::ad::Asq;
use ironldap_pdu::controls::{SortKey, SortRequest};
use ironldap_pdu::{
    AddRequest, Change, Control, DelRequest, Filter, LdapMessage, LdapResult, ModifyDnRequest, ModifyOperation,
    ModifyRequest, PartialAttribute, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry, SearchScope,
};

use crate::AdwsResult;
use crate::actions::{
    Action, ActionError, CUSTOM_ACTIONS, ChangeOptionalFeature, ChangePassword, GetAuthorizationGroups,
    GetDirectGroups, GetDomain, GetDomainControllers, GetForest, GetGroupMembers, GetVersion, MoveOperationMasterRole,
    SetPassword, TranslateNames,
};
use crate::operations::{
    ACTION_CREATE, ACTION_DELETE, ACTION_ENUMERATE, ACTION_GET, ACTION_PULL, ACTION_PUT, ACTION_RELEASE, AD_DATA_FAULT,
    ADDRESSING_FAULT, DATA, DIRECTORY_ACCESS, ENUMERATION, LDAP_QUERY, Object, Service, value_of,
};
use crate::requests::{CreateRequest, DeleteRequest, GetRequest, PullRequest, PutRequest, Request};
use crate::shape;
use crate::soap::{AD, ADDRESSING, DirectoryError, Fault, Message, SOAP};
use crate::xml::{Element, Node};

/// The namespace of the error for an action that a service does not have.
const ADDRESSING_ERRORS: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
/// WS-Management.
const MANAGEMENT: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const MANAGEMENT_FAULT: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault";

/// What to do with a request.
#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    /// Send this envelope to the server.
    Forward(Element),
    /// Answer the client with this envelope.
    Refuse(Element),
}

/// The rules of a proxy for one session.
#[derive(Clone, Debug)]
pub struct Rules {
    policy: Policy,
    service: Service,
    to: String,
}

impl Rules {
    /// `to` is the address of `service` at the server ([`Service::address`]).
    pub fn new(policy: Policy, service: Service, to: impl Into<String>) -> Self {
        Self {
            policy,
            service,
            to: to.into(),
        }
    }

    /// There are rules on what a request names, not only on what it does.
    fn has_names(&self) -> bool {
        self.filters() || !self.policy.denied_controls.is_empty()
    }

    /// There are rules on what an answer may have.
    fn filters(&self) -> bool {
        !(self.policy.subtrees.is_empty() && self.policy.hidden_attributes.is_empty())
    }

    /// Decides on a request. An error means that the envelope has no single action, address or body: end the session.
    pub fn request(&self, envelope: Element) -> AdwsResult<Decision> {
        let mut envelope = self.readdress(envelope)?;
        let message = Message::from_element(&envelope)?;
        let shape = if self.has_names() {
            shape::check(&envelope).and_then(|()| write_filter(&mut envelope))
        } else {
            Ok(())
        };
        let refusal = match (shape, self.service) {
            (Err(error), _) => Some(not_valid(&error)),
            (Ok(()), Service::AccountManagement | Service::TopologyManagement) => self.custom_action(&message),
            _ => self.operation(&message),
        };
        Ok(match refusal {
            None => Decision::Forward(envelope),
            Some((fault, namespace, action)) => {
                let mut answer = Message::response(action, message.message_id);
                answer.body.push(fault.to_element(namespace));
                Decision::Refuse(answer.to_element())
            }
        })
    }

    /// The answer of the server without what the client may not see. An error means that the proxy cannot read it: end the
    /// session.
    pub fn answer(&self, mut envelope: Element) -> AdwsResult<Element> {
        if !self.filters() {
            return Ok(envelope);
        }
        let body = child_mut(&mut envelope, SOAP, "Body")?;
        for element in elements_mut(body) {
            if element.is(SOAP, "Fault") {
                self.clean_fault(element);
            } else if element.is(ENUMERATION, "PullResponse") {
                for items in elements_mut(element).filter(|items| items.is(ENUMERATION, "Items")) {
                    self.clean_objects(items)?;
                }
            } else if element.is(DIRECTORY_ACCESS, "BaseObjectSearchResponse") {
                for attribute in elements_mut(element).filter(|part| part.is(DIRECTORY_ACCESS, "PartialAttribute")) {
                    self.clean_attributes(attribute)?;
                }
            } else if element.namespace == CUSTOM_ACTIONS {
                self.clean_principals(element);
            }
        }
        // The object of a Get is in the body itself.
        if self.service == Service::Resource && body.elements().any(|element| element.namespace == DATA) {
            self.clean_objects(body)?;
        }
        Ok(envelope)
    }

    fn clean_objects(&self, items: &mut Element) -> DecodeResult<()> {
        let mut result = Ok(());
        items.children.retain_mut(|node| match node {
            Node::Element(object) if object.namespace == DATA => match self.clean_object(object) {
                Ok(is_visible) => is_visible,
                Err(error) => {
                    result = Err(error);
                    false
                }
            },
            _ => true,
        });
        result
    }

    /// Gives whether the client may see the object at all.
    fn clean_object(&self, object: &mut Element) -> DecodeResult<bool> {
        let name = Object::from_element(object)?.entry.object_name;
        let entry = SearchResultEntry {
            object_name: name,
            attributes: Vec::new(),
        };
        if self.see(entry).is_none() {
            return Ok(false);
        }
        self.clean_attributes(object)?;
        Ok(true)
    }

    fn clean_attributes(&self, parent: &mut Element) -> DecodeResult<()> {
        let mut kept = Vec::with_capacity(parent.children.len());
        for node in parent.children.drain(..) {
            let Node::Element(mut element) = node else {
                kept.push(node);
                continue;
            };
            if element.namespace == DATA {
                // Alone, to know which values are left of it.
                let mut alone = Element::new("", DATA, "top");
                alone.children.push(Node::Element(element.clone()));
                let mut seen = self.see(Object::from_element(&alone)?.entry);
                let Some(attribute) = seen.as_mut().and_then(|entry| entry.attributes.pop()) else {
                    continue;
                };
                let mut result = Ok(());
                element.children.retain(|node| match node {
                    Node::Element(value) => match value_of(value) {
                        Ok(value) => attribute.values.contains(&value),
                        Err(error) => {
                            result = Err(error);
                            false
                        }
                    },
                    _ => true,
                });
                result?;
            }
            kept.push(Node::Element(element));
        }
        parent.children = kept;
        Ok(())
    }

    /// What the client may see of an entry.
    fn see(&self, entry: SearchResultEntry) -> Option<SearchResultEntry> {
        let message = LdapMessage {
            message_id: 1,
            protocol_op: ProtocolOp::SearchResultEntry(entry),
            controls: Vec::new(),
        };
        let message = match self.policy.check(Direction::ServerToClient, &message) {
            Verdict::Forward => message,
            Verdict::Rewrite(message) => message,
            _ => return None,
        };
        match message.protocol_op {
            ProtocolOp::SearchResultEntry(entry) => Some(entry),
            _ => None,
        }
    }

    /// Removes the members and the groups that are elsewhere.
    fn clean_principals(&self, element: &mut Element) {
        if self.policy.subtrees.is_empty() {
            return;
        }
        element.children.retain_mut(|node| {
            let Node::Element(child) = node else {
                return true;
            };
            let dn = child.child(CUSTOM_ACTIONS, "DistinguishedName");
            if dn.is_some_and(|dn| !self.policy.in_subtrees(dn.text().trim())) {
                return false;
            }
            self.clean_principals(child);
            true
        });
    }

    /// The texts of a server can name any object, such as the nearest one that exists: only the codes of its error are left.
    fn clean_fault(&self, element: &mut Element) {
        if self.policy.subtrees.is_empty() {
            return;
        }
        for name in ["MatchedDN", "Referral", "ExtendedErrorMessage", "Error", "ShortError"] {
            let is_it = |node: &Node| matches!(node, Node::Element(child) if child.name.as_str() == name);
            element.children.retain(|node| !is_it(node));
        }
        for child in elements_mut(element) {
            self.clean_fault(child);
        }
    }

    /// Gives the envelope the address of the server. What it says must not depend on who reads it, so there is one of each.
    fn readdress(&self, mut envelope: Element) -> AdwsResult<Element> {
        single(&envelope, SOAP, "Body")?;
        single(&envelope, SOAP, "Header")?;
        let header = child_mut(&mut envelope, SOAP, "Header")?;
        single(header, ADDRESSING, "Action")?;
        single(header, ADDRESSING, "To")?;
        if header.elements().filter(|h| h.is(ADDRESSING, "MessageID")).count() > 1 {
            return Err(invalid("it has several identifiers").into());
        }
        let to = child_mut(header, ADDRESSING, "To")?;
        let mut address = to.clone();
        address.children.clear();
        *to = address.with_text(self.to.as_str());
        Ok(envelope)
    }

    fn operation(&self, message: &Message) -> Option<Refusal> {
        let service = match message.action.as_str() {
            ACTION_GET | ACTION_PUT | ACTION_DELETE => Service::Resource,
            ACTION_CREATE => Service::ResourceFactory,
            ACTION_ENUMERATE | ACTION_PULL | ACTION_RELEASE => Service::Enumeration,
            _ => return Some(no_action()),
        };
        if service != self.service {
            return Some(no_action());
        }
        if self.policy.is_empty() {
            return None;
        }
        let requests = match Request::read(message) {
            Ok(Some(request)) => ldap_requests(request),
            Ok(None) => return Some(no_action()),
            Err(error) => return Some(not_valid(&error)),
        };
        let (requests, controls) = requests;
        let error = requests
            .into_iter()
            .find_map(|request| self.refuses(request, controls.clone()))?;
        let mut fault = sender("AccessDenied", "The proxy refused the operation.");
        fault.detail = Some(error.to_detail());
        Some((fault, MANAGEMENT, MANAGEMENT_FAULT))
    }

    fn custom_action(&self, message: &Message) -> Option<Refusal> {
        // What each action does, in LDAP.
        let found = self
            .action(message, |action: GetGroupMembers| read_links(action.group, "member"))
            .or_else(|| {
                self.action(message, |action: GetDirectGroups| {
                    read_links(action.principal, "memberOf")
                })
            })
            .or_else(|| {
                self.action(message, |action: GetAuthorizationGroups| {
                    read_links(action.principal, "memberOf")
                })
            })
            .or_else(|| self.action(message, |_: TranslateNames| read_all()))
            .or_else(|| self.action(message, |_: GetDomain| read_all()))
            .or_else(|| self.action(message, |_: GetForest| read_all()))
            .or_else(|| self.action(message, |_: GetDomainControllers| read_all()))
            .or_else(|| self.action(message, |_: GetVersion| read(String::new())))
            .or_else(|| self.action(message, |action: SetPassword| write(action.account, "unicodePwd")))
            .or_else(|| self.action(message, |action: ChangePassword| write(action.account, "unicodePwd")))
            .or_else(|| {
                self.action(message, |_: MoveOperationMasterRole| {
                    write(String::new(), "fSMORoleOwner")
                })
            })
            .or_else(|| {
                self.action(message, |action: ChangeOptionalFeature| {
                    write(action.scope, "msDS-EnabledFeature")
                })
            });
        found.unwrap_or_else(|| Some(no_action()))
    }

    /// Whether `message` is refused, when it is an `A`; `None` when it is not one.
    fn action<A: Action>(&self, message: &Message, to_ldap: impl FnOnce(A) -> ProtocolOp) -> Option<Option<Refusal>> {
        if A::SERVICE != self.service || message.action != A::uri() {
            return None;
        }
        if self.policy.is_empty() {
            return Some(None);
        }
        let error = match A::from_message(message) {
            Ok(action) => self.refuses(to_ldap(action?), Vec::new()).map(ActionError::Directory),
            Err(error) => Some(ActionError::Other(error.to_string())),
        };
        Some(error.map(|error| (A::fault(&error), CUSTOM_ACTIONS, AD_DATA_FAULT)))
    }

    fn refuses(&self, protocol_op: ProtocolOp, controls: Vec<Control>) -> Option<DirectoryError> {
        // An answer does not always say of which object it is: one that is read through an attribute could be anywhere. And a
        // server goes by the GUID before a name, wherever that is.
        let is_elsewhere = controls.iter().any(Control::is::<Asq>)
            || match &protocol_op {
                ProtocolOp::SearchRequest(search) => has_guid(&search.base_object),
                ProtocolOp::ModifyRequest(modify) => has_guid(&modify.object),
                ProtocolOp::AddRequest(add) => has_guid(&add.entry),
                ProtocolOp::DelRequest(delete) => has_guid(&delete.entry),
                ProtocolOp::ModifyDnRequest(rename) => {
                    has_guid(&rename.entry) || rename.new_superior.as_deref().is_some_and(has_guid)
                }
                _ => false,
            };
        let message = LdapMessage {
            message_id: 1,
            protocol_op,
            controls,
        };
        let is_oid = |oid: &str| !oid.is_empty() && oid.chars().all(|c| c.is_ascii_digit() || c == '.');
        let verdict = if self.has_names() && !message.controls.iter().all(|control| is_oid(&control.control_type))
            || is_elsewhere && !self.policy.subtrees.is_empty()
        {
            Verdict::Drop
        } else {
            self.policy.check(Direction::ClientToServer, &message)
        };
        let result = match verdict {
            Verdict::Forward => return None,
            Verdict::Deny(result) => result,
            // Also for a control that LDAP would go without.
            _ => LdapResult::new(ResultCode::INSUFFICIENT_ACCESS_RIGHTS, "the proxy does not allow this"),
        };
        Some(DirectoryError {
            result_code: Some(result.result_code.0),
            message: result.result_code.to_string(),
            diagnostic_message: result.diagnostic_message,
            ..DirectoryError::default()
        })
    }
}

/// A fault, the namespace of its error and the action of its message.
type Refusal = (Fault, &'static str, &'static str);

fn no_action() -> Refusal {
    let fault = sender("ActionNotSupported", "The proxy does not know this action.");
    (fault, ADDRESSING_ERRORS, ADDRESSING_FAULT)
}

fn sender(subcode: &str, reason: impl Into<String>) -> Fault {
    Fault {
        code: "Sender".to_owned(),
        subcode: subcode.to_owned(),
        reason: reason.into(),
        detail: None,
    }
}

fn not_valid(error: &DecodeError) -> Refusal {
    (sender("InvalidRequest", error.to_string()), AD, AD_DATA_FAULT)
}

/// What the request does, in LDAP, and its controls. A page says nothing more than the search did, but for its controls.
fn ldap_requests(request: Request) -> (Vec<ProtocolOp>, Vec<Control>) {
    let controls = match &request {
        Request::Get(GetRequest { controls, .. })
        | Request::Put(PutRequest { controls, .. })
        | Request::Create(CreateRequest { controls, .. })
        | Request::Delete(DeleteRequest { controls, .. })
        | Request::Pull(PullRequest { controls, .. }) => controls.clone(),
        Request::Enumerate(request) => {
            let key = request.sort.iter().map(|(name, _)| SortKey::new(name.as_str()));
            let keys: Vec<_> = key.collect();
            // One without an identifier is refused.
            let sort = (!keys.is_empty()).then(|| {
                Control::from_value(&SortRequest { keys }, false).unwrap_or_else(|_| Control::new("", true, None))
            });
            sort.into_iter().collect()
        }
        Request::Release(_) => Vec::new(),
    };
    let requests = match request {
        Request::Get(request) => vec![read(request.object)],
        Request::Put(request) => {
            let rename = request.name.map(|name| {
                ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                    entry: request.object.clone(),
                    new_rdn: name.rdn,
                    delete_old_rdn: true,
                    new_superior: name.parent,
                })
            });
            // One that changes nothing is still a change.
            let modify =
                (rename.is_none() || !request.changes.is_empty()).then_some(ProtocolOp::ModifyRequest(ModifyRequest {
                    object: request.object,
                    changes: request.changes,
                }));
            modify.into_iter().chain(rename).collect()
        }
        Request::Create(request) => vec![ProtocolOp::AddRequest(AddRequest {
            entry: format!("{},{}", request.rdn, request.parent),
            attributes: request.attributes,
        })],
        Request::Delete(request) => vec![ProtocolOp::DelRequest(DelRequest { entry: request.object })],
        Request::Enumerate(request) => {
            let base = request.base.clone().unwrap_or_default();
            vec![ProtocolOp::SearchRequest(request.to_search(&base))]
        }
        Request::Pull(_) => vec![read(String::new())],
        Request::Release(_) => Vec::new(),
    };
    (requests, controls)
}

/// The groups or the members of an object, with what the answer says of each.
fn read_links(object: String, links: &str) -> ProtocolOp {
    let names = [
        links,
        "name",
        "objectClass",
        "objectGUID",
        "objectSid",
        "sAMAccountName",
        "groupType",
    ];
    let filter = Filter::And(names.into_iter().map(|name| Filter::Present(name.to_owned())).collect());
    ProtocolOp::SearchRequest(SearchRequest::new(object, SearchScope::BaseObject, filter))
}

/// What can say anything of any part of the directory: `anr` is refused as soon as an attribute is hidden.
fn read_all() -> ProtocolOp {
    let filter = Filter::Present("anr".to_owned());
    ProtocolOp::SearchRequest(SearchRequest::new("", SearchScope::WholeSubtree, filter))
}

/// Whether a name has the end of a GUID or of a SID in it, as in `<GUID=...>;CN=a`.
fn has_guid(name: &str) -> bool {
    name.split('>').skip(1).any(|rest| rest.trim_start().starts_with(';'))
}

/// Writes the filter of a search as the proxy has read it.
fn write_filter(envelope: &mut Element) -> DecodeResult<()> {
    let body = child_mut(envelope, SOAP, "Body")?;
    let Ok(search) = child_mut(body, ENUMERATION, "Enumerate") else {
        return Ok(());
    };
    let Ok(filter) = child_mut(search, ENUMERATION, "Filter") else {
        return Ok(());
    };
    let text = child_mut(child_mut(filter, LDAP_QUERY, "LdapQuery")?, LDAP_QUERY, "Filter")?;
    let filter = Filter::parse(text.text().trim()).map_err(|error| invalid(error.to_string()))?;
    text.children.clear();
    *text = text.clone().with_text(filter.to_string());
    Ok(())
}

fn read(object: String) -> ProtocolOp {
    let filter = Filter::Present("objectClass".to_owned());
    ProtocolOp::SearchRequest(SearchRequest::new(object, SearchScope::BaseObject, filter))
}

fn write(object: String, attribute: &str) -> ProtocolOp {
    let value = PartialAttribute::new(attribute, Vec::<Vec<u8>>::new());
    ProtocolOp::ModifyRequest(ModifyRequest {
        object,
        changes: vec![Change::new(ModifyOperation::Replace, value)],
    })
}

fn single(parent: &Element, namespace: &str, name: &str) -> DecodeResult<()> {
    match parent.elements().filter(|child| child.is(namespace, name)).count() {
        1 => Ok(()),
        _ => Err(invalid(format!("it has not one {name}"))),
    }
}

fn elements_mut(parent: &mut Element) -> impl Iterator<Item = &mut Element> {
    parent.children.iter_mut().filter_map(|node| match node {
        Node::Element(element) => Some(element),
        _ => None,
    })
}

fn child_mut<'a>(parent: &'a mut Element, namespace: &str, name: &str) -> DecodeResult<&'a mut Element> {
    elements_mut(parent)
        .find(|child| child.is(namespace, name))
        .ok_or_else(|| invalid(format!("it has no {name}")))
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("ADWS envelope", "message", reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdwsError, operations};

    const TO: &str = "net.tcp://dc.example.com:9389/x";
    const DN: &str = "CN=a,DC=example,DC=com";

    fn read_only() -> Policy {
        Policy {
            read_only: true,
            ..Policy::default()
        }
    }

    fn decide(policy: &Policy, service: Service, message: &Message) -> Decision {
        let rules = Rules::new(policy.clone(), service, "net.tcp://real:9389/x");
        rules.request(message.to_element()).unwrap()
    }

    fn subcode(decision: Decision) -> Option<String> {
        match decision {
            Decision::Forward(_) => None,
            Decision::Refuse(answer) => {
                let answer = Message::from_element(&answer).unwrap();
                assert_eq!(answer.relates_to.as_deref(), Some("1"));
                let Err(AdwsError::Fault(fault)) = answer.check() else {
                    panic!("no fault");
                };
                Some(fault.subcode)
            }
        }
    }

    fn action<A: Action + Default>() -> (Service, Message) {
        (A::SERVICE, A::default().to_message(TO, "1", 389))
    }

    #[test]
    fn only_the_address_changes() {
        let mut message = operations::get(TO, "1", 389, DN, &[], &[]).unwrap();
        message
            .headers
            .push(Element::new("x", "urn:x", "Other").with_text("kept"));
        let Decision::Forward(envelope) = decide(&read_only(), Service::Resource, &message) else {
            panic!("refused");
        };
        message.to = "net.tcp://real:9389/x".to_owned();
        assert_eq!(envelope, message.to_element());
    }

    #[test]
    fn changes_are_refused_when_reading_only() {
        let changes = [
            action::<SetPassword>(),
            action::<ChangePassword>(),
            action::<MoveOperationMasterRole>(),
            action::<ChangeOptionalFeature>(),
            (Service::Resource, operations::delete(TO, "1", 389, DN, &[])),
        ];
        for (service, message) in changes {
            assert_eq!(subcode(decide(&Policy::default(), service, &message)), None);
            assert!(
                subcode(decide(&read_only(), service, &message)).is_some(),
                "{message:?}"
            );
        }
        let reads = [
            action::<GetGroupMembers>(),
            action::<GetDirectGroups>(),
            action::<GetAuthorizationGroups>(),
            action::<GetDomain>(),
            action::<GetForest>(),
            action::<GetVersion>(),
            action::<GetDomainControllers>(),
        ];
        for (service, message) in reads {
            assert_eq!(subcode(decide(&read_only(), service, &message)), None, "{message:?}");
        }
    }

    #[test]
    fn unknown_actions_are_always_refused() {
        let unknown = Message::request("urn:unknown", TO, "1");
        let (_, elsewhere) = action::<SetPassword>();
        for policy in [Policy::default(), read_only()] {
            for service in [
                Service::Resource,
                Service::ResourceFactory,
                Service::Enumeration,
                Service::AccountManagement,
                Service::TopologyManagement,
            ] {
                let refusal = subcode(decide(&policy, service, &unknown));
                assert_eq!(refusal.as_deref(), Some("ActionNotSupported"));
            }
            let refusal = subcode(decide(&policy, Service::TopologyManagement, &elsewhere));
            assert_eq!(refusal.as_deref(), Some("ActionNotSupported"));
        }
    }

    #[test]
    fn an_envelope_says_one_thing() {
        let rules = Rules::new(Policy::default(), Service::Resource, TO);
        let get = operations::get(TO, "1", 389, DN, &[], &[]).unwrap().to_element();
        let delete = operations::delete(TO, "1", 389, DN, &[]).to_element();

        let mut two_headers = get.clone();
        two_headers.children.extend(delete.children.iter().cloned());
        rules.request(two_headers).unwrap_err();

        let mut two_actions = get.clone();
        let action = delete
            .child(SOAP, "Header")
            .unwrap()
            .child(ADDRESSING, "Action")
            .unwrap();
        let header = child_mut(&mut two_actions, SOAP, "Header").unwrap();
        header.children.push(Node::Element(action.clone()));
        rules.request(two_actions).unwrap_err();
        rules.request(get).unwrap();
    }

    /// Only `OU=Sales`, without `member` and the back links.
    fn sales() -> Policy {
        Policy {
            subtrees: vec![SALES.to_owned()],
            hidden_attributes: vec!["member".to_owned()],
            denied_controls: vec!["1.2.3".to_owned()],
            ..Policy::default()
        }
    }

    const SALES: &str = "OU=Sales,DC=example,DC=com";

    #[test]
    fn requests_name_only_what_they_may() {
        let get = |dn: &str, controls: &[Control]| {
            let names = ["cn".to_owned()];
            let message = operations::get(TO, "1", 389, dn, &names, controls).unwrap();
            subcode(decide(&sales(), Service::Resource, &message))
        };
        let denied = Some("AccessDenied".to_owned());
        assert_eq!(get("", &[]), None);
        assert_eq!(get(SALES, &[]), None);
        assert_eq!(get(SALES, &[Control::new("1.2.4", false, None)]), None);
        assert_eq!(get(SALES, &[Control::new("1.2.3", false, None)]), denied);
        assert_eq!(get(SALES, &[Control::new(" 1.2.3", false, None)]), denied);
        assert_eq!(get(DN, &[]), denied);
        assert_eq!(get("03020100-0504-0706-0809-0a0b0c0d0e0f", &[]), denied);
        assert_eq!(get(&format!("<GUID=03020100050407060809>;{SALES}"), &[]), denied);
        assert_eq!(get(&format!("CN=a,<GUID=03020100050407060809> ;{SALES}"), &[]), denied);

        let create = |entry: &str| {
            let request = AddRequest {
                entry: entry.to_owned(),
                attributes: vec![PartialAttribute::new("objectClass", ["group"])],
            };
            let message = operations::create(TO, "1", 389, &request, &[]).unwrap();
            subcode(decide(&sales(), Service::ResourceFactory, &message))
        };
        assert_eq!(create(&format!("CN=a,{SALES}")), None);
        assert_eq!(create(DN), denied);
        assert_eq!(create(&format!("CN=a,<GUID=03020100050407060809>;{SALES}")), denied);

        for (service, message) in [
            action::<GetGroupMembers>(),
            action::<TranslateNames>(),
            action::<GetDomain>(),
            action::<GetForest>(),
            action::<GetDomainControllers>(),
            action::<MoveOperationMasterRole>(),
        ] {
            assert!(subcode(decide(&sales(), service, &message)).is_some(), "{message:?}");
        }
        let (service, message) = action::<GetVersion>();
        assert_eq!(subcode(decide(&sales(), service, &message)), None);
    }

    #[test]
    fn a_request_has_one_meaning() {
        let request = SearchRequest::new(
            SALES,
            SearchScope::WholeSubtree,
            Filter::parse("(&(cn=a)(objectClass=*))").unwrap(),
        );
        let message = operations::enumerate(TO, "1", 389, &request, Some(("cn", true))).unwrap();
        let decide = |message: &Message| subcode(decide(&sales(), Service::Enumeration, message));
        let invalid = Some("InvalidRequest".to_owned());
        assert_eq!(decide(&message), None);

        let mut two = message.clone();
        two.body.push(message.body[0].clone());
        assert_eq!(decide(&two), invalid);

        let mut two = message.clone();
        let filter = message.body[0].child(ENUMERATION, "Filter").unwrap().clone();
        two.body[0].children.push(Node::Element(filter));
        assert_eq!(decide(&two), invalid);

        let mut two = message.clone();
        two.headers.push(message.headers[0].clone());
        assert_eq!(decide(&two), invalid);

        let mut other = message.clone();
        other.body[0]
            .children
            .push(Node::Element(Element::new("x", "urn:x", "Other")));
        assert_eq!(decide(&other), invalid);

        let mut prefix = message;
        prefix.body[0] = prefix.body[0].clone().with_declaration("addata", AD);
        assert_eq!(decide(&prefix), invalid);

        let by_hidden = SearchRequest::new(SALES, SearchScope::WholeSubtree, Filter::parse("(member=*)").unwrap());
        let by_hidden = operations::enumerate(TO, "1", 389, &by_hidden, None).unwrap();
        assert_eq!(decide(&by_hidden).as_deref(), Some("AccessDenied"));
        let sorted = operations::enumerate(TO, "1", 389, &request, Some(("memberOf", true))).unwrap();
        assert_eq!(decide(&sorted).as_deref(), Some("AccessDenied"));
    }
}
