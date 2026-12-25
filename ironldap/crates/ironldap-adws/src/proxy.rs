//! What a proxy between a client and a server lets through: requests and custom actions, by the rules of a [`Policy`].
//!
//! Only messages whose action is known go on. They are the ones of the client, but for the address of the server.

use ironldap_connector::{Direction, Policy, Verdict};
use ironldap_core::{DecodeError, DecodeResult};
use ironldap_pdu::{
    AddRequest, Change, DelRequest, Filter, LdapMessage, LdapResult, ModifyDnRequest, ModifyOperation, ModifyRequest,
    PartialAttribute, ProtocolOp, ResultCode, SearchRequest, SearchScope,
};

use crate::actions::{
    Action, ActionError, CUSTOM_ACTIONS, ChangeOptionalFeature, ChangePassword, GetAuthorizationGroups,
    GetDirectGroups, GetDomain, GetDomainControllers, GetForest, GetGroupMembers, GetVersion, MoveOperationMasterRole,
    SetPassword, TranslateNames,
};
use crate::operations::{
    ACTION_CREATE, ACTION_DELETE, ACTION_ENUMERATE, ACTION_GET, ACTION_PULL, ACTION_PUT, ACTION_RELEASE, AD_DATA_FAULT,
    ADDRESSING_FAULT, Service,
};
use crate::requests::Request;
use crate::soap::{AD, ADDRESSING, DirectoryError, Fault, Message, SOAP};
use crate::xml::{Element, Node};
use crate::{AdwsError, AdwsResult};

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
    ///
    /// The policy may be read-only and deny operations. One with rules on names, attributes or controls is refused: they are
    /// not applied to these messages.
    pub fn new(policy: Policy, service: Service, to: impl Into<String>) -> AdwsResult<Self> {
        Self::check(&policy)?;
        Ok(Self {
            policy,
            service,
            to: to.into(),
        })
    }

    /// Fails for a policy with rules that [`Rules`] does not have.
    pub fn check(policy: &Policy) -> AdwsResult<()> {
        if policy.subtrees.is_empty() && policy.hidden_attributes.is_empty() && policy.denied_controls.is_empty() {
            Ok(())
        } else {
            Err(AdwsError::protocol(
                "the proxy has no rules on names, attributes and controls for the web services",
            ))
        }
    }

    /// Decides on a request. An error means that the envelope has no single action, address or body: end the session.
    pub fn request(&self, envelope: Element) -> AdwsResult<Decision> {
        let envelope = self.readdress(envelope)?;
        let message = Message::from_element(&envelope)?;
        let refusal = match self.service {
            Service::AccountManagement | Service::TopologyManagement => self.custom_action(&message),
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
            Err(error) => {
                let fault = sender("InvalidRequest", error.to_string());
                return Some((fault, AD, AD_DATA_FAULT));
            }
        };
        let error = requests.into_iter().find_map(|request| self.refuses(request))?;
        let mut fault = sender("AccessDenied", "The proxy refused the operation.");
        fault.detail = Some(error.to_detail());
        Some((fault, MANAGEMENT, MANAGEMENT_FAULT))
    }

    fn custom_action(&self, message: &Message) -> Option<Refusal> {
        // What each action does, in LDAP.
        let found = self
            .action(message, |action: GetGroupMembers| read(action.group))
            .or_else(|| self.action(message, |action: GetDirectGroups| read(action.principal)))
            .or_else(|| self.action(message, |action: GetAuthorizationGroups| read(action.principal)))
            .or_else(|| self.action(message, |_: TranslateNames| read(String::new())))
            .or_else(|| self.action(message, |_: GetDomain| read(String::new())))
            .or_else(|| self.action(message, |_: GetForest| read(String::new())))
            .or_else(|| self.action(message, |_: GetDomainControllers| read(String::new())))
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
            Ok(action) => self.refuses(to_ldap(action?)).map(ActionError::Directory),
            Err(error) => Some(ActionError::Other(error.to_string())),
        };
        Some(error.map(|error| (A::fault(&error), CUSTOM_ACTIONS, AD_DATA_FAULT)))
    }

    fn refuses(&self, protocol_op: ProtocolOp) -> Option<DirectoryError> {
        let message = LdapMessage {
            message_id: 1,
            protocol_op,
            controls: Vec::new(),
        };
        let result = match self.policy.check(Direction::ClientToServer, &message) {
            Verdict::Forward => return None,
            Verdict::Deny(result) => result,
            // It cannot be told to the server.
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

/// What the request does, in LDAP. A page or the end of a search says nothing more than the search did.
fn ldap_requests(request: Request) -> Vec<ProtocolOp> {
    match request {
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
        Request::Pull(_) | Request::Release(_) => Vec::new(),
    }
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

fn child_mut<'a>(parent: &'a mut Element, namespace: &str, name: &str) -> DecodeResult<&'a mut Element> {
    let mut children = parent.children.iter_mut().filter_map(|node| match node {
        Node::Element(element) => Some(element),
        _ => None,
    });
    children
        .find(|child| child.is(namespace, name))
        .ok_or_else(|| invalid(format!("it has no {name}")))
}

fn invalid(reason: impl Into<String>) -> DecodeError {
    DecodeError::invalid_field("ADWS envelope", "message", reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operations;

    const TO: &str = "net.tcp://dc.example.com:9389/x";
    const DN: &str = "CN=a,DC=example,DC=com";

    fn read_only() -> Policy {
        Policy {
            read_only: true,
            ..Policy::default()
        }
    }

    fn decide(policy: &Policy, service: Service, message: &Message) -> Decision {
        let rules = Rules::new(policy.clone(), service, "net.tcp://real:9389/x").unwrap();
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
        let rules = Rules::new(Policy::default(), Service::Resource, TO).unwrap();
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

    #[test]
    fn rules_that_are_not_applied_are_refused() {
        let policy = Policy {
            subtrees: vec![DN.to_owned()],
            ..Policy::default()
        };
        Rules::new(policy, Service::Resource, TO).unwrap_err();
    }
}
