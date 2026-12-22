//! A [`Filter`] from rules, as a gateway configures one: the interfaces a client may bind and the operations
//! of each it may call, the authentication level it must use, and the DCOM classes it may activate.

use std::collections::{BTreeSet, HashMap};

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::activation::{
    ActivationRequest, OPNUM_REMOTE_ACTIVATION, OPNUM_REMOTE_CREATE_INSTANCE, OPNUM_REMOTE_GET_CLASS_OBJECT,
};
use ironmsrpc_dcom::{IACTIVATION, IOBJECT_EXPORTER, IREM_UNKNOWN, IREM_UNKNOWN2, IREMOTE_SCM_ACTIVATOR};
use ironmsrpc_pdu::{AuthLevel, SyntaxId};

use crate::filter::{BindInfo, Filter, RequestInfo, StubVisibility, Verdict};

/// The operations of an interface a client may call.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Operations {
    All,
    Only(BTreeSet<u16>),
}

impl Operations {
    fn allows(&self, opnum: u16) -> bool {
        match self {
            Self::All => true,
            Self::Only(opnums) => opnums.contains(&opnum),
        }
    }
}

/// Rules that deny what they do not allow. Give each connection its own clone: it follows the association's
/// authentication level.
///
/// - A bind or alter_context is allowed when one of the interfaces it offers is allowed (a client offers the
///   contexts it may use; calls on the others are denied), and when it authenticates at
///   [`Policy::require_auth_level`] or above.
/// - A call is allowed when its interface and operation are. Both are in the clear at every level.
/// - With [`Policy::allow_activation`], the DCOM activations (`RemoteCreateInstance`, `RemoteGetClassObject`,
///   `RemoteActivation`) are allowed only for the classes listed. The class is in the stub, so it is checked
///   only when the stub is visible: in the clear, signed, or on a re-originated association. A sealed activation
///   is denied.
///
/// Every denial returns `ERROR_ACCESS_DENIED`.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    interfaces: HashMap<SyntaxId, Operations>,
    min_auth_level: Option<AuthLevel>,
    classes: Option<BTreeSet<Uuid>>,
    denied: usize,
    /// The level the association authenticated at, from its bind: an alter_context may carry no verifier.
    association_level: Option<AuthLevel>,
}

impl Policy {
    /// A policy that allows nothing yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// Allows every operation of `interface` (its UUID and version).
    #[must_use]
    pub fn allow_interface(mut self, interface: SyntaxId) -> Self {
        self.interfaces.insert(interface, Operations::All);
        self
    }

    /// Allows `opnums` of `interface`, on top of those already allowed.
    #[must_use]
    pub fn allow_operations(mut self, interface: SyntaxId, opnums: impl IntoIterator<Item = u16>) -> Self {
        let entry = self
            .interfaces
            .entry(interface)
            .or_insert_with(|| Operations::Only(BTreeSet::new()));
        if let Operations::Only(allowed) = entry {
            allowed.extend(opnums);
        }
        self
    }

    /// Allows what DCOM itself needs: activation on the object resolver (whose classes
    /// [`Policy::allow_activation`] restricts), the pings and `ResolveOxid2` of `IObjectExporter`, and
    /// `IRemUnknown` / `IRemUnknown2` (`QueryInterface`, `AddRef`, `Release`) on the exporters. The interfaces
    /// of the objects themselves still need allowing.
    #[must_use]
    pub fn allow_dcom_runtime(self) -> Self {
        self.allow_operations(
            IREMOTE_SCM_ACTIVATOR,
            [OPNUM_REMOTE_GET_CLASS_OBJECT, OPNUM_REMOTE_CREATE_INSTANCE],
        )
        .allow_operations(IACTIVATION, [OPNUM_REMOTE_ACTIVATION])
        .allow_interface(IOBJECT_EXPORTER)
        .allow_interface(IREM_UNKNOWN)
        .allow_interface(IREM_UNKNOWN2)
    }

    /// Allows activations of `clsid` only (and of the other classes allowed this way). Without it, the
    /// activations that the interface rules allow are not looked into.
    #[must_use]
    pub fn allow_activation(mut self, clsid: Uuid) -> Self {
        self.classes.get_or_insert_with(BTreeSet::new).insert(clsid);
        self
    }

    /// Denies the associations that authenticate below `level`, or not at all, and their calls.
    #[must_use]
    pub fn require_auth_level(mut self, level: AuthLevel) -> Self {
        self.min_auth_level = Some(level);
        self
    }

    /// The number of binds and calls denied so far.
    pub fn denied(&self) -> usize {
        self.denied
    }

    fn is_activation(&self, request: &RequestInfo) -> bool {
        self.classes.is_some()
            && match request.interface {
                Some(interface) if interface == IREMOTE_SCM_ACTIVATOR => {
                    matches!(
                        request.opnum,
                        OPNUM_REMOTE_GET_CLASS_OBJECT | OPNUM_REMOTE_CREATE_INSTANCE
                    )
                }
                Some(interface) if interface == IACTIVATION => request.opnum == OPNUM_REMOTE_ACTIVATION,
                _ => false,
            }
    }

    /// The class an activation stub asks for.
    fn activated_class(request: &RequestInfo, stub: &[u8]) -> Option<Uuid> {
        let decoded = if request.interface == Some(IACTIVATION) {
            ActivationRequest::from_remote_activation_stub(stub).map(|(_, request, _)| request)
        } else {
            ActivationRequest::from_stub(stub, request.opnum).map(|(_, request)| request)
        };
        match decoded {
            Ok(activation) => Some(activation.clsid),
            Err(error) => {
                tracing::debug!(%error, "undecodable activation request");
                None
            }
        }
    }

    fn decide(&self, request: &RequestInfo, stub: Option<&[u8]>) -> bool {
        let Some(interface) = request.interface else {
            return false;
        };
        // Checked for each call too: a proxy that terminates the association asks nothing about the bind.
        if self.min_auth_level.is_some_and(|min| request.auth_level < min) {
            return false;
        }
        if !self
            .interfaces
            .get(&interface)
            .is_some_and(|operations| operations.allows(request.opnum))
        {
            return false;
        }
        if !self.is_activation(request) {
            return true;
        }
        let class = stub.and_then(|stub| Self::activated_class(request, stub));
        tracing::debug!(?class, "activation");
        class.is_some_and(|clsid| self.classes.as_ref().is_some_and(|classes| classes.contains(&clsid)))
    }
}

impl Filter for Policy {
    fn on_bind(&mut self, bind: &BindInfo) -> bool {
        let level = match bind.auth {
            Some((_, level)) => Some(level),
            None if bind.alter_context => self.association_level,
            None => None,
        };
        if !bind.alter_context {
            self.association_level = level;
        }
        let level_ok = self
            .min_auth_level
            .is_none_or(|min| level.is_some_and(|level| level >= min));
        let allowed = level_ok
            && bind
                .interfaces
                .iter()
                .any(|interface| self.interfaces.contains_key(interface));
        if !allowed {
            self.denied += 1;
            tracing::info!(interfaces = ?bind.interfaces, auth = ?bind.auth, "bind denied by the policy");
        }
        allowed
    }

    fn wants_stub(&mut self, request: &RequestInfo) -> bool {
        request.visibility != StubVisibility::Sealed && self.is_activation(request)
    }

    fn on_request(&mut self, request: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
        if self.decide(request, stub) {
            Verdict::Allow
        } else {
            self.denied += 1;
            tracing::info!(interface = ?request.interface, opnum = request.opnum, "call denied by the policy");
            Verdict::deny()
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use ironmsrpc_dcom::OrpcThis;
    use ironmsrpc_pdu::AuthType;

    use super::*;

    const ECHO: SyntaxId = SyntaxId::new(Uuid::new(0x1234_5678, 0x9abc, 0xdef0, [1, 2, 3, 4, 5, 6, 7, 8]), 1, 0);
    const ALLOWED: Uuid = Uuid::new(
        0x8bc3_f05e,
        0xd86b,
        0x11d0,
        [0xa0, 0x75, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20],
    );
    const OTHER: Uuid = Uuid::new(1, 0, 0, [0xc0, 0, 0, 0, 0, 0, 0, 0x46]);

    fn request(interface: SyntaxId, opnum: u16, visibility: StubVisibility) -> RequestInfo {
        RequestInfo {
            call_id: 1,
            context_id: 0,
            interface: Some(interface),
            syntax: None,
            opnum,
            object: None,
            auth_level: AuthLevel::PKT_INTEGRITY,
            visibility,
        }
    }

    fn bind(interfaces: Vec<SyntaxId>, auth: Option<(AuthType, AuthLevel)>) -> BindInfo {
        BindInfo {
            call_id: 1,
            alter_context: false,
            interfaces,
            auth,
        }
    }

    #[test]
    fn interfaces_and_operations() {
        let mut policy = Policy::new().allow_operations(ECHO, [0, 2]);
        assert!(policy.on_bind(&bind(vec![IOBJECT_EXPORTER, ECHO], None)));
        assert!(!policy.on_bind(&bind(vec![IOBJECT_EXPORTER], None)));
        assert_eq!(
            policy.on_request(&request(ECHO, 2, StubVisibility::Sealed), None),
            Verdict::Allow
        );
        assert_eq!(
            policy.on_request(&request(ECHO, 1, StubVisibility::Clear), None),
            Verdict::deny()
        );
        // Another version of the interface is another interface.
        let echo2 = SyntaxId::new(ECHO.uuid, 2, 0);
        assert_eq!(
            policy.on_request(&request(echo2, 0, StubVisibility::Clear), None),
            Verdict::deny()
        );
        let mut unknown_context = request(ECHO, 0, StubVisibility::Clear);
        unknown_context.interface = None;
        assert_eq!(policy.on_request(&unknown_context, None), Verdict::deny());
        assert_eq!(policy.denied(), 4);
    }

    #[test]
    fn authentication_level() {
        let mut policy = Policy::new()
            .allow_interface(ECHO)
            .require_auth_level(AuthLevel::PKT_INTEGRITY);
        assert!(!policy.on_bind(&bind(vec![ECHO], None)));
        assert!(!policy.on_bind(&bind(vec![ECHO], Some((AuthType::WINNT, AuthLevel::CONNECT)))));
        assert!(policy.on_bind(&bind(vec![ECHO], Some((AuthType::WINNT, AuthLevel::PKT_INTEGRITY)))));
        assert!(policy.on_bind(&bind(
            vec![ECHO],
            Some((AuthType::GSS_KERBEROS, AuthLevel::PKT_PRIVACY))
        )));
        // An alter_context without a verifier keeps the association's level.
        let mut alter = bind(vec![ECHO], None);
        alter.alter_context = true;
        assert!(policy.on_bind(&alter));
        assert!(!policy.on_bind(&bind(vec![ECHO], None)));
        assert!(!policy.on_bind(&alter));
    }

    #[test]
    fn activations() {
        let orpc_this = OrpcThis::new(Uuid::new(7, 0, 0, [0; 8]));
        let create = |clsid| {
            ActivationRequest::new(clsid, vec![IREM_UNKNOWN.uuid])
                .to_stub(&orpc_this, OPNUM_REMOTE_CREATE_INSTANCE)
                .unwrap()
        };
        let legacy = |clsid| {
            ActivationRequest::new(clsid, vec![IREM_UNKNOWN.uuid])
                .to_remote_activation_stub(&orpc_this, 0)
                .unwrap()
        };

        // Without allow_activation, the runtime rules allow any class without looking.
        let mut open = Policy::new().allow_dcom_runtime();
        let create_info = request(
            IREMOTE_SCM_ACTIVATOR,
            OPNUM_REMOTE_CREATE_INSTANCE,
            StubVisibility::Sealed,
        );
        assert!(!open.wants_stub(&create_info));
        assert_eq!(open.on_request(&create_info, None), Verdict::Allow);

        let mut policy = Policy::new().allow_dcom_runtime().allow_activation(ALLOWED);
        let signed = request(
            IREMOTE_SCM_ACTIVATOR,
            OPNUM_REMOTE_CREATE_INSTANCE,
            StubVisibility::Signed,
        );
        assert!(policy.wants_stub(&signed));
        assert_eq!(policy.on_request(&signed, Some(&create(ALLOWED))), Verdict::Allow);
        assert_eq!(policy.on_request(&signed, Some(&create(OTHER))), Verdict::deny());
        assert_eq!(policy.on_request(&signed, Some(&[0; 12])), Verdict::deny());
        // Sealed: the class cannot be seen, so the activation is denied.
        assert!(!policy.wants_stub(&create_info));
        assert_eq!(policy.on_request(&create_info, None), Verdict::deny());
        // IActivation::RemoteActivation.
        let legacy_info = request(IACTIVATION, OPNUM_REMOTE_ACTIVATION, StubVisibility::Clear);
        assert!(policy.wants_stub(&legacy_info));
        assert_eq!(policy.on_request(&legacy_info, Some(&legacy(ALLOWED))), Verdict::Allow);
        assert_eq!(policy.on_request(&legacy_info, Some(&legacy(OTHER))), Verdict::deny());
        // The other runtime calls are not activations.
        let ping = request(IOBJECT_EXPORTER, 1, StubVisibility::Sealed);
        assert!(!policy.wants_stub(&ping));
        assert_eq!(policy.on_request(&ping, None), Verdict::Allow);
        // RemoteGetClassObject has its own layout.
        let get_class = request(
            IREMOTE_SCM_ACTIVATOR,
            OPNUM_REMOTE_GET_CLASS_OBJECT,
            StubVisibility::Clear,
        );
        let stub = ActivationRequest::new(ALLOWED, vec![IREM_UNKNOWN.uuid])
            .to_stub(&orpc_this, OPNUM_REMOTE_GET_CLASS_OBJECT)
            .unwrap();
        assert_eq!(policy.on_request(&get_class, Some(&stub)), Verdict::Allow);
    }
}
