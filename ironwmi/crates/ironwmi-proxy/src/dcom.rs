//! A WMI-aware filter for [ironmsrpc-proxy](ironmsrpc_proxy)'s RPC relay: it reads each WMI call over DCOM
//! ([`WmiCall`]: the login namespace, WQL text, object path and method, class) and asks a [`WmiPolicy`].
//!
//! **What it can see.** DCOM WMI clients authenticate at packet privacy, which encrypts every stub: a relay
//! that only forwards PDUs then sees the interface and opnum of each call, never its parameters. The filter
//! reads calls only when the stub is in the clear: in ironmsrpc-proxy's terminate-and-reoriginate mode (the
//! proxy authenticates the client, then calls the server on an association of its own), or on an association
//! below packet privacy. A sealed WMI call is denied by default ([`WmiFilter::allow_sealed`] changes that),
//! since a filter that cannot read a call cannot vouch for it.
//!
//! The filter reads the calls of `IWbemLevel1Login`, `IWbemServices`, `IWbemRefreshingServices`,
//! `IWbemBackupRestore(Ex)` and `IWbemObjectSink` ([`INSPECTED_INTERFACES`]): a class policy sees the classes
//! of the objects an `Indicate` delivers, events a client raises through the sink of `QueryObjectSink` or the
//! results of an asynchronous call, so a sealed `Indicate` is denied as well unless sealed calls are allowed.
//! Calls on other interfaces (activation, `IRemUnknown`, `IEnumWbemClassObject::Next`,
//! `IWbemRemoteRefresher::RemoteRefresh`, ...) name no new target and go through.
//!
//! On a signed association, a denied call also ends its connection: the client gets the fault, then the relay
//! closes the connection, since the dropped request leaves the client's and the server's sequence numbers
//! apart. The client reconnects (a new DCOM login) to go on.

use ironmsrpc_proxy::{Filter, RequestInfo, StubVisibility, Verdict};
use ironwmi_pdu::WbemContext;
use ironwmi_pdu::inspect::{INSPECTED_INTERFACES, WmiCall, call_context};
use ironwmi_tokio::wmio::{ObjectPath, path_class};

/// The decisions on WMI calls.
pub trait WmiPolicy: Send {
    /// Whether `call` goes through: `Ok(())`, or `Err(status)` for the fault the client gets (such as
    /// `ERROR_ACCESS_DENIED`, 5).
    fn call(&mut self, call: &WmiCall) -> Result<(), u32>;

    /// The same decision knowing the `IWbemContext` of the call (`None` without one), for a policy that
    /// looks at `__ProviderArchitecture` or a provider's options; by default [`WmiPolicy::call`].
    fn call_in_context(&mut self, call: &WmiCall, context: Option<&WbemContext>) -> Result<(), u32> {
        let _ = context;
        self.call(call)
    }
}

impl<F> WmiPolicy for F
where
    F: FnMut(&WmiCall) -> Result<(), u32> + Send,
{
    fn call(&mut self, call: &WmiCall) -> Result<(), u32> {
        self(call)
    }
}

/// Both policies in turn: the first refusal wins.
impl<A: WmiPolicy, B: WmiPolicy> WmiPolicy for (A, B) {
    fn call(&mut self, call: &WmiCall) -> Result<(), u32> {
        self.0.call(call)?;
        self.1.call(call)
    }

    fn call_in_context(&mut self, call: &WmiCall, context: Option<&WbemContext>) -> Result<(), u32> {
        self.0.call_in_context(call, context)?;
        self.1.call_in_context(call, context)
    }
}

/// `ERROR_ACCESS_DENIED`.
pub const ACCESS_DENIED: u32 = 5;

pub use crate::{DeniedClasses, ReadOnly};

impl WmiPolicy for DeniedClasses {
    fn call(&mut self, call: &WmiCall) -> Result<(), u32> {
        if self.classes.is_empty() {
            return Ok(());
        }
        // The name of a class may also come as its path.
        let named: Vec<String> = call
            .classes()
            .into_iter()
            .map(|class| path_class(&class).map(str::to_owned).unwrap_or(class))
            .collect();
        if let Some(class) = self.denied(&named) {
            tracing::debug!(class, "WMI call on a denied class");
            return Err(ACCESS_DENIED);
        }
        // A call on an object whose class the proxy cannot read (an object it cannot decode, a path or a query it
        // cannot parse) may be on a denied class: refused, as the filter refuses calls it cannot decode.
        let readable = match call {
            WmiCall::ExecQuery { query, .. } => ObjectPath::classes_of_query(query).is_some(),
            WmiCall::ReconnectRefresher { targets } => targets.iter().all(|target| path_class(&target.path).is_some()),
            _ => !names_a_class(call) || !named.is_empty(),
        };
        // Empty for every class, or an object without one.
        if readable
            && named
                .iter()
                .all(|class| class.is_empty() || ObjectPath::is_class_name(class))
        {
            Ok(())
        } else {
            tracing::warn!(?call, "WMI call refused: its class cannot be read");
            Err(ACCESS_DENIED)
        }
    }
}

/// Whether `call` acts on objects of a class it names: a path, or an object.
fn names_a_class(call: &WmiCall) -> bool {
    match call {
        // An empty path gets an empty class, to make a new one from.
        WmiCall::GetObject { path } => !path.trim().is_empty(),
        WmiCall::PutClass { .. }
        | WmiCall::PutInstance { .. }
        | WmiCall::DeleteInstance { .. }
        | WmiCall::ExecMethod { .. }
        | WmiCall::AddObjectToRefresher { .. }
        | WmiCall::AddTemplateToRefresher { .. } => true,
        _ => false,
    }
}

impl WmiPolicy for ReadOnly {
    fn call(&mut self, call: &WmiCall) -> Result<(), u32> {
        if call.is_read_only() {
            Ok(())
        } else {
            Err(ACCESS_DENIED)
        }
    }
}

/// An [`ironmsrpc_proxy::Filter`] that decides WMI calls with a [`WmiPolicy`].
#[derive(Debug)]
pub struct WmiFilter<P> {
    policy: P,
    allow_sealed: bool,
}

impl<P: WmiPolicy> WmiFilter<P> {
    pub fn new(policy: P) -> Self {
        Self {
            policy,
            allow_sealed: false,
        }
    }

    /// Lets sealed WMI calls through unread (a relay that forwards packet-privacy associations as they are).
    #[must_use]
    pub fn allow_sealed(mut self) -> Self {
        self.allow_sealed = true;
        self
    }

    /// The policy.
    pub fn policy(&self) -> &P {
        &self.policy
    }
}

fn is_wmi(request: &RequestInfo) -> bool {
    request
        .interface
        .is_some_and(|i| INSPECTED_INTERFACES.contains(&i.uuid))
}

impl<P: WmiPolicy> Filter for WmiFilter<P> {
    fn wants_stub(&mut self, request: &RequestInfo) -> bool {
        is_wmi(request)
    }

    fn on_request(&mut self, request: &RequestInfo, stub: Option<&[u8]>) -> Verdict {
        let Some(interface) = request.interface.filter(|_| is_wmi(request)) else {
            return Verdict::Allow;
        };
        let stub = match (stub, request.visibility) {
            (Some(stub), StubVisibility::Clear | StubVisibility::Signed) => stub,
            _ if self.allow_sealed => return Verdict::Allow,
            _ => {
                tracing::info!(
                    opnum = request.opnum,
                    "sealed WMI call denied: its parameters cannot be read"
                );
                return Verdict::deny();
            }
        };
        let decoded = WmiCall::decode(interface.uuid, request.opnum, stub)
            .and_then(|call| Ok((call, call_context(interface.uuid, request.opnum, stub)?)));
        match decoded {
            Ok((call, context)) => match self.policy.call_in_context(&call, context.as_ref()) {
                Ok(()) => Verdict::Allow,
                Err(status) => {
                    tracing::info!(?call, status, "WMI call denied");
                    Verdict::Deny(status)
                }
            },
            Err(error) => {
                tracing::info!(%error, opnum = request.opnum, "unreadable WMI call denied");
                Verdict::deny()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ironmsrpc_dcom::{ComVersion, OrpcThis};
    use ironmsrpc_pdu::{AuthLevel, SyntaxId};
    use ironwmi_pdu::{IID_IWBEM_LEVEL1_LOGIN, IID_IWBEM_REFRESHING_SERVICES, IID_IWBEM_SERVICES, Uuid};

    use super::*;

    // A write whose object the proxy could not read named no class, so a class policy let it through.
    #[test]
    fn a_write_of_an_unreadable_object_is_denied() {
        let mut policy = DeniedClasses::new(["Win32_Process"]);
        assert_eq!(policy.call(&WmiCall::PutInstance { class: None }), Err(ACCESS_DENIED));
        assert_eq!(policy.call(&WmiCall::PutClass { class: None }), Err(ACCESS_DENIED));
        // A query naming no class the proxy can read.
        assert_eq!(
            policy.call(&WmiCall::ExecQuery {
                language: "WQL".into(),
                query: "SELECT".into(),
                notification: false,
            }),
            Err(ACCESS_DENIED)
        );
        assert_eq!(policy.call(&WmiCall::GetObject { path: String::new() }), Ok(()));
        // With no class denied the proxy forwards what it cannot read.
        assert_eq!(
            DeniedClasses::default().call(&WmiCall::PutInstance { class: None }),
            Ok(())
        );
        assert_eq!(
            policy.call(&WmiCall::PutInstance {
                class: Some("Win32_Share".into())
            }),
            Ok(())
        );
    }

    #[test]
    fn a_call_whose_class_is_hidden_is_denied() {
        let mut policy = DeniedClasses::new(["Win32_Process"]);
        let query = |query: &str| WmiCall::ExecQuery {
            language: "WQL".into(),
            query: query.into(),
            notification: false,
        };
        for call in [
            query("SELECT Name,'x'FROM Win32_Process WHERE NOT x ISA 'Other'"),
            query(r#"SELECT * FROM meta_class WHERE __Class = "Win32_Process""#),
            query(r#"ASSOCIATORS OF {Win32_Process.Handle="4} WHERE ResultClass = Win32_Service"#),
            query("SELECT * FROM Win32_Process\0"),
            query("SELECT * FROM A WHERE B ISA ''"),
            // A server that takes a BSTR for a C string stops at the null character.
            WmiCall::CreateInstanceEnum {
                class: "Win32_Process\0".into(),
            },
            WmiCall::GetObject {
                path: "Win32_Process\0.Handle=\"4\"".into(),
            },
            // A class may come as its path.
            WmiCall::CreateInstanceEnum {
                class: r"\\.\root\cimv2:Win32_Process".into(),
            },
        ] {
            assert_eq!(policy.call(&call), Err(ACCESS_DENIED), "{call:?}");
        }
        for call in [
            query("SELECT * FROM Win32_Service WHERE Name = 'Win32_Process'"),
            WmiCall::GetObject {
                path: "Win32_Service.Name=\"a\0\"".into(),
            },
            WmiCall::CreateClassEnum {
                superclass: String::new(),
            },
        ] {
            assert_eq!(policy.call(&call), Ok(()), "{call:?}");
        }
    }

    fn request(interface: Uuid, opnum: u16, level: AuthLevel) -> RequestInfo {
        RequestInfo {
            call_id: 1,
            context_id: 0,
            interface: Some(SyntaxId {
                uuid: interface,
                version: 0,
            }),
            syntax: None,
            opnum,
            object: None,
            auth_level: level,
            visibility: StubVisibility::of(level),
        }
    }

    fn this() -> OrpcThis {
        OrpcThis {
            version: ComVersion { major: 5, minor: 7 },
            flags: 0,
            reserved1: 0,
            cid: Uuid::new(1, 2, 3, [4; 8]),
            extensions: None,
        }
    }

    #[test]
    fn decides_wmi_calls() {
        let mut filter = WmiFilter::new(|call: &WmiCall| match call {
            WmiCall::ExecQuery { query, .. } if query.contains("Win32_Process") => Err(ACCESS_DENIED),
            WmiCall::AddEnumToRefresher { class } if class == "Win32_Process" => Err(ACCESS_DENIED),
            call if call.is_read_only() => Ok(()),
            _ => Err(ACCESS_DENIED),
        });
        let clear = AuthLevel::CONNECT;
        let query = |wql| ironwmi_pdu::exec_query_request(&this(), "WQL", wql, 0x30, None).unwrap();
        let services = |opnum| request(IID_IWBEM_SERVICES, opnum, clear);

        let allowed = query("SELECT * FROM Win32_Service");
        assert!(filter.wants_stub(&services(ironwmi_pdu::OPNUM_EXEC_QUERY)));
        assert_eq!(
            filter.on_request(&services(ironwmi_pdu::OPNUM_EXEC_QUERY), Some(&allowed)),
            Verdict::Allow
        );
        let denied = query("SELECT * FROM Win32_Process");
        assert_eq!(
            filter.on_request(&services(ironwmi_pdu::OPNUM_EXEC_QUERY), Some(&denied)),
            Verdict::Deny(ACCESS_DENIED)
        );
        let method = ironwmi_pdu::exec_method_request(&this(), "Win32_Process", "Create", 0, None, None).unwrap();
        assert_eq!(
            filter.on_request(&services(ironwmi_pdu::OPNUM_EXEC_METHOD), Some(&method)),
            Verdict::Deny(ACCESS_DENIED)
        );
        let login = ironwmi_pdu::ntlm_login_request(&this(), "//./root/cimv2", None).unwrap();
        let login_request = request(IID_IWBEM_LEVEL1_LOGIN, ironwmi_pdu::OPNUM_NTLM_LOGIN, clear);
        assert_eq!(filter.on_request(&login_request, Some(&login)), Verdict::Allow);

        // A refresher names its targets too: the same policy applies.
        let id = ironwmi_pdu::RefresherId::new("CLIENT", 1, Uuid::new(1, 1, 1, [1; 8]));
        let refreshing = request(
            IID_IWBEM_REFRESHING_SERVICES,
            ironwmi_pdu::OPNUM_ADD_ENUM_TO_REFRESHER,
            clear,
        );
        assert!(filter.wants_stub(&refreshing));
        let add = |class| ironwmi_pdu::add_enum_to_refresher_request(&this(), &id, class, 0, None).unwrap();
        assert_eq!(
            filter.on_request(&refreshing, Some(&add("Win32_Process"))),
            Verdict::Deny(ACCESS_DENIED)
        );
        assert_eq!(
            filter.on_request(&refreshing, Some(&add("Win32_Service"))),
            Verdict::Allow
        );

        // The shared policies: denied classes in any call naming them, and reads only.
        let mut shared = WmiFilter::new((ReadOnly, DeniedClasses::new(["win32_process"])));
        assert_eq!(
            shared.on_request(&refreshing, Some(&add("Win32_Process"))),
            Verdict::Deny(ACCESS_DENIED)
        );
        assert_eq!(
            shared.on_request(&services(ironwmi_pdu::OPNUM_EXEC_QUERY), Some(&denied)),
            Verdict::Deny(ACCESS_DENIED)
        );
        let get = ironwmi_pdu::get_object_request(&this(), r#"Win32_Process.Handle="4""#, 0, None).unwrap();
        assert_eq!(
            shared.on_request(&services(ironwmi_pdu::OPNUM_GET_OBJECT), Some(&get)),
            Verdict::Deny(ACCESS_DENIED)
        );
        assert_eq!(
            shared.on_request(&services(ironwmi_pdu::OPNUM_EXEC_QUERY), Some(&allowed)),
            Verdict::Allow
        );
        let method = ironwmi_pdu::exec_method_request(&this(), "Win32_Service", "StopService", 0, None, None).unwrap();
        assert_eq!(
            shared.on_request(&services(ironwmi_pdu::OPNUM_EXEC_METHOD), Some(&method)),
            Verdict::Deny(ACCESS_DENIED)
        );

        // Indicate: the classes of the objects delivered (events raised through QueryObjectSink's sink, or
        // the results of an asynchronous call).
        let event = |class: &str| {
            use ironwmi_tokio::wmio::{ClassPart, EncodingUnit, InstanceType, ObjectBlock};
            EncodingUnit::new(ObjectBlock::instance(InstanceType::of_class(ClassPart {
                name: Some(class.into()),
                ..ClassPart::default()
            })))
        };
        let indicate = |class| {
            ironwmi_pdu::Indicate {
                objects: vec![event(class)],
            }
            .request(&this())
            .unwrap()
        };
        let sink = request(ironwmi_pdu::IID_IWBEM_OBJECT_SINK, ironwmi_pdu::OPNUM_INDICATE, clear);
        assert!(shared.wants_stub(&sink));
        assert_eq!(
            shared.on_request(&sink, Some(&indicate("Win32_Process"))),
            Verdict::Deny(ACCESS_DENIED)
        );
        assert_eq!(shared.on_request(&sink, Some(&indicate("Test_Event"))), Verdict::Allow);
        let sink_query = request(IID_IWBEM_SERVICES, ironwmi_pdu::OPNUM_QUERY_OBJECT_SINK, clear);
        let query_sink = ironwmi_pdu::query_object_sink_request(&this()).unwrap();
        assert_eq!(
            shared.on_request(&sink_query, Some(&query_sink)),
            Verdict::Deny(ACCESS_DENIED),
            "QueryObjectSink is not read-only"
        );

        // Garbage is denied; other interfaces go through unread.
        assert_eq!(
            filter.on_request(&services(ironwmi_pdu::OPNUM_EXEC_QUERY), Some(&[1, 2, 3])),
            Verdict::deny()
        );
        let other = request(Uuid::new(9, 9, 9, [9; 8]), 3, clear);
        assert!(!filter.wants_stub(&other));
        assert_eq!(filter.on_request(&other, None), Verdict::Allow);

        // Sealed: denied unless allowed explicitly.
        let sealed = request(
            IID_IWBEM_SERVICES,
            ironwmi_pdu::OPNUM_EXEC_QUERY,
            AuthLevel::PKT_PRIVACY,
        );
        assert_eq!(filter.on_request(&sealed, None), Verdict::deny());
        let mut open = WmiFilter::new(ReadOnly).allow_sealed();
        assert_eq!(open.on_request(&sealed, None), Verdict::Allow);
        assert_eq!(
            open.on_request(&services(ironwmi_pdu::OPNUM_EXEC_METHOD), Some(&method)),
            Verdict::Deny(ACCESS_DENIED)
        );
    }

    /// A policy that reads the context: method calls asking for the 32-bit provider are refused. In a pair,
    /// the context reaches it too.
    #[test]
    fn decides_on_the_context() {
        use ironwmi_pdu::ContextValue;

        struct No32BitMethods;
        impl WmiPolicy for No32BitMethods {
            fn call(&mut self, _call: &WmiCall) -> Result<(), u32> {
                unreachable!("the filter asks call_in_context")
            }
            fn call_in_context(&mut self, call: &WmiCall, context: Option<&WbemContext>) -> Result<(), u32> {
                let wow32 = context.is_some_and(|c| {
                    c.properties
                        .iter()
                        .any(|(n, v)| n == "__ProviderArchitecture" && *v == ContextValue::I4(32))
                });
                match call {
                    WmiCall::ExecMethod { .. } if wow32 => Err(ACCESS_DENIED),
                    _ => Ok(()),
                }
            }
        }
        let mut filter = WmiFilter::new((|_: &WmiCall| Ok(()), No32BitMethods));
        let exec_method = request(IID_IWBEM_SERVICES, ironwmi_pdu::OPNUM_EXEC_METHOD, AuthLevel::CONNECT);
        let wow32 = WbemContext::new(Uuid::new(5, 5, 5, [5; 8])).with("__ProviderArchitecture", ContextValue::I4(32));
        let call = |context: Option<&WbemContext>| {
            ironwmi_pdu::exec_method_request(&this(), "StdRegProv", "CreateKey", 0, None, context).unwrap()
        };
        assert_eq!(
            filter.on_request(&exec_method, Some(&call(Some(&wow32)))),
            Verdict::Deny(ACCESS_DENIED)
        );
        assert_eq!(filter.on_request(&exec_method, Some(&call(None))), Verdict::Allow);
        let query = ironwmi_pdu::exec_query_request(&this(), "WQL", "SELECT * FROM A", 0, Some(&wow32)).unwrap();
        assert_eq!(
            filter.on_request(
                &request(IID_IWBEM_SERVICES, ironwmi_pdu::OPNUM_EXEC_QUERY, AuthLevel::CONNECT),
                Some(&query)
            ),
            Verdict::Allow
        );
    }
}
