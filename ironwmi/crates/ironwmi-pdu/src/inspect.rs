//! What a WMI call over DCOM asks, read from its request stub ([MS-WMI] 3.1.4), for a proxy or a gateway that
//! sees the calls in the clear (an RPC relay that terminates the client's association, say) and decides which
//! go through.
//!
//! The interface comes from the presentation context of the request, the operation number from its header;
//! [`WmiCall::decode`] reads the parameters that matter for a decision: the namespace of a login, the WQL text
//! of a query, the object path of a get, delete or method call, the class of an enumeration or of the object
//! put.

use ironmsrpc_core::{DecodeResult, Uuid};
use ironmsrpc_dcom::{MInterfacePointer, OrpcThis};
use ironmsrpc_ndr::{NdrDecoder, NdrSyntax, WideString};

use crate::bstr::Bstr;
use crate::constants::{IID_IWBEM_LEVEL1_LOGIN, IID_IWBEM_SERVICES};

/// A WMI call, as far as a filter needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WmiCall {
    /// `IWbemLevel1Login::NTLMLogin`: the namespace logged in to (`//./root/cimv2`).
    Login {
        namespace: String,
    },
    /// `IWbemServices::OpenNamespace`: a namespace relative to the current one.
    OpenNamespace {
        namespace: String,
    },
    /// `GetObject` (or its async form): an object path, or a class name.
    GetObject {
        path: String,
    },
    /// `PutClass`: the class written, when the object could be read.
    PutClass {
        class: Option<String>,
    },
    DeleteClass {
        class: String,
    },
    /// `CreateClassEnum`: the subclasses of `superclass` (all classes when empty).
    CreateClassEnum {
        superclass: String,
    },
    /// `PutInstance`: the class of the instance written, when the object could be read.
    PutInstance {
        class: Option<String>,
    },
    DeleteInstance {
        path: String,
    },
    CreateInstanceEnum {
        class: String,
    },
    /// `ExecQuery` and `ExecNotificationQuery` (`notification`), sync or async.
    ExecQuery {
        language: String,
        query: String,
        notification: bool,
    },
    /// `ExecMethod`: the method `method` of the object or class at `path`.
    ExecMethod {
        path: String,
        method: String,
    },
    /// Any other call (`IEnumWbemClassObject::Next`, `IWbemCallResult`, `CancelAsyncCall`, ...), which does
    /// not name a new target.
    Other {
        interface: Uuid,
        opnum: u16,
    },
}

impl WmiCall {
    /// Reads the request stub `stub` of the call `opnum` on `interface`.
    pub fn decode(interface: Uuid, opnum: u16, stub: &[u8]) -> DecodeResult<Self> {
        let other = Self::Other { interface, opnum };
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        if interface == IID_IWBEM_LEVEL1_LOGIN {
            if opnum != crate::OPNUM_NTLM_LOGIN {
                return Ok(other);
            }
            let _: OrpcThis = d.read_value()?;
            let namespace: Option<WideString> = d.read_value()?;
            return Ok(Self::Login {
                namespace: namespace.map(|n| n.0).unwrap_or_default(),
            });
        }
        if interface != IID_IWBEM_SERVICES {
            return Ok(other);
        }
        let _: OrpcThis = d.read_value()?;
        let mut text = || Bstr::read(&mut d).map(|b| b.0);
        // Each async form is the opnum after its synchronous one, with the same leading parameters.
        Ok(match opnum {
            3 => Self::OpenNamespace { namespace: text()? },
            6 | 7 => Self::GetObject { path: text()? },
            8 | 9 => Self::PutClass {
                class: object_class(&mut d),
            },
            10 | 11 => Self::DeleteClass { class: text()? },
            12 | 13 => Self::CreateClassEnum { superclass: text()? },
            14 | 15 => Self::PutInstance {
                class: object_class(&mut d),
            },
            16 | 17 => Self::DeleteInstance { path: text()? },
            18 | 19 => Self::CreateInstanceEnum { class: text()? },
            20..=23 => {
                let language = text()?;
                let query = text()?;
                Self::ExecQuery {
                    language,
                    query,
                    notification: opnum >= 22,
                }
            }
            24 | 25 => {
                let path = text()?;
                let method = text()?;
                Self::ExecMethod { path, method }
            }
            _ => other,
        })
    }

    /// Whether the call only reads: logins, gets, enumerations, data queries (event subscriptions, writes and
    /// method calls do not).
    pub fn is_read_only(&self) -> bool {
        match self {
            Self::Login { .. }
            | Self::OpenNamespace { .. }
            | Self::GetObject { .. }
            | Self::CreateClassEnum { .. }
            | Self::CreateInstanceEnum { .. }
            | Self::Other { .. } => true,
            Self::ExecQuery { notification, .. } => !notification,
            Self::PutClass { .. }
            | Self::DeleteClass { .. }
            | Self::PutInstance { .. }
            | Self::DeleteInstance { .. }
            | Self::ExecMethod { .. } => false,
        }
    }
}

/// The class of the object of a `PutClass` / `PutInstance` (an `MInterfacePointer` to an `IWbemClassObject`):
/// the class name of an instance, the name of a class.
fn object_class(d: &mut NdrDecoder<'_>) -> Option<String> {
    let pointer: Option<MInterfacePointer> = d.read_value().ok()?;
    let unit = crate::calls::class_object_from_interface(&pointer?).ok()?;
    let object = &unit.object;
    if let Some(instance) = object.as_instance() {
        return Some(instance.class_name().to_owned());
    }
    object.as_class()?.name().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use ironmsrpc_dcom::{ComVersion, OrpcThis};

    use super::*;
    use crate::constants::flags;

    fn orpc_this() -> OrpcThis {
        OrpcThis {
            version: ComVersion { major: 5, minor: 7 },
            flags: 0,
            reserved1: 0,
            cid: Uuid::new(1, 2, 3, [4; 8]),
            extensions: None,
        }
    }

    #[test]
    fn calls() {
        let this = orpc_this();
        let login = crate::ntlm_login_request(&this, "//./root/cimv2", Some("MS_409")).unwrap();
        assert_eq!(
            WmiCall::decode(IID_IWBEM_LEVEL1_LOGIN, crate::OPNUM_NTLM_LOGIN, &login).unwrap(),
            WmiCall::Login {
                namespace: "//./root/cimv2".into()
            }
        );

        let query = crate::exec_query_request(&this, "WQL", "SELECT * FROM Win32_Process", 0x30, None).unwrap();
        let call = WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_EXEC_QUERY, &query).unwrap();
        assert_eq!(
            call,
            WmiCall::ExecQuery {
                language: "WQL".into(),
                query: "SELECT * FROM Win32_Process".into(),
                notification: false
            }
        );
        assert!(call.is_read_only());
        let events = WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_EXEC_NOTIFICATION_QUERY, &query).unwrap();
        assert!(!events.is_read_only());

        let method = crate::exec_method_request(&this, "Win32_Process", "Create", 0, None, None).unwrap();
        let call = WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_EXEC_METHOD, &method).unwrap();
        assert_eq!(
            call,
            WmiCall::ExecMethod {
                path: "Win32_Process".into(),
                method: "Create".into()
            }
        );
        assert!(!call.is_read_only());

        let get = crate::get_object_request(&this, r#"Win32_Service.Name="WinRM""#, 0, None).unwrap();
        assert_eq!(
            WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_GET_OBJECT, &get).unwrap(),
            WmiCall::GetObject {
                path: r#"Win32_Service.Name="WinRM""#.into()
            }
        );
        let delete = crate::delete_instance_request(&this, r#"Win32_Environment.Name="X""#, 0, None).unwrap();
        assert!(matches!(
            WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_DELETE_INSTANCE, &delete).unwrap(),
            WmiCall::DeleteInstance { path } if path == r#"Win32_Environment.Name="X""#
        ));
        let enumeration = crate::create_instance_enum_request(&this, "Win32_Share", flags::FORWARD_ONLY, None).unwrap();
        assert_eq!(
            WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_CREATE_INSTANCE_ENUM, &enumeration).unwrap(),
            WmiCall::CreateInstanceEnum {
                class: "Win32_Share".into()
            }
        );
        assert_eq!(
            WmiCall::decode(crate::IID_IENUM_WBEM_CLASS_OBJECT, crate::OPNUM_ENUM_NEXT, &[]).unwrap(),
            WmiCall::Other {
                interface: crate::IID_IENUM_WBEM_CLASS_OBJECT,
                opnum: crate::OPNUM_ENUM_NEXT
            }
        );
        assert!(WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_EXEC_QUERY, &query[..20]).is_err());
    }
}
