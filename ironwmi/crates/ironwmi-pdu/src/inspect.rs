//! What a WMI call over DCOM asks, read from its request stub ([MS-WMI] 3.1.4), for a proxy or a gateway that
//! sees the calls in the clear (an RPC relay that terminates the client's association, say) and decides which
//! go through.
//!
//! The interface comes from the presentation context of the request, the operation number from its header;
//! [`WmiCall::decode`] reads the parameters that matter for a decision: the namespace of a login, the WQL text
//! of a query, the object path of a get, delete or method call and the input parameters of the latter, the class of an enumeration or of the object
//! put, and what a refresher adds (`IWbemRefreshingServices`): an object path, the class of a template, the
//! class of an enumeration. `IWbemBackupRestore(Ex)` calls are read too: a backup writes a file on the server,
//! a restore replaces the repository, a pause stops it, so none is read-only. `IWbemObjectSink::Indicate` gives
//! the classes of the objects delivered: the events a client raises through the sink of `QueryObjectSink`, or
//! the results a server delivers to a client's sink.
//!
//! [`call_context`] reads the `IWbemContext` a call carries (`__ProviderArchitecture`, a provider's options),
//! for a filter that decides on it too.

use ironmsrpc_core::{DecodeResult, Uuid};
use ironmsrpc_dcom::{MInterfacePointer, OrpcThis};
use ironmsrpc_ndr::{NdrDecoder, NdrSyntax, WideString};
use ironwmi_wmio::CimValue;

use crate::bstr::Bstr;
use crate::constants::{
    IID_IWBEM_BACKUP_RESTORE, IID_IWBEM_BACKUP_RESTORE_EX, IID_IWBEM_LEVEL1_LOGIN, IID_IWBEM_OBJECT_SINK,
    IID_IWBEM_REFRESHING_SERVICES, IID_IWBEM_SERVICES, OPNUM_BACKUP, OPNUM_INDICATE, OPNUM_PAUSE, OPNUM_RESTORE,
    OPNUM_RESUME,
};
use crate::context::WbemContext;
use crate::refresher::{RECONNECT_TYPE_ENUM, ReconnectInfo, RefresherId};

/// An input parameter of [`WmiCall::ExecMethod`]. Its debug text has no value, which may be a password.
#[derive(Clone, PartialEq)]
pub struct MethodArgument {
    pub name: String,
    pub value: CimValue,
}

impl core::fmt::Debug for MethodArgument {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MethodArgument")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A WMI call, as far as a filter needs it.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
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
        /// The input parameters that have a value, as the client gives them: the names in the case that it uses, and the
        /// types that it says. `None` when they could not be read.
        arguments: Option<Vec<MethodArgument>>,
    },
    /// `IWbemRefreshingServices::AddObjectToRefresher`: the instance at `path`.
    AddObjectToRefresher {
        path: String,
    },
    /// `IWbemRefreshingServices::AddObjectToRefresherByTemplate`: the class of the template, when it could be
    /// read.
    AddTemplateToRefresher {
        class: Option<String>,
    },
    /// `IWbemRefreshingServices::AddEnumToRefresher`: all the instances of `class`.
    AddEnumToRefresher {
        class: String,
    },
    /// `IWbemRefreshingServices::ReconnectRemoteRefresher`: object paths (`enumeration` false) and classes
    /// (`enumeration` true) added back.
    ReconnectRefresher {
        targets: Vec<RefreshTarget>,
    },
    /// `IWbemServices::QueryObjectSink`: a sink of the server, through which the client raises events.
    QueryObjectSink,
    /// `IWbemBackupRestore::Backup`: the CIM database to `file` on the server.
    Backup {
        file: String,
    },
    /// `IWbemBackupRestore::Restore`: the CIM database replaced from `file`.
    Restore {
        file: String,
    },
    /// `IWbemBackupRestoreEx::Pause` (`true`) or `Resume` (`false`).
    PauseServer {
        pause: bool,
    },
    /// `IWbemObjectSink::Indicate`: the classes of the objects delivered, each once. It counts as read-only:
    /// what makes a client able to raise events, `QueryObjectSink`, does not, and an asynchronous call's
    /// results come to a client's sink this way.
    Indicate {
        classes: Vec<String>,
    },
    /// Any other call (`IEnumWbemClassObject::Next`, `IWbemCallResult`, `CancelAsyncCall`,
    /// `IWbemRemoteRefresher::RemoteRefresh`, ...), which does not name a new target.
    Other {
        interface: Uuid,
        opnum: u16,
    },
}

/// The `IWbemContext` of the call `opnum` on `interface` (request stub `stub`): `None` for a call without
/// one, or of an operation that takes none. Read for `NTLMLogin`, the `IWbemServices` operations
/// [`WmiCall::decode`] reads (sync and async; not `QueryObjectSink`, which takes none) and the
/// `IWbemRefreshingServices` additions; a context that is not a context buffer is an error.
pub fn call_context(interface: Uuid, opnum: u16, stub: &[u8]) -> DecodeResult<Option<WbemContext>> {
    use crate::{OPNUM_ADD_ENUM_TO_REFRESHER, OPNUM_ADD_OBJECT_BY_TEMPLATE, OPNUM_ADD_OBJECT_TO_REFRESHER};

    let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
    // The parameters before lFlags and pCtx.
    let leading = |d: &mut NdrDecoder<'_>| -> DecodeResult<bool> {
        if interface == IID_IWBEM_LEVEL1_LOGIN {
            if opnum != crate::OPNUM_NTLM_LOGIN {
                return Ok(false);
            }
            let _: OrpcThis = d.read_value()?;
            let _network_resource: Option<WideString> = d.read_value()?;
            let _locale: Option<WideString> = d.read_value()?;
            return Ok(true);
        }
        if interface == IID_IWBEM_REFRESHING_SERVICES {
            if ![
                OPNUM_ADD_OBJECT_TO_REFRESHER,
                OPNUM_ADD_OBJECT_BY_TEMPLATE,
                OPNUM_ADD_ENUM_TO_REFRESHER,
            ]
            .contains(&opnum)
            {
                return Ok(false);
            }
            let _: OrpcThis = d.read_value()?;
            let _: RefresherId = d.read_value()?;
            if opnum == OPNUM_ADD_OBJECT_BY_TEMPLATE {
                let _template: Option<MInterfacePointer> = d.read_value()?;
            } else {
                let _target: WideString = d.read_value()?;
            }
            return Ok(true);
        }
        if interface != IID_IWBEM_SERVICES {
            return Ok(false);
        }
        let strings = match opnum {
            3 | 6 | 7 | 10..=13 | 16..=19 => 1,
            20..=25 => 2,
            8 | 9 | 14 | 15 => 0,
            _ => return Ok(false),
        };
        let _: OrpcThis = d.read_value()?;
        if strings == 0 {
            let _object: Option<MInterfacePointer> = d.read_value()?;
        }
        for _ in 0..strings {
            Bstr::read(d)?;
        }
        Ok(true)
    };
    if !leading(&mut d)? {
        return Ok(None);
    }
    let _flags = d.read_i32()?;
    let context: Option<MInterfacePointer> = d.read_value()?;
    context.as_ref().map(WbemContext::from_interface).transpose()
}

/// One target of [`WmiCall::ReconnectRefresher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTarget {
    /// The class of an enumeration (`true`), the path of an object (`false`).
    pub enumeration: bool,
    pub path: String,
}

/// The interfaces whose calls name targets: those [`WmiCall::decode`] reads.
pub const INSPECTED_INTERFACES: [Uuid; 6] = [
    IID_IWBEM_LEVEL1_LOGIN,
    IID_IWBEM_SERVICES,
    IID_IWBEM_REFRESHING_SERVICES,
    IID_IWBEM_BACKUP_RESTORE,
    IID_IWBEM_BACKUP_RESTORE_EX,
    IID_IWBEM_OBJECT_SINK,
];

impl WmiCall {
    /// Reads the request stub `stub` of the call `opnum` on `interface`.
    pub fn decode(interface: Uuid, opnum: u16, stub: &[u8]) -> DecodeResult<Self> {
        let other = Self::Other { interface, opnum };
        let mut d = NdrDecoder::new(NdrSyntax::Ndr20, stub);
        if interface == IID_IWBEM_REFRESHING_SERVICES {
            return Self::refreshing(opnum, &mut d).map(|call| call.unwrap_or(other));
        }
        if interface == IID_IWBEM_BACKUP_RESTORE || interface == IID_IWBEM_BACKUP_RESTORE_EX {
            let ex = interface == IID_IWBEM_BACKUP_RESTORE_EX;
            return Ok(match opnum {
                OPNUM_BACKUP | OPNUM_RESTORE => {
                    let _: OrpcThis = d.read_value()?;
                    let (file, _flags) = crate::backup::read_file_request(&mut d)?;
                    if opnum == OPNUM_BACKUP {
                        Self::Backup { file }
                    } else {
                        Self::Restore { file }
                    }
                }
                OPNUM_PAUSE | OPNUM_RESUME if ex => Self::PauseServer {
                    pause: opnum == OPNUM_PAUSE,
                },
                _ => other,
            });
        }
        if interface == IID_IWBEM_OBJECT_SINK {
            if opnum != OPNUM_INDICATE {
                return Ok(other);
            }
            let _: OrpcThis = d.read_value()?;
            let indicate = crate::sink::Indicate::decode(&mut d)?;
            let mut classes: Vec<String> = Vec::new();
            for unit in &indicate.objects {
                if let Some(name) = unit_class(unit)
                    && !classes.iter().any(|c| c.eq_ignore_ascii_case(&name))
                {
                    classes.push(name);
                }
            }
            return Ok(Self::Indicate { classes });
        }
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
            5 => Self::QueryObjectSink,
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
                let arguments = method_arguments(&mut d);
                Self::ExecMethod {
                    path,
                    method,
                    arguments,
                }
            }
            _ => other,
        })
    }

    /// The classes the call names, for a filter to decide on: the class of an object path
    /// ([`ironwmi_wmio::path_class`]), of an object written, of an enumeration (the superclass of a class
    /// enumeration; nothing when it lists every class), of a refresher target, and those of a WQL query
    /// ([`ironwmi_wmio::query_classes`]). Logins and calls that name no target name none.
    pub fn classes(&self) -> Vec<String> {
        let class = |path: &str| ironwmi_wmio::path_class(path).map(str::to_owned);
        match self {
            Self::GetObject { path }
            | Self::DeleteInstance { path }
            | Self::ExecMethod { path, .. }
            | Self::AddObjectToRefresher { path } => class(path).into_iter().collect(),
            Self::PutClass { class } | Self::PutInstance { class } | Self::AddTemplateToRefresher { class } => {
                class.iter().cloned().collect()
            }
            Self::DeleteClass { class } | Self::CreateInstanceEnum { class } | Self::AddEnumToRefresher { class } => {
                vec![class.clone()]
            }
            Self::CreateClassEnum { superclass } => class(superclass).into_iter().collect(),
            Self::Indicate { classes } => classes.clone(),
            Self::ExecQuery { query, .. } => ironwmi_wmio::query_classes(query),
            Self::ReconnectRefresher { targets } => {
                let mut classes: Vec<String> = Vec::new();
                for target in targets {
                    if let Some(name) = class(&target.path)
                        && !classes.iter().any(|c| c.eq_ignore_ascii_case(&name))
                    {
                        classes.push(name);
                    }
                }
                classes
            }
            Self::Login { .. }
            | Self::OpenNamespace { .. }
            | Self::QueryObjectSink
            | Self::Backup { .. }
            | Self::Restore { .. }
            | Self::PauseServer { .. }
            | Self::Other { .. } => Vec::new(),
        }
    }

    /// An `IWbemRefreshingServices` call that names targets; `None` for the others.
    fn refreshing(opnum: u16, d: &mut NdrDecoder<'_>) -> DecodeResult<Option<Self>> {
        use crate::{
            OPNUM_ADD_ENUM_TO_REFRESHER, OPNUM_ADD_OBJECT_BY_TEMPLATE, OPNUM_ADD_OBJECT_TO_REFRESHER,
            OPNUM_RECONNECT_REMOTE_REFRESHER,
        };
        if ![
            OPNUM_ADD_OBJECT_TO_REFRESHER,
            OPNUM_ADD_OBJECT_BY_TEMPLATE,
            OPNUM_ADD_ENUM_TO_REFRESHER,
            OPNUM_RECONNECT_REMOTE_REFRESHER,
        ]
        .contains(&opnum)
        {
            return Ok(None);
        }
        let _: OrpcThis = d.read_value()?;
        let _: RefresherId = d.read_value()?;
        Ok(Some(match opnum {
            OPNUM_ADD_OBJECT_TO_REFRESHER => Self::AddObjectToRefresher {
                path: d.read_value::<WideString>()?.0,
            },
            OPNUM_ADD_ENUM_TO_REFRESHER => Self::AddEnumToRefresher {
                class: d.read_value::<WideString>()?.0,
            },
            OPNUM_ADD_OBJECT_BY_TEMPLATE => Self::AddTemplateToRefresher { class: object_class(d) },
            _ => {
                let _flags = d.read_i32()?;
                let _count = d.read_i32()?;
                let _version = d.read_u32()?;
                let objects: Vec<ReconnectInfo> = d.read_value()?;
                Self::ReconnectRefresher {
                    targets: objects
                        .into_iter()
                        .map(|object| RefreshTarget {
                            enumeration: object.kind == RECONNECT_TYPE_ENUM,
                            path: object.path.map(|p| p.0).unwrap_or_default(),
                        })
                        .collect(),
                }
            }
        }))
    }

    /// Whether the call only reads: logins, gets, enumerations, data queries, refreshers (event
    /// subscriptions, writes and method calls do not).
    pub fn is_read_only(&self) -> bool {
        match self {
            Self::Login { .. }
            | Self::OpenNamespace { .. }
            | Self::GetObject { .. }
            | Self::CreateClassEnum { .. }
            | Self::CreateInstanceEnum { .. }
            | Self::AddObjectToRefresher { .. }
            | Self::AddTemplateToRefresher { .. }
            | Self::AddEnumToRefresher { .. }
            | Self::ReconnectRefresher { .. }
            | Self::Indicate { .. }
            | Self::Other { .. } => true,
            Self::ExecQuery { notification, .. } => !notification,
            Self::PutClass { .. }
            | Self::DeleteClass { .. }
            | Self::PutInstance { .. }
            | Self::DeleteInstance { .. }
            | Self::ExecMethod { .. }
            | Self::QueryObjectSink
            | Self::Backup { .. }
            | Self::Restore { .. }
            | Self::PauseServer { .. } => false,
        }
    }
}

/// The input parameters of an `ExecMethod`, which follow the flags and the context.
fn method_arguments(d: &mut NdrDecoder<'_>) -> Option<Vec<MethodArgument>> {
    let _flags = d.read_i32().ok()?;
    let _context: Option<MInterfacePointer> = d.read_value().ok()?;
    let input: Option<MInterfacePointer> = d.read_value().ok()?;
    let Some(input) = input else {
        return Some(Vec::new());
    };
    let unit = crate::calls::class_object_from_interface(&input).ok()?;
    let properties = unit.object.as_instance()?.properties();
    let arguments = properties.filter_map(|(name, value)| {
        Some(MethodArgument {
            name: name.to_owned(),
            value: value?.clone(),
        })
    });
    Some(arguments.collect())
}

/// The class of the object of a `PutClass` / `PutInstance` (an `MInterfacePointer` to an `IWbemClassObject`):
/// the class name of an instance, the name of a class.
fn object_class(d: &mut NdrDecoder<'_>) -> Option<String> {
    let pointer: Option<MInterfacePointer> = d.read_value().ok()?;
    let unit = crate::calls::class_object_from_interface(&pointer?).ok()?;
    unit_class(&unit)
}

/// The class name of an instance, the name of a class.
fn unit_class(unit: &ironwmi_wmio::EncodingUnit) -> Option<String> {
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

        assert_eq!(call.classes(), ["Win32_Process"]);
        let method = crate::exec_method_request(&this, "Win32_Process", "Create", 0, None, None).unwrap();
        let call = WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_EXEC_METHOD, &method).unwrap();
        assert_eq!(
            call,
            WmiCall::ExecMethod {
                path: "Win32_Process".into(),
                method: "Create".into(),
                arguments: Some(Vec::new()),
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

        let backup = crate::backup_request(&this, "C:\\backup.rec").unwrap();
        let call = WmiCall::decode(IID_IWBEM_BACKUP_RESTORE, OPNUM_BACKUP, &backup).unwrap();
        assert_eq!(
            call,
            WmiCall::Backup {
                file: "C:\\backup.rec".into()
            }
        );
        assert!(!call.is_read_only());
        let restore = crate::restore_request(&this, "C:\\backup.rec", 1).unwrap();
        assert!(
            !WmiCall::decode(IID_IWBEM_BACKUP_RESTORE_EX, OPNUM_RESTORE, &restore)
                .unwrap()
                .is_read_only()
        );
        let sink = crate::query_object_sink_request(&this).unwrap();
        let call = WmiCall::decode(IID_IWBEM_SERVICES, crate::OPNUM_QUERY_OBJECT_SINK, &sink).unwrap();
        assert_eq!(call, WmiCall::QueryObjectSink);
        assert!(!call.is_read_only(), "it raises events");
        let pause = crate::pause_resume_request(&this).unwrap();
        assert_eq!(
            WmiCall::decode(IID_IWBEM_BACKUP_RESTORE_EX, OPNUM_PAUSE, &pause).unwrap(),
            WmiCall::PauseServer { pause: true }
        );
    }

    #[test]
    fn refresher_calls() {
        let this = orpc_this();
        let id = RefresherId::new("CLIENT", 1, Uuid::new(2, 3, 4, [5; 8]));
        let refreshing = IID_IWBEM_REFRESHING_SERVICES;
        let add = crate::add_enum_to_refresher_request(&this, &id, "Win32_Process", 0, None).unwrap();
        let call = WmiCall::decode(refreshing, crate::OPNUM_ADD_ENUM_TO_REFRESHER, &add).unwrap();
        assert_eq!(
            call,
            WmiCall::AddEnumToRefresher {
                class: "Win32_Process".into()
            }
        );
        assert!(call.is_read_only());
        assert_eq!(call.classes(), ["Win32_Process"]);
        let add = crate::add_object_to_refresher_request(&this, &id, "Win32_Process.Handle=\"4\"", 0, None).unwrap();
        assert_eq!(
            WmiCall::decode(refreshing, crate::OPNUM_ADD_OBJECT_TO_REFRESHER, &add).unwrap(),
            WmiCall::AddObjectToRefresher {
                path: "Win32_Process.Handle=\"4\"".into()
            }
        );
        let reconnect = crate::reconnect_remote_refresher_request(
            &this,
            &id,
            0,
            &[ReconnectInfo {
                kind: RECONNECT_TYPE_ENUM,
                path: Some(WideString::from("Win32_Service")),
            }],
        )
        .unwrap();
        assert_eq!(
            WmiCall::decode(refreshing, crate::OPNUM_RECONNECT_REMOTE_REFRESHER, &reconnect).unwrap(),
            WmiCall::ReconnectRefresher {
                targets: vec![RefreshTarget {
                    enumeration: true,
                    path: "Win32_Service".into()
                }]
            }
        );
        let get = crate::get_remote_refresher_request(&this, &id, 0).unwrap();
        assert_eq!(
            WmiCall::decode(refreshing, crate::OPNUM_GET_REMOTE_REFRESHER, &get).unwrap(),
            WmiCall::Other {
                interface: refreshing,
                opnum: crate::OPNUM_GET_REMOTE_REFRESHER
            }
        );
    }

    /// The context of each kind of call that carries one, after the parameters `WmiCall::decode` reads.
    #[test]
    fn contexts() {
        use crate::{ContextValue, IID_IWBEM_REFRESHING_SERVICES, IID_IWBEM_SERVICES};

        let context = WbemContext::new(Uuid::new(9, 9, 9, [9; 8]))
            .with("__ProviderArchitecture", ContextValue::I4(32))
            .with("Tags", ContextValue::Array(vec![ContextValue::Bstr("a".into())]));
        let this = orpc_this();
        let id = RefresherId::new("CLIENT", 1, Uuid::new(1, 1, 1, [1; 8]));
        let with = |ctx: Option<&WbemContext>| {
            [
                (
                    IID_IWBEM_SERVICES,
                    crate::OPNUM_GET_OBJECT,
                    crate::get_object_request(&this, "A=@", 0, ctx).unwrap(),
                ),
                (
                    IID_IWBEM_SERVICES,
                    crate::OPNUM_EXEC_QUERY,
                    crate::exec_query_request(&this, "WQL", "SELECT * FROM A", 0, ctx).unwrap(),
                ),
                (
                    IID_IWBEM_SERVICES,
                    crate::OPNUM_EXEC_METHOD,
                    crate::exec_method_request(&this, "A", "M", 0, None, ctx).unwrap(),
                ),
                (
                    IID_IWBEM_REFRESHING_SERVICES,
                    crate::OPNUM_ADD_ENUM_TO_REFRESHER,
                    crate::add_enum_to_refresher_request(&this, &id, "A", 0, ctx).unwrap(),
                ),
            ]
        };
        for (interface, opnum, stub) in with(Some(&context)) {
            assert_eq!(
                call_context(interface, opnum, &stub).unwrap().as_ref(),
                Some(&context),
                "{opnum}"
            );
            assert!(WmiCall::decode(interface, opnum, &stub).is_ok());
        }
        for (interface, opnum, stub) in with(None) {
            assert_eq!(call_context(interface, opnum, &stub).unwrap(), None, "{opnum}");
        }
        let login = crate::ntlm_login_request(&this, "//./root/cimv2", Some("en-US")).unwrap();
        assert_eq!(
            call_context(IID_IWBEM_LEVEL1_LOGIN, crate::OPNUM_NTLM_LOGIN, &login).unwrap(),
            None
        );
        // QueryObjectSink takes no context: nothing is read.
        assert_eq!(call_context(IID_IWBEM_SERVICES, 5, &[]).unwrap(), None);
    }
}
