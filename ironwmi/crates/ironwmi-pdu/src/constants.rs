//! Class and interface identifiers, opnums and flags ([MS-WMI] 1.9, 2.2.4, 3.1.4).

use ironmsrpc_core::Uuid;

/// `CLSID_WbemLevel1Login`: the class activated to log in ([MS-WMI] 1.9).
pub const CLSID_WBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0x8BC3_F05E,
    0xD86B,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
/// The unmarshaler CLSID of custom-marshaled `IWbemContext` references ([MS-WMI] 2.2.13).
pub const CLSID_WBEM_CONTEXT_UNMARSHALER: Uuid = Uuid::new(
    0x674B_6698,
    0xEE92,
    0x11D0,
    [0xAD, 0x71, 0x00, 0xC0, 0x4F, 0xD8, 0xFD, 0xFF],
);
/// The unmarshaler CLSID of custom-marshaled `IWbemClassObject` references ([MS-WMI] 2.2.4).
pub const CLSID_WBEM_CLASS_OBJECT_UNMARSHALER: Uuid = Uuid::new(
    0x4590_F812,
    0x1D3A,
    0x11D0,
    [0x89, 0x1F, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
);

pub const IID_IWBEM_LEVEL1_LOGIN: Uuid = Uuid::new(
    0xF309_AD18,
    0xD86A,
    0x11D0,
    [0xA0, 0x75, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
pub const IID_IWBEM_SERVICES: Uuid = Uuid::new(
    0x9556_DC99,
    0x828C,
    0x11CF,
    [0xA3, 0x7E, 0x00, 0xAA, 0x00, 0x32, 0x40, 0xC7],
);
pub const IID_IENUM_WBEM_CLASS_OBJECT: Uuid = Uuid::new(
    0x0279_47E1,
    0xD731,
    0x11CE,
    [0xA3, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
);
pub const IID_IWBEM_CLASS_OBJECT: Uuid = Uuid::new(
    0xDC12_A681,
    0x737F,
    0x11CF,
    [0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
);
pub const IID_IWBEM_CONTEXT: Uuid = Uuid::new(
    0x44AC_A674,
    0xE8FC,
    0x11D0,
    [0xA0, 0x7C, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
pub const IID_IWBEM_CALL_RESULT: Uuid = Uuid::new(
    0x44AC_A675,
    0xE8FC,
    0x11D0,
    [0xA0, 0x7C, 0x00, 0xC0, 0x4F, 0xB6, 0x88, 0x20],
);
pub const IID_IWBEM_FETCH_SMART_ENUM: Uuid = Uuid::new(
    0x1C1C_45EE,
    0x4395,
    0x11D2,
    [0xB6, 0x0B, 0x00, 0x10, 0x4B, 0x70, 0x3E, 0xFD],
);
pub const IID_IWBEM_WCO_SMART_ENUM: Uuid = Uuid::new(
    0x423E_C01E,
    0x2E35,
    0x11D2,
    [0xB6, 0x04, 0x00, 0x10, 0x4B, 0x70, 0x3E, 0xFD],
);

pub const IID_IWBEM_REFRESHING_SERVICES: Uuid = Uuid::new(
    0x2C92_73E0,
    0x1DC3,
    0x11D3,
    [0xB3, 0x64, 0x00, 0x10, 0x5A, 0x1F, 0x81, 0x77],
);
pub const IID_IWBEM_REMOTE_REFRESHER: Uuid = Uuid::new(
    0xF1E9_C5B2,
    0xF59B,
    0x11D2,
    [0xB3, 0x62, 0x00, 0x10, 0x5A, 0x1F, 0x81, 0x77],
);

/// `IWbemRefreshingServices::AddObjectToRefresher` ([MS-WMI] 3.1.4.12.1).
pub const OPNUM_ADD_OBJECT_TO_REFRESHER: u16 = 3;
/// `IWbemRefreshingServices::AddObjectToRefresherByTemplate` ([MS-WMI] 3.1.4.12.2).
pub const OPNUM_ADD_OBJECT_BY_TEMPLATE: u16 = 4;
/// `IWbemRefreshingServices::AddEnumToRefresher` ([MS-WMI] 3.1.4.12.3).
pub const OPNUM_ADD_ENUM_TO_REFRESHER: u16 = 5;
/// `IWbemRefreshingServices::RemoveObjectFromRefresher` ([MS-WMI] 3.1.4.12.4).
pub const OPNUM_REMOVE_OBJECT_FROM_REFRESHER: u16 = 6;
/// `IWbemRefreshingServices::GetRemoteRefresher` ([MS-WMI] 3.1.4.12.5).
pub const OPNUM_GET_REMOTE_REFRESHER: u16 = 7;
/// `IWbemRefreshingServices::ReconnectRemoteRefresher` ([MS-WMI] 3.1.4.12.6).
pub const OPNUM_RECONNECT_REMOTE_REFRESHER: u16 = 8;
/// `IWbemRemoteRefresher::RemoteRefresh` ([MS-WMI] 3.1.4.13.1).
pub const OPNUM_REMOTE_REFRESH: u16 = 3;
/// `IWbemRemoteRefresher::StopRefreshing` ([MS-WMI] 3.1.4.13.2).
pub const OPNUM_STOP_REFRESHING: u16 = 4;

/// `IWbemLevel1Login::NTLMLogin` ([MS-WMI] 3.1.4.1.4).
pub const OPNUM_NTLM_LOGIN: u16 = 6;
/// `IWbemLoginClientID`, on the `WbemLevel1Login` object: the client's name before the login ([MS-WMI]
/// 3.1.4.8).
pub const IID_IWBEM_LOGIN_CLIENT_ID: Uuid = Uuid::new(
    0xD478_1CD6,
    0xE5D3,
    0x44DF,
    [0xAD, 0x94, 0x93, 0x0E, 0xFE, 0x48, 0xA8, 0x87],
);
/// `IWbemLoginClientID::SetClientInfo`.
pub const OPNUM_SET_CLIENT_INFO: u16 = 3;
/// `IWbemLoginHelper`, on the `WbemLevel1Login` object ([MS-WMI] 3.1.4.9).
pub const IID_IWBEM_LOGIN_HELPER: Uuid = Uuid::new(
    0x5416_79AB,
    0x2E5F,
    0x11D3,
    [0xB3, 0x4E, 0x00, 0x10, 0x4B, 0xCC, 0x4B, 0x4A],
);
/// `IWbemLoginHelper::SetEvent`.
pub const OPNUM_SET_EVENT: u16 = 3;
/// `WbemBackupRestore`, the class whose activation gives `IWbemBackupRestore` ([MS-WMI] 3.1.4.10).
pub const CLSID_WBEM_BACKUP_RESTORE: Uuid = Uuid::new(
    0xC49E_32C6,
    0xBC8B,
    0x11D2,
    [0x85, 0xD4, 0x00, 0x10, 0x5A, 0x1F, 0x83, 0x04],
);
/// `IWbemBackupRestore`: backs up and restores the CIM database ([MS-WMI] 3.1.4.10).
pub const IID_IWBEM_BACKUP_RESTORE: Uuid = Uuid::new(
    0xC49E_32C7,
    0xBC8B,
    0x11D2,
    [0x85, 0xD4, 0x00, 0x10, 0x5A, 0x1F, 0x83, 0x04],
);
/// `IWbemBackupRestoreEx`: `IWbemBackupRestore`, plus `Pause` and `Resume` ([MS-WMI] 3.1.4.11).
pub const IID_IWBEM_BACKUP_RESTORE_EX: Uuid = Uuid::new(
    0xA359_DEC5,
    0xE813,
    0x4834,
    [0x8A, 0x2A, 0xBA, 0x7F, 0x1D, 0x77, 0x7D, 0x76],
);
/// `IWbemBackupRestore::Backup`.
pub const OPNUM_BACKUP: u16 = 3;
/// `IWbemBackupRestore::Restore`.
pub const OPNUM_RESTORE: u16 = 4;
/// `IWbemBackupRestoreEx::Pause`.
pub const OPNUM_PAUSE: u16 = 5;
/// `IWbemBackupRestoreEx::Resume`.
pub const OPNUM_RESUME: u16 = 6;
/// `IWbemObjectSink`: the client's response handler of asynchronous calls ([MS-WMI] 3.1.4.2).
pub const IID_IWBEM_OBJECT_SINK: Uuid = Uuid::new(
    0x7C85_7801,
    0x7381,
    0x11CF,
    [0x88, 0x4D, 0x00, 0xAA, 0x00, 0x4B, 0x2E, 0x24],
);
/// `IWbemObjectSink::Indicate`.
pub const OPNUM_INDICATE: u16 = 3;
/// `IWbemObjectSink::SetStatus`.
pub const OPNUM_SET_STATUS: u16 = 4;
/// `IWbemServices::QueryObjectSink`: a sink of the server, whose objects it raises as events.
pub const OPNUM_QUERY_OBJECT_SINK: u16 = 5;
/// `IWbemServices::CancelAsyncCall`.
pub const OPNUM_CANCEL_ASYNC_CALL: u16 = 4;
/// `IWbemServices::GetObjectAsync`.
pub const OPNUM_GET_OBJECT_ASYNC: u16 = 7;
/// `IWbemServices::PutClassAsync`.
pub const OPNUM_PUT_CLASS_ASYNC: u16 = 9;
/// `IWbemServices::DeleteClassAsync`.
pub const OPNUM_DELETE_CLASS_ASYNC: u16 = 11;
/// `IWbemServices::CreateClassEnumAsync`.
pub const OPNUM_CREATE_CLASS_ENUM_ASYNC: u16 = 13;
/// `IWbemServices::PutInstanceAsync`.
pub const OPNUM_PUT_INSTANCE_ASYNC: u16 = 15;
/// `IWbemServices::DeleteInstanceAsync`.
pub const OPNUM_DELETE_INSTANCE_ASYNC: u16 = 17;
/// `IWbemServices::CreateInstanceEnumAsync`.
pub const OPNUM_CREATE_INSTANCE_ENUM_ASYNC: u16 = 19;
/// `IWbemServices::ExecQueryAsync`.
pub const OPNUM_EXEC_QUERY_ASYNC: u16 = 21;
/// `IWbemServices::ExecNotificationQueryAsync`.
pub const OPNUM_EXEC_NOTIFICATION_QUERY_ASYNC: u16 = 23;
/// `IWbemServices::ExecMethodAsync`.
pub const OPNUM_EXEC_METHOD_ASYNC: u16 = 25;
/// `IWbemServices::OpenNamespace` ([MS-WMI] 3.1.4.3.1).
pub const OPNUM_OPEN_NAMESPACE: u16 = 3;
/// `IWbemServices::ExecNotificationQuery` ([MS-WMI] 3.1.4.3.20).
pub const OPNUM_EXEC_NOTIFICATION_QUERY: u16 = 22;
/// `IWbemServices::GetObject` ([MS-WMI] 3.1.4.3.4).
pub const OPNUM_GET_OBJECT: u16 = 6;
/// `IWbemServices::PutClass` ([MS-WMI] 3.1.4.3.6).
pub const OPNUM_PUT_CLASS: u16 = 8;
/// `IWbemServices::DeleteClass` ([MS-WMI] 3.1.4.3.8).
pub const OPNUM_DELETE_CLASS: u16 = 10;
/// `IWbemServices::CreateClassEnum` ([MS-WMI] 3.1.4.3.10).
pub const OPNUM_CREATE_CLASS_ENUM: u16 = 12;
/// `IWbemServices::PutInstance` ([MS-WMI] 3.1.4.3.12).
pub const OPNUM_PUT_INSTANCE: u16 = 14;
/// `IWbemServices::DeleteInstance` ([MS-WMI] 3.1.4.3.14).
pub const OPNUM_DELETE_INSTANCE: u16 = 16;
/// `IWbemServices::CreateInstanceEnum` ([MS-WMI] 3.1.4.3.16).
pub const OPNUM_CREATE_INSTANCE_ENUM: u16 = 18;
/// `IWbemServices::ExecQuery` ([MS-WMI] 3.1.4.3.18).
pub const OPNUM_EXEC_QUERY: u16 = 20;
/// `IWbemServices::ExecMethod` ([MS-WMI] 3.1.4.3.22).
pub const OPNUM_EXEC_METHOD: u16 = 24;
/// `IWbemCallResult::GetResultObject` ([MS-WMI] 3.1.4.5.1).
pub const OPNUM_GET_RESULT_OBJECT: u16 = 3;
/// `IWbemCallResult::GetResultString` ([MS-WMI] 3.1.4.5.2).
pub const OPNUM_GET_RESULT_STRING: u16 = 4;
/// `IWbemCallResult::GetResultServices` ([MS-WMI] 3.1.4.5.3).
pub const OPNUM_GET_RESULT_SERVICES: u16 = 5;
/// `IWbemCallResult::GetCallStatus` ([MS-WMI] 3.1.4.5.4).
pub const OPNUM_GET_CALL_STATUS: u16 = 6;
/// `IWbemFetchSmartEnum::GetSmartEnum` ([MS-WMI] 3.1.4.6.1).
pub const OPNUM_GET_SMART_ENUM: u16 = 3;
/// `IWbemWCOSmartEnum::Next` ([MS-WMI] 3.1.4.7.1).
pub const OPNUM_SMART_ENUM_NEXT: u16 = 3;
/// `IEnumWbemClassObject::Reset` ([MS-WMI] 3.1.4.4.1).
pub const OPNUM_ENUM_RESET: u16 = 3;
/// `IEnumWbemClassObject::Next` ([MS-WMI] 3.1.4.4.2).
pub const OPNUM_ENUM_NEXT: u16 = 4;
/// `IEnumWbemClassObject::NextAsync` ([MS-WMI] 3.1.4.4.3).
pub const OPNUM_ENUM_NEXT_ASYNC: u16 = 5;
/// `IEnumWbemClassObject::Clone` ([MS-WMI] 3.1.4.4.4).
pub const OPNUM_ENUM_CLONE: u16 = 6;
/// `IEnumWbemClassObject::Skip` ([MS-WMI] 3.1.4.4.5).
pub const OPNUM_ENUM_SKIP: u16 = 7;

/// `WBEM_GENERIC_FLAG_TYPE` and `WBEM_QUERY_FLAG_TYPE` values ([MS-WMI] 2.2.6, 2.2.9).
pub mod flags {
    /// Semisynchronous call: the result comes through an enumerator.
    pub const RETURN_IMMEDIATELY: i32 = 0x10;
    /// An enumerator without `Reset`, which lets the server free returned objects.
    pub const FORWARD_ONLY: i32 = 0x20;
    /// `ExecQuery`: the objects have what makes their path, the keys included, even when the query selects others.
    pub const ENSURE_LOCATABLE: i32 = 0x100;
    pub const DIRECT_READ: i32 = 0x200;
    pub const PROTOTYPE: i32 = 0x2;
    pub const USE_AMENDED_QUALIFIERS: i32 = 0x0002_0000;
    /// `CreateClassEnum` / `CreateInstanceEnum`: only the immediate subclasses or the instances of the
    /// class itself.
    pub const SHALLOW: i32 = 0x1;
    /// `PutInstance`: create or update (the default).
    pub const CREATE_OR_UPDATE: i32 = 0x0;
    /// `PutInstance`: update an existing instance only.
    pub const UPDATE_ONLY: i32 = 0x1;
    /// Asynchronous calls: progress through intermediate `IWbemObjectSink::SetStatus` calls.
    pub const SEND_STATUS: i32 = 0x80;
    /// `PutInstance`: create a new instance only.
    pub const CREATE_ONLY: i32 = 0x2;
    /// `IWbemBackupRestore::Restore`: shut the active clients down first; a server refuses a restore
    /// without it.
    pub const BACKUP_RESTORE_FORCE_SHUTDOWN: i32 = 0x1;
}

/// `WBEM_INFINITE`: no timeout for `IEnumWbemClassObject::Next` ([MS-WMI] 2.2.8).
pub const WBEM_INFINITE: i32 = -1;
