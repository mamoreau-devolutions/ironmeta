//! Well-known identifiers ([MS-DCOM] 1.9) and versions.

use ironmsrpc_core::Uuid;
use ironmsrpc_pdu::SyntaxId;

/// A GUID of the `xxxxxxxx-0000-0000-c000-000000000046` family that COM uses for its own classes and
/// interfaces.
const fn com_guid(data1: u32) -> Uuid {
    Uuid::new(data1, 0, 0, [0xC0, 0, 0, 0, 0, 0, 0, 0x46])
}

pub const CLSID_ACTIVATION_CONTEXT_INFO: Uuid = com_guid(0x0000_01A5);
pub const CLSID_ACTIVATION_PROPERTIES_IN: Uuid = com_guid(0x0000_0338);
pub const CLSID_ACTIVATION_PROPERTIES_OUT: Uuid = com_guid(0x0000_0339);
pub const CLSID_CONTEXT_EXTENSION: Uuid = com_guid(0x0000_0334);
pub const CLSID_CONTEXT_MARSHALER: Uuid = com_guid(0x0000_033B);
pub const CLSID_ERROR_EXTENSION: Uuid = com_guid(0x0000_031C);
pub const CLSID_ERROR_OBJECT: Uuid = com_guid(0x0000_031B);
pub const CLSID_INSTANCE_INFO: Uuid = com_guid(0x0000_01AD);
pub const CLSID_INSTANTIATION_INFO: Uuid = com_guid(0x0000_01AB);
pub const CLSID_PROPS_OUT_INFO: Uuid = com_guid(0x0000_0339);
pub const CLSID_SCM_REPLY_INFO: Uuid = com_guid(0x0000_01B6);
pub const CLSID_SCM_REQUEST_INFO: Uuid = com_guid(0x0000_01AA);
pub const CLSID_SECURITY_INFO: Uuid = com_guid(0x0000_01A6);
pub const CLSID_SERVER_LOCATION_INFO: Uuid = com_guid(0x0000_01A4);
pub const CLSID_SPECIAL_SYSTEM_PROPERTIES: Uuid = com_guid(0x0000_01B9);

pub const IID_IACTIVATION_PROPERTIES_IN: Uuid = com_guid(0x0000_01A2);
pub const IID_IACTIVATION_PROPERTIES_OUT: Uuid = com_guid(0x0000_01A3);
pub const IID_ICONTEXT: Uuid = com_guid(0x0000_01C0);
pub const IID_IUNKNOWN: Uuid = com_guid(0x0000_0000);
pub const IID_IREM_UNKNOWN: Uuid = com_guid(0x0000_0131);
pub const IID_IREM_UNKNOWN2: Uuid = com_guid(0x0000_0143);
pub const IID_IREMOTE_SCM_ACTIVATOR: Uuid = com_guid(0x0000_01A0);
pub const IID_IOBJECT_EXPORTER: Uuid = Uuid::new(
    0x99FC_FEC4,
    0x5260,
    0x101B,
    [0xBB, 0xCB, 0x00, 0xAA, 0x00, 0x21, 0x34, 0x7A],
);
pub const IID_IACTIVATION: Uuid = Uuid::new(
    0x4D9F_4AB8,
    0x7D1C,
    0x11CF,
    [0x86, 0x1E, 0x00, 0x20, 0xAF, 0x6E, 0x7C, 0x57],
);

/// `IActivation` v0.0: the activation of servers older than COM 5.6, on the object resolver (port 135).
pub const IACTIVATION: SyntaxId = SyntaxId::new(IID_IACTIVATION, 0, 0);
/// `IRemoteSCMActivator` v0.0: activation, on the object resolver (port 135).
pub const IREMOTE_SCM_ACTIVATOR: SyntaxId = SyntaxId::new(IID_IREMOTE_SCM_ACTIVATOR, 0, 0);
/// `IObjectExporter` v0.0: OXID resolution and pinging, on the object resolver (port 135).
pub const IOBJECT_EXPORTER: SyntaxId = SyntaxId::new(IID_IOBJECT_EXPORTER, 0, 0);
/// `IRemUnknown` v0.0, on the object exporter.
pub const IREM_UNKNOWN: SyntaxId = SyntaxId::new(IID_IREM_UNKNOWN, 0, 0);
/// `IRemUnknown2` v0.0, on the object exporter.
pub const IREM_UNKNOWN2: SyntaxId = SyntaxId::new(IID_IREM_UNKNOWN2, 0, 0);

/// The DCOM version this client speaks: 5.7.
pub const CLIENT_VERSION: crate::ComVersion = crate::ComVersion { major: 5, minor: 7 };

/// The object resolver's well-known TCP port.
pub const OBJECT_RESOLVER_PORT: u16 = 135;

/// HRESULTs that DCOM calls commonly return ([MS-ERREF] 2.1).
pub mod hresult {
    pub const S_OK: u32 = 0;
    pub const E_NOINTERFACE: u32 = 0x8000_4002;
    pub const E_ACCESSDENIED: u32 = 0x8007_0005;
    pub const RPC_E_INVALID_OBJECT: u32 = 0x8001_0114;
    pub const RPC_E_VERSION_MISMATCH: u32 = 0x8001_0110;
    pub const REGDB_E_CLASSNOTREG: u32 = 0x8004_0154;
    pub const CO_E_SERVER_EXEC_FAILURE: u32 = 0x8008_0005;

    /// Whether the HRESULT is a failure (its severity bit is set).
    pub const fn failed(hr: u32) -> bool {
        hr & 0x8000_0000 != 0
    }
}
