//! The stub of `DsRolerGetPrimaryDomainInformation` ([MS-DSSP] 3.2.5.1).

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `dssetup` v0.0.
pub const DSSETUP: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x3919_286A,
        0xB10C,
        0x11D0,
        [0x9B, 0xA8, 0x00, 0xC0, 0x4F, 0xD9, 0x2E, 0xF5],
    ),
    0,
    0,
);
/// The well-known named pipe (shared with LSA).
pub const PIPE: &str = "lsarpc";

pub const OPNUM_GET_PRIMARY_DOMAIN_INFORMATION: u16 = 0;

/// `DSROLE_PRIMARY_DOMAIN_INFO_LEVEL`.
pub mod info_level {
    pub const BASIC: u16 = 1;
    pub const UPGRADE_STATUS: u16 = 2;
    pub const OPERATION_STATE: u16 = 3;
}

/// `DSROLE_MACHINE_ROLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachineRole {
    StandaloneWorkstation,
    MemberWorkstation,
    StandaloneServer,
    MemberServer,
    BackupDomainController,
    PrimaryDomainController,
    Unknown(u16),
}

impl From<NdrEnum> for MachineRole {
    fn from(role: NdrEnum) -> Self {
        match role.0 {
            0 => Self::StandaloneWorkstation,
            1 => Self::MemberWorkstation,
            2 => Self::StandaloneServer,
            3 => Self::MemberServer,
            4 => Self::BackupDomainController,
            5 => Self::PrimaryDomainController,
            other => Self::Unknown(other),
        }
    }
}

impl MachineRole {
    /// Whether the machine is a domain controller (Windows reports every AD DC as primary or backup by the
    /// PDC emulator role).
    pub fn is_domain_controller(self) -> bool {
        matches!(self, Self::BackupDomainController | Self::PrimaryDomainController)
    }
}

/// `DSROLER_PRIMARY_DOMAIN_INFO_BASIC.Flags`.
pub mod flags {
    pub const DS_RUNNING: u32 = 0x0000_0001;
    pub const DS_MIXED_MODE: u32 = 0x0000_0002;
    pub const UPGRADE_IN_PROGRESS: u32 = 0x0000_0004;
    pub const DS_READONLY: u32 = 0x0000_0008;
    pub const PRIMARY_DOMAIN_GUID_PRESENT: u32 = 0x0100_0000;
}

ndr_struct! {
    /// `DSROLER_PRIMARY_DOMAIN_INFO_BASIC`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PrimaryDomainInfoBasic {
        pub machine_role: NdrEnum,
        pub flags: u32,
        pub domain_name_flat: Option<WideString>,
        pub domain_name_dns: Option<WideString>,
        pub domain_forest_name: Option<WideString>,
        pub domain_guid: Uuid,
    }
}

ndr_struct! {
    /// `DSROLE_UPGRADE_STATUS_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct UpgradeStatusInfo {
        pub operation_state: u32,
        pub previous_server_state: NdrEnum,
    }
}

ndr_struct! {
    /// `DSROLE_OPERATION_STATE_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OperationStateInfo {
        pub operation_state: NdrEnum,
    }
}

ndr_union! {
    /// `DSROLER_PRIMARY_DOMAIN_INFORMATION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum PrimaryDomainInformation: NdrEnum {
        1 => Basic(PrimaryDomainInfoBasic),
        2 => UpgradeStatus(UpgradeStatusInfo),
        3 => OperationState(OperationStateInfo),
    }
}

impl Default for PrimaryDomainInformation {
    fn default() -> Self {
        Self::Basic(PrimaryDomainInfoBasic::default())
    }
}

/// The machine role and domain of a machine (level [`info_level::BASIC`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRole {
    pub machine_role: MachineRole,
    /// [`flags`] bits.
    pub flags: u32,
    /// The NetBIOS name of the domain or workgroup.
    pub domain_name_flat: Option<String>,
    pub domain_name_dns: Option<String>,
    pub domain_forest_name: Option<String>,
    /// With [`flags::PRIMARY_DOMAIN_GUID_PRESENT`].
    pub domain_guid: Option<Uuid>,
}

impl From<PrimaryDomainInfoBasic> for DomainRole {
    fn from(b: PrimaryDomainInfoBasic) -> Self {
        Self {
            machine_role: b.machine_role.into(),
            flags: b.flags,
            domain_name_flat: b.domain_name_flat.map(|s| s.0),
            domain_name_dns: b.domain_name_dns.map(|s| s.0),
            domain_forest_name: b.domain_forest_name.map(|s| s.0),
            domain_guid: (b.flags & flags::PRIMARY_DOMAIN_GUID_PRESENT != 0).then_some(b.domain_guid),
        }
    }
}

/// `DsRolerGetPrimaryDomainInformation` request.
pub fn get_primary_domain_information_stub(syntax: NdrSyntax, level: u16) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&NdrEnum(level))?;
    Ok(e.into_inner())
}

/// `DsRolerGetPrimaryDomainInformation` response: the information and the Win32 status.
pub fn get_primary_domain_information_response(
    syntax: NdrSyntax,
    stub: &[u8],
) -> DecodeResult<(Option<PrimaryDomainInformation>, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    Ok((d.read_value()?, d.read_value()?))
}
