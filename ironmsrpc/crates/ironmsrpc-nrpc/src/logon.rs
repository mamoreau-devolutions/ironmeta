//! The calls of the secure channel ([MS-NRPC] 3.5.4.4) and of a network logon (3.5.4.5.1).

use core::fmt;

use ironmsrpc_core::{DecodeResult, EncodeResult};
use ironmsrpc_ndr::{
    ConformantVaryingArray, NdrDecoder, NdrEncoder, NdrEnum, NdrSyntax, RpcSid, RpcUnicodeString, WideString,
    ndr_struct, ndr_union,
};

pub const OPNUM_SERVER_REQ_CHALLENGE: u16 = 4;
pub const OPNUM_LOGON_GET_CAPABILITIES: u16 = 21;
pub const OPNUM_SERVER_AUTHENTICATE3: u16 = 26;
pub const OPNUM_LOGON_SAM_LOGON_EX: u16 = 39;

/// `NETLOGON_SECURE_CHANNEL_TYPE`.
pub mod channel_type {
    pub const WORKSTATION: u16 = 2;
    /// A domain controller.
    pub const SERVER: u16 = 6;
}

/// `NTSTATUS` values of these calls.
pub mod nt_status {
    pub const SUCCESS: u32 = 0;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const NO_SUCH_USER: u32 = 0xC000_0064;
    pub const WRONG_PASSWORD: u32 = 0xC000_006A;
    pub const LOGON_FAILURE: u32 = 0xC000_006D;
    pub const INVALID_LEVEL: u32 = 0xC000_0148;
    pub const NO_TRUST_SAM_ACCOUNT: u32 = 0xC000_018B;
    pub const DOWNGRADE_DETECTED: u32 = 0xC000_0388;
}

/// `ParameterControl` of a logon ([MS-NRPC] 2.2.1.4.15).
pub mod parameter_control {
    /// A wrong user does not become the guest.
    pub const NO_GUEST: u32 = 0x0010;
    /// The accounts of domain controllers may log in too.
    pub const ALLOW_DOMAIN_CONTROLLERS: u32 = 0x0020;
    /// The accounts of computers may log in too.
    pub const ALLOW_COMPUTERS: u32 = 0x0800;
}

/// `UserFlags`: the user became the guest.
pub const LOGON_GUEST: u32 = 1;
/// `SE_GROUP_ENABLED`, in the attributes of a group.
pub const GROUP_ENABLED: u32 = 4;

/// `NetrServerReqChallenge`: the challenge of the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReqChallenge {
    pub primary_name: Option<WideString>,
    pub computer_name: WideString,
    pub client_challenge: [u8; 8],
}

impl ReqChallenge {
    /// The parameters, one after the other: a structure would have the sizes of its strings first.
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.primary_name)?;
        e.write_value(&self.computer_name)?;
        e.write_value(&self.client_challenge)?;
        Ok(e.into_inner())
    }

    pub fn decode(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            primary_name: d.read_value()?,
            computer_name: d.read_value()?,
            client_challenge: d.read_value()?,
        })
    }
}

/// `NetrServerAuthenticate3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authenticate3 {
    pub primary_name: Option<WideString>,
    pub account_name: WideString,
    pub channel_type: NdrEnum,
    pub computer_name: WideString,
    pub client_credential: [u8; 8],
    pub negotiate_flags: u32,
}

impl Authenticate3 {
    /// The parameters, one after the other: a structure would have the sizes of its strings first.
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.primary_name)?;
        e.write_value(&self.account_name)?;
        e.write_value(&self.channel_type)?;
        e.write_value(&self.computer_name)?;
        e.write_value(&self.client_credential)?;
        e.write_value(&self.negotiate_flags)?;
        Ok(e.into_inner())
    }

    pub fn decode(d: &mut NdrDecoder<'_>) -> DecodeResult<Self> {
        Ok(Self {
            primary_name: d.read_value()?,
            account_name: d.read_value()?,
            channel_type: d.read_value()?,
            computer_name: d.read_value()?,
            client_credential: d.read_value()?,
            negotiate_flags: d.read_value()?,
        })
    }
}

ndr_union! {
    /// `NETLOGON_CAPABILITIES`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Capabilities: u32 {
        /// What was negotiated.
        1 => Negotiated(u32),
        /// What the client asked for, as the server saw it.
        2 => Requested(u32),
    }
}

ndr_struct! {
    /// `NETLOGON_LOGON_IDENTITY_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct LogonIdentity {
        pub domain: RpcUnicodeString,
        pub parameter_control: u32,
        pub reserved: [u32; 2],
        pub user: RpcUnicodeString,
        pub workstation: RpcUnicodeString,
    }
}

ndr_struct! {
    /// `STRING`: bytes with their length. Here they are the responses of a login, which are not shown.
    #[derive(Clone, PartialEq, Eq, Default)]
    pub struct CountedBytes {
        pub length: u16,
        pub maximum_length: u16,
        pub buffer: Option<ConformantVaryingArray<u8>>,
    }
}

impl fmt::Debug for CountedBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CountedBytes")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl CountedBytes {
    /// `None` above 65535 bytes.
    pub fn new(bytes: Vec<u8>) -> Option<Self> {
        let length = u16::try_from(bytes.len()).ok()?;
        Some(Self {
            length,
            maximum_length: length,
            buffer: Some(ConformantVaryingArray::new(bytes)),
        })
    }

    /// `None` when the lengths do not fit together.
    pub fn bytes(&self) -> Option<&[u8]> {
        let bytes = self.buffer.as_ref().map_or(&[][..], |buffer| &buffer.items);
        (bytes.len() == usize::from(self.length)).then_some(bytes)
    }
}

ndr_struct! {
    /// `NETLOGON_NETWORK_INFO`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct NetworkInfo {
        pub identity: LogonIdentity,
        pub challenge: [u8; 8],
        pub nt_response: CountedBytes,
        pub lm_response: CountedBytes,
    }
}

ndr_union! {
    /// `NETLOGON_LEVEL`: only network logons.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum LogonLevel: NdrEnum {
        2 => Network(Option<NetworkInfo>),
        /// One that may go on to the domains that others trust.
        6 => NetworkTransitive(Option<NetworkInfo>),
    }
}

ndr_struct! {
    /// `GROUP_MEMBERSHIP`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct GroupMembership {
        pub rid: u32,
        pub attributes: u32,
    }
}

ndr_struct! {
    /// `NETLOGON_SID_AND_ATTRIBUTES`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct SidAndAttributes {
        pub sid: Option<RpcSid>,
        pub attributes: u32,
    }
}

/// An `OLD_LARGE_INTEGER`: the low half first.
type Time = [u32; 2];

ndr_struct! {
    /// `NETLOGON_VALIDATION_SAM_INFO4`. The session key of the user is as it is: only the older levels encrypt it by
    /// itself.
    #[derive(Clone, PartialEq, Eq, Default)]
    pub struct SamInfo4 {
        pub logon_time: Time,
        pub logoff_time: Time,
        pub kick_off_time: Time,
        pub password_last_set: Time,
        pub password_can_change: Time,
        pub password_must_change: Time,
        pub effective_name: RpcUnicodeString,
        pub full_name: RpcUnicodeString,
        pub logon_script: RpcUnicodeString,
        pub profile_path: RpcUnicodeString,
        pub home_directory: RpcUnicodeString,
        pub home_directory_drive: RpcUnicodeString,
        pub logon_count: u16,
        pub bad_password_count: u16,
        /// 0 when the first of the other SIDs is the user.
        pub user_id: u32,
        pub primary_group_id: u32,
        pub group_count: u32,
        pub groups: Option<Vec<GroupMembership>>,
        pub user_flags: u32,
        pub user_session_key: [u8; 16],
        pub logon_server: RpcUnicodeString,
        pub logon_domain_name: RpcUnicodeString,
        pub logon_domain_id: Option<RpcSid>,
        pub lm_key: [u8; 8],
        pub user_account_control: u32,
        pub sub_auth_status: u32,
        pub last_successful_logon: Time,
        pub last_failed_logon: Time,
        pub failed_logon_count: u32,
        pub reserved: u32,
        pub sid_count: u32,
        pub extra_sids: Option<Vec<SidAndAttributes>>,
        pub dns_logon_domain_name: RpcUnicodeString,
        pub upn: RpcUnicodeString,
        pub expansion: [RpcUnicodeString; 10],
    }
}

impl fmt::Debug for SamInfo4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SamInfo4")
            .field("effective_name", &self.effective_name)
            .field("logon_domain_name", &self.logon_domain_name)
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

ndr_union! {
    /// `NETLOGON_VALIDATION`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Validation: NdrEnum {
        6 => Sam4(Option<SamInfo4>),
    }
}

/// `NetlogonValidationSamInfo4`.
pub const VALIDATION_LEVEL: u16 = 6;

/// An NTLM login to check: what the server of it got from its client ([MS-NLMP] 2.2.1.3), and the challenge that it had
/// sent.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct NetworkLogon {
    /// `DomainName` as the client wrote it.
    pub domain: String,
    pub user: String,
    pub workstation: String,
    /// `ServerChallenge`.
    pub challenge: [u8; 8],
    pub nt_response: Vec<u8>,
    pub lm_response: Vec<u8>,
    /// See [`parameter_control`].
    pub parameter_control: u32,
}

impl fmt::Debug for NetworkLogon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkLogon")
            .field("domain", &self.domain)
            .field("user", &self.user)
            .field("workstation", &self.workstation)
            .finish_non_exhaustive()
    }
}
