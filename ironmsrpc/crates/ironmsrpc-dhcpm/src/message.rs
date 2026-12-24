//! The requests and responses of the methods, which both sides can write and read ([MS-DHCPM] 3.1.4 and 3.2.4).
//!
//! The parameters are separate values on the wire: each one is complete, with the referents of its pointers, before
//! the next one starts. Every request starts with the name of the server, and every response ends with a Win32 error.

use std::hash::Hash;

use ironmsrpc_core::{DecodeResult, EncodeResult};
use ironmsrpc_ndr::{NdrDecode, NdrDecoder, NdrEncode, NdrEncoder, NdrEnum, NdrSyntax, WideString};
use ironmsrpc_pdu::SyntaxId;

use crate::array::SizedArray;
use crate::structures::{
    Address, AddressPattern, AllOptionValues, AuditLog, Binding, ClassInfo, ClientInfoPb, ClientInfoV4, ClientInfoV5,
    DHCPSRV, DHCPSRV2, FailoverRelationshipInfo, FailoverStatistics, FilterAddInfo, FilterGlobalInfo, FilterRecord,
    MibInfo, OptionData, OptionInfo, OptionScopeInfo, OptionValue, PolicyInfo, SearchInfo, ServerAttribute,
    ServerConfig, ServerVersion, SubnetElement, SubnetInfo, SuperScopeEntry, error, wide,
};
use crate::structures6::{
    Address6, ClientInfo6, MibInfo6, OptionScopeInfo6, SearchInfo6, ServerConfig6, SubnetElement6, SubnetInfo6,
};

/// A method: its request, with the numbers to call it by and its response.
pub trait Method: Sized {
    const INTERFACE: SyntaxId;
    const OPNUM: u16;
    /// The name in the specification.
    const NAME: &'static str;
    type Response: Reply;

    /// `server_name` is for the client library of Windows: the server ignores it.
    fn encode(&self, syntax: NdrSyntax, server_name: Option<&str>) -> EncodeResult<Vec<u8>>;

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self>;
}

/// What a method answers.
pub trait Reply: Sized {
    /// A Win32 error, see [`error`].
    fn status(&self) -> u32;

    /// The answer to a call that failed, with nothing in it.
    fn failure(status: u32) -> Self;

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>>;

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self>;
}

/// The response of a method that only gives a status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatusResponse {
    pub status: u32,
}

impl Reply for StatusResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn failure(status: u32) -> Self {
        Self { status }
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        ironmsrpc_ndr::encode(syntax, &self.status)
    }

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let status = NdrDecoder::new(syntax, stub).read_value()?;
        Ok(Self { status })
    }
}

/// The response of a method that gives a value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueResponse<T> {
    pub value: T,
    pub status: u32,
}

impl<T> From<T> for ValueResponse<T> {
    fn from(value: T) -> Self {
        Self {
            value,
            status: error::SUCCESS,
        }
    }
}

impl<T: NdrEncode + NdrDecode + Default> Reply for ValueResponse<T> {
    fn status(&self) -> u32 {
        self.status
    }

    fn failure(status: u32) -> Self {
        Self {
            value: T::default(),
            status,
        }
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.value)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            value: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

/// The response of [`GetAuditLog`]. Its values are parameters of their own, not a structure: the text of the folder
/// comes before the numbers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditLogResponse {
    pub value: AuditLog,
    pub status: u32,
}

impl From<AuditLog> for AuditLogResponse {
    fn from(value: AuditLog) -> Self {
        Self {
            value,
            status: error::SUCCESS,
        }
    }
}

impl Reply for AuditLogResponse {
    fn status(&self) -> u32 {
        self.status
    }

    fn failure(status: u32) -> Self {
        Self {
            value: AuditLog::default(),
            status,
        }
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.value.folder)?;
        e.write_value(&self.value.disk_check_interval)?;
        e.write_value(&self.value.max_size)?;
        e.write_value(&self.value.min_space_on_disk)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            value: AuditLog {
                folder: d.read_value()?,
                disk_check_interval: d.read_value()?,
                max_size: d.read_value()?,
                min_space_on_disk: d.read_value()?,
            },
            status: d.read_value()?,
        })
    }
}

/// The response of an enumeration: some elements, and where the next ones are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageResponse<T, H = u32> {
    pub resume_handle: H,
    pub elements: T,
    pub read: u32,
    /// How many elements follow. Some methods and versions count others here: see
    /// [`Pages`](crate::Pages) for how the end is found.
    pub total: u32,
    pub status: u32,
}

impl<T, H> Reply for PageResponse<T, H>
where
    T: NdrEncode + NdrDecode + Default,
    H: NdrEncode + NdrDecode + Default,
{
    fn status(&self) -> u32 {
        self.status
    }

    fn failure(status: u32) -> Self {
        Self {
            resume_handle: H::default(),
            elements: T::default(),
            read: 0,
            total: 0,
            status,
        }
    }

    fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&self.resume_handle)?;
        e.write_value(&self.elements)?;
        e.write_value(&self.read)?;
        e.write_value(&self.total)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }

    fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        Ok(Self {
            resume_handle: d.read_value()?,
            elements: d.read_value()?,
            read: d.read_value()?,
            total: d.read_value()?,
            status: d.read_value()?,
        })
    }
}

/// A method that enumerates.
pub trait Enumeration: Method<Response = PageResponse<Self::Elements, Self::Handle>> {
    type Elements;
    /// Where to go on from. The first call has the default one.
    type Handle: Clone + Default + Eq + Hash;

    fn set_resume_handle(&mut self, handle: Self::Handle);
}

macro_rules! methods {
    ($(
        $(#[$meta:meta])*
        $name:ident = $interface:ident $opnum:literal $wire:literal
        { $($(#[$fmeta:meta])* $field:ident: $ty:ty),* $(,)? } -> $response:ty;
    )*) => {
        $(
            #[doc = concat!("`", $wire, "`.")]
            $(#[$meta])*
            #[derive(Debug, Clone, PartialEq, Eq)]
            pub struct $name {
                $($(#[$fmeta])* pub $field: $ty,)*
            }

            impl Method for $name {
                const INTERFACE: SyntaxId = $interface;
                const OPNUM: u16 = $opnum;
                const NAME: &'static str = $wire;
                type Response = $response;

                fn encode(&self, syntax: NdrSyntax, server_name: Option<&str>) -> EncodeResult<Vec<u8>> {
                    let mut e = NdrEncoder::new(syntax);
                    e.write_value(&wide(server_name))?;
                    $(e.write_value(&self.$field)?;)*
                    Ok(e.into_inner())
                }

                fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
                    let mut d = NdrDecoder::new(syntax, stub);
                    let _server_name: Option<WideString> = d.read_value()?;
                    Ok(Self {
                        $($field: d.read_value()?,)*
                    })
                }
            }
        )*
    };
}

macro_rules! enumerations {
    ($($name:ident: $elements:ty, $handle:ty;)*) => {
        $(
            impl Enumeration for $name {
                type Elements = $elements;
                type Handle = $handle;

                fn set_resume_handle(&mut self, handle: $handle) {
                    self.resume_handle = handle;
                }
            }
        )*
    };
}

type Array<T> = Option<SizedArray<T>>;
/// An array of pointers.
type Pointers<T> = Option<SizedArray<Option<T>>>;

methods! {
    // The server.
    GetVersion = DHCPSRV 28 "R_DhcpGetVersion" {} -> ValueResponse<ServerVersion>;
    GetConfig = DHCPSRV 40 "R_DhcpServerGetConfigV4" {} -> ValueResponse<Option<ServerConfig>>;
    SetConfig = DHCPSRV 39 "R_DhcpServerSetConfigV4" {
        /// See [`config_fields`](crate::config_fields).
        fields: u32,
        config: ServerConfig,
    } -> StatusResponse;
    QueryAttributes = DHCPSRV2 35 "R_DhcpServerQueryAttributes" {
        reserved: u32,
        count: u32,
        /// See [`attribute_id`](crate::attribute_id).
        ids: Vec<u32>,
    } -> ValueResponse<Option<SizedArray<ServerAttribute>>>;
    /// Windows Server 2008 R2 and later.
    GetStatistics = DHCPSRV2 81 "R_DhcpGetMibInfoV5" {} -> ValueResponse<Option<MibInfo>>;
    GetAuditLog = DHCPSRV2 33 "R_DhcpAuditLogGetParams" { flags: u32 } -> AuditLogResponse;
    GetBindings = DHCPSRV2 40 "R_DhcpGetServerBindingInfo" {
        flags: u32,
    } -> ValueResponse<Option<SizedArray<Binding>>>;

    // Scopes.
    EnumSubnets = DHCPSRV 3 "R_DhcpEnumSubnets" {
        resume_handle: u32,
        /// In subnets.
        preferred_maximum: u32,
    } -> PageResponse<Array<Address>>;
    GetSubnetInfo = DHCPSRV 2 "R_DhcpGetSubnetInfo" { subnet: Address } -> ValueResponse<Option<SubnetInfo>>;
    CreateSubnet = DHCPSRV 0 "R_DhcpCreateSubnet" { subnet: Address, info: SubnetInfo } -> StatusResponse;
    SetSubnetInfo = DHCPSRV 1 "R_DhcpSetSubnetInfo" { subnet: Address, info: SubnetInfo } -> StatusResponse;
    DeleteSubnet = DHCPSRV 7 "R_DhcpDeleteSubnet" {
        subnet: Address,
        /// See [`force`](crate::force).
        force: NdrEnum,
    } -> StatusResponse;
    AddSubnetElement = DHCPSRV2 37 "R_DhcpAddSubnetElementV5" {
        subnet: Address,
        element: SubnetElement,
    } -> StatusResponse;
    EnumSubnetElements = DHCPSRV2 38 "R_DhcpEnumSubnetElementsV5" {
        subnet: Address,
        /// See [`element_type`](crate::element_type).
        element_type: NdrEnum,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<SubnetElement>>;
    RemoveSubnetElement = DHCPSRV2 39 "R_DhcpRemoveSubnetElementV5" {
        subnet: Address,
        element: SubnetElement,
        /// See [`force`](crate::force).
        force: NdrEnum,
    } -> StatusResponse;
    SetSuperScope = DHCPSRV 36 "R_DhcpSetSuperScopeV4" {
        subnet: Address,
        /// `None` takes the scope out of its superscope.
        name: Option<WideString>,
        change_existing: u32,
    } -> StatusResponse;
    GetSuperScopes = DHCPSRV 37 "R_DhcpGetSuperScopeInfoV4" {} -> ValueResponse<Option<SizedArray<SuperScopeEntry>>>;
    DeleteSuperScope = DHCPSRV 38 "R_DhcpDeleteSuperScopeV4" { name: WideString } -> StatusResponse;
    SetSubnetDelayOffer = DHCPSRV2 79 "R_DhcpSetSubnetDelayOffer" {
        subnet: Address,
        /// At most 1000.
        milliseconds: u16,
    } -> StatusResponse;
    GetSubnetDelayOffer = DHCPSRV2 80 "R_DhcpGetSubnetDelayOffer" { subnet: Address } -> ValueResponse<u16>;
    /// Windows Server 2012 and later.
    GetFreeAddresses = DHCPSRV2 120 "R_DhcpV4GetFreeIPAddress" {
        subnet: Address,
        start: Address,
        end: Address,
        /// At most 1024.
        count: u32,
    } -> ValueResponse<Array<Address>>;

    // Leases.
    /// Windows Server 2012 and later.
    EnumClients = DHCPSRV2 115 "R_DhcpV4EnumSubnetClients" {
        /// 0.0.0.0 for the leases of all scopes.
        subnet: Address,
        /// The last address of the page before.
        resume_handle: u32,
        /// In bytes. The server takes 1 KiB to 64 KiB.
        preferred_maximum: u32,
    } -> PageResponse<Pointers<ClientInfoPb>>;
    EnumClientsV5 = DHCPSRV2 0 "R_DhcpEnumSubnetClientsV5" {
        subnet: Address,
        resume_handle: u32,
        preferred_maximum: u32,
    } -> PageResponse<Pointers<ClientInfoV5>>;
    /// Windows Server 2012 and later.
    GetClient = DHCPSRV2 123 "R_DhcpV4GetClientInfo" { search: SearchInfo } -> ValueResponse<Option<ClientInfoPb>>;
    GetClientV4 = DHCPSRV 34 "R_DhcpGetClientInfoV4" { search: SearchInfo } -> ValueResponse<Option<ClientInfoV4>>;
    SetClientV4 = DHCPSRV 33 "R_DhcpSetClientInfoV4" { client: ClientInfoV4 } -> StatusResponse;
    DeleteClient = DHCPSRV 19 "R_DhcpDeleteClientInfo" { search: SearchInfo } -> StatusResponse;

    // Options.
    CreateOption = DHCPSRV2 14 "R_DhcpCreateOptionV5" {
        /// 0, or [`OPTION_IS_VENDOR`](crate::OPTION_IS_VENDOR).
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        option: OptionInfo,
    } -> StatusResponse;
    SetOptionInfo = DHCPSRV2 15 "R_DhcpSetOptionInfoV5" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        option: OptionInfo,
    } -> StatusResponse;
    GetOptionInfo = DHCPSRV2 16 "R_DhcpGetOptionInfoV5" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
    } -> ValueResponse<Option<OptionInfo>>;
    EnumOptions = DHCPSRV2 17 "R_DhcpEnumOptionsV5" {
        flags: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<OptionInfo>>;
    RemoveOption = DHCPSRV2 18 "R_DhcpRemoveOptionV5" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
    } -> StatusResponse;
    SetOptionValue = DHCPSRV2 19 "R_DhcpSetOptionValueV5" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo,
        value: OptionData,
    } -> StatusResponse;
    GetOptionValue = DHCPSRV2 21 "R_DhcpGetOptionValueV5" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo,
    } -> ValueResponse<Option<OptionValue>>;
    EnumOptionValues = DHCPSRV2 22 "R_DhcpEnumOptionValuesV5" {
        flags: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<OptionValue>>;
    RemoveOptionValue = DHCPSRV2 23 "R_DhcpRemoveOptionValueV5" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo,
    } -> StatusResponse;
    EnumClasses = DHCPSRV2 28 "R_DhcpEnumClasses" {
        reserved: u32,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<ClassInfo>>;
    GetAllOptionValues = DHCPSRV2 30 "R_DhcpGetAllOptionValues" {
        flags: u32,
        scope: OptionScopeInfo,
    } -> ValueResponse<Option<AllOptionValues>>;

    // Link-layer filters, on Windows Server 2008 R2 and later.
    AddFilter = DHCPSRV2 82 "R_DhcpAddFilterV4" {
        filter: FilterAddInfo,
        /// Replaces the filter with the same address, in either list.
        force: u32,
    } -> StatusResponse;
    DeleteFilter = DHCPSRV2 83 "R_DhcpDeleteFilterV4" { pattern: AddressPattern } -> StatusResponse;
    SetFilterSettings = DHCPSRV2 84 "R_DhcpSetFilterV4" { settings: FilterGlobalInfo } -> StatusResponse;
    GetFilterSettings = DHCPSRV2 85 "R_DhcpGetFilterV4" {} -> ValueResponse<FilterGlobalInfo>;
    EnumFilters = DHCPSRV2 86 "R_DhcpEnumFilterV4" {
        /// The last filter of the page before.
        resume_handle: AddressPattern,
        /// In bytes. The server takes 1 KiB to 64 KiB.
        preferred_maximum: u32,
        /// 0 for the list that denies, 1 for the one that allows.
        list: NdrEnum,
    } -> PageResponse<Array<FilterRecord>, AddressPattern>;

    // Failover, on Windows Server 2012 and later.
    GetFailoverRelationship = DHCPSRV2 92 "R_DhcpV4FailoverGetRelationship" {
        name: Option<WideString>,
    } -> ValueResponse<Option<FailoverRelationshipInfo>>;
    EnumFailoverRelationships = DHCPSRV2 93 "R_DhcpV4FailoverEnumRelationship" {
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<FailoverRelationshipInfo>>;
    GetScopeFailoverRelationship = DHCPSRV2 96 "R_DhcpV4FailoverGetScopeRelationship" {
        subnet: Address,
    } -> ValueResponse<Option<FailoverRelationshipInfo>>;
    GetFailoverStatistics = DHCPSRV2 97 "R_DhcpV4FailoverGetScopeStatistics" {
        subnet: Address,
    } -> ValueResponse<Option<FailoverStatistics>>;

    // Policies, on Windows Server 2012 and later.
    GetPolicyEnforcement = DHCPSRV2 106 "R_DhcpV4QueryPolicyEnforcement" {
        is_server: u32,
        subnet: Address,
    } -> ValueResponse<u32>;
    SetPolicyEnforcement = DHCPSRV2 107 "R_DhcpV4SetPolicyEnforcement" {
        is_server: u32,
        subnet: Address,
        enable: u32,
    } -> StatusResponse;
    CreatePolicy = DHCPSRV2 108 "R_DhcpV4CreatePolicy" { policy: PolicyInfo } -> StatusResponse;
    GetPolicy = DHCPSRV2 109 "R_DhcpV4GetPolicy" {
        is_server: u32,
        subnet: Address,
        name: Option<WideString>,
    } -> ValueResponse<Option<PolicyInfo>>;
    DeletePolicy = DHCPSRV2 111 "R_DhcpV4DeletePolicy" {
        is_server: u32,
        subnet: Address,
        name: Option<WideString>,
    } -> StatusResponse;
    EnumPolicies = DHCPSRV2 112 "R_DhcpV4EnumPolicies" {
        resume_handle: u32,
        /// In policies.
        preferred_maximum: u32,
        is_server: u32,
        /// 0.0.0.0 for the policies of the server.
        subnet: Address,
    } -> PageResponse<SizedArray<PolicyInfo>>;

    // DHCPv6, on Windows Server 2008 and later.
    CreateSubnet6 = DHCPSRV2 57 "R_DhcpCreateSubnetV6" { prefix: Address6, info: SubnetInfo6 } -> StatusResponse;
    EnumSubnets6 = DHCPSRV2 58 "R_DhcpEnumSubnetsV6" {
        resume_handle: u32,
        /// In prefixes.
        preferred_maximum: u32,
    } -> PageResponse<Array<Address6>>;
    AddSubnetElement6 = DHCPSRV2 59 "R_DhcpAddSubnetElementV6" {
        prefix: Address6,
        element: SubnetElement6,
    } -> StatusResponse;
    EnumSubnetElements6 = DHCPSRV2 60 "R_DhcpEnumSubnetElementsV6" {
        prefix: Address6,
        /// See [`element_type6`](crate::element_type6).
        element_type: NdrEnum,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<SubnetElement6>>;
    RemoveSubnetElement6 = DHCPSRV2 61 "R_DhcpRemoveSubnetElementV6" {
        prefix: Address6,
        element: SubnetElement6,
        force: NdrEnum,
    } -> StatusResponse;
    DeleteSubnet6 = DHCPSRV2 62 "R_DhcpDeleteSubnetV6" { prefix: Address6, force: NdrEnum } -> StatusResponse;
    GetSubnetInfo6 = DHCPSRV2 63 "R_DhcpGetSubnetInfoV6" { prefix: Address6 } -> ValueResponse<Option<SubnetInfo6>>;
    SetSubnetInfo6 = DHCPSRV2 67 "R_DhcpSetSubnetInfoV6" { prefix: Address6, info: SubnetInfo6 } -> StatusResponse;
    EnumClients6 = DHCPSRV2 64 "R_DhcpEnumSubnetClientsV6" {
        prefix: Address6,
        /// The last address of the page before.
        resume_handle: Address6,
        /// In bytes. The server takes 1 KiB to 64 KiB.
        preferred_maximum: u32,
    } -> PageResponse<Pointers<ClientInfo6>, Address6>;
    GetConfig6 = DHCPSRV2 66 "R_DhcpServerGetConfigV6" {
        scope: OptionScopeInfo6,
    } -> ValueResponse<Option<ServerConfig6>>;
    GetStatistics6 = DHCPSRV2 68 "R_DhcpGetMibInfoV6" {} -> ValueResponse<Option<MibInfo6>>;
    GetClient6 = DHCPSRV2 72 "R_DhcpGetClientInfoV6" { search: SearchInfo6 } -> ValueResponse<Option<ClientInfo6>>;
    DeleteClient6 = DHCPSRV2 73 "R_DhcpDeleteClientInfoV6" { search: SearchInfo6 } -> StatusResponse;
    EnumOptions6 = DHCPSRV2 50 "R_DhcpEnumOptionsV6" {
        flags: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<OptionInfo>>;
    SetOptionValue6 = DHCPSRV2 52 "R_DhcpSetOptionValueV6" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo6,
        value: OptionData,
    } -> StatusResponse;
    EnumOptionValues6 = DHCPSRV2 53 "R_DhcpEnumOptionValuesV6" {
        flags: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo6,
        resume_handle: u32,
        /// In bytes.
        preferred_maximum: u32,
    } -> PageResponse<Array<OptionValue>>;
    RemoveOptionValue6 = DHCPSRV2 54 "R_DhcpRemoveOptionValueV6" {
        flags: u32,
        id: u32,
        class_name: Option<WideString>,
        vendor_name: Option<WideString>,
        scope: OptionScopeInfo6,
    } -> StatusResponse;
}

enumerations! {
    EnumSubnets: Array<Address>, u32;
    EnumSubnetElements: Array<SubnetElement>, u32;
    EnumClients: Pointers<ClientInfoPb>, u32;
    EnumClientsV5: Pointers<ClientInfoV5>, u32;
    EnumOptions: Array<OptionInfo>, u32;
    EnumOptionValues: Array<OptionValue>, u32;
    EnumClasses: Array<ClassInfo>, u32;
    EnumFilters: Array<FilterRecord>, AddressPattern;
    EnumFailoverRelationships: Array<FailoverRelationshipInfo>, u32;
    EnumPolicies: SizedArray<PolicyInfo>, u32;
    EnumSubnets6: Array<Address6>, u32;
    EnumSubnetElements6: Array<SubnetElement6>, u32;
    EnumClients6: Pointers<ClientInfo6>, Address6;
    EnumOptions6: Array<OptionInfo>, u32;
    EnumOptionValues6: Array<OptionValue>, u32;
}
