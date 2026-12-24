//! The structures of the methods ([MS-DFSNM] 2.2), as they are on the wire.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{WideString, ndr_struct, ndr_union};
use ironmsrpc_pdu::SyntaxId;

/// `netdfs` v3.0.
pub const NETDFS: SyntaxId = SyntaxId::new(
    Uuid::new(
        0x4FC7_42E0,
        0x4A10,
        0x11CF,
        [0x82, 0x73, 0x00, 0xAA, 0x00, 0x4A, 0xE6, 0x73],
    ),
    3,
    0,
);
/// The named pipe of [`NETDFS`].
pub const PIPE: &str = "netdfs";

/// Win32 errors of the methods.
pub mod error {
    pub const SUCCESS: u32 = 0;
    /// The folder or the root has no such target.
    pub const FILE_NOT_FOUND: u32 = 2;
    pub const ACCESS_DENIED: u32 = 5;
    pub const NOT_SUPPORTED: u32 = 50;
    /// The folder, or its target, is already there, or folders are below its path.
    pub const FILE_EXISTS: u32 = 80;
    pub const INVALID_PARAMETER: u32 = 87;
    /// What Windows 2000 answers to a level that it does not have.
    pub const INVALID_LEVEL: u32 = 124;
    /// The namespace is already there.
    pub const ALREADY_EXISTS: u32 = 183;
    pub const NO_MORE_ITEMS: u32 = 259;
    pub const NOT_FOUND: u32 = 1168;
    /// The server looked for the share of the target, and there is none.
    pub const SHARE_NOT_FOUND: u32 = 2310;
}

/// The bits of `PropertyFlags`.
pub mod property {
    /// Clients get only targets of their own site.
    pub const INSITE_REFERRALS: u32 = 0x01;
    /// Servers read the namespace from any domain controller. Only for the root of a domain-based namespace.
    pub const ROOT_SCALABILITY: u32 = 0x02;
    /// Targets are ordered by the cost of their site. Only for a root.
    pub const SITE_COSTING: u32 = 0x04;
    /// Clients go back to a better target when it returns.
    pub const TARGET_FAILBACK: u32 = 0x08;
    pub const CLUSTER_ENABLED: u32 = 0x10;
    /// Access-based enumeration.
    pub const ACCESS_BASED_ENUMERATION: u32 = 0x20;
}

/// The bits of `DFS_STORAGE_INFO.State`.
pub mod target_state {
    pub const OFFLINE: u32 = 1;
    pub const ONLINE: u32 = 2;
}

/// The bits of `Flags` of `NetrDfsAdd`.
pub mod add {
    /// Fail when the folder is already there, instead of adding a target to it.
    pub const NEW_FOLDER: u32 = 1;
    /// Do not look whether the target exists.
    pub const UNCHECKED: u32 = 2;
}

/// `Flags` of `NetrDfsMove`: take the place of a folder that has the new path.
pub const MOVE_REPLACE: u32 = 1;
/// `Flags` of the methods that remove the target of a root: only from the directory, when its server is gone.
pub const REMOVE_FORCED: u32 = 0x8000_0000;

/// The bits of the `State` of a root or a folder.
pub(crate) mod volume {
    pub(crate) const STATES: u32 = 0x0F;
    pub(crate) const STANDALONE: u32 = 0x100;
    pub(crate) const AD_BLOB: u32 = 0x200;
    pub(crate) const FLAVORS: u32 = 0x300;
}

ndr_struct! {
    /// `DFS_TARGET_PRIORITY`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct TargetPriorityInfo {
        /// `DFS_TARGET_PRIORITY_CLASS`, of 32 bits.
        pub class: u32,
        pub rank: u16,
        pub reserved: u16,
    }
}

ndr_struct! {
    /// `DFS_STORAGE_INFO`: a target.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct StorageInfo {
        /// See [`target_state`].
        pub state: u32,
        pub server_name: Option<WideString>,
        pub share_name: Option<WideString>,
    }
}

ndr_struct! {
    /// `DFS_STORAGE_INFO_1`: a target with its priority.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct StorageInfo1 {
        /// See [`target_state`].
        pub state: u32,
        pub server_name: Option<WideString>,
        pub share_name: Option<WideString>,
        pub priority: TargetPriorityInfo,
    }
}

ndr_struct! {
    /// `DFS_INFO_1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info1 {
        pub entry_path: Option<WideString>,
    }
}

ndr_struct! {
    /// `DFS_INFO_2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info2 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        pub number_of_storages: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_3`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info3 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        pub number_of_storages: u32,
        pub storage: Option<Vec<StorageInfo>>,
    }
}

ndr_struct! {
    /// `DFS_INFO_4`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info4 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        /// In seconds.
        pub timeout: u32,
        pub guid: Uuid,
        pub number_of_storages: u32,
        pub storage: Option<Vec<StorageInfo>>,
    }
}

ndr_struct! {
    /// `DFS_INFO_5`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info5 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        pub timeout: u32,
        pub guid: Uuid,
        /// See [`property`].
        pub property_flags: u32,
        pub metadata_size: u32,
        pub number_of_storages: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_6`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info6 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        pub timeout: u32,
        pub guid: Uuid,
        pub property_flags: u32,
        pub metadata_size: u32,
        pub number_of_storages: u32,
        pub storage: Option<Vec<StorageInfo1>>,
    }
}

ndr_struct! {
    /// `DFS_INFO_7`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info7 {
        pub generation: Uuid,
    }
}

ndr_struct! {
    /// `DFS_INFO_8`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info8 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        pub timeout: u32,
        pub guid: Uuid,
        pub property_flags: u32,
        pub metadata_size: u32,
        pub security_descriptor_length: u32,
        pub security_descriptor: Option<Vec<u8>>,
        pub number_of_storages: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_9`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info9 {
        pub entry_path: Option<WideString>,
        pub comment: Option<WideString>,
        pub state: u32,
        pub timeout: u32,
        pub guid: Uuid,
        pub property_flags: u32,
        pub metadata_size: u32,
        pub security_descriptor_length: u32,
        pub security_descriptor: Option<Vec<u8>>,
        pub number_of_storages: u32,
        pub storage: Option<Vec<StorageInfo1>>,
    }
}

ndr_struct! {
    /// `DFS_INFO_50`: the version of the metadata of a namespace.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info50 {
        pub major: u32,
        pub minor: u32,
        /// 1: access-based enumeration.
        pub capabilities: u64,
    }
}

ndr_struct! {
    /// `DFS_INFO_100`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info100 {
        pub comment: Option<WideString>,
    }
}

ndr_struct! {
    /// `DFS_INFO_101`, for a root, a folder or a target.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info101 {
        pub state: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_102`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info102 {
        /// In seconds.
        pub timeout: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_103`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info103 {
        /// Which flags change.
        pub property_flag_mask: u32,
        /// See [`property`].
        pub property_flags: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_104`, for a target.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info104 {
        pub priority: TargetPriorityInfo,
    }
}

ndr_struct! {
    /// `DFS_INFO_105`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info105 {
        pub comment: Option<WideString>,
        pub state: u32,
        pub timeout: u32,
        pub property_flag_mask: u32,
        pub property_flags: u32,
    }
}

ndr_struct! {
    /// `DFS_INFO_106`, for a target.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Info106 {
        pub state: u32,
        pub priority: TargetPriorityInfo,
    }
}

ndr_struct! {
    /// `DFS_INFO_107`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info107 {
        pub comment: Option<WideString>,
        pub state: u32,
        pub timeout: u32,
        pub property_flag_mask: u32,
        pub property_flags: u32,
        pub security_descriptor_length: u32,
        pub security_descriptor: Option<Vec<u8>>,
    }
}

ndr_struct! {
    /// `DFSM_ROOT_LIST_ENTRY`: `\\server\share`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RootListEntry {
        pub server_share: Option<WideString>,
    }
}

ndr_struct! {
    /// `DFSM_ROOT_LIST`: the targets of a root to tell of a change, which the server did not tell itself.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct RootList {
        pub count: u32,
        pub entries: Vec<RootListEntry>,
    }
}

ndr_struct! {
    /// `DFS_INFO_150`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info150 {
        pub security_descriptor_length: u32,
        pub security_descriptor: Option<Vec<u8>>,
    }
}

ndr_struct! {
    /// `DFS_INFO_200`: the name of a domain-based namespace.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info200 {
        pub name: Option<WideString>,
    }
}

ndr_struct! {
    /// `DFS_INFO_300`: a root that a server hosts.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Info300 {
        pub flags: u32,
        pub name: Option<WideString>,
    }
}

ndr_union! {
    /// `DFS_INFO_STRUCT`: up to 100, and 150, the levels of `NetrDfsGetInfo`; from 100, those of `NetrDfsSetInfo`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Info: u32 {
        1 => Level1(Option<Info1>),
        2 => Level2(Option<Info2>),
        3 => Level3(Option<Info3>),
        4 => Level4(Option<Info4>),
        5 => Level5(Option<Info5>),
        6 => Level6(Option<Info6>),
        7 => Level7(Option<Info7>),
        8 => Level8(Option<Info8>),
        9 => Level9(Option<Info9>),
        50 => Level50(Option<Info50>),
        100 => Level100(Option<Info100>),
        101 => Level101(Option<Info101>),
        102 => Level102(Option<Info102>),
        103 => Level103(Option<Info103>),
        104 => Level104(Option<Info104>),
        105 => Level105(Option<Info105>),
        106 => Level106(Option<Info106>),
        107 => Level107(Option<Info107>),
        150 => Level150(Option<Info150>),
    }
}

macro_rules! containers {
    ($($name:ident: $element:ty, $doc:literal;)*) => {$(
        ndr_struct! {
            #[doc = $doc]
            #[derive(Debug, Clone, PartialEq, Eq, Default)]
            pub struct $name {
                pub entries_read: u32,
                pub buffer: Option<Vec<$element>>,
            }
        }

        impl From<Vec<$element>> for $name {
            fn from(elements: Vec<$element>) -> Self {
                Self {
                    entries_read: count_of(&elements),
                    buffer: Some(elements),
                }
            }
        }
    )*};
}

/// More elements than that do not encode.
pub(crate) fn count_of<T>(elements: &[T]) -> u32 {
    u32::try_from(elements.len()).unwrap_or(u32::MAX)
}

containers! {
    Container1: Info1, "`DFS_INFO_1_CONTAINER`.";
    Container2: Info2, "`DFS_INFO_2_CONTAINER`.";
    Container3: Info3, "`DFS_INFO_3_CONTAINER`.";
    Container4: Info4, "`DFS_INFO_4_CONTAINER`.";
    Container5: Info5, "`DFS_INFO_5_CONTAINER`.";
    Container6: Info6, "`DFS_INFO_6_CONTAINER`.";
    Container8: Info8, "`DFS_INFO_8_CONTAINER`.";
    Container9: Info9, "`DFS_INFO_9_CONTAINER`.";
    Container200: Info200, "`DFS_INFO_200_CONTAINER`.";
    Container300: Info300, "`DFS_INFO_300_CONTAINER`.";
}

ndr_union! {
    /// The union of `DFS_INFO_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Container: u32 {
        1 => Level1(Option<Container1>),
        2 => Level2(Option<Container2>),
        3 => Level3(Option<Container3>),
        4 => Level4(Option<Container4>),
        5 => Level5(Option<Container5>),
        6 => Level6(Option<Container6>),
        8 => Level8(Option<Container8>),
        9 => Level9(Option<Container9>),
        200 => Level200(Option<Container200>),
        300 => Level300(Option<Container300>),
    }
}

impl Default for Container {
    fn default() -> Self {
        Self::Level1(None)
    }
}

ndr_struct! {
    /// `DFS_INFO_ENUM_STRUCT`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct EnumInfo {
        pub level: u32,
        pub container: Container,
    }
}

ndr_struct! {
    /// `DFS_SUPPORTED_NAMESPACE_VERSION_INFO`. A version is 0.0 when it is not known.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct SupportedVersions {
        pub domain_major: u32,
        pub domain_minor: u32,
        /// 1: access-based enumeration.
        pub domain_capabilities: u64,
        pub standalone_major: u32,
        pub standalone_minor: u32,
        pub standalone_capabilities: u64,
    }
}
