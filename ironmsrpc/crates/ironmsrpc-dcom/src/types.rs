//! The NDR structures of [MS-DCOM] 2.2.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::ndr_struct;

use crate::objref::DualStringArray;

ndr_struct! {
    /// `COMVERSION`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
    pub struct ComVersion {
        pub major: u16,
        pub minor: u16,
    }
}

impl core::fmt::Display for ComVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

ndr_struct! {
    /// `ORPC_EXTENT`: out-of-band data identified by a GUID; `data` is padded to a multiple of 8 bytes.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OrpcExtent {
        pub id: Uuid,
        /// Size of the data without its padding.
        pub size: u32,
        pub data: Vec<u8>,
    }
}

impl OrpcExtent {
    pub fn new(id: Uuid, mut data: Vec<u8>) -> Self {
        let size = u32::try_from(data.len()).unwrap_or(u32::MAX);
        data.resize(data.len().next_multiple_of(8), 0);
        Self { id, size, data }
    }

    /// The data without its padding.
    pub fn payload(&self) -> &[u8] {
        let size = usize::try_from(self.size).unwrap_or(usize::MAX).min(self.data.len());
        &self.data[..size]
    }
}

ndr_struct! {
    /// `ORPC_EXTENT_ARRAY`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OrpcExtentArray {
        /// Number of non-null extents.
        pub size: u32,
        pub reserved: u32,
        /// `(size + 1) & !1` entries.
        pub extent: Option<Vec<Option<OrpcExtent>>>,
    }
}

impl OrpcExtentArray {
    pub fn new(extents: Vec<OrpcExtent>) -> Self {
        let size = u32::try_from(extents.len()).unwrap_or(u32::MAX);
        let mut entries: Vec<_> = extents.into_iter().map(Some).collect();
        entries.resize(entries.len().next_multiple_of(2), None);
        Self {
            size,
            reserved: 0,
            extent: Some(entries),
        }
    }

    /// The extents that are present.
    pub fn extents(&self) -> impl Iterator<Item = &OrpcExtent> {
        self.extent.iter().flatten().flatten()
    }
}

ndr_struct! {
    /// `ORPCTHIS`: the implicit first argument of an ORPC request, and the first argument of activation calls.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OrpcThis {
        pub version: ComVersion,
        pub flags: u32,
        pub reserved1: u32,
        /// The causality ID: the same for all the calls one logical operation makes.
        pub cid: Uuid,
        pub extensions: Option<OrpcExtentArray>,
    }
}

impl OrpcThis {
    /// An `ORPCTHIS` with the client version, no flags and no extensions.
    pub fn new(cid: Uuid) -> Self {
        Self {
            version: crate::CLIENT_VERSION,
            flags: 0,
            reserved1: 0,
            cid,
            extensions: None,
        }
    }
}

ndr_struct! {
    /// `ORPCTHAT`: the implicit first result of an ORPC response.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct OrpcThat {
        pub flags: u32,
        pub extensions: Option<OrpcExtentArray>,
    }
}

ndr_struct! {
    /// `MInterfacePointer`: an NDR envelope around an [`ObjRef`](crate::ObjRef).
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct MInterfacePointer {
        pub cnt_data: u32,
        pub data: Vec<u8>,
    }
}

impl MInterfacePointer {
    pub fn new(data: Vec<u8>) -> Self {
        Self {
            cnt_data: u32::try_from(data.len()).unwrap_or(u32::MAX),
            data,
        }
    }

    /// Wraps an object reference.
    pub fn from_objref(objref: &crate::ObjRef) -> Self {
        Self::new(objref.to_bytes())
    }

    /// The object reference inside.
    pub fn objref(&self) -> ironmsrpc_core::DecodeResult<crate::ObjRef> {
        crate::ObjRef::from_bytes(&self.data)
    }
}

ndr_struct! {
    /// `STDOBJREF`: a standard object reference (the NDR form; [`ObjRef`](crate::ObjRef) holds the packet form).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct StdObjRef {
        pub flags: u32,
        pub public_refs: u32,
        pub oxid: u64,
        pub oid: u64,
        pub ipid: Uuid,
    }
}

impl StdObjRef {
    /// The client is asked not to ping the object.
    pub const SORF_NOPING: u32 = 0x0000_1000;
    pub const SIZE: usize = 40;

    /// Whether the client keeps the object alive with pings ([MS-DCOM] 3.2.6.1).
    pub const fn is_pinged(&self) -> bool {
        self.flags & Self::SORF_NOPING == 0
    }
}

ndr_struct! {
    /// `DUALSTRINGARRAY` in its NDR form: the bindings as an array of 16-bit units.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DualStringArrayNdr {
        pub num_entries: u16,
        pub security_offset: u16,
        pub string_array: Vec<u16>,
    }
}

impl From<&DualStringArray> for DualStringArrayNdr {
    fn from(array: &DualStringArray) -> Self {
        let (string_array, security_offset) = array.to_units();
        Self {
            num_entries: u16::try_from(string_array.len()).unwrap_or(u16::MAX),
            security_offset,
            string_array,
        }
    }
}

impl DualStringArrayNdr {
    /// The string and security bindings. An array of another length than its count is an error.
    pub fn bindings(&self) -> ironmsrpc_core::DecodeResult<DualStringArray> {
        if usize::from(self.num_entries) != self.string_array.len() {
            return Err(ironmsrpc_core::DecodeError::invalid_field(
                "DUALSTRINGARRAY",
                "wNumEntries",
                format!("{} for an array of {}", self.num_entries, self.string_array.len()),
            ));
        }
        DualStringArray::from_units(&self.string_array, self.security_offset)
    }
}

ndr_struct! {
    /// `REMQIRESULT`: the result of `RemQueryInterface` for one IID.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RemQiResult {
        pub hresult: u32,
        pub std: StdObjRef,
    }
}

ndr_struct! {
    /// `REMINTERFACEREF`: references to add to or release from an interface.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct RemInterfaceRef {
        pub ipid: Uuid,
        pub public_refs: u32,
        pub private_refs: u32,
    }
}
