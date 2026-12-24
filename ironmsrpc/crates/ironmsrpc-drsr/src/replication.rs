//! The state of the replication of a domain controller ([MS-DRSR] 4.1.13), and the call that starts it (4.1.23).

use std::time::{Duration, SystemTime};

use ironmsrpc_core::{DecodeResult, EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, Full, NdrDecoder, NdrEncoder, NdrSyntax, WideString, ndr_struct, ndr_union};

pub const OPNUM_REPLICA_SYNC: u16 = 2;
pub const OPNUM_GET_REPL_INFO: u16 = 19;

/// `DS_REPL_INFO` codes: what [`ReplInfoRequestV2::info_type`] asks for, and the arm of [`ReplInfoReply`] that answers.
pub mod repl_info {
    pub const NEIGHBORS: u32 = 0;
    pub const CONNECT_FAILURES: u32 = 3;
    pub const LINK_FAILURES: u32 = 4;
    pub const PENDING_OPERATIONS: u32 = 5;
    pub const CURSORS_3_FOR_NC: u32 = 8;
    pub const METADATA_2_FOR_OBJECT: u32 = 9;
    pub const METADATA_2_FOR_ATTRIBUTE_VALUE: u32 = 10;
    /// The partners that this server notifies of its changes.
    pub const REPS_TO: u32 = 0xFFFF_FFFE;
}

/// `DS_REPL_INFO_FLAG_IMPROVE_LINKED_ATTRS`: the stamps of the attributes whose values have their own stamps too.
pub const REPL_INFO_LINKED_ATTRIBUTES: u32 = 1;

/// The enumeration context after the last page.
pub const NO_MORE_ENTRIES: u32 = 0xFFFF_FFFF;

/// `DRS_OPTIONS` bits ([MS-DRSR] 5.41) of a partner, of an operation, and of
/// [`DrsClient::replicate`](crate::DrsClient::replicate).
pub mod drs_option {
    /// The call returns before the replication: the result is in the state of the partner later.
    pub const ASYNC: u32 = 0x0000_0001;
    /// From all partners: the source of the call does not count.
    pub const ALL_SOURCES: u32 = 0x0000_0008;
    /// A replica that can be written, not a read-only one.
    pub const WRITABLE: u32 = 0x0000_0010;
    pub const AT_STARTUP: u32 = 0x0000_0020;
    pub const SCHEDULED: u32 = 0x0000_0040;
    /// All updates again, also those that the server has.
    pub const FULL: u32 = 0x0000_8000;
    /// Before the other operations in the queue.
    pub const URGENT: u32 = 0x0008_0000;
}

ndr_struct! {
    /// `DRS_MSG_GETREPLINFO_REQ_V2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReplInfoRequestV2 {
        /// A code of [`repl_info`].
        pub info_type: u32,
        /// The distinguished name of the object or the naming context.
        pub object: Option<WideString>,
        pub source_dsa_guid: Uuid,
        pub flags: u32,
        pub attribute: Option<WideString>,
        pub value: Option<WideString>,
        pub context: u32,
    }
}

ndr_union! {
    /// The version of `DRS_MSG_GETREPLINFO_REQ` that this crate sends.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ReplInfoRequest: u32 {
        2 => V2(ReplInfoRequestV2),
    }
}

impl Default for ReplInfoRequest {
    fn default() -> Self {
        Self::V2(ReplInfoRequestV2::default())
    }
}

ndr_struct! {
    /// `FILETIME`: 100 ns since 1601, in two halves.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DrsTime {
        pub low: u32,
        pub high: u32,
    }
}

impl DrsTime {
    /// 1601 to 1970, in 100 ns.
    const UNIX_EPOCH: u64 = 116_444_736_000_000_000;

    pub fn new(ticks: u64) -> Self {
        Self {
            low: (ticks & 0xFFFF_FFFF) as u32,
            high: (ticks >> 32) as u32,
        }
    }

    /// `None` for 0, which is "never".
    pub fn to_system_time(self) -> Option<SystemTime> {
        let ticks = u64::from(self.high) << 32 | u64::from(self.low);
        if ticks == 0 {
            return None;
        }
        let of = |ticks: u64| Duration::new(ticks / 10_000_000, (ticks % 10_000_000) as u32 * 100);
        match ticks.checked_sub(Self::UNIX_EPOCH) {
            Some(after) => SystemTime::UNIX_EPOCH.checked_add(of(after)),
            None => SystemTime::UNIX_EPOCH.checked_sub(of(Self::UNIX_EPOCH - ticks)),
        }
    }
}

ndr_struct! {
    /// `DS_REPL_NEIGHBORW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Neighbor {
        pub naming_context: Option<WideString>,
        pub source_dsa: Option<WideString>,
        pub source_address: Option<WideString>,
        pub transport: Option<WideString>,
        pub options: u32,
        pub reserved: u32,
        pub naming_context_guid: Uuid,
        pub source_dsa_guid: Uuid,
        pub source_invocation_id: Uuid,
        pub transport_guid: Uuid,
        pub last_object_change_synced: i64,
        pub attribute_filter: i64,
        pub last_success: DrsTime,
        pub last_attempt: DrsTime,
        pub last_result: u32,
        pub consecutive_failures: u32,
    }
}

ndr_struct! {
    /// `DS_REPL_NEIGHBORSW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Neighbors {
        pub count: u32,
        pub reserved: u32,
        pub items: Vec<Neighbor>,
    }
}

ndr_struct! {
    /// `DS_REPL_KCC_DSA_FAILUREW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DsaFailure {
        pub dsa: Option<WideString>,
        pub dsa_guid: Uuid,
        pub first_failure: DrsTime,
        pub count: u32,
        pub last_result: u32,
    }
}

ndr_struct! {
    /// `DS_REPL_KCC_DSA_FAILURESW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DsaFailures {
        pub count: u32,
        pub reserved: u32,
        pub items: Vec<DsaFailure>,
    }
}

ndr_struct! {
    /// `DS_REPL_OPW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PendingOperation {
        pub enqueued: DrsTime,
        pub serial_number: u32,
        pub priority: u32,
        pub kind: ironmsrpc_ndr::NdrEnum,
        pub options: u32,
        pub naming_context: Option<WideString>,
        pub dsa: Option<WideString>,
        pub dsa_address: Option<WideString>,
        pub naming_context_guid: Uuid,
        pub dsa_guid: Uuid,
    }
}

ndr_struct! {
    /// `DS_REPL_PENDING_OPSW`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct PendingOperations {
        pub current_started: DrsTime,
        pub count: u32,
        pub items: Vec<PendingOperation>,
    }
}

ndr_struct! {
    /// `DS_REPL_CURSOR_3W`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Cursor {
        pub invocation_id: Uuid,
        pub attribute_filter: i64,
        pub last_success: DrsTime,
        pub source_dsa: Option<WideString>,
    }
}

ndr_struct! {
    /// `DS_REPL_CURSORS_3W`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct Cursors {
        pub count: u32,
        pub context: u32,
        pub items: Vec<Cursor>,
    }
}

ndr_struct! {
    /// `DS_REPL_ATTR_META_DATA_2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AttributeStamp {
        pub attribute: Option<WideString>,
        pub version: u32,
        pub changed: DrsTime,
        pub invocation_id: Uuid,
        pub originating_usn: i64,
        pub local_usn: i64,
        pub dsa: Option<WideString>,
    }
}

ndr_struct! {
    /// `DS_REPL_OBJ_META_DATA_2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct AttributeStamps {
        pub count: u32,
        pub reserved: u32,
        pub items: Vec<AttributeStamp>,
    }
}

ndr_struct! {
    /// `DS_REPL_VALUE_META_DATA_2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ValueStamp {
        pub attribute: Option<WideString>,
        pub value: Option<WideString>,
        pub data_size: u32,
        pub data: Full<Vec<u8>>,
        pub deleted: DrsTime,
        pub created: DrsTime,
        pub version: u32,
        pub changed: DrsTime,
        pub invocation_id: Uuid,
        pub originating_usn: i64,
        pub local_usn: i64,
        pub dsa: Option<WideString>,
    }
}

ndr_struct! {
    /// `DS_REPL_ATTR_VALUE_META_DATA_2`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ValueStamps {
        pub count: u32,
        pub context: u32,
        pub items: Vec<ValueStamp>,
    }
}

ndr_union! {
    /// The arms of `DRS_MSG_GETREPLINFO_REPLY` that this crate asks for, by the code of [`repl_info`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ReplInfoReply: u32 {
        0 => Neighbors(Option<Neighbors>),
        3 => ConnectFailures(Option<DsaFailures>),
        4 => LinkFailures(Option<DsaFailures>),
        5 => PendingOperations(Option<PendingOperations>),
        8 => Cursors(Option<Cursors>),
        9 => AttributeStamps(Option<AttributeStamps>),
        10 => ValueStamps(Option<ValueStamps>),
        0xFFFF_FFFE => RepsTo(Option<Neighbors>),
    }
}

impl Default for ReplInfoReply {
    fn default() -> Self {
        Self::Neighbors(None)
    }
}

/// `IDL_DRSGetReplInfo` request.
pub fn get_repl_info_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    request: &ReplInfoRequestV2,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&2u32)?;
    e.write_value(&ReplInfoRequest::V2(request.clone()))?;
    Ok(e.into_inner())
}

/// `IDL_DRSGetReplInfo` response: the reply and the Win32 status.
pub fn get_repl_info_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<(ReplInfoReply, u32)> {
    let mut d = NdrDecoder::new(syntax, stub);
    let _version: u32 = d.read_value()?;
    Ok((d.read_value()?, d.read_value()?))
}

ndr_struct! {
    /// `DSNAME`: a directory object, here by its distinguished name only.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct DsName {
        pub size: u32,
        pub sid_size: u32,
        pub guid: Uuid,
        pub sid: [u8; 28],
        /// Without the NUL at the end of `name`.
        pub name_length: u32,
        pub name: Vec<u16>,
    }
}

impl DsName {
    pub fn new(distinguished_name: &str) -> Self {
        let mut name: Vec<u16> = distinguished_name.encode_utf16().collect();
        let name_length = u32::try_from(name.len()).unwrap_or(u32::MAX);
        name.push(0);
        Self {
            // The fields before the name have 56 bytes.
            size: u32::try_from(56 + 2 * name.len()).unwrap_or(u32::MAX),
            name_length,
            name,
            ..Self::default()
        }
    }

    pub fn distinguished_name(&self) -> String {
        let end = self.name.iter().position(|&unit| unit == 0).unwrap_or(self.name.len());
        String::from_utf16_lossy(self.name.split_at(end).0)
    }
}

ndr_struct! {
    /// `DRS_MSG_REPSYNC_V1`.
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    pub struct ReplicaSyncV1 {
        /// Never null.
        pub naming_context: Option<DsName>,
        pub source_dsa_guid: Uuid,
        /// Not used here: the source by its address, a string of bytes.
        pub source_address: Option<u8>,
        pub options: u32,
    }
}

ndr_union! {
    /// The version of `DRS_MSG_REPSYNC` that servers of every version take.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ReplicaSync: u32 {
        1 => V1(ReplicaSyncV1),
    }
}

impl Default for ReplicaSync {
    fn default() -> Self {
        Self::V1(ReplicaSyncV1::default())
    }
}

/// `IDL_DRSReplicaSync` request, from the partner with the DSA GUID `source`. The response is a Win32 status.
pub fn replica_sync_stub(
    syntax: NdrSyntax,
    handle: &ContextHandle,
    naming_context: &str,
    source: Uuid,
    options: u32,
) -> EncodeResult<Vec<u8>> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(handle)?;
    e.write_value(&1u32)?;
    e.write_value(&ReplicaSync::V1(ReplicaSyncV1 {
        naming_context: Some(DsName::new(naming_context)),
        source_dsa_guid: source,
        source_address: None,
        options,
    }))?;
    Ok(e.into_inner())
}

/// `IDL_DRSReplicaSync` response: the Win32 status.
pub fn replica_sync_response(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<u32> {
    NdrDecoder::new(syntax, stub).read_value()
}

fn text(value: Option<WideString>) -> Option<String> {
    value.map(|v| v.0)
}

/// A domain controller that this one replicates a naming context with, from [`Neighbor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationPartner {
    pub naming_context: String,
    /// The distinguished name of its `nTDSDSA` object.
    pub dsa: Option<String>,
    /// The GUID of that object, which [`DrsClient::replicate`](crate::DrsClient::replicate) takes.
    pub dsa_guid: Uuid,
    /// Its name on the network.
    pub address: Option<String>,
    pub invocation_id: Uuid,
    /// [`drs_option`] bits.
    pub options: u32,
    /// The last change of an object, and of the attributes, that came from it, as its update sequence number (USN).
    pub last_object_change_synced: i64,
    pub attribute_filter: i64,
    pub last_success: Option<SystemTime>,
    pub last_attempt: Option<SystemTime>,
    /// The Win32 status of the last attempt.
    pub last_result: u32,
    pub consecutive_failures: u32,
}

impl From<Neighbor> for ReplicationPartner {
    fn from(n: Neighbor) -> Self {
        Self {
            naming_context: text(n.naming_context).unwrap_or_default(),
            dsa: text(n.source_dsa),
            dsa_guid: n.source_dsa_guid,
            address: text(n.source_address),
            invocation_id: n.source_invocation_id,
            options: n.options,
            last_object_change_synced: n.last_object_change_synced,
            attribute_filter: n.attribute_filter,
            last_success: n.last_success.to_system_time(),
            last_attempt: n.last_attempt.to_system_time(),
            last_result: n.last_result,
            consecutive_failures: n.consecutive_failures,
        }
    }
}

/// A domain controller that this one could not replicate from, from [`DsaFailure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationFailure {
    /// Whether no connection could be made at all, rather than the replication over it.
    pub is_connection: bool,
    pub dsa: Option<String>,
    pub dsa_guid: Uuid,
    pub first_failure: Option<SystemTime>,
    pub count: u32,
    /// The Win32 status of the last one.
    pub last_result: u32,
}

impl ReplicationFailure {
    pub(crate) fn new(failure: DsaFailure, is_connection: bool) -> Self {
        Self {
            is_connection,
            dsa: text(failure.dsa),
            dsa_guid: failure.dsa_guid,
            first_failure: failure.first_failure.to_system_time(),
            count: failure.count,
            last_result: failure.last_result,
        }
    }
}

/// `DS_REPL_OP_TYPE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationKind {
    Sync,
    Add,
    Delete,
    Modify,
    UpdateReferences,
    Other(u16),
}

/// An operation in the replication queue, from [`PendingOperation`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedOperation {
    pub enqueued: Option<SystemTime>,
    pub serial_number: u32,
    /// Those with a higher one go first.
    pub priority: u32,
    pub kind: OperationKind,
    /// [`drs_option`] bits.
    pub options: u32,
    pub naming_context: String,
    pub dsa: Option<String>,
    pub dsa_guid: Uuid,
    pub address: Option<String>,
}

impl From<PendingOperation> for QueuedOperation {
    fn from(o: PendingOperation) -> Self {
        Self {
            enqueued: o.enqueued.to_system_time(),
            serial_number: o.serial_number,
            priority: o.priority,
            kind: match o.kind.0 {
                0 => OperationKind::Sync,
                1 => OperationKind::Add,
                2 => OperationKind::Delete,
                3 => OperationKind::Modify,
                4 => OperationKind::UpdateReferences,
                other => OperationKind::Other(other),
            },
            options: o.options,
            naming_context: text(o.naming_context).unwrap_or_default(),
            dsa: text(o.dsa),
            dsa_guid: o.dsa_guid,
            address: text(o.dsa_address),
        }
    }
}

/// The replication queue of a domain controller.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplicationQueue {
    /// When the first operation started; `None` when none runs.
    pub current_started: Option<SystemTime>,
    pub operations: Vec<QueuedOperation>,
}

/// How far a naming context is up to date with the changes that a domain controller made, from [`Cursor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicationCursor {
    pub invocation_id: Uuid,
    /// `None` for one that is no longer there.
    pub dsa: Option<String>,
    /// All the changes up to this USN of that domain controller are here.
    pub usn: i64,
    pub last_success: Option<SystemTime>,
}

impl From<Cursor> for ReplicationCursor {
    fn from(c: Cursor) -> Self {
        Self {
            invocation_id: c.invocation_id,
            dsa: text(c.source_dsa),
            usn: c.attribute_filter,
            last_success: c.last_success.to_system_time(),
        }
    }
}

/// The last change of an attribute of an object, from [`AttributeStamp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeChange {
    pub attribute: String,
    /// How many times it changed.
    pub version: u32,
    pub changed: Option<SystemTime>,
    /// The domain controller where it was made.
    pub dsa: Option<String>,
    pub invocation_id: Uuid,
    pub originating_usn: i64,
    /// The USN of the change on the server that answers.
    pub local_usn: i64,
}

impl From<AttributeStamp> for AttributeChange {
    fn from(s: AttributeStamp) -> Self {
        Self {
            attribute: text(s.attribute).unwrap_or_default(),
            version: s.version,
            changed: s.changed.to_system_time(),
            dsa: text(s.dsa),
            invocation_id: s.invocation_id,
            originating_usn: s.originating_usn,
            local_usn: s.local_usn,
        }
    }
}

/// The last change of a value of a linked attribute, such as a member of a group, from [`ValueStamp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueChange {
    /// The distinguished name that the value has.
    pub value: String,
    pub created: Option<SystemTime>,
    /// When the value was removed; `None` while it is there.
    pub deleted: Option<SystemTime>,
    /// The attribute, and the last change.
    pub change: AttributeChange,
}

impl From<ValueStamp> for ValueChange {
    fn from(s: ValueStamp) -> Self {
        Self {
            value: text(s.value).unwrap_or_default(),
            created: s.created.to_system_time(),
            deleted: s.deleted.to_system_time(),
            change: AttributeChange {
                attribute: text(s.attribute).unwrap_or_default(),
                version: s.version,
                changed: s.changed.to_system_time(),
                dsa: text(s.dsa),
                invocation_id: s.invocation_id,
                originating_usn: s.originating_usn,
                local_usn: s.local_usn,
            },
        }
    }
}
