//! The SAM client against an in-memory domain controller's SAM on the test server of ironmsrpc-server, with NTLM
//! packet privacy in NDR20 and NDR64: an account domain and `Builtin`, paged enumerations, lookups, users with the
//! fields of `UserAllInformation` their handle's access allows, groups and aliases with their members, domain
//! information, and creating, changing and deleting users, groups and aliases, with the errors of each.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{
    ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, RpcSid, RpcUnicodeString, WideString,
};
use ironmsrpc_pdu::{AuthLevel, SyntaxId};
use ironmsrpc_samr::{
    AliasGeneralInformation, AliasInfoBuffer, AliasInfoUpdate, DomainGeneralInformation, DomainInfoBuffer,
    DomainLockoutInformation, DomainPasswordInformation, EnumerationBuffer, GetGroupsBuffer, GetMembersBuffer,
    GroupGeneralInformation, GroupInfoBuffer, GroupMembership, OPNUM_ADD_MEMBER_TO_ALIAS, OPNUM_ADD_MEMBER_TO_GROUP,
    OPNUM_CLOSE_HANDLE, OPNUM_CONNECT, OPNUM_CREATE_ALIAS_IN_DOMAIN, OPNUM_CREATE_GROUP_IN_DOMAIN,
    OPNUM_CREATE_USER2_IN_DOMAIN, OPNUM_DELETE_ALIAS, OPNUM_DELETE_GROUP, OPNUM_DELETE_USER,
    OPNUM_ENUMERATE_ALIASES_IN_DOMAIN, OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER, OPNUM_ENUMERATE_GROUPS_IN_DOMAIN,
    OPNUM_ENUMERATE_USERS_IN_DOMAIN, OPNUM_GET_ALIAS_MEMBERSHIP, OPNUM_GET_GROUPS_FOR_USER, OPNUM_GET_MEMBERS_IN_ALIAS,
    OPNUM_GET_MEMBERS_IN_GROUP, OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER, OPNUM_LOOKUP_IDS_IN_DOMAIN,
    OPNUM_LOOKUP_NAMES_IN_DOMAIN, OPNUM_OPEN_ALIAS, OPNUM_OPEN_DOMAIN, OPNUM_OPEN_GROUP, OPNUM_OPEN_USER,
    OPNUM_QUERY_INFORMATION_ALIAS, OPNUM_QUERY_INFORMATION_DOMAIN2, OPNUM_QUERY_INFORMATION_GROUP,
    OPNUM_QUERY_INFORMATION_USER2, OPNUM_REMOVE_MEMBER_FROM_ALIAS, OPNUM_REMOVE_MEMBER_FROM_GROUP,
    OPNUM_SET_INFORMATION_ALIAS, OPNUM_SET_INFORMATION_USER2, OldLargeInteger, ReturnedUstringArray, RidEnumeration,
    SAMR, SamClient, SidArray, UlongArray, UserAllInformation, UserInfoBuffer, UserInfoUpdate, access, account,
    domain_information_class, rid, se_group, sid_type, status, user_account_control as uac,
};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, SessionKey, StreamTransport, Transport, sspi_binder};
use tokio::io::DuplexStream;

/// The session key that the tests give to both sides: a pipe has that of SMB.
const SESSION_KEY: [u8; 16] = [
    0x4E, 0x98, 0xC9, 0x10, 0xB2, 0xA9, 0x88, 0xD7, 0x92, 0xFB, 0x5A, 0xA3, 0x3E, 0x8E, 0xF7, 0x86,
];

/// A connection over TCP that has a session key, as a named pipe does.
struct Keyed(StreamTransport<DuplexStream>);

impl Transport for Keyed {
    type Reader = <StreamTransport<DuplexStream> as Transport>::Reader;
    type Writer = <StreamTransport<DuplexStream> as Transport>::Writer;

    fn split(self) -> (Self::Reader, Self::Writer) {
        self.0.split()
    }

    fn session_key(&self) -> Option<SessionKey> {
        Some(SessionKey::new(SESSION_KEY))
    }
}

/// `STATUS_INVALID_HANDLE`.
const INVALID_HANDLE: u32 = 0xC000_0008;
/// `STATUS_INVALID_INFO_CLASS`.
const INVALID_INFO_CLASS: u32 = 0xC000_0003;
const NO_SUCH_USER: u32 = 0xC000_0064;
const GROUP_EXISTS: u32 = 0xC000_0065;
const NO_SUCH_GROUP: u32 = 0xC000_0066;
const MEMBER_IN_GROUP: u32 = 0xC000_0067;
const MEMBER_NOT_IN_GROUP: u32 = 0xC000_0068;
/// `STATUS_SPECIAL_ACCOUNT`: the built-in administrator cannot be deleted.
const SPECIAL_ACCOUNT: u32 = 0xC000_0124;
/// `STATUS_MEMBERS_PRIMARY_GROUP`: a user cannot leave its primary group.
const MEMBERS_PRIMARY_GROUP: u32 = 0xC000_0127;
const NO_SUCH_ALIAS: u32 = 0xC000_0151;
const MEMBER_NOT_IN_ALIAS: u32 = 0xC000_0152;
const MEMBER_IN_ALIAS: u32 = 0xC000_0153;
const ALIAS_EXISTS: u32 = 0xC000_0154;
/// Entries per enumeration page, small enough that every enumeration takes several calls.
const PAGE: usize = 3;
/// The `SE_GROUP_*` attributes of every group membership.
const MEMBERSHIP: u32 = se_group::MANDATORY | se_group::ENABLED_BY_DEFAULT | se_group::ENABLED;
/// `USER_ALL_*` bits of `WhichFields` ([MS-SAMR] 2.2.1.8): what each read access returns, of what this server
/// fills in.
const READ_GENERAL_FIELDS: u32 = 0x0000_003F;
const READ_LOGON_FIELDS: u32 = 0x0000_0040 | 0x0000_0800 | 0x0000_8000;
const READ_ACCOUNT_FIELDS: u32 = 0x0010_0000;
const LAST_LOGON: i64 = 133_000_000_000_000_000;

fn contoso() -> RpcSid {
    RpcSid::new(5, vec![21, 1_000_001, 2_000_002, 3_000_003])
}

fn builtin() -> RpcSid {
    RpcSid::new(5, vec![32])
}

enum Kind {
    User {
        control: u32,
        full_name: String,
        comment: String,
        logon_count: u16,
        password: String,
    },
    Group {
        comment: String,
        members: Vec<u32>,
    },
    Alias {
        comment: String,
        members: Vec<RpcSid>,
    },
}

struct Object {
    rid: u32,
    name: String,
    kind: Kind,
}

impl Object {
    fn sid_type(&self) -> u32 {
        match self.kind {
            Kind::User { .. } => sid_type::USER,
            Kind::Group { .. } => sid_type::GROUP,
            Kind::Alias { .. } => sid_type::ALIAS,
        }
    }
}

struct Domain {
    name: &'static str,
    sid: RpcSid,
    objects: Vec<Object>,
}

fn user(rid: u32, name: &str, control: u32, full_name: &str) -> Object {
    Object {
        rid,
        name: name.into(),
        kind: Kind::User {
            control,
            full_name: full_name.into(),
            comment: String::new(),
            logon_count: u16::try_from(rid % 100).unwrap(),
            password: String::new(),
        },
    }
}

fn group(rid: u32, name: &str, members: &[u32]) -> Object {
    Object {
        rid,
        name: name.into(),
        kind: Kind::Group {
            comment: format!("{name} of the domain"),
            members: members.to_vec(),
        },
    }
}

fn alias(rid: u32, name: &str, members: Vec<RpcSid>) -> Object {
    Object {
        rid,
        name: name.into(),
        kind: Kind::Alias {
            comment: String::new(),
            members,
        },
    }
}

fn domains() -> Vec<Domain> {
    let normal = uac::NORMAL_ACCOUNT;
    let alice = contoso().with_rid(1105);
    vec![
        Domain {
            name: "CONTOSO",
            sid: contoso(),
            objects: vec![
                user(500, "Administrator", normal | uac::DONT_EXPIRE_PASSWORD, ""),
                user(501, "Guest", normal | uac::ACCOUNT_DISABLED, ""),
                user(502, "krbtgt", normal | uac::ACCOUNT_DISABLED, ""),
                user(1000, "DC1$", uac::SERVER_TRUST_ACCOUNT, ""),
                user(1105, "alice", normal, "Alice Smith"),
                user(1106, "bob", normal, "Bob Jones"),
                user(1107, "WS1$", uac::WORKSTATION_TRUST_ACCOUNT, ""),
                group(rid::DOMAIN_ADMINS, "Domain Admins", &[500, 1105]),
                group(rid::DOMAIN_USERS, "Domain Users", &[500, 501, 502, 1105, 1106]),
                group(rid::DOMAIN_COMPUTERS, "Domain Computers", &[1107]),
                group(rid::DOMAIN_CONTROLLERS, "Domain Controllers", &[1000]),
                alias(1101, "DnsAdmins", vec![alice.clone()]),
            ],
        },
        Domain {
            name: "Builtin",
            sid: builtin(),
            objects: vec![
                alias(
                    rid::ALIAS_ADMINS,
                    "Administrators",
                    vec![contoso().with_rid(500), contoso().with_rid(rid::DOMAIN_ADMINS)],
                ),
                alias(rid::ALIAS_USERS, "Users", vec![contoso().with_rid(rid::DOMAIN_USERS)]),
                alias(rid::ALIAS_REMOTE_DESKTOP_USERS, "Remote Desktop Users", vec![alice]),
                alias(
                    rid::ALIAS_REMOTE_MANAGEMENT_USERS,
                    "Remote Management Users",
                    Vec::new(),
                ),
            ],
        },
    ]
}

/// What a handle is open on, with the access granted.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Handle {
    Server(u32),
    Domain(usize, u32),
    User(usize, u32, u32),
    Group(usize, u32, u32),
    Alias(usize, u32, u32),
}

struct State {
    domains: Vec<Domain>,
    handles: Vec<(Uuid, Handle)>,
    next_rid: u32,
}

impl State {
    fn handle(&self, handle: &ContextHandle) -> Result<Handle, u32> {
        self.handles
            .iter()
            .find(|(u, _)| *u == handle.uuid)
            .map(|&(_, h)| h)
            .ok_or(INVALID_HANDLE)
    }

    fn domain(&self, handle: &ContextHandle, wanted: u32) -> Result<usize, u32> {
        match self.handle(handle)? {
            Handle::Domain(d, granted) if granted & wanted == wanted => Ok(d),
            Handle::Domain(..) => Err(status::ACCESS_DENIED),
            _ => Err(INVALID_HANDLE),
        }
    }

    /// The user, group or alias of a handle of that kind with all of `wanted`.
    fn account(
        &self,
        handle: &ContextHandle,
        kind: fn(Handle) -> Option<(usize, u32, u32)>,
        wanted: u32,
    ) -> Result<(usize, usize), u32> {
        let (d, rid, granted) = kind(self.handle(handle)?).ok_or(INVALID_HANDLE)?;
        if granted & wanted != wanted {
            return Err(status::ACCESS_DENIED);
        }
        let at = self.domains[d]
            .objects
            .iter()
            .position(|o| o.rid == rid)
            .ok_or(INVALID_HANDLE)?;
        Ok((d, at))
    }

    fn close(&mut self, handle: &ContextHandle) {
        self.handles.retain(|(u, _)| *u != handle.uuid);
    }

    fn name_taken(&self, d: usize, name: &str) -> bool {
        self.domains[d]
            .objects
            .iter()
            .any(|o| o.name.eq_ignore_ascii_case(name))
    }
}

fn as_user(h: Handle) -> Option<(usize, u32, u32)> {
    match h {
        Handle::User(d, r, a) => Some((d, r, a)),
        _ => None,
    }
}

fn as_group(h: Handle) -> Option<(usize, u32, u32)> {
    match h {
        Handle::Group(d, r, a) => Some((d, r, a)),
        _ => None,
    }
}

fn as_alias(h: Handle) -> Option<(usize, u32, u32)> {
    match h {
        Handle::Alias(d, r, a) => Some((d, r, a)),
        _ => None,
    }
}

struct Sam {
    state: Mutex<State>,
    next_handle: AtomicU32,
}

fn page(e: &mut NdrEncoder, entries: &[(u32, String)], context: u32) {
    let start = (context as usize).min(entries.len());
    let end = (start + PAGE).min(entries.len());
    let buffer: Vec<RidEnumeration> = entries[start..end]
        .iter()
        .map(|(relative_id, name)| RidEnumeration {
            relative_id: *relative_id,
            name: RpcUnicodeString::from(name.as_str()),
        })
        .collect();
    let read = u32::try_from(buffer.len()).unwrap();
    e.write_value(&u32::try_from(end).unwrap()).unwrap();
    e.write_value(&Some(EnumerationBuffer {
        entries_read: read,
        buffer: Some(buffer),
    }))
    .unwrap();
    e.write_value(&read).unwrap();
    e.write_value(&if end < entries.len() {
        status::MORE_ENTRIES
    } else {
        status::SUCCESS
    })
    .unwrap();
}

fn enumeration_error(e: &mut NdrEncoder, status: u32) {
    e.write_value(&0u32).unwrap();
    e.write_value(&None::<EnumerationBuffer>).unwrap();
    e.write_value(&0u32).unwrap();
    e.write_value(&status).unwrap();
}

fn lookup_status(mapped: usize, total: usize) -> u32 {
    match mapped {
        0 if total > 0 => status::NONE_MAPPED,
        m if m < total => status::SOME_NOT_MAPPED,
        _ => status::SUCCESS,
    }
}

fn ulongs(values: Vec<u32>) -> UlongArray {
    UlongArray {
        count: u32::try_from(values.len()).unwrap(),
        element: Some(values),
    }
}

fn time(value: i64) -> OldLargeInteger {
    OldLargeInteger {
        low_part: u32::try_from(value & 0xFFFF_FFFF).unwrap(),
        high_part: i32::try_from(value >> 32).unwrap(),
    }
}

impl Sam {
    fn new() -> Self {
        Self {
            state: Mutex::new(State {
                domains: domains(),
                handles: Vec::new(),
                next_rid: 1200,
            }),
            next_handle: AtomicU32::new(0),
        }
    }

    fn open(&self, state: &mut State, handle: Handle) -> ContextHandle {
        let n = self.next_handle.fetch_add(1, Ordering::Relaxed) + 1;
        let uuid = Uuid::new(n, 0x5341, 0x4D00, [0x80, 0, 0, 0, 0, 0, 0, 9]);
        state.handles.push((uuid, handle));
        ContextHandle { attributes: 0, uuid }
    }

    fn open_handles(&self) -> usize {
        self.state.lock().unwrap().handles.len()
    }

    fn user_information(object: &Object, granted: u32) -> UserAllInformation {
        let Kind::User {
            control,
            full_name,
            comment,
            logon_count,
            ..
        } = &object.kind
        else {
            unreachable!("a user handle")
        };
        let mut info = UserAllInformation::default();
        if granted & access::USER_READ_GENERAL != 0 {
            info.which_fields |= READ_GENERAL_FIELDS;
            info.user_name = RpcUnicodeString::from(object.name.as_str());
            info.full_name = RpcUnicodeString::from(full_name.as_str());
            info.user_id = object.rid;
            info.primary_group_id = rid::DOMAIN_USERS;
            info.admin_comment = RpcUnicodeString::from(comment.as_str());
            info.user_comment = RpcUnicodeString::from("");
        }
        if granted & access::USER_READ_LOGON != 0 {
            info.which_fields |= READ_LOGON_FIELDS;
            info.home_directory = RpcUnicodeString::from(format!("\\\\fs1\\home\\{}", object.name).as_str());
            info.last_logon = time(LAST_LOGON);
            info.logon_count = *logon_count;
        }
        if granted & access::USER_READ_ACCOUNT != 0 {
            info.which_fields |= READ_ACCOUNT_FIELDS;
            info.user_account_control = *control;
        }
        info
    }

    #[expect(clippy::too_many_lines, reason = "one arm per method")]
    fn dispatch(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let syntax = call.syntax;
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        let mut state = self.state.lock().unwrap();
        let state = &mut *state;
        match opnum {
            OPNUM_CONNECT => {
                let _server: Option<WideString> = d.read_value()?;
                let desired: u32 = d.read_value()?;
                let handle = self.open(state, Handle::Server(desired));
                e.write_value(&handle).unwrap();
                e.write_value(&status::SUCCESS).unwrap();
            }
            OPNUM_CLOSE_HANDLE => {
                let handle: ContextHandle = d.read_value()?;
                let found = state.handle(&handle).is_ok();
                state.close(&handle);
                e.write_value(&if found { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&if found { status::SUCCESS } else { INVALID_HANDLE })
                    .unwrap();
            }
            OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER => {
                let handle: ContextHandle = d.read_value()?;
                let context: u32 = d.read_value()?;
                let _max: u32 = d.read_value()?;
                match state.handle(&handle) {
                    Ok(Handle::Server(granted)) if granted & access::SAM_SERVER_ENUMERATE_DOMAINS != 0 => {
                        let names: Vec<(u32, String)> = state.domains.iter().map(|d| (0, d.name.to_owned())).collect();
                        page(&mut e, &names, context);
                    }
                    Ok(Handle::Server(_)) => enumeration_error(&mut e, status::ACCESS_DENIED),
                    _ => enumeration_error(&mut e, INVALID_HANDLE),
                }
            }
            OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER => {
                let handle: ContextHandle = d.read_value()?;
                let name: RpcUnicodeString = d.read_value()?;
                let name = name.0.unwrap_or_default();
                let result = match state.handle(&handle) {
                    Ok(Handle::Server(granted)) if granted & access::SAM_SERVER_LOOKUP_DOMAIN != 0 => state
                        .domains
                        .iter()
                        .find(|d| d.name.eq_ignore_ascii_case(&name))
                        .map(|d| d.sid.clone())
                        .ok_or(status::NO_SUCH_DOMAIN),
                    Ok(Handle::Server(_)) => Err(status::ACCESS_DENIED),
                    _ => Err(INVALID_HANDLE),
                };
                match result {
                    Ok(sid) => {
                        e.write_value(&Some(sid)).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<RpcSid>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_OPEN_DOMAIN => {
                let handle: ContextHandle = d.read_value()?;
                let desired: u32 = d.read_value()?;
                let sid: RpcSid = d.read_value()?;
                let result = match state.handle(&handle) {
                    Ok(Handle::Server(_)) => state
                        .domains
                        .iter()
                        .position(|d| d.sid == sid)
                        .ok_or(status::NO_SUCH_DOMAIN),
                    _ => Err(INVALID_HANDLE),
                };
                match result {
                    Ok(domain) => {
                        let handle = self.open(state, Handle::Domain(domain, desired));
                        e.write_value(&handle).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&ContextHandle::default()).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_ENUMERATE_USERS_IN_DOMAIN | OPNUM_ENUMERATE_GROUPS_IN_DOMAIN | OPNUM_ENUMERATE_ALIASES_IN_DOMAIN => {
                let handle: ContextHandle = d.read_value()?;
                let context: u32 = d.read_value()?;
                let filter: u32 = if opnum == OPNUM_ENUMERATE_USERS_IN_DOMAIN {
                    d.read_value()?
                } else {
                    0
                };
                let _max: u32 = d.read_value()?;
                match state.domain(&handle, access::DOMAIN_LIST_ACCOUNTS) {
                    Ok(domain) => {
                        let entries: Vec<(u32, String)> = state.domains[domain]
                            .objects
                            .iter()
                            .filter(|o| match (&o.kind, opnum) {
                                (Kind::User { control, .. }, OPNUM_ENUMERATE_USERS_IN_DOMAIN) => {
                                    filter == account::ALL || control & filter != 0
                                }
                                (Kind::Group { .. }, OPNUM_ENUMERATE_GROUPS_IN_DOMAIN) => true,
                                (Kind::Alias { .. }, OPNUM_ENUMERATE_ALIASES_IN_DOMAIN) => true,
                                _ => false,
                            })
                            .map(|o| (o.rid, o.name.clone()))
                            .collect();
                        page(&mut e, &entries, context);
                    }
                    Err(status) => enumeration_error(&mut e, status),
                }
            }
            OPNUM_LOOKUP_NAMES_IN_DOMAIN => {
                let handle: ContextHandle = d.read_value()?;
                let _count: u32 = d.read_value()?;
                let names: ConformantVaryingArray<RpcUnicodeString> = d.read_value()?;
                let (rids, uses, status) = match state.domain(&handle, access::DOMAIN_LOOKUP) {
                    Ok(domain) => {
                        let found: Vec<Option<&Object>> = names
                            .items
                            .iter()
                            .map(|n| {
                                let n = n.0.as_deref().unwrap_or_default();
                                state.domains[domain]
                                    .objects
                                    .iter()
                                    .find(|o| o.name.eq_ignore_ascii_case(n))
                            })
                            .collect();
                        let mapped = found.iter().flatten().count();
                        (
                            found.iter().map(|o| o.map_or(0, |o| o.rid)).collect(),
                            found
                                .iter()
                                .map(|o| o.map_or(sid_type::UNKNOWN, Object::sid_type))
                                .collect(),
                            lookup_status(mapped, found.len()),
                        )
                    }
                    Err(status) => (Vec::new(), Vec::new(), status),
                };
                e.write_value(&ulongs(rids)).unwrap();
                e.write_value(&ulongs(uses)).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_LOOKUP_IDS_IN_DOMAIN => {
                let handle: ContextHandle = d.read_value()?;
                let _count: u32 = d.read_value()?;
                let rids: ConformantVaryingArray<u32> = d.read_value()?;
                let (names, uses, status) = match state.domain(&handle, access::DOMAIN_LOOKUP) {
                    Ok(domain) => {
                        let found: Vec<Option<&Object>> = rids
                            .items
                            .iter()
                            .map(|&r| state.domains[domain].objects.iter().find(|o| o.rid == r))
                            .collect();
                        let mapped = found.iter().flatten().count();
                        (
                            found
                                .iter()
                                .map(|o| RpcUnicodeString(o.map(|o| o.name.clone())))
                                .collect(),
                            found
                                .iter()
                                .map(|o| o.map_or(sid_type::UNKNOWN, Object::sid_type))
                                .collect(),
                            lookup_status(mapped, found.len()),
                        )
                    }
                    Err(status) => (Vec::new(), Vec::new(), status),
                };
                e.write_value(&ReturnedUstringArray {
                    count: u32::try_from(names.len()).unwrap(),
                    element: Some(names),
                })
                .unwrap();
                e.write_value(&ulongs(uses)).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_OPEN_USER | OPNUM_OPEN_GROUP | OPNUM_OPEN_ALIAS => {
                let handle: ContextHandle = d.read_value()?;
                let desired: u32 = d.read_value()?;
                let rid: u32 = d.read_value()?;
                let (missing, kind): (u32, fn(&Kind) -> bool) = match opnum {
                    OPNUM_OPEN_USER => (NO_SUCH_USER, |k| matches!(k, Kind::User { .. })),
                    OPNUM_OPEN_GROUP => (NO_SUCH_GROUP, |k| matches!(k, Kind::Group { .. })),
                    _ => (NO_SUCH_ALIAS, |k| matches!(k, Kind::Alias { .. })),
                };
                let result = state.domain(&handle, 0).and_then(|domain| {
                    state.domains[domain]
                        .objects
                        .iter()
                        .any(|o| o.rid == rid && kind(&o.kind))
                        .then_some(domain)
                        .ok_or(missing)
                });
                match result {
                    Ok(domain) => {
                        let open = match opnum {
                            OPNUM_OPEN_USER => Handle::User(domain, rid, desired),
                            OPNUM_OPEN_GROUP => Handle::Group(domain, rid, desired),
                            _ => Handle::Alias(domain, rid, desired),
                        };
                        let handle = self.open(state, open);
                        e.write_value(&handle).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&ContextHandle::default()).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_GET_GROUPS_FOR_USER => {
                let handle: ContextHandle = d.read_value()?;
                match state.account(&handle, as_user, access::USER_LIST_GROUPS) {
                    Ok((domain, at)) => {
                        let rid = state.domains[domain].objects[at].rid;
                        let groups: Vec<GroupMembership> = state.domains[domain]
                            .objects
                            .iter()
                            .filter(|o| matches!(&o.kind, Kind::Group { members, .. } if members.contains(&rid)))
                            .map(|o| GroupMembership {
                                relative_id: o.rid,
                                attributes: MEMBERSHIP,
                            })
                            .collect();
                        e.write_value(&Some(GetGroupsBuffer {
                            membership_count: u32::try_from(groups.len()).unwrap(),
                            groups: Some(groups),
                        }))
                        .unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<GetGroupsBuffer>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_GET_MEMBERS_IN_GROUP => {
                let handle: ContextHandle = d.read_value()?;
                match state.account(&handle, as_group, access::GROUP_LIST_MEMBERS) {
                    Ok((domain, at)) => {
                        let Kind::Group { members, .. } = &state.domains[domain].objects[at].kind else {
                            unreachable!("a group handle")
                        };
                        e.write_value(&Some(GetMembersBuffer {
                            member_count: u32::try_from(members.len()).unwrap(),
                            members: Some(members.clone()),
                            attributes: Some(vec![MEMBERSHIP; members.len()]),
                        }))
                        .unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<GetMembersBuffer>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_GET_MEMBERS_IN_ALIAS => {
                let handle: ContextHandle = d.read_value()?;
                match state.account(&handle, as_alias, access::ALIAS_LIST_MEMBERS) {
                    Ok((domain, at)) => {
                        let Kind::Alias { members, .. } = &state.domains[domain].objects[at].kind else {
                            unreachable!("an alias handle")
                        };
                        e.write_value(&SidArray::new(members)).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&SidArray::default()).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_GET_ALIAS_MEMBERSHIP => {
                let handle: ContextHandle = d.read_value()?;
                let sids: SidArray = d.read_value()?;
                let sids = sids.into_sids();
                match state.domain(&handle, access::DOMAIN_GET_ALIAS_MEMBERSHIP) {
                    Ok(domain) => {
                        let rids = state.domains[domain]
                            .objects
                            .iter()
                            .filter(|o| {
                                matches!(&o.kind, Kind::Alias { members, .. } if members.iter().any(|m| sids.contains(m)))
                            })
                            .map(|o| o.rid)
                            .collect();
                        e.write_value(&ulongs(rids)).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&ulongs(Vec::new())).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_QUERY_INFORMATION_USER2 => {
                let handle: ContextHandle = d.read_value()?;
                let class: NdrEnum = d.read_value()?;
                let result = state.account(&handle, as_user, 0).and_then(|(domain, at)| {
                    if class.0 != 21 {
                        return Err(INVALID_INFO_CLASS);
                    }
                    let Handle::User(_, _, granted) = state.handle(&handle)? else {
                        unreachable!("a user handle")
                    };
                    Ok(Self::user_information(&state.domains[domain].objects[at], granted))
                });
                match result {
                    Ok(info) => {
                        e.write_value(&Some(UserInfoBuffer::All(info))).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<UserInfoBuffer>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_QUERY_INFORMATION_DOMAIN2 => {
                let handle: ContextHandle = d.read_value()?;
                let class: NdrEnum = d.read_value()?;
                let wanted = if class.0 == domain_information_class::PASSWORD {
                    access::DOMAIN_READ_PASSWORD_PARAMETERS
                } else {
                    access::DOMAIN_READ_OTHER_PARAMETERS
                };
                let result = state.domain(&handle, wanted).and_then(|domain| {
                    let domain = &state.domains[domain];
                    let count = |kind: fn(&Kind) -> bool| {
                        u32::try_from(domain.objects.iter().filter(|o| kind(&o.kind)).count()).unwrap()
                    };
                    match class.0 {
                        domain_information_class::PASSWORD => {
                            Ok(DomainInfoBuffer::Password(DomainPasswordInformation {
                                min_password_length: 7,
                                password_history_length: 24,
                                password_properties: ironmsrpc_samr::password_properties::COMPLEX,
                                max_password_age: time(-42 * 24 * 3600 * 10_000_000),
                                min_password_age: time(-24 * 3600 * 10_000_000),
                            }))
                        }
                        domain_information_class::GENERAL => Ok(DomainInfoBuffer::General(DomainGeneralInformation {
                            force_logoff: time(i64::MIN),
                            domain_name: RpcUnicodeString::from(domain.name),
                            domain_server_state: 1,
                            domain_server_role: 3,
                            user_count: count(|k| matches!(k, Kind::User { .. })),
                            group_count: count(|k| matches!(k, Kind::Group { .. })),
                            alias_count: count(|k| matches!(k, Kind::Alias { .. })),
                            ..DomainGeneralInformation::default()
                        })),
                        domain_information_class::LOCKOUT => Ok(DomainInfoBuffer::Lockout(DomainLockoutInformation {
                            lockout_duration: -30 * 60 * 10_000_000,
                            lockout_observation_window: -30 * 60 * 10_000_000,
                            lockout_threshold: 5,
                        })),
                        _ => Err(INVALID_INFO_CLASS),
                    }
                });
                match result {
                    Ok(info) => {
                        e.write_value(&Some(info)).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<DomainInfoBuffer>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_QUERY_INFORMATION_GROUP => {
                let handle: ContextHandle = d.read_value()?;
                let _class: NdrEnum = d.read_value()?;
                match state.account(&handle, as_group, access::GROUP_READ_INFORMATION) {
                    Ok((domain, at)) => {
                        let object = &state.domains[domain].objects[at];
                        let Kind::Group { comment, members } = &object.kind else {
                            unreachable!("a group handle")
                        };
                        e.write_value(&Some(GroupInfoBuffer::General(GroupGeneralInformation {
                            name: RpcUnicodeString::from(object.name.as_str()),
                            attributes: MEMBERSHIP,
                            member_count: u32::try_from(members.len()).unwrap(),
                            admin_comment: RpcUnicodeString::from(comment.as_str()),
                        })))
                        .unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<GroupInfoBuffer>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_QUERY_INFORMATION_ALIAS => {
                let handle: ContextHandle = d.read_value()?;
                let _class: NdrEnum = d.read_value()?;
                match state.account(&handle, as_alias, access::ALIAS_READ_INFORMATION) {
                    Ok((domain, at)) => {
                        let object = &state.domains[domain].objects[at];
                        let Kind::Alias { comment, members } = &object.kind else {
                            unreachable!("an alias handle")
                        };
                        e.write_value(&Some(AliasInfoBuffer::General(AliasGeneralInformation {
                            name: RpcUnicodeString::from(object.name.as_str()),
                            member_count: u32::try_from(members.len()).unwrap(),
                            admin_comment: RpcUnicodeString::from(comment.as_str()),
                        })))
                        .unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<AliasInfoBuffer>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_CREATE_USER2_IN_DOMAIN | OPNUM_CREATE_GROUP_IN_DOMAIN | OPNUM_CREATE_ALIAS_IN_DOMAIN => {
                let handle: ContextHandle = d.read_value()?;
                let name: RpcUnicodeString = d.read_value()?;
                let account_type: u32 = if opnum == OPNUM_CREATE_USER2_IN_DOMAIN {
                    d.read_value()?
                } else {
                    0
                };
                let desired: u32 = d.read_value()?;
                let name = name.0.unwrap_or_default();
                let (wanted, exists) = match opnum {
                    OPNUM_CREATE_USER2_IN_DOMAIN => (access::DOMAIN_CREATE_USER, status::USER_EXISTS),
                    OPNUM_CREATE_GROUP_IN_DOMAIN => (access::DOMAIN_CREATE_GROUP, GROUP_EXISTS),
                    _ => (access::DOMAIN_CREATE_ALIAS, ALIAS_EXISTS),
                };
                let result = state.domain(&handle, wanted).and_then(|domain| {
                    if state.name_taken(domain, &name) {
                        Err(exists)
                    } else {
                        Ok(domain)
                    }
                });
                let response = result.map(|domain| {
                    let rid = state.next_rid;
                    state.next_rid += 1;
                    let (object, open) = match opnum {
                        OPNUM_CREATE_USER2_IN_DOMAIN => {
                            // A new user is disabled, and in Domain Users.
                            if let Some(Object {
                                kind: Kind::Group { members, .. },
                                ..
                            }) = state.domains[domain]
                                .objects
                                .iter_mut()
                                .find(|o| o.rid == rid::DOMAIN_USERS)
                            {
                                members.push(rid);
                            }
                            (
                                user(rid, &name, account_type | uac::ACCOUNT_DISABLED, ""),
                                Handle::User(domain, rid, desired),
                            )
                        }
                        OPNUM_CREATE_GROUP_IN_DOMAIN => (group(rid, &name, &[]), Handle::Group(domain, rid, desired)),
                        _ => (alias(rid, &name, Vec::new()), Handle::Alias(domain, rid, desired)),
                    };
                    state.domains[domain].objects.push(object);
                    (self.open(state, open), rid)
                });
                let (handle, rid, status) = match response {
                    Ok((handle, rid)) => (handle, rid, status::SUCCESS),
                    Err(status) => (ContextHandle::default(), 0, status),
                };
                e.write_value(&handle).unwrap();
                if opnum == OPNUM_CREATE_USER2_IN_DOMAIN {
                    e.write_value(&desired).unwrap();
                }
                e.write_value(&rid).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_DELETE_USER | OPNUM_DELETE_GROUP | OPNUM_DELETE_ALIAS => {
                let handle: ContextHandle = d.read_value()?;
                let kind = match opnum {
                    OPNUM_DELETE_USER => as_user,
                    OPNUM_DELETE_GROUP => as_group,
                    _ => as_alias,
                };
                let result = state.account(&handle, kind, access::DELETE).and_then(|(domain, at)| {
                    let object = &state.domains[domain].objects[at];
                    match &object.kind {
                        Kind::User { .. } if object.rid == ironmsrpc_samr::RID_ADMINISTRATOR => Err(SPECIAL_ACCOUNT),
                        Kind::Group { members, .. } if !members.is_empty() => Err(MEMBER_IN_GROUP),
                        _ => Ok((domain, at)),
                    }
                });
                let status = match result {
                    Ok((domain, at)) => {
                        let removed = state.domains[domain].objects.remove(at);
                        let sid = state.domains[domain].sid.with_rid(removed.rid);
                        // A deleted user leaves its groups and aliases.
                        for object in state.domains.iter_mut().flat_map(|d| d.objects.iter_mut()) {
                            match &mut object.kind {
                                Kind::Group { members, .. } => members.retain(|&m| m != removed.rid || domain != 0),
                                Kind::Alias { members, .. } => members.retain(|m| *m != sid),
                                Kind::User { .. } => {}
                            }
                        }
                        state.close(&handle);
                        status::SUCCESS
                    }
                    Err(status) => status,
                };
                let deleted = status == status::SUCCESS;
                e.write_value(&if deleted { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_ADD_MEMBER_TO_GROUP | OPNUM_REMOVE_MEMBER_FROM_GROUP => {
                let handle: ContextHandle = d.read_value()?;
                let member: u32 = d.read_value()?;
                let adding = opnum == OPNUM_ADD_MEMBER_TO_GROUP;
                if adding {
                    let _attributes: u32 = d.read_value()?;
                }
                let wanted = if adding {
                    access::GROUP_ADD_MEMBER
                } else {
                    access::GROUP_REMOVE_MEMBER
                };
                let result = state.account(&handle, as_group, wanted).and_then(|(domain, at)| {
                    let is_user = state.domains[domain]
                        .objects
                        .iter()
                        .any(|o| o.rid == member && matches!(o.kind, Kind::User { .. }));
                    if !is_user {
                        return Err(NO_SUCH_USER);
                    }
                    let group_rid = state.domains[domain].objects[at].rid;
                    let Kind::Group { members, .. } = &mut state.domains[domain].objects[at].kind else {
                        unreachable!("a group handle")
                    };
                    match (adding, members.contains(&member)) {
                        (true, true) => Err(MEMBER_IN_GROUP),
                        (true, false) => {
                            members.push(member);
                            Ok(())
                        }
                        (false, false) => Err(MEMBER_NOT_IN_GROUP),
                        (false, true) if group_rid == rid::DOMAIN_USERS => Err(MEMBERS_PRIMARY_GROUP),
                        (false, true) => {
                            members.retain(|&m| m != member);
                            Ok(())
                        }
                    }
                });
                e.write_value(&result.err().unwrap_or(status::SUCCESS)).unwrap();
            }
            OPNUM_ADD_MEMBER_TO_ALIAS | OPNUM_REMOVE_MEMBER_FROM_ALIAS => {
                let handle: ContextHandle = d.read_value()?;
                let member: RpcSid = d.read_value()?;
                let adding = opnum == OPNUM_ADD_MEMBER_TO_ALIAS;
                let wanted = if adding {
                    access::ALIAS_ADD_MEMBER
                } else {
                    access::ALIAS_REMOVE_MEMBER
                };
                let result = state.account(&handle, as_alias, wanted).and_then(|(domain, at)| {
                    let Kind::Alias { members, .. } = &mut state.domains[domain].objects[at].kind else {
                        unreachable!("an alias handle")
                    };
                    match (adding, members.contains(&member)) {
                        (true, true) => Err(MEMBER_IN_ALIAS),
                        (true, false) => {
                            members.push(member);
                            Ok(())
                        }
                        (false, false) => Err(MEMBER_NOT_IN_ALIAS),
                        (false, true) => {
                            members.retain(|m| *m != member);
                            Ok(())
                        }
                    }
                });
                e.write_value(&result.err().unwrap_or(status::SUCCESS)).unwrap();
            }
            OPNUM_SET_INFORMATION_USER2 => {
                let handle: ContextHandle = d.read_value()?;
                let _class: NdrEnum = d.read_value()?;
                let update: UserInfoUpdate = d.read_value()?;
                let wanted = match update {
                    UserInfoUpdate::Password(_) => access::USER_FORCE_PASSWORD_CHANGE,
                    _ => access::USER_WRITE_ACCOUNT,
                };
                let result = state.account(&handle, as_user, wanted).map(|(domain, at)| {
                    let Kind::User {
                        control,
                        full_name,
                        comment,
                        password,
                        ..
                    } = &mut state.domains[domain].objects[at].kind
                    else {
                        unreachable!("a user handle")
                    };
                    match update {
                        UserInfoUpdate::FullName(name) => *full_name = name.0.unwrap_or_default(),
                        UserInfoUpdate::AdminComment(text) => *comment = text.0.unwrap_or_default(),
                        UserInfoUpdate::Control(bits) => *control = bits,
                        UserInfoUpdate::Password(new) => {
                            *password = new.password.decrypt(&SESSION_KEY).expect("the key of the session");
                        }
                    }
                });
                e.write_value(&result.err().unwrap_or(status::SUCCESS)).unwrap();
            }
            OPNUM_SET_INFORMATION_ALIAS => {
                let handle: ContextHandle = d.read_value()?;
                let _class: NdrEnum = d.read_value()?;
                let update: AliasInfoUpdate = d.read_value()?;
                let result = state
                    .account(&handle, as_alias, access::ALIAS_WRITE_ACCOUNT)
                    .and_then(|(domain, at)| match update {
                        AliasInfoUpdate::Name(name) => {
                            let name = name.0.unwrap_or_default();
                            if state.name_taken(domain, &name) {
                                return Err(ALIAS_EXISTS);
                            }
                            state.domains[domain].objects[at].name = name;
                            Ok(())
                        }
                        AliasInfoUpdate::AdminComment(text) => {
                            if let Kind::Alias { comment, .. } = &mut state.domains[domain].objects[at].kind {
                                *comment = text.0.unwrap_or_default();
                            }
                            Ok(())
                        }
                    });
                e.write_value(&result.err().unwrap_or(status::SUCCESS)).unwrap();
            }
            _ => unreachable!("filtered by call"),
        }
        Ok(e.into_inner())
    }
}

const KNOWN: &[u16] = &[
    OPNUM_CONNECT,
    OPNUM_CLOSE_HANDLE,
    OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER,
    OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER,
    OPNUM_OPEN_DOMAIN,
    OPNUM_ENUMERATE_GROUPS_IN_DOMAIN,
    OPNUM_ENUMERATE_USERS_IN_DOMAIN,
    OPNUM_ENUMERATE_ALIASES_IN_DOMAIN,
    OPNUM_LOOKUP_NAMES_IN_DOMAIN,
    OPNUM_LOOKUP_IDS_IN_DOMAIN,
    OPNUM_OPEN_USER,
    OPNUM_GET_GROUPS_FOR_USER,
    OPNUM_GET_ALIAS_MEMBERSHIP,
    OPNUM_OPEN_GROUP,
    OPNUM_GET_MEMBERS_IN_GROUP,
    OPNUM_OPEN_ALIAS,
    OPNUM_GET_MEMBERS_IN_ALIAS,
    OPNUM_QUERY_INFORMATION_USER2,
    OPNUM_QUERY_INFORMATION_DOMAIN2,
    OPNUM_QUERY_INFORMATION_GROUP,
    OPNUM_QUERY_INFORMATION_ALIAS,
    OPNUM_CREATE_USER2_IN_DOMAIN,
    OPNUM_DELETE_USER,
    OPNUM_CREATE_ALIAS_IN_DOMAIN,
    OPNUM_DELETE_ALIAS,
    OPNUM_ADD_MEMBER_TO_ALIAS,
    OPNUM_REMOVE_MEMBER_FROM_ALIAS,
    OPNUM_SET_INFORMATION_USER2,
    OPNUM_SET_INFORMATION_ALIAS,
    OPNUM_CREATE_GROUP_IN_DOMAIN,
    OPNUM_ADD_MEMBER_TO_GROUP,
    OPNUM_DELETE_GROUP,
    OPNUM_REMOVE_MEMBER_FROM_GROUP,
];

impl Service for Sam {
    fn interface(&self) -> SyntaxId {
        SAMR
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        if !KNOWN.contains(&opnum) {
            return Err(ironmsrpc_pdu::status::NCA_S_OP_RNG_ERROR);
        }
        self.dispatch(call, opnum, stub)
            .map_err(|_| ironmsrpc_pdu::status::RPC_X_BAD_STUB_DATA)
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

fn names(entries: &[ironmsrpc_samr::Entry]) -> Vec<&str> {
    entries.iter().map(|e| e.name.as_str()).collect()
}

const READ_DOMAIN: u32 = access::DOMAIN_LIST_ACCOUNTS
    | access::DOMAIN_LOOKUP
    | access::DOMAIN_READ_OTHER_PARAMETERS
    | access::DOMAIN_READ_PASSWORD_PARAMETERS
    | access::DOMAIN_GET_ALIAS_MEMBERSHIP;

async fn reads<T: Transport>(client: &SamClient<T>) {
    let server = client
        .connect(access::SAM_SERVER_CONNECT | access::SAM_SERVER_ENUMERATE_DOMAINS | access::SAM_SERVER_LOOKUP_DOMAIN)
        .await
        .unwrap();
    assert_eq!(client.enumerate_domains(&server).await.unwrap(), ["CONTOSO", "Builtin"]);
    assert_eq!(client.lookup_domain(&server, "contoso").await.unwrap(), contoso());
    assert_eq!(client.lookup_domain(&server, "BUILTIN").await.unwrap(), builtin());
    let nope = client.lookup_domain(&server, "FABRIKAM").await;
    assert_eq!(status_of(nope.unwrap_err()), status::NO_SUCH_DOMAIN);
    let nope = client
        .open_domain(&server, &RpcSid::new(5, vec![21, 9, 9, 9]), READ_DOMAIN)
        .await;
    assert_eq!(status_of(nope.unwrap_err()), status::NO_SUCH_DOMAIN);

    let domain = client.open_domain(&server, &contoso(), READ_DOMAIN).await.unwrap();
    let all = client.enumerate_users(&domain, account::ALL).await.unwrap();
    assert_eq!(
        names(&all),
        ["Administrator", "Guest", "krbtgt", "DC1$", "alice", "bob", "WS1$"]
    );
    assert_eq!(all[4].rid, 1105);
    let people = client.enumerate_users(&domain, account::NORMAL_ACCOUNT).await.unwrap();
    assert_eq!(names(&people), ["Administrator", "Guest", "krbtgt", "alice", "bob"]);
    let workstations = client
        .enumerate_users(&domain, account::WORKSTATION_TRUST_ACCOUNT)
        .await
        .unwrap();
    assert_eq!(names(&workstations), ["WS1$"]);
    let groups = client.enumerate_groups(&domain).await.unwrap();
    assert_eq!(
        names(&groups),
        [
            "Domain Admins",
            "Domain Users",
            "Domain Computers",
            "Domain Controllers"
        ]
    );
    assert_eq!(names(&client.enumerate_aliases(&domain).await.unwrap()), ["DnsAdmins"]);

    let found = client
        .lookup_names(&domain, &["alice", "DOMAIN ADMINS", "DnsAdmins", "nobody"])
        .await
        .unwrap();
    let found: Vec<_> = found.iter().map(|l| (l.rid, l.sid_type)).collect();
    assert_eq!(
        found,
        [
            (1105, sid_type::USER),
            (512, sid_type::GROUP),
            (1101, sid_type::ALIAS),
            (0, sid_type::UNKNOWN)
        ]
    );
    let none = client.lookup_names(&domain, &["ghost"]).await.unwrap();
    assert_eq!(none[0].sid_type, sid_type::UNKNOWN);
    let ids = client
        .lookup_ids(&domain, &[500, rid::DOMAIN_USERS, 9999])
        .await
        .unwrap();
    let ids: Vec<_> = ids.iter().map(|l| (l.name.as_str(), l.sid_type)).collect();
    assert_eq!(
        ids,
        [
            ("Administrator", sid_type::USER),
            ("Domain Users", sid_type::GROUP),
            ("", sid_type::UNKNOWN)
        ]
    );

    // What a user handle reads depends on its access.
    let general = client
        .open_user(&domain, 1105, access::USER_READ_GENERAL | access::USER_LIST_GROUPS)
        .await
        .unwrap();
    let info = client.user_information(&general).await.unwrap();
    assert_eq!(info.which_fields, READ_GENERAL_FIELDS);
    assert_eq!(info.user_name.0.as_deref(), Some("alice"));
    assert_eq!(info.full_name.0.as_deref(), Some("Alice Smith"));
    assert_eq!((info.user_id, info.primary_group_id), (1105, rid::DOMAIN_USERS));
    assert_eq!(info.user_account_control, 0);
    assert_eq!(info.logon_count, 0);
    let groups: Vec<_> = client
        .groups_for_user(&general)
        .await
        .unwrap()
        .iter()
        .map(|g| (g.relative_id, g.attributes))
        .collect();
    assert_eq!(groups, [(512, MEMBERSHIP), (513, MEMBERSHIP)]);
    let everything = client
        .open_user(
            &domain,
            1105,
            access::USER_READ_GENERAL | access::USER_READ_LOGON | access::USER_READ_ACCOUNT,
        )
        .await
        .unwrap();
    let info = client.user_information(&everything).await.unwrap();
    assert_eq!(
        info.which_fields,
        READ_GENERAL_FIELDS | READ_LOGON_FIELDS | READ_ACCOUNT_FIELDS
    );
    assert_eq!(info.user_account_control, uac::NORMAL_ACCOUNT);
    assert_eq!(info.last_logon.get(), LAST_LOGON);
    assert_eq!(info.home_directory.0.as_deref(), Some("\\\\fs1\\home\\alice"));
    assert_eq!(info.logon_count, 5);
    assert_eq!(
        status_of(client.groups_for_user(&everything).await.unwrap_err()),
        status::ACCESS_DENIED
    );
    client.close(&general).await.unwrap();
    client.close(&everything).await.unwrap();
    let missing = client.open_user(&domain, 9999, access::USER_READ_GENERAL).await;
    assert_eq!(status_of(missing.unwrap_err()), NO_SUCH_USER);
    // A group's RID is not a user.
    let missing = client.open_user(&domain, 512, access::USER_READ_GENERAL).await;
    assert_eq!(status_of(missing.unwrap_err()), NO_SUCH_USER);

    let DomainInfoBuffer::Password(password) = client
        .domain_information(&domain, domain_information_class::PASSWORD)
        .await
        .unwrap()
    else {
        panic!("password information")
    };
    assert_eq!(
        (password.min_password_length, password.password_history_length),
        (7, 24)
    );
    assert_eq!(password.max_password_age.get(), -42 * 24 * 3600 * 10_000_000);
    let DomainInfoBuffer::General(general) = client
        .domain_information(&domain, domain_information_class::GENERAL)
        .await
        .unwrap()
    else {
        panic!("general information")
    };
    assert_eq!(general.domain_name.0.as_deref(), Some("CONTOSO"));
    assert_eq!(
        (general.user_count, general.group_count, general.alias_count),
        (7, 4, 1)
    );
    let DomainInfoBuffer::Lockout(lockout) = client
        .domain_information(&domain, domain_information_class::LOCKOUT)
        .await
        .unwrap()
    else {
        panic!("lockout information")
    };
    assert_eq!(lockout.lockout_threshold, 5);
    let unknown = client.domain_information(&domain, 99).await;
    assert_eq!(status_of(unknown.unwrap_err()), INVALID_INFO_CLASS);
    let narrow = client
        .open_domain(&server, &contoso(), access::DOMAIN_READ_OTHER_PARAMETERS)
        .await
        .unwrap();
    let denied = client
        .domain_information(&narrow, domain_information_class::PASSWORD)
        .await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    let denied = client.enumerate_users(&narrow, account::ALL).await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    client.close(&narrow).await.unwrap();

    let admins = client
        .open_group(
            &domain,
            rid::DOMAIN_ADMINS,
            access::GROUP_LIST_MEMBERS | access::GROUP_READ_INFORMATION,
        )
        .await
        .unwrap();
    let members: Vec<_> = client
        .group_members(&admins)
        .await
        .unwrap()
        .iter()
        .map(|m| (m.relative_id, m.attributes))
        .collect();
    assert_eq!(members, [(500, MEMBERSHIP), (1105, MEMBERSHIP)]);
    let info = client.group_information(&admins).await.unwrap();
    assert_eq!(info.name.0.as_deref(), Some("Domain Admins"));
    assert_eq!(info.member_count, 2);
    assert_eq!(info.admin_comment.0.as_deref(), Some("Domain Admins of the domain"));
    client.close(&admins).await.unwrap();
    let missing = client.open_group(&domain, 1105, access::GROUP_LIST_MEMBERS).await;
    assert_eq!(status_of(missing.unwrap_err()), NO_SUCH_GROUP);

    // Builtin aliases hold accounts of the domain.
    let builtin_domain = client.open_domain(&server, &builtin(), READ_DOMAIN).await.unwrap();
    assert_eq!(
        names(&client.enumerate_aliases(&builtin_domain).await.unwrap()),
        [
            "Administrators",
            "Users",
            "Remote Desktop Users",
            "Remote Management Users"
        ]
    );
    let administrators = client
        .open_alias(
            &builtin_domain,
            rid::ALIAS_ADMINS,
            access::ALIAS_LIST_MEMBERS | access::ALIAS_READ_INFORMATION,
        )
        .await
        .unwrap();
    assert_eq!(
        client.alias_members(&administrators).await.unwrap(),
        [contoso().with_rid(500), contoso().with_rid(rid::DOMAIN_ADMINS)]
    );
    assert_eq!(client.alias_information(&administrators).await.unwrap().member_count, 2);
    client.close(&administrators).await.unwrap();
    let membership = client
        .alias_membership(
            &builtin_domain,
            &[contoso().with_rid(1105), contoso().with_rid(rid::DOMAIN_ADMINS)],
        )
        .await
        .unwrap();
    assert_eq!(membership, [rid::ALIAS_ADMINS, rid::ALIAS_REMOTE_DESKTOP_USERS]);
    assert!(
        client
            .alias_membership(&builtin_domain, &[contoso().with_rid(1106)])
            .await
            .unwrap()
            .is_empty()
    );
    let missing = client
        .open_alias(&builtin_domain, 999, access::ALIAS_LIST_MEMBERS)
        .await;
    assert_eq!(status_of(missing.unwrap_err()), NO_SUCH_ALIAS);
    client.close(&builtin_domain).await.unwrap();
    client.close(&domain).await.unwrap();
    client.close(&server).await.unwrap();
    assert_eq!(status_of(client.close(&server).await.unwrap_err()), INVALID_HANDLE);
}

async fn writes<T: Transport>(client: &SamClient<T>) {
    let server = client.connect(access::SAM_SERVER_CONNECT).await.unwrap();
    let wanted = READ_DOMAIN | access::DOMAIN_CREATE_USER | access::DOMAIN_CREATE_GROUP | access::DOMAIN_CREATE_ALIAS;
    let domain = client.open_domain(&server, &contoso(), wanted).await.unwrap();

    // A new user: disabled, in Domain Users, then named and enabled.
    let all_user = access::USER_READ_GENERAL
        | access::USER_READ_ACCOUNT
        | access::USER_LIST_GROUPS
        | access::USER_WRITE_ACCOUNT
        | access::DELETE;
    let (carol, carol_rid) = client
        .create_user(&domain, "carol", uac::NORMAL_ACCOUNT, all_user)
        .await
        .unwrap();
    let again = client
        .create_user(&domain, "CAROL", uac::NORMAL_ACCOUNT, all_user)
        .await;
    assert_eq!(status_of(again.unwrap_err()), status::USER_EXISTS);
    let info = client.user_information(&carol).await.unwrap();
    assert_eq!(info.user_account_control, uac::NORMAL_ACCOUNT | uac::ACCOUNT_DISABLED);
    client
        .set_user_information(&carol, &UserInfoUpdate::FullName(RpcUnicodeString::from("Carol Jones")))
        .await
        .unwrap();
    client
        .set_user_information(
            &carol,
            &UserInfoUpdate::AdminComment(RpcUnicodeString::from("Contractor")),
        )
        .await
        .unwrap();
    client
        .set_user_information(&carol, &UserInfoUpdate::Control(uac::NORMAL_ACCOUNT))
        .await
        .unwrap();
    let info = client.user_information(&carol).await.unwrap();
    assert_eq!(info.full_name.0.as_deref(), Some("Carol Jones"));
    assert_eq!(info.admin_comment.0.as_deref(), Some("Contractor"));
    assert_eq!(info.user_account_control, uac::NORMAL_ACCOUNT);
    let groups: Vec<u32> = client
        .groups_for_user(&carol)
        .await
        .unwrap()
        .iter()
        .map(|g| g.relative_id)
        .collect();
    assert_eq!(groups, [rid::DOMAIN_USERS]);
    let found = client.lookup_names(&domain, &["carol"]).await.unwrap();
    assert_eq!((found[0].rid, found[0].sid_type), (carol_rid, sid_type::USER));

    // A group: members by RID, never empty when deleted, never the primary group left.
    let all_group = access::GROUP_ADD_MEMBER
        | access::GROUP_REMOVE_MEMBER
        | access::GROUP_LIST_MEMBERS
        | access::GROUP_READ_INFORMATION
        | access::DELETE;
    let (sales, sales_rid) = client.create_group(&domain, "Sales", all_group).await.unwrap();
    assert_ne!(sales_rid, carol_rid);
    let again = client.create_group(&domain, "sales", all_group).await;
    assert_eq!(status_of(again.unwrap_err()), GROUP_EXISTS);
    client.add_group_member(&sales, carol_rid, MEMBERSHIP).await.unwrap();
    let twice = client.add_group_member(&sales, carol_rid, MEMBERSHIP).await;
    assert_eq!(status_of(twice.unwrap_err()), MEMBER_IN_GROUP);
    let not_a_user = client.add_group_member(&sales, rid::DOMAIN_ADMINS, MEMBERSHIP).await;
    assert_eq!(status_of(not_a_user.unwrap_err()), NO_SUCH_USER);
    let members: Vec<u32> = client
        .group_members(&sales)
        .await
        .unwrap()
        .iter()
        .map(|m| m.relative_id)
        .collect();
    assert_eq!(members, [carol_rid]);
    let groups: Vec<u32> = client
        .groups_for_user(&carol)
        .await
        .unwrap()
        .iter()
        .map(|g| g.relative_id)
        .collect();
    assert_eq!(groups, [rid::DOMAIN_USERS, sales_rid]);
    assert_eq!(
        status_of(client.delete_group(&sales).await.unwrap_err()),
        MEMBER_IN_GROUP
    );
    client.remove_group_member(&sales, carol_rid).await.unwrap();
    let twice = client.remove_group_member(&sales, carol_rid).await;
    assert_eq!(status_of(twice.unwrap_err()), MEMBER_NOT_IN_GROUP);
    client.delete_group(&sales).await.unwrap();
    let users = client
        .open_group(&domain, rid::DOMAIN_USERS, access::GROUP_REMOVE_MEMBER)
        .await
        .unwrap();
    let primary = client.remove_group_member(&users, carol_rid).await;
    assert_eq!(status_of(primary.unwrap_err()), MEMBERS_PRIMARY_GROUP);
    let denied = client.add_group_member(&users, carol_rid, MEMBERSHIP).await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    client.close(&users).await.unwrap();

    // An alias: members by SID, renamed and described.
    let carol_sid = contoso().with_rid(carol_rid);
    let all_alias = access::ALIAS_ADD_MEMBER
        | access::ALIAS_REMOVE_MEMBER
        | access::ALIAS_LIST_MEMBERS
        | access::ALIAS_READ_INFORMATION
        | access::ALIAS_WRITE_ACCOUNT
        | access::DELETE;
    let (helpdesk, helpdesk_rid) = client.create_alias(&domain, "Helpdesk", all_alias).await.unwrap();
    let again = client.create_alias(&domain, "Helpdesk", all_alias).await;
    assert_eq!(status_of(again.unwrap_err()), ALIAS_EXISTS);
    client.add_alias_member(&helpdesk, &carol_sid).await.unwrap();
    let twice = client.add_alias_member(&helpdesk, &carol_sid).await;
    assert_eq!(status_of(twice.unwrap_err()), MEMBER_IN_ALIAS);
    // Any SID can be a member of an alias.
    let everyone = RpcSid::new(1, vec![0]);
    client.add_alias_member(&helpdesk, &everyone).await.unwrap();
    assert_eq!(
        client.alias_members(&helpdesk).await.unwrap(),
        [carol_sid.clone(), everyone.clone()]
    );
    assert_eq!(
        client
            .alias_membership(&domain, std::slice::from_ref(&carol_sid))
            .await
            .unwrap(),
        [helpdesk_rid]
    );
    client
        .set_alias_information(
            &helpdesk,
            &AliasInfoUpdate::Name(RpcUnicodeString::from("Service Desk")),
        )
        .await
        .unwrap();
    client
        .set_alias_information(
            &helpdesk,
            &AliasInfoUpdate::AdminComment(RpcUnicodeString::from("First line")),
        )
        .await
        .unwrap();
    let taken = client
        .set_alias_information(&helpdesk, &AliasInfoUpdate::Name(RpcUnicodeString::from("DnsAdmins")))
        .await;
    assert_eq!(status_of(taken.unwrap_err()), ALIAS_EXISTS);
    let info = client.alias_information(&helpdesk).await.unwrap();
    assert_eq!(info.name.0.as_deref(), Some("Service Desk"));
    assert_eq!(info.admin_comment.0.as_deref(), Some("First line"));
    assert_eq!(info.member_count, 2);
    assert_eq!(
        names(&client.enumerate_aliases(&domain).await.unwrap()),
        ["DnsAdmins", "Service Desk"]
    );
    client.remove_alias_member(&helpdesk, &everyone).await.unwrap();
    let twice = client.remove_alias_member(&helpdesk, &everyone).await;
    assert_eq!(status_of(twice.unwrap_err()), MEMBER_NOT_IN_ALIAS);

    // Deleting carol takes her out of the alias.
    client.delete_user(&carol).await.unwrap();
    assert!(client.alias_members(&helpdesk).await.unwrap().is_empty());
    let gone = client.lookup_names(&domain, &["carol"]).await.unwrap();
    assert_eq!(gone[0].sid_type, sid_type::UNKNOWN);
    assert_eq!(
        status_of(client.user_information(&carol).await.unwrap_err()),
        INVALID_HANDLE
    );
    client.delete_alias(&helpdesk).await.unwrap();
    assert_eq!(names(&client.enumerate_aliases(&domain).await.unwrap()), ["DnsAdmins"]);

    // The built-in administrator stays.
    let administrator = client
        .open_user(&domain, ironmsrpc_samr::RID_ADMINISTRATOR, access::DELETE)
        .await
        .unwrap();
    assert_eq!(
        status_of(client.delete_user(&administrator).await.unwrap_err()),
        SPECIAL_ACCOUNT
    );
    client.close(&administrator).await.unwrap();
    let read_only = client
        .open_user(&domain, 1106, access::USER_READ_GENERAL)
        .await
        .unwrap();
    let denied = client
        .set_user_information(&read_only, &UserInfoUpdate::Control(0))
        .await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    assert_eq!(
        status_of(client.delete_user(&read_only).await.unwrap_err()),
        status::ACCESS_DENIED
    );
    client.close(&read_only).await.unwrap();
    client.close(&domain).await.unwrap();
    client.close(&server).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn domains_accounts_and_memberships() {
    let sam = Arc::new(Sam::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&sam) as Arc<dyn Service>]);
    let server = Server::new(services, config);
    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![SAMR])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        let client = SamClient::new(rpc);
        reads(&client).await;
        writes(&client).await;
        assert_eq!(sam.open_handles(), 0);
        match client.rpc().call(&SAMR, 99, None, &[]).await {
            Err(Error::Fault { status, .. }) => assert_eq!(status, ironmsrpc_pdu::status::NCA_S_OP_RNG_ERROR),
            other => panic!("expected a fault, got {other:?}"),
        }
        client.into_rpc().close().await.unwrap();
    }
}

#[tokio::test]
async fn a_password_is_set_with_the_session_key() {
    let sam = Arc::new(Sam::new());
    let services = Services::new(vec![Arc::clone(&sam) as Arc<dyn Service>]);
    let rpc_server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let password_of_alice = || {
        let state = sam.state.lock().unwrap();
        let object = state.domains.iter().flat_map(|d| &d.objects).find(|o| o.rid == 1000);
        match &object.unwrap().kind {
            Kind::User { password, .. } => password.clone(),
            _ => unreachable!("a user"),
        }
    };
    let binder = || Binder::new(BindConfig::new(vec![SAMR])).unwrap();
    let transport = Keyed(rpc_server.connect_in_memory());
    let client = SamClient::new(RpcClient::bind(transport, binder()).await.unwrap());
    let server = client.connect(access::SAM_SERVER_CONNECT).await.unwrap();
    let domain = client.open_domain(&server, &contoso(), READ_DOMAIN).await.unwrap();
    let user = client
        .open_user(&domain, 1000, access::USER_FORCE_PASSWORD_CHANGE)
        .await
        .unwrap();
    client.set_password(&user, "N\u{e9}w Passw0rd!", false).await.unwrap();
    assert_eq!(password_of_alice(), "N\u{e9}w Passw0rd!");
    let other = client
        .open_user(&domain, 1000, access::USER_READ_GENERAL)
        .await
        .unwrap();
    let denied = client.set_password(&other, "x", false).await.unwrap_err();
    assert_eq!(status_of(denied), status::ACCESS_DENIED);

    // Without a session key, nothing is sent.
    let rpc = RpcClient::bind(rpc_server.connect_in_memory(), binder()).await.unwrap();
    let refused = SamClient::new(rpc).set_password(&user, "x", false).await.unwrap_err();
    assert!(matches!(refused, Error::Protocol(_)), "{refused:?}");
    assert_eq!(password_of_alice(), "N\u{e9}w Passw0rd!");
}

/// Answers every call with the stub that a function makes of the request, and counts them.
struct Scripted {
    calls: AtomicU32,
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
}

impl Service for Scripted {
    fn interface(&self) -> SyntaxId {
        SAMR
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut e = NdrEncoder::new(call.syntax);
        (self.answer)(&mut NdrDecoder::new(call.syntax, stub), &mut e);
        Ok(e.into_inner())
    }
}

async fn scripted(
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
) -> (SamClient<StreamTransport<DuplexStream>>, Arc<Scripted>) {
    let service = Arc::new(Scripted {
        calls: AtomicU32::new(0),
        answer,
    });
    let services = Services::new(vec![Arc::clone(&service) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![SAMR])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    (SamClient::new(rpc), service)
}

/// A request takes 1000 names or RIDs: the others were left out, without an error.
#[tokio::test(flavor = "multi_thread")]
async fn more_lookups_than_a_request_takes() {
    let (client, service) = scripted(|d, e| {
        let _domain: ContextHandle = d.read_value().unwrap();
        let count: u32 = d.read_value().unwrap();
        let rids = UlongArray {
            count,
            element: Some((0..count).collect()),
        };
        let uses = UlongArray {
            count,
            element: Some(vec![sid_type::USER; count as usize]),
        };
        e.write_value(&rids).unwrap();
        e.write_value(&uses).unwrap();
        e.write_value(&status::SUCCESS).unwrap();
    })
    .await;
    let names: Vec<String> = (0..2500).map(|i| format!("user{i}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let found = client.lookup_names(&ContextHandle::default(), &names).await.unwrap();
    assert_eq!(found.len(), 2500);
    assert_eq!((found[2400].name.as_str(), found[2400].rid), ("user2400", 400));
    assert_eq!(service.calls.load(Ordering::Relaxed), 3);
}

/// One result for each name or RID, also when the server leaves them out.
#[tokio::test(flavor = "multi_thread")]
async fn lookups_that_find_nothing() {
    let (client, _) = scripted(|_, e| {
        // Empty arrays of names or RIDs, and of types.
        for _ in 0..2 {
            e.write_value(&UlongArray::default()).unwrap();
        }
        e.write_value(&status::NONE_MAPPED).unwrap();
    })
    .await;
    let domain = ContextHandle::default();
    let found = client.lookup_names(&domain, &["a", "b"]).await.unwrap();
    assert_eq!(found.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["a", "b"]);
    assert!(found.iter().all(|f| f.sid_type == sid_type::UNKNOWN));
    let found = client.lookup_ids(&domain, &[500, 501]).await.unwrap();
    assert_eq!(found.iter().map(|f| f.rid).collect::<Vec<_>>(), [500, 501]);
}
