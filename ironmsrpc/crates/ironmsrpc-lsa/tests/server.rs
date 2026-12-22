//! The LSA client against an in-memory domain controller's LSA on the test server of ironmsrpc-server, with NTLM
//! packet privacy in NDR20 and NDR64: policy information, name and SID lookups (the four methods, a lookup level that
//! reaches the forest, partly and wholly unmapped requests), the caller's name, privileges, account objects and their
//! rights and logon rights, paged enumerations of accounts and trusts, and the access every handle was opened with.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_lsa::{
    AccountEnumBuffer, AccountInformation, DnsDomainInfo, DomainInfo, LSARPC, LsaClient, Luid, LuidAndAttributes,
    OPNUM_ADD_ACCOUNT_RIGHTS, OPNUM_CLOSE, OPNUM_CREATE_ACCOUNT, OPNUM_DELETE_OBJECT, OPNUM_ENUMERATE_ACCOUNT_RIGHTS,
    OPNUM_ENUMERATE_ACCOUNTS, OPNUM_ENUMERATE_ACCOUNTS_WITH_USER_RIGHT, OPNUM_ENUMERATE_PRIVILEGES_ACCOUNT,
    OPNUM_ENUMERATE_TRUSTED_DOMAINS_EX, OPNUM_GET_SYSTEM_ACCESS_ACCOUNT, OPNUM_GET_USER_NAME, OPNUM_LOOKUP_NAMES,
    OPNUM_LOOKUP_NAMES3, OPNUM_LOOKUP_PRIVILEGE_NAME, OPNUM_LOOKUP_PRIVILEGE_VALUE, OPNUM_LOOKUP_SIDS,
    OPNUM_LOOKUP_SIDS2, OPNUM_OPEN_ACCOUNT, OPNUM_OPEN_POLICY2, OPNUM_QUERY_INFORMATION_POLICY,
    OPNUM_REMOVE_ACCOUNT_RIGHTS, OPNUM_SET_SYSTEM_ACCESS_ACCOUNT, PolicyInformation, PrivilegeSet,
    ReferencedDomainList, TranslatedName, TranslatedNameEx, TranslatedNames, TranslatedNamesEx, TranslatedSid,
    TranslatedSidEx2, TranslatedSids, TranslatedSidsEx2, TrustInformation, TrustedDomainInformationEx,
    TrustedEnumBufferEx, UserRightSet, access, information_class, lookup_level, sid_type, status, system_access,
    trust_direction,
};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, RpcSid, RpcUnicodeString, WideString, ndr_struct};
use ironmsrpc_pdu::{AuthLevel, SyntaxId};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, Transport, sspi_binder};

/// `STATUS_INVALID_HANDLE`.
const INVALID_HANDLE: u32 = 0xC000_0008;
/// `STATUS_INVALID_PARAMETER`.
const INVALID_PARAMETER: u32 = 0xC000_000D;
const DOMAIN_GUID: Uuid = Uuid::new(0x15A0_0001, 2, 3, [4; 8]);
/// `TRUST_ATTRIBUTE_WITHIN_FOREST`.
const WITHIN_FOREST: u32 = 0x20;
/// `TRUST_ATTRIBUTE_FOREST_TRANSITIVE`.
const FOREST_TRANSITIVE: u32 = 0x08;
/// Entries per enumeration page, small enough that every enumeration takes several calls.
const PAGE: usize = 2;

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct ObjectAttributes {
        length: u32,
        root_directory: Option<u8>,
        object_name: Option<u32>,
        attributes: u32,
        security_descriptor: Option<u32>,
        security_quality_of_service: Option<u32>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SidInformation {
        sid: Option<RpcSid>,
    }
}

ndr_struct! {
    #[derive(Debug, Clone, PartialEq, Eq, Default)]
    struct SidEnumBuffer {
        entries: u32,
        sid_info: Option<Vec<SidInformation>>,
    }
}

fn contoso() -> RpcSid {
    RpcSid::new(5, vec![21, 1_000_001, 2_000_002, 3_000_003])
}

fn emea() -> RpcSid {
    RpcSid::new(5, vec![21, 4_000_004, 5_000_005, 6_000_006])
}

fn builtin() -> RpcSid {
    RpcSid::new(5, vec![32])
}

fn nt_authority() -> RpcSid {
    RpcSid::new(5, Vec::new())
}

struct Domain {
    name: &'static str,
    sid: RpcSid,
    /// Reached only at [`lookup_level::GC`]: a domain of the forest, not of this server.
    forest_only: bool,
}

struct Account {
    domain: usize,
    name: &'static str,
    rid: u32,
    sid_type: u16,
}

fn domains() -> Vec<Domain> {
    vec![
        Domain {
            name: "CONTOSO",
            sid: contoso(),
            forest_only: false,
        },
        Domain {
            name: "BUILTIN",
            sid: builtin(),
            forest_only: false,
        },
        Domain {
            name: "NT AUTHORITY",
            sid: nt_authority(),
            forest_only: false,
        },
        Domain {
            name: "EMEA",
            sid: emea(),
            forest_only: true,
        },
    ]
}

const ACCOUNTS: &[Account] = &[
    Account {
        domain: 0,
        name: "alice",
        rid: 1105,
        sid_type: sid_type::USER,
    },
    Account {
        domain: 0,
        name: "bob",
        rid: 1106,
        sid_type: sid_type::USER,
    },
    Account {
        domain: 0,
        name: "Domain Admins",
        rid: 512,
        sid_type: sid_type::GROUP,
    },
    Account {
        domain: 0,
        name: "DC1$",
        rid: 1000,
        sid_type: sid_type::COMPUTER,
    },
    Account {
        domain: 1,
        name: "Administrators",
        rid: 544,
        sid_type: sid_type::ALIAS,
    },
    Account {
        domain: 1,
        name: "Users",
        rid: 545,
        sid_type: sid_type::ALIAS,
    },
    Account {
        domain: 1,
        name: "Backup Operators",
        rid: 551,
        sid_type: sid_type::ALIAS,
    },
    Account {
        domain: 2,
        name: "SYSTEM",
        rid: 18,
        sid_type: sid_type::WELL_KNOWN_GROUP,
    },
    Account {
        domain: 3,
        name: "carol",
        rid: 2201,
        sid_type: sid_type::USER,
    },
];

const PRIVILEGES: &[(&str, u32)] = &[
    ("SeBackupPrivilege", 17),
    ("SeRestorePrivilege", 18),
    ("SeShutdownPrivilege", 19),
    ("SeDebugPrivilege", 20),
    ("SeChangeNotifyPrivilege", 23),
];

const LOGON_RIGHTS: &[(&str, u32)] = &[
    ("SeInteractiveLogonRight", system_access::INTERACTIVE),
    ("SeNetworkLogonRight", system_access::NETWORK),
    ("SeBatchLogonRight", system_access::BATCH),
    ("SeServiceLogonRight", system_access::SERVICE),
    ("SeRemoteInteractiveLogonRight", system_access::REMOTE_INTERACTIVE),
    ("SeDenyNetworkLogonRight", system_access::DENY_NETWORK),
];

fn privilege(name: &str) -> Option<u32> {
    PRIVILEGES
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, v)| v)
}

fn logon_right(name: &str) -> Option<u32> {
    LOGON_RIGHTS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, v)| v)
}

/// An account object: what one SID was given.
#[derive(Clone)]
struct Rights {
    sid: RpcSid,
    privileges: Vec<u32>,
    system_access: u32,
}

impl Rights {
    fn names(&self) -> Vec<&'static str> {
        let privileges = PRIVILEGES
            .iter()
            .filter(|(_, v)| self.privileges.contains(v))
            .map(|&(n, _)| n);
        let logon = LOGON_RIGHTS
            .iter()
            .filter(|(_, bit)| self.system_access & bit != 0)
            .map(|&(n, _)| n);
        privileges.chain(logon).collect()
    }

    fn holds(&self, right: &str) -> bool {
        privilege(right).is_some_and(|v| self.privileges.contains(&v))
            || logon_right(right).is_some_and(|bit| self.system_access & bit != 0)
    }
}

#[derive(Clone)]
enum Handle {
    Policy(u32),
    Account(RpcSid, u32),
}

struct State {
    rights: Vec<Rights>,
    handles: Vec<(Uuid, Handle)>,
}

struct Lsa {
    domains: Vec<Domain>,
    state: Mutex<State>,
    next: AtomicU32,
    /// Enumerations give their first page again and again.
    stuck: AtomicBool,
}

struct Trust {
    dns: &'static str,
    flat: &'static str,
    sid: RpcSid,
    direction: u32,
    attributes: u32,
}

fn trusts() -> Vec<Trust> {
    vec![
        Trust {
            dns: "emea.contoso.example",
            flat: "EMEA",
            sid: emea(),
            direction: trust_direction::BIDIRECTIONAL,
            attributes: WITHIN_FOREST,
        },
        Trust {
            dns: "fabrikam.example",
            flat: "FABRIKAM",
            sid: RpcSid::new(5, vec![21, 7, 8, 9]),
            direction: trust_direction::OUTBOUND,
            attributes: FOREST_TRANSITIVE,
        },
        Trust {
            dns: "legacy.example",
            flat: "LEGACY",
            sid: RpcSid::new(5, vec![21, 10, 11, 12]),
            direction: trust_direction::INBOUND,
            attributes: 0,
        },
    ]
}

fn rights(rid: u32, privileges: &[u32], system_access: u32) -> Rights {
    Rights {
        sid: builtin().with_rid(rid),
        privileges: privileges.to_vec(),
        system_access,
    }
}

/// The domains a lookup's translations point into, by index.
#[derive(Default)]
struct Referenced(Vec<usize>);

impl Referenced {
    fn index(&mut self, domain: usize) -> i32 {
        let at = self.0.iter().position(|&d| d == domain).unwrap_or_else(|| {
            self.0.push(domain);
            self.0.len() - 1
        });
        i32::try_from(at).unwrap()
    }

    fn list(&self, domains: &[Domain]) -> ReferencedDomainList {
        ReferencedDomainList {
            entries: u32::try_from(self.0.len()).unwrap(),
            domains: Some(
                self.0
                    .iter()
                    .map(|&d| TrustInformation {
                        name: RpcUnicodeString::from(domains[d].name),
                        sid: Some(domains[d].sid.clone()),
                    })
                    .collect(),
            ),
            max_entries: 32,
        }
    }
}

/// What a name or SID resolved to: a domain, or an account of one.
enum Found {
    Domain(usize),
    Account(&'static Account),
}

fn lookup_status(mapped: usize, total: usize) -> u32 {
    match mapped {
        0 if total > 0 => status::NONE_MAPPED,
        m if m < total => status::SOME_NOT_MAPPED,
        _ => status::SUCCESS,
    }
}

impl Lsa {
    fn new() -> Self {
        let admin = rights(
            544,
            &[17, 18, 19, 20],
            system_access::INTERACTIVE
                | system_access::NETWORK
                | system_access::BATCH
                | system_access::REMOTE_INTERACTIVE,
        );
        let users = rights(545, &[19, 23], system_access::INTERACTIVE | system_access::NETWORK);
        let backup = rights(551, &[17, 18, 19], system_access::INTERACTIVE | system_access::BATCH);
        Self {
            domains: domains(),
            state: Mutex::new(State {
                rights: vec![admin, users, backup],
                handles: Vec::new(),
            }),
            next: AtomicU32::new(0),
            stuck: AtomicBool::new(false),
        }
    }

    fn reachable(&self, domain: usize, level: u16) -> bool {
        !self.domains[domain].forest_only || level == lookup_level::GC
    }

    fn find_name(&self, name: &str, level: u16) -> Option<Found> {
        let (domain, account) = match name.split_once('\\') {
            Some((d, a)) => (Some(d), a),
            None => (None, name),
        };
        let in_domain = |d: usize| domain.is_none_or(|n| self.domains[d].name.eq_ignore_ascii_case(n));
        if domain.is_none()
            && let Some(d) = self.domains.iter().position(|d| d.name.eq_ignore_ascii_case(account))
        {
            return self.reachable(d, level).then_some(Found::Domain(d));
        }
        ACCOUNTS
            .iter()
            .find(|a| in_domain(a.domain) && a.name.eq_ignore_ascii_case(account) && self.reachable(a.domain, level))
            .map(Found::Account)
    }

    fn find_sid(&self, sid: &RpcSid, level: u16) -> Option<Found> {
        if let Some(d) = self.domains.iter().position(|d| d.sid == *sid) {
            return self.reachable(d, level).then_some(Found::Domain(d));
        }
        ACCOUNTS
            .iter()
            .find(|a| self.domains[a.domain].sid.with_rid(a.rid) == *sid && self.reachable(a.domain, level))
            .map(Found::Account)
    }

    fn open(&self, state: &mut State, handle: Handle) -> ContextHandle {
        let n = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let uuid = Uuid::new(n, 0x4C53, 0x4100, [0x80, 0, 0, 0, 0, 0, 0, 8]);
        state.handles.push((uuid, handle));
        ContextHandle { attributes: 0, uuid }
    }

    fn open_handles(&self) -> usize {
        self.state.lock().unwrap().handles.len()
    }

    /// The access of a policy handle that has all of `wanted`.
    fn policy(state: &State, handle: &ContextHandle, wanted: u32) -> Result<(), u32> {
        match state.handles.iter().find(|(u, _)| *u == handle.uuid) {
            Some((_, Handle::Policy(granted))) if granted & wanted == wanted => Ok(()),
            Some((_, Handle::Policy(_))) => Err(status::ACCESS_DENIED),
            _ => Err(INVALID_HANDLE),
        }
    }

    /// The account object of an account handle that has all of `wanted`.
    fn account<'s>(state: &'s mut State, handle: &ContextHandle, wanted: u32) -> Result<&'s mut Rights, u32> {
        let sid = match state.handles.iter().find(|(u, _)| *u == handle.uuid) {
            Some((_, Handle::Account(sid, granted))) if granted & wanted == wanted => sid.clone(),
            Some((_, Handle::Account(..))) => return Err(status::ACCESS_DENIED),
            _ => return Err(INVALID_HANDLE),
        };
        state
            .rights
            .iter_mut()
            .find(|r| r.sid == sid)
            .ok_or(status::OBJECT_NAME_NOT_FOUND)
    }

    #[expect(clippy::too_many_lines, reason = "one arm per method")]
    fn dispatch(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let syntax = call.syntax;
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        let mut state = self.state.lock().unwrap();
        match opnum {
            OPNUM_OPEN_POLICY2 => {
                let _system: Option<WideString> = d.read_value()?;
                let _attributes: ObjectAttributes = d.read_value()?;
                let desired: u32 = d.read_value()?;
                let handle = self.open(&mut state, Handle::Policy(desired));
                e.write_value(&handle).unwrap();
                e.write_value(&status::SUCCESS).unwrap();
            }
            OPNUM_CLOSE => {
                let handle: ContextHandle = d.read_value()?;
                let before = state.handles.len();
                state.handles.retain(|(u, _)| *u != handle.uuid);
                let closed = state.handles.len() < before;
                e.write_value(&if closed { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&if closed { status::SUCCESS } else { INVALID_HANDLE })
                    .unwrap();
            }
            OPNUM_QUERY_INFORMATION_POLICY => {
                let handle: ContextHandle = d.read_value()?;
                let class: NdrEnum = d.read_value()?;
                let name = || RpcUnicodeString::from("CONTOSO");
                let info =
                    Self::policy(&state, &handle, access::POLICY_VIEW_LOCAL_INFORMATION).and_then(|()| match class.0 {
                        information_class::PRIMARY_DOMAIN => Ok(PolicyInformation::PrimaryDomain(DomainInfo {
                            name: name(),
                            sid: Some(contoso()),
                        })),
                        information_class::ACCOUNT_DOMAIN => Ok(PolicyInformation::AccountDomain(DomainInfo {
                            name: name(),
                            sid: Some(contoso()),
                        })),
                        information_class::DNS_DOMAIN => Ok(PolicyInformation::DnsDomain(DnsDomainInfo {
                            name: name(),
                            dns_domain_name: RpcUnicodeString::from("contoso.example"),
                            dns_forest_name: RpcUnicodeString::from("contoso.example"),
                            domain_guid: DOMAIN_GUID,
                            sid: Some(contoso()),
                        })),
                        _ => Err(INVALID_PARAMETER),
                    });
                match info {
                    Ok(info) => {
                        e.write_value(&Some(info)).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<PolicyInformation>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_LOOKUP_NAMES | OPNUM_LOOKUP_NAMES3 => {
                let handle: ContextHandle = d.read_value()?;
                let _count: u32 = d.read_value()?;
                let names: Vec<RpcUnicodeString> = d.read_value()?;
                if opnum == OPNUM_LOOKUP_NAMES {
                    let _in: TranslatedSids = d.read_value()?;
                } else {
                    let _in: TranslatedSidsEx2 = d.read_value()?;
                }
                let level: NdrEnum = d.read_value()?;
                let _mapped: u32 = d.read_value()?;
                if let Err(status) = Self::policy(&state, &handle, access::POLICY_LOOKUP_NAMES) {
                    e.write_value(&None::<ReferencedDomainList>).unwrap();
                    if opnum == OPNUM_LOOKUP_NAMES {
                        e.write_value(&TranslatedSids::default()).unwrap();
                    } else {
                        e.write_value(&TranslatedSidsEx2::default()).unwrap();
                    }
                    e.write_value(&0u32).unwrap();
                    e.write_value(&status).unwrap();
                    return Ok(e.into_inner());
                }
                let mut referenced = Referenced::default();
                let mut mapped = 0;
                let found: Vec<(u16, i32, Option<RpcSid>, u32)> = names
                    .iter()
                    .map(|n| match self.find_name(n.0.as_deref().unwrap_or_default(), level.0) {
                        Some(Found::Domain(i)) => {
                            mapped += 1;
                            (
                                sid_type::DOMAIN,
                                referenced.index(i),
                                Some(self.domains[i].sid.clone()),
                                0,
                            )
                        }
                        Some(Found::Account(a)) => {
                            mapped += 1;
                            let sid = self.domains[a.domain].sid.with_rid(a.rid);
                            (a.sid_type, referenced.index(a.domain), Some(sid), a.rid)
                        }
                        None => (sid_type::UNKNOWN, -1, None, 0),
                    })
                    .collect();
                e.write_value(&Some(referenced.list(&self.domains))).unwrap();
                let entries = u32::try_from(found.len()).unwrap();
                if opnum == OPNUM_LOOKUP_NAMES {
                    let sids = found
                        .into_iter()
                        .map(|(t, domain_index, _, relative_id)| TranslatedSid {
                            sid_type: NdrEnum(t),
                            relative_id,
                            domain_index,
                        })
                        .collect();
                    e.write_value(&TranslatedSids {
                        entries,
                        sids: Some(sids),
                    })
                    .unwrap();
                } else {
                    let sids = found
                        .into_iter()
                        .map(|(t, domain_index, sid, _)| TranslatedSidEx2 {
                            sid_type: NdrEnum(t),
                            sid,
                            domain_index,
                            flags: 0,
                        })
                        .collect();
                    e.write_value(&TranslatedSidsEx2 {
                        entries,
                        sids: Some(sids),
                    })
                    .unwrap();
                }
                e.write_value(&u32::try_from(mapped).unwrap()).unwrap();
                e.write_value(&lookup_status(mapped, names.len())).unwrap();
            }
            OPNUM_LOOKUP_SIDS | OPNUM_LOOKUP_SIDS2 => {
                let handle: ContextHandle = d.read_value()?;
                let buffer: SidEnumBuffer = d.read_value()?;
                if opnum == OPNUM_LOOKUP_SIDS {
                    let _in: TranslatedNames = d.read_value()?;
                } else {
                    let _in: TranslatedNamesEx = d.read_value()?;
                }
                let level: NdrEnum = d.read_value()?;
                let _mapped: u32 = d.read_value()?;
                let sids: Vec<RpcSid> = buffer
                    .sid_info
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.sid.unwrap_or_default())
                    .collect();
                let allowed = Self::policy(&state, &handle, access::POLICY_LOOKUP_NAMES);
                let mut referenced = Referenced::default();
                let mut mapped = 0;
                let found: Vec<(u16, String, i32)> = sids
                    .iter()
                    .map(|sid| match self.find_sid(sid, level.0) {
                        Some(Found::Domain(i)) => {
                            mapped += 1;
                            (sid_type::DOMAIN, self.domains[i].name.to_owned(), referenced.index(i))
                        }
                        Some(Found::Account(a)) => {
                            mapped += 1;
                            (a.sid_type, a.name.to_owned(), referenced.index(a.domain))
                        }
                        // Windows names an unknown SID by its string form.
                        None => (sid_type::UNKNOWN, sid.to_string(), -1),
                    })
                    .collect();
                if let Err(status) = allowed {
                    e.write_value(&None::<ReferencedDomainList>).unwrap();
                    if opnum == OPNUM_LOOKUP_SIDS {
                        e.write_value(&TranslatedNames::default()).unwrap();
                    } else {
                        e.write_value(&TranslatedNamesEx::default()).unwrap();
                    }
                    e.write_value(&0u32).unwrap();
                    e.write_value(&status).unwrap();
                    return Ok(e.into_inner());
                }
                e.write_value(&Some(referenced.list(&self.domains))).unwrap();
                let entries = u32::try_from(found.len()).unwrap();
                if opnum == OPNUM_LOOKUP_SIDS {
                    let names = found
                        .into_iter()
                        .map(|(t, name, domain_index)| TranslatedName {
                            sid_type: NdrEnum(t),
                            name: RpcUnicodeString::from(name.as_str()),
                            domain_index,
                        })
                        .collect();
                    e.write_value(&TranslatedNames {
                        entries,
                        names: Some(names),
                    })
                    .unwrap();
                } else {
                    let names = found
                        .into_iter()
                        .map(|(t, name, domain_index)| TranslatedNameEx {
                            sid_type: NdrEnum(t),
                            name: RpcUnicodeString::from(name.as_str()),
                            domain_index,
                            flags: 0,
                        })
                        .collect();
                    e.write_value(&TranslatedNamesEx {
                        entries,
                        names: Some(names),
                    })
                    .unwrap();
                }
                e.write_value(&u32::try_from(mapped).unwrap()).unwrap();
                e.write_value(&lookup_status(mapped, sids.len())).unwrap();
            }
            OPNUM_GET_USER_NAME => {
                let _system: Option<WideString> = d.read_value()?;
                let _user: Option<RpcUnicodeString> = d.read_value()?;
                let domain: Option<Option<RpcUnicodeString>> = d.read_value()?;
                let client = call.client.unwrap_or("\\ANONYMOUS LOGON");
                let (domain_name, user) = client.split_once('\\').unwrap_or(("", client));
                e.write_value(&Some(RpcUnicodeString::from(user))).unwrap();
                // The domain only when the caller asked for it.
                e.write_value(&domain.map(|_| Some(RpcUnicodeString::from(domain_name))))
                    .unwrap();
                e.write_value(&status::SUCCESS).unwrap();
            }
            OPNUM_ENUMERATE_ACCOUNTS_WITH_USER_RIGHT => {
                let handle: ContextHandle = d.read_value()?;
                let right: Option<RpcUnicodeString> = d.read_value()?;
                let right = right.and_then(|r| r.0).unwrap_or_default();
                let wanted = access::POLICY_VIEW_LOCAL_INFORMATION | access::POLICY_LOOKUP_NAMES;
                let result = Self::policy(&state, &handle, wanted).and_then(|()| {
                    if privilege(&right).is_none() && logon_right(&right).is_none() {
                        return Err(status::NO_SUCH_PRIVILEGE);
                    }
                    let holders: Vec<AccountInformation> = state
                        .rights
                        .iter()
                        .filter(|r| r.holds(&right))
                        .map(|r| AccountInformation {
                            sid: Some(r.sid.clone()),
                        })
                        .collect();
                    if holders.is_empty() {
                        Err(status::NO_MORE_ENTRIES)
                    } else {
                        Ok(holders)
                    }
                });
                let (holders, status) = match result {
                    Ok(holders) => (holders, status::SUCCESS),
                    Err(status) => (Vec::new(), status),
                };
                e.write_value(&AccountEnumBuffer {
                    entries_read: u32::try_from(holders.len()).unwrap(),
                    information: (!holders.is_empty()).then_some(holders),
                })
                .unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_ENUMERATE_ACCOUNT_RIGHTS => {
                let handle: ContextHandle = d.read_value()?;
                let sid: RpcSid = d.read_value()?;
                let result = Self::policy(&state, &handle, access::POLICY_LOOKUP_NAMES).and_then(|()| {
                    state
                        .rights
                        .iter()
                        .find(|r| r.sid == sid)
                        .map(Rights::names)
                        .ok_or(status::OBJECT_NAME_NOT_FOUND)
                });
                let (names, status) = match result {
                    Ok(names) => (names, status::SUCCESS),
                    Err(status) => (Vec::new(), status),
                };
                e.write_value(&UserRightSet::new(&names)).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_ENUMERATE_ACCOUNTS | OPNUM_ENUMERATE_TRUSTED_DOMAINS_EX => {
                let handle: ContextHandle = d.read_value()?;
                let context: u32 = d.read_value()?;
                let _max: u32 = d.read_value()?;
                let allowed = Self::policy(&state, &handle, access::POLICY_VIEW_LOCAL_INFORMATION);
                let start = context as usize;
                let total = if opnum == OPNUM_ENUMERATE_ACCOUNTS {
                    state.rights.len()
                } else {
                    trusts().len()
                };
                let range = start.min(total)..(start + PAGE).min(total);
                let next = if self.stuck.load(Ordering::SeqCst) {
                    context
                } else {
                    u32::try_from(range.end).unwrap()
                };
                let status = match allowed {
                    Err(status) => status,
                    Ok(()) if range.is_empty() => status::NO_MORE_ENTRIES,
                    Ok(()) => status::SUCCESS,
                };
                let range = if status == status::SUCCESS { range } else { 0..0 };
                e.write_value(&next).unwrap();
                if opnum == OPNUM_ENUMERATE_ACCOUNTS {
                    let page: Vec<AccountInformation> = state.rights[range]
                        .iter()
                        .map(|r| AccountInformation {
                            sid: Some(r.sid.clone()),
                        })
                        .collect();
                    e.write_value(&AccountEnumBuffer {
                        entries_read: u32::try_from(page.len()).unwrap(),
                        information: (!page.is_empty()).then_some(page),
                    })
                    .unwrap();
                } else {
                    let page: Vec<TrustedDomainInformationEx> = trusts()[range]
                        .iter()
                        .map(|t| TrustedDomainInformationEx {
                            name: RpcUnicodeString::from(t.dns),
                            flat_name: RpcUnicodeString::from(t.flat),
                            sid: Some(t.sid.clone()),
                            trust_direction: t.direction,
                            trust_type: 2,
                            trust_attributes: t.attributes,
                        })
                        .collect();
                    e.write_value(&TrustedEnumBufferEx {
                        entries_read: u32::try_from(page.len()).unwrap(),
                        enumeration_buffer: (!page.is_empty()).then_some(page),
                    })
                    .unwrap();
                }
                e.write_value(&status).unwrap();
            }
            OPNUM_ADD_ACCOUNT_RIGHTS => {
                let handle: ContextHandle = d.read_value()?;
                let sid: RpcSid = d.read_value()?;
                let set: UserRightSet = d.read_value()?;
                let names: Vec<String> = set
                    .user_rights
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|r| r.0)
                    .collect();
                let status = match Self::policy(&state, &handle, access::POLICY_CREATE_ACCOUNT) {
                    Err(status) => status,
                    Ok(()) if names.iter().any(|n| privilege(n).is_none() && logon_right(n).is_none()) => {
                        status::NO_SUCH_PRIVILEGE
                    }
                    Ok(()) => {
                        let at = state.rights.iter().position(|r| r.sid == sid).unwrap_or_else(|| {
                            state.rights.push(Rights {
                                sid,
                                privileges: Vec::new(),
                                system_access: 0,
                            });
                            state.rights.len() - 1
                        });
                        let rights = &mut state.rights[at];
                        for name in &names {
                            if let Some(v) = privilege(name) {
                                if !rights.privileges.contains(&v) {
                                    rights.privileges.push(v);
                                }
                            } else if let Some(bit) = logon_right(name) {
                                rights.system_access |= bit;
                            }
                        }
                        status::SUCCESS
                    }
                };
                e.write_value(&status).unwrap();
            }
            OPNUM_REMOVE_ACCOUNT_RIGHTS => {
                let handle: ContextHandle = d.read_value()?;
                let sid: RpcSid = d.read_value()?;
                let all: u8 = d.read_value()?;
                let set: UserRightSet = d.read_value()?;
                let names: Vec<String> = set
                    .user_rights
                    .unwrap_or_default()
                    .into_iter()
                    .filter_map(|r| r.0)
                    .collect();
                let status = match Self::policy(&state, &handle, access::POLICY_LOOKUP_NAMES) {
                    Err(status) => status,
                    Ok(()) => match state.rights.iter().position(|r| r.sid == sid) {
                        None => status::OBJECT_NAME_NOT_FOUND,
                        Some(at) => {
                            let rights = &mut state.rights[at];
                            if all == 0 {
                                for name in &names {
                                    if let Some(v) = privilege(name) {
                                        rights.privileges.retain(|&p| p != v);
                                    } else if let Some(bit) = logon_right(name) {
                                        rights.system_access &= !bit;
                                    }
                                }
                            }
                            // An account object with nothing left goes away.
                            if all != 0 || (rights.privileges.is_empty() && rights.system_access == 0) {
                                state.rights.remove(at);
                            }
                            status::SUCCESS
                        }
                    },
                };
                e.write_value(&status).unwrap();
            }
            OPNUM_CREATE_ACCOUNT | OPNUM_OPEN_ACCOUNT => {
                let handle: ContextHandle = d.read_value()?;
                let sid: RpcSid = d.read_value()?;
                let desired: u32 = d.read_value()?;
                let wanted = if opnum == OPNUM_CREATE_ACCOUNT {
                    access::POLICY_CREATE_ACCOUNT
                } else {
                    0
                };
                let exists = state.rights.iter().any(|r| r.sid == sid);
                let result = Self::policy(&state, &handle, wanted).and(match (opnum, exists) {
                    (OPNUM_CREATE_ACCOUNT, true) => Err(status::OBJECT_NAME_COLLISION),
                    (OPNUM_OPEN_ACCOUNT, false) => Err(status::OBJECT_NAME_NOT_FOUND),
                    _ => Ok(()),
                });
                match result {
                    Ok(()) => {
                        if !exists {
                            state.rights.push(Rights {
                                sid: sid.clone(),
                                privileges: Vec::new(),
                                system_access: 0,
                            });
                        }
                        let account = self.open(&mut state, Handle::Account(sid, desired));
                        e.write_value(&account).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&ContextHandle::default()).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_ENUMERATE_PRIVILEGES_ACCOUNT => {
                let handle: ContextHandle = d.read_value()?;
                match Self::account(&mut state, &handle, access::ACCOUNT_VIEW) {
                    Ok(rights) => {
                        let privileges: Vec<LuidAndAttributes> = rights
                            .privileges
                            .iter()
                            .map(|&low_part| LuidAndAttributes {
                                luid: Luid { low_part, high_part: 0 },
                                attributes: 0,
                            })
                            .collect();
                        e.write_value(&Some(PrivilegeSet {
                            privilege_count: u32::try_from(privileges.len()).unwrap(),
                            control: 0,
                            privileges,
                        }))
                        .unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<PrivilegeSet>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            OPNUM_GET_SYSTEM_ACCESS_ACCOUNT => {
                let handle: ContextHandle = d.read_value()?;
                let (bits, status) = match Self::account(&mut state, &handle, access::ACCOUNT_VIEW) {
                    Ok(rights) => (rights.system_access, status::SUCCESS),
                    Err(status) => (0, status),
                };
                e.write_value(&bits).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_SET_SYSTEM_ACCESS_ACCOUNT => {
                let handle: ContextHandle = d.read_value()?;
                let bits: u32 = d.read_value()?;
                let status = match Self::account(&mut state, &handle, access::ACCOUNT_ADJUST_SYSTEM_ACCESS) {
                    Ok(rights) => {
                        rights.system_access = bits;
                        status::SUCCESS
                    }
                    Err(status) => status,
                };
                e.write_value(&status).unwrap();
            }
            OPNUM_DELETE_OBJECT => {
                let handle: ContextHandle = d.read_value()?;
                let sid = Self::account(&mut state, &handle, access::DELETE).map(|r| r.sid.clone());
                let status = match sid {
                    Ok(sid) => {
                        state.rights.retain(|r| r.sid != sid);
                        state.handles.retain(|(u, _)| *u != handle.uuid);
                        status::SUCCESS
                    }
                    Err(status) => status,
                };
                let closed = status == status::SUCCESS;
                e.write_value(&if closed { ContextHandle::default() } else { handle })
                    .unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_LOOKUP_PRIVILEGE_VALUE => {
                let handle: ContextHandle = d.read_value()?;
                let name: RpcUnicodeString = d.read_value()?;
                let result = Self::policy(&state, &handle, access::POLICY_LOOKUP_NAMES)
                    .and_then(|()| privilege(name.0.as_deref().unwrap_or_default()).ok_or(status::NO_SUCH_PRIVILEGE));
                let (low_part, status) = match result {
                    Ok(v) => (v, status::SUCCESS),
                    Err(status) => (0, status),
                };
                e.write_value(&Luid { low_part, high_part: 0 }).unwrap();
                e.write_value(&status).unwrap();
            }
            OPNUM_LOOKUP_PRIVILEGE_NAME => {
                let handle: ContextHandle = d.read_value()?;
                let luid: Luid = d.read_value()?;
                let result = Self::policy(&state, &handle, access::POLICY_LOOKUP_NAMES).and_then(|()| {
                    PRIVILEGES
                        .iter()
                        .find(|&&(_, v)| luid.high_part == 0 && v == luid.low_part)
                        .map(|&(n, _)| n)
                        .ok_or(status::NO_SUCH_PRIVILEGE)
                });
                match result {
                    Ok(name) => {
                        e.write_value(&Some(RpcUnicodeString::from(name))).unwrap();
                        e.write_value(&status::SUCCESS).unwrap();
                    }
                    Err(status) => {
                        e.write_value(&None::<RpcUnicodeString>).unwrap();
                        e.write_value(&status).unwrap();
                    }
                }
            }
            _ => unreachable!("filtered by call"),
        }
        Ok(e.into_inner())
    }
}

const KNOWN: &[u16] = &[
    OPNUM_OPEN_POLICY2,
    OPNUM_CLOSE,
    OPNUM_QUERY_INFORMATION_POLICY,
    OPNUM_LOOKUP_NAMES,
    OPNUM_LOOKUP_NAMES3,
    OPNUM_LOOKUP_SIDS,
    OPNUM_LOOKUP_SIDS2,
    OPNUM_GET_USER_NAME,
    OPNUM_ENUMERATE_ACCOUNTS_WITH_USER_RIGHT,
    OPNUM_ENUMERATE_ACCOUNT_RIGHTS,
    OPNUM_ENUMERATE_ACCOUNTS,
    OPNUM_ENUMERATE_TRUSTED_DOMAINS_EX,
    OPNUM_ADD_ACCOUNT_RIGHTS,
    OPNUM_REMOVE_ACCOUNT_RIGHTS,
    OPNUM_CREATE_ACCOUNT,
    OPNUM_OPEN_ACCOUNT,
    OPNUM_ENUMERATE_PRIVILEGES_ACCOUNT,
    OPNUM_GET_SYSTEM_ACCESS_ACCOUNT,
    OPNUM_SET_SYSTEM_ACCESS_ACCOUNT,
    OPNUM_DELETE_OBJECT,
    OPNUM_LOOKUP_PRIVILEGE_VALUE,
    OPNUM_LOOKUP_PRIVILEGE_NAME,
];

impl Service for Lsa {
    fn interface(&self) -> SyntaxId {
        LSARPC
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

/// Translations as `(type, domain, name, SID)`.
fn rows(translations: &[ironmsrpc_lsa::Translation]) -> Vec<(u16, Option<&str>, &str, Option<String>)> {
    translations
        .iter()
        .map(|t| {
            (
                t.sid_type,
                t.domain.as_deref(),
                t.name.as_str(),
                t.sid.as_ref().map(RpcSid::to_string),
            )
        })
        .collect()
}

async fn lookups<T: Transport>(client: &LsaClient<T>) {
    let policy = client
        .open_policy(access::POLICY_VIEW_LOCAL_INFORMATION | access::POLICY_LOOKUP_NAMES)
        .await
        .unwrap();
    let PolicyInformation::AccountDomain(account) = client
        .query_information(&policy, information_class::ACCOUNT_DOMAIN)
        .await
        .unwrap()
    else {
        panic!("account domain")
    };
    assert_eq!(account.name.0.as_deref(), Some("CONTOSO"));
    assert_eq!(account.sid, Some(contoso()));
    let PolicyInformation::DnsDomain(dns) = client
        .query_information(&policy, information_class::DNS_DOMAIN)
        .await
        .unwrap()
    else {
        panic!("DNS domain")
    };
    assert_eq!(dns.dns_domain_name.0.as_deref(), Some("contoso.example"));
    assert_eq!(dns.domain_guid, DOMAIN_GUID);
    assert!(matches!(
        client
            .query_information(&policy, information_class::PRIMARY_DOMAIN)
            .await
            .unwrap(),
        PolicyInformation::PrimaryDomain(_)
    ));
    let unknown = client.query_information(&policy, 99).await.unwrap_err();
    assert_eq!(status_of(unknown), INVALID_PARAMETER);

    let names = [
        "CONTOSO\\alice",
        "Administrators",
        "NT AUTHORITY\\SYSTEM",
        "CONTOSO",
        "nobody",
        "EMEA\\carol",
    ];
    let expected = vec![
        (
            sid_type::USER,
            Some("CONTOSO"),
            "alice",
            Some(format!("{}-1105", contoso())),
        ),
        (
            sid_type::ALIAS,
            Some("BUILTIN"),
            "Administrators",
            Some("S-1-5-32-544".into()),
        ),
        (
            sid_type::WELL_KNOWN_GROUP,
            Some("NT AUTHORITY"),
            "SYSTEM",
            Some("S-1-5-18".into()),
        ),
        (
            sid_type::DOMAIN,
            Some("CONTOSO"),
            "CONTOSO",
            Some(contoso().to_string()),
        ),
        (sid_type::UNKNOWN, None, "nobody", None),
        (sid_type::UNKNOWN, None, "carol", None),
    ];
    let translated = client.lookup_names(&policy, &names, lookup_level::WKSTA).await.unwrap();
    assert_eq!(rows(&translated), expected);
    assert!(translated[0].is_mapped() && !translated[4].is_mapped());
    let translated = client
        .lookup_names3(&policy, &names, lookup_level::WKSTA)
        .await
        .unwrap();
    assert_eq!(rows(&translated), expected);
    // The global catalog reaches the forest.
    let forest = client
        .lookup_names3(&policy, &["EMEA\\carol", "EMEA"], lookup_level::GC)
        .await
        .unwrap();
    assert_eq!(
        rows(&forest),
        [
            (sid_type::USER, Some("EMEA"), "carol", Some(format!("{}-2201", emea()))),
            (sid_type::DOMAIN, Some("EMEA"), "EMEA", Some(emea().to_string())),
        ]
    );
    // Nothing mapped is still an answer.
    let none = client
        .lookup_names(&policy, &["ghost", "CONTOSO\\ghost"], lookup_level::WKSTA)
        .await
        .unwrap();
    assert!(none.iter().all(|t| !t.is_mapped()));

    let unknown = RpcSid::new(5, vec![21, 9, 9, 9, 500]);
    let sids = [
        contoso().with_rid(512),
        builtin().with_rid(551),
        contoso().with_rid(1000),
        unknown.clone(),
        emea().with_rid(2201),
    ];
    for gc in [false, true] {
        let level = if gc { lookup_level::GC } else { lookup_level::WKSTA };
        for translated in [
            client.lookup_sids(&policy, &sids, level).await.unwrap(),
            client.lookup_sids2(&policy, &sids, level).await.unwrap(),
        ] {
            let found: Vec<_> = translated
                .iter()
                .map(|t| (t.sid_type, t.domain.as_deref(), t.name.as_str()))
                .collect();
            let carol = if gc {
                (sid_type::USER, Some("EMEA"), "carol")
            } else {
                (sid_type::UNKNOWN, None, "S-1-5-21-4000004-5000005-6000006-2201")
            };
            assert_eq!(
                found,
                [
                    (sid_type::GROUP, Some("CONTOSO"), "Domain Admins"),
                    (sid_type::ALIAS, Some("BUILTIN"), "Backup Operators"),
                    (sid_type::COMPUTER, Some("CONTOSO"), "DC1$"),
                    (sid_type::UNKNOWN, None, "S-1-5-21-9-9-9-500"),
                    carol,
                ]
            );
            assert_eq!(translated[3].sid.as_ref(), Some(&unknown));
        }
    }

    let (user, domain) = client.get_user_name().await.unwrap();
    assert_eq!((user.as_str(), domain.as_deref()), ("alice", Some("EXAMPLE")));

    let backup = client.privilege_value(&policy, "SeBackupPrivilege").await.unwrap();
    assert_eq!(
        backup,
        Luid {
            low_part: 17,
            high_part: 0
        }
    );
    assert_eq!(
        client.privilege_name(&policy, backup).await.unwrap(),
        "SeBackupPrivilege"
    );
    let missing = client.privilege_value(&policy, "SeMadeUpPrivilege").await;
    assert_eq!(status_of(missing.unwrap_err()), status::NO_SUCH_PRIVILEGE);
    let missing = client
        .privilege_name(
            &policy,
            Luid {
                low_part: 17,
                high_part: 1,
            },
        )
        .await;
    assert_eq!(status_of(missing.unwrap_err()), status::NO_SUCH_PRIVILEGE);

    let trusts = client.trusted_domains(&policy).await.unwrap();
    let flat: Vec<_> = trusts
        .iter()
        .map(|t| (t.flat_name.0.as_deref().unwrap(), t.trust_direction, t.trust_attributes))
        .collect();
    assert_eq!(
        flat,
        [
            ("EMEA", trust_direction::BIDIRECTIONAL, WITHIN_FOREST),
            ("FABRIKAM", trust_direction::OUTBOUND, FOREST_TRANSITIVE),
            ("LEGACY", trust_direction::INBOUND, 0),
        ]
    );
    assert_eq!(trusts[0].sid, Some(emea()));
    client.close(&policy).await.unwrap();
    assert_eq!(status_of(client.close(&policy).await.unwrap_err()), INVALID_HANDLE);

    // A policy opened without the access each call needs.
    let narrow = client.open_policy(access::POLICY_VIEW_LOCAL_INFORMATION).await.unwrap();
    let denied = client.lookup_names(&narrow, &["alice"], lookup_level::WKSTA).await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    let denied = client.lookup_sids2(&narrow, &sids, lookup_level::WKSTA).await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    let denied = client.accounts_with_right(&narrow, "SeBackupPrivilege").await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    let denied = client
        .add_account_rights(&narrow, &contoso().with_rid(1106), &["SeBatchLogonRight"])
        .await;
    assert_eq!(status_of(denied.unwrap_err()), status::ACCESS_DENIED);
    client.close(&narrow).await.unwrap();
}

async fn account_rights<T: Transport>(client: &LsaClient<T>, lsa: &Lsa) {
    let policy = client
        .open_policy(
            access::POLICY_VIEW_LOCAL_INFORMATION | access::POLICY_LOOKUP_NAMES | access::POLICY_CREATE_ACCOUNT,
        )
        .await
        .unwrap();
    let administrators = builtin().with_rid(544);
    let backup_operators = builtin().with_rid(551);
    let bob = contoso().with_rid(1106);

    let accounts = client.accounts(&policy).await.unwrap();
    assert_eq!(
        accounts,
        [
            administrators.clone(),
            builtin().with_rid(545),
            backup_operators.clone()
        ]
    );
    // A server that never moves on: the client asked for ever, and kept every page.
    lsa.stuck.store(true, Ordering::SeqCst);
    let stuck = tokio::time::timeout(std::time::Duration::from_secs(10), client.accounts(&policy)).await;
    lsa.stuck.store(false, Ordering::SeqCst);
    assert!(!stuck.expect("the enumeration ends").unwrap().is_empty());
    let holders = client.accounts_with_right(&policy, "SeBackupPrivilege").await.unwrap();
    assert_eq!(holders, [administrators.clone(), backup_operators.clone()]);
    let holders = client
        .accounts_with_right(&policy, "SeRemoteInteractiveLogonRight")
        .await
        .unwrap();
    assert_eq!(holders, std::slice::from_ref(&administrators));
    assert!(
        client
            .accounts_with_right(&policy, "SeServiceLogonRight")
            .await
            .unwrap()
            .is_empty()
    );
    let unknown = client.accounts_with_right(&policy, "SeMadeUpRight").await;
    assert_eq!(status_of(unknown.unwrap_err()), status::NO_SUCH_PRIVILEGE);
    assert_eq!(
        client.account_rights(&policy, &backup_operators).await.unwrap(),
        [
            "SeBackupPrivilege",
            "SeRestorePrivilege",
            "SeShutdownPrivilege",
            "SeInteractiveLogonRight",
            "SeBatchLogonRight"
        ]
    );
    assert!(client.account_rights(&policy, &bob).await.unwrap().is_empty());

    // Rights given to bob create his account object; taking them all away deletes it.
    client
        .add_account_rights(&policy, &bob, &["SeBatchLogonRight", "SeShutdownPrivilege"])
        .await
        .unwrap();
    client
        .add_account_rights(&policy, &bob, &["SeServiceLogonRight"])
        .await
        .unwrap();
    assert_eq!(
        client.account_rights(&policy, &bob).await.unwrap(),
        ["SeShutdownPrivilege", "SeBatchLogonRight", "SeServiceLogonRight"]
    );
    assert_eq!(
        client
            .accounts_with_right(&policy, "SeServiceLogonRight")
            .await
            .unwrap(),
        std::slice::from_ref(&bob)
    );
    let unknown = client.add_account_rights(&policy, &bob, &["SeMadeUpRight"]).await;
    assert_eq!(status_of(unknown.unwrap_err()), status::NO_SUCH_PRIVILEGE);
    client
        .remove_account_rights(&policy, &bob, false, &["SeServiceLogonRight", "SeShutdownPrivilege"])
        .await
        .unwrap();
    assert_eq!(
        client.account_rights(&policy, &bob).await.unwrap(),
        ["SeBatchLogonRight"]
    );
    client
        .remove_account_rights(&policy, &bob, false, &["SeBatchLogonRight"])
        .await
        .unwrap();
    assert_eq!(client.accounts(&policy).await.unwrap().len(), 3);
    let gone = client.remove_account_rights(&policy, &bob, true, &[]).await;
    assert_eq!(status_of(gone.unwrap_err()), status::OBJECT_NAME_NOT_FOUND);

    // An account object by hand.
    let missing = client.open_account(&policy, &bob, access::ACCOUNT_VIEW).await;
    assert_eq!(status_of(missing.unwrap_err()), status::OBJECT_NAME_NOT_FOUND);
    let wanted = access::ACCOUNT_VIEW | access::ACCOUNT_ADJUST_SYSTEM_ACCESS | access::DELETE;
    let account = client.create_account(&policy, &bob, wanted).await.unwrap();
    let again = client.create_account(&policy, &bob, wanted).await;
    assert_eq!(status_of(again.unwrap_err()), status::OBJECT_NAME_COLLISION);
    assert!(client.account_privileges(&account).await.unwrap().is_empty());
    assert_eq!(client.system_access(&account).await.unwrap(), 0);
    client
        .set_system_access(&account, system_access::NETWORK | system_access::DENY_NETWORK)
        .await
        .unwrap();
    assert_eq!(
        client.account_rights(&policy, &bob).await.unwrap(),
        ["SeNetworkLogonRight", "SeDenyNetworkLogonRight"]
    );
    client
        .add_account_rights(&policy, &bob, &["SeDebugPrivilege"])
        .await
        .unwrap();
    let privileges = client.account_privileges(&account).await.unwrap();
    assert_eq!(privileges.len(), 1);
    assert_eq!(
        client.privilege_name(&policy, privileges[0].luid).await.unwrap(),
        "SeDebugPrivilege"
    );
    client.delete_object(&account).await.unwrap();
    assert!(client.account_rights(&policy, &bob).await.unwrap().is_empty());
    assert_eq!(
        status_of(client.system_access(&account).await.unwrap_err()),
        INVALID_HANDLE
    );

    // An account handle opened for viewing only.
    let viewer = client
        .open_account(&policy, &backup_operators, access::ACCOUNT_VIEW)
        .await
        .unwrap();
    let luids: Vec<u32> = client
        .account_privileges(&viewer)
        .await
        .unwrap()
        .iter()
        .map(|p| p.luid.low_part)
        .collect();
    assert_eq!(luids, [17, 18, 19]);
    assert_eq!(
        client.system_access(&viewer).await.unwrap(),
        system_access::INTERACTIVE | system_access::BATCH
    );
    assert_eq!(
        status_of(client.set_system_access(&viewer, 0).await.unwrap_err()),
        status::ACCESS_DENIED
    );
    assert_eq!(
        status_of(client.delete_object(&viewer).await.unwrap_err()),
        status::ACCESS_DENIED
    );
    client.close(&viewer).await.unwrap();
    client.close(&policy).await.unwrap();
    assert_eq!(lsa.open_handles(), 0);

    match client.rpc().call(&LSARPC, 3, None, &[]).await {
        Err(Error::Fault { status, .. }) => assert_eq!(status, ironmsrpc_pdu::status::NCA_S_OP_RNG_ERROR),
        other => panic!("expected a fault, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_lookups_privileges_and_accounts() {
    let lsa = Arc::new(Lsa::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&lsa) as Arc<dyn Service>]);
    let (address, _task) = Server::new(services, config).spawn_local().await.unwrap();
    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![LSARPC])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::connect_tcp("127.0.0.1", address.port(), binder)
            .await
            .unwrap();
        let client = LsaClient::new(rpc);
        lookups(&client).await;
        account_rights(&client, &lsa).await;
        client.into_rpc().close().await.unwrap();
    }
}
