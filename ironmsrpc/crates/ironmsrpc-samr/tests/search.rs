//! `find_accounts` and the display information under it, against the accounts of a computer in memory, which may refuse
//! any of them, and the names of another domain on a connection to MS-LSAT.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{BindConfig, Binder};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_lsa::{
    LSARPC, LsaClient, ReferencedDomainList, TranslatedNameEx, TranslatedNamesEx, TranslatedSidEx2, TranslatedSidsEx2,
    TrustInformation,
};
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, RpcSid, RpcUnicodeString};
use ironmsrpc_pdu::{SyntaxId, status as fault};
use ironmsrpc_samr::*;
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport};
use tokio::io::DuplexStream;
use user_account_control as uac;

type Stream = StreamTransport<DuplexStream>;

const ADMINISTRATORS: (u32, &str, &str) = (544, "Administrators", "Full control");
const LOCAL_ALIASES: &[(u32, &str, &str)] = &[(1100, "App admins", "Of an app")];
const BUILTIN_ALIASES: &[(u32, &str, &str)] = &[ADMINISTRATORS, (545, "Users", "Ordinary use")];
const HANDLE: ContextHandle = ContextHandle {
    attributes: 0,
    uuid: Uuid::new(7, 7, 7, [7; 8]),
};

fn pc1() -> RpcSid {
    RpcSid::new(5, vec![21, 1, 2, 3])
}

fn builtin() -> RpcSid {
    RpcSid::new(5, vec![32])
}

/// An empty text is a null string here: Windows gives either.
fn text(value: &str) -> RpcUnicodeString {
    RpcUnicodeString(Some(value.to_owned()).filter(|v| !v.is_empty()))
}

/// The index of an entry on the server is its position, from 1.
fn user(index: u32, rid: u32, name: &str, full_name: &str, comment: &str, account_control: u32) -> DisplayUser {
    DisplayUser {
        index,
        rid,
        account_control,
        name: text(name),
        admin_comment: text(comment),
        full_name: text(full_name),
    }
}

struct State {
    page_size: usize,
    /// The status of a list without entries.
    empty_status: u32,
    /// The names of what is refused, as the handles have them.
    denied: HashSet<&'static str>,
    /// What each handle opened.
    handles: HashMap<Uuid, String>,
    next_handle: u32,
    /// The indices that the users were asked for.
    pages: Vec<u32>,
    opened_aliases: Vec<u32>,
    users: Vec<DisplayUser>,
    groups: Vec<DisplayGroup>,
}

impl State {
    fn open(&mut self, name: &str) -> (ContextHandle, u32) {
        if self.denied.contains(name) {
            return (ContextHandle::default(), status::ACCESS_DENIED);
        }
        self.next_handle += 1;
        let uuid = Uuid::new(self.next_handle, 0, 0, [1; 8]);
        self.handles.insert(uuid, name.to_owned());
        (ContextHandle { attributes: 0, uuid }, 0)
    }

    fn lookup(&self, domain: &str, rid: u32) -> Option<(String, u32)> {
        if let Some((_, name, _)) = aliases_of(domain).iter().find(|a| a.0 == rid) {
            return Some(((*name).to_owned(), sid_type::ALIAS));
        }
        if domain != "PC1" {
            return None;
        }
        let user = self.users.iter().find(|u| u.rid == rid);
        let group = self.groups.iter().find(|g| g.rid == rid);
        user.map(|u| (u.name.0.clone().unwrap(), sid_type::USER))
            .or_else(|| group.map(|g| (g.name.0.clone().unwrap(), sid_type::GROUP)))
    }

    fn display(&mut self, class: u16, index: u32) -> DisplayInformationResponse {
        let is_users = class == display_information_class::USER;
        if is_users {
            self.pages.push(index);
        }
        let is_denied = self.denied.contains(if is_users { "PC1 users" } else { "PC1 groups" });
        let count = if is_users { self.users.len() } else { self.groups.len() };
        let start = if is_denied { count } else { index as usize };
        let end = (start + self.page_size).min(count);
        let entries_read = u32::try_from(end - start).unwrap();
        DisplayInformationResponse {
            total_available: 0,
            total_returned: 0,
            buffer: if is_users {
                DisplayInfoBuffer::Users(DisplayUserBuffer {
                    entries_read,
                    buffer: Some(self.users[start..end].to_vec()),
                })
            } else {
                DisplayInfoBuffer::Groups(DisplayGroupBuffer {
                    entries_read,
                    buffer: Some(self.groups[start..end].to_vec()),
                })
            },
            status: match () {
                () if is_denied => status::ACCESS_DENIED,
                () if count == 0 => self.empty_status,
                () if end < count => status::MORE_ENTRIES,
                () => 0,
            },
        }
    }
}

fn aliases_of(domain: &str) -> &'static [(u32, &'static str, &'static str)] {
    if domain == "PC1" {
        LOCAL_ALIASES
    } else {
        BUILTIN_ALIASES
    }
}

struct Computer(Mutex<State>);

impl Computer {
    fn new(page_size: usize) -> Arc<Self> {
        let normal = uac::NORMAL_ACCOUNT;
        let disabled = normal | uac::ACCOUNT_DISABLED;
        Arc::new(Self(Mutex::new(State {
            page_size,
            empty_status: 0,
            denied: HashSet::new(),
            handles: HashMap::new(),
            next_handle: 0,
            pages: Vec::new(),
            opened_aliases: Vec::new(),
            users: vec![
                user(1, 500, "Administrator", "", "Built-in account", disabled),
                user(2, 501, "Guest", "", "Guests", disabled),
                user(3, 1001, "alice", "Alice, admin of PC1", "", normal),
                user(4, 1002, "bob", "Bob", "", normal),
                user(5, 1003, "ADMINPC$", "", "", uac::WORKSTATION_TRUST_ACCOUNT),
            ],
            groups: vec![DisplayGroup {
                index: 1,
                rid: 513,
                attributes: 7,
                name: text("None"),
                admin_comment: text("Ordinary users"),
            }],
        })))
    }

    fn deny(&self, names: &[&'static str]) {
        self.0.lock().unwrap().denied = names.iter().copied().collect();
    }

    fn dispatch(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Option<Vec<u8>>, DecodeError> {
        fn ulongs(values: Vec<u32>) -> UlongArray {
            UlongArray {
                count: u32::try_from(values.len()).unwrap(),
                element: Some(values),
            }
        }
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let mut state = self.0.lock().unwrap();
        let state = &mut *state;
        if opnum == OPNUM_CONNECT {
            let (handle, status) = state.open("server");
            e.write_value(&handle).unwrap();
            e.write_value(&status).unwrap();
            return Ok(Some(e.into_inner()));
        }
        let handle: ContextHandle = d.read_value()?;
        let opened = state.handles[&handle.uuid].clone();
        let rid_of_handle = || opened.rsplit(' ').next().unwrap().parse::<u32>().unwrap();
        match opnum {
            OPNUM_CLOSE_HANDLE => {
                state.handles.remove(&handle.uuid);
                e.write_value(&ContextHandle::default()).unwrap();
            }
            OPNUM_ENUMERATE_DOMAINS_IN_SAM_SERVER | OPNUM_ENUMERATE_ALIASES_IN_DOMAIN => {
                let entries: Vec<(u32, &str)> = if opened == "server" {
                    vec![(0, "PC1"), (0, "Builtin")]
                } else {
                    aliases_of(&opened).iter().map(|a| (a.0, a.1)).collect()
                };
                let count = u32::try_from(entries.len()).unwrap();
                let entry = |(relative_id, name)| RidEnumeration {
                    relative_id,
                    name: text(name),
                };
                e.write_value(&0u32).unwrap();
                e.write_value(&Some(EnumerationBuffer {
                    entries_read: count,
                    buffer: Some(entries.into_iter().map(entry).collect()),
                }))
                .unwrap();
                e.write_value(&count).unwrap();
            }
            OPNUM_LOOKUP_DOMAIN_IN_SAM_SERVER => {
                let name: RpcUnicodeString = d.read_value()?;
                let is_pc1 = name.0.as_deref() == Some("PC1");
                e.write_value(&Some(if is_pc1 { pc1() } else { builtin() })).unwrap();
            }
            OPNUM_LOOKUP_NAMES_IN_DOMAIN => {
                let _count: u32 = d.read_value()?;
                let names: ConformantVaryingArray<RpcUnicodeString> = d.read_value()?;
                let name = names.items[0].0.clone().unwrap();
                let same = |other: &RpcUnicodeString| other.0.as_deref().unwrap().eq_ignore_ascii_case(&name);
                let user = state.users.iter().find(|u| same(&u.name));
                let group = state.groups.iter().find(|g| same(&g.name));
                let found = user
                    .map(|u| (u.rid, sid_type::USER))
                    .or_else(|| group.map(|g| (g.rid, sid_type::GROUP)));
                let status = if found.is_some() { 0 } else { status::NONE_MAPPED };
                let (rid, kind) = found.unzip();
                e.write_value(&ulongs(rid.into_iter().collect())).unwrap();
                e.write_value(&ulongs(kind.into_iter().collect())).unwrap();
                e.write_value(&status).unwrap();
                return Ok(Some(e.into_inner()));
            }
            OPNUM_GET_GROUPS_FOR_USER => {
                e.write_value(&Some(GetGroupsBuffer {
                    membership_count: 1,
                    groups: Some(vec![GroupMembership {
                        relative_id: 513,
                        attributes: 7,
                    }]),
                }))
                .unwrap();
            }
            OPNUM_GET_ALIAS_MEMBERSHIP => {
                let sids: SidArray = d.read_value()?;
                assert!(sids.count <= 1024, "more than a request takes");
                let sids: Vec<RpcSid> = sids.sids.unwrap().into_iter().map(|s| s.sid.unwrap()).collect();
                let members = [
                    (1100, "PC1", contoso().with_rid(2000)),
                    (1100, "PC1", pc1().with_rid(1001)),
                    (544, "Builtin", pc1().with_rid(1001)),
                    (545, "Builtin", RpcSid::new(5, vec![11])),
                    (546, "Builtin", pc1().with_rid(501)),
                ];
                let aliases = members.into_iter().filter(|m| m.1 == opened && sids.contains(&m.2));
                e.write_value(&ulongs(aliases.map(|m| m.0).collect())).unwrap();
            }
            OPNUM_LOOKUP_IDS_IN_DOMAIN => {
                let _count: u32 = d.read_value()?;
                let rids: ConformantVaryingArray<u32> = d.read_value()?;
                let found = state.lookup(&opened, rids.items[0]);
                let status = if found.is_some() { 0 } else { status::NONE_MAPPED };
                let (name, kind) = found.unzip();
                e.write_value(&ReturnedUstringArray {
                    count: 1,
                    element: Some(vec![RpcUnicodeString(name)]),
                })
                .unwrap();
                e.write_value(&ulongs(vec![kind.unwrap_or(sid_type::UNKNOWN)])).unwrap();
                e.write_value(&status).unwrap();
                return Ok(Some(e.into_inner()));
            }
            OPNUM_OPEN_DOMAIN | OPNUM_OPEN_USER | OPNUM_OPEN_GROUP | OPNUM_OPEN_ALIAS => {
                let _access: u32 = d.read_value()?;
                let name = if opnum == OPNUM_OPEN_DOMAIN {
                    let sid: RpcSid = d.read_value()?;
                    String::from(if sid == pc1() { "PC1" } else { "Builtin" })
                } else {
                    let rid: u32 = d.read_value()?;
                    let kind = match opnum {
                        OPNUM_OPEN_USER => "user",
                        OPNUM_OPEN_GROUP => "group",
                        _ => {
                            state.opened_aliases.push(rid);
                            "alias"
                        }
                    };
                    format!("{opened} {kind} {rid}")
                };
                let (handle, status) = state.open(&name);
                e.write_value(&handle).unwrap();
                e.write_value(&status).unwrap();
                return Ok(Some(e.into_inner()));
            }
            OPNUM_QUERY_DISPLAY_INFORMATION3 => {
                assert_eq!(opened, "PC1");
                let class: NdrEnum = d.read_value()?;
                let response = state.display(class.0, d.read_value()?);
                return Ok(Some(response.to_stub(call.syntax).unwrap()));
            }
            OPNUM_QUERY_INFORMATION_USER2 => {
                let user = state.users.iter().find(|u| u.rid == rid_of_handle()).unwrap();
                // This call has "" where the display information has null.
                let or_empty = |text: &RpcUnicodeString| RpcUnicodeString(Some(text.0.clone().unwrap_or_default()));
                e.write_value(&Some(UserInfoBuffer::All(UserAllInformation {
                    user_name: user.name.clone(),
                    full_name: or_empty(&user.full_name),
                    admin_comment: or_empty(&user.admin_comment),
                    user_account_control: user.account_control,
                    which_fields: 0x00FF_FFFF,
                    ..UserAllInformation::default()
                })))
                .unwrap();
            }
            OPNUM_QUERY_INFORMATION_GROUP => {
                let group = state.groups.iter().find(|g| g.rid == rid_of_handle()).unwrap();
                e.write_value(&Some(GroupInfoBuffer::General(GroupGeneralInformation {
                    name: group.name.clone(),
                    admin_comment: group.admin_comment.clone(),
                    ..GroupGeneralInformation::default()
                })))
                .unwrap();
            }
            OPNUM_QUERY_INFORMATION_ALIAS => {
                let mut aliases = LOCAL_ALIASES.iter().chain(BUILTIN_ALIASES);
                let (_, name, comment) = aliases.find(|a| a.0 == rid_of_handle()).unwrap();
                e.write_value(&Some(AliasInfoBuffer::General(AliasGeneralInformation {
                    name: text(name),
                    member_count: 0,
                    admin_comment: text(comment),
                })))
                .unwrap();
            }
            _ => return Ok(None),
        }
        e.write_value(&status::SUCCESS).unwrap();
        Ok(Some(e.into_inner()))
    }
}

impl Service for Computer {
    fn interface(&self) -> SyntaxId {
        SAMR
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.dispatch(call, opnum, stub)
            .map_err(|_| fault::RPC_X_BAD_STUB_DATA)?
            .ok_or(fault::NCA_S_OP_RNG_ERROR)
    }
}

/// A policy that knows a user and a computer of a domain, and a group of no domain; and who asks.
struct Policy(&'static str);

impl Policy {
    fn accounts() -> [(&'static str, RpcSid, u16); 3] {
        use ironmsrpc_lsa::sid_type;
        [
            ("carol", contoso().with_rid(1104), sid_type::USER),
            ("PC1$", contoso().with_rid(1105), sid_type::COMPUTER),
            ("Everyone", RpcSid::new(1, vec![0]), sid_type::WELL_KNOWN_GROUP),
        ]
    }
}

fn contoso() -> RpcSid {
    RpcSid::new(5, vec![21, 7, 8, 9])
}

impl Service for Policy {
    fn interface(&self) -> SyntaxId {
        LSARPC
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let domains = Some(ReferencedDomainList {
            entries: 2,
            domains: Some(vec![
                TrustInformation {
                    name: "CONTOSO".into(),
                    sid: Some(contoso()),
                },
                TrustInformation {
                    name: "".into(),
                    sid: None,
                },
            ]),
            max_entries: 2,
        });
        let is_found = match opnum {
            ironmsrpc_lsa::OPNUM_OPEN_POLICY2 => {
                e.write_value(&HANDLE).unwrap();
                true
            }
            ironmsrpc_lsa::OPNUM_CLOSE => {
                e.write_value(&ContextHandle::default()).unwrap();
                true
            }
            ironmsrpc_lsa::OPNUM_GET_USER_NAME => {
                let (domain, user) = self
                    .0
                    .split_once('\\')
                    .map_or((None, self.0), |(domain, user)| (Some(domain), user));
                e.write_value(&Some(RpcUnicodeString::from(user))).unwrap();
                e.write_value(&Some(domain.map(RpcUnicodeString::from))).unwrap();
                true
            }
            ironmsrpc_lsa::OPNUM_LOOKUP_NAMES3 => {
                let _policy: ContextHandle = d.read_value().unwrap();
                let _count: u32 = d.read_value().unwrap();
                let names: Vec<RpcUnicodeString> = d.read_value().unwrap();
                let name = names[0].0.as_deref().unwrap().rsplit('\\').next().unwrap();
                let found = Self::accounts().into_iter().find(|a| a.0.eq_ignore_ascii_case(name));
                let is_found = found.is_some();
                let sid = found.map_or_else(
                    || TranslatedSidEx2 {
                        sid_type: NdrEnum(ironmsrpc_lsa::sid_type::UNKNOWN),
                        domain_index: -1,
                        ..TranslatedSidEx2::default()
                    },
                    |(_, sid, kind)| TranslatedSidEx2 {
                        sid_type: NdrEnum(kind),
                        sid: Some(sid),
                        ..TranslatedSidEx2::default()
                    },
                );
                e.write_value(&domains).unwrap();
                e.write_value(&TranslatedSidsEx2 {
                    entries: 1,
                    sids: Some(vec![sid]),
                })
                .unwrap();
                e.write_value(&u32::from(is_found)).unwrap();
                is_found
            }
            ironmsrpc_lsa::OPNUM_LOOKUP_SIDS2 => {
                let _policy: ContextHandle = d.read_value().unwrap();
                // The same layout as `LSAPR_SID_ENUM_BUFFER`.
                let sids: SidArray = d.read_value().unwrap();
                let sid = sids.sids.unwrap().remove(0).sid.unwrap();
                let found = Self::accounts().into_iter().find(|a| a.1 == sid);
                let is_found = found.is_some();
                let name = found.map_or_else(
                    || TranslatedNameEx {
                        sid_type: NdrEnum(ironmsrpc_lsa::sid_type::UNKNOWN),
                        domain_index: -1,
                        ..TranslatedNameEx::default()
                    },
                    |(name, _, kind)| TranslatedNameEx {
                        sid_type: NdrEnum(kind),
                        name: name.into(),
                        domain_index: i32::from(kind == ironmsrpc_lsa::sid_type::WELL_KNOWN_GROUP),
                        flags: 0,
                    },
                );
                e.write_value(&domains).unwrap();
                e.write_value(&TranslatedNamesEx {
                    entries: 1,
                    names: Some(vec![name]),
                })
                .unwrap();
                e.write_value(&u32::from(is_found)).unwrap();
                is_found
            }
            _ => return Err(fault::NCA_S_OP_RNG_ERROR),
        };
        let status = if is_found { 0 } else { status::NONE_MAPPED };
        e.write_value(&status).unwrap();
        Ok(e.into_inner())
    }
}

async fn connect(service: Arc<dyn Service>) -> RpcClient<Stream> {
    let interface = service.interface();
    let server = Server::new(Services::new(vec![service]), ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![interface])).unwrap();
    RpcClient::bind(server.connect_in_memory(), binder).await.unwrap()
}

async fn connect_sam(computer: &Arc<Computer>) -> SamClient<Stream> {
    SamClient::new(connect(Arc::clone(computer) as Arc<dyn Service>).await)
}

fn names(search: &AccountSearch) -> Vec<&str> {
    search.accounts.iter().map(|a| a.name.as_str()).collect()
}

fn is_denied(error: &Error) -> bool {
    matches!(
        error,
        Error::Status {
            status: status::ACCESS_DENIED,
            ..
        }
    )
}

/// The failures, which are all refusals.
fn refused(search: &AccountSearch) -> Vec<(&str, &str)> {
    assert!(search.failures.iter().all(|f| is_denied(&f.error)), "{search:?}");
    let failures = search.failures.iter();
    failures
        .map(|f| (f.domain.as_deref().unwrap(), f.operation.as_str()))
        .collect()
}

/// A search that nothing refuses.
async fn find(sam: &SamClient<Stream>, text: &str, kinds: AccountKinds) -> AccountSearch {
    let search = sam.find_accounts(text, kinds, 100, None).await.unwrap();
    assert!(search.failures.is_empty(), "{search:?}");
    search
}

fn found(sid: RpcSid, name: &str, domain: &str, kind: u32) -> FoundAccount {
    FoundAccount {
        sid,
        name: name.into(),
        domain: Some(domain.into()),
        kind,
        full_name: None,
        description: None,
        is_disabled: None,
    }
}

fn administrator() -> FoundAccount {
    FoundAccount {
        full_name: Some(String::new()),
        description: Some("Built-in account".into()),
        is_disabled: Some(true),
        ..found(pc1().with_rid(500), "Administrator", "PC1", sid_type::USER)
    }
}

#[tokio::test]
async fn pages() {
    let computer = Computer::new(2);
    let sam = connect_sam(&computer).await;
    let server = sam.connect(access::SAM_SERVER_CONNECT).await.unwrap();
    let domain = sam
        .open_domain(&server, &pc1(), access::DOMAIN_LIST_ACCOUNTS)
        .await
        .unwrap();
    let users = sam.display_users(&domain).read_all().await.unwrap();
    assert_eq!(users, computer.0.lock().unwrap().users);
    assert_eq!(std::mem::take(&mut computer.0.lock().unwrap().pages), [0, 2, 4]);

    // A page is only read when it is asked for.
    let mut pages = sam.display_users(&domain);
    assert_eq!(pages.next_page().await.unwrap().unwrap().len(), 2);
    assert_eq!(computer.0.lock().unwrap().pages, [0]);

    // STATUS_NO_MORE_ENTRIES, from a server that has nothing.
    {
        let mut state = computer.0.lock().unwrap();
        state.groups.clear();
        state.empty_status = status::NO_MORE_ENTRIES;
    }
    assert_eq!(sam.display_groups(&domain).next_page().await.unwrap(), None);
}

/// Always has more.
struct Endless {
    buffer: DisplayInfoBuffer,
    calls: AtomicU32,
}

impl Service for Endless {
    fn interface(&self) -> SyntaxId {
        SAMR
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, _stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let response = DisplayInformationResponse {
            buffer: self.buffer.clone(),
            status: status::MORE_ENTRIES,
            ..DisplayInformationResponse::default()
        };
        Ok(response.to_stub(call.syntax).unwrap())
    }
}

/// Without entries, without a new index, and with another class.
#[tokio::test]
async fn hostile_pages() {
    async fn read(buffer: DisplayInfoBuffer) -> (Error, u32) {
        let service = Arc::new(Endless {
            buffer,
            calls: AtomicU32::new(0),
        });
        let sam = SamClient::new(connect(Arc::clone(&service) as Arc<dyn Service>).await);
        let mut pages = sam.display_users(&HANDLE);
        let error = loop {
            match pages.next_page().await {
                Ok(page) => assert!(page.is_some()),
                Err(error) => break error,
            }
        };
        assert_eq!(pages.next_page().await.unwrap(), None);
        (error, service.calls.load(Ordering::Relaxed))
    }
    let users = |users: Vec<DisplayUser>| {
        DisplayInfoBuffer::Users(DisplayUserBuffer {
            entries_read: u32::try_from(users.len()).unwrap(),
            buffer: Some(users),
        })
    };
    let more = |error: &Error| {
        matches!(
            error,
            Error::Status {
                status: status::MORE_ENTRIES,
                ..
            }
        )
    };
    let (error, calls) = read(users(Vec::new())).await;
    assert!(more(&error) && calls == 1, "{error} after {calls} calls");
    let (error, calls) = read(users(vec![user(5, 500, "a", "", "", 0)])).await;
    assert!(more(&error) && calls == 2, "{error} after {calls} calls");
    let (error, _) = read(DisplayInfoBuffer::Groups(DisplayGroupBuffer::default())).await;
    assert!(matches!(error, Error::Protocol(_)), "{error}");
}

#[tokio::test]
async fn finds_by_a_part_of_the_name() {
    let computer = Computer::new(100);
    let sam = connect_sam(&computer).await;

    // In the names, the full names, and both domains; in any case.
    let search = find(&sam, " ADMIN ", AccountKinds::default()).await;
    assert!(!search.has_more);
    let expected = [
        administrator(),
        FoundAccount {
            full_name: Some("Alice, admin of PC1".into()),
            description: Some(String::new()),
            is_disabled: Some(false),
            ..found(pc1().with_rid(1001), "alice", "PC1", sid_type::USER)
        },
        FoundAccount {
            description: Some("Of an app".into()),
            ..found(pc1().with_rid(1100), "App admins", "PC1", sid_type::ALIAS)
        },
        FoundAccount {
            description: Some("Full control".into()),
            ..found(builtin().with_rid(544), "Administrators", "BUILTIN", sid_type::ALIAS)
        },
    ];
    assert_eq!(search.accounts, expected);
    assert_eq!(search.accounts[3].display_name(), r"BUILTIN\Administrators");

    // Only the matching aliases are opened, and every handle is closed.
    assert_eq!(computer.0.lock().unwrap().opened_aliases, [1100, 544]);
    assert!(computer.0.lock().unwrap().handles.is_empty());

    let app_and_builtin = AccountKinds {
        users: false,
        ..AccountKinds::ALL
    };
    for (text, kinds, expected) in [
        // Everything, without the account of the computer.
        (
            "",
            AccountKinds::ALL,
            &[
                "Administrator",
                "Guest",
                "alice",
                "bob",
                "None",
                "App admins",
                "Administrators",
                "Users",
            ][..],
        ),
        ("", AccountKinds::GROUPS, &["None"]),
        ("", app_and_builtin, &["None", "App admins", "Administrators", "Users"]),
        ("admin", AccountKinds::USERS, &["Administrator", "alice"]),
        ("admin", AccountKinds::ALIASES, &["App admins", "Administrators"]),
        ("", AccountKinds::NONE, &[]),
        // One domain of the server, or all of them.
        (r"builtin\admin", AccountKinds::ALL, &["Administrators"]),
        (
            r"pc1\admin",
            AccountKinds::ALL,
            &["Administrator", "alice", "App admins"],
        ),
        (r".\bob", AccountKinds::ALL, &["bob"]),
    ] {
        assert_eq!(names(&find(&sam, text, kinds).await), expected, "{text} {kinds:?}");
    }
}

#[tokio::test]
async fn stops_at_the_limit() {
    let computer = Computer::new(1);
    let sam = connect_sam(&computer).await;
    let search = sam.find_accounts("", AccountKinds::ALL, 2, None).await.unwrap();
    assert_eq!(names(&search), ["Administrator", "Guest"]);
    assert!(search.has_more);
    assert_eq!(computer.0.lock().unwrap().pages, [0, 1, 2]);
    assert!(computer.0.lock().unwrap().opened_aliases.is_empty());

    // As many as there are, one less, and none.
    for (limit, has_more) in [(4, false), (3, true), (0, true)] {
        let search = sam
            .find_accounts("admin", AccountKinds::ALL, limit, None)
            .await
            .unwrap();
        assert_eq!((search.accounts.len(), search.has_more), (limit, has_more));
    }
}

#[tokio::test]
async fn finds_by_sid() {
    let computer = Computer::new(100);
    let sam = connect_sam(&computer).await;
    // The same as by name, although the server has "" in one call and null in the other.
    let search = find(&sam, "s-1-5-21-1-2-3-500", AccountKinds::ALL).await;
    assert_eq!(search.accounts, [administrator()]);
    let search = find(&sam, "S-1-5-21-1-2-3-513", AccountKinds::ALL).await;
    let none = FoundAccount {
        description: Some("Ordinary users".into()),
        ..found(pc1().with_rid(513), "None", "PC1", sid_type::GROUP)
    };
    assert_eq!(search.accounts, [none]);
    let search = find(&sam, "S-1-5-32-545", AccountKinds::ALL).await;
    assert_eq!(search.accounts[0].display_name(), r"BUILTIN\Users");

    // Nobody, a kind that is not wanted, and the account of a computer.
    for (sid, kinds) in [
        ("S-1-5-21-1-2-3-9999", AccountKinds::ALL),
        ("S-1-5-21-1-2-3-500", AccountKinds::ALIASES),
        ("S-1-5-21-1-2-3-1003", AccountKinds::ALL),
    ] {
        assert!(find(&sam, sid, kinds).await.accounts.is_empty(), "{sid}");
    }
    assert!(computer.0.lock().unwrap().handles.is_empty());

    // The server lets the name be known, but nothing else.
    computer.deny(&["PC1 user 500"]);
    let search = sam
        .find_accounts("S-1-5-21-1-2-3-500", AccountKinds::ALL, 100, None)
        .await
        .unwrap();
    let administrator = found(pc1().with_rid(500), "Administrator", "PC1", sid_type::USER);
    assert_eq!(search.accounts, [administrator]);
    assert_eq!(refused(&search), [("PC1", "description of Administrator")]);
}

#[tokio::test]
async fn reports_what_is_refused() {
    let computer = Computer::new(100);
    computer.deny(&["PC1 users", "Builtin alias 544"]);
    let sam = connect_sam(&computer).await;
    let search = sam.find_accounts("admin", AccountKinds::ALL, 100, None).await.unwrap();
    assert_eq!(names(&search), ["App admins", "Administrators"]);
    assert_eq!(search.accounts[1].description, None);
    assert_eq!(
        refused(&search),
        [("PC1", "users"), ("Builtin", "description of Administrators")]
    );

    // A whole domain.
    computer.deny(&["PC1"]);
    let search = sam.find_accounts("admin", AccountKinds::ALL, 100, None).await.unwrap();
    assert_eq!(names(&search), ["Administrators"]);
    assert_eq!(refused(&search), [("PC1", "domain")]);
    assert!(computer.0.lock().unwrap().handles.is_empty());

    // The server: nothing to report on.
    computer.deny(&["server"]);
    let error = sam.find_accounts("admin", AccountKinds::ALL, 100, None).await;
    assert!(is_denied(&error.unwrap_err()));
}

#[tokio::test]
async fn finds_the_accounts_of_other_domains() {
    let sam = connect_sam(&Computer::new(100)).await;
    let lsa = LsaClient::new(connect(Arc::new(Policy(r"PC1\admin"))).await);
    let all = AccountKinds::ALL;
    for (text, kinds, expected) in [
        (r"contoso\CAROL", all, Some(r"CONTOSO\carol")),
        ("S-1-5-21-7-8-9-1104", all, Some(r"CONTOSO\carol")),
        ("S-1-1-0", all, Some("Everyone")),
        // A kind that is not wanted, a computer, and nobody.
        (r"contoso\carol", AccountKinds::GROUPS, None),
        (r"contoso\PC1$", all, None),
        (r"contoso\nobody", all, None),
        ("S-1-5-21-7-8-9-1", all, None),
    ] {
        let search = sam.find_accounts(text, kinds, 100, Some(&lsa)).await.unwrap();
        assert!(search.failures.is_empty(), "{search:?}");
        let names: Vec<String> = search.accounts.iter().map(FoundAccount::display_name).collect();
        assert_eq!(names, expected.into_iter().collect::<Vec<_>>(), "{text}");
        if expected == Some(r"CONTOSO\carol") {
            let carol = found(contoso().with_rid(1104), "carol", "CONTOSO", sid_type::USER);
            assert_eq!(search.accounts, [carol]);
        }
    }

    // Without MS-LSAT.
    let search = sam.find_accounts(r"CONTOSO\carol", all, 100, None).await.unwrap();
    assert!(search.accounts.is_empty());
    let [failure] = &search.failures[..] else {
        panic!("{search:?}");
    };
    assert_eq!(
        (failure.domain.as_deref(), failure.operation.as_str()),
        (Some("CONTOSO"), "lookup")
    );
    assert!(matches!(failure.error, Error::Protocol(_)));
}

/// The user logs in to a connection of its own; an administrator reads the groups.
#[tokio::test]
async fn groups_of_a_login() {
    let computer = Computer::new(10);
    let sam = connect_sam(&computer).await;
    let log_in = async |user| {
        let lsa = LsaClient::new(connect(Arc::new(Policy(user))).await);
        sam.logon_identity(&lsa).await.unwrap()
    };

    let alice = log_in(r"pc1\ALICE").await.unwrap();
    assert_eq!((alice.name.as_str(), alice.domain.as_str()), ("alice", "PC1"));
    assert_eq!(alice.sid, pc1().with_rid(1001));
    let sids = |account: &AccountGroups| account.group_sids.iter().map(RpcSid::to_string).collect::<Vec<_>>();
    let everyone = ["S-1-5-21-1-2-3-513", "S-1-1-0", "S-1-5-113"];
    let authenticated = ["S-1-5-11", "S-1-5-15"];
    let expected = [
        everyone.as_slice(),
        &authenticated,
        &["S-1-5-21-1-2-3-1100", "S-1-5-32-544", "S-1-5-32-545", "S-1-5-114"],
    ];
    assert_eq!(sids(&alice), expected.concat());
    let bob = log_in(r"PC1\bob").await.unwrap();
    let expected = [everyone.as_slice(), &authenticated, &["S-1-5-32-545"]];
    assert_eq!(sids(&bob), expected.concat());

    // Nobody, whoever they said they are, and a user of a domain with the name of one of the computer.
    for nobody in [
        r"PC1\Guest",
        r"NT AUTHORITY\ANONYMOUS LOGON",
        r"\alice",
        r"CONTOSO\alice",
        r"PC1\None",
        r"Builtin\alice",
    ] {
        assert_eq!(log_in(nobody).await, None, "{nobody}");
    }
    // A server that does not tell whose user it is, which is no answer to that.
    let lsa = LsaClient::new(connect(Arc::new(Policy("alice"))).await);
    assert!(matches!(sam.logon_identity(&lsa).await, Err(Error::Protocol(_))));
    let guest = sam.account_groups("guest").await.unwrap().unwrap();
    assert_eq!(sids(&guest), [everyone.as_slice(), &["S-1-5-32-546"]].concat());
    assert_eq!(sam.account_groups(r".\alice").await.unwrap(), Some(alice));
    assert_eq!(sam.account_groups("nobody").await.unwrap(), None);

    // The groups of a domain, too many for a request.
    let mut sids: Vec<RpcSid> = (3000..5000).map(|rid| contoso().with_rid(rid)).collect();
    assert!(sam.local_groups(&sids).await.unwrap().is_empty());
    sids.extend([contoso().with_rid(2000), RpcSid::new(5, vec![11])]);
    let groups = sam.local_groups(&sids).await.unwrap();
    assert_eq!(groups, [pc1().with_rid(1100), builtin().with_rid(545)]);

    // A refusal is no login without groups. No handle stays open.
    assert!(computer.0.lock().unwrap().handles.is_empty());
    computer.deny(&["PC1 user 1001"]);
    assert!(is_denied(&sam.account_groups("alice").await.unwrap_err()));
    assert!(computer.0.lock().unwrap().handles.is_empty());
}
