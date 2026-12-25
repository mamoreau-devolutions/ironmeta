//! The client against a DFS namespace server in memory, which gives small pages. All over NTLM with privacy, in both
//! transfer syntaxes, and through a proxy that filters.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_dfsnm::*;
use ironmsrpc_ndr::{NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_proxy::{Policy, reoriginate_to};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, Transport, sspi_binder};

/// Entries per page.
const PAGE: usize = 2;
const ROOT: &str = r"\\example.com\files";
const DESCRIPTOR: [u8; 4] = [1, 0, 4, 0x80];
const GENERATION: Uuid = Uuid::new(7, 8, 9, [1; 8]);

/// What the server does wrong when it enumerates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Fault {
    #[default]
    None,
    /// More follows, from where the client already was.
    SameHandle,
    /// More follows, and there is nothing in the page.
    EmptyPage,
    /// No structure at all.
    NoInfo,
    /// The level of another call.
    OtherLevel,
    /// Entries of a lower level than asked for, which have less in them.
    LowerLevel,
    /// An entry whose path is empty.
    EmptyPath,
    /// More entries than there are.
    WrongCount,
    /// Everything in one page, and a handle of 0.
    ZeroHandle,
}

struct State {
    /// The root of each namespace, then its folders.
    namespaces: Vec<Vec<Info9>>,
    fault: Fault,
}

type Answer = Result<Vec<u8>, u32>;

fn target(server: &str, share: &str, class: u32) -> StorageInfo1 {
    StorageInfo1 {
        state: target_state::ONLINE,
        server_name: Some(server.into()),
        share_name: Some(share.into()),
        priority: TargetPriorityInfo {
            class,
            rank: 0,
            reserved: 0,
        },
    }
}

fn stored(path: &str, state: u32, targets: Vec<StorageInfo1>) -> Info9 {
    Info9 {
        entry_path: Some(path.into()),
        comment: Some("Shared".into()),
        state,
        timeout: 300,
        guid: Uuid::new(1, 2, 3, [4; 8]),
        property_flags: property::TARGET_FAILBACK,
        metadata_size: 0,
        security_descriptor_length: 0,
        security_descriptor: None,
        number_of_storages: targets.len() as u32,
        storage: Some(targets),
    }
}

impl State {
    fn new() -> Self {
        let mut namespace = vec![Info9 {
            metadata_size: 4096,
            ..stored(ROOT, 0x201, vec![target("fs1", "files", 0), target("fs2", "files", 1)])
        }];
        for name in ["a", "b", "c", r"d\e"] {
            namespace.push(stored(&format!(r"{ROOT}\{name}"), 0x201, vec![target("fs1", name, 0)]));
        }
        namespace[1].security_descriptor_length = 4;
        namespace[1].security_descriptor = Some(DESCRIPTOR.to_vec());
        namespace[2].state = 0x203;
        namespace[2].storage.as_mut().unwrap()[0].state = target_state::OFFLINE;
        let alone = stored(r"\\fs1\alone", 0x101, vec![target("fs1", "alone", 0)]);
        Self {
            namespaces: vec![namespace, vec![alone]],
            fault: Fault::None,
        }
    }

    fn namespace(&self, path: &str) -> Option<&Vec<Info9>> {
        self.namespaces.iter().find(|n| is(&n[0], path))
    }

    fn get(&self, request: &GetInfo) -> InfoResponse {
        let empty = |status| InfoResponse {
            info: Info::Level1(None),
            status,
        };
        let path = &request.entry_path.0;
        if request.level == 7 || request.level == 50 {
            if self.namespace(path).is_none() {
                return empty(error::NOT_FOUND);
            }
            let info = if request.level == 7 {
                Info::Level7(Some(Info7 { generation: GENERATION }))
            } else {
                Info::Level50(Some(Info50 {
                    major: 2,
                    minor: 0,
                    capabilities: 1,
                }))
            };
            return InfoResponse { info, status: 0 };
        }
        let Some(entry) = self.namespaces.iter().flatten().find(|entry| is(entry, path)).cloned() else {
            return empty(error::NOT_FOUND);
        };
        let info = match request.level {
            _ if self.fault == Fault::LowerLevel => Info::Level1(Some(level1(entry))),
            1 => Info::Level1(Some(level1(entry))),
            2 => Info::Level2(Some(level2(entry))),
            3 => Info::Level3(Some(level3(entry))),
            4 => Info::Level4(Some(level4(entry))),
            5 => Info::Level5(Some(level5(entry))),
            6 => Info::Level6(Some(level6(entry))),
            8 => Info::Level8(Some(level8(entry))),
            9 => Info::Level9(Some(entry)),
            100 => Info::Level100(Some(Info100 { comment: entry.comment })),
            150 => Info::Level150(Some(Info150 {
                security_descriptor_length: entry.security_descriptor_length,
                security_descriptor: entry.security_descriptor,
            })),
            _ => return empty(error::INVALID_PARAMETER),
        };
        InfoResponse { info, status: 0 }
    }

    fn enumerate(&self, request: &EnumEx) -> EnumResponse {
        let info = request.info.clone().unwrap();
        assert_eq!(
            (info.level, info.container.discriminant()),
            (request.level, request.level.into())
        );
        let start = request.resume_handle.unwrap() as usize;
        let failure = |status| EnumResponse {
            info: request.info.clone(),
            resume_handle: request.resume_handle,
            status,
        };
        let (container, count, has_next) = match request.level {
            200 => {
                let names = page(
                    &[Info200 {
                        name: Some(ROOT.into()),
                    }],
                    start,
                );
                (Container::Level200(Some(names.clone().into())), names.len(), false)
            }
            300 => {
                let roots: Vec<_> = self
                    .namespaces
                    .iter()
                    .map(|n| Info300 {
                        flags: n[0].state & 0x300,
                        name: n[0].entry_path.clone(),
                    })
                    .collect();
                let roots = page(&roots, start);
                (Container::Level300(Some(roots.clone().into())), roots.len(), false)
            }
            level => {
                let Some(namespace) = self.namespace(&request.entry_path.0) else {
                    return failure(error::NOT_FOUND);
                };
                let mut entries = page(namespace, start);
                if self.fault == Fault::ZeroHandle {
                    entries.clone_from(namespace);
                }
                if self.fault == Fault::EmptyPage {
                    entries.clear();
                }
                let count = entries.len();
                let has_next = self.fault != Fault::None;
                let entries = entries.into_iter();
                let container = match level {
                    1 => Container::Level1(Some(entries.map(level1).collect::<Vec<_>>().into())),
                    2 => Container::Level2(Some(entries.map(level2).collect::<Vec<_>>().into())),
                    3 => Container::Level3(Some(entries.map(level3).collect::<Vec<_>>().into())),
                    4 => Container::Level4(Some(entries.map(level4).collect::<Vec<_>>().into())),
                    5 => Container::Level5(Some(entries.map(level5).collect::<Vec<_>>().into())),
                    6 => Container::Level6(Some(entries.map(level6).collect::<Vec<_>>().into())),
                    8 => Container::Level8(Some(entries.map(level8).collect::<Vec<_>>().into())),
                    9 => Container::Level9(Some(entries.collect::<Vec<_>>().into())),
                    _ => return failure(error::INVALID_PARAMETER),
                };
                (container, count, has_next)
            }
        };
        if count == 0 && !has_next {
            return failure(error::NO_MORE_ITEMS);
        }
        let mut info = EnumInfo {
            level: request.level,
            container,
        };
        let mut handle = (start + count) as u32;
        match self.fault {
            Fault::SameHandle => handle = 2,
            Fault::EmptyPage => handle = 9,
            Fault::ZeroHandle => handle = 0,
            Fault::OtherLevel => info.container = Container::Level300(Some(Container300::default())),
            Fault::LowerLevel => {
                let entry = level1(self.namespaces[0][0].clone());
                info.container = Container::Level1(Some(vec![entry].into()));
                handle = 0;
            }
            Fault::EmptyPath => {
                let Container::Level1(Some(container)) = &mut info.container else {
                    panic!()
                };
                container.buffer.as_mut().unwrap()[0].entry_path = Some("".into());
            }
            Fault::WrongCount => {
                let Container::Level1(Some(container)) = &mut info.container else {
                    panic!()
                };
                container.entries_read += 1;
            }
            Fault::None | Fault::NoInfo => {}
        }
        EnumResponse {
            info: (self.fault != Fault::NoInfo).then_some(info),
            resume_handle: Some(handle),
            status: 0,
        }
    }

    fn serve(&mut self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Answer {
        fn answer<M: Method>(syntax: NdrSyntax, stub: &[u8], serve: impl FnOnce(M) -> M::Response) -> Answer {
            let request = M::decode(syntax, stub).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
            Ok(serve(request).encode(syntax).unwrap())
        }
        match opnum {
            ManagerGetVersion::OPNUM => answer(syntax, stub, |_: ManagerGetVersion| VersionResponse { version: 6 }),
            GetInfo::OPNUM => answer(syntax, stub, |request| self.get(&request)),
            EnumEx::OPNUM => answer(syntax, stub, |request| self.enumerate(&request)),
            GetSupportedNamespaceVersion::OPNUM => answer(syntax, stub, |request: GetSupportedNamespaceVersion| {
                SupportedVersionsResponse {
                    versions: SupportedVersions {
                        // The domain is older than the server.
                        domain_major: if request.origin.0 == 2 { 1 } else { 2 },
                        domain_capabilities: u64::from(request.origin.0 == 1),
                        standalone_major: u32::from(request.origin.0 == 1),
                        ..SupportedVersions::default()
                    },
                    status: if request.origin.0 == 0 {
                        error::INVALID_PARAMETER
                    } else {
                        0
                    },
                }
            }),
            Add::OPNUM => answer(syntax, stub, |request| status_of_change(self.add(request))),
            Remove::OPNUM => answer(syntax, stub, |request| status_of_change(self.remove(&request))),
            SetInfo::OPNUM => answer(syntax, stub, |request| status_of_change(self.set(request))),
            Move::OPNUM => answer(syntax, stub, |request| status_of_change(self.rename(&request))),
            AddStdRoot::OPNUM => answer(syntax, stub, |request: AddStdRoot| {
                let path = format!(r"\\{}\{}", request.server_name.0, request.root_share.0);
                let target = target(&request.server_name.0, &request.root_share.0, 0);
                status_of_change(self.create(&path, 0x101, target, request.comment))
            }),
            RemoveStdRoot::OPNUM => answer(syntax, stub, |request: RemoveStdRoot| {
                let path = format!(r"\\{}\{}", request.server_name.0, request.root_share.0);
                status_of_change(self.remove_root(&path, &request.server_name.0, &request.root_share.0))
            }),
            AddRootTarget::OPNUM => answer(syntax, stub, |request| status_of_change(self.add_root_target(request))),
            RemoveRootTarget::OPNUM => answer(syntax, stub, |request: RemoveRootTarget| {
                let share = request.target_path.unwrap().0;
                let (server, share) = split(&share);
                // The server is fs1: it only removes itself, or one that is gone.
                status_of_change(if server == "fs1" || request.flags == REMOVE_FORCED {
                    self.remove_root(&request.dfs_path.unwrap().0, server, share)
                } else {
                    Err(error::FILE_NOT_FOUND)
                })
            }),
            RemoveFtRoot::OPNUM => answer(syntax, stub, |request: RemoveFtRoot| {
                assert_eq!(request.root_list, Some(None));
                let path = format!(r"\\example.com\{}", request.ft_dfs_name.0);
                let removed = self.remove_root(&path, &request.server_name.0, &request.root_share.0);
                let entries: Vec<_> = self
                    .namespace(&path)
                    .iter()
                    .flat_map(|n| n[0].storage.iter().flatten())
                    .map(|t| RootListEntry {
                        server_share: Some(
                            format!(r"\\{}\{}", name(&t.server_name), name(&t.share_name))
                                .as_str()
                                .into(),
                        ),
                    })
                    .collect();
                RootListResponse {
                    root_list: Some(Some(RootList {
                        count: entries.len() as u32,
                        entries,
                    })),
                    status: removed.err().unwrap_or_default(),
                }
            }),
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
}

type Changed = Result<(), u32>;

fn status_of_change(changed: Changed) -> StatusResponse {
    StatusResponse {
        status: changed.err().unwrap_or_default(),
    }
}

fn name(name: &Option<WideString>) -> &str {
    &name.as_ref().unwrap().0
}

fn split(target: &str) -> (&str, &str) {
    target.strip_prefix(r"\\").unwrap().split_once('\\').unwrap()
}

fn position(entry: &Info9, server: &str, share: &str) -> Option<usize> {
    let targets = entry.storage.as_ref().unwrap();
    targets
        .iter()
        .position(|t| name(&t.server_name) == server && name(&t.share_name) == share)
}

/// The changes, as [MS-DFSNM] 3.1.4 has them.
impl State {
    /// The namespace of a path, and the place of the entry in it if there is one.
    fn find(&mut self, path: &str) -> Result<(&mut Vec<Info9>, Option<usize>), u32> {
        let namespace = self.namespaces.iter_mut().find(|n| {
            path.strip_prefix(name(&n[0].entry_path))
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('\\'))
        });
        let namespace = namespace.ok_or(error::NOT_FOUND)?;
        let place = namespace.iter().position(|e| is(e, path));
        Ok((namespace, place))
    }

    fn add(&mut self, request: Add) -> Changed {
        let (server, share) = (request.server_name.0, request.share_name.unwrap().0);
        if server == "gone" && request.flags & add::UNCHECKED == 0 {
            return Err(error::SHARE_NOT_FOUND);
        }
        let path = request.entry_path.0;
        let (namespace, place) = self.find(&path)?;
        let new = target(&server, &share, 0);
        match place {
            Some(place) => {
                let entry = &mut namespace[place];
                if request.flags & add::NEW_FOLDER != 0 || position(entry, &server, &share).is_some() {
                    return Err(error::FILE_EXISTS);
                }
                entry.storage.as_mut().unwrap().push(new);
                entry.number_of_storages += 1;
            }
            None => namespace.push(Info9 {
                comment: request.comment,
                ..stored(&path, 0x201, vec![new])
            }),
        }
        Ok(())
    }

    fn remove(&mut self, request: &Remove) -> Changed {
        let (namespace, place) = self.find(&request.entry_path.0)?;
        let place = place.filter(|&place| place != 0).ok_or(error::NOT_FOUND)?;
        match (&request.server_name, &request.share_name) {
            (None, None) => drop(namespace.remove(place)),
            (Some(server), Some(share)) => {
                let entry = &mut namespace[place];
                let target = position(entry, &server.0, &share.0).ok_or(error::FILE_NOT_FOUND)?;
                entry.storage.as_mut().unwrap().remove(target);
                entry.number_of_storages -= 1;
                if entry.number_of_storages == 0 {
                    namespace.remove(place);
                }
            }
            _ => return Err(error::INVALID_PARAMETER),
        }
        Ok(())
    }

    fn set(&mut self, request: SetInfo) -> Changed {
        assert_eq!(u64::from(request.level), request.info.discriminant());
        let (namespace, place) = self.find(&request.entry_path.0)?;
        let entry = &mut namespace[place.ok_or(error::NOT_FOUND)?];
        if let (Some(server), Some(share)) = (&request.server_name, &request.share_name) {
            let place = position(entry, &server.0, &share.0).ok_or(error::FILE_NOT_FOUND)?;
            let target = &mut entry.storage.as_mut().unwrap()[place];
            match request.info {
                Info::Level101(Some(info)) => target.state = info.state,
                Info::Level104(Some(info)) => target.priority = info.priority,
                Info::Level106(Some(info)) => (target.state, target.priority) = (info.state, info.priority),
                _ => return Err(error::INVALID_PARAMETER),
            }
            return Ok(());
        }
        let mut set_state = |state| entry.state = entry.state & 0x300 | state;
        match request.info {
            Info::Level100(Some(info)) => entry.comment = info.comment,
            Info::Level101(Some(info)) => set_state(info.state),
            Info::Level102(Some(info)) => entry.timeout = info.timeout,
            Info::Level103(Some(info)) => change_flags(entry, info.property_flag_mask, info.property_flags),
            Info::Level105(Some(info)) => {
                set_state(info.state);
                (entry.comment, entry.timeout) = (info.comment, info.timeout);
                change_flags(entry, info.property_flag_mask, info.property_flags);
            }
            Info::Level107(Some(info)) => {
                set_state(info.state);
                (entry.comment, entry.timeout) = (info.comment, info.timeout);
                change_flags(entry, info.property_flag_mask, info.property_flags);
                entry.security_descriptor_length = info.security_descriptor_length;
                entry.security_descriptor = info.security_descriptor;
            }
            Info::Level150(Some(info)) => {
                entry.security_descriptor_length = info.security_descriptor_length;
                entry.security_descriptor = info.security_descriptor;
            }
            _ => return Err(error::INVALID_PARAMETER),
        }
        Ok(())
    }

    fn rename(&mut self, request: &Move) -> Changed {
        let (from, to) = (&request.entry_path.0, &request.new_entry_path.0);
        let (namespace, taken) = self.find(to)?;
        if let Some(taken) = taken {
            if request.flags != MOVE_REPLACE {
                return Err(error::FILE_EXISTS);
            }
            namespace.remove(taken);
        }
        let mut count = 0;
        for entry in namespace {
            let moved = name(&entry.entry_path)
                .strip_prefix(from.as_str())
                .filter(|rest| rest.is_empty() || rest.starts_with('\\'))
                .map(|rest| format!("{to}{rest}"));
            if let Some(moved) = moved {
                entry.entry_path = Some(moved.as_str().into());
                count += 1;
            }
        }
        if count == 0 { Err(error::NOT_FOUND) } else { Ok(()) }
    }

    fn create(&mut self, path: &str, state: u32, target: StorageInfo1, comment: WideString) -> Changed {
        if self.namespace(path).is_some() {
            return Err(error::ALREADY_EXISTS);
        }
        self.namespaces.push(vec![Info9 {
            comment: Some(comment),
            ..stored(path, state, vec![target])
        }]);
        Ok(())
    }

    fn add_root_target(&mut self, request: AddRootTarget) -> Changed {
        let (path, share) = (request.dfs_path.unwrap().0, request.target_path.unwrap().0);
        let (server, share) = split(&share);
        let target = target(server, share, 0);
        if request.new_namespace {
            assert_eq!(request.major_version, 2);
            return self.create(&path, 0x201, target, request.comment.unwrap());
        }
        assert_eq!(request.major_version, 0);
        let (namespace, _) = self.find(&path)?;
        if position(&namespace[0], server, share).is_some() {
            return Err(error::ALREADY_EXISTS);
        }
        namespace[0].storage.as_mut().unwrap().push(target);
        namespace[0].number_of_storages += 1;
        Ok(())
    }

    fn remove_root(&mut self, path: &str, server: &str, share: &str) -> Changed {
        let place = self.namespaces.iter().position(|n| is(&n[0], path));
        let place = place.ok_or(error::NOT_FOUND)?;
        let root = &mut self.namespaces[place][0];
        let target = position(root, server, share).ok_or(error::FILE_NOT_FOUND)?;
        root.storage.as_mut().unwrap().remove(target);
        root.number_of_storages -= 1;
        if root.number_of_storages == 0 {
            self.namespaces.remove(place);
        }
        Ok(())
    }
}

fn change_flags(entry: &mut Info9, mask: u32, flags: u32) {
    entry.property_flags = entry.property_flags & !mask | flags & mask;
}

fn is(entry: &Info9, path: &str) -> bool {
    entry
        .entry_path
        .as_ref()
        .is_some_and(|p| p.0.eq_ignore_ascii_case(path))
}

fn page<T: Clone>(all: &[T], start: usize) -> Vec<T> {
    all.iter().skip(start).take(PAGE).cloned().collect()
}

fn old(storage: Option<Vec<StorageInfo1>>) -> Option<Vec<StorageInfo>> {
    let old = |s: StorageInfo1| StorageInfo {
        state: s.state,
        server_name: s.server_name,
        share_name: s.share_name,
    };
    storage.map(|storage| storage.into_iter().map(old).collect())
}

fn level1(i: Info9) -> Info1 {
    Info1 {
        entry_path: i.entry_path,
    }
}

fn level2(i: Info9) -> Info2 {
    Info2 {
        entry_path: i.entry_path,
        comment: i.comment,
        state: i.state,
        number_of_storages: i.number_of_storages,
    }
}

fn level3(i: Info9) -> Info3 {
    Info3 {
        entry_path: i.entry_path,
        comment: i.comment,
        state: i.state,
        number_of_storages: i.number_of_storages,
        storage: old(i.storage),
    }
}

fn level4(i: Info9) -> Info4 {
    Info4 {
        entry_path: i.entry_path,
        comment: i.comment,
        state: i.state,
        timeout: i.timeout,
        guid: i.guid,
        number_of_storages: i.number_of_storages,
        storage: old(i.storage),
    }
}

fn level5(i: Info9) -> Info5 {
    Info5 {
        entry_path: i.entry_path,
        comment: i.comment,
        state: i.state,
        timeout: i.timeout,
        guid: i.guid,
        property_flags: i.property_flags,
        metadata_size: i.metadata_size,
        number_of_storages: i.number_of_storages,
    }
}

fn level6(i: Info9) -> Info6 {
    Info6 {
        entry_path: i.entry_path,
        comment: i.comment,
        state: i.state,
        timeout: i.timeout,
        guid: i.guid,
        property_flags: i.property_flags,
        metadata_size: i.metadata_size,
        number_of_storages: i.number_of_storages,
        storage: i.storage,
    }
}

fn level8(i: Info9) -> Info8 {
    Info8 {
        entry_path: i.entry_path,
        comment: i.comment,
        state: i.state,
        timeout: i.timeout,
        guid: i.guid,
        property_flags: i.property_flags,
        metadata_size: i.metadata_size,
        security_descriptor_length: i.security_descriptor_length,
        security_descriptor: i.security_descriptor,
        number_of_storages: i.number_of_storages,
    }
}

struct Interface(Arc<Mutex<State>>);

impl Service for Interface {
    fn interface(&self) -> SyntaxId {
        NETDFS
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Answer {
        self.0.lock().unwrap().serve(call.syntax, opnum, stub)
    }
}

struct TestServer {
    state: Arc<Mutex<State>>,
    server: Arc<Server>,
}

fn inbound() -> ConnectionConfig {
    let users = vec![User::new("alice", "EXAMPLE", "Passw0rd!")];
    ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(SspiAuthenticator::new("TESTSERVER", users)))
}

fn binder(interfaces: Vec<SyntaxId>, ndr64: bool) -> Binder {
    let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
    credentials.package = AuthPackage::Ntlm;
    let config = BindConfig::new(interfaces)
        .with_ndr64(ndr64)
        .with_auth_level(AuthLevel::PKT_PRIVACY);
    sspi_binder(config, &credentials, "host/testserver").unwrap()
}

impl TestServer {
    fn new() -> Self {
        let state = Arc::new(Mutex::new(State::new()));
        let services = Services::new(vec![Arc::new(Interface(Arc::clone(&state)))]);
        let server = Arc::new(Server::new(services, inbound()));
        Self { state, server }
    }

    async fn connect(&self, ndr64: bool) -> DfsClient<impl Transport> {
        let binder = binder(vec![NETDFS], ndr64);
        DfsClient::new(RpcClient::bind(self.server.connect_in_memory(), binder).await.unwrap())
    }

    /// Through a proxy that ends the authentication of the client and opens its own to the server.
    async fn connect_through(&self, mut policy: Policy) -> DfsClient<impl Transport> {
        let (near, far) = tokio::io::duplex(1 << 16);
        let server = Arc::clone(&self.server);
        tokio::spawn(async move {
            let connect = move |_, interfaces| async move {
                RpcClient::bind(server.connect_in_memory(), binder(interfaces, false)).await
            };
            reoriginate_to(StreamTransport::new(far), connect, inbound(), &mut policy).await
        });
        let rpc = RpcClient::bind(StreamTransport::new(near), binder(vec![NETDFS], false)).await;
        DfsClient::new(rpc.unwrap())
    }
}

fn status_of<R: std::fmt::Debug>(result: ironmsrpc_tokio::Result<R>) -> u32 {
    match result {
        Err(Error::Status { status, .. }) => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

const DETAILS: [Detail; 8] = [
    Detail::Path,
    Detail::Summary,
    Detail::Targets,
    Detail::Identity,
    Detail::Settings,
    Detail::Full,
    Detail::SettingsWithSecurity,
    Detail::FullWithSecurity,
];

#[tokio::test(flavor = "multi_thread")]
async fn reads_namespaces() {
    let server = TestServer::new();
    for ndr64 in [false, true] {
        let dfs = server.connect(ndr64).await;
        assert_eq!(dfs.version().await.unwrap(), 6);
        let both = dfs.supported_versions().await.unwrap();
        assert_eq!(
            (both.domain_major, both.domain_capabilities, both.standalone_major),
            (1, 0, 1)
        );
        assert_eq!(dfs.server_versions().await.unwrap().standalone_major, 1);
        assert_eq!(dfs.domain_versions().await.unwrap().standalone_major, 0);

        let roots = dfs.roots("fs1").collect().await.unwrap();
        assert_eq!(roots.len(), 2);
        assert_eq!(
            (roots[0].path.as_str(), roots[0].kind),
            (ROOT, Some(NamespaceKind::DomainBased))
        );
        assert_eq!(roots[1].kind, Some(NamespaceKind::Standalone));
        assert_eq!(dfs.domain_namespaces("example.com").collect().await.unwrap(), [ROOT]);

        for detail in DETAILS {
            let entries = dfs.entries(ROOT, detail).collect().await.unwrap();
            let names: Vec<_> = entries.iter().map(|e| e.path.strip_prefix(ROOT).unwrap()).collect();
            assert_eq!(names, ["", r"\a", r"\b", r"\c", r"\d\e"]);
            for entry in &entries {
                assert_eq!(&dfs.entry(&entry.path, detail).await.unwrap(), entry);
                let level = detail.level();
                assert_eq!(entry.state.is_some(), level >= 2);
                assert_eq!(entry.time_to_live, (level >= 4).then_some(Duration::from_secs(300)));
                assert_eq!(entry.properties, (level >= 5).then_some(property::TARGET_FAILBACK));
                assert_eq!(entry.targets.is_some(), [3, 4, 6, 9].contains(&level));
            }
        }

        let entries = dfs.entries(ROOT, Detail::FullWithSecurity).collect().await.unwrap();
        let targets = entries[0].targets.as_ref().unwrap();
        assert_eq!(
            (targets[1].server.as_str(), targets[1].share.as_str()),
            ("fs2", "files")
        );
        assert_eq!(targets[1].priority.unwrap().class, PriorityClass::GlobalHigh);
        assert_eq!(
            (entries[0].metadata_size, entries[1].metadata_size),
            (Some(4096), Some(0))
        );
        assert_eq!(entries[1].security_descriptor.as_deref(), Some(&DESCRIPTOR[..]));
        assert_eq!(entries[2].security_descriptor, None);
        assert_eq!(entries[2].state, Some(VolumeState::Offline));
        assert!(!entries[2].targets.as_ref().unwrap()[0].is_online());

        assert_eq!(dfs.generation(ROOT).await.unwrap(), GENERATION);
        assert_eq!(dfs.namespace_version(ROOT).await.unwrap().major, 2);
        assert_eq!(dfs.comment(ROOT).await.unwrap(), "Shared");
        let folder = format!(r"{ROOT}\a");
        assert_eq!(
            dfs.security_descriptor(&folder).await.unwrap().as_deref(),
            Some(&DESCRIPTOR[..])
        );
        assert_eq!(dfs.security_descriptor(ROOT).await.unwrap(), None);

        let missing = r"\\example.com\nothing";
        assert_eq!(status_of(dfs.entry(missing, Detail::Path).await), error::NOT_FOUND);
        assert_eq!(
            status_of(dfs.entries(missing, Detail::Path).collect().await),
            error::NOT_FOUND
        );
        dfs.into_rpc().close().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn servers_that_do_not_end_or_make_no_sense() {
    let server = TestServer::new();
    let dfs = server.connect(false).await;
    for (fault, expected) in [
        (Fault::SameHandle, "a page that does not advance"),
        (Fault::EmptyPage, "a page that does not advance"),
        (Fault::NoInfo, "no entries"),
        (Fault::OtherLevel, "another level than asked for"),
        (Fault::EmptyPath, "an entry without a path"),
        (Fault::WrongCount, "another number of entries than it says"),
    ] {
        server.state.lock().unwrap().fault = fault;
        match dfs.entries(ROOT, Detail::Path).collect().await {
            Err(Error::Protocol(message)) => assert!(message.ends_with(expected), "{fault:?}: {message}"),
            other => panic!("{fault:?}: {other:?}"),
        }
    }
    // It would look like an entry without targets.
    server.state.lock().unwrap().fault = Fault::LowerLevel;
    let results = [
        dfs.entries(ROOT, Detail::Full).collect().await.map(drop),
        dfs.entry(ROOT, Detail::Full).await.map(drop),
    ];
    for result in results {
        match result {
            Err(Error::Protocol(message)) => assert!(message.ends_with("another level than asked for"), "{message}"),
            other => panic!("{other:?}"),
        }
    }
    server.state.lock().unwrap().fault = Fault::ZeroHandle;
    let mut pages = dfs.entries(ROOT, Detail::Path);
    assert_eq!(pages.next().await.unwrap().unwrap().len(), 5);
    assert_eq!(pages.next().await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_proxy_that_only_lets_read() {
    let read_only = Policy::new()
        .require_auth_level(AuthLevel::PKT_PRIVACY)
        .allow_operations(NETDFS, NETDFS_READS.iter().copied());
    let server = TestServer::new();
    let dfs = server.connect_through(read_only).await;
    assert_eq!(dfs.version().await.unwrap(), 6);
    assert_eq!(dfs.server_versions().await.unwrap().standalone_major, 1);
    assert_eq!(dfs.entries(ROOT, Detail::Full).collect().await.unwrap().len(), 5);
    dfs.entry(ROOT, Detail::Full).await.unwrap();
    for opnum in [
        Add::OPNUM,
        Remove::OPNUM,
        SetInfo::OPNUM,
        Move::OPNUM,
        AddFtRoot::OPNUM,
        RemoveFtRoot::OPNUM,
        AddStdRoot::OPNUM,
        RemoveStdRoot::OPNUM,
        AddRootTarget::OPNUM,
        RemoveRootTarget::OPNUM,
    ] {
        match dfs.rpc().call(&NETDFS, opnum, None, &[]).await {
            Err(Error::Fault { status: refusal, .. }) => assert_eq!(refusal, status::ERROR_ACCESS_DENIED),
            other => panic!("expected a refusal of {opnum}, got {other:?}"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_folders_and_targets() {
    for ndr64 in [false, true] {
        let server = TestServer::new();
        let dfs = server.connect(ndr64).await;
        let folder = format!(r"{ROOT}\new\one");
        let entry = async || dfs.entry(&folder, Detail::FullWithSecurity).await.unwrap();

        dfs.create_folder(&folder, "fs1", "one", "First").await.unwrap();
        assert_eq!(
            status_of(dfs.create_folder(&folder, "fs2", "one", "").await),
            error::FILE_EXISTS
        );
        dfs.add_target(&folder, "fs2", r"one\deeper").await.unwrap();
        assert_eq!(
            status_of(dfs.add_target(&folder, "fs2", r"one\deeper").await),
            error::FILE_EXISTS
        );
        assert_eq!(
            status_of(dfs.add_target(&folder, "gone", "one").await),
            error::SHARE_NOT_FOUND
        );
        let unchecked = Add {
            entry_path: folder.as_str().into(),
            server_name: "gone".into(),
            share_name: Some("one".into()),
            comment: None,
            flags: add::UNCHECKED,
        };
        dfs.call(&unchecked).await.unwrap();
        let now = entry().await;
        assert_eq!((now.comment.as_deref(), now.target_count), (Some("First"), Some(3)));
        assert_eq!(now.targets.unwrap()[1].share, r"one\deeper");

        for change in [
            Change::Comment("Second".to_owned()),
            Change::State(VolumeState::Offline),
            Change::TimeToLive(Duration::from_secs(60)),
            Change::Properties(PropertyChange::set(property::INSITE_REFERRALS)),
            Change::SecurityDescriptor(DESCRIPTOR.to_vec()),
        ] {
            dfs.change(&folder, change).await.unwrap();
        }
        let now = entry().await;
        assert_eq!(
            (now.comment.as_deref(), now.state, now.time_to_live),
            (
                Some("Second"),
                Some(VolumeState::Offline),
                Some(Duration::from_secs(60))
            )
        );
        assert_eq!(
            now.properties,
            Some(property::INSITE_REFERRALS | property::TARGET_FAILBACK)
        );
        assert_eq!(now.security_descriptor.as_deref(), Some(&DESCRIPTOR[..]));

        let settings = Settings {
            comment: "Third".to_owned(),
            state: VolumeState::Online,
            time_to_live: Duration::from_secs(90),
            properties: PropertyChange::clear(property::TARGET_FAILBACK),
        };
        dfs.change(&folder, Change::Settings(settings.clone())).await.unwrap();
        let now = entry().await;
        // Nothing of these is sent: the server would get no descriptor, or 0 seconds.
        let short = Settings {
            time_to_live: Duration::from_millis(999),
            ..settings.clone()
        };
        for refused in [
            Change::SecurityDescriptor(Vec::new()),
            Change::SettingsWithSecurity(settings.clone(), Vec::new()),
            Change::TimeToLive(Duration::from_nanos(1)),
            Change::Settings(short.clone()),
            Change::SettingsWithSecurity(short, vec![1, 0]),
        ] {
            let result = dfs.change(&folder, refused).await;
            assert!(matches!(result, Err(Error::Protocol(_))), "{result:?}");
        }
        assert_eq!(entry().await, now);
        assert_eq!(
            (now.state, now.properties),
            (Some(VolumeState::Online), Some(property::INSITE_REFERRALS))
        );
        assert_eq!(now.security_descriptor.as_deref(), Some(&DESCRIPTOR[..]));
        dfs.change(&folder, Change::SettingsWithSecurity(settings, vec![1, 0]))
            .await
            .unwrap();
        assert_eq!(entry().await.security_descriptor, Some(vec![1, 0]));

        let priority = |class, rank| TargetPriority { class, rank };
        dfs.change_target(&folder, "fs1", "one", TargetChange::Online(false))
            .await
            .unwrap();
        let first = priority(PriorityClass::GlobalHigh, 1);
        dfs.change_target(&folder, "fs1", "one", TargetChange::Priority(first))
            .await
            .unwrap();
        let last = priority(PriorityClass::GlobalLow, 31);
        dfs.change_target(&folder, "gone", "one", TargetChange::OnlineAndPriority(false, last))
            .await
            .unwrap();
        let targets = entry().await.targets.unwrap();
        assert_eq!(
            targets.iter().map(|t| (t.is_online(), t.priority)).collect::<Vec<_>>(),
            [
                (false, Some(first)),
                (true, Some(priority(PriorityClass::SiteCostNormal, 0))),
                (false, Some(last))
            ]
        );
        let missing = dfs.change_target(&folder, "fs9", "one", TargetChange::Online(true));
        assert_eq!(status_of(missing.await), error::FILE_NOT_FOUND);

        let elsewhere = format!(r"{ROOT}\elsewhere");
        dfs.move_folder(&format!(r"{ROOT}\new"), &elsewhere, false)
            .await
            .unwrap();
        assert_eq!(status_of(dfs.entry(&folder, Detail::Path).await), error::NOT_FOUND);
        let (moved, taken) = (format!(r"{elsewhere}\one"), format!(r"{ROOT}\a"));
        assert_eq!(
            status_of(dfs.move_folder(&moved, &taken, false).await),
            error::FILE_EXISTS
        );
        dfs.move_folder(&moved, &taken, true).await.unwrap();
        assert_eq!(dfs.comment(&taken).await.unwrap(), "Third");

        dfs.remove_target(&taken, "gone", "one").await.unwrap();
        assert_eq!(
            status_of(dfs.remove_target(&taken, "gone", "one").await),
            error::FILE_NOT_FOUND
        );
        dfs.remove_folder(&taken).await.unwrap();
        assert_eq!(status_of(dfs.remove_folder(&taken).await), error::NOT_FOUND);
        // The last target takes the folder with it.
        let last = format!(r"{ROOT}\c");
        dfs.remove_target(&last, "fs1", "c").await.unwrap();
        assert_eq!(status_of(dfs.entry(&last, Detail::Path).await), error::NOT_FOUND);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn creates_and_removes_namespaces() {
    for ndr64 in [false, true] {
        let server = TestServer::new();
        let dfs = server.connect(ndr64).await;

        dfs.create_standalone_namespace("fs1", "own", "Mine").await.unwrap();
        assert_eq!(
            status_of(dfs.create_standalone_namespace("fs1", "own", "").await),
            error::ALREADY_EXISTS
        );
        let own = dfs.entry(r"\\fs1\own", Detail::Full).await.unwrap();
        assert_eq!(
            (own.kind, own.comment.as_deref()),
            (Some(NamespaceKind::Standalone), Some("Mine"))
        );
        dfs.remove_standalone_namespace("fs1", "own").await.unwrap();
        assert_eq!(
            status_of(dfs.remove_standalone_namespace("fs1", "own").await),
            error::NOT_FOUND
        );

        let path = r"\\example.com\team";
        dfs.create_domain_namespace(path, r"\\fs1\team", 2, "Team")
            .await
            .unwrap();
        assert_eq!(
            status_of(dfs.create_domain_namespace(path, r"\\fs1\team", 2, "").await),
            error::ALREADY_EXISTS
        );
        dfs.add_root_target(path, r"\\fs2\team").await.unwrap();
        dfs.add_root_target(path, r"\\fs3\team").await.unwrap();
        assert_eq!(dfs.entry(path, Detail::Summary).await.unwrap().target_count, Some(3));
        assert_eq!(
            status_of(dfs.remove_root_target(path, r"\\fs2\team", false).await),
            error::FILE_NOT_FOUND
        );
        dfs.remove_root_target(path, r"\\fs2\team", true).await.unwrap();

        // The older method says who else has to know.
        let request = RemoveFtRoot {
            server_name: "fs3".into(),
            dc_name: "dc1".into(),
            root_share: "team".into(),
            ft_dfs_name: "team".into(),
            api_flags: 0,
            root_list: Some(None),
        };
        let list = dfs.call(&request).await.unwrap().root_list.unwrap().unwrap();
        assert_eq!(
            (list.count, list.entries[0].server_share.as_ref().unwrap().0.as_str()),
            (1, r"\\fs1\team")
        );
        dfs.remove_root_target(path, r"\\fs1\team", false).await.unwrap();
        assert_eq!(status_of(dfs.entry(path, Detail::Path).await), error::NOT_FOUND);
    }
}
