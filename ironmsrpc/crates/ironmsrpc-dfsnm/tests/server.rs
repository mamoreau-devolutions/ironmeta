//! The client against a DFS namespace server in memory, which gives small pages. All over NTLM with privacy, in both
//! transfer syntaxes, and through a proxy that filters.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_dfsnm::*;
use ironmsrpc_ndr::NdrSyntax;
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
            _ => Err(status::NCA_S_OP_RNG_ERROR),
        }
    }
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
        (Fault::WrongCount, "another number of entries than it says"),
    ] {
        server.state.lock().unwrap().fault = fault;
        match dfs.entries(ROOT, Detail::Path).collect().await {
            Err(Error::Protocol(message)) => assert!(message.ends_with(expected), "{fault:?}: {message}"),
            other => panic!("{fault:?}: {other:?}"),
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
    // `NetrDfsRemove`.
    match dfs.rpc().call(&NETDFS, 2, None, &[]).await {
        Err(Error::Fault { status: refusal, .. }) => assert_eq!(refusal, status::ERROR_ACCESS_DENIED),
        other => panic!("expected a refusal, got {other:?}"),
    }
}
