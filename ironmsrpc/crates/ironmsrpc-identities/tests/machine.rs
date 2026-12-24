//! The services, the tasks and the names of a computer in memory, with NTLM packet privacy.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "tests")]

use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{BindConfig, Credentials};
use ironmsrpc_core::Uuid;
use ironmsrpc_identities::{
    Account, Identities, Identity, IdentitySource, Mode, Outcome, ServiceSource, SourceFuture, TaskSource, find_uses,
    lsa, scmr, set_password, tsch,
};
use ironmsrpc_ndr::{ContextHandle, NdrDecoder, NdrEncoder, NdrEnum, RpcSid, RpcUnicodeString, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status as fault};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, sspi_binder};
use lsa::{LsaClient, sid_type};
use scmr::ScmClient;
use tokio::io::DuplexStream;
use tsch::TaskSchedulerClient;

const DOMAIN: [u32; 4] = [21, 7, 8, 9];
const COMPUTER: [u32; 4] = [21, 1, 2, 3];
const BACKUP: u32 = 1104;
const ACCESS_DENIED: u32 = 5;
const LOGON_FAILURE: u32 = 0x8007_052E;

type Registration = Option<(String, String)>;

#[derive(Default)]
struct State {
    /// The name of a service, its account, and its password.
    services: Vec<(&'static str, &'static str, Option<String>)>,
    /// The path of a task, its definition, and the account and the password that it was registered with.
    tasks: Vec<(&'static str, String, Registration)>,
}

#[derive(Clone, Default)]
struct Machine(Arc<Mutex<State>>);

fn sid(domain: [u32; 4], rid: u32) -> RpcSid {
    RpcSid::new(5, [domain.as_slice(), &[rid]].concat())
}

fn task(account: &str, logon: &str) -> String {
    format!(
        r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Principals><Principal id="A"><UserId>{account}</UserId><LogonType>{logon}</LogonType></Principal></Principals><Actions Context="A"><Exec><Command>copy.exe</Command></Exec></Actions></Task>"#
    )
}

fn machine() -> Machine {
    let group = task("S-1-5-32-545", "Group").replace("UserId>", "GroupId>");
    Machine(Arc::new(Mutex::new(State {
        services: vec![
            ("Spooler", "LocalSystem", None),
            ("Backup", r"example\BACKUP", None),
            ("Copy", "night.jobs@example.com", None),
            ("Local", r".\backup", None),
            ("Secret", r"EXAMPLE\backup", None),
        ],
        tasks: vec![
            (r"\Nightly", task(&sid(DOMAIN, BACKUP).to_string(), "Password"), None),
            (r"\Bare", task("backup", "Password"), None),
            (r"\Users", group, None),
            (r"\Broken", "<Task>".to_owned(), None),
            (r"\Vendor\Sync", task(r"example.com\backup", "S4U"), None),
        ],
    })))
}

/// The number of a service, or -1 for the manager, in a handle.
fn handle(number: u32) -> ContextHandle {
    ContextHandle {
        attributes: 0,
        uuid: Uuid::new(number, 1, 1, [1; 8]),
    }
}

macro_rules! write {
    ($e:ident, $($value:expr),+) => { $($e.write_value(&$value).unwrap();)+ };
}

fn wide(text: &str) -> Option<WideString> {
    Some(text.into())
}

struct Scm(Machine);

impl Service for Scm {
    fn interface(&self) -> SyntaxId {
        scmr::SVCCTL
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let mut state = self.0.0.lock().unwrap();
        match opnum {
            scmr::OPNUM_OPEN_SC_MANAGER_W => {
                write!(e, handle(u32::MAX), 0_u32);
            }
            scmr::OPNUM_OPEN_SERVICE_W => {
                let _manager: ContextHandle = d.read_value().unwrap();
                let name: WideString = d.read_value().unwrap();
                let at = state.services.iter().position(|s| s.0 == name.0).unwrap();
                let denied = if name.0 == "Secret" { ACCESS_DENIED } else { 0 };
                write!(e, handle(u32::try_from(at).unwrap()), denied);
            }
            scmr::OPNUM_CLOSE_SERVICE_HANDLE => {
                write!(e, ContextHandle::default(), 0_u32);
            }
            scmr::OPNUM_ENUM_SERVICES_STATUS_W => {
                let count = state.services.len();
                let (mut table, mut strings) = (Vec::new(), Vec::new());
                for service in &state.services {
                    let at = u32::try_from(count * 36 + strings.len()).unwrap();
                    table.extend([at, at, 0x10, 1, 0, 0, 0, 0, 0].into_iter().flat_map(u32::to_le_bytes));
                    strings.extend(service.0.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
                }
                table.extend(strings);
                write!(e, table, 0_u32, u32::try_from(count).unwrap(), Some(0_u32), 0_u32);
            }
            scmr::OPNUM_QUERY_SERVICE_CONFIG_W => {
                let service: ContextHandle = d.read_value().unwrap();
                let at = (0..).position(|i| handle(i) == service).unwrap();
                let config = scmr::ServiceConfigNdr {
                    service_start_name: wide(state.services[at].1),
                    ..scmr::ServiceConfigNdr::default()
                };
                write!(e, config, 0_u32, 0_u32);
            }
            scmr::OPNUM_CHANGE_SERVICE_CONFIG_W => {
                let service: ContextHandle = d.read_value().unwrap();
                let at = (0..).position(|i| handle(i) == service).unwrap();
                let kept: [u32; 3] = core::array::from_fn(|_| d.read_value().unwrap());
                assert_eq!(kept, [scmr::SERVICE_NO_CHANGE; 3]);
                let path: Option<WideString> = d.read_value().unwrap();
                let group: Option<WideString> = d.read_value().unwrap();
                let tag: Option<u32> = d.read_value().unwrap();
                let dependencies: Option<Vec<u8>> = d.read_value().unwrap();
                assert!(path.is_none() && group.is_none() && tag.is_none() && dependencies.is_none());
                let _size: u32 = d.read_value().unwrap();
                let account: Option<WideString> = d.read_value().unwrap();
                assert_eq!(account.unwrap().0, state.services[at].1);
                let password: Option<Vec<u8>> = d.read_value().unwrap();
                let units: Vec<u16> = password
                    .unwrap()
                    .as_chunks()
                    .0
                    .iter()
                    .map(|&unit| u16::from_le_bytes(unit))
                    .collect();
                let password = String::from_utf16(&units).unwrap();
                state.services[at].2 = Some(password.trim_end_matches('\0').to_owned());
                write!(e, None::<u32>, 0_u32);
            }
            _ => return Err(fault::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

struct Scheduler(Machine);

impl Service for Scheduler {
    fn interface(&self) -> SyntaxId {
        tsch::TASK_SCHEDULER
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        let mut state = self.0.0.lock().unwrap();
        match opnum {
            tsch::OPNUM_ENUM_FOLDERS | tsch::OPNUM_ENUM_TASKS => {
                let folder: WideString = d.read_value().unwrap();
                let names: &[&str] = match (opnum, folder.0.as_str()) {
                    (tsch::OPNUM_ENUM_FOLDERS, "\\") => &["Vendor"],
                    (tsch::OPNUM_ENUM_TASKS, "\\") => &["Nightly", "Bare", "Users", "Broken"],
                    (tsch::OPNUM_ENUM_TASKS, _) => &["Sync"],
                    _ => &[],
                };
                let count = u32::try_from(names.len()).unwrap();
                let names: Vec<_> = names.iter().map(|name| wide(name)).collect();
                write!(e, count, count, (count > 0).then_some(names), 0_u32);
            }
            tsch::OPNUM_RETRIEVE_TASK => {
                let path: WideString = d.read_value().unwrap();
                let task = state.tasks.iter().find(|task| task.0 == path.0).unwrap();
                write!(e, wide(&task.1), 0_u32);
            }
            tsch::OPNUM_REGISTER_TASK => {
                let path: Option<WideString> = d.read_value().unwrap();
                let path = path.unwrap().0;
                let xml: WideString = d.read_value().unwrap();
                // Updates, leaves the permissions, and starts nothing.
                assert_eq!(d.read_value::<u32>().unwrap(), 0x34);
                assert!(d.read_value::<Option<WideString>>().unwrap().is_none());
                assert_eq!(d.read_value::<u32>().unwrap(), tsch::logon_type::PASSWORD);
                assert_eq!(d.read_value::<u32>().unwrap(), 1);
                let credentials: Option<Vec<tsch::TaskUserCredential>> = d.read_value().unwrap();
                let credentials = credentials.unwrap().remove(0);
                let password = credentials.password.unwrap().0;
                let task = state.tasks.iter_mut().find(|task| task.0 == path).unwrap();
                assert_eq!(task.1, xml.0);
                let status = if password == "wrong" {
                    LOGON_FAILURE
                } else {
                    task.2 = Some((credentials.user.unwrap().0, password));
                    0
                };
                write!(e, wide(&path), None::<tsch::TaskXmlErrorInfo>, status);
            }
            _ => return Err(fault::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

struct Names;

impl Names {
    fn find(name: &str) -> Option<RpcSid> {
        match name.to_lowercase().as_str() {
            r"example\backup" | "backup@example.com" | "night.jobs@example.com" => Some(sid(DOMAIN, BACKUP)),
            "backup" | r"pc1\backup" => Some(sid(COMPUTER, 1001)),
            _ => None,
        }
    }

    fn domains() -> Option<lsa::ReferencedDomainList> {
        let domain = |name: &str, sid: [u32; 4]| lsa::TrustInformation {
            name: name.into(),
            sid: Some(RpcSid::new(5, sid.to_vec())),
        };
        Some(lsa::ReferencedDomainList {
            entries: 2,
            domains: Some(vec![domain("EXAMPLE", DOMAIN), domain("PC1", COMPUTER)]),
            max_entries: 2,
        })
    }
}

impl Service for Names {
    fn interface(&self) -> SyntaxId {
        lsa::LSARPC
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let mut e = NdrEncoder::new(call.syntax);
        match opnum {
            lsa::OPNUM_OPEN_POLICY2 | lsa::OPNUM_CLOSE => {
                write!(e, handle(1), 0_u32);
            }
            lsa::OPNUM_QUERY_INFORMATION_POLICY => {
                let _policy: ContextHandle = d.read_value().unwrap();
                let class: NdrEnum = d.read_value().unwrap();
                let info = if class.0 == lsa::information_class::ACCOUNT_DOMAIN {
                    lsa::PolicyInformation::AccountDomain(lsa::DomainInfo {
                        name: "PC1".into(),
                        sid: Some(RpcSid::new(5, COMPUTER.to_vec())),
                    })
                } else {
                    lsa::PolicyInformation::DnsDomain(lsa::DnsDomainInfo {
                        name: "EXAMPLE".into(),
                        dns_domain_name: "example.com".into(),
                        ..lsa::DnsDomainInfo::default()
                    })
                };
                write!(e, Some(info), 0_u32);
            }
            lsa::OPNUM_LOOKUP_NAMES3 => {
                let _policy: ContextHandle = d.read_value().unwrap();
                let _count: u32 = d.read_value().unwrap();
                let names: Vec<RpcUnicodeString> = d.read_value().unwrap();
                let sids = names.iter().map(|name| {
                    let sid = Self::find(name.0.as_deref().unwrap());
                    let kind = if sid.is_some() {
                        sid_type::USER
                    } else {
                        sid_type::UNKNOWN
                    };
                    lsa::TranslatedSidEx2 {
                        sid_type: NdrEnum(kind),
                        domain_index: if sid.is_some() { 0 } else { -1 },
                        sid,
                        ..lsa::TranslatedSidEx2::default()
                    }
                });
                let sids = lsa::TranslatedSidsEx2 {
                    entries: u32::try_from(names.len()).unwrap(),
                    sids: Some(sids.collect()),
                };
                write!(e, Self::domains(), sids, 0_u32, lsa::status::SOME_NOT_MAPPED);
            }
            lsa::OPNUM_LOOKUP_SIDS2 => {
                // The number of the domain is what tells one account from the other.
                let is_local = stub
                    .windows(8)
                    .any(|bytes| bytes == [3_u32.to_le_bytes(), 1001_u32.to_le_bytes()].concat());
                let names = lsa::TranslatedNamesEx {
                    entries: 1,
                    names: Some(vec![lsa::TranslatedNameEx {
                        sid_type: NdrEnum(sid_type::USER),
                        name: "backup".into(),
                        domain_index: i32::from(is_local),
                        flags: 0,
                    }]),
                };
                write!(e, Self::domains(), names, 1_u32, 0_u32);
            }
            _ => return Err(fault::NCA_S_OP_RNG_ERROR),
        }
        Ok(e.into_inner())
    }
}

type Stream = StreamTransport<DuplexStream>;

async fn connect(service: impl Service + 'static, interface: SyntaxId, level: AuthLevel) -> RpcClient<Stream> {
    let authenticator = SspiAuthenticator::new("PC1", vec![User::new("admin", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let server = Server::new(Services::new(vec![Arc::new(service)]), config);
    let config = BindConfig::new(vec![interface]).with_auth_level(level);
    let binder = sspi_binder(config, &Credentials::new(r"EXAMPLE\admin", "Passw0rd!"), "host/pc1").unwrap();
    RpcClient::bind(server.connect_in_memory(), binder).await.unwrap()
}

async fn sources(machine: &Machine, level: AuthLevel) -> (ServiceSource<Stream>, TaskSource<Stream>) {
    let scm = connect(Scm(machine.clone()), scmr::SVCCTL, level).await;
    let scheduler = connect(Scheduler(machine.clone()), tsch::TASK_SCHEDULER, level).await;
    (
        ServiceSource::new(ScmClient::new(scm)),
        TaskSource::new(TaskSchedulerClient::new(scheduler)),
    )
}

async fn names() -> LsaClient<Stream> {
    LsaClient::new(connect(Names, lsa::LSARPC, AuthLevel::PKT_PRIVACY).await)
}

fn places(uses: &[Identity]) -> Vec<&str> {
    uses.iter().map(|used| used.place.as_str()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn uses_of_an_account() {
    let machine = machine();
    let (services, tasks) = sources(&machine, AuthLevel::PKT_PRIVACY).await;
    let sources: [&dyn IdentitySource; 2] = [&services, &tasks];
    let lsa = names().await;

    let account = Account::look_up(&lsa, r"Example\Backup").await.unwrap().unwrap();
    assert_eq!(account.logon_name(), r"EXAMPLE\backup");
    let found = find_uses(&sources, &account, Some(&lsa)).await;
    assert_eq!(places(&found.uses), ["Backup", "Copy", r"\Nightly", r"\Vendor\Sync"]);
    let has_password: Vec<_> = found.uses.iter().map(|used| used.has_password).collect();
    assert_eq!(has_password, [true, true, true, false]);
    let failures: Vec<_> = found.failures.iter().map(|failure| failure.place.as_str()).collect();
    assert_eq!(failures, ["Secret", r"\Broken"]);

    // By its SID it is the same, and without the names of the machine the unusual one is missing.
    let written = sid(DOMAIN, BACKUP).to_string();
    let same = Account::look_up(&lsa, &written).await.unwrap().unwrap();
    assert_eq!(same, account);
    let spaced = Account::look_up(&lsa, &format!(" {written} ")).await.unwrap();
    assert_eq!(spaced, Some(same.clone()));
    let found = find_uses(&sources, &same, None::<&LsaClient<Stream>>).await;
    assert_eq!(places(&found.uses), ["Backup", r"\Nightly", r"\Vendor\Sync"]);

    // The account of the computer with the same name.
    let local = Account::look_up(&lsa, r".\backup").await.unwrap().unwrap();
    assert_eq!(local.logon_name(), r"PC1\backup");
    let found = find_uses(&sources, &local, Some(&lsa)).await;
    assert_eq!(places(&found.uses), ["Local", r"\Bare"]);
    assert!(Account::look_up(&lsa, r"EXAMPLE\nobody").await.unwrap().is_none());
    assert!(Account::look_up(&lsa, "S-1-x").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_password() {
    let machine = machine();
    let (services, tasks) = sources(&machine, AuthLevel::PKT_PRIVACY).await;
    let sources: [&dyn IdentitySource; 2] = [&services, &tasks];
    let lsa = names().await;
    let account = Account::look_up(&lsa, "backup@example.com").await.unwrap().unwrap();
    let uses = find_uses(&sources, &account, Some(&lsa)).await.uses;

    let report = set_password(&sources, &uses, &account, "New1", Mode::DryRun).await;
    let outcomes = report.results.iter().map(|result| &result.outcome).collect::<Vec<_>>();
    assert!(matches!(
        outcomes[..],
        [
            Outcome::WouldChange,
            Outcome::WouldChange,
            Outcome::WouldChange,
            Outcome::NoPassword
        ]
    ));
    assert!(
        machine
            .0
            .lock()
            .unwrap()
            .services
            .iter()
            .all(|service| service.2.is_none())
    );

    // One of them got another account meanwhile.
    machine.0.lock().unwrap().services[2].1 = "LocalSystem";
    let report = set_password(&sources, &uses, &account, "New1", Mode::Apply).await;
    let outcomes = report.results.iter().map(|result| &result.outcome).collect::<Vec<_>>();
    assert!(matches!(
        outcomes[..],
        [
            Outcome::Changed,
            Outcome::Failed(Error::Protocol(_)),
            Outcome::Changed,
            Outcome::NoPassword
        ]
    ));
    {
        let state = machine.0.lock().unwrap();
        assert_eq!(state.services[1].2.as_deref(), Some("New1"));
        assert_eq!(state.services[2].2, None);
        let expected = (r"EXAMPLE\backup".to_owned(), "New1".to_owned());
        assert_eq!(state.tasks[0].2, Some(expected));
    }
    let report = set_password(&sources, &uses[2..3], &account, "wrong", Mode::Apply).await;
    assert!(matches!(
        report.results[0].outcome,
        Outcome::Failed(Error::Status {
            status: LOGON_FAILURE,
            ..
        })
    ));

    // Without encryption, nothing is sent.
    let (services, tasks) = self::sources(&machine, AuthLevel::PKT_INTEGRITY).await;
    let report = set_password(&[&services, &tasks], &uses, &account, "New2", Mode::Apply).await;
    assert!(
        !report
            .results
            .iter()
            .any(|result| matches!(result.outcome, Outcome::Changed))
    );
    assert_eq!(machine.0.lock().unwrap().services[1].2.as_deref(), Some("New1"));
}

/// A source of someone else, which keeps changes back and may not save them.
struct Pools {
    set: Mutex<Vec<String>>,
    can_save: bool,
}

impl IdentitySource for Pools {
    fn kind(&self) -> &'static str {
        "pool"
    }

    fn identities(&self) -> SourceFuture<'_, Identities> {
        Box::pin(async {
            let mut found = Identities::default();
            found.identities.push(Identity {
                kind: "pool".to_owned(),
                place: "Default".to_owned(),
                display_name: "Default".to_owned(),
                account: "backup@EXAMPLE.com".to_owned(),
                has_password: true,
            });
            Ok(found)
        })
    }

    fn set_password<'a>(&'a self, identity: &'a Identity, _: &'a Account, password: &'a str) -> SourceFuture<'a, ()> {
        Box::pin(async move {
            self.set.lock().unwrap().push(format!("{} {password}", identity.place));
            Ok(())
        })
    }

    fn save(&self) -> SourceFuture<'_, ()> {
        Box::pin(async {
            self.set.lock().unwrap().push("saved".to_owned());
            self.can_save.then_some(()).ok_or_else(|| Error::Protocol("no".into()))
        })
    }
}

/// A source whose connection is gone.
struct Gone;

impl IdentitySource for Gone {
    fn kind(&self) -> &'static str {
        "gone"
    }

    fn identities(&self) -> SourceFuture<'_, Identities> {
        Box::pin(async { Err(Error::Protocol("gone".into())) })
    }

    fn set_password<'a>(&'a self, _: &'a Identity, _: &'a Account, _: &'a str) -> SourceFuture<'a, ()> {
        Box::pin(async { panic!("it has nothing") })
    }
}

#[tokio::test]
async fn other_sources() {
    let account = Account::new("EXAMPLE", "backup").with_dns_domain("example.com");
    for can_save in [true, false] {
        let pools = Pools {
            set: Mutex::default(),
            can_save,
        };
        let sources: [&dyn IdentitySource; 2] = [&Gone, &pools];
        let found = find_uses(&sources, &account, None::<&LsaClient<Stream>>).await;
        assert_eq!(places(&found.uses), ["Default"]);
        assert_eq!(found.failures[0].kind, "gone");
        let report = set_password(&sources, &found.uses, &account, "New1", Mode::DryRun).await;
        assert!(report.failures.is_empty() && pools.set.lock().unwrap().is_empty());
        let report = set_password(&sources, &found.uses, &account, "New1", Mode::Apply).await;
        assert_eq!(*pools.set.lock().unwrap(), ["Default New1", "saved"]);
        assert_eq!(matches!(report.results[0].outcome, Outcome::Changed), can_save);
        assert_eq!(matches!(report.results[0].outcome, Outcome::NotSaved), !can_save);
        assert_eq!(report.failures.is_empty(), can_save);
    }
}
