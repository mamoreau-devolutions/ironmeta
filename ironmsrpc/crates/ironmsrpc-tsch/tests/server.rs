//! The `ITaskSchedulerService` client against an in-memory task scheduler implemented on the test server of
//! ironmsrpc-server: the request stubs as the server decodes them, the responses as the client decodes them,
//! paging through the enumerations, hidden tasks, registration (create, update, XML errors), runs and their last
//! run information, enabling, folders, and NTLM with packet privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, sspi_binder};
use ironmsrpc_tsch::{
    ActionKind, OPNUM_CREATE_FOLDER, OPNUM_DELETE, OPNUM_ENABLE_TASK, OPNUM_ENUM_FOLDERS, OPNUM_ENUM_TASKS,
    OPNUM_GET_LAST_RUN_INFO, OPNUM_GET_TASK_INFO, OPNUM_HIGHEST_VERSION, OPNUM_REGISTER_TASK, OPNUM_RETRIEVE_TASK,
    OPNUM_RUN, OPNUM_SCHEDULED_RUNTIMES, RunArgument, SCH_FLAG_STATE, SystemTime, TASK_ENUM_HIDDEN, TASK_SCHEDULER,
    TaskCredentials, TaskDateTime, TaskSchedulerClient, TaskTrigger, TaskUserCredential, TaskXmlErrorInfo, TimeTrigger,
    TriggerKind, hresult, logon_type, register_flags, task_state, version,
};

/// Names per enumeration response, so that the client pages.
const PAGE: usize = 2;
const E_INVALIDARG: u32 = 0x8007_0057;
/// `SCHED_E_MALFORMEDXML`.
const MALFORMED_XML: u32 = 0x8004_1318;
/// `SCHED_E_TASK_DISABLED`.
const TASK_DISABLED: u32 = 0x8004_1326;
/// `HRESULT_FROM_WIN32(ERROR_DIR_NOT_EMPTY)`.
const DIR_NOT_EMPTY: u32 = 0x8007_0091;
const RUN_TIME: SystemTime = SystemTime {
    year: 2026,
    month: 12,
    day_of_week: 0,
    day: 20,
    hour: 22,
    minute: 30,
    second: 5,
    milliseconds: 250,
};

fn task_xml(command: &str, hidden: bool) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\" \
         xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Settings><Hidden>{hidden}</Hidden>\
         </Settings><Actions><Exec><Command>{command}</Command></Exec></Actions></Task>"
    )
}

struct Task {
    /// The path with its case.
    path: String,
    xml: String,
    enabled: bool,
    last_run: Option<(SystemTime, u32)>,
    runs: Vec<Vec<String>>,
}

impl Task {
    fn hidden(&self) -> bool {
        self.xml.contains("<Hidden>true</Hidden>")
    }
}

#[derive(Default)]
struct State {
    /// By lowercase path; the root `\` is always there. The value is the path with its case.
    folders: BTreeMap<String, String>,
    /// By lowercase path.
    tasks: BTreeMap<String, Task>,
}

/// The lowercase parent folder of a path, and the last name.
fn split(path: &str) -> (String, &str) {
    let (parent, name) = path.rsplit_once('\\').unwrap_or(("", path));
    let parent = if parent.is_empty() {
        "\\".to_owned()
    } else {
        parent.to_lowercase()
    };
    (parent, name)
}

impl State {
    /// The names of the folders, or of the tasks, in the folder `path`.
    fn children(&self, path: &str, tasks: bool, hidden: bool) -> Option<Vec<String>> {
        let folder = path.to_lowercase();
        if !self.folders.contains_key(&folder) {
            return None;
        }
        let in_folder = |p: &str| split(p).0 == folder;
        Some(if tasks {
            self.tasks
                .iter()
                .filter(|(k, t)| in_folder(k) && (hidden || !t.hidden()))
                .map(|(_, t)| split(&t.path).1.to_owned())
                .collect()
        } else {
            self.folders
                .iter()
                .filter(|(k, _)| k.as_str() != "\\" && in_folder(k))
                .map(|(_, v)| split(v).1.to_owned())
                .collect()
        })
    }
}

struct Scheduler {
    state: Mutex<State>,
    next_run: AtomicU32,
    /// Enumerations give their first page again and again.
    stuck: AtomicBool,
}

impl Scheduler {
    fn new() -> Self {
        let mut state = State::default();
        for folder in ["\\", "\\Microsoft", "\\Microsoft\\Windows", "\\Contoso"] {
            state.folders.insert(folder.to_lowercase(), folder.to_owned());
        }
        for (path, command, hidden, last_run) in [
            ("\\Backup", "backup.exe", false, Some((RUN_TIME, 0))),
            ("\\Cleanup", "cleanmgr.exe", false, None),
            ("\\Indexer", "indexer.exe", true, None),
            ("\\Report", "report.exe", false, Some((RUN_TIME, 0x8007_0002))),
            ("\\Contoso\\Sync", "sync.exe", false, None),
        ] {
            state.tasks.insert(
                path.to_lowercase(),
                Task {
                    path: path.to_owned(),
                    xml: task_xml(command, hidden),
                    enabled: true,
                    last_run,
                    runs: Vec::new(),
                },
            );
        }
        Self {
            state: Mutex::new(state),
            next_run: AtomicU32::new(1),
            stuck: AtomicBool::new(false),
        }
    }

    fn enumerate(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder, tasks: bool) -> Result<(), DecodeError> {
        let path: WideString = d.read_value()?;
        let flags: u32 = d.read_value()?;
        let start: u32 = d.read_value()?;
        let requested: u32 = d.read_value()?;
        assert!(requested > 0);
        let state = self.state.lock().unwrap();
        let Some(names) = state.children(&path.0, tasks, flags & TASK_ENUM_HIDDEN != 0) else {
            e.write_value(&start).unwrap();
            e.write_value(&0u32).unwrap();
            e.write_value(&None::<Vec<Option<WideString>>>).unwrap();
            e.write_value(&hresult::FILE_NOT_FOUND).unwrap();
            return Ok(());
        };
        let page: Vec<Option<WideString>> = names
            .iter()
            .skip(start as usize)
            .take(PAGE)
            .map(|n| Some(WideString::from(n.as_str())))
            .collect();
        let stuck = self.stuck.load(Ordering::SeqCst);
        let next = if stuck {
            start
        } else {
            start + u32::try_from(page.len()).unwrap()
        };
        let result = if (next as usize) < names.len() {
            hresult::S_FALSE
        } else {
            hresult::S_OK
        };
        e.write_value(&next).unwrap();
        e.write_value(&u32::try_from(page.len()).unwrap()).unwrap();
        e.write_value(&(!page.is_empty()).then_some(page)).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn register(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let path: Option<WideString> = d.read_value()?;
        let xml: WideString = d.read_value()?;
        let flags: u32 = d.read_value()?;
        let sddl: Option<WideString> = d.read_value()?;
        assert!(sddl.is_none());
        let logon: u32 = d.read_value()?;
        let count: u32 = d.read_value()?;
        let credentials: Option<Vec<TaskUserCredential>> = d.read_value()?;
        assert_eq!(count as usize, credentials.as_ref().map_or(0, Vec::len));
        if let Some(credentials) = credentials {
            assert_eq!(logon, logon_type::PASSWORD);
            assert_eq!(credentials[0].user.as_ref().unwrap().0, "EXAMPLE\\bob");
            assert_eq!(credentials[0].password.as_ref().unwrap().0, "S3cret!");
            assert_eq!(credentials[0].flags, 0);
        } else {
            assert_eq!(logon, logon_type::INTERACTIVE_TOKEN);
        }
        let mut state = self.state.lock().unwrap();
        let path = path.map_or_else(
            || {
                format!(
                    "\\{{{:08X}-0000-0000-0000-000000000000}}",
                    self.next_run.fetch_add(1, Ordering::Relaxed)
                )
            },
            |p| p.0,
        );
        let key = path.to_lowercase();
        let exists = state.tasks.contains_key(&key);
        let (actual, error, result) = if !xml.0.contains("<Task") {
            let error = TaskXmlErrorInfo {
                line: 1,
                column: 1,
                node: Some(WideString::from("Task")),
                value: Some(WideString::from("tool.exe /password:S3cret!")),
            };
            (None, Some(error), MALFORMED_XML)
        } else if flags & register_flags::VALIDATE_ONLY != 0 {
            // As Windows does: validation goes with no other disposition, and returns no path.
            let alone = flags & register_flags::CREATE_OR_UPDATE == 0;
            (None, None, if alone { hresult::S_OK } else { E_INVALIDARG })
        } else if exists && flags & register_flags::UPDATE == 0 {
            (None, None, hresult::ALREADY_EXISTS)
        } else if (!exists && flags & register_flags::CREATE == 0) || !state.folders.contains_key(&split(&path).0) {
            // Nothing to update, or no folder to create the task in.
            (None, None, hresult::FILE_NOT_FOUND)
        } else {
            let enabled = flags & register_flags::DISABLE == 0;
            let task = state.tasks.entry(key).or_insert_with(|| Task {
                path: path.clone(),
                xml: String::new(),
                enabled,
                last_run: None,
                runs: Vec::new(),
            });
            task.xml = xml.0;
            task.enabled = enabled;
            let result = if task.xml.contains("NoBatchLogon") {
                BATCH_LOGON_PROBLEM
            } else {
                hresult::S_OK
            };
            (Some(WideString(task.path.clone())), None, result)
        };
        e.write_value(&actual).unwrap();
        e.write_value(&error).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn run(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let path: WideString = d.read_value()?;
        let count: u32 = d.read_value()?;
        let args: Option<Vec<RunArgument>> = d.read_value()?;
        let _flags: u32 = d.read_value()?;
        let _session: u32 = d.read_value()?;
        let user: Option<WideString> = d.read_value()?;
        assert!(user.is_none());
        let args: Vec<String> = args
            .unwrap_or_default()
            .into_iter()
            .map(|a| a.argument.map(|a| a.0).unwrap_or_default())
            .collect();
        assert_eq!(args.len(), count as usize);
        let mut state = self.state.lock().unwrap();
        let (guid, result) = match state.tasks.get_mut(&path.0.to_lowercase()) {
            None => (Uuid::default(), hresult::FILE_NOT_FOUND),
            Some(task) if !task.enabled => (Uuid::default(), TASK_DISABLED),
            Some(task) => {
                task.runs.push(args);
                task.last_run = Some((RUN_TIME, 0));
                let n = self.next_run.fetch_add(1, Ordering::Relaxed);
                (Uuid::new(n, 0x7275, 0x6E00, [0x80, 0, 0, 0, 0, 0, 0, 3]), hresult::S_OK)
            }
        };
        e.write_value(&guid).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        match opnum {
            OPNUM_HIGHEST_VERSION => {
                e.write_value(&version::V1_6).unwrap();
                e.write_value(&hresult::S_OK).unwrap();
            }
            OPNUM_ENUM_FOLDERS => self.enumerate(&mut d, &mut e, false)?,
            OPNUM_ENUM_TASKS => self.enumerate(&mut d, &mut e, true)?,
            OPNUM_REGISTER_TASK => self.register(&mut d, &mut e)?,
            OPNUM_RUN => self.run(&mut d, &mut e)?,
            OPNUM_RETRIEVE_TASK => {
                let path: WideString = d.read_value()?;
                let _languages: WideString = d.read_value()?;
                let _count: u32 = d.read_value()?;
                let state = self.state.lock().unwrap();
                match state.tasks.get(&path.0.to_lowercase()) {
                    Some(task) => {
                        e.write_value(&Some(WideString(task.xml.clone()))).unwrap();
                        e.write_value(&hresult::S_OK).unwrap();
                    }
                    None => {
                        e.write_value(&None::<WideString>).unwrap();
                        e.write_value(&hresult::FILE_NOT_FOUND).unwrap();
                    }
                }
            }
            OPNUM_SCHEDULED_RUNTIMES => {
                let path: WideString = d.read_value()?;
                let start: Option<SystemTime> = d.read_value()?;
                let end: Option<SystemTime> = d.read_value()?;
                let flags: u32 = d.read_value()?;
                let requested: u32 = d.read_value()?;
                assert!(flags == 0 && d.remaining().is_empty());
                // The backup runs on three days, the report ran for the last time, the synchronization is for others.
                let (runs, result) = match path.0.to_lowercase().as_str() {
                    "\\backup" => {
                        let due: Vec<SystemTime> = [21, 22, 23]
                            .into_iter()
                            .filter(|day| start.is_none_or(|s| *day >= s.day) && end.is_none_or(|e| *day <= e.day))
                            .map(|day| SystemTime { day, ..RUN_TIME })
                            .collect();
                        let count = due.len().min(requested as usize);
                        let more = if count < due.len() {
                            hresult::S_FALSE
                        } else {
                            hresult::S_OK
                        };
                        (Some(due[..count].to_vec()), more)
                    }
                    "\\report" => (None, hresult::TASK_NO_MORE_RUNS),
                    "\\contoso\\sync" => (None, hresult::E_ACCESSDENIED),
                    path if self.state.lock().unwrap().tasks.contains_key(path) => (None, hresult::TASK_NOT_SCHEDULED),
                    _ => (None, hresult::FILE_NOT_FOUND),
                };
                e.write_value(&u32::try_from(runs.as_ref().map_or(0, Vec::len)).unwrap())
                    .unwrap();
                e.write_value(&runs).unwrap();
                e.write_value(&result).unwrap();
            }
            OPNUM_GET_LAST_RUN_INFO => {
                let path: WideString = d.read_value()?;
                let state = self.state.lock().unwrap();
                let (time, code, result) = match state.tasks.get(&path.0.to_lowercase()) {
                    None => (SystemTime::default(), 0, hresult::FILE_NOT_FOUND),
                    Some(Task { last_run: None, .. }) => (SystemTime::default(), 0, hresult::TASK_HAS_NOT_RUN),
                    Some(Task {
                        last_run: Some((time, code)),
                        ..
                    }) => (*time, *code, hresult::S_OK),
                };
                e.write_value(&time).unwrap();
                e.write_value(&code).unwrap();
                e.write_value(&result).unwrap();
            }
            OPNUM_GET_TASK_INFO => {
                let path: WideString = d.read_value()?;
                let flags: u32 = d.read_value()?;
                assert_eq!(flags, SCH_FLAG_STATE);
                let state = self.state.lock().unwrap();
                let (enabled, task_state, result) = match state.tasks.get(&path.0.to_lowercase()) {
                    None => (0, task_state::UNKNOWN, hresult::FILE_NOT_FOUND),
                    Some(task) if task.enabled => (1, task_state::READY, hresult::S_OK),
                    Some(_) => (0, task_state::DISABLED, hresult::S_OK),
                };
                e.write_value(&enabled).unwrap();
                e.write_value(&task_state).unwrap();
                e.write_value(&result).unwrap();
            }
            OPNUM_ENABLE_TASK => {
                let path: WideString = d.read_value()?;
                let enabled: u32 = d.read_value()?;
                let mut state = self.state.lock().unwrap();
                let result = match state.tasks.get_mut(&path.0.to_lowercase()) {
                    None => hresult::FILE_NOT_FOUND,
                    Some(task) => {
                        task.enabled = enabled != 0;
                        hresult::S_OK
                    }
                };
                e.write_value(&result).unwrap();
            }
            OPNUM_CREATE_FOLDER => {
                let path: WideString = d.read_value()?;
                let sddl: Option<WideString> = d.read_value()?;
                assert!(sddl.is_none());
                let _flags: u32 = d.read_value()?;
                let mut state = self.state.lock().unwrap();
                let key = path.0.to_lowercase();
                let result = if state.folders.contains_key(&key) {
                    hresult::ALREADY_EXISTS
                } else if !state.folders.contains_key(&split(&path.0).0) {
                    hresult::FILE_NOT_FOUND
                } else {
                    state.folders.insert(key, path.0);
                    hresult::S_OK
                };
                e.write_value(&result).unwrap();
            }
            OPNUM_DELETE => {
                let path: WideString = d.read_value()?;
                let _flags: u32 = d.read_value()?;
                let mut state = self.state.lock().unwrap();
                let key = path.0.to_lowercase();
                let result = if state.tasks.remove(&key).is_some() {
                    hresult::S_OK
                } else if !state.folders.contains_key(&key) || key == "\\" {
                    hresult::FILE_NOT_FOUND
                } else if state.children(&key, true, true).is_some_and(|c| !c.is_empty())
                    || state.children(&key, false, true).is_some_and(|c| !c.is_empty())
                {
                    DIR_NOT_EMPTY
                } else {
                    state.folders.remove(&key);
                    hresult::S_OK
                };
                e.write_value(&result).unwrap();
            }
            _ => return Ok(Vec::new()),
        }
        Ok(e.into_inner())
    }
}

impl Service for Scheduler {
    fn interface(&self) -> SyntaxId {
        TASK_SCHEDULER
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        match self.dispatch(call.syntax, opnum, stub) {
            Ok(response) if response.is_empty() => Err(status::NCA_S_OP_RNG_ERROR),
            Ok(response) => Ok(response),
            Err(_) => Err(status::RPC_X_BAD_STUB_DATA),
        }
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

/// `SCHED_S_BATCH_LOGON_PROBLEM`: the task is registered, but may not start.
const BATCH_LOGON_PROBLEM: u32 = 0x0004_131C;

#[tokio::test(flavor = "multi_thread")]
async fn task_scheduler_against_the_test_server() {
    let scheduler = Arc::new(Scheduler::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&scheduler) as Arc<dyn Service>]);
    let server = Server::new(services, config);

    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![TASK_SCHEDULER])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        assert_eq!(
            rpc.context(&TASK_SCHEDULER).unwrap().syntax,
            if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 }
        );
        let tsch = TaskSchedulerClient::new(rpc);
        assert_eq!(tsch.highest_version().await.unwrap(), version::V1_6);

        // Enumerations, two names per page.
        assert_eq!(tsch.folders("\\").await.unwrap(), ["Contoso", "Microsoft"]);
        assert_eq!(tsch.folders("\\microsoft").await.unwrap(), ["Windows"]);
        assert_eq!(tsch.tasks("\\", 0).await.unwrap(), ["Backup", "Cleanup", "Report"]);
        assert_eq!(
            tsch.tasks("\\", TASK_ENUM_HIDDEN).await.unwrap(),
            ["Backup", "Cleanup", "Indexer", "Report"]
        );
        assert!(tsch.tasks("\\Microsoft\\Windows", 0).await.unwrap().is_empty());
        let missing = tsch.tasks("\\Nope", 0).await.unwrap_err();
        assert_eq!(status_of(missing), hresult::FILE_NOT_FOUND);

        // When tasks are due.
        let on = |day| SystemTime { day, ..RUN_TIME };
        assert_eq!(
            tsch.scheduled_runs("\\Backup", None, None, 2).await.unwrap(),
            [on(21), on(22)]
        );
        assert_eq!(
            tsch.scheduled_runs("\\Backup", Some(on(22)), Some(on(22)), 9)
                .await
                .unwrap(),
            [on(22)]
        );
        assert_eq!(tsch.next_run("\\Backup", on(23)).await.unwrap(), Some(on(23)));
        assert_eq!(tsch.next_run("\\Report", on(1)).await.unwrap(), None);
        assert_eq!(tsch.next_run("\\Cleanup", on(1)).await.unwrap(), None);
        let missing = tsch.next_run("\\Nope", on(1)).await.unwrap_err();
        assert_eq!(status_of(missing), hresult::FILE_NOT_FOUND);

        // All of them, but for one that the server refuses.
        let (all, failures) = tsch.all_tasks("\\", TASK_ENUM_HIDDEN, on(22)).await.unwrap();
        let paths: Vec<&str> = all.iter().map(|t| t.path.as_str()).collect();
        assert_eq!(paths, ["\\Backup", "\\Cleanup", "\\Indexer", "\\Report"]);
        assert_eq!((all[0].next_run, all[0].state), (Some(on(22)), task_state::READY));
        assert_eq!(all[0].last_run.unwrap().time, RUN_TIME);
        assert!(all[1].enabled && all[1].last_run.is_none() && all[1].xml.contains("cleanmgr.exe"));
        let [failure] = failures.try_into().unwrap();
        assert_eq!(failure.path, "\\Contoso\\Sync");
        assert_eq!(status_of(failure.error), hresult::E_ACCESSDENIED);
        assert!(tsch.all_tasks("\\Contoso", 0, on(1)).await.unwrap().0.is_empty());

        // A server that never moves on: the client asked for ever, and kept every page.
        scheduler.stuck.store(true, Ordering::SeqCst);
        let stuck = tokio::time::timeout(std::time::Duration::from_secs(10), tsch.tasks("\\", 0)).await;
        scheduler.stuck.store(false, Ordering::SeqCst);
        assert_eq!(
            status_of(stuck.expect("the enumeration ends").unwrap_err()),
            hresult::S_FALSE
        );

        // Validated only: the server returns no path, which was reported as a failure.
        let validated = tsch
            .register_task(
                Some("\\Checked"),
                "<Task/>",
                register_flags::VALIDATE_ONLY,
                logon_type::INTERACTIVE_TOKEN,
            )
            .await;
        assert_eq!(validated.unwrap(), "\\Checked");
        assert!(tsch.task_xml("\\Checked").await.is_err());

        // Registered, with a reservation: it was reported as a failure.
        let registered = tsch
            .register_task(
                Some("\\NoBatch"),
                "<Task>NoBatchLogon</Task>",
                register_flags::CREATE,
                logon_type::INTERACTIVE_TOKEN,
            )
            .await;
        assert_eq!(registered.unwrap(), "\\NoBatch");
        tsch.delete("\\NoBatch").await.unwrap();

        // With the password of an account: only sealed.
        let credentials = TaskCredentials {
            user: "EXAMPLE\\bob",
            password: "S3cret!",
        };
        assert!(!format!("{credentials:?}").contains("S3cret"));
        let registered = tsch
            .register_task_with_credentials(
                Some("\\AsBob"),
                "<Task/>",
                register_flags::CREATE,
                logon_type::PASSWORD,
                credentials,
            )
            .await;
        assert_eq!(registered.unwrap(), "\\AsBob");
        tsch.delete("\\AsBob").await.unwrap();
        let plain = Binder::new(BindConfig::new(vec![TASK_SCHEDULER]).with_ndr64(ndr64)).unwrap();
        let plain = TaskSchedulerClient::new(RpcClient::bind(server.connect_in_memory(), plain).await.unwrap());
        let refused = plain
            .register_task_with_credentials(
                Some("\\AsBob"),
                "<Task/>",
                register_flags::CREATE,
                logon_type::PASSWORD,
                credentials,
            )
            .await;
        assert!(matches!(refused, Err(Error::Protocol(_))), "{refused:?}");
        assert!(tsch.task_xml("\\AsBob").await.is_err());

        // Reads.
        assert!(tsch.task_xml("\\backup").await.unwrap().contains("backup.exe"));
        let last = tsch.last_run("\\Report").await.unwrap().unwrap();
        assert_eq!((last.time, last.return_code), (RUN_TIME, 0x8007_0002));
        assert_eq!(tsch.last_run("\\Cleanup").await.unwrap(), None);
        assert_eq!(tsch.task_info("\\Cleanup").await.unwrap(), (true, task_state::READY));
        let missing = tsch.task_xml("\\Nope").await.unwrap_err();
        assert_eq!(status_of(missing), hresult::FILE_NOT_FOUND);

        // A folder and a task in it.
        let folder = if ndr64 { "\\Iron64" } else { "\\Iron20" };
        tsch.create_folder(folder).await.unwrap();
        let twice = tsch.create_folder(folder).await.unwrap_err();
        assert_eq!(status_of(twice), hresult::ALREADY_EXISTS);
        let orphan = tsch.create_folder("\\Nope\\Deeper").await.unwrap_err();
        assert_eq!(status_of(orphan), hresult::FILE_NOT_FOUND);
        let path = format!("{folder}\\Job");
        let xml = task_xml("C:\\iron\\job.exe", false);
        let actual = tsch
            .register_task(Some(&path), &xml, register_flags::CREATE, logon_type::INTERACTIVE_TOKEN)
            .await
            .unwrap();
        assert_eq!(actual, path);
        let exists = tsch
            .register_task(Some(&path), &xml, register_flags::CREATE, logon_type::INTERACTIVE_TOKEN)
            .await
            .unwrap_err();
        assert_eq!(status_of(exists), hresult::ALREADY_EXISTS);
        let malformed = tsch
            .register_task(
                Some(&path),
                "<NotATask/>",
                register_flags::CREATE_OR_UPDATE,
                logon_type::INTERACTIVE_TOKEN,
            )
            .await
            .unwrap_err();
        match malformed {
            Error::Protocol(message) => {
                assert!(message.contains("line 1 column 1"), "{message}");
                // A command line may hold a secret.
                assert!(!message.contains("S3cret!"), "{message}");
            }
            other => panic!("malformed XML: {other:?}"),
        }
        let updated = task_xml("C:\\iron\\job2.exe", false);
        tsch.register_task(
            Some(&path),
            &updated,
            register_flags::UPDATE,
            logon_type::INTERACTIVE_TOKEN,
        )
        .await
        .unwrap();
        assert!(tsch.task_xml(&path).await.unwrap().contains("job2.exe"));

        // The same as a definition, changed and registered again.
        let mut definition = tsch.task_definition(&path).await.unwrap();
        assert_eq!(definition.settings.hidden, Some(false));
        match &mut definition.actions[0].kind {
            ActionKind::Exec(exec) => {
                assert_eq!(exec.command.as_deref(), Some("C:\\iron\\job2.exe"));
                exec.arguments = Some("/a <b>".to_owned());
            }
            other => panic!("{other:?}"),
        }
        definition.triggers.push(TaskTrigger {
            start_boundary: Some(TaskDateTime::new(2099, 1, 2, 3, 4, 5)),
            ..TaskTrigger::new(TriggerKind::Time(TimeTrigger::default()))
        });
        let registered = tsch
            .register_task_definition(
                Some(&path),
                &definition,
                register_flags::UPDATE,
                logon_type::INTERACTIVE_TOKEN,
            )
            .await;
        assert_eq!(registered.unwrap(), path);
        let read = tsch.task_definition(&path).await.unwrap();
        assert_eq!(read.actions[0].kind, definition.actions[0].kind);
        assert_eq!(read.triggers[0].kind, definition.triggers[0].kind);
        assert_eq!(read.triggers[0].start_boundary, definition.triggers[0].start_boundary);
        // One that XML cannot hold does not reach the server.
        definition.registration_info.author = Some("\0".to_owned());
        let refused = tsch
            .register_task_definition(Some(&path), &definition, register_flags::UPDATE, logon_type::NONE)
            .await;
        assert!(matches!(refused, Err(Error::Encode(_))));
        assert!(matches!(
            tsch.task_definition("\\Nope").await,
            Err(Error::Status { .. })
        ));

        // Without a path, the server names the task.
        let named = tsch
            .register_task(None, &xml, register_flags::CREATE, logon_type::INTERACTIVE_TOKEN)
            .await
            .unwrap();
        assert!(named.starts_with("\\{"), "{named}");
        tsch.delete(&named).await.unwrap();

        // Runs.
        let first = tsch.run(&path, &["--once", "--quiet"], 0).await.unwrap();
        let second = tsch.run(&path, &[], 0).await.unwrap();
        assert_ne!(first, second);
        {
            let state = scheduler.state.lock().unwrap();
            let runs = &state.tasks[&path.to_lowercase()].runs;
            assert_eq!(runs, &[vec!["--once".to_owned(), "--quiet".to_owned()], Vec::new()]);
        }
        let last = tsch.last_run(&path).await.unwrap().unwrap();
        assert_eq!((last.time, last.return_code), (RUN_TIME, 0));

        // Disabled tasks do not run.
        tsch.enable(&path, false).await.unwrap();
        assert_eq!(tsch.task_info(&path).await.unwrap(), (false, task_state::DISABLED));
        assert_eq!(status_of(tsch.run(&path, &[], 0).await.unwrap_err()), TASK_DISABLED);
        tsch.enable(&path, true).await.unwrap();
        assert_eq!(tsch.task_info(&path).await.unwrap(), (true, task_state::READY));

        // A folder with a task stays; empty, it goes.
        assert_eq!(status_of(tsch.delete(folder).await.unwrap_err()), DIR_NOT_EMPTY);
        tsch.delete(&path).await.unwrap();
        assert_eq!(
            status_of(tsch.delete(&path).await.unwrap_err()),
            hresult::FILE_NOT_FOUND
        );
        tsch.delete(folder).await.unwrap();
        assert_eq!(tsch.folders("\\").await.unwrap(), ["Contoso", "Microsoft"]);
        tsch.into_rpc().close().await.unwrap();
    }
    assert_eq!(scheduler.state.lock().unwrap().tasks.len(), 5);
}
