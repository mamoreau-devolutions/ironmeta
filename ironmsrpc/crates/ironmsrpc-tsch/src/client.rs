//! The `ITaskSchedulerService` calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::{EncodeResult, Uuid};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport, check_entries};

use crate::definition::TaskDefinition;
use crate::stubs::{
    EnumResponse, OPNUM_CREATE_FOLDER, OPNUM_DELETE, OPNUM_ENABLE_TASK, OPNUM_ENUM_FOLDERS, OPNUM_ENUM_TASKS,
    OPNUM_GET_LAST_RUN_INFO, OPNUM_GET_TASK_INFO, OPNUM_HIGHEST_VERSION, OPNUM_REGISTER_TASK, OPNUM_RETRIEVE_TASK,
    OPNUM_RUN, OPNUM_SCHEDULED_RUNTIMES, SystemTime, TASK_SCHEDULER, TaskCredentials, create_folder_stub, delete_stub,
    dword_response, empty_stub, enable_task_stub, enum_stub, get_last_run_info_response, get_last_run_info_stub,
    get_task_info_response, get_task_info_stub, hresult, hresult_response, register_task_response, register_task_stub,
    retrieve_task_response, retrieve_task_stub, run_response, run_stub, scheduled_runtimes_response,
    scheduled_runtimes_stub,
};

/// How many names an enumeration asks for at once.
const REQUESTED: u32 = 256;

/// The deepest folder of a tree. A path of Windows has no room for as many.
const MAX_DEPTH: u32 = 128;

/// The path of a task or folder in another. Each name is one level: with others, the server could lead a walk in circles.
fn path_of(folder: &str, name: &str) -> Result<String> {
    if name.is_empty() || name.contains('\\') {
        return Err(Error::Protocol(String::from("a task or a folder with an invalid name")));
    }
    Ok(format!(r"{folder}\{name}"))
}

/// The last run of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastRun {
    /// In the local time of the server.
    pub time: SystemTime,
    /// The exit code of the task's last run.
    pub return_code: u32,
}

/// A task with what the server knows of it, from [`TaskSchedulerClient::all_tasks`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskOverview {
    pub path: String,
    /// The definition, for [`TaskDefinition::parse`] or [`TaskDefinition::parse_lenient`].
    pub xml: String,
    pub enabled: bool,
    /// A [`task_state`](crate::task_state).
    pub state: u32,
    /// `None` for a task that no time starts, or not any more.
    pub next_run: Option<SystemTime>,
    /// `None` for a task that never ran.
    pub last_run: Option<LastRun>,
}

/// A task or a folder that the server did not show, from [`TaskSchedulerClient::all_tasks`].
#[derive(Debug)]
pub struct TaskFailure {
    pub path: String,
    pub error: Error,
}

/// A task scheduler client on a connection bound to [`TASK_SCHEDULER`].
#[derive(Debug)]
pub struct TaskSchedulerClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == hresult::S_OK {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

/// The value of a call about `path`, or its refusal by the server, which goes to `failures`.
fn tolerate<V>(path: &str, result: Result<V>, failures: &mut Vec<TaskFailure>) -> Result<Option<V>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error @ (Error::Status { .. } | Error::Fault { .. })) => {
            failures.push(TaskFailure {
                path: path.to_owned(),
                error,
            });
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

impl<T: Transport> TaskSchedulerClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&TASK_SCHEDULER)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&TASK_SCHEDULER, opnum, None, &stub).await?))
    }

    /// `SchRpcHighestVersion`: a [`version`](crate::version).
    pub async fn highest_version(&self) -> Result<u32> {
        let (syntax, stub) = self.call(OPNUM_HIGHEST_VERSION, empty_stub).await?;
        let (version, status) = dword_response(syntax, &stub)?;
        check("SchRpcHighestVersion", status)?;
        Ok(version)
    }

    async fn enumerate(&self, operation: &'static str, opnum: u16, path: &str, flags: u32) -> Result<Vec<String>> {
        let mut names = Vec::new();
        let mut start = 0;
        loop {
            let (syntax, stub) = self
                .call(opnum, |s| enum_stub(s, path, flags, start, REQUESTED))
                .await?;
            let response = EnumResponse::from_stub(syntax, &stub)?;
            // A server that repeats a page would be asked for ever.
            let progressed = !response.names.is_empty() && response.start_index != start;
            names.extend(response.names);
            check_entries(operation, names.len())?;
            match response.hresult {
                hresult::S_OK => return Ok(names),
                hresult::S_FALSE if progressed => start = response.start_index,
                status => return Err(Error::Status { operation, status }),
            }
        }
    }

    /// `SchRpcEnumFolders`: the names of the folders in the folder `path` (`\` is the root).
    pub async fn folders(&self, path: &str) -> Result<Vec<String>> {
        self.enumerate("SchRpcEnumFolders", OPNUM_ENUM_FOLDERS, path, 0).await
    }

    /// `SchRpcEnumTasks`: the names of the tasks in the folder `path`, with
    /// [`TASK_ENUM_HIDDEN`](crate::TASK_ENUM_HIDDEN) for hidden ones too.
    pub async fn tasks(&self, path: &str, flags: u32) -> Result<Vec<String>> {
        self.enumerate("SchRpcEnumTasks", OPNUM_ENUM_TASKS, path, flags).await
    }

    /// `SchRpcRetrieveTask`: the XML definition of the task at `path`.
    pub async fn task_xml(&self, path: &str) -> Result<String> {
        let (syntax, stub) = self.call(OPNUM_RETRIEVE_TASK, |s| retrieve_task_stub(s, path)).await?;
        let (xml, status) = retrieve_task_response(syntax, &stub)?;
        check("SchRpcRetrieveTask", status)?;
        xml.ok_or_else(|| Error::Protocol(String::from("SchRpcRetrieveTask returned nothing")))
    }

    /// `SchRpcRetrieveTask`: the definition of the task at `path`. One with an invalid value is an error:
    /// [`TaskDefinition::parse_lenient`] reads the [`task_xml`](Self::task_xml) of such a task.
    pub async fn task_definition(&self, path: &str) -> Result<TaskDefinition> {
        Ok(TaskDefinition::parse(&self.task_xml(path).await?)?)
    }

    /// `SchRpcGetLastRunInfo`: `None` for a task that never ran.
    pub async fn last_run(&self, path: &str) -> Result<Option<LastRun>> {
        let (syntax, stub) = self
            .call(OPNUM_GET_LAST_RUN_INFO, |s| get_last_run_info_stub(s, path))
            .await?;
        let (time, return_code, status) = get_last_run_info_response(syntax, &stub)?;
        if status == hresult::TASK_HAS_NOT_RUN {
            return Ok(None);
        }
        check("SchRpcGetLastRunInfo", status)?;
        Ok(Some(LastRun { time, return_code }))
    }

    /// `SchRpcScheduledRuntimes`: when the task at `path` is due, the first `maximum` times from `start` to `end`, or
    /// from the first and to the last without them. In the local time of the server, like them. Empty for a task that no
    /// time starts.
    pub async fn scheduled_runs(
        &self,
        path: &str,
        start: Option<SystemTime>,
        end: Option<SystemTime>,
        maximum: u32,
    ) -> Result<Vec<SystemTime>> {
        let (syntax, stub) = self
            .call(OPNUM_SCHEDULED_RUNTIMES, |s| {
                scheduled_runtimes_stub(s, path, start, end, maximum)
            })
            .await?;
        let (runs, status) = scheduled_runtimes_response(syntax, &stub)?;
        match status {
            // There may be more than `maximum`.
            hresult::S_FALSE => Ok(runs),
            hresult::TASK_NO_MORE_RUNS | hresult::TASK_NOT_SCHEDULED => Ok(Vec::new()),
            status => check("SchRpcScheduledRuntimes", status).map(|()| runs),
        }
    }

    /// The next time that the task at `path` is due after `now`, which is in the local time of the server.
    pub async fn next_run(&self, path: &str, now: SystemTime) -> Result<Option<SystemTime>> {
        Ok(self.scheduled_runs(path, Some(now), None, 1).await?.first().copied())
    }

    /// The paths of all the tasks in the folder `path` (`\` is the root) and the folders under it. The `flags` are those of
    /// [`tasks`](Self::tasks).
    ///
    /// A folder that the caller may not read, or that was deleted meanwhile, is a failure in the second list; only one that
    /// ends the connection is an error.
    pub async fn all_paths(&self, path: &str, flags: u32) -> Result<(Vec<String>, Vec<TaskFailure>)> {
        let (mut paths, mut failures) = (Vec::new(), Vec::new());
        let mut folders = vec![(path.to_owned(), 0)];
        let mut count = 0;
        while let Some((folder, depth)) = folders.pop() {
            let prefix = folder.trim_end_matches('\\');
            let names = tolerate(&folder, self.folders(&folder).await, &mut failures)?.unwrap_or_default();
            if depth == MAX_DEPTH && !names.is_empty() {
                return Err(Error::Protocol(format!("folders more than {MAX_DEPTH} deep")));
            }
            count += names.len();
            for name in names.iter().rev() {
                folders.push((path_of(prefix, name)?, depth + 1));
            }
            let names = tolerate(&folder, self.tasks(&folder, flags).await, &mut failures)?.unwrap_or_default();
            count += names.len();
            check_entries("the tree of folders", count)?;
            for name in names {
                paths.push(path_of(prefix, &name)?);
            }
        }
        Ok((paths, failures))
    }

    /// The tasks of [`all_paths`](Self::all_paths) with their definition, status and next run after `now`: see
    /// [`next_run`](Self::next_run).
    ///
    /// Several calls for each task. A task that the caller may not read is a failure in the second list too.
    pub async fn all_tasks(
        &self,
        path: &str,
        flags: u32,
        now: SystemTime,
    ) -> Result<(Vec<TaskOverview>, Vec<TaskFailure>)> {
        let (paths, mut failures) = self.all_paths(path, flags).await?;
        let mut tasks = Vec::with_capacity(paths.len());
        for path in paths {
            let task = self.overview(&path, now).await;
            tasks.extend(tolerate(&path, task, &mut failures)?);
        }
        Ok((tasks, failures))
    }

    async fn overview(&self, path: &str, now: SystemTime) -> Result<TaskOverview> {
        let xml = self.task_xml(path).await?;
        let (enabled, state) = self.task_info(path).await?;
        Ok(TaskOverview {
            next_run: self.next_run(path, now).await?,
            last_run: self.last_run(path).await?,
            path: path.to_owned(),
            xml,
            enabled,
            state,
        })
    }

    /// `SchRpcRegisterTask`: registers (or, with [`register_flags::UPDATE`](crate::register_flags::UPDATE),
    /// updates) the task `xml` at `path` (the server picks a name when `None`), running as the XML's principal
    /// with a [`logon_type`](crate::logon_type); the task's path. An invalid XML gives an
    /// [`Error::Protocol`] naming where. A task registered with a reservation (some triggers failed, or its user
    /// lacks the right to log on as a batch job) is registered: its path is returned.
    pub async fn register_task(&self, path: Option<&str>, xml: &str, flags: u32, logon_type: u32) -> Result<String> {
        self.register(path, xml, flags, logon_type, None).await
    }

    /// `SchRpcRegisterTask` of a task that runs as an account with its password, which the server stores: see
    /// [`register_task`](Self::register_task). The `logon_type` is [`PASSWORD`](crate::logon_type::PASSWORD) or
    /// [`INTERACTIVE_TOKEN_OR_PASSWORD`](crate::logon_type::INTERACTIVE_TOKEN_OR_PASSWORD).
    ///
    /// The protocol does not encrypt the password: without packet privacy, this fails and sends nothing.
    pub async fn register_task_with_credentials(
        &self,
        path: Option<&str>,
        xml: &str,
        flags: u32,
        logon_type: u32,
        credentials: TaskCredentials<'_>,
    ) -> Result<String> {
        if self.rpc.association().auth_level() != AuthLevel::PKT_PRIVACY {
            return Err(Error::Protocol(
                "the password of a task is only sent with packet privacy".into(),
            ));
        }
        if credentials.user.contains('\0') || credentials.password.contains('\0') {
            return Err(Error::Protocol(
                "the user or the password of a task has a NUL, where the server would cut it".into(),
            ));
        }
        self.register(path, xml, flags, logon_type, Some(credentials)).await
    }

    async fn register(
        &self,
        path: Option<&str>,
        xml: &str,
        flags: u32,
        logon_type: u32,
        credentials: Option<TaskCredentials<'_>>,
    ) -> Result<String> {
        let (syntax, stub) = self
            .call(OPNUM_REGISTER_TASK, |s| {
                register_task_stub(s, path, xml, flags, logon_type, credentials)
            })
            .await?;
        let (actual_path, xml_error, status) = register_task_response(syntax, &stub)?;
        // SCHED_S_SOME_TRIGGERS_FAILED and SCHED_S_BATCH_LOGON_PROBLEM are successes ([MS-TSCH] 2.3.14).
        let failed = status & 0x8000_0000 != 0;
        if let (Some(e), true) = (xml_error, failed) {
            // Without the value: a command line may hold a secret.
            return Err(Error::Protocol(format!(
                "SchRpcRegisterTask: {status:#010x} at line {} column {} ({:?})",
                e.line,
                e.column,
                e.node.map(|n| n.0)
            )));
        }
        if failed {
            check("SchRpcRegisterTask", status)?;
        }
        // Only validated, the task has no path yet: the server may return none ([MS-TSCH] 3.2.5.4.2).
        if actual_path.is_none() && flags & crate::register_flags::VALIDATE_ONLY != 0 {
            return Ok(path.unwrap_or_default().to_owned());
        }
        actual_path.ok_or_else(|| Error::Protocol(String::from("SchRpcRegisterTask returned no path")))
    }

    /// `SchRpcRegisterTask` with a definition: see [`register_task`](Self::register_task), which takes its XML.
    pub async fn register_task_definition(
        &self,
        path: Option<&str>,
        definition: &TaskDefinition,
        flags: u32,
        logon_type: u32,
    ) -> Result<String> {
        self.register_task(path, &definition.to_xml()?, flags, logon_type).await
    }

    /// `SchRpcRun`: starts the task at `path` now, with `args` for `$(Arg0)`...; the instance's GUID.
    pub async fn run(&self, path: &str, args: &[&str], flags: u32) -> Result<Uuid> {
        let (syntax, stub) = self.call(OPNUM_RUN, |s| run_stub(s, path, args, flags, 0)).await?;
        let (guid, status) = run_response(syntax, &stub)?;
        check("SchRpcRun", status)?;
        Ok(guid)
    }

    /// `SchRpcDelete`: deletes the task or the empty folder at `path`.
    pub async fn delete(&self, path: &str) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_DELETE, |s| delete_stub(s, path)).await?;
        check("SchRpcDelete", hresult_response(syntax, &stub)?)
    }

    /// `SchRpcCreateFolder`: a folder at `path` with its parent's security; remove it with
    /// [`delete`](Self::delete) once empty.
    pub async fn create_folder(&self, path: &str) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CREATE_FOLDER, |s| create_folder_stub(s, path)).await?;
        check("SchRpcCreateFolder", hresult_response(syntax, &stub)?)
    }

    /// `SchRpcGetTaskInfo`: whether the task is enabled, and its [`task_state`](crate::task_state).
    pub async fn task_info(&self, path: &str) -> Result<(bool, u32)> {
        let (syntax, stub) = self.call(OPNUM_GET_TASK_INFO, |s| get_task_info_stub(s, path)).await?;
        let (enabled, state, status) = get_task_info_response(syntax, &stub)?;
        check("SchRpcGetTaskInfo", status)?;
        Ok((enabled != 0, state))
    }

    /// `SchRpcEnableTask`: enables or disables a task.
    pub async fn enable(&self, path: &str, enabled: bool) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_ENABLE_TASK, |s| enable_task_stub(s, path, enabled))
            .await?;
        check("SchRpcEnableTask", hresult_response(syntax, &stub)?)
    }
}
