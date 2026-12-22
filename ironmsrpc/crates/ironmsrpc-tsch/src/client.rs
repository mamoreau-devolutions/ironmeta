//! The `ITaskSchedulerService` calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::{EncodeResult, Uuid};
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_pdu::AuthLevel;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::definition::TaskDefinition;
use crate::stubs::{
    EnumResponse, OPNUM_CREATE_FOLDER, OPNUM_DELETE, OPNUM_ENABLE_TASK, OPNUM_ENUM_FOLDERS, OPNUM_ENUM_TASKS,
    OPNUM_GET_LAST_RUN_INFO, OPNUM_GET_TASK_INFO, OPNUM_HIGHEST_VERSION, OPNUM_REGISTER_TASK, OPNUM_RETRIEVE_TASK,
    OPNUM_RUN, SystemTime, TASK_SCHEDULER, TaskCredentials, create_folder_stub, delete_stub, dword_response,
    empty_stub, enable_task_stub, enum_stub, get_last_run_info_response, get_last_run_info_stub,
    get_task_info_response, get_task_info_stub, hresult, hresult_response, register_task_response, register_task_stub,
    retrieve_task_response, retrieve_task_stub, run_response, run_stub,
};

/// How many names an enumeration asks for at once.
const REQUESTED: u32 = 256;

/// The last run of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastRun {
    /// In the local time of the server.
    pub time: SystemTime,
    /// The exit code of the task's last run.
    pub return_code: u32,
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
            return Err(Error::Protocol(format!(
                "SchRpcRegisterTask: {status:#010x} at line {} column {} ({:?} = {:?})",
                e.line,
                e.column,
                e.node.map(|n| n.0),
                e.value.map(|v| v.0)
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
