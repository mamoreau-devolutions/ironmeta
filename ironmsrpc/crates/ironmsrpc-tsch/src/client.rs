//! The read-only `ITaskSchedulerService` calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::stubs::{
    EnumResponse, OPNUM_ENUM_FOLDERS, OPNUM_ENUM_TASKS, OPNUM_GET_LAST_RUN_INFO, OPNUM_HIGHEST_VERSION,
    OPNUM_RETRIEVE_TASK, SystemTime, TASK_SCHEDULER, dword_response, empty_stub, enum_stub, get_last_run_info_response,
    get_last_run_info_stub, hresult, retrieve_task_response, retrieve_task_stub,
};

/// How many names an enumeration asks for at once.
const REQUESTED: u32 = 256;

/// The last run of a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LastRun {
    /// UTC.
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
            let progressed = !response.names.is_empty();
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
}
