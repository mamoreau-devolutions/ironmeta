# ironmsrpc-tsch

`ITaskSchedulerService`, the Task Scheduler Service Remoting Protocol's current interface ([MS-TSCH]), on top of
IronMSRPC: `SchRpcHighestVersion`, `SchRpcEnumFolders`, `SchRpcEnumTasks`, `SchRpcRetrieveTask` (the task's
XML), `SchRpcGetLastRunInfo`, `SchRpcGetTaskInfo` (enabled and state; its `SCH_FLAG_STATE` is 0x10000000), and
to change tasks `SchRpcRegisterTask` (from XML, without stored credentials), `SchRpcEnableTask`, `SchRpcRun`,
`SchRpcCreateFolder` and `SchRpcDelete`.

The stubs are sans-I/O functions of the transfer syntax (NDR20 or NDR64); with the `tokio` feature (on by
default), `TaskSchedulerClient` makes the calls on an `ironmsrpc-tokio` connection: the `\PIPE\atsvc` named pipe
(where Windows also serves the interface) or TCP through the endpoint mapper. Windows wants an authenticated
binding (`sspi_binder`), even over the pipe.

```rust,ignore
let tasks = TaskSchedulerClient::new(RpcClient::connect_pipe(&ipc, PIPE, sspi_binder(BindConfig::new(vec![TASK_SCHEDULER]), &credentials, "host/server")?).await?);
for name in tasks.tasks(r"\Microsoft\Windows\Defrag", TASK_ENUM_HIDDEN).await? {
    println!("{}", tasks.task_xml(&format!(r"\Microsoft\Windows\Defrag\{name}")).await?);
}
```

[MS-TSCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/
