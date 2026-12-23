# ironmsrpc-tsch

`ITaskSchedulerService`, the Task Scheduler Service Remoting Protocol's current interface ([MS-TSCH]), on top of
IronMSRPC: `SchRpcHighestVersion`, `SchRpcEnumFolders`, `SchRpcEnumTasks`, `SchRpcRetrieveTask` (the task's
XML), `SchRpcGetLastRunInfo`, `SchRpcGetTaskInfo` (enabled and state; its `SCH_FLAG_STATE` is 0x10000000), and
to change tasks `SchRpcRegisterTask` (from XML, with the password of an account or without), `SchRpcEnableTask`, `SchRpcRun`,
`SchRpcCreateFolder` and `SchRpcDelete`.

`SchRpcScheduledRuntimes` gives the runs that Windows has planned (`next_run`, `scheduled_runs`), and `all_tasks` reads
all the tasks of a folder and the folders in it in one call, with their definitions, states, last and next runs. What the
server refuses to a caller is in a list of its own, and the rest is read.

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

`TaskDefinition` is the typed form of a task's XML: its registration information, triggers, principals, settings and
actions. `parse` and `to_xml` need no connection; `task_definition` and `register_task_definition` of the client read
and register one. What the model does not know (other elements, attributes, comments, their order) stays in the `xml`
fields and is written back.

```rust,ignore
let mut task = tasks.task_definition(r"\Contoso\Backup").await?;
for trigger in &task.triggers {
    match &trigger.kind {
        TriggerKind::Time(_) => println!("once, at {:?}", trigger.start_boundary),
        TriggerKind::Calendar(calendar) => println!("{:?}", calendar.schedule),
        other => println!("{other:?}"),
    }
}
task.settings.enabled = Some(false);
tasks.register_task_definition(Some(r"\Contoso\Backup"), &task, register_flags::UPDATE, logon_type::NONE).await?;
```

A date without an offset is in the local time of the server. `parse` refuses a task with an invalid value;
`parse_lenient` reads the rest of it and returns the errors.

[MS-TSCH]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tsch/
