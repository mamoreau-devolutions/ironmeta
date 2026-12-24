# ironwmi-connector

The sans-I/O WMI client sequence over DCOM ([MS-WMI]): the stubs to send and the handling of the responses,
for a driver that owns the DCOM objects (`ironwmi-tokio` with `ironmsrpc-tokio`).

1. Activate `CLSID_WbemLevel1Login` for `IWbemLevel1Login` (DCOM activation, done by the driver).
2. `Login`: `NTLMLogin` to a namespace → the `IWbemServices` reference.
3. `Query`: `ExecQuery` (semisynchronous, forward-only) → the `IEnumWbemClassObject` reference.
4. `QueryEnumeration`: pages of `IEnumWbemClassObject::Next` until `WBEM_S_FALSE`, each object decoded with
   `ironwmi-wmio`.

`SmartEnumeration` pages `IWbemWCOSmartEnum::Next` instead of step 4 when the enumerator offers
`IWbemFetchSmartEnum`.

`Jobs` and `HyperV` are the calls for methods that give a job and for virtual machines, over any `RowClient`: the clients of
`ironwmi-tokio`, over DCOM and WinRM, and of `ironwmi-async`. `ServerOverview`, `Features`, `Storage` and `Shares` are those for
what Server Manager does, `DfsNamespaces` and `Replication` those for DFS, `FileResources` those for quotas, file screens
and storage reports. `Row` is an object as every client gives it.

Object calls, each a request builder and a response parser: `GetObject` (a class or an instance by path),
`ExecMethod` (input parameters → output parameters), `PutInstance`, `DeleteInstance`, `PutClass`,
`DeleteClass`, `OpenNamespace`, `ClassEnum` (`CreateClassEnum`), `NotificationQuery`
(`ExecNotificationQuery`, events read with a `QueryEnumeration` and a timeout), and `InstanceEnum`
(`CreateInstanceEnum`, read with a `QueryEnumeration`).

`semisync()` makes `GetObject`, `ExecMethod`, `PutInstance`, `DeleteInstance` or `OpenNamespace`
semisynchronous: its `call_result` parser returns the `IWbemCallResult`, and `CallResult` reads the outcome
(`Poll::Pending` on `WBEM_S_TIMEDOUT`; `services_response` for `GetResultServices`). A semisynchronous
`OpenNamespace` sends a NULL `ppWorkingNamespace`, which Windows requires.

Each call step has a `context: Option<WbemContext>` field, sent as `pCtx`.

`RefresherState` is the client side of a refresher: the requests that add objects and enumerations, the
entries with the class of their template and whether the server refreshes them, the decoding of
`RemoteRefresh`, `StopRefreshing`, and `GetRemoteRefresher` / `ReconnectRemoteRefresher` after a lost
connection.

Failure HRESULTs become `Error::Wbem` with their `WBEMSTATUS` name.

This crate performs no I/O.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
