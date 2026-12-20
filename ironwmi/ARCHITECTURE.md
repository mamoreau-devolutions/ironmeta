# Architecture

ironwmi follows the layering of [IronRDP]: protocol code knows nothing about sockets or async runtimes, and
the runtime-specific code is a thin driver. Nothing is implemented yet; this is the planned layering.

```text
ironwmi (meta) ──► ironwmi-tokio ──► ironwmi-connector ──► ironwmi-pdu ──► ironwmi-wmio ──► ironwmi-core
                         │                                       │
                         ├──► ironmsrpc-tokio (DCOM)             └──► ironmsrpc-ndr
                         └──► ironposh-winrm (WS-Management)
```

- `ironwmi-core`: `ReadCursor` / `WriteBuf`, the encode and decode traits and their errors.
- `ironwmi-wmio`: the [MS-WMIO] encoding: class and instance parts, heaps, qualifier sets, CIM values.
- `ironwmi-pdu`: the [MS-WMI] interface methods, with their NDR stubs on `ironmsrpc-ndr`.
- `ironwmi-connector`: a sans-I/O state machine: activation of `WbemLevel1Login`, `NTLMLogin`, calls on
  `IWbemServices`, enumerator paging, call results.
- `ironwmi-tokio`: the DCOM transport through ironmsrpc and the WS-Management transport through ironposh.

Open question: [MS-DCOM] (object activation, OXID resolution, `IRemUnknown`, ORPC headers) sits between
MS-RPC and the WMI interfaces. Other DCOM interfaces need it too, so it likely belongs in ironmsrpc rather than
here.

[IronRDP]: https://github.com/Devolutions/IronRDP
[MS-WMIO]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmio/
[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
