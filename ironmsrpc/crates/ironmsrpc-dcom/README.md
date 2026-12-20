# ironmsrpc-dcom

The Distributed Component Object Model ([MS-DCOM]) on top of MS-RPC, sans-I/O: the stubs of the DCOM calls,
ready for an `ironmsrpc-connector` association.

- Types: `ORPCTHIS` / `ORPCTHAT` and their extensions, `MInterfacePointer`, `STDOBJREF`, `REMQIRESULT`,
  `REMINTERFACEREF`, `COMVERSION`, and the well-known CLSIDs and IIDs.
- `ObjRef`: the four `OBJREF` formats (standard, handler, custom, extended) and `DualStringArray` with its
  string and security bindings.
- `serialization`: NDR type serialization version 1 ([MS-RPCE] 2.2.6).
- `activation`: the activation properties BLOB, `IRemoteSCMActivator::RemoteCreateInstance` and
  `RemoteGetClassObject`, `IActivation::RemoteActivation` for servers older than COM 5.6, and the activation result (OXID, exporter bindings, `IRemUnknown` IPID, object
  references).
- `exporter`: `IObjectExporter` (`ServerAlive2`, `ResolveOxid2`, `SimplePing`).
- `remunknown`: `IRemUnknown` (`RemQueryInterface`, `RemAddRef`, `RemRelease`).
- `orpc_request` / `OrpcResponse`: the frame of any ORPC call.

Activating an object and calling it:

1. Bind `IREMOTE_SCM_ACTIVATOR` on the object resolver (TCP 135), authenticated, NDR20.
2. Send `ActivationRequest::to_stub` as `RemoteCreateInstance`; read `ActivationResponse::result`.
3. Connect to `ActivationResult::oxid_bindings.tcp_binding()`, bind `IREM_UNKNOWN2` and the object's
   interface (the connector adds the second with an alter_context).
4. Make ORPC calls with the interface's IPID (from its `ObjRef`) as the request's object UUID, and release the
   references with `RemRelease` on `ipid_rem_unknown`.

ORPC calls are NDR20 ([MS-DCOM] 2.2.13): Windows rejects NDR64 for DCOM interfaces, so bind them with
`BindConfig::with_ndr64(false)`.

[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/
[MS-RPCE]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rpce/
