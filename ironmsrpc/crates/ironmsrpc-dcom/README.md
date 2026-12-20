# ironmsrpc-dcom

The Distributed Component Object Model ([MS-DCOM]) on top of MS-RPC: `ORPCTHIS` and `ORPCTHAT` headers,
object references (`OBJREF`, `STDOBJREF`, `DUALSTRINGARRAY`), and the sans-I/O sequences of object activation
(`IRemoteSCMActivator`), OXID resolution (`IObjectExporter`), interface management (`IRemUnknown`) and
pinging. Interface crates such as the WMI interfaces of IronWMI build their calls on it.

This crate performs no I/O.

[MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/

Not implemented yet.
