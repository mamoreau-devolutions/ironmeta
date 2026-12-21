# ironwmi-pdu

Requests and responses of the [MS-WMI] DCOM interfaces, as ORPC stubs for `ironmsrpc-dcom`: the identifiers
and opnums, `BSTR`, the `WBEMSTATUS` codes, and the calls of a WQL query:

- `IWbemLevel1Login::NTLMLogin` → `IWbemServices`;
- `IWbemServices::ExecQuery` → `IEnumWbemClassObject`;
- `IEnumWbemClassObject::Next` → objects, decoded from their custom-marshaled `IWbemClassObject` references
  with `ironwmi-wmio`;
- `IWbemServices::OpenNamespace` → `IWbemServices` (`NamespaceResponse`), and `ExecNotificationQuery`, laid out
  as `ExecQuery`;
- `IWbemServices::PutClass` and `DeleteClass` (laid out as `PutInstance` and `DeleteInstance`);
- `IWbemServices::GetObject` and `ExecMethod` → an object (`ObjectResponse`); `PutInstance` and
  `DeleteInstance` → a status (`StatusResponse`); `CreateInstanceEnum` and `CreateClassEnum` →
  `IEnumWbemClassObject`. Input objects are custom-marshaled with `class_object_interface`. These calls are
  synchronous, or semisynchronous with `flags::RETURN_IMMEDIATELY` (the response then carries an
  `IWbemCallResult`, read with `call_result_request` and `decode_result_object`, `decode_result_string`,
  `decode_call_status`), and take an optional context;
- `WbemContext`: the `IWbemContext` property bag (`ContextValue` VARIANTs and arrays of them), custom-marshaled
  as an IWbemContextBuffer ([MS-WMI] 2.2.13), such as `__ProviderArchitecture`;
- the network-optimized enumerator: `IWbemFetchSmartEnum::GetSmartEnum` → `IWbemWCOSmartEnum`, whose `Next`
  returns an ObjectArray ([MS-WMI] 2.2.14), decoded by `ObjectArrayDecoder`, which keeps the classes of an
  enumeration to complete the instances sent without their class;
- the refresher: `IWbemRefreshingServices` (`AddObjectToRefresher`, `AddObjectToRefresherByTemplate`,
  `AddEnumToRefresher`, `RemoveObjectFromRefresher`, `GetRemoteRefresher`, `ReconnectRemoteRefresher`) and
  `IWbemRemoteRefresher` (`RemoteRefresh`, `StopRefreshing`), with `RefresherId`, `RefreshInfo` and
  `RefreshedObject`, whose instances (`RefreshedSingleInstance`, one or an enumeration's
  `WBEM_INSTANCE_BLOB`) decode with the class of the template.

This crate performs no I/O.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/

`inspect::WmiCall::decode` reads what a request asks (login namespace, WQL text, object path and method name,
class, refresher targets), from its interface, opnum and stub, for a proxy that filters WMI calls over DCOM;
`WmiCall::classes` lists the classes a call names, and `inspect::call_context` the `IWbemContext` it carries
(`WbemContext::from_interface` decodes one).
