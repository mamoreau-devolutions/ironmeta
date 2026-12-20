# ironwmi-pdu

Requests and responses of the [MS-WMI] DCOM interfaces, as ORPC stubs for `ironmsrpc-dcom`: the identifiers
and opnums, `BSTR`, the `WBEMSTATUS` codes, and the calls of a WQL query:

- `IWbemLevel1Login::NTLMLogin` → `IWbemServices`;
- `IWbemServices::ExecQuery` → `IEnumWbemClassObject`;
- `IEnumWbemClassObject::Next` → objects, decoded from their custom-marshaled `IWbemClassObject` references
  with `ironwmi-wmio`;
- `IWbemServices::GetObject` and `ExecMethod` → an object (`ObjectResponse`); `PutInstance` and
  `DeleteInstance` → a status (`StatusResponse`); `CreateInstanceEnum` and `CreateClassEnum` →
  `IEnumWbemClassObject`. Input objects are custom-marshaled with `class_object_interface`. These calls are
  synchronous: no context and no `IWbemCallResult`.

This crate performs no I/O.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
