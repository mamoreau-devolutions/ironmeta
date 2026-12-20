# ironwmi-pdu

Requests and responses of the [MS-WMI] DCOM interfaces, as ORPC stubs for `ironmsrpc-dcom`: the identifiers
and opnums, `BSTR`, the `WBEMSTATUS` codes, and the calls of a WQL query:

- `IWbemLevel1Login::NTLMLogin` → `IWbemServices`;
- `IWbemServices::ExecQuery` → `IEnumWbemClassObject`;
- `IEnumWbemClassObject::Next` → objects, decoded from their custom-marshaled `IWbemClassObject` references
  with `ironwmi-wmio`.

This crate performs no I/O.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
