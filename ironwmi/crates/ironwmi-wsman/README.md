# ironwmi-wsman

WS-Management messages for WMI over WinRM ([MS-WSMV], DMTF DSP0226 / DSP0230), sans I/O: this crate builds
request envelopes and parses responses; the HTTP transport and authentication live in `ironwmi-tokio`.

- `request`: SOAP envelopes for WS-Transfer `Get` / `Put` / `Create` / `Delete`, WS-Enumeration `Enumerate`
  (WQL filter dialect, optimized enumeration), `Pull` and `Release`, and method calls (custom actions with a
  `Method_INPUT` body). `wmi_resource_uri` builds CIM resource URIs from a namespace and a class.
- `WsOption`: a `w:Option`, with an optional `Type` (`xs:int`, `xs:boolean`, ...). `Settings::options` are
  sent with every request after its own. `WsOption::wmi_int` / `wmi_bool` / `wmi_string` make the `wmi:`
  options Windows puts in the call's `IWbemContext` ([MS-WSMV] 3.1.4.1.10); they must be typed: an untyped
  `wmi:__ProviderArchitecture` reaches the provider as a string, and the registry provider answers "invalid
  parameter".
- `request::enumerate_wql_with_references`: `EnumerateObjectAndEPR` mode, each `w:Item` decoded into an
  `Instance` whose `reference` is its endpoint reference (reference-valued keys, nested endpoint
  references, kept as object paths); `Reference::to_path` gives `Class.Key="v"` or `Class=@`.
- `Identify` (DSP0226 11): `request::identify_envelope` and `response::Identity` (vendor, version,
  protocol versions, security profiles).
- Association queries (DSP0227 8.2): `request::enumerate_associated` with an `AssociationKind`
  (associators or references) and an `AssociationFilter` (association class, roles, result class), around
  a `Reference` (`Reference::new(namespace, class, selectors)`).
- WS-Eventing with pull delivery: `request::subscribe_wql` (WQL event query on the all-classes resource URI),
  `pull_events` (with `MaxTime`) and `unsubscribe` (to the subscription manager, with its `wse:Identifier`);
  `response::Subscription` and `response::events` (a `w:TimedOut` fault is an empty page).
- `response`: the `s:Body` of a response, SOAP faults as `Error::Fault` (code, subcode, reason, and the
  `WSManFault` code and message), enumeration pages, `Get` / method output instances, `Create` references.
- `cim`: CIM instance XML as `Instance` / `Value` (text, `cim:Datetime`, `cim:Interval`, endpoint references,
  embedded instances, arrays as repeated elements, `xsi:nil`; `Instance::new` / `with` build an embedded
  instance for input parameters, and `Value::from_cim_in` converts an embedded `ironwmi-wmio` instance), its mapping to `ironwmi_wmio::CimValue` (typed
  from a `CimType`, or untyped), and the XML of input parameters and instances for `Put` / `Create`.
  WS-Management does not mark arrays: an array of one element reads as a scalar until typed with an array
  `CimType` (`Value::to_cim` wraps it).
- `schema`: class definitions in CIM-XML (`request::get_class`: a `Get` on the `cim-xml/2/cim-schema/2/*`
  resource with the `__cimnamespace` and `ClassName` selectors and the `IncludeQualifiers` option) as
  `ClassSchema` (property types, keys, references, embedded objects, methods with `In` / `Out` parameters),
  and `TypedInstance`: instance values typed with their class.
- `encryption`: the `multipart/encrypted` framing of WinRM message encryption over HTTP (SPNEGO, Kerberos or
  CredSSP); sealing is done by the authentication package.
- `xml`: a small element tree over `quick-xml`, by local name.

Message IDs are passed in by the caller, so the crate has no randomness or clock.
