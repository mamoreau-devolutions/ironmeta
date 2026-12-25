# ironwmi-cli

`ironwmi`, a small WMI command-line client on [ironwmi](../ironwmi): WQL queries, objects, method calls and
events, over DCOM or WinRM (HTTP with message encryption, HTTPS, or CredSSP).

```sh
export IRONWMI_PASSWORD=...
ironwmi query server.example.com "SELECT Caption, Version FROM Win32_OperatingSystem" -u 'EXAMPLE\alice'
ironwmi get server.example.com 'Win32_Service.Name="WinRM"' -u 'EXAMPLE\alice' -t winrm
ironwmi call server.example.com Win32_Process Create "CommandLine=notepad.exe" -u 'EXAMPLE\alice'
ironwmi watch server.example.com "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'" -u 'EXAMPLE\alice' --count 5
ironwmi query server.example.com "SELECT * FROM Win32_Share" -u 'EXAMPLE\alice' -t https --ca ca.pem
ironwmi create server.example.com Win32_Environment Name=Example "UserName=<SYSTEM>" VariableValue=1 -u 'EXAMPLE\alice'
ironwmi set server.example.com 'Win32_Environment.Name="Example",UserName="<SYSTEM>"' VariableValue=2 -u 'EXAMPLE\alice'
ironwmi delete server.example.com 'Win32_Environment.Name="Example",UserName="<SYSTEM>"' -u 'EXAMPLE\alice'
ironwmi identify server.example.com
ironwmi classes server.example.com CIM_LogicalDisk --shallow -u 'EXAMPLE\alice'
ironwmi class server.example.com Win32_Process -u 'EXAMPLE\alice' -t winrm
ironwmi overview server.example.com -u 'EXAMPLE\alice'
ironwmi disks server.example.com --json -u 'EXAMPLE\alice' -t winrm
ironwmi query server.example.com "SELECT * FROM Win32_Bios" -u alice@EXAMPLE.COM --auth kerberos -t winrm --kdc https://gateway.example.com/KdcProxy --kdc-ca ca.pem
ironwmi associators server.example.com 'Win32_Service.Name="Winmgmt"' --assoc-class Win32_DependentService --role Dependent -u 'EXAMPLE\alice' -t winrm
ironwmi call server.example.com StdRegProv EnumKey hDefKey=2147483650 "sSubKeyName='SOFTWARE'" -n root\default --arch 32 -u 'EXAMPLE\alice'
```

`ironwmi --help` lists the options. Method arguments are `name=value`: integers, `true` / `false` or text
(`'quoted'` to force text); the client converts them to the parameter types from the class definition. Over
WinRM, `get`, `call`, `associators` and `references` take the keys of the object path as selectors, and
instances are headed by the object path built from the key properties of their class definition.
`create` and `set` take `name=value` arguments like `call`; over DCOM they put the instance with
`CREATE_ONLY` / `UPDATE_ONLY`, over WinRM `set` gets the instance and puts it back whole with the new values,
as `winrm set` does. `associators` and `references` run `ASSOCIATORS OF` / `REFERENCES OF` over DCOM and the WS-Management
association filter over WinRM.

`class` prints the properties (keys marked) and method signatures of a class, the same over DCOM and WinRM;
`classes` lists the classes of the namespace, or the subclasses of one (`--shallow`: only the immediate
ones), over DCOM only, as WS-Management does not enumerate WMI classes. Over DCOM, `host:port` names the
endpoint mapper's port.

`overview`, `shares`, `features`, `disks`, `dfs`, `replication`, `resources` and `machines` print what a server is and
has, and change nothing. Each is on the namespace of what it reads, unless `-n` gives another. With `--json` the output is one
line: an object with an array for each kind of object, such as `disks`, `partitions` and `volumes`. Sizes are in bytes
unless their name says otherwise (`memoryMegabytes`; the staging folders of `replication`, in megabytes too), and
durations in seconds. Over WinRM, a server refuses the answer to `features` unless its `MaxEnvelopeSizekb`, 500 by default, is
1000 or more: else use DCOM. So it does for `dfs` and `machines` when there are thousands of folders or hundreds of machines.

`--context name=value` (repeatable) sends a WMI context property with every call, a provider's option:
an `IWbemContext` over DCOM, a typed `wmi:` option over WinRM, which Windows turns into the same context. An array is `@('51433','51434')`, as the `LocalPort` of a new `MSFT_NetFirewallRule`.
`--arch 32` (or `64`) sets `__ProviderArchitecture` and `__RequiredArchitecture`: `StdRegProv` then works in
the 32-bit registry view (`SOFTWARE\WOW6432Node`), checked over both transports against a Windows 11 host.

`--sspi system` logs in with the security library of Windows, and as the current user without `-u`. Its `--kdc` is only that of
a KDC proxy (`https://`), whose certificate the machine trusts; `--kdc-ca` is not for it.

`--kdc` takes a KDC proxy URL ([MS-KKDCP]) as well as `tcp://` / `udp://`, over DCOM and WinRM;
`--kdc-ca` is the CA its certificate is trusted through (over `-t https`, `--ca` serves when it is not given).

[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/

The tests run the binary against [ironwmi-server](../ironwmi-server) (WinRM, and DCOM for the class
commands and the context), without Windows.
