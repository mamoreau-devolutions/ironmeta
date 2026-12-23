using System.Collections.Concurrent;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.SqlServer.Tests;

/// <summary>A test server with the classes of SQL Server, over one transport, that writes down the methods called.</summary>
internal sealed class SqlServerHost : IAsyncDisposable
{
    public const string Root = @"root\Microsoft\SQLServer";

    /// <summary>Over DCOM the server makes the instances itself.</summary>
    public const string NamespaceClass = """
        <CLASS NAME="__NAMESPACE">
        <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        </CLASS>
        """;

    private const string Namespace = $@"{Root}\ComputerManagement16";

    /// <summary>
    /// The classes: <c>name:type</c>, with <c>*</c> for a key and <c>[]</c> for an array, then the methods.
    /// </summary>
    private static readonly (string Name, string Properties, string Methods)[] Classes =
    [
        (
            "SqlService",
            "ServiceName:string* SQLServiceType:uint32* DisplayName:string Description:string BinaryPath:string "
            + "StartName:string StartMode:uint32 State:uint32 ProcessId:uint32 ExitCode:uint32 AcceptPause:boolean "
            + "AcceptStop:boolean Dependencies:string[] HostName:string",
            "StartService() StopService() PauseService() ResumeService() SetStartMode(StartMode:uint32) "
            + "SetServiceAccount(ServiceStartName:string,ServiceStartPassword:string) "
            + "SetServiceAccountPassword(AccountOldPassword:string,AccountNewPassword:string)"),
        (
            "SqlServiceAdvancedProperty",
            "ServiceName:string* SqlServiceType:uint32* PropertyIndex:uint32* PropertyName:string* IsReadOnly:boolean "
            + "PropertyNumValue:uint32 PropertyStrValue:string PropertyValueType:uint32",
            "SetNumericalValue(NumValue:uint32) SetStringValue(StrValue:string)"),
        (
            "ServerSettings",
            "InstanceName:string*",
            "GetCurrentCertificate(>SHA:string) SetCurrentCertificate(SHA:string) RemoveCertificate()"),
        (
            "ServerNetworkProtocol",
            "InstanceName:string* ProtocolName:string* ProtocolDisplayName:string Enabled:boolean",
            "SetEnable() SetDisable()"),
        (
            "ServerNetworkProtocolIPAddress",
            "InstanceName:string* ProtocolName:string* IpAddressName:string* Enabled:boolean",
            "SetEnable() SetDisable()"),
        (
            "ServerNetworkProtocolProperty",
            "InstanceName:string* ProtocolName:string* IPAddressName:string* PropertyName:string* PropertyType:uint32* "
            + "PropertyNumVal:uint32 PropertyStrVal:string PropertyValType:uint32",
            "SetNumericalValue(NumValue:uint32) SetStringValue(StrValue:string) SetFlag(BoolValue:boolean)"),
        (
            "ClientNetworkProtocol",
            "ProtocolName:string* ProtocolDisplayName:string ProtocolDLL:string ProtocolOrder:uint32",
            "SetEnable() SetDisable() SetOrderValue(OrderValue:uint32)"),
        (
            "ClientNetworkProtocolProperty",
            "ProtocolName:string* PropertyIdx:uint32* PropertyType:uint32* PropertyName:string PropertyNumVal:uint32 "
            + "PropertyStrVal:string PropertyValType:uint32",
            "SetNumericalValue(NumValue:uint32) SetStringValue(StrValue:string) SetFlag(BoolValue:boolean)"),
        ("SqlServerAlias", "AliasName:string* ServerName:string ProtocolName:string ConnectionString:string", ""),
        (
            "HADRServiceSettings",
            "InstanceName:string* CanSetHADRService:boolean* HADRServiceEnabled:boolean IsClusterRequired:boolean "
            + "WindowsFailoverClusterName:string",
            "ChangeHADRService(HADRServiceEnabled:uint32)"),
        (
            "FilestreamSettings",
            "InstanceName:string* AccessLevel:uint32 ShareName:string IsClustered:boolean IncompleteOperation:boolean "
            + "RsFxVersion:string",
            "EnableFilestream(AccessLevel:uint32,ShareName:string)"),
    ];

    private readonly ConcurrentQueue<string> _calls = new();
    private readonly TestServer? _winRm;
    private readonly DcomHost? _dcom;

    public SqlServerHost(WmiTransport transport)
    {
        var repository = CreateRepository();
        if (transport == WmiTransport.WinRm)
        {
            _winRm = new TestServer(new WmiService(repository));
        }
        else
        {
            _dcom = new DcomHost(repository);
        }
    }

    /// <summary>What the methods return.</summary>
    public uint ReturnCode { get; set; }

    public TestServer WinRm => _winRm!;

    public DcomHost Dcom => _dcom!;

    public Task<ManagedComputer> ConnectAsync() =>
        _winRm is null ? ManagedComputer.ConnectAsync(Dcom.Client) : ManagedComputer.ConnectAsync(WinRm.Client());

    /// <summary>
    /// The methods called since the last time, as <c>Class.Method{keys}(arguments)</c>, the names in the order of the alphabet.
    /// </summary>
    public string[] TakeCalls()
    {
        var calls = _calls.ToArray();
        _calls.Clear();
        return calls;
    }

    public async ValueTask DisposeAsync()
    {
        if (_winRm is not null)
        {
            await _winRm.DisposeAsync();
        }

        if (_dcom is not null)
        {
            await _dcom.DisposeAsync();
        }
    }

    private static string ClassXml(string name, string properties, string methods)
    {
        var members = properties.Split(' ').Select(property =>
        {
            var (id, type) = Split(property);
            var key = type.EndsWith('*')
                ? """<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>"""
                : "";
            var element = type.EndsWith("[]", StringComparison.Ordinal) ? "PROPERTY.ARRAY" : "PROPERTY";
            return $"""<{element} NAME="{id}" TYPE="{type.TrimEnd('*', '[', ']')}">{key}</{element}>""";
        }).Concat(MethodsOf(methods).Select(method =>
        {
            var parts = method.TrimEnd(')').Split('(');
            var parameters = parts[1].Split(',', StringSplitOptions.RemoveEmptyEntries).Select(parameter =>
            {
                var (id, type) = Split(parameter);
                var direction = id.StartsWith('>') ? "Out" : "In";
                return $"""
                    <PARAMETER NAME="{id.TrimStart('>')}" TYPE="{type}">
                    <QUALIFIER NAME="{direction}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
                    """;
            });
            return $"""<METHOD NAME="{parts[0]}" TYPE="uint32">{string.Concat(parameters)}</METHOD>""";
        }));
        return $"""<CLASS NAME="{name}">{string.Concat(members)}</CLASS>""";
    }

    private static string[] MethodsOf(string methods) => methods.Split(' ', StringSplitOptions.RemoveEmptyEntries);

    private static (string Name, string Type) Split(string member) =>
        member.Split(':') is [var name, var type] ? (name, type) : throw new ArgumentException(member);

    private static string Describe(Instance? instance, string[]? keys = null) => string.Join(
        ',',
        (instance?.Properties ?? [])
            .Where(p => keys is null || keys.Contains(p.Name))
            .Select(p => $"{p.Name}={instance!.Text(p.Name)}")
            .Order(StringComparer.Ordinal));

    private Repository CreateRepository()
    {
        var repository = new Repository();
        repository.AddClass(Root, NamespaceClass);

        // A version that was uninstalled, without classes, and one that is older.
        foreach (var name in new[] { "ServerEvents", "ComputerManagement9", "ComputerManagement17", "ComputerManagement16" })
        {
            repository.Add(Root, Instance.New("__NAMESPACE", "").With("Name", Value.Text(name)));
            repository.Add($@"{Root}\{name}", Instance.New("Other", ""));
        }

        foreach (var (name, properties, methods) in Classes)
        {
            repository.AddClass(Namespace, ClassXml(name, properties, methods));
            string[] keys = [.. properties.Split(' ').Where(p => p.EndsWith('*')).Select(p => Split(p).Name)];
            foreach (var method in MethodsOf(methods).Select(m => m.Split('(')[0]))
            {
                repository.OnMethod(Namespace, name, method, call =>
                {
                    _calls.Enqueue($"{name}.{method}{{{Describe(call.Target, keys)}}}({Describe(call.Input)})");
                    var code = ("ReturnValue", (Value)Value.Text($"{ReturnCode}"));
                    return method == "GetCurrentCertificate"
                        ? [code, ("SHA", Value.Text(ManagedComputerTests.Thumbprint))]
                        : [code];
                });
            }
        }

        void Add(string className, params string[] properties) => repository.Add(Namespace, properties.Aggregate(
            Instance.New(className, ""),
            (instance, property) => property.Split('=', 2) is [var name, var value]
                ? instance.With(name, Value.Text(value))
                : instance.With(property, Value.Null)));

        foreach (var (name, type, state, mode) in new[]
        {
            ("MSSQLSERVER", 1, 4, 2), ("MSSQL$TWO", 1, 1, 3), ("SQLBrowser", 7, 1, 4),
        })
        {
            Add(
                "SqlService",
                $"ServiceName={name}",
                $"SQLServiceType={type}",
                $"State={state}",
                $"StartMode={mode}",
                $@"StartName=NT Service\{name}",
                "AcceptStop=true");
        }

        foreach (var service in new[] { "MSSQLSERVER", "MSSQL$TWO" })
        {
            var index = 0;
            foreach (var (name, type, value, isReadOnly) in new[]
            {
                ("VERSION", 0, "PropertyStrValue=16.0.1000.6", "true"),
                ("CLUSTERED", 1, "PropertyNumValue=0", "true"),
                ("VSNAME", 0, "PropertyStrValue", "true"),
                ("SKU", 2, "PropertyNumValue=2702571241", "true"),
                ("STARTUPPARAMETERS", 0, @"PropertyStrValue=-dC:\master.mdf;-eC:\ERRORLOG", "false"),
                ("ERRORREPORTING", 1, "PropertyNumValue=1", "false"),
            })
            {
                Add(
                    "SqlServiceAdvancedProperty",
                    $"ServiceName={service}",
                    "SqlServiceType=1",
                    $"PropertyIndex={index++}",
                    $"PropertyName={name}",
                    $"PropertyValueType={type}",
                    $"IsReadOnly={isReadOnly}",
                    value);
            }
        }

        foreach (var instance in new[] { "InstanceName=MSSQLSERVER", "InstanceName=TWO" })
        {
            Add("ServerSettings", instance);
            Add(
                "FilestreamSettings",
                instance,
                "AccessLevel=2",
                "ShareName=FILES",
                "IsClustered=false",
                "IncompleteOperation=false");
            foreach (var (protocol, isEnabled) in new[] { ("Sm", "true"), ("Np", "false"), ("Tcp", "true") })
            {
                Add("ServerNetworkProtocol", instance, $"ProtocolName={protocol}", $"Enabled={isEnabled}");
            }

            const string Tcp = "ProtocolName=Tcp";
            Add("ServerNetworkProtocolIPAddress", instance, Tcp, "IpAddressName=IP1", "Enabled=true");
            Add("ServerNetworkProtocolIPAddress", instance, Tcp, "IpAddressName=IPAll", "Enabled");
            foreach (var (address, name, type, valueType, value) in new[]
            {
                ("", "ListenOnAllIPs", 0, 4, "PropertyNumVal=1"),
                ("", "KeepAlive", 1, 4, "PropertyNumVal=30000"),
                ("IP1", "IpAddress", 1, 1, "PropertyStrVal=10.0.0.1"),
                ("IP1", "TcpPort", 1, 1, "PropertyStrVal="),
                ("IPAll", "TcpPort", 1, 1, "PropertyStrVal=1433"),
                ("IPAll", "TcpDynamicPorts", 1, 1, "PropertyStrVal"),
            })
            {
                Add(
                    "ServerNetworkProtocolProperty",
                    instance,
                    Tcp,
                    $"IPAddressName={address}",
                    $"PropertyName={name}",
                    $"PropertyType={type}",
                    $"PropertyValType={valueType}",
                    value);
            }
        }

        Add("ClientNetworkProtocol", "ProtocolName=np", "ProtocolOrder=0");
        Add("ClientNetworkProtocol", "ProtocolName=tcp", "ProtocolOrder=2", "ProtocolDLL=SQLNCLI");
        Add("ClientNetworkProtocol", "ProtocolName=sm", "ProtocolOrder=1");
        Add(
            "ClientNetworkProtocolProperty",
            "ProtocolName=tcp",
            "PropertyIdx=3",
            "PropertyType=1",
            "PropertyName=Default Port",
            "PropertyValType=4",
            "PropertyNumVal=1433");
        Add("SqlServerAlias", @"AliasName=it's\old", "ServerName=db", "ProtocolName=tcp", "ConnectionString=1433");
        Add(
            "HADRServiceSettings",
            "InstanceName=MSSQLSERVER",
            "CanSetHADRService=true",
            "HADRServiceEnabled=false",
            "IsClusterRequired=true",
            "WindowsFailoverClusterName=wsfc");
        return repository;
    }
}
