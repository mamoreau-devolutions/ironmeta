using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>
/// A sample policy for Hyper-V over WinRM and DCOM, to start from: users see the virtual machines, and those who may, also start and stop
/// them. Nothing else goes through, on Hyper-V or on the rest of the server.
/// </summary>
/// <param name="operators">Who may also start and stop machines, as the proxy knows them.</param>
internal sealed class HyperVPolicy(params string[] operators) : IWinRmPolicy, IDcomPolicy
{
    private const string Namespace = "root/virtualization/v2";

    public Decision Decide(ClientIdentity client, RequestInfo request, string envelope)
    {
        // Those that continue a query already judged have the resource of it, or none.
        if (request.Operation.Kind is OperationKind.Identify or OperationKind.Pull or OperationKind.Release)
        {
            return Decision.Allow;
        }

        var isAllowed = Same(request.Namespace, Namespace)
            && (request.Operation.Method is { } method
                ? IsReading(request.Class, method) || (operators.Contains(client.Name) && IsPower(request, method))
                : request.Operation.IsReadOnly);
        return isAllowed ? Decision.Allow : Decision.Deny($"{client.Name} may not do this with Hyper-V");
    }

    public Decision Decide(Devolutions.IronMsrpc.Proxy.ClientIdentity? client, WmiCall call, WbemContext? context)
    {
        var isAllowed = call switch
        {
            WmiCall.Login c => IsLogin(c.Namespace),
            WmiCall.GetObject c => c.Path.Length == 0 || IsHere(c.Path),
            WmiCall.CreateInstanceEnum c => IsHere(c.ClassName),
            WmiCall.ExecQuery { IsNotification: false } c => IsQuery(c.Query),
            WmiCall.ExecMethod c => IsHere(c.Path)
                && (IsReading(ObjectPath.PathClass(c.Path), c.Method) || (operators.Contains(client?.Name) && IsPower(c))),

            // They continue a call already judged.
            WmiCall.Other => true,
            _ => false,
        };
        return isAllowed ? Decision.Allow : Decision.Deny($"{client?.Name} may not do this with Hyper-V");
    }

    /// <summary>The namespace of a login: <c>//./root/virtualization/v2</c>, with a server or without.</summary>
    private static bool IsLogin(string name)
    {
        var parts = name.Replace('\\', '/').Split('/');
        return Same(string.Join('/', parts is ["", "", _, .. var rest] ? rest : parts), Namespace);
    }

    /// <summary>Whether a path stays in the namespace of Hyper-V: a call may name an object of another one.</summary>
    private static bool IsHere(string path) =>
        PathParts.Parse(path) is { } parts && (parts.Namespace is null || Same(parts.Namespace.Replace('\\', '/'), Namespace));

    /// <summary>The object of a query for its associations is a path too.</summary>
    private static bool IsQuery(string query)
    {
        var (start, end) = (query.IndexOf('{', StringComparison.Ordinal), query.LastIndexOf('}'));
        return start < 0 || (end > start && IsHere(query[(start + 1)..end]));
    }

    /// <summary>Whether a method only reads, although WMI has it as a call.</summary>
    private static bool IsReading(string? className, string method) =>
        Same(className, "Msvm_VirtualSystemManagementService")
        && (Same(method, "GetSummaryInformation") || Same(method, "GetVirtualSystemThumbnailImage"));

    /// <summary>Whether a method starts a machine or stops it, by its system or by its power.</summary>
    private static bool IsPower(RequestInfo request, string method) =>
        Same(request.Class, "Msvm_ShutdownComponent")
            ? Same(method, "InitiateShutdown")

            // Start and turn off; without the others, such as save, pause and reset. Hyper-V does not need the other argument,
            // a time limit.
            : Same(request.Class, "Msvm_ComputerSystem") && Same(method, "RequestStateChange")
                && request.Arguments is [("RequestedState", "2" or "3")];

    private static bool IsPower(WmiCall.ExecMethod call)
    {
        var name = ObjectPath.PathClass(call.Path);
        return Same(name, "Msvm_ShutdownComponent")
            ? Same(call.Method, "InitiateShutdown")
            : Same(name, "Msvm_ComputerSystem") && Same(call.Method, "RequestStateChange")
                && call.Arguments is [("RequestedState", CimValue.Uint16(2 or 3))];
    }

    private static bool Same(string? one, string other) => string.Equals(one, other, StringComparison.OrdinalIgnoreCase);
}

public class HyperVPolicyTests
{
    private const string Refusal = "alice may not do this with Hyper-V";

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UsersSeeMachinesAndOperatorsStartThem(bool isOperator)
    {
        await using var host = new ProxyHost(repository: CreateServer())
            .Start(isOperator ? new HyperVPolicy("alice") : new HyperVPolicy());
        await using var client = new WinRmClient(host.Proxy.Client(), HyperVManager.Namespace);
        var hyperV = new HyperVManager(client);
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        Assert.Equal("web", machine.Name);
        await hyperV.GetSummariesAsync();
        foreach (var (action, isPower) in new[]
            { (VirtualMachineAction.Start, true), (VirtualMachineAction.TurnOff, true), (VirtualMachineAction.Reset, false) })
        {
            if (isOperator && isPower)
            {
                await hyperV.RequestAsync(machine, action);
            }
            else
            {
                await RefusedAsync(() => hyperV.RequestAsync(machine, action));
            }
        }

        const string Service = "Msvm_VirtualSystemManagementService.Name=\"vmms\"";
        await RefusedAsync(() => client.InvokeRowAsync(Service, "DestroySystem"));
        const string Config = "http://schemas.microsoft.com/wbem/wsman/1/config";
        var answer = await client.SendAsync(Request.Get(Config, [("__cimnamespace", HyperVManager.Namespace)]));
        Assert.Contains(Refusal, answer, StringComparison.Ordinal);
        await RefusedAsync(() => client.SubscribeAsync("SELECT * FROM Msvm_ComputerSystem"));
        await using var other = new WinRmClient(host.Proxy.Client(), @"root\cimv2");
        await RefusedAsync(async () => await other.QueryAsync("SELECT * FROM Win32_Share").CountAsync());
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task UsersSeeMachinesAndOperatorsStartThemOverDcom(bool isOperator)
    {
        await using var server = new DcomHost(CreateServer());
        var policy = isOperator ? new HyperVPolicy("TEST\\bob") : new HyperVPolicy();
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(server), policy);
        var options = proxy.Client(server.Port) with { Namespace = HyperVManager.Namespace };
        await using var client = await WmiClient.ConnectAsync(options);
        var hyperV = new HyperVManager(client);
        var machine = Assert.Single(await hyperV.GetMachinesAsync());
        await hyperV.GetSummariesAsync();
        foreach (var (action, isPower) in new[]
            { (VirtualMachineAction.Start, true), (VirtualMachineAction.TurnOff, true), (VirtualMachineAction.Reset, false) })
        {
            if (isOperator && isPower)
            {
                await hyperV.RequestAsync(machine, action);
            }
            else
            {
                await DeniedAsync(() => hyperV.RequestAsync(machine, action));
            }
        }

        await DeniedAsync(() => client.InvokeAsync("Msvm_VirtualSystemManagementService.Name=\"vmms\"", "DestroySystem"));
        await DeniedAsync(() => client.SubscribeAsync("SELECT * FROM Msvm_ComputerSystem"));
        const string Elsewhere = @"\\.\root\cimv2:Win32_Share.Name=""a""";
        await DeniedAsync(() => client.GetAsync(Elsewhere));
        await DeniedAsync(async () => await client.QueryAsync($"ASSOCIATORS OF {{{Elsewhere}}}").CountAsync());
        await Assert.ThrowsAsync<SecurityContextException>(
            () => WmiClient.ConnectAsync(options with { Namespace = @"root\cimv2" }));
        Assert.Equal(@"//./root/cimv2", Assert.IsType<WmiCall.Login>(proxy.Denials.Last().Call).Namespace, ignoreCase: true);
    }

    private static async Task DeniedAsync(Func<Task> action) =>
        Assert.Equal(Devolutions.IronMsrpc.Pdu.RpcStatus.ErrorAccessDenied, (await Assert.ThrowsAsync<RpcException>(action)).Status);

    private static async Task RefusedAsync(Func<Task> call) => Assert.Equal(
        Refusal, (await Assert.ThrowsAsync<WsManFaultException>(call)).Fault.Reason);

    private static Repository CreateServer()
    {
        const string Namespace = HyperVManager.Namespace;
        const string Machine = "Msvm_ComputerSystem";
        const string Service = "Msvm_VirtualSystemManagementService";
        const string Key =
            """<PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>""";
        const string In = """<QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>""";
        var repository = new Repository();
        repository.AddClass(Namespace, $"""
            <CLASS NAME="{Machine}">{Key}<PROPERTY NAME="ElementName" TYPE="string"></PROPERTY>
            <PROPERTY NAME="EnabledState" TYPE="uint16"></PROPERTY>
            <METHOD NAME="RequestStateChange" TYPE="uint32"><PARAMETER NAME="RequestedState" TYPE="uint16">{In}</PARAMETER></METHOD></CLASS>
            """);
        repository.AddClass(Namespace, $"""
            <CLASS NAME="{Service}">{Key}
            <METHOD NAME="GetSummaryInformation" TYPE="uint32"><PARAMETER.ARRAY NAME="RequestedInformation" TYPE="uint32">{In}</PARAMETER.ARRAY></METHOD>
            <METHOD NAME="DestroySystem" TYPE="uint32"></METHOD></CLASS>
            """);
        repository.Add(Namespace, Instance.New(Machine, "")
            .With("Name", Value.Text("A1B2C3D4-0000-1111-2222-333344445555"))
            .With("ElementName", Value.Text("web"))
            .With("EnabledState", Value.Text("3")));
        repository.Add(Namespace, Instance.New(Service, "").With("Name", Value.Text("vmms")));
        foreach (var (className, method) in new[]
            { (Machine, "RequestStateChange"), (Service, "GetSummaryInformation"), (Service, "DestroySystem") })
        {
            repository.OnMethod(Namespace, className, method, _ => [("ReturnValue", Value.Text("0"))]);
        }

        repository.AddClass(@"root\cimv2", $"""<CLASS NAME="Win32_Share">{Key}</CLASS>""");
        return repository;
    }
}
