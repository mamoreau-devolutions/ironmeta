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
/// A sample policy for those who may look at a server but not change it, over WinRM and DCOM, to start from. It is
/// <see cref="ReadOnlyPolicy"/> with the methods that only read: those of <see cref="ServerFeatureManager"/>,
/// <see cref="StorageManager"/>, <see cref="SmbShareManager"/>, <see cref="DfsNamespaceManager"/>,
/// <see cref="DfsReplicationManager"/> and <see cref="ServerOverview"/>. All other methods are refused, those too that add a
/// feature or format a volume. <see cref="FileResourceManager"/> reads without any.
/// </summary>
internal sealed class ViewerPolicy : IWinRmPolicy, IDcomPolicy
{
    private const string KeyArgument = "sSubKeyName";
    private const string Windows = @"SOFTWARE\Microsoft\Windows\CurrentVersion";
    private const string Control = @"SYSTEM\CurrentControlSet\Control";

    private static readonly HashSet<string> Reading = new(StringComparer.OrdinalIgnoreCase)
    {
        "MSFT_ServerManagerDeploymentTasks.GetServerComponentsAsync",
        "MSFT_ServerManagerDeploymentTasks.GetEnumerationRequestState",
        "MSFT_ServerManagerDeploymentTasks.GetAlterationRequestState",
        "MSFT_Partition.GetSupportedSize",
        "MSFT_SmbShare.GetAccessControlEntries",
        "MSFT_DFSNamespace.GetNamespaces",
        "MSFT_DfsNamespaceFolder.GetNamespaceFolder",
        "MSFT_DfsNamespaceRootTarget.GetNamespaceRootTarget",
        "MSFT_DfsNamespaceFolderTarget.GetNamespaceFolderTarget",
        "MSFT_DfsNamespaceAccess.GetNamespaceAccessRights",
        "DfsrReplicatedFolderInfo.GetVersionVector",
        "DfsrReplicatedFolderInfo.GetOutboundBacklogFileCount",
        "DfsrReplicatedFolderInfo.GetOutboundBacklogFileIdRecords",
    };

    private static readonly HashSet<string> KeysWithNames = new(StringComparer.OrdinalIgnoreCase)
    {
        $@"{Windows}\Component Based Servicing",
        $@"{Windows}\WindowsUpdate\Auto Update",
    };

    private static readonly HashSet<string> KeysWithValues = new(StringComparer.OrdinalIgnoreCase)
    {
        $@"{Control}\ComputerName\ActiveComputerName",
        $@"{Control}\ComputerName\ComputerName",
        $@"{Control}\Session Manager",
    };

    private readonly ReadOnlyPolicy _others = new();

    public Decision Decide(ClientIdentity client, RequestInfo request, string envelope) =>
        request.Operation.Method is { } method
        && IsReading(request.Class, method, [.. request.Arguments.Where(a => IsKey(a.Name)).Select(a => a.Value)])
            ? Decision.Allow
            : _others.Decide(client, request, envelope);

    public Decision Decide(Devolutions.IronMsrpc.Proxy.ClientIdentity? client, WmiCall call, WbemContext? context) =>
        call is WmiCall.ExecMethod { Arguments: { } arguments } c
        && IsReading(
            ObjectPath.PathClass(c.Path),
            c.Method,
            [.. arguments.Where(a => IsKey(a.Name)).Select(a => (a.Value as CimValue.String)?.Value ?? "")])
            ? Decision.Allow
            : _others.Decide(client, call, context);

    private static bool IsKey(string argument) => Same(argument, KeyArgument);

    /// <summary>Whether a method only reads, although WMI has it as a call.</summary>
    private static bool IsReading(string? className, string method, string[] keys) => Same(className, "StdRegProv")
        ? keys is [var key] && IsPublic(method, key)
        : Reading.Contains($"{className}.{method}");

    /// <summary>
    /// The registry has secrets too: only the names and the values that the overview of a server asks for.
    /// </summary>
    private static bool IsPublic(string method, string key) => method.ToUpperInvariant() switch
    {
        "ENUMKEY" => KeysWithNames.Contains(key)
            || key.StartsWith(@"SYSTEM\CurrentControlSet\Services\", StringComparison.OrdinalIgnoreCase),
        "GETSTRINGVALUE" or "GETMULTISTRINGVALUE" => KeysWithValues.Contains(key),
        _ => false,
    };

    private static bool Same(string? one, string other) => string.Equals(one, other, StringComparison.OrdinalIgnoreCase);
}

public class ViewerPolicyTests
{
    private const string Tasks = "MSFT_ServerManagerDeploymentTasks";
    private const string Cimv2 = @"root\cimv2";

    /// <summary>The methods, the key of the registry that they are about, and whether they go through.</summary>
    private static readonly (string Namespace, string Class, string Method, string Key, bool IsAllowed)[] Calls =
    [
        (ServerFeatureManager.Namespace, Tasks, "GetServerComponentsAsync", "", true),
        (ServerFeatureManager.Namespace, Tasks, "GetEnumerationRequestState", "", true),
        (ServerFeatureManager.Namespace, Tasks, "GetAlterationRequestState", "", true),
        (ServerFeatureManager.Namespace, Tasks, "AddServerComponentAsync", "", false),
        (ServerFeatureManager.Namespace, Tasks, "RemoveServerComponentAsync", "", false),
        (StorageManager.Namespace, "MSFT_Partition", "GetSupportedSize", "", true),
        (StorageManager.Namespace, "MSFT_Partition", "Resize", "", false),
        (StorageManager.Namespace, "MSFT_Partition", "DeleteObject", "", false),
        (StorageManager.Namespace, "MSFT_Disk", "Online", "", false),
        (StorageManager.Namespace, "MSFT_Disk", "Offline", "", false),
        (StorageManager.Namespace, "MSFT_Disk", "SetAttributes", "", false),
        (StorageManager.Namespace, "MSFT_Disk", "Initialize", "", false),
        (StorageManager.Namespace, "MSFT_Disk", "Clear", "", false),
        (StorageManager.Namespace, "MSFT_Disk", "CreatePartition", "", false),
        (StorageManager.Namespace, "MSFT_Volume", "Format", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbShare", "GetAccessControlEntries", "", true),
        (SmbShareManager.Namespace, "MSFT_SmbShare", "CreateShare", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbShare", "GrantAccess", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbShare", "RevokeAccess", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbShare", "BlockAccess", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbShare", "UnblockAccess", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbSession", "ForceClose", "", false),
        (SmbShareManager.Namespace, "MSFT_SmbOpenFile", "ForceClose", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DFSNamespace", "GetNamespaces", "", true),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolder", "GetNamespaceFolder", "", true),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceRootTarget", "GetNamespaceRootTarget", "", true),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolderTarget", "GetNamespaceFolderTarget", "", true),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceAccess", "GetNamespaceAccessRights", "", true),
        (DfsNamespaceManager.Namespace, "MSFT_DFSNamespace", "NewNamespace", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DFSNamespace", "SetNamespace", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DFSNamespace", "RemoveNamespace", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolder", "NewNamespaceFolder", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolder", "SetNamespaceFolder", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolder", "MoveNamespaceFolder", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolder", "RemoveNamespaceFolder", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceRootTarget", "AddNamespaceRootTarget", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceRootTarget", "SetNamespaceRootTarget", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceRootTarget", "RemoveNamespaceRootTarget", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolderTarget", "AddNamespaceFolderTarget", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolderTarget", "SetNamespaceFolderTarget", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceFolderTarget", "RemoveNamespaceFolderTarget", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceAccess", "GrantNamespaceAccessRights", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceAccess", "RevokeNamespaceAccessRights", "", false),
        (DfsNamespaceManager.Namespace, "MSFT_DfsNamespaceAccess", "RemoveNamespaceAccessRights", "", false),
        (DfsReplicationManager.Namespace, "DfsrReplicatedFolderInfo", "GetVersionVector", "", true),
        (DfsReplicationManager.Namespace, "DfsrReplicatedFolderInfo", "GetOutboundBacklogFileCount", "", true),
        (DfsReplicationManager.Namespace, "DfsrReplicatedFolderInfo", "GetOutboundBacklogFileIdRecords", "", true),
        (DfsReplicationManager.Namespace, "DfsrReplicatedFolderInfo", "CleanupConflictDirectory", "", false),
        (DfsReplicationManager.Namespace, "DfsrConnectionInfo", "ForceReplication", "", false),
        (DfsReplicationManager.Namespace, "DfsrConfig", "PollDsNow", "", false),
        (FileResourceManager.Namespace, "MSFT_FSRMQuota", "Update", "", false),
        (FileResourceManager.Namespace, "MSFT_FSRMQuota", "Reset", "", false),
        (FileResourceManager.Namespace, "MSFT_FSRMFileScreen", "Reset", "", false),
        (FileResourceManager.Namespace, "MSFT_FSRMStorageReport", "Start", "", false),
        (FileResourceManager.Namespace, "MSFT_FSRMStorageReport", "Stop", "", false),
        (FileResourceManager.Namespace, "MSFT_FSRMSettings", "SendTestEmail", "", false),
        (Cimv2, "Win32_OperatingSystem", "Reboot", "", false),
        (Cimv2, "StdRegProv", "EnumKey", @"SYSTEM\CurrentControlSet\Services\W32Time", true),
        (Cimv2, "StdRegProv", "GetMultiStringValue", @"SYSTEM\CurrentControlSet\Control\Session Manager", true),
        (Cimv2, "StdRegProv", "GetStringValue", @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", false),
        (Cimv2, "StdRegProv", "EnumKey", "SAM", false),
        (Cimv2, "StdRegProv", "EnumKey", "", false),
        (Cimv2, "StdRegProv", "SetStringValue", @"SYSTEM\CurrentControlSet\Control\Session Manager", false),
    ];

    public static TheoryData<string> Namespaces => [.. Calls.Select(c => c.Namespace).Distinct()];

    [Theory]
    [MemberData(nameof(Namespaces))]
    public async Task ViewersLookAndChangeNothing(string ns)
    {
        await using var host = new ProxyHost(repository: CreateServer()).Start(new ViewerPolicy());
        await using var client = new WinRmClient(host.Proxy.Client(), ns);
        await CheckAsync(client, ns, async call => Assert.Equal(
            "alice may only read", (await Assert.ThrowsAsync<WsManFaultException>(call)).Fault.Reason));
    }

    [Theory]
    [MemberData(nameof(Namespaces))]
    public async Task ViewersLookAndChangeNothingOverDcom(string ns)
    {
        await using var server = new DcomHost(CreateServer());
        await using var proxy = new DcomProxyHost(DcomProxyHost.To(server), new ViewerPolicy());
        await using var client = await WmiClient.ConnectAsync(proxy.Client(server.Port) with { Namespace = ns });
        await CheckAsync(client, ns, async call => Assert.Equal(
            Devolutions.IronMsrpc.Pdu.RpcStatus.ErrorAccessDenied, (await Assert.ThrowsAsync<RpcException>(call)).Status));
    }

    private static async Task CheckAsync(IWmiRowClient client, string ns, Func<Func<Task>, Task> refusedAsync)
    {
        foreach (var (_, className, method, key, isAllowed) in Calls.Where(c => c.Namespace == ns))
        {
            Task CallAsync() => client.InvokeRowAsync(className, method, key.Length == 0 ? [] : [("sSubKeyName", key)]);
            if (isAllowed)
            {
                await CallAsync();
            }
            else
            {
                await refusedAsync(CallAsync);
            }
        }

        var other = Calls.First(c => c.Namespace == ns).Class;
        Assert.Equal(0, await client.QueryRowsAsync($"SELECT * FROM {other}").CountAsync());
        await refusedAsync(() => client.DeleteRowAsync($"{other}.Name=\"a\""));
        if (client is WinRmClient)
        {
            // Over DCOM, the client reads the object first, and there is none.
            await refusedAsync(() => client.UpdateRowAsync($"{other}.Name=\"a\"", [("Name", "a")]));
        }
    }

    private static Repository CreateServer()
    {
        const string Key = """<QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>""";
        const string Static = """<QUALIFIER NAME="static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>""";
        const string In = """<QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>""";
        var repository = new Repository();
        foreach (var calls in Calls.GroupBy(c => (c.Namespace, c.Class)))
        {
            var (ns, className) = calls.Key;
            var methods = calls.Select(c => c.Method).Distinct().ToList();
            repository.AddClass(ns, $"""
                <CLASS NAME="{className}"><PROPERTY NAME="Name" TYPE="string">{Key}</PROPERTY>
                {string.Concat(methods.Select(m => $"""
                <METHOD NAME="{m}" TYPE="uint32">{Static}<PARAMETER NAME="sSubKeyName" TYPE="string">{In}</PARAMETER></METHOD>
                """))}</CLASS>
                """);
            foreach (var method in methods)
            {
                repository.OnMethod(ns, className, method, _ => [("ReturnValue", Value.Text("0"))]);
            }
        }

        return repository;
    }
}
