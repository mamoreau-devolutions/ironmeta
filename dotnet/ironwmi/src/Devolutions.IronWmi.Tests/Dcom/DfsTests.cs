using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The namespaces and the replication of DFS, as in Rust's <c>common/file_services.rs</c>.</summary>
public class DfsTests
{
    private const string Root = @"\\contoso.com\public";
    private const string Folder = @"\\contoso.com\public\tools\new";
    private const string Time = "20261224120000.000000+000";

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Namespaces(WmiTransport transport)
    {
        var server = NamespaceServer();
        await using var host = await server.StartAsync(transport);
        var dfs = new DfsNamespaceManager(host.Client);
        var root = Assert.Single(await dfs.ListAsync());
        Assert.Equal((Root, DfsNamespaceKind.DomainV2, true), (root.Path, root.Kind, root.IsOnline));
        Assert.Equal(TimeSpan.FromMinutes(5), root.TimeToLive);
        Assert.Equal(DfsSettings.FailsBack | DfsSettings.SiteCost | DfsSettings.HidesUnreadable, root.Settings);
        Assert.Equal([@"CONTOSO\Domain Admins", @"NT AUTHORITY\SYSTEM"], root.Administrators);
        Assert.Equal(Root, (await dfs.GetAsync(Root)).Path);
        Assert.Single(await dfs.ListAsync("contoso.com"));

        var folder = Assert.Single(await dfs.GetFoldersAsync(root));
        Assert.Equal(
            (Folder, "Tools", false, DfsSettings.InSiteOnly),
            (folder.Path, folder.Description, folder.IsOnline, folder.Settings));
        var target = Assert.Single(await dfs.GetTargetsAsync(root));
        Assert.Equal((@"\\dc1\public", DfsPriority.Normal), (target.Path, target.Priority));
        Assert.Equal(
            [(@"\\srv1\tools", DfsPriority.First, 1u), (@"\\srv2\tools", DfsPriority.Last, 1u)],
            (await dfs.GetTargetsAsync(folder)).Select(t => (t.Path, t.Priority, t.Rank)));
        Assert.Equal([@"CONTOSO\eve"], await dfs.GetAccessAsync(folder));
        Assert.Equal(
            [
                $"MSFT_DFSNamespace GetNamespaces NamespaceRoot={Root}",
                "MSFT_DFSNamespace GetNamespaces Domain=contoso.com",
                $@"MSFT_DfsNamespaceFolder GetNamespaceFolder NamespacePath={Root}\*",
                $"MSFT_DfsNamespaceRootTarget GetNamespaceRootTarget NamespaceRoot={Root}",
                $"MSFT_DfsNamespaceFolderTarget GetNamespaceFolderTarget NamespacePath={Folder}",
                $"MSFT_DfsNamespaceAccess GetNamespaceAccessRights NamespacePath={Folder}",
            ],
            server.Calls);
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Replication(WmiTransport transport)
    {
        var server = ReplicationServer();
        await using var host = await server.StartAsync(transport);
        var replication = new DfsReplicationManager(host.Client);
        var service = await replication.GetServiceAsync();
        Assert.NotNull(service);
        Assert.Equal(DfsReplicationServiceState.Running, service.State);
        Assert.Equal(new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero), service.Started);
        Assert.Null(service.LastPoll);
        var group = Assert.Single(await replication.GetGroupsAsync());
        Assert.Equal(("Tools", false), (group.Name, group.IsSysvol));
        var member = Assert.Single(await replication.GetMembersAsync());
        Assert.Equal((group.Id, "SRV1"), (member.GroupId, member.Name));
        var connection = Assert.Single(await replication.GetConnectionsAsync());
        Assert.Equal(
            ("SRV2", true, DfsReplicationConnectionState.Online, service.Started),
            (connection.Partner, connection.IsInbound, connection.State, connection.LastSuccess));

        var folders = await replication.GetFoldersAsync();
        Assert.Equal(["tools", "off"], folders.Select(f => f.Name));
        var folder = folders[0];
        Assert.Equal((DfsReplicatedFolderState.InitialSync, 12u, 5u), (folder.State, folder.StagingUse, folder.Error));
        Assert.Equal((true, true, false), (folder.IsEnabled, folder.IsReadOnly, folder.IsPrimary));
        Assert.Equal((null, null), (folders[1].State, folders[1].Path));
        var vector = await replication.GetVersionVectorAsync(folder);
        Assert.Equal(250u, await replication.GetBacklogAsync(folder, vector));
        Assert.Equal(@"D:\Tools\a.txt", Assert.Single(await replication.GetBacklogFilesAsync(folder, vector)).Path);
        await Assert.ThrowsAsync<ArgumentException>(() => replication.GetVersionVectorAsync(folders[1]));
        Assert.Equal(
            [
                "F1 GetVersionVector",
                "F1 GetOutboundBacklogFileCount VersionVector=v1",
                "F1 GetOutboundBacklogFileIdRecords VersionVector=v1",
            ],
            server.Calls);
    }

    private static Instance Target(string className, string path, string target, string priority) => New(
        className,
        ("NamespacePath", path),
        ("TargetPath", target),
        ("State", "4"),
        ("ReferralPriorityClass", priority),
        ("ReferralPriorityRank", "1"));

    /// <summary>Its methods give no <c>ReturnValue</c>, as those of Windows.</summary>
    private static ServerClasses NamespaceServer()
    {
        var server = new ServerClasses(DfsNamespaceManager.Namespace);
        string[] link =
            ["*NamespacePath:string", "Description:string", "Flags:uint32", "State:uint32", "TimeToLive:uint32"];
        string[] target =
        [
            "*NamespacePath:string", "*TargetPath:string", "ReferralPriorityClass:sint32", "ReferralPriorityRank:uint32",
            "State:uint32",
        ];
        var root = New(
            "MSFT_DFSNamespace",
            ("NamespacePath", Root),
            ("Flags", "44"),
            ("State", "4"),
            ("TimeToLive", "300"),
            ("Type", "2"))
            .With("GrantAdminAccess", new Value.ArrayValue(
                [Value.Text(@"CONTOSO\Domain Admins"), Value.Text(@"NT AUTHORITY\SYSTEM")]));
        Add(
            "MSFT_DFSNamespace",
            [.. link, "GrantAdminAccess:string[]", "Type:uint32"],
            "GetNamespaces",
            ["Domain:string", "NamespaceRoot:string", "Server:string"],
            root);
        Add(
            "MSFT_DfsNamespaceFolder",
            link,
            "GetNamespaceFolder",
            ["NamespacePath:string"],
            New(
                "MSFT_DfsNamespaceFolder",
                ("NamespacePath", Folder),
                ("Description", "Tools"),
                ("Flags", "1"),
                ("State", "3"),
                ("TimeToLive", "1800")));
        Add(
            "MSFT_DfsNamespaceRootTarget",
            target,
            "GetNamespaceRootTarget",
            ["NamespaceRoot:string", "RootTargetPath:string"],
            Target("MSFT_DfsNamespaceRootTarget", Root, @"\\dc1\public", "0"));
        Add(
            "MSFT_DfsNamespaceFolderTarget",
            target,
            "GetNamespaceFolderTarget",
            ["NamespacePath:string", "TargetPath:string"],
            Target("MSFT_DfsNamespaceFolderTarget", Folder, @"\\srv1\tools", "1"),
            Target("MSFT_DfsNamespaceFolderTarget", Folder, @"\\srv2\tools", "4"));
        Add(
            "MSFT_DfsNamespaceAccess",
            ["*AccountName:string", "*NamespacePath:string", "AccessType:uint32"],
            "GetNamespaceAccessRights",
            ["NamespacePath:string"],
            New("MSFT_DfsNamespaceAccess", ("AccountName", @"CONTOSO\eve"), ("AccessType", "1")));
        server.Repository.Add(DfsNamespaceManager.Namespace, root);
        return server;

        void Add(string className, string[] properties, string method, string[] inputs, params Instance[] output)
        {
            server.AddClass(className, properties, Method(method, true, inputs, [$"cmdletOutput:string<{className}>[]"]));
            server.Repository.OnMethod(DfsNamespaceManager.Namespace, className, method, call =>
            {
                Assert.Null(call.Target);
                server.Record(className, method, call.Input);
                return [("cmdletOutput", new Value.ArrayValue([.. output.Select(o => new Value.InstanceValue(o))]))];
            });
        }
    }

    private static ServerClasses ReplicationServer()
    {
        var server = new ServerClasses(DfsReplicationManager.Namespace);
        string[] vector = ["VersionVector:string"];
        server.AddClass("DfsrInfo", ["State:uint8", "ServiceStartTime:datetime", "LastErrorCode:uint32"]);
        server.AddClass(
            "DfsrReplicationGroupConfig",
            ["*ReplicationGroupGuid:string", "ReplicationGroupName:string", "ReplicationGroupType:uint32"]);
        server.AddClass(
            "DfsrLocalMemberConfig", ["*MemberGuid:string", "ReplicationGroupGuid:string", "MemberName:string"]);
        server.AddClass(
            "DfsrReplicatedFolderConfig",
            [
                "*ReplicatedFolderGuid:string", "ReplicatedFolderName:string", "RootPath:string", "StagingSizeInMb:uint32",
                "Enabled:boolean", "ReadOnly:boolean", "IsPrimary:boolean",
            ]);
        server.AddClass(
            "DfsrReplicatedFolderInfo",
            ["*ReplicatedFolderGuid:string", "State:uint8", "CurrentStageSizeInMb:uint32", "LastErrorCode:uint32"],
            Method("GetVersionVector", false, [], vector),
            Method("GetOutboundBacklogFileCount", false, vector, ["BacklogFileCount:uint32", "IdRecordIndex:uint32"]),
            Method(
                "GetOutboundBacklogFileIdRecords",
                false,
                vector,
                ["BacklogIdRecords:string<DfsrIdRecordInfo>[]", "IdRecordIndex:uint32"]));
        server.AddClass(
            "DfsrConnectionConfig",
            ["*ConnectionGuid:string", "PartnerName:string", "Inbound:boolean", "Enabled:boolean"]);
        server.AddClass(
            "DfsrConnectionInfo", ["*ConnectionGuid:string", "State:uint32", "LastSuccessfulSyncTime:datetime"]);
        server.AddClass(
            "DfsrIdRecordInfo", ["*Uid:string", "FileName:string", "FullPathName:string", "UpdateTime:datetime"]);
        server.Add("DfsrInfo", ("State", "1"), ("ServiceStartTime", Time), ("LastErrorCode", "0"));
        server.Add(
            "DfsrReplicationGroupConfig",
            ("ReplicationGroupGuid", "G1"),
            ("ReplicationGroupName", "Tools"),
            ("ReplicationGroupType", "0"));
        server.Add("DfsrLocalMemberConfig", ("MemberGuid", "M1"), ("ReplicationGroupGuid", "G1"), ("MemberName", "SRV1"));
        server.Add(
            "DfsrReplicatedFolderConfig",
            ("ReplicatedFolderGuid", "f1"),
            ("ReplicatedFolderName", "tools"),
            ("RootPath", @"D:\Tools"),
            ("StagingSizeInMb", "4096"),
            ("Enabled", "true"),
            ("ReadOnly", "true"));
        server.Add(
            "DfsrReplicatedFolderConfig",
            ("ReplicatedFolderGuid", "F2"),
            ("ReplicatedFolderName", "off"),
            ("Enabled", "false"));
        server.Add(
            "DfsrReplicatedFolderInfo",
            ("ReplicatedFolderGuid", "F1"),
            ("State", "2"),
            ("CurrentStageSizeInMb", "12"),
            ("LastErrorCode", "5"));
        server.Add(
            "DfsrConnectionConfig",
            ("ConnectionGuid", "C1"),
            ("PartnerName", "SRV2"),
            ("Inbound", "true"),
            ("Enabled", "true"));
        server.Add("DfsrConnectionInfo", ("ConnectionGuid", "C1"), ("State", "1"), ("LastSuccessfulSyncTime", Time));
        var file = New(
            "DfsrIdRecordInfo", ("FileName", "a.txt"), ("FullPathName", @"D:\Tools\a.txt"), ("UpdateTime", Time));
        foreach (var (method, output) in new (string, (string, Value))[]
        {
            ("GetVersionVector", ("VersionVector", Value.Text("v1"))),
            ("GetOutboundBacklogFileCount", ("BacklogFileCount", Value.Text("250"))),
            ("GetOutboundBacklogFileIdRecords",
                ("BacklogIdRecords", new Value.ArrayValue([new Value.InstanceValue(file)]))),
        })
        {
            server.Repository.OnMethod(DfsReplicationManager.Namespace, "DfsrReplicatedFolderInfo", method, call =>
            {
                server.Record(call.Target!.Text("ReplicatedFolderGuid")!, method, call.Input);
                return [("ReturnValue", Value.Text("0")), output];
            });
        }

        return server;
    }
}
