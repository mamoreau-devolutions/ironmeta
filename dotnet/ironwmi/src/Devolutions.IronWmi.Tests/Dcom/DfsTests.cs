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
    public async Task NamespaceChanges(WmiTransport transport)
    {
        var server = NamespaceServer();
        await using var host = await server.StartAsync(transport);
        var dfs = new DfsNamespaceManager(host.Client);
        var root = await dfs.CreateAsync(new NewDfsNamespace
        {
            Path = Root,
            Target = @"\\dc1\public",
            Settings = DfsSettings.HidesUnreadable,
            TimeToLive = TimeSpan.FromMinutes(10),
        });
        Assert.Equal(Root, root.Path);

        // A folder has only the first of the settings.
        var folder = await dfs.CreateFolderAsync(new NewDfsFolder
        {
            Path = Folder,
            Target = @"\\srv1\tools",
            Description = "Tools",
            Settings = DfsSettings.FailsBack | DfsSettings.SiteCost,
        });
        Assert.Equal(Folder, folder.Path);
        var rootTarget = Assert.Single(await dfs.GetTargetsAsync(root));
        var target = (await dfs.GetTargetsAsync(folder))[0];

        string[] accounts = [@"CONTOSO\eve", @"CONTOSO\bob"];
        var changes = new DfsChanges { Description = "", IsOnline = false, Settings = DfsSettings.None };
        await dfs.ChangeAsync(root, changes);
        await dfs.ChangeAsync(root, new());
        await dfs.GrantAdministrationAsync(root, accounts);
        await dfs.RevokeAdministrationAsync(root, accounts[..1]);
        await dfs.ChangeFolderAsync(folder, changes);
        await dfs.MoveFolderAsync(folder, $@"{Root}\old");
        var last = new DfsTargetChanges { IsOnline = true, Priority = DfsPriority.Last, Rank = 3 };
        await dfs.AddTargetAsync(root, @"\\dc2\public");
        await dfs.ChangeTargetAsync(rootTarget, last);
        await dfs.RemoveTargetAsync(rootTarget);
        await dfs.AddTargetAsync(folder, @"\\srv3\tools", last);
        await dfs.ChangeTargetAsync(target, last);
        await dfs.ChangeTargetAsync(target, new());
        await dfs.RemoveTargetAsync(target);
        await dfs.GrantAccessAsync(folder, accounts);
        await dfs.RefuseAccessAsync(folder, accounts[..1]);
        await dfs.RemoveAccessAsync(folder, accounts[..1]);
        await dfs.RemoveFolderAsync(folder);
        await dfs.RemoveWithFoldersAsync(root);

        // Without the classes, and without what was read.
        string[] expected =
        [
            @"NewNamespace Description= Flags=32 NamespaceRoot=\\contoso.com\public NamespaceRootTarget=\\dc1\public TimeToLive=600 Type=2",
            @"NewNamespaceFolder Description=Tools Flags=8 NamespacePath=\\contoso.com\public\tools\new TargetPath=\\srv1\tools",
            @"SetNamespace Description= Flags=0 NamespaceRoot=\\contoso.com\public State=3",
            @"SetNamespace GrantAdminAccess=CONTOSO\eve+CONTOSO\bob NamespaceRoot=\\contoso.com\public",
            @"SetNamespace NamespaceRoot=\\contoso.com\public RevokeAdminAccess=CONTOSO\eve",
            @"SetNamespaceFolder Description= Flags=0 NamespacePath=\\contoso.com\public\tools\new State=3",
            @"MoveNamespaceFolder NamespacePath=\\contoso.com\public\tools\new NewNamespacePath=\\contoso.com\public\old",
            @"AddNamespaceRootTarget NamespaceRoot=\\contoso.com\public RootTargetPath=\\dc2\public",
            @"SetNamespaceRootTarget NamespaceRoot=\\contoso.com\public ReferralPriorityClass=4 ReferralPriorityRank=3 RootTargetPath=\\dc1\public State=4",
            @"RemoveNamespaceRootTarget NamespaceRoot=\\contoso.com\public RootTargetPath=\\dc1\public",
            @"AddNamespaceFolderTarget NamespacePath=\\contoso.com\public\tools\new ReferralPriorityClass=4 ReferralPriorityRank=3 State=4 TargetPath=\\srv3\tools",
            @"SetNamespaceFolderTarget NamespacePath=\\contoso.com\public\tools\new ReferralPriorityClass=4 ReferralPriorityRank=3 State=4 TargetPath=\\srv1\tools",
            @"RemoveNamespaceFolderTarget NamespacePath=\\contoso.com\public\tools\new TargetPath=\\srv1\tools",
            @"GrantNamespaceAccessRights AccountName=CONTOSO\eve+CONTOSO\bob NamespacePath=\\contoso.com\public\tools\new",
            @"RevokeNamespaceAccessRights AccountName=CONTOSO\eve NamespacePath=\\contoso.com\public\tools\new",
            @"RemoveNamespaceAccessRights AccountName=CONTOSO\eve NamespacePath=\\contoso.com\public\tools\new",
            @"RemoveNamespaceFolder NamespacePath=\\contoso.com\public\tools\new",
            @"RemoveNamespace NamespaceRoot=\\contoso.com\public",
        ];
        Assert.Equal(
            expected, server.Calls.Select(c => c[(c.IndexOf(' ') + 1)..]).Where(c => !c.StartsWith("Get", StringComparison.Ordinal)));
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

        await replication.ReadConfigurationAsync("dc1.contoso.com");
        await replication.ReplicateNowAsync(connection, TimeSpan.FromMinutes(59.5));
        await replication.PauseAsync(connection, TimeSpan.FromMinutes(5));
        await replication.FollowScheduleAsync(connection);
        await replication.DeleteConflictFilesAsync(folder);
        Assert.Equal(
            [
                "F1 GetVersionVector",
                "F1 GetOutboundBacklogFileCount VersionVector=v1",
                "F1 GetOutboundBacklogFileIdRecords VersionVector=v1",
                "DfsrConfig PollDsNow DcDnsName=dc1.contoso.com",
                "C1 ForceReplication Bandwidth=15 DurationInMin=60 Mode=2",
                "C1 ForceReplication Bandwidth=15 DurationInMin=5 Mode=3",
                "C1 ForceReplication Bandwidth=15 DurationInMin=0 Mode=1",
                "F1 CleanupConflictDirectory",
            ],
            server.Calls);
    }

    /// <summary>The methods that change something.</summary>
    private static readonly (string Class, string Method, string Inputs)[] Changes =
    [
        (
            "MSFT_DFSNamespace",
            "NewNamespace",
            "NamespaceRoot:string NamespaceRootTarget:string Type:uint32 Flags:uint32 Description:string "
            + "State:uint32 TimeToLive:uint32"),
        (
            "MSFT_DFSNamespace",
            "SetNamespace",
            "NamespaceRoot:string Flags:uint32 Description:string State:uint32 TimeToLive:uint32 "
            + "GrantAdminAccess:string[] RevokeAdminAccess:string[]"),
        (
            "MSFT_DFSNamespace",
            "RemoveNamespace",
            "NamespaceRoot:string"),
        (
            "MSFT_DfsNamespaceFolder",
            "NewNamespaceFolder",
            "NamespacePath:string Flags:uint32 State:uint32 TimeToLive:uint32 Description:string "
            + "TargetPath:string TargetState:uint32"),
        (
            "MSFT_DfsNamespaceFolder",
            "SetNamespaceFolder",
            "NamespacePath:string Flags:uint32 State:uint32 TimeToLive:uint32 Description:string"),
        (
            "MSFT_DfsNamespaceFolder",
            "RemoveNamespaceFolder",
            "NamespacePath:string"),
        (
            "MSFT_DfsNamespaceFolder",
            "MoveNamespaceFolder",
            "NamespacePath:string NewNamespacePath:string"),
        (
            "MSFT_DfsNamespaceRootTarget",
            "AddNamespaceRootTarget",
            "NamespaceRoot:string RootTargetPath:string State:uint32 ReferralPriorityClass:sint32 "
            + "ReferralPriorityRank:uint32"),
        (
            "MSFT_DfsNamespaceRootTarget",
            "SetNamespaceRootTarget",
            "NamespaceRoot:string RootTargetPath:string State:uint32 ReferralPriorityClass:sint32 "
            + "ReferralPriorityRank:uint32"),
        (
            "MSFT_DfsNamespaceRootTarget",
            "RemoveNamespaceRootTarget",
            "NamespaceRoot:string RootTargetPath:string"),
        (
            "MSFT_DfsNamespaceFolderTarget",
            "AddNamespaceFolderTarget",
            "NamespacePath:string TargetPath:string State:uint32 ReferralPriorityClass:sint32 "
            + "ReferralPriorityRank:uint32"),
        (
            "MSFT_DfsNamespaceFolderTarget",
            "SetNamespaceFolderTarget",
            "NamespacePath:string TargetPath:string State:uint32 ReferralPriorityClass:sint32 "
            + "ReferralPriorityRank:uint32"),
        (
            "MSFT_DfsNamespaceFolderTarget",
            "RemoveNamespaceFolderTarget",
            "NamespacePath:string TargetPath:string"),
        (
            "MSFT_DfsNamespaceAccess",
            "GrantNamespaceAccessRights",
            "NamespacePath:string AccountName:string[] AccessType:uint32"),
        (
            "MSFT_DfsNamespaceAccess",
            "RevokeNamespaceAccessRights",
            "NamespacePath:string AccountName:string[] AccessType:uint32"),
        (
            "MSFT_DfsNamespaceAccess",
            "RemoveNamespaceAccessRights",
            "NamespacePath:string AccountName:string[] AccessType:uint32"),
    ];

    /// <summary>
    /// Only reads. With the variables of the live tests, and <c>IRONWMI_TEST_DFS=1</c> for a server that has DFS.
    /// </summary>
    [SkippableFact]
    public async Task ReadsWindows()
    {
        Skip.If(Environment.GetEnvironmentVariable("IRONWMI_TEST_DFS") != "1", "IRONWMI_TEST_DFS is not 1");
        var (winRm, dcom) = await WmiQueryClientTests.ConnectToWindowsAsync();
        await using var first = winRm;
        await using var second = dcom;
        var seen = new List<string>();
        foreach (var client in new[] { winRm, dcom })
        {
            var dfs = new DfsNamespaceManager(client);
            var found = new List<string>();
            foreach (var root in await dfs.ListAsync())
            {
                Assert.Equal(root.Path, (await dfs.GetAsync(root.Path)).Path, ignoreCase: true);
                Assert.NotEmpty(await dfs.GetTargetsAsync(root));
                found.Add($"{root.Path} {root.Kind} {root.Settings} {root.TimeToLive}");
                foreach (var folder in await dfs.GetFoldersAsync(root))
                {
                    var targets = (await dfs.GetTargetsAsync(folder)).Select(t => $"{t.Path} {t.Priority} {t.IsOnline}");
                    var access = await dfs.GetAccessAsync(folder);
                    found.Add($"{folder.Path} {folder.Settings} {string.Join(',', targets)} {access.Count}");
                }
            }

            var replication = new DfsReplicationManager(client);
            Assert.Equal(DfsReplicationServiceState.Running, (await replication.GetServiceAsync())?.State);
            found.AddRange((await replication.GetGroupsAsync()).Select(g => g.Name));
            found.AddRange((await replication.GetMembersAsync()).Select(m => m.Name));
            found.AddRange((await replication.GetConnectionsAsync()).Select(c => c.Partner));
            foreach (var folder in await replication.GetFoldersAsync())
            {
                found.Add($"{folder.Name} {folder.State}");
                if (folder.Path is not null)
                {
                    // Nothing is missing on the server that it is asked about itself.
                    var vector = await replication.GetVersionVectorAsync(folder);
                    Assert.Equal(0u, await replication.GetBacklogAsync(folder, vector));
                    Assert.Empty(await replication.GetBacklogFilesAsync(folder, vector));
                }
            }

            Assert.NotEmpty(found);
            Assert.True(seen.Count == 0 || seen.SequenceEqual(found), "the transports differ");
            seen = found;
        }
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
            string[] given = [$"cmdletOutput:string<{className}>[]"];
            var changes = Changes.Where(c => c.Class == className).ToArray();
            server.AddClass(
                className,
                properties,
                [
                    Method(method, true, inputs, given),
                    .. changes.Select(c => Method(c.Method, true, c.Inputs.Split(' '), given)),
                ]);
            foreach (var (_, change, _) in changes)
            {
                server.Repository.OnMethod(DfsNamespaceManager.Namespace, className, change, call =>
                {
                    Assert.Null(call.Target);
                    server.Record(className, change, call.Input);
                    return [];
                });
            }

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
            Method("CleanupConflictDirectory", false, [], []),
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
            "DfsrConnectionInfo",
            ["*ConnectionGuid:string", "State:uint32", "LastSuccessfulSyncTime:datetime"],
            Method("ForceReplication", false, ["Mode:uint32", "DurationInMin:uint32", "Bandwidth:uint32"], []));
        server.AddClass("DfsrConfig", ["*Name:string"], Method("PollDsNow", true, ["DcDnsName:string"], []));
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
        foreach (var (className, method, key) in new[]
        {
            ("DfsrConfig", "PollDsNow", null),
            ("DfsrConnectionInfo", "ForceReplication", "ConnectionGuid"),
            ("DfsrReplicatedFolderInfo", "CleanupConflictDirectory", "ReplicatedFolderGuid"),
        })
        {
            server.Repository.OnMethod(DfsReplicationManager.Namespace, className, method, call =>
            {
                server.Record(key is null ? className : call.Target!.Text(key)!, method, call.Input);
                return [("ReturnValue", Value.Text("0"))];
            });
        }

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
