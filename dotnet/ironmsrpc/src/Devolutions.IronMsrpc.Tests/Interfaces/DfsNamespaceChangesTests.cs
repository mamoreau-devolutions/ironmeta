using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DfsNamespaces;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Management = Devolutions.IronMsrpc.Interfaces.DfsNamespaces.DfsNamespaceManagement;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The changes of DFS namespaces: the stubs of the Rust crate <c>ironmsrpc-dfsnm</c>, and the client against a server that
/// makes them in its memory.
/// </summary>
public class DfsNamespaceChangesTests
{
    private const string Root = @"\\example.com\files";
    private const string Folder = Root + @"\new\one";
    private static readonly byte[] Descriptor = [1, 0, 4, 0x80];

    [Fact]
    public void Stubs()
    {
        DfsNamespacesTests.CheckStub(
            Management.Add.Request,
            ("p", "s", "t", null, (uint)DfsAddOptions.NewFolder),
            "02000000 00000000 02000000 70000000 02000000 00000000 02000000 73000000"
            + "00000200 02000000 00000000 02000000 74000000 00000000 01000000",
            "0200000000000000 0000000000000000 0200000000000000 70000000 00000000"
            + "0200000000000000 0000000000000000 0200000000000000 73000000 00000000"
            + "0000020000000000 0200000000000000 0000000000000000 0200000000000000 74000000 00000000"
            + "0000000000000000 01000000");
        var settings = new DfsSettings
        {
            Comment = "c",
            State = DfsState.Offline,
            TimeToLive = TimeSpan.FromSeconds(300.9),
            PropertyMask = DfsProperties.TargetFailback,
            Properties = DfsProperties.TargetFailback,
            SecurityDescriptor = [1, 0],
        };
        DfsNamespacesTests.CheckStub(
            Management.SetInfo.Request,
            ("p", null, null, 107, new() { Level = 107, Value = settings }),
            "02000000 00000000 02000000 70000000 00000000 00000000 6B000000"
            + "6B000000 00000200 04000200 03000000 2C010000 08000000 08000000 02000000 08000200"
            + "02000000 00000000 02000000 63000000 02000000 0100",
            "0200000000000000 0000000000000000 0200000000000000 70000000 00000000"
            + "0000000000000000 0000000000000000 6B000000 00000000"
            + "6B000000 00000000 0000020000000000"
            + "0400020000000000 03000000 2C010000 08000000 08000000 02000000 00000000 0800020000000000"
            + "0200000000000000 0000000000000000 0200000000000000 63000000 00000000 0200000000000000 0100");
        settings = new()
        {
            State = (DfsState)DfsTargetState.Offline,
            Priority = new(DfsPriorityClass.SiteCostHigh, 5),
        };
        DfsNamespacesTests.CheckStub(
            Management.SetInfo.Request,
            ("p", null, null, 106, new() { Level = 106, Value = settings }),
            "02000000 00000000 02000000 70000000 00000000 00000000 6A000000"
            + "6A000000 00000200 01000000 02000000 0500 0000",
            "0200000000000000 0000000000000000 0200000000000000 70000000 00000000"
            + "0000000000000000 0000000000000000 6A000000 00000000"
            + "6A000000 00000000 0000020000000000 01000000 02000000 0500 0000");
        DfsNamespacesTests.CheckStub(
            Management.AddRootTarget.Request,
            (null, null, 2, null, true, 0),
            "00000000 00000000 02000000 00000000 01 000000 00000000",
            "0000000000000000 0000000000000000 02000000 00000000 0000000000000000 01 000000 00000000");
    }

    /// <summary>A pointer to a pointer to a structure that ends with an array.</summary>
    [Fact]
    public void RootLists()
    {
        DfsNamespacesTests.CheckStub(
            Management.RemoveDomainRoot.Response,
            (new() { Targets = ["s"] }, 0),
            "00000200 04000200 01000000 01000000 08000200 02000000 00000000 02000000 73000000 00000000",
            "0000020000000000 0400020000000000 0100000000000000 01000000 00000000 0800020000000000"
            + "0200000000000000 0000000000000000 0200000000000000 73000000 00000000");
        DfsNamespacesTests.CheckStub(
            Management.AddDomainRoot.Response,
            (new(), 5),
            "00000200 00000000 05000000",
            "0000020000000000 0000000000000000 05000000");

        // Nine parameters, two of them in a pair.
        DfsNamespacesTests.CheckStub(
            Management.AddDomainRoot.Request,
            ("s", "d", "r", "n", ("", "CN"), true, 0, new()),
            "020000000000000002000000730000000200000000000000020000006400000002000000000000000200000072000000"
            + "0200000000000000020000006E0000000100000000000000010000000000000003000000000000000300000043004E00"
            + "00000100000000000000020000000000",
            "020000000000000000000000000000000200000000000000730000000000000002000000000000000000000000000000"
            + "020000000000000064000000000000000200000000000000000000000000000002000000000000007200000000000000"
            + "0200000000000000000000000000000002000000000000006E0000000000000001000000000000000000000000000000"
            + "0100000000000000000000000000000003000000000000000000000000000000030000000000000043004E0000000100"
            + "000000000000000000000200000000000000000000000000");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChangesFoldersAndTargets(bool ndr64)
    {
        var server = new Namespaces();
        await using var rpc = await server.ConnectAsync(ndr64);
        var client = new DfsNamespaceClient(rpc);

        await client.CreateFolderAsync(Folder, "fs1", "one", "First");
        await FailsAsync(DfsStatus.FileExists, () => client.CreateFolderAsync(Folder, "fs2", "one"));
        await client.AddTargetAsync(Folder, "fs2", @"one\deeper");
        await FailsAsync(DfsStatus.FileExists, () => client.AddTargetAsync(Folder, "fs2", @"one\deeper"));
        await FailsAsync(DfsStatus.ShareNotFound, () => client.AddTargetAsync(Folder, "gone", "one"));
        await client.AddTargetAsync(Folder, "gone", "one", isUnchecked: true);
        var now = await client.GetEntryAsync(Folder, DfsDetail.FullWithSecurity);
        Assert.Equal(("First", 3u, @"one\deeper"), (now.Comment, now.TargetCount, now.Targets![1].Share));

        await client.SetCommentAsync(Folder, "Second");
        await client.SetStateAsync(Folder, DfsState.Offline);
        await client.SetTimeToLiveAsync(Folder, TimeSpan.FromSeconds(60));
        await client.SetPropertiesAsync(Folder, DfsProperties.InsiteReferrals, DfsProperties.InsiteReferrals);
        await client.SetSecurityDescriptorAsync(Folder, Descriptor);
        now = await client.GetEntryAsync(Folder, DfsDetail.FullWithSecurity);
        Assert.Equal(
            ("Second", DfsState.Offline, TimeSpan.FromSeconds(60)), (now.Comment, now.State, now.TimeToLive));
        Assert.Equal(DfsProperties.InsiteReferrals | DfsProperties.TargetFailback, now.Properties);
        Assert.Equal(Descriptor, now.SecurityDescriptor);

        var settings = new DfsSettings
        {
            Comment = "Third",
            State = DfsState.Online,
            TimeToLive = TimeSpan.FromSeconds(90),
            PropertyMask = DfsProperties.TargetFailback,
        };
        await client.SetSettingsAsync(Folder, settings);
        now = await client.GetEntryAsync(Folder, DfsDetail.FullWithSecurity);

        // Nothing of these is sent: the server would get no descriptor, or 0 seconds.
        var almost = TimeSpan.FromMilliseconds(999);
        foreach (var refused in new Func<Task>[]
        {
            () => client.SetSecurityDescriptorAsync(Folder, []),
            () => client.SetSettingsAsync(Folder, settings with { SecurityDescriptor = [] }),
            () => client.SetTimeToLiveAsync(Folder, almost),
            () => client.SetTimeToLiveAsync(Folder, TimeSpan.FromSeconds(-1)),
            () => client.SetSettingsAsync(Folder, settings with { TimeToLive = almost }),
        })
        {
            await Assert.ThrowsAnyAsync<ArgumentException>(refused);
        }

        Assert.Equal(TimeSpan.FromSeconds(90), (await client.GetEntryAsync(Folder)).TimeToLive);
        Assert.Equal(
            ("Third", DfsState.Online, DfsProperties.InsiteReferrals), (now.Comment, now.State, now.Properties));
        Assert.Equal(Descriptor, now.SecurityDescriptor);
        await client.SetSettingsAsync(Folder, settings with { SecurityDescriptor = [1, 0] });
        Assert.Equal([1, 0], await client.GetSecurityDescriptorAsync(Folder));

        var first = new DfsTargetPriority(DfsPriorityClass.GlobalHigh, 1);
        var last = new DfsTargetPriority(DfsPriorityClass.GlobalLow, 31);
        await client.SetTargetStateAsync(Folder, "fs1", "one", isOnline: false);
        await client.SetTargetPriorityAsync(Folder, "fs1", "one", first);
        await client.SetTargetAsync(Folder, "gone", "one", isOnline: false, last);
        now = await client.GetEntryAsync(Folder);
        Assert.Equal(
            [
                (DfsTargetState.Offline, first),
                (DfsTargetState.Online, default(DfsTargetPriority)),
                (DfsTargetState.Offline, last),
            ],
            now.Targets!.Select(t => (t.State, t.Priority!.Value)));
        await FailsAsync(
            DfsStatus.FileNotFound, () => client.SetTargetStateAsync(Folder, "fs9", "one", isOnline: true));

        await client.CreateFolderAsync(Root + @"\a", "fs1", "a");
        await client.MoveFolderAsync(Root + @"\new", Root + @"\elsewhere");
        await FailsAsync(DfsStatus.NotFound, () => client.GetEntryAsync(Folder));
        const string Moved = Root + @"\elsewhere\one";
        await FailsAsync(DfsStatus.FileExists, () => client.MoveFolderAsync(Moved, Root + @"\a"));
        await client.MoveFolderAsync(Moved, Root + @"\a", replace: true);
        Assert.Equal("Third", await client.GetCommentAsync(Root + @"\a"));

        await client.RemoveTargetAsync(Root + @"\a", "gone", "one");
        await FailsAsync(DfsStatus.FileNotFound, () => client.RemoveTargetAsync(Root + @"\a", "gone", "one"));
        await client.RemoveFolderAsync(Root + @"\a");
        await FailsAsync(DfsStatus.NotFound, () => client.RemoveFolderAsync(Root + @"\a"));

        // The last target takes the folder with it.
        await client.CreateFolderAsync(Root + @"\c", "fs1", "c");
        await client.RemoveTargetAsync(Root + @"\c", "fs1", "c");
        await FailsAsync(DfsStatus.NotFound, () => client.GetEntryAsync(Root + @"\c"));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CreatesAndRemovesNamespaces(bool ndr64)
    {
        var server = new Namespaces();
        await using var rpc = await server.ConnectAsync(ndr64);
        var client = new DfsNamespaceClient(rpc);

        await client.CreateStandaloneNamespaceAsync("fs1", "own", "Mine");
        await FailsAsync(DfsStatus.AlreadyExists, () => client.CreateStandaloneNamespaceAsync("fs1", "own"));
        var own = await client.GetEntryAsync(@"\\fs1\own");
        Assert.Equal((DfsNamespaceKind.Standalone, "Mine"), (own.Kind, own.Comment));
        await client.RemoveStandaloneNamespaceAsync("fs1", "own");
        await FailsAsync(DfsStatus.NotFound, () => client.RemoveStandaloneNamespaceAsync("fs1", "own"));

        const string Team = @"\\example.com\team";
        await client.CreateDomainNamespaceAsync(Team, @"\\fs1\team", comment: "Team");
        await FailsAsync(DfsStatus.AlreadyExists, () => client.CreateDomainNamespaceAsync(Team, @"\\fs1\team"));
        await client.AddRootTargetAsync(Team, @"\\fs2\team");
        await client.AddRootTargetAsync(Team, @"\\fs3\team");
        Assert.Equal(3u, (await client.GetEntryAsync(Team)).TargetCount);
        await FailsAsync(DfsStatus.FileNotFound, () => client.RemoveRootTargetAsync(Team, @"\\fs2\team"));
        await client.RemoveRootTargetAsync(Team, @"\\fs2\team", isForced: true);

        // The older operations say who else has to know.
        var (list, status) = await rpc.CallAsync(
            Management.RemoveDomainRoot, ("fs3", "dc1", "team", "team", 0u, new DfsRootList()));
        Assert.Equal(0u, status);
        Assert.Equal([@"\\fs1\team"], list!.Targets);
        (list, status) = await rpc.CallAsync(
            Management.AddDomainRoot,
            ("fs4", "dc1", "team", "team", ("Team", "CN=team,CN=Dfs-Configuration"), false, 0u, new DfsRootList()));
        Assert.Equal(0u, status);
        Assert.Equal([@"\\fs1\team", @"\\fs4\team"], list!.Targets);

        await client.RemoveRootTargetAsync(Team, @"\\fs4\team", isForced: true);
        await client.RemoveRootTargetAsync(Team, @"\\fs1\team");
        await FailsAsync(DfsStatus.NotFound, () => client.GetEntryAsync(Team));
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>The changes, as MS-DFSNM 3.1.4 has them. The server is <c>fs1</c>.</summary>
    private sealed class Namespaces
    {
        /// <summary>The root of each namespace, then its folders.</summary>
        private readonly List<List<DfsEntry>> _all =
            [[Entry(Root, DfsNamespaceKind.DomainBased, "", "fs1", "files")]];

        public Task<RpcClient> ConnectAsync(bool ndr64)
        {
            var service = new RpcService(Management.Interface)
                .Serve(Management.GetInfo, (_, r) =>
                {
                    var entry = _all.SelectMany(n => n).FirstOrDefault(e => e.Path == r.Path);
                    return (new() { Level = r.Level, Value = entry }, entry is null ? DfsStatus.NotFound : 0);
                })
                .Serve(Management.Add, (_, r) => Add(r))
                .Serve(Management.Remove, (_, r) => Remove(r.Path, r.ServerName, r.ShareName))
                .Serve(Management.SetInfo, (_, r) =>
                {
                    Assert.Equal(r.Level, r.Info.Level);
                    return Set(r.Path, r.ServerName, r.ShareName, r.Level, r.Info.Value!);
                })
                .Serve(Management.Move, (_, r) => Move(r.Path, r.NewPath, r.Flags))
                .Serve(Management.AddStandaloneRoot, (_, r) => Create(Entry(
                    $@"\\{r.ServerName}\{r.RootShare}",
                    DfsNamespaceKind.Standalone,
                    r.Comment,
                    r.ServerName,
                    r.RootShare)))
                .Serve(Management.RemoveStandaloneRoot, (_, r) =>
                    RemoveRoot($@"\\{r.ServerName}\{r.RootShare}", r.ServerName, r.RootShare))
                .Serve(Management.AddRootTarget, (_, r) =>
                {
                    var (server, share) = Split(r.Target!);
                    Assert.Equal(r.IsNew ? 2u : 0, r.MajorVersion);
                    return r.IsNew
                        ? Create(Entry(r.Path!, DfsNamespaceKind.DomainBased, r.Comment!, server, share))
                        : AddRoot(r.Path!, server, share);
                })
                .Serve(Management.RemoveRootTarget, (_, r) =>
                {
                    var (server, share) = Split(r.Target!);
                    return server == "fs1" || r.Flags == Management.RemoveForced
                        ? RemoveRoot(r.Path!, server, share)
                        : DfsStatus.FileNotFound;
                })
                .Serve(Management.AddDomainRoot, (_, r) =>
                {
                    Assert.Equal((("Team", "CN=team,CN=Dfs-Configuration"), false), (r.Texts, r.IsNew));
                    var path = @"\\example.com\" + r.Name;
                    var status = AddRoot(path, r.ServerName, r.RootShare);
                    return (TargetsOf(path), status);
                })
                .Serve(Management.RemoveDomainRoot, (_, r) =>
                {
                    Assert.Equal(new DfsRootList(), r.RootList);
                    var path = @"\\example.com\" + r.Name;
                    var status = RemoveRoot(path, r.ServerName, r.RootShare);
                    return (TargetsOf(path), status);
                });
            return TestServer.ConnectAsync(
                new RpcServer([service]), new Binder(new BindConfig(Management.Interface) { Ndr64 = ndr64 }));
        }

        private static DfsTarget Target(string server, string share) =>
            new() { Server = server, Share = share, State = DfsTargetState.Online, Priority = default(DfsTargetPriority) };

        private static DfsEntry Entry(string path, DfsNamespaceKind kind, string comment, string server, string share)
        {
            return new()
            {
                Path = path,
                Kind = kind,
                Comment = comment,
                State = DfsState.Ok,
                TimeToLive = TimeSpan.FromSeconds(300),
                Properties = DfsProperties.TargetFailback,
                TargetCount = 1,
                Targets = [Target(server, share)],
            };
        }

        private static (string Server, string Share) Split(string target)
        {
            var parts = target[2..].Split('\\', 2);
            return (parts[0], parts[1]);
        }

        private static DfsTarget? Find(DfsEntry entry, string server, string share) =>
            entry.Targets!.FirstOrDefault(t => t.Server == server && t.Share == share);

        private static void SetTargets(DfsEntry entry, IEnumerable<DfsTarget> targets)
        {
            entry.Targets = [.. targets];
            entry.TargetCount = (uint)entry.Targets.Count;
        }

        private static bool IsBelow(string path, string parent) =>
            path == parent || path.StartsWith(parent + @"\", StringComparison.Ordinal);

        private DfsRootList TargetsOf(string path) => new()
        {
            Targets = [.. _all.First(n => n[0].Path == path)[0].Targets!.Select(t => $@"\\{t.Server}\{t.Share}")],
        };

        private uint Add((string Path, string ServerName, string? ShareName, string? Comment, uint Flags) request)
        {
            var options = (DfsAddOptions)request.Flags;
            if (request.ServerName == "gone" && !options.HasFlag(DfsAddOptions.Unchecked))
            {
                return DfsStatus.ShareNotFound;
            }

            var entries = _all.Find(n => IsBelow(request.Path, n[0].Path));
            if (entries is null)
            {
                return DfsStatus.NotFound;
            }

            var entry = entries.Find(e => e.Path == request.Path);
            if (entry is null)
            {
                entries.Add(Entry(
                    request.Path, entries[0].Kind!.Value, request.Comment ?? "", request.ServerName, request.ShareName!));
                return DfsStatus.Success;
            }

            if (options.HasFlag(DfsAddOptions.NewFolder)
                || Find(entry, request.ServerName, request.ShareName!) is not null)
            {
                return DfsStatus.FileExists;
            }

            SetTargets(entry, entry.Targets!.Append(Target(request.ServerName, request.ShareName!)));
            return DfsStatus.Success;
        }

        private uint Remove(string path, string? server, string? share)
        {
            var entries = _all.Find(n => n.Skip(1).Any(e => e.Path == path));
            if (entries is null)
            {
                return DfsStatus.NotFound;
            }

            var entry = entries.Single(e => e.Path == path);
            if (server is not null)
            {
                var target = Find(entry, server, share!);
                if (target is null)
                {
                    return DfsStatus.FileNotFound;
                }

                SetTargets(entry, entry.Targets!.Where(t => t != target));
            }

            if (server is null || entry.TargetCount == 0)
            {
                entries.Remove(entry);
            }

            return DfsStatus.Success;
        }

        private uint Set(string path, string? server, string? share, uint level, DfsSettings settings)
        {
            var entry = _all.SelectMany(n => n).FirstOrDefault(e => e.Path == path);
            if (entry is null)
            {
                return DfsStatus.NotFound;
            }

            if (server is not null)
            {
                var target = Find(entry, server, share!);
                if (target is null)
                {
                    return DfsStatus.FileNotFound;
                }

                target.State = level is 101 or 106 ? (DfsTargetState)settings.State : target.State;
                target.Priority = level is 104 or 106 ? settings.Priority : target.Priority;
                return DfsStatus.Success;
            }

            var isAll = level is 105 or 107;
            entry.Comment = isAll || level == 100 ? settings.Comment : entry.Comment;
            entry.State = isAll || level == 101 ? settings.State : entry.State;
            entry.TimeToLive = isAll || level == 102 ? settings.TimeToLive : entry.TimeToLive;
            entry.SecurityDescriptor = level is 107 or 150 ? settings.SecurityDescriptor : entry.SecurityDescriptor;
            if (isAll || level == 103)
            {
                entry.Properties = (entry.Properties & ~settings.PropertyMask)
                    | (settings.Properties & settings.PropertyMask);
            }

            return DfsStatus.Success;
        }

        private uint Move(string path, string newPath, uint flags)
        {
            var entries = _all.Find(n => IsBelow(path, n[0].Path));
            if (entries is null)
            {
                return DfsStatus.NotFound;
            }

            if (entries.Exists(e => e.Path == newPath) && flags != Management.MoveReplace)
            {
                return DfsStatus.FileExists;
            }

            entries.RemoveAll(e => e.Path == newPath);
            var moved = entries.FindAll(e => IsBelow(e.Path, path));
            moved.ForEach(e => e.Path = newPath + e.Path[path.Length..]);
            return moved.Count == 0 ? DfsStatus.NotFound : DfsStatus.Success;
        }

        private uint Create(DfsEntry root)
        {
            if (_all.Exists(n => n[0].Path == root.Path))
            {
                return DfsStatus.AlreadyExists;
            }

            _all.Add([root]);
            return DfsStatus.Success;
        }

        private uint AddRoot(string path, string server, string share)
        {
            var root = _all.Find(n => n[0].Path == path)?[0];
            if (root is null)
            {
                return DfsStatus.NotFound;
            }

            SetTargets(root, root.Targets!.Append(Target(server, share)));
            return DfsStatus.Success;
        }

        private uint RemoveRoot(string path, string server, string share)
        {
            var entries = _all.Find(n => n[0].Path == path);
            if (entries is null)
            {
                return DfsStatus.NotFound;
            }

            var target = Find(entries[0], server, share);
            if (target is null)
            {
                return DfsStatus.FileNotFound;
            }

            SetTargets(entries[0], entries[0].Targets!.Where(t => t != target));
            if (entries[0].TargetCount == 0)
            {
                _all.Remove(entries);
            }

            return DfsStatus.Success;
        }
    }
}
