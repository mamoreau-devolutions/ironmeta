using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;
using static Devolutions.IronSmb.Tests.Client.FileTests;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>DFS namespaces: referrals, <c>STATUS_PATH_NOT_COVERED</c> and resolution across servers.</summary>
public abstract class DfsTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : DfsTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));

        /// <summary>
        /// A domain-based namespace: a DC referral to the domain name lists its DCs, a root referral from one of them
        /// names the namespace root, and the root's link leads to the share ([MS-DFSC] 3.1.4.1).
        /// </summary>
        [Fact]
        public async Task FollowsDomainNamespaces()
        {
            await using var server = StartDomain();
            await File.WriteAllTextAsync(server.PathOf("docs/report.txt"), "in the domain");

            // The referrals as a DC answers them.
            var session = await server.AuthenticateAsync();
            var controllers = Assert.Single((await session.GetDfsReferralAsync(@"\corp.example")).Referrals);
            Assert.Equal(@"\corp.example", controllers.DfsPath);
            Assert.Equal([@"\dc1.corp.example", @"\dc2.corp.example"], controllers.ExpandedNames);
            var shortNames = await session.GetDfsReferralAsync(@"\\CORP");
            Assert.Equal([@"\dc1", @"\dc2"], shortNames.Referrals[0].ExpandedNames);
            var root = (await session.GetDfsReferralAsync(@"\corp.example\ns")).Referrals[0];
            Assert.True(root.IsRoot);
            Assert.Equal(@"\nsserver\nsroot", root.NetworkAddress);
            await FailsAsync(NtStatus.NotFound, () => session.GetDfsReferralAsync(@"\corp.example\nothing"));

            await using var resolver = MakeResolver(_ => server.Address);
            var found = await resolver.ResolveAsync(@"\\corp.example\ns\docs\report.txt");
            Assert.Equal(@"\\files\data\docs\report.txt", found.Unc);
            Assert.Equal("in the domain", Encoding.UTF8.GetString(await found.Tree.ReadAllBytesAsync(found.Path)));
            var top = await resolver.ResolveAsync(@"\\CORP\ns\plain.txt");
            Assert.True(top.Tree.IsDfs);
            Assert.Equal(@"\\nsserver\nsroot\plain.txt", top.Unc);

            // SYSVOL goes to a DC: this one has no such share. A name that is no domain is a server.
            await FailsAsync(
                NtStatus.BadNetworkName, () => resolver.ResolveAsync(@"\\corp.example\SYSVOL\policies"));
            Assert.Equal(
                @"\\localhost\data\x.txt", (await resolver.ResolveAsync(@"\\localhost\data\x.txt")).Unc);
            await FailsAsync(
                NtStatus.NotFound, () => resolver.ResolveAsync(@"\\corp.example\nothing\x.txt"));
        }

        /// <summary>A domain controller that could not be reached is tried again the next time.</summary>
        [Fact]
        public async Task AnUnreachableDomainIsNotRemembered()
        {
            await using var server = StartDomain();
            var reachable = false;
            await using var resolver = MakeResolver(_ => reachable ? server.Address : null);
            const string Path = @"\\corp.example\ns\docs";
            await Assert.ThrowsAnyAsync<IOException>(() => resolver.ResolveAsync(Path));
            reachable = true;
            Assert.Equal(@"\\files\data\docs", (await resolver.ResolveAsync(Path)).Unc);
        }

        /// <summary>
        /// When an expired referral is refreshed ([MS-DFSC] 3.1.5.4.3), the hint stays on the target that worked;
        /// with <c>TargetFailback</c>, it goes back to the first target set.
        /// </summary>
        [Fact]
        public async Task RefreshedReferralsKeepTheirHintOrFailBack()
        {
            IReadOnlyList<IReadOnlyList<string>> sets = [[@"\\near\data"], [@"\\far\data"]];
            await using var server = LocalServer.Start(
                new() { Shares = [new(TestServer.Share), new("dfs") { Subdirectory = "root" }] },
                options => options with
                {
                    Shares =
                    [
                        options.Shares[0],
                        options.Shares[1] with
                        {
                            DfsLinks =
                            [
                                new DfsLink("once", @"\\far\data") { TimeToLive = 0 },
                                new DfsLink("sticky", sets) { TimeToLive = 1 },
                                new DfsLink("failback", sets) { TimeToLive = 1, TargetFailback = true },
                            ],
                        },
                    ],
                });
            var nearIsUp = false;
            var time = new ManualTime();
            await using var resolver = MakeResolver(
                host => host != "near" || nearIsUp ? server.Address : null, time);
            async Task<string> ResolveAsync(string link) =>
                (await resolver.ResolveAsync($@"\\localhost\dfs\{link}\file.bin")).Unc;
            const string Near = @"\\near\data\file.bin";
            const string Far = @"\\far\data\file.bin";

            // A referral that may not be kept is still followed. The first set is down: the others go to the second.
            Assert.Equal(Far, await ResolveAsync("once"));
            Assert.Equal(Far, await ResolveAsync("sticky"));
            Assert.Equal(Far, await ResolveAsync("failback"));
            nearIsUp = true;
            time.Advance(TimeSpan.FromSeconds(2));
            Assert.Equal(Far, await ResolveAsync("sticky"));
            Assert.Equal(Near, await ResolveAsync("failback"));
        }

        /// <summary>
        /// The DC of <c>corp.example</c>, whose namespace <c>ns</c> has a <c>docs</c> link to <c>\\files\data\docs</c>.
        /// </summary>
        private static LocalServer StartDomain()
        {
            var server = LocalServer.Start(
                new()
                {
                    Shares =
                    [
                        new(TestServer.Share),
                        new("nsroot")
                        {
                            Subdirectory = "root",
                            Links = [("docs", [@"\\files\data\docs"])],
                        },
                    ],
                },
                options => options with
                {
                    DfsDomain = new DfsDomain("corp.example", ["dc1.corp.example", "dc2.corp.example"])
                    {
                        Namespaces = new Dictionary<string, IReadOnlyList<string>> { ["ns"] = [@"\\nsserver\nsroot"] },
                    },
                });
            Directory.CreateDirectory(server.PathOf("docs"));
            return server;
        }
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : DfsTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    [SkippableFact]
    public async Task Referrals()
    {
        await using var server = await NamespaceAsync();
        var session = await server.AuthenticateAsync();
        var link = await session.GetDfsReferralAsync(@"\\localhost\dfs\docs\report.txt");
        Assert.Equal(@"\localhost\dfs\docs".Length * 2, link.PathConsumed);
        Assert.True(link.HeaderFlags.HasFlag(ReferralHeaderFlags.StorageServers));
        var target = Assert.Single(link.Referrals);
        Assert.False(target.IsRoot);
        Assert.Equal(@"\localhost\data\docs", target.NetworkAddress);
        Assert.Equal(@"\report.txt", link.RemainingPath(@"\localhost\dfs\docs\report.txt"));
        var root = await session.GetDfsReferralAsync(@"\localhost\dfs\other.txt");
        Assert.True(root.Referrals[0].IsRoot);
        await FailsAsync(NtStatus.NotFound, () => session.GetDfsReferralAsync(@"\localhost\data\file"));
    }

    [SkippableFact]
    public async Task PathsOfADfsShare()
    {
        await using var server = await NamespaceAsync();
        var tree = await server.ConnectTreeAsync(share: "dfs");
        Assert.True(tree.IsDfs);
        await tree.WriteAllBytesAsync("plain.txt", "in the root"u8.ToArray());
        Assert.Equal("in the root", await File.ReadAllTextAsync(server.PathOf("root/plain.txt")));
        Assert.Contains(await ToListAsync(tree.ListAsync("")), e => e.FileName == "plain.txt");
        await FailsAsync(NtStatus.PathNotCovered, () => tree.ReadAllBytesAsync("docs/report.txt"));
        await FailsAsync(NtStatus.PathNotCovered, () => tree.GetMetadataAsync("DOCS"));
    }

    [SkippableFact]
    public async Task FollowsLinks()
    {
        await using var server = await NamespaceAsync();
        await using var other = await StartAsync();
        await using var resolver = MakeResolver(host => host == "elsewhere" ? other.Address : server.Address);
        var link = await resolver.ResolveAsync(@"\\localhost\dfs\docs\sub\report.txt");
        Assert.Equal(@"\\localhost\data\docs\sub\report.txt", link.Unc);
        Assert.Equal(@"docs\sub\report.txt", link.Path);
        Assert.False(link.Tree.IsDfs);
        await link.Tree.CreateDirectoriesAsync("docs/sub");
        await link.Tree.WriteAllBytesAsync(link.Path, "report"u8.ToArray());
        Assert.Equal("report", await File.ReadAllTextAsync(server.PathOf("docs/sub/report.txt")));

        // Outside links, and on a share that is not DFS.
        var root = await resolver.ResolveAsync(@"\\localhost\dfs\plain.txt");
        Assert.True(root.Tree.IsDfs);
        Assert.Equal("plain.txt", root.Path);
        Assert.Equal(@"\\localhost\data\x\y", (await resolver.ResolveAsync("smb://localhost/data/x/y")).Unc);

        // To another server; `away` alone is not covered by the link.
        var far = await resolver.ResolveAsync(@"\\localhost\dfs\away\deep\file.bin");
        Assert.Equal(@"\\elsewhere\data\file.bin", far.Unc);
        await far.Tree.WriteAllBytesAsync(far.Path, "far"u8.ToArray());
        Assert.Equal("far", await File.ReadAllTextAsync(other.PathOf("file.bin")));
        Assert.True((await resolver.ResolveAsync(@"\\localhost\dfs\away\file.bin")).Tree.IsDfs);
    }

    /// <summary>
    /// [MS-DFSC] 3.2.5.1: a referral brings the targets that fit in the client's buffer, and fails when none does.
    /// </summary>
    [SkippableFact]
    public async Task ReferralsFitInTheBuffer()
    {
        await using var server = await NamespaceAsync(("many", [@"\\one\data", @"\\two\data", @"\\three\data"]));
        var session = await server.AuthenticateAsync();
        var ipc = await session.ConnectTreeAsync("IPC$");
        Task<RawResponse> AskAsync(uint room) => session.RequestRawAsync(
            new IoctlRequest
            {
                ControlCode = ControlCode.DfsGetReferrals,
                FileId = FileId.Related,
                Input = new DfsReferralRequest { RequestFileName = @"\localhost\dfs\many" }.Encode(),
                MaxOutputResponse = room,
                Flags = IoctlFlags.IsFsctl,
            },
            ipc.TreeId);
        var all = Assert.IsType<IoctlResponse>((await AskAsync(4096)).Body).Output;
        Assert.Equal(3, DfsReferralResponse.Decode(all.Span).Referrals.Count);
        var some = Assert.IsType<IoctlResponse>((await AskAsync((uint)all.Length - 1)).Body).Output;
        Assert.Equal(
            [@"\one\data", @"\two\data"],
            DfsReferralResponse.Decode(some.Span).Referrals.Select(referral => referral.NetworkAddress));
        Assert.Equal(NtStatus.BufferOverflow, (await AskAsync(16)).Header.Status);
    }

    /// <summary>With the namespace server gone, the paths it referred resolve until the cache is cleared.</summary>
    [SkippableFact]
    public async Task ReferralsAreCached()
    {
        await using var other = await StartAsync();
        IPEndPoint? home;
        DfsResolver resolver;
        await using (var server = await NamespaceAsync())
        {
            home = server.Address;
            resolver = MakeResolver(host => host == "elsewhere" ? other.Address : home);
            await resolver.ResolveAsync(@"\\localhost\dfs\away\deep\one.bin");
        }

        home = null;
        var cached = await resolver.ResolveAsync(@"\\LOCALHOST\dfs\Away\deep\sub\two.bin");
        Assert.Equal(@"\\elsewhere\data\sub\two.bin", cached.Unc);
        resolver.ClearCache();
        await Assert.ThrowsAnyAsync<IOException>(
            () => resolver.ResolveAsync(@"\\localhost\dfs\away\deep\one.bin"));
        resolver.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => resolver.ResolveAsync(@"\\elsewhere\data"));
    }

    [SkippableFact]
    public async Task GoesOnToTheNextTarget()
    {
        await using var server = await NamespaceAsync(("pair", [@"\\down\data", @"\\elsewhere\data"]));
        var attempts = 0;
        await using var resolver = MakeResolver(host =>
        {
            attempts += host == "down" ? 1 : 0;
            return host == "down" ? null : server.Address;
        });
        for (var i = 0; i < 2; i++)
        {
            var resolved = await resolver.ResolveAsync(@"\\localhost\dfs\pair\file.bin");
            Assert.Equal(@"\\elsewhere\data\file.bin", resolved.Unc);
        }

        Assert.Equal(1, attempts);
    }

    /// <summary>Two servers with one name on different ports are two servers; a lost connection is made
    /// again.</summary>
    [SkippableFact]
    public async Task SessionsAreThoseOfTheirServers()
    {
        await using var first = await StartAsync();
        await using var second = await StartAsync();
        await File.WriteAllTextAsync(first.PathOf("who.txt"), "first");
        await File.WriteAllTextAsync(second.PathOf("who.txt"), "second");
        var network = new SeverableConnector();
        await using var resolver = new DfsResolver(
            TestServer.Credential, first.Options with { Host = null, Connector = network });
        for (var round = 0; round < 2; round++)
        {
            foreach (var (server, expected) in new[] { (first, "first"), (second, "second") })
            {
                var resolved = await resolver.ResolveAsync($"smb://127.0.0.1:{server.Address.Port}/data/who.txt");
                Assert.Equal(
                    expected, Encoding.UTF8.GetString(await resolved.Tree.ReadAllBytesAsync(resolved.Path)));
            }

            network.Sever();
        }
    }

    [Fact]
    public void Cache()
    {
        var time = new ManualTime();
        var cache = new ReferralCache(time);
        const string Request = @"\s\dfs\link\a";
        string[] Targets(IReadOnlyList<ReferralCandidate>? found) => [.. found!.Select(c => c.Unc.ToString())];
        var near = new Referred([@"near\d", @"far\d"], [0, 1], TimeSpan.FromSeconds(10), false);
        var found = cache.Remember(@"\s\dfs\link", near, Request);
        Assert.Equal([@"\\near\d\a", @"\\far\d\a"], Targets(found));
        cache.SetHint(found[1]);
        Assert.Equal([@"\\far\d\a", @"\\near\d\a"], Targets(cache.Find(@"\S\DFS\Link\a")));
        Assert.Null(cache.Find(@"\s\dfs\linked"));
        Assert.Null(cache.Find(@"\s\dfs"));

        // The longest prefix.
        cache.Remember(@"\s\dfs\link\a", new([@"x\y"], [0], TimeSpan.FromSeconds(5), false), Request);
        Assert.Equal([@"\\x\y\b"], Targets(cache.Find(@"\s\dfs\link\a\b")));
        time.Advance(TimeSpan.FromSeconds(6));
        Assert.Equal([@"\\far\d\a", @"\\near\d\a"], Targets(cache.Find(Request)));
        time.Advance(TimeSpan.FromSeconds(6));
        Assert.Null(cache.Find(Request));

        // Refreshed: the hint stays, follows its target, or fails back.
        Assert.Equal(@"\\far\d\a", Targets(cache.Remember(@"\s\dfs\link", near, Request))[0]);
        var moved = near with { Targets = [@"new\d", @"near\d", @"FAR\d"], Sets = [0, 0, 1] };
        Assert.Equal(@"\\FAR\d\a", Targets(cache.Remember(@"\s\dfs\link", moved, Request))[0]);
        Assert.Equal(
            @"\\new\d\a", Targets(cache.Remember(@"\s\dfs\link", moved with { Failback = true }, Request))[0]);

        // Good for this once only.
        Assert.NotEmpty(cache.Remember(@"\s\dfs\none", moved with { TimeToLive = TimeSpan.Zero }, @"\s\dfs\none"));
        Assert.Null(cache.Find(@"\s\dfs\none"));
        Assert.Throws<SmbProtocolException>(
            () => cache.Remember(
                @"\s\dfs\bad", moved with { Targets = [@"a\b\..", @"b\x\..", @"c\d\.."] }, @"\s\dfs\bad"));
    }

    /// <summary>
    /// A server with the <c>data</c> share and a DFS root <c>dfs</c>, whose <c>docs</c> link points to
    /// <c>\\localhost\data\docs</c> and whose <c>away\deep</c> link points to <c>\\elsewhere\data</c>.
    /// </summary>
    /// <summary>A server that accepts and says nothing holds up its own paths, not those of the others.</summary>
    [SkippableFact]
    public async Task ASilentServerDoesNotHoldUpTheOthers()
    {
        await using var server = await StartAsync();
        var silent = new SilentServer(server.Address);
        await using var resolver = new DfsResolver(
            TestServer.Credential, new SmbClientOptions { RequestTimeout = TestServer.Patience, Connector = silent });
        using var stop = new CancellationTokenSource();
        var waiting = resolver.ResolveAsync(@"\\silent\data\x", stop.Token);
        await silent.Connected.WaitAsync(TestServer.Patience);
        var resolved = await resolver.ResolveAsync(@"\\localhost\data\x").WaitAsync(TimeSpan.FromSeconds(20));
        Assert.Equal("x", resolved.Path);
        Assert.False(waiting.IsCompleted);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
    }

    /// <summary>A target that is not a path does not lose the others, nor the index of the one that worked.</summary>
    [Fact]
    public void ATargetThatIsNotAPathIsPassedOver()
    {
        var cache = new ReferralCache(new ManualTime());
        var referred = new Referred([@"a\b\..", @"b\c", @"c\d"], [0, 0, 0], TimeSpan.FromSeconds(10), false);
        var found = cache.Remember(@"\s\dfs\link", referred, @"\s\dfs\link\x");
        Assert.Equal([@"\\b\c\x", @"\\c\d\x"], found.Select(c => c.Unc.ToString()));
        cache.SetHint(found[1]);
        Assert.Equal([@"\\c\d\y", @"\\b\c\y"], cache.Find(@"\s\dfs\link\y")!.Select(c => c.Unc.ToString()));
    }

    /// <summary>A referral that says to be for less than a share is not kept for the paths of the others.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(@"\server")]
    public void AReferralIsForAShareAtLeast(string prefix)
    {
        var cache = new ReferralCache(new ManualTime());
        var referred = new Referred([@"target\data"], [0], TimeSpan.FromSeconds(10), false);
        Assert.Throws<SmbProtocolException>(() => cache.Remember(prefix, referred, @"\server\dfs\x"));
        Assert.Null(cache.Find(@"\server\private\x"));
    }

    private Task<TestServer> NamespaceAsync(params (string, string[])[] links) =>
        StartAsync(new()
        {
            Shares =
            [
                new(TestServer.Share),
                new("dfs")
                {
                    Subdirectory = "root",
                    DfsRoot = true,
                    Links = [("docs", [@"\\localhost\data\docs"]), ("away/deep", [@"\\elsewhere\data"]), .. links],
                },
            ],
        });

    /// <param name="address">Where a server is; null when it does not answer.</param>
    /// <param name="time">What the lifetime of the referrals is told by.</param>
    private static DfsResolver MakeResolver(Func<string, IPEndPoint?> address, TimeProvider? time = null) => new(
        TestServer.Credential,
        new SmbClientOptions { RequestTimeout = TestServer.Patience, Connector = new Network(address) },
        time ?? TimeProvider.System);

    /// <summary>The host <c>silent</c> accepts connections and says nothing on them.</summary>
    private sealed class SilentServer(IPEndPoint others) : IStreamConnector
    {
        private readonly TaskCompletionSource _connected = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task Connected => _connected.Task;

        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            if (host != "silent")
            {
                return TestNetwork.Instance.ConnectAsync(others.Address.ToString(), others.Port, cancellationToken);
            }

            _connected.TrySetResult();
            return new(new ConnectedStream(DuplexStream.CreatePair().Client));
        }
    }

    private sealed class Network(Func<string, IPEndPoint?> address) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            address(host.ToLowerInvariant()) is { } found
                ? TestNetwork.Instance.ConnectAsync(found.Address.ToString(), found.Port, cancellationToken)
                : throw new IOException($"{host} does not answer");
    }
}
