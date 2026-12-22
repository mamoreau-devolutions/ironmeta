using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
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
            () => cache.Remember(@"\s", moved with { Targets = [@"a\b\..", "b", "c"] }, @"\s"));
    }

    /// <summary>
    /// A server with the <c>data</c> share and a DFS root <c>dfs</c>, whose <c>docs</c> link points to
    /// <c>\\localhost\data\docs</c> and whose <c>away\deep</c> link points to <c>\\elsewhere\data</c>.
    /// </summary>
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
    private static DfsResolver MakeResolver(Func<string, IPEndPoint?> address) => new(
        TestServer.Credential,
        new SmbClientOptions { RequestTimeout = TestServer.Patience, Connector = new Network(address) });

    private sealed class Network(Func<string, IPEndPoint?> address) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            address(host.ToLowerInvariant()) is { } found
                ? SmbTcpConnector.Instance.ConnectAsync(found.Address.ToString(), found.Port, cancellationToken)
                : throw new IOException($"{host} does not answer");
    }

    private sealed class ManualTime : TimeProvider
    {
        private long _now = 1;

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public void Advance(TimeSpan by) => _now += by.Ticks;

        public override long GetTimestamp() => _now;
    }
}
