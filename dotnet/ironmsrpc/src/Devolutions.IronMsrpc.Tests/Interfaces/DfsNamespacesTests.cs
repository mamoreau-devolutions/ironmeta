using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DfsNamespaces;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Management = Devolutions.IronMsrpc.Interfaces.DfsNamespaces.DfsNamespaceManagement;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The DFS namespaces: the stubs of the Rust crate <c>ironmsrpc-dfsnm</c>, and the client against a server with two
/// namespaces, which gives small pages.
/// </summary>
public class DfsNamespacesTests
{
    private const string Root = @"\\example.com\files";
    private static readonly byte[] Descriptor = [1, 0, 4, 0x80];
    private static readonly Guid Generation = new(7, 8, 9, 1, 1, 1, 1, 1, 1, 1, 1);

    private static readonly DfsEntry[] Namespace =
    [
        Entry(Root, Target("fs1", "files"), Target("fs2", "files", DfsPriorityClass.GlobalHigh, 3)) with
        {
            MetadataSize = 4096,
        },
        Entry(Root + @"\a", Target("fs1", "a")) with { SecurityDescriptor = Descriptor },
        Entry(Root + @"\b", Target("fs1", "b") with { State = DfsTargetState.Offline }) with { State = DfsState.Offline },
        Entry(Root + @"\c", Target("fs1", "c")),
        Entry(Root + @"\d\e", Target("fs1", "e")),
    ];

    private static readonly DfsRoot[] Hosted =
    [
        new() { Path = Root, Kind = DfsNamespaceKind.DomainBased },
        new() { Path = @"\\fs1\alone", Kind = DfsNamespaceKind.Standalone },
    ];

    private delegate (LeveledInfo<EntryContainer<DfsEntry>>? Info, uint? ResumeHandle, uint Status) Page(
        uint level, int start);

    [Fact]
    public void Requests()
    {
        Assert.Empty(Management.GetVersion.Request.Encode(NdrSyntax.Ndr20, default));
        CheckStub(
            Management.GetInfo.Request,
            (@"\\s", null, null, 50),
            "04000000 00000000 04000000 5C005C0073000000 00000000 00000000 32000000",
            "0400000000000000 0000000000000000 0400000000000000 5C005C0073000000"
            + "0000000000000000 0000000000000000 32000000");
        CheckStub(
            Management.EnumRoots.Request,
            ("s", 300, uint.MaxValue, new() { Level = 300, Value = new() }, 0),
            "02000000 00000000 02000000 73000000 2C010000 FFFFFFFF"
            + "00000200 2C010000 2C010000 04000200 00000000 00000000 08000200 00000000",
            "0200000000000000 0000000000000000 0200000000000000 73000000 2C010000 FFFFFFFF 00000000"
            + "0000020000000000 2C010000 00000000 2C010000 00000000 0400020000000000"
            + "00000000 00000000 0000000000000000 0800020000000000 00000000");
        CheckStub(
            Management.GetSupportedVersions.Request,
            (2, null),
            "0200 0000 00000000",
            "02000000 00000000 0000000000000000");
    }

    [Fact]
    public void Responses()
    {
        const string Versions =
            "02000000 01000000 0100000000000000 01000000 03000000 0000000000000000 00000000";
        CheckStub(
            Management.GetSupportedVersions.Response,
            (new() { DomainBased = new(2, 1), DomainBasedCapabilities = 1, Standalone = new(1, 3) }, 0),
            Versions,
            Versions);
        var entry = Entry(@"\\a\b\c", Target("s", "t")) with
        {
            Comment = null,
            TimeToLive = TimeSpan.Zero,
            Guid = default(Guid),
            Properties = DfsProperties.None,
            SecurityDescriptor = [1, 0],
        };
        CheckStub(
            Management.EnumEntries.Response,
            (new() { Level = 9, Value = new() { Entries = [entry, entry] } }, 1, 0),
            DfsNamespaceVectors.Page20,
            DfsNamespaceVectors.Page64,
            isSameAgain: false);
        var decoded = Management.EnumEntries.Response.Decode(
            NdrSyntax.Ndr64, Convert.FromHexString(DfsNamespaceVectors.Page64));
        var second = decoded.Info!.Value!.Entries![1];
        Assert.Equal((entry.Path, "", entry.Kind), (second.Path, second.Comment, second.Kind));
        Assert.Equal(entry.Targets, second.Targets);
        Assert.Equal(entry.SecurityDescriptor, second.SecurityDescriptor);
    }

    /// <summary>An answer with another byte somewhere gives one of the errors that a caller expects, or a value.</summary>
    [Theory]
    [InlineData(NdrSyntax.Ndr20, DfsNamespaceVectors.Page20)]
    [InlineData(NdrSyntax.Ndr64, DfsNamespaceVectors.Page64)]
    public void HostileAnswers(NdrSyntax syntax, string hex)
    {
        var stub = Convert.FromHexString(hex);
        for (var i = 0; i < stub.Length; i++)
        {
            foreach (var value in (byte[])[0, 1, 0x7F, 0xFF])
            {
                var changed = stub.ToArray();
                changed[i] = value;
                try
                {
                    Management.EnumEntries.Response.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                    // The other answer that a caller expects.
                }
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadsNamespaces(bool ndr64)
    {
        await using var rpc = await ConnectAsync(Serve, ndr64);
        var client = new DfsNamespaceClient(rpc);
        Assert.Equal(6u, await client.GetVersionAsync());
        Assert.Equal(new Version(2, 0), (await client.GetServerVersionsAsync()).DomainBased);
        Assert.Equal(new Version(0, 0), (await client.GetDomainVersionsAsync()).Standalone);
        var both = await client.GetSupportedVersionsAsync();
        Assert.Equal((new Version(1, 0), 0ul), (both.DomainBased, both.DomainBasedCapabilities));
        Assert.Equal(new Version(1, 0), both.Standalone);

        Assert.Equal(Hosted, await client.GetRootsAsync("fs1").ToListAsync());
        Assert.Equal([Hosted[0]], await client.GetDomainNamespacesAsync("example.com").ToListAsync());

        foreach (var detail in Enum.GetValues<DfsDetail>())
        {
            var entries = await client.GetEntriesAsync(Root, detail).ToListAsync();
            Assert.Equal(Namespace.Select(e => e.Path), entries.Select(e => e.Path));
            foreach (var entry in entries)
            {
                var one = await client.GetEntryAsync(entry.Path, detail);
                Assert.Equal((entry.Path, entry.State, entry.Kind), (one.Path, one.State, one.Kind));
                Assert.Equal(entry.TargetCount, one.TargetCount);
                Assert.Equal(detail >= DfsDetail.Summary ? "Shared" : null, entry.Comment);
                Assert.Equal(
                    detail >= DfsDetail.Identity ? TimeSpan.FromSeconds(300) : null, entry.TimeToLive);
                Assert.Equal(detail >= DfsDetail.Settings ? DfsProperties.TargetFailback : null, entry.Properties);
                Assert.Equal(
                    detail is DfsDetail.Targets or DfsDetail.Identity or DfsDetail.Full or DfsDetail.FullWithSecurity,
                    entry.Targets is not null);
            }
        }

        var all = await client.GetEntriesAsync(Root, DfsDetail.FullWithSecurity).ToListAsync();
        Assert.Equal(Namespace[0].Targets, all[0].Targets);
        Assert.Equal((4096u, 0u), (all[0].MetadataSize, all[1].MetadataSize));
        Assert.Equal(Descriptor, all[1].SecurityDescriptor);
        Assert.Null(all[2].SecurityDescriptor);
        Assert.Equal((DfsState.Offline, DfsNamespaceKind.DomainBased), (all[2].State, all[2].Kind));
        Assert.Null((await client.GetEntryAsync(Root, DfsDetail.Targets)).Targets![0].Priority);

        Assert.Equal(Generation, await client.GetGenerationAsync(Root));
        Assert.Equal(new Version(2, 1), await client.GetNamespaceVersionAsync(Root));
        Assert.Equal("Shared", await client.GetCommentAsync(Root));
        Assert.Equal(Descriptor, await client.GetSecurityDescriptorAsync(Root + @"\a"));
        Assert.Null(await client.GetSecurityDescriptorAsync(Root));

        await FailsAsync(() => client.GetEntryAsync(@"\\example.com\nothing"));
        await FailsAsync(() => client.GetEntriesAsync(@"\\example.com\nothing").ToListAsync().AsTask());
    }

    [Fact]
    public async Task ServersThatDoNotEndOrMakeNoSense()
    {
        static LeveledInfo<EntryContainer<DfsEntry>> Info(uint level, params DfsEntry[] entries) =>
            new() { Level = level, Value = new() { Entries = entries } };

        var one = Namespace[0];
        (Page Page, string Expected)[] cases =
        [
            ((level, _) => (Info(level, one), 1, 0), "does not advance"),
            ((level, start) => (Info(level, one), start == 1 ? 2u : 1, 0), "does not advance"),
            ((level, _) => (Info(level), 1, 0), "does not advance"),
            ((_, _) => (null, 1, 0), "returned no entries of the level"),
            ((level, _) => (new() { Level = level }, 1, 0), "returned no entries of the level"),
            ((_, _) => (Info(2, one), 1, 0), "returned no entries of the level"),
            ((level, _) => (Info(level, one with { Path = "" }), 1, 0), "an entry without a path"),
        ];
        foreach (var (page, expected) in cases)
        {
            await using var rpc = await ConnectAsync(page, ndr64: false);
            var entries = new DfsNamespaceClient(rpc).GetEntriesAsync(Root, DfsDetail.Path);
            var error = await Assert.ThrowsAsync<WireFormatException>(() => entries.ToListAsync().AsTask());
            Assert.EndsWith(expected, error.Message, StringComparison.Ordinal);
        }

        await using var last = await ConnectAsync((level, _) => (Info(level, one), 0, 0), ndr64: false);
        Assert.Single(await new DfsNamespaceClient(last).GetEntriesAsync(Root).ToListAsync());
    }

    private static DfsTarget Target(
        string server, string share, DfsPriorityClass priority = DfsPriorityClass.SiteCostNormal, ushort rank = 0)
    {
        return new()
        {
            Server = server,
            Share = share,
            State = DfsTargetState.Online,
            Priority = new(priority, rank),
        };
    }

    private static DfsEntry Entry(string path, params DfsTarget[] targets) => new()
    {
        Path = path,
        Comment = "Shared",
        State = DfsState.Ok,
        Kind = DfsNamespaceKind.DomainBased,
        TimeToLive = TimeSpan.FromSeconds(300),
        Guid = new(1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4),
        Properties = DfsProperties.TargetFailback,
        MetadataSize = 0,
        TargetCount = (uint)targets.Length,
        Targets = targets,
        Generation = Generation,
        NamespaceVersion = new(2, 1),
    };

    /// <summary>Two entries in each page; the handle is the index of the next one, as in Windows.</summary>
    private static (LeveledInfo<EntryContainer<DfsEntry>>? Info, uint? ResumeHandle, uint Status) Serve(
        uint level, int start)
    {
        var entries = Namespace.Skip(start).Take(2).ToArray();
        return entries.Length == 0
            ? (new() { Level = level }, (uint)start, DfsStatus.NoMoreItems)
            : (new() { Level = level, Value = new() { Entries = entries } }, (uint)(start + entries.Length), 0);
    }

    private static Task<RpcClient> ConnectAsync(Page page, bool ndr64)
    {
        var service = new RpcService(Management.Interface)
            .Serve(Management.GetVersion, (_, _) => 6u)
            .Serve(Management.GetSupportedVersions, (_, request) => (
                new()
                {
                    DomainBased = new(request.Origin == 1 ? 2 : 1, 0),
                    DomainBasedCapabilities = request.Origin == 1 ? 1u : 0,
                    Standalone = new(request.Origin == 1 ? 1 : 0, 0),
                },
                request.Origin == 0 ? DfsStatus.InvalidParameter : 0))
            .Serve(Management.GetInfo, (_, request) =>
            {
                var entry = Array.Find(Namespace, e => e.Path.Equals(request.Path, StringComparison.OrdinalIgnoreCase));
                return (new() { Level = request.Level, Value = entry }, entry is null ? DfsStatus.NotFound : 0);
            })
            .Serve(Management.EnumEntries.Opnum, (call, stub, _) => ValueTask.FromResult(Enumerate(page, call.Syntax, stub)));
        return TestServer.ConnectAsync(
            new RpcServer([service]), new Binder(new BindConfig(Management.Interface) { Ndr64 = ndr64 }));
    }

    /// <summary>Two operations that are described here have this number: the level tells them apart.</summary>
    private static byte[] Enumerate(Page page, NdrSyntax syntax, ReadOnlyMemory<byte> stub)
    {
        try
        {
            var request = Management.EnumEntries.Request.Decode(syntax, stub);
            Assert.Equal(request.Level, request.Info!.Level);
            var answer = request.Path == Root
                ? page(request.Level, (int)request.ResumeHandle!)
                : (new() { Level = request.Level }, request.ResumeHandle, DfsStatus.NotFound);
            return Management.EnumEntries.Response.Encode(syntax, answer);
        }
        catch (WireFormatException)
        {
            var request = Management.EnumRoots.Request.Decode(syntax, stub);
            var roots = request.Level == 300 ? Hosted : Hosted[..1];
            var info = new LeveledInfo<EntryContainer<DfsRoot>> { Level = request.Level };
            if (request.ResumeHandle != 0)
            {
                return Management.EnumRoots.Response.Encode(syntax, (info, request.ResumeHandle, DfsStatus.NoMoreItems));
            }

            info.Value = new() { Entries = roots };
            return Management.EnumRoots.Response.Encode(syntax, (info, (uint)roots.Length, 0));
        }
    }

    private static async Task FailsAsync(Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, DfsStatus.NotFound), (error.Error, error.Status));
    }

    /// <summary>
    /// Checks what the value encodes to, and that no shorter stub is taken. A null pointer to a comment comes back as an
    /// empty one: not the same again.
    /// </summary>
    internal static void CheckStub<T>(NdrParameters<T> type, T value, string ndr20, string ndr64, bool isSameAgain = true)
    {
        foreach (var (syntax, hex) in ((NdrSyntax, string)[])[(NdrSyntax.Ndr20, ndr20), (NdrSyntax.Ndr64, ndr64)])
        {
            var expected = Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal));
            Assert.Equal(expected, type.Encode(syntax, value));
            if (isSameAgain)
            {
                Assert.Equal(expected, type.Encode(syntax, type.Decode(syntax, expected)));
            }

            for (var i = 0; i < expected.Length; i++)
            {
                Assert.ThrowsAny<WireFormatException>(() => type.Decode(syntax, expected.AsMemory(0, i)));
            }
        }
    }
}
