using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DirectoryReplication;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The state of the replication and the call that starts it: the stubs of the Rust crate <c>ironmsrpc-drsr</c>, and the
/// client against a domain controller made up of a few entries.
/// </summary>
public class ReplicationTests
{
    private const string Domain = "DC=contoso,DC=example";

    /// <summary><c>ERROR_DS_DRA_BAD_NC</c>.</summary>
    private const uint BadNamingContext = 8440;

    private static readonly ContextHandle Handle = new(0, GuidOf(1));

    private static readonly ReplicationPartner Partner = new()
    {
        NamingContext = "DC=c",
        SettingsObjectName = "CN=DC2",
        Address = "dc2",
        Options = ReplicationOptions.Writable | ReplicationOptions.Scheduled,
        NamingContextGuid = GuidOf(3),
        SettingsObjectGuid = GuidOf(4),
        InvocationId = GuidOf(5),
        TransportGuid = GuidOf(6),
        LastObjectChangeSynced = 1L << 40,
        AttributeFilter = 9,
        LastSuccess = Time(1),
        LastAttempt = Time(2),
        LastResult = 1722,
        ConsecutiveFailures = 3,
    };

    private static readonly ReplicationFailure Failure = new()
    {
        SettingsObjectName = "CN=DC2",
        SettingsObjectGuid = GuidOf(4),
        FirstFailure = Time(3),
        Count = 4,
        LastResult = 5,
    };

    private static readonly ReplicationOperation Operation = new()
    {
        Enqueued = Time(2),
        SerialNumber = 3,
        Priority = 4,
        Kind = ReplicationOperationKind.Delete,
        Options = (ReplicationOptions)5,
        NamingContext = "DC=c",
        Address = "dc2",
        NamingContextGuid = GuidOf(3),
        SettingsObjectGuid = GuidOf(4),
    };

    private static readonly AttributeChange Change = new()
    {
        AttributeName = "cn",
        Version = 2,
        Changed = Time(1),
        InvocationId = GuidOf(5),
        OriginatingUsn = 6,
        LocalUsn = 7,
        SettingsObjectName = "CN=DC2",
    };

    private static readonly ValueChange Member = new()
    {
        AttributeName = "member",
        Value = "CN=A",
        Created = Time(1),
        Version = 2,
        Changed = Time(3),
        InvocationId = GuidOf(5),
        OriginatingUsn = 6,
        LocalUsn = 7,
    };

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        var info = new ReplicationInfoRequest
        {
            Kind = ReplicationInfoKind.ValueChanges,
            ObjectName = "CN=G",
            SourceGuid = GuidOf(2),
            Flags = 1,
            AttributeName = "member",
            Context = 7,
        };
        Check("ReplicationInfo", DirectoryReplicationService.GetReplicationInfo.Request, (Handle, 2u, info));
        var sync = new ReplicateRequest
        {
            NamingContext = "DC=contoso",
            SourceGuid = GuidOf(2),
            Options = ReplicationOptions.Async,
        };
        var (_, _, decoded) = Check("ReplicaSync", DirectoryReplicationService.Replicate.Request, (Handle, 1u, sync));
        Assert.Equal("DC=contoso", decoded.NamingContext);

        T Check<T>(string name, NdrParameters<T> type, T value) => CheckStub(name, type, syntax, value);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        Check<ReplicationPartner>("Partners", 0, new ReplicationPartners { Items = [Partner, new()] });
        Check<ReplicationPartner>("Notified", 0xFFFF_FFFE, new NotifiedPartners { Items = [Partner] });
        Check<ReplicationFailure>("ConnectionFailures", 3, new ConnectionFailures { Items = [Failure] });
        Check<ReplicationFailure>("LinkFailures", 4, new LinkFailures { Items = [Failure] });
        Check<ReplicationOperation>("Queue", 5, new ReplicationQueue { CurrentStarted = Time(1), Items = [Operation] });
        ReplicationCursor[] cursors =
        [
            new()
            {
                InvocationId = GuidOf(5),
                Usn = 1L << 40,
                LastSuccess = Time(1),
                SettingsObjectName = "CN=DC2",
            },
            new() { InvocationId = GuidOf(6), Usn = 1 },
        ];
        Check<ReplicationCursor>("Cursors", 8, new ReplicationCursors { Items = cursors, Context = 1000 });
        Check<AttributeChange>("AttributeChanges", 9, new AttributeChanges { Items = [Change] });
        ValueChange[] values = [Member, Member with { Data = [1, 2, 3], Deleted = Time(9) }];
        var reply = CheckStub(
            "ValueChanges",
            DirectoryReplicationService.GetReplicationInfo.Response,
            syntax,
            (10u, new ValueChanges { Items = values, Context = uint.MaxValue }, 0u)).Reply;
        var decoded = Assert.IsType<ValueChanges>(reply).Items!;
        Assert.Equal(values[0], decoded[0]);
        Assert.Equal([1, 2, 3], decoded[1].Data!);
        Assert.Equal(Time(9), decoded[1].Deleted);

        var failed = CheckStub(
            "ReplicationInfoFailed",
            DirectoryReplicationService.GetReplicationInfo.Response,
            syntax,
            (8u, new ReplicationCursors(), BadNamingContext));
        Assert.Null(Assert.IsType<ReplicationCursors>(failed.Reply).Items);

        void Check<T>(string name, uint version, ReplicationInfo<T> value)
        {
            var result = CheckStub(
                name, DirectoryReplicationService.GetReplicationInfo.Response, syntax, (version, value, 0u));
            Assert.IsType(value.GetType(), result.Reply);
            Assert.Equal(value.Items!, ((ReplicationInfo<T>)result.Reply).Items!);
            Assert.Equal(value.Context, ((ReplicationInfo<T>)result.Reply).Context);
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task StateOfTheReplication(NdrSyntax syntax)
    {
        var server = new DomainController();
        await using var rpc = await server.ConnectAsync(syntax);
        await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();

        Assert.Equal([Partner, new()], await directory.GetReplicationPartnersAsync());
        Assert.Null(server.Requests[^1].ObjectName);
        Assert.Equal([Partner], await directory.GetNotifiedPartnersAsync(Domain));
        Assert.Equal(Domain, server.Requests[^1].ObjectName);
        Assert.Equal([Failure with { IsConnection = true }], await directory.GetReplicationFailuresAsync());
        var queue = await directory.GetReplicationQueueAsync();
        Assert.Equal((Time(1), Operation), (queue.CurrentStarted, Assert.Single(queue.Items!)));

        // Three pages.
        var cursors = await directory.GetReplicationCursorsAsync(Domain);
        Assert.Equal([1L, 2, 3, 4, 5], cursors.Select(c => c.Usn));
        Assert.Equal([0u, 2, 4], server.Requests.TakeLast(3).Select(r => r.Context));
        await FailsAsync(BadNamingContext, () => directory.GetReplicationCursorsAsync("DC=other"));

        Assert.Equal([Change], await directory.GetAttributeChangesAsync("CN=A"));
        Assert.Equal(("CN=A", 1u), (server.Requests[^1].ObjectName, server.Requests[^1].Flags));
        Assert.Equal([Member], await directory.GetValueChangesAsync("CN=G", "member"));
        Assert.Equal("member", server.Requests[^1].AttributeName);
    }

    /// <summary>A server whose pages do not go on must not keep the client, nor may one answer something else.</summary>
    [Fact]
    public async Task HostileServers()
    {
        var server = new DomainController();
        await using var rpc = await server.ConnectAsync(NdrSyntax.Ndr20);
        await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();
        foreach (var context in (uint[])[0, 1])
        {
            server.Answer = (8, new ReplicationCursors { Items = [new()], Context = context }, 0);
            Assert.Equal((int)context + 1, (await directory.GetReplicationCursorsAsync(Domain)).Count);
        }

        await Assert.ThrowsAsync<WireFormatException>(() => directory.GetAttributeChangesAsync("CN=A"));
        server.Answer = (5, new ReplicationQueue(), 0);
        Assert.Empty((await directory.GetReplicationQueueAsync()).Items!);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ReplicateNow(NdrSyntax syntax)
    {
        var server = new DomainController();
        await using var rpc = await server.ConnectAsync(syntax);
        await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();
        await directory.ReplicateAsync(Domain, GuidOf(4), ReplicationOptions.Async);
        Assert.Equal((Domain, GuidOf(4), ReplicationOptions.Async), Assert.Single(server.Replicated));
        await FailsAsync(BadNamingContext, () => directory.ReplicateAsync("DC=other", GuidOf(4)));
    }

    /// <summary>One reads, the other replicates.</summary>
    [Fact]
    public void ReadOnlyPolicy()
    {
        Assert.Contains(
            DirectoryReplicationService.GetReplicationInfo.Opnum, DirectoryReplicationService.ReadOnlyOpnums);
        Assert.DoesNotContain(DirectoryReplicationService.Replicate.Opnum, DirectoryReplicationService.ReadOnlyOpnums);
    }

    private static Guid GuidOf(uint n) => new(n, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4);

    private static DateTime Time(uint low) => DateTime.FromFileTimeUtc((0x01DC_0000L << 32) | low);

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the value encodes to, and that no shorter stub is taken; returns it decoded.</summary>
    private static T CheckStub<T>(string name, NdrParameters<T> type, NdrSyntax syntax, T value)
    {
        var expected = ReplicationVectors.Get(name, syntax);
        Assert.Equal(expected, type.Encode(syntax, value));
        for (var i = 0; i < expected.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => type.Decode(syntax, expected.AsMemory(0, i)));
        }

        var decoded = type.Decode(syntax, expected);
        Assert.Equal(expected, type.Encode(syntax, decoded));
        return decoded;
    }

    private sealed class DomainController
    {
        /// <summary>What to answer to every request, instead of what was asked for.</summary>
        public (uint Version, ReplicationInfo Reply, uint Status)? Answer { get; set; }

        public List<ReplicationInfoRequest> Requests { get; } = [];

        public List<(string NamingContext, Guid Source, ReplicationOptions Options)> Replicated { get; } = [];

        public async Task<RpcClient> ConnectAsync(NdrSyntax syntax)
        {
            var service = new RpcService(DirectoryReplicationService.Interface)
                .Serve(DirectoryReplicationService.Bind, (_, _) => (null, Handle, 0u))
                .Serve(DirectoryReplicationService.Unbind, (_, _) => (default, 0u))
                .Serve(DirectoryReplicationService.GetReplicationInfo, (_, r) => GetInfo(r.Request))
                .Serve(DirectoryReplicationService.Replicate, (_, r) => Replicate(r.Request));
            var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
            var rpc = await TestServer.ConnectAsync(new RpcServer([service]), new Binder(config));
            Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
            return rpc;
        }

        private (uint Version, ReplicationInfo Reply, uint Status) GetInfo(ReplicationInfoRequest request)
        {
            Requests.Add(request);
            if (Answer is { } answer)
            {
                return answer;
            }

            ReplicationInfo reply = request.Kind switch
            {
                ReplicationInfoKind.Partners => new ReplicationPartners { Items = [Partner, new()] },
                ReplicationInfoKind.NotifiedPartners => new NotifiedPartners { Items = [Partner] },
                ReplicationInfoKind.ConnectionFailures => new ConnectionFailures { Items = [Failure] },
                ReplicationInfoKind.LinkFailures => new LinkFailures(),
                ReplicationInfoKind.Queue => new ReplicationQueue { CurrentStarted = Time(1), Items = [Operation] },
                ReplicationInfoKind.Cursors => new ReplicationCursors
                {
                    Items = request.ObjectName != Domain
                        ? null
                        : [.. Enumerable.Range(1, 5).Skip((int)request.Context).Take(2)
                            .Select(n => new ReplicationCursor { Usn = n })],
                    Context = request.Context == 4 ? uint.MaxValue : request.Context + 2,
                },
                ReplicationInfoKind.AttributeChanges => new AttributeChanges { Items = [Change] },
                _ => new ValueChanges { Items = [Member], Context = uint.MaxValue },
            };
            return ((uint)request.Kind, reply, reply is ReplicationCursors { Items: null } ? BadNamingContext : 0);
        }

        private uint Replicate(ReplicateRequest request)
        {
            if (request.NamingContext != Domain)
            {
                return BadNamingContext;
            }

            Replicated.Add((request.NamingContext, request.SourceGuid, request.Options));
            return 0;
        }
    }
}
