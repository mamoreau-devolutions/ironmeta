using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Server;

namespace Devolutions.IronSmb.Tests.Proxy;

/// <summary>The terminating proxy with clients whose messages the test makes.</summary>
public sealed class TerminateProtocolTests : IAsyncLifetime
{
    private readonly ProxyFixture _fixture = ProxyFixture.Terminate(new SmbPolicy { AllowAnyShare = true });

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync() => await _fixture.DisposeAsync();

    /// <summary>
    /// A related call after one that failed goes on, unless that was the CREATE: the CLOSE of a CREATE, READ, CLOSE
    /// chain is made even when the READ is past the end, or the handle would stay open on the server.
    /// </summary>
    [Fact]
    public async Task AFailedReadDoesNotFailTheCloseAfterIt()
    {
        using var client = await ConnectAsync(_fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(
            On(client, tree, PolicyTests.Open(@"docs\real.txt")),
            On(client, tree, Read(FileId.Related, 1 << 20), related: true),
            On(client, tree, new CloseRequest { FileId = FileId.Related }, related: true));
        Assert.Equal(
            [NtStatus.Success, NtStatus.EndOfFile, NtStatus.Success], Statuses(await FinalsAsync(client, 3)));
        await FinishAsync(client);
    }

    /// <summary>The related calls after a failed CREATE have no handle: they fail as it did.</summary>
    [Fact]
    public async Task AFailedCreateFailsTheCallsAfterIt()
    {
        using var client = await ConnectAsync(_fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(
            On(client, tree, PolicyTests.Open("missing.txt")),
            On(client, tree, Read(FileId.Related, 0), related: true),
            On(client, tree, new CloseRequest { FileId = FileId.Related }, related: true));
        Assert.All(
            await FinalsAsync(client, 3),
            response => Assert.Equal(NtStatus.ObjectNameNotFound, response.Header.Status));
        await FinishAsync(client);
    }

    /// <summary>
    /// A chain that starts with a request naming a handle: the related requests after it mean that handle.
    /// </summary>
    [Fact]
    public async Task RelatedCallsUseTheHandleTheFirstOneNames()
    {
        using var client = await ConnectAsync(_fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        var opened = Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body);
        await client.SendEncryptedAsync(
            On(client, tree, Read(opened.FileId, 0)),
            On(client, tree, new CloseRequest { FileId = FileId.Related }, related: true));
        Assert.Equal([NtStatus.Success, NtStatus.Success], Statuses(await FinalsAsync(client, 2)));
        await FinishAsync(client);
    }

    /// <summary>CANCEL ends one call of a compound; the ones after it are still made and answered.</summary>
    [Fact]
    public async Task CancellingOneCallOfACompoundLeavesTheOthers()
    {
        using var client = await ConnectAsync(_fixture);
        var asyncId = await WatchAsync(client, await ConnectTreeAsync(client));
        var cancel = new Header(Command.Cancel)
        {
            SessionId = client.SessionId,
            Flags = HeaderFlags.AsyncCommand,
            AsyncId = asyncId,
        };
        await client.SendEncryptedAsync((cancel, new CancelRequest()));
        Assert.Equal([NtStatus.Cancelled, NtStatus.Success], Statuses(await FinalsAsync(client, 2)));
        await FinishAsync(client);
    }

    /// <summary>
    /// A CANCEL that catches a CLOSE before its turn does not leave the handle open on the server: the client, which
    /// has given it up, will not close it again.
    /// </summary>
    [Fact]
    public async Task ACloseIsNotCancelled()
    {
        using var client = await ConnectAsync(_fixture);
        var asyncId = await WatchAsync(client, await ConnectTreeAsync(client));
        var cancelClose = new Header(Command.Cancel)
        {
            SessionId = client.SessionId,
            MessageId = client.NextHeader().MessageId - 1,
        };
        var cancelWatch = new Header(Command.Cancel)
        {
            SessionId = client.SessionId,
            Flags = HeaderFlags.AsyncCommand,
            AsyncId = asyncId,
        };
        await client.SendEncryptedAsync((cancelClose, new CancelRequest()));
        await client.SendEncryptedAsync((cancelWatch, new CancelRequest()));
        Assert.Equal([NtStatus.Cancelled, NtStatus.Success], Statuses(await FinalsAsync(client, 2)));
        await FinishAsync(client);
    }

    /// <summary>The proxy ends, and leaves its session as it was, when the client goes with a call pending.</summary>
    [Fact]
    public async Task EndsCleanlyWithACallPending()
    {
        for (var round = 0; round < 10; round++)
        {
            await using var fixture = ProxyFixture.Terminate(new SmbPolicy { AllowAnyShare = true });
            using var client = await ConnectAsync(fixture);
            await WatchAsync(client, await ConnectTreeAsync(client));
            client.Dispose();
            await fixture.FinishAsync();
        }
    }

    /// <summary>
    /// [MS-SMB2] 3.3.6.3: a connection on which nobody logs in ends at the limit; one with a session stays, however
    /// quiet. The limit is by the clock of the test: how long the logins take does not matter.
    /// </summary>
    [Fact]
    public async Task EndsConnectionsWithoutALogin()
    {
        var time = new Client.ManualTime();
        var inbound = ProxyFixture.Inbound with { Time = time };
        var policy = new SmbPolicy { AllowAnyShare = true };
        await using var quiet = ProxyFixture.Terminate(policy, inbound);
        using var client = await ConnectAsync(quiet);
        await using var fixture = ProxyFixture.Terminate(policy, inbound);
        using var halfWay = await RawClient.ConnectAsync(
            fixture.Address, fixture.Server.Options, ProxyFixture.ProxyCredential);
        Assert.Equal(1, await halfWay.StartSessionsAsync(1));
        time.Advance(inbound.LoginTimeout - TimeSpan.FromTicks(1));
        Assert.Equal(1, await halfWay.StartSessionsAsync(1));
        time.Advance(TimeSpan.FromTicks(1));
        await Assert.ThrowsAsync<TimeoutException>(() => fixture.Proxying.WaitAsync(Client.TestServer.Patience));
        Assert.True(fixture.Proxying.IsFaulted);

        await client.SendEncryptedAsync((client.NextHeader(), new EchoRequest()));
        Assert.Equal([NtStatus.Success], Statuses(await FinalsAsync(client, 1)));
        client.Dispose();
        await quiet.FinishAsync();
    }

    /// <summary>
    /// Clients that never log in, and do not close, end with the time to log in: the proxy does not wait for them any
    /// longer, as it does for others. Until then their tasks run, for the limit that a caller sets on connections.
    /// </summary>
    [Fact]
    public async Task DoesNotWaitForClientsWithoutALogin()
    {
        var timeToLogIn = TimeSpan.FromMilliseconds(500);
        var inbound = ProxyFixture.Inbound with { LoginTimeout = timeToLogIn };
        await using var upstream = await _fixture.Server.AuthenticateAsync();
        var sockets = new List<TcpClient>();
        try
        {
            for (var index = 0; index < 40; index++)
            {
                var (client, accepted) = await TcpPair.ConnectAsync();
                sockets.AddRange([client, accepted]);
            }

            var clock = Stopwatch.StartNew();
            var proxying = sockets.Where((_, index) => index % 2 == 1)
                .Select(end => SmbProxy.TerminateAsync(end.GetStream(), upstream, inbound, new SmbPolicy()))
                .ToArray();
            foreach (var one in proxying)
            {
                await Assert.ThrowsAsync<TimeoutException>(() => one.WaitAsync(Client.TestServer.Patience));
                Assert.True(one.IsFaulted);
            }

            Assert.InRange(clock.Elapsed, timeToLogIn - TimeSpan.FromMilliseconds(50), TimeSpan.FromSeconds(4));
        }
        finally
        {
            sockets.ForEach(socket => socket.Dispose());
        }
    }

    /// <summary>[MS-SMB2] 3.3.5.3: Windows clients begin in SMB1.</summary>
    [Fact]
    public async Task Smb1NegotiatesSmb2()
    {
        using var client = await RawClient.ConnectAsync(
            _fixture.Address, _fixture.Server.Options, ProxyFixture.ProxyCredential, fromSmb1: true);
        await client.AuthenticateAsync();
        await client.SendEncryptedAsync((client.NextHeader(), new EchoRequest()));
        Assert.Equal([NtStatus.Success], Statuses(await FinalsAsync(client, 1)));
        await FinishAsync(client);
    }

    /// <summary>[MS-SMB2] 3.3.5.2.3: a client that spends credits it was not granted is ended.</summary>
    [Fact]
    public async Task EndsClientsThatOverspendCredits()
    {
        using var client = await ConnectAsync(_fixture);
        await client.SendEncryptedAsync((client.NextHeader(ushort.MaxValue), new EchoRequest()));
        await EndedAsync(client);
    }

    /// <summary>[MS-SMB2] 3.3.5.2.1.1: an encrypted request names the session whose key decrypted it.</summary>
    [Fact]
    public async Task EndsClientsThatMixSessions()
    {
        using var client = await ConnectAsync(_fixture);
        var header = client.NextHeader() with { SessionId = client.SessionId + 1 };
        await client.SendEncryptedAsync((header, new EchoRequest()));
        await EndedAsync(client);
    }

    /// <summary>[MS-SMB2] 3.3.5.2.3: a message id is good for one request.</summary>
    [Fact]
    public async Task EndsClientsThatReplayAMessage()
    {
        using var client = await ConnectAsync(_fixture);
        var header = client.NextHeader();
        Assert.Equal(NtStatus.Success, await client.RequestAsync(header, new EchoRequest()));
        await client.SendEncryptedAsync((header, new EchoRequest()));
        await EndedAsync(client);
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.15.12: a client whose NEGOTIATE was changed on its way, to make it settle for less, is ended.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task EndsClientsWhoseNegotiationWasChanged(bool changed)
    {
        using var client = await ConnectAsync(
            _fixture, options => options.WithDialectRange(Dialect.Smb202, Dialect.Smb302));
        var info = client.Info!;
        var offer = new ValidateNegotiateInfoRequest
        {
            Capabilities = info.ClientCapabilities,
            Guid = info.ClientGuid,
            SecurityMode = info.ClientSecurityMode,
            Dialects = changed ? [.. info.OfferedDialects, Dialect.Smb311] : info.OfferedDialects,
        };
        await client.SendEncryptedAsync((client.NextHeader(), new IoctlRequest
        {
            ControlCode = ControlCode.ValidateNegotiateInfo,
            FileId = FileId.Related,
            Input = offer.Encode(),
            MaxOutputResponse = 24,
            Flags = IoctlFlags.IsFsctl,
        }));
        if (changed)
        {
            await EndedAsync(client);
        }
        else
        {
            Assert.Equal([NtStatus.Success], Statuses(await FinalsAsync(client, 1)));
            await FinishAsync(client);
        }
    }

    /// <summary>[MS-SMB2] 3.3.5.2.5: a request pays for the payload it moves.</summary>
    [Fact]
    public async Task RefusesUnderchargedRequests()
    {
        using var client = await ConnectAsync(_fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(On(client, tree, new ReadRequest { Length = 65537 }));
        Assert.Equal([NtStatus.InvalidParameter], Statuses(await FinalsAsync(client, 1)));
        await FinishAsync(client);
    }

    /// <summary>No request is larger than what the proxy offered, whatever it pays.</summary>
    [Fact]
    public async Task RefusesOversizedRequests()
    {
        await using var fixture = ProxyFixture.Terminate(
            new SmbPolicy { AllowAnyShare = true }, ProxyFixture.Inbound with { MaxIOSize = 65536 });
        using var client = await ConnectAsync(fixture);
        var tree = await ConnectTreeAsync(client);
        var header = client.NextHeader(2) with { TreeId = tree };
        await client.SendEncryptedAsync((header, new ReadRequest { Length = 65537 }));
        Assert.Equal([NtStatus.InvalidParameter], Statuses(await FinalsAsync(client, 1)));
        client.Dispose();
        await fixture.FinishAsync();
    }

    /// <summary>
    /// The final response to a slow TREE_CONNECT must carry the id of the tree, which one that went async cannot.
    /// </summary>
    [Fact]
    public async Task DoesNotAnswerTreeConnectsAsync()
    {
        await using var fixture = ProxyFixture.Terminate(
            new SmbPolicy { AllowAnyShare = true }, wrap: session => new SlowSession(session));
        using var client = await ConnectAsync(fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        Assert.Equal([NtStatus.Success], Statuses(await FinalsAsync(client, 1)));
        client.Dispose();
        await fixture.FinishAsync();
    }

    /// <summary>
    /// The calls of a frame that logs their session off end unanswered: there are no keys left for their answers.
    /// </summary>
    [Fact]
    public async Task DropsTheCallsOfAFrameThatLogsOff()
    {
        using var client = await ConnectAsync(_fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(
            On(client, tree, PolicyTests.Open(@"docs\real.txt")), (client.NextHeader(), new LogoffRequest()));
        Assert.Equal(Command.Logoff, (await FinalsAsync(client, 1))[0].Header.Command);
        var more = client.ReceiveAsync();
        await Task.WhenAny(more, Task.Delay(700));
        Assert.False(more.IsCompleted);
        await FinishAsync(client);
        await Assert.ThrowsAnyAsync<Exception>(() => more);
    }

    /// <summary>
    /// The trees and handles of one session of a client are not for its others, though all share the proxy's.
    /// </summary>
    [Fact]
    public async Task KeepsTheSessionsOfAClientApart()
    {
        using var client = await ConnectAsync(_fixture);
        var tree = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(On(client, tree, PolicyTests.Open(@"docs\real.txt")));
        var opened = Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body);

        await client.AuthenticateAsync();
        await client.SendEncryptedAsync(On(client, tree, Read(opened.FileId, 0)));
        Assert.Equal([NtStatus.NetworkNameDeleted], Statuses(await FinalsAsync(client, 1)));
        var own = await ConnectTreeAsync(client);
        await client.SendEncryptedAsync(On(client, own, Read(opened.FileId, 0)));
        Assert.Equal([NtStatus.FileClosed], Statuses(await FinalsAsync(client, 1)));

        // Nor the key of a file that the server would copy from: only what the session asked for.
        await client.SendEncryptedAsync(On(client, own, PolicyTests.Open(@"docs\real.txt")));
        opened = Assert.IsType<CreateResponse>((await FinalsAsync(client, 1))[0].Body);
        foreach (var length in new[] { 56, 10 })
        {
            await client.SendEncryptedAsync(On(client, own, new IoctlRequest
            {
                ControlCode = ControlCode.SrvCopyChunk,
                FileId = opened.FileId,
                Input = new byte[length],
                MaxOutputResponse = 12,
                Flags = IoctlFlags.IsFsctl,
            }));
            Assert.Equal([NtStatus.ObjectNameNotFound], Statuses(await FinalsAsync(client, 1)));
        }

        await FinishAsync(client);
    }

    /// <summary>Sessions nobody authenticated do not pile up in the proxy.</summary>
    [Fact]
    public async Task LimitsSessionsBeingSetUp()
    {
        using var client = await RawClient.ConnectAsync(
            _fixture.Address, _fixture.Server.Options, ProxyFixture.ProxyCredential);
        Assert.InRange(await client.StartSessionsAsync(200), 1, 199);
        await FinishAsync(client);
    }

    internal static async Task<RawClient> ConnectAsync(
        ProxyFixture fixture, Func<SmbClientOptions, SmbClientOptions>? customize = null)
    {
        var options = fixture.Server.Options;
        var client = await RawClient.ConnectAsync(
            fixture.Address, customize?.Invoke(options) ?? options, ProxyFixture.ProxyCredential);
        await client.AuthenticateAsync();
        return client;
    }

    /// <summary>Connects to the share <c>data</c>; returns the tree id.</summary>
    internal static async Task<uint> ConnectTreeAsync(RawClient client, string share = "data")
    {
        var body = new TreeConnectRequest { Path = $@"\\localhost\{share}" };
        await client.SendEncryptedAsync((client.NextHeader(), body));
        var response = (await FinalsAsync(client, 1))[0];
        Assert.Equal(NtStatus.Success, response.Header.Status);
        return response.Header.TreeId;
    }

    internal static (Header Header, RequestBody Body) On(
        RawClient client, uint tree, RequestBody body, bool related = false)
    {
        var header = client.NextHeader();
        header.TreeId = tree;
        header.Flags = related ? HeaderFlags.RelatedOperations : 0;
        return (header, body);
    }

    internal static ReadRequest Read(FileId file, ulong offset) =>
        new() { FileId = file, Offset = offset, Length = 100 };

    /// <summary>
    /// Watches <c>docs</c> in a compound that closes it afterwards; returns the async id of the pending CHANGE_NOTIFY.
    /// </summary>
    private static async Task<ulong> WatchAsync(RawClient client, uint tree)
    {
        var notify = new ChangeNotifyRequest
        {
            OutputBufferLength = 4096,
            FileId = FileId.Related,
            CompletionFilter = CompletionFilter.FileName,
        };
        await client.SendEncryptedAsync(
            On(client, tree, PolicyTests.Open("docs")),
            On(client, tree, notify, related: true),
            On(client, tree, new CloseRequest { FileId = FileId.Related }, related: true));
        while (true)
        {
            foreach (var response in await client.ReceiveAsync())
            {
                if (response.Header.Status == NtStatus.Pending)
                {
                    return response.Header.AsyncId;
                }

                Assert.Equal(NtStatus.Success, response.Header.Status);
            }
        }
    }

    /// <summary>The next final responses, by message id.</summary>
    internal static async Task<List<ResponseMessage>> FinalsAsync(RawClient client, int count)
    {
        var responses = new List<ResponseMessage>();
        while (responses.Count < count)
        {
            responses.AddRange(
                (await client.ReceiveAsync()).Where(response => response.Header.Status != NtStatus.Pending));
        }

        return [.. responses.OrderBy(response => response.Header.MessageId)];
    }

    private static IEnumerable<NtStatus> Statuses(List<ResponseMessage> responses) =>
        responses.Select(response => response.Header.Status);

    private Task FinishAsync(RawClient client)
    {
        client.Dispose();
        return _fixture.FinishAsync();
    }

    /// <summary>The proxy closes the connection, and says why to its caller.</summary>
    private async Task EndedAsync(RawClient client)
    {
        await client.ExpectEndAsync();
        await Assert.ThrowsAnyAsync<WireFormatException>(_fixture.FinishAsync);
    }

    /// <summary>A session whose server takes longer than the client waits for an interim response.</summary>
    private sealed class SlowSession(IRequestSession session) : IRequestSession
    {
        public uint MaxIOSize => session.MaxIOSize;

        public async Task<RawResponse> RequestRawAsync(
            RequestBody body, uint treeId, bool encrypt, HeaderFlags flags, CancellationToken cancellationToken)
        {
            await Task.Delay(800, cancellationToken);
            return await session.RequestRawAsync(body, treeId, encrypt, flags, cancellationToken);
        }
    }
}
