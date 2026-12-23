using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Proxy;

public class RelayTests
{
    [Fact]
    public async Task EnforcesAPolicyOnUnsignedSessions()
    {
        await using var fixture = ProxyFixture.Relay(new SmbPolicy { Shares = ["data"], ReadOnly = true });
        var session = await fixture.AuthenticateAsync(TestServer.Credential, ProxyFixture.Unsigned);
        await DeniedAsync(() => session.ConnectTreeAsync("other"));
        var tree = await session.ConnectTreeAsync("data");
        await ProxyFixture.ReadsAsync(tree, @"docs\real.txt", "the real file");

        // Many denials: each one goes to the server as an ECHO, so the credits stay in step.
        for (var index = 0; index < 300; index++)
        {
            await DeniedAsync(() => tree.WriteAllBytesAsync("new.txt", "x"u8.ToArray()));
        }

        await DeniedAsync(() => tree.DeleteFileAsync("secret.txt"));
        await ProxyFixture.ReadsAsync(tree, "secret.txt", "secret");
        Assert.False(File.Exists(fixture.PathOf("new.txt")));
        var names = new List<string>();
        await foreach (var entry in tree.ListAsync("docs"))
        {
            names.Add(entry.FileName);
        }

        Assert.Contains("real.txt", names);
        await session.LogoffAsync();
        await fixture.FinishAsync();
    }

    [Fact]
    public async Task RewritesUnsignedRequests()
    {
        var filter = new Alias();
        await using var fixture = ProxyFixture.Relay(filter);
        var session = await fixture.AuthenticateAsync(TestServer.Credential, ProxyFixture.Unsigned);
        var tree = await session.ConnectTreeAsync("data");
        await ProxyFixture.ReadsAsync(tree, @"docs\alias.txt", "the real file");
        await session.LogoffAsync();
        await fixture.FinishAsync();
        Assert.True(filter.Seen > 4);
    }

    /// <summary>
    /// However a side leaves, and whether the proxy finds out by reading from it or by writing to it, the relay ends
    /// without an error and closes the other side.
    /// </summary>
    [Theory]
    [InlineData(true, Departure.End)]
    [InlineData(true, Departure.Middle)]
    [InlineData(true, Departure.Reset)]
    [InlineData(true, Departure.Write)]
    [InlineData(false, Departure.End)]
    [InlineData(false, Departure.Middle)]
    [InlineData(false, Departure.Reset)]
    [InlineData(false, Departure.Write)]
    public async Task EndsWhenASideLeaves(bool isClient, Departure departure)
    {
        var (client, clientSide) = DuplexStream.CreatePair();
        var (server, serverSide) = DuplexStream.CreatePair();
        await using var ends = client;
        await using var others = server;
        var leaving = new LeavingStream(isClient ? clientSide : serverSide);
        var stays = isClient ? server : client;
        var relaying = isClient
            ? SmbProxy.RelayAsync(leaving, serverSide, new SmbPolicy())
            : SmbProxy.RelayAsync(clientSide, leaving, new SmbPolicy());
        leaving.Leave(departure);
        if (departure == Departure.Write)
        {
            // An SMB1 NEGOTIATE, which goes through as it is.
            await SmbTransport.WriteFrameAsync(stays, new byte[] { 0xFF, (byte)'S', (byte)'M', (byte)'B', 0x72 });
        }

        await relaying.WaitAsync(TestServer.Patience);
        Assert.Null(await SmbTransport.ReadFrameAsync(stays).AsTask().WaitAsync(TestServer.Patience));
    }

    /// <summary>
    /// A client that leaves, or breaks the protocol, has the relay stop reading from a server that has nothing more to say.
    /// The relay ends as the client did, even when that read ends before anything else knows of the client.
    /// </summary>
    [Theory]
    [InlineData(Departure.End)]
    [InlineData(Departure.Middle)]
    [InlineData(Departure.Reset)]
    [InlineData(null)]
    public async Task EndsAsTheClientDidWhateverEndsFirst(Departure? departure)
    {
        var (client, clientSide) = DuplexStream.CreatePair();
        await using var ends = client;
        var leaving = new LeavingStream(clientSide);
        var server = new SilentServer();
        var relaying = SmbProxy.RelayAsync(leaving, server, new SmbPolicy());
        if (departure is { } way)
        {
            leaving.Leave(way);
            await relaying.WaitAsync(TestServer.Patience);
        }
        else
        {
            await SmbTransport.WriteFrameAsync(client, "this is not SMB"u8.ToArray());
            await Assert.ThrowsAsync<WireFormatException>(() => relaying.WaitAsync(TestServer.Patience));
        }

        Assert.True(server.HasStoppedReading);
    }

    /// <summary>Only the caller cancels: the exception has its token, also when the client leaves too.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TheCallerCancels(bool clientLeaves)
    {
        var (client, clientSide) = DuplexStream.CreatePair();
        var (server, serverSide) = DuplexStream.CreatePair();
        await using var ends = client;
        await using var others = server;
        using var stop = new CancellationTokenSource();
        var leaving = new LeavingStream(clientSide);
        var relaying = SmbProxy.RelayAsync(leaving, serverSide, new SmbPolicy(), stop.Token);
        if (clientLeaves)
        {
            // The server does not answer this.
            await SmbTransport.WriteFrameAsync(client, new EchoRequest().EncodeRequest(new Header(Command.Echo)));
            Assert.NotNull(await SmbTransport.ReadFrameAsync(server));
            await stop.CancelAsync();
            leaving.Leave(Departure.End);
        }
        else
        {
            await stop.CancelAsync();
        }

        var error = await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => relaying.WaitAsync(TestServer.Patience));
        Assert.Equal(stop.Token, error.CancellationToken);
    }

    /// <summary>An error of the filter is no departure, even if it is one of I/O.</summary>
    [Fact]
    public async Task ErrorsOfTheFilterAreErrors()
    {
        var (client, clientSide) = DuplexStream.CreatePair();
        var (server, serverSide) = DuplexStream.CreatePair();
        await using var ends = client;
        await using var others = server;
        var relaying = SmbProxy.RelayAsync(clientSide, serverSide, new Failing());
        await SmbTransport.WriteFrameAsync(client, new EchoRequest().EncodeRequest(new Header(Command.Echo)));
        await Assert.ThrowsAsync<IOException>(() => relaying.WaitAsync(TestServer.Patience));
    }

    [Fact]
    public async Task ClosesOnADeniedSignedRequest()
    {
        await using var fixture = ProxyFixture.Relay(new SmbPolicy { Shares = ["data"], ReadOnly = true });
        var session = await fixture.AuthenticateAsync(TestServer.Credential);
        var tree = await session.ConnectTreeAsync("data");

        // Signed requests are read, and allowed as they are.
        await ProxyFixture.ReadsAsync(tree, @"docs\real.txt", "the real file");

        // Denying one cannot be answered with a signed error: the connection ends.
        await Assert.ThrowsAsync<SmbConnectionClosedException>(
            () => tree.WriteAllBytesAsync("new.txt", "x"u8.ToArray()));
        await fixture.FinishAsync();
        Assert.False(File.Exists(fixture.PathOf("new.txt")));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RefusesEncryptedSessionsUnlessAllowed(bool allowed)
    {
        await using var fixture = ProxyFixture.Relay(
            new SmbPolicy { Shares = ["data"], AllowOpaqueFrames = allowed }, new() { EncryptSessions = true });
        var session = await fixture.AuthenticateAsync(TestServer.Credential);
        if (allowed)
        {
            var tree = await session.ConnectTreeAsync("data");
            await ProxyFixture.ReadsAsync(tree, @"docs\real.txt", "the real file");
        }
        else
        {
            await Assert.ThrowsAsync<SmbConnectionClosedException>(() => session.ConnectTreeAsync("data"));
        }

        await fixture.FinishAsync();
    }

    [Fact]
    public async Task ReadsCompressedFrames()
    {
        var filter = new CountIO();
        await using var fixture = ProxyFixture.Relay(filter);
        var session = await fixture.AuthenticateAsync(TestServer.Credential);
        Assert.NotNull(session.Client.ConnectionInfo.Compression);
        var tree = await session.ConnectTreeAsync("data");
        Assert.True(tree.CompressesData);
        var data = Enumerable.Repeat("relayed and compressed "u8.ToArray(), 50_000).SelectMany(part => part).ToArray();
        await tree.WriteAllBytesAsync("compressed.txt", data);
        Assert.Equal(data, await tree.ReadAllBytesAsync("compressed.txt"));
        Assert.Equal(data, await File.ReadAllBytesAsync(fixture.PathOf("compressed.txt")));
        await session.LogoffAsync();
        await fixture.FinishAsync();
        Assert.NotEqual(0, filter.Reads);
        Assert.NotEqual(0, filter.Writes);
    }

    /// <summary>
    /// [MS-SMB2] 3.3.5.3 lets an SMB1 NEGOTIATE open an SMB2 connection. Any other SMB1 message is one the filter
    /// cannot read: a policy that refuses these must not let it through.
    /// </summary>
    [Fact]
    public void DoesNotForwardSmb1PastTheFilter()
    {
        byte[] frame = [0xFF, .. "SMB"u8, 0x72, .. new byte[59]];
        var relay = new SmbRelay(new SmbPolicy());
        Assert.Equal(frame, relay.FromClient(frame));

        // SMB_COM_TREE_CONNECT_ANDX.
        frame[4] = 0x75;
        Assert.Null(relay.FromClient(frame));
    }

    /// <summary>
    /// The relay does not hold any amount of requests that the server leaves unanswered; those answered cost nothing.
    /// </summary>
    [Fact]
    public void RequestsWithoutAnAnswerAreLimited()
    {
        static Header Echo(ulong messageId) => new(Command.Echo) { MessageId = messageId };
        var relay = new SmbRelay(new SmbPolicy()) { MaxPending = 10 * 1024 };
        ulong id = 0;
        for (; id < 100; id++)
        {
            Assert.NotNull(relay.FromClient(new EchoRequest().EncodeRequest(Echo(id))));
            relay.FromServer(new ResponseMessage(
                Echo(id) with { Flags = HeaderFlags.ServerToRedir }, new EchoResponse()).Encode());
        }

        Assert.Throws<WireFormatException>(() =>
        {
            for (; id < 200; id++)
            {
                relay.FromClient(new EchoRequest().EncodeRequest(Echo(id)));
            }
        });
        Assert.Equal(109u, id);
    }

    /// <summary>
    /// The relay forgets a handle opened and closed in one compound, where the CLOSE does not name it, and those of a
    /// tree the client disconnects.
    /// </summary>
    [Fact]
    public void ForgetsClosedHandles()
    {
        static Header On(Command command, ulong messageId, bool related = false) => new(command)
        {
            MessageId = messageId,
            SessionId = 1,
            TreeId = 5,
            Flags = related ? HeaderFlags.RelatedOperations : 0,
        };
        static byte[] Ask(ulong messageId, RequestBody body, bool related = false) =>
            body.EncodeRequest(On(body.Command, messageId, related));
        static byte[] Answer(Command command, ulong messageId, ResponseBody body) =>
            new ResponseMessage(On(command, messageId), body).Encode();
        static byte[] Chain(params byte[][] messages)
        {
            Framing.ChainCompound(messages);
            return [.. messages.SelectMany(message => message)];
        }

        var first = new FileId(1, 1);
        var second = new FileId(2, 2);
        var filter = new Paths();
        var relay = new SmbRelay(filter);
        relay.FromClient(Chain(
            Ask(1, PolicyTests.Open("a.txt")), Ask(2, new CloseRequest { FileId = FileId.Related }, true)));
        relay.FromServer(Chain(
            Answer(Command.Create, 1, new CreateResponse { FileId = first }),
            Answer(Command.Close, 2, new CloseResponse())));
        relay.FromClient(Ask(3, new ReadRequest { FileId = first, Length = 100 }));
        Assert.Null(filter.Seen[^1]);

        relay.FromClient(Ask(4, PolicyTests.Open("b.txt")));
        relay.FromServer(Answer(Command.Create, 4, new CreateResponse { FileId = second }));
        relay.FromClient(Ask(5, new ReadRequest { FileId = second, Length = 100 }));
        Assert.Equal("b.txt", filter.Seen[^1]);
        relay.FromClient(Ask(6, new TreeDisconnectRequest()));
        relay.FromServer(Answer(Command.TreeDisconnect, 6, new TreeDisconnectResponse()));
        relay.FromClient(Ask(7, new ReadRequest { FileId = second, Length = 100 }));
        Assert.Null(filter.Seen[^1]);
    }

    /// <summary>
    /// A server makes a request related to a TREE_CONNECT on the tree it connects, whatever tree the header names: the
    /// filter must hear of that one.
    /// </summary>
    [Fact]
    public void FollowsTheTreeACompoundConnects()
    {
        static byte[] Ask(ulong messageId, RequestBody body, bool related = false) =>
            body.EncodeRequest(new Header(body.Command)
            {
                MessageId = messageId,
                SessionId = 1,
                TreeId = 5,
                Flags = related ? HeaderFlags.RelatedOperations : 0,
            });
        static byte[] Chain(params byte[][] messages)
        {
            Framing.ChainCompound(messages);
            return [.. messages.SelectMany(message => message)];
        }

        var filter = new Shares();
        var relay = new SmbRelay(filter);
        relay.FromClient(Ask(1, new TreeConnectRequest { Path = @"\\files\public" }));
        var connected = new Header(Command.TreeConnect) { MessageId = 1, SessionId = 1, TreeId = 5 };
        relay.FromServer(new ResponseMessage(connected, new TreeConnectResponse()).Encode());
        relay.FromClient(Chain(
            Ask(2, new TreeConnectRequest { Path = @"\\files\private" }),
            Ask(3, PolicyTests.Open("a.txt"), true),
            Ask(4, new CloseRequest { FileId = FileId.Related }, true),
            Ask(5, PolicyTests.Open("b.txt"))));
        string[] seen = ["public", "private", "private", "private", "public"];
        Assert.Equal(seen, filter.Seen);

        // What a request related to a CANCEL is about depends on the server.
        Assert.Throws<WireFormatException>(() => relay.FromClient(Chain(
            Ask(5, new CancelRequest()), Ask(6, PolicyTests.Open("a.txt"), true))));
    }

    internal static async Task DeniedAsync(Func<Task> request)
    {
        var error = await Assert.ThrowsAsync<SmbStatusException>(request);
        Assert.Equal(NtStatus.AccessDenied, error.Status);
    }

    /// <summary>Opens <c>docs\alias.txt</c> as <c>docs\real.txt</c>, and counts what it saw.</summary>
    private sealed class Alias : IRequestFilter
    {
        public int Seen { get; private set; }

        public Verdict OnRequest(RequestInfo request)
        {
            Seen++;
            return request is { Body: CreateRequest { Name: @"docs\alias.txt" } create, Visibility: Visibility.Clear }
                ? new Verdict.Rewrite(create with { Name = @"docs\real.txt" })
                : Verdict.Allow.Instance;
        }
    }

    /// <summary>
    /// Counts the WRITE requests and READ responses it sees, and refuses the frames that cannot be read.
    /// </summary>
    private sealed class CountIO : IRequestFilter
    {
        public int Reads { get; private set; }

        public int Writes { get; private set; }

        public Verdict OnRequest(RequestInfo request)
        {
            Writes += request.Body is WriteRequest { Data.IsEmpty: false } ? 1 : 0;
            return Verdict.Allow.Instance;
        }

        public bool OnOpaqueFrame(OpaqueFrame frame) => false;

        public void OnResponse(RequestInfo request, NtStatus status) =>
            Reads += request.Body is ReadRequest && status == NtStatus.Success ? 1 : 0;
    }

    /// <summary>
    /// A server that says nothing. A read that is cancelled ends only when the relay ends its writing, and has whatever waits
    /// for it go on at once.
    /// </summary>
    private sealed class SilentServer : Stream, IEndingStream
    {
        private readonly TaskCompletionSource<int> _read = new();
        private CancellationToken _reading;

        public bool HasStoppedReading => _read.Task.IsCanceled;

        public override bool CanRead => true;

        public override bool CanWrite => true;

        public override bool CanSeek => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public Task EndWritingAsync(CancellationToken cancellationToken)
        {
            if (_reading.IsCancellationRequested)
            {
                _read.TrySetCanceled(_reading);
            }

            return Task.CompletedTask;
        }

        public Task WaitForPeerAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _reading = cancellationToken;
            return new ValueTask<int>(_read.Task);
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }

    private sealed class Failing : IRequestFilter
    {
        public Verdict OnRequest(RequestInfo request) => throw new IOException("the filter failed");
    }

    /// <summary>Remembers the path of each request.</summary>
    private sealed class Paths : IRequestFilter
    {
        public List<string?> Seen { get; } = [];

        public Verdict OnRequest(RequestInfo request)
        {
            Seen.Add(request.Path);
            return Verdict.Allow.Instance;
        }
    }

    /// <summary>Remembers the share of each request.</summary>
    private sealed class Shares : IRequestFilter
    {
        public List<string?> Seen { get; } = [];

        public Verdict OnRequest(RequestInfo request)
        {
            Seen.Add(request.ShareName);
            return Verdict.Allow.Instance;
        }
    }
}
