using System.Collections.Concurrent;
using System.Text;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;
using Devolutions.IronSmb.Server;
using Devolutions.IronSmb.Tests.Client;
using Devolutions.IronSmb.Tests.Server;
using static Devolutions.IronSmb.Tests.Proxy.TerminateProtocolTests;

namespace Devolutions.IronSmb.Tests.Proxy;

/// <summary>
/// The named pipes that the terminating proxy serves itself: here those whose first bytes are <c>auth</c>.
/// </summary>
public class PipeInterceptorTests
{
    /// <summary>Longer than an interim response takes.</summary>
    private static readonly TimeSpan s_aWhile = TimeSpan.FromMilliseconds(700);

    private static readonly SmbPolicy s_any = new() { AllowAnyShare = true };

    [Fact]
    public async Task PipesAreTakenAtTheirFirstWrite()
    {
        var target = new Target();
        var pipes = new TakeAuth(MarkAsync);
        await using var fixture = Start(target, pipes, new SmbPolicy { Shares = ["IPC$"], Pipes = ["rpc"] });
        var tree = await ConnectIpcAsync(fixture);
        var (taken, relayed) = (await OpenAsync(tree), await OpenAsync(tree));

        // Nothing to decide on yet.
        await taken.WriteAsync(0, default);
        Assert.Empty(pipes.Asked);
        await WriteAsync(taken, "auth");
        await WriteAsync(relayed, "plain");
        Assert.Equal(">re:<auth", await ReadAsync(taken));
        Assert.Equal("re:plain", await ReadAsync(relayed));

        // What was decided stays.
        await WriteAsync(relayed, "auth");
        Assert.Equal("re:auth", await ReadAsync(relayed));

        // READs and WRITEs at the same time.
        for (var i = 0; i < 20; i++)
        {
            var read = ReadAsync(taken);
            await WriteAsync(taken, "x");
            Assert.Equal(">re:<x", await read);
        }

        var open = new PipeOpen("rpc", ProxyFixture.User);
        Assert.Equal([(open, "auth"), (open, "plain")], pipes.Asked);

        // The CLOSE of the client ends the service and closes the pipe of the server, once.
        Assert.Equal((1, 2), (pipes.Running, target.Open));
        await taken.CloseAsync();
        Assert.Equal(0, pipes.Running);
        await UntilAsync(() => target.Open == 1);
        await relayed.CloseAsync();
        await tree.Session.LogoffAsync();
        await fixture.FinishAsync();
    }

    /// <summary>A READ that waits at the server when the pipe is taken gets its message from the service.</summary>
    [Fact]
    public async Task AReadThatWaitsMovesToTheService()
    {
        await using var fixture = Start(new Target(), new TakeAuth(MarkAsync));
        var tree = await ConnectIpcAsync(fixture);
        foreach (var wait in new[] { 0, 0, 0, 0, 20, 700 })
        {
            await using var taken = await OpenAsync(tree);
            var read = ReadAsync(taken);
            await Task.Delay(wait);
            await WriteAsync(taken, "auth");
            Assert.Equal(">re:<auth", await read);

            // Nothing of the server got lost in the READ it no longer waits for.
            await WriteAsync(taken, "more");
            Assert.Equal(">re:<more", await ReadAsync(taken));

            // The other way: the pipe is not taken, and the READ goes on.
            await using var relayed = await OpenAsync(tree);
            read = ReadAsync(relayed);
            await Task.Delay(wait);
            await WriteAsync(relayed, "plain");
            Assert.Equal("re:plain", await read);
        }

        await fixture.FinishAsync();
    }

    /// <summary>A transceive without input only reads: it moves too.</summary>
    [Fact]
    public async Task AnEmptyTransceiveMovesToTheService()
    {
        await using var fixture = Start(new Target(), new TakeAuth(MarkAsync));
        var tree = await ConnectIpcAsync(fixture);
        await using var pipe = await OpenAsync(tree);
        var read = pipe.TransceiveAsync(default, 100);
        await Task.Delay(s_aWhile);
        await WriteAsync(pipe, "auth");
        Assert.Equal(">re:<auth", Encoding.UTF8.GetString((await read).Span));
        await fixture.FinishAsync();
    }

    /// <summary>
    /// Messages come in parts to small reads and transceives; a peek leaves them; a cancelled read loses none.
    /// </summary>
    [Fact]
    public async Task MessagesOfATakenPipe()
    {
        var target = new Target();
        var pipes = new TakeAuth(static async (client, _, stop) =>
        {
            while (await client.ReceiveAsync(stop) is { } data)
            {
                await Task.Delay(50, stop);
                await client.SendAsync(data, stop);
            }
        });
        await using var fixture = Start(target, pipes);
        using var client = await TerminateProtocolTests.ConnectAsync(fixture);
        var tree = await ConnectTreeAsync(client, "IPC$");
        var opened = Assert.IsType<CreateResponse>((await RequestAsync(new CreateRequest
        {
            Name = "rpc",
            DesiredAccess = AccessMask.GenericRead | AccessMask.GenericWrite,
            CreateDisposition = CreateDisposition.Open,
        })).Body);
        var pipe = opened.FileId;

        // The first write is a transceive.
        Assert.Equal(
            (NtStatus.BufferOverflow, "auth"), await ControlAsync(ControlCode.PipeTransceive, "auth, in parts", 4));

        // Connected, 10 bytes to read, 1 message of 10 bytes.
        var peeked = await ControlAsync(ControlCode.PipePeek, "", 20);
        Assert.Equal((NtStatus.BufferOverflow, "\x3\0\0\0\xA\0\0\0\x1\0\0\0\xA\0\0\0, in"), peeked);
        Assert.Equal(NtStatus.InfoLengthMismatch, (await ControlAsync(ControlCode.PipePeek, "", 15)).Status);
        Assert.Equal((NtStatus.Success, ", in parts"), Output(await RequestAsync(Read(pipe, 0))));

        // A read that waits is answered with an interim response, then cancelled.
        await client.SendEncryptedAsync(On(client, tree, Read(pipe, 0)));
        var pending = (await client.ReceiveAsync())[0].Header;
        Assert.Equal(NtStatus.Pending, pending.Status);
        await client.SendEncryptedAsync((
            new Header(Command.Cancel)
            {
                SessionId = client.SessionId,
                Flags = HeaderFlags.AsyncCommand,
                AsyncId = pending.AsyncId,
            },
            new CancelRequest()));
        Assert.Equal(NtStatus.Cancelled, (await FinalsAsync(client, 1))[0].Header.Status);
        Assert.Equal((NtStatus.Success, "next"), await ControlAsync(ControlCode.PipeTransceive, "next", 100));
        Assert.Empty(target.Written);
        client.Dispose();
        await fixture.FinishAsync();

        async Task<ResponseMessage> RequestAsync(RequestBody body)
        {
            await client.SendEncryptedAsync(On(client, tree, body));
            return (await FinalsAsync(client, 1))[0];
        }

        async Task<(NtStatus Status, string Data)> ControlAsync(ControlCode code, string input, uint size) =>
            Output(await RequestAsync(new IoctlRequest
            {
                ControlCode = code,
                FileId = pipe,
                Input = Encoding.Latin1.GetBytes(input),
                MaxOutputResponse = size,
                Flags = IoctlFlags.IsFsctl,
            }));

        static (NtStatus Status, string Data) Output(ResponseMessage message) => (
            message.Header.Status,
            Encoding.Latin1.GetString(message.Body switch
            {
                IoctlResponse body => body.Output.Span,
                ReadResponse body => body.Data.Span,
                _ => default,
            }));
    }

    /// <summary>Each side waits while the other does not read.</summary>
    [Fact]
    public async Task TakenPipesHaveBackpressure()
    {
        var sent = 0;
        var go = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var pipes = new TakeAuth(async (client, _, stop) =>
        {
            for (var i = 0; i < 10; i++)
            {
                Assert.True(await client.SendAsync(new[] { (byte)i }, stop));
                Interlocked.Increment(ref sent);
            }

            await go.Task;
            while (await client.ReceiveAsync(stop) is not null)
            {
            }
        });
        await using var fixture = Start(new Target(), pipes);
        var pipe = await OpenAsync(await ConnectIpcAsync(fixture));
        await WriteAsync(pipe, "auth");
        await Task.Delay(s_aWhile);
        Assert.Equal(1, Volatile.Read(ref sent));
        for (var i = 0; i < 10; i++)
        {
            Assert.Equal([(byte)i], (await pipe.ReadBlockAsync(0, 100)).ToArray());
        }

        // The first write still waits for the service: the next one does too.
        var write = WriteAsync(pipe, "second");
        await Task.Delay(s_aWhile);
        Assert.False(write.IsCompleted);
        go.SetResult();
        await write;
        await pipe.CloseAsync();
        await fixture.FinishAsync();
    }

    /// <summary>The messages of a service that ended are still there, then the pipe is broken.</summary>
    [Fact]
    public async Task AServiceThatEndsBreaksThePipe()
    {
        var target = new Target();
        var pipes = new TakeAuth(static async (client, server, stop) =>
        {
            await client.SendAsync("the last"u8.ToArray(), stop);

            // Lent: the handle and the tree are the client's to close.
            await server.CloseAsync(stop);
            await server.Tree.DisconnectAsync(stop);
            await Assert.ThrowsAsync<ObjectDisposedException>(() => server.ReadBlockAsync(0, 1, stop));
        });
        await using var fixture = Start(target, pipes);
        var pipe = await OpenAsync(await ConnectIpcAsync(fixture));
        await WriteAsync(pipe, "auth");
        await UntilAsync(() => pipes.Running == 0);
        Assert.Equal("the last", await ReadAsync(pipe));
        await BrokenAsync(ReadAsync(pipe));
        await BrokenAsync(WriteAsync(pipe, "more"));
        Assert.Equal(1, target.Open);
        await pipe.CloseAsync();
        await UntilAsync(() => target.Open == 0);
        await fixture.FinishAsync();
    }

    /// <summary>
    /// A failing interceptor or service breaks its own pipe: nothing goes to the server, the other pipes go on.
    /// </summary>
    [Fact]
    public async Task AHookThatFailsBreaksOnlyItsPipe()
    {
        var target = new Target();
        var pipes = new TakeAuth(static async (client, server, stop) =>
        {
            var first = await client.ReceiveAsync(stop);
            Assert.NotEqual("auth, bad", Encoding.UTF8.GetString(first!));
            await client.SendAsync(first, stop);
            await MarkAsync(client, server, stop);
        });
        await using var fixture = Start(target, pipes);
        var tree = await ConnectIpcAsync(fixture);
        var (good, relayed) = (await OpenAsync(tree), await OpenAsync(tree));
        await WriteAsync(good, "auth");
        Assert.Equal("auth", await ReadAsync(good));

        // The interceptor, while a READ waits.
        var failed = await OpenAsync(tree);
        var read = ReadAsync(failed);
        await Task.Delay(s_aWhile);
        await BrokenAsync(WriteAsync(failed, "bad"));
        await BrokenAsync(read);
        await BrokenAsync(WriteAsync(failed, "plain"));
        await BrokenAsync(WriteAsync(failed, "auth"));
        await BrokenAsync(ReadAsync(failed));
        await failed.CloseAsync();

        // The service.
        failed = await OpenAsync(tree);
        await WriteAsync(failed, "auth, bad");
        await BrokenAsync(ReadAsync(failed));
        await failed.CloseAsync();
        Assert.Empty(target.Written);

        await WriteAsync(good, "x");
        Assert.Equal(">re:<x", await ReadAsync(good));
        await WriteAsync(relayed, "plain");
        Assert.Equal("re:plain", await ReadAsync(relayed));
        await fixture.FinishAsync();
        await UntilAsync(() => target.Open == 0);
    }

    /// <summary>
    /// However the client leaves, a service that waits for something else is cancelled, and the server's pipe is
    /// closed.
    /// </summary>
    [Theory]
    [InlineData("close")]
    [InlineData("disconnect")]
    [InlineData("logoff")]
    [InlineData("cut")]
    [InlineData(nameof(Departure.End))]
    [InlineData(nameof(Departure.Middle))]
    [InlineData(nameof(Departure.Reset))]
    [InlineData(nameof(Departure.Write))]
    [InlineData("cancel")]
    public async Task ServicesDoNotOutliveTheirClient(string way)
    {
        var target = new Target();
        var pipes = new TakeAuth(static (_, _, stop) => Task.Delay(Timeout.Infinite, stop));
        using var stopping = new CancellationTokenSource();
        await using var fixture = Start(target, pipes, cancellationToken: stopping.Token);
        var tree = await ConnectIpcAsync(fixture);
        var pipe = await OpenAsync(tree);
        await WriteAsync(pipe, "auth");
        Assert.Equal(1, pipes.Running);
        Task read = ReadAsync(pipe);
        await Task.Delay(s_aWhile);
        Assert.False(read.IsCompleted);
        switch (way)
        {
            case "close":
                await pipe.CloseAsync();
                await BrokenAsync(read);
                break;
            case "disconnect":
                await tree.DisconnectAsync();
                break;
            case "logoff":
                await tree.Session.LogoffAsync();
                break;
            case "cut":
                await fixture.FinishAsync();
                break;
            case "cancel":
                await stopping.CancelAsync();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => fixture.Proxying.WaitAsync(TestServer.Patience));
                break;
            default:
                // No error, whether a read of the proxy finds out or the answer to one more request.
                fixture.Client!.Leave(Enum.Parse<Departure>(way));
                var last = OpenAsync(tree);
                await fixture.Proxying.WaitAsync(TestServer.Patience);
                await Assert.ThrowsAsync<SmbConnectionClosedException>(() => last);
                break;
        }

        // At once: nothing goes on after the answer, or the proxy.
        Assert.Equal(0, pipes.Running);
        await UntilAsync(() => target.Open == 0);
        if (way is "close" or "disconnect" or "logoff")
        {
            await fixture.FinishAsync();
        }

        await Task.WhenAny(read, Task.Delay(TestServer.Patience));
        Assert.True(read.IsFaulted);
    }

    /// <summary>What the client wrote before it closed the pipe still gets through.</summary>
    [Fact]
    public async Task TheLastWriteGetsThrough()
    {
        var target = new Target();
        var pipes = new TakeAuth(static async (client, server, stop) =>
        {
            await Task.Delay(100, stop);
            while (await client.ReceiveAsync(stop) is { } data)
            {
                await server.WriteAsync(0, data, stop);
            }
        });
        await using var fixture = Start(target, pipes);
        var pipe = await OpenAsync(await ConnectIpcAsync(fixture));
        await WriteAsync(pipe, "auth");
        await WriteAsync(pipe, "last");
        await pipe.CloseAsync();
        Assert.Equal(["auth", "last"], target.Written);
        await fixture.FinishAsync();
    }

    [Fact]
    public async Task TheFilterComesBeforeTheInterceptor()
    {
        var target = new Target();
        var pipes = new TakeAuth(MarkAsync);
        await using var fixture = Start(
            target, pipes, new SmbPolicy { AllowAnyShare = true, DeniedCommands = [Command.Write] });
        var tree = await ConnectIpcAsync(fixture);
        var pipe = await OpenAsync(tree);
        await RelayTests.DeniedAsync(() => WriteAsync(pipe, "auth"));
        Assert.Empty(pipes.Asked);
        Assert.Empty(target.Written);
        await pipe.CloseAsync();

        // The files of a disk share are not pipes.
        await ProxyFixture.ReadsAsync(await tree.Session.ConnectTreeAsync("data"), "secret.txt", "secret");
        await fixture.FinishAsync();
    }

    /// <summary>
    /// Two pipes at once, one taken and one relayed, whose bytes reach the server once and in order.
    /// </summary>
    [Theory]
    [InlineData(Dialect.Smb202, false)]
    [InlineData(Dialect.Smb21, false)]
    [InlineData(Dialect.Smb302, false)]
    [InlineData(Dialect.Smb302, true)]
    [InlineData(Dialect.Smb311, false)]
    [InlineData(Dialect.Smb311, true)]
    public async Task PipesOfSignedAndEncryptedSessions(Dialect dialect, bool encrypt)
    {
        var target = new Target();
        SmbClientOptions Customize(SmbClientOptions options) => options with
        {
            Dialects = [dialect],
            AlwaysSign = true,
            Encryption = encrypt ? EncryptionMode.Required : EncryptionMode.Disabled,
        };
        await using var fixture = Start(
            target,
            new TakeAuth(MarkAsync),
            inbound: ProxyFixture.Inbound with { RequireSigning = true, EncryptSessions = encrypt },
            customize: Customize);
        var session = await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential, Customize);
        Assert.Equal(encrypt, session.IsEncrypted);
        var tree = await session.ConnectTreeAsync("IPC$");
        await Task.WhenAll(
            ExchangeAsync(await OpenAsync(tree), "auth", ">re:<"),
            ExchangeAsync(await OpenAsync(tree), "plain", "re:"));
        foreach (var first in new[] { "<auth", "plain" })
        {
            Assert.Equal(
                Enumerable.Range(0, 20).Select(i => $"{first} {i}"),
                target.Written.Where(data => data.StartsWith(first, StringComparison.Ordinal)));
        }

        Assert.Equal(40, target.Written.Count);
        await fixture.FinishAsync();

        static async Task ExchangeAsync(SmbFile pipe, string first, string mark)
        {
            for (var i = 0; i < 20; i++)
            {
                await WriteAsync(pipe, $"{first} {i}");
                Assert.Equal($"{mark}{first} {i}", await ReadAsync(pipe));
            }
        }
    }

    private static ProxyFixture Start(
        Target target,
        TakeAuth pipes,
        IRequestFilter? filter = null,
        InboundOptions? inbound = null,
        Func<SmbClientOptions, SmbClientOptions>? customize = null,
        CancellationToken cancellationToken = default) => ProxyFixture.Terminate(
        filter ?? s_any,
        inbound,
        LocalServer.Start(customize: options => options with
        {
            Pipes = new Dictionary<string, Func<IPipeHandler>> { ["rpc"] = AsyncPipe.Create(target.ServeAsync) },
        }),
        pipes: session => pipes.On(session),
        customize: customize,
        cancellationToken: cancellationToken);

    private static async Task<SmbTree> ConnectIpcAsync(ProxyFixture fixture) =>
        await (await fixture.AuthenticateAsync(ProxyFixture.ProxyCredential)).ConnectTreeAsync("IPC$");

    private static Task<SmbFile> OpenAsync(SmbTree tree) => tree.OpenAsync("rpc", SmbOpenOptions.Pipe);

    private static Task WriteAsync(SmbFile pipe, string data) => pipe.WriteAsync(0, Encoding.UTF8.GetBytes(data));

    private static async Task<string> ReadAsync(SmbFile pipe) =>
        Encoding.UTF8.GetString((await pipe.ReadBlockAsync(0, 100)).Span);

    private static async Task BrokenAsync(Task request) => Assert.Equal(
        NtStatus.PipeBroken, (await Assert.ThrowsAsync<SmbStatusException>(() => request)).Status);

    private static async Task UntilAsync(Func<bool> done)
    {
        using var limit = new CancellationTokenSource(TestServer.Patience);
        while (!done())
        {
            await Task.Delay(5, limit.Token);
        }
    }

    /// <summary>
    /// Relays between both ends, with <c>&lt;</c> before what goes to the server and <c>&gt;</c> before what comes
    /// back.
    /// </summary>
    private static async Task MarkAsync(ClientPipe client, SmbFile server, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var toServer = ToServerAsync();
        var toClient = ToClientAsync();
        await Task.WhenAny(toServer, toClient);
        await stop.CancelAsync();
        await Task.WhenAll(toServer, toClient).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);

        async Task ToServerAsync()
        {
            while (await client.ReceiveAsync(stop.Token) is { } data)
            {
                await server.WriteAsync(0, (byte[])[(byte)'<', .. data], stop.Token);
            }
        }

        async Task ToClientAsync()
        {
            ReadOnlyMemory<byte> data;
            do
            {
                data = await server.ReadBlockAsync(0, 65536, stop.Token);
            }
            while (await client.SendAsync((byte[])[(byte)'>', .. data.ToArray()], stop.Token));
        }
    }

    /// <summary>The pipe of the server: it answers each write that has data with <c>re:</c> and the data.</summary>
    private sealed class Target
    {
        private int _open;

        public ConcurrentQueue<string> Written { get; } = new();

        /// <summary>How many of its opens go on.</summary>
        public int Open => Volatile.Read(ref _open);

        public async Task ServeAsync(PipeEnd end, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _open);
            await foreach (var data in end.Incoming.ReadAllAsync(CancellationToken.None))
            {
                if (data.Length != 0)
                {
                    Written.Enqueue(Encoding.UTF8.GetString(data));
                    end.Send([.. "re:"u8, .. data]);
                }
            }

            Interlocked.Decrement(ref _open);
        }
    }

    /// <summary>Takes the pipes whose first bytes are <c>auth</c>, and fails when they are <c>bad</c>.</summary>
    private sealed class TakeAuth(Func<ClientPipe, SmbFile, CancellationToken, Task> serve) : IPipeInterceptor
    {
        private int _running;
        private SmbSession? _session;

        public ConcurrentQueue<(PipeOpen Open, string First)> Asked { get; } = new();

        /// <summary>The services that go on.</summary>
        public int Running => Volatile.Read(ref _running);

        public TakeAuth On(SmbSession session)
        {
            _session = session;
            return this;
        }

        public PipeService? Intercept(PipeOpen open, ReadOnlySpan<byte> first)
        {
            Asked.Enqueue((open, Encoding.UTF8.GetString(first)));
            Assert.False(first.SequenceEqual("bad"u8));
            if (!first.StartsWith("auth"u8))
            {
                return null;
            }

            Interlocked.Increment(ref _running);
            return async (client, server, stop) =>
            {
                try
                {
                    await using var file = _session!.Borrow(server);
                    await serve(client, file, stop);
                }
                finally
                {
                    Interlocked.Decrement(ref _running);
                }
            };
        }
    }
}
