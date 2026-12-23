using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Tests.WsMan;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>
/// A client whose connection is lost gets the answer of its request all the same, and the request runs once. Straight to the
/// server, and through the proxy, which does it on each side.
/// </summary>
public class RobustConnectionTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);
    private static readonly SslStreamCertificateContext Context = CreateContext();

    private static SslStreamCertificateContext CreateContext()
    {
        using var certificates = new Certificates();
        return certificates.IssueServer();
    }

    /// <summary>How the client authenticates, and what protects the messages.</summary>
    public enum Way
    {
        Ntlm,
        Basic,
        Digest,
        Https,
    }

    private static WinRmServerOptions ServerOptions(
        Way way, bool isRobust = true, TimeProvider? clock = null, string user = "alice", string password = TestServer.Password) => new()
        {
            Accounts = [new NetworkCredential(user, password, "TEST"), new NetworkCredential("bob", password, "TEST")],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            AllowBasic = way == Way.Basic,
            AllowDigest = way == Way.Digest,
            AllowUnencrypted = way is Way.Basic or Way.Digest,
            Certificate = way == Way.Https ? Context : null,
            RobustConnections = isRobust,
            TimeProvider = clock ?? TimeProvider.System,
        };

    private static WinRmOptions ClientOptions(Way way, TestServer server, LossyNetwork network) => server.Client() with
    {
        Authentication = way switch
        {
            Way.Basic => WinRmAuthentication.Basic,
            Way.Digest => WinRmAuthentication.Digest,
            _ => WinRmAuthentication.Ntlm,
        },
        AllowCleartextPassword = true,
        TlsOptions = new WinRmTlsOptions { TrustServerCertificate = true },
        Connector = network,
        RobustConnections = true,
    };

    /// <summary>A service that tells how many times it ran.</summary>
    private sealed class Counter
    {
        public int Calls;

        public ScriptedService Service => new((envelope, _) =>
        {
            Assert.DoesNotContain("OperationID", envelope, StringComparison.Ordinal);
            var count = Interlocked.Increment(ref Calls);

            // As from another server, which has its own number for it.
            return Task.FromResult(
                $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:p=\"{Ns.MsWsMan}\"><s:Header><p:OperationID>uuid:OTHER</p:OperationID></s:Header>"
                + $"<s:Body>{count}</s:Body></s:Envelope>");
        });
    }

    private static async Task<string> CallAsync(WinRmTransport transport, string action = Actions.Get)
    {
        // Longer than what the authentication sends.
        var envelope = RobustTests.Envelope(action: action).Replace(
            "<s:Body/>", $"<s:Body>{new string('x', 2000)}</s:Body>", StringComparison.Ordinal);
        var answer = await transport.SendAsync(envelope).WaitAsync(Limit);
        return Xml.Parse(answer).Child("Body")!.Text;
    }

    [Theory]
    [InlineData(Way.Ntlm)]
    [InlineData(Way.Basic)]
    [InlineData(Way.Digest)]
    [InlineData(Way.Https)]
    public async Task ALostAnswerIsAskedForAgain(Way way)
    {
        var counter = new Counter();
        await using var server = new TestServer(counter.Service, ServerOptions(way));
        var network = LossyNetwork.Before(server);
        await using var transport = new WinRmTransport(ClientOptions(way, server, network));

        // The client learns that the server can do it.
        Assert.Equal("1", await CallAsync(transport));
        foreach (var (losses, number) in new[] { (1, "2"), (0, "3"), (3, "4") })
        {
            network.Losses = losses;
            Assert.Equal(number, await CallAsync(transport));
        }

        Assert.Equal((0, 4, 5), (network.Losses, counter.Calls, network.Connections));
    }

    /// <summary>It could run twice.</summary>
    [Theory]
    [InlineData(false, true, false, Actions.Get)]
    [InlineData(true, false, false, Actions.Get)]
    [InlineData(true, true, true, Actions.Get)]
    [InlineData(true, true, false, Actions.Subscribe)]
    public async Task ARequestIsNotSentAgainOtherwise(bool isRobust, bool isAsked, bool isFirst, string action)
    {
        var counter = new Counter();
        await using var server = new TestServer(counter.Service, ServerOptions(Way.Ntlm, isRobust));
        var network = LossyNetwork.Before(server);
        await using var transport = new WinRmTransport(ClientOptions(Way.Ntlm, server, network) with { RobustConnections = isAsked });
        if (!isFirst)
        {
            await CallAsync(transport);
        }

        var before = counter.Calls;
        network.Losses = 1;
        await Assert.ThrowsAnyAsync<IOException>(() => CallAsync(transport, action));
        Assert.Equal(before + 1, counter.Calls);

        // The next one has a new connection.
        await CallAsync(transport);
        Assert.Equal(2, network.Connections);
    }

    /// <summary>Another server than the one that said it can do this answers.</summary>
    [Fact]
    public async Task AServerThatCannotTellDoesNotRunTheRequest()
    {
        var (first, second) = (new Counter(), new Counter());
        await using var able = new TestServer(first.Service, ServerOptions(Way.Ntlm));
        await using var unable = new TestServer(second.Service, ServerOptions(Way.Ntlm, isRobust: false));
        var network = LossyNetwork.Before(able);
        await using var transport = new WinRmTransport(ClientOptions(Way.Ntlm, able, network));
        await CallAsync(transport);
        network.Open = LossyNetwork.Before(unable).Open;
        network.Losses = 1;
        await Assert.ThrowsAnyAsync<IOException>(() => CallAsync(transport));
        Assert.Equal((2, 0), (first.Calls, second.Calls));
        Assert.Equal("1", await CallAsync(transport));
    }

    [Theory]
    [InlineData(Way.Ntlm)]
    [InlineData(Way.Https)]
    public async Task ThroughTheProxy(Way way)
    {
        var counter = new Counter();
        await using var server = new TestServer(counter.Service, ServerOptions(Way.Ntlm));
        var inside = LossyNetwork.Before(server);
        await using var proxy = new TestServer(
            new WinRmProxy(ClientOptions(Way.Ntlm, server, inside)), ServerOptions(way));
        var outside = LossyNetwork.Before(proxy);
        await using var transport = new WinRmTransport(ClientOptions(way, proxy, outside));
        Assert.Equal("1", await CallAsync(transport));

        // The proxy has a transport for each connection of a client.
        foreach (var (outer, inner, number) in new[] { (0, 1, "2"), (1, 0, "3") })
        {
            (outside.Losses, inside.Losses) = (outer, inner);
            Assert.Equal(number, await CallAsync(transport));
        }

        Assert.Equal((3, 0, 0), (counter.Calls, outside.Losses, inside.Losses));
    }

    /// <summary>For as long as the server keeps the answer, and no longer: then it would run the request again.</summary>
    [Theory]
    [InlineData(5, true)]
    [InlineData(int.MaxValue, false)]
    public async Task AnAnswerIsAskedForWhileTheServerHasIt(int failures, bool isAnswered)
    {
        var counter = new Counter();
        await using var server = new TestServer(counter.Service, ServerOptions(Way.Ntlm));
        var network = LossyNetwork.Before(server);
        var clock = new HastyClock();
        await using var transport = new WinRmTransport(
            ClientOptions(Way.Ntlm, server, network) with { TimeProvider = clock, IdleTimeout = null });
        await CallAsync(transport);
        (network.Losses, network.Failures) = (1, failures);
        if (isAnswered)
        {
            Assert.Equal("2", await CallAsync(transport));
        }
        else
        {
            var error = await Assert.ThrowsAnyAsync<IOException>(() => CallAsync(transport));
            Assert.DoesNotContain("no network", error.Message, StringComparison.Ordinal);
            Assert.InRange(clock.Now, Robust.Retry / 2, Robust.Retry);
        }

        Assert.Equal(2, counter.Calls);
    }

    /// <summary>A service whose answers the test gives.</summary>
    private sealed class Told
    {
        public Channel<(string Envelope, TaskCompletionSource<string> Answer, CancellationToken Token)> Calls { get; } =
            Channel.CreateUnbounded<(string, TaskCompletionSource<string>, CancellationToken)>();

        public ScriptedService Service => field ??= new(async (envelope, token) =>
        {
            var answer = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using var canceled = token.Register(() => answer.TrySetCanceled(token));
            Calls.Writer.TryWrite((envelope, answer, token));
            return await answer.Task;
        });

        public async Task<(string Envelope, TaskCompletionSource<string> Answer, CancellationToken Token)> NextAsync() =>
            await Calls.Reader.ReadAsync().AsTask().WaitAsync(Limit);
    }

    private static string Named(string id, bool isRepeated) =>
        Robust.PutOperation(RobustTests.Envelope(), new(id, isRepeated))!;

    private static async Task<RawClient> SendAsync(TestServer server, string envelope, string user = "alice")
    {
        var client = new RawClient((await server.ConnectAsync("127.0.0.1", server.Port)).Stream);
        await client.SendAsync(
            System.Text.Encoding.UTF8.GetBytes(envelope), RawClient.Basic(user, TestServer.Password), RawClient.Soap);
        return client;
    }

    [Fact]
    public async Task TheServerKeepsARequestForItsClient()
    {
        var clock = new ManualClock();
        var told = new Told();
        var service = told.Service;
        await using var server = new TestServer(service, ServerOptions(Way.Basic, clock: clock));

        // The client leaves before the answer.
        var client = await SendAsync(server, Named("A", false));
        var (envelope, answer, token) = await told.NextAsync();
        Assert.Equal(RobustTests.Envelope(), envelope);
        await client.DisposeAsync();
        await clock.TimerAsync();
        clock.Advance(TimeSpan.FromSeconds(190));
        Assert.False(token.IsCancellationRequested);

        // Someone else's request of that number is another one.
        await using (await SendAsync(server, Named("A", true), "bob"))
        {
            (await told.NextAsync()).Answer.SetResult("<b/>");
        }

        await clock.TimerAsync();

        // Back in time, twice: it is kept as long again.
        for (var i = 0; i < 2; i++)
        {
            client = await SendAsync(server, Named("A", true));
            var head = await client.ReceiveChunkAsync();
            Assert.Contains("\r\nTransfer-Encoding: chunked\r\n", head.Head, StringComparison.Ordinal);
            Assert.Contains("wsman/Acknowledge<", head.Chunk, StringComparison.Ordinal);
            answer.TrySetResult("<s:Envelope><s:Header></s:Header><s:Body>x</s:Body></s:Envelope>");
            var chunk = (await client.ReceiveChunkAsync(hasHead: false)).Chunk;
            Assert.Contains("uuid:A</p:OperationID>", chunk, StringComparison.Ordinal);
            Assert.Contains("<s:Body>x</s:Body>", chunk, StringComparison.Ordinal);
            Assert.Equal("", (await client.ReceiveChunkAsync(hasHead: false)).Chunk);
            await client.DisposeAsync();
            await clock.TimerAsync();
            clock.Advance(TimeSpan.FromSeconds(190));
        }

        Assert.False(told.Calls.Reader.TryRead(out _));

        // Too late: it runs again.
        clock.Advance(TimeSpan.FromSeconds(6));
        await using (await SendAsync(server, Named("A", true)))
        {
            (await told.NextAsync()).Answer.SetResult("<a/>");
        }
    }

    [Fact]
    public async Task ARequestThatNobodyComesBackForEnds()
    {
        var clock = new ManualClock();
        var told = new Told();
        var service = told.Service;
        var server = new TestServer(service, ServerOptions(Way.Basic, clock: clock));
        var tokens = new List<CancellationToken>();
        for (var i = 0; i < 66; i++)
        {
            // One client cannot keep any number of them.
            var client = await SendAsync(server, Named($"A{i}", false));
            tokens.Add((await told.NextAsync()).Token);
            await client.DisposeAsync();
            await clock.TimerAsync();
        }

        await CanceledAsync(tokens[0]);
        await CanceledAsync(tokens[1]);
        Assert.DoesNotContain(tokens.Skip(2), t => t.IsCancellationRequested);
        clock.Advance(Robust.Retention);
        foreach (var token in tokens)
        {
            await CanceledAsync(token);
        }

        // With the server, too.
        await (await SendAsync(server, Named("B", false))).DisposeAsync();
        var last = (await told.NextAsync()).Token;
        await clock.TimerAsync();
        Assert.False(last.IsCancellationRequested);
        await server.DisposeAsync();
        await CanceledAsync(last);
        SpinWait.SpinUntil(() => service.Closed == 67, Limit);
        Assert.Equal(67, service.Closed);
    }

    [Fact]
    public async Task TheLastConnectionHasTheRequest()
    {
        var told = new Told();
        await using var server = new TestServer(told.Service, ServerOptions(Way.Basic));
        await using var first = await SendAsync(server, Named("A", false));
        var (_, answer, _) = await told.NextAsync();

        // Not a new one with the same number.
        await using (var other = await SendAsync(server, Named("A", false)))
        {
            Assert.Contains("a:InvalidMessageInformationHeader", (await other.ReceiveAsync())!.Text, StringComparison.Ordinal);
        }

        await using var second = await SendAsync(server, Named("A", true));
        await second.ReceiveChunkAsync();
        Assert.Null(await first.ReceiveAsync());
        answer.SetResult("<s:Envelope><s:Header></s:Header><s:Body>x</s:Body></s:Envelope>");
        Assert.Contains(
            "<s:Body>x</s:Body>", (await second.ReceiveChunkAsync(hasHead: false)).Chunk, StringComparison.Ordinal);
        Assert.False(told.Calls.Reader.TryRead(out _));
    }

    private static async Task CanceledAsync(CancellationToken token)
    {
        var canceled = new TaskCompletionSource();
        await using var registration = token.Register(canceled.SetResult);
        await canceled.Task.WaitAsync(Limit);
    }

    /// <summary>Short waits end at once, and take their time; the long ones are limits, which do not end.</summary>
    private sealed class HastyClock : TimeProvider
    {
        private long _now;

        public TimeSpan Now => new(Interlocked.Read(ref _now));

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Interlocked.Read(ref _now);

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime > TimeSpan.FromSeconds(10) || dueTime < TimeSpan.Zero)
            {
                return System.CreateTimer(callback, state, Timeout.InfiniteTimeSpan, period);
            }

            Interlocked.Add(ref _now, dueTime.Ticks);
            return System.CreateTimer(callback, state, TimeSpan.Zero, period);
        }
    }

    /// <summary>Its timers end when the test says.</summary>
    private sealed class ManualClock : TimeProvider
    {
        private readonly ConcurrentDictionary<ManualTimer, bool> _timers = new();
        private readonly SemaphoreSlim _created = new(0);
        private TimeSpan _now;

        /// <summary>Waits for one more timer.</summary>
        public async Task TimerAsync() => Assert.True(await _created.WaitAsync(Limit));

        public void Advance(TimeSpan time)
        {
            _now += time;
            foreach (var timer in _timers.Keys.Where(t => t.Due <= _now))
            {
                _timers.TryRemove(timer, out _);
                timer.Run();
            }
        }

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = new ManualTimer(this, () => callback(state), _now + dueTime);
            _timers.TryAdd(timer, true);
            _created.Release();
            return timer;
        }

        private sealed class ManualTimer(ManualClock clock, Action run, TimeSpan due) : ITimer
        {
            public TimeSpan Due => due;

            public void Run() => run();

            public bool Change(TimeSpan dueTime, TimeSpan period) => throw new NotSupportedException();

            public void Dispose() => clock._timers.TryRemove(this, out _);

            public ValueTask DisposeAsync()
            {
                Dispose();
                return ValueTask.CompletedTask;
            }
        }
    }
}
