using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>
/// A connection that the server closes while the client is behind. A socket that is closed with something left to read, or that
/// gets something afterwards, resets the connection, and what the client did not read yet is lost: this needs real sockets.
/// </summary>
public sealed class SlowClientTests : IDisposable
{
    private const int AnswerSize = 900_000;

    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private readonly Certificates _certificates = new();

    /// <summary>What makes the server close the connection.</summary>
    public enum Ending
    {
        /// <summary>The last request that it takes on a connection.</summary>
        LastRequest,

        /// <summary>Something that is not HTTP.</summary>
        Refusal,

        /// <summary>A request that does not come to its end in time.</summary>
        TimeLimit,
    }

    public void Dispose() => _certificates.Dispose();

    [Theory]
    [InlineData(false, Ending.LastRequest)]
    [InlineData(false, Ending.Refusal)]
    [InlineData(false, Ending.TimeLimit)]
    [InlineData(true, Ending.LastRequest)]
    [InlineData(true, Ending.Refusal)]
    [InlineData(true, Ending.TimeLimit)]
    public async Task GetsTheLastAnswer(bool useTls, Ending ending)
    {
        var service = new ScriptedService((_, _) => Task.FromResult(new string('x', AnswerSize)));
        var clock = new ManualClock();
        await using var server = new TestServer(service, new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            AllowBasic = true,
            AllowUnencrypted = true,
            Certificate = useTls ? _certificates.IssueServer() : null,
            RequestsPerConnection = ending == Ending.LastRequest ? 1 : null,
            IdleTimeout = WinRmServerOptions.DefaultIdleTimeout,
            TimeProvider = clock,
        });
        using var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true, ReceiveBufferSize = 4096 };
        await socket.ConnectAsync(IPAddress.Loopback, server.Port);
        Stream stream = new NetworkStream(socket);
        if (useTls)
        {
            var tls = new SslStream(stream, false, (_, _, _, _) => true);
            await tls.AuthenticateAsClientAsync("localhost");
            stream = tls;
        }

        await using var owned = stream;
        using var stop = new CancellationTokenSource(Limit);
        var refused = ending == Ending.Refusal ? "HELLO\r\n\r\n" : "";
        await stream.WriteAsync(Encoding.ASCII.GetBytes(
            $"POST /wsman HTTP/1.1\r\n{RawClient.Basic("alice", TestServer.Password)}\r\nContent-Length: 1\r\n\r\nx{refused}"));

        // Goes on sending, whatever the server does.
        var sending = SendAsync();
        var (answer, buffer) = (new MemoryStream(), new byte[16 * 1024]);
        Exception? error = null;

        // The rest is written, and on its way, when the time is up.
        var pause = ending == Ending.TimeLimit ? AnswerSize - 25_000 : int.MaxValue;
        try
        {
            while (await stream.ReadAsync(buffer, stop.Token) is > 0 and var count)
            {
                answer.Write(buffer, 0, count);
                await Task.Delay(5);
                if (answer.Length > pause)
                {
                    pause = int.MaxValue;

                    // One for the handshake, the request, each part of the answer with its head, and the next request.
                    var timers = (useTls ? 1 : 0) + 1 + (AnswerSize / ServerConnection.WriteSize) + 1 + 1;
                    for (var i = 0; i < timers; i++)
                    {
                        await clock.TimerAsync();
                    }

                    clock.Advance(WinRmServerOptions.DefaultIdleTimeout);

                    // For the server to go as far as it does before the client has read the rest.
                    await Task.Delay(200);
                }
            }
        }
        catch (IOException e)
        {
            error = e;
        }

        await stop.CancelAsync();
        await sending;
        var received = answer.ToArray();
        var head = received.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
        var body = received.AsSpan(head);
        var next = body.IndexOf("HTTP/1.1 "u8);
        Assert.Equal(AnswerSize, next < 0 ? body.Length : next);
        Assert.Null(error);

        // The refusal is the last thing that comes.
        Assert.Equal(ending == Ending.Refusal, next >= 0);

        async Task SendAsync()
        {
            var some = Encoding.ASCII.GetBytes(new string('x', 100));
            try
            {
                while (true)
                {
                    await stream.WriteAsync(some, stop.Token);
                    await Task.Delay(5, stop.Token);
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException)
            {
            }
        }
    }

    /// <summary>
    /// The server ends its side over TLS while it reads, as the client is still talking. The client gets the whole answer and is told
    /// that nothing more comes, when the stream can do that while it reads: any other is only closed after a time.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TheEndOfTlsWhileTheClientTalks(bool isShared)
    {
        var certificate = _certificates.IssueServer();
        var server = new WinRmServer(
            new WinRmServerOptions
            {
                Accounts = TestServer.Options().Accounts,
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                AllowBasic = true,
                RequestsPerConnection = 1,
            },
            new ScriptedService((_, _) => Task.FromResult(new string('x', 1000))));
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        for (var i = 0; i < (isShared ? 20 : 1); i++)
        {
            using var socket = new TcpClient();
            await socket.ConnectAsync((IPEndPoint)listener.LocalEndpoint);
            var accepted = (await listener.AcceptTcpClientAsync()).GetStream();
            SslStream near = isShared ? new TlsStream(accepted) : new SslStream(accepted);
            await using var client = new SslStream(socket.GetStream(), false, (_, _, _, _) => true);
            await Task.WhenAll(
                client.AuthenticateAsClientAsync("localhost"),
                near.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificateContext = certificate }));
            var serving = server.ServeAsync(near, WinRmServerTls.Terminated);
            await client.WriteAsync(Encoding.ASCII.GetBytes(
                $"POST /wsman HTTP/1.1\r\n{RawClient.Basic("alice", TestServer.Password)}\r\nContent-Length: 1\r\n\r\nx"));
            using var stop = new CancellationTokenSource();
            var talking = TalkAsync(client, stop.Token);
            var answer = new MemoryStream();
            var reading = client.CopyToAsync(answer);
            var isTold = await Task.WhenAny(reading, Task.Delay(LastWrites.Patience / 2)) == reading;
            Assert.Equal(isShared, isTold);
            Assert.EndsWith("\r\n\r\n" + new string('x', 1000), Encoding.ASCII.GetString(answer.ToArray()), StringComparison.Ordinal);
            await stop.CancelAsync();
            await talking;

            // Then the client closes the connection, or the server does after a time.
            if (isTold)
            {
                await reading;
                await client.DisposeAsync();
            }

            await serving.WaitAsync(Limit);
            await reading.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        }

        static async Task TalkAsync(SslStream client, CancellationToken cancellationToken)
        {
            try
            {
                while (true)
                {
                    await client.WriteAsync("more"u8.ToArray(), cancellationToken);
                    await Task.Delay(1, cancellationToken);
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException)
            {
            }
        }
    }

    /// <summary>
    /// A body that is too large, of a client that reads only once it has sent all of it. The server waits for one that goes on
    /// sending, and this computer may stop that for longer (<see cref="LastWrites.Patience"/>): then the test starts again.
    /// </summary>
    [Fact]
    public async Task ALargeBodyThatIsRefused()
    {
        for (var attempt = 1; ; attempt++)
        {
            var pauses = new Pauses();
            try
            {
                await SendALargeBodyAsync(pauses);
                return;
            }
            catch (IOException) when (attempt < 5 && pauses.AreTooLong)
            {
            }
        }
    }

    private static async Task SendALargeBodyAsync(Pauses pauses)
    {
        await using var server = new TestServer(new ScriptedService((envelope, _) => Task.FromResult(envelope)));
        await using var stream = await server.ConnectAsync();
        var length = server.Server.Options.MaxRequestSize + 1;
        await stream.WriteAsync(Encoding.ASCII.GetBytes($"POST /wsman HTTP/1.1\r\nContent-Length: {length}\r\n\r\n"));
        await Task.Delay(200);
        for (var part = new byte[256 * 1024]; length > 0; length -= part.Length)
        {
            await stream.WriteAsync(part.AsMemory(0, Math.Min(length, part.Length))).AsTask().WaitAsync(Limit);
            pauses.GoOn();
        }

        using var reader = new StreamReader(stream);
        Assert.StartsWith("HTTP/1.1 413 ", await reader.ReadToEndAsync().WaitAsync(Limit));
    }

    /// <summary>How long a client took from one step to the next.</summary>
    private sealed class Pauses
    {
        /// <summary>Less than what the server allows, which has its own view of when something came.</summary>
        private static readonly TimeSpan s_margin = TimeSpan.FromSeconds(1);

        private readonly long _start = Stopwatch.GetTimestamp();
        private long _last = Stopwatch.GetTimestamp();
        private TimeSpan _longest;

        /// <summary>Whether the server may have given up, now that the last step failed.</summary>
        public bool AreTooLong
        {
            get
            {
                GoOn();
                return _longest > LastWrites.Patience - s_margin
                    || Stopwatch.GetElapsedTime(_start) > LastWrites.Longest - s_margin;
            }
        }

        public void GoOn()
        {
            var pause = Stopwatch.GetElapsedTime(_last);
            _last = Stopwatch.GetTimestamp();
            _longest = pause > _longest ? pause : _longest;
        }
    }
}
