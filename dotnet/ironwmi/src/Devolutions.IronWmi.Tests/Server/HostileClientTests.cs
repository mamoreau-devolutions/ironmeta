using System.Diagnostics;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>Clients that cost the server more than they should.</summary>
public class HostileClientTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private static (Duplex Client, Task Server) Connect(IWinRmService service, TimeSpan? idle)
    {
        var (near, far) = Duplex.Create();
        var server = new WinRmServer(
            new WinRmServerOptions
            {
                Accounts = [new NetworkCredential("alice", TestServer.Password)],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                AllowBasic = true,
                AllowUnencrypted = true,
                IdleTimeout = idle,
            },
            service);
        return (near, server.ServeAsync(far));
    }

    /// <summary>It kept its connection, and that of a proxy to the server, for ever.</summary>
    [Fact]
    public async Task AClientThatDoesNotReadItsAnswer()
    {
        var service = new ScriptedService((_, _) => Task.FromResult(new string('x', 1024 * 1024)));
        var (stream, server) = Connect(service, TimeSpan.FromMilliseconds(500));
        await using var client = new RawClient(stream);
        await client.SendAsync("one"u8.ToArray(), RawClient.Basic("alice", TestServer.Password), RawClient.Soap);
        await Assert.ThrowsAsync<TimeoutException>(() => server.WaitAsync(Limit / 4));
        Assert.True(server.IsFaulted);
        Assert.Equal(1, service.Closed);
    }

    /// <summary>The limit is on a client that stops, not on one that is slow.</summary>
    [Fact]
    public async Task ASlowClientGetsItsWholeAnswer()
    {
        const int Size = 1024 * 1024;
        var service = new ScriptedService((_, _) => Task.FromResult(new string('x', Size)));
        var (stream, _) = Connect(service, TimeSpan.FromSeconds(8));
        await using var client = new RawClient(stream);
        await client.SendAsync("one"u8.ToArray(), RawClient.Basic("alice", TestServer.Password), RawClient.Soap);

        // At least 32 reads: longer than the limit in all, and much shorter each.
        var buffer = new byte[32 * 1024];
        var total = 0;
        while (total < Size)
        {
            await Task.Delay(300);
            var count = await stream.ReadAsync(buffer);
            Assert.NotEqual(0, count);
            total += count;
        }
    }

    /// <summary>
    /// The server stopped to watch the connection once 64 KiB of further requests had come, and the call went on without its
    /// client.
    /// </summary>
    [Fact]
    public async Task AClientThatLeavesAfterManyRequests()
    {
        var started = new TaskCompletionSource();
        var service = new ScriptedService(async (_, token) =>
        {
            started.SetResult();
            await Task.Delay(Timeout.Infinite, token);
            return "";
        });
        var (stream, server) = Connect(service, null);
        await using (var client = new RawClient(stream))
        {
            await client.SendAsync("one"u8.ToArray(), RawClient.Basic("alice", TestServer.Password), RawClient.Soap);
            await started.Task.WaitAsync(Limit);
            await client.SendAsync(new byte[100 * 1024], RawClient.Soap);
        }

        await server.WaitAsync(Limit / 4);
        Assert.Equal(1, service.Closed);
    }

    /// <summary>16 MiB of XML, read into a tree many times larger, of a client that is nobody.</summary>
    [Theory]
    [InlineData(0, 200)]
    [InlineData(1024 * 1024, 401)]
    public async Task ALargeIdentifyNeedsAuthentication(int padding, int status)
    {
        var (stream, _) = Connect(new ScriptedService((_, _) => Task.FromResult("")), null);
        await using var client = new RawClient(stream);
        var response = await client.ExchangeAsync(
            Encoding.UTF8.GetBytes(Request.IdentifyEnvelope() + new string(' ', padding)),
            "WSMANIDENTIFY: unauthenticated",
            RawClient.Soap);
        Assert.Equal(status, response.Status);
    }

    /// <summary>Each <c>[</c> without its end looked for it in the rest of the pattern.</summary>
    [Fact]
    public async Task ALikePatternOfOpenBrackets()
    {
        var repository = TestRepository.CreateSmall();
        await using var responder = new WmiResponder(repository);
        var envelope = WmiRequest.EnumerateWql(
            "root/cimv2", $"SELECT * FROM Win32_Process WHERE Name LIKE '{new string('[', 2_000_000)}'", 10)
            .Envelope(new Settings("http://server:5985/wsman"), "uuid:1");
        var elapsed = Stopwatch.StartNew();
        Assert.Contains("EndOfSequence", await responder.RespondAsync(envelope), StringComparison.Ordinal);
        Assert.InRange(elapsed.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(30));
    }

    /// <summary>The server rewrites the DMTF URI of a class, and then did not find it in the action any more.</summary>
    [Fact]
    public async Task AMethodThroughTheDmtfUri()
    {
        await using var responder = new WmiResponder(TestRepository.CreateSmall());
        var request = WmiRequest.Invoke(
            $"{WmiInspect.CimResourcePrefix}Win32_Process",
            [("__cimnamespace", "root/cimv2"), ("Handle", "100")],
            "Terminate",
            []);
        var envelope = request.Envelope(new Settings("http://server:5985/wsman"), "uuid:1");
        Assert.Equal("Terminate", RequestInfo.Parse(envelope).Operation.Method);
        var response = await responder.RespondAsync(envelope);
        Assert.Contains("ReturnValue>0<", response, StringComparison.Ordinal);
    }
}
