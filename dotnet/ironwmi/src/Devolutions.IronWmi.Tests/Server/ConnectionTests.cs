using System.Net;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>A connection of the server, byte by byte, with a service that knows nothing of WMI.</summary>
public class ConnectionTests
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(60);

    private static ScriptedService Echo() => new((envelope, _) => Task.FromResult($"echo {envelope}"));

    private static byte[] Text(string text) => Encoding.UTF8.GetBytes(text);

    /// <summary>A connection in memory. The task ends with the server's side.</summary>
    private static (RawClient Client, Task Server) Connect(IWinRmService service, WinRmServerOptions? options = null)
    {
        var (near, far) = Duplex.Create();
        var server = new WinRmServer(options ?? TestServer.Options(), service);
        return (new RawClient(near), server.ServeAsync(far));
    }

    [Fact]
    public async Task TheFirstMessageMayComeWithTheLastToken()
    {
        var service = Echo();
        var (client, server) = Connect(service);
        await using (client)
        {
            var response = await client.AuthenticateAsync(Text("one"));
            Assert.Equal(200, response.Status);
            Assert.Equal("echo one", client.Decrypt(response));
            response = await client.ExchangeEncryptedAsync(Text("two"));
            Assert.Equal("echo two", client.Decrypt(response));
        }

        await server.WaitAsync(Limit);
        Assert.Equal([new ClientIdentity("alice", null, AuthenticationMethod.Ntlm)], service.Clients);
        Assert.Equal(1, service.Closed);
    }

    [Fact]
    public async Task AClientMayAuthenticateAgain()
    {
        var service = Echo();
        var (client, _) = Connect(service);
        await using var _1 = client;
        for (var i = 1; i <= 3; i++)
        {
            var response = await client.AuthenticateAsync(i == 2 ? Text("with the token") : null);
            Assert.Equal(200, response.Status);
            Assert.Equal(i == 2 ? "echo with the token" : "", response.Body.Length == 0 ? "" : client.Decrypt(response));
            Assert.Equal($"echo {i}", client.Decrypt(await client.ExchangeEncryptedAsync(Text($"{i}"))));
            Assert.Equal((i, i - 1), (service.Clients.Count, service.Closed));
        }

        // A failure ends the session it had.
        Assert.Equal(401, (await client.AuthenticateAsync(password: "wrong")).Status);
        Assert.Equal(3, service.Closed);
        Assert.Equal(401, (await client.ExchangeAsync(Text("in clear"), RawClient.Soap)).Status);
    }

    [Fact]
    public async Task Utf16Envelopes()
    {
        var (client, _) = Connect(Echo());
        await using var _1 = client;
        var response = await client.AuthenticateAsync([.. Encoding.Unicode.GetPreamble(), .. Encoding.Unicode.GetBytes("\u00e9")]);
        Assert.Equal("echo \u00e9", client.Decrypt(response));
    }

    /// <summary>Without TLS, nothing goes in clear, whether the client authenticated or not.</summary>
    [Fact]
    public async Task ClearMessagesAreRefusedOverHttp()
    {
        var service = Echo();
        var (client, _) = Connect(service, new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            AllowUnencrypted = true,
        });
        await using var _1 = client;
        var response = await client.ExchangeAsync(Text("clear"), RawClient.Soap);
        Assert.Equal(401, response.Status);
        Assert.Equal(["Negotiate"], response.Values("WWW-Authenticate"));
        Assert.Empty(service.Clients);
        Assert.Equal(200, (await client.AuthenticateAsync()).Status);
        response = await client.ExchangeAsync(Text("clear"), RawClient.Soap);
        Assert.Equal(401, response.Status);
        Assert.Empty(response.Body);
        Assert.Equal(400, (await client.ExchangeAsync(Text("clear"), "Content-Type: multipart/encrypted")).Status);
    }

    [Fact]
    public async Task ATamperedMessageIsRefused()
    {
        var (client, _) = Connect(Echo());
        await using var _1 = client;
        await client.AuthenticateAsync();
        var message = client.Encrypt(Text("a message"));
        var index = message.AsSpan().LastIndexOf("--Encrypted Boundary"u8) - 1;
        message[index] ^= 1;
        var type = $"Content-Type: {Encryption.ContentType(Encryption.Protocol.Spnego)}";
        Assert.Equal(401, (await client.ExchangeAsync(message, type)).Status);

        // The client has to authenticate again.
        Assert.Equal("echo a", client.Decrypt(await client.AuthenticateAsync(Text("a"))));
    }

    [Theory]
    [InlineData("Transfer-Encoding: chunked", 501)]
    [InlineData("Content-Length: 5", 400)]
    [InlineData("Content-Length: +4", 400)]
    [InlineData("Content-Length : 4", 400)]
    public async Task AmbiguousFramingEndsTheConnection(string field, int status)
    {
        var (client, server) = Connect(Echo());
        await using var _1 = client;
        var response = await client.ExchangeAsync(Text("body"), field);
        Assert.Equal(status, response.Status);
        Assert.Equal(["close"], response.Values("Connection"));
        Assert.Null(await client.ReceiveAsync());
        await Assert.ThrowsAsync<BadRequestException>(() => server.WaitAsync(Limit));
    }

    [Fact]
    public async Task LargeRequestsAreRefused()
    {
        var (client, _) = Connect(Echo());
        await using (client)
        {
            await client.WriteAsync(Text("POST / HTTP/1.1\r\nContent-Length: 16777217\r\n\r\n"));
            Assert.Equal(413, (await client.ReceiveAsync())!.Status);
        }

        (client, _) = Connect(Echo());
        await using (client)
        {
            _ = client.WriteAsync(Text($"POST / HTTP/1.1\r\nA: {new string('a', 80_000)}"));
            Assert.Equal(431, (await client.ReceiveAsync())!.Status);
        }
    }

    [Fact]
    public async Task KerberosIsRefused()
    {
        var failures = new List<Exception>();
        var (client, _) = Connect(Echo(), new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            OnFailure = failures.Add,
        });
        await using var _1 = client;
        foreach (var authorization in new[] { "Kerberos YIIBAg==", "Negotiate YIIBAg==", "Negotiate !", "Negotiate", "Digest a" })
        {
            var response = await client.ExchangeAsync([], $"Authorization: {authorization}");
            Assert.Equal(401, response.Status);
            Assert.Equal(["Negotiate"], response.Values("WWW-Authenticate"));
        }

        Assert.Equal(4, failures.Count);
        Assert.Equal("echo a", client.Decrypt(await client.AuthenticateAsync(Text("a"))));
    }

    [Theory]
    [InlineData(true, true, "TEST\\alice", TestServer.Password, 200)]
    [InlineData(true, true, "ALICE", TestServer.Password, 200)]
    [InlineData(true, true, ".\\alice", TestServer.Password, 200)]
    [InlineData(true, true, "alice@test", TestServer.Password, 200)]
    [InlineData(true, true, "OTHER\\alice", TestServer.Password, 401)]
    [InlineData(true, true, "bob", TestServer.Password, 401)]
    [InlineData(true, true, "alice", "wrong", 401)]
    [InlineData(true, true, "alice", "", 401)]
    [InlineData(true, false, "alice", TestServer.Password, 401)]
    [InlineData(false, true, "alice", TestServer.Password, 401)]
    public async Task BasicOnlyWhenAllowed(bool basic, bool unencrypted, string user, string password, int status)
    {
        var service = Echo();
        var (client, _) = Connect(service, new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            AllowBasic = basic,
            AllowUnencrypted = unencrypted,
        });
        await using var _1 = client;
        var response = await client.ExchangeAsync(Text("a"), RawClient.Basic(user, password), RawClient.Soap);
        Assert.Equal(status, response.Status);
        Assert.Equal(status == 200 ? "echo a" : "", response.Text);
        if (status == 401)
        {
            Assert.Equal(basic && unencrypted ? 2 : 1, response.Values("WWW-Authenticate").Count());
            Assert.Empty(service.Clients);
            return;
        }

        // The same session, and credentials with each request.
        await client.ExchangeAsync(Text("b"), RawClient.Basic(user, password), RawClient.Soap);
        Assert.Equal("alice", Assert.Single(service.Clients).User);
        Assert.Equal(401, (await client.ExchangeAsync(Text("c"), RawClient.Soap)).Status);
    }

    [Fact]
    public async Task IdentifyNeedsNoAuthentication()
    {
        var service = Echo();
        var (client, _) = Connect(service);
        await using var _1 = client;
        var response = await client.ExchangeAsync(
            Text(Request.IdentifyEnvelope()),
            "WSMANIDENTIFY: unauthenticated",
            RawClient.Soap);
        Assert.Equal(200, response.Status);
        var identity = Identity.Decode(response.Text);
        Assert.Empty(identity.SecurityProfiles);
        Assert.Contains("0.0.0", identity.ProductVersion, StringComparison.Ordinal);

        // Nothing else.
        response = await client.ExchangeAsync(Text("<Identify/>"), "WSMANIDENTIFY: unauthenticated", RawClient.Soap);
        Assert.Equal(401, response.Status);
        Assert.Empty(service.Clients);
    }

    [Fact]
    public async Task RequestsPerConnectionAreLimited()
    {
        var (client, server) = Connect(Echo(), new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            RequestsPerConnection = 2,
        });
        await using var _1 = client;
        Assert.Empty((await client.AuthenticateAsync(Text("a"))).Values("Connection"));
        Assert.Equal(["close"], (await client.ExchangeEncryptedAsync(Text("b"))).Values("Connection"));
        Assert.Null(await client.ReceiveAsync());
        await server.WaitAsync(Limit);
    }

    [Fact]
    public async Task IdleConnectionsAreClosed()
    {
        Assert.Equal(TimeSpan.FromSeconds(120), TestServer.Options().IdleTimeout);
        var (client, server) = Connect(Echo(), new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            IdleTimeout = TimeSpan.FromMilliseconds(200),
        });
        await using var _1 = client;
        await client.WriteAsync(Text("POST / HTTP/1.1\r\n"));
        Assert.Null(await client.ReceiveAsync());
        await server.WaitAsync(Limit);
    }

    /// <summary>What the service throws is told to the server's owner, not to the client.</summary>
    [Fact]
    public async Task AServiceThatFailsIsAFault()
    {
        var failures = new List<Exception>();
        var service = new ScriptedService((_, _) => throw new InvalidOperationException("internal detail"));
        var (client, _) = Connect(service, new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            OnFailure = failures.Add,
        });
        await using var _1 = client;
        var response = await client.AuthenticateAsync(Text("a"));
        Assert.Equal(500, response.Status);
        var envelope = client.Decrypt(response);
        Assert.Equal("w:InternalError", Assert.Throws<WsManFaultException>(() => Response.Body(envelope)).Fault.Subcode);
        Assert.DoesNotContain("internal detail", envelope, StringComparison.Ordinal);
        Assert.IsType<InvalidOperationException>(Assert.Single(failures));
    }

    [Fact]
    public async Task ACallMayOutlastTheIdleTimeout()
    {
        var service = new ScriptedService(async (envelope, token) =>
        {
            await Task.Delay(5000, token);
            return envelope;
        });
        await using var server = new TestServer(service, new WinRmServerOptions
        {
            Accounts = TestServer.Options().Accounts,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            // Long enough for the steps of the login on a busy machine.
            IdleTimeout = TimeSpan.FromSeconds(3),
        });
        var (client, serving) = Connect(service, server.Server.Options);
        await using (client)
        {
            // The timeout starts again after the answer.
            var response = await client.AuthenticateAsync(Text("slow"));
            Assert.Equal("slow", client.Decrypt(response));
            Assert.Null(await client.ReceiveAsync());
        }

        await serving.WaitAsync(Limit);
    }

    [Fact]
    public async Task CallsOfSeveralConnectionsRunTogether()
    {
        const int Count = 5;
        var waiting = 0;
        var all = new TaskCompletionSource();
        var service = new ScriptedService(async (envelope, token) =>
        {
            // None ends before all have begun.
            if (Interlocked.Increment(ref waiting) == Count)
            {
                all.SetResult();
            }

            await all.Task.WaitAsync(token);
            return envelope;
        });
        await using var server = new TestServer(service);
        await using var transport = new WinRmTransport(server.Client() with { MaxConnections = Count });
        var answers = await Task.WhenAll(Enumerable.Range(0, Count).Select(i => transport.SendAsync($"{i}")));
        Assert.Equal(Enumerable.Range(0, Count).Select(i => $"{i}"), answers);
        Assert.Equal(Count, service.Clients.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ACallIsCanceledWhenItsClientGoesAwayOrTheServerStops(bool clientLeaves)
    {
        var called = new TaskCompletionSource();
        var canceled = new TaskCompletionSource();
        var service = new ScriptedService(async (_, token) =>
        {
            called.SetResult();
            try
            {
                await Task.Delay(Timeout.Infinite, token);
            }
            finally
            {
                canceled.SetResult();
            }

            return "";
        });
        var server = new TestServer(service);
        var client = new RawClient(await server.ConnectAsync());
        var answer = client.AuthenticateAsync(Text("a"));
        await called.Task.WaitAsync(Limit);
        if (clientLeaves)
        {
            await client.DisposeAsync();
            await canceled.Task.WaitAsync(Limit);
            await server.DisposeAsync();
        }
        else
        {
            await server.DisposeAsync();
            Assert.True(canceled.Task.IsCompleted);
            await client.DisposeAsync();
        }

        await Assert.ThrowsAnyAsync<Exception>(() => answer);
        Assert.Equal(1, service.Closed);
    }

    /// <summary>What a client sends while its request is answered is the next request.</summary>
    [Fact]
    public async Task RequestsInARowAreAnsweredInOrder()
    {
        var service = new ScriptedService(async (envelope, token) =>
        {
            await Task.Delay(50, token);
            return envelope;
        });
        var (client, _) = Connect(service, new WinRmServerOptions
        {
            Accounts = [new NetworkCredential("alice", TestServer.Password)],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            AllowBasic = true,
            AllowUnencrypted = true,
        });
        await using var _1 = client;
        var bodies = Enumerable.Range(0, 5).Select(i => new string((char)('a' + i), 10_000)).ToList();
        foreach (var body in bodies)
        {
            await client.SendAsync(Text(body), RawClient.Basic("alice", TestServer.Password), RawClient.Soap);
        }

        foreach (var body in bodies)
        {
            Assert.Equal(body, (await client.ReceiveAsync())!.Text);
        }
    }

    [Fact]
    public async Task OptionsAreChecked()
    {
        var server = new WinRmServer(TestServer.Options(), Echo());
        await Assert.ThrowsAsync<InvalidOperationException>(() => server.ServeAsync(new MemoryStream(), WinRmServerTls.Accept));
        await Assert.ThrowsAsync<ArgumentException>(() => server.ServeAsync(new MemoryStream(), channelBinding: [1]));
        Assert.Throws<ArgumentOutOfRangeException>(() => new WinRmServer(
            new WinRmServerOptions
            {
                Accounts = [],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                RequestsPerConnection = 0,
            },
            Echo()));
    }
}
