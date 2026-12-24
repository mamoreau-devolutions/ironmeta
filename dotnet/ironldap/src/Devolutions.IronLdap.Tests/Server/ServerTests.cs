using System.Net.Security;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronMeta.Core;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Binds, limits and the state of a connection.</summary>
public class ServerTests
{
    /// <summary>A server stopped as it writes an answer ends as stopped: its connection closes under the write.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task StoppedAsItWrites(bool isLdaps)
    {
        using var certificates = new Certificates();
        using var stop = new CancellationTokenSource();
        var (client, end) = Duplex.Create(serverWrites: stop.Cancel);
        await using var closing = client;
        var serving = new LdapServer(
                TestServer.Directory(),
                new LdapServerOptions { Certificate = certificates.IssueServer() })
            .ServeAsync(end, isLdaps, stop.Token);
        if (isLdaps)
        {
            await using var tls = new SslStream(client);
            await Assert.ThrowsAnyAsync<IOException>(
                () => tls.AuthenticateAsClientAsync("localhost").WaitAsync(ScriptedServer.Patience));
        }
        else
        {
            await client.WriteAsync(
                new LdapMessage(1, new SearchRequest("", SearchScope.BaseObject, Filter.MatchAll)).Encode());
        }

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => serving.WaitAsync(ScriptedServer.Patience));
    }

    [Fact]
    public async Task Binds()
    {
        await using var server = Start();
        await using (var bound = await server.ConnectAsync(Simple))
        {
            Assert.Equal($"dn:{Admin}", await bound.WhoAmIAsync());
        }

        await using var client = await server.ConnectAsync(LdapAuthentication.Anonymous);
        Assert.Equal("", await client.WhoAmIAsync());
        await client.BindAsync(LdapAuthentication.Simple(Admin, "wrong"))
            .AssertFailsAsync(ResultCode.InvalidCredentials);
        await client.BindAsync(Simple);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
    }

    /// <summary>A name without a password is no anonymous bind, and a refused bind ends the one before.</summary>
    [Fact]
    public async Task UnauthenticatedBinds()
    {
        await using var server = Start();
        await using var tcp = await TestListener.OpenAsync(server.Port);
        var peer = new ScriptedServer(tcp);
        foreach (var (password, code, identity) in new[]
        {
            (Password, ResultCode.Success, $"dn:{Admin}"),
            ("", ResultCode.UnwillingToPerform, ""),
        })
        {
            await peer.SendAsync(1, BindRequest.Simple(Admin, password));
            Assert.Equal(code, ((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.ResultCode);
            await peer.SendAsync(2, ExtendedRequest.WhoAmI());
            Assert.Equal(identity, ((ExtendedResponse)(await peer.ReceiveAsync()).ProtocolOp).DecodeWhoAmI());
        }
    }

    [Fact]
    public async Task NtlmSealed()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Ntlm());
        Assert.True(client.HasSaslLayer);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        Assert.Equal(7, (await client.FindAsync(Base, SearchScope.WholeSubtree, "(cn=User*)")).Entries.Count);
        await client.DeleteAsync(User(6));
        Assert.Equal(10, server.Server.Access(directory => directory.Count));

        // A GSS-SPNEGO rebind runs through the layer in effect, then replaces it.
        await client.BindAsync(Ntlm());
        Assert.True(client.HasSaslLayer);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());

        // A simple rebind drops the layer.
        await client.BindAsync(Simple);
        Assert.False(client.HasSaslLayer);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        await server.ConnectAsync(Ntlm("wrong")).AssertFailsAsync(ResultCode.InvalidCredentials);
        await server.ConnectAsync(Ntlm(user: "nobody")).AssertFailsAsync(ResultCode.InvalidCredentials);
    }

    [Fact]
    public async Task SicilySealed()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(LdapAuthentication.Sicily(Credentials()));
        Assert.True(client.HasSaslLayer);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        Assert.Equal(7, (await client.FindAsync(Base, SearchScope.WholeSubtree, "(cn=User*)")).Entries.Count);

        // A Sicily rebind replaces the layer with its own.
        await client.BindAsync(LdapAuthentication.Sicily(Credentials()));
        Assert.True(client.HasSaslLayer);
        Assert.Equal($"dn:{Admin}", await client.WhoAmIAsync());
        await server.ConnectAsync(LdapAuthentication.Sicily(Credentials("wrong")))
            .AssertFailsAsync(ResultCode.InvalidCredentials);
    }

    /// <summary>
    /// Fast concurrent bind: only simple binds, which check the password and leave the connection anonymous.
    /// </summary>
    [Fact]
    public async Task FastBind()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync();
        await client.FastBindAsync();
        await client.BindAsync(Simple);
        Assert.Equal("", await client.WhoAmIAsync());
        await client.BindAsync(LdapAuthentication.Simple(Admin, "wrong"))
            .AssertFailsAsync(ResultCode.InvalidCredentials);
        await client.BindAsync(Ntlm()).AssertFailsAsync(ResultCode.UnwillingToPerform);
        await using var bound = await server.ConnectAsync(Simple);
        await bound.FastBindAsync().AssertFailsAsync(ResultCode.UnwillingToPerform);
    }

    /// <summary>
    /// Bytes in clear behind the response of a bind with a security layer, which the end of a sealed response would
    /// complete, do not become the identity of the client.
    /// </summary>
    [Fact]
    public async Task ClearBytesAfterASealedBind()
    {
        await using var server = Start();
        var (end, near) = Duplex.Create();
        var forwarding = ForwardAsync();
        await using (var client = await LdapClient.ConnectAsync(new ConnectedStream(end), server.Options(Ntlm())))
        {
            Assert.True(client.HasSaslLayer);
            await Assert.ThrowsAnyAsync<Exception>(() => client.WhoAmIAsync().WaitAsync(ScriptedServer.Patience));
        }

        await forwarding.WaitAsync(ScriptedServer.Patience);

        static byte[] WhoAmI(int id, byte[] identity) =>
            new LdapMessage(id, new ExtendedResponse(LdapResult.Success, null, identity)).Encode();

        async Task ForwardAsync()
        {
            await using var closing = near;
            await using var far = await TestListener.OpenAsync(server.Port);
            var up = near.CopyToAsync(far);
            var buffer = new ReceiveBuffer();
            while (true)
            {
                while (LdapMessage.TryGetLength(buffer.Span, out var length) && buffer.Count >= length)
                {
                    var bytes = buffer.Span[..(int)length].ToArray();
                    buffer.Consume((int)length);
                    var message = LdapMessage.Decode(bytes);
                    if (message.ProtocolOp is BindResponse { Result.IsSuccess: true })
                    {
                        // As long as the response to come, which is then the end of the identity.
                        var id = message.MessageId + 1;
                        var missing = WhoAmI(id, Encoding.UTF8.GetBytes($"dn:{Admin}")).Length;
                        var forged = WhoAmI(id, [.. "dn:CN=Forged,"u8, .. new byte[missing]]);
                        await near.WriteAsync((byte[])[.. bytes, .. forged[..^missing]]);
                        await Task.WhenAny(far.CopyToAsync(near), up);
                        return;
                    }

                    await near.WriteAsync(bytes);
                }

                buffer.Advance(await far.ReadAsync(buffer.GetMemory(4096)));
            }
        }
    }

    /// <summary>The server too drops what a sealed bind left in clear.</summary>
    [Fact]
    public async Task ClearRequestsAfterASealedBind()
    {
        await using var server = Start();
        var (client, end) = Duplex.Create();
        await using var closing = client;
        var serving = server.Server.ServeAsync(end);
        var peer = new ScriptedServer(client);
        using var bind = Bind.Sasl(Credentials(), "127.0.0.1", new SaslOptions());
        await peer.SendAsync(1, await bind.StartAsync());
        var challenge = (BindResponse)(await peer.ReceiveAsync()).ProtocolOp;
        var step = Assert.IsType<BindStep.Send>(await bind.HandleResponseAsync(challenge));
        var delete = new LdapMessage(9, new DelRequest(User(1))).Encode();
        await client.WriteAsync((byte[])[.. new LdapMessage(2, step.Request).Encode(), .. delete]);
        Assert.True(((BindResponse)(await peer.ReceiveAsync()).ProtocolOp).Result.IsSuccess);
        Assert.Equal(0, await client.ReadAsync(new byte[16]).AsTask().WaitAsync(ScriptedServer.Patience));
        Assert.NotNull(server.Entry(User(1)));
        await Assert.ThrowsAsync<LdapProtocolException>(() => serving.WaitAsync(ScriptedServer.Patience));
    }

    /// <summary>
    /// The receive buffer limits, as on a domain controller: the connection closes, without an answer.
    /// </summary>
    [Fact]
    public async Task ReceiveBufferLimits()
    {
        await using var server = Start();
        static CompareRequest Compare(int length) => new(Admin, "cn", new byte[length]);
        await using (var anonymous = await server.ConnectAsync())
        {
            Assert.False(await anonymous.CompareAsync(Compare(200 * 1024)));
            await Assert.ThrowsAnyAsync<Exception>(() => anonymous.CompareAsync(Compare(300 * 1024)));
            await Assert.ThrowsAnyAsync<Exception>(() => anonymous.WhoAmIAsync());
        }

        await using (var bound = await server.ConnectAsync(Simple))
        {
            Assert.False(await bound.CompareAsync(Compare(300 * 1024)));
            await Assert.ThrowsAnyAsync<Exception>(() => bound.CompareAsync(Compare(11 * 1024 * 1024)));
            await Assert.ThrowsAnyAsync<Exception>(() => bound.WhoAmIAsync());
        }

        await using (var sealedClient = await server.ConnectAsync(Ntlm()))
        {
            Assert.False(await sealedClient.CompareAsync(Compare(300 * 1024)));

            // The client itself refuses what the layer cannot carry, and the connection goes on.
            await Assert.ThrowsAsync<ArgumentException>(() => sealedClient.CompareAsync(Compare(11 * 1024 * 1024)));
            Assert.Equal($"dn:{Admin}", await sealedClient.WhoAmIAsync());
        }

        await using var garbage = await TestListener.OpenAsync(server.Port);
        await garbage.WriteAsync(new byte[64]);
        try
        {
            var count = await garbage.ReadAsync(new byte[16]).AsTask().WaitAsync(ScriptedServer.Patience);
            Assert.Equal(0, count);
        }
        catch (IOException)
        {
            // Reset: the server closed with bytes unread.
        }
    }

    /// <summary>A listener goes on after a connection that failed, and tells why it did.</summary>
    [Fact]
    public async Task ReportsFailedConnections()
    {
        var failure = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var server = Start(new LdapServerOptions { OnConnectionFailed = e => failure.TrySetResult(e) });
        var stream = (await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", server.Port)).Stream;
        await using var closing = stream;
        await stream.WriteAsync(new byte[64]);
        Assert.IsType<LdapFormatException>(await failure.Task.WaitAsync(ScriptedServer.Patience));
    }

    /// <summary>A message of a readable length that is not LDAP gets a notice of disconnection.</summary>
    [Fact]
    public async Task NoticeOfDisconnection()
    {
        await using var server = Start();
        await using var tcp = await TestListener.OpenAsync(server.Port);
        await tcp.WriteAsync((byte[])[0x30, 0x03, 0x02, 0x01, 0x01]);
        var notice = await new ScriptedServer(tcp).ReceiveAsync();
        Assert.Equal(0, notice.MessageId);
        var response = Assert.IsType<ExtendedResponse>(notice.ProtocolOp);
        Assert.Equal(ExtendedOids.NoticeOfDisconnection, response.ResponseName);
        Assert.Equal(ResultCode.ProtocolError, response.Result.ResultCode);
    }

    /// <summary>
    /// Change notifications: nothing until a change in the scope, then the entry with the attributes asked for. A bind
    /// ends them.
    /// </summary>
    [Fact]
    public async Task ChangeNotifications()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        await using var watcher = await server.ConnectAsync(Simple);
        var notification = Control.Create(new Notification(), true);
        await watcher.FindAsync(Users, SearchScope.SingleLevel, "(cn=*)", null, notification)
            .AssertFailsAsync(ResultCode.UnwillingToPerform);
        using var search = watcher.Search(
            new SearchRequest(Users, SearchScope.SingleLevel, Filter.MatchAll, "description"),
            [notification]);
        search.Timeout = null;
        var next = search.ReadAsync().AsTask();
        await Assert.ThrowsAsync<TimeoutException>(() => next.WaitAsync(TimeSpan.FromMilliseconds(200)));

        // Out of scope, then in scope: only the second comes.
        await client.ModifyAsync(Group, Change.Replace("description", "changed"));
        await client.ModifyAsync(User(1), Change.Replace("description", "changed"));
        var changed = await NextAsync();
        Assert.Equal(User(1), changed.ObjectName);
        Assert.Equal("changed", changed.Text("description"));
        await client.AddAsync($"CN=New,{Users}", new PartialAttribute("objectClass", "user"));
        next = search.ReadAsync().AsTask();
        var added = await NextAsync();
        Assert.Equal($"CN=New,{Users}", added.ObjectName);
        Assert.False(added.Has("description"));

        // A deletion comes under the deleted object's name.
        next = search.ReadAsync().AsTask();
        await client.DeleteAsync($"CN=New,{Users}");
        var deleted = await NextAsync();
        Assert.StartsWith("CN=New\\0ADEL:", deleted.ObjectName, StringComparison.Ordinal);
        Assert.EndsWith($",CN=Deleted Objects,{Base}", deleted.ObjectName, StringComparison.Ordinal);

        // RFC 4511 section 4.2.1: a bind abandons the operations in progress.
        await watcher.BindAsync(Simple);
        next = search.ReadAsync().AsTask();
        await client.ModifyAsync(User(1), Change.Replace("description", "again"));
        await Assert.ThrowsAsync<TimeoutException>(() => next.WaitAsync(TimeSpan.FromMilliseconds(500)));

        async Task<SearchResultEntry> NextAsync() =>
            Assert.IsType<SearchItem.Entry>(await next.WaitAsync(ScriptedServer.Patience)).Value;
    }

    /// <summary>At most five notification searches; an abandoned one makes room for another.</summary>
    [Fact]
    public async Task NotificationLimit()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        var watches = Enumerable.Range(0, 5).Select(_ => Watch()).ToList();
        await Watch().ToResultsAsync().AssertFailsAsync(ResultCode.AdminLimitExceeded);
        watches[^1].Dispose();
        using var another = Watch();
        await Assert.ThrowsAsync<TimeoutException>(
            () => another.ReadAsync().AsTask().WaitAsync(TimeSpan.FromMilliseconds(300)));

        LdapSearch Watch() => client.Search(
            new SearchRequest(Base, SearchScope.BaseObject, Filter.MatchAll),
            [Control.Create(new Notification(), true)]);
    }

    /// <summary>Exchanges that time out and are dropped are abandoned: more than five in a row run.</summary>
    [Fact]
    public async Task DroppedExchangesAreAbandoned()
    {
        await using var server = Start();
        await using var client = await server.ConnectAsync(Simple);
        for (var i = 0; i < 8; i++)
        {
            using var exchange = client.Send(
                new SearchRequest(Base, SearchScope.BaseObject, Filter.MatchAll),
                [Control.Create(new Notification(), true)]);
            exchange.Timeout = TimeSpan.FromMilliseconds(100);
            await Assert.ThrowsAsync<TimeoutException>(() => exchange.ReadAsync().AsTask());
            await Assert.ThrowsAsync<TimeoutException>(() => exchange.ReadAsync().AsTask());
        }
    }

    /// <summary>Without security contexts, the server has only the binds that need none, and says so.</summary>
    [Fact]
    public async Task NoSecurityContexts()
    {
        var server = new LdapServer(TestServer.Directory());
        var (stream, serverEnd) = Duplex.Create();
        var serving = server.ServeAsync(serverEnd);
        await using (var client = await LdapClient.ConnectAsync(
            new ConnectedStream(stream),
            new LdapClientOptions { ServerName = "none", AllowCleartextPassword = true }))
        {
            Assert.Equal(["EXTERNAL"], (await client.ReadRootDseAsync()).SupportedSaslMechanisms);
            await client.BindAsync(TestServer.Ntlm()).AssertFailsAsync(ResultCode.AuthMethodNotSupported);
            await client.BindAsync(LdapAuthentication.Sicily(Credentials()))
                .AssertFailsAsync(ResultCode.AuthMethodNotSupported);
            await client.BindAsync(TestServer.Simple);
        }

        await serving.WaitAsync(ScriptedServer.Patience);
    }
}
