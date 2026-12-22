using System.Collections.Concurrent;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;
using static Devolutions.IronSql.Tests.Proxy.ProxyFixture;

namespace Devolutions.IronSql.Tests.Proxy;

/// <summary>Relays between the client and the test server.</summary>
public class RelayDriverTests
{
    [Fact]
    public async Task Filters_everything_without_encryption()
    {
        await using var server = new EchoServer();
        var log = new ConcurrentQueue<string>();
        await using var relay = Relay(server.Address, log);
        var config = UpstreamConfig(relay.Address, EncryptionMode.NotSupported) with { Database = "app" };
        await using (var client = await ConnectAsync(config))
        {
            Assert.Equal(NegotiatedEncryption.None, client.Info.Encryption);
            var login = server.TakeLogin().Login;
            Assert.Equal("rewritten by the proxy", login.AppName);
            Assert.Equal("app", login.Database);

            Assert.Equal("SELECT 'new'", await ScalarAsync(client, "SELECT 'old'"));
            Assert.Equal("SELECT 'other'", await ScalarAsync(client, "SELECT 'other'"));

            Assert.Equal(50001, await ErrorAsync(() => client.ExecuteAsync("DROP TABLE t")));
            Assert.Equal("SELECT 'after'", await ScalarAsync(client, "SELECT 'after'"));

            Assert.Equal("dbo.new_name", await CallAsync(client, new RpcCall("dbo.old_name")));

            // Statements with parameters are calls too, and go through the rewriting.
            Assert.Equal("SELECT @P1", await CallAsync(client, RpcCall.ExecuteSql("SELECT @P1", 42)));
        }

        Assert.Equal(["> PreLogin", "< PreLogin"], log.Take(2));
        Assert.Contains("> Login", log);
        Assert.Contains("> Rpc", log);
    }

    [Theory]
    [InlineData(EncryptionMode.Off, "> PreLogin,< PreLogin,< Response,> Batch,< Response")] // LOGIN7 is hidden.
    [InlineData(EncryptionMode.On, "> PreLogin,< PreLogin")]
    [InlineData(EncryptionMode.Strict, "")]
    public async Task Sees_what_encryption_leaves_visible(EncryptionMode mode, string expected)
    {
        await using var server = new EchoServer();
        var log = new ConcurrentQueue<string>();
        await using var relay = Relay(server.Address, log, new RelayOptions { FilterResponses = true });
        await using (var client = await ConnectAsync(UpstreamConfig(relay.Address, mode)))
        {
            var seen = mode == EncryptionMode.Off ? "SELECT 'new'" : "SELECT 'old'";
            Assert.Equal(seen, await ScalarAsync(client, "SELECT 'old'"));

            // More than a TLS record, a buffer and a packet, both ways.
            var text = new string('x', 100_000);
            if (mode != EncryptionMode.Off)
            {
                Assert.Equal(text, await ScalarAsync(client, text));
            }
        }

        Assert.Equal(expected, string.Join(',', log));
    }

    [Fact]
    public async Task Refuses_opaque_traffic_when_asked()
    {
        await using var server = new EchoServer();
        await using var relay = Relay(server.Address, new(), new RelayOptions { AllowOpaque = false });
        foreach (var mode in new[] { EncryptionMode.On, EncryptionMode.Strict })
        {
            await ErrorAsync(() => ConnectAsync(UpstreamConfig(relay.Address, mode)));
        }

        // Login-only encryption hides LOGIN7 only.
        await using var client = await ConnectAsync(UpstreamConfig(relay.Address, EncryptionMode.Off));
        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
    }

    [Fact]
    public async Task Turns_mars_off()
    {
        await using var server = new EchoServer(new() { Mars = true });
        await using var relay = Relay(server.Address, new());
        await using var client = await ConnectAsync(
            UpstreamConfig(relay.Address, EncryptionMode.NotSupported) with { Mars = true });
        Assert.False(client.Info.Mars);
        Assert.Equal("SELECT 'new'", await ScalarAsync(client, "SELECT 'old'"));
    }

    [Fact]
    public async Task A_filter_that_forwards_changes_nothing()
    {
        await using var server = new EchoServer();
        using var proxy = new SqlProxy(new SqlProxyOptions { Upstream = UpstreamConfig(server.Address) });
        await using var relay = new Listener(async (client, token) =>
        {
            // Over a connection of the caller.
            var upstream = await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", server.Address.Port, token);
            await proxy.RelayAsync(client, upstream, null, token);
        });
        await using (var client = await ConnectAsync(UpstreamConfig(relay.Address, EncryptionMode.NotSupported)))
        {
            var text = new string('y', 50_000);
            Assert.Equal(text, await ScalarAsync(client, text));
        }

        await relay.Connections.Single().WaitAsync(Limit);
    }

    /// <summary>
    /// A policy on statements holds however the client sends them: as a batch, with parameters, prepared, or through the
    /// name of a system procedure.
    /// </summary>
    [Fact]
    public async Task A_statement_policy_sees_batches_calls_and_prepared_statements()
    {
        await using var server = new EchoServer();
        var seen = new ConcurrentQueue<SqlStatement>();
        var filter = new StatementFilter(statement =>
        {
            seen.Enqueue(statement);
            var deny = statement switch
            {
                SqlStatement.Sql sql => sql.Text.Contains("secret", StringComparison.Ordinal),
                SqlStatement.Prepare prepare => prepare.Text.Contains("secret", StringComparison.Ordinal),
                SqlStatement.Procedure procedure => SqlStatement.ProcedureName(procedure.Name) == "xp_cmdshell",
                SqlStatement.Unreadable => true,
                _ => false,
            };
            return deny ? Denied : null;
        });
        using var proxy = new SqlProxy(new SqlProxyOptions { Upstream = UpstreamConfig(server.Address) });
        await using var relay = new Listener((stream, token) => proxy.RelayAsync(stream, filter, token));
        await using var client = await ConnectAsync(UpstreamConfig(relay.Address, EncryptionMode.NotSupported));

        Assert.Equal("SELECT 1", await ScalarAsync(client, "SELECT 1"));
        Assert.Equal(50001, await ErrorAsync(() => client.ExecuteAsync("SELECT * FROM secret")));
        Assert.Equal(50001, await ErrorAsync(() => client.ExecuteAsync("SELECT * FROM secret WHERE id = @P1", [1])));

        var blocked = new PreparedStatement("SELECT secret FROM t WHERE id = @P1");
        Assert.Equal(50001, await ErrorAsync(() => RunAsync(blocked, 1)));
        var allowed = new PreparedStatement("SELECT name FROM t WHERE id = @P1");
        await RunAsync(allowed, 1);
        await RunAsync(allowed, 2);

        var call = new RpcCall("[master].[sys].[SP_EXECUTESQL]", new RpcParam("", "SELECT secret"));
        Assert.Equal(50001, await ErrorAsync(() => CallAsync(client, call)));
        Assert.Equal(50001, await ErrorAsync(() => CallAsync(client, new RpcCall("master..xp_cmdshell"))));
        Assert.Equal("SELECT 2", await ScalarAsync(client, "SELECT 2"));

        Assert.Equal(
            ["Sql", "Sql", "Sql", "Sql", "Sql", "ExecutePrepared", "Sql", "Procedure", "Sql"],
            seen.Select(statement => statement.GetType().Name));

        async Task RunAsync(PreparedStatement statement, int id) =>
            await (await client.QueryAsync(statement, [id])).CompleteAsync();
    }

    /// <summary>A relay cannot put a packet in a TLS record.</summary>
    [Fact]
    public async Task Refuses_a_connection_that_already_is_tls()
    {
        var (client, server) = await StreamPair.CreateAsync();
        using var proxy = new SqlProxy(new SqlProxyOptions { Upstream = new SqlConfig() });
        await Assert.ThrowsAsync<NotSupportedException>(
            () => proxy.RelayAsync(client, new ConnectedStream(server, IsTlsTerminated: true)));
        Assert.False(client.CanRead);
        Assert.False(server.CanRead);
    }

    [Fact]
    public async Task Stops_when_cancelled()
    {
        await using var server = new EchoServer();
        var (client, accepted) = await StreamPair.CreateAsync();
        using var stop = new CancellationTokenSource();
        using var proxy = new SqlProxy(new SqlProxyOptions { Upstream = UpstreamConfig(server.Address) });
        var relaying = proxy.RelayAsync(accepted, null, stop.Token);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => relaying.WaitAsync(Limit));
        try
        {
            Assert.Equal(0, await client.ReadAsync(new byte[1]).AsTask().WaitAsync(Limit));
        }
        catch (IOException e) when (e.InnerException is SocketException)
        {
            // A reset is an end too.
        }
    }
}
