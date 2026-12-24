using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>The client against the test server.</summary>
public sealed class ClientTests
{
    private static readonly CancellationToken NoToken = CancellationToken.None;
    private static readonly ClientOptions InMemory = new() { StreamConnector = MemoryNetwork.Instance };

    /// <summary>Answers a batch with its length, a statement with that of its parameter plus 10.</summary>
    internal static DelegateHandler Lengths() => new((_, query) => query.Sql switch
    {
        "SELECT @P1" => [Reply.Scalar("n", query.Parameter("@P1")!.Value.AsString().Length + 10)],
        "WAIT" => [Reply.Scalar("n", 1), new Reply.Delay(TimeSpan.FromSeconds(60))],
        "SELECT TOP 0 * FROM t" => [new Reply.Rows([new ColumnMetadata("v", TypeInfo.FromSqlType("nvarchar(max)")!)], [])],
        _ => [Reply.Scalar("n", query.Sql.Length)],
    })
    {
        OnBulkLoad = (_, load) => [new Reply.Count((ulong)load.Rows.Count)],
    };

    internal static SqlConfig Config(TestServer server, string settings = "") => SqlConfig.FromConnectionString(
        $"Server=tcp:{server.DataSource};User Id=sa;Password=secret;TrustServerCertificate=True;Encrypt=Optional;{settings}");

    private static TestServer Start(SqlHandler handler, SqlServerOptions? options = null) =>
        TestServer.Start(handler, (options ?? new()) with { Certificate = TestTdsClient.Certificate });

    /// <summary>The first server refuses connections, says nothing, or has the mirror only: the partner answers.</summary>
    [Theory]
    [InlineData("refuses", true)]
    [InlineData("refuses", false)]
    [InlineData("mute", true)]
    [InlineData("mute", false)]
    [InlineData("mirror", true)]
    [InlineData("login", true)]
    public async Task Turns_to_the_failover_partner(string first, bool async)
    {
        var handler = new DelegateHandler((_, _) => [])
        {
            OnLogin = _ => first == "mirror"
                ? new LoginDecision.Reject(954, "It is acting as a mirror database.")
                : new LoginDecision.Reject(18456, "Login failed."),
        };
        var options = new SqlServerOptions { Certificate = TestTdsClient.Certificate };
        await using var refusing = new SqlServer(handler, options);
        await using var other = new Listener(
            (stream, stop) => first == "mute" ? Task.Delay(Timeout.Infinite, stop) : refusing.ServeAsync(stream, stop));
        if (first == "refuses")
        {
            MemoryNetwork.Instance.Remove(other.Address);
        }

        await using var server = new SqlServer(Lengths(), options);
        await using var partner = new Listener(server.ServeAsync);
        var config = SqlConfig.FromConnectionString(
            $"Server=tcp:{Name(other)};Failover Partner=tcp:{Name(partner)};User Id=sa;Password=secret;"
            + "TrustServerCertificate=True;Connect Timeout=16");
        if (first == "login")
        {
            Assert.Equal(18456, (await Assert.ThrowsAsync<SqlException>(() => Client.ConnectAsync(config, ProxyFixture.TrustAnyCertificate))).Number);
            return;
        }

        await using var client = await Client.Connect(async, config, ProxyFixture.TrustAnyCertificate, NoToken);
        Assert.Equal(3, (await Scalar(async, client, client.SendBatch(async, "abc", NoToken))).AsInt());

        static string Name(Listener listener) => $"{listener.Address.Address},{listener.Address.Port}";
    }

    private static async Task<SqlValue> Scalar(bool async, Client client, ValueTask sent)
    {
        SqlValue? value = null;
        Assert.True(async || sent.IsCompleted, "a synchronous call went on elsewhere");
        await sent;
        while (await client.Next(async, NoToken) is { } item)
        {
            value ??= (item as QueryItem.Row)?.Value[0];
        }

        return value!.Value;
    }

    /// <summary>
    /// The server refuses a TLS record that does not hold exactly one packet, as SQL Server does: whatever the size of a
    /// request, the packet size, the encryption and MARS, a packet is a record.
    /// </summary>
    [Theory]
    [InlineData("Encrypt=Mandatory", 16_383)]
    [InlineData("Encrypt=Mandatory;MultipleActiveResultSets=True", 16_368)]
    [InlineData("Encrypt=Strict", 16_383)]
    [InlineData("Encrypt=Strict;MultipleActiveResultSets=True", 16_368)]
    [InlineData("Encrypt=Optional", 32_767)]
    [InlineData("Encrypt=Optional;MultipleActiveResultSets=True", 32_767)]
    public async Task A_packet_is_a_tls_record(string settings, int limit)
    {
        var records = new ConcurrentQueue<ClientRecord>();
        await using var server = Start(Lengths(), new SqlServerOptions
        {
            Acceptor = new AcceptorOptions { Mars = true },
            OnClientRecord = records.Enqueue,
        });
        var options = InMemory with
        {
            CertificateValidation = (_, _, _, _) => true,
        };
        foreach (var requested in new[] { 512, 4096, 16_383, 16_384, 32_767 })
        {
            foreach (var async in new[] { true, false })
            {
                await using var client = await Client.Connect(
                    async, Config(server, $"{settings};Packet Size={requested}"), options, NoToken);
                Assert.Equal(Math.Min(requested, limit), client.Info.PacketSize);
                await SendRequests(async, client);
                if (settings.Contains("Multiple", StringComparison.Ordinal))
                {
                    await using var session = await client.OpenSession(async);
                    await SendRequests(async, session);
                }
            }
        }

        Assert.All(records, record => Assert.True(record.IsOnePacket));
        Assert.NotEmpty(records);
    }

    /// <summary>Every kind of request, of sizes around those of a packet, a record and Android's 2,048 bytes.</summary>
    private static async Task SendRequests(bool async, Client client)
    {
        var size = client.Info.PacketSize;
        foreach (var around in new[] { 2048, size, 16_384, 2 * size })
        {
            for (var offset = 0; offset < 6; offset++)
            {
                // UTF-16 after 22 bytes of headers: packets end just before and after the limit.
                var text = new string('x', Math.Max(1, ((around - 30) / 2) + offset));
                Assert.Equal(text.Length, (await Scalar(async, client, client.SendBatch(async, text, NoToken))).AsInt());
                var call = RpcCall.ExecuteSql("SELECT @P1", text);
                Assert.Equal(
                    text.Length + 10,
                    (await Scalar(async, client, client.SendCall(async, call, "", NoToken))).AsInt());
            }
        }

        var bulk = await BulkInsert.Start(async, client, "t", _ => new BulkOptions(), NoToken);
        for (var i = 0; i < 40; i++)
        {
            await bulk.WriteRow(async, new SqlValue[] { new string('x', 2_500) }, NoToken);
        }

        Assert.Equal(40ul, await bulk.Complete(async, NoToken));
        await client.Manage(async, new TmRequest.Begin(TdsIsolationLevel.ReadCommitted, ""), NoToken);
        Assert.True(client.InTransaction);
        await client.Manage(async, new TmRequest.Commit(""), NoToken);
        Assert.False(client.InTransaction);

        await client.SendBatch(async, "WAIT", NoToken);
        Assert.IsType<QueryItem.ResultSet>(await client.Next(async, NoToken));
        client.Cancel();
        await Assert.ThrowsAsync<SqlException>(async () =>
        {
            while (await client.Next(async, NoToken) is not null)
            {
            }
        });
        Assert.Equal(5, (await Scalar(async, client, client.SendBatch(async, "after", NoToken))).AsInt());
    }

    [Theory]
    [InlineData("Encrypt=Mandatory;TrustServerCertificate=False", false)]
    [InlineData("Encrypt=Mandatory;TrustServerCertificate=True", true)]
    [InlineData("Encrypt=Strict;TrustServerCertificate=True", false)]
    [InlineData("Encrypt=Optional;TrustServerCertificate=False", true)]
    public async Task Checks_the_certificate(string settings, bool isAccepted)
    {
        await using var server = Start(Lengths());
        if (isAccepted)
        {
            await using var client = await Client.ConnectAsync(Config(server, settings), InMemory);
            return;
        }

        var error = await Assert.ThrowsAsync<SqlException>(() => Client.ConnectAsync(Config(server, settings), InMemory));
        Assert.True(error.IsConnectionError);

        // The errors of SChannel for an authority that is not trusted.
        Assert.Equal(unchecked((int)0x80090325), error.Number);
        Assert.Contains("issued by an authority that is not trusted", error.Message, StringComparison.Ordinal);
        Assert.Contains(
            settings.Contains("Strict", StringComparison.Ordinal) ? "pre-login handshake" : "login process",
            error.Message,
            StringComparison.Ordinal);
        Assert.IsAssignableFrom<AuthenticationException>(error.InnerException);

        // The application decides, and sees what is wrong.
        var errors = SslPolicyErrors.None;
        X509Certificate? seen = null;
        var options = InMemory with
        {
            CertificateValidation = (_, certificate, _, policyErrors) =>
            {
                (seen, errors) = (certificate, policyErrors);
                return true;
            },
        };
        await using var accepted = await Client.ConnectAsync(Config(server, settings), options);
        Assert.NotEqual(SslPolicyErrors.None, errors);
        Assert.Equal(TestTdsClient.Certificate.GetCertHashString(), seen!.GetCertHashString());
        Assert.Equal(TestTdsClient.Certificate.RawData, accepted.Certificate);
    }

    [Fact]
    public async Task Compares_with_the_server_certificate_file()
    {
        await using var server = Start(Lengths());
        var path = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(path, TestTdsClient.Certificate.Export(X509ContentType.Cert));
            var settings = $"Encrypt=Strict;TrustServerCertificate=False;ServerCertificate={path}";
            await using var client = await Client.ConnectAsync(Config(server, settings), InMemory);

            using var other = TestTdsClient.CreateCertificate();
            await File.WriteAllBytesAsync(path, other.Export(X509ContentType.Cert));
            await Assert.ThrowsAsync<SqlException>(() => Client.ConnectAsync(Config(server, settings), InMemory));
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>A stream that is TLS already gets no other TLS, and the login says so to nobody.</summary>
    [Fact]
    public async Task Goes_over_the_stream_of_the_application()
    {
        await using var server = Start(Lengths());
        var connector = new Redirect(server.LocalEndPoint, isTlsTerminated: true)
        {
            Wrap = stream =>
            {
                var tls = new TlsStream(stream);
                tls.AuthenticateAsClient(new SslClientAuthenticationOptions
                {
                    TargetHost = "gateway",
                    ApplicationProtocols = [new SslApplicationProtocol("tds/8.0")],
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                });
                return tls;
            },
        };
        var config = SqlConfig.FromConnectionString("Server=sql.example,1444;User Id=sa;Password=secret;Encrypt=Strict;Packet Size=32767");
        await using var client = await Client.ConnectAsync(config, new ClientOptions { StreamConnector = connector });
        Assert.Equal(("sql.example", 1444), Assert.Single(connector.Asked));
        Assert.Equal(16_383, client.Info.PacketSize);
        await SendRequests(async: true, client);
    }

    [Fact]
    public async Task Reports_failures_as_sql_client()
    {
        await using (var server = Start(new DelegateHandler((_, _) => [new Reply.Error(50_000, "no")])
        {
            Accounts = new LoginAccounts { SqlLogins = [new NetworkCredential("sa", "other")] },
        }))
        {
            var refused = await Assert.ThrowsAsync<SqlException>(() => Client.ConnectAsync(Config(server), InMemory));
            Assert.Equal(18_456, refused.Number);
            Assert.Equal(14, refused.Class);
            Assert.Equal(unchecked((int)0x80131904), refused.ErrorCode);
        }

        // Nobody listens at the port of a socket that is only bound.
        using var closed = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        closed.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)closed.LocalEndPoint!).Port;
        var error = await Assert.ThrowsAsync<SqlException>(() =>
            Client.ConnectAsync(SqlConfig.FromConnectionString($"Server=tcp:127.0.0.1,{port};User Id=a;Password=b")));
        Assert.True(error.IsConnectionError);
        Assert.Equal(20, error.Class);
    }

    [Theory]
    [InlineData(SslPolicyErrors.RemoteCertificateNameMismatch, 0x80090322)]
    [InlineData(SslPolicyErrors.RemoteCertificateChainErrors, 0x80090327)]
    [InlineData(SslPolicyErrors.RemoteCertificateNotAvailable, 0x80090327)]
    [InlineData(SslPolicyErrors.None, 0x80090327)]
    public void Says_what_is_wrong_with_a_certificate(SslPolicyErrors errors, uint number) =>
        Assert.Equal(unchecked((int)number), CertificateRefusedException.For(null, errors).Number);

    /// <summary>Applications tell by the number whether to try again, and by the sentence what to show.</summary>
    [Theory]
    [InlineData(false, "pre-login handshake")]
    [InlineData(true, "login process")]
    public async Task A_connection_lost_in_the_login_has_the_number_of_one(bool isAnswered, string phase)
    {
        await using var listener = new MemoryListener(async (connection, stop) =>
        {
            await using var stream = connection;
            var buffer = new byte[Packet.DefaultSize];
            Assert.NotEqual(0, await stream.ReadAsync(buffer, stop));
            if (isAnswered)
            {
                // Version 16.0, and no encryption at all.
                await stream.WriteAsync(Convert.FromHexString("0401001A00000100" + "00000B0006" + "0100110001" + "FF" + "100000000000" + "02"), stop);
                Assert.NotEqual(0, await stream.ReadAsync(buffer, stop));
            }
        });
        var config = SqlConfig.FromConnectionString("Server=tcp:memory;User Id=a;Password=b;Encrypt=False;ConnectRetryCount=0");
        var error = await Assert.ThrowsAsync<SqlException>(
            () => Client.ConnectAsync(config, new() { StreamConnector = listener }));
        await Assert.Single(listener.Connections);
        Assert.Equal(10_054, error.Number);
        Assert.Contains(phase, error.Message, StringComparison.Ordinal);
    }

    /// <summary>The time is up before anything answered: not the same as a server that is slow to log in.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_unreachable_server_is_not_a_slow_one(bool async)
    {
        var config = SqlConfig.FromConnectionString(
            "Server=tcp:nowhere;User Id=a;Password=b;Connect Timeout=1;ConnectRetryCount=0");
        var error = await Assert.ThrowsAsync<SqlException>(async () =>
            await Client.Connect(async, config, new ClientOptions { StreamConnector = new Unreachable() }, NoToken));
        Assert.Equal(258, error.Number);
        Assert.Equal(20, error.Class);
        Assert.True(error.IsConnectionError);
        Assert.StartsWith("A network-related or instance-specific error", error.Message, StringComparison.Ordinal);
        Assert.Equal(258, Assert.IsType<System.ComponentModel.Win32Exception>(error.InnerException).NativeErrorCode);
    }

    /// <summary>A server that says nothing: connecting ends at its timeout, and so does a cancellation.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Gives_up_on_a_mute_server(bool async)
    {
        // A socket, whose synchronous reads only end when it closes.
        await using var mute = new LocalSocketListener((_, stop) => Task.Delay(Timeout.Infinite, stop));
        var options = new ClientOptions { StreamConnector = mute };
        var config = SqlConfig.FromConnectionString(
            "Server=tcp:mute;User Id=a;Password=b;Connect Timeout=1;ConnectRetryCount=0");
        var elapsed = Stopwatch.StartNew();
        var error = await Assert.ThrowsAsync<SqlException>(async () => await Client.Connect(async, config, options, NoToken));
        Assert.Equal(-2, error.Number);
        Assert.InRange(elapsed.Elapsed.TotalSeconds, 0.9, 30);

        using var source = new CancellationTokenSource(200);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () =>
            await Client.Connect(async, config with { ConnectTimeout = TimeSpan.Zero }, options, source.Token));

        // The attention gets no answer either.
        await using var server = TestServer.Start(Lengths());
        var relay = new Redirect(server.LocalEndPoint) { Wrap = stream => new MuteStream(stream) };
        await using var client = await Client.Connect(
            async,
            Config(server),
            new ClientOptions { StreamConnector = relay, CancelTimeout = TimeSpan.FromSeconds(1) },
            NoToken);
        client.CommandTimeout = TimeSpan.FromSeconds(1);
        MuteStream.IsMute = true;
        try
        {
            elapsed.Restart();
            await client.SendBatch(async, "WAIT", NoToken);
            error = await Assert.ThrowsAsync<SqlException>(async () => await client.Next(async, NoToken));
            Assert.Equal(-2, error.Number);
            Assert.InRange(elapsed.Elapsed.TotalSeconds, 1.8, 30);
            Assert.True(client.IsBroken);
        }
        finally
        {
            MuteStream.IsMute = false;
        }
    }

    /// <summary>Errors that never end do not fill the memory: the first ones tell enough, and the connection stays usable.</summary>
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task Keeps_a_part_of_endless_errors(bool async, bool ofOneStatement)
    {
        const int Sent = 800;
        var text = new string('x', 30_000);
        var errors = new WireWriter();
        for (var i = 0; i < Sent; i++)
        {
            new MessageToken(new ServerMessage(50_000, 1, 16, text), IsError: true).Encode(errors);
            if (!ofOneStatement)
            {
                new DoneToken(DoneKind.Statement, DoneStatus.More | DoneStatus.Error).Encode(errors);
            }
        }

        await using var server = TestServer.Start(new DelegateHandler((_, query) => query.Sql == "errors"
            ? [new Reply.Raw(errors.ToArray()), new Reply.Done()]
            : [Reply.Scalar("x", 1)]));
        await using var connection = new SqlConnection(
            $"Server={server.DataSource};User Id=a;Password=b;Encrypt=Optional;TrustServerCertificate=True;Pooling=False")
        {
            Options = InMemory,
        };
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "errors";
        var error = await Assert.ThrowsAsync<SqlException>(
            async () => _ = async ? await command.ExecuteNonQueryAsync() : command.ExecuteNonQuery());
        Assert.InRange(error.Errors.Count, 400, Sent - 1);
        command.CommandText = "x";
        Assert.Equal(1, async ? await command.ExecuteScalarAsync() : command.ExecuteScalar());
    }

    /// <summary>A value without an end breaks the connection at the most that the client can hold.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Gives_up_on_a_value_that_is_too_large(bool async)
    {
        await using var server = TestServer.Start(new DelegateHandler((_, _) => [Reply.Scalar("x", new string('x', 1_000_000))]));
        await using var client = await Client.Connect(async, Config(server), InMemory with { MaxTokenLength = 500_000 }, NoToken);
        await client.SendBatch(async, "x", NoToken);
        var error = await Assert.ThrowsAsync<SqlException>(async () =>
        {
            while (await client.Next(async, NoToken) is not null)
            {
            }
        });
        Assert.IsType<SqlProtocolException>(error.InnerException);
        Assert.True(client.IsBroken);
    }

    /// <summary>
    /// A server that goes silent at any point of the login, between answers or inside of one: connecting ends at its timeout.
    /// </summary>
    [Theory]
    [InlineData("in PRELOGIN", true)]
    [InlineData("in PRELOGIN", false)]
    [InlineData("at the TLS handshake", true)]
    [InlineData("at the TLS handshake", false)]
    [InlineData("in the TLS handshake", true)]
    [InlineData("in the TLS handshake", false)]
    [InlineData("at the login", true)]
    [InlineData("at the login", false)]
    [InlineData("in the login", true)]
    [InlineData("in the login", false)]
    public async Task Gives_up_on_a_server_that_goes_silent(string when, bool async)
    {
        // Version 16.0, and whether it encrypts: 1 is always, 2 is never.
        var encryption = when.Contains("TLS", StringComparison.Ordinal) ? "01" : "02";
        var answer = Convert.FromHexString($"0401001A0000010000000B00060100110001FF100000000000{encryption}");
        await using var silent = new LocalSocketListener(async (stream, stop) =>
        {
            var buffer = new byte[Packet.DefaultSize];
            Assert.NotEqual(0, await stream.ReadAsync(buffer, stop));
            await stream.WriteAsync(when == "in PRELOGIN" ? answer.AsMemory(0, 12) : answer, stop);
            if (when != "in PRELOGIN")
            {
                Assert.NotEqual(0, await stream.ReadAsync(buffer, stop));
            }

            if (when is "in the TLS handshake" or "in the login")
            {
                // The start of a packet of 256 bytes, and of a TLS record in it.
                await stream.WriteAsync(Convert.FromHexString("0401010000000100" + "1603030100"), stop);
            }

            await Task.Delay(Timeout.Infinite, stop);
        });
        var config = SqlConfig.FromConnectionString(
            "Server=tcp:silent;User Id=a;Password=b;Connect Timeout=1;ConnectRetryCount=0;TrustServerCertificate=True;"
            + $"Encrypt={(encryption == "01" ? "Mandatory" : "Optional")}");
        var elapsed = Stopwatch.StartNew();
        var error = await Assert.ThrowsAsync<SqlException>(
            () => Client.Connect(async, config, new() { StreamConnector = silent }, NoToken).AsTask().WaitAsync(ProxyFixture.Limit));
        Assert.Equal(-2, error.Number);
        Assert.InRange(elapsed.Elapsed.TotalSeconds, 0.9, 30);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Follows_the_route(bool async)
    {
        await using var target = TestServer.Start(Lengths());
        var routed = 0;
        await using var gateway = TestServer.Start(new DelegateHandler((_, _) => [])
        {
            OnLogin = _ =>
            {
                Interlocked.Increment(ref routed);
                return new LoginDecision.Route(new EnvChangeToken.Routing($"{target.LocalEndPoint.Address}", (ushort)target.LocalEndPoint.Port));
            },
        });
        await using var client = await Client.Connect(async, Config(gateway), InMemory, NoToken);
        Assert.Equal(1, routed);
        Assert.Equal(1, (await Scalar(async, client, client.SendBatch(async, "x", NoToken))).AsInt());

        // A server that routes to itself is not followed for ever.
        TestServer? self = null;
        await using var loop = self = TestServer.Start(new DelegateHandler((_, _) => [])
        {
            OnLogin = _ => new LoginDecision.Route(
                new EnvChangeToken.Routing($"{self!.LocalEndPoint.Address}", (ushort)self.LocalEndPoint.Port)),
        });
        await Assert.ThrowsAsync<SqlException>(async () => await Client.Connect(async, Config(loop), InMemory, NoToken));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Recovers_an_idle_session(bool async)
    {
        await using var server = TestServer.Start(new DelegateHandler((session, query) => query.Sql switch
        {
            "UNSAFE" => Unsafe(session),
            "SET X" => SetState(session),
            "STATE" => [Reply.Scalar("s", $"{session.Database} {session.GetState(7)?[0]} {session.Recovered is not null}")],
            _ when query.Sql.StartsWith("USE ", StringComparison.Ordinal) =>
                [new Reply.EnvChange(new EnvChangeToken.Text(EnvChangeToken.TextKind.Database, query.Sql[4..], session.Database)), new Reply.Done()],
            _ => [new Reply.Done()],
        }));
        await using var client = await Client.Connect(async, Config(server), InMemory, NoToken);
        await Run("USE inventory");
        await Run("SET X");
        Assert.Equal("inventory 5 False", await State());

        await server.DropConnectionsAsync();
        await ProxyFixture.UntilClosedAsync(client);
        Assert.Equal("inventory 5 True", await State());
        Assert.Equal("inventory", client.Database);
        Assert.Equal(1, client.Reconnections);

        // What the server cannot restore is lost with the connection.
        await Run("UNSAFE");
        await server.DropConnectionsAsync();
        await ProxyFixture.UntilClosedAsync(client);
        var error = await Assert.ThrowsAsync<SqlException>(State);
        Assert.True(error.IsConnectionError);
        Assert.True(client.IsBroken);

        async Task<string> State() => (await Scalar(async, client, client.SendBatch(async, "STATE", NoToken))).AsString();

        async Task Run(string sql)
        {
            await client.SendBatch(async, sql, NoToken);
            await client.Complete(async, NoToken);
        }

        static Reply[] SetState(ServerSession session)
        {
            session.SetState(7, [5]);
            return [new Reply.Done()];
        }

        static Reply[] Unsafe(ServerSession session)
        {
            session.SetRecoverable(false);
            return [new Reply.Done()];
        }
    }

    /// <summary>One token request at a time for an identity, and a token that serves until it expires.</summary>
    [Fact]
    public async Task Asks_the_application_for_entra_tokens()
    {
        var tokens = new ConcurrentQueue<string>();
        await using var server = Start(
            new DelegateHandler((_, _) => [Reply.Scalar("n", 1)])
            {
                OnLogin = request =>
                {
                    tokens.Enqueue(((LoginCredentials.AccessToken)request.Credentials).Token);
                    return new LoginDecision.Accept();
                },
            },
            new SqlServerOptions
            {
                Acceptor = new AcceptorOptions
                {
                    FedAuthRequired = true,
                    FedAuthInfo = new FedAuthInfoToken(
                        "https://login.example.com/tenant", "https://database.example.com/"),
                },
            });
        await using var memory = new MemoryListener(server.ServeAsync);
        var requests = 0;
        var options = new ClientOptions
        {
            StreamConnector = memory,
            CertificateValidation = (_, _, _, _) => true,
            TokenProvider = async (request, token) =>
            {
                Interlocked.Increment(ref requests);
                await Task.Delay(100, token);
                return new EntraToken("opened sesame", DateTimeOffset.UtcNow.AddHours(1));
            },
        };
        var config = SqlConfig.FromConnectionString(
            "Server=tcp:memory;Authentication=Active Directory Interactive;User Id=a@b.example;Encrypt=True");
        var clients = await Task.WhenAll(Enumerable.Range(0, 5).Select(_ => Client.ConnectAsync(config, options)));
        foreach (var client in clients)
        {
            await client.DisposeAsync();
        }

        Assert.Equal(1, requests);
        Assert.Equal(5, tokens.Count);
        Assert.All(tokens, token => Assert.Equal("opened sesame", token));
    }

    /// <summary>Sessions of one connection, used from many threads at once.</summary>
    [Theory]
    [InlineData("Encrypt=Mandatory")]
    [InlineData("Encrypt=Optional")]
    public async Task Runs_many_mars_sessions(string settings)
    {
        await using var server = Start(
            new DelegateHandler((_, query) =>
            [
                Reply.Table(["n"], [.. Enumerable.Range(0, 5000).Select(i => new SqlValue[] { i + query.Sql.Length })]),
            ]),
            new SqlServerOptions { Acceptor = new AcceptorOptions { Mars = true } });
        await using var client = await Client.ConnectAsync(Config(server, $"{settings};MultipleActiveResultSets=True"), InMemory);
        await Task.WhenAll(Enumerable.Range(1, 12).Select(n => Task.Run(async () =>
        {
            var async = n % 2 == 0;
            await using var session = await client.OpenSession(async);
            for (var i = 0; i < 5; i++)
            {
                await session.SendBatch(async, new string('x', n * 3000), NoToken);
                var expected = n * 3000;
                while (await session.Next(async, NoToken) is { } item)
                {
                    if (item is QueryItem.Row row)
                    {
                        Assert.Equal(expected++, row.Value.Get<int>(0));
                    }
                }

                Assert.Equal((n * 3000) + 5000, expected);
            }
        }))).WaitAsync(TimeSpan.FromSeconds(60));
    }

    /// <summary>Connects elsewhere than asked.</summary>
    private sealed class Unreachable : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            await Task.Delay(Timeout.Infinite, cancellationToken);
            throw new InvalidOperationException();
        }
    }

    private sealed class Redirect(IPEndPoint target, bool isTlsTerminated = false) : IStreamConnector
    {
        public ConcurrentQueue<(string Host, int Port)> Asked { get; } = new();

        public Func<Stream, Stream> Wrap { get; init; } = stream => stream;

        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
        {
            Asked.Enqueue((host, port));
            var connected = await MemoryNetwork.Instance.ConnectAsync(
                target.Address.ToString(), target.Port, cancellationToken);
            return new ConnectedStream(Wrap(connected.Stream), isTlsTerminated);
        }
    }

    /// <summary>Loses what is written, for as long as it is mute.</summary>
    private sealed class MuteStream(Stream inner) : Stream
    {
        public static volatile bool IsMute;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            inner.ReadAsync(buffer, cancellationToken);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (!IsMute)
            {
                inner.Write(buffer, offset, count);
            }
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            IsMute ? ValueTask.CompletedTask : inner.WriteAsync(buffer, cancellationToken);

        protected override void Dispose(bool disposing)
        {
            inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
