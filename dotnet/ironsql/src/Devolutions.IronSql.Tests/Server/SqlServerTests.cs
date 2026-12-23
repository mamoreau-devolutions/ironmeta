using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Xunit;

namespace Devolutions.IronSql.Tests.Server;

public class SqlServerTests
{
    [Theory]
    [InlineData(0u, 51)]
    [InlineData(65484u, 65535)]
    [InlineData(65485u, 51)]
    [InlineData(uint.MaxValue, 51 + (uint.MaxValue % 65485))]
    public void Session_ids_start_again_from_the_first(uint number, uint id) =>
        Assert.Equal(id, SqlServer.SessionId(number));

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    [Theory]
    [InlineData(EncryptionMode.NotSupported, NegotiatedEncryption.None)]
    [InlineData(EncryptionMode.Off, NegotiatedEncryption.LoginOnly)]
    [InlineData(EncryptionMode.On, NegotiatedEncryption.Full)]
    [InlineData(EncryptionMode.Strict, NegotiatedEncryption.Strict)]
    public async Task EveryEncryption(EncryptionMode mode, NegotiatedEncryption expected)
    {
        var records = new ConcurrentQueue<ClientRecord>();
        await using var server = Start(Echo(), new SqlServerOptions { OnClientRecord = records.Enqueue });
        var config = TestTdsClient.Config(mode) with { PacketSize = 32_767 };
        using var client = await TestTdsClient.ConnectAsync(server, config).WaitAsync(Timeout);
        Assert.Equal(expected, client.Result.Encryption);
        var encrypted = expected is NegotiatedEncryption.Full or NegotiatedEncryption.Strict;
        Assert.Equal(encrypted ? 16_383 : 32_767, client.PacketSize);
        foreach (var length in new[] { 1, 8_170, 8_185, 16_384, 100_000 })
        {
            var tokens = await client.BatchAsync(new string('x', length)).WaitAsync(Timeout);
            Assert.Equal(length, ((RowToken)tokens[1]).Values[0].AsInt());
        }

        Assert.All(records, record => Assert.True(record.IsOnePacket));
        Assert.Equal(expected is NegotiatedEncryption.None, records.IsEmpty);
    }

    /// <summary>With login-only encryption, clear text follows the first packet of a long LOGIN7.</summary>
    [Fact]
    public async Task OnlyTheFirstPacketOfALoginIsEncrypted()
    {
        LoginCredentials? credentials = null;
        await using var server = Start(new DelegateHandler((_, query) => [Reply.Scalar("length", query.Sql.Length)])
        {
            OnLogin = request =>
            {
                credentials = request.Credentials;
                return new LoginDecision.Accept();
            },
        });
        using var client = TestTdsClient.Open(server);
        await client.SendAsync(PacketType.PreLogin, new PreLogin { Encryption = PreLoginEncryption.Off }.Encode());
        Assert.Equal(PreLoginEncryption.Off, PreLogin.Decode(await client.ReadMessageAsync()).Encryption);
        await client.StartTlsAsync(inPreLogin: true);
        var token = Enumerable.Range(0, 30_000).Select(i => (byte)i).ToArray();
        await client.SendAsync(PacketType.Login7, new Login7 { Sspi = token }.Encode(), thenDisableTls: true);
        Assert.Contains(await client.ReadTokensAsync().WaitAsync(Timeout), reply => reply is LoginAckToken);
        Assert.Equal(token, Assert.IsType<LoginCredentials.Sspi>(credentials).Token);
        Assert.Equal(8, Scalar(await client.BatchAsync("in clear").WaitAsync(Timeout)).AsInt());
    }

    [Fact]
    public async Task ServesAnyStream()
    {
        await using var server = new SqlServer(Echo());
        var name = $"ironsql-{Guid.NewGuid():N}";
        await using var serverPipe = new NamedPipeServerStream(
            name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        var clientPipe = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(serverPipe.WaitForConnectionAsync(), clientPipe.ConnectAsync()).WaitAsync(Timeout);
        var serving = server.ServeAsync(serverPipe);
        using (var client = await TestTdsClient.ConnectAsync(clientPipe).WaitAsync(Timeout))
        {
            Assert.Equal(3, Scalar(await client.BatchAsync("abc")).AsInt());
        }

        await serving.WaitAsync(Timeout);
    }

    /// <summary>
    /// Like SQL Server, the server reads exactly one TDS packet per TLS record: a packet split over two records, or two
    /// packets in one record, ends the connection.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnePacketPerTlsRecord(bool required)
    {
        // PRELOGIN with only the VERSION option.
        var preLogin = Convert.FromHexString("1201001400000100" + "0000060006FF" + "100000000000");
        await using var server = Start(Echo(), new SqlServerOptions { RequireOnePacketPerTlsRecord = required });
        var answers = new List<bool>();
        foreach (var records in new byte[][][]
        {
            [preLogin],
            [preLogin[..8], preLogin[8..]],
            [[.. preLogin, .. preLogin]],
        })
        {
            using var client = TestTdsClient.Open(server);
            await client.StartTlsAsync(inPreLogin: false);
            foreach (var record in records)
            {
                await client.Current.WriteAsync(record);
            }

            try
            {
                await client.ReadMessageAsync().WaitAsync(Timeout);
                answers.Add(true);
            }
            catch (IOException)
            {
                answers.Add(false);
            }
        }

        Assert.Equal([true, !required, !required], answers);
    }

    [Fact]
    public async Task CallsAndPreparedStatements()
    {
        var queries = new List<Query>();
        await using var server = Start(new DelegateHandler((_, query) =>
        {
            queries.Add(query);
            return [Reply.Scalar("p", query.Parameter("p1") ?? SqlValue.Null)];
        }));
        using var client = await TestTdsClient.ConnectAsync(server);

        Assert.Equal(5, Scalar(await client.CallAsync(RpcCall.ExecuteSql("SELECT @P1", 5))).AsInt());
        Assert.Equal(QuerySource.ExecuteSql, queries[^1].Source);

        var tokens = await client.CallAsync(new RpcCall(
            ProcId.SpPrepExec,
            new RpcParam("@handle", SqlValue.Int(0), ParamStatus.ByRef),
            new RpcParam("", "@P1 int"),
            new RpcParam("", "SELECT @P1"),
            new RpcParam("@P1", 6)));
        Assert.Equal(6, Scalar(tokens).AsInt());
        var handle = Assert.Single(tokens.OfType<ReturnValueToken>());
        Assert.Equal("@handle", handle.Name);
        Assert.Equal((QuerySource.Prepared, handle.Value.AsInt()), (queries[^1].Source, queries[^1].Handle));

        // Two calls in one request.
        tokens = await client.CallAsync(
            new RpcCall(ProcId.SpExecute, new RpcParam("", handle.Value), new RpcParam("@P1", 7)),
            new RpcCall(ProcId.SpUnprepare, new RpcParam("", handle.Value)));
        Assert.Equal(7, Scalar(tokens).AsInt());
        var ends = tokens.OfType<DoneToken>().Where(done => done.Kind == DoneKind.Procedure);
        Assert.Equal([false, true], ends.Select(done => done.IsFinal));

        tokens = await client.CallAsync(new RpcCall(ProcId.SpExecute, new RpcParam("", handle.Value)));
        Assert.Equal(8179, Error(tokens));
        Assert.Equal(8144, Error(await client.CallAsync(new RpcCall(ProcId.SpExecuteSql))));
        Assert.Equal(2812, Error(await client.CallAsync(new RpcCall("nothing"))));
    }

    [Fact]
    public async Task Transactions()
    {
        await using var server = Start(Echo());
        using var client = await TestTdsClient.ConnectAsync(server);
        async Task<List<Token>> Manage(TmRequest request, ulong transaction = 0)
        {
            await client.SendAsync(
                PacketType.TransactionManager,
                new TransactionManagerRequest(new AllHeaders(transaction), request).Encode());
            return await client.ReadTokensAsync();
        }

        var none = new BeginAfter(TdsIsolationLevel.ReadCommitted, "");
        Assert.Equal(3902, Error(await Manage(new TmRequest.Commit(""))));
        Assert.Equal(628, Error(await Manage(new TmRequest.Save("s"))));
        var first = Began(await Manage(new TmRequest.Begin(TdsIsolationLevel.ReadCommitted, "")));
        Assert.Equal(3989, Error(await client.BatchAsync("without the transaction")));
        Assert.Equal(3998, Error(await Manage(new TmRequest.Begin(TdsIsolationLevel.ReadCommitted, ""), first)));
        Assert.Null(Error(await client.BatchAsync("x", transaction: first)));
        Assert.Null(Error(await Manage(new TmRequest.Save("s"), first)));
        Assert.Null(Error(await Manage(new TmRequest.Rollback("s"), first)));

        // A commit that starts the next transaction.
        var tokens = await Manage(new TmRequest.Commit("", none), first);
        Assert.Equal(new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Commit, first), tokens[0]);
        var second = Began(tokens);
        Assert.NotEqual(first, second);
        Assert.Null(Error(await client.BatchAsync("x", transaction: second)));

        // A reset that keeps it, then one that does not.
        Assert.Null(Error(await client.BatchAsync("x", PacketStatus.ResetConnectionSkipTran, second)));
        tokens = await client.BatchAsync("x", PacketStatus.ResetConnection);
        Assert.IsType<EnvChangeToken.ResetConnectionAck>(tokens[0]);
        Assert.Null(Error(tokens));

        static ulong Began(List<Token> tokens) => tokens
            .OfType<EnvChangeToken.Transaction>()
            .Single(change => change.Kind == EnvChangeToken.TransactionKind.Begin)
            .Descriptor;
    }

    [Theory]
    [InlineData("WAIT")]
    [InlineData("DELAY")]
    [InlineData("ENDLESS ROWS")]
    [InlineData("ENDLESS REPLIES")]
    public async Task AttentionCancelsTheRequest(string sql)
    {
        var handler = new CancelledHandler();
        await using var server = Start(handler);
        using var client = await TestTdsClient.ConnectAsync(server, TestTdsClient.Config(EncryptionMode.On));
        await client.SendBatchAsync(sql);
        await handler.Started.Task.WaitAsync(Timeout);
        await client.SendAsync(PacketType.Attention, []);
        var tokens = await client.ReadTokensAsync().WaitAsync(Timeout);
        Assert.Equal(DoneStatus.Attention, Assert.IsType<DoneToken>(tokens[^1]).Status);
        await handler.Ended.Task.WaitAsync(Timeout);
        Assert.Equal(1, Scalar(await client.BatchAsync("SELECT 1").WaitAsync(Timeout)).AsInt());
    }

    /// <summary>The client left while its request runs: the handler is told.</summary>
    [Fact]
    public async Task HandlerIsCancelledWhenTheClientLeaves()
    {
        var handler = new CancelledHandler();
        await using var server = Start(handler);
        using (var client = await TestTdsClient.ConnectAsync(server))
        {
            await client.SendBatchAsync("WAIT");
            await handler.Started.Task.WaitAsync(Timeout);
        }

        await handler.Ended.Task.WaitAsync(Timeout);
    }

    /// <summary>A client that stops anywhere before the end of its login does not hold its connection for ever.</summary>
    [Theory]
    [InlineData("")]
    [InlineData("1201002F00")]
    [InlineData("160301")]
    public async Task GivesUpOnAClientThatDoesNotLogIn(string sent)
    {
        await using var server = new SqlServer(
            new DelegateHandler((_, _) => []),
            new() { Certificate = TestTdsClient.Certificate, LoginTimeout = TimeSpan.FromMilliseconds(300) });
        var ended = new TaskCompletionSource<Exception?>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var listener = new MemoryListener(async (stream, token) =>
        {
            try
            {
                await server.ServeAsync(stream, token);
                ended.SetResult(null);
            }
            catch (Exception e)
            {
                ended.SetResult(e);
            }
        });
        await using var client = listener.Connect();
        await client.WriteAsync(Convert.FromHexString(sent));
        Assert.IsType<TimeoutException>(await ended.Task.WaitAsync(Timeout));
    }

    /// <summary>The limit is on the login only.</summary>
    [Fact]
    public async Task KeepsAClientThatLoggedIn()
    {
        await using var server = Start(
            new DelegateHandler((_, _) => [Reply.Scalar("x", 1)]),
            new() { LoginTimeout = TimeSpan.FromSeconds(2) });
        using var client = await TestTdsClient.ConnectAsync(server);
        await Task.Delay(TimeSpan.FromSeconds(2.5));
        Assert.Equal(1, Scalar(await client.BatchAsync("SELECT 1").WaitAsync(Timeout)).AsInt());
    }

    /// <summary>A client that does not read makes the rows wait, instead of piling up in memory.</summary>
    [Fact]
    public async Task RowsAreMadeAsTheClientReadsThem()
    {
        const int Count = 400_000;
        var made = 0;
        IEnumerable<SqlValue[]> Rows()
        {
            for (; made < Count; made++)
            {
                yield return [new string('x', 200)];
            }
        }

        var columns = new[] { new ColumnMetadata("x", TypeInfo.FromSqlType("nvarchar(200)")!) };
        await using var server = new SqlServer(new DelegateHandler((_, _) => [new Reply.Rows(columns, Rows())]));
        await using var listener = new MemoryListener(server.ServeAsync);
        using var client = await TestTdsClient.ConnectAsync(listener.Connect());
        await client.SendBatchAsync("SELECT x");
        await Task.Delay(500);
        Assert.InRange(Volatile.Read(ref made), 1, Count / 2);

        // Nothing is lost: each row takes one byte, then its length on two bytes.
        var response = await client.ReadMessageAsync().WaitAsync(TimeSpan.FromSeconds(60));
        Assert.InRange(response.Length, Count * 403, (Count * 403) + 100);
        Assert.Equal(Count, made);
    }

    [Fact]
    public async Task BulkLoad()
    {
        ServerRequest.BulkLoad? loaded = null;
        await using var server = Start(new DelegateHandler((_, query) =>
            query.Sql == "INSERT BULK refused" ? [new Reply.Error(1, "no")] : [new Reply.Done()])
        {
            OnBulkLoad = (_, load) =>
            {
                loaded = load;
                return [new Reply.Count((ulong)load.Rows.Count)];
            },
        });
        using var client = await TestTdsClient.ConnectAsync(server);
        var columns = new[] { new ColumnMetadata("n", ValueEncoder.InferType(1)) };
        var writer = new IronMeta.Core.WireWriter();
        Devolutions.IronSql.Pdu.BulkLoad.EncodeColumns(writer, columns);
        Devolutions.IronSql.Pdu.BulkLoad.EncodeRow(writer, columns, [1]);
        Devolutions.IronSql.Pdu.BulkLoad.EncodeRow(writer, columns, [2]);
        Devolutions.IronSql.Pdu.BulkLoad.EncodeDone(writer, 2);

        Assert.Null(Error(await client.BatchAsync(" insert\nbulk t (n int)")));
        await client.SendAsync(PacketType.BulkLoad, writer.ToArray());
        Assert.Equal(2ul, ((DoneToken)(await client.ReadTokensAsync())[^1]).RowsAffected);
        Assert.Equal([1, 2], loaded!.Rows.Select(row => row[0].AsInt()));

        // Anything else is an error, once.
        await client.BatchAsync("INSERT BULK t (n int)");
        Assert.Equal(4022, Error(await client.BatchAsync("SELECT 1")));
        Assert.Null(Error(await client.BatchAsync("SELECT 1")));

        // Unless the statement failed, or the client abandons the data.
        await client.BatchAsync("INSERT BULK refused");
        Assert.Null(Error(await client.BatchAsync("SELECT 1")));
        await client.BatchAsync("INSERT BULK t (n int)");
        await SendAbandonedAsync(client, PacketType.BulkLoad);
        Assert.Equal(
            new DoneToken(DoneKind.Statement, DoneStatus.Error),
            Assert.Single(await client.ReadTokensAsync()));
        Assert.Null(Error(await client.BatchAsync("SELECT 1")));

        // Without columns.
        await client.SendAsync(PacketType.BulkLoad, []);
        Assert.Equal(4002, Error(await client.ReadTokensAsync()));
        await Assert.ThrowsAnyAsync<IOException>(() => client.ReadMessageAsync().WaitAsync(Timeout));
    }

    [Fact]
    public async Task MalformedRequestEndsTheConnection()
    {
        await using var server = Start(Echo());
        using var client = await TestTdsClient.ConnectAsync(server);
        await client.SendAsync(PacketType.SqlBatch, [1, 2, 3]);
        Assert.Equal(4002, Error(await client.ReadTokensAsync()));
        await Assert.ThrowsAnyAsync<IOException>(() => client.ReadMessageAsync().WaitAsync(Timeout));
    }

    [Fact]
    public async Task MessagesAreBounded()
    {
        var errors = new BlockingCollection<Exception>();
        await using var server = Start(
            Echo(),
            new SqlServerOptions { OnConnectionError = errors.Add, MaxMessageLength = 10_000 });

        // During the login, 128 KiB at most, however many packets.
        using var early = TestTdsClient.Open(server);
        await Assert.ThrowsAnyAsync<IOException>(async () =>
        {
            await early.SendAsync(PacketType.PreLogin, new byte[200_000]);
            await early.ReadMessageAsync().WaitAsync(Timeout);
        });
        Assert.True(errors.TryTake(out var error, Timeout));
        Assert.IsType<SqlProtocolException>(error);

        using var client = await TestTdsClient.ConnectAsync(server);
        Assert.Equal(4_000, Scalar(await client.BatchAsync(new string('x', 4_000))).AsInt());
        await Assert.ThrowsAnyAsync<IOException>(async () =>
        {
            await client.SendBatchAsync(new string('x', 6_000));
            await client.ReadMessageAsync().WaitAsync(Timeout);
        });
        Assert.True(errors.TryTake(out error, Timeout));
        Assert.IsType<SqlProtocolException>(error);
    }

    [Fact]
    public async Task ClosedAndDroppedConnections()
    {
        var errors = new BlockingCollection<Exception>();
        await using var server = Start(
            new DelegateHandler((_, query) => query.Sql switch
            {
                "CLOSE" => [Reply.Scalar("n", 1), new Reply.Close()],
                "FATAL" => [new Reply.Error(Reply.CreateMessage(21, 20, "fatal"))],
                "THROW" => throw new NotSupportedException("a bug of the handler"),
                _ => [new Reply.Done()],
            }),
            new SqlServerOptions { OnConnectionError = errors.Add });

        using (var client = await TestTdsClient.ConnectAsync(server))
        {
            await client.SendBatchAsync("CLOSE");
            Assert.False((await client.ReadPacketAsync()).Header.IsEndOfMessage);
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadPacketAsync().WaitAsync(Timeout));
        }

        using (var client = await TestTdsClient.ConnectAsync(server))
        {
            Assert.Equal(21, Error(await client.BatchAsync("FATAL")));
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadPacketAsync().WaitAsync(Timeout));
        }

        using (var client = await TestTdsClient.ConnectAsync(server))
        {
            await client.BatchAsync("x");
            await server.DropConnectionsAsync().WaitAsync(Timeout);
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadPacketAsync().WaitAsync(Timeout));
        }

        Assert.Empty(errors);
        using (var client = await TestTdsClient.ConnectAsync(server))
        {
            await client.SendBatchAsync("THROW");
            await Assert.ThrowsAnyAsync<IOException>(() => client.ReadPacketAsync().WaitAsync(Timeout));
            Assert.True(errors.TryTake(out var error, Timeout));
            Assert.IsType<NotSupportedException>(error);
        }
    }

    [Fact]
    public async Task SessionRecovery()
    {
        await using var server = Start(
            new DelegateHandler((session, query) =>
            {
                switch (query.Sql)
                {
                    case "SET":
                        session.SetState(3, [7, 7]);
                        return [new Reply.Done()];
                    case "USE other":
                        var change = new EnvChangeToken.Text(
                            EnvChangeToken.TextKind.Database, "other", session.Database);
                        return [new Reply.EnvChange(change)];
                    default:
                        var state = Convert.ToHexString(session.GetState(3) ?? []);
                        return [Reply.Scalar("s", $"{session.Database} {state} {session.Recovered is not null}")];
                }
            }),
            new SqlServerOptions
            {
                Acceptor = new AcceptorOptions { InitialSessionState = [new(3, [1])] },
            });
        var config = TestTdsClient.Config() with { Features = new SqlFeatures { SessionRecovery = true } };
        using var client = await TestTdsClient.ConnectAsync(server, config);
        var recovery = Devolutions.IronSql.Connector.SessionRecovery.FromLogin(client.Result)!;
        Assert.Equal("master 01 False", Scalar(await client.BatchAsync("SHOW")).AsString());
        foreach (var token in (await client.BatchAsync("SET")).Concat(await client.BatchAsync("USE other")))
        {
            recovery.OnToken(token);
        }

        Assert.Equal("other 0707 False", Scalar(await client.BatchAsync("SHOW")).AsString());
        using var recovered = await TestTdsClient.ConnectAsync(server, config, recovery: recovery);
        Assert.Equal("other 0707 True", Scalar(await recovered.BatchAsync("SHOW")).AsString());

        // A reset goes back to how the first session started.
        var tokens = await recovered.BatchAsync("SHOW", PacketStatus.ResetConnection);
        Assert.Equal("master 01 True", Scalar(tokens).AsString());
    }

    [Fact]
    public async Task RoutingAndFederatedAuthentication()
    {
        LoginCredentials? credentials = null;
        await using var server = Start(new DelegateHandler((_, _) => [])
        {
            OnLogin = request =>
            {
                credentials = request.Credentials;
                return new LoginDecision.Route(new EnvChangeToken.Routing("elsewhere", 1444, "db"));
            },
        }, new SqlServerOptions
        {
            Acceptor = new AcceptorOptions
            {
                FedAuthInfo = new FedAuthInfoToken("https://login.example.com/tenant", "https://database.example.com/"),
            },
        });
        var config = TestTdsClient.Config(EncryptionMode.On) with
        {
            Credentials = new SqlCredentials.Entra(new EntraCredentials(EntraMethod.ManagedIdentity)),
        };
        using var client = await TestTdsClient.ConnectAsync(server, config);
        Assert.Equal(new EnvChangeToken.Routing("elsewhere", 1444, "db"), client.Result.Routing);
        Assert.Equal(new LoginCredentials.AccessToken("token for https://database.example.com/"), credentials);
    }

    [Fact]
    public async Task SqlLoginsAreChecked()
    {
        var accounts = new LoginAccounts { SqlLogins = [new NetworkCredential("App", "secret")] };
        ClientIdentity? identity = null;
        await using var server = Start(new DelegateHandler((session, _) =>
        {
            identity = session.Identity;
            return [new Reply.Done()];
        })
        {
            Accounts = accounts,
        });
        SqlConfig As(string name, string password) =>
            TestTdsClient.Config() with { Credentials = new SqlCredentials.Login(name, password) };

        using var client = await TestTdsClient.ConnectAsync(server, As("app", "secret"));
        await client.BatchAsync("x");
        Assert.Equal(new ClientIdentity(LoginMethod.SqlServer, "app"), identity);
        foreach (var config in new[] { As("app", "Secret"), As("app", ""), As("other", "secret") })
        {
            var exception = await Assert.ThrowsAsync<SqlLoginException>(
                () => TestTdsClient.ConnectAsync(server, config));
            Assert.Equal(18456, exception.Errors[0].Number);
        }
    }

    /// <summary>NTLM, alone and in SPNEGO, with and without Extended Protection.</summary>
    [Theory]
    [InlineData(SecurityPackage.Ntlm, "right", true)]
    [InlineData(SecurityPackage.Negotiate, "right", true)]
    [InlineData(SecurityPackage.Negotiate, "none", false)]
    [InlineData(SecurityPackage.Negotiate, "other", false)]
    [InlineData(SecurityPackage.Ntlm, "none", false)]
    [InlineData(SecurityPackage.Ntlm, "password", false)]
    public async Task WindowsAuthentication(SecurityPackage package, string binding, bool accepted)
    {
        var certificate = TestTdsClient.Certificate.RawData;
        ClientIdentity? identity = null;
        await using var server = Start(new DelegateHandler((session, _) =>
        {
            identity = session.Identity;
            return [new Reply.Done()];
        })
        {
            Accounts = new LoginAccounts
            {
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
                WindowsUsers = [new NetworkCredential("alice", "secret", "CONTOSO")],
                ChannelCertificate = certificate,
                RequireChannelBinding = true,
            },
        });
        using var other = TestTdsClient.CreateCertificate();
        using var security = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential("alice", binding == "password" ? "wrong" : "secret", "CONTOSO"),
            TargetName = "MSSQLSvc/localhost:1433",
            ChannelBinding = binding switch
            {
                "none" => null,
                "other" => Certificates.ChannelBinding(other.RawData),
                _ => Certificates.ChannelBinding(certificate),
            },
        });
        var config = TestTdsClient.Config(EncryptionMode.On) with
        {
            Credentials = new SqlCredentials.Integrated(
                new SspiCredentials { UserName = "alice", Password = "unused" }),
        };
        if (!accepted)
        {
            var exception = await Assert.ThrowsAsync<SqlLoginException>(
                () => TestTdsClient.ConnectAsync(server, config, security));
            Assert.Equal(18452, exception.Errors[0].Number);
            return;
        }

        using var client = await TestTdsClient.ConnectAsync(server, config, security);
        await client.BatchAsync("x");
        Assert.Equal(new ClientIdentity(LoginMethod.Ntlm, "alice", "CONTOSO"), identity);
    }

    [Fact]
    public async Task AcceptErrorsDoNotStopTheServer()
    {
        var results = new Queue<SocketError>(
            [SocketError.ConnectionAborted, SocketError.ConnectionReset, SocketError.TooManyOpenSockets]);
        var accepted = await SqlServer.AcceptNextAsync(
            () => results.TryDequeue(out var error)
                ? ValueTask.FromException<string>(new SocketException((int)error))
                : ValueTask.FromResult("connection"),
            default);
        Assert.Equal("connection", accepted);
    }

    internal static TestServer Start(SqlHandler handler, SqlServerOptions? options = null) =>
        TestServer.Start(handler, (options ?? new SqlServerOptions()) with { Certificate = TestTdsClient.Certificate });

    internal static SqlValue Scalar(List<Token> tokens) => tokens.OfType<RowToken>().First().Values[0];

    internal static int? Error(List<Token> tokens) =>
        tokens.OfType<MessageToken>().FirstOrDefault(token => token.IsError)?.Message.Number;

    /// <summary>Answers with the length of the text.</summary>
    private static DelegateHandler Echo() => new((_, query) => [Reply.Scalar("length", query.Sql.Length)]);

    private static async Task SendAbandonedAsync(TestTdsClient client, PacketType type)
    {
        const PacketStatus Status = PacketStatus.EndOfMessage | PacketStatus.Ignore;
        var writer = new IronMeta.Core.WireWriter();
        new PacketHeader(type, Status, PacketHeader.Size, 1).Encode(writer);
        await client.Current.WriteAsync(writer.WrittenMemory);
    }

    private sealed class CancelledHandler : SqlHandler
    {
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource Ended { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public override async IAsyncEnumerable<Reply> QueryAsync(
            ServerSession session,
            Query query,
            [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            if (query.Sql == "SELECT 1")
            {
                yield return Reply.Scalar("n", 1);
                yield break;
            }

            Started.TrySetResult();
            try
            {
                switch (query.Sql)
                {
                    case "WAIT":
                        yield return new Reply.Done();
                        await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken);
                        break;
                    case "DELAY":
                        yield return new Reply.Delay(TimeSpan.FromHours(1));
                        break;
                    case "ENDLESS ROWS":
                        yield return new Reply.Rows([new ColumnMetadata("n", ValueEncoder.InferType(1))], Endless());
                        break;
                    default:
                        while (true)
                        {
                            yield return new Reply.Count(1);
                        }
                }
            }
            finally
            {
                Ended.TrySetResult();
            }
        }

        private static IEnumerable<SqlValue[]> Endless()
        {
            while (true)
            {
                yield return [1];
            }
        }
    }
}
