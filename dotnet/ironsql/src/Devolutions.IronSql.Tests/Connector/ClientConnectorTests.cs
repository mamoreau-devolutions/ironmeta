using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Connector;

public class ClientConnectorTests
{
    private static readonly SqlCredentials.Integrated Windows = new(new SspiCredentials());

    [Fact]
    public void ServicePrincipalNames()
    {
        var config = new SqlConfig { Credentials = Windows }.WithServer(@"db\SALES");
        var connector = new ClientConnector(config, "db", 49152) { CanonicalHost = "db.example.com" };
        Assert.Equal(["MSSQLSvc/db.example.com:49152", "MSSQLSvc/db.example.com:SALES"], connector.ServicePrincipalNames);
        config = config with { Credentials = new SqlCredentials.Integrated(new SspiCredentials { Spn = "HOST/db" }) };
        Assert.Equal(["HOST/db"], new ClientConnector(config, "db", 49152).ServicePrincipalNames);
        Assert.Equal(["MSSQLSvc/db:1433"], new ClientConnector(new SqlConfig(), "db", 1433).ServicePrincipalNames);
    }

    [Fact]
    public void EncryptionTable()
    {
        Assert.Equal(NegotiatedEncryption.LoginOnly, ClientConnector.Negotiate(EncryptionMode.Off, PreLoginEncryption.Off));
        Assert.Equal(NegotiatedEncryption.Full, ClientConnector.Negotiate(EncryptionMode.Off, PreLoginEncryption.Required));
        Assert.Equal(NegotiatedEncryption.None, ClientConnector.Negotiate(EncryptionMode.Off, PreLoginEncryption.NotSupported));
        Assert.Throws<SqlEncryptionException>(
            () => ClientConnector.Negotiate(EncryptionMode.On, PreLoginEncryption.NotSupported));
        Assert.Throws<SqlEncryptionException>(
            () => ClientConnector.Negotiate(EncryptionMode.NotSupported, PreLoginEncryption.Required));
    }

    [Fact]
    public void StrictStartsWithTls()
    {
        var connector = new ClientConnector(new SqlConfig { Encryption = EncryptionMode.Strict }, "localhost", 1433);
        Assert.Equal(new ConnectorStep.TlsHandshake(InPreLogin: false), connector.Step());
        Assert.Throws<InvalidOperationException>(() => connector.Step());
        connector.TlsEstablished();
        Assert.Equal(PacketType.PreLogin, Assert.IsType<ConnectorStep.Send>(connector.Step()).Type);
        Assert.IsType<ConnectorStep.Receive>(connector.Step());
        Assert.Throws<InvalidOperationException>(connector.TlsEstablished);
    }

    /// <summary>The packet size asked for, and used once the server grants one, or says nothing.</summary>
    [Theory]
    [InlineData(EncryptionMode.NotSupported, false, false, 32_767, null, 32_767, 32_767)]
    [InlineData(EncryptionMode.NotSupported, true, false, 32_767, 32_767, 32_767, 32_767)]
    [InlineData(EncryptionMode.NotSupported, false, true, 32_767, 32_767, 16_383, 16_383)]
    [InlineData(EncryptionMode.Off, false, false, 32_767, 32_576, 32_767, 32_576)]
    [InlineData(EncryptionMode.On, false, false, 32_767, null, 16_383, 16_383)]
    [InlineData(EncryptionMode.On, false, false, 16_384, 16_384, 16_383, 16_383)]
    [InlineData(EncryptionMode.On, false, false, 16_383, 16_192, 16_383, 16_192)]
    [InlineData(EncryptionMode.On, true, false, 32_767, 32_767, 16_368, 16_368)]
    [InlineData(EncryptionMode.On, true, false, 8_000, 8_000, 8_000, 8_000)]
    [InlineData(EncryptionMode.Strict, false, false, 32_767, 16_384, 16_383, 16_383)]
    [InlineData(EncryptionMode.Strict, true, false, 16_383, null, 16_368, 16_368)]
    [InlineData(EncryptionMode.On, false, false, 0, null, 0, 4_096)] // Not a packet size: the default.
    public void PacketSizeFitsTheEncryption(
        EncryptionMode mode, bool mars, bool overTls, int requested, int? granted, int asked, int used)
    {
        var config = new SqlConfig { Encryption = mode, Mars = mars, PacketSize = requested };
        var connector = new ClientConnector(config, "localhost", 1433) { IsTlsTransport = overTls };
        var login = Assert.IsType<ConnectorStep.Send>(UpToLogin(connector, mars: mars));
        Assert.Equal((uint)asked, Login7.Decode(login.Payload).PacketSize);

        connector.Step();
        var result = Assert.IsType<ConnectorStep.Connected>(connector.Step(Response((uint?)granted))).Result;
        Assert.Equal(used, result.PacketSize);

        // A later change is limited the same way.
        Assert.Equal(result.MaxPacketSize, result.EffectivePacketSize(32_767));
        Assert.Equal(4_096, result.EffectivePacketSize(4_096));
        Assert.Null(result.EffectivePacketSize(0));
    }

    [Theory]
    [InlineData(0u)]
    [InlineData(8u)]
    [InlineData(511u)]
    [InlineData(32_768u)]
    [InlineData(uint.MaxValue)]
    public void PacketSizeOutOfBoundsIsRefused(uint size)
    {
        var connector = new ClientConnector(new SqlConfig { Encryption = EncryptionMode.NotSupported }, "localhost", 1433);
        UpToLogin(connector);
        connector.Step();
        Assert.Throws<SqlProtocolException>(() => connector.Step(Response(size)));
        Assert.Throws<InvalidOperationException>(() => connector.Step());
    }

    [Fact]
    public void LoginOnlyEncryptionCoversOnePacket()
    {
        var config = new SqlConfig { Encryption = EncryptionMode.Off, Credentials = new SqlCredentials.Login("sa", "x") };
        var send = Assert.IsType<ConnectorStep.Send>(UpToLogin(new ClientConnector(config, "db", 1433)));
        Assert.True(send.ThenDisableTls);
        Assert.False(Assert.IsType<ConnectorStep.Send>(UpToLogin(
            new ClientConnector(config with { Encryption = EncryptionMode.On }, "db", 1433))).ThenDisableTls);
    }

    [Fact]
    public void WindowsAuthentication()
    {
        var connector = new ClientConnector(new SqlConfig { Credentials = Windows }, "db", 1433);
        Assert.Empty(Assert.IsType<ConnectorStep.Authenticate>(UpToLogin(connector)).ServerToken);
        var login = Assert.IsType<ConnectorStep.Send>(connector.ProvideSecurityToken([1, 2, 3]));
        Assert.Equal([1, 2, 3], Login7.Decode(login.Payload).Sspi);
        Assert.IsType<ConnectorStep.Receive>(connector.Step());

        var challenge = Assert.IsType<ConnectorStep.Authenticate>(connector.Step(Encode(new SspiToken([4, 5]))));
        Assert.Equal([4, 5], challenge.ServerToken);
        var answer = Assert.IsType<ConnectorStep.Send>(connector.ProvideSecurityToken([6]));
        Assert.Equal((PacketType.Sspi, 1), (answer.Type, answer.Payload.Length));
        Assert.IsType<ConnectorStep.Receive>(connector.Step());

        // The server's last token, alone: nothing to answer.
        Assert.IsType<ConnectorStep.Authenticate>(connector.Step(Encode(new SspiToken([7]))));
        Assert.IsType<ConnectorStep.Receive>(connector.ProvideSecurityToken([]));
        Assert.IsType<ConnectorStep.Connected>(connector.Step(Response(null)));
    }

    [Fact]
    public void EntraTokensNeedEncryption()
    {
        var token = new SqlConfig { Credentials = new SqlCredentials.AccessToken("eyJ"), Encryption = EncryptionMode.Off };
        var connector = new ClientConnector(token, "db", 1433);
        var hello = PreLogin.Decode(Assert.IsType<ConnectorStep.Send>(connector.Step()).Payload);
        Assert.Equal(PreLoginEncryption.On, hello.Encryption);
        Assert.True(hello.FedAuthRequired);

        connector = new ClientConnector(token with { Encryption = EncryptionMode.NotSupported }, "db", 1433);
        Assert.Throws<SqlEncryptionException>(() => connector.Step());

        // Whoever opened the connection encrypts it.
        connector = new ClientConnector(token with { Encryption = EncryptionMode.NotSupported }, "db", 1433)
        {
            IsTlsTransport = true,
        };
        Assert.IsType<ConnectorStep.Send>(connector.Step());
    }

    [Fact]
    public void EntraTokensAreAcquiredDuringTheLogin()
    {
        var credentials = new SqlCredentials.Entra(new EntraCredentials(EntraMethod.ManagedIdentity));
        var connector = new ClientConnector(new SqlConfig { Credentials = credentials }, "db", 1433);
        var login = Login7.Decode(Assert.IsType<ConnectorStep.Send>(UpToLogin(connector)).Payload);
        Assert.Contains(login.Features, feature => feature.Id == FeatureId.FedAuth);
        connector.Step();
        var info = new FedAuthInfoToken("https://login.example.com/t", "https://database.windows.net/");
        Assert.Equal(info, Assert.IsType<ConnectorStep.AcquireToken>(connector.Step(Encode(info))).Info);
        var send = Assert.IsType<ConnectorStep.Send>(connector.ProvideFedAuthToken("eyJ"));
        Assert.Equal(PacketType.FedAuthToken, send.Type);
        Assert.Equal([10, 0, 0, 0, 6, 0, 0, 0, (byte)'e', 0, (byte)'y', 0, (byte)'J', 0], send.Payload);
        Assert.DoesNotContain("eyJ", send.ToString());

        // A server that asks for a token nobody offered.
        connector = new ClientConnector(new SqlConfig(), "db", 1433);
        UpToLogin(connector);
        connector.Step();
        Assert.Throws<SqlProtocolException>(() => connector.Step(Encode(info)));
    }

    [Fact]
    public void RefusedLogin()
    {
        var connector = new ClientConnector(new SqlConfig(), "db", 1433);
        UpToLogin(connector);
        connector.Step();
        var response = Encode(
            new MessageToken(new ServerMessage(4060, 1, 11, "Cannot open database.", "db", "", 1), IsError: true),
            new MessageToken(new ServerMessage(18456, 1, 14, "Login failed.", "db", "", 1), IsError: true));
        var error = Assert.Throws<SqlLoginException>(() => connector.Step(response));
        Assert.Equal([4060, 18456], error.Errors.Select(e => (int)e.Number));
    }

    [Fact]
    public void RoutingToADatabaseNeedsTheFeature()
    {
        Assert.Equal("other", Route(new EnvChangeToken.Routing("other", 1500, "app"), 1)?.Host);
        Assert.Null(Route(new EnvChangeToken.Routing("other", 1500, "app"), 0));
        Assert.Equal("other", Route(new EnvChangeToken.Routing("other", 1500), 0)?.Host);

        static EnvChangeToken.Routing? Route(EnvChangeToken.Routing routing, byte enhanced)
        {
            var connector = new ClientConnector(new SqlConfig(), "db", 1433);
            UpToLogin(connector);
            connector.Step();
            var acks = new FeatureExtAckToken([new FeatureAck(FeatureId.EnhancedRoutingSupport, [enhanced])]);
            return Assert.IsType<ConnectorStep.Connected>(connector.Step([.. Encode(routing, acks), .. Response(null)]))
                .Result.Routing;
        }
    }

    [Fact]
    public void SessionRecoveryTracksChangesAndResets()
    {
        // Initial states 1 = [10], 2 = [20].
        var recovery = SessionRecovery.FromLogin(Login([1, 1, 10, 2, 1, 20]))!;
        Assert.Null(SessionRecovery.FromLogin(Login([]) with { Features = [] }));
        Assert.Null(SessionRecovery.FromLogin(Login([1, 5, 0])));

        var data = SessionRecoveryFeature.Decode(recovery.FeatureData());
        Assert.Equal("master", data.Initial.Database);
        Assert.Equal(2, data.Initial.States.Count());
        AssertUnchanged(data.Current);

        recovery.OnToken(new EnvChangeToken.Text(EnvChangeToken.TextKind.Database, "inventory", "master"));
        recovery.OnToken(State(0, true, 2, 21));
        recovery.OnToken(State(1, true, 3, 30));
        data = SessionRecoveryFeature.Decode(recovery.FeatureData());
        Assert.Equal("inventory", data.Current.Database);
        Assert.Null(data.Current.Language);
        Assert.Equal([(2, 21), (3, 30)], data.Current.States.Select(s => ((int)s.Id, (int)Assert.Single(s.Value))));
        Assert.True(recovery.IsRecoverable);

        recovery.OnToken(State(2, false, 3, 31));
        Assert.False(recovery.IsRecoverable);
        recovery.OnToken(State(3, true, 3, 32));
        Assert.True(recovery.IsRecoverable);

        recovery.OnToken(new EnvChangeToken.ResetConnectionAck());
        Assert.Equal("master", recovery.Database);
        AssertUnchanged(SessionRecoveryFeature.Decode(recovery.FeatureData()).Current);

        recovery.OnToken(State(uint.MaxValue, true, 1, 11));
        Assert.False(recovery.IsRecoverable);

        static void AssertUnchanged(SessionRecoveryData data)
        {
            Assert.True(data is { Database: null, Language: null, Collation: null });
            Assert.Empty(data.States);
        }

        static SessionStateToken State(uint sequence, bool recoverable, byte id, byte value) =>
            new(sequence, recoverable, [new SessionStateEntry(id, [value])]);

        static ConnectionResult Login(byte[] ack) => new()
        {
            LoginAck = new LoginAckToken(TdsVersion.V7_4, "Microsoft SQL Server", 16, 0, 0),
            Database = "master",
            Language = "us_english",
            Collation = Collation.Default,
            Features = [new FeatureAck(FeatureId.SessionRecovery, ack)],
        };
    }

    [Fact]
    public void BulkInsertsSendUnicodeAndMaxTypes()
    {
        ColumnMetadata[] metadata =
        [
            Column("a", "varchar(40)"),
            Column("b", "char(4000)"),
            Column("c", "varchar(8000)"),
            Column("d", "varchar(max)"),
            new("e", new TypeInfo(DataType.Text, TypeLength.Long(int.MaxValue))),
            new("f", new TypeInfo(DataType.NText, TypeLength.Long(int.MaxValue))),
            new("g", new TypeInfo(DataType.Image, TypeLength.Long(int.MaxValue))),
            Column("h", "nchar(10)"),
            Column("id", "int") with { Flags = ColumnFlags.Identity },
            Column("total", "int") with { Flags = ColumnFlags.Computed },
        ];
        var plan = BulkPlan.Create("t", metadata, new BulkOptions());
        Assert.Equal(
            "INSERT BULK t ([a] nvarchar(40), [b] nvarchar(4000), [c] nvarchar(max), [d] nvarchar(max), "
            + "[e] nvarchar(max), [f] nvarchar(max), [g] varbinary(max), [h] nchar(10))",
            plan.Statement);
        Assert.Equal(DataType.NVarChar, plan.Columns[0].Type.Type);
        Assert.Equal(DataType.BigVarBinary, plan.Columns[6].Type.Type);

        var options = new BulkOptions
        {
            Columns = ["H", "id"],
            KeepIdentity = true,
            KeepNulls = true,
            TableLock = true,
            RowsPerBatch = 10,
            Order = [("a]b", true)],
        };
        Assert.Equal(
            "INSERT BULK t ([h] nchar(10), [id] int) WITH (KEEP_NULLS, TABLOCK, ROWS_PER_BATCH = 10, ORDER([a]]b] DESC))",
            BulkPlan.Create("t", metadata, options).Statement);
        Assert.Throws<ArgumentException>(() => BulkPlan.Create("t", metadata, new BulkOptions { Columns = ["id"] }));
        Assert.Throws<ArgumentException>(() => BulkPlan.Create("t", metadata, new BulkOptions { Columns = ["nope"] }));

        // What is sent is the ciphertext, declared with the type the server gave: SQL Server takes no other.
        var secret = Column("secret", "varbinary(81)") with
        {
            Flags = ColumnFlags.Encrypted,
            Crypto = new CryptoMetadata(
                TypeInfo.FromSqlType("int")!,
                new CipherAlgorithm(CipherAlgorithm.AeadAes256CbcHmacSha256, ColumnEncryptionType.Randomized),
                NormalizationVersion: 1),
        };
        var encrypted = BulkPlan.Create("t", [.. metadata, secret], new BulkOptions { Columns = ["secret"] });
        Assert.Equal("INSERT BULK t ([secret] varbinary(81))", encrypted.Statement);
        Assert.Equal("int", Assert.Single(encrypted.Columns).Crypto!.BaseType.SqlTypeName());

        static ColumnMetadata Column(string name, string type) => new(name, TypeInfo.FromSqlType(type)!);
    }

    internal static byte[] Encode(params Token[] tokens)
    {
        var writer = new WireWriter();
        foreach (var token in tokens)
        {
            switch (token)
            {
                case LoginAckToken t:
                    t.Encode(writer);
                    break;
                case EnvChangeToken t:
                    t.Encode(writer);
                    break;
                case MessageToken t:
                    t.Encode(writer);
                    break;
                case DoneToken t:
                    t.Encode(writer);
                    break;
                case SspiToken t:
                    t.Encode(writer);
                    break;
                case FedAuthInfoToken t:
                    t.Encode(writer);
                    break;
                case FeatureExtAckToken t:
                    t.Encode(writer);
                    break;
                default:
                    throw new ArgumentException(token.GetType().Name);
            }
        }

        return writer.ToArray();
    }

    /// <summary>Runs the connector up to the step after PRELOGIN and TLS, with a server that agrees to everything.</summary>
    private static ConnectorStep UpToLogin(ClientConnector connector, bool mars = false)
    {
        var step = connector.Step();
        if (step is ConnectorStep.TlsHandshake)
        {
            connector.TlsEstablished();
            step = connector.Step();
        }

        var hello = PreLogin.Decode(Assert.IsType<ConnectorStep.Send>(step).Payload);
        Assert.IsType<ConnectorStep.Receive>(connector.Step());
        step = connector.Step(new PreLogin { Encryption = hello.Encryption, Mars = mars }.Encode());
        if (step is ConnectorStep.TlsHandshake)
        {
            connector.TlsEstablished();
            step = connector.Step();
        }

        return step;
    }

    private static byte[] Response(uint? packetSize)
    {
        var ack = new LoginAckToken(TdsVersion.V7_4, "Microsoft SQL Server", 16, 0, 1000);
        var done = new DoneToken(DoneKind.Statement);
        return packetSize is { } size ? Encode(ack, new EnvChangeToken.PacketSize(size, 4096), done) : Encode(ack, done);
    }
}
