using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Server;

public class ServerAcceptorTests
{
    /// <summary>The packet size granted for what the client asked, by encryption and MARS state.</summary>
    [Theory]
    [InlineData(PreLoginEncryption.NotSupported, false, false, 32_767, 32_767, 32_767)]
    [InlineData(PreLoginEncryption.NotSupported, false, true, 32_767, 32_767, 32_767)]
    [InlineData(PreLoginEncryption.Off, false, false, 32_767, 32_767, 32_767)] // Requests are not encrypted.
    [InlineData(PreLoginEncryption.On, false, false, 32_767, 32_767, 16_383)]
    [InlineData(PreLoginEncryption.On, false, false, 32_767, 16_384, 16_383)]
    [InlineData(PreLoginEncryption.On, false, true, 32_767, 16_383, 16_368)]
    [InlineData(PreLoginEncryption.On, true, false, 32_767, 32_767, 16_383)]
    [InlineData(PreLoginEncryption.On, true, true, 32_767, 32_767, 16_368)]
    [InlineData(PreLoginEncryption.On, false, false, 8_000, 32_767, 8_000)]
    [InlineData(PreLoginEncryption.On, false, false, 32_767, 0, 4_096)]
    [InlineData(PreLoginEncryption.On, false, false, 32_767, 100, 512)]
    [InlineData(PreLoginEncryption.On, false, false, 32_767, uint.MaxValue, 16_383)]
    [InlineData(PreLoginEncryption.On, false, false, 100, 4_096, 512)] // A setting below the smallest packet size.
    public void PacketSizeFitsTheEncryption(
        PreLoginEncryption client,
        bool strict,
        bool mars,
        int max,
        uint requested,
        int granted)
    {
        var acceptor = new ServerAcceptor(new AcceptorOptions { Mars = true, MaxPacketSize = max }, strict);
        var info = Accept(
            acceptor,
            new Login7 { PacketSize = requested },
            new PreLogin { Encryption = client, Mars = mars },
            out _);
        Assert.Equal(granted, info.PacketSize);
        Assert.Equal(mars, info.Mars);
    }

    [Theory]
    [InlineData(ServerEncryption.NotSupported, PreLoginEncryption.On, PreLoginEncryption.NotSupported)]
    [InlineData(ServerEncryption.NotSupported, PreLoginEncryption.Required, PreLoginEncryption.NotSupported)]
    [InlineData(ServerEncryption.Required, PreLoginEncryption.NotSupported, PreLoginEncryption.Required)]
    public void ClientsThatCannotAgreeOnEncryptionAreTurnedAway(
        ServerEncryption server,
        PreLoginEncryption client,
        PreLoginEncryption expected)
    {
        var acceptor = new ServerAcceptor(new AcceptorOptions { Encryption = server });
        var answer = Assert.IsType<AcceptorStep.Send>(
            acceptor.Step(PacketType.PreLogin, new PreLogin { Encryption = client }.Encode()));
        Assert.Equal(expected, PreLogin.Decode(answer.Payload).Encryption);
        Assert.IsType<AcceptorStep.Close>(acceptor.Step());
        Assert.Throws<InvalidOperationException>(() => acceptor.Step());
    }

    [Theory]
    [InlineData(ServerEncryption.Off, PreLoginEncryption.Off, PreLoginEncryption.Off, NegotiatedEncryption.LoginOnly)]
    [InlineData(ServerEncryption.Off, PreLoginEncryption.On, PreLoginEncryption.On, NegotiatedEncryption.Full)]
    [InlineData(ServerEncryption.Off, PreLoginEncryption.Required, PreLoginEncryption.On, NegotiatedEncryption.Full)]
    [InlineData(ServerEncryption.Required, PreLoginEncryption.Off, PreLoginEncryption.Required,
        NegotiatedEncryption.Full)]
    [InlineData(ServerEncryption.NotSupported, PreLoginEncryption.Off, PreLoginEncryption.NotSupported,
        NegotiatedEncryption.None)]
    public void EncryptionIsNegotiated(
        ServerEncryption server,
        PreLoginEncryption client,
        PreLoginEncryption expected,
        NegotiatedEncryption negotiated)
    {
        var acceptor = new ServerAcceptor(new AcceptorOptions { Encryption = server });
        var info = Accept(acceptor, new Login7(), new PreLogin { Encryption = client }, out var steps);
        Assert.Equal(negotiated, info.Encryption);
        Assert.Equal(expected, PreLogin.Decode(((AcceptorStep.Send)steps[0]).Payload).Encryption);
        Assert.Equal(negotiated != NegotiatedEncryption.None, steps.Exists(step => step is AcceptorStep.TlsHandshake));
        Assert.Equal(
            negotiated == NegotiatedEncryption.LoginOnly,
            steps.Exists(step => step is AcceptorStep.DisableTls));
    }

    [Fact]
    public void InvalidRecoveryDataFailsTheLogin()
    {
        var valid = new SessionRecoveryFeature(new SessionRecoveryData(), new SessionRecoveryData()).Encode();
        foreach (var data in new byte[][] { [1, 2, 3], [.. valid, 0], [0xFF, 0xFF, 0xFF, 0xFF, 0] })
        {
            var acceptor = LogIn(new Login7 { Features = [FeatureExt.SessionRecovery(data)] });
            acceptor.Decide(new LoginDecision.Accept());
            var error = Assert.IsType<MessageToken>(Tokens(acceptor)[0]);
            Assert.True(error.IsError);
            Assert.Equal(18456, error.Message.Number);
            Assert.IsType<AcceptorStep.Close>(acceptor.Step());
        }
    }

    [Fact]
    public void RecoveredSessionStartsFromWhatChanged()
    {
        var recovery = new SessionRecoveryFeature(
            new SessionRecoveryData { Database = "first", Language = "Deutsch", States = [new(1, [1])] },
            new SessionRecoveryData { Database = "second" });
        var acceptor = LogIn(new Login7
        {
            Database = "ignored",
            Features = [FeatureExt.SessionRecovery(recovery.Encode())],
        });
        acceptor.Decide(new LoginDecision.Accept());
        var tokens = Tokens(acceptor);
        var info = Assert.IsType<AcceptorStep.Accepted>(acceptor.Step()).Info;
        Assert.Equal(("second", "Deutsch"), (info.Database, info.Language));
        var ack = Assert.Single(Assert.Single(tokens.OfType<FeatureExtAckToken>()).Features);
        Assert.Equal((FeatureId.SessionRecovery, "010101"), (ack.Id, Convert.ToHexString(ack.Data)));
    }

    [Fact]
    public void AccessTokenInTheLogin()
    {
        var token = Encoding.Unicode.GetBytes("a.b.c");
        var acceptor = LogIn(
            new Login7 { Features = [FeatureExt.FedAuthToken(true, token, new byte[32])] },
            out var request);
        Assert.Equal("a.b.c", Assert.IsType<LoginCredentials.AccessToken>(request.Credentials).Token);
        Assert.DoesNotContain("a.b.c", request.ToString());
        acceptor.Decide(new LoginDecision.Accept());
        var ack = Assert.Single(Assert.Single(Tokens(acceptor).OfType<FeatureExtAckToken>()).Features);
        Assert.Equal(FeatureId.FedAuth, ack.Id);
    }

    [Theory]
    [InlineData("")]
    [InlineData("06")]
    [InlineData("02FFFFFFFF")]
    [InlineData("0203000000410042")]
    public void MalformedFederatedAuthenticationIsRefused(string data)
    {
        var acceptor = AfterPreLogin();
        var login = new Login7 { Features = [new FeatureExt(FeatureId.FedAuth, Convert.FromHexString(data))] };
        Assert.ThrowsAny<WireFormatException>(() => acceptor.Step(PacketType.Login7, login.Encode()));
        Assert.Throws<InvalidOperationException>(() => acceptor.Step());
    }

    /// <summary>A client asks for a token where the server says: nowhere by default.</summary>
    [Fact]
    public void EntraLoginsNeedAnAuthority()
    {
        var acceptor = AfterPreLogin();
        var login = new Login7 { Features = [new FeatureExt(FeatureId.FedAuth, [0x02 << 1, 0x01])] };
        var answer = Assert.IsType<AcceptorStep.Send>(acceptor.Step(PacketType.Login7, login.Encode()));
        Assert.Equal(18456, Assert.IsType<MessageToken>(TestTdsClient.Decode(answer.Payload)[0]).Message.Number);
        Assert.IsType<AcceptorStep.Close>(acceptor.Step());
    }

    [Theory]
    [InlineData(true, "db")]
    [InlineData(false, null)]
    public void RouteHasADatabaseOnlyForTheClientsThatAskForIt(bool asks, string? database)
    {
        var acceptor = LogIn(new Login7 { Features = asks ? [FeatureExt.EnhancedRoutingSupport()] : [] });
        acceptor.Decide(new LoginDecision.Route(new EnvChangeToken.Routing("other", 1434, "db")));
        var tokens = Tokens(acceptor);
        Assert.IsType<LoginAckToken>(tokens[0]);
        Assert.Equal(new EnvChangeToken.Routing("other", 1434, database), tokens[1]);
        Assert.IsType<AcceptorStep.Close>(acceptor.Step());
    }

    [Fact]
    public void GrantedFeaturesReplaceTheOnesOfTheServer()
    {
        var acceptor = LogIn(new Login7 { Features = [FeatureExt.Utf8Support(), FeatureExt.ColumnEncryption(3)] });
        acceptor.Options = acceptor.Options with { FeatureAcks = [new(FeatureId.ColumnEncryption, [2])] };
        acceptor.Decide(new LoginDecision.Accept());
        var ack = Assert.Single(Assert.Single(Tokens(acceptor).OfType<FeatureExtAckToken>()).Features);
        Assert.Equal((FeatureId.ColumnEncryption, (byte)2), (ack.Id, ack.Data[0]));
        Assert.True(Assert.IsType<AcceptorStep.Accepted>(acceptor.Step()).Info.ColumnEncryption);
    }

    /// <summary>What the client sends makes the response too long: its fault, not a bug.</summary>
    [Fact]
    public void NameTooLongForTheResponseIsAProtocolError()
    {
        var acceptor = LogIn(new Login7 { Database = new string('d', 300) });
        Assert.Throws<SqlProtocolException>(() => acceptor.Decide(new LoginDecision.Accept()));
        acceptor = LogIn(new Login7());
        Assert.Throws<SqlProtocolException>(
            () => acceptor.Decide(new LoginDecision.Reject(18456, new string('u', 60_000))));
    }

    [Fact]
    public void UnexpectedMessagesAreRefused()
    {
        var acceptor = new ServerAcceptor(new AcceptorOptions());
        Assert.Throws<SqlProtocolException>(() => acceptor.Step(PacketType.Login7, new Login7().Encode()));
        acceptor = AfterPreLogin();
        Assert.Throws<SqlProtocolException>(() => acceptor.Step(PacketType.SqlBatch, []));
    }

    private static ServerAcceptor AfterPreLogin()
    {
        var acceptor = new ServerAcceptor(new AcceptorOptions());
        acceptor.Step(PacketType.PreLogin, new PreLogin { Encryption = PreLoginEncryption.NotSupported }.Encode());
        Assert.IsType<AcceptorStep.Receive>(acceptor.Step());
        return acceptor;
    }

    private static ServerAcceptor LogIn(Login7 login) => LogIn(login, out _);

    private static ServerAcceptor LogIn(Login7 login, out LoginRequest request)
    {
        var acceptor = AfterPreLogin();
        request = Assert.IsType<AcceptorStep.Authenticate>(acceptor.Step(PacketType.Login7, login.Encode())).Request;
        return acceptor;
    }

    private static List<Token> Tokens(ServerAcceptor acceptor) =>
        TestTdsClient.Decode(Assert.IsType<AcceptorStep.Send>(acceptor.Step()).Payload);

    private static LoginInfo Accept(
        ServerAcceptor acceptor,
        Login7 login,
        PreLogin preLogin,
        out List<AcceptorStep> steps)
    {
        steps = [];
        var step = acceptor.Step(PacketType.PreLogin, preLogin.Encode());
        while (true)
        {
            steps.Add(step);
            switch (step)
            {
                case AcceptorStep.Accepted accepted:
                    return accepted.Info;
                case AcceptorStep.Receive:
                    step = acceptor.Step(PacketType.Login7, login.Encode());
                    continue;
                case AcceptorStep.Authenticate:
                    acceptor.Decide(new LoginDecision.Accept());
                    break;
                case AcceptorStep.Close:
                    Assert.Fail("closed");
                    break;
            }

            step = acceptor.Step();
        }
    }
}
