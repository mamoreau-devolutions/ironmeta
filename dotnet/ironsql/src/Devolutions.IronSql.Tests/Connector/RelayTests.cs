using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Connector;

public class RelayTests
{
    private static readonly ServerMessage No = new(50000, 1, 16, "no", "", "", 1);

    [Theory]
    [InlineData(PreLoginEncryption.NotSupported, PreLoginEncryption.NotSupported, NegotiatedEncryption.None)]
    [InlineData(PreLoginEncryption.NotSupported, PreLoginEncryption.Off, NegotiatedEncryption.None)]
    [InlineData(PreLoginEncryption.Off, PreLoginEncryption.NotSupported, NegotiatedEncryption.None)]
    [InlineData(PreLoginEncryption.Off, PreLoginEncryption.Off, NegotiatedEncryption.LoginOnly)]
    [InlineData(PreLoginEncryption.Off, PreLoginEncryption.Required, NegotiatedEncryption.Full)]
    [InlineData(PreLoginEncryption.On, PreLoginEncryption.Off, NegotiatedEncryption.Full)]
    [InlineData(PreLoginEncryption.On, PreLoginEncryption.NotSupported, null)]
    [InlineData(PreLoginEncryption.NotSupported, PreLoginEncryption.Required, null)]
    public void NegotiationTable(PreLoginEncryption client, PreLoginEncryption server, NegotiatedEncryption? expected) =>
        Assert.Equal(expected, Relay.Negotiate(client, server));

    [Fact]
    public void FramesByteByByte()
    {
        var seen = new List<string>();
        var relay = new Relay(new DelegateFilter((direction, _, content) =>
        {
            seen.Add($"{direction} {content.GetType().Name}");
            return new Verdict.Forward();
        }));
        var request = Hello(PacketType.PreLogin, PreLoginEncryption.NotSupported);
        Assert.Equal(request, ByteByByte(relay.FromClient, request, RelayAction.ToServer));
        var response = Hello(PacketType.TabularResult, PreLoginEncryption.NotSupported);
        Assert.Equal(response, ByteByByte(relay.FromServer, response, RelayAction.ToClient));
        Assert.Equal(["ClientToServer PreLogin", "ServerToClient PreLogin"], seen);

        // The login is accepted: from there, responses go through packet by packet.
        var login = new TdsMessage(
            PacketType.TabularResult,
            ClientConnectorTests.Encode(
                new LoginAckToken(TdsVersion.V7_4, "SQL", 16, 0, 0),
                new EnvChangeToken.PacketSize(8000, 4096),
                new DoneToken(DoneKind.Statement))).ToPackets(4096);
        Assert.Equal(login, Concat(relay.FromServer(login), RelayAction.ToClient));
        Assert.True(relay.IsLoggedIn);
        Assert.Equal(8000, relay.PacketSize);
        var rows = new TdsMessage(PacketType.TabularResult, new byte[1000]).ToPackets(512);
        Assert.Equal(rows[..512], Concat(relay.FromServer(rows.AsSpan(0, 600)), RelayAction.ToClient));
        Assert.Equal(rows[512..], Concat(relay.FromServer(rows.AsSpan(600)), RelayAction.ToClient));
        var batch = Batch(new string('x', 1000)).ToPackets(512);
        Assert.Equal(batch, ByteByByte(relay.FromClient, batch, RelayAction.ToServer));
        Assert.Equal(["ServerToClient Response", "ClientToServer Batch"], seen.Skip(2));

        static byte[] ByteByByte(ReceiveBytes receive, byte[] bytes, RelayAction action)
        {
            var sent = new List<byte>();
            for (var i = 0; i < bytes.Length; i++)
            {
                sent.AddRange(Concat(receive(bytes.AsSpan(i, 1)), action));
            }

            return [.. sent];
        }
    }

    /// <summary>
    /// An abandoned message goes through untouched, whatever the filter would do: rewritten, it would run.
    /// </summary>
    [Fact]
    public void AbandonedMessagesStayAbandoned()
    {
        var relay = LoggedIn(new DelegateFilter((_, message, content) => content is MessageContent.Batch
            ? new Verdict.Rewrite(message)
            : new Verdict.Forward()));
        var packets = Batch(new string('x', 400)).ToPackets(512);
        packets[513] |= (byte)PacketStatus.Ignore;
        Assert.Equal(packets, Concat(relay.FromClient(packets), RelayAction.ToServer));
    }

    /// <summary>
    /// IGNORE counts on the last packet only: on another, the server still runs the message, so it must not go around the
    /// filter.
    /// </summary>
    [Fact]
    public void AStrayIgnoreDoesNotBypassTheFilter()
    {
        var packets = Batch($"DROP TABLE t{new string(' ', 400)}", PacketStatus.Ignore).ToPackets(512);
        Assert.Equal((byte)PacketStatus.Ignore, packets[1]);
        var relay = DenyingDrops();
        Assert.Throws<SqlProtocolException>(() => relay.FromClient(packets));
    }

    /// <summary>
    /// The reset asked for by a request the server does not get is done with the next one it gets.
    /// </summary>
    [Fact]
    public void ADeniedRequestLeavesItsResetToTheNext()
    {
        var relay = DenyingDrops();
        var denied = relay.FromClient(Batch("DROP TABLE t", PacketStatus.ResetConnection).ToPackets(4096));
        Assert.Empty(Concat(denied, RelayAction.ToServer));
        var attention = new TdsMessage(PacketType.Attention, []).ToPackets(4096);
        Assert.Equal(attention, Concat(relay.FromClient(attention), RelayAction.ToServer));

        // Then once, and in place of a reset that keeps the transaction.
        Assert.Equal(Select(PacketStatus.ResetConnection), Send(PacketStatus.ResetConnectionSkipTran));
        Assert.Equal(Select(PacketStatus.None), Send(PacketStatus.None));

        byte[] Send(PacketStatus status) => Concat(relay.FromClient(Select(status)), RelayAction.ToServer);

        static byte[] Select(PacketStatus status) => Batch("SELECT 1", status).ToPackets(4096);
    }

    /// <summary>
    /// Before TDS 7.2, what looks like ALL_HEADERS is text that runs. A filter must not be told that it is anything else, nor
    /// before the server tells the version.
    /// </summary>
    [Fact]
    public void TextIsNotTakenForHeaders()
    {
        var contents = new List<MessageContent>();
        var filter = new DelegateFilter((_, message, content) =>
        {
            if (message.Type == PacketType.SqlBatch)
            {
                contents.Add(content);
            }

            return new Verdict.Forward();
        });
        var batch = Batch("SELECT 1").ToPackets(4096);
        LoggedIn(filter, TdsVersion.V7_1).FromClient(batch);
        PastPreLogin(filter).FromClient(batch);
        Assert.All(contents, content => Assert.IsType<MessageContent.Other>(content));
        LoggedIn(filter, TdsVersion.V7_2).FromClient(batch);
        Assert.IsType<MessageContent.Batch>(contents[^1]);
    }

    [Fact]
    public void ClearsMarsAndFollowsTls()
    {
        var relay = new Relay(new ForwardAll());

        // Asked for, the server would expect SMP packets.
        var output = Assert.Single(relay.FromClient(Hello(PacketType.PreLogin, PreLoginEncryption.On, mars: true)));
        Assert.False(PreLogin.Decode(output.Data.AsSpan(8)).Mars);
        output = Assert.Single(relay.FromServer(Hello(PacketType.TabularResult, PreLoginEncryption.Off, mars: true)));
        Assert.Equal(RelayAction.ToClient, output.Action);
        Assert.False(PreLogin.Decode(output.Data.AsSpan(8)).Mars);
        Assert.Equal(NegotiatedEncryption.Full, relay.Encryption);

        // The handshake inside PRELOGIN packets goes through, then TLS records make the traffic opaque.
        var handshake = new TdsMessage(PacketType.PreLogin, [0x16, 3, 3, 0, 1, 0]).ToPackets(4096);
        Assert.Equal(handshake, Concat(relay.FromClient(handshake), RelayAction.ToServer));
        byte[] record = [0x17, 3, 3, 0, 2, 0xAA, 0xBB];
        var outputs = relay.FromClient(record);
        Assert.Equal([RelayAction.ToServer, RelayAction.Opaque], outputs.Select(o => o.Action));
        Assert.Equal(record, outputs[0].Data);
        Assert.True(relay.IsOpaque);
        Assert.Equal([1, 2, 3], Concat(relay.FromServer([1, 2, 3]), RelayAction.ToClient));
    }

    /// <summary>
    /// With login-only encryption, LOGIN7 goes through in a TLS record and the rest stays visible.
    /// </summary>
    [Fact]
    public void LoginOnlyEncryptionStaysVisible()
    {
        var relay = new Relay(Drops(), new RelayOptions { AllowOpaque = false });
        relay.FromClient(Hello(PacketType.PreLogin, PreLoginEncryption.Off));
        relay.FromServer(Hello(PacketType.TabularResult, PreLoginEncryption.Off));
        byte[] record = [0x17, 3, 3, 0, 2, 0xAA, 0xBB];
        Assert.Equal(record, Concat(relay.FromClient(record), RelayAction.ToServer));
        relay.FromServer(new TdsMessage(
            PacketType.TabularResult,
            ClientConnectorTests.Encode(new LoginAckToken(TdsVersion.V7_4, "SQL", 16, 0, 0))).ToPackets(4096));
        Assert.True(relay.IsLoggedIn);

        // The version of the client is not known, and an old one gets other tokens.
        var old = new Relay(Drops());
        old.FromClient(Hello(PacketType.PreLogin, PreLoginEncryption.Off));
        old.FromServer(Hello(PacketType.TabularResult, PreLoginEncryption.Off));
        old.FromClient(record);
        old.FromServer(LoginAck(TdsVersion.V7_1));
        Assert.True(old.IsLoggedIn);
        Assert.Empty(Concat(relay.FromClient(Batch("DROP TABLE t").ToPackets(4096)), RelayAction.ToServer));
    }

    /// <summary>
    /// A post-quantum ClientHello takes more than one TCP segment: its first byte tells TDS 8.0, and every byte goes
    /// through, in order.
    /// </summary>
    [Theory]
    [InlineData(1)]
    [InlineData(100)]
    [InlineData(1460)]
    public void StrictClientsAreOpaqueAndCanBeRefused(int size)
    {
        byte[] hello = [0x16, 3, 1, 7, 0, .. Enumerable.Range(0, 0x700).Select(n => (byte)n)];
        var relay = new Relay(new ForwardAll());
        var outputs = relay.FromClient(hello.AsSpan(0, 1));
        Assert.Equal([RelayAction.Opaque, RelayAction.ToServer], outputs.Select(o => o.Action));
        var sent = new List<byte>(outputs[1].Data);
        for (var i = 1; i < hello.Length; i += size)
        {
            sent.AddRange(Concat(relay.FromClient(hello.AsSpan(i, Math.Min(size, hello.Length - i))), RelayAction.ToServer));
        }

        Assert.Equal(hello, sent);

        var strict = new Relay(new ForwardAll(), new RelayOptions { AllowOpaque = false });
        Assert.Throws<SqlProtocolException>(() => strict.FromClient(hello.AsSpan(0, 1)));
    }

    [Fact]
    public void DeniedRequestsAreAnsweredLocally()
    {
        var output = Assert.Single(DenyingDrops().FromClient(Batch("DROP TABLE t").ToPackets(4096)));
        Assert.Equal(RelayAction.ToClient, output.Action);
        var tokens = MessageContent.DecodeTokens(output.Data.AsSpan(8), TdsVersion.V7_4);
        Assert.Equal(new MessageToken(No, IsError: true), tokens[0]);
        Assert.True(Assert.IsType<DoneToken>(tokens[1]).HasError);

        // A denied login ends the connection.
        var relay = PastPreLogin(new DelegateFilter((_, _, content) => content is MessageContent.Login
            ? new Verdict.Deny(No)
            : new Verdict.Forward()));
        var outputs = relay.FromClient(new TdsMessage(PacketType.Login7, new Login7 { UserName = "sa" }.Encode()).ToPackets(4096));
        Assert.Equal([RelayAction.ToClient, RelayAction.Close], outputs.Select(o => o.Action));
        Assert.Empty(relay.FromClient(Batch("SELECT 1").ToPackets(4096)));
    }

    [Fact]
    public void MessagesAreBounded()
    {
        var relay = PastPreLogin(new ForwardAll(), new RelayOptions { MaxMessageLength = 1000 });
        Assert.Throws<SqlProtocolException>(() => relay.FromClient(Batch(new string('x', 1000)).ToPackets(512)));
    }

    /// <summary>Random bytes never fail otherwise than as a violation of the protocol.</summary>
    [Fact]
    public void HostileBytes()
    {
        var random = new Random(1);
        for (var round = 0; round < 2000; round++)
        {
            var relay = DenyingDrops();
            var bytes = Batch("SELECT 1").ToPackets(512);
            for (var i = 0; i < 4; i++)
            {
                bytes[random.Next(bytes.Length)] = (byte)random.Next(256);
            }

            try
            {
                relay.FromClient(bytes);
                relay.FromServer(bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    private delegate IReadOnlyList<RelayOutput> ReceiveBytes(ReadOnlySpan<byte> bytes);

    private static byte[] Concat(IEnumerable<RelayOutput> outputs, RelayAction action) =>
        outputs.Where(output => output.Action == action).SelectMany(output => output.Data).ToArray();

    private static byte[] Hello(PacketType type, PreLoginEncryption encryption, bool mars = false) =>
        new TdsMessage(type, new PreLogin { Encryption = encryption, Mars = mars }.Encode()).ToPackets(4096);

    private static TdsMessage Batch(string sql, PacketStatus status = PacketStatus.None) =>
        new(PacketType.SqlBatch, new SqlBatch(new AllHeaders(), sql).Encode(), status);

    private static DelegateFilter Drops() => new((_, _, content) =>
        content is MessageContent.Batch batch && batch.Value.Sql.Contains("DROP") ? new Verdict.Deny(No) : new Verdict.Forward());

    private static Relay DenyingDrops() => LoggedIn(Drops());

    private static Relay PastPreLogin(IMessageFilter filter, RelayOptions? options = null)
    {
        var relay = new Relay(filter, options);
        relay.FromClient(Hello(PacketType.PreLogin, PreLoginEncryption.NotSupported));
        relay.FromServer(Hello(PacketType.TabularResult, PreLoginEncryption.NotSupported));
        return relay;
    }

    private static Relay LoggedIn(IMessageFilter filter, TdsVersion? version = null)
    {
        var relay = PastPreLogin(filter);
        relay.FromServer(LoginAck(version ?? TdsVersion.V7_4));
        Assert.True(relay.IsLoggedIn);
        return relay;
    }

    /// <summary>With an INFO, whose line number is shorter before TDS 7.2.</summary>
    private static byte[] LoginAck(TdsVersion version)
    {
        byte[] line = version.Is72OrLater ? [1, 0, 0, 0] : [1, 0];
        byte[] info = [0, 0, 0, 0, 1, 0, 1, 0, (byte)'x', 0, 0, 0, .. line];
        return new TdsMessage(
            PacketType.TabularResult,
            [0xAB, (byte)info.Length, 0, .. info, .. ClientConnectorTests.Encode(new LoginAckToken(version, "SQL", 16, 0, 0))])
            .ToPackets(4096);
    }
}
