using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Xunit;

namespace Devolutions.IronSql.Tests.Server;

public class MarsServerTests
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(20);

    [Theory]
    [InlineData(EncryptionMode.On)]
    [InlineData(EncryptionMode.Strict)]
    [InlineData(EncryptionMode.Off)]
    public async Task SessionsAreInterleaved(EncryptionMode encryption)
    {
        await using var server = Start(new DelegateHandler((session, query) => query.Sql switch
        {
            "BEGIN" => [session.BeginTransaction()],
            "BIG" => [Reply.Scalar("x", new string('x', 500_000))],
            _ => [Reply.Scalar("tx", (long)(session.TransactionDescriptor ?? 0))],
        }));
        using var client = await ConnectAsync(server, encryption);
        var first = SmpSession.Open(0, out var syn);
        await client.SendSmpAsync(syn);
        var second = SmpSession.Open(1, out syn);
        await client.SendSmpAsync(syn);

        // The first session stops reading in the middle of its response: the second goes on.
        await SendAsync(client, first, "BIG");
        var packets = new List<byte[]>();
        for (var i = 0; i < 4; i++)
        {
            var (header, data) = await client.ReadSmpAsync().WaitAsync(Timeout);
            Assert.Equal((SmpKind.Data, first.Id), (header.Kind, header.Session));
            Assert.Equal(SmpEvent.Data, first.Receive(header));
            packets.Add(data);
        }

        await SendAsync(client, second, "BEGIN");
        var transaction = Assert.IsType<EnvChangeToken.Transaction>((await ReceiveAsync(client, second))[0]).Descriptor;

        // The sessions share the transaction.
        await SendAsync(client, second, "TX", transaction);
        Assert.Equal((long)transaction, ((RowToken)(await ReceiveAsync(client, second))[1]).Values[0].AsBigInt());

        // The first one reads again.
        for (var i = 0; i < 4; i++)
        {
            if (first.Consumed() is { } ack)
            {
                await client.SendSmpAsync(ack);
            }
        }

        var tokens = await ReceiveAsync(client, first, packets);
        Assert.Equal(500_000, ((RowToken)tokens[1]).Values[0].AsString().Length);

        // A session that ends does not end the others.
        await client.SendSmpAsync(first.Close()!.Value);
        Assert.Equal(SmpKind.Fin, (await client.ReadSmpAsync().WaitAsync(Timeout)).Header.Kind);
        await SendAsync(client, second, "TX", transaction);
        Assert.Equal(DoneStatus.Count, ((DoneToken)(await ReceiveAsync(client, second))[^1]).Status);
    }

    [Fact]
    public async Task ManyRequestsOnOneSession()
    {
        await using var server = Start(new DelegateHandler((_, query) => [Reply.Scalar("n", query.Sql.Length)]));
        using var client = await ConnectAsync(server, EncryptionMode.On);
        var session = SmpSession.Open(3, out var syn);
        await client.SendSmpAsync(syn);
        for (var i = 1; i <= 50; i++)
        {
            await SendAsync(client, session, new string('x', i));
            Assert.Equal(i, ((RowToken)(await ReceiveAsync(client, session))[1]).Values[0].AsInt());
        }
    }

    /// <summary>
    /// A client that opens and closes sessions does not pile them up for as long as its connection lasts.
    /// </summary>
    [Fact]
    public async Task ClosedSessionsLeaveNothingBehind()
    {
        var (serverStream, clientStream) = MemoryListener.CreatePair();
        await using var _ = clientStream;
        using var transport = new ServerTransport(serverStream, new SqlServerOptions());
        var mars = new MarsServer(transport, exception => Assert.Fail(exception.ToString()));
        var serving = mars.RunAsync(
            async (packets, cancellationToken) =>
                Assert.Equal(0, await packets.ReadAsync(new byte[1], cancellationToken)),
            default);
        for (ushort round = 0; round < 200; round++)
        {
            // The same number may be used again.
            var id = (ushort)(round / 2);
            var writer = new IronMeta.Core.WireWriter();
            var syn = new SmpHeader(SmpKind.Syn, id, SmpHeader.Size, 0, 4);
            syn.Encode(writer);
            (syn with { Kind = SmpKind.Fin }).Encode(writer);
            await clientStream.WriteAsync(writer.WrittenMemory);
            var fin = new byte[SmpHeader.Size];
            await clientStream.ReadExactlyAsync(fin).AsTask().WaitAsync(Timeout);
            var header = SmpHeader.Decode(fin);
            Assert.Equal((SmpKind.Fin, id), (header.Kind, header.Session));
        }

        Assert.InRange(mars.SessionCount, 0, 2);
        await clientStream.DisposeAsync();
        await serving.WaitAsync(Timeout);
    }

    /// <summary>A DATA header that announces 4 GiB is refused, without allocating them.</summary>
    [Fact]
    public async Task OversizedDataPacketIsRefused()
    {
        var (serverStream, clientStream) = MemoryListener.CreatePair();
        await using var _ = clientStream;
        using var transport = new ServerTransport(serverStream, new SqlServerOptions());
        var writer = new IronMeta.Core.WireWriter();
        new SmpHeader(SmpKind.Data, 0, 0, 1, 4).Encode(writer, [1, 2, 3]);
        new SmpHeader(SmpKind.Data, 0, uint.MaxValue, 1, 4).Encode(writer);
        await clientStream.WriteAsync(writer.WrittenMemory);
        Assert.Equal([1, 2, 3], (await MarsServer.ReadPacketAsync(transport, default))!.Value.Data);
        await Assert.ThrowsAsync<SqlProtocolException>(() => MarsServer.ReadPacketAsync(transport, default).AsTask());
    }

    public static TheoryData<string, SmpHeader[]> Violations() => new()
    {
        { "unknown session", [new(SmpKind.Ack, 9, SmpHeader.Size, 0, 4)] },
        { "second SYN", [new(SmpKind.Syn, 1, SmpHeader.Size, 0, 4), new(SmpKind.Syn, 1, SmpHeader.Size, 0, 4)] },
        {
            "window that shrinks",
            [new(SmpKind.Syn, 1, SmpHeader.Size, 0, 4), new(SmpKind.Ack, 1, SmpHeader.Size, 0, 3)]
        },
        { "sequence", [new(SmpKind.Syn, 1, SmpHeader.Size, 0, 4), new(SmpKind.Data, 1, SmpHeader.Size, 2, 4)] },
    };

    [Theory]
    [MemberData(nameof(Violations))]
    public async Task ViolationsEndTheConnection(string name, SmpHeader[] headers)
    {
        Exception? error = null;
        var reported = new SemaphoreSlim(0);
        await using var server = Start(
            new DelegateHandler((_, _) => []),
            exception =>
            {
                error = exception;
                reported.Release();
            });
        using var client = await ConnectAsync(server, EncryptionMode.On);
        foreach (var header in headers)
        {
            await client.SendSmpAsync(header);
        }

        await Assert.ThrowsAnyAsync<IOException>(() => client.ReadSmpAsync().WaitAsync(Timeout));
        Assert.True(await reported.WaitAsync(Timeout), name);
        Assert.IsType<SqlProtocolException>(error);
    }

    private static TestServer Start(SqlHandler handler, Action<Exception>? onError = null) =>
        SqlServerTests.Start(handler, new SqlServerOptions
        {
            Acceptor = new AcceptorOptions { Mars = true },
            OnConnectionError = onError,
        });

    private static async Task<TestTdsClient> ConnectAsync(TestServer server, EncryptionMode encryption)
    {
        var client = await TestTdsClient.ConnectAsync(
            server,
            TestTdsClient.Config(encryption) with { Mars = true, PacketSize = 32_767 });
        Assert.True(client.Result.Mars);
        Assert.Equal(encryption == EncryptionMode.Off ? 32_767 : 16_368, client.PacketSize);
        return client;
    }

    private static Task SendAsync(TestTdsClient client, SmpSession session, string sql, ulong transaction = 0)
    {
        var writer = new IronMeta.Core.WireWriter();
        byte id = 1;
        var batch = new SqlBatch(new AllHeaders(transaction), sql).Encode();
        Packet.WriteMessage(writer, PacketType.SqlBatch, batch, client.PacketSize, PacketStatus.None, ref id);
        Assert.True(writer.Length <= client.PacketSize);
        return client.SendSmpAsync(session.Data(writer.Length), writer.ToArray());
    }

    /// <summary>Reads a response, from <paramref name="packets"/> on, and acknowledges its packets.</summary>
    private static async Task<List<Token>> ReceiveAsync(
        TestTdsClient client,
        SmpSession session,
        List<byte[]>? packets = null)
    {
        packets ??= [];
        while (packets.Count == 0 || !PacketHeader.Decode(packets[^1]).IsEndOfMessage)
        {
            var (header, data) = await client.ReadSmpAsync().WaitAsync(Timeout);
            if (session.Receive(header) == SmpEvent.Data)
            {
                Assert.Equal(PacketHeader.Decode(data).Length, data.Length);
                packets.Add(data);
                if (session.Consumed() is { } ack)
                {
                    await client.SendSmpAsync(ack);
                }
            }
        }

        return TestTdsClient.Decode(packets.SelectMany(packet => packet[PacketHeader.Size..]).ToArray());
    }
}
