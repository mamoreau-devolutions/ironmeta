using System.Buffers;
using System.Net;
using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>The framing, and sessions between the two sides without a network.</summary>
public class SessionTests
{
    private const string Password = "Sample-Passw0rd";
    private const string Via = "net.tcp://SampleServer/SampleApp/";

    /// <summary>The preamble of MC-NMF 4.1.1, then the request to protect the stream.</summary>
    [Fact]
    public void Preamble()
    {
        byte[] expected =
            [0, 1, 0, 1, 2, 2, 0x21, .. "net.tcp://SampleServer/SampleApp/"u8, 3, 8, 9, 21, .. "application/negotiate"u8];
        Assert.Equal(expected, MessageFraming.Preamble(Via));
        Assert.Throws<ArgumentException>(() => MessageFraming.Preamble(""));
    }

    [Fact]
    public void ReadsRecordsAndWaitsForTheRest()
    {
        foreach (var type in Enum.GetValues<FramingRecordType>())
        {
            var payload = type switch
            {
                FramingRecordType.Version => new byte[2],
                FramingRecordType.Mode or FramingRecordType.KnownEncoding => [8],
                FramingRecordType.Via or FramingRecordType.ExtensibleEncoding or FramingRecordType.SizedEnvelope
                    or FramingRecordType.Fault or FramingRecordType.UpgradeRequest => new byte[300],
                _ => [],
            };
            var writer = new ArrayBufferWriter<byte>();
            MessageFraming.Write(writer, type, payload);
            var bytes = writer.WrittenSpan;
            for (var end = 0; end < bytes.Length; end++)
            {
                Assert.False(MessageFraming.TryRead(bytes[..end], 1000, out _, out _));
            }

            Assert.True(MessageFraming.TryRead([.. bytes, 0xFF], 1000, out var record, out var length));
            Assert.Equal((type, bytes.Length), (record.Type, length));
            Assert.Equal(payload, record.Payload.ToArray());
        }
    }

    [Theory]
    [InlineData("05010000")] // An unsized envelope.
    [InlineData("0D")] // An unknown record.
    [InlineData("0200")] // An empty URI.
    [InlineData("028110")] // A URI of 2049 bytes.
    [InlineData("0600")] // An empty envelope.
    [InlineData("06E907")] // An envelope of 1001 bytes.
    [InlineData("06FFFFFFFF0F")] // More than 31 bits.
    [InlineData("0680808080 8001")] // More than five bytes.
    public void RefusesRecordsThatAreNotValid(string bytes) => Assert.Throws<WireFormatException>(() =>
        MessageFraming.TryRead(
            Convert.FromHexString(bytes.Replace(" ", "", StringComparison.Ordinal)), 1000, out _, out _));

    [Fact]
    public void HandshakesAndData()
    {
        Assert.Equal([0x15, 1, 0, 0, 8, 0, 0, 0, 0, 0x80, 0x09, 0x03, 0x0C], NegotiateFraming.Error(0x8009_030C));
        var writer = new ArrayBufferWriter<byte>();
        NegotiateFraming.WriteHandshake(writer, HandshakeType.InProgress, [1, 2]);
        Assert.Equal([0x16, 1, 0, 0, 2, 1, 2], writer.WrittenSpan.ToArray());
        Assert.False(NegotiateFraming.TryReadHandshake(writer.WrittenSpan[..6], out _, out _, out _));
        Assert.True(NegotiateFraming.TryReadHandshake(writer.WrittenSpan, out var type, out var payload, out var length));
        Assert.Equal((HandshakeType.InProgress, 7), (type, length));
        Assert.Equal([1, 2], payload.ToArray());
        foreach (var wrong in new byte[][] { [0x17], [0x16, 1, 0, 0, 0] })
        {
            Assert.Throws<WireFormatException>(() => NegotiateFraming.TryReadHandshake(wrong, out _, out _, out _));
        }

        Assert.Throws<ArgumentException>(
            () => NegotiateFraming.WriteHandshake(new ArrayBufferWriter<byte>(), HandshakeType.InProgress, []));
        writer = new();
        NegotiateFraming.WriteData(writer, new byte[0x0102]);
        Assert.Equal([2, 1, 0, 0], writer.WrittenSpan[..4].ToArray());
        Assert.False(NegotiateFraming.TryReadData(writer.WrittenSpan[..^1], out _, out _));
        Assert.True(NegotiateFraming.TryReadData(writer.WrittenSpan, out var data, out length));
        Assert.Equal((0x0102, 0x0106), (data.Length, length));
        Assert.Throws<WireFormatException>(() => NegotiateFraming.TryReadData([0x31, 0xFC, 0, 0], out _, out _));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => NegotiateFraming.WriteData(new ArrayBufferWriter<byte>(), new byte[NegotiateFraming.MaxData + 1]));
    }

    [Theory]
    [InlineData(1, SecurityPackage.Ntlm)]
    [InlineData(7, SecurityPackage.Negotiate)]
    [InlineData(int.MaxValue, SecurityPackage.Negotiate)]
    public async Task OpensAndExchangesMessages(int step, SecurityPackage package)
    {
        using var client = Client(package);
        using var server = Server();
        var (near, far) = await OpenAsync(client, server, step);
        using (near)
        using (far)
        {
            Assert.Equal(Via, server.Via);
            Assert.Equal("alice", server.Client?.Account, ignoreCase: true);
            for (var i = 0; i < 2; i++)
            {
                var request = AdwsProtocol.Get(Via, $"urn:uuid:{i}", 389, "", ["cn"], []);
                far.Receive(near.Message(request.ToElement()));
                Assert.True(far.TryRead(out var incoming));
                Assert.Equal($"urn:uuid:{i}", SoapMessage.FromElement(incoming.Message!).MessageId);
                Assert.False(far.TryRead(out _));
            }

            // More than one frame holds.
            var large = new XElement("large", new string('a', 3 * NegotiateFraming.MaxData));
            var bytes = far.Message(large);
            near.Receive(bytes.AsSpan(0, bytes.Length / 2));
            Assert.False(near.TryRead(out _));
            near.Receive(bytes.AsSpan(bytes.Length / 2));
            Assert.True(near.TryRead(out var read));
            Assert.Equal(large.Value, read.Message?.Value);

            near.Receive(far.Record(FramingRecordType.End));
            Assert.True(near.TryRead(out read));
            Assert.Equal((FramingRecordType.End, null), (read.Record.Type, read.Message));

            // Larger than the limit.
            far.Receive(near.Record(FramingRecordType.SizedEnvelope, new byte[AdwsChannel.DefaultMaxMessage + 1]));
            Assert.Throws<WireFormatException>(() => far.TryRead(out _));
        }
    }

    [Fact]
    public async Task RefusesWhatWasChanged()
    {
        using var client = Client();
        using var server = Server();
        var (near, far) = await OpenAsync(client, server, int.MaxValue);
        using (near)
        using (far)
        {
            var bytes = near.Record(FramingRecordType.End);
            bytes[^1] ^= 1;
            far.Receive(bytes);
            Assert.Throws<SecurityContextException>(() => far.TryRead(out _));
        }
    }

    [Fact]
    public async Task RefusesAWrongPassword()
    {
        using var client = Client(password: "another");
        using var server = Server();
        var error = await Assert.ThrowsAsync<SecurityContextException>(() => OpenAsync(client, server, int.MaxValue));
        client.Receive(AdwsServerOpening.Refusal(error));
        var refusal = await Assert.ThrowsAsync<AdwsLogonException>(async () => await client.AdvanceAsync());
        Assert.Equal(0x8009_030C, refusal.Status);
        await Assert.ThrowsAsync<InvalidOperationException>(async () => await client.AdvanceAsync());
    }

    /// <summary>The server refuses to protect the session, goes on without it, or ends the authentication too early.</summary>
    [Fact]
    public async Task StopsAtWhatIsNotExpected()
    {
        async Task<T> FailsAsync<T>(params byte[] bytes)
            where T : Exception
        {
            using var client = Client();
            await client.AdvanceAsync();
            client.Receive(bytes);
            return await Assert.ThrowsAsync<T>(async () =>
            {
                while (!(await client.AdvanceAsync()).NeedsMore)
                {
                }
            });
        }

        const string Uri = "http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound";
        var fault = new ArrayBufferWriter<byte>();
        MessageFraming.Write(fault, FramingRecordType.Fault, System.Text.Encoding.UTF8.GetBytes(Uri));
        Assert.Equal(Uri, (await FailsAsync<AdwsSessionException>(fault.WrittenSpan.ToArray())).Uri);
        await FailsAsync<WireFormatException>((byte)FramingRecordType.PreambleAck);
        await FailsAsync<WireFormatException>((byte)FramingRecordType.UpgradeResponse, 0x14, 1, 0, 0, 0);
    }

    private static AdwsClientOpening Client(
        SecurityPackage package = SecurityPackage.Ntlm,
        string password = Password) => new(Via, SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = new NetworkCredential("alice", password, "EXAMPLE"),
            TargetName = "host/dc.example.com",
        }));

    private static AdwsServerOpening Server() => new(Acceptor.Spnego(
        new ServerSecurityOptions { Accounts = [new NetworkCredential("alice", Password)] },
        SspiSecurityContextFactory.Instance));

    /// <summary>Opens the session, with each side given the bytes of the other one <paramref name="step"/> at a time.</summary>
    private static async Task<(AdwsChannel Client, AdwsChannel Server)> OpenAsync(
        AdwsClientOpening client,
        AdwsServerOpening server,
        int step)
    {
        AdwsOpening[] ends = [client, server];
        var channels = new AdwsChannel?[2];
        List<byte>[] sent = [[], []];
        while (channels.Contains(null))
        {
            var isStuck = true;
            for (var i = 0; i < 2; i++)
            {
                if (channels[i] is not null)
                {
                    continue;
                }

                var next = await ends[i].AdvanceAsync();
                channels[i] = next.Channel;
                sent[i].AddRange(next.ToSend);
                isStuck &= next.NeedsMore;
                if (next.NeedsMore)
                {
                    var other = sent[1 - i];
                    var count = Math.Min(step, other.Count);
                    ends[i].Receive([.. other.Take(count)]);
                    other.RemoveRange(0, count);
                    isStuck &= count == 0;
                }
            }

            Assert.False(isStuck, "the session does not open");
        }

        return (channels[0]!, channels[1]!);
    }
}
