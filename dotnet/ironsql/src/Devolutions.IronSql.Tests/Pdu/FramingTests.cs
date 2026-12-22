using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public class FramingTests
{
    /// <summary>The example of [MS-TDS] 4.1.</summary>
    private static readonly byte[] PreLoginExample =
    [
        0x00, 0x00, 0x1A, 0x00, 0x06, 0x01, 0x00, 0x20, 0x00, 0x01, 0x02, 0x00, 0x21, 0x00, 0x01, 0x03, 0x00, 0x22,
        0x00, 0x04, 0x04, 0x00, 0x26, 0x00, 0x01, 0xFF, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0xB8, 0x0D,
        0x00, 0x00, 0x01,
    ];

    [Fact]
    public void BVarCharRoundTrips()
    {
        var writer = new WireWriter();
        writer.WriteBVarChar("héllo", "test");
        Assert.Equal(5, writer.WrittenSpan[0]);
        var reader = new TdsReader(writer.WrittenSpan);
        Assert.Equal("héllo", reader.ReadBVarChar());
    }

    [Fact]
    public void MessagesAreSplitIntoPackets()
    {
        var writer = new WireWriter();
        byte id = 1;
        Packet.WriteMessage(writer, PacketType.SqlBatch, new byte[1000], 512, PacketStatus.ResetConnection, ref id);
        var bytes = writer.WrittenSpan;

        // 504 and 496 bytes of payload.
        Assert.Equal(1000 + 16, bytes.Length);
        Assert.Equal(
            new PacketHeader(PacketType.SqlBatch, PacketStatus.ResetConnection, 512, 1),
            PacketHeader.Decode(bytes));
        Assert.Equal(
            new PacketHeader(PacketType.SqlBatch, PacketStatus.EndOfMessage, 504, 2),
            PacketHeader.Decode(bytes[512..]));
        Assert.Equal(3, id);
    }

    [Fact]
    public void PacketIdsWrap()
    {
        var writer = new WireWriter();
        byte id = 255;
        Packet.WriteMessage(writer, PacketType.SqlBatch, new byte[1000], 512, PacketStatus.None, ref id);
        Assert.Equal(1, id);
    }

    [Fact]
    public void AnEmptyMessageIsOnePacket()
    {
        var writer = new WireWriter();
        byte id = 0;
        Packet.WriteMessage(writer, PacketType.Attention, [], 4096, PacketStatus.None, ref id);
        Assert.Equal([6, 1, 0, 8, 0, 0, 0, 0], writer.ToArray());
    }

    /// <summary>A packet, with its SMP header under MARS, fits in a TLS record: 16,384 bytes.</summary>
    [Fact]
    public void EncryptedPacketsFitInATlsRecord()
    {
        Assert.Equal(32_767, Packet.MaxSizeFor(encrypted: false, mars: false));
        Assert.Equal(32_767, Packet.MaxSizeFor(encrypted: false, mars: true));
        Assert.Equal(16_383, Packet.MaxSizeFor(encrypted: true, mars: false));
        Assert.Equal(16_384, Packet.MaxSizeFor(encrypted: true, mars: true) + SmpHeader.Size);
    }

    [Fact]
    public void PacketHeadersAreChecked()
    {
        Assert.Throws<WireFormatException>(() => PacketHeader.Decode([5, 1, 0, 8, 0, 0, 0, 0]));
        Assert.Throws<WireFormatException>(() => PacketHeader.Decode([4, 1, 0, 7, 0, 0, 0, 0]));
        Assert.Throws<IncompleteDataException>(() => PacketHeader.Decode([4, 1, 0]));
    }

    [Fact]
    public void PreLoginDecodesTheExample()
    {
        var preLogin = PreLogin.Decode(PreLoginExample);
        Assert.Equal(9, preLogin.Version.Major);
        Assert.Equal(PreLoginEncryption.On, preLogin.Encryption);
        Assert.Equal([0], preLogin.Instance);
        Assert.Equal(0x0DB8u, preLogin.ThreadId);
        Assert.True(preLogin.Mars);
    }

    [Fact]
    public void PreLoginEncodesTheExample()
    {
        var preLogin = new PreLogin
        {
            Version = new PreLoginVersion(9, 0, 0),
            Encryption = PreLoginEncryption.On,
            Instance = [0],
            ThreadId = 0x0DB8,
            Mars = true,
        };
        Assert.Equal(PreLoginExample, preLogin.Encode());
    }

    /// <summary>Offsets and lengths have 16 bits: data beyond them would mean something else.</summary>
    [Fact]
    public void OversizedPreLoginOptionsAreRefused()
    {
        static byte[] WithInstance(int length) =>
            new PreLogin { Instance = Encoding.ASCII.GetBytes(new string('a', length)) }.Encode();

        WithInstance(60_000);

        // The instance fits, but the options after it start past 65,535.
        Assert.Throws<EncodeException>(() => WithInstance(65_530));
        Assert.Throws<EncodeException>(() => WithInstance(70_000));
    }

    [Fact]
    public void MalformedPreLoginsAreRefused()
    {
        Assert.Throws<WireFormatException>(() => PreLogin.Decode([0xFF]));
        Assert.Throws<WireFormatException>(() => PreLogin.Decode([0, 0, 6, 0, 6, 0xFF]));
        for (var length = 0; length < PreLoginExample.Length; length++)
        {
            Assert.ThrowsAny<WireFormatException>(() => PreLogin.Decode(PreLoginExample.AsSpan(0, length)));
        }
    }

    [Fact]
    public void SmpDataPacket()
    {
        // As SQL Server sends it: session 1, SEQNUM 1, WNDW 5, 47 bytes of data.
        byte[] bytes = [0x53, 0x08, 1, 0, 0x3F, 0, 0, 0, 1, 0, 0, 0, 5, 0, 0, 0];
        var header = SmpHeader.Decode(bytes);
        Assert.Equal(new SmpHeader(SmpKind.Data, 1, 63, 1, 5), header);
        Assert.Equal(47, header.DataLength);
        var writer = new WireWriter();
        header.Encode(writer);
        Assert.Equal(bytes, writer.ToArray());
    }

    [Fact]
    public void BadSmpHeadersAreRefused()
    {
        // ACK and FIN together; a SYN with data; not SMP.
        Assert.Throws<WireFormatException>(() => SmpHeader.Decode([0x53, 6, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]));
        Assert.Throws<WireFormatException>(() => SmpHeader.Decode([0x53, 1, 0, 0, 17, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]));
        Assert.Throws<WireFormatException>(() => SmpHeader.Decode([0x04, 1, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0]));
        Assert.Throws<IncompleteDataException>(() => SmpHeader.Decode([0x53, 8, 0, 0]));
    }
}
