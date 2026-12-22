using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

public class BerTests
{
    private static byte[] Encode(Action<BerWriter> write)
    {
        var writer = new BerWriter();
        write(writer);
        return writer.ToArray();
    }

    /// <summary>Whether running <paramref name="read"/> over a stream's bytes would wait for more of them.</summary>
    private static bool IsIncomplete(byte[] bytes, ReadAction read) =>
        Assert.Throws<LdapFormatException>(() =>
        {
            var reader = new BerReader(bytes, isPartial: true);
            read(ref reader);
        }).IsIncomplete;

    private delegate void ReadAction(ref BerReader reader);

    [Fact]
    public void Tags()
    {
        (BerTag Tag, byte[] Bytes)[] cases =
        [
            (BerTag.Sequence, [0x30]),
            (BerTag.Application(0, true), [0x60]),
            (BerTag.Application(10, false), [0x4A]),
            (BerTag.Application(23, true), [0x77]),
            (BerTag.Context(3, false), [0x83]),
            (BerTag.Context(31, false), [0x9F, 0x1F]),
            (BerTag.Context(201, true), [0xBF, 0x81, 0x49]),
            (BerTag.Context(uint.MaxValue, false), [0x9F, 0x8F, 0xFF, 0xFF, 0xFF, 0x7F]),
        ];
        foreach (var (tag, bytes) in cases)
        {
            Assert.Equal(bytes, Encode(w => w.WriteTag(tag)));
            Assert.Equal(bytes.Length, tag.EncodedLength);
            var reader = new BerReader(bytes);
            Assert.True(reader.NextIs(tag));
            Assert.Equal(tag, reader.ReadTag());
            Assert.True(reader.IsEmpty);
        }

        Assert.False(IsIncomplete([0x9F, 0x80, 0x01], (ref r) => r.ReadTag()));
        Assert.True(IsIncomplete([0x9F, 0x81], (ref r) => r.ReadTag()));
        Assert.False(IsIncomplete([0x9F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F], (ref r) => r.ReadTag()));

        // X.690 8.1.2.4: the high-tag form is for numbers from 31 on; 9F 03 is a second spelling of [3].
        Assert.False(IsIncomplete([0x9F, 0x03], (ref r) => r.ReadTag()));
        Assert.False(IsIncomplete([0xBF, 0x1E], (ref r) => r.ReadTag()));
        Assert.False(new BerReader([0x9F, 0x03]).NextIs(BerTag.Context(3, false)));
    }

    [Fact]
    public void Lengths()
    {
        (int Length, byte[] Bytes)[] cases =
        [
            (0, [0x00]),
            (127, [0x7F]),
            (128, [0x81, 0x80]),
            (255, [0x81, 0xFF]),
            (256, [0x82, 0x01, 0x00]),
            (0x0123_4567, [0x84, 0x01, 0x23, 0x45, 0x67]),
        ];
        foreach (var (length, bytes) in cases)
        {
            Assert.Equal(bytes, Encode(w => w.WriteLength(length)));
            Assert.Equal(length, new BerReader(bytes).ReadLength());
        }

        // The non-minimal long form, as Active Directory sends it, and as long as it can be.
        Assert.Equal(5, new BerReader([0x84, 0, 0, 0, 5]).ReadLength());
        Assert.Equal(5, new BerReader([0x8A, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5]).ReadLength());

        // The indefinite form, the reserved octet, a length over 63 bits.
        Assert.False(IsIncomplete([0x80], (ref r) => r.ReadLength()));
        Assert.False(IsIncomplete([0xFF], (ref r) => r.ReadLength()));
        Assert.False(IsIncomplete([0x88, 0xFF, 0, 0, 0, 0, 0, 0, 0], (ref r) => r.ReadLength()));
        Assert.True(IsIncomplete([0x82, 0x01], (ref r) => r.ReadLength()));
    }

    [Fact]
    public void Integers()
    {
        (long Value, byte[] Contents)[] cases =
        [
            (0, [0x00]),
            (1, [0x01]),
            (127, [0x7F]),
            (128, [0x00, 0x80]),
            (256, [0x01, 0x00]),
            (-1, [0xFF]),
            (-128, [0x80]),
            (-129, [0xFF, 0x7F]),
            (2_147_483_647, [0x7F, 0xFF, 0xFF, 0xFF]),
            (long.MaxValue, [0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
            (long.MinValue, [0x80, 0, 0, 0, 0, 0, 0, 0]),
        ];
        foreach (var (value, contents) in cases)
        {
            var bytes = Encode(w => w.WriteInteger(BerTag.Integer, value));
            Assert.Equal([0x02, (byte)contents.Length, .. contents], bytes);
            Assert.Equal(value, new BerReader(bytes).ReadInteger(BerTag.Integer));
        }

        // Redundant leading octets are tolerated, as long as the value fits.
        Assert.Equal(5, BerReader.DecodeInteger([0x00, 0x00, 0x05]));
        Assert.Equal(-128, BerReader.DecodeInteger([0xFF, 0xFF, 0x80]));
        Assert.Equal(128, BerReader.DecodeInteger([0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80]));
        Assert.Throws<LdapFormatException>(() => BerReader.DecodeInteger([]));
        Assert.Throws<LdapFormatException>(() => BerReader.DecodeInteger([0x01, 0, 0, 0, 0, 0, 0, 0, 0]));
        Assert.Throws<LdapFormatException>(
            () => new BerReader([0x02, 0x01, 0xFF]).ReadUInt32(BerTag.Integer, "field"));
    }

    [Fact]
    public void Primitives()
    {
        var bytes = Encode(w =>
        {
            w.WriteBoolean(BerTag.Boolean, true);
            w.WriteBoolean(BerTag.Context(4, false), false);
            w.WriteString(BerTag.OctetString, "cn");
            w.WriteNull(BerTag.Null);
        });
        Assert.Equal([0x01, 0x01, 0xFF, 0x84, 0x01, 0x00, 0x04, 0x02, (byte)'c', (byte)'n', 0x05, 0x00], bytes);
        var reader = new BerReader(bytes);
        Assert.True(reader.ReadBoolean(BerTag.Boolean));
        Assert.False(reader.ReadBoolean(BerTag.Context(4, false)));
        Assert.Equal("cn", reader.ReadString(BerTag.OctetString));
        reader.ReadNull(BerTag.Null);
        Assert.True(reader.IsEmpty);

        // Any non-zero octet is true.
        Assert.True(new BerReader([0x01, 0x01, 0x01]).ReadBoolean(BerTag.Boolean));
        Assert.Throws<LdapFormatException>(
            () => new BerReader([0x01, 0x02, 0x01, 0x01]).ReadBoolean(BerTag.Boolean));
        Assert.Throws<LdapFormatException>(() => new BerReader([0x05, 0x01, 0x00]).ReadNull(BerTag.Null));
        Assert.Throws<LdapFormatException>(() => new BerReader([0x04, 0x01, 0xFF]).ReadString(BerTag.OctetString));

        // Not the constructed form of a string (RFC 4511 5.1).
        Assert.Throws<LdapFormatException>(
            () => new BerReader([0x24, 0x03, 0x04, 0x01, 0x61]).ReadString(BerTag.OctetString));
    }

    [Fact]
    public void Constructed()
    {
        var small = Encode(w =>
        {
            using var sequence = w.WriteConstructed(BerTag.Sequence);
            w.WriteInteger(BerTag.Integer, 5);
        });
        Assert.Equal([0x30, 0x03, 0x02, 0x01, 0x05], small);

        var payload = Enumerable.Range(0, 300).Select(i => (byte)i).ToArray();
        var large = Encode(w =>
        {
            using var outer = w.WriteConstructed(BerTag.Application(4, true));
            w.WriteOctetString(BerTag.OctetString, payload);
        });
        Assert.Equal([0x64, 0x82, 0x01, 0x30, 0x04, 0x82, 0x01], large[..7]);
        Assert.Equal(4 + 4 + 300, large.Length);
        Assert.True(BerReader.TryGetFrameLength(large, out var length));
        Assert.Equal(large.Length, length);

        var reader = new BerReader(large);
        var contents = reader.ReadElement(BerTag.Application(4, true));
        Assert.Equal(payload, contents.ReadOctetString(BerTag.OctetString).ToArray());
        Assert.True(contents.IsEmpty && reader.IsEmpty);
    }

    [Fact]
    public void ElementErrors()
    {
        byte[] bytes = [0x30, 0x03, 0x02, 0x01, 0x05];
        Assert.False(IsIncomplete(bytes, (ref r) => r.ReadElement(BerTag.Set)));
        Assert.True(IsIncomplete(bytes[..4], (ref r) => r.ReadElement(BerTag.Sequence)));
        Assert.False(new BerReader(bytes).TryReadElement(BerTag.Set, out _));
        Assert.False(new BerReader([]).TryReadElement(BerTag.Set, out _));

        Assert.False(BerReader.TryGetFrameLength([], out _));
        Assert.False(BerReader.TryGetFrameLength(bytes.AsSpan(0, 1), out _));
        Assert.True(BerReader.TryGetFrameLength(bytes.AsSpan(0, 2), out var length));
        Assert.Equal(5, length);
        Assert.False(BerReader.TryGetFrameLength([0x30, 0x84, 0, 1, 0], out _));
        Assert.True(BerReader.TryGetFrameLength([0x30, 0x84, 0, 1, 0, 0], out length));
        Assert.Equal(6 + 0x1_0000, length);
        Assert.True(BerReader.TryGetFrameLength([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF], out length));
        Assert.Equal(6 + 0xFFFF_FFFFL, length);
        Assert.Throws<LdapFormatException>(() => BerReader.TryGetFrameLength([0x30, 0x80], out _));
        Assert.Throws<LdapFormatException>(
            () => BerReader.TryGetFrameLength([0x30, 0x88, 0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF], out _));
        Assert.IsAssignableFrom<WireFormatException>(new LdapFormatException("shared with the other protocols"));
    }
}
