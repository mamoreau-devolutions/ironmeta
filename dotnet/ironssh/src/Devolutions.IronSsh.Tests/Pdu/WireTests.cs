using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Pdu;

/// <summary>The data types of RFC 4251 section 5, with its examples.</summary>
public class WireTests
{
    public static TheoryData<string, string> MpintVectors => new()
    {
        { "", "00000000" },
        { "09a378f9b2e332a7", "00000008 09a378f9b2e332a7" },
        { "0080", "00000002 0080" },
        { "edcc", "00000002 edcc" },
        { "ff21524111", "00000005 ff21524111" },
    };

    [Theory]
    [MemberData(nameof(MpintVectors))]
    public void MpintExamples(string value, string wire)
    {
        var mpint = Mpint.FromTwosComplement(Hex.Bytes(value));
        var writer = new WireWriter();
        writer.WriteMpint(mpint);
        Assert.Equal(Hex.Bytes(wire), writer.ToArray());
        Assert.Equal(mpint, Read(Hex.Bytes(wire), static (ref WireReader r) => r.ReadMpint()));
    }

    [Fact]
    public void MpintNormalization()
    {
        Assert.Equal(Mpint.Zero, Mpint.FromUnsigned([0, 0, 0]));
        Assert.Equal([0x7f], Mpint.FromUnsigned([0, 0, 0x7f]).TwosComplement.ToArray());
        Assert.Equal([0, 0x80], Mpint.FromUnsigned([0x80]).TwosComplement.ToArray());
        Assert.Equal([0x80], Mpint.FromTwosComplement([0xff, 0xff, 0x80]).TwosComplement.ToArray());
        Assert.Equal([0xff, 0x7f], Mpint.FromTwosComplement([0xff, 0x7f]).TwosComplement.ToArray());
        Assert.Equal([0xff], Mpint.FromTwosComplement([0xff]).TwosComplement.ToArray());
        Assert.Equal(Mpint.Zero, Mpint.FromInt64(0));
        Assert.Equal([0xff], Mpint.FromInt64(-1).TwosComplement.ToArray());
        Assert.Equal([0xed, 0xcc], Mpint.FromInt64(-0x1234).TwosComplement.ToArray());
    }

    [Fact]
    public void MpintRejectsRedundantBytes()
    {
        Assert.Throws<WireFormatException>(() => Mpint.Parse([0x00]));
        Assert.Throws<WireFormatException>(() => Mpint.Parse([0x00, 0x7f]));
        Assert.Throws<WireFormatException>(() => Mpint.Parse([0xff, 0x80]));
        Mpint.Parse([0x00, 0x80]);
        Mpint.Parse([0xff, 0x7f]);
    }

    [Fact]
    public void MpintSignAndMagnitude()
    {
        var positive = Mpint.FromUnsigned([0x80, 0x01]);
        Assert.False(positive.IsNegative);
        Assert.True(positive.TryGetUnsigned(out var magnitude));
        Assert.Equal([0x80, 0x01], magnitude.ToArray());
        Assert.True(Mpint.FromUnsigned([0x12]).TryGetUnsigned(out magnitude));
        Assert.Equal([0x12], magnitude.ToArray());
        Assert.True(Mpint.Zero.TryGetUnsigned(out magnitude));
        Assert.True(magnitude.IsEmpty);
        Assert.True(Mpint.FromInt64(-5).IsNegative);
        Assert.False(Mpint.FromInt64(-5).TryGetUnsigned(out _));
    }

    [Theory]
    [InlineData("", "")]
    [InlineData("zlib", "zlib")]
    [InlineData("zlib,none", "zlib,none")]
    public void NameListExamples(string names, string content)
    {
        NameList list = names.Length == 0 ? [] : NameList.Create(names.Split(','));
        var writer = new WireWriter();
        writer.WriteNameList(list);
        var reader = new WireReader(writer.WrittenSpan);
        Assert.Equal(content, reader.ReadSshString());
        Assert.Equal(list, Read(writer.ToArray(), static (ref WireReader r) => r.ReadNameList()));
    }

    [Fact]
    public void NameListValidation()
    {
        foreach (var invalid in (string[])["a,,b", "a,", ",a", "é"])
        {
            Assert.Throws<WireFormatException>(() => NameList.Parse(Encoding.UTF8.GetBytes(invalid)));
        }

        foreach (var invalid in (string[])["a,b", "", "ü"])
        {
            Assert.Throws<ArgumentException>(() => new WireWriter().WriteNameList([invalid]));
        }
    }

    [Fact]
    public void Negotiation()
    {
        NameList client = ["curve25519-sha256", "ecdh-sha2-nistp256"];
        Assert.Equal("curve25519-sha256", client.FirstMatch(["ecdh-sha2-nistp256", "curve25519-sha256"]));
        Assert.Null(client.FirstMatch(["none"]));
    }

    [Fact]
    public void Strings()
    {
        var writer = new WireWriter();
        writer.WriteSshString("testing");
        writer.WriteSshBytes([]);
        Assert.Equal("\0\0\0\u0007testing\0\0\0\0"u8.ToArray(), writer.ToArray());
        foreach (var invalid in (byte[][])[[0, 0, 0, 5, 1, 2, 3], [0xff, 0xff, 0xff, 0xff], [0, 0, 0, 1, 0xff]])
        {
            Assert.Throws<WireFormatException>(() => Read(invalid, static (ref WireReader r) => r.ReadSshString()));
        }

        Assert.Equal("\ufffd", Read([0, 0, 0, 1, 0xff], static (ref WireReader r) => r.ReadSshText()));
        Assert.True(Read([0x7f], static (ref WireReader r) => r.ReadSshBoolean()));
    }

    private delegate T FieldReader<out T>(ref WireReader reader);

    private static T Read<T>(byte[] bytes, FieldReader<T> read)
    {
        var reader = new WireReader(bytes);
        var value = read(ref reader);
        reader.EnsureEnd();
        return value;
    }
}
