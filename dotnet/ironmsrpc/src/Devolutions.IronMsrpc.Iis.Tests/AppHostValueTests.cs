using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Iis.Tests;

public class AppHostValueTests
{
    [Fact]
    public void EveryValueReadsBack()
    {
        foreach (var value in new AppHostValue[]
        {
            default, true, false, -3, uint.MaxValue, long.MinValue, ulong.MaxValue, 1.5, "Default Web Site", "",
        })
        {
            Assert.Equal(value, Decode(Encode(value)));
        }
    }

    [Fact]
    public void LayoutOfAString()
    {
        var bytes = Encode("ab");

        // The referent ID, then the structure at 8.
        Assert.Equal([5, 0, 0, 0, 0, 0, 0, 0], bytes[8..16]);
        Assert.Equal([8, 0, 0, 0, 0, 0, 0, 0], bytes[16..24]);
        Assert.Equal([8, 0, 0, 0], bytes[24..28]);

        // The BSTR: maximum count, octets, characters, text.
        Assert.Equal([2, 0, 0, 0, 4, 0, 0, 0, 2, 0, 0, 0, (byte)'a', 0, (byte)'b', 0], bytes[32..]);
    }

    [Fact]
    public void ATypeThatIsNotThatOfTheValue()
    {
        var bytes = Encode(1);
        bytes[16] = 11;
        Assert.Throws<WireFormatException>(() => Decode(bytes));

        // An array.
        bytes = Encode(1);
        bytes[17] = bytes[25] = 0x20;
        Assert.Throws<WireFormatException>(() => Decode(bytes));
    }

    [Fact]
    public void ANullBstrIsEmpty()
    {
        var encoder = new NdrEncoder(NdrSyntax.Ndr20);
        encoder.WriteValue(Bstr.Ndr, new Bstr { ByteCount = uint.MaxValue });
        Assert.Equal("", Bstr.Read(new NdrDecoder(NdrSyntax.Ndr20, encoder.ToArray())));
    }

    [Fact]
    public void TheTextOfAStringIsNotShown()
    {
        Assert.Equal("(string)", $"{(AppHostValue)"Passw0rd!"}");
        Assert.Equal("7", $"{(AppHostValue)7}");
    }

    private static byte[] Encode(AppHostValue value)
    {
        var encoder = new NdrEncoder(NdrSyntax.Ndr20);
        value.Write(encoder);
        return encoder.ToArray();
    }

    private static AppHostValue Decode(byte[] bytes) => AppHostValue.Read(new NdrDecoder(NdrSyntax.Ndr20, bytes));
}
