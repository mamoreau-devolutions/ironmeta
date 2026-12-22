using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Pdu;

public class SmartEnumTests
{
    private static EncodingUnit Thing(string name) => Samples.Instance("Thing", ("Name", new CimValue.String(name)));

    [Fact]
    public void Responses()
    {
        var response = SmartNextResponse.Decode(new SmartNextResponse(2, [1, 2, 3], WbemStatus.False).Encode());
        Assert.Equal((2u, WbemStatus.False), (response.Returned, response.Status));
        Assert.Equal([1, 2, 3], response.Buffer);
        var none = new SmartNextResponse(0, null, WbemStatus.False);
        Assert.Equal(none, SmartNextResponse.Decode(none.Encode()));

        // ORPCTHAT and the count, then the size.
        var stub = new SmartNextResponse(2, [1, 2, 3], WbemStatus.False).Encode();
        stub[12]++;
        Assert.Throws<WireFormatException>(() => SmartNextResponse.Decode(stub));
    }

    [Fact]
    public void EncoderRoundTrip()
    {
        var encoder = new ObjectArrayEncoder();
        var decoder = new ObjectArrayDecoder();
        EncodingUnit[] objects = [Thing("one"), Thing("two")];
        var first = encoder.Encode(objects);
        Assert.Equal(objects, decoder.Decode(first));

        // The class is sent once: the next array holds only the instance.
        var second = encoder.Encode([Thing("three")]);
        Assert.True(second.Length < first.Length / 2);
        Assert.Equal([Thing("three")], decoder.Decode(second));
        Assert.Throws<WireFormatException>(() => new ObjectArrayDecoder().Decode(second));
        Assert.Empty(decoder.Decode(encoder.Encode([])));

        EncodingUnit classUnit = ObjectBlock.Class(new ClassType());
        Assert.NotNull(Assert.Single(decoder.Decode(encoder.Encode([classUnit]))).Object.AsClass());
    }

    [Fact]
    public void Layout()
    {
        var array = new ObjectArrayEncoder().Encode([]);
        Assert.Equal(
            "00000000" + "5742454D44415441" + "1A000000" + "14000000" + "000000000101" + "08000000" + "0C000000"
            + "0C000000" + "00000000" + "00000000",
            Convert.ToHexString(array));
        array = new ObjectArrayEncoder().Encode([Thing("one")]);
        Assert.Equal([9, 0, 0, 0], array[46..50]);
        Assert.Equal(2, array[54]);
        Assert.Equal([24, 0, 0, 0], array[55..59]);
        Assert.Equal([1, 0, 0, 0, 0, 0, 0, 0, .. "IRONWMI\0"u8], array[63..79]);
    }

    // Every instance sent without its class gets a copy of it, so the copies of one array are bounded.
    [Fact]
    public void ClassCopiesAreBounded()
    {
        var big = Samples.Process();
        big.Class.Derivation = [new string('x', 1 << 20)];
        EncodingUnit[] Objects(int count) => [.. Enumerable.Repeat<EncodingUnit>(big, count)];
        Assert.Equal(32, new ObjectArrayDecoder().Decode(new ObjectArrayEncoder().Encode(Objects(32))).Count);
        var over = new ObjectArrayEncoder().Encode(Objects(70));
        Assert.True(over.Length < 2 << 20);
        Assert.Throws<WireFormatException>(() => new ObjectArrayDecoder().Decode(over));
    }

    [Fact]
    public void DamagedArrays()
    {
        var array = new ObjectArrayEncoder().Encode([Thing("one"), Thing("two")]);
        Samples.Damage(array, bytes => new ObjectArrayDecoder().Decode(bytes));
        Assert.Throws<WireFormatException>(() => new ObjectArrayDecoder().Decode([1, .. array[1..]]));
        Assert.Throws<WireFormatException>(() => new ObjectArrayDecoder().Decode([.. array[..12], 19, .. array[13..]]));
    }
}
