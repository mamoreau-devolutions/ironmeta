using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Pdu;
using Xunit;

namespace Devolutions.IronWmi.Tests.Pdu;

public class ContextTests
{
    [Fact]
    public void RoundTripAndLayout()
    {
        var context = new WbemContext(new Guid(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]))
            .Set("__ProviderArchitecture", new ContextValue.I4(32))
            .Set("__RequiredArchitecture", new ContextValue.Bool(true))
            .Set("__CorrelationId", new ContextValue.Bstr("id"))
            .Set("Numbers", new ContextValue.Array([new ContextValue.UI4(1), new ContextValue.UI4(2)]))
            .Set("Names", new ContextValue.Array([new ContextValue.Bstr("a")]))
            .Set("Nothing", new ContextValue.Null())
            .Set("Real", new ContextValue.R4(1.5f));
        var bytes = context.Encode();
        Assert.Equal([1, 0, 0, 0], bytes[..4]);
        Assert.Equal([7, 0, 0, 0], bytes[20..24]);

        // "__ProviderArchitecture": 22 characters, the flags, VT_I4, a value of 8 bytes.
        const int value = 24 + 4 + 44 + 4;
        Assert.Equal([3, 0], bytes[value..(value + 2)]);
        Assert.Equal([32, 0, 0, 0, 0, 0, 0, 0], bytes[(value + 2)..(value + 10)]);

        var decoded = WbemContext.Decode(bytes);
        Assert.Equal(context.Id, decoded.Id);
        Assert.Equal(context.Properties, decoded.Properties);
        Assert.Equal(new ContextValue.Bool(true), context.Get("__requiredarchitecture"));
        Assert.Null(context.Get("Other"));
        Assert.DoesNotContain("id", context.ToString().Split(['{', ',', ' ']));
        Assert.Equal(context.Properties, WbemContext.FromInterface(context.ToInterface()).Properties);
    }

    [Fact]
    public void EveryType()
    {
        ContextValue[] scalars =
        [
            new ContextValue.I1(-1), new ContextValue.UI1(200), new ContextValue.I2(-2), new ContextValue.UI2(60000),
            new ContextValue.Bool(false), new ContextValue.I4(-3), new ContextValue.UI4(4_000_000_000),
            new ContextValue.R4(0.5f), new ContextValue.R8(-0.25), new ContextValue.Bstr("é"),
        ];
        var context = new WbemContext();
        foreach (var value in scalars)
        {
            context.Set(value.GetType().Name, value);
            context.Set(value.GetType().Name + "s", new ContextValue.Array([value, value]));
        }

        var bytes = context.Encode();
        Assert.Equal(context.Properties, WbemContext.Decode(bytes).Properties);
        Samples.Damage(bytes, b => WbemContext.Decode(b));
        Assert.Equal("-1,-1", context.Get("I1s")!.ToText());
    }

    [Fact]
    public void InvalidArrays()
    {
        ContextValue[][] arrays =
        [
            [],
            [new ContextValue.I4(1), new ContextValue.Bool(true)],
            [new ContextValue.Null()],
            [new ContextValue.Array([new ContextValue.I4(1)])],
        ];
        foreach (var items in arrays)
        {
            var context = new WbemContext().Set("Bad", new ContextValue.Array(items));
            Assert.Throws<ArgumentException>(context.Encode);
        }
    }

    [Fact]
    public void ArrayCountsAreBounded()
    {
        var bytes = new WbemContext().Set("Numbers", new ContextValue.Array([new ContextValue.UI4(1)])).Encode();

        // The GUID count, the GUID, the count, the name (7 characters), the flags, the type: then the length of the array.
        const int length = 4 + 16 + 4 + 4 + 14 + 4 + 2;
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(length), uint.MaxValue);
        Assert.Throws<WireFormatException>(() => WbemContext.Decode(bytes));

        // An array of VT_NULL takes no bytes for its elements.
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(length - 2), 0x2001);
        Assert.Throws<WireFormatException>(() => WbemContext.Decode(bytes));
    }

    [Fact]
    public void Architecture()
    {
        var context = WbemContext.ForArchitecture(32);
        Assert.Equal(new ContextValue.I4(32), context.Get("__ProviderArchitecture"));
        Assert.Equal(new ContextValue.Bool(true), context.Get("__RequiredArchitecture"));
        Assert.Throws<ArgumentOutOfRangeException>(() => WbemContext.ForArchitecture(16));
    }
}
