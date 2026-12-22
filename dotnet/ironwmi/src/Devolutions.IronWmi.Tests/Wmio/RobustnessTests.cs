using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>Truncated and corrupted inputs only ever fail with <see cref="WireFormatException"/>.</summary>
public class RobustnessTests
{
    public static TheoryData<string> Vectors => new() { "base.bin", "myclass.bin", "instance.bin", "methods.bin" };

    private static void Decode(byte[] bytes)
    {
        try
        {
            var reader = new WireReader(bytes);
            EncodingUnit.Decode(ref reader);
        }
        catch (WireFormatException)
        {
        }

        if (bytes.Length > 8)
        {
            try
            {
                ObjectBlock.DecodeExact(bytes.AsSpan(8));
            }
            catch (WireFormatException)
            {
            }
        }
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void TruncatedVectors(string name)
    {
        var bytes = VectorTests.Vector(name);
        for (var length = 0; length < bytes.Length; length++)
        {
            Decode(bytes[..length]);
        }
    }

    [Theory]
    [MemberData(nameof(Vectors))]
    public void BitFlippedVectors(string name)
    {
        var bytes = VectorTests.Vector(name);
        var random = new Random(name.Length * 7919);
        for (var round = 0; round < 2000; round++)
        {
            var corrupted = (byte[])bytes.Clone();
            for (var flips = random.Next(1, 4); flips > 0; flips--)
            {
                corrupted[random.Next(corrupted.Length)] ^= (byte)(1 << random.Next(8));
            }

            Decode(corrupted);
        }
    }

    [Fact]
    public void BitFlippedEncodings()
    {
        var bytes = new EncodingUnit(ObjectBlock.Instance(RoundtripTests.WidgetInstance())).Encode();
        var random = new Random(42);
        for (var round = 0; round < 2000; round++)
        {
            var corrupted = (byte[])bytes.Clone();
            corrupted[random.Next(corrupted.Length)] ^= (byte)(1 << random.Next(8));
            Decode(corrupted);
        }
    }

    [Fact]
    public void RandomRefreshedInstances()
    {
        var instance = RoundtripTests.WidgetInstance();
        var bytes = instance.Instance.EncodeRefreshed(instance.Class);
        Assert.Equal(instance.Instance, InstancePart.DecodeRefreshed(bytes, instance.Class));
        var random = new Random(7);
        for (var round = 0; round < 2000; round++)
        {
            var corrupted = (byte[])bytes.Clone();
            corrupted[random.Next(corrupted.Length)] ^= (byte)(1 << random.Next(8));
            try
            {
                InstancePart.DecodeRefreshed(corrupted, instance.Class);
            }
            catch (WireFormatException)
            {
            }

            try
            {
                InstancePart.DecodeRefreshed(bytes.AsSpan(0, random.Next(bytes.Length)), instance.Class);
            }
            catch (WireFormatException)
            {
            }
        }
    }
}
