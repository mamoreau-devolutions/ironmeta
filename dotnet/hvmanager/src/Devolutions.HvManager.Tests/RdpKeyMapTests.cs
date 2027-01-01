using Devolutions.HvManager.Rdp;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class RdpKeyMapTests
{
    [Fact]
    public void KeysAreKnownByTheirPlace()
    {
        Assert.Equal(new Scancode(false, 0x1E), KeyMap.ScancodeOf("A"));
        Assert.Equal(new Scancode(true, 0x53), KeyMap.ScancodeOf("Delete"));
        Assert.Equal(new Scancode(true, 0x48), KeyMap.ScancodeOf("ArrowUp"));
        Assert.Equal(new Scancode(true, 0x1C), KeyMap.ScancodeOf("NumPadEnter"));
        Assert.Null(KeyMap.ScancodeOf("Nothing"));
    }

    [Fact]
    public void ExtendedKeysHaveTheirPrefix()
    {
        Assert.Equal(0xE053, new Scancode(true, 0x53).Value);
        Assert.Equal(0x1E, new Scancode(false, 0x1E).Value);
        Assert.Equal(new Scancode(true, 0x53), Scancode.FromUInt16(0xE053));
    }
}
