using System.Text.Json;
using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class ConsoleTests
{
    [Fact]
    public void SizesFitTheScreenAndEndWithIt()
    {
        var sizes = SessionOptions.SizesFor((1920, 1080));
        Assert.Equal(((ushort)640, (ushort)480), sizes[0]);
        Assert.Equal(((ushort)1920, (ushort)1080), sizes[^1]);
        Assert.Single(sizes, size => size == (1920, 1080));
        Assert.DoesNotContain(((ushort)1600, (ushort)1200), sizes);
        Assert.Equal([((ushort)500, (ushort)400)], SessionOptions.SizesFor((500, 400)));
    }

    [Fact]
    public void OldSettingsGetTheDefaultsOfNewOnes()
    {
        var options = JsonSerializer.Deserialize("""{"width":1024,"height":768}""", PersistenceJsonContext.Default.SessionOptions);
        Assert.NotNull(options);
        Assert.Equal(1024, options.Width);
        Assert.True(options.Clipboard);
        Assert.Empty(options.Drives);
    }
}
