using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>The names that clients send, without a server.</summary>
public class FileSystemTests
{
    [Theory]
    [InlineData(@"a\..\b", NtStatus.ObjectPathSyntaxBad)]
    [InlineData("...", NtStatus.ObjectPathSyntaxBad)]
    [InlineData(".. ", NtStatus.ObjectPathSyntaxBad)]
    [InlineData(". .", NtStatus.ObjectPathSyntaxBad)]
    [InlineData(" ..", NtStatus.ObjectPathSyntaxBad)]
    [InlineData(@"a\.. \b", NtStatus.ObjectPathSyntaxBad)]
    [InlineData("a:stream", NtStatus.ObjectNameInvalid)]
    [InlineData("a\\x\u0001", NtStatus.ObjectNameInvalid)]
    public void PathsThatCouldLeaveTheShareAreRefused(string name, NtStatus expected) =>
        Assert.Equal(expected, StatusOf(name));

    [Fact]
    public void PathsAreSplit()
    {
        Assert.Equal(["a", "b", "c"], FileSystem.Components(@"\a\\b/c"));
        Assert.Empty(FileSystem.Components(""));
        Assert.Equal(["..a", "b.."], FileSystem.Components(@"..a\b.."));
    }

    [Theory]
    [InlineData("CON", true)]
    [InlineData("nul", true)]
    [InlineData("Com1", true)]
    [InlineData("lpt9.txt", true)]
    [InlineData("aux .log", true)]
    [InlineData("conin$", true)]
    [InlineData("COM\u00b9", true)]
    [InlineData("CONSOLE", false)]
    [InlineData("com", false)]
    [InlineData("com10", false)]
    [InlineData("nul_", false)]
    [InlineData("x.con", false)]
    public void DeviceNames(string name, bool isDevice)
    {
        Assert.Equal(isDevice, FileSystem.IsDeviceName(name));
        if (isDevice && OperatingSystem.IsWindows())
        {
            Assert.Equal(NtStatus.ObjectNameInvalid, StatusOf($@"dir\{name}"));
        }
    }

    [Theory]
    [InlineData("*", "anything", true)]
    [InlineData("*.txt", "Notes.TXT", true)]
    [InlineData("*.txt", "notes.txt.bak", false)]
    [InlineData("a?c", "abc", true)]
    [InlineData("a?c", "ac", false)]
    [InlineData("file", "FILE", true)]
    [InlineData("*a*b*", "xxaYYbzz", true)]
    [InlineData("<.txt", "x.txt", true)]
    public void Patterns(string pattern, string name, bool matches) =>
        Assert.Equal(matches, FileSystem.Matches(pattern, name));

    private static NtStatus StatusOf(string name) =>
        Assert.Throws<StatusException>(() => FileSystem.Components(name)).Status;
}
