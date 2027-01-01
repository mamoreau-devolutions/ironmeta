using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class FilesTests
{
    [Fact]
    public void WindowsPathsSplitAndJoinOnEverySystem()
    {
        Assert.Equal("web.vhdx", HostPaths.HostFileName(@"C:\VMs\web.vhdx"));
        Assert.Equal(@"C:\VMs", HostPaths.HostParentFolder(@"C:\VMs\web.vhdx"));
        Assert.Equal(@"C:\", HostPaths.HostParentFolder(@"C:\VMs"));
        Assert.Null(HostPaths.HostParentFolder(@"C:\"));
        Assert.Equal(@"\\nas\share", HostPaths.HostParentFolder(@"\\nas\share\a"));
        Assert.Null(HostPaths.HostParentFolder(@"\\nas\share"));
        Assert.Equal(@"C:\VMs", HostPaths.HostJoin(@"C:\", "VMs"));
        Assert.Equal(@"C:\VMs\web.vhdx", HostPaths.HostJoin(@"C:\VMs", "web.vhdx"));
    }

    [Fact]
    public void FoldersBecomeADriveAndAPathBetweenSeparators()
    {
        static (string, string)? Split(string folder)
        {
            try
            {
                return HyperVClient.SplitDrive(folder);
            }
            catch (HvException)
            {
                return null;
            }
        }

        Assert.Equal(("C:", @"\"), Split("C:"));
        Assert.Equal(("C:", @"\"), Split(@"C:\"));
        Assert.Equal(("d:", @"\VMs\web\"), Split("d:/VMs/web"));
        Assert.Null(Split(@"\\nas\share"));
        Assert.Null(Split(""));
    }

    [Fact]
    public void QuotesCannotEndAWqlString() => Assert.Equal(@"\\it\'s\\", HyperVClient.EscapeWql(@"\it's\"));
}
