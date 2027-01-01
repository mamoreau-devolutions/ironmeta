using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class SettingsTests
{
    [Fact]
    public void InstanceIdsAreReadFromPaths()
    {
        const string path = @"\\HOST\root\virtualization\v2:Msvm_X.InstanceID=""Microsoft:AB\\CD\\0""";
        Assert.Equal(@"Microsoft:AB\CD\0", HyperVClient.InstanceId(path));
        Assert.Equal("", HyperVClient.InstanceId("nothing"));
    }
}
