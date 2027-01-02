using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.Dialogs;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class VmSettingsTests
{
    [Fact]
    public void PipesHaveAComputerAndAName()
    {
        Assert.Equal((".", "debug"), VmSettingsHardware.PipeParts(@"\\.\pipe\debug"));
        Assert.Equal(("host", @"a\b"), VmSettingsHardware.PipeParts(@"\\host\PIPE\a\b"));
        Assert.Equal((".", ""), VmSettingsHardware.PipeParts(@"\\.\pipe\"));
        Assert.Equal(("", "x"), VmSettingsHardware.PipeParts(@"\\\pipe\x"));
    }

    [Fact]
    public void TheWindowIsKeptInMinutes()
    {
        Assert.Equal((18 * 60) + 30, VmSettingsReplication.Minutes(VmSettingsReplication.Clock((18 * 60) + 30)));
        var settings = new ReplicationSettings
        {
            AutoResynchronize = true,
            AutoResynchronizeStartMins = 0,
            AutoResynchronizeEndMins = VmSettingsReplication.LastMinute,
        };
        Assert.Equal(Resynchronization.Always, VmSettingsReplication.ResynchronizationOf(settings));
        Assert.Equal(Resynchronization.Window, VmSettingsReplication.ResynchronizationOf(settings with { AutoResynchronizeEndMins = 360 }));
    }
}
