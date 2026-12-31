using Devolutions.HvManager.Core;
using Devolutions.HvManager.Rdp;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class HvManagerTests
{
    [Fact]
    public void UptimeFormatsDaysAndHours()
    {
        Assert.Equal("", Formatting.FormatUptime(TimeSpan.Zero));
        Assert.Equal("01:01:01", Formatting.FormatUptime(TimeSpan.FromSeconds(3661)));
        Assert.Equal("1.01:01:01", Formatting.FormatUptime(TimeSpan.FromSeconds(90_061)));
    }

    [Fact]
    public void MacAddressFormatsHexPairs()
    {
        Assert.Equal("00-15-5D-02-DC-01", Formatting.FormatMacAddress("00155d02dc01"));
        Assert.Equal("00-15-5D-02-DC-01", Formatting.FormatMacAddress("00:15:5D:02:DC:01"));
        Assert.Equal("invalid", Formatting.FormatMacAddress("invalid"));
        Assert.Equal("00155D02DC01", Formatting.StripMacSeparators("00-15-5d-02-dc-01"));
    }

    [Fact]
    public void IntervalsRoundTrip()
    {
        Assert.Equal(1800U, Formatting.ParseWmiIntervalSeconds("P0DT0H30M0S"));
        Assert.Equal(45U, Formatting.ParseWmiIntervalSeconds("00000000000045.000000:000"));
        Assert.Equal("00000000000135.000000:000", Formatting.FormatDmtfIntervalSeconds(95));
        Assert.Equal(3725U, Formatting.ParseWmiIntervalSeconds(Formatting.FormatDmtfIntervalSeconds(3725)));
    }

    [Fact]
    public void DateTimesParseBothDmtfAndIso()
    {
        Assert.Equal("2026-12-30 14:30:25", Formatting.FormatDmtfDateTime("20261230143025.000000-300"));
        Assert.Equal("2026-12-30 19:30:25", Formatting.FormatDmtfDateTime("2026-12-30T19:30:25.123456Z"));
    }

    [Fact]
    public void PreferencesRoundTripWithoutPersistingPasswords()
    {
        var dir = Path.Combine(Path.GetTempPath(), "hvmanager-dotnet-test-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var path = Path.Combine(dir, "config.json");
            var prefs = AppPreferences.CreateDefault();
            prefs.Theme = ThemePreference.Dark;
            prefs.Servers.Add(ServerConnectionConfig.Remote("hv01.lab.local", @"LAB\admin", "SuperSecret!"));
            prefs.SaveTo(path);

            var raw = File.ReadAllText(path);
            Assert.DoesNotContain("SuperSecret!", raw, StringComparison.Ordinal);

            var loaded = AppPreferences.LoadFrom(path);
            Assert.Equal(ThemePreference.Dark, loaded.Theme);
            Assert.Contains(loaded.Servers, s => s.Host == "hv01.lab.local" && string.IsNullOrEmpty(s.Password));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void VmStateCapabilitiesMatchHyperVSemantics()
    {
        var running = VmStateExtensions.FromCim(2);
        Assert.Equal(VmState.Running, running);
        Assert.True(running.IsRunning());
        Assert.True(running.CanShutDown());
        Assert.True(running.CanTurnOff());
        Assert.False(running.CanStart());
        Assert.False(running.CanDelete());

        var off = VmStateExtensions.FromCim(3);
        Assert.Equal(VmState.Off, off);
        Assert.True(off.CanStart());
        Assert.True(off.CanDelete());
        Assert.False(off.CanPause());
    }

    [Fact]
    public void KeyMapMapsCommonAndExtendedKeys()
    {
        Assert.Equal((false, (byte)0x1E), KeyMap.KeyNameToScancode("A"));
        Assert.Equal((true, (byte)0x53), KeyMap.KeyNameToScancode("Delete"));
        Assert.Equal((true, (byte)0x48), KeyMap.KeyNameToScancode("Up"));
        Assert.Null(KeyMap.KeyNameToScancode("UnknownKey"));
    }

    [Fact]
    public void VhdFormatSupportsVhdVhdxAndVhds()
    {
        Assert.Equal(VhdFormat.Vhd, VhdEnumExtensions.FormatFromCim(2));
        Assert.Equal(VhdFormat.Vhdx, VhdEnumExtensions.FormatFromCim(3));
        Assert.Equal(VhdFormat.Vhds, VhdEnumExtensions.FormatFromCim(4));
        Assert.Equal("vhds", VhdFormat.Vhds.Extension());
        Assert.Equal("VHD Set (VHDS)", VhdFormat.Vhds.Label());
    }

    [Fact]
    public void ParityModelsConstructWithDefaults()
    {
        var qc = new QuickCreateSpec { Name = "QuickTest" };
        Assert.Equal((byte)2, qc.Generation);
        Assert.Equal(4096UL, qc.StartupMemoryMb);
        Assert.Equal(2U, qc.VirtualProcessors);
        Assert.True(qc.EnableSecureBoot);

        var job = new HyperVJobInfo { Name = "Creating Snapshot", PercentComplete = 50, Cancellable = true };
        Assert.Equal(50, job.PercentComplete);
        Assert.True(job.Cancellable);

        var ev = new HostEventLogEntry { EventCode = 18500, EventType = "Information", SourceName = "Hyper-V-VMMS" };
        Assert.Equal(18500U, ev.EventCode);
    }
}
