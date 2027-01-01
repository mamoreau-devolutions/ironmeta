using System.IO.Compression;
using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class ShareTests
{
    [Fact]
    public void AnArchiveHasTheFilesOfTheFolder()
    {
        var folder = Directory.CreateTempSubdirectory("hvmanager-tests-");
        try
        {
            var export = Path.Combine(folder.FullName, "export");
            Directory.CreateDirectory(Path.Combine(export, "Virtual Machines"));
            File.WriteAllText(Path.Combine(export, "Virtual Machines", "a.vmcx"), "settings");
            File.WriteAllBytes(Path.Combine(export, "disk.vhdx"), new byte[3 * 1024 * 1024]);
            var file = Path.Combine(folder.FullName, "vm.vmcz");
            var reports = new List<string>();
            Share.Pack(export, file, new Follower(reports.Add));

            Assert.True(new FileInfo(file).Length < 100_000);
            Assert.Equal("Compressing (100%)", reports[^1]);
            using var archive = ZipFile.OpenRead(file);
            var settings = archive.GetEntry("Virtual Machines/a.vmcx");
            Assert.NotNull(settings);
            using (var reader = new StreamReader(settings.Open()))
            {
                Assert.Equal("settings", reader.ReadToEnd());
            }

            Assert.Equal(3 * 1024 * 1024, archive.GetEntry("disk.vhdx")?.Length);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }

    [Fact]
    public void PackingCanBeCancelled()
    {
        var folder = Directory.CreateTempSubdirectory("hvmanager-tests-");
        try
        {
            var export = Path.Combine(folder.FullName, "export");
            Directory.CreateDirectory(export);
            File.WriteAllText(Path.Combine(export, "disk.vhdx"), "disk");
            var follower = new Follower();
            follower.Cancel();
            var error = Assert.Throws<HvException>(() => Share.Pack(export, Path.Combine(folder.FullName, "vm.vmcz"), follower));
            Assert.Equal(HvErrorKind.Cancelled, error.Kind);
        }
        finally
        {
            folder.Delete(recursive: true);
        }
    }
}
