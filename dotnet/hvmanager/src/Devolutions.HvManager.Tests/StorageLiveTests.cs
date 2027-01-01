using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>
/// Opt-in tests of the virtual hard disk wizards and of the host files. Reading runs on the local host
/// (<c>HVMANAGER_LIVE_LOCAL=1</c>); the edits run on disposable files of the local host (<c>HVMANAGER_LIVE_CRUD=1</c>).
/// </summary>
public sealed class StorageLiveTests
{
    private const ulong Mb = 1024 * 1024;
    private const ulong Gb = 1024 * Mb;

    private static bool IsSet(string variable) => Environment.GetEnvironmentVariable(variable) == "1";

    private static Task CreateAsync(HyperVClient client, string path, VhdFormat format, VhdType diskType, NewVhdContent content) =>
        client.CreateVhdAsync(new NewVhdSpec(path, format, diskType, content));

    /// <summary>A partition table with one partition of 32 MB.</summary>
    private static void WritePartition(string disk)
    {
        const byte Ntfs = 7;
        const uint SectorsPerMb = 2048;

        var sector = new byte[512];
        sector[446 + 4] = Ntfs;
        BitConverter.TryWriteBytes(sector.AsSpan(446 + 8, 4), SectorsPerMb);
        BitConverter.TryWriteBytes(sector.AsSpan(446 + 12, 4), 32 * SectorsPerMb);
        sector[510] = 0x55;
        sector[511] = 0xAA;
        using var file = new FileStream(disk, FileMode.Open, FileAccess.Write);
        file.Write(sector);
    }

    [Fact]
    public async Task HostFilesAreRead()
    {
        if (!IsSet("HVMANAGER_LIVE_LOCAL"))
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var drives = await client.ListDrivesAsync();
        Assert.Contains(drives, drive => drive.Name.Equals("C:", StringComparison.OrdinalIgnoreCase) && drive.SizeBytes > 0);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var entries = await client.ListFolderAsync(Path.GetPathRoot(windows)!, []);
        Assert.Contains(entries, entry => entry.IsFolder && entry.Path.Equals(windows, StringComparison.OrdinalIgnoreCase));
        var notepad = Path.Combine(windows, "notepad.exe");
        var files = await client.ListFolderAsync(windows, ["exe"]);
        Assert.Contains(files, file => !file.IsFolder && file.Path.Equals(notepad, StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(files, file => !file.IsFolder && !file.Path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));
        Assert.True(await client.FileExistsAsync(notepad));
        Assert.False(await client.FileExistsAsync(Path.Combine(windows, "hvmanager-missing.txt")));
        await client.ListPhysicalDisksAsync();
    }

    [Fact]
    public async Task DisksAreEdited()
    {
        if (!IsSet("HVMANAGER_LIVE_CRUD"))
        {
            return;
        }

        await using var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        var folder = Path.Combine((await client.HostSettingsAsync()).DefaultVhdPath, "hvmanager-e2e-storage");
        if (Directory.Exists(folder))
        {
            Directory.Delete(folder, true);
        }

        Directory.CreateDirectory(folder);
        try
        {
            string At(string name) => Path.Combine(folder, name);

            // Sizes. A disk only shrinks when it has partitions, so make one: a fixed VHD holds the bare content of the disk.
            var raw = At("raw.vhd");
            await CreateAsync(client, raw, VhdFormat.Vhd, VhdType.Fixed, NewVhdContent.Blank(64 * Mb));
            var info = await client.InspectVhdAsync(raw);
            Assert.Equal((VhdFormat.Vhd, VhdType.Fixed), (info.Format, info.DiskType));
            Assert.DoesNotContain(VhdAction.Shrink, info.Actions());
            WritePartition(raw);
            var parent = At("parent.vhdx");
            await CreateAsync(client, parent, VhdFormat.Vhdx, VhdType.Dynamic, NewVhdContent.Copy(raw));
            foreach (var size in new ulong[] { 5, 2 })
            {
                await client.EditVhdAsync(new EditVhdOperation.Resize(parent, size * Gb));
                info = await client.InspectVhdAsync(parent);
                Assert.Equal(size * Gb, info.MaxInternalSizeBytes);
                Assert.Equal(VhdType.Dynamic, info.DiskType);
                Assert.Equal((1UL, size - 1), info.ShrinkRangeGb());
            }

            await client.EditVhdAsync(new EditVhdOperation.Compact(parent, VhdFormat.Vhdx));

            // A chain, copied to a new disk, broken and repaired, then merged.
            var child = At("child.vhdx");
            await CreateAsync(client, child, VhdFormat.Vhdx, VhdType.Dynamic, NewVhdContent.Differences(parent));
            info = await client.InspectVhdAsync(child);
            Assert.Equal(VhdType.Differencing, info.DiskType);
            Assert.Equal(parent, info.ParentPath, ignoreCase: true);
            Assert.Contains(VhdAction.Merge, info.Actions());

            var copy = At("copy.vhd");
            await client.EditVhdAsync(new EditVhdOperation.Convert(child, copy, VhdFormat.Vhd, VhdType.Dynamic, ""));
            info = await client.InspectVhdAsync(copy);
            Assert.Equal((VhdFormat.Vhd, VhdType.Dynamic), (info.Format, info.DiskType));

            var moved = At("moved.vhdx");
            File.Move(parent, moved);
            info = await client.InspectVhdAsync(child);
            Assert.Equal([VhdAction.Reconnect], info.Actions());
            await client.EditVhdAsync(new EditVhdOperation.Reconnect(child, moved, false));
            info = await client.InspectVhdAsync(child);
            Assert.Null(info.ChainProblem);

            await client.EditVhdAsync(new EditVhdOperation.MergeToParent(child, moved));
            Assert.False(File.Exists(child));

            var second = At("second.vhdx");
            await CreateAsync(client, second, VhdFormat.Vhdx, VhdType.Dynamic, NewVhdContent.Copy(moved));
            info = await client.InspectVhdAsync(second);
            Assert.Equal(2 * Gb, info.MaxInternalSizeBytes);

            var set = At("set.vhds");
            await CreateAsync(client, set, VhdFormat.Vhds, VhdType.Dynamic, NewVhdContent.Blank(Gb));
            info = await client.InspectVhdAsync(set);
            Assert.Equal(VhdFormat.Vhds, info.Format);
        }
        finally
        {
            try
            {
                Directory.Delete(folder, true);
            }
            catch (IOException)
            {
            }
        }
    }
}
