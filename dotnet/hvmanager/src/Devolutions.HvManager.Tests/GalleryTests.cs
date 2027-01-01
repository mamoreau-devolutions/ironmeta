using System.IO.Compression;
using System.Text;
using System.Text.Json;
using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class GalleryTests
{
    private const string Hash = "00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF";

    private static string List() =>
        """
        { "images": [
            {
                "name": "A \"system\", ]", "publisher": "Somebody", "version": "1.2",
                "description": ["One. ", "Two.",],
                "minHostVersion": "10.0.17000",
                "config": { "secureBoot": "false", "enhancedSessionTransportType": "HvSocket" },
                "requirements": { "diskSpace": "1000" },
                "disk": { "uri": "https://example.com/a.zip", "hash": "sha256:HASH", "archiveRelativePath": "a.vhdx" },
                "Details": [ { "name": "License", "value": "Free" } ],
            },
            { "name": "No disk", "publisher": "Somebody" },
        ], }
        """.Replace("HASH", Hash, StringComparison.Ordinal);

    [Fact]
    public void ReadsWhatIsValidInAList()
    {
        var (images, problems) = GalleryLists.ParseGallery(Encoding.UTF8.GetBytes(List()));
        Assert.Single(problems);
        var image = images[0];
        Assert.Equal("A \"system\", ]", image.Name);
        Assert.Equal("One. Two.", image.Description);
        Assert.Equal(Hash.ToLowerInvariant(), image.Disk.Sha256);
        Assert.Equal("a.vhdx", image.ArchiveEntry);
        Assert.Equal(1000ul, image.DiskSpace);
        Assert.Equal([("License", "Free")], image.Details);
        Assert.True(!image.HasSecureBoot && image.UsesHyperVSocket);
        Assert.True(image.BootSource is null && image.Picture is null);
    }

    [Fact]
    public void ReadsAListInUtf16()
    {
        var (images, _) = GalleryLists.ParseGallery([0xFF, 0xFE, .. Encoding.Unicode.GetBytes(List())]);
        Assert.Single(images);
    }

    [Fact]
    public void AnImageCanBeForSomeHostsOnly()
    {
        var (images, _) = GalleryLists.ParseGallery(Encoding.UTF8.GetBytes(List()));
        bool Suits(string host) => images[0].Suits(GalleryVersions.Parse(host)!);
        Assert.True(Suits("10.0.26100") && Suits("10.0.17000"));
        Assert.True(!Suits("10.0.9000") && !Suits("6.3.20000"));
    }

    [Fact]
    public void AHashIsPartOfAFileNameSoItHasOnlyDigits()
    {
        static bool IsValid(string hash)
        {
            using var file = JsonDocument.Parse($$"""{ "uri": "https://a/b", "hash": "{{hash}}" }""");
            return GalleryFile.TryFromJson(file.RootElement) is not null;
        }

        Assert.True(IsValid($"sha256:{Hash}"));
        Assert.False(IsValid($"sha256:../{Hash[3..]}"));
        Assert.False(IsValid("sha256:12"));
        Assert.False(IsValid(Hash));
    }

    [Fact]
    public async Task HashesAreSha256()
    {
        var folder = Directory.CreateTempSubdirectory("hvmanager-gallery-test");
        try
        {
            var path = Path.Join(folder.FullName, "abc");
            await File.WriteAllTextAsync(path, "abc");
            Assert.Equal(
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                await HyperVClient.HashOfAsync(path, Follower.None, CancellationToken.None));
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact]
    public void ADownloadKeepsAPlainExtension()
    {
        static string NameOf(string uri) => Path.GetFileName(new GalleryFile { Uri = uri, Sha256 = "ab" }.LocalPath());
        Assert.Equal("hvmanager-gallery-ab.zip", NameOf("https://a.b/c/Disk.ZIP?x=1.y"));
        Assert.Equal("hvmanager-gallery-ab.bin", NameOf("https://a.b/c"));
    }

    private static async Task<GalleryFile> FileOfAsync(string path) => new()
    {
        Uri = new Uri(path).AbsoluteUri,
        Sha256 = await HyperVClient.HashOfAsync(path, Follower.None, CancellationToken.None),
    };

    [Fact]
    public async Task AnArchiveIsCopiedCheckedAndExtracted()
    {
        var folder = Directory.CreateTempSubdirectory("hvmanager-gallery-test");
        try
        {
            var archive = Path.Join(folder.FullName, "disk.zip");
            using (var zip = ZipFile.Open(archive, ZipArchiveMode.Create))
            {
                var entry = zip.CreateEntry("Images/Disk.vhdx");
                await using var stream = entry.Open();
                await stream.WriteAsync("disk"u8.ToArray());
            }

            using var web = new HttpClient();
            var ct = CancellationToken.None;
            var file = await FileOfAsync(archive);
            var path = await HyperVClient.DownloadAsync(web, file, "it", Follower.None, ct);
            string kept;
            using (var extracted = await HyperVClient.ExtractAsync(path, @"images\disk.VHDX", Follower.None, ct))
            {
                Assert.Equal("disk", await File.ReadAllTextAsync(extracted.Path));
                kept = extracted.Path;
            }

            Assert.False(File.Exists(kept));
            await Assert.ThrowsAsync<HvException>(() => HyperVClient.ExtractAsync(path, "other.vhdx", Follower.None, ct));

            // Two images can have the same picture.
            File.Delete(path);
            await Task.WhenAll(
                HyperVClient.DownloadAsync(web, file, "it", Follower.None, ct),
                HyperVClient.DownloadAsync(web, file, "it", Follower.None, ct));

            // A download that was changed since is not used.
            await File.WriteAllTextAsync(path, "changed");
            await HyperVClient.DownloadAsync(web, file, "it", Follower.None, ct);
            Assert.Equal(await File.ReadAllBytesAsync(archive), await File.ReadAllBytesAsync(path));
            File.Delete(path);
        }
        finally
        {
            folder.Delete(true);
        }
    }

    [Fact]
    public async Task AFileWithAnotherHashIsRefused()
    {
        var folder = Directory.CreateTempSubdirectory("hvmanager-gallery-test");
        try
        {
            var source = Path.Join(folder.FullName, "disk.vhdx");
            await File.WriteAllTextAsync(source, "disk");
            var file = await FileOfAsync(source) with { Sha256 = new string('0', 64) };
            using var web = new HttpClient();
            var error = await Assert.ThrowsAsync<HvException>(
                () => HyperVClient.DownloadAsync(web, file, "it", Follower.None, CancellationToken.None));
            Assert.Equal(HvErrorKind.InvalidInput, error.Kind);
            Assert.False(File.Exists(file.LocalPath()));
        }
        finally
        {
            folder.Delete(true);
        }
    }
}

/// <summary>
/// Opt-in tests of the gallery against the local host: <c>HVMANAGER_LIVE_LOCAL=1</c> to read it, and
/// <c>HVMANAGER_LIVE_CRUD=1</c> to make a virtual machine of an image.
/// </summary>
public sealed class GalleryLiveTests
{
    private static bool IsEnabled(string variable) => Environment.GetEnvironmentVariable(variable) == "1";

    /// <summary>The list of Microsoft, or those of the administrator.</summary>
    [Fact]
    public async Task LiveTheGalleryHasImages()
    {
        if (!IsEnabled("HVMANAGER_LIVE_LOCAL"))
        {
            return;
        }

        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        await using (client)
        {
            var gallery = await client.GalleryAsync();
            Assert.All(gallery.Images, image => Assert.True(image.Disk.SizeBytes > 0, image.Name));
            Assert.NotEmpty(gallery.Images);
            Assert.NotNull(gallery.FreeBytes);
        }
    }

    [Fact]
    public async Task LiveAVirtualMachineComesFromTheGallery()
    {
        if (!IsEnabled("HVMANAGER_LIVE_CRUD"))
        {
            return;
        }

        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local());
        await using (client)
        {
            var disk = Path.Join(@"C:\ProgramData\Microsoft\Windows\Virtual Hard Disks", "hvmanager-e2e-gallery-source.vhdx");
            await client.CreateVhdAsync(new NewVhdSpec(disk, VhdFormat.Vhdx, VhdType.Dynamic, NewVhdContent.Blank(1ul << 30)));

            var own = Directory.CreateTempSubdirectory("hvmanager-gallery-live");
            try
            {
                var archive = Path.Join(own.FullName, "system.zip");
                using (var zip = ZipFile.Open(archive, ZipArchiveMode.Create))
                {
                    zip.CreateEntryFromFile(disk, "Disks/System.vhdx");
                }

                await client.DeleteHostFileAsync(disk);
                var hash = await HyperVClient.HashOfAsync(archive, Follower.None, CancellationToken.None);
                var list = Path.Join(own.FullName, "gallery.json");
                var text = """
                    { "images": [ {
                        "name": "Test", "publisher": "hvmanager", "version": "1", "description": [ "A blank disk." ],
                        "config": { "secureBoot": false, "enhancedSessionTransportType": "HvSocket", "boot": {
                            "bootSourceType": "File", "bootSourceDescription": "Test",
                            "firmwareDevicePath": "HD(1,GPT,34C98AC4-E5CD-4D4F-A9D2-4FC5F293D35F,0x800,0x64000)/\\EFI\\test.efi" } },
                        "disk": { "uri": "ADDRESS", "hash": "sha256:HASH", "archiveRelativePath": "disks/SYSTEM.vhdx" }, } ] }
                    """;
                await File.WriteAllTextAsync(
                    list,
                    text.Replace("ADDRESS", new Uri(archive).AbsoluteUri, StringComparison.Ordinal)
                        .Replace("HASH", hash, StringComparison.Ordinal));

                var gallery = await client.GalleryFromAsync([new Uri(list).AbsoluteUri]);
                Assert.Empty(gallery.Problems);
                var image = gallery.Images[0];
                Assert.True(image.Disk.SizeBytes > 0);

                var spec = new QuickCreateSpec { Name = "hvmanager-e2e-gallery", Processors = 1, StartupMemoryMb = 512 };
                var cancelled = new Follower();
                cancelled.Cancel();
                var error = await Assert.ThrowsAsync<HvException>(() => client.CreateFromGalleryAsync(image, spec, cancelled));
                Assert.Equal(HvErrorKind.Cancelled, error.Kind);
                Assert.False(File.Exists(image.Disk.LocalPath()));

                var steps = new List<string>();
                var follower = new Follower(step =>
                {
                    lock (steps)
                    {
                        steps.Add(step);
                    }
                });
                string? id = null;
                Exception? failure = null;
                try
                {
                    id = await client.CreateFromGalleryAsync(image, spec, follower);
                }
                catch (HvException e)
                {
                    failure = e;
                }

                var download = image.Disk.LocalPath();
                var isKept = File.Exists(download);
                File.Delete(download);
                Assert.Null(failure);
                var facts = await client.ConsoleFactsAsync(id!);
                var (settings, _) = await client.VmSettingsAsync(id!, null);
                await client.VmDeleteAsync(id!);
                var diskFile = settings.Drives.Select(drive => drive.File()).First(file => file is not null);
                await client.DeleteHostFileAsync(diskFile!);

                Assert.True(isKept && !File.Exists(Path.ChangeExtension(download, "vhdx")));
                Assert.False(settings.Security.HasSecureBoot);
                Assert.True(facts.UsesHyperVSocket);
                Assert.Contains(settings.BootOrder, entry => entry.Kind == BootEntryKind.File && entry.Description == "Test");
            }
            finally
            {
                own.Delete(true);
            }
        }
    }
}
