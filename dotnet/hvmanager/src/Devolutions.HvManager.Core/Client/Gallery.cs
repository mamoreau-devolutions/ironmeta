// The gallery of Quick Create: reading its lists, and making a virtual machine of one of its images.
//
// This computer downloads the images, so the gallery is only for its own virtual machines.

using System.IO.Compression;
using System.Security.Cryptography;

namespace Devolutions.HvManager.Core;

public sealed partial class HyperVClient
{
    /// <summary>The list of Microsoft.</summary>
    internal const string DefaultGalleryLocation = "https://go.microsoft.com/fwlink/?linkid=851584";

    private const string GalleryRegistry = @"\\.\root\default:StdRegProv";
    private const uint LocalMachineKey = 0x8000_0002;
    private const string GalleryRegistryKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization";
    private const int MaxListBytes = 16 * 1024 * 1024;
    private const int Piece = 1024 * 1024;

    private static readonly TimeSpan WebReadTimeout = TimeSpan.FromSeconds(60);

    private static int _nextDownload;

    /// <summary>The images that the gallery has for this computer.</summary>
    public async Task<Gallery> GalleryAsync(CancellationToken cancellationToken = default)
    {
        var locations = await GalleryLocationsAsync(cancellationToken).ConfigureAwait(false);
        return await GalleryFromAsync(locations, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>As <see cref="GalleryAsync"/>, from other lists: <c>https</c>, <c>http</c> and <c>file</c> addresses.</summary>
    public async Task<Gallery> GalleryFromAsync(IReadOnlyList<string> locations, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(locations);
        CheckIsLocal();
        var rows = await QueryInAsync(Cimv2Ns, "SELECT Version, OSArchitecture FROM Win32_OperatingSystem", cancellationToken)
            .ConfigureAwait(false);
        var system = rows.FirstOrDefault();
        var version = (system is null ? null : GalleryVersions.Parse(system.Text("Version"))) ?? [];
        var freeBytes = await FreeBytesForDisksAsync(cancellationToken).ConfigureAwait(false);
        var problems = new List<string>();
        if (system is not null && system.Text("OSArchitecture").ToUpperInvariant().Contains("ARM", StringComparison.Ordinal))
        {
            problems.Add("The images of the gallery are not for ARM processors.");
            return new Gallery { Problems = problems, FreeBytes = freeBytes };
        }

        using var web = WebClient();
        var checks = new List<(string Name, Task<GalleryImage> Image)>();
        foreach (var location in locations)
        {
            (IReadOnlyList<GalleryImage> Images, IReadOnlyList<string> Problems) list;
            try
            {
                var bytes = await ReadListAsync(web, location, cancellationToken).ConfigureAwait(false);
                list = GalleryLists.ParseGallery(bytes);
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                problems.Add($"Cannot read {location}: {e.Message}");
                continue;
            }

            problems.AddRange(list.Problems);
            foreach (var image in list.Images.Where(image => image.Suits(version)))
            {
                checks.Add((image.Name, LookUpAsync(web, image, cancellationToken)));
            }
        }

        var images = new List<GalleryImage>();
        foreach (var (name, check) in checks)
        {
            try
            {
                images.Add(await check.ConfigureAwait(false));
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                problems.Add($"{name} is not available: {e.Message}");
            }
        }

        return new Gallery { Images = images, Problems = problems, FreeBytes = freeBytes };
    }

    /// <summary>
    /// Download an image of the gallery, unless it was before, and make a virtual machine of it. <paramref name="spec"/> has
    /// all but the source, the generation and Secure Boot, which the image decides. Returns the identifier of the virtual
    /// machine.
    /// </summary>
    public async Task<string> CreateFromGalleryAsync(
        GalleryImage image, QuickCreateSpec spec, Follower follower, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(image);
        ArgumentNullException.ThrowIfNull(spec);
        ArgumentNullException.ThrowIfNull(follower);
        CheckIsLocal();
        string download;
        using (var web = WebClient())
        {
            download = await DownloadAsync(web, image.Disk, image.Name, follower, cancellationToken).ConfigureAwait(false);
        }

        using var extracted = image.ArchiveEntry is { } entry
            ? await ExtractAsync(download, entry, follower, cancellationToken).ConfigureAwait(false)
            : null;

        // The host closes a connection that waits for as long as a download takes.
        var client = await ConnectAsync(_config, cancellationToken).ConfigureAwait(false);
        await using (client.ConfigureAwait(false))
        {
            follower.Report("Creating the virtual machine…");
            return await client.QuickCreateVmAsync(
                spec with
                {
                    Source = extracted?.Path ?? download,
                    Generation = 2,
                    SecureBoot = image.HasSecureBoot ? SecureBootSetup.Default : SecureBootSetup.Off,
                    UsesHyperVSocket = image.UsesHyperVSocket,
                    BootSource = image.BootSource,
                },
                cancellationToken).ConfigureAwait(false);
        }
    }

    private void CheckIsLocal()
    {
        if (!_config.IsLocal)
        {
            throw HvException.InvalidInput("The gallery is only for this computer, which downloads the images itself.");
        }
    }

    /// <summary>The addresses of the lists: an administrator can replace that of Microsoft.</summary>
    private async Task<IReadOnlyList<string>> GalleryLocationsAsync(CancellationToken cancellationToken)
    {
        List<string> locations;
        try
        {
            var output = await _wmi.InvokeAsync(
                GalleryRegistry,
                "GetMultiStringValue",
                [("hDefKey", LocalMachineKey), ("sSubKeyName", GalleryRegistryKey), ("sValueName", "GalleryLocations")],
                cancellationToken).ConfigureAwait(false);
            locations = ArrayStrings(output, "sValue");
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            Log.Warn("Cannot read where the gallery is", e);
            locations = [];
        }

        return locations.Count == 0 ? [DefaultGalleryLocation] : locations;
    }

    /// <summary>What is free on the drive where the host keeps its virtual hard disks.</summary>
    private async Task<ulong?> FreeBytesForDisksAsync(CancellationToken cancellationToken)
    {
        var folder = (await HostSettingsAsync(cancellationToken).ConfigureAwait(false)).DefaultVhdPath;
        var drives = await ListDrivesAsync(cancellationToken).ConfigureAwait(false);
        var drive = drives.FirstOrDefault(drive =>
            folder.Length >= drive.Name.Length && folder.AsSpan(0, drive.Name.Length).Equals(drive.Name, StringComparison.OrdinalIgnoreCase));
        return drive?.FreeBytes;
    }

    private static HttpClient WebClient() =>
        new(new SocketsHttpHandler { ConnectTimeout = TimeSpan.FromSeconds(30) }) { Timeout = Timeout.InfiniteTimeSpan };

    /// <summary>An address: a file of this computer or of its network (<c>File</c> set), or something on the web.</summary>
    private static (string? File, Uri? Web) Place(string uri)
    {
        var wrong = HvException.InvalidInput($"'{uri}' is not an address.");
        if (!Uri.TryCreate(uri, UriKind.Absolute, out var url))
        {
            throw wrong;
        }

        return url.Scheme switch
        {
            // Windows paths are file addresses to Uri, not to the Rust Url.
            "file" when uri.StartsWith("file:", StringComparison.OrdinalIgnoreCase) => (url.LocalPath, null),
            "http" or "https" => (null, url),
            _ => throw wrong,
        };
    }

    /// <summary>Reads a piece of an answer, in at most <see cref="WebReadTimeout"/>.</summary>
    private static async Task<int> ReadPieceAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(WebReadTimeout);
        try
        {
            return await stream.ReadAsync(buffer, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new IOException("The server does not answer.");
        }
    }

    private static async Task<byte[]> ReadListAsync(HttpClient web, string location, CancellationToken cancellationToken)
    {
        var (file, url) = Place(location);
        if (file is not null)
        {
            return await File.ReadAllBytesAsync(file, cancellationToken).ConfigureAwait(false);
        }

        using var response = await web.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            using var list = new MemoryStream();
            var buffer = new byte[64 * 1024];
            int read;
            while ((read = await ReadPieceAsync(stream, buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                list.Write(buffer, 0, read);
                if (list.Length > MaxListBytes)
                {
                    throw HvException.InvalidInput("It is too long for a list.");
                }
            }

            return list.ToArray();
        }
    }

    /// <summary>Learn the size of the disk, and get the picture. An image without its picture is as good.</summary>
    private static async Task<GalleryImage> LookUpAsync(HttpClient web, GalleryImage image, CancellationToken cancellationToken)
    {
        ulong size;
        var (file, url) = Place(image.Disk.Uri);
        if (file is not null)
        {
            size = (ulong)new FileInfo(file).Length;
        }
        else
        {
            using var request = new HttpRequestMessage(HttpMethod.Head, url);
            using var response = await web.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
                .ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            size = response.Content.Headers.ContentLength is { } length and >= 0 ? (ulong)length : 0;
        }

        image = image with { Disk = image.Disk with { SizeBytes = size } };
        if (image.Picture is { } picture)
        {
            try
            {
                await DownloadAsync(web, picture, "the picture", Follower.None, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
            {
                Log.Warn($"Cannot get the picture of the image {image.Name}", e);
                image = image with { Picture = null };
            }
        }

        return image;
    }

    /// <summary>Get a file, unless it is already here, and check that it is what the list tells.</summary>
    internal static async Task<string> DownloadAsync(
        HttpClient web, GalleryFile file, string label, Follower follower, CancellationToken cancellationToken)
    {
        var path = file.LocalPath();
        if (File.Exists(path))
        {
            try
            {
                await VerifyAsync(path, file, follower, cancellationToken).ConfigureAwait(false);
                return path;
            }
            catch (HvException e) when (e.Kind == HvErrorKind.InvalidInput)
            {
                File.Delete(path);
            }
        }

        // The name is free until the file is complete. Images can share a picture, which two then get at once.
        var number = Interlocked.Increment(ref _nextDownload) - 1;
        using var partial = new TemporaryFile(Path.ChangeExtension(path, $"{Environment.ProcessId}-{number}.part"));
        await FetchAsync(web, file, partial.Path, label, follower, cancellationToken).ConfigureAwait(false);
        await VerifyAsync(partial.Path, file, follower, cancellationToken).ConfigureAwait(false);
        File.Move(partial.Path, path, true);
        return path;
    }

    private static async Task FetchAsync(
        HttpClient web, GalleryFile file, string path, string label, Follower follower, CancellationToken cancellationToken)
    {
        var (source, url) = Place(file.Uri);
        if (source is not null)
        {
            var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read, Piece, true);
            await using (input.ConfigureAwait(false))
            {
                var copied = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, Piece, true);
                await using (copied.ConfigureAwait(false))
                {
                    await CopyAsync(input, (ulong)input.Length, $"Copying {label}", follower, copied, cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            return;
        }

        follower.Report($"Downloading {label}…");
        using var response = await web.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, cancellationToken)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var total = response.Content.Headers.ContentLength is { } length and >= 0 ? (ulong)length : file.SizeBytes;
        var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var output = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, Piece, true);
            await using (output.ConfigureAwait(false))
            {
                await CopyAsync(stream, total, $"Downloading {label}", follower, output, cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Check the hash of a file. A wrong one is an <see cref="HvErrorKind.InvalidInput"/>.</summary>
    private static async Task VerifyAsync(string path, GalleryFile file, Follower follower, CancellationToken cancellationToken)
    {
        if (await HashOfAsync(path, follower, cancellationToken).ConfigureAwait(false) == file.Sha256)
        {
            return;
        }

        throw HvException.InvalidInput(
            $"What was downloaded from {file.Uri} is not what the gallery describes: its hash is another.");
    }

    internal static async Task<string> HashOfAsync(string path, Follower follower, CancellationToken cancellationToken)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, Piece, true);
        await using (input.ConfigureAwait(false))
        {
            await CopyAsync(input, (ulong)input.Length, "Checking the download", follower, null, cancellationToken, hash)
                .ConfigureAwait(false);
        }

        return Convert.ToHexStringLower(hash.GetHashAndReset());
    }

    /// <summary>Write the disk of an archive next to it.</summary>
    internal static async Task<TemporaryFile> ExtractAsync(
        string archive, string entry, Follower follower, CancellationToken cancellationToken)
    {
        var zip = await ZipFile.OpenReadAsync(archive, cancellationToken).ConfigureAwait(false);
        await using (zip.ConfigureAwait(false))
        {
            var wanted = entry.Replace('\\', '/');
            var found = zip.Entries.FirstOrDefault(e => e.FullName.Equals(wanted, StringComparison.OrdinalIgnoreCase))
                ?? throw HvException.NotFound("File in the archive", entry);
            var dot = found.FullName.LastIndexOf('.');
            var extension = dot < 0 ? "" : found.FullName[(dot + 1)..];
            extension = extension.Equals("vhd", StringComparison.OrdinalIgnoreCase) ? "vhd"
                : extension.Equals("iso", StringComparison.OrdinalIgnoreCase) ? "iso"
                : "vhdx";
            var extracted = new TemporaryFile(Path.ChangeExtension(archive, extension));
            try
            {
                var source = await found.OpenAsync(cancellationToken).ConfigureAwait(false);
                await using (source.ConfigureAwait(false))
                {
                    var output = new FileStream(extracted.Path, FileMode.Create, FileAccess.Write, FileShare.None, Piece, true);
                    await using (output.ConfigureAwait(false))
                    {
                        await CopyAsync(
                            source, (ulong)found.Length, "Extracting the virtual hard disk", follower, output, cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
            }
            catch
            {
                extracted.Dispose();
                throw;
            }

            return extracted;
        }
    }

    /// <summary>Read all, in pieces, until the user cancels.</summary>
    private static async Task CopyAsync(
        Stream source,
        ulong length,
        string label,
        Follower follower,
        Stream? output,
        CancellationToken cancellationToken,
        IncrementalHash? hash = null)
    {
        var progress = new Progress(label, length);
        var buffer = new byte[Piece];
        while (true)
        {
            var read = await ReadPieceAsync(source, buffer, cancellationToken).ConfigureAwait(false);
            progress.Advance(read, follower);
            if (read == 0)
            {
                return;
            }

            hash?.AppendData(buffer, 0, read);
            if (output is not null)
            {
                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }
    }

    /// <summary>A file that is deleted at the end.</summary>
    internal sealed class TemporaryFile(string path) : IDisposable
    {
        public string Path { get; } = path;

        public void Dispose()
        {
            try
            {
                File.Delete(Path);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Log.Warn($"Cannot delete the temporary file {Path}", e);
            }
        }
    }

    /// <summary>Tells each percent once.</summary>
    private sealed class Progress(string label, ulong total)
    {
        private ulong _done;
        private ulong? _shown;

        public void Advance(int bytes, Follower follower)
        {
            if (follower.IsCancelled)
            {
                throw HvException.Cancelled();
            }

            _done += (ulong)bytes;
            var percent = Math.Min(_done * 100 / Math.Max(total, 1), 100);
            if (total > 0 && _shown != percent)
            {
                _shown = percent;
                follower.Report($"{label} ({percent}%)");
            }
        }
    }
}
