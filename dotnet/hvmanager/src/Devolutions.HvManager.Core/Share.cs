using System.ComponentModel;
using System.Diagnostics;
using System.IO.Compression;

namespace Devolutions.HvManager.Core;

/// <summary>Virtual machines in one file (<c>.vmcz</c>), to give to somebody else: an export, in a ZIP archive.</summary>
public static class Share
{
    /// <summary>The extension of a shared virtual machine.</summary>
    public const string ShareExtension = "vmcz";

    private const int Piece = 1024 * 1024;

    /// <summary>Write a virtual machine of this computer, without its checkpoints, to one file.</summary>
    public static async Task ShareVmAsync(
        this HyperVClient client, string vmId, string file, Follower follower, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(client);
        ArgumentNullException.ThrowIfNull(file);
        ArgumentNullException.ThrowIfNull(follower);
        if (!client.Config.IsLocal)
        {
            throw HvException.InvalidInput("Only a virtual machine of this computer can be shared: the file is made here.");
        }

        // On the same disk as the file, which needs about as much space.
        var folder = Path.ChangeExtension(file, "export");
        if (Directory.Exists(folder) || File.Exists(folder))
        {
            throw new IOException($"{folder} already exists.");
        }

        Directory.CreateDirectory(folder);
        try
        {
            if (OperatingSystem.IsWindows())
            {
                await OpenToHostAsync(folder, vmId, cancellationToken).ConfigureAwait(false);
            }

            await client.ExportVmAsync(new ExportSpec(vmId, folder, ExportContent.MachineOnly), follower, cancellationToken)
                .ConfigureAwait(false);
            await Task.Run(
                () =>
                {
                    try
                    {
                        Pack(folder, file, follower);
                    }
                    catch
                    {
                        // What is there is of no use. The error matters more than what is left.
                        TryDelete(file);
                        throw;
                    }
                },
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            try
            {
                Directory.Delete(folder, recursive: true);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Log.Warn($"Cannot delete the temporary folder {folder}", e);
            }
        }
    }

    /// <summary>Write the files of a folder to an archive.</summary>
    internal static void Pack(string folder, string archive, Follower follower)
    {
        var files = Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories).ToList();
        var total = files.Sum(f => new FileInfo(f).Length);
        using var output = File.Create(archive);
        using var zip = new ZipArchive(output, ZipArchiveMode.Create);
        var piece = new byte[Piece];
        long done = 0;
        long? shown = null;
        foreach (var file in files)
        {
            var name = Path.GetRelativePath(folder, file).Replace(Path.DirectorySeparatorChar, '/');
            using var entry = zip.CreateEntry(name, CompressionLevel.Optimal).Open();
            using var reader = File.OpenRead(file);
            while (true)
            {
                if (follower.IsCancelled)
                {
                    throw HvException.Cancelled();
                }

                var read = reader.Read(piece);
                if (read == 0)
                {
                    break;
                }

                entry.Write(piece.AsSpan(0, read));
                done += read;
                var percent = done * 100 / Math.Max(total, 1);
                if (shown != percent)
                {
                    shown = percent;
                    follower.Report($"Compressing ({percent}%)");
                }
            }
        }
    }

    /// <summary>Let the virtual machine write to a new folder, and this user read what it and the host write there.</summary>
    private static async Task OpenToHostAsync(string folder, string vmId, CancellationToken cancellationToken)
    {
        // As a quoted name and a quoted identifier.
        var user = await RunAsync("whoami", ["/user", "/fo", "csv", "/nh"], cancellationToken).ConfigureAwait(false);
        var sid = user.Trim().Split(',')[^1].Trim('"');
        await RunAsync(
            "icacls",
            [folder, "/grant", $"*{sid}:(OI)(CI)F", "/grant", $@"NT VIRTUAL MACHINE\{vmId}:(OI)(CI)M"],
            cancellationToken).ConfigureAwait(false);
    }

    private static async Task<string> RunAsync(string program, string[] arguments, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(program)
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var argument in arguments)
        {
            start.ArgumentList.Add(argument);
        }

        Process process;
        try
        {
            process = Process.Start(start) ?? throw new IOException($"Cannot start {program}");
        }
        catch (Win32Exception e)
        {
            throw new IOException($"Cannot start {program}", e);
        }

        using (process)
        {
            var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var error = process.StandardError.ReadToEndAsync(cancellationToken);
            await process.WaitForExitAsync(cancellationToken).ConfigureAwait(false);
            var text = await output.ConfigureAwait(false);
            var reason = await error.ConfigureAwait(false);
            return process.ExitCode == 0
                ? text
                : throw new IOException($"Cannot prepare the temporary folder: {reason.Trim()}");
        }
    }

    private static void TryDelete(string file)
    {
        try
        {
            File.Delete(file);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Log.Debug($"Cannot delete {file}", e);
        }
    }
}
