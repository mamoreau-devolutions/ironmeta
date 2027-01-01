namespace Devolutions.HvManager.Core;

/// <summary>What Quick Create asks for. The rest is as the host has it.</summary>
public sealed record QuickCreateSpec
{
    public string Name { get; init; } = "";

    public byte Generation { get; init; }

    public uint? Processors { get; init; }

    public ulong StartupMemoryMb { get; init; }

    public string? SwitchId { get; init; }

    /// <summary>An image to install from, or a virtual hard disk to copy; may be empty.</summary>
    public string Source { get; init; } = "";

    /// <summary>Size of the disk when <see cref="Source"/> is not one.</summary>
    public ulong DiskSizeGb { get; init; }

    public SecureBootSetup SecureBoot { get; init; } = SecureBootSetup.Default;

    /// <summary>Whether enhanced sessions go through a Hyper-V socket, as Linux has them.</summary>
    public bool UsesHyperVSocket { get; init; }

    /// <summary>Another thing to start from than the source.</summary>
    public BootSource? BootSource { get; init; }
}

/// <summary>A new virtual machine.</summary>
public sealed record NewVmSpec
{
    public string Name { get; init; } = "";

    /// <summary>Folder in which the virtual machine gets a folder of its own; null for the default one of the host.</summary>
    public string? StorePath { get; init; }

    public byte Generation { get; init; }

    /// <summary>Null for half of those of the host.</summary>
    public uint? Processors { get; init; }

    public ulong StartupMemoryMb { get; init; }

    public bool DynamicMemory { get; init; }

    public string? SwitchId { get; init; }

    public NewVmDisk Disk { get; init; } = NewVmDisk.None;

    public InstallSource Installation { get; init; } = InstallSource.Later;

    public SecureBootSetup SecureBoot { get; init; } = SecureBootSetup.Default;

    /// <summary>Whether enhanced sessions go through a Hyper-V socket, as Linux has them.</summary>
    public bool UsesHyperVSocket { get; init; }

    /// <summary>Another thing to start from than <see cref="Installation"/>, for the second generation.</summary>
    public BootSource? BootSource { get; init; }
}

/// <summary>The first hard disk of a new virtual machine.</summary>
public abstract record NewVmDisk
{
    private NewVmDisk()
    {
    }

    public static NewVmDisk None { get; } = new NoDisk();

    /// <summary>Make a dynamically expanding VHDX file.</summary>
    public static NewVmDisk New(string path, ulong sizeGb) => new NewDisk(path, sizeGb);

    public static NewVmDisk Existing(string path) => new ExistingDisk(path);

    /// <summary>Make a copy of another disk.</summary>
    public static NewVmDisk Copy(string source, string path) => new CopyDisk(source, path);

    public sealed record NoDisk : NewVmDisk;

    public sealed record NewDisk(string Path, ulong SizeGb) : NewVmDisk;

    public sealed record ExistingDisk(string Path) : NewVmDisk;

    public sealed record CopyDisk(string Source, string Path) : NewVmDisk;
}

/// <summary>Where the operating system of a new virtual machine is installed from.</summary>
public abstract record InstallSource
{
    private InstallSource()
    {
    }

    public static InstallSource Later { get; } = new LaterSource();

    public static InstallSource Network { get; } = new NetworkSource();

    public static InstallSource Image(string path) => new ImageSource(path);

    /// <summary>A DVD drive of the host, for the first generation.</summary>
    public static InstallSource HostDvd(string id) => new HostDvdSource(id);

    /// <summary>A virtual floppy disk, for the first generation.</summary>
    public static InstallSource Floppy(string path) => new FloppySource(path);

    public sealed record LaterSource : InstallSource;

    public sealed record ImageSource(string Path) : InstallSource;

    public sealed record HostDvdSource(string Id) : InstallSource;

    public sealed record FloppySource(string Path) : InstallSource;

    public sealed record NetworkSource : InstallSource;
}

/// <summary>Secure Boot of a new virtual machine of the second generation.</summary>
public abstract record SecureBootSetup
{
    private SecureBootSetup()
    {
    }

    /// <summary>As the host sets it up.</summary>
    public static SecureBootSetup Default { get; } = new DefaultSetup();

    public static SecureBootSetup Off { get; } = new OffSetup();

    /// <summary>Identifier of the template.</summary>
    public static SecureBootSetup Template(string id) => new TemplateSetup(id);

    public sealed record DefaultSetup : SecureBootSetup;

    public sealed record OffSetup : SecureBootSetup;

    public sealed record TemplateSetup(string Id) : SecureBootSetup;
}

public static class VmFileNames
{
    /// <summary>The name of a virtual machine as part of a path.</summary>
    public static string FileNameOf(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        var cleaned = new string(
        [
            .. name.Trim().Select(character => character is '\\' or '/' or ':' or '*' or '?' or '"' or '<' or '>' or '|'
                || char.IsControl(character)
                    ? '_'
                    : character),
        ]);

        // Windows drops them from the end of names.
        return cleaned.TrimEnd('.', ' ');
    }
}
