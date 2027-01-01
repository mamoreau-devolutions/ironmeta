namespace Devolutions.HvManager.Core;

// Exporting and importing virtual machines, and what has to be solved before a host accepts one: the Rust model/import.rs.

/// <summary>Names of the folders and files of an export.</summary>
public static class ImportConstants
{
    /// <summary>Name that Hyper-V gives to the folder of the definitions in an export.</summary>
    public const string DefinitionsFolder = "Virtual Machines";

    public const string CheckpointsFolder = "Snapshots";

    public const string DisksFolder = "Virtual Hard Disks";

    /// <summary>Extensions of the files that define a virtual machine.</summary>
    public static IReadOnlyList<string> DefinitionExtensions { get; } = ["vmcx", "xml", "exp"];
}

/// <summary>A virtual machine that a folder holds.</summary>
public sealed record VmDefinition
{
    /// <summary>The definition file.</summary>
    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public string Created { get; init; } = "";

    /// <summary>
    /// The folder of the export: that of the definition, or its parent when the definition is in a folder that Hyper-V names.
    /// </summary>
    public static string ExportFolder(string path)
    {
        var folder = HostPaths.HostParentFolder(path) ?? "";
        if (HostPaths.HostFileName(folder).Equals(ImportConstants.DefinitionsFolder, StringComparison.OrdinalIgnoreCase))
        {
            return HostPaths.HostParentFolder(folder) ?? folder;
        }

        return folder;
    }

    /// <summary>Where the checkpoints of an exported virtual machine are; null when the folder is not laid out as an export.</summary>
    public static string? CheckpointsFolder(string path)
    {
        if (HostPaths.HostParentFolder(path) is not { } folder)
        {
            return null;
        }

        return HostPaths.HostFileName(folder).Equals(ImportConstants.DefinitionsFolder, StringComparison.OrdinalIgnoreCase)
            ? HostPaths.HostJoin(ExportFolder(path), ImportConstants.CheckpointsFolder)
            : null;
    }

    /// <summary>The identifier that the virtual machine had, which is the name of its file.</summary>
    public static string OriginalId(string path)
    {
        var name = HostPaths.HostFileName(path);
        var dot = name.LastIndexOf('.');
        return dot >= 0 ? name[..dot] : name;
    }
}

public enum ImportKind
{
    /// <summary>Use the files where they are, and keep the identifier.</summary>
    InPlace,

    /// <summary>Copy the files, and keep the identifier.</summary>
    Restore,

    /// <summary>Copy the files, and give a new identifier.</summary>
    Copy,
}

public static class ImportKinds
{
    public static IReadOnlyList<ImportKind> All { get; } = [ImportKind.InPlace, ImportKind.Restore, ImportKind.Copy];

    public static string Label(this ImportKind kind) => kind switch
    {
        ImportKind.Restore => "Restore the virtual machine",
        ImportKind.Copy => "Copy the virtual machine",
        _ => "Register the virtual machine where it is",
    };

    public static string Note(this ImportKind kind) => kind switch
    {
        ImportKind.Restore => "Its files are copied, and it keeps its identifier.",
        ImportKind.Copy =>
            "Its files are copied, and it gets a new identifier. Choose this to import the same files more than once.",
        _ => "Its files stay in this folder, and it keeps its identifier.",
    };
}

/// <summary>Where the files of a virtual machine are, except its disks.</summary>
public sealed record VmFolders
{
    public string Configuration { get; init; } = "";

    public string Checkpoints { get; init; } = "";

    public string SmartPaging { get; init; } = "";

    public static VmFolders InOne(string folder)
    {
        ArgumentNullException.ThrowIfNull(folder);
        folder = folder.Trim();
        return new VmFolders { Configuration = folder, Checkpoints = folder, SmartPaging = folder };
    }

    public string? Problem() =>
        string.IsNullOrWhiteSpace(Configuration) || string.IsNullOrWhiteSpace(Checkpoints) || string.IsNullOrWhiteSpace(SmartPaging)
            ? "Enter a folder for the configuration, the checkpoints and the smart paging file."
            : null;
}

/// <summary>A virtual machine that the host prepares, which can still be changed or dropped.</summary>
public sealed record PlannedVm
{
    public string Id { get; init; } = "";

    public string Name { get; init; } = "";

    public VmFolders Folders { get; init; } = new();

    /// <summary>Names of the checkpoints whose files were not found.</summary>
    public IReadOnlyList<string> MissingCheckpoints { get; init; } = [];

    public bool HasDisks { get; init; }
}

/// <summary>A file that an import copies.</summary>
/// <param name="Parent">The disk that this one holds the changes of, as it is after the copy.</param>
public sealed record DiskCopy(string Source, string Destination, string? Parent);

/// <summary>A disk of a virtual machine or checkpoint, and the file that it gets.</summary>
/// <param name="Device">WMI path of the disk.</param>
public sealed record DiskLink(string Device, string Source, string Destination);

/// <summary>What an import does with the disks.</summary>
public sealed record DiskPlan
{
    public IReadOnlyList<DiskLink> Links { get; init; } = [];

    public IReadOnlyList<DiskCopy> Copies { get; init; } = [];

    /// <summary>Names of the disks that are neither in the folder nor where the virtual machine had them.</summary>
    public IReadOnlyList<string> Missing { get; init; } = [];

    /// <summary>The copies that end in the same file.</summary>
    public DiskCopy? Conflict()
    {
        for (var index = 0; index < Copies.Count; index++)
        {
            var copy = Copies[index];
            for (var other = 0; other < index; other++)
            {
                if (Copies[other].Destination.Equals(copy.Destination, StringComparison.OrdinalIgnoreCase))
                {
                    return copy;
                }
            }
        }

        return null;
    }
}

/// <summary>Something that stops a host from running a planned virtual machine.</summary>
public sealed record PlannedProblem
{
    /// <summary>WMI path of the device or settings that it is about.</summary>
    public string Source { get; init; } = "";

    /// <summary>The virtual machine or checkpoint that it is in.</summary>
    public string Owner { get; init; } = "";

    /// <summary>What the host says.</summary>
    public IReadOnlyList<string> Messages { get; init; } = [];

    public required Fix Fix { get; init; }

    public string Title => Fix switch
    {
        Fix.DiscardSavedState => "Saved state",
        Fix.Checkpoints => "Checkpoints",
        Fix.Disk => "Disk",
        Fix.Processors => "Processors",
        Fix.Memory => "Memory",
        Fix.Network => "Network connection",
        Fix.FibreChannel => "Fibre Channel adapter",
        Fix.Folders => "Folders",
        Fix.Groups => "Groups",
        _ => "Cannot be solved here",
    };

    /// <summary>Why the answer cannot be used.</summary>
    public string? Problem(VmSettingsHost host)
    {
        ArgumentNullException.ThrowIfNull(host);
        switch (Fix)
        {
            case Fix.DiscardSavedState { IsAccepted: false }:
                return "Discard the saved state, or cancel and start the virtual machine where it was saved.";
            case Fix.Checkpoints { Removes: false } checkpoints when string.IsNullOrWhiteSpace(checkpoints.Folder):
                return "Enter the folder of the checkpoints, or remove them.";
            case Fix.Disk { Removes: false } disk when string.IsNullOrWhiteSpace(disk.File):
                return "Choose a file for the disk, or remove the disk.";
            case Fix.Processors processors when processors.Count == 0 || processors.Count > host.LogicalProcessors:
                return $"The virtual machine can have from 1 to {host.LogicalProcessors} processors on this server.";
            case Fix.Memory { Settings: var settings }:
                {
                    var (least, most) = host.MemoryRangeMb;
                    var isOrdered = settings.MinimumMb <= settings.StartupMb && settings.StartupMb <= settings.MaximumMb;
                    if (settings.StartupMb < least || settings.StartupMb > most)
                    {
                        return $"The startup memory is from {least} to {most} MB.";
                    }

                    return !settings.IsDynamic || isOrdered ? null : "The startup memory is between the minimum and the maximum.";
                }

            case Fix.FibreChannel { Removes: false, Pool.Length: 0 }:
                return "Choose a resource pool for the Fibre Channel adapter, or remove the adapter.";
            case Fix.Folders { Value: var folders }:
                return folders.Problem();
            case Fix.Groups { IsAccepted: false }:
                return "Leave the groups that this server does not have.";
            case Fix.None:
                return "The server does not accept the virtual machine as it is.";
            default:
                return null;
        }
    }
}

/// <summary>The answer to a <see cref="PlannedProblem"/>.</summary>
public abstract record Fix
{
    private Fix()
    {
    }

    /// <summary>The host cannot resume the saved state.</summary>
    public sealed record DiscardSavedState(bool IsAccepted) : Fix;

    public sealed record Checkpoints(string Folder, bool Removes) : Fix;

    public sealed record Disk(string File, string Pool, bool Removes) : Fix;

    public sealed record Processors(uint Count, string Pool) : Fix;

    public sealed record Memory(MemorySettings Settings, string Pool) : Fix;

    /// <summary>Both empty for no connection.</summary>
    public sealed record Network(string Switch, string Pool) : Fix;

    public sealed record FibreChannel(string Pool, bool Removes) : Fix;

    public sealed record Folders(VmFolders Value) : Fix;

    public sealed record Groups(IReadOnlyList<string> Ids, bool IsAccepted) : Fix;

    /// <summary>Only possible outside of the import.</summary>
    public sealed record None : Fix;
}

/// <summary>The kinds of <see cref="PlannedProblem"/>, from the numbers of the messages of Hyper-V.</summary>
public enum ProblemKind
{
    SavedState,
    Checkpoints,
    Disk,
    Processors,
    Memory,
    Network,
    FibreChannel,
    Folders,
    Groups,
    Other,
}

public static class ProblemKinds
{
    public static ProblemKind FromMessage(uint id) => id switch
    {
        21016 or 24002 or 24004 or 24006 or 24008 or 25014 or 40004 or 40006 => ProblemKind.SavedState,
        40002 => ProblemKind.Checkpoints,
        40008 or 40010 or 12638 or 27106 or 32900 or 32906 or 32908 => ProblemKind.Disk,
        14390 or 14400 or 14410 or 14420 or 14424 => ProblemKind.Processors,
        (>= 40012 and <= 40040) or 23134 => ProblemKind.Memory,
        33010 or 33012 or 33014 => ProblemKind.Network,
        32172 or 32173 => ProblemKind.FibreChannel,
        13000 or 16350 or 16352 => ProblemKind.Folders,
        40046 => ProblemKind.Groups,
        _ => ProblemKind.Other,
    };
}

/// <summary>The checkpoints that an export takes along.</summary>
public abstract record ExportContent
{
    private ExportContent()
    {
    }

    /// <summary>The virtual machine with all its checkpoints.</summary>
    public static ExportContent Everything { get; } = new EverythingContent();

    /// <summary>The virtual machine as it is now, directly in the folder.</summary>
    public static ExportContent MachineOnly { get; } = new MachineOnlyContent();

    /// <summary>A checkpoint alone, as a virtual machine.</summary>
    public static ExportContent Checkpoint(string id) => new CheckpointContent(id);

    public sealed record EverythingContent : ExportContent;

    public sealed record MachineOnlyContent : ExportContent;

    /// <param name="Id">The <c>InstanceID</c> of the checkpoint.</param>
    public sealed record CheckpointContent(string Id) : ExportContent;
}

/// <summary>An export. It gets a folder with the name of the virtual machine, except for <see cref="ExportContent.MachineOnly"/>.</summary>
public sealed record ExportSpec(string VmId, string Folder, ExportContent Content)
{
    /// <summary>The folder that the export makes.</summary>
    public static string ResultFolder(string folder, string vmName) => HostPaths.HostJoin(folder, VmFileNames.FileNameOf(vmName));
}
