namespace Devolutions.HvManager.Core;

// Virtual hard disk files: what they are, how they are made and what can be done to them. The Rust model/storage.rs.

/// <summary>Virtual hard disk format: the values are the CIM codes. The default of Rust is <see cref="Vhdx"/>.</summary>
public enum VhdFormat : ushort
{
    Vhd = 2,
    Vhdx = 3,
    Vhds = 4,
}

public static class VhdFormats
{
    public static IReadOnlyList<VhdFormat> All { get; } = [VhdFormat.Vhdx, VhdFormat.Vhd, VhdFormat.Vhds];

    public static VhdFormat FromCim(ushort value) => value switch
    {
        2 => VhdFormat.Vhd,
        4 => VhdFormat.Vhds,
        _ => VhdFormat.Vhdx,
    };

    public static string Label(this VhdFormat format) => format switch
    {
        VhdFormat.Vhd => "VHD",
        VhdFormat.Vhds => "VHD Set (VHDS)",
        _ => "VHDX",
    };

    public static string Extension(this VhdFormat format) => format switch
    {
        VhdFormat.Vhd => "vhd",
        VhdFormat.Vhds => "vhds",
        _ => "vhdx",
    };

    /// <summary>The largest disk that the format holds.</summary>
    public static ulong MaxSizeGb(this VhdFormat format) => format == VhdFormat.Vhd ? 2040UL : 64 * 1024;
}

/// <summary>Virtual hard disk allocation type: the values are the CIM codes. The default of Rust is <see cref="Dynamic"/>.</summary>
public enum VhdType : ushort
{
    Fixed = 2,
    Dynamic = 3,
    Differencing = 4,
}

public static class VhdTypes
{
    public static VhdType FromCim(ushort value) => value switch
    {
        2 => VhdType.Fixed,
        4 => VhdType.Differencing,
        _ => VhdType.Dynamic,
    };

    public static string Label(this VhdType type) => type switch
    {
        VhdType.Fixed => "Fixed size",
        VhdType.Differencing => "Differencing",
        _ => "Dynamically expanding",
    };
}

/// <summary>An action of the Edit wizard.</summary>
public enum VhdAction
{
    Compact,
    Convert,
    Expand,
    Shrink,
    Merge,
    Reconnect,
}

/// <summary>What the Inspect dialog and the Edit wizard know about a virtual hard disk.</summary>
public sealed record VirtualHardDiskInfo
{
    private const ulong Gb = 1024 * 1024 * 1024;

    public string Path { get; init; } = "";

    public VhdFormat Format { get; init; } = VhdFormat.Vhdx;

    public VhdType DiskType { get; init; } = VhdType.Dynamic;

    public ulong MaxInternalSizeBytes { get; init; }

    public ulong FileSizeBytes { get; init; }

    /// <summary>The size to which the disk can shrink: after its last partition. Null when it does not tell.</summary>
    public ulong? MinInternalSizeBytes { get; init; }

    public string ParentPath { get; init; } = "";

    public uint BlockSizeBytes { get; init; }

    public uint LogicalSectorSize { get; init; }

    public uint PhysicalSectorSize { get; init; }

    public uint? FragmentationPercent { get; init; }

    public bool InUse { get; init; }

    /// <summary>Why the disk cannot be read through its parents: one is missing, or is not the one it was made from.</summary>
    public string? ChainProblem { get; init; }

    /// <summary>What Hyper-V can do with the disk as it is.</summary>
    public IReadOnlyList<VhdAction> Actions()
    {
        if (ChainProblem is not null)
        {
            return [VhdAction.Reconnect];
        }

        var isDifferencing = DiskType == VhdType.Differencing;
        var isVhd = Format == VhdFormat.Vhd;
        var isSet = Format == VhdFormat.Vhds;
        var actions = new List<VhdAction>();
        if (!InUse)
        {
            actions.Add(VhdAction.Compact);
            if (!isSet)
            {
                actions.Add(VhdAction.Convert);
            }
        }

        if (MaxInternalSizeBytes < Format.MaxSizeGb() * Gb && !(isVhd && (isDifferencing || InUse)))
        {
            actions.Add(VhdAction.Expand);
        }

        if (ShrinkRangeGb() is not null)
        {
            actions.Add(VhdAction.Shrink);
        }

        if (isDifferencing && !isSet)
        {
            actions.Add(VhdAction.Merge);
        }

        return actions;
    }

    /// <summary>Sizes that the disk can grow to.</summary>
    public (ulong Smallest, ulong Largest) ExpandRangeGb()
    {
        var largest = Format.MaxSizeGb();
        return (Math.Min((MaxInternalSizeBytes / Gb) + 1, largest), largest);
    }

    /// <summary>Sizes that the disk can shrink to.</summary>
    public (ulong Smallest, ulong Largest)? ShrinkRangeGb()
    {
        if (Format == VhdFormat.Vhd || MinInternalSizeBytes is not { } min || MaxInternalSizeBytes == 0)
        {
            return null;
        }

        var smallest = Math.Max((min / Gb) + (min % Gb == 0 ? 0UL : 1UL), 1);
        var largest = (MaxInternalSizeBytes - 1) / Gb;
        return smallest <= largest ? (smallest, largest) : null;
    }
}

/// <summary>What a new virtual hard disk holds.</summary>
public abstract record NewVhdContent
{
    private NewVhdContent()
    {
    }

    public static NewVhdContent Blank(ulong sizeBytes) => new BlankContent(sizeBytes);

    /// <summary>The changes to another disk.</summary>
    public static NewVhdContent Differences(string parentPath) => new DifferencesContent(parentPath);

    /// <summary>A copy of a virtual hard disk, or of a disk of the host such as <c>\\.\PHYSICALDRIVE1</c>.</summary>
    public static NewVhdContent Copy(string sourcePath) => new CopyContent(sourcePath);

    public sealed record BlankContent(ulong SizeBytes) : NewVhdContent;

    public sealed record DifferencesContent(string ParentPath) : NewVhdContent;

    public sealed record CopyContent(string SourcePath) : NewVhdContent;
}

/// <summary>Specification submitted by the New Virtual Hard Disk Wizard.</summary>
/// <param name="DiskType">Fixed or dynamic. Differencing disks take the type of their content.</param>
public sealed record NewVhdSpec(string Path, VhdFormat Format, VhdType DiskType, NewVhdContent Content);

/// <summary>Operation submitted by the Edit Virtual Hard Disk Wizard.</summary>
public abstract record EditVhdOperation
{
    private EditVhdOperation()
    {
    }

    public sealed record Compact(string Path, VhdFormat Format) : EditVhdOperation;

    /// <summary>Expand or shrink.</summary>
    public sealed record Resize(string Path, ulong NewSizeBytes) : EditVhdOperation;

    /// <summary>
    /// Copy to a new disk. The copy of a differencing disk has the content of its parents too, unless it is a differencing
    /// disk as well.
    /// </summary>
    /// <param name="ParentPath">The parent of the copy, when it is a differencing disk.</param>
    public sealed record Convert(
        string SourcePath, string DestinationPath, VhdFormat Format, VhdType DiskType, string ParentPath) : EditVhdOperation;

    /// <summary>Write the changes of a differencing disk to its parent, and delete it.</summary>
    public sealed record MergeToParent(string Path, string ParentPath) : EditVhdOperation;

    /// <param name="IgnoresMismatch">Accept a parent that is not the one that the disk was made from.</param>
    public sealed record Reconnect(string Path, string ParentPath, bool IgnoresMismatch) : EditVhdOperation;
}

/// <summary>A disk of the host whose content can be copied.</summary>
public sealed record PhysicalDisk
{
    /// <summary><c>\\.\PHYSICALDRIVE0</c>.</summary>
    public string Path { get; init; } = "";

    public string Name { get; init; } = "";

    public ulong SizeBytes { get; init; }
}
