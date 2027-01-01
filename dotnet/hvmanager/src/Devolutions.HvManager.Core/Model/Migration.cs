namespace Devolutions.HvManager.Core;

// Moving virtual machines to another host, or their files to other folders: the Rust model/migration.rs.

public enum MoveItemKind
{
    /// <summary>A virtual hard disk that the virtual machine uses now.</summary>
    Disk,

    /// <summary>A virtual hard disk that only a checkpoint uses.</summary>
    CheckpointDisk,

    /// <summary>A disk that others hold the changes of; it has no device of its own.</summary>
    ParentDisk,
    Configuration,
    Checkpoints,
    SmartPaging,
}

public static class MoveItemKinds
{
    public static string Label(this MoveItemKind kind) => kind switch
    {
        MoveItemKind.CheckpointDisk => "Virtual hard disk of a checkpoint",
        MoveItemKind.ParentDisk => "Parent of a virtual hard disk",
        MoveItemKind.Configuration => "Configuration",
        MoveItemKind.Checkpoints => "Checkpoints",
        MoveItemKind.SmartPaging => "Smart paging file",
        _ => "Virtual hard disk",
    };

    public static bool IsDisk(this MoveItemKind kind) =>
        kind is MoveItemKind.Disk or MoveItemKind.CheckpointDisk or MoveItemKind.ParentDisk;
}

/// <summary>A part of a virtual machine that can be moved on its own.</summary>
public sealed record MoveItem
{
    public MoveItemKind Kind { get; init; }

    /// <summary>WMI path of a disk.</summary>
    public string Device { get; init; } = "";

    /// <summary>Name of a disk: that of its file without the changes since the checkpoints.</summary>
    public string Name { get; init; } = "";

    /// <summary>File of a disk, as it is now; folder of the rest.</summary>
    public string Path { get; init; } = "";

    /// <summary><c>0</c> when it is not known.</summary>
    public ulong SizeBytes { get; init; }

    /// <summary>Resource pool of a disk.</summary>
    public string Pool { get; init; } = "";

    public string Folder() => Kind.IsDisk() ? HostPaths.HostParentFolder(Path) ?? "" : Path;

    public string Label() => Kind.IsDisk() ? $"{Kind.Label()}: {Name}" : Kind.Label();
}

/// <summary>What the Move Wizard has to know about a virtual machine and its host.</summary>
public sealed record MoveSource
{
    public string VmId { get; init; } = "";

    public string VmName { get; init; } = "";

    public VmState State { get; init; }

    public IReadOnlyList<MoveItem> Items { get; init; } = [];

    /// <summary>Whether the virtual machine has disks that other machines share, which stay where they are.</summary>
    public bool HasSharedDisks { get; init; }

    /// <summary>Whether it has disks that hold user profiles, which Remote Desktop Services keeps in place.</summary>
    public bool HasProfileDisks { get; init; }

    /// <summary>The smart paging file cannot move while it is used.</summary>
    public bool IsPaging { get; init; }

    /// <summary>Whether the host can send virtual machines to other hosts at all: Windows clients cannot.</summary>
    public bool CanMigrate { get; init; }

    /// <summary>Whether live migrations are turned on.</summary>
    public bool IsMigrationEnabled { get; init; }

    public IReadOnlyList<string> DiskPools { get; init; } = [];

    /// <summary>Disks in resource pools need a place of their own.</summary>
    public bool UsesPools() => Items.Any(item => item.Pool.Length != 0);

    public ulong SizeBytes() => Items.Aggregate(0UL, (sum, item) => sum + item.SizeBytes);
}

/// <summary>The host that a virtual machine moves to.</summary>
public sealed record MoveDestination
{
    /// <summary>As it was typed, to connect to.</summary>
    public string Host { get; init; } = "";

    /// <summary>Its full name, for the host that sends the virtual machine.</summary>
    public string Name { get; init; } = "";

    /// <summary>Where it accepts migrations.</summary>
    public IReadOnlyList<string> Addresses { get; init; } = [];

    public bool UsesSmb { get; init; }

    public bool UsesCompression { get; init; }

    public IReadOnlyList<string> DiskPools { get; init; } = [];

    public IReadOnlyList<HostDrive> Drives { get; init; } = [];

    public string Method() => UsesSmb ? "SMB" : UsesCompression ? "TCP/IP with compression" : "TCP/IP";
}

/// <summary>An item with the folder that it gets.</summary>
public sealed record ItemMove(MoveItem Item, string Folder, string Pool)
{
    internal bool Changes()
    {
        static bool Same(string a, string b) =>
            a.TrimEnd('\\').Equals(b.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        return !Same(Folder.Trim(), Item.Folder()) || !string.Equals(Pool, Item.Pool, StringComparison.Ordinal);
    }
}

/// <summary>Where the files go.</summary>
public abstract record MoveFiles
{
    private MoveFiles()
    {
    }

    /// <summary>Nowhere: the other host reaches them where they are.</summary>
    public static MoveFiles Stay { get; } = new StayFiles();

    /// <summary>To the folders that the other host has for them.</summary>
    public static MoveFiles HostFolders { get; } = new HostFolderFiles();

    public static MoveFiles OneFolder(string folder) => new OneFolderFiles(folder);

    public static MoveFiles Items(IReadOnlyList<ItemMove> moves) => new ItemFiles(moves);

    public sealed record StayFiles : MoveFiles;

    public sealed record HostFolderFiles : MoveFiles;

    public sealed record OneFolderFiles(string Folder) : MoveFiles;

    public sealed record ItemFiles(IReadOnlyList<ItemMove> Moves) : MoveFiles;
}

public sealed record MoveSpec
{
    public MoveSource Source { get; init; } = new();

    /// <summary>Null to move the files only.</summary>
    public MoveDestination? Destination { get; init; }

    public MoveFiles Files { get; init; } = MoveFiles.HostFolders;

    /// <summary>Folders of the virtual machine that the other host could not make, and what to use in their place.</summary>
    public VmFolders? Folders { get; init; }

    /// <summary>What moves, and where.</summary>
    public IReadOnlyList<ItemMove> Moves()
    {
        var isLocal = Destination is null;
        bool CanMove(MoveItem item) => !(isLocal && Source.IsPaging && item.Kind == MoveItemKind.SmartPaging);

        IEnumerable<ItemMove> moves = Files switch
        {
            // The parents follow their disks.
            MoveFiles.OneFolderFiles one => Source.Items
                .Where(item => item.Kind != MoveItemKind.ParentDisk)
                .Select(item => new ItemMove(
                    item,
                    item.Kind.IsDisk() ? HostPaths.HostJoin(one.Folder.Trim(), ImportConstants.DisksFolder) : one.Folder.Trim(),
                    "")),
            MoveFiles.ItemFiles items => items.Moves,
            _ => [],
        };

        // On another host, the same folder is another place.
        return [.. moves.Where(moved => CanMove(moved.Item) && (!isLocal || moved.Changes()))];
    }

    public string? Problem()
    {
        var moves = Moves();
        var isMissing = Files switch
        {
            MoveFiles.OneFolderFiles one => string.IsNullOrWhiteSpace(one.Folder),
            MoveFiles.ItemFiles items => items.Moves.Any(moved => string.IsNullOrWhiteSpace(moved.Folder)),
            _ => false,
        };
        if (isMissing)
        {
            return "Enter the new folder.";
        }

        return Destination is null && moves.Count == 0 ? "Everything is already there: nothing would move." : null;
    }
}

/// <summary>How an attempt to move a virtual machine ended.</summary>
public abstract record MoveOutcome
{
    private MoveOutcome()
    {
    }

    public static MoveOutcome Moved { get; } = new MovedOutcome();

    public sealed record MovedOutcome : MoveOutcome;

    /// <summary>The other host has a planned virtual machine, with problems to solve before the move can go on.</summary>
    public sealed record Problems(IReadOnlyList<PlannedProblem> List, VmSettingsHost Host) : MoveOutcome;

    /// <summary>The other host could not make the folders of the virtual machine.</summary>
    public sealed record Folders(VmFolders Value, string Message) : MoveOutcome;
}
