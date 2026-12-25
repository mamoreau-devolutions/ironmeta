using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi;

public enum StoragePartitionStyle
{
    /// <summary>The disk is not initialized.</summary>
    None = 0,
    Mbr = 1,
    Gpt = 2,
}

public enum StorageHealth
{
    Healthy = 0,
    Warning = 1,
    Unhealthy = 2,
    Unknown = 5,
}

/// <summary>A disk, as Windows sees it: <c>MSFT_Disk</c>.</summary>
/// <param name="Number">Its number.</param>
/// <param name="Name">Such as <c>Virtual HD</c>.</param>
/// <param name="SerialNumber">Often empty.</param>
/// <param name="Size">In octets.</param>
/// <param name="LargestFreeExtent">The most that a new partition can have, in octets.</param>
/// <param name="PartitionStyle">Its partition table.</param>
/// <param name="PartitionCount">How many partitions it has.</param>
/// <param name="Bus">
/// <c>BusType</c>: 3 is ATA, 7 USB, 9 iSCSI, 10 SAS, 11 SATA, 16 Storage Spaces, 17 NVMe.
/// </param>
/// <param name="IsOffline">Whether the server does not use it.</param>
/// <param name="IsReadOnly">Whether the server refuses to write on it.</param>
/// <param name="IsBoot">Whether it has the Windows that runs.</param>
/// <param name="IsSystem">Whether the server starts from it.</param>
/// <param name="Health">How it is.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record StorageDisk(
    uint Number,
    string Name,
    string SerialNumber,
    ulong Size,
    ulong LargestFreeExtent,
    StoragePartitionStyle PartitionStyle,
    uint PartitionCount,
    ushort Bus,
    bool IsOffline,
    bool IsReadOnly,
    bool IsBoot,
    bool IsSystem,
    StorageHealth Health,
    WmiRow Row,
    string Path)
{
    internal static StorageDisk From(WmiRow row) => new(
        row.GetValue<uint>("Number") ?? 0,
        row.GetString("FriendlyName") ?? "",
        row.GetString("SerialNumber")?.Trim() ?? "",
        row.GetValue<ulong>("Size") ?? 0,
        row.GetValue<ulong>("LargestFreeExtent") ?? 0,
        row.GetValue<ushort>("PartitionStyle") is { } style and (1 or 2) ? (StoragePartitionStyle)style : StoragePartitionStyle.None,
        row.GetValue<uint>("NumberOfPartitions") ?? 0,
        row.GetValue<ushort>("BusType") ?? 0,
        StorageManager.Flag(row, "IsOffline"),
        StorageManager.Flag(row, "IsReadOnly"),
        StorageManager.Flag(row, "IsBoot"),
        StorageManager.Flag(row, "IsSystem"),
        StorageManager.HealthOf(row),
        row,
        StorageManager.PathOf(row, "MSFT_Disk"));
}

/// <summary>A partition: <c>MSFT_Partition</c>.</summary>
/// <param name="DiskNumber">The number of its disk.</param>
/// <param name="Number">Its number on the disk.</param>
/// <param name="DriveLetter">Null for none.</param>
/// <param name="Offset">Where it starts on the disk, in octets.</param>
/// <param name="Size">In octets.</param>
/// <param name="GptType">Its purpose on a GPT disk, a GUID in braces; empty on an MBR disk.</param>
/// <param name="MbrType">Its purpose on an MBR disk.</param>
/// <param name="IsBoot">Whether it has the Windows that runs.</param>
/// <param name="IsSystem">Whether the server starts from it.</param>
/// <param name="IsHidden">Whether Windows gives it no letter.</param>
/// <param name="IsReadOnly">Whether the server refuses to write on it.</param>
/// <param name="Volume">The <see cref="StorageVolume.Name"/> of its volume; null for none.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record StoragePartition(
    uint DiskNumber,
    uint Number,
    char? DriveLetter,
    ulong Offset,
    ulong Size,
    string GptType,
    ushort MbrType,
    bool IsBoot,
    bool IsSystem,
    bool IsHidden,
    bool IsReadOnly,
    string? Volume,
    WmiRow Row,
    string Path)
{
    internal static StoragePartition From(WmiRow row) => new(
        row.GetValue<uint>("DiskNumber") ?? 0,
        row.GetValue<uint>("PartitionNumber") ?? 0,
        StorageManager.LetterOf(row),
        row.GetValue<ulong>("Offset") ?? 0,
        row.GetValue<ulong>("Size") ?? 0,
        row.GetString("GptType") ?? "",
        row.GetValue<ushort>("MbrType") ?? 0,
        StorageManager.Flag(row, "IsBoot"),
        StorageManager.Flag(row, "IsSystem"),
        StorageManager.Flag(row, "IsHidden"),
        StorageManager.Flag(row, "IsReadOnly"),
        row.GetArray<string>("AccessPaths").FirstOrDefault(p => p.StartsWith(@"\\?\Volume{", StringComparison.Ordinal)),
        row,
        StorageManager.PathOf(row, "MSFT_Partition"));
}

/// <summary>A volume, formatted or not: <c>MSFT_Volume</c>.</summary>
/// <param name="Name">Such as <c>\\?\Volume{d9a66320-0000-0000-0000-b00f00000000}\</c>.</param>
/// <param name="DriveLetter">Null for none.</param>
/// <param name="Label">What people call it.</param>
/// <param name="FileSystem">Such as <c>NTFS</c>; empty when it is not formatted, or its drive is empty.</param>
/// <param name="Size">In octets.</param>
/// <param name="Free">In octets.</param>
/// <param name="AllocationUnit">In octets.</param>
/// <param name="DriveType"><c>DriveType</c>: 2 is removable, 3 a disk, 5 a CD or DVD.</param>
/// <param name="Health">How it is.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record StorageVolume(
    string Name,
    char? DriveLetter,
    string Label,
    string FileSystem,
    ulong Size,
    ulong Free,
    uint AllocationUnit,
    uint DriveType,
    StorageHealth Health,
    WmiRow Row,
    string Path)
{
    internal static StorageVolume From(WmiRow row) => new(
        row.GetString("Path") ?? "",
        StorageManager.LetterOf(row),
        row.GetString("FileSystemLabel") ?? "",
        row.GetString("FileSystem") ?? "",
        row.GetValue<ulong>("Size") ?? 0,
        row.GetValue<ulong>("SizeRemaining") ?? 0,
        row.GetValue<uint>("AllocationUnitSize") ?? 0,
        row.GetValue<uint>("DriveType") ?? 0,
        StorageManager.HealthOf(row),
        row,
        StorageManager.PathOf(row, "MSFT_Volume"));
}

/// <summary>A partition to create, in the free space of a disk.</summary>
public sealed record NewStoragePartition
{
    /// <summary>In octets; null for the largest free extent.</summary>
    public ulong? Size { get; init; }

    /// <summary>One of A to Z; null for none, or for the next that is free with <see cref="AssignsNextLetter"/>.</summary>
    public char? DriveLetter { get; init; }

    public bool AssignsNextLetter { get; init; }
}

/// <summary>How to format a volume.</summary>
public sealed record StorageFormatOptions
{
    /// <summary><c>NTFS</c>, <c>ReFS</c>, <c>FAT32</c> or <c>exFAT</c>.</summary>
    public string FileSystem { get; init; } = "NTFS";

    public string Label { get; init; } = "";

    /// <summary>In octets; null for what suits the size of the volume.</summary>
    public uint? AllocationUnit { get; init; }

    /// <summary>
    /// Whether to write over the whole volume, which can take hours. Otherwise, what it had can be recovered.
    /// </summary>
    public bool IsFull { get; init; }
}

/// <summary>The disks of a server, their partitions and volumes, over DCOM or WinRM.</summary>
/// <remarks>
/// Nothing here deletes a partition or clears a disk. <see cref="FormatAndEraseVolumeAsync"/> is the only call that destroys data.
/// Those that change something throw a <see cref="WmiJobException"/> with the reason of the server, or a
/// <see cref="WmiMethodException"/> with the code.
/// </remarks>
/// <param name="client">The client, on the namespace <see cref="Namespace"/>.</param>
public sealed class StorageManager(IWmiRowClient client)
{
    /// <summary>The namespace that the client has to be on.</summary>
    public const string Namespace = @"root\Microsoft\Windows\Storage";

    /// <summary>The disks of the server of a client, whatever its namespace.</summary>
    public StorageManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    public async Task<IReadOnlyList<StorageDisk>> GetDisksAsync(CancellationToken cancellationToken = default) =>
        [.. (await ListAsync("MSFT_Disk", StorageDisk.From, cancellationToken).ConfigureAwait(false)).OrderBy(d => d.Number)];

    /// <summary>The partitions of all disks, by disk and place.</summary>
    public async Task<IReadOnlyList<StoragePartition>> GetPartitionsAsync(CancellationToken cancellationToken = default) =>
        [
            .. (await ListAsync("MSFT_Partition", StoragePartition.From, cancellationToken).ConfigureAwait(false))
                .OrderBy(p => (p.DiskNumber, p.Offset)),
        ];

    /// <summary>The volumes, those of CD and other removable drives too.</summary>
    public async Task<IReadOnlyList<StorageVolume>> GetVolumesAsync(CancellationToken cancellationToken = default) =>
        await ListAsync("MSFT_Volume", StorageVolume.From, cancellationToken).ConfigureAwait(false);

    /// <summary>Lets the server use a disk. The data stays.</summary>
    public Task BringOnlineAsync(StorageDisk disk, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(disk);
        return CallAsync(disk.Path, "Online", [], cancellationToken);
    }

    /// <summary>
    /// Takes a disk away from the server: its volumes are gone until <see cref="BringOnlineAsync"/>, and programs that use them
    /// fail. The data stays.
    /// </summary>
    public Task TakeOfflineAsync(StorageDisk disk, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(disk);
        return CallAsync(disk.Path, "Offline", [], cancellationToken);
    }

    /// <summary>Whether the server refuses to write on a disk.</summary>
    public Task SetReadOnlyAsync(StorageDisk disk, bool isReadOnly, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(disk);
        return CallAsync(disk.Path, "SetAttributes", [("IsReadOnly", isReadOnly)], cancellationToken);
    }

    /// <summary>
    /// Writes an empty partition table on a disk that has none, <see cref="StoragePartitionStyle.None"/>. A disk that has one is
    /// refused, by the server too. A disk that another system wrote without a partition table looks as if it had nothing.
    /// </summary>
    /// <exception cref="ArgumentException">The disk has a partition table, or <paramref name="style"/> is none.</exception>
    public Task InitializeEmptyDiskAsync(
        StorageDisk disk, StoragePartitionStyle style, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(disk);
        if (style is not (StoragePartitionStyle.Mbr or StoragePartitionStyle.Gpt))
        {
            throw new ArgumentException("a disk is initialized as MBR or GPT", nameof(style));
        }

        return disk.PartitionStyle == StoragePartitionStyle.None
            ? CallAsync(disk.Path, "Initialize", [("PartitionStyle", style)], cancellationToken)
            : throw new ArgumentException("the disk is initialized already", nameof(disk));
    }

    /// <summary>
    /// Creates a partition in the free space of a disk. What the others have stays. Its volume is not formatted.
    /// </summary>
    /// <exception cref="ArgumentException">The letter is none of A to Z.</exception>
    public async Task<StoragePartition> CreatePartitionAsync(
        StorageDisk disk, NewStoragePartition? partition = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(disk);
        partition ??= new();
        List<(string, object?)> arguments = [partition.Size is { } size ? ("Size", size) : ("UseMaximumSize", true)];
        if (partition.DriveLetter is { } letter)
        {
            arguments.Add(("DriveLetter", char.IsAsciiLetter(letter)
                ? char.ToUpperInvariant(letter)
                : throw new ArgumentException("the letter of a drive is one of A to Z", nameof(partition))));
        }
        else if (partition.AssignsNextLetter)
        {
            arguments.Add(("AssignDriveLetter", true));
        }

        var output = await CallAsync(disk.Path, "CreatePartition", arguments, cancellationToken).ConfigureAwait(false);
        return StoragePartition.From(output.GetObject("CreatedPartition")
            ?? throw new WireFormatException("the new partition is not in the answer"));
    }

    /// <summary>
    /// The sizes that <see cref="ResizePartitionAsync"/> can give to a partition: the least that holds its files, and the most
    /// that the free space after it allows.
    /// </summary>
    public async Task<(ulong Least, ulong Most)> GetSupportedSizesAsync(
        StoragePartition partition, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(partition);
        var output = await CallAsync(partition.Path, "GetSupportedSize", [], cancellationToken).ConfigureAwait(false);
        return (output.GetValue<ulong>("SizeMin") ?? 0, output.GetValue<ulong>("SizeMax") ?? 0);
    }

    /// <summary>
    /// Changes the size of a partition and of its file system. The files stay: the server refuses a size that does not hold them.
    /// </summary>
    public Task ResizePartitionAsync(StoragePartition partition, ulong size, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(partition);
        return CallAsync(partition.Path, "Resize", [("Size", size)], cancellationToken);
    }

    /// <summary>
    /// Formats a volume: <b>all its files are lost</b>. The server refuses that of the Windows that runs.
    /// </summary>
    /// <param name="volume">The volume.</param>
    /// <param name="options">How; NTFS by default.</param>
    /// <param name="progress">Gets each state of a full format.</param>
    /// <param name="cancellationToken">Cancels the wait; the server goes on.</param>
    public async Task FormatAndEraseVolumeAsync(
        StorageVolume volume,
        StorageFormatOptions? options = null,
        IProgress<WmiJobStatus>? progress = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(volume);
        options ??= new();
        List<(string, object?)> arguments =
        [
            ("FileSystem", options.FileSystem),
            ("FileSystemLabel", options.Label),
            ("Full", options.IsFull),

            // Longer than an answer may take.
            ("RunAsJob", options.IsFull),
        ];
        if (options.AllocationUnit is { } octets)
        {
            arguments.Add(("AllocationUnitSize", octets));
        }

        var output = await CallAsync(volume.Path, "Format", arguments, cancellationToken).ConfigureAwait(false);
        if (output.GetValue<long>("ReturnValue") == WmiJobs.JobStarted)
        {
            var job = output.GetReference("CreatedStorageJob") ?? throw new WireFormatException("a job without path");
            await new WmiJobs(client).WaitAsync(job, progress, cancellationToken).ConfigureAwait(false);
        }
    }

    internal static bool Flag(WmiRow row, string name) => row.GetValue<bool>(name) ?? false;

    internal static char? LetterOf(WmiRow row) =>
        row.GetString("DriveLetter") is [var letter] && char.IsAsciiLetter(letter) ? letter : null;

    internal static StorageHealth HealthOf(WmiRow row) =>
        row.GetValue<ushort>("HealthStatus") is { } health and <= 2 ? (StorageHealth)health : StorageHealth.Unknown;

    /// <summary>The path of an object, which one in the answer of a method does not have.</summary>
    internal static string PathOf(WmiRow row, string className) =>
        row.Path ?? (row.GetString("ObjectId") is { Length: > 0 } id
            ? $"{Namespace}:{WmiRow.InstancePath(className, [("ObjectId", id)])}"
            : throw new WireFormatException($"a {className} without ObjectId"));

    private async Task<List<T>> ListAsync<T>(string className, Func<WmiRow, T> from, CancellationToken cancellationToken)
    {
        var found = new List<T>();
        await foreach (var row in client.QueryRowsAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false))
        {
            found.Add(from(row));
        }

        return found;
    }

    private async Task<WmiRow> CallAsync(
        string path, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var output = await client.InvokeRowAsync(path, method, arguments, cancellationToken).ConfigureAwait(false);
        var code = output.GetValue<long>("ReturnValue");
        if (code is not (0 or WmiJobs.JobStarted))
        {
            const int Exception = 10;
            if (code is >= int.MinValue and <= uint.MaxValue
                && output.GetObject("ExtendedStatus")?.GetString("Message") is { Length: > 0 } reason)
            {
                throw new WmiJobException(new(Exception, 0, method, unchecked((int)code), reason));
            }

            WmiMethodException.CheckRow(method, output);
        }

        return output;
    }
}
