using System.Globalization;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Pdu;

/// <summary>
/// A Windows <c>FILETIME</c>: 100-nanosecond intervals since 1601-01-01 UTC. Zero means "not set".
/// </summary>
public readonly record struct FileTime(ulong Value) : IComparable<FileTime>
{
    /// <summary>100 ns intervals between 0001-01-01 and 1601-01-01.</summary>
    private const long Epoch = 504_911_232_000_000_000;

    public static FileTime Now => FromDateTimeOffset(DateTimeOffset.UtcNow);

    /// <summary>Dates before 1601 become the first instant after "not set".</summary>
    public static FileTime FromDateTimeOffset(DateTimeOffset time) => new((ulong)Math.Max(time.UtcTicks - Epoch, 1));

    /// <summary>
    /// The date, in UTC; <see langword="null"/> for zero (not set) and for dates .NET cannot represent.
    /// </summary>
    public DateTimeOffset? ToDateTimeOffset() =>
        Value == 0 || Value > (ulong)(DateTimeOffset.MaxValue.Ticks - Epoch)
            ? null
            : new DateTimeOffset((long)Value + Epoch, TimeSpan.Zero);

    public int CompareTo(FileTime other) => Value.CompareTo(other.Value);

    public static bool operator <(FileTime left, FileTime right) => left.Value < right.Value;

    public static bool operator >(FileTime left, FileTime right) => left.Value > right.Value;

    public static bool operator <=(FileTime left, FileTime right) => left.Value <= right.Value;

    public static bool operator >=(FileTime left, FileTime right) => left.Value >= right.Value;

    public override string ToString() =>
        ToDateTimeOffset()?.ToString("O", CultureInfo.InvariantCulture) ?? Value.ToString(CultureInfo.InvariantCulture);
}

/// <summary>Helpers of the information classes.</summary>
internal static class Fscc
{
    public static FileTime ReadFileTime(ref WireReader reader) => new(reader.ReadUInt64LittleEndian());

    /// <summary>Skips reserved bytes that some servers do not send.</summary>
    public static void SkipOptional(ref WireReader reader, int count) =>
        reader.Skip(Math.Min(count, reader.Remaining));

    /// <summary>
    /// A name that may be truncated (<c>STATUS_BUFFER_OVERFLOW</c>): what is there of its <paramref name="length"/>
    /// bytes.
    /// </summary>
    public static string ReadTruncatedName(ref WireReader reader, uint length) =>
        Utf16.GetString(reader.ReadBytes((int)Math.Min(length, (uint)reader.Remaining) & ~1));

    public static void WriteName(WireWriter writer, string name)
    {
        var bytes = Utf16.GetBytes(name);
        writer.WriteUInt32LittleEndian((uint)bytes.Length);
        writer.WriteBytes(bytes);
    }
}

/// <summary><c>FileBasicInformation</c> ([MS-FSCC] 2.4.7).</summary>
public sealed record FileBasicInformation
{
    public const int Size = 40;

    public FileTime CreationTime { get; init; }

    public FileTime LastAccessTime { get; init; }

    public FileTime LastWriteTime { get; init; }

    public FileTime ChangeTime { get; init; }

    public FileAttributes FileAttributes { get; init; }

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt64LittleEndian(CreationTime.Value);
        writer.WriteUInt64LittleEndian(LastAccessTime.Value);
        writer.WriteUInt64LittleEndian(LastWriteTime.Value);
        writer.WriteUInt64LittleEndian(ChangeTime.Value);
        writer.WriteUInt32LittleEndian((uint)FileAttributes);
        writer.WriteUInt32LittleEndian(0);
    }

    public static FileBasicInformation Decode(ref WireReader reader)
    {
        var info = new FileBasicInformation
        {
            CreationTime = Fscc.ReadFileTime(ref reader),
            LastAccessTime = Fscc.ReadFileTime(ref reader),
            LastWriteTime = Fscc.ReadFileTime(ref reader),
            ChangeTime = Fscc.ReadFileTime(ref reader),
            FileAttributes = (FileAttributes)reader.ReadUInt32LittleEndian(),
        };
        Fscc.SkipOptional(ref reader, 4); // Reserved: some servers send only 36 bytes.
        return info;
    }
}

/// <summary><c>FileStandardInformation</c> ([MS-FSCC] 2.4.47).</summary>
public sealed record FileStandardInformation
{
    public const int Size = 24;

    public ulong AllocationSize { get; init; }

    public ulong EndOfFile { get; init; }

    public uint NumberOfLinks { get; init; }

    public bool DeletePending { get; init; }

    public bool Directory { get; init; }

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt64LittleEndian(AllocationSize);
        writer.WriteUInt64LittleEndian(EndOfFile);
        writer.WriteUInt32LittleEndian(NumberOfLinks);
        writer.WriteByte(DeletePending ? (byte)1 : (byte)0);
        writer.WriteByte(Directory ? (byte)1 : (byte)0);
        writer.WriteUInt16LittleEndian(0);
    }

    public static FileStandardInformation Decode(ref WireReader reader)
    {
        var info = new FileStandardInformation
        {
            AllocationSize = reader.ReadUInt64LittleEndian(),
            EndOfFile = reader.ReadUInt64LittleEndian(),
            NumberOfLinks = reader.ReadUInt32LittleEndian(),
            DeletePending = reader.ReadByte() != 0,
            Directory = reader.ReadByte() != 0,
        };
        Fscc.SkipOptional(ref reader, 2);
        return info;
    }
}

/// <summary><c>FileNetworkOpenInformation</c> ([MS-FSCC] 2.4.34).</summary>
public sealed record FileNetworkOpenInformation
{
    public const int Size = 56;

    public FileTime CreationTime { get; init; }

    public FileTime LastAccessTime { get; init; }

    public FileTime LastWriteTime { get; init; }

    public FileTime ChangeTime { get; init; }

    public ulong AllocationSize { get; init; }

    public ulong EndOfFile { get; init; }

    public FileAttributes FileAttributes { get; init; }

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt64LittleEndian(CreationTime.Value);
        writer.WriteUInt64LittleEndian(LastAccessTime.Value);
        writer.WriteUInt64LittleEndian(LastWriteTime.Value);
        writer.WriteUInt64LittleEndian(ChangeTime.Value);
        writer.WriteUInt64LittleEndian(AllocationSize);
        writer.WriteUInt64LittleEndian(EndOfFile);
        writer.WriteUInt32LittleEndian((uint)FileAttributes);
        writer.WriteUInt32LittleEndian(0);
    }

    public static FileNetworkOpenInformation Decode(ref WireReader reader)
    {
        var info = new FileNetworkOpenInformation
        {
            CreationTime = Fscc.ReadFileTime(ref reader),
            LastAccessTime = Fscc.ReadFileTime(ref reader),
            LastWriteTime = Fscc.ReadFileTime(ref reader),
            ChangeTime = Fscc.ReadFileTime(ref reader),
            AllocationSize = reader.ReadUInt64LittleEndian(),
            EndOfFile = reader.ReadUInt64LittleEndian(),
            FileAttributes = (FileAttributes)reader.ReadUInt32LittleEndian(),
        };
        Fscc.SkipOptional(ref reader, 4);
        return info;
    }
}

/// <summary><c>FileAllInformation</c> ([MS-FSCC] 2.4.2).</summary>
public sealed record FileAllInformation
{
    public FileBasicInformation Basic { get; init; } = new();

    public FileStandardInformation Standard { get; init; } = new();

    public ulong IndexNumber { get; init; }

    public uint EaSize { get; init; }

    public AccessMask AccessFlags { get; init; }

    public ulong CurrentByteOffset { get; init; }

    public uint Mode { get; init; }

    public uint AlignmentRequirement { get; init; }

    public string Name { get; init; } = "";

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        Basic.Encode(writer);
        Standard.Encode(writer);
        writer.WriteUInt64LittleEndian(IndexNumber);
        writer.WriteUInt32LittleEndian(EaSize);
        writer.WriteUInt32LittleEndian((uint)AccessFlags);
        writer.WriteUInt64LittleEndian(CurrentByteOffset);
        writer.WriteUInt32LittleEndian(Mode);
        writer.WriteUInt32LittleEndian(AlignmentRequirement);
        Fscc.WriteName(writer, Name);
    }

    public static FileAllInformation Decode(ref WireReader reader) => new()
    {
        Basic = FileBasicInformation.Decode(ref reader),
        Standard = FileStandardInformation.Decode(ref reader),
        IndexNumber = reader.ReadUInt64LittleEndian(),
        EaSize = reader.ReadUInt32LittleEndian(),
        AccessFlags = (AccessMask)reader.ReadUInt32LittleEndian(),
        CurrentByteOffset = reader.ReadUInt64LittleEndian(),
        Mode = reader.ReadUInt32LittleEndian(),
        AlignmentRequirement = reader.ReadUInt32LittleEndian(),
        Name = Fscc.ReadTruncatedName(ref reader, reader.ReadUInt32LittleEndian()),
    };
}

/// <summary><c>FileRenameInformation</c> for SMB2 ([MS-FSCC] 2.4.42.2).</summary>
public sealed record FileRenameInformation
{
    public bool ReplaceIfExists { get; init; }

    public ulong RootDirectory { get; init; }

    /// <summary>New name, relative to the share root.</summary>
    public string FileName { get; init; } = "";

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteByte(ReplaceIfExists ? (byte)1 : (byte)0);
        writer.WriteZeros(7);
        writer.WriteUInt64LittleEndian(RootDirectory);
        Fscc.WriteName(writer, FileName);

        // Windows requires at least 24 bytes (the name buffer is declared with one WCHAR).
        writer.WriteZeros(Math.Max(4 - (FileName.Length * 2), 0));
    }

    public static FileRenameInformation Decode(ref WireReader reader)
    {
        var replace = reader.ReadByte() != 0;
        reader.Skip(7);
        return new FileRenameInformation
        {
            ReplaceIfExists = replace,
            RootDirectory = reader.ReadUInt64LittleEndian(),
            FileName = Utf16.GetString(reader.ReadBytes((int)reader.ReadUInt32LittleEndian())),
        };
    }
}

/// <summary><c>FileFsSizeInformation</c> ([MS-FSCC] 2.5.8).</summary>
public sealed record FileFsSizeInformation
{
    public ulong TotalAllocationUnits { get; init; }

    public ulong AvailableAllocationUnits { get; init; }

    public uint SectorsPerAllocationUnit { get; init; }

    public uint BytesPerSector { get; init; }

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt64LittleEndian(TotalAllocationUnits);
        writer.WriteUInt64LittleEndian(AvailableAllocationUnits);
        writer.WriteUInt32LittleEndian(SectorsPerAllocationUnit);
        writer.WriteUInt32LittleEndian(BytesPerSector);
    }

    public static FileFsSizeInformation Decode(ref WireReader reader) => new()
    {
        TotalAllocationUnits = reader.ReadUInt64LittleEndian(),
        AvailableAllocationUnits = reader.ReadUInt64LittleEndian(),
        SectorsPerAllocationUnit = reader.ReadUInt32LittleEndian(),
        BytesPerSector = reader.ReadUInt32LittleEndian(),
    };
}

/// <summary><c>FileFsFullSizeInformation</c> ([MS-FSCC] 2.5.4).</summary>
public sealed record FileFsFullSizeInformation
{
    public ulong TotalAllocationUnits { get; init; }

    public ulong CallerAvailableAllocationUnits { get; init; }

    public ulong ActualAvailableAllocationUnits { get; init; }

    public uint SectorsPerAllocationUnit { get; init; }

    public uint BytesPerSector { get; init; }

    /// <summary>Total size of the volume in bytes.</summary>
    public ulong TotalBytes => ToBytes(TotalAllocationUnits);

    /// <summary>Bytes available to the caller.</summary>
    public ulong AvailableBytes => ToBytes(CallerAvailableAllocationUnits);

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt64LittleEndian(TotalAllocationUnits);
        writer.WriteUInt64LittleEndian(CallerAvailableAllocationUnits);
        writer.WriteUInt64LittleEndian(ActualAvailableAllocationUnits);
        writer.WriteUInt32LittleEndian(SectorsPerAllocationUnit);
        writer.WriteUInt32LittleEndian(BytesPerSector);
    }

    public static FileFsFullSizeInformation Decode(ref WireReader reader) => new()
    {
        TotalAllocationUnits = reader.ReadUInt64LittleEndian(),
        CallerAvailableAllocationUnits = reader.ReadUInt64LittleEndian(),
        ActualAvailableAllocationUnits = reader.ReadUInt64LittleEndian(),
        SectorsPerAllocationUnit = reader.ReadUInt32LittleEndian(),
        BytesPerSector = reader.ReadUInt32LittleEndian(),
    };

    private ulong ToBytes(ulong units)
    {
        var bytes = (UInt128)units * ((ulong)SectorsPerAllocationUnit * BytesPerSector);
        return bytes > ulong.MaxValue ? ulong.MaxValue : (ulong)bytes;
    }
}

/// <summary><c>FileFsVolumeInformation</c> ([MS-FSCC] 2.5.9).</summary>
public sealed record FileFsVolumeInformation
{
    public FileTime VolumeCreationTime { get; init; }

    public uint VolumeSerialNumber { get; init; }

    public bool SupportsObjects { get; init; }

    public string VolumeLabel { get; init; } = "";

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        var label = Utf16.GetBytes(VolumeLabel);
        writer.WriteUInt64LittleEndian(VolumeCreationTime.Value);
        writer.WriteUInt32LittleEndian(VolumeSerialNumber);
        writer.WriteUInt32LittleEndian((uint)label.Length);
        writer.WriteByte(SupportsObjects ? (byte)1 : (byte)0);
        writer.WriteByte(0);
        writer.WriteBytes(label);
    }

    public static FileFsVolumeInformation Decode(ref WireReader reader)
    {
        var created = Fscc.ReadFileTime(ref reader);
        var serial = reader.ReadUInt32LittleEndian();
        var length = reader.ReadUInt32LittleEndian();
        var objects = reader.ReadByte() != 0;
        reader.Skip(1);
        return new FileFsVolumeInformation
        {
            VolumeCreationTime = created,
            VolumeSerialNumber = serial,
            SupportsObjects = objects,
            VolumeLabel = Fscc.ReadTruncatedName(ref reader, length),
        };
    }
}

/// <summary><c>FileFsAttributeInformation</c> ([MS-FSCC] 2.5.1).</summary>
public sealed record FileFsAttributeInformation
{
    public uint FileSystemAttributes { get; init; }

    public uint MaximumComponentNameLength { get; init; }

    public string FileSystemName { get; init; } = "";

    public void Encode(WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        writer.WriteUInt32LittleEndian(FileSystemAttributes);
        writer.WriteUInt32LittleEndian(MaximumComponentNameLength);
        Fscc.WriteName(writer, FileSystemName);
    }

    public static FileFsAttributeInformation Decode(ref WireReader reader) => new()
    {
        FileSystemAttributes = reader.ReadUInt32LittleEndian(),
        MaximumComponentNameLength = reader.ReadUInt32LittleEndian(),
        FileSystemName = Fscc.ReadTruncatedName(ref reader, reader.ReadUInt32LittleEndian()),
    };
}

/// <summary>
/// FILE_NOTIFY_INFORMATION ([MS-FSCC] 2.7.1): one change reported by CHANGE_NOTIFY.
/// </summary>
/// <param name="Action">What happened.</param>
/// <param name="FileName">Name relative to the watched directory, with backslashes.</param>
public sealed record FileNotifyInformation(FileAction Action, string FileName)
{
    /// <summary>Encodes a chain of entries, each padded to 4 bytes.</summary>
    public static byte[] EncodeList(IReadOnlyList<FileNotifyInformation> entries)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var writer = new WireWriter();
        for (var i = 0; i < entries.Count; i++)
        {
            var start = writer.Length;
            var length = Body.AlignUp(12 + (entries[i].FileName.Length * 2), 4);
            writer.WriteUInt32LittleEndian(i + 1 == entries.Count ? 0 : (uint)length);
            writer.WriteUInt32LittleEndian((uint)entries[i].Action);
            Fscc.WriteName(writer, entries[i].FileName);
            writer.WriteZeros(start + length - writer.Length);
        }

        return writer.ToArray();
    }

    public static List<FileNotifyInformation> DecodeList(ReadOnlySpan<byte> buffer)
    {
        var entries = new List<FileNotifyInformation>();
        while (!buffer.IsEmpty)
        {
            var reader = new WireReader(buffer);
            var next = reader.ReadUInt32LittleEndian();
            var action = (FileAction)reader.ReadUInt32LittleEndian();
            var name = reader.ReadBytes((int)reader.ReadUInt32LittleEndian());
            entries.Add(new FileNotifyInformation(action, Utf16.GetString(name)));
            if (next == 0)
            {
                break;
            }

            // The next entry starts after this one's name: overlapping entries made decoding quadratic.
            if (next % 4 != 0 || next < reader.Position)
            {
                throw Body.Invalid(nameof(FileNotifyInformation), "NextEntryOffset", "misaligned or inside the entry");
            }

            if (next > buffer.Length)
            {
                throw Body.Invalid(nameof(FileNotifyInformation), "NextEntryOffset", "past the buffer");
            }

            buffer = buffer[(int)next..];
        }

        return entries;
    }
}

/// <summary>
/// One entry of a directory listing, for any of the directory information classes. Fields that a class does not carry
/// are left at their default value.
/// </summary>
public sealed record DirectoryEntry
{
    public uint FileIndex { get; init; }

    public FileTime CreationTime { get; init; }

    public FileTime LastAccessTime { get; init; }

    public FileTime LastWriteTime { get; init; }

    public FileTime ChangeTime { get; init; }

    public ulong EndOfFile { get; init; }

    public ulong AllocationSize { get; init; }

    public FileAttributes FileAttributes { get; init; }

    public uint EaSize { get; init; }

    public string ShortName { get; init; } = "";

    public ulong FileId { get; init; }

    public string FileName { get; init; } = "";

    /// <summary><see langword="true"/> for the <c>.</c> and <c>..</c> entries.</summary>
    public bool IsDotEntry => FileName is "." or "..";

    public bool IsDirectory => (FileAttributes & FileAttributes.Directory) != 0;

    /// <summary>
    /// <see langword="true"/> for a directory information class this library can decode and encode.
    /// </summary>
    public static bool Supports(FileInformationClass informationClass) => informationClass
        is FileInformationClass.Directory
        or FileInformationClass.FullDirectory
        or FileInformationClass.BothDirectory
        or FileInformationClass.Names
        or FileInformationClass.IdBothDirectory
        or FileInformationClass.IdFullDirectory;

    /// <summary>Decodes a QUERY_DIRECTORY output buffer. Refuses names with a separator.</summary>
    public static List<DirectoryEntry> DecodeList(FileInformationClass informationClass, ReadOnlySpan<byte> buffer)
    {
        if (!Supports(informationClass))
        {
            throw Body.Unsupported(nameof(DirectoryEntry), $"information class {(byte)informationClass}");
        }

        var entries = new List<DirectoryEntry>();
        while (true)
        {
            var reader = new WireReader(buffer);
            var next = reader.ReadUInt32LittleEndian();
            var entry = DecodeOne(informationClass, ref reader);

            // One would take whoever makes a path of it, for a download, out of the directory.
            if (entry.FileName.AsSpan().ContainsAny('\\', '/'))
            {
                throw Body.Invalid(nameof(DirectoryEntry), nameof(FileName), "a separator in a name");
            }

            entries.Add(entry);
            if (next == 0)
            {
                return entries;
            }

            // The next entry starts after this one, aligned: overlapping entries made decoding quadratic.
            if (next < reader.Position || next % 8 != 0)
            {
                throw Body.Invalid(nameof(DirectoryEntry), "NextEntryOffset", "inside the entry or misaligned");
            }

            if (next > buffer.Length)
            {
                throw Body.Invalid(nameof(DirectoryEntry), "NextEntryOffset", "past the buffer");
            }

            buffer = buffer[(int)next..];
        }
    }

    /// <summary>
    /// Encodes one entry (with a zero <c>NextEntryOffset</c>) for a QUERY_DIRECTORY output buffer.
    /// </summary>
    public void Encode(FileInformationClass informationClass, WireWriter writer)
    {
        ArgumentNullException.ThrowIfNull(writer);
        var name = Utf16.GetBytes(FileName);
        writer.WriteUInt32LittleEndian(0); // NextEntryOffset
        writer.WriteUInt32LittleEndian(FileIndex);
        if (informationClass == FileInformationClass.Names)
        {
            writer.WriteUInt32LittleEndian((uint)name.Length);
            writer.WriteBytes(name);
            return;
        }

        writer.WriteUInt64LittleEndian(CreationTime.Value);
        writer.WriteUInt64LittleEndian(LastAccessTime.Value);
        writer.WriteUInt64LittleEndian(LastWriteTime.Value);
        writer.WriteUInt64LittleEndian(ChangeTime.Value);
        writer.WriteUInt64LittleEndian(EndOfFile);
        writer.WriteUInt64LittleEndian(AllocationSize);
        writer.WriteUInt32LittleEndian((uint)FileAttributes);
        writer.WriteUInt32LittleEndian((uint)name.Length);
        if (informationClass != FileInformationClass.Directory)
        {
            writer.WriteUInt32LittleEndian(EaSize);
        }

        switch (informationClass)
        {
            case FileInformationClass.BothDirectory or FileInformationClass.IdBothDirectory:
                var shortName = Utf16.GetBytes(ShortName).AsSpan();
                shortName = shortName[..Math.Min(shortName.Length, 24)];
                writer.WriteByte((byte)shortName.Length);
                writer.WriteByte(0);
                writer.WriteBytes(shortName);
                writer.WriteZeros(24 - shortName.Length);
                if (informationClass == FileInformationClass.IdBothDirectory)
                {
                    writer.WriteUInt16LittleEndian(0);
                    writer.WriteUInt64LittleEndian(FileId);
                }

                break;
            case FileInformationClass.IdFullDirectory:
                writer.WriteUInt32LittleEndian(0);
                writer.WriteUInt64LittleEndian(FileId);
                break;
            default:
                break;
        }

        writer.WriteBytes(name);
    }

    /// <summary>
    /// Encodes entries into a QUERY_DIRECTORY output buffer of at most <paramref name="maxLength"/> bytes. Returns the
    /// buffer and the number of entries that fit.
    /// </summary>
    public static (byte[] Buffer, int Count) EncodeList(
        FileInformationClass informationClass, IEnumerable<DirectoryEntry> entries, int maxLength)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var writer = new WireWriter();
        var one = new WireWriter();
        var previous = -1;
        var count = 0;
        foreach (var entry in entries)
        {
            var start = Body.AlignUp(writer.Length, 8);
            one.Clear();
            entry.Encode(informationClass, one);
            if (start + one.Length > maxLength)
            {
                break;
            }

            writer.WriteZeros(start - writer.Length);
            if (previous >= 0)
            {
                Body.PatchUInt32(writer, previous, (uint)(start - previous));
            }

            writer.WriteBytes(one.WrittenSpan);
            previous = start;
            count++;
        }

        return (writer.ToArray(), count);
    }

    private static DirectoryEntry DecodeOne(FileInformationClass informationClass, ref WireReader reader)
    {
        var index = reader.ReadUInt32LittleEndian();
        if (informationClass == FileInformationClass.Names)
        {
            return new DirectoryEntry
            {
                FileIndex = index,
                FileName = Utf16.GetString(reader.ReadBytes((int)reader.ReadUInt32LittleEndian())),
            };
        }

        var entry = new DirectoryEntry
        {
            FileIndex = index,
            CreationTime = Fscc.ReadFileTime(ref reader),
            LastAccessTime = Fscc.ReadFileTime(ref reader),
            LastWriteTime = Fscc.ReadFileTime(ref reader),
            ChangeTime = Fscc.ReadFileTime(ref reader),
            EndOfFile = reader.ReadUInt64LittleEndian(),
            AllocationSize = reader.ReadUInt64LittleEndian(),
            FileAttributes = (FileAttributes)reader.ReadUInt32LittleEndian(),
        };
        var nameLength = reader.ReadUInt32LittleEndian();
        var eaSize = informationClass == FileInformationClass.Directory ? 0 : reader.ReadUInt32LittleEndian();
        var shortName = "";
        ulong fileId = 0;
        switch (informationClass)
        {
            case FileInformationClass.BothDirectory or FileInformationClass.IdBothDirectory:
                var shortLength = Math.Min((int)reader.ReadByte(), 24) & ~1;
                reader.Skip(1);
                shortName = Utf16.GetString(reader.ReadBytes(24)[..shortLength]);
                if (informationClass == FileInformationClass.IdBothDirectory)
                {
                    reader.Skip(2);
                    fileId = reader.ReadUInt64LittleEndian();
                }

                break;
            case FileInformationClass.IdFullDirectory:
                reader.Skip(4);
                fileId = reader.ReadUInt64LittleEndian();
                break;
            default:
                break;
        }

        return entry with
        {
            EaSize = eaSize,
            ShortName = shortName,
            FileId = fileId,
            FileName = Utf16.GetString(reader.ReadBytes((int)nameLength)),
        };
    }
}
