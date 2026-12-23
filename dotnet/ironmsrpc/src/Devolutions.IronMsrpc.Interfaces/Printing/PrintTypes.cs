using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.Printing;

/// <summary>Which printers an enumeration returns (<c>PRINTER_ENUM_*</c>, MS-RPRN 2.2.3.7).</summary>
[Flags]
public enum PrinterEnumeration : uint
{
    None = 0,
    Default = 0x01,

    /// <summary>The printers of the server.</summary>
    Local = 0x02,

    /// <summary>The printers of other servers that the user is connected to.</summary>
    Connections = 0x04,

    /// <summary>Those that the name selects.</summary>
    Name = 0x08,
    Remote = 0x10,
    Shared = 0x20,
    Network = 0x40,
}

/// <summary>Access rights to a printer or to the print server (MS-RPRN 2.2.3.1).</summary>
[Flags]
public enum PrintAccess : uint
{
    None = 0,
    ServerAdminister = 0x01,
    ServerEnumerate = 0x02,
    PrinterAdminister = 0x04,

    /// <summary>Print, and read the settings.</summary>
    PrinterUse = 0x08,

    /// <summary>Read the owner, the group and the DACL of its security descriptor.</summary>
    ReadControl = 0x0002_0000,
}

/// <summary><c>PRINTER_ATTRIBUTE_*</c> (MS-RPRN 2.2.3.12).</summary>
[Flags]
public enum PrinterAttributes : uint
{
    None = 0,

    /// <summary>Printing starts after the last page is spooled.</summary>
    Queued = 0x0001,

    /// <summary>Jobs go to the printer without spooling.</summary>
    Direct = 0x0002,

    /// <summary>The default printer. Each user has their own, which a server may not tell.</summary>
    Default = 0x0004,
    Shared = 0x0008,

    /// <summary>A connection to a printer of another server.</summary>
    Network = 0x0010,
    Hidden = 0x0020,
    Local = 0x0040,

    /// <summary>Holds the documents that do not match the settings of the printer.</summary>
    EnableDevQ = 0x0080,

    /// <summary>Jobs stay in the queue once printed.</summary>
    KeepPrintedJobs = 0x0100,
    DoCompleteFirst = 0x0200,
    WorkOffline = 0x0400,
    EnableBidirectional = 0x0800,
    RawOnly = 0x1000,

    /// <summary>Published in the directory.</summary>
    Published = 0x2000,
    Fax = 0x4000,

    /// <summary>A redirected printer of a remote desktop session.</summary>
    TerminalServices = 0x8000,
}

/// <summary><c>PRINTER_STATUS_*</c> (MS-RPRN 2.2.3.12): none for a printer that is ready.</summary>
[Flags]
public enum PrinterStatus : uint
{
    None = 0,
    Paused = 0x0000_0001,
    Error = 0x0000_0002,
    PendingDeletion = 0x0000_0004,
    PaperJam = 0x0000_0008,
    PaperOut = 0x0000_0010,
    ManualFeed = 0x0000_0020,
    PaperProblem = 0x0000_0040,
    Offline = 0x0000_0080,
    IOActive = 0x0000_0100,
    Busy = 0x0000_0200,
    Printing = 0x0000_0400,
    OutputBinFull = 0x0000_0800,
    NotAvailable = 0x0000_1000,
    Waiting = 0x0000_2000,
    Processing = 0x0000_4000,
    Initializing = 0x0000_8000,
    WarmingUp = 0x0001_0000,
    TonerLow = 0x0002_0000,
    NoToner = 0x0004_0000,
    PagePunt = 0x0008_0000,
    UserIntervention = 0x0010_0000,
    OutOfMemory = 0x0020_0000,
    DoorOpen = 0x0040_0000,
    ServerUnknown = 0x0080_0000,
    PowerSave = 0x0100_0000,
    ServerOffline = 0x0200_0000,
}

/// <summary><c>JOB_STATUS_*</c> (MS-RPRN 2.2.3.12).</summary>
[Flags]
public enum PrintJobStatus : uint
{
    None = 0,
    Paused = 0x0001,
    Error = 0x0002,
    Deleting = 0x0004,
    Spooling = 0x0008,
    Printing = 0x0010,
    Offline = 0x0020,
    PaperOut = 0x0040,
    Printed = 0x0080,
    Deleted = 0x0100,
    BlockedDevQ = 0x0200,
    UserIntervention = 0x0400,
    Restart = 0x0800,

    /// <summary>Delivered to the printer.</summary>
    Complete = 0x1000,
}

/// <summary>What to do with a job (<c>JOB_CONTROL_*</c>, MS-RPRN 2.2.4.6).</summary>
public enum PrintJobCommand : uint
{
    Pause = 1,
    Resume = 2,

    /// <summary>The older name of <see cref="Delete"/>, which does the same.</summary>
    Cancel = 3,

    /// <summary>Print it again from the start.</summary>
    Restart = 4,
    Delete = 5,

    /// <summary>Keep it in the queue once printed.</summary>
    Retain = 8,

    /// <summary>End what <see cref="Retain"/> did.</summary>
    Release = 9,
}

/// <summary>What to do with a printer (<c>PRINTER_CONTROL_*</c>, MS-RPRN 3.1.4.2.5).</summary>
public enum PrinterCommand : uint
{
    /// <summary>Print no more. The queue still takes jobs.</summary>
    Pause = 1,
    Resume = 2,

    /// <summary>Delete all the jobs.</summary>
    Purge = 3,
}

/// <summary><c>PORT_TYPE_*</c> (MS-RPRN 2.2.1.9.2).</summary>
[Flags]
public enum PrinterPortTypes : uint
{
    None = 0,
    Write = 1,
    Read = 2,

    /// <summary>Redirected by a remote desktop session.</summary>
    Redirected = 4,

    /// <summary>A TCP/IP port.</summary>
    NetworkAttached = 8,
}

/// <summary>Win32 errors that the operations return.</summary>
public static class PrintError
{
    public const uint AccessDenied = 5;
    public const uint InvalidHandle = 6;

    /// <summary>
    /// For a document: the printer, of a version 4 driver or a port that asks for a file, takes none from a remote
    /// client.
    /// </summary>
    public const uint NotSupported = 50;

    /// <summary>Also for a job that is not in the queue.</summary>
    public const uint InvalidParameter = 87;
    public const uint InsufficientBuffer = 122;
    public const uint InvalidName = 123;
    public const uint InvalidLevel = 124;
    public const uint InvalidPrinterName = 1801;
    public const uint InvalidEnvironment = 1805;

    /// <summary>No document is started on the handle.</summary>
    public const uint NoStartDocument = 3005;
}

/// <summary>The short description of a printer (<c>_PRINTER_INFO_1</c>, MS-RPRN 2.2.2.9.2).</summary>
public sealed record PrinterSummary
{
    private const int Size = 16;

    /// <summary>The <c>PRINTER_ENUM_*</c> bits that tell what the entry is.</summary>
    public uint Flags { get; init; }

    /// <summary>The name, the driver and the location, with commas.</summary>
    public string? Description { get; init; }

    public string? Name { get; init; }

    public string? Comment { get; init; }

    /// <summary>Decodes the buffer of <see cref="PrintSystem.EnumPrinters"/> at level 1.</summary>
    public static IReadOnlyList<PrinterSummary> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, Size, info => new PrinterSummary
        {
            Flags = info.UInt32(0),
            Description = info.Text(4),
            Name = info.Text(8),
            Comment = info.Text(12),
        });
}

/// <summary>
/// A printer (<c>_PRINTER_INFO_2</c>, MS-RPRN 2.2.2.9.3), without its device mode and its security descriptor.
/// </summary>
public sealed record PrinterInfo
{
    private const int Size = 84;

    /// <summary><c>\\server</c>; null when the server leaves it out.</summary>
    public string? ServerName { get; init; }

    public string? Name { get; init; }

    public string? ShareName { get; init; }

    /// <summary>The port, or several with commas.</summary>
    public string? PortName { get; init; }

    public string? DriverName { get; init; }

    public string? Comment { get; init; }

    public string? Location { get; init; }

    /// <summary>The file of the page printed between jobs.</summary>
    public string? SeparatorFile { get; init; }

    public string? PrintProcessor { get; init; }

    /// <summary>The default type of data, such as <c>RAW</c>.</summary>
    public string? DataType { get; init; }

    /// <summary>The default parameters of the print processor.</summary>
    public string? Parameters { get; init; }

    public PrinterAttributes Attributes { get; init; }

    public uint Priority { get; init; }

    /// <summary>The priority that a job has by default.</summary>
    public uint DefaultPriority { get; init; }

    /// <summary>When the printer starts to print, in minutes after midnight UTC.</summary>
    public uint StartTime { get; init; }

    /// <summary>When the printer stops to print, in minutes after midnight UTC.</summary>
    public uint UntilTime { get; init; }

    public PrinterStatus Status { get; init; }

    /// <summary>The number of jobs in the queue.</summary>
    public uint JobCount { get; init; }

    public uint AveragePagesPerMinute { get; init; }

    /// <summary>
    /// Decodes the buffer of <see cref="PrintSystem.EnumPrinters"/> or, with a count of 1, of
    /// <see cref="PrintSystem.GetPrinter"/>, at level 2.
    /// </summary>
    public static IReadOnlyList<PrinterInfo> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, Size, info => new PrinterInfo
        {
            ServerName = info.Text(0),
            Name = info.Text(4),
            ShareName = info.Text(8),
            PortName = info.Text(12),
            DriverName = info.Text(16),
            Comment = info.Text(20),
            Location = info.Text(24),
            SeparatorFile = info.Text(32),
            PrintProcessor = info.Text(36),
            DataType = info.Text(40),
            Parameters = info.Text(44),
            Attributes = (PrinterAttributes)info.UInt32(52),
            Priority = info.UInt32(56),
            DefaultPriority = info.UInt32(60),
            StartTime = info.UInt32(64),
            UntilTime = info.UInt32(68),
            Status = (PrinterStatus)info.UInt32(72),
            JobCount = info.UInt32(76),
            AveragePagesPerMinute = info.UInt32(80),
        });
}

/// <summary>A printer driver (<c>_DRIVER_INFO_2</c>, MS-RPRN 2.2.2.4.2).</summary>
public sealed record PrinterDriver
{
    private const int Size = 24;

    /// <summary>3 for a user-mode driver, 4 for a class driver.</summary>
    public uint Version { get; init; }

    public string? Name { get; init; }

    /// <summary>The systems it is for, such as <see cref="PrintSystem.EnvironmentX64"/>.</summary>
    public string? Environment { get; init; }

    public string? DriverPath { get; init; }

    public string? DataFile { get; init; }

    public string? ConfigurationFile { get; init; }

    /// <summary>Decodes the buffer of <see cref="PrintSystem.EnumPrinterDrivers"/> at level 2.</summary>
    public static IReadOnlyList<PrinterDriver> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, Size, info => new PrinterDriver
        {
            Version = info.UInt32(0),
            Name = info.Text(4),
            Environment = info.Text(8),
            DriverPath = info.Text(12),
            DataFile = info.Text(16),
            ConfigurationFile = info.Text(20),
        });
}

/// <summary>
/// A printer driver with its version and its publisher (<c>_DRIVER_INFO_6</c>, MS-RPRN 2.2.2.4.6), without its other
/// files and the names of those it replaces.
/// </summary>
public sealed record PrinterDriverDetails
{
    private const int Size = 80;

    /// <summary>3 for a user-mode driver, 4 for a class driver.</summary>
    public uint Version { get; init; }

    public string? Name { get; init; }

    /// <summary>The systems it is for, such as <see cref="PrintSystem.EnvironmentX64"/>.</summary>
    public string? Environment { get; init; }

    public string? DriverPath { get; init; }

    public string? DataFile { get; init; }

    public string? ConfigurationFile { get; init; }

    public string? HelpFile { get; init; }

    /// <summary>The language monitor.</summary>
    public string? MonitorName { get; init; }

    /// <summary>The default type of data of its jobs, such as <c>RAW</c>.</summary>
    public string? DataType { get; init; }

    /// <summary>When it was published; null if the server gives no valid date.</summary>
    public DateTime? Date { get; init; }

    /// <summary>The version of the driver itself, as in <c>DriverVer</c> of its INF file.</summary>
    public Version DriverVersion { get; init; } = new(0, 0, 0, 0);

    public string? Manufacturer { get; init; }

    public string? ManufacturerUrl { get; init; }

    public string? HardwareId { get; init; }

    /// <summary>The publisher.</summary>
    public string? Provider { get; init; }

    /// <summary>Decodes the buffer of <see cref="PrintSystem.EnumPrinterDrivers"/> at level 6.</summary>
    public static IReadOnlyList<PrinterDriverDetails> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, Size, info => new PrinterDriverDetails
        {
            Version = info.UInt32(0),
            Name = info.Text(4),
            Environment = info.Text(8),
            DriverPath = info.Text(12),
            DataFile = info.Text(16),
            ConfigurationFile = info.Text(20),
            HelpFile = info.Text(24),
            MonitorName = info.Text(32),
            DataType = info.Text(36),
            Date = WindowsTypes.ToFileTime((long)info.UInt64(44)),
            DriverVersion = ToVersion(info.UInt64(56)),
            Manufacturer = info.Text(64),
            ManufacturerUrl = info.Text(68),
            HardwareId = info.Text(72),
            Provider = info.Text(76),
        });

    private static Version ToVersion(ulong value) =>
        new((ushort)(value >> 48), (ushort)(value >> 32), (ushort)(value >> 16), (ushort)value);
}

/// <summary>A port, with the monitor that serves it (<c>_PORT_INFO_2</c>, MS-RPRN 2.2.2.8.2).</summary>
public sealed record PrinterPort
{
    private const int Size = 20;

    public string? Name { get; init; }

    /// <summary>The port monitor, such as <c>Standard TCP/IP Port</c>.</summary>
    public string? MonitorName { get; init; }

    public string? Description { get; init; }

    public PrinterPortTypes Types { get; init; }

    /// <summary>Decodes the buffer of <see cref="PrintSystem.EnumPorts"/> at level 2.</summary>
    public static IReadOnlyList<PrinterPort> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, Size, info => new PrinterPort
        {
            Name = info.Text(0),
            MonitorName = info.Text(4),
            Description = info.Text(8),
            Types = (PrinterPortTypes)info.UInt32(12),
        });
}

/// <summary>A job of a printer (<c>_JOB_INFO_1</c>, MS-RPRN 2.2.2.6.1).</summary>
public sealed record PrintJob
{
    private const int Size = 64;

    public uint Id { get; init; }

    public string? PrinterName { get; init; }

    /// <summary>The computer that the job comes from.</summary>
    public string? MachineName { get; init; }

    public string? UserName { get; init; }

    public string? DocumentName { get; init; }

    public string? DataType { get; init; }

    /// <summary>A status in text, to show instead of <see cref="Status"/> when there is one.</summary>
    public string? StatusText { get; init; }

    public PrintJobStatus Status { get; init; }

    public uint Priority { get; init; }

    /// <summary>The position in the queue, from 1.</summary>
    public uint Position { get; init; }

    public uint TotalPages { get; init; }

    public uint PagesPrinted { get; init; }

    /// <summary>When the document was spooled, in UTC; null if the server gives no valid date.</summary>
    public DateTime? Submitted { get; init; }

    /// <summary>Decodes the buffer of <see cref="PrintSystem.EnumJobs"/> at level 1.</summary>
    public static IReadOnlyList<PrintJob> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, Size, info => new PrintJob
        {
            Id = info.UInt32(0),
            PrinterName = info.Text(4),
            MachineName = info.Text(8),
            UserName = info.Text(12),
            DocumentName = info.Text(16),
            DataType = info.Text(20),
            StatusText = info.Text(24),
            Status = (PrintJobStatus)info.UInt32(28),
            Priority = info.UInt32(32),
            Position = info.UInt32(36),
            TotalPages = info.UInt32(40),
            PagesPrinted = info.UInt32(44),
            Submitted = info.SystemTime(48),
        });
}

/// <summary>
/// A job of a printer with its size and how it is printed (<c>_JOB_INFO_4</c>, MS-RPRN 2.2.2.6.4), without its device
/// mode and its security descriptor.
/// </summary>
public sealed record PrintJobDetails
{
    /// <summary>The level of the structure, which Windows has since Windows Vista.</summary>
    internal const uint Level = 4;

    private const int StructureSize = 108;

    public uint Id { get; init; }

    public string? PrinterName { get; init; }

    /// <summary>The computer that the job comes from.</summary>
    public string? MachineName { get; init; }

    public string? UserName { get; init; }

    public string? DocumentName { get; init; }

    /// <summary>The user to tell when the job is printed, or fails.</summary>
    public string? NotifyName { get; init; }

    public string? DataType { get; init; }

    public string? PrintProcessor { get; init; }

    /// <summary>The parameters of the print processor.</summary>
    public string? Parameters { get; init; }

    public string? DriverName { get; init; }

    /// <summary>A status in text, to show instead of <see cref="Status"/> when there is one.</summary>
    public string? StatusText { get; init; }

    public PrintJobStatus Status { get; init; }

    public uint Priority { get; init; }

    /// <summary>The position in the queue, from 1.</summary>
    public uint Position { get; init; }

    /// <summary>When the job may start to print, in minutes after midnight UTC.</summary>
    public uint StartTime { get; init; }

    /// <summary>Until when the job may print, in minutes after midnight UTC.</summary>
    public uint UntilTime { get; init; }

    public uint TotalPages { get; init; }

    /// <summary>In bytes.</summary>
    public ulong Size { get; init; }

    /// <summary>When the document was spooled, in UTC; null if the server gives no valid date.</summary>
    public DateTime? Submitted { get; init; }

    /// <summary>For how long it has been printing.</summary>
    public TimeSpan PrintingTime { get; init; }

    public uint PagesPrinted { get; init; }

    /// <summary>
    /// Decodes the buffer of <see cref="PrintSystem.EnumJobs"/> or, with a count of 1, of
    /// <see cref="PrintSystem.GetJob"/>, at level 4.
    /// </summary>
    public static IReadOnlyList<PrintJobDetails> DecodeAll(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, StructureSize, info => new PrintJobDetails
        {
            Id = info.UInt32(0),
            PrinterName = info.Text(4),
            MachineName = info.Text(8),
            UserName = info.Text(12),
            DocumentName = info.Text(16),
            NotifyName = info.Text(20),
            DataType = info.Text(24),
            PrintProcessor = info.Text(28),
            Parameters = info.Text(32),
            DriverName = info.Text(36),
            StatusText = info.Text(44),
            Status = (PrintJobStatus)info.UInt32(52),
            Priority = info.UInt32(56),
            Position = info.UInt32(60),
            StartTime = info.UInt32(64),
            UntilTime = info.UInt32(68),
            TotalPages = info.UInt32(72),
            Size = (ulong)info.UInt32(104) << 32 | info.UInt32(76),
            Submitted = info.SystemTime(80),
            PrintingTime = TimeSpan.FromMilliseconds(info.UInt32(96)),
            PagesPrinted = info.UInt32(100),
        });
}

/// <summary>
/// A buffer of fixed structures and then the strings they point to, at offsets from the start of each structure
/// (MS-RPRN 2.2.2.2).
/// </summary>
internal sealed class InfoBuffer
{
    private readonly byte[] _buffer;
    private int _structure;

    /// <summary>
    /// The bytes that the strings may still take. Several may share their place, but not so that a small buffer makes
    /// gigabytes.
    /// </summary>
    private long _left;

    private InfoBuffer(byte[] buffer) => (_buffer, _left) = (buffer, buffer.Length * 4L);

    public static IReadOnlyList<T> DecodeAll<T>(byte[] buffer, uint count, int size, Func<InfoBuffer, T> decode)
    {
        ArgumentNullException.ThrowIfNull(buffer);

        // The count is the server's: the buffer bounds it before anything is read.
        if (count > buffer.Length / size)
        {
            throw new WireFormatException($"{count} structures of {size} bytes in a buffer of {buffer.Length}");
        }

        var info = new InfoBuffer(buffer);
        var items = new List<T>((int)count);
        for (var i = 0; i < (int)count; i++)
        {
            info._structure = i * size;
            items.Add(decode(info));
        }

        return items;
    }

    public uint UInt32(int field) => BinaryPrimitives.ReadUInt32LittleEndian(_buffer.AsSpan(_structure + field));

    public ulong UInt64(int field) => BinaryPrimitives.ReadUInt64LittleEndian(_buffer.AsSpan(_structure + field));

    /// <summary>
    /// The UTF-16 text whose offset is in a field, up to its NUL or to the end of the buffer; null for an offset of 0.
    /// </summary>
    public string? Text(int field)
    {
        var offset = UInt32(field);
        if (offset == 0)
        {
            return null;
        }

        var start = _structure + (long)offset;
        if (start > _buffer.Length)
        {
            throw new WireFormatException($"a string at offset {start} of a buffer of {_buffer.Length} bytes");
        }

        var bytes = _buffer.AsSpan((int)start);
        var length = 0;
        while (length + 1 < bytes.Length && (bytes[length] != 0 || bytes[length + 1] != 0))
        {
            length += 2;
        }

        _left -= length;
        return _left >= 0
            ? Encoding.Unicode.GetString(bytes[..length])
            : throw new WireFormatException("strings larger than their buffer");
    }

    /// <summary>A <c>SYSTEMTIME</c> in UTC; null if it is no date.</summary>
    public DateTime? SystemTime(int field)
    {
        // Year, month, day of the week, day, hour, minute, second, millisecond.
        Span<ushort> parts = stackalloc ushort[8];
        for (var i = 0; i < parts.Length; i++)
        {
            parts[i] = BinaryPrimitives.ReadUInt16LittleEndian(_buffer.AsSpan(_structure + field + (2 * i)));
        }

        var isValid = parts[0] is >= 1 and <= 9999 && parts[1] is >= 1 and <= 12
            && parts[3] >= 1 && parts[3] <= DateTime.DaysInMonth(parts[0], parts[1])
            && parts[4] < 24 && parts[5] < 60 && parts[6] < 60 && parts[7] < 1000;
        return isValid
            ? new DateTime(parts[0], parts[1], parts[3], parts[4], parts[5], parts[6], parts[7], DateTimeKind.Utc)
            : null;
    }
}
