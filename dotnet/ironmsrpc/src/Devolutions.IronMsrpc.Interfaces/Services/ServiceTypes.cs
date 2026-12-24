using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Services;

/// <summary>Access rights to the service control manager (MS-SCMR 3.1.4).</summary>
[Flags]
public enum ServiceManagerAccess : uint
{
    None = 0,
    Connect = 0x0001,
    CreateService = 0x0002,
    EnumerateServices = 0x0004,
    QueryLockStatus = 0x0010,

    /// <summary>Read the owner, the group and the DACL of its security descriptor.</summary>
    ReadControl = 0x0002_0000,
    WriteDac = 0x0004_0000,
    WriteOwner = 0x0008_0000,
}

/// <summary>Access rights to a service (MS-SCMR 3.1.4).</summary>
[Flags]
public enum ServiceAccess : uint
{
    None = 0,
    QueryConfiguration = 0x0001,
    ChangeConfiguration = 0x0002,
    QueryStatus = 0x0004,
    EnumerateDependents = 0x0008,
    Start = 0x0010,
    Stop = 0x0020,
    PauseContinue = 0x0040,
    Interrogate = 0x0080,
    Delete = 0x0001_0000,

    /// <summary>Read the owner, the group and the DACL of its security descriptor.</summary>
    ReadControl = 0x0002_0000,
    WriteDac = 0x0004_0000,
    WriteOwner = 0x0008_0000,
    All = 0x000F_01FF,
}

/// <summary><c>dwServiceType</c>.</summary>
[Flags]
public enum ServiceType : uint
{
    None = 0,
    KernelDriver = 0x01,
    FileSystemDriver = 0x02,

    /// <summary>Both types of drivers, for an enumeration.</summary>
    Driver = KernelDriver | FileSystemDriver,
    Win32OwnProcess = 0x10,
    Win32ShareProcess = 0x20,

    /// <summary>Both Win32 types, for an enumeration.</summary>
    Win32 = Win32OwnProcess | Win32ShareProcess,

    /// <summary>With a Win32 type: the service may interact with the desktop.</summary>
    InteractiveProcess = 0x100,
}

/// <summary><c>dwStartType</c>.</summary>
public enum ServiceStartType : uint
{
    Boot,
    System,
    Automatic,
    Manual,
    Disabled,
}

/// <summary><c>dwErrorControl</c>: what the system does when the service fails to start.</summary>
public enum ServiceErrorControl : uint
{
    Ignore,
    Normal,
    Severe,
    Critical,
}

/// <summary><c>dwCurrentState</c>.</summary>
public enum ServiceState : uint
{
    Stopped = 1,
    StartPending,
    StopPending,
    Running,
    ContinuePending,
    PausePending,
    Paused,
}

/// <summary><c>dwServiceState</c>: the services that an enumeration returns.</summary>
[Flags]
public enum ServiceStateFilter : uint
{
    Active = 1,
    Inactive = 2,
    All = Active | Inactive,
}

/// <summary><c>dwControl</c>.</summary>
public enum ServiceControlCode : uint
{
    Stop = 1,
    Pause,
    Continue,

    /// <summary>Report the current status.</summary>
    Interrogate,
}

/// <summary><c>dwInfoLevel</c> of <c>RQueryServiceConfig2W</c> and <c>RChangeServiceConfig2W</c>.</summary>
public enum ServiceConfigurationLevel : uint
{
    Description = 1,
    FailureActions,
    DelayedAutoStart,
    FailureActionsFlag,
    ServiceSid,
    RequiredPrivileges,
    Preshutdown,
}

/// <summary><c>SECURITY_INFORMATION</c>: the parts of a security descriptor to read or write.</summary>
[Flags]
public enum ServiceSecurityInformation : uint
{
    None = 0,
    Owner = 1,
    Group = 2,
    Dacl = 4,

    /// <summary>Needs <c>ACCESS_SYSTEM_SECURITY</c>.</summary>
    Sacl = 8,
}

/// <summary>Win32 errors that the operations return.</summary>
public static class ServiceError
{
    public const uint AccessDenied = 5;
    public const uint InvalidHandle = 6;
    public const uint InsufficientBuffer = 122;
    public const uint MoreData = 234;

    /// <summary>Services that depend on it run: see <see cref="ServiceManager.StopServiceAsync"/>.</summary>
    public const uint DependentServicesRunning = 1051;

    /// <summary>A program that started did not become the service, for example as it ended.</summary>
    public const uint ServiceRequestTimeout = 1053;
    public const uint ServiceAlreadyRunning = 1056;
    public const uint InvalidServiceAccount = 1057;
    public const uint ServiceDoesNotExist = 1060;

    /// <summary>The service starts, or stops already.</summary>
    public const uint CannotAcceptControl = 1061;
    public const uint ServiceNotActive = 1062;

    /// <summary>The password is wrong, or the account may not log on as a service.</summary>
    public const uint ServiceLogonFailed = 1069;
    public const uint ServiceMarkedForDelete = 1072;
    public const uint ServiceExists = 1073;
}

/// <summary><c>SERVICE_STATUS</c> (MS-SCMR 2.2.47).</summary>
public sealed record ServiceStatus
{
    internal const int Size = 28;

    internal static readonly NdrType<ServiceStatus> Ndr = Struct<ServiceStatus>()
        .Field(U32, s => (uint)s.ServiceType, (s, v) => s.ServiceType = (ServiceType)v)
        .Field(U32, s => (uint)s.State, (s, v) => s.State = (ServiceState)v)
        .Field(U32, s => s.ControlsAccepted, (s, v) => s.ControlsAccepted = v)
        .Field(U32, s => s.Win32ExitCode, (s, v) => s.Win32ExitCode = v)
        .Field(U32, s => s.ServiceSpecificExitCode, (s, v) => s.ServiceSpecificExitCode = v)
        .Field(U32, s => s.CheckPoint, (s, v) => s.CheckPoint = v)
        .Field(U32, s => s.WaitHint, (s, v) => s.WaitHint = v);

    public ServiceType ServiceType { get; set; }

    public ServiceState State { get; set; }

    /// <summary>The <c>SERVICE_ACCEPT_*</c> bits.</summary>
    public uint ControlsAccepted { get; set; }

    public uint Win32ExitCode { get; set; }

    public uint ServiceSpecificExitCode { get; set; }

    /// <summary>Grows while an operation is in progress.</summary>
    public uint CheckPoint { get; set; }

    /// <summary>The time the operation in progress still needs, in milliseconds.</summary>
    public uint WaitHint { get; set; }

    internal static ServiceStatus Decode(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < Size)
        {
            throw new WireFormatException($"a SERVICE_STATUS of {buffer.Length} bytes");
        }

        return new ServiceStatus
        {
            ServiceType = (ServiceType)BinaryPrimitives.ReadUInt32LittleEndian(buffer),
            State = (ServiceState)BinaryPrimitives.ReadUInt32LittleEndian(buffer[4..]),
            ControlsAccepted = BinaryPrimitives.ReadUInt32LittleEndian(buffer[8..]),
            Win32ExitCode = BinaryPrimitives.ReadUInt32LittleEndian(buffer[12..]),
            ServiceSpecificExitCode = BinaryPrimitives.ReadUInt32LittleEndian(buffer[16..]),
            CheckPoint = BinaryPrimitives.ReadUInt32LittleEndian(buffer[20..]),
            WaitHint = BinaryPrimitives.ReadUInt32LittleEndian(buffer[24..]),
        };
    }
}

/// <summary><c>SERVICE_STATUS_PROCESS</c> (MS-SCMR 2.2.49): the status with the process.</summary>
/// <param name="Status">The status.</param>
/// <param name="ProcessId">The process the service runs in; 0 when it is stopped.</param>
/// <param name="Flags">1 (<c>SERVICE_RUNS_IN_SYSTEM_PROCESS</c>) for a service of a system process.</param>
public sealed record ServiceProcessStatus(ServiceStatus Status, uint ProcessId, uint Flags)
{
    /// <summary>The size of the structure in a buffer.</summary>
    public const int Size = ServiceStatus.Size + 8;

    /// <summary>Decodes the buffer of <see cref="ServiceControl.QueryServiceStatusEx"/>.</summary>
    public static ServiceProcessStatus Decode(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < Size)
        {
            throw new WireFormatException($"a SERVICE_STATUS_PROCESS of {buffer.Length} bytes");
        }

        return new ServiceProcessStatus(
            ServiceStatus.Decode(buffer),
            BinaryPrimitives.ReadUInt32LittleEndian(buffer[ServiceStatus.Size..]),
            BinaryPrimitives.ReadUInt32LittleEndian(buffer[(ServiceStatus.Size + 4)..]));
    }
}

/// <summary>A service of an enumeration (<c>ENUM_SERVICE_STATUSW</c>, MS-SCMR 2.2.11).</summary>
public sealed record ServiceEntry(string ServiceName, string DisplayName, ServiceStatus Status)
{
    private const int Size = 8 + ServiceStatus.Size;

    /// <summary>
    /// Decodes the buffer of an enumeration: <paramref name="count"/> entries, whose strings are at offsets in the
    /// buffer.
    /// </summary>
    public static IReadOnlyList<ServiceEntry> DecodeAll(ReadOnlySpan<byte> buffer, uint count)
    {
        // The count is the server's: the buffer bounds it before anything is read. Several strings may share their
        // place, but not so that a small buffer makes gigabytes.
        if (count > buffer.Length / Size)
        {
            throw new WireFormatException($"{count} services in {buffer.Length} bytes");
        }

        var left = buffer.Length * 4L;
        var services = new List<ServiceEntry>((int)count);
        for (var i = 0; i < (int)count; i++)
        {
            var entry = buffer.Slice(i * Size, Size);
            services.Add(new ServiceEntry(
                ReadString(buffer, BinaryPrimitives.ReadUInt32LittleEndian(entry), ref left),
                ReadString(buffer, BinaryPrimitives.ReadUInt32LittleEndian(entry[4..]), ref left),
                ServiceStatus.Decode(entry[8..])));
        }

        return services;
    }

    private static string ReadString(ReadOnlySpan<byte> buffer, uint offset, ref long left)
    {
        var text = BufferText.Read(buffer, offset);
        left -= text.Length * 2L;
        return left >= 0
            ? text
            : throw new WireFormatException("the names of the services are larger than their buffer");
    }
}

/// <summary>The configuration of a service (<c>QUERY_SERVICE_CONFIGW</c>, MS-SCMR 2.2.15).</summary>
public sealed record ServiceConfiguration
{
    internal static readonly NdrType<ServiceConfiguration> Ndr = Struct<ServiceConfiguration>()
        .Field(U32, c => (uint)c.ServiceType, (c, v) => c.ServiceType = (ServiceType)v)
        .Field(U32, c => (uint)c.StartType, (c, v) => c.StartType = (ServiceStartType)v)
        .Field(U32, c => (uint)c.ErrorControl, (c, v) => c.ErrorControl = (ServiceErrorControl)v)
        .Field(Unique(WideString), c => c.BinaryPath, (c, v) => c.BinaryPath = v)
        .Field(Unique(WideString), c => c.LoadOrderGroup, (c, v) => c.LoadOrderGroup = v)
        .Field(U32, c => c.TagId, (c, v) => c.TagId = v)
        .Field(Unique(WideString), c => JoinNames(c.Dependencies), (c, v) => c.Dependencies = SplitNames(v))
        .Field(Unique(WideString), c => c.AccountName, (c, v) => c.AccountName = v)
        .Field(Unique(WideString), c => c.DisplayName, (c, v) => c.DisplayName = v);

    public ServiceType ServiceType { get; set; }

    public ServiceStartType StartType { get; set; }

    public ServiceErrorControl ErrorControl { get; set; }

    /// <summary>The command line.</summary>
    public string? BinaryPath { get; set; }

    public string? LoadOrderGroup { get; set; }

    public uint TagId { get; set; }

    /// <summary>The services and, with a <c>+</c> in front, the groups that this service depends on.</summary>
    public IReadOnlyList<string> Dependencies { get; set; } = [];

    /// <summary>The account the service runs as, such as <c>LocalSystem</c>.</summary>
    public string? AccountName { get; set; }

    public string? DisplayName { get; set; }

    /// <summary>The specification separates the names with NULs, Windows with slashes on the wire.</summary>
    private static string[] SplitNames(string? names) =>
        names?.Split(['/', '\0'], StringSplitOptions.RemoveEmptyEntries) ?? [];

    private static string? JoinNames(IReadOnlyList<string> names) =>
        names.Count == 0 ? null : string.Concat(names.Select(n => n + "/"));
}

/// <summary>A service to create.</summary>
/// <remarks>Not a record, whose <c>ToString</c> would show the password.</remarks>
public sealed class NewService
{
    public required string ServiceName { get; init; }

    public string? DisplayName { get; init; }

    public ServiceType ServiceType { get; init; } = ServiceType.Win32OwnProcess;

    public ServiceStartType StartType { get; init; } = ServiceStartType.Manual;

    public ServiceErrorControl ErrorControl { get; init; } = ServiceErrorControl.Normal;

    /// <summary>The command line, quoted where a path has spaces.</summary>
    public required string BinaryPath { get; init; }

    /// <summary>
    /// The account, <c>LocalSystem</c> if null: see <see cref="ServiceConfigurationChange.AccountName"/>.
    /// </summary>
    public string? AccountName { get; init; }

    /// <summary>As in <see cref="ServiceConfigurationChange.Password"/>.</summary>
    public string? Password { get; init; }
}

/// <summary>Changes of the configuration of a service. What is null does not change.</summary>
/// <remarks>Not a record, whose <c>ToString</c> would show the password.</remarks>
public sealed class ServiceConfigurationChange
{
    public ServiceType? ServiceType { get; init; }

    public ServiceStartType? StartType { get; init; }

    public ServiceErrorControl? ErrorControl { get; init; }

    /// <summary>The command line, quoted where a path has spaces.</summary>
    public string? BinaryPath { get; init; }

    public string? DisplayName { get; init; }

    /// <summary>
    /// The account the service runs as: <c>DOMAIN\user</c>, <c>.\user</c>, <c>LocalSystem</c>,
    /// <c>NT AUTHORITY\LocalService</c>, ...
    /// </summary>
    public string? AccountName { get; init; }

    /// <summary>
    /// The password of the account, of 256 characters at most, or 251 over a named pipe. It takes a connection that
    /// encrypts it: see <see cref="RemoteService.ChangeConfigurationAsync"/>.
    /// </summary>
    public string? Password { get; init; }
}

/// <summary>Strings at an offset of a buffer that a service control manager fills.</summary>
internal static class BufferText
{
    /// <summary>The UTF-16 text at <paramref name="offset"/>, up to its NUL or to the end of the buffer.</summary>
    public static string Read(ReadOnlySpan<byte> buffer, uint offset)
    {
        if (offset > buffer.Length)
        {
            throw new WireFormatException($"a string at offset {offset} of a buffer of {buffer.Length} bytes");
        }

        var tail = buffer[(int)offset..];
        var length = 0;
        while (length + 1 < tail.Length && (tail[length] != 0 || tail[length + 1] != 0))
        {
            length += 2;
        }

        return Encoding.Unicode.GetString(tail[..length]);
    }
}
