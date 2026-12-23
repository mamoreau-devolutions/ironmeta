using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary>The flags of <c>SchRpcRegisterTask</c>.</summary>
[Flags]
public enum TaskRegisterFlags : uint
{
    None = 0,

    /// <summary>Only check the task: nothing is registered.</summary>
    ValidateOnly = 0x01,

    /// <summary>Register a task that does not exist yet.</summary>
    Create = 0x02,

    /// <summary>Update a task that exists.</summary>
    Update = 0x04,
    CreateOrUpdate = Create | Update,
    Disable = 0x08,

    /// <summary>Do not give the principal of the task access to it.</summary>
    DoNotAddPrincipalAce = 0x10,
    IgnoreRegistrationTriggers = 0x20,
}

/// <summary><c>TASK_LOGON_TYPE</c> (MS-TSCH 2.3.9).</summary>
public enum TaskLogonType : uint
{
    /// <summary>That of the definition of the task, or else the interactive token.</summary>
    None,

    /// <summary>With a password, which the server stores.</summary>
    Password,
    S4U,
    InteractiveToken,
    Group,

    /// <summary>Local System, Local Service or Network Service.</summary>
    ServiceAccount,
    InteractiveTokenOrPassword,
}

/// <summary>The flags of <c>SchRpcRun</c>.</summary>
[Flags]
public enum TaskRunFlags : uint
{
    None = 0,

    /// <summary>Run the task as the caller.</summary>
    AsSelf = 0x01,

    /// <summary>Run the task even if its conditions are not met.</summary>
    IgnoreConstraints = 0x02,

    /// <summary>Run the task in the session given.</summary>
    UseSessionId = 0x04,

    /// <summary>The user given is a SID.</summary>
    UserSid = 0x08,
}

/// <summary><c>TASK_STATE</c> (MS-TSCH 2.3.13).</summary>
public enum TaskState : uint
{
    Unknown,
    Disabled,
    Queued,
    Ready,
    Running,
}

/// <summary>HRESULTs that the operations return.</summary>
public static class TaskSchedulerError
{
    /// <summary>More names follow from the start index returned.</summary>
    public const uint False = 1;

    /// <summary><c>SCHED_S_TASK_HAS_NOT_RUN</c>.</summary>
    public const uint TaskHasNotRun = 0x0004_1303;

    /// <summary><c>SCHED_S_TASK_NO_MORE_RUNS</c>.</summary>
    public const uint NoMoreRuns = 0x0004_1304;

    /// <summary><c>SCHED_S_TASK_NOT_SCHEDULED</c>: no time starts the task.</summary>
    public const uint NotScheduled = 0x0004_1305;

    /// <summary><c>SCHED_S_BATCH_LOGON_PROBLEM</c>: the task is registered, but may fail to start.</summary>
    public const uint BatchLogonProblem = 0x0004_131C;
    public const uint AccessDenied = 0x8007_0005;

    /// <summary>No such task or folder.</summary>
    public const uint FileNotFound = 0x8007_0002;
    public const uint AlreadyExists = 0x8007_00B7;
}

/// <summary><c>SYSTEMTIME</c>.</summary>
public sealed record SystemTime
{
    internal static readonly NdrType<SystemTime> Ndr = Struct<SystemTime>()
        .Field(U16, t => t.Year, (t, v) => t.Year = v)
        .Field(U16, t => t.Month, (t, v) => t.Month = v)
        .Field(U16, t => t.DayOfWeek, (t, v) => t.DayOfWeek = v)
        .Field(U16, t => t.Day, (t, v) => t.Day = v)
        .Field(U16, t => t.Hour, (t, v) => t.Hour = v)
        .Field(U16, t => t.Minute, (t, v) => t.Minute = v)
        .Field(U16, t => t.Second, (t, v) => t.Second = v)
        .Field(U16, t => t.Milliseconds, (t, v) => t.Milliseconds = v);

    public ushort Year { get; set; }

    public ushort Month { get; set; }

    public ushort DayOfWeek { get; set; }

    public ushort Day { get; set; }

    public ushort Hour { get; set; }

    public ushort Minute { get; set; }

    public ushort Second { get; set; }

    public ushort Milliseconds { get; set; }

    /// <summary>The structure of a date, whose <see cref="DateTime.Kind"/> is not in it.</summary>
    public static SystemTime FromDateTime(DateTime time) => new()
    {
        Year = (ushort)time.Year,
        Month = (ushort)time.Month,
        DayOfWeek = (ushort)time.DayOfWeek,
        Day = (ushort)time.Day,
        Hour = (ushort)time.Hour,
        Minute = (ushort)time.Minute,
        Second = (ushort)time.Second,
        Milliseconds = (ushort)time.Millisecond,
    };

    /// <summary>The date; null if there is no such date, as when every member is 0.</summary>
    public DateTime? ToDateTime(DateTimeKind kind) =>
        Year is >= 1 and <= 9999 && Month is >= 1 and <= 12 && Day >= 1 && Day <= DateTime.DaysInMonth(Year, Month)
            && Hour < 24 && Minute < 60 && Second < 60 && Milliseconds < 1000
            ? new DateTime(Year, Month, Day, Hour, Minute, Second, Milliseconds, kind)
            : null;
}

/// <summary><c>TASK_XML_ERROR_INFO</c>: where the server found the definition of a task invalid.</summary>
public sealed record TaskXmlErrorInfo
{
    internal static readonly NdrType<TaskXmlErrorInfo> Ndr = Struct<TaskXmlErrorInfo>()
        .Field(U32, i => i.Line, (i, v) => i.Line = v)
        .Field(U32, i => i.Column, (i, v) => i.Column = v)
        .Field(Unique(WideString), i => i.Node, (i, v) => i.Node = v)
        .Field(Unique(WideString), i => i.Value, (i, v) => i.Value = v);

    /// <summary>From 1.</summary>
    public uint Line { get; set; }

    /// <summary>From 1.</summary>
    public uint Column { get; set; }

    /// <summary>The element or attribute that is wrong or missing.</summary>
    public string? Node { get; set; }

    /// <summary>The value that is wrong.</summary>
    public string? Value { get; set; }
}

/// <summary><c>TASK_USER_CRED</c>: an account and its password.</summary>
/// <remarks>Not a record, whose <c>ToString</c> would show the password.</remarks>
public sealed class TaskUserCredential
{
    internal static readonly NdrType<TaskUserCredential> Ndr = Struct<TaskUserCredential>()
        .Field(Unique(WideString), c => c.UserId, (c, v) => c.UserId = v)
        .Field(Unique(WideString), c => c.Password, (c, v) => c.Password = v)
        .Field(U32, c => c.Flags, (c, v) => c.Flags = v);

    public string? UserId { get; set; }

    public string? Password { get; set; }

    /// <summary>1 (<c>credFlagDefault</c>) to use the account only if there is no other.</summary>
    public uint Flags { get; set; }
}

/// <summary>
/// The operations of <c>ITaskSchedulerService</c> (MS-TSCH 3.2.5.4), over TCP or on the named pipe <see cref="Pipe"/>.
/// They return an HRESULT (<see cref="TaskSchedulerError"/>).
/// </summary>
public static class TaskSchedulerService
{
    /// <summary>The named pipe where Windows serves the interface too.</summary>
    public const string Pipe = "atsvc";

    /// <summary>The flag of <see cref="EnumFolders"/> and <see cref="EnumTasks"/> for hidden tasks.</summary>
    public const uint EnumHidden = 1;

    /// <summary>
    /// <c>SCH_FLAG_STATE</c>: <see cref="GetTaskInfo"/> returns the state. It is bit 3 of the big-endian diagram of the
    /// specification.
    /// </summary>
    public const uint FlagState = 0x1000_0000;

    public static readonly SyntaxId Interface = new("86d35949-83c9-4044-b424-db363231fd0c", 1, 0);

    /// <summary><c>SchRpcHighestVersion</c>: the major version in the high word, the minor one in the low
    /// word.</summary>
    public static readonly RpcOperation<ValueTuple, (uint Version, uint Status)> HighestVersion =
        new(Interface, 0, "SchRpcHighestVersion", Parameters(), Parameters(U32, U32));

    public static readonly RpcOperation<
        (string? Path, string Xml, uint Flags, string? Sddl, uint LogonType, uint CredentialCount,
            TaskUserCredential[]? Credentials),
        (string? ActualPath, TaskXmlErrorInfo? ErrorInfo, uint Status)> RegisterTask =
        new(
            Interface,
            1,
            "SchRpcRegisterTask",
            Parameters(
                Unique(WideString), WideString, U32, Unique(WideString), U32, U32,
                Unique(Conformant(TaskUserCredential.Ndr))),
            Parameters(Unique(WideString), Unique(TaskXmlErrorInfo.Ndr), U32));

    public static readonly RpcOperation<
        (string Path, string Languages, uint LanguageCount), (string? Xml, uint Status)> RetrieveTask =
        new(
            Interface,
            2,
            "SchRpcRetrieveTask",
            Parameters(WideString, WideString, U32),
            Parameters(Unique(WideString), U32));

    public static readonly RpcOperation<(string Path, string? Sddl, uint Flags), uint> CreateFolder =
        new(Interface, 3, "SchRpcCreateFolder", Parameters(WideString, Unique(WideString), U32), Parameters(U32));

    public static readonly RpcOperation<
        (string Path, uint Flags, uint StartIndex, uint Requested),
        (uint StartIndex, uint Count, string?[]? Names, uint Status)> EnumFolders =
        new(
            Interface,
            6,
            "SchRpcEnumFolders",
            Parameters(WideString, U32, U32, U32),
            Parameters(U32, U32, Unique(Conformant(Unique(WideString))), U32));

    public static readonly RpcOperation<
        (string Path, uint Flags, uint StartIndex, uint Requested),
        (uint StartIndex, uint Count, string?[]? Names, uint Status)> EnumTasks =
        new(
            Interface,
            7,
            "SchRpcEnumTasks",
            Parameters(WideString, U32, U32, U32),
            Parameters(U32, U32, Unique(Conformant(Unique(WideString))), U32));

    /// <summary><c>SchRpcRun</c>, with a null array for no argument.</summary>
    public static readonly RpcOperation<
        (string Path, uint Count, string?[]? Arguments, uint Flags, uint SessionId, string? User),
        (Guid Instance, uint Status)> Run =
        new(
            Interface,
            12,
            "SchRpcRun",
            Parameters(WideString, U32, Unique(Conformant(Unique(WideString))), U32, U32, Unique(WideString)),
            Parameters(Uuid, U32));

    /// <summary><c>SchRpcDelete</c>: a task, or an empty folder. The flags must be 0.</summary>
    public static readonly RpcOperation<(string Path, uint Flags), uint> Delete =
        new(Interface, 13, "SchRpcDelete", Parameters(WideString, U32), Parameters(U32));

    /// <summary><c>SchRpcScheduledRuntimes</c>: the first runs of a task in an interval. The flags must be
    /// 0.</summary>
    public static readonly RpcOperation<
        (string Path, SystemTime? Start, SystemTime? End, uint Flags, uint Requested),
        (uint Count, SystemTime[]? Times, uint Status)> ScheduledRuntimes =
        new(
            Interface,
            15,
            "SchRpcScheduledRuntimes",
            Parameters(WideString, Unique(SystemTime.Ndr), Unique(SystemTime.Ndr), U32, U32),
            Parameters(U32, Unique(Conformant(SystemTime.Ndr)), U32));

    public static readonly RpcOperation<string, (SystemTime Time, uint ReturnCode, uint Status)> GetLastRunInfo =
        new(Interface, 16, "SchRpcGetLastRunInfo", Parameters(WideString), Parameters(SystemTime.Ndr, U32, U32));

    public static readonly RpcOperation<
        (string Path, uint Flags), (bool IsEnabled, uint State, uint Status)> GetTaskInfo =
        new(Interface, 17, "SchRpcGetTaskInfo", Parameters(WideString, U32), Parameters(Bool32, U32, U32));

    public static readonly RpcOperation<(string Path, bool IsEnabled), uint> EnableTask =
        new(Interface, 19, "SchRpcEnableTask", Parameters(WideString, Bool32), Parameters(U32));
}
