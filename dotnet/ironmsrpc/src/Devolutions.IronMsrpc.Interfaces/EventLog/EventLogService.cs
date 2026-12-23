using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.EventLog;

/// <summary>The parameters of <see cref="EventLogService.ReportEvent"/>.</summary>
public sealed class ReportEventRequest
{
    internal static readonly NdrParameters<ReportEventRequest> Parameters = ParametersOf<ReportEventRequest>()
        .With(ContextHandle.Ndr, r => r.Source, (r, v) => r.Source = v)
        .With(U32, r => r.Time, (r, v) => r.Time = v)
        .With(U16, r => (ushort)r.EventType, (r, v) => r.EventType = (EventType)v)
        .With(U16, r => r.Category, (r, v) => r.Category = v)
        .With(U32, r => r.EventId, (r, v) => r.EventId = v)
        .With(
            Ranged(U16, 0, EventLogService.MaxStrings),
            r => (ushort)Math.Min(r.Strings?.Length ?? 0, ushort.MaxValue),
            (_, _) => { })
        .With(Ranged(U32, 0, EventLogService.MaxDataSize), r => (uint)(r.Data?.Length ?? 0), (_, _) => { })
        .With(LogName.Ndr, r => r.ComputerName, (r, v) => r.ComputerName = v)
        .With(Unique(RpcSid.Ndr), r => r.UserSid, (r, v) => r.UserSid = v)
        .With(Unique(Conformant(Unique(LogName.Ndr))), r => r.Strings, (r, v) => r.Strings = v)
        .With(Unique(ConformantBytes), r => r.Data, (r, v) => r.Data = v)
        .With(U16, r => r.Flags, (r, v) => r.Flags = v)
        .With(UniqueValue(U32), r => r.RecordNumber, (r, v) => r.RecordNumber = v)
        .With(UniqueValue(U32), r => r.TimeWritten, (r, v) => r.TimeWritten = v);

    public ContextHandle Source { get; set; }

    /// <summary>Seconds since 1970 in UTC.</summary>
    public uint Time { get; set; }

    public EventType EventType { get; set; }

    public ushort Category { get; set; }

    public uint EventId { get; set; }

    public string ComputerName { get; set; } = "";

    public RpcSid? UserSid { get; set; }

    /// <summary>Null, and not empty, without a string.</summary>
    public string?[]? Strings { get; set; }

    /// <summary>Null, and not empty, without data.</summary>
    public byte[]? Data { get; set; }

    /// <summary>Not used: 0.</summary>
    public ushort Flags { get; set; }

    /// <summary>Not used by the server.</summary>
    public uint? RecordNumber { get; set; } = 0;

    /// <summary>Not used by the server.</summary>
    public uint? TimeWritten { get; set; } = 0;
}

/// <summary>
/// The operations of the event log service, <c>eventlog</c> (MS-EVEN 3.1.4). They return an NTSTATUS
/// (<see cref="EventLogStatus"/>).
/// </summary>
/// <remarks>
/// Windows serves them on the named pipe <see cref="Pipe"/>, and not over TCP. It wants an authenticated bind with
/// <see cref="AuthLevel.PacketPrivacy"/>, even on the pipe of an authenticated SMB session.
/// </remarks>
public static class EventLogService
{
    /// <summary>The named pipe.</summary>
    public const string Pipe = "eventlog";

    /// <summary><c>MAX_BATCH_BUFF</c>: the largest buffer of <see cref="Read"/>.</summary>
    public const uint MaxReadBuffer = 0x7_FFFF;

    /// <summary><c>MAX_STRINGS</c>: the most strings of an event.</summary>
    public const int MaxStrings = 256;

    /// <summary>The most bytes of data of an event to report.</summary>
    public const int MaxDataSize = 61440;

    /// <summary>The largest buffer of <see cref="GetLogInformation"/>.</summary>
    public const uint MaxInformationBuffer = 1024;

    public static readonly SyntaxId Interface = new("82273fdc-e32a-18c3-3f78-827929dc23ea", 0, 0);

    /// <summary>
    /// <c>ElfrClearELFW</c>. The backup is an NT object path, <c>\??\C:\...</c>, of a file that does not exist; null
    /// for none.
    /// </summary>
    public static readonly RpcOperation<(ContextHandle Log, string? BackupPath), uint> ClearLog = new(
        Interface, 0, "ElfrClearELFW", Parameters(ContextHandle.Ndr, Unique(LogName.Ndr)), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Log, uint Status)> CloseLog =
        new(Interface, 2, "ElfrCloseEL", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Source, uint Status)> DeregisterEventSource = new(
        Interface,
        3,
        "ElfrDeregisterEventSource",
        Parameters(ContextHandle.Ndr),
        Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, (uint Count, uint Status)> GetRecordCount =
        new(Interface, 4, "ElfrNumberOfRecords", Parameters(ContextHandle.Ndr), Parameters(U32, U32));

    public static readonly RpcOperation<ContextHandle, (uint RecordNumber, uint Status)> GetOldestRecord =
        new(Interface, 5, "ElfrOldestRecord", Parameters(ContextHandle.Ndr), Parameters(U32, U32));

    /// <summary><c>ElfrOpenELW</c>. The server name and the module name are null, and the version is 1.1.</summary>
    public static readonly RpcOperation<
        (ushort? ServerName, string LogName, string? ModuleName, uint MajorVersion, uint MinorVersion),
        (ContextHandle Log, uint Status)> OpenLog =
        new(
            Interface,
            7,
            "ElfrOpenELW",
            Parameters(UniqueValue(U16), LogName.Ndr, UnicodeString, U32, U32),
            Parameters(ContextHandle.Ndr, U32));

    /// <summary><c>ElfrRegisterEventSourceW</c>, with the same parameters as <see cref="OpenLog"/>.</summary>
    public static readonly RpcOperation<
        (ushort? ServerName, string SourceName, string? ModuleName, uint MajorVersion, uint MinorVersion),
        (ContextHandle Source, uint Status)> RegisterEventSource =
        new(
            Interface,
            8,
            "ElfrRegisterEventSourceW",
            Parameters(UniqueValue(U16), LogName.Ndr, UnicodeString, U32, U32),
            Parameters(ContextHandle.Ndr, U32));

    /// <summary>
    /// <c>ElfrReadELW</c>: a buffer, whose first <c>Read</c> bytes are for <see cref="EventLogRecord.DecodeAll"/>. With
    /// <see cref="EventLogStatus.BufferTooSmall"/>, <c>Needed</c> is the size of the next record.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Log, uint Flags, uint RecordNumber, uint BufferSize),
        (byte[] Buffer, uint Read, uint Needed, uint Status)> Read =
        new(
            Interface,
            10,
            "ElfrReadELW",
            Parameters(ContextHandle.Ndr, U32, U32, Ranged(U32, 0, MaxReadBuffer)),
            Parameters(ConformantBytes, U32, U32, U32));

    /// <summary><c>ElfrReportEventW</c>. Windows gives neither the number of the record nor its time.</summary>
    public static readonly RpcOperation<ReportEventRequest, (uint? RecordNumber, uint? TimeWritten, uint Status)>
        ReportEvent = new(
            Interface,
            11,
            "ElfrReportEventW",
            ReportEventRequest.Parameters,
            Parameters(UniqueValue(U32), UniqueValue(U32), U32));

    /// <summary>
    /// <c>ElfrGetLogInformation</c>: at level 0 (<c>EVENTLOG_FULL_INFORMATION</c>), 4 bytes that are not 0 when the log
    /// is full.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Log, uint Level, uint BufferSize), (byte[] Buffer, uint Needed, uint Status)>
        GetLogInformation = new(
            Interface,
            22,
            "ElfrGetLogInformation",
            Parameters(ContextHandle.Ndr, U32, Ranged(U32, 0, MaxInformationBuffer)),
            Parameters(ConformantBytes, U32, U32));

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. Those that this class does not describe are there by their
    /// number. Opening an event source counts as acting: it only serves to log events.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            CloseLog.Opnum,
            DeregisterEventSource.Opnum,
            GetRecordCount.Opnum,
            GetOldestRecord.Opnum,
            6, // ElfrChangeNotify
            OpenLog.Opnum,
            9, // ElfrOpenBELW
            Read.Opnum,
            14, // ElfrOpenELA
            16, // ElfrOpenBELA
            17, // ElfrReadELA
            GetLogInformation.Opnum,
        ],
        [
            ClearLog.Opnum,
            1, // ElfrBackupELFW, which writes a file on the server
            RegisterEventSource.Opnum,
            ReportEvent.Opnum,
            12, // ElfrClearELFA
            13, // ElfrBackupELFA
            15, // ElfrRegisterEventSourceA
            18, // ElfrReportEventA
            24, // ElfrReportEventAndSourceW
            25, // ElfrReportEventExW
            26, // ElfrReportEventExA
        ]);
}

/// <summary>
/// An <c>RPC_UNICODE_STRING</c> whose maximum length has room for a NUL. Windows answers
/// <c>STATUS_INVALID_PARAMETER</c> to a log name without that room, which <see cref="UnicodeString"/> does not leave.
/// </summary>
internal sealed class LogName : NdrType<string>
{
    public static readonly LogName Ndr = new();

    /// <summary>The most characters whose size, with a NUL, fits 16 bits.</summary>
    private const int MaxLength = 32766;

    private LogName()
    {
    }

    public override int Alignment(NdrSyntax syntax) => UnicodeString.Alignment(syntax);

    public override void EncodeInline(NdrEncoder encoder, string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        if (value.Length > MaxLength)
        {
            throw new ArgumentException($"a string of more than {MaxLength} characters", nameof(value));
        }

        encoder.Align(Alignment(encoder.Syntax));
        encoder.WriteUInt16((ushort)(value.Length * 2));
        encoder.WriteUInt16((ushort)((value.Length + 1) * 2));
        encoder.WritePointer(true);
    }

    public override void EncodeDeferred(NdrEncoder encoder, string value)
    {
        encoder.WriteCount(value.Length + 1);
        encoder.WriteCount(0);
        encoder.WriteCount(value.Length);
        encoder.WriteBytes(System.Text.Encoding.Unicode.GetBytes(value));
    }

    public override string DecodeInline(NdrDecoder decoder)
    {
        UnicodeString.DecodeInline(decoder);
        return "";
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref string value)
    {
        string? text = null;
        UnicodeString.DecodeDeferred(decoder, ref text);
        value = text ?? "";
    }
}
