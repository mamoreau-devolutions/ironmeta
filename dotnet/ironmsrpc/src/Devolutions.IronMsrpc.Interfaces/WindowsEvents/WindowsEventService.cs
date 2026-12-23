using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.WindowsEvents;

/// <summary><c>RpcInfo</c> (MS-EVEN6 2.2.1): more about an error, such as where a query is wrong.</summary>
public sealed record EventErrorInfo
{
    internal static readonly NdrType<EventErrorInfo> Ndr = Struct<EventErrorInfo>()
        .Field(U32, i => i.Error, (i, v) => i.Error = v)
        .Field(U32, i => i.SubError, (i, v) => i.SubError = v)
        .Field(U32, i => i.SubErrorParameter, (i, v) => i.SubErrorParameter = v);

    public uint Error { get; set; }

    public uint SubError { get; set; }

    public uint SubErrorParameter { get; set; }
}

/// <summary><c>EvtRpcQueryChannelInfo</c>: whether a channel of a query can be read.</summary>
public sealed record QueriedChannel
{
    internal static readonly NdrType<QueriedChannel> Ndr = Struct<QueriedChannel>()
        .Field(Unique(WideString), c => c.Name, (c, v) => c.Name = v)
        .Field(U32, c => c.Status, (c, v) => c.Status = v);

    public string? Name { get; set; }

    /// <summary>A Win32 error (<see cref="WindowsEventError"/>), 0 when the channel is read.</summary>
    public uint Status { get; set; }
}

/// <summary>
/// The parameters of <see cref="WindowsEventService.RenderMessage"/>; without <see cref="Publisher"/>, those of
/// <see cref="WindowsEventService.RenderDefaultMessage"/>.
/// </summary>
public sealed class RenderMessageRequest
{
    /// <summary><see cref="MessageId"/> of a message that is about an event.</summary>
    public const uint NoMessageId = uint.MaxValue;

    internal static readonly NdrParameters<RenderMessageRequest> Parameters = AddTo(ParametersOf<RenderMessageRequest>()
        .With(ContextHandle.Ndr, r => r.Publisher, (r, v) => r.Publisher = v));

    internal static readonly NdrParameters<RenderMessageRequest> DefaultParameters =
        AddTo(ParametersOf<RenderMessageRequest>());

    public ContextHandle Publisher { get; set; }

    /// <summary>An <c>EVENT_DESCRIPTOR</c>.</summary>
    public byte[] EventId { get; set; } = [];

    /// <summary>Windows refuses one with a <see cref="Kind"/> other than <see cref="EventMessageKind.Id"/>.</summary>
    public uint MessageId { get; set; } = NoMessageId;

    /// <summary>What replaces <c>%1</c>, <c>%2</c>...</summary>
    public EventVariant[] Values { get; set; } = [];

    /// <summary>One of <see cref="EventMessageKind"/>.</summary>
    public uint Kind { get; set; }

    /// <summary>The most bytes of the message, up to <see cref="WindowsEventService.MaxMessage"/>.</summary>
    public uint MaximumSize { get; set; }

    private static NdrParameters<RenderMessageRequest> AddTo(NdrParameters<RenderMessageRequest> parameters) => parameters
        .With(Ranged(U32, 1, 256), r => (uint)r.EventId.Length, (_, _) => { })
        .With(ConformantBytes, r => r.EventId, (r, v) => r.EventId = v)
        .With(U32, r => r.MessageId, (r, v) => r.MessageId = v)
        .With(EventVariant.List, r => r.Values, (r, v) => r.Values = v)
        .With(U32, r => r.Kind, (r, v) => r.Kind = v)
        .With(U32, r => r.MaximumSize, (r, v) => r.MaximumSize = v);
}

/// <summary>What <see cref="WindowsEventService.RenderMessage"/> returns.</summary>
public enum EventMessageKind : uint
{
    /// <summary>The message of the event, with its values.</summary>
    Event = 1,
    Level = 2,
    Task = 3,
    Opcode = 4,

    /// <summary>The names of the keywords.</summary>
    Keyword = 5,
    Channel = 6,
    Provider = 7,

    /// <summary>The message of a number, not of an event.</summary>
    Id = 8,
}

/// <summary>How a query reads its log, and from which end.</summary>
[Flags]
public enum EventQueryFlags : uint
{
    None = 0,

    /// <summary>The path is the name of a channel.</summary>
    ChannelPath = 0x0001,

    /// <summary>The path is that of an exported log, on the server.</summary>
    FilePath = 0x0002,
    OldestFirst = 0x0100,
    NewestFirst = 0x0200,

    /// <summary>A structured query works when some of its channels cannot be read.</summary>
    TolerateQueryErrors = 0x1000,
}

/// <summary>Where a subscription starts.</summary>
[Flags]
public enum EventSubscriptionFlags : uint
{
    None = 0,
    FutureEvents = 0x0001,
    OldestRecord = 0x0002,
    AfterBookmark = 0x0003,
    TolerateQueryErrors = 0x1000,

    /// <summary>A bookmark that is not found is an error.</summary>
    Strict = 0x0001_0000,

    /// <summary>The client asks for the events. <see cref="WindowsEventClient"/> adds it.</summary>
    Pull = 0x1000_0000,
}

/// <summary>What the position of a seek is relative to.</summary>
[Flags]
public enum EventSeekOrigin : uint
{
    None = 0,
    First = 1,
    Last = 2,
    Current = 3,
    Bookmark = 4,

    /// <summary>A position outside of the results is an error.</summary>
    Strict = 0x0001_0000,
}

/// <summary>The properties of a log, for <see cref="WindowsEventService.GetLogProperty"/>.</summary>
public enum EventLogProperty : uint
{
    CreationTime = 0,
    LastAccessTime = 1,
    LastWriteTime = 2,
    FileSize = 3,
    Attributes = 4,
    RecordCount = 5,
    OldestRecordNumber = 6,
    Full = 7,
}

/// <summary>What a publisher defines, for <see cref="RemoteEventPublisher.GetDefinitionsAsync"/>.</summary>
public enum EventDefinitionKind : uint
{
    Levels = 0x0C,
    Tasks = 0x10,
    Opcodes = 0x15,
    Keywords = 0x19,
}

/// <summary>The Win32 errors of the operations.</summary>
public static class WindowsEventError
{
    public const uint FileNotFound = 2;
    public const uint AccessDenied = 5;

    /// <summary>A query of an analytic or debug channel that is off.</summary>
    public const uint NotSupported = 50;

    /// <summary>The file to export to exists.</summary>
    public const uint FileExists = 80;
    public const uint InvalidParameter = 87;
    public const uint InsufficientBuffer = 122;

    /// <summary>The end of the results.</summary>
    public const uint NoMoreItems = 259;
    public const uint NotFound = 1168;
    public const uint Timeout = 1460;
    public const uint InvalidChannelPath = 15000;
    public const uint InvalidQuery = 15001;
    public const uint PublisherMetadataNotFound = 15002;
    public const uint ChannelNotFound = 15007;
    public const uint MessageNotFound = 15027;
    public const uint MessageIdNotFound = 15028;
}

/// <summary>
/// The operations of <c>IEventService</c> (MS-EVEN6 3.1.4), without those that configure it. They return a Win32 error
/// (<see cref="WindowsEventError"/>).
/// </summary>
/// <remarks>
/// Windows serves them over TCP, to authenticated clients. Its firewall lets nobody in until the rules "Remote Event Log
/// Management" are enabled.
/// </remarks>
public static class WindowsEventService
{
    /// <summary>The most records that a call returns.</summary>
    public const uint MaxRecords = 1024;

    /// <summary>The largest message, in bytes.</summary>
    public const uint MaxMessage = 2 * 1024 * 1024;

    public static readonly SyntaxId Interface = new("f6beaff7-1e19-4fbb-9f8f-b89e2018337c", 1, 0);

    /// <summary><c>EvtRpcRegisterRemoteSubscription</c>, with <see cref="EventSubscriptionFlags"/>.</summary>
    public static readonly RpcOperation<
        (string? Channel, string Query, string? Bookmark, uint Flags),
        (ContextHandle Handle, ContextHandle Control, uint Count, QueriedChannel[]? Channels, EventErrorInfo Info, uint
            Error)>
        Subscribe = new(
            Interface,
            0,
            "EvtRpcRegisterRemoteSubscription",
            Parameters(Unique(WideString), WideString, Unique(WideString), U32),
            Parameters(
                ContextHandle.Ndr,
                ContextHandle.Ndr,
                U32,
                Unique(Conformant(QueriedChannel.Ndr)),
                EventErrorInfo.Ndr,
                U32));

    /// <summary>
    /// <c>EvtRpcRemoteSubscriptionNext</c>, with a time in milliseconds, for <see cref="EventRecord.DecodeAll"/>.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Count, uint Timeout, uint Flags),
        (uint Count, uint[]? Offsets, uint[]? Sizes, uint BufferSize, byte[]? Buffer, uint Error)>
        SubscriptionNext = NextOperation(2, "EvtRpcRemoteSubscriptionNext");

    /// <summary>
    /// <c>EvtRpcRegisterControllableOperation</c>: a control handle for <see cref="ClearLog"/> or
    /// <see cref="ExportLog"/>, with which <see cref="Cancel"/> ends them.
    /// </summary>
    public static readonly RpcOperation<ValueTuple, (ContextHandle Control, uint Error)> OpenControl = new(
        Interface,
        4,
        "EvtRpcRegisterControllableOperation",
        Parameters(),
        Parameters(ContextHandle.Ndr, U32));

    /// <summary><c>EvtRpcClearLog</c>, with a file to write the events to first, or null. The flags are 0.</summary>
    public static readonly RpcOperation<
        (ContextHandle Control, string Channel, string? BackupPath, uint Flags), (EventErrorInfo Info, uint Error)>
        ClearLog = new(
            Interface,
            6,
            "EvtRpcClearLog",
            Parameters(ContextHandle.Ndr, WideString, Unique(WideString), U32),
            Parameters(EventErrorInfo.Ndr, U32));

    /// <summary>
    /// <c>EvtRpcExportLog</c>: writes what a query finds to a file on the server. The flags are those of
    /// <see cref="EventQueryFlags"/>, without the direction.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Control, string? Path, string Query, string BackupPath, uint Flags),
        (EventErrorInfo Info, uint Error)>
        ExportLog = new(
            Interface,
            7,
            "EvtRpcExportLog",
            Parameters(ContextHandle.Ndr, Unique(WideString), WideString, WideString, U32),
            Parameters(EventErrorInfo.Ndr, U32));

    /// <summary><c>EvtRpcRegisterLogQuery</c>, with <see cref="EventQueryFlags"/>.</summary>
    public static readonly RpcOperation<
        (string? Path, string Query, uint Flags),
        (ContextHandle Handle, ContextHandle Control, uint Count, QueriedChannel[]? Channels, EventErrorInfo Info, uint
            Error)>
        Query = new(
            Interface,
            5,
            "EvtRpcRegisterLogQuery",
            Parameters(Unique(WideString), WideString, U32),
            Parameters(
                ContextHandle.Ndr,
                ContextHandle.Ndr,
                U32,
                Unique(Conformant(QueriedChannel.Ndr)),
                EventErrorInfo.Ndr,
                U32));

    /// <summary><c>EvtRpcMessageRender</c>: UTF-16 text with its NUL.</summary>
    public static readonly RpcOperation<
        RenderMessageRequest, (uint Size, uint Needed, byte[]? Message, EventErrorInfo Info, uint Error)>
        RenderMessage = new(
            Interface,
            9,
            "EvtRpcMessageRender",
            RenderMessageRequest.Parameters,
            Parameters(U32, U32, Unique(ConformantBytes), EventErrorInfo.Ndr, U32));

    /// <summary><c>EvtRpcMessageRenderDefault</c>: the messages of Windows itself, without a publisher.</summary>
    public static readonly RpcOperation<
        RenderMessageRequest, (uint Size, uint Needed, byte[]? Message, EventErrorInfo Info, uint Error)>
        RenderDefaultMessage = new(
            Interface,
            10,
            "EvtRpcMessageRenderDefault",
            RenderMessageRequest.DefaultParameters,
            Parameters(U32, U32, Unique(ConformantBytes), EventErrorInfo.Ndr, U32));

    /// <summary><c>EvtRpcQueryNext</c>, as <see cref="SubscriptionNext"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint Count, uint Timeout, uint Flags),
        (uint Count, uint[]? Offsets, uint[]? Sizes, uint BufferSize, byte[]? Buffer, uint Error)>
        QueryNext = NextOperation(11, "EvtRpcQueryNext");

    /// <summary><c>EvtRpcQuerySeek</c>, with <see cref="EventSeekOrigin"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, long Position, string? Bookmark, uint Timeout, uint Origin),
        (EventErrorInfo Info, uint Error)>
        QuerySeek = new(
            Interface,
            12,
            "EvtRpcQuerySeek",
            Parameters(ContextHandle.Ndr, I64, Unique(WideString), U32, U32),
            Parameters(EventErrorInfo.Ndr, U32));

    /// <summary><c>EvtRpcClose</c>, of any handle.</summary>
    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Error)> Close =
        new(Interface, 13, "EvtRpcClose", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    /// <summary><c>EvtRpcCancel</c>, of the control handle of a query or subscription.</summary>
    public static readonly RpcOperation<ContextHandle, uint> Cancel =
        new(Interface, 14, "EvtRpcCancel", Parameters(ContextHandle.Ndr), Parameters(U32));

    /// <summary><c>EvtRpcOpenLogHandle</c>, with the first two of <see cref="EventQueryFlags"/>.</summary>
    public static readonly RpcOperation<
        (string Path, uint Flags), (ContextHandle Log, EventErrorInfo Info, uint Error)>
        OpenLog = new(
            Interface,
            17,
            "EvtRpcOpenLogHandle",
            Parameters(WideString, U32),
            Parameters(ContextHandle.Ndr, EventErrorInfo.Ndr, U32));

    /// <summary>
    /// <c>EvtRpcGetLogFileInfo</c>, with <see cref="EventLogProperty"/> and a buffer of 16 bytes: a <c>BinXmlVariant</c>
    /// (MS-EVEN6 2.2.18).
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Log, uint Property, uint BufferSize), (byte[] Buffer, uint Size, uint Error)>
        GetLogProperty = new(
            Interface,
            18,
            "EvtRpcGetLogFileInfo",
            Parameters(ContextHandle.Ndr, U32, Ranged(U32, 0, MaxMessage)),
            Parameters(ConformantBytes, U32, U32));

    /// <summary><c>EvtRpcGetChannelList</c>. The flags are 0.</summary>
    public static readonly RpcOperation<uint, (uint Count, string?[]? Names, uint Error)> GetChannels =
        new(Interface, 19, "EvtRpcGetChannelList", Parameters(U32), Parameters(U32, Unique(Conformant(Unique(WideString))), U32));

    /// <summary><c>EvtRpcGetChannelConfig</c>: properties by their index (MS-EVEN6 3.1.4.21). The flags are 0.</summary>
    public static readonly RpcOperation<
        (string Channel, uint Flags), (EventVariant[] Properties, uint Error)> GetChannelConfiguration =
        new(
            Interface,
            20,
            "EvtRpcGetChannelConfig",
            Parameters(WideString, U32),
            Parameters(EventVariant.List, U32));

    /// <summary><c>EvtRpcGetPublisherList</c>. The flags are 0.</summary>
    public static readonly RpcOperation<uint, (uint Count, string?[]? Names, uint Error)> GetPublishers = new(
        Interface,
        22,
        "EvtRpcGetPublisherList",
        Parameters(U32),
        Parameters(U32, Unique(Conformant(Unique(WideString))), U32));

    /// <summary>
    /// <c>EvtRpcGetPublisherMetadata</c>, with the language of the messages: properties by their index (MS-EVEN6
    /// 3.1.4.25). The flags are 0.
    /// </summary>
    public static readonly RpcOperation<
        (string? Publisher, string? LogFile, uint Locale, uint Flags),
        (EventVariant[] Properties, ContextHandle Publisher, uint Error)>
        OpenPublisher = new(
            Interface,
            24,
            "EvtRpcGetPublisherMetadata",
            Parameters(Unique(WideString), Unique(WideString), U32, U32),
            Parameters(EventVariant.List, ContextHandle.Ndr, U32));

    /// <summary><c>EvtRpcGetPublisherResourceMetadata</c>, with <see cref="EventDefinitionKind"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Publisher, uint Property, uint Flags), (EventVariant[] Properties, uint Error)>
        GetPublisherDefinitions = new(
            Interface,
            25,
            "EvtRpcGetPublisherResourceMetadata",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(EventVariant.List, U32));

    /// <summary><c>EvtRpcGetClassicLogDisplayName</c>. The flags are 0.</summary>
    public static readonly RpcOperation<
        (string Log, uint Locale, uint Flags), (string? Name, uint Error)> GetClassicLogDisplayName =
        new(
            Interface,
            28,
            "EvtRpcGetClassicLogDisplayName",
            Parameters(WideString, U32, U32),
            Parameters(Unique(WideString), U32));

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. Those that this class does not describe are there by their
    /// number. Exporting a log counts as acting: it writes a file on the server.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            Subscribe.Opnum,
            1, // EvtRpcRemoteSubscriptionNextAsync
            SubscriptionNext.Opnum,
            3, // EvtRpcRemoteSubscriptionWaitAsync
            OpenControl.Opnum,
            Query.Opnum,
            RenderMessage.Opnum,
            RenderDefaultMessage.Opnum,
            QueryNext.Opnum,
            QuerySeek.Opnum,
            Close.Opnum,
            Cancel.Opnum,
            OpenLog.Opnum,
            GetLogProperty.Opnum,
            GetChannels.Opnum,
            GetChannelConfiguration.Opnum,
            GetPublishers.Opnum,
            23, // EvtRpcGetPublisherListForChannel
            OpenPublisher.Opnum,
            GetPublisherDefinitions.Opnum,
            26, // EvtRpcGetEventMetadataEnum
            27, // EvtRpcGetNextEventMetadata
            GetClassicLogDisplayName.Opnum,
        ],
        [
            ClearLog.Opnum,
            ExportLog.Opnum,
            8, // EvtRpcLocalizeExportLog
            15, // EvtRpcAssertConfig
            16, // EvtRpcRetractConfig
            21, // EvtRpcPutChannelConfig
        ]);

    private static RpcOperation<
        (ContextHandle Handle, uint Count, uint Timeout, uint Flags),
        (uint Count, uint[]? Offsets, uint[]? Sizes, uint BufferSize, byte[]? Buffer, uint Error)>
        NextOperation(ushort opnum, string name) => new(
        Interface,
        opnum,
        name,
        Parameters(ContextHandle.Ndr, U32, U32, U32),
        Parameters(U32, Unique(Conformant(U32)), Unique(Conformant(U32)), U32, Unique(ConformantBytes), U32));
}

/// <summary>An event of a query or subscription (MS-EVEN6 2.2.17).</summary>
public sealed class EventRecord
{
    /// <summary>The event, encoded.</summary>
    public required byte[] BinXml { get; init; }

    /// <summary>
    /// The subqueries of a structured query that select the event; one without an identifier is 0xFFFFFFFF.
    /// </summary>
    public required IReadOnlyList<uint> SubqueryIds { get; init; }

    /// <summary>The channel of the event, among those of the query.</summary>
    public required uint Channel { get; init; }

    /// <summary>Where the query is in each of its channels, after this event.</summary>
    public required IReadOnlyList<ulong> RecordNumbers { get; init; }

    /// <summary>Reads the event.</summary>
    public WindowsEvent Decode() => WindowsEvent.Decode(BinXml);

    /// <summary>Reads one record of a buffer.</summary>
    public static EventRecord Decode(ReadOnlySpan<byte> bytes)
    {
        var header = new WireReader(bytes);
        header.Skip(8); // The size of the record, and that of this header.
        var content = At(bytes, header.ReadUInt32LittleEndian());
        var bookmarkOffset = header.ReadUInt32LittleEndian();
        var binXml = ReadArray(ref content, content.ReadUInt32LittleEndian(), 1).ToArray();
        var subqueries = new WireReader(ReadArray(ref content, content.ReadUInt32LittleEndian(), 4));
        var ids = new uint[subqueries.Remaining / 4];
        foreach (ref var id in ids.AsSpan())
        {
            id = subqueries.ReadUInt32LittleEndian();
        }

        var bookmark = At(bytes, bookmarkOffset);
        bookmark.Skip(8); // The size of the bookmark, and that of this header.
        var count = bookmark.ReadUInt32LittleEndian();
        var channel = bookmark.ReadUInt32LittleEndian();
        bookmark.Skip(4); // The direction.
        var rest = At(bytes, (long)bookmarkOffset + bookmark.ReadUInt32LittleEndian());
        var records = new WireReader(ReadArray(ref rest, count, 8));
        var numbers = new ulong[count];
        foreach (ref var number in numbers.AsSpan())
        {
            number = records.ReadUInt64LittleEndian();
        }

        return new EventRecord { BinXml = binXml, SubqueryIds = ids, Channel = channel, RecordNumbers = numbers };
    }

    /// <summary>Reads the records of a response that succeeded.</summary>
    public static IReadOnlyList<EventRecord> DecodeAll(
        uint count, ReadOnlySpan<uint> offsets, ReadOnlySpan<uint> sizes, ReadOnlySpan<byte> buffer)
    {
        if (count != offsets.Length || count != sizes.Length)
        {
            throw new WireFormatException($"{count} events, {offsets.Length} offsets and {sizes.Length} sizes");
        }

        var total = 0L;
        var records = new EventRecord[count];
        for (var i = 0; i < records.Length; i++)
        {
            // Records that overlap would copy the buffer many times.
            total += sizes[i];
            if ((ulong)offsets[i] + sizes[i] > (ulong)buffer.Length || total > buffer.Length)
            {
                throw new WireFormatException($"an event of {sizes[i]} bytes at {offsets[i]} of {buffer.Length}");
            }

            records[i] = Decode(buffer.Slice((int)offsets[i], (int)sizes[i]));
        }

        return records;
    }

    private static WireReader At(ReadOnlySpan<byte> bytes, long offset) => offset <= bytes.Length
        ? new WireReader(bytes[(int)offset..])
        : throw new WireFormatException($"an event record refers to {offset} of {bytes.Length}");

    private static ReadOnlySpan<byte> ReadArray(ref WireReader reader, uint count, int size) =>
        (long)count * size <= reader.Remaining
            ? reader.ReadBytes((int)count * size)
            : throw new WireFormatException($"{count} elements of {size} bytes in {reader.Remaining} of an event record");
}
