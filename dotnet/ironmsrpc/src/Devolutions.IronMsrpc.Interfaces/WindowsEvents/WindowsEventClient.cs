using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.WindowsEvents;

/// <summary>What <see cref="WindowsEventClient.ReadAsync"/> returns.</summary>
public sealed record WindowsEventQuery
{
    /// <summary>
    /// An XPath query, such as <c>*[System[Level&lt;=2 and TimeCreated[timediff(@SystemTime) &lt;= 86400000]]]</c>; all
    /// of the events by default.
    /// </summary>
    public string Filter { get; init; } = "*";

    public bool OldestFirst { get; init; }

    /// <summary>All of them if null.</summary>
    public int? MaximumCount { get; init; }
}

/// <summary>What a log holds, in UTC.</summary>
public sealed record EventLogInformation
{
    public DateTime? CreationTime { get; init; }

    public DateTime? LastAccessTime { get; init; }

    public DateTime? LastWriteTime { get; init; }

    public ulong FileSize { get; init; }

    public FileAttributes Attributes { get; init; }

    public ulong RecordCount { get; init; }

    /// <summary>Null for an empty log.</summary>
    public ulong? OldestRecordNumber { get; init; }

    public bool IsFull { get; init; }
}

/// <summary>The kinds of channels. Only the first two hold their events without being asked to.</summary>
public enum EventChannelType : uint
{
    Administrative = 0,
    Operational = 1,
    Analytic = 2,
    Debug = 3,
}

/// <summary>The configuration of a channel. What the server does not tell is null.</summary>
public sealed record EventChannelConfiguration
{
    public bool? IsEnabled { get; init; }

    /// <summary>0 for that of applications, 1 for that of the system, 2 for its own.</summary>
    public uint? Isolation { get; init; }

    public EventChannelType? ChannelType { get; init; }

    public string? OwningPublisher { get; init; }

    public bool? IsClassic { get; init; }

    /// <summary>Who may use the channel, in SDDL.</summary>
    public string? Access { get; init; }

    /// <summary>Whether a full log keeps its events, and takes no more.</summary>
    public bool? Retention { get; init; }

    public bool? AutoBackup { get; init; }

    /// <summary>In bytes.</summary>
    public ulong? MaximumSize { get; init; }

    public string? LogFilePath { get; init; }

    public uint? Level { get; init; }

    public ulong? Keywords { get; init; }

    public IReadOnlyList<string> Publishers { get; init; } = [];
}

/// <summary>
/// The event logs of a server since Windows Vista, on a connection bound to <see cref="WindowsEventService.Interface"/>:
/// <code>
/// var client = new WindowsEventClient(rpc);
/// var query = new WindowsEventQuery { Filter = "*[System[Level&lt;=2]]", MaximumCount = 100 };
/// await foreach (var windowsEvent in client.ReadAsync("System", query))
/// {
///     await using var publisher = await client.OpenPublisherAsync(windowsEvent.ProviderName);
///     Console.WriteLine($"{windowsEvent.TimeCreated:u} {await publisher.RenderAsync(windowsEvent)}");
/// }
/// </code>
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class WindowsEventClient(RpcClient rpc)
{
    /// <summary>The language of messages by default: US English.</summary>
    public const uint DefaultLocale = 1033;

    /// <summary>How many events <see cref="ReadAsync"/> asks for at a time.</summary>
    private const int BatchSize = 100;

    /// <summary>The bytes that a message is first allowed.</summary>
    private const uint FirstMessage = 8 * 1024;

    private const uint LogPropertySize = 16;

    private static readonly TimeSpan ReadTimeout = TimeSpan.FromMinutes(1);

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// The events of a channel, the newest first unless the query says otherwise. They are read as the caller goes:
    /// stopping early reads no more of the log.
    /// </summary>
    /// <param name="channel"><c>Application</c>, <c>System</c>, or another of <see cref="GetChannelsAsync"/>.</param>
    /// <param name="query">The events to return: all of them if null.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    public async IAsyncEnumerable<WindowsEvent> ReadAsync(
        string channel,
        WindowsEventQuery? query = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(channel);
        query ??= new WindowsEventQuery();
        var left = query.MaximumCount ?? int.MaxValue;
        if (left <= 0)
        {
            yield break;
        }

        var flags = EventQueryFlags.ChannelPath
            | (query.OldestFirst ? EventQueryFlags.OldestFirst : EventQueryFlags.NewestFirst);
        var opened = await QueryAsync(channel, query.Filter, flags, cancellationToken).ConfigureAwait(false);
        await using (opened.ConfigureAwait(false))
        {
            while (true)
            {
                var records = await opened.NextAsync(Math.Min(left, BatchSize), ReadTimeout, cancellationToken)
                    .ConfigureAwait(false);
                if (records.Count == 0)
                {
                    yield break;
                }

                foreach (var record in records)
                {
                    yield return record.Decode();
                    if (query.MaximumCount is not null && --left == 0)
                    {
                        yield break;
                    }
                }
            }
        }
    }

    /// <summary>
    /// Opens a query. <see cref="ReadAsync"/> is simpler for the events of one channel.
    /// </summary>
    /// <param name="path">
    /// A channel, or an exported log on the server with <see cref="EventQueryFlags.FilePath"/>; null for a structured
    /// query, which names its channels.
    /// </param>
    /// <param name="query">An XPath query, <c>*</c> for all of the events, or a structured query.</param>
    /// <param name="flags">How to read the log: a channel, unless they say that it is a file.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RemoteEventQuery> QueryAsync(
        string? path,
        string query,
        EventQueryFlags flags = EventQueryFlags.OldestFirst,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var response = await Rpc
            .CallAsync(WindowsEventService.Query, (path, query, (uint)WithPathKind(flags)), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.Query.Name, response.Error);
        return new RemoteEventQuery(Rpc, response.Handle, response.Control, response.Channels ?? [], false);
    }

    /// <summary>Opens a query that also returns the events to come.</summary>
    /// <param name="channel">A channel; null for a structured query, which names its channels.</param>
    /// <param name="query">An XPath query, <c>*</c> for all of the events, or a structured query.</param>
    /// <param name="flags">Where to start.</param>
    /// <param name="bookmark">
    /// The XML of a bookmark (MS-EVEN6 2.2.16), for <see cref="EventSubscriptionFlags.AfterBookmark"/>.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RemoteEventQuery> SubscribeAsync(
        string? channel,
        string query = "*",
        EventSubscriptionFlags flags = EventSubscriptionFlags.FutureEvents,
        string? bookmark = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var request = (channel, query, bookmark, (uint)(flags | EventSubscriptionFlags.Pull));
        var response = await Rpc.CallAsync(WindowsEventService.Subscribe, request, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.Subscribe.Name, response.Error);
        return new RemoteEventQuery(Rpc, response.Handle, response.Control, response.Channels ?? [], true);
    }

    /// <summary>What a channel holds.</summary>
    /// <param name="path">A channel, or an exported log on the server.</param>
    /// <param name="isFile">Whether it is an exported log.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task<EventLogInformation> GetLogInformationAsync(
        string path, bool isFile = false, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(path);
        var flags = isFile ? EventQueryFlags.FilePath : EventQueryFlags.ChannelPath;
        var (log, _, error) = await Rpc
            .CallAsync(WindowsEventService.OpenLog, (path, (uint)flags), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.OpenLog.Name, error);
        try
        {
            var count = await GetAsync(EventLogProperty.RecordCount).ConfigureAwait(false);
            return new EventLogInformation
            {
                CreationTime = await GetTimeAsync(EventLogProperty.CreationTime).ConfigureAwait(false),
                LastAccessTime = await GetTimeAsync(EventLogProperty.LastAccessTime).ConfigureAwait(false),
                LastWriteTime = await GetTimeAsync(EventLogProperty.LastWriteTime).ConfigureAwait(false),
                FileSize = await GetAsync(EventLogProperty.FileSize).ConfigureAwait(false),
                Attributes = (FileAttributes)await GetAsync(EventLogProperty.Attributes).ConfigureAwait(false),
                RecordCount = count,
                OldestRecordNumber = count == 0
                    ? null
                    : await GetAsync(EventLogProperty.OldestRecordNumber).ConfigureAwait(false),
                IsFull = await GetAsync(EventLogProperty.Full).ConfigureAwait(false) != 0,
            };
        }
        finally
        {
            await Rpc.CloseAsync(WindowsEventService.Close, log).ConfigureAwait(false);
        }

        async Task<ulong> GetAsync(EventLogProperty property)
        {
            var (buffer, _, status) = await Rpc.CallAsync(
                WindowsEventService.GetLogProperty, (log, (uint)property, LogPropertySize), cancellationToken)
                .ConfigureAwait(false);
            RpcException.ThrowIfFailed(WindowsEventService.GetLogProperty.Name, status);
            return DecodeLogProperty(buffer);
        }

        async Task<DateTime?> GetTimeAsync(EventLogProperty property) =>
            WindowsTypes.ToFileTime((long)await GetAsync(property).ConfigureAwait(false));
    }

    /// <summary>Removes all the events of a channel, after a backup of them if one is asked for.</summary>
    /// <param name="channel">The channel.</param>
    /// <param name="backupPath">
    /// The file to write them to first, a path on the server, which must not exist; null for no backup. The channel is
    /// not cleared if that fails.
    /// </param>
    /// <param name="cancellationToken">Cancels the call, also on the server; the channel may be cleared.</param>
    /// <exception cref="ArgumentException">The path is empty, which the server would take for no backup.</exception>
    public Task ClearLogAsync(
        string channel, string? backupPath = null, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(channel);
        if (backupPath is not null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(backupPath);
        }

        return ControlAsync(
            WindowsEventService.ClearLog, control => (control, channel, backupPath, 0u), cancellationToken);
    }

    /// <summary>
    /// Writes events to a file on the server, an <c>.evtx</c> log. It has the data of the events, and not the text of
    /// their messages.
    /// </summary>
    /// <param name="path">
    /// A channel, or an exported log on the server with <see cref="EventQueryFlags.FilePath"/>; null for a structured
    /// query, which names its channels.
    /// </param>
    /// <param name="backupPath">The file, a path on the server, which must not exist.</param>
    /// <param name="query">An XPath query, <c>*</c> for all of the events, or a structured query.</param>
    /// <param name="flags">
    /// What the path is: a channel, unless they say that it is a file; and
    /// <see cref="EventQueryFlags.TolerateQueryErrors"/>.
    /// </param>
    /// <param name="cancellationToken">Cancels the call, also on the server; the file may be there.</param>
    public Task ExportLogAsync(
        string? path,
        string backupPath,
        string query = "*",
        EventQueryFlags flags = EventQueryFlags.ChannelPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(backupPath);
        ArgumentException.ThrowIfNullOrEmpty(query);
        return ControlAsync(
            WindowsEventService.ExportLog,
            control => (control, path, query, backupPath, (uint)WithPathKind(flags)),
            cancellationToken);
    }

    /// <summary>The names of the channels.</summary>
    public async Task<IReadOnlyList<string>> GetChannelsAsync(CancellationToken cancellationToken = default)
    {
        var (_, names, error) = await Rpc.CallAsync(WindowsEventService.GetChannels, 0u, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.GetChannels.Name, error);
        return [.. names?.OfType<string>() ?? []];
    }

    /// <summary>The names of the publishers.</summary>
    public async Task<IReadOnlyList<string>> GetPublishersAsync(CancellationToken cancellationToken = default)
    {
        var (_, names, error) = await Rpc.CallAsync(WindowsEventService.GetPublishers, 0u, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.GetPublishers.Name, error);
        return [.. names?.OfType<string>() ?? []];
    }

    public async Task<EventChannelConfiguration> GetChannelConfigurationAsync(
        string channel, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(channel);
        var (properties, error) = await Rpc
            .CallAsync(WindowsEventService.GetChannelConfiguration, (channel, 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.GetChannelConfiguration.Name, error);
        return new EventChannelConfiguration
        {
            IsEnabled = properties.Boolean(0),
            Isolation = (uint?)properties.Number(1),
            ChannelType = (EventChannelType?)properties.Number(2),
            OwningPublisher = properties.String(3),
            IsClassic = properties.Boolean(4),
            Access = properties.String(5),
            Retention = properties.Boolean(6),
            AutoBackup = properties.Boolean(7),
            MaximumSize = properties.Number(8),
            LogFilePath = properties.String(9),
            Level = (uint?)properties.Number(10),
            Keywords = properties.Number(11),
            Publishers = properties.Strings(19),
        };
    }

    /// <summary>The name that a tool shows for a classic log.</summary>
    /// <param name="log">The name of the log.</param>
    /// <param name="locale">A language, such as 1033 for US English; that of the server by default.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<string?> GetClassicLogDisplayNameAsync(
        string log, uint locale = 0, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(log);
        var (name, error) = await Rpc
            .CallAsync(WindowsEventService.GetClassicLogDisplayName, (log, locale, 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.GetClassicLogDisplayName.Name, error);
        return name;
    }

    /// <summary>Opens a publisher, to render the messages of its events.</summary>
    /// <param name="name">
    /// <see cref="WindowsEvent.ProviderName"/>, or one of <see cref="GetPublishersAsync"/>.
    /// </param>
    /// <param name="locale">
    /// The language of the messages. With 0, Windows gives the properties of the publisher, and refuses to render its
    /// messages.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RemoteEventPublisher> OpenPublisherAsync(
        string name, uint locale = DefaultLocale, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var (properties, publisher, error) = await Rpc
            .CallAsync(WindowsEventService.OpenPublisher, (name, null, locale, 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.OpenPublisher.Name, error);
        return new RemoteEventPublisher(this, publisher, properties);
    }

    /// <summary>
    /// The name that Windows itself has for a standard level, task, opcode or keyword. The language is that of the
    /// server.
    /// </summary>
    public Task<string> RenderDefaultAsync(
        EventDescriptor descriptor, EventMessageKind kind, CancellationToken cancellationToken = default) => RenderAsync(
        WindowsEventService.RenderDefaultMessage,
        new RenderMessageRequest { EventId = descriptor.Encode(), Kind = (uint)kind },
        cancellationToken);

    internal static ulong DecodeLogProperty(ReadOnlySpan<byte> buffer)
    {
        if (buffer.Length < LogPropertySize)
        {
            throw new WireFormatException($"a property of a log of {buffer.Length} bytes");
        }

        var value = BinaryPrimitives.ReadUInt64LittleEndian(buffer);
        return BinaryPrimitives.ReadUInt32LittleEndian(buffer[12..]) switch
        {
            // The rest is not set.
            0x08 or 0x0D => (uint)value,
            0x0A or 0x11 => value,
            var type => throw new WireFormatException($"a property of a log of type 0x{type:x}"),
        };
    }

    /// <summary>A path is that of a channel, unless the flags say that it is a file.</summary>
    private static EventQueryFlags WithPathKind(EventQueryFlags flags) =>
        (flags & (EventQueryFlags.ChannelPath | EventQueryFlags.FilePath)) == 0
            ? flags | EventQueryFlags.ChannelPath
            : flags;

    /// <summary>Calls an operation that takes a control handle, with which it is canceled on the server too.</summary>
    private async Task ControlAsync<TRequest>(
        RpcOperation<TRequest, (EventErrorInfo Info, uint Error)> operation,
        Func<ContextHandle, TRequest> request,
        CancellationToken cancellationToken)
    {
        var (control, opening) = await Rpc.CallAsync(WindowsEventService.OpenControl, default, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.OpenControl.Name, opening);
        try
        {
            var (info, error) = await Rpc.CallAsync(operation, request(control), cancellationToken)
                .ConfigureAwait(false);
            ThrowIfFailed(operation.Name, info, error);
        }
        catch (OperationCanceledException)
        {
            // The same as closing: whether it succeeds changes nothing here.
            await Rpc.CloseAsync(WindowsEventService.Cancel, control).ConfigureAwait(false);
            throw;
        }
        finally
        {
            await Rpc.CloseAsync(WindowsEventService.Close, control).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Windows may return success, with an error in the <c>RpcInfo</c> only (MS-EVEN6, note 32): all of it is 0 when a
    /// call succeeds.
    /// </summary>
    private static void ThrowIfFailed(string operation, EventErrorInfo info, uint error)
    {
        var status = error != 0 ? error
            : info.Error != 0 ? info.Error
            : info.SubError != 0 ? info.SubError
            : info.SubErrorParameter;
        if (status != 0)
        {
            throw new RpcException(
                RpcError.Status,
                $"{operation} failed with status 0x{status:X8} (error 0x{info.Error:X8}, "
                + $"0x{info.SubError:X8}, 0x{info.SubErrorParameter:X8})",
                status);
        }
    }

    internal async Task<string> RenderAsync(
        RpcOperation<
            RenderMessageRequest, (uint Size, uint Needed, byte[]? Message, EventErrorInfo Info, uint Error)> operation,
        RenderMessageRequest request,
        CancellationToken cancellationToken)
    {
        request.MaximumSize = FirstMessage;
        var response = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        if (response.Error == WindowsEventError.InsufficientBuffer && response.Needed <= WindowsEventService.MaxMessage)
        {
            request.MaximumSize = response.Needed;
            response = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        }

        RpcException.ThrowIfFailed(operation.Name, response.Error);
        return Encoding.Unicode.GetString(response.Message ?? []).TrimEnd('\0');
    }
}

/// <summary>
/// An open query or subscription: see <see cref="WindowsEventClient.QueryAsync"/>. Disposing it closes it; the server also
/// closes those of a connection that ends.
/// </summary>
public sealed class RemoteEventQuery : IAsyncDisposable
{
    private readonly ContextHandle _handle;
    private readonly ContextHandle _control;
    private readonly bool _isSubscription;
    private int _isDisposed;

    internal RemoteEventQuery(
        RpcClient rpc,
        ContextHandle handle,
        ContextHandle control,
        IReadOnlyList<QueriedChannel> channels,
        bool isSubscription)
    {
        Rpc = rpc;
        _handle = handle;
        _control = control;
        Channels = channels;
        _isSubscription = isSubscription;
    }

    public RpcClient Rpc { get; }

    /// <summary>The channels that it reads, and those that it cannot.</summary>
    public IReadOnlyList<QueriedChannel> Channels { get; }

    /// <summary>The context handle, for the operations of <see cref="WindowsEventService"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>
    /// The next events: none at the end of a query, or when a subscription got none in that time. A query that finds none
    /// in that time fails with <see cref="WindowsEventError.Timeout"/>.
    /// </summary>
    /// <param name="maximumCount">The most events, up to <see cref="WindowsEventService.MaxRecords"/>.</param>
    /// <param name="timeout">How long the server looks for them.</param>
    /// <param name="cancellationToken">
    /// Cancels the call; the position is not known then. <see cref="CancelAsync"/> ends it on the server.
    /// </param>
    public async Task<IReadOnlyList<EventRecord>> NextAsync(
        int maximumCount, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maximumCount);
        var milliseconds = checked((uint)timeout.TotalMilliseconds);
        var operation = _isSubscription ? WindowsEventService.SubscriptionNext : WindowsEventService.QueryNext;
        var count = Math.Min((uint)maximumCount, WindowsEventService.MaxRecords);
        var response = await Rpc.CallAsync(operation, (Handle, count, milliseconds, 0u), cancellationToken)
            .ConfigureAwait(false);
        if (response.Error == WindowsEventError.NoMoreItems
            || (_isSubscription && response.Error == WindowsEventError.Timeout))
        {
            return [];
        }

        RpcException.ThrowIfFailed(operation.Name, response.Error);
        return EventRecord.DecodeAll(response.Count, response.Offsets, response.Sizes, response.Buffer);
    }

    /// <summary>Goes some events away from an origin. A subscription cannot.</summary>
    /// <param name="offset">Negative to go back.</param>
    /// <param name="origin">What the offset is relative to.</param>
    /// <param name="bookmark">The XML of a bookmark, for <see cref="EventSeekOrigin.Bookmark"/>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task SeekAsync(
        long offset, EventSeekOrigin origin, string? bookmark = null, CancellationToken cancellationToken = default)
    {
        var (_, error) = await Rpc
            .CallAsync(WindowsEventService.QuerySeek, (Handle, offset, bookmark, 0u, (uint)origin), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.QuerySeek.Name, error);
    }

    /// <summary>Ends a <see cref="NextAsync"/> that waits.</summary>
    public async Task CancelAsync(CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
        var error = await Rpc.CallAsync(WindowsEventService.Cancel, _control, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.Cancel.Name, error);
    }

    /// <summary>Closes the handles. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await Rpc.CloseAsync(WindowsEventService.Close, _handle).ConfigureAwait(false);
            await Rpc.CloseAsync(WindowsEventService.Close, _control).ConfigureAwait(false);
        }
    }
}

/// <summary>A level, task, opcode or keyword of a publisher.</summary>
/// <param name="Name">The name.</param>
/// <param name="Value">What an event holds for it.</param>
/// <param name="MessageId">
/// The number of the message with its localized name, for <see cref="RemoteEventPublisher.RenderAsync(uint,
/// CancellationToken)"/>; null without one.
/// </param>
public sealed record EventDefinition(string Name, ulong Value, uint? MessageId);

/// <summary>
/// An open publisher: see <see cref="WindowsEventClient.OpenPublisherAsync"/>. Disposing it closes it; the server also
/// closes those of a connection that ends.
/// </summary>
public sealed class RemoteEventPublisher : IAsyncDisposable
{
    private readonly WindowsEventClient _client;
    private readonly ContextHandle _handle;
    private int _isDisposed;

    internal RemoteEventPublisher(WindowsEventClient client, ContextHandle handle, EventVariant[] properties)
    {
        _client = client;
        _handle = handle;
        Id = (properties.ElementAtOrDefault(0) as EventVariant.Id)?.Value;
        ResourceFilePath = properties.String(1);
        ParameterFilePath = properties.String(2);
        MessageFilePath = properties.String(3);
        Channels = properties.Strings(7);
    }

    public Guid? Id { get; }

    public string? ResourceFilePath { get; }

    public string? ParameterFilePath { get; }

    public string? MessageFilePath { get; }

    /// <summary>The channels that it writes to.</summary>
    public IReadOnlyList<string> Channels { get; }

    /// <summary>The context handle, for the operations of <see cref="WindowsEventService"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>What the publisher defines. Windows defines the first levels and opcodes itself.</summary>
    public async Task<IReadOnlyList<EventDefinition>> GetDefinitionsAsync(
        EventDefinitionKind kind, CancellationToken cancellationToken = default)
    {
        // Where the names, the values and the messages are.
        var (names, values, messages) = kind switch
        {
            EventDefinitionKind.Levels => (13, 14, 15),
            EventDefinitionKind.Tasks => (17, 19, 20),
            EventDefinitionKind.Opcodes => (22, 23, 24),
            EventDefinitionKind.Keywords => (26, 27, 28),
            _ => throw new ArgumentOutOfRangeException(nameof(kind)),
        };
        var (properties, error) = await _client.Rpc
            .CallAsync(WindowsEventService.GetPublisherDefinitions, (Handle, (uint)kind, 0u), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WindowsEventService.GetPublisherDefinitions.Name, error);
        var nameList = properties.Strings(names);
        ulong[] valueList = properties.ElementAtOrDefault(values) switch
        {
            EventVariant.UInt32Array array => [.. array.Values.Select(v => (ulong)v)],
            EventVariant.UInt64Array array => array.Values,
            _ => [],
        };
        var messageList = (properties.ElementAtOrDefault(messages) as EventVariant.UInt32Array)?.Values ?? [];
        if (nameList.Count != valueList.Length || nameList.Count != messageList.Length)
        {
            throw new WireFormatException(
                $"{nameList.Count} names, {valueList.Length} values and {messageList.Length} messages of a publisher");
        }

        return
        [
            .. nameList.Select((name, i) => new EventDefinition(
                name, valueList[i], messageList[i] == uint.MaxValue ? null : messageList[i])),
        ];
    }

    /// <summary>The message of an event, as an event viewer shows it, or the name of its level, task, opcode...</summary>
    public Task<string> RenderAsync(
        WindowsEvent windowsEvent,
        EventMessageKind kind = EventMessageKind.Event,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(windowsEvent);
        return RenderAsync(windowsEvent.Descriptor, windowsEvent.Values, kind, cancellationToken);
    }

    /// <summary>The message of an event with these values, or the name of its level, task, opcode...</summary>
    public Task<string> RenderAsync(
        EventDescriptor descriptor,
        IEnumerable<string> values,
        EventMessageKind kind = EventMessageKind.Event,
        CancellationToken cancellationToken = default) => _client.RenderAsync(
        WindowsEventService.RenderMessage,
        new RenderMessageRequest
        {
            Publisher = Handle,
            EventId = descriptor.Encode(),
            Values = [.. values.Select(v => new EventVariant.String(v))],
            Kind = (uint)kind,
        },
        cancellationToken);

    /// <summary>A message by its number, such as <see cref="EventDefinition.MessageId"/>.</summary>
    public Task<string> RenderAsync(uint messageId, CancellationToken cancellationToken = default) => _client.RenderAsync(
        WindowsEventService.RenderMessage,
        new RenderMessageRequest
        {
            Publisher = Handle,
            EventId = default(EventDescriptor).Encode(),
            MessageId = messageId,
            Kind = (uint)EventMessageKind.Id,
        },
        cancellationToken);

    /// <summary>Closes the handle. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await _client.Rpc.CloseAsync(WindowsEventService.Close, _handle).ConfigureAwait(false);
        }
    }
}

/// <summary>Properties by their index. One of another type counts as one that is not set.</summary>
internal static class EventProperties
{
    public static bool? Boolean(this EventVariant[] properties, int index) =>
        (properties.ElementAtOrDefault(index) as EventVariant.Boolean)?.Value;

    public static ulong? Number(this EventVariant[] properties, int index) => properties.ElementAtOrDefault(index) switch
    {
        EventVariant.UInt32 number => number.Value,
        EventVariant.UInt64 number => number.Value,
        _ => null,
    };

    public static string? String(this EventVariant[] properties, int index) =>
        (properties.ElementAtOrDefault(index) as EventVariant.String)?.Value;

    /// <summary>One for each: they are matched by position with the arrays of other properties.</summary>
    public static IReadOnlyList<string> Strings(this EventVariant[] properties, int index) =>
        [.. (properties.ElementAtOrDefault(index) as EventVariant.StringArray)?.Values.Select(s => s ?? "") ?? []];
}
