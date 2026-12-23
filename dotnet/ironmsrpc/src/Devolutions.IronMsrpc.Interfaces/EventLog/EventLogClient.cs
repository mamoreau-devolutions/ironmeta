using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.EventLog;

/// <summary>
/// The classic event logs of a server, on a connection bound to <see cref="EventLogService.Interface"/>:
/// <code>
/// var client = new EventLogClient(rpc);
/// var query = new EventLogQuery { From = DateTime.Today, Types = EventType.Error, MaximumCount = 1000 };
/// await foreach (var record in client.ReadAsync("System", query))
/// {
///     Console.WriteLine($"{record.TimeGenerated:u} {record.SourceName} {record.EventCode}");
/// }
/// </code>
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class EventLogClient(RpcClient rpc)
{
    /// <summary>The first room for records; a read grows it for a record that does not fit.</summary>
    internal const uint FirstReadBuffer = 0x1_0000;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// The events of a log, the newest first unless the query says otherwise. They are read as the caller goes:
    /// stopping early reads no more of the log.
    /// </summary>
    /// <param name="logName"><c>Application</c>, <c>System</c>, <c>Security</c>, ...</param>
    /// <param name="query">The events to return: all of them if null.</param>
    /// <param name="cancellationToken">Cancels the reads.</param>
    public async IAsyncEnumerable<EventLogRecord> ReadAsync(
        string logName,
        EventLogQuery? query = null,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        query ??= new EventLogQuery();
        var left = query.MaximumCount ?? int.MaxValue;
        if (left <= 0)
        {
            yield break;
        }

        var flags = EventLogReadFlags.Sequential
            | (query.OldestFirst ? EventLogReadFlags.Forwards : EventLogReadFlags.Backwards);
        var from = query.From?.ToUniversalTime();

        // The position is that of the handle: a handle for each enumeration keeps them apart.
        var log = await OpenLogAsync(logName, cancellationToken).ConfigureAwait(false);
        await using (log.ConfigureAwait(false))
        {
            var order = new RecordOrder(query.OldestFirst);
            while (true)
            {
                var records = await log.ReadAsync(flags, 0, cancellationToken).ConfigureAwait(false);
                if (records.Count == 0)
                {
                    yield break;
                }

                foreach (var record in records)
                {
                    order.Check(record.RecordNumber);

                    // An event is logged after it is generated, so that those logged before this one are too old as
                    // well.
                    if (!query.OldestFirst && record.TimeWritten < from)
                    {
                        yield break;
                    }

                    if (!query.Matches(record))
                    {
                        continue;
                    }

                    yield return record;
                    if (--left == 0)
                    {
                        yield break;
                    }
                }
            }
        }
    }

    /// <summary>Opens a log. Each handle has its own position.</summary>
    /// <param name="logName"><c>Application</c>, <c>System</c>, <c>Security</c>, ...</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RemoteEventLog> OpenLogAsync(string logName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(logName);
        var (handle, status) = await Rpc
            .CallAsync(EventLogService.OpenLog, (null, logName, null, 1, 1), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.OpenLog.Name, status);
        return new RemoteEventLog(Rpc, handle);
    }

    /// <summary>
    /// Opens an event source, to log events. They go to the log where the source is registered on the server, or to
    /// Application if there is none.
    /// </summary>
    public async Task<RemoteEventSource> OpenSourceAsync(
        string sourceName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceName);
        var (handle, status) = await Rpc
            .CallAsync(EventLogService.RegisterEventSource, (null, sourceName, null, 1, 1), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.RegisterEventSource.Name, status);
        return new RemoteEventSource(Rpc, handle);
    }

    /// <summary>
    /// Holds a server to the order asked for: one that goes back would be read for ever. The numbers may wrap, once.
    /// </summary>
    internal struct RecordOrder(bool isAscending)
    {
        private uint? _last;
        private ulong _distance;

        public void Check(uint number)
        {
            if (_last is { } last)
            {
                var step = isAscending ? number - last : last - number;
                _distance += step;
                if (step is 0 or > int.MaxValue || _distance > uint.MaxValue)
                {
                    throw new WireFormatException($"the event log returned record {number} after {last}");
                }
            }

            _last = number;
        }
    }
}

/// <summary>
/// An open log: see <see cref="EventLogClient.OpenLogAsync"/>. Disposing it closes the handle; the server also closes
/// those of a connection that ends.
/// </summary>
public sealed class RemoteEventLog : IAsyncDisposable
{
    /// <summary>
    /// How many buffers a read tries. The next record may be another one by the next call, but a server could ask for a
    /// little more each time.
    /// </summary>
    private const int MaxAttempts = 8;

    private readonly ContextHandle _handle;
    private int _isDisposed;

    internal RemoteEventLog(RpcClient rpc, ContextHandle handle) => (Rpc, _handle) = (rpc, handle);

    public RpcClient Rpc { get; }

    /// <summary>The context handle, for the operations of <see cref="EventLogService"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>The number of records.</summary>
    public async Task<uint> GetRecordCountAsync(CancellationToken cancellationToken = default)
    {
        var (count, status) = await Rpc.CallAsync(EventLogService.GetRecordCount, Handle, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.GetRecordCount.Name, status);
        return count;
    }

    /// <summary>The number of the oldest record.</summary>
    public async Task<uint> GetOldestRecordNumberAsync(CancellationToken cancellationToken = default)
    {
        var (number, status) = await Rpc.CallAsync(EventLogService.GetOldestRecord, Handle, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.GetOldestRecord.Name, status);
        return number;
    }

    /// <summary>Whether the log is full, and takes no more events.</summary>
    public async Task<bool> IsFullAsync(CancellationToken cancellationToken = default)
    {
        var (buffer, _, status) = await Rpc
            .CallAsync(EventLogService.GetLogInformation, (Handle, 0u, 4u), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.GetLogInformation.Name, status);
        return buffer.Length >= 4
            ? BinaryPrimitives.ReadUInt32LittleEndian(buffer) != 0
            : throw new WireFormatException($"an EVENTLOG_FULL_INFORMATION of {buffer.Length} bytes");
    }

    /// <summary>Removes all the events of the log, after a backup of them if one is asked for.</summary>
    /// <param name="backupPath">
    /// The file to write them to first, a path on the server such as <c>C:\Logs\system.evtx</c>, which must not exist;
    /// null for no backup. The log is not cleared if that fails.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the log may have been cleared.</param>
    /// <exception cref="ArgumentException">The path is empty, which the server would take for no backup.</exception>
    public async Task ClearAsync(string? backupPath = null, CancellationToken cancellationToken = default)
    {
        if (backupPath is not null)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(backupPath);
        }

        var status = await Rpc
            .CallAsync(EventLogService.ClearLog, (Handle, ToObjectPath(backupPath)), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.ClearLog.Name, status);
    }

    /// <summary>
    /// Reads the next records, as many as the server puts in one response; none at the end of the log.
    /// <see cref="EventLogClient.ReadAsync"/> reads a whole log.
    /// </summary>
    /// <param name="flags">Where to read, and in which direction.</param>
    /// <param name="recordNumber">The first record to read with <see cref="EventLogReadFlags.Seek"/>.</param>
    /// <param name="cancellationToken">Cancels the call; the position in the log is not known then.</param>
    public async Task<IReadOnlyList<EventLogRecord>> ReadAsync(
        EventLogReadFlags flags, uint recordNumber = 0, CancellationToken cancellationToken = default)
    {
        var size = EventLogClient.FirstReadBuffer;
        for (var attempt = 1; ; attempt++)
        {
            var response = await Rpc
                .CallAsync(EventLogService.Read, (Handle, (uint)flags, recordNumber, size), cancellationToken)
                .ConfigureAwait(false);
            if (response.Status == EventLogStatus.EndOfFile)
            {
                return [];
            }

            if (response.Status == EventLogStatus.BufferTooSmall && attempt < MaxAttempts
                && response.Needed > size && response.Needed <= EventLogService.MaxReadBuffer)
            {
                size = response.Needed;
                continue;
            }

            RpcException.ThrowIfFailed(EventLogService.Read.Name, response.Status);
            if (response.Read > response.Buffer.Length)
            {
                throw new WireFormatException(
                    $"the event log read {response.Read} bytes in a buffer of {response.Buffer.Length}");
            }

            return EventLogRecord.DecodeAll(response.Buffer.AsSpan(0, (int)response.Read));
        }
    }

    /// <summary>Closes the handle. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await Rpc.CloseAsync(EventLogService.CloseLog, _handle).ConfigureAwait(false);
        }
    }

    /// <summary>An NT object path (MS-EVEN 2.2.4.1), from the path that a user knows.</summary>
    private static string? ToObjectPath(string? path)
    {
        const string Prefix = @"\??\";
        return path is null || path.StartsWith(Prefix, StringComparison.Ordinal) ? path
            : path.StartsWith(@"\\", StringComparison.Ordinal) ? $@"{Prefix}UNC\{path[2..]}"
            : Prefix + path;
    }
}

/// <summary>
/// An open event source: see <see cref="EventLogClient.OpenSourceAsync"/>. Disposing it closes the handle; the server
/// also closes those of a connection that ends.
/// </summary>
public sealed class RemoteEventSource : IAsyncDisposable
{
    private readonly ContextHandle _handle;
    private int _isDisposed;

    internal RemoteEventSource(RpcClient rpc, ContextHandle handle) => (Rpc, _handle) = (rpc, handle);

    public RpcClient Rpc { get; }

    /// <summary>The context handle, for the operations of <see cref="EventLogService"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>Logs an event. Windows does not tell the number of its record: find it by reading the log.</summary>
    public async Task ReportAsync(NewEvent newEvent, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(newEvent);
        var request = new ReportEventRequest
        {
            Source = Handle,
            Time = EventLogRecord.ToSeconds(newEvent.Time),
            EventType = newEvent.EventType,
            Category = newEvent.Category,
            EventId = newEvent.EventId,
            ComputerName = newEvent.ComputerName,
            UserSid = newEvent.UserSid,
            Strings = newEvent.Strings.Count == 0 ? null : [.. newEvent.Strings],
            Data = newEvent.Data.Length == 0 ? null : newEvent.Data,
        };
        var (_, _, status) = await Rpc.CallAsync(EventLogService.ReportEvent, request, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(EventLogService.ReportEvent.Name, status);
    }

    /// <summary>Closes the handle. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await Rpc.CloseAsync(EventLogService.DeregisterEventSource, _handle).ConfigureAwait(false);
        }
    }
}
