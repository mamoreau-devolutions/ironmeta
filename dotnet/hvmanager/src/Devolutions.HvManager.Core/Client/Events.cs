// The events that Hyper-V logs, read with the event log service of the host (MS-EVEN6).
//
// Hyper-V writes to its own channels (Microsoft-Windows-Hyper-V-VMMS-Admin, ...-Worker-Admin...), which WMI cannot read:
// Win32_NTLogEvent has only the classic logs. When the event log service is not reachable (its firewall rules "Remote
// Event Log Management" are off), the System log is read over WMI instead.

using System.Globalization;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;

namespace Devolutions.HvManager.Core;

public sealed partial class HyperVClient
{
    /// <summary>How far back the events go.</summary>
    private const ulong EventDays = 7;

    /// <summary>The language of the messages.</summary>
    private const uint EventLocale = 1033;

    /// <summary>Records asked for at a time.</summary>
    private const int EventBatch = 100;

    /// <summary>For each call: a blocked port must not hang the dialog.</summary>
    private static readonly TimeSpan EventTimeout = TimeSpan.FromSeconds(20);

    /// <summary>How long the server looks for more records of a channel.</summary>
    private static readonly TimeSpan EventNextWait = TimeSpan.FromMilliseconds(5000);

    /// <summary>The events of Hyper-V in the last seven days, the newest first: at most <paramref name="maxCount"/>.</summary>
    public async Task<HostEvents> ListHyperVEventsAsync(int maxCount, CancellationToken cancellationToken = default)
    {
        maxCount = Math.Max(1, maxCount);
        try
        {
            var events = await ChannelEventsAsync(_config, maxCount, cancellationToken).ConfigureAwait(false);
            return new HostEvents { Events = events };
        }
        catch (HvException error) when (error.Kind == HvErrorKind.EventLog)
        {
            Log.Debug("Reading the System log over WMI instead", error);
            return new HostEvents
            {
                Events = await ClassicEventsAsync(maxCount, cancellationToken).ConfigureAwait(false),
                ClassicReason = error.Message,
            };
        }
    }

    /// <summary>Whether <paramref name="channel"/> is one that Hyper-V writes for administrators to read. Its channels end
    /// with <c>-Admin</c>, where most others have <c>/Admin</c>.</summary>
    internal static bool IsHyperVChannel(string channel) =>
        channel.StartsWith("Microsoft-Windows-Hyper-V", StringComparison.Ordinal)
        && ((string[])["Admin", "Operational"]).Any(kind =>
            channel.EndsWith(kind, StringComparison.Ordinal)
            && channel.Length > kind.Length
            && channel[^(kind.Length + 1)] is '-' or '/');

    /// <summary>The name of a level of an event.</summary>
    internal static string LevelLabel(byte level) => level switch
    {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        5 => "Verbose",
        _ => "Information",
    };

    private static string SinceQuery() =>
        string.Create(CultureInfo.InvariantCulture, $"*[System[TimeCreated[timediff(@SystemTime) <= {EventDays * 24 * 60 * 60 * 1000}]]]");

    /// <summary>A call to the event log service, in at most <see cref="EventTimeout"/>; its failures are
    /// <see cref="HvErrorKind.EventLog"/>.</summary>
    private static async Task<T> TimedAsync<T>(Func<CancellationToken, Task<T>> call, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(EventTimeout);
        try
        {
            return await call(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw HvException.EventLog("the service of the host does not answer");
        }
        catch (Exception e) when (e is not OperationCanceledException and not HvException)
        {
            throw HvException.EventLog(e.Message);
        }
    }

    private static async Task TimedAsync(Func<CancellationToken, Task> call, CancellationToken cancellationToken) =>
        await TimedAsync(
            async token =>
            {
                await call(token).ConfigureAwait(false);
                return true;
            },
            cancellationToken).ConfigureAwait(false);

    /// <summary>The events of Hyper-V in the System log, over WMI.</summary>
    private async Task<IReadOnlyList<HostEventLogEntry>> ClassicEventsAsync(int maxCount, CancellationToken cancellationToken)
    {
        var since = DmtfUtcDaysAgo(EventDays);
        var query = "SELECT RecordNumber, Logfile, SourceName, EventCode, Type, TimeGenerated, Message FROM Win32_NTLogEvent "
            + $"WHERE Logfile='System' AND TimeGenerated >= '{since}' AND (SourceName LIKE '%Hyper-V%' OR SourceName LIKE "
            + "'%vmms%' OR SourceName LIKE '%vmsmp%' OR SourceName LIKE '%vhdmp%' OR SourceName LIKE '%vmbus%')";
        var rows = await QueryInAsync(Cimv2Ns, query, cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows
                .Select(r => (Raw: r.Text("TimeGenerated"), Row: r))
                .OrderByDescending(e => e.Raw, StringComparer.Ordinal)
                .Take(maxCount)
                .Select(e => new HostEventLogEntry
                {
                    RecordNumber = e.Row.Number<ulong>("RecordNumber"),
                    LogFile = e.Row.Text("Logfile"),
                    SourceName = e.Row.Text("SourceName"),
                    EventCode = e.Row.Number<uint>("EventCode"),
                    EventType = NonEmpty(e.Row.Text("Type"), "Information"),
                    TimeGenerated = Format.FormatDmtfDateTime(e.Raw),
                    Message = e.Row.Text("Message").Trim(),
                }),
        ];
    }

    private static async Task<RpcClient> EventServiceAsync(ServerConnectionConfig config, CancellationToken cancellationToken)
    {
        var host = config.Host.Trim();
        RpcConnectionOptions options;
        try
        {
            options = new RpcConnectionOptions
            {
                Credential = config.ToCredential(),
                UseCurrentUser = config.UseCurrentUser,
                Package = config.AuthMethod.ToSecurityPackage(),
                Backend = config.UseCurrentUser ? SecurityBackend.System : SecurityBackend.Portable,
                TargetName = $"host/{host}",
                KdcUrl = string.IsNullOrWhiteSpace(config.KdcUrl) ? null : new Uri(config.KdcUrl.Trim()),
            };
        }
        catch (Exception e) when (e is not HvException)
        {
            throw HvException.EventLog(e.Message);
        }

        return await TimedAsync(
            token => RpcConnection.ConnectAsync(host, WindowsEventService.Interface, options, token),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The newest events of the channels of Hyper-V, with their messages.</summary>
    private static async Task<IReadOnlyList<HostEventLogEntry>> ChannelEventsAsync(
        ServerConnectionConfig config, int maxCount, CancellationToken cancellationToken)
    {
        var rpc = await EventServiceAsync(config, cancellationToken).ConfigureAwait(false);
        await using (rpc.ConfigureAwait(false))
        {
            var service = new WindowsEventClient(rpc);
            var channels = (await TimedAsync(service.GetChannelsAsync, cancellationToken).ConfigureAwait(false))
                .Where(IsHyperVChannel)
                .ToList();
            var filter = SinceQuery();
            var found = new List<WindowsEvent>();
            foreach (var channel in channels)
            {
                // A channel that is off or that this user may not read is left out.
                try
                {
                    found.AddRange(await ReadChannelAsync(service, channel, filter, maxCount, cancellationToken)
                        .ConfigureAwait(false));
                }
                catch (HvException e) when (e.Kind == HvErrorKind.EventLog)
                {
                    Log.Debug($"Channel {channel} not read", e);
                }
            }

            var kept = found.OrderByDescending(e => e.TimeCreated ?? DateTime.MinValue).Take(maxCount).ToList();
            var publishers = new Dictionary<string, RemoteEventPublisher?>(StringComparer.Ordinal);
            var entries = new List<HostEventLogEntry>(kept.Count);
            try
            {
                foreach (var e in kept)
                {
                    if (!publishers.TryGetValue(e.ProviderName, out var publisher))
                    {
                        try
                        {
                            publisher = await TimedAsync(
                                token => service.OpenPublisherAsync(e.ProviderName, EventLocale, token),
                                cancellationToken).ConfigureAwait(false);
                        }
                        catch (HvException error) when (error.Kind == HvErrorKind.EventLog)
                        {
                            publisher = null;
                        }

                        publishers[e.ProviderName] = publisher;
                    }

                    string? rendered = null;
                    if (publisher is not null)
                    {
                        try
                        {
                            rendered = await TimedAsync(
                                token => publisher.RenderAsync(e, EventMessageKind.Event, token),
                                cancellationToken).ConfigureAwait(false);
                        }
                        catch (HvException error) when (error.Kind == HvErrorKind.EventLog)
                        {
                        }
                    }

                    var message = rendered?.Trim() is { Length: > 0 } text ? text : string.Join(' ', e.Values);
                    entries.Add(new HostEventLogEntry
                    {
                        RecordNumber = e.RecordId ?? 0,
                        LogFile = e.Channel,
                        SourceName = e.ProviderName,
                        EventCode = e.EventId,
                        EventType = LevelLabel((byte)e.Level),
                        TimeGenerated = e.TimeCreated is { } time
                            ? Format.FormatDmtfDateTime(time.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture))
                            : "",
                        Message = message,
                    });
                }
            }
            finally
            {
                foreach (var publisher in publishers.Values)
                {
                    if (publisher is not null)
                    {
                        await CloseQuietlyAsync(publisher).ConfigureAwait(false);
                    }
                }
            }

            return entries;
        }
    }

    /// <summary>The newest events of one channel, at most <paramref name="maxCount"/>.</summary>
    private static async Task<List<WindowsEvent>> ReadChannelAsync(
        WindowsEventClient service, string channel, string filter, int maxCount, CancellationToken cancellationToken)
    {
        var query = await TimedAsync(
            token => service.QueryAsync(channel, filter, EventQueryFlags.ChannelPath | EventQueryFlags.NewestFirst, token),
            cancellationToken).ConfigureAwait(false);
        var found = new List<WindowsEvent>();
        try
        {
            while (found.Count < maxCount)
            {
                var records = await TimedAsync(
                    token => query.NextAsync(EventBatch, EventNextWait, token), cancellationToken).ConfigureAwait(false);
                if (records.Count == 0)
                {
                    break;
                }

                foreach (var record in records)
                {
                    WindowsEvent decoded;
                    try
                    {
                        decoded = record.Decode();
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        continue;
                    }

                    found.Add(decoded);
                }
            }
        }
        finally
        {
            await CloseQuietlyAsync(query).ConfigureAwait(false);
        }

        return found.Count > maxCount ? found[..maxCount] : found;
    }

    private static async Task CloseQuietlyAsync(IAsyncDisposable handle)
    {
        try
        {
            await TimedAsync(_ => handle.DisposeAsync().AsTask(), CancellationToken.None).ConfigureAwait(false);
        }
        catch (HvException)
        {
        }
    }
}
