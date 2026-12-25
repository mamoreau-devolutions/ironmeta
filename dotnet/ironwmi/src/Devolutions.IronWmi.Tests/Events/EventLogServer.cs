using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Tests.Server;

namespace Devolutions.IronWmi.Tests.Events;

/// <param name="Id">The number of the event.</param>
/// <param name="Time">What it has as its time.</param>
/// <param name="Level">Its level, which a query can select.</param>
internal readonly record struct LoggedEvent(ulong Id, ulong Time, byte Level = 4);

/// <summary>An event log service in memory, whose connections the tests end.</summary>
internal sealed partial class EventLogServer(params string[] channels)
{
    /// <summary>
    /// The log of the events that other computers send: in them are the log and the number that they had there.
    /// </summary>
    public const string Forwarded = "ForwardedEvents";

    private const uint ContextMismatch = 0x1C00_001A;

    private readonly Lock _lock = new();
    private readonly Dictionary<string, List<LoggedEvent>> _events = channels.ToDictionary(c => c, _ => new List<LoggedEvent>());
    private readonly List<Open> _open = [];
    private readonly List<Stream> _connections = [];
    private int _handles;

    /// <summary>How often a client connected.</summary>
    public int Connects { get; private set; }

    /// <summary>The events that each answer to a subscription had.</summary>
    public List<int> Reads { get; } = [];

    /// <summary>How the next connections fail.</summary>
    public Queue<Exception> Failures { get; } = [];

    public int OpenCount
    {
        get
        {
            lock (_lock)
            {
                return _open.Count;
            }
        }
    }

    /// <summary>Writes the events of these numbers, at times of the same numbers.</summary>
    public void Write(string channel, int first, int last)
    {
        lock (_lock)
        {
            _events[channel].AddRange(
                Enumerable.Range(first, last - first + 1).Select(i => new LoggedEvent((ulong)i, (ulong)i)));
        }
    }

    /// <summary>Deletes the events of a channel.</summary>
    public void Clear(string channel)
    {
        lock (_lock)
        {
            _events[channel] = [];
        }
    }

    /// <summary>Ends all the connections, and gives a channel other events.</summary>
    public void Replace(string channel, params LoggedEvent[] events)
    {
        lock (_lock)
        {
            _events[channel] = [.. events];
            Cut();
        }
    }

    /// <summary>Ends all the connections.</summary>
    public void Cut()
    {
        lock (_lock)
        {
            _connections.ForEach(c => c.Dispose());
            _connections.Clear();
            _open.Clear();
        }
    }

    public async Task<RpcClient> ConnectAsync(CancellationToken cancellationToken)
    {
        var (client, stream) = Duplex.Create();
        lock (_lock)
        {
            Connects++;
            if (Failures.TryDequeue(out var failure))
            {
                throw failure;
            }

            _connections.Add(stream);
        }

        _ = ServeAsync(stream);
        var binder = new Binder(new BindConfig(WindowsEventService.Interface));
        return await RpcClient.BindAsync(new StreamTransport(client), binder, cancellationToken);
    }

    private async Task ServeAsync(Stream stream)
    {
        try
        {
            var service = new RpcService(WindowsEventService.Interface)
                .Serve(WindowsEventService.Query, (_, r) => Start(r.Path, r.Query, null, r.Flags, false))
                .Serve(WindowsEventService.Subscribe, (_, r) => Start(r.Channel, r.Query, r.Bookmark, r.Flags, true))
                .Serve(WindowsEventService.QueryNext, (_, r, _) => NextAsync(r.Handle, r.Count, WindowsEventError.NoMoreItems))
                .Serve(WindowsEventService.SubscriptionNext, (_, r, _) => NextAsync(r.Handle, r.Count, WindowsEventError.Timeout))
                .Serve(WindowsEventService.Close, (_, handle) => Close(handle));
            await new RpcServer([service]).ServeAsync(new StreamTransport(stream));
        }
        catch (Exception)
        {
            // It was cut.
        }
    }

    private (ContextHandle Handle, ContextHandle Control, uint Count, QueriedChannel[]? Channels, EventErrorInfo Info, uint Error)
        Start(string? path, string query, string? bookmark, uint flags, bool isSubscription)
    {
        lock (_lock)
        {
            if (path is not null && !_events.ContainsKey(path))
            {
                return (default, default, 0, null, new EventErrorInfo(), WindowsEventError.ChannelNotFound);
            }

            List<Place> places = path is not null
                ? [new Place(path, query)]
                : [.. SelectElement().Matches(query).Select(m => new Place(m.Groups[1].Value, m.Groups[2].Value))];
            foreach (Match match in BookmarkElement().Matches(bookmark ?? ""))
            {
                var record = ulong.Parse(match.Groups[2].Value, CultureInfo.InvariantCulture);
                var place = places.Single(p => p.Channel == match.Groups[1].Value);
                place.Last = _events[place.Channel].Exists(e => e.Id == record) ? record : 0;
            }

            var open = new Open(NewHandle(), NewHandle(), places, !isSubscription && (flags & 0x200) != 0, isSubscription);
            _open.Add(open);
            return (
                open.Handle,
                open.Control,
                (uint)places.Count,
                [.. places.Select(p => new QueriedChannel { Name = p.Channel })],
                new EventErrorInfo(),
                0);
        }
    }

    private async ValueTask<(uint Count, uint[]? Offsets, uint[]? Sizes, uint BufferSize, byte[]? Buffer, uint Error)> NextAsync(
        ContextHandle handle, uint count, uint none)
    {
        var records = Next(handle, (int)count);
        if (records.Count == 0)
        {
            // Instead of the wait that the client asks for.
            await Task.Delay(2);
            return (0, null, null, 0, null, none);
        }

        var offsets = new uint[records.Count];
        for (var i = 1; i < offsets.Length; i++)
        {
            offsets[i] = offsets[i - 1] + (uint)records[i - 1].Length;
        }

        byte[] buffer = [.. records.SelectMany(r => r)];
        return ((uint)records.Count, offsets, [.. records.Select(r => (uint)r.Length)], (uint)buffer.Length, buffer, 0);
    }

    private List<byte[]> Next(ContextHandle handle, int count)
    {
        lock (_lock)
        {
            var open = _open.Find(o => o.Handle.Uuid == handle.Uuid) ?? throw RpcException.Fault("next", ContextMismatch);
            var records = new List<byte[]>();
            foreach (var (index, place) in open.Places.Select((p, i) => (i, p)))
            {
                var events = _events[place.Channel].Where(e => Selects(place, e) && e.Id > place.Last);
                foreach (var logged in (open.IsNewestFirst ? events.Reverse() : events).Take(count - records.Count).ToList())
                {
                    place.Last = logged.Id;
                    records.Add(Record(place.Channel, logged, index, [.. open.Places.Select(p => p.Last)]));
                }
            }

            if (open.IsSubscription && records.Count > 0)
            {
                Reads.Add(records.Count);
            }

            return records;
        }
    }

    private (ContextHandle Handle, uint Error) Close(ContextHandle handle)
    {
        lock (_lock)
        {
            _open.RemoveAll(o => o.Control.Uuid == handle.Uuid);
            return (default, 0);
        }
    }

    private ContextHandle NewHandle() => new(0, new Guid(++_handles, 0, 0, new byte[8]));

    /// <summary>The channel and the number that are in an event of a channel.</summary>
    private static (string Channel, ulong Id) Origin(string channel, ulong id) =>
        channel == Forwarded ? ("Security", id + 1000) : (channel, id);

    private static bool Selects(Place place, LoggedEvent logged)
    {
        var match = Condition().Match(place.Query);
        return match.Groups[1].Value switch
        {
            "" => true,
            "Level=" => match.Groups[2].Value == $"{logged.Level}",
            "EventRecordID=" => match.Groups[2].Value == $"{Origin(place.Channel, logged.Id).Id}",
            _ => match.Groups[2].Value == $"{logged.Time}",
        };
    }

    /// <param name="channel">Its channel.</param>
    /// <param name="logged">The event.</param>
    /// <param name="index">The place of the channel in the query.</param>
    /// <param name="numbers">The last record of each channel.</param>
    private static byte[] Record(string channel, LoggedEvent logged, int index, ulong[] numbers)
    {
        var origin = Origin(channel, logged.Id);
        var bookmark = 24 + (8 * numbers.Length);
        byte[] system =
        [
            .. Element("Level", Text($"{logged.Level}")),
            .. Element("TimeCreated", [], ("SystemTime", $"T{logged.Time}")),
            .. Element("EventRecordID", Text($"{origin.Id}")),
            .. Element("Channel", Text(origin.Channel)),
        ];
        byte[] xml = [0x0F, 1, 1, 0, .. Element("Event", Element("System", system)), 0];
        var size = xml.Length;
        return
        [
            .. Numbers(size + 24 + bookmark, 16, 16, size + 24, size),
            .. xml,
            .. Numbers(0, bookmark, 24, numbers.Length, index, 0, 24),
            .. numbers.SelectMany(BitConverter.GetBytes),
        ];
    }

    /// <summary>An element in the binary form, without a template.</summary>
    private static byte[] Element(string name, byte[] content, (string Name, string Value)? attribute = null)
    {
        byte[] attributes = attribute is var (key, value) ? [0, 0, 0, 0, 6, .. Name(key), .. Text(value)] : [];
        return [(byte)(attribute is null ? 1 : 0x41), 0, 0, 0, 0, .. Name(name), .. attributes, 2, .. content, 4];
    }

    private static byte[] Name(string name) => [0, 0, (byte)name.Length, 0, .. Encoding.Unicode.GetBytes(name), 0, 0];

    private static byte[] Text(string text) => [5, 1, (byte)text.Length, 0, .. Encoding.Unicode.GetBytes(text)];

    private static byte[] Numbers(params int[] numbers)
    {
        var bytes = new byte[numbers.Length * 4];
        for (var i = 0; i < numbers.Length; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(i * 4), numbers[i]);
        }

        return bytes;
    }

    [GeneratedRegex("Path='([^']*)'>([^<]*)</Select>")]
    private static partial Regex SelectElement();

    [GeneratedRegex("Channel='([^']*)' RecordId='([^']*)'")]
    private static partial Regex BookmarkElement();

    [GeneratedRegex(@"^\*\[System\[(EventRecordID=|Level=|TimeCreated\[@SystemTime='T)(\d+)(?:'\])?\]\]$")]
    private static partial Regex Condition();

    /// <summary>A channel of an open query, and the last record that it gave.</summary>
    private sealed class Place(string channel, string query)
    {
        public string Channel => channel;

        public string Query => query;

        public ulong Last { get; set; }
    }

    private sealed record Open(
        ContextHandle Handle, ContextHandle Control, List<Place> Places, bool IsNewestFirst, bool IsSubscription);
}
