using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Tests.Discovery;

/// <summary>A DNS server with SRV and CNAME records, on the same UDP and TCP port.</summary>
internal sealed class DnsServer : IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private readonly Socket _datagrams;
    private readonly TcpListener _listener;
    private readonly Task _serving;

    public DnsServer()
    {
        while (true)
        {
            _datagrams = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            _datagrams.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            Address = (IPEndPoint)_datagrams.LocalEndPoint!;
            _listener = new TcpListener(Address);
            try
            {
                _listener.Start();
                break;
            }
            catch (SocketException)
            {
                // The port is another program's for TCP.
                _datagrams.Dispose();
            }
        }

        _serving = Task.WhenAll(ServeUdpAsync(), ServeTcpAsync());
    }

    public IPEndPoint Address { get; }

    public Dictionary<string, List<SrvRecord>> Records { get; } = new(StringComparer.OrdinalIgnoreCase);

    public Dictionary<string, string> Aliases { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>The names asked for, with how.</summary>
    public List<string> Queries { get; } = [];

    /// <summary>The most records in a datagram.</summary>
    public int MaxRecords { get; set; } = 5;

    /// <summary>How many datagrams to ignore first.</summary>
    public int Lost { get; set; }

    /// <summary>The response code instead of an answer.</summary>
    public int Refusal { get; set; }

    /// <summary>Changes the answers.</summary>
    public Func<byte[], IEnumerable<byte[]>> Alter { get; set; } = answer => [answer];

    public DnsSrvResolver Resolver => new() { Servers = [Address], Timeout = TimeSpan.FromSeconds(6) };

    public void Add(string name, params SrvRecord[] records) => Records[name] = [.. records];

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        _datagrams.Dispose();
        await _serving.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        _stop.Dispose();
    }

    private static void WriteRecord(List<byte> output, ushort type, byte[] data)
    {
        // The owner is the name before it; class IN; a time to live.
        output.AddRange([0, (byte)type, 0, 1, 0, 0, 2, 88, (byte)(data.Length >> 8), (byte)data.Length]);
        output.AddRange(data);
    }

    private async Task ServeUdpAsync()
    {
        var buffer = new byte[4096];
        while (true)
        {
            var received = await _datagrams.ReceiveFromAsync(buffer, new IPEndPoint(IPAddress.Any, 0), _stop.Token);
            if (Lost-- > 0)
            {
                continue;
            }

            foreach (var answer in Alter(Answer(buffer.AsSpan(0, received.ReceivedBytes), MaxRecords, "udp")))
            {
                await _datagrams.SendToAsync(answer, received.RemoteEndPoint, _stop.Token);
            }
        }
    }

    private async Task ServeTcpAsync()
    {
        while (true)
        {
            using var client = await _listener.AcceptTcpClientAsync(_stop.Token);
            var stream = client.GetStream();
            var length = new byte[2];
            await stream.ReadExactlyAsync(length, _stop.Token);
            var query = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
            await stream.ReadExactlyAsync(query, _stop.Token);
            var answer = Answer(query, int.MaxValue, "tcp");
            BinaryPrimitives.WriteUInt16BigEndian(length, (ushort)answer.Length);
            await stream.WriteAsync((byte[])[.. length, .. answer], _stop.Token);
        }
    }

    private byte[] Answer(ReadOnlySpan<byte> query, int maxRecords, string transport)
    {
        var position = 12;
        _ = CompressedName.TryRead(query, ref position, out var name);
        lock (Queries)
        {
            Queries.Add($"{transport} {name}");
        }

        List<byte> output = [.. query];
        output[2] = 0x81;
        output[3] = (byte)(0x80 | Refusal);
        var count = 0;
        byte[] owner = [0xC0, 12];
        while (Aliases.TryGetValue(name, out var target))
        {
            output.AddRange(owner);
            var data = new List<byte>();
            CompressedName.Write(data, target);
            WriteRecord(output, 5, [.. data]);
            (name, owner) = (target, [.. data]);
            count++;
        }

        var records = Records.GetValueOrDefault(name, []);
        if (records.Count == 0 && count == 0 && Refusal == 0)
        {
            output[3] |= 3;
        }
        else if (records.Count > maxRecords)
        {
            output[2] |= 2;
            records = [];
        }

        foreach (var record in records)
        {
            var data = new List<byte>();
            foreach (var number in new[] { record.Priority, record.Weight, record.Port })
            {
                data.AddRange([(byte)(number >> 8), (byte)number]);
            }

            CompressedName.Write(data, record.Target);
            output.AddRange(owner);
            WriteRecord(output, 33, [.. data]);
        }

        var answer = output.ToArray();
        BinaryPrimitives.WriteUInt16BigEndian(answer.AsSpan(6), (ushort)(records.Count + count));
        return answer;
    }
}
