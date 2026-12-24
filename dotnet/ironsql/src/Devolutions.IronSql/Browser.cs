using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>An instance SQL Server Browser told about.</summary>
/// <param name="TcpPort">Null when the instance does not listen on TCP.</param>
/// <param name="PipeName">The full path of its named pipe, null when it has none for the network.</param>
public sealed record SqlServerInstance(
    string ServerName,
    string InstanceName,
    bool IsClustered,
    string Version,
    int? TcpPort,
    string? PipeName);

/// <summary>Asks SQL Server Browser about instances ([MC-SQLR]).</summary>
public static class SqlServerBrowser
{
    public const int Port = 1434;

    private const byte BroadcastRequest = 0x02;
    private const byte ServerRequest = 0x03;
    private const byte InstanceRequest = 0x04;
    private const byte Response = 0x05;
    private const int MaxResponse = (64 * 1024) + 3;

    /// <summary>
    /// Finds an instance of <paramref name="host"/>. Every address of the host is asked at once, and the first good answer
    /// wins.
    /// </summary>
    /// <exception cref="WireFormatException">The browser does not know the instance, or makes no sense.</exception>
    /// <exception cref="SocketException">The host cannot be reached.</exception>
    /// <exception cref="TimeoutException">Nothing answered.</exception>
    public static async Task<SqlServerInstance> FindInstanceAsync(
        string host,
        string instance,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        return await AskAny(host, [InstanceRequest, .. Encoding.UTF8.GetBytes(instance), 0], Find, timeout, cancellationToken)
            .ConfigureAwait(false);

        SqlServerInstance Find(byte[] response) =>
            Parse(response).Find(found => found.InstanceName.Equals(instance, StringComparison.OrdinalIgnoreCase))
                ?? throw new SqlProtocolException($"instance {instance} not found by SQL Server Browser");
    }

    /// <summary>Lists the instances of <paramref name="host"/>, as <see cref="FindInstanceAsync"/> finds one.</summary>
    /// <exception cref="WireFormatException">The answer makes no sense.</exception>
    /// <exception cref="SocketException">The host cannot be reached.</exception>
    /// <exception cref="TimeoutException">Nothing answered.</exception>
    public static async Task<IReadOnlyList<SqlServerInstance>> ListInstancesAsync(
        string host,
        TimeSpan timeout,
        CancellationToken cancellationToken = default) =>
        await AskAny(host, [ServerRequest], response => Parse(response), timeout, cancellationToken).ConfigureAwait(false);

    private static async Task<T> AskAny<T>(
        string host,
        byte[] request,
        Func<byte[], T> parse,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        Exception? error = null;
        try
        {
            var addresses = await HostNames.FindAddressesAsync(host, limit.Token).ConfigureAwait(false);
            var requests = addresses.Select(address => Ask(new IPEndPoint(address, Port), request, limit.Token)).ToList();
            while (requests.Count != 0)
            {
                var answer = await Task.WhenAny(requests).ConfigureAwait(false);
                requests.Remove(answer);
                try
                {
                    return parse(await answer.ConfigureAwait(false));
                }
                catch (Exception e) when (e is SocketException or WireFormatException)
                {
                    error = e;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            // The last error says more than the time it took.
        }
        finally
        {
            await limit.CancelAsync().ConfigureAwait(false);
        }

        throw error ?? new TimeoutException($"SQL Server Browser on {host} did not answer");
    }

    /// <summary>
    /// Lists the instances of the local networks that answer a broadcast within <paramref name="wait"/>. Browsers that are
    /// stopped, and networks behind a router, are not heard.
    /// </summary>
    public static Task<IReadOnlyList<SqlServerInstance>> ListInstancesAsync(
        TimeSpan wait,
        CancellationToken cancellationToken = default) =>
        ListInstancesAsync(BroadcastAddresses().Select(address => new IPEndPoint(address, Port)), wait, cancellationToken);

    /// <summary>Asks every browser from one socket, and collects what is answered until the time is up.</summary>
    internal static async Task<IReadOnlyList<SqlServerInstance>> ListInstancesAsync(
        IEnumerable<IPEndPoint> browsers,
        TimeSpan wait,
        CancellationToken cancellationToken)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(wait);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { EnableBroadcast = true };
        socket.Bind(new IPEndPoint(IPAddress.Any, 0));
        var found = new Dictionary<(string, string), SqlServerInstance>();
        var buffer = new byte[MaxResponse];
        try
        {
            SocketException? error = null;
            var sent = false;
            foreach (var browser in browsers)
            {
                try
                {
                    await socket.SendToAsync(new[] { BroadcastRequest }, SocketFlags.None, browser, limit.Token)
                        .ConfigureAwait(false);
                    sent = true;
                }
                catch (SocketException e)
                {
                    // A network that is down does not keep the others from answering.
                    error = e;
                }
            }

            if (!sent && error is not null)
            {
                throw error;
            }

            while (true)
            {
                try
                {
                    var received = await socket
                        .ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), limit.Token)
                        .ConfigureAwait(false);
                    foreach (var instance in Parse(buffer.AsSpan(0, received.ReceivedBytes)))
                    {
                        found[(instance.ServerName.ToUpperInvariant(), instance.InstanceName.ToUpperInvariant())] = instance;
                    }
                }
                catch (Exception e) when (e is WireFormatException or SocketException)
                {
                    // Anything may answer a broadcast, also that there is no browser.
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return [.. found.Values];
        }
    }

    /// <summary>
    /// The broadcast address of every network this computer is in, and the one of all: systems send that to one of them only.
    /// </summary>
    private static HashSet<IPAddress> BroadcastAddresses()
    {
        var found = new HashSet<IPAddress> { IPAddress.Broadcast };
        foreach (var network in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (network.OperationalStatus != OperationalStatus.Up || network.NetworkInterfaceType == NetworkInterfaceType.Loopback)
            {
                continue;
            }

            foreach (var own in network.GetIPProperties().UnicastAddresses)
            {
                // A network of one or two addresses has no broadcast.
                if (own.Address.AddressFamily == AddressFamily.InterNetwork && own.PrefixLength is > 0 and < 31)
                {
                    var bytes = own.Address.GetAddressBytes();
                    BinaryPrimitives.WriteUInt32BigEndian(
                        bytes,
                        BinaryPrimitives.ReadUInt32BigEndian(bytes) | (uint.MaxValue >> own.PrefixLength));
                    found.Add(new IPAddress(bytes));
                }
            }
        }

        return found;
    }

    private static async Task<byte[]> Ask(IPEndPoint browser, byte[] request, CancellationToken cancellationToken)
    {
        using var socket = new Socket(browser.AddressFamily, SocketType.Dgram, ProtocolType.Udp);

        // Connected: datagrams from anyone else are not received.
        await socket.ConnectAsync(browser, cancellationToken).ConfigureAwait(false);
        await socket.SendAsync(request, cancellationToken).ConfigureAwait(false);
        var buffer = new byte[MaxResponse];
        var length = await socket.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
        return buffer[..length];
    }

    /// <summary>Instances are separated by <c>;;</c>, and their fields are keys and values.</summary>
    internal static List<SqlServerInstance> Parse(ReadOnlySpan<byte> data)
    {
        var reader = new WireReader(data);
        if (reader.ReadByte() != Response)
        {
            throw new SqlProtocolException("invalid SQL Server Browser response");
        }

        var size = reader.ReadUInt16LittleEndian();
        var text = Encoding.UTF8.GetString(reader.RemainingSpan[..Math.Min(size, reader.Remaining)]);
        var instances = new List<SqlServerInstance>();
        foreach (var record in text.Split(";;", StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = record.Split(';');
            string? Value(string key)
            {
                for (var i = 0; i + 1 < fields.Length; i += 2)
                {
                    if (fields[i].Equals(key, StringComparison.OrdinalIgnoreCase))
                    {
                        return fields[i + 1];
                    }
                }

                return null;
            }

            if (Value("InstanceName") is { } name)
            {
                instances.Add(new SqlServerInstance(
                    Value("ServerName") ?? "",
                    name,
                    "Yes".Equals(Value("IsClustered"), StringComparison.OrdinalIgnoreCase),
                    Value("Version") ?? "",
                    ushort.TryParse(Value("tcp"), out var port) && port != 0 ? port : null,
                    Value("np")));
            }
        }

        return instances;
    }
}
