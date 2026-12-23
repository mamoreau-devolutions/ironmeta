using System.Net;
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
    private const byte InstanceRequest = 0x04;
    private const byte Response = 0x05;
    private const int MaxResponse = 64 * 1024;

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
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        Exception? error = null;
        try
        {
            var addresses = await HostNames.FindAddressesAsync(host, limit.Token).ConfigureAwait(false);
            var requests = addresses.Select(address => Ask(new IPEndPoint(address, Port), instance, limit.Token)).ToList();
            while (requests.Count != 0)
            {
                var answer = await Task.WhenAny(requests).ConfigureAwait(false);
                requests.Remove(answer);
                try
                {
                    return await answer.ConfigureAwait(false);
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
    /// Lists the instances of the local network that answer a broadcast within <paramref name="wait"/>. Browsers that are
    /// stopped, and networks behind a router, are not heard.
    /// </summary>
    public static async Task<IReadOnlyList<SqlServerInstance>> ListInstancesAsync(
        TimeSpan wait,
        CancellationToken cancellationToken = default)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(wait);
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { EnableBroadcast = true };
        socket.Bind(new IPEndPoint(IPAddress.Any, 0));
        var found = new Dictionary<(string, string), SqlServerInstance>();
        var buffer = new byte[MaxResponse];
        try
        {
            await socket.SendToAsync(
                new[] { BroadcastRequest },
                SocketFlags.None,
                new IPEndPoint(IPAddress.Broadcast, Port),
                limit.Token).ConfigureAwait(false);
            while (true)
            {
                var received = await socket
                    .ReceiveFromAsync(buffer, SocketFlags.None, new IPEndPoint(IPAddress.Any, 0), limit.Token)
                    .ConfigureAwait(false);
                try
                {
                    foreach (var instance in Parse(buffer.AsSpan(0, received.ReceivedBytes)))
                    {
                        found[(instance.ServerName.ToUpperInvariant(), instance.InstanceName.ToUpperInvariant())] = instance;
                    }
                }
                catch (WireFormatException)
                {
                    // Anything may answer a broadcast.
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return [.. found.Values];
        }
    }

    private static async Task<SqlServerInstance> Ask(IPEndPoint browser, string instance, CancellationToken cancellationToken)
    {
        using var socket = new Socket(browser.AddressFamily, SocketType.Dgram, ProtocolType.Udp);

        // Connected: datagrams from anyone else are not received.
        await socket.ConnectAsync(browser, cancellationToken).ConfigureAwait(false);
        await socket
            .SendAsync((byte[])[InstanceRequest, .. Encoding.UTF8.GetBytes(instance), 0], cancellationToken)
            .ConfigureAwait(false);
        var buffer = new byte[MaxResponse];
        var length = await socket.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
        return Parse(buffer.AsSpan(0, length))
                .Find(found => found.InstanceName.Equals(instance, StringComparison.OrdinalIgnoreCase))
            ?? throw new SqlProtocolException($"instance {instance} not found by SQL Server Browser");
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
