using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap;

/// <summary>A server of a service (RFC 2782).</summary>
/// <param name="Target">The name of the server.</param>
/// <param name="Port">The port of the service.</param>
/// <param name="Priority">Servers with the lowest value go first.</param>
/// <param name="Weight">The share of the clients that a server gets among those of its priority.</param>
public readonly record struct SrvRecord(string Target, int Port, int Priority, int Weight);

/// <summary>
/// Looks up SRV records, which .NET has no function for. An application can supply its own, for example the resolver of
/// its platform.
/// </summary>
public interface ISrvResolver
{
    /// <summary>
    /// The SRV records of a name such as <c>_ldap._tcp.dc._msdcs.example.com</c>, in any order; empty when there are
    /// none. Throws <see cref="IOException"/> when nothing could tell.
    /// </summary>
    ValueTask<IReadOnlyList<SrvRecord>> ResolveAsync(string name, CancellationToken cancellationToken = default);
}

/// <summary>
/// Asks DNS servers for SRV records: over UDP, then over TCP when the answer does not fit a datagram.
/// </summary>
/// <remarks>
/// It asks every server at once and takes the first answer with records: with a VPN, only some of them know the names
/// of a private network. DNS answers are not authenticated.
/// </remarks>
public sealed class DnsSrvResolver : ISrvResolver
{
    private const int Attempts = 2;

    /// <summary>
    /// The servers to ask. Null for those of the system's network interfaces, which iOS and Android do not tell: there,
    /// give them, or use another <see cref="ISrvResolver"/>.
    /// </summary>
    public IReadOnlyList<IPEndPoint>? Servers { get; init; }

    /// <summary>
    /// Opens the connections to the servers, to go through a tunnel or a gateway: the queries then all use TCP. Null to
    /// ask directly.
    /// </summary>
    public IStreamConnector? Connector { get; init; }

    /// <summary>The time for a server to answer.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(4);

    /// <inheritdoc/>
    public async ValueTask<IReadOnlyList<SrvRecord>> ResolveAsync(
        string name,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        name = name.TrimEnd('.');
        var query = DnsMessage.Query((ushort)RandomNumberGenerator.GetInt32(ushort.MaxValue + 1), name);
        var servers = (Servers ?? SystemServers()).Distinct().ToList();
        if (servers.Count == 0)
        {
            throw new IOException("no DNS server is known (DnsSrvResolver.Servers)");
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        stop.CancelAfter(Timeout);
        var asking = servers.ConvertAll(server => AskAsync(server, query, name, stop.Token));
        Task all = Task.WhenAll(asking);
        var isAnswered = false;
        Exception? failure = null;
        try
        {
            while (asking.Count > 0)
            {
                var first = await Task.WhenAny(asking).ConfigureAwait(false);
                asking.Remove(first);
                try
                {
                    if (await first.ConfigureAwait(false) is { Count: > 0 } records)
                    {
                        return records;
                    }

                    isAnswered = true;
                }
                catch (Exception e)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    failure ??= e;
                }
            }
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            await all.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        return isAnswered
            ? []
            : throw new IOException(
                failure is OperationCanceledException
                    ? $"no DNS server answered the query for {name} in time"
                    : $"no DNS server answered the query for {name}: {failure!.Message}",
                failure);
    }

    private static IEnumerable<IPEndPoint> SystemServers()
    {
        // Windows does not tell a user who is only identified.
        using var process = ProcessUser.Enter();
        var servers = new HashSet<IPEndPoint>();
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus is not (OperationalStatus.Up or OperationalStatus.Unknown))
            {
                continue;
            }

            try
            {
                // Windows lists site-local addresses (fec0::) that no server has when IPv6 has no DNS server.
                servers.UnionWith(adapter.GetIPProperties().DnsAddresses
                    .Where(address => !address.IsIPv6SiteLocal)
                    .Select(address => new IPEndPoint(address, 53)));
            }
            catch (Exception e) when (e is PlatformNotSupportedException or NetworkInformationException)
            {
                // This platform or interface does not tell.
            }
        }

        return servers;
    }

    private async Task<IReadOnlyList<SrvRecord>> AskAsync(
        IPEndPoint server,
        byte[] query,
        string name,
        CancellationToken cancellationToken)
    {
        if (Connector is null)
        {
            var datagram = await AskUdpAsync(server, query, name, cancellationToken).ConfigureAwait(false);
            if (DnsMessage.Read(datagram.Span, name) is { IsTruncated: false } response)
            {
                return response.Records;
            }
        }

        var message = await AskTcpAsync(server, query, name, cancellationToken).ConfigureAwait(false);
        return DnsMessage.Read(message, name) is { IsTruncated: false } full
            ? full.Records
            : throw new IOException($"truncated DNS response for {name}");
    }

    private async Task<ReadOnlyMemory<byte>> AskUdpAsync(
        IPEndPoint server,
        byte[] query,
        string name,
        CancellationToken cancellationToken)
    {
        // Connected: the system drops what comes from elsewhere.
        using var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        await socket.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
        var buffer = new byte[ushort.MaxValue];
        for (var attempt = 1; ; attempt++)
        {
            using var wait = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            if (attempt < Attempts)
            {
                wait.CancelAfter(Timeout / Attempts);
            }

            await socket.SendAsync(query, cancellationToken).ConfigureAwait(false);
            try
            {
                while (true)
                {
                    var length = await socket.ReceiveAsync(buffer, wait.Token).ConfigureAwait(false);
                    if (DnsMessage.IsResponseTo(buffer.AsSpan(0, length), query, name))
                    {
                        return buffer.AsMemory(0, length);
                    }
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                // The query or its answer got lost: once more.
            }
        }
    }

    private async Task<byte[]> AskTcpAsync(
        IPEndPoint server,
        byte[] query,
        string name,
        CancellationToken cancellationToken)
    {
        var (stream, _) = await (Connector ?? TcpStreamConnector.Instance)
            .ConnectAsync(server.Address.ToString(), server.Port, cancellationToken)
            .ConfigureAwait(false);
        await using var closing = stream.ConfigureAwait(false);

        // Each message has its length before it.
        var framed = new byte[query.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)query.Length);
        query.CopyTo(framed, 2);
        await stream.WriteAsync(framed, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        var length = new byte[2];
        await stream.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
        var message = new byte[BinaryPrimitives.ReadUInt16BigEndian(length)];
        await stream.ReadExactlyAsync(message, cancellationToken).ConfigureAwait(false);
        return DnsMessage.IsResponseTo(message, query, name)
            ? message
            : throw new IOException($"the DNS server {server} answered another query");
    }
}
