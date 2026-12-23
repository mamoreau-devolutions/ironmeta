using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSspi.Kdc;

/// <summary>
/// Asks DNS for SRV records, which .NET does not. Windows does it itself, by its rules of which server is for which
/// name; elsewhere, the servers of the system are asked from here.
/// </summary>
internal static partial class DnsClient
{
    private const int Port = 53;
    private const int MaxServers = 3;
    private const int MaxDatagramSize = 65535;

    private static readonly TimeSpan s_timeout = TimeSpan.FromSeconds(3);

    /// <summary>The records of a name; none when it has none, or when no server answers.</summary>
    internal static async ValueTask<IReadOnlyList<ServiceRecord>> QueryServicesAsync(
        string name, CancellationToken cancellationToken)
    {
        if (OperatingSystem.IsWindows())
        {
            // The call waits, and nothing cancels it.
            return await Task.Factory.StartNew(
                () => OperatingSystem.IsWindows() ? QueryWindows(name) : [],
                CancellationToken.None,
                TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
                TaskScheduler.Default).WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        return await QueryAsync(name, GetServers(), s_timeout, cancellationToken).ConfigureAwait(false);
    }

    /// <param name="timeout">For each of the servers.</param>
    internal static async ValueTask<IReadOnlyList<ServiceRecord>> QueryAsync(
        string name, IEnumerable<IPEndPoint> servers, TimeSpan timeout, CancellationToken cancellationToken)
    {
        foreach (var server in servers)
        {
            using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            source.CancelAfter(timeout);
            try
            {
                if (await QueryAsync(name, server, source.Token).ConfigureAwait(false) is { } records)
                {
                    return records;
                }
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested
                && e is SocketException or IOException or OperationCanceledException or WireFormatException)
            {
                // The next one may do better.
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        return [];
    }

    private static async ValueTask<List<ServiceRecord>?> QueryAsync(
        string name, IPEndPoint server, CancellationToken cancellationToken)
    {
        // Who does not see the query has to guess the number, and the port that the system chose.
        var id = BinaryPrimitives.ReadUInt16LittleEndian(RandomNumberGenerator.GetBytes(sizeof(ushort)));
        if (DnsMessage.EncodeQuery(id, name) is not { } query)
        {
            return [];
        }

        using (var socket = new Socket(server.AddressFamily, SocketType.Dgram, ProtocolType.Udp))
        {
            await socket.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
            _ = await socket.SendAsync(query, cancellationToken).ConfigureAwait(false);
            var buffer = new byte[MaxDatagramSize];
            while (true)
            {
                var length = await socket.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
                var records = DnsMessage.DecodeResponse(buffer.AsSpan(0, length), id, name, out var isTruncated);
                if (isTruncated)
                {
                    break;
                }

                if (records is not null)
                {
                    return records;
                }
            }
        }

        // The response does not fit in a datagram.
        using var connection = new Socket(server.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        await connection.ConnectAsync(server, cancellationToken).ConfigureAwait(false);
        using var stream = new NetworkStream(connection);
        var framed = new byte[sizeof(ushort) + query.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)query.Length);
        query.CopyTo(framed, sizeof(ushort));
        await stream.WriteAsync(framed, cancellationToken).ConfigureAwait(false);
        var header = new byte[sizeof(ushort)];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        var response = new byte[BinaryPrimitives.ReadUInt16BigEndian(header)];
        await stream.ReadExactlyAsync(response, cancellationToken).ConfigureAwait(false);
        return DnsMessage.DecodeResponse(response, id, name, out _);
    }

    /// <summary>Those of the interfaces that are up; none on the systems that do not tell.</summary>
    private static IPEndPoint[] GetServers()
    {
        try
        {
            return
            [
                .. NetworkInterface.GetAllNetworkInterfaces()
                    .Where(static item => item.OperationalStatus is OperationalStatus.Up or OperationalStatus.Unknown)
                    .SelectMany(static item => item.GetIPProperties().DnsAddresses)
                    .Distinct()
                    .Take(MaxServers)
                    .Select(static address => new IPEndPoint(address, Port)),
            ];
        }
        catch (Exception e) when (e is NetworkInformationException or PlatformNotSupportedException)
        {
            return [];
        }
    }

    [SupportedOSPlatform("windows")]
    private static unsafe List<ServiceRecord> QueryWindows(string name)
    {
        const ushort serviceType = 33;
        const uint treatAsFullName = 0x1000;
        const int freeRecordList = 1;
        var records = new List<ServiceRecord>();
        if (DnsQuery(name, serviceType, treatAsFullName, 0, out var first, 0) != 0)
        {
            return records;
        }

        try
        {
            for (var record = first; record is not null; record = record->Next)
            {
                if (record->Type == serviceType)
                {
                    var service = new ServiceRecord(
                        record->Priority,
                        record->Weight,
                        record->Port,
                        (Marshal.PtrToStringUni(record->Target) ?? string.Empty).TrimEnd('.'));
                    if (DnsMessage.IsUsable(service))
                    {
                        records.Add(service);
                    }
                }
            }
        }
        finally
        {
            DnsRecordListFree(first, freeRecordList);
        }

        return records;
    }

    [LibraryImport("dnsapi", EntryPoint = "DnsQuery_W", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [SupportedOSPlatform("windows")]
    private static unsafe partial int DnsQuery(
        string name, ushort type, uint options, nint extra, out DnsRecord* records, nint reserved);

    [LibraryImport("dnsapi")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [SupportedOSPlatform("windows")]
    private static unsafe partial void DnsRecordListFree(DnsRecord* records, int freeType);

    /// <summary><c>DNS_RECORDW</c> with the data of an SRV record.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct DnsRecord
    {
        internal DnsRecord* Next;
        internal nint Name;
        internal ushort Type;
        internal ushort DataLength;
        internal uint Flags;
        internal uint TimeToLive;
        internal uint Reserved;
        internal nint Target;
        internal ushort Priority;
        internal ushort Weight;
        internal ushort Port;
        internal ushort Padding;
    }
}
