using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSql;

/// <summary>
/// Looks names up as the process: Windows finds no host for a thread that impersonates a user it may only identify.
/// </summary>
internal static class HostNames
{
    /// <exception cref="SocketException">There is no such host.</exception>
    public static Task<IPAddress[]> FindAddressesAsync(string host, CancellationToken cancellationToken) =>
        ProcessUser.RunAsync(() => Dns.GetHostAddressesAsync(host, cancellationToken));

    /// <summary>The full name of a host.</summary>
    /// <exception cref="SocketException">There is no such host.</exception>
    public static async Task<string> FindCanonicalAsync(string host, CancellationToken cancellationToken) =>
        (await ProcessUser.RunAsync(() => Dns.GetHostEntryAsync(host, cancellationToken)).ConfigureAwait(false)).HostName;
}
