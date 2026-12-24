using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>The settings of a <see cref="RadiusClient"/>.</summary>
public sealed record RadiusClientOptions
{
    /// <summary>In order: the first that is not known to be down gets the requests.</summary>
    public required IReadOnlyList<RadiusServer> Servers { get; init; }

    /// <summary>For each server.</summary>
    public RetryPolicy Retry { get; init; } = new();

    /// <summary>For TCP and TLS.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>How long a server that did not answer comes after the others.</summary>
    public TimeSpan DeadTime { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary><c>NAS-Identifier</c>, which names this client to the server.</summary>
    public string? NasIdentifier { get; init; } = "ironradius";

    /// <summary>
    /// <c>NAS-IP-Address</c>. A server that has a rule for it needs the address by which it knows this client.
    /// </summary>
    public IPAddress? NasIPAddress { get; init; }

    /// <summary>Opens the connections over TCP and TLS. UDP has none, and does not use it.</summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>Gets a line for each packet that was dropped and each server that did not answer. No secrets are in it.</summary>
    public Action<string>? Log { get; init; }
}
