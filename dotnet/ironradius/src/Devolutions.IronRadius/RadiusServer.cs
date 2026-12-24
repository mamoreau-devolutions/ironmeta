using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>What carries the packets.</summary>
public enum RadiusTransport
{
    Udp,

    /// <summary>RFC 6613. It protects no more than UDP does.</summary>
    Tcp,

    /// <summary>RadSec, RFC 6614.</summary>
    Tls,
}

/// <summary>A RADIUS server, for a <see cref="RadiusClient"/>.</summary>
public sealed record RadiusServer
{
    /// <summary>The shared secret over TLS, which RFC 6614 fixes: the certificates protect there.</summary>
    public static Secret RadSecSecret { get; } = "radsec";

    /// <summary>A name or an address. Each address of a name is tried.</summary>
    public required string Host { get; init; }

    public int Port { get; init; } = 1812;

    /// <summary>Where accounting goes: the same port as the rest over TLS.</summary>
    public int AccountingPort { get; init; } = 1813;

    public required Secret Secret { get; init; }

    public RadiusTransport Transport { get; init; }

    /// <summary>For <see cref="RadiusTransport.Tls"/>.</summary>
    public RadiusTlsOptions Tls { get; init; } = new();

    /// <summary>
    /// <see cref="MessageAuthenticatorPolicy.Optional"/> is for an old server without it, and says what that gives up.
    /// </summary>
    public MessageAuthenticatorPolicy MessageAuthenticator { get; init; }

    /// <summary>Over UDP, on the ports 1812 and 1813.</summary>
    public static RadiusServer OverUdp(string host, Secret secret) => new() { Host = host, Secret = secret };

    /// <summary>Over TCP, on the ports 1812 and 1813.</summary>
    public static RadiusServer OverTcp(string host, Secret secret) =>
        new() { Host = host, Secret = secret, Transport = RadiusTransport.Tcp };

    /// <summary>Over TLS, on the port 2083.</summary>
    public static RadiusServer OverTls(string host, RadiusTlsOptions options) => new()
    {
        Host = host,
        Port = 2083,
        AccountingPort = 2083,
        Secret = RadSecSecret,
        Transport = RadiusTransport.Tls,
        Tls = options,
    };

    /// <summary>The same port for everything.</summary>
    public RadiusServer WithPort(int port) => this with { Port = port, AccountingPort = port };
}

/// <summary>How to check the server, and how to prove the client, over TLS.</summary>
public sealed record RadiusTlsOptions
{
    /// <summary>More trusted issuers.</summary>
    public X509Certificate2Collection? CertificateAuthorities { get; init; }

    /// <summary>
    /// Trust only <see cref="CertificateAuthorities"/>, and not the issuers that the system trusts. For RADIUS, whose servers
    /// often have a private issuer, this keeps the others out.
    /// </summary>
    public bool ExcludeSystemRoots { get; init; }

    /// <summary>Accept any certificate: only for tests, since anybody can then pose as the server.</summary>
    public bool TrustServerCertificate { get; init; }

    /// <summary>The name in the server's certificate, when it is not the host.</summary>
    public string? ServerName { get; init; }

    /// <summary>
    /// Most servers ask for one. On Windows its private key cannot be only in memory: import it from a PKCS#12 file.
    /// </summary>
    public X509Certificate2? ClientCertificate { get; init; }

    /// <summary>Decides about the server's certificate, with what the options above found.</summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }
}
