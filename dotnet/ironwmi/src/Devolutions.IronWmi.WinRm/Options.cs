using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronWmi.WinRm;

/// <summary>How the client authenticates.</summary>
public enum WinRmAuthentication
{
    /// <summary>SPNEGO: Kerberos when possible, otherwise NTLM.</summary>
    Negotiate,

    /// <summary>Kerberos only: <see cref="WinRmOptions.ServerName"/> must be the server's full name.</summary>
    Kerberos,

    /// <summary>NTLM only.</summary>
    Ntlm,

    /// <summary>
    /// The user name and password with each request. The server must allow it, and the connection must be HTTPS unless
    /// <see cref="WinRmOptions.AllowCleartextPassword"/> is set.
    /// </summary>
    Basic,

    /// <summary>
    /// Negotiates Kerberos or NTLM, then the server gets the password, to log in elsewhere as the user: only for servers that are trusted
    /// with it. The server must allow it, and <see cref="WinRmOptions.UseCurrentUser"/> cannot be used.
    /// </summary>
    /// <remarks>
    /// The server gets the password only once it proved that it is the one of the encrypted session. With NTLM, any server
    /// that can check the user's password can do that; Kerberos also proves its name. So by default, a server that
    /// authenticated with NTLM gets the password only over HTTPS with a certificate that the client verified: see
    /// <see cref="WinRmOptions.AllowNtlmDelegation"/>.
    /// </remarks>
    CredSsp,

    /// <summary>
    /// HTTP Digest, for servers that are not Windows, such as Intel AMT. The password does not go over the connection, but without
    /// TLS the messages do, in clear.
    /// </summary>
    Digest,
}

/// <summary>TLS settings. By default, the system must trust the server's certificate.</summary>
public sealed record WinRmTlsOptions
{
    /// <summary>
    /// Decides on the server's certificate instead of the result of the validation, which it receives. It may wait for
    /// the user: the timeouts do not run meanwhile. Null to accept only a valid certificate.
    /// </summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }

    /// <summary>Accepts any certificate. Insecure: for development and test labs only.</summary>
    public bool TrustServerCertificate { get; init; }

    /// <summary>Certificate authorities to trust besides the system's.</summary>
    public X509Certificate2Collection? CertificateAuthorities { get; init; }

    /// <summary>Trusts only <see cref="CertificateAuthorities"/>.</summary>
    public bool ExcludeSystemRoots { get; init; }

    /// <summary>
    /// Whether to ask the authorities if the certificate was revoked; no by default. With
    /// <see cref="X509RevocationMode.Online"/>, a certificate whose state is not known is refused too, as one is that does not
    /// say where to ask, or whose authority cannot be reached.
    /// </summary>
    public X509RevocationMode RevocationMode { get; init; } = X509RevocationMode.NoCheck;
}

/// <summary>Where a <see cref="WinRmTransport"/> connects, and how.</summary>
public sealed record WinRmOptions
{
    /// <summary>The default port of WinRM over HTTP.</summary>
    public const int HttpPort = 5985;

    /// <summary>The default port of WinRM over HTTPS.</summary>
    public const int HttpsPort = 5986;

    /// <summary>The port of Intel AMT.</summary>
    public const int AmtPort = 16992;

    /// <summary>The port of Intel AMT with TLS.</summary>
    public const int AmtTlsPort = 16993;

    /// <summary>
    /// The server's name: the <c>Host</c> header, the service principal name (<c>HTTP/server</c>), and the name its
    /// certificate must have. Kerberos needs the full name.
    /// </summary>
    public required string ServerName { get; init; }

    /// <summary>
    /// The service principal name; null for <c>HTTP/server</c>. When services on several ports have accounts of their own, their
    /// names have the port: <c>HTTP/server.example.com:5985</c>.
    /// </summary>
    public string? TargetName { get; init; }

    /// <summary>Where to connect, when it is not <see cref="ServerName"/>: an address, or the end of a tunnel.</summary>
    public string? Host { get; init; }

    /// <summary>The port; null for 5985, or 5986 with <see cref="UseTls"/>.</summary>
    public int? Port { get; init; }

    /// <summary>
    /// HTTPS, which then protects the messages. Without it, WinRM message encryption does, except with
    /// <see cref="WinRmAuthentication.Basic"/> and <see cref="WinRmAuthentication.Digest"/>.
    /// </summary>
    public bool UseTls { get; init; }

    public WinRmTlsOptions TlsOptions { get; init; } = new();

    /// <summary>
    /// Opens the connections: directly over TCP by default, and <see cref="HttpProxyConnector"/> through an HTTP proxy. A stream must take writes while a read is under way, which is how
    /// a transport notices that the server closed an idle connection.
    /// </summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>
    /// Creates the security contexts; <c>SspiSecurityContextFactory.Instance</c> of
    /// <c>Devolutions.IronMeta.Security</c> outside tests. Not needed for <see cref="WinRmAuthentication.Basic"/> and
    /// <see cref="WinRmAuthentication.Digest"/>.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    public WinRmAuthentication Authentication { get; init; }

    /// <summary>The account. Null only with <see cref="UseCurrentUser"/>, or when the connector gives one.</summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>Authenticates as the current Windows user: see <see cref="ClientSecurityOptions.UseCurrentUser"/>.</summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// The security library of all the connections, which also encrypts the messages: by default, that of Windows for
    /// <see cref="UseCurrentUser"/>, and the portable one of <see cref="SecurityContextFactory"/> for an account. What the chosen
    /// one cannot do, such as a <see cref="KdcUrl"/> that is not of a KDC proxy for that of Windows, is an error when a connection authenticates. A credential
    /// or a KDC that comes with a connection is for the portable one: see <see cref="ClientSecurityOptions.For"/>.
    /// </summary>
    /// <remarks>
    /// <see cref="WinRmAuthentication.CredSsp"/> has the portable one only. <see cref="WinRmAuthentication.Basic"/> and
    /// <see cref="WinRmAuthentication.Digest"/> use neither.
    /// </remarks>
    public SecurityBackend Backend { get; init; }

    /// <summary>The KDC or the KDC proxy: see <see cref="ClientSecurityOptions.KdcUrl"/>.</summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// More authorities to trust for a KDC proxy: see <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>
    /// Binds the authentication to the server's TLS certificate, which a server can require
    /// (<c>CbtHardeningLevel</c> <c>Strict</c>).
    /// </summary>
    public bool ChannelBinding { get; init; } = true;

    /// <summary>
    /// The <c>tls-server-end-point</c> hash of the server's certificate, for when someone else does TLS to the server
    /// (<see cref="ConnectedStream.IsTlsTerminated"/>) and the client knows the certificate all the same. It is the
    /// SHA-256 thumbprint, or the SHA-384 or SHA-512 one of a certificate signed with that hash.
    /// </summary>
    public byte[]? TlsServerEndPointHash { get; init; }

    /// <summary>Allows <see cref="WinRmAuthentication.Basic"/> on a connection on which the client does no TLS.</summary>
    public bool AllowCleartextPassword { get; init; }

    /// <summary>
    /// With <see cref="WinRmAuthentication.CredSsp"/>, gives the password to a server that authenticated with NTLM even if nothing
    /// proved its name.
    /// </summary>
    /// <remarks>
    /// Allow it only on a network where the connection reaches the right server. It is needed where Kerberos is not possible: an
    /// address instead of the name of the server, a local account, or a KDC out of reach. It is not needed over HTTPS when the
    /// client itself verified the certificate: without <see cref="WinRmTlsOptions.TrustServerCertificate"/>, and without a
    /// <see cref="WinRmTlsOptions.CertificateValidationCallback"/>, which may accept any.
    /// </remarks>
    public bool AllowNtlmDelegation { get; init; }

    /// <summary>
    /// The most connections at the same time; more requests wait. One by default: Devolutions Gateway's tokens open one
    /// connection each. A client that waits for output with one request while it sends others needs two or more.
    /// </summary>
    public int MaxConnections { get; init; } = 1;

    /// <summary>The time to connect, do TLS and authenticate.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The time to wait for a response, unless <see cref="WinRmTransport.SendAsync"/> is told another. More than the
    /// <c>w:OperationTimeout</c> of the request, so that the server's own timeout comes first.
    /// </summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(90);

    /// <summary>
    /// How long a connection may be idle and still get a request; null for any time. WinRM closes the ones that are idle for
    /// about two minutes: a request that crosses such an end is lost, and nobody knows whether the server ran it.
    /// </summary>
    public TimeSpan? IdleTimeout { get; init; } = TimeSpan.FromSeconds(100);

    /// <summary>
    /// When the connection is lost after a request was sent, asks for its answer over another one, for up to three minutes
    /// after the request, instead of failing (robust connections, [MS-WSMV] 3.1.4.1.39).
    /// </summary>
    /// <remarks>
    /// Only when the server said in an answer of the same <see cref="WinRmTransport"/> before that it can do this, as Windows
    /// Server 2012 and later do; and only for the requests whose answers Windows keeps: those of WMI, and the <c>Command</c>,
    /// <c>Send</c> and <c>Receive</c> of a shell. No other request is ever sent twice.
    /// </remarks>
    public bool RobustConnections { get; init; }

    /// <summary>The clock of <see cref="IdleTimeout"/> and <see cref="RobustConnections"/>.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    /// <summary>The largest response the client reads, in bytes.</summary>
    public int MaxResponseSize { get; init; } = Http.MaxBody;

    /// <summary>The path of the service; <c>/wsman</c> for WinRM.</summary>
    public string Path { get; init; } = "/wsman";

    public string UserAgent { get; init; } = "ironwmi";

    /// <summary>
    /// The language of the server's messages, and the format of the values that it writes as text, for the clients of
    /// <c>Devolutions.IronWmi</c>.
    /// </summary>
    public string Locale { get; init; } = "en-US";

    /// <summary><see cref="Port"/>, or the default one.</summary>
    public int PortOrDefault => Port ?? (UseTls ? HttpsPort : HttpPort);

    /// <summary>The address of the service, for the <c>a:To</c> of requests: <c>http://server:5985/wsman</c>.</summary>
    public string Endpoint => $"{(UseTls ? "https" : "http")}://{Authority}{Path}";

    /// <summary>The <c>Host</c> header.</summary>
    internal string Authority => string.Create(
        System.Globalization.CultureInfo.InvariantCulture,
        $"{(ServerName.Contains(':', StringComparison.Ordinal) && !ServerName.StartsWith('[') ? $"[{ServerName}]" : ServerName)}:{PortOrDefault}");

    internal void Validate()
    {
        CheckHeaderText(ServerName, nameof(ServerName));
        CheckHeaderText(Path, nameof(Path));
        ArgumentException.ThrowIfNullOrEmpty(Locale);
        ArgumentOutOfRangeException.ThrowIfLessThan(MaxConnections, 1, nameof(MaxConnections));
        ArgumentOutOfRangeException.ThrowIfLessThan(IdleTimeout ?? default, TimeSpan.Zero, nameof(IdleTimeout));
        ArgumentNullException.ThrowIfNull(TimeProvider);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(MaxResponseSize, nameof(MaxResponseSize));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(MaxResponseSize, Http.MaxBody, nameof(MaxResponseSize));
        if (UserAgent.AsSpan().ContainsAny('\r', '\n'))
        {
            throw new ArgumentException("the user agent has a line break", nameof(UserAgent));
        }

        if (Authentication is not (WinRmAuthentication.Basic or WinRmAuthentication.Digest)
            && SecurityContextFactory is null)
        {
            throw new ArgumentException($"{Authentication} needs a security context factory", nameof(SecurityContextFactory));
        }

        if (Authentication == WinRmAuthentication.CredSsp && Backend == SecurityBackend.System)
        {
            throw new ArgumentException("CredSSP works with the portable security library only", nameof(Backend));
        }
    }

    /// <summary>Nothing that ends the header or the request line.</summary>
    private static void CheckHeaderText(string text, string name)
    {
        ArgumentException.ThrowIfNullOrEmpty(text, name);
        if (text.Any(c => c <= ' ' || c == 0x7F))
        {
            throw new ArgumentException("white space or a control character is not allowed", name);
        }
    }

    /// <summary>What <see cref="object.ToString"/> shows: nothing of the credential or the KDC.</summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append($"{nameof(Endpoint)} = {Endpoint}, {nameof(Authentication)} = {Authentication}");
        return true;
    }
}
