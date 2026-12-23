using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronWmi.WinRm;

/// <summary>
/// Opens the connections through an HTTP proxy, with <c>CONNECT</c> (RFC 9110 9.3.6): for <see cref="WinRmOptions.Connector"/>.
/// The proxy must allow it to the port of WinRM.
/// </summary>
/// <remarks>
/// The proxy sees what goes over the connection as any network does: use HTTPS or message encryption, which
/// <see cref="WinRmOptions"/> has by default.
/// </remarks>
public sealed class HttpProxyConnector : IStreamConnector
{
    /// <summary>The most round trips of an authentication.</summary>
    private const int MaxSteps = 8;

    /// <summary>The largest page that a proxy may send with a refusal.</summary>
    private const int MaxBody = 1024 * 1024;

    private const string UserAgent = "ironwmi";

    public HttpProxyConnector(string host, int port = 80)
    {
        CheckHost(host);
        ArgumentOutOfRangeException.ThrowIfLessThan(port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(port, ushort.MaxValue);
        Host = host;
        Port = port;
    }

    public string Host { get; }

    public int Port { get; }

    /// <summary>The account for the proxy, which is not that for the server; null when it asks for none.</summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>
    /// How to authenticate to the proxy. With <see cref="WinRmAuthentication.Basic"/>, the password goes to it in clear.
    /// <see cref="WinRmAuthentication.CredSsp"/> cannot be used.
    /// </summary>
    public WinRmAuthentication Authentication { get; init; }

    /// <summary>
    /// Creates the security contexts of the proxy; <c>SspiSecurityContextFactory.Instance</c> of
    /// <c>Devolutions.IronMeta.Security</c> outside tests. Not needed for <see cref="WinRmAuthentication.Basic"/> and
    /// <see cref="WinRmAuthentication.Digest"/>.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    /// <summary>The KDC or the KDC proxy: see <see cref="ClientSecurityOptions.KdcUrl"/>.</summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// More authorities to trust for a KDC proxy: see <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>Opens the connections to the proxy: directly over TCP by default.</summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <inheritdoc/>
    /// <exception cref="WinRmException">The proxy refused the credentials, or does not connect to the server.</exception>
    public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        CheckHost(host);
        var name = host.Contains(':', StringComparison.Ordinal) && !host.StartsWith('[') ? $"[{host}]" : host;
        var target = string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{name}:{port}");
        var stream = await OpenAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (Credential is null)
            {
                Check(await RequestAsync(stream, target, null, cancellationToken).ConfigureAwait(false));
            }
            else if (Authentication == WinRmAuthentication.Basic)
            {
                var basic = "Basic " + Connection.BasicCredential(Credential);
                Check(await RequestAsync(stream, target, basic, cancellationToken).ConfigureAwait(false));
            }
            else if (Authentication == WinRmAuthentication.Digest)
            {
                stream = await AuthenticateDigestAsync(stream, target, Credential, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                await AuthenticateAsync(stream, target, Credential, cancellationToken).ConfigureAwait(false);
            }

            return new ConnectedStream(stream);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private async ValueTask<Stream> OpenAsync(CancellationToken cancellationToken) =>
        (await Connector.ConnectAsync(Host, Port, cancellationToken).ConfigureAwait(false)).Stream;

    private async ValueTask AuthenticateAsync(
        Stream stream, string target, NetworkCredential credential, CancellationToken cancellationToken)
    {
        // `Kerberos` is a scheme of WinRM only.
        var (scheme, package) = Authentication switch
        {
            WinRmAuthentication.Negotiate => ("Negotiate", SecurityPackage.Negotiate),
            WinRmAuthentication.Kerberos => ("Negotiate", SecurityPackage.Kerberos),
            WinRmAuthentication.Ntlm => ("NTLM", SecurityPackage.Ntlm),
            _ => throw new InvalidOperationException($"{Authentication} is not an authentication to an HTTP proxy"),
        };
        var factory = SecurityContextFactory
            ?? throw new InvalidOperationException($"{Authentication} needs a security context factory");
        using var security = factory.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = credential,
            TargetName = $"HTTP/{Host}",
            KdcUrl = KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
        });
        ReadOnlyMemory<byte> token = default;
        for (var i = 0; i < MaxSteps; i++)
        {
            var step = await security.StepAsync(token, cancellationToken).ConfigureAwait(false);
            var authorization = $"{scheme} {Convert.ToBase64String(step.Token.Span)}";
            var reply = await RequestAsync(stream, target, authorization, cancellationToken).ConfigureAwait(false);
            if (reply.Status != 407)
            {
                Check(reply);
                return;
            }

            if (reply.AuthenticationToken(scheme) is not { } answer || security.IsComplete || Closes(reply))
            {
                break;
            }

            token = answer;
        }

        throw Refused();
    }

    /// <summary>Returns the connection with the tunnel: another one when the proxy closed the first with its challenge.</summary>
    private async ValueTask<Stream> AuthenticateDigestAsync(
        Stream first, string target, NetworkCredential credential, CancellationToken cancellationToken)
    {
        var state = new DigestState();
        var stream = first;
        try
        {
            for (var i = 0; i < 4; i++)
            {
                var authorization = state.Authorization(
                    Connection.UserName(credential), credential.Password, "CONNECT", target);
                var reply = await RequestAsync(stream, target, authorization, cancellationToken).ConfigureAwait(false);
                if (reply.Status != 407)
                {
                    Check(reply);
                    return stream;
                }

                if (!state.Challenged(DigestChallenge.Best(reply.Headers), authorization is not null))
                {
                    break;
                }

                if (Closes(reply))
                {
                    await stream.DisposeAsync().ConfigureAwait(false);
                    stream = await OpenAsync(cancellationToken).ConfigureAwait(false);
                }
            }

            throw Refused();
        }
        catch when (!ReferenceEquals(stream, first))
        {
            // The caller has the first one only.
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Asks for the tunnel. The challenges of the proxy are in the fields where a server has its own.</summary>
    private static async ValueTask<HttpReply> RequestAsync(
        Stream stream, string target, string? authorization, CancellationToken cancellationToken)
    {
        var credential = authorization is null ? "" : $"Proxy-Authorization: {authorization}\r\n";
        var message = Encoding.UTF8.GetBytes(
            $"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {UserAgent}\r\n"
            + $"Proxy-Connection: Keep-Alive\r\n{credential}\r\n");
        try
        {
            await stream.WriteAsync(message, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(message);
        }

        var reply = await Http.ReadReplyAsync(new ReadAhead(stream), MaxBody, cancellationToken, isConnect: true)
            .ConfigureAwait(false);
        return reply with
        {
            Headers = [.. reply.Headers
                .Where(h => !h.Name.Equals("www-authenticate", StringComparison.OrdinalIgnoreCase))
                .Select(h => h.Name.Equals("proxy-authenticate", StringComparison.OrdinalIgnoreCase)
                    ? ("www-authenticate", h.Value)
                    : h)],
        };
    }

    /// <summary>Whether the proxy ends the connection after its answer.</summary>
    private static bool Closes(HttpReply reply) => reply.Closes
        || "close".Equals(reply.Header("proxy-connection"), StringComparison.OrdinalIgnoreCase);

    /// <summary>Checks that the proxy opened the tunnel.</summary>
    private static void Check(HttpReply reply)
    {
        if (reply.Status == 407)
        {
            throw Refused();
        }

        if (reply.Status is < 200 or >= 300)
        {
            throw new WinRmException(
                WinRmError.HttpStatus, $"the HTTP proxy does not connect to the server ({reply.Status})", reply.Status);
        }

        if (reply.Closes)
        {
            throw WinRmException.Protocol("the HTTP proxy sent something before the server was asked");
        }
    }

    private static WinRmException Refused() => new(
        WinRmError.AuthenticationFailed, "the HTTP proxy refused the credentials, or asks for others (407)", 407);

    /// <summary>Nothing that ends the request line or the header.</summary>
    private static void CheckHost(string host)
    {
        ArgumentException.ThrowIfNullOrEmpty(host);
        if (host.Any(c => c <= ' ' || c == 0x7F))
        {
            throw new ArgumentException("white space or a control character is not allowed", nameof(host));
        }
    }
}
