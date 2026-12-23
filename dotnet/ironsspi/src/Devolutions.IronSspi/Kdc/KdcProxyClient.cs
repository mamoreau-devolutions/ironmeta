using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.Kdc;

/// <summary>
/// Sends the messages of one client to a KDC proxy (MS-KKDCP), which takes them to a KDC of the realm.
/// </summary>
/// <param name="authorities">Roots to trust besides those of the system; null for the system's only.</param>
internal sealed class KdcProxyClient(X509Certificate2Collection? authorities) : IDisposable
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>The rest of a reply that has a Kerberos message in it.</summary>
    private const int MaxOverhead = 1024;

    /// <summary>For the clients that trust the system, of any user, so without cookies.</summary>
    private static readonly Lazy<HttpClient> s_system = new(() => Create(null));

    private HttpClient? _own;

    internal async ValueTask<ReadOnlyMemory<byte>> SendAsync(
        Uri proxy, string realm, ReadOnlyMemory<byte> message, CancellationToken cancellationToken)
    {
        var client = authorities is { Count: > 0 } && proxy.Scheme == Uri.UriSchemeHttps
            ? _own ??= Create(authorities)
            : s_system.Value;
        using var content = new ByteArrayContent(EncodeRequest(message.Span, realm));
        content.Headers.ContentType = new MediaTypeHeaderValue("application/kerberos");
        using var response = await client.PostAsync(proxy, content, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.OK)
        {
            throw new HttpRequestException(
                $"the KDC proxy answered with HTTP {(int)response.StatusCode}", null, response.StatusCode);
        }

        return DecodeReply(await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false));
    }

    public void Dispose() => _own?.Dispose();

    /// <summary>A <c>KDC-PROXY-MESSAGE</c> (MS-KKDCP 2.2.2) with the message as it goes over TCP.</summary>
    internal static byte[] EncodeRequest(ReadOnlySpan<byte> message, string realm)
    {
        var framed = KdcTransport.Frame(message);
        return KerberosAsn.Write(writer =>
        {
            writer.WriteOctets(0, framed);
            writer.WriteText(1, realm);
        });
    }

    /// <summary>
    /// The message in the proxy's reply. Something else, such as the page of a portal, is no answer of a KDC.
    /// </summary>
    internal static ReadOnlyMemory<byte> DecodeReply(ReadOnlyMemory<byte> reply)
    {
        try
        {
            var framed = new AsnReader(reply, AsnEncodingRules.BER).ReadSequence().ReadOctets(0);
            if (framed.Length > sizeof(uint)
                && BinaryPrimitives.ReadUInt32BigEndian(framed) == framed.Length - sizeof(uint))
            {
                return framed.AsMemory(sizeof(uint));
            }
        }
        catch (Exception e) when (e is AsnContentException or IronMeta.Core.WireFormatException)
        {
            // Said below.
        }

        throw new InvalidDataException("the KDC proxy answered with something else than a Kerberos message");
    }

    private static HttpClient Create(X509Certificate2Collection? authorities)
    {
        var handler = new SocketsHttpHandler
        {
            // A redirection would give the request, and the token that the URL can have, to someone else.
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            SslOptions = { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
        };
        if (authorities is not null)
        {
            // Our authorities first, without the network: the system may look there for a root that it does not know,
            // which can outlast the exchange, and which nothing cancels.
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
                DisableCertificateDownloads = true,
            };
            policy.CustomTrustStore.AddRange(authorities);
            policy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
            handler.SslOptions.CertificateChainPolicy = policy;
            handler.SslOptions.RemoteCertificateValidationCallback =
                static (_, certificate, chain, errors) => Validate(certificate, chain, errors);
        }

        return new HttpClient(handler)
        {
            // The transport has its own.
            Timeout = Timeout.InfiniteTimeSpan,
            MaxResponseContentBufferSize = KdcTransport.MaxReplySize + MaxOverhead,
        };
    }

    /// <summary>
    /// A chain that does not lead to our authorities may be one that the system trusts; any other fault stays one.
    /// </summary>
    private static bool Validate(X509Certificate? certificate, X509Chain? sent, SslPolicyErrors errors)
    {
        if (errors != SslPolicyErrors.RemoteCertificateChainErrors || certificate is null)
        {
            return errors == SslPolicyErrors.None;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
        if (sent is not null)
        {
            // The intermediates that the server sent.
            chain.ChainPolicy.ExtraStore.AddRange(sent.ChainPolicy.ExtraStore);
        }

        using var copy = new X509Certificate2(certificate);
        var isValid = chain.Build(copy);
        foreach (var element in chain.ChainElements)
        {
            element.Certificate.Dispose();
        }

        return isValid;
    }
}
