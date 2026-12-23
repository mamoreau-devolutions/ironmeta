using System.Formats.Asn1;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NativeSspi = Devolutions.Sspi.Sspi;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>
/// Carries the exchanges of one context with its KDC proxy (MS-KKDCP) in place of the native library, whose own HTTP client
/// trusts the authorities of the system only.
/// </summary>
/// <remarks>
/// The library has one callback for the whole process, and calls it on the thread of the SSPI call. It is ours only while a
/// call of <see cref="Run"/> lasts. Meanwhile it also gets the exchanges of everyone else, who get what the library does
/// by itself: a request that trusts the system's authorities.
/// </remarks>
internal sealed class KdcProxyClient : IDisposable
{
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>Much more than a ticket takes.</summary>
    private const int MaxReplySize = 1024 * 1024;

    private static readonly TimeSpan s_timeout = TimeSpan.FromSeconds(30);
    private static readonly object s_lock = new();

    /// <summary>For contexts of any user, so without cookies, which the library does not keep either.</summary>
    private static readonly Lazy<HttpClient> s_system = new(() => new HttpClient(new SocketsHttpHandler { UseCookies = false })
    {
        Timeout = s_timeout,
        MaxResponseContentBufferSize = MaxReplySize,
    });

    private static int s_running;

    [ThreadStatic]
    private static KdcProxyClient? s_current;

    private readonly HttpClient _client;

    internal KdcProxyClient(X509Certificate2Collection authorities)
    {
        // Our authorities first, without the network: the system may look there for a root that it does not know, which can
        // outlast the exchange, and which nothing cancels.
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            DisableCertificateDownloads = true,
        };
        policy.CustomTrustStore.AddRange(authorities);
        policy.ApplicationPolicy.Add(new Oid(ServerAuthentication));
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            SslOptions =
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateChainPolicy = policy,
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) => Validate(certificate, chain, errors),
            },
        };
        _client = new HttpClient(handler) { Timeout = s_timeout, MaxResponseContentBufferSize = MaxReplySize };
    }

    /// <summary>Why the last <see cref="Run"/> could not reach the proxy; the library only knows that it could not.</summary>
    internal Exception? Failure { get; private set; }

    /// <summary>Runs a call of the native library, on this thread, with this client for its exchanges.</summary>
    internal unsafe uint Run(Func<uint> call)
    {
        Failure = null;
        lock (s_lock)
        {
            if (s_running++ == 0)
            {
                NativeSspi.RustSspiSetHttpCallback(&Send, null);
            }
        }

        s_current = this;
        try
        {
            return call();
        }
        finally
        {
            s_current = null;
            lock (s_lock)
            {
                if (--s_running == 0)
                {
                    NativeSspi.RustSspiSetHttpCallback(null, null);
                }
            }
        }
    }

    /// <summary>Also ends an exchange in progress, of a step that was cancelled.</summary>
    public void Dispose() => _client.Dispose();

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe int Send(
        void* userData,
        byte* url,
        byte* body,
        nuint length,
        delegate* unmanaged[Cdecl]<void*, byte*, nuint, void> write,
        void* reply)
    {
        var current = s_current;
        try
        {
            var data = Post(
                current?._client ?? s_system.Value,
                new Uri(Marshal.PtrToStringUTF8((nint)url)!),
                new ReadOnlySpan<byte>(body, checked((int)length)).ToArray());
            fixed (byte* pointer = data)
            {
                write(reply, pointer, (nuint)data.Length);
            }

            return 0;
        }
        catch (Exception exception)
        {
            // Nothing may be thrown through native code.
            if (current is not null)
            {
                current.Failure = exception;
            }

            return 1;
        }
    }

    /// <summary>Waits, as the native library does: the steps that use a KDC run on a thread of their own for this.</summary>
    private static byte[] Post(HttpClient client, Uri url, byte[] body) =>
        Task.Run(async () =>
        {
            using var content = new ByteArrayContent(body);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/kerberos");
            using var response = await client.PostAsync(url, content).ConfigureAwait(false);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new HttpRequestException(
                    $"the KDC proxy answered with HTTP {(int)response.StatusCode}", null, response.StatusCode);
            }

            var reply = await response.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
            return IsReply(reply)
                ? reply
                : throw new InvalidDataException("the KDC proxy answered with something else than a Kerberos message");
        }).GetAwaiter().GetResult();

    /// <summary>
    /// Whether this is a KDC-PROXY-MESSAGE (MS-KKDCP 2.2.2) with a message in it, which has its length before it. Others, such
    /// as the page of a portal, would pass for a mistake of the server that the client authenticates to.
    /// </summary>
    private static bool IsReply(byte[] reply)
    {
        try
        {
            var message = new AsnReader(reply, AsnEncodingRules.BER).ReadSequence();
            return NegotiationToken.Enter(message, 0)?.ReadOctetString().Length > sizeof(uint);
        }
        catch (AsnContentException)
        {
            return false;
        }
    }

    /// <summary>A chain that does not lead to our authorities may be one that the system trusts; any other fault stays one.</summary>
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
