using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMsrpc;

/// <summary>How a client authenticates to an RPC proxy.</summary>
public enum HttpProxyAuthentication
{
    /// <summary>SPNEGO: Kerberos when possible, otherwise NTLM.</summary>
    Negotiate,

    /// <summary>Kerberos, under the scheme <c>Negotiate</c>.</summary>
    Kerberos,
    Ntlm,

    /// <summary>The password itself, which only goes over TLS.</summary>
    Basic,
}

/// <summary>An RPC proxy (IIS and its <c>rpcproxy.dll</c>), and the server to reach through it.</summary>
public sealed record HttpProxyOptions
{
    private const string DefaultPath = "/rpc/rpcproxy.dll";

    /// <summary>What Windows clients send as the body of an echo request (MS-RPCH 2.1.2.1.5); IIS refuses an empty one.</summary>
    private static readonly byte[] EchoBody = [0xF8, 0xE8, 0x18, 0x08];

    /// <summary>
    /// The proxy: <c>https://gateway.example.com</c>. The path is <c>/rpc/rpcproxy.dll</c> unless there is one.
    /// </summary>
    public required Uri Proxy { get; init; }

    /// <summary>The server, by the name that the proxy resolves.</summary>
    public required string Server { get; init; }

    /// <summary>The <c>ncacn_http</c> port of the server: 593 for its endpoint mapper.</summary>
    public int Port { get; init; } = 593;

    /// <summary>The account for the proxy; null if it takes anonymous clients.</summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Authenticates as the current Windows user, instead of <see cref="Credential"/>, which must be null: see
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/>. Other systems throw <see cref="PlatformNotSupportedException"/>.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// Who the current user of <see cref="UseCurrentUser"/> is, once <see cref="WithCapturedUser"/> found out. Nobody
    /// disposes it, as connections may share it: its handle closes when nothing refers to it any more.
    /// </summary>
    public CapturedUser? CapturedUser { get; private init; }

    public HttpProxyAuthentication Authentication { get; init; } = HttpProxyAuthentication.Negotiate;

    /// <summary>
    /// The security library, as <see cref="RpcConnectionOptions.Backend"/> is for the server. Basic authentication uses none.
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>The service principal name of the proxy: <c>HTTP/</c> and its host by default.</summary>
    public string? TargetName { get; init; }

    /// <inheritdoc cref="RpcConnectionOptions.KdcUrl"/>
    public Uri? KdcUrl { get; init; }

    /// <inheritdoc cref="ClientSecurityOptions.KdcCertificateAuthorities"/>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>
    /// Opens the connections to the proxy: two at first, then one for each channel that is recycled. When it did TLS
    /// itself, the authentication is not bound to the certificate of the proxy, which some proxies refuse; its stream should then
    /// be a <see cref="TlsStream"/>, as for <see cref="StreamTransport"/>.
    /// </summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>
    /// Decides whether to trust the certificate of the proxy; by default, as the system does. It may block, to ask the user.
    /// </summary>
    public RemoteCertificateValidationCallback? CertificateValidationCallback { get; init; }

    /// <summary>Creates the security contexts; sspi-rs by default.</summary>
    public ISecurityContextFactory SecurityContextFactory { get; init; } = SspiSecurityContextFactory.Instance;

    /// <summary>
    /// The content length of the requests that open an IN channel, which is recycled when it is used up: 1 GiB as in Windows,
    /// and 128 KiB at least.
    /// </summary>
    public uint ChannelLifetime { get; init; } = 0x4000_0000;

    /// <summary>How long the virtual connection may take to open, with the authentication of its channels.</summary>
    public TimeSpan Timeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long the proxy may take for each step of the recycling of a channel, before the virtual connection fails.
    /// </summary>
    public TimeSpan RecycleTimeout { get; init; } = TimeSpan.FromSeconds(30);

    private bool IsHttps => Proxy.Scheme == Uri.UriSchemeHttps;

    /// <summary>
    /// With <see cref="UseCurrentUser"/>, the same for the user of the calling thread from now on, on any thread; itself
    /// otherwise, or when this was done already. A transport does this when it connects, for the channels that it opens later.
    /// </summary>
    public HttpProxyOptions WithCapturedUser() =>
        OperatingSystem.IsWindows() && UseCurrentUser && CapturedUser is null
            ? this with { CapturedUser = CapturedUser.Capture() }
            : this;

    internal void Validate()
    {
        if (!Proxy.IsAbsoluteUri || (!IsHttps && Proxy.Scheme != Uri.UriSchemeHttp))
        {
            throw new ArgumentException("the RPC proxy needs an http or https URL");
        }

        // It goes in the request line.
        if (Uri.CheckHostName(Server) == UriHostNameType.Unknown)
        {
            throw new ArgumentException("the name of the server behind the RPC proxy is not valid");
        }

        ArgumentOutOfRangeException.ThrowIfLessThan(ChannelLifetime, 128u * 1024);
        ArgumentOutOfRangeException.ThrowIfLessThan(Port, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(Port, ushort.MaxValue);
    }

    /// <summary>
    /// Opens a connection to the proxy and authenticates it, unless with Basic, which goes with each request.
    /// </summary>
    internal async Task<ProxyChannel> OpenAsync(string method, CancellationToken cancellationToken)
    {
        var connected = await Connector.ConnectAsync(Proxy.IdnHost, Proxy.Port, cancellationToken).ConfigureAwait(false);
        var stream = connected.Stream;
        var options = this with
        {
            Credential = connected.Credential ?? Credential,
            Backend = RpcConnectionOptions.BackendFor(connected, Backend, UseCurrentUser),
            UseCurrentUser = UseCurrentUser && connected.Credential is null,
            KdcUrl = connected.KdcUrl ?? KdcUrl,
        };
        try
        {
            byte[]? binding = null;
            if (IsHttps && !connected.IsTlsTerminated)
            {
                var tls = new TlsStream(stream);
                stream = tls;
                var callback = CertificateValidationCallback;
                var tlsOptions = new SslClientAuthenticationOptions
                {
                    TargetHost = Proxy.IdnHost,
                    RemoteCertificateValidationCallback = callback is null
                        ? null
                        : (sender, certificate, chain, errors) =>
                            ProcessUser.RunAsCaller(() => callback(sender, certificate, chain, errors)),

                    // Neither HTTP/2 nor renegotiation: two half-duplex HTTP/1.1 requests carry the channels.
                    ApplicationProtocols = [SslApplicationProtocol.Http11],
                };

                // Windows may refuse TLS to a user whom the caller impersonates; the login below is still theirs.
                await ProcessUser.RunAsync(() => tls.AuthenticateAsClientAsync(tlsOptions, cancellationToken))
                    .ConfigureAwait(false);
                binding = ChannelBindings.TlsServerEndPoint(
                    tls.RemoteCertificate?.GetRawCertData() ?? throw new IOException("the RPC proxy sent no certificate"));
            }

            if (options.Credential is not null || options.UseCurrentUser)
            {
                if (Authentication != HttpProxyAuthentication.Basic)
                {
                    await options.AuthenticateAsync(stream, method, binding, cancellationToken).ConfigureAwait(false);
                }
                else if (!IsHttps)
                {
                    throw new InvalidOperationException("Basic authentication to the RPC proxy needs an https URL");
                }
                else if (options.UseCurrentUser)
                {
                    throw new InvalidOperationException("Basic authentication needs a password, not the current user");
                }
            }

            return new ProxyChannel(stream, options);
        }
        catch
        {
            await stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The request that opens a channel, without its body.</summary>
    internal byte[] Request(string method, uint contentLength)
    {
        string? authorization = null;
        if (Credential is not null && Authentication == HttpProxyAuthentication.Basic)
        {
            var user = Credential.Domain.Length == 0 ? Credential.UserName : $@"{Credential.Domain}\{Credential.UserName}";
            authorization = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{user}:{Credential.Password}"));
        }

        return Head(method, contentLength, authorization);
    }

    /// <summary>
    /// NTLM and Negotiate authenticate a connection, not a request (MS-NTHT): the tokens are exchanged in echo requests, then
    /// the request for the channel goes on the same connection.
    /// </summary>
    private async Task AuthenticateAsync(
        Stream stream, string method, byte[]? binding, CancellationToken cancellationToken)
    {
        // The limit on the legs ends an exchange that never completes: NTLM takes two, and SPNEGO a few more.
        const int MaxLegs = 8;
        var scheme = Authentication == HttpProxyAuthentication.Ntlm ? "NTLM" : "Negotiate";
        var client = new ClientSecurityOptions
        {
            Credential = Credential,
            UseCurrentUser = UseCurrentUser,
            Backend = Backend,
            Package = Authentication switch
            {
                HttpProxyAuthentication.Ntlm => SecurityPackage.Ntlm,
                HttpProxyAuthentication.Kerberos => SecurityPackage.Kerberos,
                _ => SecurityPackage.Negotiate,
            },
            TargetName = TargetName ?? $"HTTP/{Proxy.IdnHost}",
            KdcUrl = KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
            ChannelBinding = binding,
            Sign = false,
            Encrypt = false,
        };
        using var context = CapturedUser?.CreateClient(SecurityContextFactory, client)
            ?? SecurityContextFactory.CreateClient(client);
        var token = ReadOnlyMemory<byte>.Empty;
        for (var leg = 0; leg < MaxLegs; leg++)
        {
            var step = await context.StepAsync(token, cancellationToken).ConfigureAwait(false);
            var authorization = $"{scheme} {Convert.ToBase64String(step.Token.Span)}";
            byte[] echo = [.. Head(method, (uint)EchoBody.Length, authorization), .. EchoBody];
            await stream.WriteAsync(echo, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            var head = await HttpHead.ReadAsync(stream, cancellationToken).ConfigureAwait(false)
                ?? throw new EndOfStreamException("the RPC proxy closed the connection during the authentication");
            await head.SkipBodyAsync(stream, cancellationToken).ConfigureAwait(false);
            var answer = head.Challenge(scheme);
            switch (head.Status)
            {
                case 200:
                    // The last token of a mutual authentication, if the context waits for it: it proves who the proxy is.
                    if (!step.IsComplete
                        && (answer is null
                            || !(await context.StepAsync(answer, cancellationToken).ConfigureAwait(false)).IsComplete))
                    {
                        throw new HttpRequestException("the RPC proxy did not complete the authentication");
                    }

                    return;
                case 401 when answer is not null:
                    token = answer;
                    break;
                case 401:
                    throw new HttpRequestException(
                        $"the RPC proxy refused the {scheme} authentication", null, HttpStatusCode.Unauthorized);
                default:
                    throw new HttpRequestException(
                        $"the RPC proxy answered the authentication with status {head.Status}",
                        null,
                        (HttpStatusCode)head.Status);
            }
        }

        throw new HttpRequestException("the authentication to the RPC proxy does not complete");
    }

    /// <summary>What <see cref="object.ToString"/> shows: a URL can have a token in it, of the RPC proxy as of a KDC proxy.</summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append($"{nameof(Proxy)} = {(Proxy.IsAbsoluteUri ? Proxy.Authority : null)}, {nameof(Server)} = {Server}, {nameof(Port)} = {Port}");
        return true;
    }

    private byte[] Head(string method, uint contentLength, string? authorization)
    {
        var path = Proxy.AbsolutePath == "/" ? DefaultPath : Proxy.AbsolutePath;
        var head = new StringBuilder()
            .Append(method).Append(' ').Append(path).Append('?').Append(Server).Append(':').Append(Port)
            .Append(" HTTP/1.1\r\nAccept: application/rpc\r\nCache-Control: no-cache\r\nConnection: Keep-Alive\r\n")
            .Append("Content-Length: ").Append(contentLength).Append("\r\nHost: ").Append(Proxy.Authority)
            .Append("\r\nPragma: No-cache\r\nUser-Agent: MSRPC\r\n");
        if (authorization is not null)
        {
            head.Append("Authorization: ").Append(authorization).Append("\r\n");
        }

        return Encoding.ASCII.GetBytes(head.Append("\r\n").ToString());
    }
}

/// <summary>An open connection to an RPC proxy.</summary>
/// <param name="Stream">The connection, authenticated.</param>
/// <param name="Options">The options, with what its connector gave for this connection.</param>
internal readonly record struct ProxyChannel(Stream Stream, HttpProxyOptions Options);
