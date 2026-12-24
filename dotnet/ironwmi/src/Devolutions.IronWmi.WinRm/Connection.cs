using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WinRm;

/// <summary>One authenticated HTTP connection, for one request at a time.</summary>
internal sealed class Connection : IAsyncDisposable
{
    private const string SoapType = "application/soap+xml;charset=UTF-8";

    /// <summary>The most round trips of an authentication; Kerberos and NTLM take one to three.</summary>
    private const int MaxAuthenticationSteps = 8;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly WinRmOptions _options;
    private readonly Stream _stream;
    private readonly ReadAhead _input;
    private ISecurityContext? _security;

    /// <summary>What encrypts the messages with CredSSP.</summary>
    private CredSspSession? _credSsp;

    /// <summary>The protocol of the message encryption; null when TLS protects the messages.</summary>
    private Encryption.Protocol? _encryption;
    private string? _basic;

    /// <summary>The account and the challenge of Digest, which each request answers.</summary>
    private (DigestState State, string User, string Password)? _digest;

    private Connection(WinRmOptions options, Stream stream)
    {
        _options = options;
        _stream = stream;
        _input = new ReadAhead(stream);
    }

    /// <summary>
    /// False once the connection failed, the server announced that it closes it, or a request was abandoned half way:
    /// its response would be read as that of the next one.
    /// </summary>
    public bool IsUsable { get; private set; } = true;

    /// <summary>The timestamp of its last answer, or else of when it opened.</summary>
    public long LastUsed { get; set; }

    /// <summary>Whether the server closed the connection since <see cref="Watch"/>.</summary>
    public bool IsClosed => _input.HasEnded;

    /// <summary>Notices from now on that the server closes the connection, until the next request.</summary>
    public void Watch() => _input.Start();

    public static async ValueTask<Connection> OpenAsync(
        WinRmOptions options, CapturedUser? user, DigestState digest, CancellationToken cancellationToken)
    {
        using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
        Stream? stream = null;
        Connection? connection = null;
        try
        {
            var connected = await options.Connector
                .ConnectAsync(options.Host ?? options.ServerName, options.PortOrDefault, timeout.Token)
                .ConfigureAwait(false);
            stream = connected.Stream;
            byte[]? binding = null;
            var isTls = connected.IsTlsTerminated;
            if (options.UseTls && !isTls)
            {
                var tls = await Tls.ConnectAsync(stream, options.ServerName, options.TlsOptions, timeout).ConfigureAwait(false);
                stream = tls;
                binding = Binding(tls, options);
                isTls = true;
            }
            else if (options is { ChannelBinding: true, TlsServerEndPointHash: { } hash } && isTls)
            {
                binding = [.. "tls-server-end-point:"u8, .. hash];
            }

            connection = new Connection(options, stream);
            await connection.AuthenticateAsync(connected, user, digest, isTls, binding, timeout.Token).ConfigureAwait(false);
            return connection;
        }
        catch (Exception e)
        {
            if (connection is not null)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
            else if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }

            if (timeout.HasExpired && e is (OperationCanceledException or IOException or ObjectDisposedException))
            {
                throw new TimeoutException($"connecting to {options.Endpoint} timed out", e)
                {
                    // RPC_S_SERVER_UNAVAILABLE, as when the connection is refused.
                    HResult = unchecked((int)0x8007_06BA),
                };
            }

            throw;
        }
    }

    private static byte[]? Binding(SslStream tls, WinRmOptions options)
    {
        if (!options.ChannelBinding || tls.RemoteCertificate is not { } certificate)
        {
            return null;
        }

        return ChannelBindings.TlsServerEndPoint(certificate.GetRawCertData());
    }

    private async ValueTask AuthenticateAsync(
        ConnectedStream connected,
        CapturedUser? user,
        DigestState digest,
        bool isTls,
        byte[]? binding,
        CancellationToken cancellationToken)
    {
        if (_options.Authentication == WinRmAuthentication.Basic)
        {
            // TLS that someone else does protects only a part of the way: it needs the option too.
            if (!(_options.UseTls && !connected.IsTlsTerminated) && !_options.AllowCleartextPassword)
            {
                throw new InvalidOperationException(
                    "Basic authentication would send the password in clear: use TLS, or allow it");
            }

            _basic = "Basic " + BasicCredential(connected.Credential ?? _options.Credential);
            return;
        }

        if (_options.Authentication == WinRmAuthentication.Digest)
        {
            var account = connected.Credential ?? _options.Credential;
            if (account is null || string.IsNullOrEmpty(account.UserName))
            {
                throw new InvalidOperationException("Digest authentication needs a credential with a user name");
            }

            _digest = (digest, UserName(account), account.Password);

            // Checks the password. Whatever a server that takes it says to an empty message, it is not 401.
            await ExchangeDigestAsync(ReadOnlyMemory<byte>.Empty, cancellationToken).ConfigureAwait(false);
            return;
        }

        var package = _options.Authentication switch
        {
            WinRmAuthentication.Kerberos => SecurityPackage.Kerberos,
            WinRmAuthentication.Ntlm => SecurityPackage.Ntlm,
            _ => SecurityPackage.Negotiate,
        };

        var credential = connected.Credential ?? _options.Credential;
        if (_options.Authentication == WinRmAuthentication.CredSsp)
        {
            if (credential is null || string.IsNullOrEmpty(credential.UserName))
            {
                throw new InvalidOperationException("CredSSP needs a credential with a user name");
            }

            // The proof of the public key takes its place.
            binding = null;
        }

        // Bare Kerberos tokens have a scheme of their own; bare NTLM ones go under Negotiate too.
        var (scheme, protocol) = package == SecurityPackage.Kerberos
            ? ("Kerberos", Encryption.Protocol.Kerberos)
            : ("Negotiate", Encryption.Protocol.Spnego);
        var security = new ClientSecurityOptions
        {
            Package = package,
            Backend = _options.Backend,
            Credential = _options.Credential,
            UseCurrentUser = _options.UseCurrentUser,
            TargetName = _options.TargetName ?? $"HTTP/{_options.ServerName}",
            KdcUrl = _options.KdcUrl,
            KdcCertificateAuthorities = _options.KdcCertificateAuthorities,
            ChannelBinding = binding,
        };
        var factory = _options.SecurityContextFactory!;
        security = security.For(connected);
        _security = user?.CreateClient(factory, security) ?? factory.CreateClient(security);
        if (_options.Authentication == WinRmAuthentication.CredSsp)
        {
            var allowsNtlm = AllowsNtlmDelegation(_options, connected.IsTlsTerminated);
            await AuthenticateCredSspAsync(_security, credential!, allowsNtlm, cancellationToken).ConfigureAwait(false);
            _encryption = isTls ? null : Encryption.Protocol.CredSsp;
            return;
        }

        ReadOnlyMemory<byte> token = default;
        for (var i = 0; i < MaxAuthenticationSteps; i++)
        {
            var step = await _security.StepAsync(token, cancellationToken).ConfigureAwait(false);
            if (step.Token.IsEmpty && step.IsComplete)
            {
                break;
            }

            var reply = await ExchangeAsync(
                [("Authorization", $"{scheme} {Convert.ToBase64String(step.Token.Span)}")],
                ReadOnlyMemory<byte>.Empty,
                cancellationToken).ConfigureAwait(false);
            var answer = reply.AuthenticationToken(scheme);
            if (reply.Status == 401)
            {
                if (_security.IsComplete || answer is null)
                {
                    throw i > 0 || reply.Offers(scheme)
                        ? new WinRmException(WinRmError.AuthenticationFailed, "the server refused the credentials (401)", 401)
                        : new WinRmException(WinRmError.AuthenticationNotOffered, $"the server does not offer {scheme}", 401);
                }

                token = answer;
                continue;
            }

            if (reply.Status is < 200 or >= 300)
            {
                throw new WinRmException(
                    WinRmError.HttpStatus,
                    $"HTTP {reply.Status} during the authentication",
                    reply.Status);
            }

            // Mutual authentication: the last token comes with the success.
            if (answer is not null && !_security.IsComplete)
            {
                await _security.StepAsync(answer, cancellationToken).ConfigureAwait(false);
            }

            break;
        }

        if (!_security.IsComplete)
        {
            throw WinRmException.Protocol("the authentication did not complete");
        }

        _encryption = isTls ? null : protocol;
    }

    /// <summary>
    /// Whether a server that authenticated with NTLM gets the password: when the user allowed it, or when this client verified
    /// the certificate, which proves the name of the server as Kerberos does.
    /// </summary>
    internal static bool AllowsNtlmDelegation(WinRmOptions options, bool isTlsTerminated) =>
        options.AllowNtlmDelegation
        || (options.UseTls && !isTlsTerminated
            && options.TlsOptions is { TrustServerCertificate: false, CertificateValidationCallback: null });

    private async ValueTask AuthenticateCredSspAsync(
        ISecurityContext security, NetworkCredential credential, bool allowsNtlm, CancellationToken cancellationToken)
    {
        const string Scheme = "CredSSP";
        _credSsp = new CredSspSession();
        await _credSsp.AuthenticateAsync(
            _options.ServerName, security, credential, allowsNtlm, ExchangeAsync, cancellationToken).ConfigureAwait(false);

        async ValueTask<byte[]?> ExchangeAsync(byte[] records, bool isLast, CancellationToken cancellation)
        {
            var reply = await this.ExchangeAsync(
                [("Authorization", $"{Scheme} {Convert.ToBase64String(records)}")],
                ReadOnlyMemory<byte>.Empty,
                cancellation).ConfigureAwait(false);
            var token = reply.AuthenticationToken(Scheme);
            if (reply.Status == 401 && !reply.Offers(Scheme))
            {
                throw new WinRmException(WinRmError.AuthenticationNotOffered, "the server does not offer CredSSP", 401);
            }

            if (reply.Status == 401 && (token is null || isLast))
            {
                throw new WinRmException(
                    WinRmError.AuthenticationFailed, "the server refused the credentials (401)", 401);
            }

            return reply.Status is 401 or (>= 200 and < 300) ? token : throw new WinRmException(
                WinRmError.HttpStatus, $"HTTP {reply.Status} during the authentication", reply.Status);
        }
    }

    /// <summary>What follows <c>Basic</c>.</summary>
    internal static string BasicCredential(NetworkCredential? credential)
    {
        if (credential is null || string.IsNullOrEmpty(credential.UserName))
        {
            throw new InvalidOperationException("Basic authentication needs a credential with a user name");
        }

        var user = UserName(credential);
        if (user.Contains(':', StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Basic authentication cannot carry a user name with a colon");
        }

        var bytes = Encoding.UTF8.GetBytes($"{user}:{credential.Password}");
        try
        {
            return Convert.ToBase64String(bytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    internal static string UserName(NetworkCredential credential) =>
        credential.Domain.Length > 0 ? $"{credential.Domain}\\{credential.UserName}" : credential.UserName;

    /// <summary>
    /// Sends a message with Digest, again when the server gives a challenge: it did not process the first one then.
    /// </summary>
    /// <exception cref="NotSentException">The server gave a challenge and closes the connection.</exception>
    private async ValueTask<HttpReply> ExchangeDigestAsync(ReadOnlyMemory<byte> body, CancellationToken cancellationToken)
    {
        var (state, user, password) = _digest!.Value;
        for (var i = 0; i < 4; i++)
        {
            var headers = new List<(string, string)> { ("Content-Type", SoapType) };
            var authorization = state.Authorization(user, password, "POST", _options.Path);
            if (authorization is not null)
            {
                headers.Insert(0, ("Authorization", authorization));
            }

            // Nothing of the message before the server gave a challenge.
            var sent = authorization is null ? ReadOnlyMemory<byte>.Empty : body;
            var reply = await ExchangeAsync(headers, sent, cancellationToken).ConfigureAwait(false);
            if (reply.Status != 401 && authorization is not null)
            {
                return reply;
            }

            var challenge = DigestChallenge.Best(reply.Headers);
            if (reply.Status != 401 || !state.Challenged(challenge, authorization is not null))
            {
                IsUsable = false;
                throw reply.Status != 401 || challenge is null
                    ? new WinRmException(WinRmError.AuthenticationNotOffered, "the server does not offer Digest", reply.Status)
                    : new WinRmException(WinRmError.AuthenticationFailed, "the server refused the credentials (401)", 401);
            }

            if (!IsUsable)
            {
                throw new NotSentException(new IOException("the server closed the connection to give a challenge"));
            }
        }

        IsUsable = false;
        throw WinRmException.Protocol("the authentication did not complete");
    }

    /// <summary>Sends an envelope and returns that of the response, or several, one after the other.</summary>
    public async ValueTask<string> SendAsync(string envelope, CancellationToken cancellationToken)
    {
        var plain = Encoding.UTF8.GetBytes(envelope);
        if (_digest is not null)
        {
            return ReadPlain(await ExchangeDigestAsync(plain, cancellationToken).ConfigureAwait(false));
        }

        if (_encryption is not { } protocol)
        {
            var headers = new List<(string, string)> { ("Content-Type", SoapType) };
            if (_basic is not null)
            {
                headers.Insert(0, ("Authorization", _basic));
            }

            return ReadPlain(await ExchangeAsync(headers, plain, cancellationToken).ConfigureAwait(false));
        }

        byte[] body;
        var contentType = Encryption.ContentType(protocol);
        try
        {
            if (_credSsp is not null)
            {
                (contentType, body) = _credSsp.Encrypt(plain);
            }
            else
            {
                var signature = _security!.Seal(default, plain, default);
                body = Encryption.Encode(protocol, plain.Length, signature, plain);
            }
        }
        catch
        {
            IsUsable = false;
            throw;
        }

        var reply = await ExchangeAsync([("Content-Type", contentType)], body, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return ReadEncrypted(reply);
        }
        catch
        {
            // The sequence numbers may not match any more.
            IsUsable = false;
            throw;
        }
    }

    private string ReadPlain(HttpReply reply)
    {
        if (reply.Status == 401)
        {
            IsUsable = false;
            throw _basic is not null && !reply.Offers("Basic")
                ? new WinRmException(WinRmError.AuthenticationNotOffered, "the server does not offer Basic", 401)
                : new WinRmException(WinRmError.AuthenticationFailed, "the server refused the credentials (401)", 401);
        }

        // A fault comes with status 500 and an envelope.
        if (!IsSoap(reply))
        {
            throw NoMessage(reply);
        }

        return Text(reply.Body);
    }

    private string ReadEncrypted(HttpReply reply)
    {
        if (reply.Header("content-type")?.StartsWith("multipart/", StringComparison.OrdinalIgnoreCase) != true)
        {
            if (reply.Status == 401)
            {
                throw new WinRmException(WinRmError.AuthenticationFailed, "the server dropped the authentication (401)", 401);
            }

            throw IsSoap(reply)
                ? new WinRmException(WinRmError.NotEncrypted, $"unencrypted HTTP {reply.Status} response", reply.Status)
                : NoMessage(reply);
        }

        if (_credSsp is not null)
        {
            return Text(_credSsp.Decrypt(reply.Body));
        }

        // Several when the server sends an answer again: a message about the connection comes before it.
        using var message = new MemoryStream();
        foreach (var part in Encryption.DecodeAll(reply.Body))
        {
            var data = part.Sealed.ToArray();
            _security!.Unseal(default, data, default, part.Signature.Span);
            message.Write(data.AsSpan(0, (int)Math.Min(data.Length, part.PlainLength)));
        }

        return Text(message.GetBuffer().AsSpan(0, (int)message.Length));
    }

    private static bool IsSoap(HttpReply reply) => reply.Body.Length > 0
        && (reply.Status is >= 200 and < 300
            || reply.Header("content-type")?.Contains("xml", StringComparison.OrdinalIgnoreCase) == true);

    private static WinRmException NoMessage(HttpReply reply) =>
        new(WinRmError.HttpStatus, $"HTTP {reply.Status} without a WS-Management message", reply.Status);

    private static string Text(ReadOnlySpan<byte> body)
    {
        try
        {
            return StrictUtf8.GetString(body);
        }
        catch (DecoderFallbackException)
        {
            throw WinRmException.Protocol("the response is not UTF-8");
        }
    }

    private async ValueTask<HttpReply> ExchangeAsync(
        IReadOnlyList<(string Name, string Value)> headers,
        ReadOnlyMemory<byte> body,
        CancellationToken cancellationToken)
    {
        var message = Http.Request(_options.Path, _options.Authority, _options.UserAgent, headers, body.Span);

        // Not usable until the response was read: see IsUsable.
        IsUsable = false;
        try
        {
            await _stream.WriteAsync(message, cancellationToken).ConfigureAwait(false);
        }
        catch (IOException e)
        {
            throw new NotSentException(e);
        }
        finally
        {
            if (_basic is not null)
            {
                CryptographicOperations.ZeroMemory(message);
            }
        }

        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        var reply = await Http.ReadReplyAsync(_input, _options.MaxResponseSize, cancellationToken).ConfigureAwait(false);
        IsUsable = !reply.Closes;
        return reply;
    }

    /// <summary>What a server is, asked on a new connection without authenticating.</summary>
    public static async ValueTask<string> IdentifyAsync(WinRmOptions options, CancellationToken cancellationToken)
    {
        using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
        Stream? stream = null;
        try
        {
            var connected = await options.Connector
                .ConnectAsync(options.Host ?? options.ServerName, options.PortOrDefault, timeout.Token)
                .ConfigureAwait(false);
            stream = connected.Stream;
            if (options.UseTls && !connected.IsTlsTerminated)
            {
                stream = await Tls.ConnectAsync(stream, options.ServerName, options.TlsOptions, timeout).ConfigureAwait(false);
            }

            await using var connection = new Connection(options, stream);
            var reply = await connection.ExchangeAsync(
                [("WSMANIDENTIFY", "unauthenticated"), ("Content-Type", SoapType)],
                Encoding.UTF8.GetBytes(Request.IdentifyEnvelope()),
                timeout.Token).ConfigureAwait(false);
            if (reply.Status == 401)
            {
                throw new WinRmException(
                    WinRmError.AuthenticationFailed,
                    "the server refuses Identify requests without authentication (401)",
                    401);
            }

            return IsSoap(reply) ? Text(reply.Body) : throw NoMessage(reply);
        }
        catch (Exception e) when (timeout.HasExpired && e is (OperationCanceledException or IOException))
        {
            throw new TimeoutException($"{options.Endpoint} did not answer in time", e);
        }
        finally
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        IsUsable = false;
        _credSsp?.Dispose();
        _security?.Dispose();
        await _stream.DisposeAsync().ConfigureAwait(false);
    }
}
