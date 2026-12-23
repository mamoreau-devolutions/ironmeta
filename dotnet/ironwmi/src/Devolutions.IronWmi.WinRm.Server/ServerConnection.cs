using System.Net;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>One connection of a client: its authentication, then its messages.</summary>
internal sealed class ServerConnection : IDisposable
{
    private const string SoapType = "application/soap+xml;charset=UTF-8";
    private const string Ok = "200 OK";
    private const string Unauthorized = "401 Unauthorized";
    private const string Negotiate = "Negotiate";
    private const string Kerberos = "Kerberos";

    /// <summary>The octets of an answer that the client must take within the idle timeout.</summary>
    private const int WriteSize = 64 * 1024;

    /// <summary>The largest <c>Identify</c> read of a client that is not authenticated.</summary>
    private const int MaxIdentify = 16 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly WinRmServerOptions _options;
    private readonly IWinRmService _service;
    private readonly Stream _stream;
    private readonly bool _isTls;
    private readonly byte[]? _channelBinding;
    private readonly bool _isBasicAllowed;
    private readonly bool _isDigestAllowed;

    /// <summary>
    /// The nonce is of this connection only: a client that comes with the one of another is told that it is stale.
    /// </summary>
    private readonly DigestChallenge _digest =
        new("WSMAN", Convert.ToHexString(RandomNumberGenerator.GetBytes(16)));
    private uint _digestCount;
    private readonly CancellationToken _stop;
    private readonly CancellationTokenSource _ended;
    private readonly RequestReader _reader;

    /// <summary>The authentication under way or done; null before, and with Basic or Digest.</summary>
    private ISecurityContext? _security;
    private string _scheme = Negotiate;

    /// <summary>The client of a Basic or Digest session, whose requests each authenticate.</summary>
    private ClientIdentity? _basicClient;
    private IWinRmSession? _session;

    /// <summary>Whose session it is.</summary>
    private ClientIdentity? _client;

    /// <summary>The last request, when it outlives the connection.</summary>
    private RobustLink? _link;
    private readonly RobustOperations _operations;
    private int _served;

    public ServerConnection(
        WinRmServer server,
        Stream stream,
        bool isTls,
        byte[]? channelBinding,
        CancellationToken cancellationToken)
    {
        _options = server.Options;
        _service = server.Service;
        _operations = server.Operations;
        _stream = stream;
        _isTls = isTls;
        _channelBinding = channelBinding;
        _isBasicAllowed = _options.AllowBasic && (isTls || _options.AllowUnencrypted);
        _isDigestAllowed = _options.AllowDigest && (isTls || _options.AllowUnencrypted);
        _stop = cancellationToken;
        _ended = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _reader = new RequestReader(stream, _options.MaxRequestSize, cancellationToken);
    }

    /// <summary>Whether the connection closes after the message being answered.</summary>
    private bool IsLast => _options.RequestsPerConnection is { } most && _served >= most;

    public async Task RunAsync()
    {
        try
        {
            while (await ReadAsync().ConfigureAwait(false) is { } request
                && await AnswerAsync(request).ConfigureAwait(false))
            {
            }
        }
        catch (BadRequestException e)
        {
            // Where the next request starts is not known.
            await WriteAsync(e.Status, [("Connection", "close")]).ConfigureAwait(false);
            throw;
        }
        catch (Exception) when (_ended.IsCancellationRequested && !_stop.IsCancellationRequested)
        {
            // The client went away without waiting for its answer.
        }
        finally
        {
            await _ended.CancelAsync().ConfigureAwait(false);
            _reader.Abandon();
            await LoseLinkAsync().ConfigureAwait(false);
            await CloseSessionAsync().ConfigureAwait(false);
        }
    }

    /// <summary>The read of the connection that is still under way, or null.</summary>
    public Task? Reading => _reader.Reading;

    public void Dispose()
    {
        _security?.Dispose();
        _ended.Dispose();
    }

    private async ValueTask<HttpRequest?> ReadAsync()
    {
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(_stop);
        idle.CancelAfter(_options.IdleTimeout ?? Timeout.InfiniteTimeSpan);
        try
        {
            return await _reader.ReadAsync(idle.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!_stop.IsCancellationRequested)
        {
            return null;
        }
    }

    /// <summary>Answers a request; false when the connection is to be closed.</summary>
    private async ValueTask<bool> AnswerAsync(HttpRequest request)
    {
        if (_session is null
            && request.Body.Length <= MaxIdentify
            && string.Equals(request.Header("wsmanidentify"), "unauthenticated", StringComparison.OrdinalIgnoreCase)
            && IdentifyResponder.Respond(HttpMessage.EnvelopeText(request.Body), isAuthenticated: false) is { } identity)
        {
            await WriteAsync(Ok, [("Content-Type", SoapType)], Encoding.UTF8.GetBytes(identity)).ConfigureAwait(false);
            return true;
        }

        var headers = new List<(string Name, string Value)>();
        if (request.Header("authorization") is { } authorization)
        {
            var space = authorization.IndexOf(' ', StringComparison.Ordinal);
            var scheme = space < 0 ? authorization : authorization[..space];
            var value = space < 0 ? "" : authorization[(space + 1)..];
            if (scheme.Equals("Basic", StringComparison.OrdinalIgnoreCase))
            {
                return await AnswerBasicAsync(request, value).ConfigureAwait(false);
            }

            if (_isDigestAllowed && DigestAnswer.Parse(authorization) is { } answer)
            {
                return await AnswerDigestAsync(request, answer).ConfigureAwait(false);
            }

            foreach (var known in new[] { Negotiate, Kerberos })
            {
                if (scheme.Equals(known, StringComparison.OrdinalIgnoreCase))
                {
                    if (!await AuthenticateAsync(known, value, headers).ConfigureAwait(false))
                    {
                        return true;
                    }

                    // Windows sends its first message with its last token: that one is answered below.
                    if (request.Body.Length == 0)
                    {
                        await WriteAsync(Ok, headers).ConfigureAwait(false);
                        return true;
                    }
                }
            }
        }

        if (_session is null || _security is not { IsComplete: true })
        {
            await ChallengeAsync().ConfigureAwait(false);
            return true;
        }

        if (_isTls && request.HasContentType("application/soap+xml"))
        {
            return await AnswerMessageAsync(null, HttpMessage.EnvelopeText(request.Body), headers).ConfigureAwait(false);
        }

        if (!request.HasContentType("multipart/encrypted"))
        {
            // Nothing in clear without TLS.
            await ChallengeAsync().ConfigureAwait(false);
            return true;
        }

        return await AnswerEncryptedAsync(_security, request.Body, headers).ConfigureAwait(false);
    }

    private async ValueTask<bool> AnswerBasicAsync(HttpRequest request, string credentials)
    {
        if (!_isBasicAllowed || VerifyBasic(credentials) is not { } client)
        {
            await ChallengeAsync().ConfigureAwait(false);
            return true;
        }

        return await AnswerClientAsync(request, client).ConfigureAwait(false);
    }

    private async ValueTask<bool> AnswerDigestAsync(HttpRequest request, DigestAnswer answer)
    {
        if (answer.Nonce != _digest.Nonce || answer.Count <= _digestCount)
        {
            var stale = _digest with { IsStale = true };
            await WriteAsync(Unauthorized, DigestHeaders(stale)).ConfigureAwait(false);
            return true;
        }

        var client = ClientIdentity.Of(answer.User, _options.Accounts, AuthenticationMethod.Digest, out var account);
        if (account is null
            || !(IsValid(_digest) || IsValid(_digest with { IsSha256 = true })))
        {
            await ChallengeAsync().ConfigureAwait(false);
            return true;
        }

        _digestCount = answer.Count;
        if (request.Body.Length == 0)
        {
            // A client that only checks its password.
            await WriteAsync("400 Bad Request", []).ConfigureAwait(false);
            return true;
        }

        return await AnswerClientAsync(request, client).ConfigureAwait(false);

        bool IsValid(DigestChallenge challenge) =>
            answer.IsValid(challenge, account.Password, request.Method, request.Target);
    }

    private static IEnumerable<(string Name, string Value)> DigestHeaders(DigestChallenge challenge) =>
    [
        ("WWW-Authenticate", (challenge with { IsSha256 = true }).Header()),
        ("WWW-Authenticate", challenge.Header()),
    ];

    /// <summary>Answers a request that has the credentials of <paramref name="client"/>.</summary>
    private async ValueTask<bool> AnswerClientAsync(HttpRequest request, ClientIdentity client)
    {
        if (_session is null || client != _basicClient)
        {
            await OpenSessionAsync(client).ConfigureAwait(false);
            _basicClient = client;
        }

        _security?.Dispose();
        _security = null;
        return await AnswerMessageAsync(null, HttpMessage.EnvelopeText(request.Body), []).ConfigureAwait(false);
    }

    /// <summary>Takes the client's next token; false when it was answered, true when the client is authenticated.</summary>
    private async ValueTask<bool> AuthenticateAsync(string scheme, string text, List<(string Name, string Value)> headers)
    {
        // A client may authenticate again on its connection, as Windows' does.
        if (_security is null or { IsComplete: true })
        {
            _security?.Dispose();
            _security = null;
            await CloseSessionAsync().ConfigureAwait(false);
            _scheme = scheme;
        }

        SecurityStep step;
        ClientIdentity client;
        try
        {
            var token = HttpMessage.DecodeBase64(text)
                ?? throw new SecurityContextException(SecurityError.InvalidToken, "the client's token is not base64");
            _security ??= _options.SecurityContextFactory.CreateServer(new ServerSecurityOptions
            {
                Package = scheme == Kerberos ? SecurityPackage.Kerberos : SecurityPackage.Negotiate,
                Accounts = _options.Accounts,
                KerberosKey = _options.KerberosKey,
                NetBiosDomainName = _options.NetBiosDomainName,
                NetBiosComputerName = _options.NetBiosComputerName,
                DnsDomainName = _options.DnsDomainName,
                DnsComputerName = _options.DnsComputerName,
                ChannelBinding = _channelBinding,
                RequireChannelBinding = _options.RequireChannelBinding && _isTls,
            });
            step = await _security.StepAsync(token, _ended.Token).ConfigureAwait(false);
            if (!step.IsComplete)
            {
                await WriteAsync(Unauthorized, [Token(step.Token)]).ConfigureAwait(false);
                return false;
            }

            var name = _security.ClientName;
            if (string.IsNullOrEmpty(name))
            {
                throw new SecurityContextException(SecurityError.LogonDenied, "the client has no name");
            }

            // A ticket proves who the client is, not that it may come in.
            client = _security.PackageName == Kerberos
                ? ClientIdentity.OfPrincipal(name, _options)
                    ?? throw new SecurityContextException(SecurityError.LogonDenied, "the Kerberos client has no account here")
                : ClientIdentity.Of(name, _options.Accounts, AuthenticationMethod.Ntlm, out _);
        }
        catch (Exception e) when (e is SecurityContextException or NotSupportedException)
        {
            _security?.Dispose();
            _security = null;
            _options.OnFailure?.Invoke(e);
            await ChallengeAsync().ConfigureAwait(false);
            return false;
        }

        await OpenSessionAsync(client).ConfigureAwait(false);
        if (!step.Token.IsEmpty)
        {
            headers.Add(Token(step.Token));
        }

        return true;
    }

    private (string Name, string Value) Token(ReadOnlyMemory<byte> token) =>
        ("WWW-Authenticate", $"{_scheme} {Convert.ToBase64String(token.Span)}");

    /// <summary>The client of Basic credentials; null when they are wrong.</summary>
    private ClientIdentity? VerifyBasic(string credentials)
    {
        if (HttpMessage.DecodeBase64(credentials) is not { } decoded)
        {
            return null;
        }

        try
        {
            var colon = decoded.AsSpan().IndexOf((byte)':');
            if (colon < 0)
            {
                return null;
            }

            var name = StrictUtf8.GetString(decoded, 0, colon);
            if (name.StartsWith(".\\", StringComparison.Ordinal))
            {
                // The local computer.
                name = name[2..];
            }

            var client = ClientIdentity.Of(name, _options.Accounts, AuthenticationMethod.Basic, out var account);
            return account is not null && HasPassword(account, decoded.AsSpan(colon + 1)) ? client : null;
        }
        catch (DecoderFallbackException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decoded);
        }
    }

    private static bool HasPassword(NetworkCredential account, ReadOnlySpan<byte> given)
    {
        var password = Encoding.UTF8.GetBytes(account.Password);
        try
        {
            return CryptographicOperations.FixedTimeEquals(password, given);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }

    private async ValueTask<bool> AnswerEncryptedAsync(
        ISecurityContext security,
        byte[] body,
        List<(string Name, string Value)> headers)
    {
        Encrypted part;
        try
        {
            part = Encryption.Decode(body);
        }
        catch (WsManException)
        {
            await WriteAsync("400 Bad Request", headers).ConfigureAwait(false);
            return true;
        }

        var plain = part.Sealed.ToArray();
        try
        {
            security.Unseal(default, plain, default, part.Signature.Span);
        }
        catch (SecurityContextException e)
        {
            // The context is of no more use: the client has to authenticate again.
            security.Dispose();
            _security = null;
            _options.OnFailure?.Invoke(e);
            await CloseSessionAsync().ConfigureAwait(false);
            await ChallengeAsync().ConfigureAwait(false);
            return true;
        }

        var envelope = HttpMessage.EnvelopeText(plain.AsSpan(0, (int)Math.Min(plain.Length, part.PlainLength)));
        return await AnswerMessageAsync(security, envelope, headers).ConfigureAwait(false);
    }

    /// <summary>Answers a message; false when the connection is to be closed.</summary>
    /// <param name="security">What seals the answer; null to send it as it is.</param>
    /// <param name="envelope">The message.</param>
    /// <param name="headers">Those of the answer besides the ones of a message.</param>
    private async ValueTask<bool> AnswerMessageAsync(
        ISecurityContext? security, string envelope, List<(string Name, string Value)> headers)
    {
        // The client has its last answer, then.
        if (_link is { } last)
        {
            _link = null;
            _operations.Forget(last);
        }

        RobustOperation? operation;
        try
        {
            operation = Robust.TakeOperation(envelope, out envelope);
        }
        catch (WsManException e)
        {
            return await WriteEnvelopeAsync(security, Refusal(envelope, "s:Sender", InvalidHeader, e.Message), headers)
                .ConfigureAwait(false);
        }

        if (operation is null || !_options.RobustConnections)
        {
            // One that is repeated may have run before the connection was lost: nothing here can tell.
            var answer = operation is { IsRepeated: true }
                ? Refusal(envelope, "s:MustUnderstand", null, "This server has no robust connections.")
                : WithoutOperation(await WatchedAsync(token => RespondAsync(_session!, envelope, token)).ConfigureAwait(false));
            return await WriteEnvelopeAsync(security, answer, headers).ConfigureAwait(false);
        }

        if (_operations.Begin(_client!, operation) is not { } link)
        {
            return await WriteEnvelopeAsync(
                security,
                Refusal(envelope, "s:Sender", InvalidHeader, "Another request has this OperationID."),
                headers).ConfigureAwait(false);
        }

        _link = link;
        if (!link.IsKnown)
        {
            var session = _session!;
            _operations.EndWith(link.Request, _stop);
            _ = link.Request.RunAsync(session, token => RespondAsync(session, envelope, token));
            return await AnswerOfAsync(link).ConfigureAwait(false) is { } first
                && await WriteEnvelopeAsync(security, Named(first, operation), headers).ConfigureAwait(false);
        }

        _served++;
        if (IsLast)
        {
            headers.Add(("Connection", "close"));
        }

        // At once, for the client to know that the server has its request.
        var (contentType, body) = Seal(security, Robust.Acknowledge(operation, $"uuid:{Guid.NewGuid():D}"));
        headers.Insert(0, ("Content-Type", contentType));
        await WriteAsync(HttpMessage.ChunkedResponse(Ok, headers, body)).ConfigureAwait(false);
        if (await AnswerOfAsync(link).ConfigureAwait(false) is not { } saved)
        {
            return false;
        }

        (_, body) = Seal(security, Named(saved, operation));
        await WriteAsync((byte[])[.. HttpMessage.Chunk(body), .. HttpMessage.Chunk([])]).ConfigureAwait(false);
        return !IsLast;
    }

    /// <summary>
    /// The answer of a request that outlives the connection; null when another connection has it now, or when there is none.
    /// </summary>
    private ValueTask<string?> AnswerOfAsync(RobustLink link) => WatchedAsync(async token =>
    {
        var answer = link.Request.Answer;
        await Task.WhenAny(answer, link.Displaced).WaitAsync(token).ConfigureAwait(false);
        return link.Displaced.IsCompleted ? null : await answer.ConfigureAwait(false);
    });

    /// <summary>Lets the last request go on without the connection.</summary>
    private async ValueTask LoseLinkAsync()
    {
        if (_link is not { } link)
        {
            return;
        }

        _link = null;
        if (!link.IsKnown && link.Request.GiveSession())
        {
            _session = null;
        }

        if (_stop.IsCancellationRequested)
        {
            _operations.Forget(link);
            await Task.WhenAny(link.Request.Answer, link.Displaced).ConfigureAwait(false);
        }
        else
        {
            _operations.Lose(link);
        }
    }

    private const string InvalidHeader = "a:InvalidMessageInformationHeader";

    private static string Refusal(string envelope, string code, string? subcode, string reason) =>
        Inspect.FaultEnvelope(MessageId(envelope), new Fault { Code = code, Subcode = subcode, Reason = reason });

    /// <summary>The operation of an answer that a service got from another server is not the client's.</summary>
    private static string WithoutOperation(string answer)
    {
        if (!answer.Contains("OperationID", StringComparison.Ordinal))
        {
            return answer;
        }

        try
        {
            Robust.TakeOperation(answer, out answer);
        }
        catch (WsManException)
        {
            // Not one that means something: without it too.
        }

        return answer;
    }

    private static string Named(string answer, RobustOperation operation)
    {
        answer = WithoutOperation(answer);
        return Robust.PutOperation(answer, operation with { IsRepeated = false }) ?? answer;
    }

    /// <summary>An envelope as it goes on the connection, with its content type.</summary>
    private (string ContentType, byte[] Body) Seal(ISecurityContext? security, string envelope)
    {
        var data = Encoding.UTF8.GetBytes(envelope);
        if (security is null)
        {
            return (SoapType, data);
        }

        var length = data.Length;
        var signature = security.Seal(default, data, default);
        var protocol = _scheme == Kerberos ? Encryption.Protocol.Kerberos : Encryption.Protocol.Spnego;
        return (Encryption.ContentType(protocol), Encryption.Encode(protocol, length, signature, data));
    }

    private async ValueTask<bool> WriteEnvelopeAsync(
        ISecurityContext? security, string envelope, List<(string Name, string Value)> headers)
    {
        var (contentType, body) = Seal(security, envelope);
        headers.Insert(0, ("Content-Type", contentType));
        return await WriteMessageAsync(Status(envelope), headers, body).ConfigureAwait(false);
    }

    private static string Status(string response) =>
        response.Contains("<s:Fault>", StringComparison.Ordinal) ? "500 Internal Server Error" : Ok;

    /// <summary>What <paramref name="wait"/> gives. Meanwhile, no timeout runs, and the client going away cancels it.</summary>
    private async ValueTask<T> WatchedAsync<T>(Func<CancellationToken, ValueTask<T>> wait)
    {
        var answered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var watch = _reader.WatchAsync(_ended, answered.Task);
        try
        {
            return await wait(_ended.Token).ConfigureAwait(false);
        }
        finally
        {
            answered.TrySetResult();
            await watch.ConfigureAwait(false);
        }
    }

    /// <summary>The service's answer.</summary>
    private async ValueTask<string> RespondAsync(IWinRmSession session, string envelope, CancellationToken cancellationToken)
    {
        try
        {
            return await session.RespondAsync(envelope, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            _options.OnFailure?.Invoke(e);
            return Refusal(envelope, "s:Receiver", "w:InternalError", "The service failed to process the request.");
        }
    }

    private static string MessageId(string envelope)
    {
        try
        {
            return Xml.Parse(envelope).Path("Header", "MessageID")?.Text.Trim() ?? "";
        }
        catch (WsManException)
        {
            return "";
        }
    }

    private async ValueTask OpenSessionAsync(ClientIdentity client)
    {
        await CloseSessionAsync().ConfigureAwait(false);
        _session = _service.OpenSession(client);
        _client = client;
    }

    private async ValueTask CloseSessionAsync()
    {
        _basicClient = null;
        _client = null;
        if (_session is { } session)
        {
            _session = null;
            await session.DisposeAsync().ConfigureAwait(false);
        }
    }

    private ValueTask ChallengeAsync()
    {
        var headers = new List<(string, string)> { ("WWW-Authenticate", Negotiate) };
        if (_options.KerberosKey is not null)
        {
            headers.Add(("WWW-Authenticate", Kerberos));
        }

        if (_isBasicAllowed)
        {
            headers.Add(("WWW-Authenticate", "Basic realm=\"WSMAN\""));
        }

        if (_isDigestAllowed)
        {
            headers.AddRange(DigestHeaders(_digest));
        }

        return WriteAsync(Unauthorized, headers);
    }

    /// <summary>Writes the answer to a message; false when it was the last one.</summary>
    private async ValueTask<bool> WriteMessageAsync(
        string status,
        List<(string Name, string Value)> headers,
        ReadOnlyMemory<byte> body)
    {
        _served++;
        if (IsLast)
        {
            headers.Add(("Connection", "close"));
        }

        await WriteAsync(status, headers, body).ConfigureAwait(false);
        return !IsLast;
    }

    private async ValueTask WriteAsync(
        string status,
        IEnumerable<(string Name, string Value)> headers,
        ReadOnlyMemory<byte> body = default) =>
        await WriteAsync(HttpMessage.Response(status, headers, body.Span)).ConfigureAwait(false);

    private async ValueTask WriteAsync(ReadOnlyMemory<byte> response)
    {
        // In parts, so that the limit is on a client that stops reading, not on one that is slow.
        while (!response.IsEmpty)
        {
            var part = response[..Math.Min(response.Length, WriteSize)];
            response = response[part.Length..];
            await WithinIdleTimeoutAsync(async token =>
            {
                await _stream.WriteAsync(part, token).ConfigureAwait(false);
                if (response.IsEmpty)
                {
                    // A WebSocket or TLS may hold what is written until then.
                    await _stream.FlushAsync(token).ConfigureAwait(false);
                }
            }).ConfigureAwait(false);
        }
    }

    /// <summary>A write that the client must take in time: the connection, and what the session holds, would stay for ever.</summary>
    private async ValueTask WithinIdleTimeoutAsync(Func<CancellationToken, Task> write)
    {
        using var idle = CancellationTokenSource.CreateLinkedTokenSource(_stop);

        // Some streams do not cancel their writes.
        await using var closing = idle.Token.Register(_stream.Dispose).ConfigureAwait(false);
        idle.CancelAfter(_options.IdleTimeout ?? Timeout.InfiniteTimeSpan);
        try
        {
            await write(idle.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (idle.IsCancellationRequested && !_stop.IsCancellationRequested)
        {
            throw new TimeoutException("the client did not read its answer in time", e);
        }
    }
}
