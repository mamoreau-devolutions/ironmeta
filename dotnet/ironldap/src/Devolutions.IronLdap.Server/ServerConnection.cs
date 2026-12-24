using System.Diagnostics;
using System.Net.Security;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Server;

/// <summary>One connection of a client: its state, and its requests, one at a time.</summary>
internal sealed partial class ServerConnection : IAsyncDisposable
{
    private readonly LdapServer _server;

    /// <summary>Bytes as received.</summary>
    private readonly ReceiveBuffer _raw = new();

    /// <summary>LDAP messages, once the security layer has unwrapped them.</summary>
    private readonly ReceiveBuffer _plain = new();

    /// <summary>The change notification searches in progress.</summary>
    private readonly List<Watch> _watches = [];

    private Stream? _stream;

    /// <summary>A read in progress, which outlives the sending of change notifications.</summary>
    private Task<int>? _reading;

    private bool _isTls;
    private bool _startTls;

    /// <summary>The certificate the client authenticated with in the TLS handshake.</summary>
    private byte[]? _clientCertificate;

    /// <summary>The DN of the bound user; null when anonymous.</summary>
    private string? _user;

    private SaslLayer? _layer;

    /// <summary>
    /// Whether the client wraps its messages in the layer. Null until its first byte after the bind tells, when the
    /// bind did not: a SASL buffer starts with its length, a message with <c>0x30</c>.
    /// </summary>
    private bool? _isSealed;

    /// <summary>The end of a bind, to apply once its response is sent.</summary>
    private LayerChange? _layerChange;

    /// <summary>A response that <see cref="LdapMessage"/> cannot express: a Sicily challenge.</summary>
    private byte[]? _rawReply;

    public ServerConnection(LdapServer server) => _server = server;

    private LdapServerOptions Options => _server.Options;

    /// <summary>The largest request the client may send now.</summary>
    private int MaxReceive => _user is null ? Options.MaxPreAuthReceiveBuffer : Options.MaxReceiveBuffer;

    /// <summary>Whether TLS or a security layer in use encrypts the connection.</summary>
    /// <summary>The connection is one of Active Directory Web Services, which encrypts every message.</summary>
    internal bool IsAdws { get; init; }

    private bool IsEncrypted => IsAdws || _isTls || (_layer is not null && _isSealed == true);

    private bool MayRead => _user is not null || Options.AllowAnonymousSearch;

    public async Task RunAsync(Stream stream, bool isLdaps, CancellationToken cancellationToken)
    {
        _stream = stream;

        // Some streams do not cancel their reads.
        using var closing = cancellationToken.Register(stream.Dispose);
        try
        {
            if (isLdaps)
            {
                await StartTlsAsync(cancellationToken).ConfigureAwait(false);
            }

            try
            {
                while (await ReceiveAsync(cancellationToken).ConfigureAwait(false) is { } message
                    && message.ProtocolOp is not UnbindRequest)
                {
                    await AnswerAsync(message, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (WireFormatException)
            {
                // The answers to the requests before still get to the client.
                await EndAsync(cancellationToken).ConfigureAwait(false);
                throw;
            }

            await EndAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e)
            when (e is IOException or ObjectDisposedException && cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("the server stopped", e, cancellationToken);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_stream is not null)
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }

        _ = _reading?.ContinueWith(
            reading => reading.Exception,
            CancellationToken.None,
            TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);
        _negotiation?.Acceptor.Dispose();
        _layerChange?.Layer?.Dispose();
        _layer?.Dispose();
    }

    /// <summary>Ends the connection once the client has what was sent.</summary>
    private Task EndAsync(CancellationToken cancellationToken) =>
        LastWrites.CloseAsync(_stream!, _reading, null, cancellationToken);

    /// <summary>
    /// The next message; null when the client closed the connection, or sent something else than a message.
    /// </summary>
    private async ValueTask<LdapMessage?> ReceiveAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            Unwrap();

            // Active Directory drops the connection, without an answer, when the size of a request is over the limit or
            // not readable.
            if (LdapMessage.TryGetLength(_plain.Span, out var length))
            {
                if (length > MaxReceive)
                {
                    throw new LdapFormatException($"a request of {length} bytes");
                }

                if (_plain.Count >= length)
                {
                    try
                    {
                        return LdapMessage.Decode(_plain.Span[..(int)length]);
                    }
                    catch (LdapFormatException e)
                    {
                        var notice = new ExtendedResponse(
                            new LdapResult(ResultCode.ProtocolError, e.Message),
                            ExtendedOids.NoticeOfDisconnection);
                        await SendAsync(new LdapMessage(0, notice).Encode(), cancellationToken).ConfigureAwait(false);
                        return null;
                    }
                    finally
                    {
                        _plain.Consume((int)length);
                    }
                }
            }

            if (!await FillAsync(cancellationToken).ConfigureAwait(false))
            {
                return null;
            }
        }
    }

    /// <summary>
    /// Reads more bytes, sending change notifications meanwhile; false when the client closed the connection.
    /// </summary>
    private async ValueTask<bool> FillAsync(CancellationToken cancellationToken)
    {
        _reading ??= _stream!.ReadAsync(_raw.GetMemory(4096), cancellationToken).AsTask();
        while (_watches.Count > 0 && !_reading.IsCompleted)
        {
            // Before looking: a change right after wakes this again.
            var change = _server.NextChange;
            foreach (var message in Notifications())
            {
                await SendAsync(message.Encode(), cancellationToken).ConfigureAwait(false);
            }

            await Task.WhenAny(_reading, change).ConfigureAwait(false);
        }

        var count = await _reading.ConfigureAwait(false);
        _reading = null;
        _raw.Advance(count);
        return count > 0;
    }

    /// <summary>Moves what was received to <see cref="_plain"/>, out of the security layer when it is in use.</summary>
    private void Unwrap()
    {
        if (_layer is not null && _isSealed is null && !_raw.IsEmpty)
        {
            _isSealed = _raw.Span[0] != 0x30;
        }

        if (_layer is null || _isSealed != true)
        {
            _plain.Append(_raw.Span);
            _raw.Consume(_raw.Count);
            return;
        }

        while (SaslBuffer.TryGetLength(_raw.Span, MaxReceive, out var length) && _raw.Count >= length)
        {
            _plain.Append(_layer.Unwrap(_raw.Span[..length]));
            _raw.Consume(length);
        }
    }

    private async ValueTask AnswerAsync(LdapMessage message, CancellationToken cancellationToken)
    {
        var responses = message.ProtocolOp is BindRequest
            ? await BindAsync(message, cancellationToken).ConfigureAwait(false)
            : Handle(message);
        foreach (var response in responses)
        {
            await SendAsync(response.Encode(), cancellationToken).ConfigureAwait(false);
        }

        if (_rawReply is { } reply)
        {
            _rawReply = null;
            await SendAsync(reply, cancellationToken).ConfigureAwait(false);
        }

        if (_startTls)
        {
            _startTls = false;
            if (!_raw.IsEmpty || !_plain.IsEmpty)
            {
                throw new LdapProtocolException("data after the StartTLS request");
            }

            await StartTlsAsync(cancellationToken).ConfigureAwait(false);
        }

        if (_layerChange is { } change)
        {
            _layerChange = null;
            _layer?.Dispose();
            _layer = change.Layer;

            // A client that asked for a layer sends nothing in clear from here on.
            var isProtected = !_isTls && change is { Layer: not null, IsProtected: true };
            if (isProtected && !_plain.IsEmpty)
            {
                throw new LdapProtocolException("a message in clear after a bind with a security layer");
            }

            _isSealed = isProtected ? true : null;
        }
    }

    private async ValueTask SendAsync(byte[] message, CancellationToken cancellationToken)
    {
        if (_isSealed == true && _layer is not null)
        {
            message = _layer.Wrap(message);
        }

        await _stream!.WriteAsync(message, cancellationToken).ConfigureAwait(false);
        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask StartTlsAsync(CancellationToken cancellationToken)
    {
        SslStream tls = await ServerTls.AcceptAsync(
            _stream!,
            Options.Certificate!,
            Options.ClientCertificateAuthorities,
            cancellationToken).ConfigureAwait(false);
        _stream = tls;
        _isTls = true;
        _clientCertificate = tls.RemoteCertificate?.GetRawCertData();
    }

    /// <summary>The responses to a request other than a bind.</summary>
    internal List<LdapMessage> Handle(LdapMessage message)
    {
        var clock = Stopwatch.StartNew();
        var usn = _server.Access(directory => directory.HighestUsn);
        var responses = Guarded(message, () => Run(message));
        if (message.ProtocolOp is SearchRequest search)
        {
            AddQuota(responses, search, message.Controls);
            AddSearchStatistics(responses, search, message.Controls, clock);
        }

        AddUpdateStatistics(responses, message, usn);
        return responses;
    }

    /// <summary>
    /// The responses of <paramref name="run"/>, or the one that reports its failure. First refuses what no operation
    /// may do.
    /// </summary>
    private List<LdapMessage> Guarded(LdapMessage message, Func<List<LdapMessage>> run)
    {
        try
        {
            CheckRequest(message);
            return run();
        }
        catch (LdapResultException e)
        {
            return Refuse(message, e.Result, e.Controls);
        }
        catch (LdapFormatException e)
        {
            // The value of a control or of an extended request.
            return Refuse(message, new LdapResult(ResultCode.ProtocolError, e.Message), []);
        }
    }

    private void CheckRequest(LdapMessage message)
    {
        // Expired dynamic objects go before each operation.
        _server.Access(directory =>
        {
            if (directory.HasExpired())
            {
                directory.RemoveExpired();
            }
        });

        // Active Directory reads them in order, and refuses one that it knows and has read already.
        var read = new HashSet<string>();
        foreach (var control in message.Controls)
        {
            if (!SupportedControls.Contains(control.ControlType))
            {
                if (control.Criticality)
                {
                    throw Failure(
                        ResultCode.UnavailableCriticalExtension,
                        $"unsupported critical control {control.ControlType}");
                }
            }
            else if (!read.Add(control.ControlType))
            {
                throw Failure(ResultCode.ProtocolError, $"control {control.ControlType} is there twice");
            }
        }

        // RFC 3296: an operation on a referral object or below one goes to the server its URLs name, unless the client
        // manages referral objects as entries.
        if (!message.Controls.Any(c => c.Is<ManageDsaIt>())
            && Target(message.ProtocolOp) is { } target
            && _server.Access(directory => Referrals.Find(directory, target)) is { } referral)
        {
            throw new LdapResultException("operation", referral);
        }

        // RFC 3296 section 5.6.2: nor can this server move an entry to another one.
        if (!message.Controls.Any(c => c.Is<ManageDsaIt>())
            && message.ProtocolOp is ModifyDnRequest { NewSuperior: { } superior }
            && _server.Access(directory => Referrals.Find(directory, superior)) is not null)
        {
            throw Failure(ResultCode.AffectsMultipleDsas, "the new superior is held by another server");
        }

        if (message.ProtocolOp is AddRequest or ModifyRequest
            && message.Controls.Find<VerifyName>() is { } verify
            && !Options.GlobalCatalogs.Contains(verify.ServerName, StringComparer.OrdinalIgnoreCase))
        {
            throw Failure(ResultCode.Unavailable, $"global catalog {verify.ServerName} unavailable");
        }
    }

    private static string? Target(ProtocolOp operation) => operation switch
    {
        SearchRequest search => search.BaseObject,
        AddRequest add => add.Entry,
        DelRequest delete => delete.Entry,
        ModifyRequest modify => modify.Object,
        ModifyDnRequest modifyDn => modifyDn.Entry,
        CompareRequest compare => compare.Entry,
        _ => null,
    };

    /// <summary>The response that carries a result, if the request has one.</summary>
    private static List<LdapMessage> Refuse(LdapMessage message, LdapResult result, IReadOnlyList<Control> controls)
    {
        ProtocolOp? response = message.ProtocolOp switch
        {
            BindRequest => new BindResponse(result),
            SearchRequest => new SearchResultDone(result),
            ModifyRequest => new ModifyResponse(result),
            AddRequest => new AddResponse(result),
            DelRequest => new DelResponse(result),
            ModifyDnRequest => new ModifyDnResponse(result),
            CompareRequest => new CompareResponse(result),
            ExtendedRequest request => new ExtendedResponse(
                result,
                SupportedExtensions.Contains(request.RequestName) ? request.RequestName : null),
            _ => null,
        };
        return response is null ? [] : [new LdapMessage(message.MessageId, response, controls)];
    }

    private static LdapResultException Failure(ResultCode code, string message = "") =>
        new("operation", new LdapResult(code, message));

    private static LdapResultException NotBound() => Failure(ResultCode.InsufficientAccessRights, "bind first");

    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);

    /// <summary>The security layer after a bind; null for none.</summary>
    private readonly record struct LayerChange(SaslLayer? Layer, bool IsProtected);

    /// <summary>
    /// A change notification search: what changes after <see cref="Seen"/> under <see cref="Base"/> goes to the client.
    /// </summary>
    private sealed record Watch(int MessageId, SearchRequest Request, string Base)
    {
        public ulong Seen { get; set; }
    }
}
