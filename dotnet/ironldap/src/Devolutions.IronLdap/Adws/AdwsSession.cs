using System.Xml.Linq;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Adws;

/// <summary>An open session of a client with one service.</summary>
internal sealed class AdwsSession : IAsyncDisposable
{
    private readonly Stream _stream;
    private readonly AdwsChannel _channel;
    private readonly byte[] _received = new byte[0x10000];
    private int _isClosed;

    private AdwsSession(Stream stream, AdwsChannel channel) => (_stream, _channel) = (stream, channel);

    public bool IsClosed => Volatile.Read(ref _isClosed) != 0;

    /// <summary>Whether this is an error of the session, not of the caller.</summary>
    public static bool IsLoss(Exception e) =>
        e is IOException or WireFormatException or TimeoutException or ObjectDisposedException or OperationCanceledException;

    /// <summary>Connects and authenticates.</summary>
    public static async Task<AdwsSession> OpenAsync(
        AdwsClientOptions options,
        string address,
        CancellationToken cancellationToken)
    {
        using var timeout = new ConnectTimeout(options.ConnectTimeout, cancellationToken);
        Stream? stream = null;
        try
        {
            var connected = await options.Connector
                .ConnectAsync(options.Host ?? options.ServerName, options.Port, timeout.Token)
                .ConfigureAwait(false);
            stream = connected.Stream;

            // Some streams do not cancel their reads.
            await using var closing = timeout.Token.Register(stream.Dispose).ConfigureAwait(false);
            using var opening = new AdwsClientOpening(
                address, CreateContext(options, connected), options.MaxMessage);
            var received = new byte[0x4000];
            while (true)
            {
                var step = await opening.AdvanceAsync(timeout.Token).ConfigureAwait(false);
                if (step.Channel is not null)
                {
                    var session = new AdwsSession(stream, step.Channel);
                    stream = null;
                    return session;
                }

                if (step.ToSend.Length > 0)
                {
                    await stream.WriteAsync(step.ToSend, timeout.Token).ConfigureAwait(false);
                    await stream.FlushAsync(timeout.Token).ConfigureAwait(false);
                }

                if (step.NeedsMore)
                {
                    int count;
                    try
                    {
                        count = await stream.ReadAsync(received, timeout.Token).ConfigureAwait(false);
                        count = count > 0 ? count : throw Closed();
                    }
                    catch (IOException e)
                        when (opening.IsAuthenticating && !timeout.Token.IsCancellationRequested)
                    {
                        throw new AdwsLogonException(e);
                    }

                    opening.Receive(received.AsSpan(0, count));
                }
            }
        }
        catch (Exception e) when (IsLoss(e) && timeout.Token.IsCancellationRequested)
        {
            throw timeout.HasExpired
                ? new TimeoutException($"no session with {options.ServerName} in time", e)
                : new OperationCanceledException("the connection was given up", e, cancellationToken);
        }
        finally
        {
            if (stream is not null)
            {
                await stream.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>
    /// Sends a request, and gives the answer with its size. A request that fails or is given up closes the session, whose next
    /// answer would be for it.
    /// </summary>
    public async Task<(SoapMessage Response, long Size)> ExchangeAsync(
        SoapMessage request,
        TimeSpan? limit,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var (envelope, size) = await ExchangeAsync(request.ToElement(), limit, cancellationToken).ConfigureAwait(false);
        var isDone = false;
        try
        {
            var response = SoapMessage.FromElement(envelope);
            isDone = response.RelatesTo == request.MessageId;
            return isDone ? (response, size) : throw new WireFormatException("an answer is not for the request");
        }
        finally
        {
            if (!isDone)
            {
                await DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    /// <summary>As the other one, for an envelope: gives the answer as it is.</summary>
    public async Task<(XElement Response, long Size)> ExchangeAsync(
        XElement request,
        TimeSpan? limit,
        CancellationToken cancellationToken)
    {
        using var timeout = new ConnectTimeout(limit ?? Timeout.InfiniteTimeSpan, cancellationToken);
        var isDone = false;
        try
        {
            // Some streams do not cancel their reads.
            await using var closing = timeout.Token.Register(_stream.Dispose).ConfigureAwait(false);
            var bytes = _channel.Message(request);
            await _stream.WriteAsync(bytes, timeout.Token).ConfigureAwait(false);
            await _stream.FlushAsync(timeout.Token).ConfigureAwait(false);
            long size = 0;
            AdwsIncoming incoming;
            while (!_channel.TryRead(out incoming))
            {
                var count = await _stream.ReadAsync(_received, timeout.Token).ConfigureAwait(false);
                _channel.Receive(_received.AsSpan(0, count > 0 ? count : throw Closed()));
                size += count;
            }

            var response = incoming.Record.Type switch
            {
                FramingRecordType.SizedEnvelope => incoming.Message!,
                FramingRecordType.Fault => throw new AdwsSessionException(incoming.Record.Text),
                FramingRecordType.End => throw new LdapConnectionClosedException("the server ended the session"),
                _ => throw new WireFormatException($"unexpected record {incoming.Record.Type}"),
            };
            isDone = true;
            return (response, size);
        }
        catch (Exception e) when (IsLoss(e) && timeout.Token.IsCancellationRequested)
        {
            throw timeout.HasExpired
                ? new TimeoutException("no answer in time", e)
                : new OperationCanceledException("the request was given up", e, cancellationToken);
        }
        finally
        {
            if (!isDone)
            {
                await DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isClosed, 1) == 0)
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
            _channel.Dispose();
        }
    }

    private static ISecurityContext CreateContext(AdwsClientOptions options, ConnectedStream connected)
    {
        var credentials = options.Credentials;
        return (credentials.SecurityContextFactory ?? SspiSecurityContextFactory.Instance).CreateClient(
            new ClientSecurityOptions
            {
                Package = credentials.Package,
                Backend = credentials.Backend,
                Credential = credentials.Credential,
                UseCurrentUser = credentials.UseCurrentUser,
                TargetName = credentials.ServicePrincipalName ?? $"host/{options.ServerName}",
                KdcUrl = credentials.KdcUrl,
                KdcCertificateAuthorities = credentials.KdcCertificateAuthorities,
            }.For(connected));
    }

    private static LdapConnectionClosedException Closed() => new("the server closed the connection");
}
