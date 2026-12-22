using System.Net.Security;
using Devolutions.IronLdap.Connector;

namespace Devolutions.IronLdap.Proxy;

/// <summary>A client whose messages the proxy relays to the server, and the answers back.</summary>
internal sealed class RelaySession : IAsyncDisposable
{
    /// <summary>
    /// How much may wait to be written to a side before the other is read no more. Each side is read while the other is
    /// written to: a server stops reading requests until its responses are taken.
    /// </summary>
    private const int MaxOutgoing = 256 * 1024;

    private readonly LdapProxy _proxy;
    private readonly Relay _relay;
    private readonly Side _client;
    private readonly Side _server;
    private readonly CancellationToken _cancellationToken;

    public RelaySession(
        LdapProxy proxy,
        IMessageFilter filter,
        Stream client,
        Transport server,
        CancellationToken cancellationToken)
    {
        _proxy = proxy;
        _client = new Side(client);
        _server = new Side(server.Stream);
        _cancellationToken = cancellationToken;
        _relay = new Relay(filter, new RelayOptions
        {
            StartTls = Options.Certificate is null || Options.ClientTransportIsTls || client is SslStream
                ? StartTlsMode.Deny
                : server.IsTls ? StartTlsMode.Local : StartTlsMode.Forward,
            AllowSaslLayer = Options.AllowSaslLayer,
            MaxMessageLength = Options.MaxMessageLength,
        });
    }

    private LdapProxyOptions Options => _proxy.Options;

    public async Task RunAsync()
    {
        while (true)
        {
            List<Task> events = [];
            foreach (var (from, to) in new[] { (_client, _server), (_server, _client) })
            {
                // First: it counts out the write that ended.
                if (to.StartWriting(_cancellationToken) is { } writing)
                {
                    events.Add(writing);
                }

                if (to.OutgoingBytes < MaxOutgoing)
                {
                    events.Add(from.Peer.Read(_cancellationToken));
                }
            }

            await Task.WhenAny(events).ConfigureAwait(false);
            foreach (var from in new[] { _client, _server })
            {
                if (!from.Peer.HasRead)
                {
                    continue;
                }

                var bytes = await from.Peer.TakeAsync().ConfigureAwait(false);
                if (bytes.IsEmpty)
                {
                    // What this side sent last still goes to the other.
                    await (from == _client ? _server : _client).DrainAsync(_cancellationToken).ConfigureAwait(false);
                    return;
                }

                var outputs = from == _client ? _relay.FromClient(bytes.Span) : _relay.FromServer(bytes.Span);
                foreach (var output in outputs)
                {
                    if (!await RunAsync(output).ConfigureAwait(false))
                    {
                        return;
                    }
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _client.DisposeAsync().ConfigureAwait(false);
        await _server.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Does what the relay says; false to close the connections.</summary>
    private async ValueTask<bool> RunAsync(RelayOutput output)
    {
        switch (output)
        {
            case RelayOutput.ToServer { Bytes: var bytes }:
                _server.Add(bytes);
                return true;
            case RelayOutput.ToClient { Bytes: var bytes }:
                _client.Add(bytes);
                return true;
            case RelayOutput.StartTls { Upstream: var isUpstream }:
                await _client.DrainAsync(_cancellationToken).ConfigureAwait(false);
                await _server.DrainAsync(_cancellationToken).ConfigureAwait(false);
                if (isUpstream)
                {
                    using var timeout = new ConnectTimeout(Options.Upstream.ConnectTimeout, _cancellationToken);
                    await _server.Peer.SecureAsync(stream => Tls.ConnectAsync(
                        stream,
                        Options.Upstream.ServerName,
                        Options.Upstream.TlsOptions,
                        timeout).AsTask()).ConfigureAwait(false);
                }

                await _client.Peer.SecureAsync(stream => _proxy.AcceptTlsAsync(stream, _cancellationToken))
                    .ConfigureAwait(false);
                _relay.TlsStarted();
                return true;
            case RelayOutput.Close:
                await _client.DrainAsync(_cancellationToken).ConfigureAwait(false);
                return false;
            default:
                return true;
        }
    }

    /// <summary>One of the two connections, with what waits to be written to it.</summary>
    private sealed class Side(Stream stream) : IAsyncDisposable
    {
        private List<byte[]> _outgoing = [];
        private Task? _writing;
        private int _writingBytes;
        private int _waitingBytes;

        public Peer Peer { get; } = new(stream);

        public int OutgoingBytes => _writingBytes + _waitingBytes;

        public void Add(byte[] bytes)
        {
            _outgoing.Add(bytes);
            _waitingBytes += bytes.Length;
        }

        /// <summary>
        /// Writes what waits, unless a write is in progress; returns the write in progress, or null. Throws if the last
        /// one failed.
        /// </summary>
        public Task? StartWriting(CancellationToken cancellationToken)
        {
            if (_writing is { IsCompleted: true })
            {
                _writing.GetAwaiter().GetResult();
                _writing = null;
                _writingBytes = 0;
            }

            if (_writing is null && _outgoing.Count > 0)
            {
                var batch = _outgoing;
                (_outgoing, _writingBytes, _waitingBytes) = ([], _waitingBytes, 0);
                _writing = WriteAsync(batch, cancellationToken);
            }

            return _writing;
        }

        public async ValueTask DrainAsync(CancellationToken cancellationToken)
        {
            while (StartWriting(cancellationToken) is { } writing)
            {
                await writing.ConfigureAwait(false);
            }
        }

        public async ValueTask DisposeAsync()
        {
            await Peer.DisposeAsync().ConfigureAwait(false);
            _writing.Forget();
        }

        private async Task WriteAsync(List<byte[]> batch, CancellationToken cancellationToken)
        {
            foreach (var bytes in batch)
            {
                await Peer.Stream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            }

            await Peer.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
