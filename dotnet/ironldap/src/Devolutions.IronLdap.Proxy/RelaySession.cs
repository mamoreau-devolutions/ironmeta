using System.Net.Security;
using System.Runtime.ExceptionServices;
using Devolutions.IronLdap.Connector;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Proxy;

/// <summary>A client whose messages the proxy relays to the server, and the answers back.</summary>
internal sealed class RelaySession : IAsyncDisposable
{
    /// <summary>
    /// How much may wait to be written to a side before the other is read no more. Each side is read while the other is
    /// written to: a server stops reading requests until its responses are taken.
    /// </summary>
    private const int MaxOutgoing = 256 * 1024;

    /// <summary>
    /// How long a side may take nothing of what is left for it once the other has closed its connection.
    /// </summary>
    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(5);

    /// <summary>How long to wait for more of what a side sent before it could not be written to.</summary>
    private static readonly TimeSpan LastReadTimeout = TimeSpan.FromSeconds(1);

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
        // Why one side could not be written to.
        ExceptionDispatchInfo? broken = null;
        while (true)
        {
            List<Task> events = [];
            foreach (var (from, to) in new[] { (_client, _server), (_server, _client) })
            {
                // First: it counts out the write that ended.
                try
                {
                    if (to.StartWriting(_cancellationToken) is { } writing)
                    {
                        events.Add(writing);
                    }
                }
                catch (IOException e) when (broken is null)
                {
                    // What this side sent before still goes to the other, as the server's last answers or why it leaves.
                    broken = ExceptionDispatchInfo.Capture(e);
                    to.Leave();
                }

                // The proxy answers some requests itself: a client that does not read these answers is not read either.
                if (!to.IsGone && to.OutgoingBytes < MaxOutgoing && from.OwnBytes < MaxOutgoing)
                {
                    events.Add(from.Peer.Read(_cancellationToken));
                }
            }

            if (broken is null)
            {
                await Task.WhenAny(events).ConfigureAwait(false);
            }
            else if (!await WaitForTheLastAsync(events).ConfigureAwait(false))
            {
                await CloseAsync(_client.IsGone ? _server : _client).ConfigureAwait(false);
                broken.Throw();
            }

            foreach (var (from, to) in new[] { (_client, _server), (_server, _client) })
            {
                if (to.IsGone || !from.Peer.HasRead)
                {
                    continue;
                }

                ReadOnlyMemory<byte> bytes = default;
                ExceptionDispatchInfo? failure = null;
                try
                {
                    bytes = await from.Peer.TakeAsync().ConfigureAwait(false);
                }
                catch (IOException e)
                {
                    failure = ExceptionDispatchInfo.Capture(e);
                }

                if (bytes.IsEmpty)
                {
                    // What this side sent last still goes to the other.
                    await CloseAsync(to).ConfigureAwait(false);
                    (broken ?? failure)?.Throw();
                    return;
                }

                try
                {
                    if (!await RelayAsync(from, bytes, broken).ConfigureAwait(false))
                    {
                        return;
                    }
                }
                catch (WireFormatException)
                {
                    // What came before still goes where it must.
                    await Task.WhenAll(CloseAsync(_client), CloseAsync(_server)).ConfigureAwait(false);
                    throw;
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _client.DisposeAsync().ConfigureAwait(false);
        await _server.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>Relays what a side sent; false to close the connections.</summary>
    private async ValueTask<bool> RelayAsync(Side from, ReadOnlyMemory<byte> bytes, ExceptionDispatchInfo? broken)
    {
        var outputs = from == _client ? _relay.FromClient(bytes.Span) : _relay.FromServer(bytes.Span);
        foreach (var output in outputs)
        {
            if (from == _client && output is RelayOutput.ToClient { Bytes.Length: var length })
            {
                _client.OwnBytes += length;
            }

            if (output is RelayOutput.StartTls)
            {
                broken?.Throw();
            }

            if (!await RunAsync(output).ConfigureAwait(false))
            {
                return false;
            }
        }

        _relay.ThrowIfFailed();
        return true;
    }

    /// <summary>
    /// Waits for more of what the side that is gone sent before; false when nothing comes, or when the other side takes
    /// nothing.
    /// </summary>
    private async ValueTask<bool> WaitForTheLastAsync(List<Task> events)
    {
        if (events.Count == 0)
        {
            return false;
        }

        var to = _client.IsGone ? _server : _client;
        while (true)
        {
            var before = to.Written;
            var limit = to.OutgoingBytes < MaxOutgoing ? LastReadTimeout : CloseTimeout;
            try
            {
                await Task.WhenAny(events).WaitAsync(limit, _cancellationToken).ConfigureAwait(false);
                return true;
            }
            catch (TimeoutException) when (to.OutgoingBytes >= MaxOutgoing && to.Written != before)
            {
                // It is only slow.
            }
            catch (TimeoutException)
            {
                return false;
            }
        }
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
                await _client.DrainAsync(Options.Upstream.ConnectTimeout, _cancellationToken).ConfigureAwait(false);
                await _server.DrainAsync(Options.Upstream.ConnectTimeout, _cancellationToken).ConfigureAwait(false);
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
                await Task.WhenAll(CloseAsync(_client), CloseAsync(_server)).ConfigureAwait(false);
                return false;
            default:
                return true;
        }
    }

    /// <summary>Sends a side all that waits for it, then the end.</summary>
    private Task CloseAsync(Side side) => side.IsGone ? Task.CompletedTask : side.Peer.CloseAsync(
        () => side.DrainAsync(CloseTimeout, _cancellationToken).AsTask(),
        _cancellationToken);

    /// <summary>One of the two connections, with what waits to be written to it.</summary>
    private sealed class Side(Stream stream) : IAsyncDisposable
    {
        private const int MaxWrite = 16 * 1024;

        private List<byte[]> _outgoing = [];
        private Task? _writing;
        private int _writingBytes;
        private int _waitingBytes;
        private int _ownBytes;

        /// <summary>Counts what was written, to tell a slow peer from one that does not read.</summary>
        private long _written;

        public Peer Peer { get; } = new(stream);

        public long Written => Volatile.Read(ref _written);

        /// <summary>Whether it could not be written to: only what it sent before counts.</summary>
        public bool IsGone { get; private set; }

        public int OutgoingBytes => _writingBytes + _waitingBytes;

        /// <summary>At most how much of <see cref="OutgoingBytes"/> answers this side's own requests.</summary>
        public int OwnBytes
        {
            get => _ownBytes = Math.Min(_ownBytes, OutgoingBytes);
            set => _ownBytes = value;
        }

        /// <summary>Writes nothing more to it.</summary>
        public void Leave()
        {
            IsGone = true;
            (_outgoing, _writing, _writingBytes, _waitingBytes) = ([], null, 0, 0);
        }

        public void Add(byte[] bytes)
        {
            if (IsGone)
            {
                return;
            }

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

        /// <summary>
        /// Writes all that waits. Throws <see cref="TimeoutException"/> when the peer takes nothing for the limit.
        /// </summary>
        public async ValueTask DrainAsync(TimeSpan limit, CancellationToken cancellationToken)
        {
            while (StartWriting(cancellationToken) is { } writing)
            {
                var before = Written;
                try
                {
                    await writing.WaitAsync(limit, cancellationToken).ConfigureAwait(false);
                }
                catch (TimeoutException) when (Written != before)
                {
                }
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
                for (var start = 0; start < bytes.Length; start += MaxWrite)
                {
                    var length = Math.Min(MaxWrite, bytes.Length - start);
                    await Peer.Stream.WriteAsync(bytes.AsMemory(start, length), cancellationToken).ConfigureAwait(false);
                    Interlocked.Add(ref _written, length);
                }
            }

            await Peer.Stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
