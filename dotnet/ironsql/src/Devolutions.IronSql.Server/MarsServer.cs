using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>
/// Multiple Active Result Sets: the Session Multiplex Protocol ([MC-SMP]) on the server side. Once the login is
/// complete, every packet is an SMP packet, and each session the client opens has its own request loop. Each TDS packet
/// of a response goes out as one DATA packet, within the window the client grants.
/// </summary>
internal sealed class MarsServer(ServerTransport transport, Action<Exception> onSessionError)
{
    private readonly Dictionary<ushort, Session> _sessions = [];
    private readonly SemaphoreSlim _writeLock = new(1);

    /// <summary>The sessions that are not closed on both sides, or whose request loop runs.</summary>
    internal int SessionCount
    {
        get
        {
            lock (_sessions)
            {
                return _sessions.Count;
            }
        }
    }

    private ServerTransport Transport => transport;

    /// <summary>
    /// Serves the sessions until the client leaves. <paramref name="serve"/> answers the requests of one.
    /// </summary>
    public async Task RunAsync(Func<IPacketStream, CancellationToken, Task> serve, CancellationToken cancellationToken)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        try
        {
            while (await ReadPacketAsync(transport, stop.Token).ConfigureAwait(false) is var (header, data))
            {
                if (header.Kind == SmpKind.Syn)
                {
                    Open(header, serve, stop.Token);
                    continue;
                }

                Session? session;
                lock (_sessions)
                {
                    _sessions.TryGetValue(header.Session, out session);
                }

                if (session is null)
                {
                    throw new SqlProtocolException($"SMP: {header.Kind} for unknown session {header.Session}");
                }

                session.Receive(header, data);
                RemoveIfClosed(session);
            }

            await transport.CloseAsync(stop.Token).ConfigureAwait(false);
        }
        finally
        {
            await stop.CancelAsync().ConfigureAwait(false);
            Task[] tasks;
            lock (_sessions)
            {
                tasks = _sessions.Values.Select(session => session.Task).ToArray();
            }

            await Task.WhenAll(tasks).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Reads an SMP packet; null when the client left between two. A DATA packet carries one TDS packet ([MC-SMP]
    /// 2.2.4): larger ones are refused before anything is allocated.
    /// </summary>
    internal static async ValueTask<(SmpHeader Header, byte[] Data)?> ReadPacketAsync(
        IPacketStream stream,
        CancellationToken cancellationToken)
    {
        var bytes = new byte[SmpHeader.Size];
        if (!await Framing.ReadExactlyAsync(stream, bytes, mayEnd: true, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }

        var header = SmpHeader.Decode(bytes);
        if (header.DataLength > Packet.MaxSize)
        {
            throw new SqlProtocolException($"SMP: a DATA packet of {header.Length} bytes on session {header.Session}");
        }

        var data = new byte[header.DataLength];
        await Framing.ReadExactlyAsync(stream, data, mayEnd: false, cancellationToken).ConfigureAwait(false);
        return (header, data);
    }

    private void Open(
        SmpHeader syn,
        Func<IPacketStream, CancellationToken, Task> serve,
        CancellationToken cancellationToken)
    {
        lock (_sessions)
        {
            if (_sessions.TryGetValue(syn.Session, out var open) && !open.IsClosed)
            {
                throw new SqlProtocolException($"SMP: session {syn.Session} is already open");
            }

            var session = new Session(this, syn);
            _sessions[syn.Session] = session;
            session.Task = Task.Run(() => ServeAsync(session, serve, cancellationToken), CancellationToken.None);
        }
    }

    private async Task ServeAsync(
        Session session,
        Func<IPacketStream, CancellationToken, Task> serve,
        CancellationToken cancellationToken)
    {
        try
        {
            await serve(session, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
        {
            // It ends this session only: if the connection is broken, reading it fails too.
            if (!cancellationToken.IsCancellationRequested)
            {
                onSessionError(exception);
            }
        }

        try
        {
            await session.CloseAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception)
            when (exception is IOException or ObjectDisposedException or OperationCanceledException)
        {
            // The connection is gone.
        }

        RemoveIfClosed(session);
    }

    private void RemoveIfClosed(Session session)
    {
        lock (_sessions)
        {
            // The client may already have opened another session with the same number.
            if (session.IsClosed && _sessions.TryGetValue(session.Id, out var current) && current == session)
            {
                _sessions.Remove(session.Id);
            }
        }
    }

    private sealed class Session(MarsServer owner, SmpHeader syn) : IPacketStream
    {
        private readonly SmpSession _smp = new(syn.Session, lastSent: 0, sendLimit: syn.Window);

        /// <summary>The data not read yet: as many packets as the window lets the client send.</summary>
        private readonly Channel<byte[]> _input = Channel.CreateUnbounded<byte[]>();
        private TaskCompletionSource _windowChanged = NewSignal();
        private ReadOnlyMemory<byte> _data;

        public ushort Id => _smp.Id;

        public Task Task { get; set; } = Task.CompletedTask;

        public bool IsClosed
        {
            get
            {
                lock (_smp)
                {
                    return _smp.State == SmpState.Closed;
                }
            }
        }

        public void Receive(SmpHeader header, byte[] data)
        {
            lock (_smp)
            {
                switch (_smp.Receive(header))
                {
                    case SmpEvent.Data:
                        _input.Writer.TryWrite(data);
                        break;
                    case SmpEvent.Fin:
                        _input.Writer.TryComplete();
                        break;
                }

                _windowChanged.TrySetResult();
                _windowChanged = NewSignal();
            }
        }

        public async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            while (_data.IsEmpty)
            {
                if (!await _input.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    return 0;
                }

                if (_input.Reader.TryRead(out var data))
                {
                    _data = data;
                    await SendAsync(_smp.Consumed, default, cancellationToken).ConfigureAwait(false);
                }
            }

            var length = Math.Min(buffer.Length, _data.Length);
            _data[..length].CopyTo(buffer);
            _data = _data[length..];
            return length;
        }

        public async ValueTask WritePacketAsync(ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            while (true)
            {
                Task changed;
                lock (_smp)
                {
                    if (_smp.State != SmpState.Established)
                    {
                        return; // The client reads nothing more on this session.
                    }

                    if (_smp.CanSend)
                    {
                        break;
                    }

                    changed = _windowChanged.Task;
                }

                await changed.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            await SendAsync(
                () => _smp.CanSend ? _smp.Data(packet.Length) : null,
                packet,
                cancellationToken).ConfigureAwait(false);
        }

        public ValueTask CloseAsync(CancellationToken cancellationToken) =>
            SendAsync(_smp.Close, default, cancellationToken);

        private static TaskCompletionSource NewSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>
        /// Sends a packet, if there is one. Its header is made only when its turn comes: a window that seems to shrink
        /// breaks the protocol.
        /// </summary>
        private async ValueTask SendAsync(
            Func<SmpHeader?> next,
            ReadOnlyMemory<byte> data,
            CancellationToken cancellationToken)
        {
            await owner._writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                SmpHeader? header;
                lock (_smp)
                {
                    header = next();
                }

                if (header is { } value)
                {
                    var writer = new WireWriter(SmpHeader.Size + data.Length);
                    value.Encode(writer);
                    writer.WriteBytes(data.Span);
                    await owner.Transport.WritePacketAsync(writer.WrittenMemory, cancellationToken)
                        .ConfigureAwait(false);
                }
            }
            finally
            {
                owner._writeLock.Release();
            }
        }
    }
}
