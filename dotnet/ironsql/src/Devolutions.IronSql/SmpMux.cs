using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// Multiple Active Result Sets: the [MC-SMP] sessions of a connection. Nothing runs in the background, so synchronous
/// callers need no other thread: whichever session waits for something reads the connection for all of them.
/// </summary>
internal sealed class SmpMux(Transport transport)
{
    /// <summary>The largest DATA packet to accept: a TDS packet, with room to spare.</summary>
    private const int MaxDataLength = 64 * 1024;

    /// <summary>How long the rest of a packet may take to come when an idle connection is checked.</summary>
    private static readonly TimeSpan CheckTimeout = TimeSpan.FromSeconds(2);

    private readonly object _gate = new();
    private readonly Dictionary<ushort, Endpoint> _endpoints = [];
    private readonly List<SemaphoreSlim> _waiting = [];

    /// <summary>Packets in the order they must be sent, which is that of their sequence numbers.</summary>
    private readonly Queue<byte[]> _outgoing = new();
    private readonly byte[] _header = new byte[SmpHeader.Size];
    private bool _reading;
    private bool _writing;
    private ushort _nextId;
    private int _open;
    private Exception? _error;

    /// <summary>Opens a session. The connection closes with the last one.</summary>
    public async ValueTask<Transport> Open(bool async)
    {
        Endpoint endpoint;
        lock (_gate)
        {
            ThrowIfFailed();
            var id = _nextId;
            while (_endpoints.ContainsKey(id))
            {
                id = unchecked((ushort)(id + 1));
                if (id == _nextId)
                {
                    throw new InvalidOperationException("the connection has too many sessions");
                }
            }

            _nextId = unchecked((ushort)(id + 1));
            endpoint = new Endpoint(SmpSession.Open(id, out var syn));
            _endpoints.Add(id, endpoint);
            _open++;
            Enqueue(syn, default);
        }

        await SendQueued(async).ConfigureAwait(false);
        return new SessionTransport(this, endpoint);
    }

    private static bool HasData(Endpoint endpoint) =>
        endpoint.IsClosed || endpoint.Received.Count != 0 || endpoint.Session.State is SmpState.FinReceived or SmpState.Closed;

    private static bool CanSend(Endpoint endpoint) =>
        endpoint.Session.CanSend || endpoint.Session.State != SmpState.Established;

    /// <summary>
    /// Waits until <paramref name="ready"/>: reads the packets of the connection, unless another session does it already.
    /// </summary>
    private async ValueTask WaitUntil(bool async, Endpoint endpoint, Func<Endpoint, bool> ready)
    {
        while (true)
        {
            SemaphoreSlim? wait = null;
            lock (_gate)
            {
                if (ready(endpoint))
                {
                    return;
                }

                ThrowIfFailed();
                if (_reading)
                {
                    wait = new SemaphoreSlim(0);
                    _waiting.Add(wait);
                }

                _reading = true;
            }

            if (wait is null)
            {
                await ReadPacket(async).ConfigureAwait(false);
            }
            else if (async)
            {
                await wait.WaitAsync().ConfigureAwait(false);
            }
            else
            {
                wait.Wait();
            }
        }
    }

    /// <summary>
    /// Reads a packet and gives it to its session, then wakes those that wait: it may be for them, and one of them has to
    /// read the next one.
    /// </summary>
    private async ValueTask ReadPacket(bool async)
    {
        Exception? error = null;
        SmpHeader header = default;
        byte[] data = [];
        try
        {
            await ReadExactly(async, _header).ConfigureAwait(false);
            header = SmpHeader.Decode(_header);
            var length = (long)header.Length - SmpHeader.Size;
            if (length > MaxDataLength)
            {
                throw new SqlProtocolException($"an SMP packet of {header.Length} bytes");
            }

            data = new byte[length];
            await ReadExactly(async, data).ConfigureAwait(false);
        }
        catch (Exception e)
        {
            error = e;
        }

        lock (_gate)
        {
            _reading = false;
            try
            {
                if (error is null)
                {
                    Dispatch(header, data);
                }
            }
            catch (WireFormatException e)
            {
                error = e;
            }

            Fail(error);
            Wake();
        }
    }

    private void Dispatch(SmpHeader header, byte[] data)
    {
        if (!_endpoints.TryGetValue(header.Session, out var endpoint))
        {
            throw new SqlProtocolException($"an SMP packet for the unknown session {header.Session}");
        }

        if (endpoint.Session.Receive(header) == SmpEvent.Data)
        {
            endpoint.Received.Enqueue(data);
        }

        if (endpoint.Session.State == SmpState.Closed)
        {
            _endpoints.Remove(header.Session);
        }
    }

    /// <summary>Holds the gate.</summary>
    private void Wake()
    {
        foreach (var wait in _waiting)
        {
            wait.Release();
        }

        _waiting.Clear();
    }

    /// <summary>Holds the gate.</summary>
    private void Fail(Exception? error)
    {
        _error ??= error;
        if (_error is not null)
        {
            Wake();
        }
    }

    /// <summary>Holds the gate.</summary>
    private void ThrowIfFailed()
    {
        if (_error is not null)
        {
            throw new IOException(_error.Message, _error);
        }
    }

    /// <summary>Holds the gate.</summary>
    private void Enqueue(SmpHeader header, ReadOnlySpan<byte> data)
    {
        var writer = new WireWriter(SmpHeader.Size + data.Length);
        header.Encode(writer);
        writer.WriteBytes(data);
        _outgoing.Enqueue(writer.ToArray());
    }

    /// <summary>
    /// Sends what is queued, one packet per write, unless somebody is at it: they send it all. The windows of the sessions
    /// bound the queue.
    /// </summary>
    private async ValueTask SendQueued(bool async)
    {
        lock (_gate)
        {
            if (_writing)
            {
                return;
            }

            _writing = true;
        }

        while (true)
        {
            byte[]? packet;
            lock (_gate)
            {
                if (_error is not null || !_outgoing.TryDequeue(out packet))
                {
                    _writing = false;
                    ThrowIfFailed();
                    return;
                }
            }

            try
            {
                await transport.Write(async, packet).ConfigureAwait(false);
            }
            catch (Exception e)
            {
                lock (_gate)
                {
                    _writing = false;
                    Fail(e);
                }

                throw;
            }
        }
    }

    private async ValueTask ReadExactly(bool async, Memory<byte> buffer)
    {
        while (!buffer.IsEmpty)
        {
            var read = await transport.Read(async, buffer).ConfigureAwait(false);
            if (read == 0)
            {
                throw new EndOfStreamException("the server closed the connection");
            }

            buffer = buffer[read..];
        }
    }

    /// <summary>
    /// Whether a session at rest still works. An idle connection may have data here, such as the server's answer to the end
    /// of another session: it is read, up to the end of the connection if there is one.
    /// </summary>
    private bool IsAlive(Endpoint endpoint)
    {
        while (true)
        {
            lock (_gate)
            {
                if (_error is not null || endpoint.Session.State != SmpState.Established || endpoint.Received.Count != 0)
                {
                    return false;
                }

                if (_reading)
                {
                    return true; // Whoever reads finds out.
                }

                _reading = true;
            }

            if (transport.IsAlive())
            {
                lock (_gate)
                {
                    _reading = false;
                    Wake();
                }

                return true;
            }

            using var limit = new Timer(static mux => ((SmpMux)mux!).Abort(), this, CheckTimeout, Timeout.InfiniteTimeSpan);
            ReadPacket(async: false).AsTask().GetAwaiter().GetResult(); // Synchronous: it is complete.
        }
    }

    private void Abort()
    {
        lock (_gate)
        {
            Fail(new IOException("the connection was closed"));
        }

        transport.Abort();
    }

    private async ValueTask Close(bool async, Endpoint endpoint)
    {
        bool last;
        lock (_gate)
        {
            if (endpoint.IsClosed)
            {
                return;
            }

            endpoint.IsClosed = true;
            last = --_open == 0;
            if (!last && _error is null && endpoint.Session.Close() is { } fin)
            {
                Enqueue(fin, default);
            }

            endpoint.Received.Clear();
            if (endpoint.Session.State == SmpState.Closed)
            {
                _endpoints.Remove(endpoint.Session.Id);
            }

            if (last)
            {
                Fail(new IOException("the connection was closed"));
            }

            // One of them may wait for this session, whose server owes it no answer.
            Wake();
        }

        if (last)
        {
            await transport.Close(async).ConfigureAwait(false);
            return;
        }

        try
        {
            await SendQueued(async).ConfigureAwait(false);
        }
        catch (Exception e) when (Client.IsTransportError(e))
        {
            // The other sessions find out.
        }
    }

    private sealed class Endpoint(SmpSession session)
    {
        public SmpSession Session { get; } = session;

        /// <summary>Data packets not read yet.</summary>
        public Queue<byte[]> Received { get; } = new();

        /// <summary>How much of the first was read.</summary>
        public int Offset { get; set; }

        public bool IsClosed { get; set; }
    }

    /// <summary>One session, which carries TDS packets as a connection does.</summary>
    private sealed class SessionTransport(SmpMux mux, Endpoint endpoint) : Transport
    {
        public override bool IsEncrypted => mux.Encrypted;

        public override async ValueTask<int> Read(bool async, Memory<byte> buffer)
        {
            await mux.WaitUntil(async, endpoint, HasData).ConfigureAwait(false);
            int count;
            lock (mux._gate)
            {
                if (!endpoint.Received.TryPeek(out var data))
                {
                    return 0;
                }

                count = Math.Min(buffer.Length, data.Length - endpoint.Offset);
                data.AsMemory(endpoint.Offset, count).CopyTo(buffer);
                endpoint.Offset += count;
                if (endpoint.Offset < data.Length)
                {
                    return count;
                }

                endpoint.Received.Dequeue();
                endpoint.Offset = 0;
                if (endpoint.Session.Consumed() is not { } ack)
                {
                    return count;
                }

                mux.Enqueue(ack, default);
            }

            await mux.SendQueued(async).ConfigureAwait(false);
            return count;
        }

        public override async ValueTask Write(bool async, ReadOnlyMemory<byte> packet)
        {
            while (true)
            {
                await mux.WaitUntil(async, endpoint, CanSend).ConfigureAwait(false);
                lock (mux._gate)
                {
                    mux.ThrowIfFailed();
                    if (endpoint.Session.State != SmpState.Established)
                    {
                        throw new IOException("the server closed the session");
                    }

                    // An ATTENTION may have taken the window meanwhile.
                    if (endpoint.Session.CanSend)
                    {
                        mux.Enqueue(endpoint.Session.Data(packet.Length), packet.Span);
                        break;
                    }
                }
            }

            await mux.SendQueued(async).ConfigureAwait(false);
        }

        public override bool IsAlive() => mux.IsAlive(endpoint);

        /// <summary>A session that is closed has nothing to end: what it was doing fails, and the others go on.</summary>
        public override void Abort()
        {
            lock (mux._gate)
            {
                if (endpoint.IsClosed)
                {
                    return;
                }
            }

            mux.Abort();
        }

        public override ValueTask Close(bool async) => mux.Close(async, endpoint);
    }

    private bool Encrypted => transport.IsEncrypted;
}
