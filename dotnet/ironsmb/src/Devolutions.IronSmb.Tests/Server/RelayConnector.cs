using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>Opens connections whose frames the test sees on their way, and may change.</summary>
internal sealed class RelayConnector : IStreamConnector
{
    private volatile Func<byte[], byte[]>? _onResponse;

    /// <summary>
    /// Gets each frame of the client, and returns whether the connection goes on: otherwise it ends there, and the
    /// frame, or its end, is lost with it.
    /// </summary>
    public Func<byte[], bool>? OnRequest { get; init; }

    /// <summary>Gets the first frame of the client, and returns what the server gets.</summary>
    public Func<byte[], byte[]>? OnFirstRequest { get; init; }

    /// <summary>Gets each frame of the server, and returns what the client gets.</summary>
    public Func<byte[], byte[]>? OnResponse
    {
        get => _onResponse;
        set => _onResponse = value;
    }

    public async ValueTask<ConnectedStream> ConnectAsync(
        string host, int port, CancellationToken cancellationToken = default)
    {
        var connected = await SmbTcpConnector.Instance.ConnectAsync(host, port, cancellationToken);
        return new ConnectedStream(new RelayStream(this, connected.Stream));
    }

    private sealed class RelayStream(RelayConnector relay, Stream inner) : TestStream
    {
        private readonly List<byte> _written = [];
        private ReadOnlyMemory<byte> _received;
        private bool _begun = relay.OnFirstRequest is null;

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_received.IsEmpty)
            {
                if (await SmbTransport.ReadFrameAsync(inner, cancellationToken) is not { } frame)
                {
                    return 0;
                }

                _received = Framing.TransportFrame(relay.OnResponse?.Invoke(frame) ?? frame);
            }

            var length = Math.Min(buffer.Length, _received.Length);
            _received[..length].CopyTo(buffer);
            _received = _received[length..];
            return length;
        }

        public override ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_begun && relay.OnFirstRequest is { } onFirstRequest)
            {
                _begun = true;
                buffer = Framing.TransportFrame(onFirstRequest(buffer[Framing.TransportHeaderSize..].ToArray()));
            }

            if (relay.OnRequest is { } onRequest)
            {
                _written.AddRange(buffer.Span);
                while (_written.Count >= Framing.TransportHeaderSize)
                {
                    var header = _written.GetRange(0, Framing.TransportHeaderSize).ToArray();
                    var length = Framing.TransportHeaderSize + BinaryPrimitives.ReadInt32BigEndian(header);
                    if (_written.Count < length)
                    {
                        break;
                    }

                    if (!onRequest(_written.GetRange(header.Length, length - header.Length).ToArray()))
                    {
                        inner.Dispose();
                        throw new IOException("the connection was cut");
                    }

                    _written.RemoveRange(0, length);
                }
            }

            return inner.WriteAsync(buffer, cancellationToken);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        protected override void Dispose(bool disposing)
        {
            inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
