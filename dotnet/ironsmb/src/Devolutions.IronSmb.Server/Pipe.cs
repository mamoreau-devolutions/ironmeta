using System.Runtime.InteropServices;
using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Rpc;

namespace Devolutions.IronSmb.Server;

/// <summary>
/// The server side of an open named pipe, in message mode: what the client writes goes to <see cref="Write"/>, and its
/// reads return the messages of <see cref="NextMessage"/>, in parts when a read is too small.
/// </summary>
/// <remarks>
/// <para>
/// A READ or <c>FSCTL_PIPE_TRANSCEIVE</c> that finds no message waits for one. A handler whose messages come later
/// calls what <see cref="SetWaker"/> gave it, for the requests that wait to be answered; <see cref="AsyncPipe"/> does
/// all of this. The server calls a handler from one thread at a time and must not wait in it. It disposes of it when
/// the pipe is closed.
/// </para>
/// </remarks>
public interface IPipeHandler : IDisposable
{
    /// <summary>
    /// Takes what the client wrote: one WRITE, or the input of <c>FSCTL_PIPE_TRANSCEIVE</c>.
    /// </summary>
    void Write(ReadOnlySpan<byte> data);

    /// <summary>The next message for the client; null when none is ready.</summary>
    byte[]? NextMessage();

    /// <summary>
    /// Called once, when the pipe is opened: <paramref name="wake"/> makes the server look for messages again. It may
    /// be called from any thread.
    /// </summary>
    void SetWaker(Action wake)
    {
    }

    void IDisposable.Dispose()
    {
    }
}

/// <summary>Pipes that a task serves.</summary>
public static class AsyncPipe
{
    /// <summary>
    /// A pipe for <see cref="SmbServerOptions.Pipes"/>: each open runs <paramref name="serve"/>, which answers whenever
    /// it likes, for example after a round trip to another server. When the client closes the pipe,
    /// <see cref="PipeEnd.Incoming"/> ends and the token is cancelled.
    /// </summary>
    public static Func<IPipeHandler> Create(Func<PipeEnd, CancellationToken, Task> serve)
    {
        ArgumentNullException.ThrowIfNull(serve);
        return () =>
        {
            var pipe = new ChannelPipe();
            pipe.Run(serve);
            return pipe;
        };
    }

    private sealed class ChannelPipe : IPipeHandler
    {
        private readonly Channel<byte[]> _incoming = Channel.CreateUnbounded<byte[]>();
        private readonly Channel<byte[]> _outgoing = Channel.CreateUnbounded<byte[]>();
        private readonly CancellationTokenSource _closed = new();
        private volatile Action? _wake;

        public void Run(Func<PipeEnd, CancellationToken, Task> serve) =>
            _ = Task.Run(() => serve(new PipeEnd(_incoming.Reader, Send), _closed.Token));

        // A task that ended answers nothing more: the client's reads keep waiting, as on a silent pipe.
        public void Write(ReadOnlySpan<byte> data) => _incoming.Writer.TryWrite(data.ToArray());

        public byte[]? NextMessage() => _outgoing.Reader.TryRead(out var message) ? message : null;

        public void SetWaker(Action wake)
        {
            _wake = wake;

            // For the messages sent before.
            wake();
        }

        public void Dispose()
        {
            _incoming.Writer.TryComplete();
            _outgoing.Writer.TryComplete();
            _ = _closed.CancelAsync();
        }

        private bool Send(byte[] message)
        {
            if (!_outgoing.Writer.TryWrite(message))
            {
                return false;
            }

            _wake?.Invoke();
            return true;
        }
    }
}

/// <summary>The task side of an <see cref="AsyncPipe"/>.</summary>
public sealed class PipeEnd
{
    private readonly Func<byte[], bool> _send;

    internal PipeEnd(ChannelReader<byte[]> incoming, Func<byte[], bool> send)
    {
        Incoming = incoming;
        _send = send;
    }

    /// <summary>
    /// Each WRITE, or input of <c>FSCTL_PIPE_TRANSCEIVE</c>, of the client; it ends when the client closes the pipe.
    /// </summary>
    public ChannelReader<byte[]> Incoming { get; }

    /// <summary>
    /// Queues a message for the client's next READ or transceive, answering one that waits; <see langword="false"/>
    /// once the pipe is closed.
    /// </summary>
    public bool Send(byte[] message) => _send(message);
}

/// <summary>A pipe that answers each write with the same bytes, as one message.</summary>
public sealed class EchoPipe : IPipeHandler
{
    private readonly Queue<byte[]> _messages = [];

    public void Write(ReadOnlySpan<byte> data) => _messages.Enqueue(data.ToArray());

    public byte[]? NextMessage() => _messages.TryDequeue(out var message) ? message : null;
}

/// <summary>An open pipe: its handler, and the rest of a message read in parts.</summary>
internal sealed class OpenPipe(IPipeHandler handler) : IDisposable
{
    /// <summary>
    /// What a client may write without reading a message: the handler keeps it, or its answers.
    /// </summary>
    private const int MaxUnread = 16 << 20;

    private ReadOnlyMemory<byte>? _current;

    /// <summary>The bytes written since the client last read a message, or found none.</summary>
    private int _unread;

    /// <summary><paramref name="name"/> without <c>\PIPE\</c> before it.</summary>
    public static string BareName(string name)
    {
        const string Prefix = @"PIPE\";
        name = name.TrimStart('\\');
        return name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ? name[Prefix.Length..] : name;
    }

    /// <exception cref="StatusException">The client only writes.</exception>
    public void Write(ReadOnlySpan<byte> data)
    {
        if (data.Length > MaxUnread - _unread)
        {
            throw new StatusException(NtStatus.InsufficientResources);
        }

        _unread += data.Length;
        handler.Write(data);
    }

    /// <summary>
    /// Reads up to <paramref name="max"/> bytes of the next message, and whether it has more
    /// (<c>STATUS_BUFFER_OVERFLOW</c>); null when there is none.
    /// </summary>
    public (ReadOnlyMemory<byte> Data, bool More)? Read(uint max)
    {
        if (_current is null)
        {
            _unread = 0;
            if (handler.NextMessage() is { } next)
            {
                _current = next;
            }
        }

        if (_current is not { } message)
        {
            return null;
        }

        if ((uint)message.Length <= max)
        {
            _current = null;
            return (message, false);
        }

        _current = message[(int)max..];
        return (message[..(int)max], true);
    }

    public void Dispose() => handler.Dispose();
}

/// <summary>
/// An open <c>srvsvc</c> pipe: DCE/RPC with the one call clients use to list shares, <c>NetrShareEnum</c> ([MS-SRVS]
/// 3.1.4.8), at information level 1. Each PDU it writes is a message.
/// </summary>
internal sealed class SrvsvcPipe(IReadOnlyList<ShareInfo1> shares) : IPipeHandler
{
    /// <summary>
    /// The largest stub of a fragmented request: a client may not make the server keep more.
    /// </summary>
    internal const int MaxRequest = 1024 * 1024;

    private const uint ErrorInvalidLevel = 124;
    private const ushort ProviderRejection = 2;
    private const ushort AbstractSyntaxNotSupported = 1;
    private const ushort TransferSyntaxesNotSupported = 2;

    private byte[] _input = [];
    private readonly Queue<byte[]> _output = [];
    private readonly HashSet<ushort> _boundContexts = [];

    // The stub of a request that comes in fragments.
    private readonly List<byte> _request = [];
    private ushort _maxTransmit = RpcPdu.MaxFragment;

    internal int RequestLength => _request.Count;

    public byte[]? NextMessage() => _output.TryDequeue(out var message) ? message : null;

    public void Write(ReadOnlySpan<byte> data)
    {
        ReadOnlySpan<byte> rest = [.. _input, .. data];
        _input = [];
        while (RpcPdu.FrameLength(rest) is { } length && rest.Length >= length)
        {
            if (length < RpcPdu.HeaderSize)
            {
                // Where the next PDU begins is unknown.
                Reply(new RpcFault(0, RpcPdu.ProtocolError));
                return;
            }

            var frame = rest[..length];
            rest = rest[length..];
            RpcPdu pdu;
            try
            {
                pdu = RpcPdu.Decode(frame);
            }
            catch (WireFormatException)
            {
                Reply(new RpcFault(0, RpcPdu.ProtocolError));
                continue;
            }

            Handle(pdu);
        }

        _input = rest.ToArray();
    }

    private void Reply(RpcPdu pdu) => _output.Enqueue(pdu.Encode());

    private void Handle(RpcPdu pdu)
    {
        switch (pdu)
        {
            case RpcBind bind:
                _maxTransmit = Math.Clamp(bind.MaxReceiveFragment, (ushort)256, RpcPdu.MaxFragment);
                _boundContexts.Clear();
                Reply(new RpcBindAck(bind.CallId, [.. bind.Contexts.Select(Accept)])
                {
                    MaxTransmitFragment = _maxTransmit,
                    AssociationGroupId = 0x53F0,
                    SecondaryAddress = @"\PIPE\srvsvc",
                });
                break;
            case RpcRequest request:
                Handle(request);
                break;
            default:
                Reply(new RpcFault(pdu.CallId, RpcPdu.ProtocolError));
                break;
        }
    }

    private PresentationResult Accept(PresentationContext context)
    {
        if (context.AbstractSyntax != SyntaxId.Srvsvc)
        {
            return new PresentationResult(ProviderRejection, AbstractSyntaxNotSupported, default);
        }

        if (!context.TransferSyntaxes.Contains(SyntaxId.Ndr))
        {
            return new PresentationResult(ProviderRejection, TransferSyntaxesNotSupported, default);
        }

        _boundContexts.Add(context.Id);
        return new PresentationResult(0, 0, SyntaxId.Ndr);
    }

    private void Handle(RpcRequest request)
    {
        if (!_boundContexts.Contains(request.ContextId))
        {
            Reply(new RpcFault(request.CallId, RpcPdu.ProtocolError));
            return;
        }

        if (request.First)
        {
            _request.Clear();
        }

        if (_request.Count + request.Stub.Length > MaxRequest)
        {
            _request.Clear();
            _request.TrimExcess();
            Reply(new RpcFault(request.CallId, RpcPdu.ProtocolError));
            return;
        }

        _request.AddRange(request.Stub.Span);
        if (!request.Last)
        {
            return;
        }

        var stub = _request.ToArray();
        _request.Clear();
        if (request.Opnum != NetShareEnumRequest.Opnum)
        {
            Reply(new RpcFault(request.CallId, RpcPdu.OperationRangeError));
            return;
        }

        var response = EnumerateShares(stub).Encode();
        foreach (var fragment in RpcResponse.Fragments(request.CallId, request.ContextId, response, _maxTransmit))
        {
            Reply(fragment);
        }
    }

    private NetShareEnumResponse EnumerateShares(byte[] stub)
    {
        try
        {
            if (NetShareEnumRequest.Decode(stub).Level == 1)
            {
                return new NetShareEnumResponse
                {
                    Shares = shares,
                    TotalEntries = (uint)shares.Count,
                    ResumeHandle = 0,
                };
            }
        }
        catch (WireFormatException)
        {
        }

        return new NetShareEnumResponse { Status = ErrorInvalidLevel };
    }
}
