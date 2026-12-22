using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu.Rpc;

namespace Devolutions.IronSmb;

/// <summary>A bound RPC interface on an open named pipe, for what the client calls itself (srvsvc).</summary>
internal sealed class PipeRpc
{
    /// <summary>The most a reply may add up to: a share list is far smaller.</summary>
    private const int MaxReply = 64 * 1024 * 1024;

    private readonly SmbFile _pipe;
    private uint _nextCallId = 1;
    private ushort _maxReceive = RpcPdu.MaxFragment;
    private ushort _maxTransmit = RpcPdu.MaxFragment;

    private PipeRpc(SmbFile pipe) => _pipe = pipe;

    /// <summary>Binds <paramref name="syntax"/> with the NDR transfer syntax.</summary>
    public static async Task<PipeRpc> BindAsync(SmbFile pipe, SyntaxId syntax, CancellationToken cancellationToken)
    {
        var rpc = new PipeRpc(pipe);
        var bind = new RpcBind(rpc._nextCallId++, [new PresentationContext(0, syntax, [SyntaxId.Ndr])]);
        var replies = await rpc.ExchangeAsync(bind, cancellationToken).ConfigureAwait(false);
        switch (replies[0])
        {
            case RpcBindAck ack:
                if (ack.Results.Count == 0 || ack.Results[0].Result != 0)
                {
                    throw new SmbRpcException("RPC bind", ack.Results.Count == 0 ? 0u : ack.Results[0].Reason);
                }

                // The server's receive size limits what we send, and the other way around.
                rpc._maxTransmit = Math.Clamp(ack.MaxReceiveFragment, (ushort)64, RpcPdu.MaxFragment);
                rpc._maxReceive = Math.Clamp(ack.MaxTransmitFragment, (ushort)64, RpcPdu.MaxFragment);
                return rpc;
            case RpcBindNak nak:
                throw new SmbRpcException("RPC bind", nak.Reason);
            default:
                throw new SmbProtocolException("unexpected answer to an RPC bind");
        }
    }

    /// <summary>
    /// Calls <paramref name="opnum"/> with an NDR <paramref name="stub"/>; returns the response stub.
    /// </summary>
    public async Task<byte[]> CallAsync(
        string operation, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        // Request header (16) and fields (8).
        if (stub.Length + 24 > _maxTransmit)
        {
            throw new ArgumentException($"the {operation} request is too large");
        }

        var callId = _nextCallId++;
        var output = new WireWriter();
        var request = new RpcRequest(callId, 0, opnum, stub);
        foreach (var reply in await ExchangeAsync(request, cancellationToken).ConfigureAwait(false))
        {
            switch (reply)
            {
                case RpcResponse response when response.CallId == callId:
                    output.WriteBytes(response.Stub.Span);
                    break;
                case RpcFault fault:
                    throw new SmbRpcException(operation, fault.Status);
                default:
                    throw new SmbProtocolException($"unexpected PDU in the {operation} response");
            }
        }

        return output.ToArray();
    }

    /// <summary>
    /// Writes a PDU and reads PDUs until one carries the last fragment of the reply. Requests on a pipe have no
    /// timeout: the exchange gets that of the connection.
    /// </summary>
    private async Task<List<RpcPdu>> ExchangeAsync(RpcPdu pdu, CancellationToken cancellationToken)
    {
        if (_pipe.Tree.Session.Client.RequestTimeout is not { } timeout)
        {
            return await ExchangeCoreAsync(pdu, cancellationToken).ConfigureAwait(false);
        }

        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        limit.CancelAfter(timeout);
        try
        {
            return await ExchangeCoreAsync(pdu, limit.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException("the server did not answer an RPC request in time");
        }
    }

    private async Task<List<RpcPdu>> ExchangeCoreAsync(RpcPdu pdu, CancellationToken cancellationToken)
    {
        var first = await _pipe.TransceiveAsync(pdu.Encode(), _maxReceive, cancellationToken).ConfigureAwait(false);
        var buffer = first.ToArray();
        var replies = new List<RpcPdu>();
        var total = 0;
        while (true)
        {
            while (RpcPdu.FrameLength(buffer) is { } length && buffer.Length >= length)
            {
                if (length < RpcPdu.HeaderSize)
                {
                    throw new SmbProtocolException("RPC fragment shorter than its header");
                }

                var reply = RpcPdu.Decode(buffer.AsSpan(0, length));
                buffer = buffer[length..];
                replies.Add(reply);
                if (reply is not RpcResponse { Last: false })
                {
                    return replies;
                }

                total += length;
                if (total > MaxReply)
                {
                    throw new SmbProtocolException("the RPC reply is too large");
                }
            }

            var more = await _pipe.ReadBlockAsync(0, _maxReceive, cancellationToken).ConfigureAwait(false);
            if (more.IsEmpty)
            {
                throw new SmbProtocolException("the pipe ended in the middle of an RPC reply");
            }

            buffer = [.. buffer, .. more.Span];
        }
    }
}
