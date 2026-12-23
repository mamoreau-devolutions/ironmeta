using System.Threading.Channels;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc;

/// <summary>
/// A call whose request is sent in parts and whose response is read in parts (<see cref="RpcClient.StartCallAsync"/>): send
/// the request's stub data with <see cref="SendAsync"/> (<see cref="Ndr.NdrEncoder.TakeWritten"/> cuts it where NDR allows),
/// end it with <see cref="FinishAsync"/>, then read the response fragment by fragment with <see cref="ReadAsync"/>
/// (<see cref="Ndr.NdrStreamDecoder"/> decodes pipe chunks as they come).
/// </summary>
/// <remarks>
/// The request can be sent while the response is read; otherwise not thread-safe. Disposed before the end of the request, it ends it with what was sent (the server then fails to unmarshal
/// it); disposed before the end of the response, it abandons the call.
/// </remarks>
public sealed class StreamingCall : IAsyncDisposable
{
    private readonly RpcClient _client;
    private readonly RequestStream _request;
    private readonly ushort _opnum;
    private readonly Channel<Received> _answers;

    /// <summary>The write in progress, which a canceled send leaves to the next one.</summary>
    private Task _writing = Task.CompletedTask;
    private bool _isSent;
    private bool _isDone;

    internal StreamingCall(RpcClient client, RequestStream request, ushort opnum, Channel<Received> answers)
    {
        _client = client;
        _request = request;
        _opnum = opnum;
        _answers = answers;
    }

    /// <summary>
    /// Sends more of the request's stub data: the fragments it completes go out before it returns (the last one waits for
    /// <see cref="FinishAsync"/>).
    /// </summary>
    public Task SendAsync(ReadOnlyMemory<byte> stub, CancellationToken cancellationToken = default) =>
        SendAsync(stub, isLast: false, cancellationToken);

    /// <summary>Ends the request with its last stub data.</summary>
    public Task FinishAsync(ReadOnlyMemory<byte> stub = default, CancellationToken cancellationToken = default) =>
        SendAsync(stub, isLast: true, cancellationToken);

    /// <summary>The stub data of the next response fragment, or null after the last one.</summary>
    public async Task<byte[]?> ReadAsync(CancellationToken cancellationToken = default)
    {
        if (_isDone)
        {
            return null;
        }

        Received received;
        try
        {
            received = await _answers.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (ChannelClosedException e)
        {
            _isDone = true;
            throw e.InnerException ?? new RpcException(RpcError.ConnectionClosed, "the connection is closed");
        }

        switch (received)
        {
            case Received.ResponsePart part:
                _isDone = part.IsLast;
                return part.StubData;
            case Received.Fault fault:
                _isDone = true;
                throw RpcException.Fault($"opnum {_opnum}", fault.Status);
            default:
                throw RpcClient.Unexpected(received);
        }
    }

    /// <summary>The rest of the response, whole.</summary>
    public async Task<byte[]> ReadToEndAsync(CancellationToken cancellationToken = default)
    {
        var stub = new WireWriter();
        while (await ReadAsync(cancellationToken).ConfigureAwait(false) is { } part)
        {
            stub.WriteBytes(part);
        }

        return stub.ToArray();
    }

    public ValueTask DisposeAsync()
    {
        if (!_isSent)
        {
            // Not waited for: a server that stopped reading holds up the write in progress.
            _isSent = true;
            _ = EndRequestAsync();
        }

        if (!_isDone)
        {
            // It is told once the request has ended.
            _isDone = true;
            _client.Abandon(_request.CallId);
        }

        return ValueTask.CompletedTask;
    }

    private async Task EndRequestAsync()
    {
        await _writing.ConfigureAwait(false);
        IReadOnlyList<byte[]> rest;
        try
        {
            rest = _client.Fragment(_request, default, isLast: true);
        }
        catch (RpcException)
        {
            // The connection failed.
            rest = [];
        }

        await _client.WriteAsync(rest, release: true).ConfigureAwait(false);
    }

    private async Task SendAsync(ReadOnlyMemory<byte> stub, bool isLast, CancellationToken cancellationToken)
    {
        if (_isSent)
        {
            throw new InvalidOperationException("the request is finished");
        }

        await _writing.WaitAsync(cancellationToken).ConfigureAwait(false);
        var fragments = _client.Fragment(_request, stub.Span, isLast);

        // The turn to send ends with the request.
        _isSent = isLast;
        _writing = _client.WriteAsync(fragments, release: isLast);
        await _writing.WaitAsync(cancellationToken).ConfigureAwait(false);
    }
}
