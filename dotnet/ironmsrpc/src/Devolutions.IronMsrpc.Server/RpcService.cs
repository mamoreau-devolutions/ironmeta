using System.Threading.Channels;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>What a service knows of the call it serves.</summary>
public sealed record RpcCall
{
    public required SyntaxId Interface { get; init; }

    public required ushort Opnum { get; init; }

    public uint CallId { get; init; }

    /// <summary>The number of the presentation context.</summary>
    public ushort ContextId { get; init; }

    /// <summary>The transfer syntax of the stubs.</summary>
    public required NdrSyntax Syntax { get; init; }

    public Guid? Object { get; init; }

    /// <summary>The authenticated client, as it named itself (<c>DOMAIN\user</c>); null without authentication.</summary>
    public string? Client { get; init; }

    /// <summary>How the client authenticated; null without authentication.</summary>
    public AuthType? AuthType { get; init; }

    public AuthLevel AuthLevel { get; init; }

    /// <summary>
    /// Whether the request carried a verification trailer (MS-RPCE 2.2.2.13), which matched the bind and the request. Not
    /// known for a streaming call, whose request ends later.
    /// </summary>
    public bool IsVerified { get; init; }

    /// <summary>What the client had bound when it called.</summary>
    internal IReadOnlyList<SyntaxId> BoundInterfaces { get; init; } = [];
}

/// <summary>
/// The server side of one interface. It answers a call with a fault by throwing <see cref="RpcException"/>, whose status the
/// client gets (<see cref="RpcException.Fault"/>).
/// </summary>
public interface IRpcService
{
    SyntaxId Interface { get; }

    /// <summary>Whether an operation streams (it has pipes): <see cref="CallStreamingAsync"/> runs it then.</summary>
    bool IsStreaming(ushort opnum) => false;

    /// <summary>
    /// Runs an operation on the stub of its request, and returns that of its response. The calls of a connection run one at a
    /// time, those of others meanwhile.
    /// </summary>
    /// <param name="call">The call.</param>
    /// <param name="stub">
    /// The request. After a verification trailer (<see cref="RpcCall.IsVerified"/>) was removed, it keeps the zero octets that
    /// aligned it to 4 bytes: NDR ignores them, but a service that reads raw octets sees them, as on Windows.
    /// </param>
    /// <param name="cancellationToken">Canceled when the client gives up the call or leaves, and when the server stops.</param>
    ValueTask<byte[]> CallAsync(RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken);

    /// <summary>
    /// Runs a streaming operation: reads the request as the client sends it, and writes the response as it produces it. Both
    /// wait when the other side does not keep up. A failure after part of the response was sent ends it with a fault.
    /// </summary>
    Task CallStreamingAsync(RpcCall call, StubInput input, StubOutput output, CancellationToken cancellationToken) =>
        throw RpcException.Fault("a streaming call", RpcStatus.NcaSOpRngError);
}

/// <summary>
/// The request of a streaming call, in parts. Their lengths are multiples of 8, but for the last:
/// <see cref="NdrStreamDecoder"/> decodes them as they come.
/// </summary>
public sealed class StubInput
{
    private readonly ChannelReader<byte[]> _parts;
    private volatile bool _isComplete;

    internal StubInput(ChannelReader<byte[]> parts) => _parts = parts;

    /// <summary>Whether the client sent all of the request, though some of it may still wait to be read.</summary>
    public bool IsComplete
    {
        get => _isComplete;
        internal set => _isComplete = value;
    }

    /// <summary>The next part; null after the last one, or when the client gave up the call.</summary>
    public async ValueTask<byte[]?> ReadAsync(CancellationToken cancellationToken = default)
    {
        while (await _parts.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
        {
            if (_parts.TryRead(out var part))
            {
                return part;
            }
        }

        return null;
    }
}

/// <summary>The response of a streaming call, sent as it is written.</summary>
public sealed class StubOutput
{
    private readonly ChannelWriter<byte[]> _parts;

    internal StubOutput(ChannelWriter<byte[]> parts) => _parts = parts;

    /// <summary>
    /// Sends more of the response, cut with <see cref="NdrEncoder.TakeWritten"/> so that it keeps its alignment. False when the
    /// client gave up the call: stop then.
    /// </summary>
    public async ValueTask<bool> SendAsync(byte[] stub, CancellationToken cancellationToken = default)
    {
        try
        {
            await _parts.WriteAsync(stub, cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (ChannelClosedException)
        {
            return false;
        }
    }
}

/// <summary>
/// A service made of a function for each operation. The others fail with <see cref="RpcStatus.NcaSOpRngError"/>.
/// </summary>
public class RpcService(SyntaxId syntax) : IRpcService
{
    private readonly Dictionary<ushort, Func<RpcCall, ReadOnlyMemory<byte>, CancellationToken, ValueTask<byte[]>>>
        _operations = [];

    private readonly Dictionary<ushort, Func<RpcCall, StubInput, StubOutput, CancellationToken, Task>> _streaming = [];

    public SyntaxId Interface => syntax;

    /// <summary>Serves an operation.</summary>
    public RpcService Serve<TRequest, TResponse>(
        RpcOperation<TRequest, TResponse> operation,
        Func<RpcCall, TRequest, CancellationToken, ValueTask<TResponse>> function)
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(function);
        if (operation.Interface.Uuid != syntax.Uuid)
        {
            throw new ArgumentException($"{operation.Name} is not an operation of {syntax}", nameof(operation));
        }

        return Serve(operation.Opnum, async (call, stub, cancellationToken) => operation.Response.Encode(
            call.Syntax,
            await function(call, operation.Request.Decode(call.Syntax, stub), cancellationToken).ConfigureAwait(false)));
    }

    /// <summary>Serves an operation with a function that does not wait for anything.</summary>
    public RpcService Serve<TRequest, TResponse>(
        RpcOperation<TRequest, TResponse> operation, Func<RpcCall, TRequest, TResponse> function)
    {
        ArgumentNullException.ThrowIfNull(function);
        return Serve(operation, (call, request, _) => ValueTask.FromResult(function(call, request)));
    }

    /// <summary>Serves an operation on its stubs.</summary>
    public RpcService Serve(
        ushort opnum, Func<RpcCall, ReadOnlyMemory<byte>, CancellationToken, ValueTask<byte[]>> function)
    {
        _operations.Add(opnum, function);
        return this;
    }

    /// <summary>Serves a streaming operation.</summary>
    public RpcService ServeStreaming(
        ushort opnum, Func<RpcCall, StubInput, StubOutput, CancellationToken, Task> function)
    {
        _streaming.Add(opnum, function);
        return this;
    }

    public bool IsStreaming(ushort opnum) => _streaming.ContainsKey(opnum);

    public ValueTask<byte[]> CallAsync(RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        return _operations.TryGetValue(call.Opnum, out var function)
            ? function(call, stub, cancellationToken)
            : throw OutOfRange(call.Opnum);
    }

    public Task CallStreamingAsync(
        RpcCall call, StubInput input, StubOutput output, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(call);
        return _streaming.TryGetValue(call.Opnum, out var function)
            ? function(call, input, output, cancellationToken)
            : throw OutOfRange(call.Opnum);
    }

    private static RpcException OutOfRange(ushort opnum) =>
        RpcException.Fault($"opnum {opnum}", RpcStatus.NcaSOpRngError);
}
