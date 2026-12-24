using System.Diagnostics;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Proxy;

/// <summary>
/// The calls of a client whose association ends at the proxy, made again on one to the server. To the client's connection it is
/// the service of every interface: its calls come one at a time, each as a stream, and are canceled when the client leaves.
/// </summary>
internal sealed class TerminatedSession(ConnectServerAsync connect, RpcFilter filter, RpcServerOptions options)
    : IRpcService, IAsyncDisposable
{
    private readonly CancellationTokenSource _stop = new();
    private Task<RpcClient>? _connection;
    private bool? _isClientAllowed;

    public SyntaxId Interface => default;

    public bool IsStreaming(ushort opnum) => true;

    public ValueTask<byte[]> CallAsync(RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) =>
        throw new UnreachableException("every call streams");

    public async Task CallStreamingAsync(
        RpcCall call, StubInput input, StubOutput output, CancellationToken cancellationToken)
    {
        var request = new RequestInfo
        {
            CallId = call.CallId,
            ContextId = call.ContextId,
            Interface = call.Interface,
            Syntax = call.Syntax,
            Opnum = call.Opnum,
            Object = call.Object,
            AuthLevel = call.AuthLevel,
            Visibility = StubVisibility.Clear,
        };
        try
        {
            var response = await RunAsync(call, request, input, output, cancellationToken).ConfigureAwait(false);
            filter.OnResponse(request, null, ToMemory(response));
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            // The client reads the answer after it sent its request.
            while (await ReadAsync(input, cancellationToken).ConfigureAwait(false) is not null)
            {
            }

            var status = e is RpcException { Error: RpcError.Fault } fault ? fault.Status : RpcStatus.NcaSFaultUnspec;
            if (e is not RpcException)
            {
                options.OnFailure?.Invoke(e);
            }

            filter.OnResponse(request, status, null);
            throw RpcException.Fault("the call", status);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync().ConfigureAwait(false);
        if (_connection is not null)
        {
            await ((Task)_connection).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (_connection.IsCompletedSuccessfully)
            {
                var server = await _connection.ConfigureAwait(false);
                await server.DisposeAsync().ConfigureAwait(false);
            }
        }

        _stop.Dispose();
    }

    /// <summary>The next part of the request; null after the last one. Canceled when the client gave up the call.</summary>
    private static async Task<byte[]?> ReadAsync(StubInput input, CancellationToken cancellationToken)
    {
        var part = await input.ReadAsync(cancellationToken).ConfigureAwait(false);

        // A call that is given up ends as one whose request is whole.
        cancellationToken.ThrowIfCancellationRequested();
        return part;
    }

    /// <summary>Makes the call, and sends its response. Returns its stub, if the filter had that of the request.</summary>
    private async Task<byte[]?> RunAsync(
        RpcCall call, RequestInfo request, StubInput input, StubOutput output, CancellationToken cancellationToken)
    {
        var client = call is { Client: { } name, AuthType: { } type } ? new ClientIdentity(name, type, call.AuthLevel) : null;
        if (!(_isClientAllowed ??= filter.OnClient(client)))
        {
            throw Denied(RpcStatus.ErrorAccessDenied);
        }

        var stub = filter.WantsStub(request) ? await ReadToEndAsync(input, cancellationToken).ConfigureAwait(false) : null;
        var verdict = filter.OnRequest(request, ToMemory(stub));
        if (verdict.Status is { } status)
        {
            throw Denied(status);
        }

        if (verdict.Stub is not null)
        {
            // What the filter did not have streams, and cannot be rewritten.
            stub = stub is null ? throw Denied(RpcStatus.ErrorAccessDenied) : verdict.Stub;
        }

        // That of the call comes first: the bind fails without it.
        SyntaxId[] interfaces = [call.Interface, .. call.BoundInterfaces.Where(i => i != call.Interface)];
        var server = await ConnectAsync(client, interfaces, cancellationToken).ConfigureAwait(false);
        await BindAsync(server, call, cancellationToken).ConfigureAwait(false);
        if (stub is null)
        {
            await StreamAsync(server, call, input, output, cancellationToken).ConfigureAwait(false);
            return null;
        }

        var response = await server.CallAsync(call.Interface, call.Opnum, stub, call.Object, cancellationToken)
            .ConfigureAwait(false);
        await output.SendAsync(response, cancellationToken).ConfigureAwait(false);
        return response;
    }

    /// <summary>Null stays null: the conversions of the language make it empty.</summary>
    private static ReadOnlyMemory<byte>? ToMemory(byte[]? stub) =>
        stub is null ? default(ReadOnlyMemory<byte>?) : new ReadOnlyMemory<byte>(stub);

    private static RpcException Denied(uint status) => RpcException.Fault("the call", status);

    private static async Task<byte[]> ReadToEndAsync(StubInput input, CancellationToken cancellationToken)
    {
        var stub = new WireWriter();
        while (await ReadAsync(input, cancellationToken).ConfigureAwait(false) is { } part)
        {
            if (stub.Length + part.Length > Relay.MaxHeldStub)
            {
                throw new WireFormatException("the request is too large to hold");
            }

            stub.WriteBytes(part);
        }

        return stub.ToArray();
    }

    /// <summary>The association to the server, opened at the first call. It outlives that call, and fails once for all.</summary>
    private async Task<RpcClient> ConnectAsync(
        ClientIdentity? client, IReadOnlyList<SyntaxId> interfaces, CancellationToken cancellationToken)
    {
        if (_connection is null)
        {
            _connection = OpenAsync();
        }

        try
        {
            return await _connection.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested)
        {
            // Only a status for the client: the message may name the account of the proxy.
            throw Denied(e switch
            {
                RpcException { Error: RpcError.InterfaceNotBound } => RpcStatus.NcaSUnkIf,
                RpcException { Error: RpcError.Fault } fault => fault.Status,
                SecurityContextException { Error: not SecurityError.NoAuthority } => RpcStatus.ErrorAccessDenied,
                _ => RpcStatus.RpcSServerUnavailable,
            });
        }

        async Task<RpcClient> OpenAsync()
        {
            try
            {
                return await InTimeAsync(
                    token => connect(client, interfaces, token), late => late.DisposeAsync(), _stop.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (!_stop.IsCancellationRequested)
            {
                options.OnFailure?.Invoke(e);
                throw;
            }
        }
    }

    /// <summary>
    /// Waits for the server to be connected or to bind, <see cref="RpcServerOptions.OutboundTimeout"/> at most, whether
    /// <paramref name="bind"/> heeds its token or not. What comes too late goes to <paramref name="drop"/>.
    /// </summary>
    private async Task<T> InTimeAsync<T>(
        Func<CancellationToken, Task<T>> bind, Func<T, ValueTask> drop, CancellationToken cancellationToken)
    {
        using var limit = new CancellationTokenSource(options.OutboundTimeout, options.Clock);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, limit.Token);
        var binding = bind(stop.Token);
        try
        {
            return await binding.WaitAsync(stop.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stop.IsCancellationRequested)
        {
            _ = DropAsync();
            cancellationToken.ThrowIfCancellationRequested();
            throw new TimeoutException("the server did not answer the proxy in time");
        }

        async Task DropAsync()
        {
            await ((Task)binding).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
            if (binding.IsCompletedSuccessfully)
            {
                await drop(await binding.ConfigureAwait(false)).ConfigureAwait(false);
            }
        }
    }

    /// <summary>Binds the interface of a call, unless it is, with the transfer syntax of its stub.</summary>
    private async Task BindAsync(RpcClient server, RpcCall call, CancellationToken cancellationToken)
    {
        if (!server.IsBound(call.Interface))
        {
            try
            {
                await InTimeAsync(
                    token => server.AlterContextAsync(call.Interface, ndr64: false, token),
                    _ => ValueTask.CompletedTask,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException e)
            {
                options.OnFailure?.Invoke(e);
                throw Denied(RpcStatus.RpcSServerUnavailable);
            }
            catch (RpcException e) when (e.Error != RpcError.ConnectionClosed)
            {
                throw Denied(RpcStatus.NcaSUnkIf);
            }
        }

        if (server.Context(call.Interface).Syntax != call.Syntax)
        {
            throw Denied(RpcStatus.NcaSUnsupportedType);
        }
    }

    /// <summary>
    /// Passes the parts of the request on as they come, and those of the response meanwhile: an operation may answer before the
    /// end of its request.
    /// </summary>
    private static async Task StreamAsync(
        RpcClient server, RpcCall call, StubInput input, StubOutput output, CancellationToken cancellationToken)
    {
        await using var outbound = await server
            .StartCallAsync(call.Interface, call.Opnum, call.Object, cancellationToken).ConfigureAwait(false);
        var sending = SendAsync();
        try
        {
            while (await outbound.ReadAsync(cancellationToken).ConfigureAwait(false) is { } part)
            {
                await output.SendAsync(part, cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            // Without an answer that came early, its failure is that of the response too.
            await sending.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }

        async Task SendAsync()
        {
            while (await ReadAsync(input, cancellationToken).ConfigureAwait(false) is { } part)
            {
                await outbound.SendAsync(part, cancellationToken).ConfigureAwait(false);
            }

            await outbound.FinishAsync(default, cancellationToken).ConfigureAwait(false);
        }
    }
}
