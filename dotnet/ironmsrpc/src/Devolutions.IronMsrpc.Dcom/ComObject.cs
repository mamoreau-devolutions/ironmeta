using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Dcom;

/// <summary>
/// An interface pointer on a remote object. Disposing it releases it, ignoring failures: call <see cref="ReleaseAsync"/> to
/// know them.
/// </summary>
public sealed class ComObject : IAsyncDisposable
{
    /// <summary>How long disposing waits for the server, which collects the object without its pings anyway.</summary>
    private static readonly TimeSpan DisposeTimeout = TimeSpan.FromSeconds(10);

    private readonly DcomClient _client;
    private int _isReleased;

    internal ComObject(DcomClient client, DcomClient.Exporter exporter, Guid iid, StdObjRef reference)
    {
        _client = client;
        Exporter = exporter;
        Iid = iid;
        Reference = reference;
    }

    public Guid Iid { get; }

    public Guid Ipid => Reference.Ipid;

    /// <summary>The object exporter.</summary>
    public ulong Oxid => Exporter.Oxid;

    /// <summary>The object, which its interfaces share.</summary>
    public ulong Oid => Reference.Oid;

    public StdObjRef Reference { get; }

    internal DcomClient.Exporter Exporter { get; }

    /// <summary>
    /// Calls <paramref name="opnum"/> of the interface with a stub built by <see cref="Orpc.EncodeRequest"/>; returns the
    /// response stub, for <see cref="Orpc.DecodeResponse"/>.
    /// </summary>
    public Task<byte[]> CallAsync(ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_isReleased != 0, this);
        return Exporter.Client.CallAsync(DcomId.Interface(Iid), opnum, stub, Ipid, cancellationToken);
    }

    /// <summary>
    /// Calls <paramref name="opnum"/> of the interface: <paramref name="encode"/> writes the <c>[in]</c> parameters and
    /// <paramref name="decode"/> reads the <c>[out]</c> ones and the HRESULT.
    /// </summary>
    public async Task<TResult> CallAsync<TResult>(
        ushort opnum,
        Action<NdrEncoder> encode,
        Func<NdrDecoder, TResult> decode,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(decode);
        var stub = await CallAsync(opnum, Orpc.EncodeRequest(new OrpcThis(), encode), cancellationToken)
            .ConfigureAwait(false);
        Orpc.DecodeResponse(stub, out var decoder);
        return decode(decoder);
    }

    /// <summary><c>QueryInterface</c>, through <c>RemQueryInterface</c>: another interface of the same object.</summary>
    public async Task<ComObject> QueryInterfaceAsync(Guid iid, CancellationToken cancellationToken = default)
    {
        const string operation = "RemQueryInterface";
        ObjectDisposedException.ThrowIf(_isReleased != 0, this);
        return await ShareExporterAsync(
            iid,
            async () =>
            {
                var response = RemQueryInterfaceResponse.Decode(await CallRemUnknownAsync(
                    RemUnknownOpnum.QueryInterface,
                    new RemQueryInterfaceRequest(Ipid, 1, [iid]).Encode(new OrpcThis()),
                    cancellationToken).ConfigureAwait(false));
                if (response.Results is [var result, ..])
                {
                    HResult.ThrowIfFailed(operation, result.HResult);
                    HResult.ThrowIfFailed(operation, response.HResult);
                    return result.Reference;
                }

                throw HResult.Error(operation, response.HResult);
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// An object from a standard reference that a call on this object returned (an <c>[out]</c> interface pointer). On the
    /// same exporter, it shares this object's connection; otherwise it goes through
    /// <see cref="DcomClient.UnmarshalAsync"/>.
    /// </summary>
    public Task<ComObject> UnmarshalAsync(ObjRef reference, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(reference);
        ObjectDisposedException.ThrowIf(_isReleased != 0, this);
        var std = DcomClient.StandardPart(reference);
        return std.Oxid == Oxid
            ? ShareExporterAsync(reference.Iid, () => Task.FromResult(std), cancellationToken)
            : _client.UnmarshalAsync(reference, cancellationToken);
    }

    /// <summary>
    /// Releases the references (<c>RemRelease</c>) and stops pinging the object. Does nothing the second time.
    /// </summary>
    public async Task ReleaseAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.Exchange(ref _isReleased, 1) != 0)
        {
            return;
        }

        _client.StopPinging(this);
        try
        {
            var references = new RemInterfaceRef { Ipid = Ipid, PublicReferences = Reference.PublicReferences };
            var response = RemReleaseResponse.Decode(await CallRemUnknownAsync(
                RemUnknownOpnum.Release,
                new RemReferencesRequest([references]).Encode(new OrpcThis()),
                cancellationToken).ConfigureAwait(false));
            HResult.ThrowIfFailed("RemRelease", response.HResult);
        }
        finally
        {
            await _client.ReleaseAsync(Exporter).ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        using var timeout = new CancellationTokenSource(DisposeTimeout);
        try
        {
            await ReleaseAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (Exception e) when (e is RpcException or OperationCanceledException or IronMeta.Core.WireFormatException)
        {
            // The server collects the object once its pings stop.
        }
    }

    private Task<byte[]> CallRemUnknownAsync(ushort opnum, byte[] stub, CancellationToken cancellationToken) =>
        Exporter.Client.CallAsync(DcomId.RemUnknown2, opnum, stub, Exporter.RemUnknownIpid, cancellationToken);

    /// <summary>
    /// An object on this one's connection, which is held from the start: this object may be released meanwhile.
    /// </summary>
    private async Task<ComObject> ShareExporterAsync(
        Guid iid, Func<Task<StdObjRef>> getReference, CancellationToken cancellationToken)
    {
        _client.Hold(Exporter, this);
        try
        {
            var reference = await getReference().ConfigureAwait(false);
            await DcomClient.EnsureContextAsync(Exporter.Client, iid, cancellationToken).ConfigureAwait(false);
            return _client.NewObject(Exporter, iid, reference);
        }
        catch
        {
            await _client.ReleaseAsync(Exporter).ConfigureAwait(false);
            throw;
        }
    }
}
