using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary><c>ICertPassage</c> (MS-ICPR): asks a CA for certificates over plain RPC.</summary>
public sealed class CertificatePassageClient : IAsyncDisposable
{
    /// <summary>
    /// A client on a connection bound to <see cref="CertificateServices.Passage"/>, such as one over the named pipe
    /// <see cref="CertificateServices.Pipe"/>. Disposing this disposes it.
    /// </summary>
    /// <remarks>
    /// RPC itself must encrypt the connection (packet privacy): a CA refuses less by default, even in an encrypted SMB
    /// session, and a relay between the two could ask for a certificate of its own.
    /// </remarks>
    /// <exception cref="ArgumentException">The connection is not encrypted.</exception>
    public CertificatePassageClient(RpcClient rpc)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        if (rpc.AuthLevel != AuthLevel.PacketPrivacy)
        {
            throw new ArgumentException("certificate requests need packet privacy", nameof(rpc));
        }

        Rpc = rpc;
    }

    public RpcClient Rpc { get; }

    /// <summary>
    /// Connects over TCP, encrypted, to the port that the endpoint mapper of <paramref name="host"/> gives.
    /// </summary>
    public static async Task<CertificatePassageClient> ConnectAsync(
        string host, RpcConnectionOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options = options with { Bind = options.Bind with { AuthLevel = AuthLevel.PacketPrivacy } };
        var rpc = await RpcConnection.ConnectAsync(host, CertificateServices.Passage, options, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            return new(rpc);
        }
        catch
        {
            await rpc.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    public ValueTask DisposeAsync() => Rpc.DisposeAsync();

    /// <summary>Asks the CA called <paramref name="authority"/> for a certificate.</summary>
    public Task<EnrollmentOutcome> SubmitAsync(
        string authority, EnrollmentRequest request, CancellationToken cancellationToken = default) =>
        CallAsync(CreateCall(authority, request), request, cancellationToken);

    /// <summary>
    /// What became of a request that was <see cref="EnrollmentOutcome.Pending"/>. Compare a certificate with
    /// <see cref="EnrollmentRequest.IsAnsweredBy"/> when the request is still at hand.
    /// </summary>
    public Task<EnrollmentOutcome> RetrieveAsync(
        string authority, uint requestId, CancellationToken cancellationToken = default) =>
        CallAsync(CreateCall(authority, requestId), null, cancellationToken);

    internal static CertificateCall CreateCall(string authority, EnrollmentRequest request)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentNullException.ThrowIfNull(request);
        return new()
        {
            Flags = request.Flags,
            Authority = authority,
            Attributes = request.Attributes,
            Request = request.ToArray(),
        };
    }

    internal static CertificateCall CreateCall(string authority, uint requestId)
    {
        ArgumentNullException.ThrowIfNull(authority);
        ArgumentOutOfRangeException.ThrowIfZero(requestId);
        return new() { Authority = authority, RequestId = requestId };
    }

    /// <summary>Reads the answer to a new request, or to a question about an old one when it is null.</summary>
    internal static EnrollmentOutcome ReadOutcome(
        string operation, CertificateAnswer answer, EnrollmentRequest? request)
    {
        var outcome = EnrollmentOutcome.Read(operation, answer, asksAgain: request is null);
        return outcome is EnrollmentOutcome.Issued issued && request?.IsAnsweredBy(issued.Certificate) == false
            ? throw new WireFormatException("the CA issued a certificate for another key")
            : outcome;
    }

    private async Task<EnrollmentOutcome> CallAsync(
        CertificateCall call, EnrollmentRequest? request, CancellationToken cancellationToken)
    {
        var operation = CertificateServices.ServerRequest;
        var answer = await Rpc.CallAsync(operation, call, cancellationToken).ConfigureAwait(false);
        return ReadOutcome(operation.Name, answer, request);
    }
}
