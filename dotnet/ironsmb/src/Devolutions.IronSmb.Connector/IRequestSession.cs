using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Connector;

/// <summary>
/// An authenticated session that takes any request, as a proxy that terminated a client's session needs to the server.
/// </summary>
public interface IRequestSession
{
    /// <summary>The largest read, write and transaction the session takes.</summary>
    uint MaxIOSize { get; }

    /// <summary>Sends a request of this session and returns its final response, even an error.</summary>
    /// <param name="body">The request.</param>
    /// <param name="treeId">0 for requests outside a tree.</param>
    /// <param name="encrypt">
    /// Encrypts the request also when the session is not (a tree whose TREE_CONNECT response asked for it).
    /// </param>
    /// <param name="flags">Header flags.</param>
    /// <param name="cancellationToken">Cancels the request on the server.</param>
    Task<RawResponse> RequestRawAsync(
        RequestBody body,
        uint treeId = 0,
        bool encrypt = false,
        HeaderFlags flags = HeaderFlags.None,
        CancellationToken cancellationToken = default);
}

/// <summary>The final response to <see cref="IRequestSession.RequestRawAsync"/>.</summary>
/// <param name="Header">Its header.</param>
/// <param name="Body">Its body.</param>
/// <param name="IsEncrypted">Whether the server encrypted it.</param>
public sealed record RawResponse(Header Header, ResponseBody Body, bool IsEncrypted);
