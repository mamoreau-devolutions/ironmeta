using System.Net;
using System.Net.WebSockets;

namespace Devolutions.IronMeta.Core;

/// <summary>
/// A WebSocket tunnel could not be opened, or did not end normally. The message has no URL, which may contain a token.
/// </summary>
public sealed class WebSocketTunnelException : IOException
{
    public WebSocketTunnelException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }

    /// <summary>
    /// What the server answered instead of opening the tunnel: Devolutions Gateway refuses a token with 401 or 403. Null when
    /// it did not answer, or the tunnel was open.
    /// </summary>
    public HttpStatusCode? StatusCode { get; init; }

    /// <summary>
    /// Why the server closed an open tunnel. Devolutions Gateway gives 1014 (bad gateway) when it cannot reach the target.
    /// </summary>
    public WebSocketCloseStatus? CloseStatus { get; init; }
}
