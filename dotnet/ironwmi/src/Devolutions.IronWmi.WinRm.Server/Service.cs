namespace Devolutions.IronWmi.WinRm.Server;

/// <summary>
/// What answers the WS-Management requests of a <see cref="WinRmServer"/>: WMI, PowerShell remoting, a proxy. Called
/// concurrently for different connections.
/// </summary>
public interface IWinRmService
{
    /// <summary>
    /// The session of a connection whose client authenticated as <paramref name="identity"/>. A client that authenticates
    /// again on its connection gets a new one. What outlives a connection belongs to the service, not to the session.
    /// </summary>
    IWinRmSession OpenSession(ClientIdentity identity);
}

/// <summary>
/// The requests of one authenticated connection, one at a time. Disposed when the connection ends, or when its client
/// authenticates again; with <see cref="WinRmServerOptions.RobustConnections"/>, once the request under way is answered.
/// </summary>
public interface IWinRmSession : IAsyncDisposable
{
    /// <summary>
    /// The envelope that answers <paramref name="envelope"/>. A SOAP fault is an answer too: it goes with HTTP status 500.
    /// An exception is answered with a <c>w:InternalError</c> fault, without its message.
    /// </summary>
    /// <remarks>
    /// It may take any time: no timeout of the server applies meanwhile. The envelope has no <c>OperationID</c> or
    /// <c>SequenceId</c>: the server sees to them.
    /// </remarks>
    /// <param name="envelope">The request, as text whatever its encoding was.</param>
    /// <param name="cancellationToken">
    /// Canceled when the client closes the connection, or when the server stops. With
    /// <see cref="WinRmServerOptions.RobustConnections"/>, once the client did not come back in time.
    /// </param>
    Task<string> RespondAsync(string envelope, CancellationToken cancellationToken);
}
