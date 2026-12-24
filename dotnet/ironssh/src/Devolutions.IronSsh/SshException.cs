using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh;

/// <summary>What went wrong with an SSH connection, or with something on it.</summary>
public enum SshError
{
    /// <summary>The network, or the stream of the application, failed.</summary>
    Network,

    /// <summary>The server cannot be reached.</summary>
    Unreachable,

    /// <summary>The server did not answer in time.</summary>
    Timeout,

    /// <summary>The server broke the protocol, or a packet does not verify.</summary>
    Protocol,

    /// <summary>Client and server share no algorithm: see <see cref="SshException.Details"/>.</summary>
    NoCommonAlgorithm,

    /// <summary>The server's host key was refused: see <see cref="SshException.Details"/>.</summary>
    HostKeyRejected,

    /// <summary>The server accepted none of the credentials.</summary>
    AuthenticationFailed,

    /// <summary>The server ended the connection.</summary>
    Disconnected,

    /// <summary>This side ended the connection.</summary>
    Closed,

    /// <summary>The server refused to open a channel. The connection goes on.</summary>
    ChannelRefused,

    /// <summary>The server refused a request. The connection goes on.</summary>
    RequestRefused,

    /// <summary>The channel is closed. The connection goes on.</summary>
    ChannelClosed,

    /// <summary>
    /// An SFTP request failed (see <see cref="SshException.SftpStatus"/>), or its session did. The connection goes on.
    /// </summary>
    Sftp,

    /// <summary>The SSH agent cannot be reached, refused, or answered badly.</summary>
    Agent,

    /// <summary>The server's <c>scp</c> could not do something, or a file cannot be copied. The connection goes on.</summary>
    Scp,
}

/// <summary>
/// The base of every error of the client. It is an <see cref="IOException"/>, as callers of a <see cref="Stream"/> expect.
/// </summary>
public class SshException : IOException
{
    public SshException(SshError error, string message, Exception? innerException = null)
        : base(message, innerException) => Error = error;

    public SshError Error { get; }

    /// <summary>More about a failure of the connection, such as the refused host key or what the server offers.</summary>
    public SshConnectionException? Details => InnerException as SshConnectionException;

    /// <summary>For <see cref="SshError.Sftp"/>: the status of the server, null when it broke the protocol.</summary>
    public SftpStatus? SftpStatus => (InnerException as SftpException)?.Status;

    /// <summary>For <see cref="SshError.ChannelRefused"/>: the server's reason.</summary>
    public ChannelOpenFailureReason ChannelOpenFailureReason { get; init; }

    /// <summary>The error for something that ended a connection.</summary>
    internal static SshException From(Exception exception) => exception switch
    {
        SshException e => e,
        SshConnectionException e => new SshException(
            e.Error switch
            {
                SshConnectionError.NoCommonAlgorithm => SshError.NoCommonAlgorithm,
                SshConnectionError.HostKeyRejected => SshError.HostKeyRejected,
                SshConnectionError.AuthenticationFailed => SshError.AuthenticationFailed,
                SshConnectionError.Disconnected => SshError.Disconnected,
                _ => SshError.Protocol,
            },
            e.Message,
            e),
        SshCryptoException or WireFormatException => new SshException(SshError.Protocol, exception.Message, exception),
        _ => new SshException(SshError.Network, exception.Message, exception),
    };

    /// <summary>The same error for another caller: an exception thrown twice would mix up its stack traces.</summary>
    internal SshException Copy() => new(Error, Message, InnerException ?? this)
    {
        ChannelOpenFailureReason = ChannelOpenFailureReason,
    };
}
