using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>Why an SSH connection ended.</summary>
public enum SshConnectionError
{
    /// <summary>The peer broke the protocol.</summary>
    Protocol,

    /// <summary>The two sides share no algorithm: see <see cref="SshConnectionException.AlgorithmCategory"/>.</summary>
    NoCommonAlgorithm,

    /// <summary>The server's host key was refused: see <see cref="SshConnectionException.HostKey"/>.</summary>
    HostKeyRejected,

    /// <summary>Every authentication method the client could try failed.</summary>
    AuthenticationFailed,

    /// <summary>Too many connections are not logged in yet: see <see cref="ServerConfig.LoginSlots"/>.</summary>
    TooManyLogins,

    /// <summary>The peer disconnected: see <see cref="SshConnectionException.DisconnectReason"/>.</summary>
    Disconnected,
}

/// <summary>
/// An error that ends the connection. Bytes that do not parse fail with the base class, <see cref="WireFormatException"/>,
/// and keys, signatures and packets that do not verify with <see cref="SshCryptoException"/>.
/// </summary>
public sealed class SshConnectionException : WireFormatException
{
    public SshConnectionException(SshConnectionError error, string message)
        : base(message) => Error = error;

    public SshConnectionException(SshConnectionError error, string message, Exception innerException)
        : base(message, innerException) => Error = error;

    public SshConnectionError Error { get; }

    /// <summary>For <see cref="SshConnectionError.NoCommonAlgorithm"/>: "key exchange", "host key", "cipher"...</summary>
    public string? AlgorithmCategory { get; private init; }

    /// <summary>For <see cref="SshConnectionError.NoCommonAlgorithm"/>: what the peer offers.</summary>
    public NameList? PeerAlgorithms { get; private init; }

    /// <summary>For <see cref="SshConnectionError.HostKeyRejected"/>: the refused key.</summary>
    public HostKey? HostKey { get; private init; }

    /// <summary>For <see cref="SshConnectionError.HostKeyRejected"/>: what the known hosts say of the key, if asked.</summary>
    public KnownHostStatus? HostKeyStatus { get; private init; }

    /// <summary>For <see cref="SshConnectionError.AuthenticationFailed"/>: the methods the server still accepts.</summary>
    public NameList? AuthenticationMethods { get; private init; }

    /// <summary>For <see cref="SshConnectionError.Disconnected"/>.</summary>
    public DisconnectReason DisconnectReason { get; private init; }

    internal static SshConnectionException Protocol(string reason, Exception? inner = null) => inner is null
        ? new(SshConnectionError.Protocol, reason)
        : new(SshConnectionError.Protocol, reason, inner);

    internal static SshConnectionException NoCommonAlgorithm(string category, NameList peer) =>
        new(SshConnectionError.NoCommonAlgorithm, $"no {category} algorithm in common; the peer offers: {peer}")
        {
            AlgorithmCategory = category,
            PeerAlgorithms = peer,
        };

    internal static SshConnectionException HostKeyRejected(HostKey key, KnownHostStatus? status) =>
        new(SshConnectionError.HostKeyRejected, $"the server's host key was refused: {key}")
        {
            HostKey = key,
            HostKeyStatus = status,
        };

    internal static SshConnectionException AuthenticationFailed(NameList methods) =>
        new(SshConnectionError.AuthenticationFailed, $"authentication failed; the server accepts: {methods}")
        {
            AuthenticationMethods = methods,
        };

    internal static SshConnectionException Disconnected(Disconnect message) =>
        new(SshConnectionError.Disconnected, $"disconnected by the peer ({message.ReasonCode}): {message.Description}")
        {
            DisconnectReason = message.ReasonCode,
        };
}
