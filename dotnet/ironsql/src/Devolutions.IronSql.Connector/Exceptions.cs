using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>The peer sent well-formed messages that do not follow the protocol.</summary>
public sealed class SqlProtocolException(string message) : WireFormatException(message);

/// <summary>The client and the server could not agree on encryption.</summary>
public sealed class SqlEncryptionException(string message) : Exception(message);

/// <summary>The server refused the login.</summary>
public sealed class SqlLoginException(IReadOnlyList<ServerMessage> errors)
    : Exception($"login failed: {errors[0].Message}")
{
    /// <summary>What the server said, in order: one error at least.</summary>
    public IReadOnlyList<ServerMessage> Errors { get; } = errors;
}

/// <summary>
/// Always Encrypted failed: a key cannot be found or decrypted, or a value does not authenticate.
/// </summary>
public sealed class ColumnEncryptionException(string message, Exception? innerException = null)
    : Exception(message, innerException);
