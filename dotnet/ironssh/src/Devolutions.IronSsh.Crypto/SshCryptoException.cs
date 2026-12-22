using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Crypto;

/// <summary>Why a cryptographic operation failed.</summary>
public enum SshCryptoError
{
    /// <summary>The algorithm is not implemented, or not available on this system.</summary>
    Unsupported,

    /// <summary>The peer's ephemeral public key is malformed.</summary>
    InvalidPublicKey,

    /// <summary>A host key, or a certificate, is malformed or too weak.</summary>
    InvalidHostKey,

    /// <summary>A private key, or its certificate, could not be read.</summary>
    InvalidUserKey,

    /// <summary>A signature is malformed, or of another algorithm than the negotiated one.</summary>
    InvalidSignature,

    /// <summary>A signature does not verify.</summary>
    BadSignature,

    /// <summary>A packet failed authentication.</summary>
    PacketAuthentication,
}

/// <summary>A key exchange, signature check or packet decryption failed.</summary>
public sealed class SshCryptoException : WireFormatException
{
    public SshCryptoException(SshCryptoError error, string message)
        : base(message)
    {
        Error = error;
    }

    public SshCryptoException(SshCryptoError error, string message, Exception innerException)
        : base(message, innerException)
    {
        Error = error;
    }

    public SshCryptoError Error { get; }

    internal static SshCryptoException Unsupported(string what) => new(SshCryptoError.Unsupported, $"unsupported: {what}");
}
