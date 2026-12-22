using Devolutions.IronMeta.Core;

namespace Devolutions.IronSmb.Crypto;

/// <summary>An encrypted message is not authentic: its tag does not verify.</summary>
public sealed class DecryptionFailedException : WireFormatException
{
    public DecryptionFailedException()
        : base("decryption failed: the message is not authentic")
    {
    }
}
