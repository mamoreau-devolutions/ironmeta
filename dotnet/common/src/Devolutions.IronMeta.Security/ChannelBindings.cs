using System.Buffers.Binary;

namespace Devolutions.IronMeta.Security;

/// <summary>Channel bindings (RFC 5929), as <see cref="ClientSecurityOptions.ChannelBinding"/> takes them.</summary>
public static class ChannelBindings
{
    private const int HeaderLength = 32;

    /// <summary>The <c>SEC_CHANNEL_BINDINGS</c> of the application data: no addresses, then its length and offset.</summary>
    internal static byte[]? Encode(byte[]? applicationData)
    {
        if (applicationData is null)
        {
            return null;
        }

        if (applicationData.Length == 0)
        {
            throw new ArgumentException("the channel binding is empty", nameof(applicationData));
        }

        var encoded = new byte[HeaderLength + applicationData.Length];
        BinaryPrimitives.WriteInt32LittleEndian(encoded.AsSpan(24), applicationData.Length);
        BinaryPrimitives.WriteInt32LittleEndian(encoded.AsSpan(28), HeaderLength);
        applicationData.CopyTo(encoded, HeaderLength);
        return encoded;
    }
}
