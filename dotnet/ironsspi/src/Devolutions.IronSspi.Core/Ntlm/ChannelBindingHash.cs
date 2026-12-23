using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>
/// <c>MsvAvChannelBindings</c>: the MD5 of a <c>gss_channel_bindings_struct</c> (RFC 2744 3.11) without addresses,
/// whose application data is the binding of RFC 5929.
/// </summary>
internal static class ChannelBindingHash
{
    internal const int Length = 16;

    /// <summary>The types and the lengths of the two addresses, then the length of the application data.</summary>
    private const int HeaderLength = 5 * sizeof(uint);

    internal static byte[] Compute(ReadOnlySpan<byte> applicationData)
    {
        Span<byte> header = stackalloc byte[HeaderLength];
        header.Clear();
        BinaryPrimitives.WriteInt32LittleEndian(header[^sizeof(uint)..], applicationData.Length);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        md5.AppendData(header);
        md5.AppendData(applicationData);
        return md5.GetHashAndReset();
    }
}
