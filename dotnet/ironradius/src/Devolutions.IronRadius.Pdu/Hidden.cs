using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Devolutions.IronRadius.Pdu;

public enum ProtectedKind
{
    /// <summary><c>Tunnel-Password</c>, for the tunnel that <see cref="ProtectedValue.Tag"/> names.</summary>
    TunnelPassword,

    /// <summary><c>MS-MPPE-Send-Key</c>.</summary>
    MppeSendKey,

    /// <summary><c>MS-MPPE-Recv-Key</c>.</summary>
    MppeRecvKey,
}

/// <summary>A value of an answer that the shared secret hides on the wire, and that is readable here.</summary>
public sealed record ProtectedValue(ProtectedKind Kind, Secret Value, byte Tag = 0)
{
    public override string ToString() => $"{Kind}=***";
}

/// <summary>
/// The values that the shared secret hides: <c>User-Password</c> (RFC 2865 section 5.2), and <c>Tunnel-Password</c> (RFC 2868
/// section 3.5) and Microsoft's MPPE keys (RFC 2548 section 2.4), which have a salt.
/// </summary>
internal static class Hidden
{
    private const int BlockLength = 16;
    private const int MaxPasswordLength = 128;

    /// <summary>What is left for whole blocks in a vendor attribute.</summary>
    private const int MaxSaltedLength = 239;

    public static RadiusAttribute HidePassword(Secret password, Secret secret, byte[] authenticator)
    {
        var bytes = password.Bytes;
        if (bytes.Length > MaxPasswordLength)
        {
            throw new ArgumentException($"the password is longer than {MaxPasswordLength} bytes");
        }

        // Zeros fill it up, so they cannot be told from zeros at its end.
        if (bytes is [.., 0])
        {
            throw new ArgumentException("the password ends with a zero byte");
        }

        var padded = new byte[Math.Max(BlockLength, WholeBlocks(bytes.Length))];
        bytes.CopyTo(padded);
        GC.KeepAlive(password);
        Apply(padded, secret, authenticator, [], isHiding: true);
        return new RadiusAttribute(AttributeKind.UserPassword, padded);
    }

    public static Secret ShowPassword(ReadOnlySpan<byte> value, Secret secret, byte[] authenticator)
    {
        if (value.IsEmpty || value.Length > MaxPasswordLength || value.Length % BlockLength != 0)
        {
            throw RadiusException.Malformed("User-Password", $"a length of {value.Length}");
        }

        var plain = value.ToArray();
        Apply(plain, secret, authenticator, [], isHiding: false);
        var result = new Secret(plain.AsSpan().TrimEnd((byte)0));
        CryptographicOperations.ZeroMemory(plain);
        return result;
    }

    /// <summary>Moves the hidden values out of the attributes of an answer.</summary>
    public static (List<RadiusAttribute> Plain, List<ProtectedValue> Protected) ShowAll(
        IEnumerable<RadiusAttribute> attributes,
        Secret secret,
        byte[] authenticator)
    {
        var plain = new List<RadiusAttribute>();
        var values = new List<ProtectedValue>();
        foreach (var attribute in attributes)
        {
            if (attribute.Kind == AttributeKind.TunnelPassword)
            {
                if (attribute.Value.IsEmpty)
                {
                    throw RadiusException.Malformed("Tunnel-Password", "it is empty");
                }

                var password = ShowSalted(attribute.Value[1..], secret, authenticator);
                values.Add(new ProtectedValue(ProtectedKind.TunnelPassword, password, attribute.Value[0]));
                continue;
            }

            var inner = attribute.VendorAttributes();
            if (inner is null || !inner.Any(IsKey))
            {
                plain.Add(attribute);
                continue;
            }

            foreach (var one in inner)
            {
                if (IsKey(one))
                {
                    var kind = one.Kind == MsChap.MppeSendKey ? ProtectedKind.MppeSendKey : ProtectedKind.MppeRecvKey;
                    values.Add(new ProtectedValue(kind, ShowSalted(one.Value.Span, secret, authenticator)));
                }
                else
                {
                    plain.Add(RadiusAttribute.ForVendor(one.Vendor, one.Kind, one.Value.Span));
                }
            }
        }

        return (plain, values);
    }

    public static IEnumerable<RadiusAttribute> HideAll(
        IReadOnlyList<ProtectedValue> values,
        Secret secret,
        byte[] authenticator)
    {
        var start = RandomNumberGenerator.GetInt32(0x8000);
        for (var i = 0; i < values.Count; i++)
        {
            // The first bit is set, and no two in a packet are the same.
            var salt = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(salt, (ushort)(((start + i) & 0x7FFF) | 0x8000));
            var hidden = HideSalted(values[i].Value, salt, secret, authenticator);
            yield return values[i].Kind switch
            {
                ProtectedKind.TunnelPassword =>
                    new RadiusAttribute(AttributeKind.TunnelPassword, [values[i].Tag, .. hidden]),
                ProtectedKind.MppeSendKey =>
                    RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, MsChap.MppeSendKey, hidden),
                _ => RadiusAttribute.ForVendor(RadiusAttribute.Microsoft, MsChap.MppeRecvKey, hidden),
            };
        }
    }

    private static bool IsKey(VendorAttribute attribute) =>
        attribute is { Vendor: RadiusAttribute.Microsoft, Kind: MsChap.MppeSendKey or MsChap.MppeRecvKey };

    private static int WholeBlocks(int length) => (length + BlockLength - 1) / BlockLength * BlockLength;

    /// <summary>
    /// Each block is mixed with a hash of the secret and the hidden block before it, or the authenticator and the salt for the
    /// first.
    /// </summary>
    private static void Apply(Span<byte> data, Secret secret, byte[] authenticator, byte[] salt, bool isHiding)
    {
        byte[] previous = [.. authenticator, .. salt];
        for (; !data.IsEmpty; data = data[BlockLength..])
        {
            var mask = Authenticator.Md5(secret.Bytes, previous);
            var block = data[..BlockLength];
            var original = block.ToArray();
            for (var i = 0; i < BlockLength; i++)
            {
                block[i] ^= mask[i];
            }

            previous = isHiding ? block.ToArray() : original;
        }

        GC.KeepAlive(secret);
    }

    /// <summary>With a salt: the length, the value, and zeros up to a whole block.</summary>
    private static byte[] HideSalted(Secret value, byte[] salt, Secret secret, byte[] authenticator)
    {
        var bytes = value.Bytes;
        if (bytes.Length > MaxSaltedLength)
        {
            throw new ArgumentException($"a protected value of {bytes.Length} bytes is longer than {MaxSaltedLength}");
        }

        var result = new byte[2 + WholeBlocks(bytes.Length + 1)];
        salt.CopyTo(result, 0);
        result[2] = (byte)bytes.Length;
        bytes.CopyTo(result.AsSpan(3));
        GC.KeepAlive(value);
        Apply(result.AsSpan(2), secret, authenticator, salt, isHiding: true);
        return result;
    }

    private static Secret ShowSalted(ReadOnlySpan<byte> value, Secret secret, byte[] authenticator)
    {
        var hidden = value.Length - 2;
        if (hidden <= 0 || hidden % BlockLength != 0)
        {
            throw RadiusException.Malformed("protected value", $"{value.Length} bytes that do not fit");
        }

        var plain = value[2..].ToArray();
        try
        {
            Apply(plain, secret, authenticator, value[..2].ToArray(), isHiding: false);
            return plain[0] < plain.Length
                ? new Secret(plain.AsSpan(1, plain[0]))
                : throw RadiusException.Malformed("protected value", $"{value.Length} bytes that do not fit");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
        }
    }
}
