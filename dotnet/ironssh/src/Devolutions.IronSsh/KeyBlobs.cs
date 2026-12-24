using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>What SSH calls the keys and signatures of devices and certificates.</summary>
internal static class KeyBlobs
{
    /// <summary>The blob of an RSA key, from its numbers in big endian.</summary>
    public static byte[] Rsa(ReadOnlySpan<byte> exponent, ReadOnlySpan<byte> modulus)
    {
        var writer = new WireWriter();
        writer.WriteSshString("ssh-rsa");
        writer.WriteSshBytes(Unsigned(exponent));
        writer.WriteSshBytes(Unsigned(modulus));
        return writer.ToArray();
    }

    /// <summary>
    /// The blob of a key on one of the curves of NIST, from the identifier of the curve and the uncompressed point; null for others.
    /// </summary>
    public static byte[]? Ecdsa(string? curve, ReadOnlySpan<byte> point)
    {
        var (name, size) = curve switch
        {
            "1.2.840.10045.3.1.7" => ("nistp256", 32),
            "1.3.132.0.34" => ("nistp384", 48),
            "1.3.132.0.35" => ("nistp521", 66),
            _ => ("", 0),
        };
        if (size == 0 || point.Length != (2 * size) + 1 || point[0] != 4)
        {
            return null;
        }

        var writer = new WireWriter();
        writer.WriteSshString($"ecdsa-sha2-{name}");
        writer.WriteSshString(name);
        writer.WriteSshBytes(point);
        return writer.ToArray();
    }

    /// <summary>The hash of a signature algorithm; SHA-1 is not among them.</summary>
    public static HashAlgorithmName GetHash(string algorithm) => algorithm switch
    {
        "rsa-sha2-256" or "ecdsa-sha2-nistp256" => HashAlgorithmName.SHA256,
        "ecdsa-sha2-nistp384" => HashAlgorithmName.SHA384,
        "rsa-sha2-512" or "ecdsa-sha2-nistp521" => HashAlgorithmName.SHA512,
        _ => throw new SshException(SshError.Agent, $"signatures with `{algorithm}` are not supported"),
    };

    /// <summary>With one of the hashes of <see cref="GetHash"/>.</summary>
    public static byte[] HashData(HashAlgorithmName hash, ReadOnlySpan<byte> data) =>
        hash == HashAlgorithmName.SHA256 ? SHA256.HashData(data)
        : hash == HashAlgorithmName.SHA384 ? SHA384.HashData(data)
        : SHA512.HashData(data);

    /// <summary>The signature blob. For ECDSA, <paramref name="signature"/> is both numbers one after the other.</summary>
    public static byte[] Signature(string algorithm, ReadOnlySpan<byte> signature)
    {
        var writer = new WireWriter();
        writer.WriteSshString(algorithm);
        if (algorithm.StartsWith("ecdsa-", StringComparison.Ordinal))
        {
            var numbers = new WireWriter();
            numbers.WriteSshBytes(Unsigned(signature[..(signature.Length / 2)]));
            numbers.WriteSshBytes(Unsigned(signature[(signature.Length / 2)..]));
            writer.WriteSshBytes(numbers.ToArray());
        }
        else
        {
            writer.WriteSshBytes(signature);
        }

        return writer.ToArray();
    }

    private static byte[] Unsigned(ReadOnlySpan<byte> number)
    {
        number = number.TrimStart((byte)0);
        return number.IsEmpty || number[0] < 0x80 ? number.ToArray() : [0, .. number];
    }
}
