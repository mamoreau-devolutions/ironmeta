using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// A type of public key, with the signature algorithms it makes. Derive from it to add one that .NET lacks, such as
/// <c>ssh-ed25519</c>.
/// </summary>
public abstract class KeyType
{
    /// <summary>The end of the names of OpenSSH certificate types and algorithms.</summary>
    public const string CertificateSuffix = "-cert-v01@openssh.com";

    /// <summary><c>ecdsa-sha2-nistp256</c> (RFC 5656).</summary>
    public static KeyType EcdsaNistP256 { get; } =
        new EcdsaKeyType("nistp256", ECCurve.NamedCurves.nistP256, 32, HashAlgorithmName.SHA256);

    /// <summary><c>ecdsa-sha2-nistp384</c>.</summary>
    public static KeyType EcdsaNistP384 { get; } =
        new EcdsaKeyType("nistp384", ECCurve.NamedCurves.nistP384, 48, HashAlgorithmName.SHA384);

    /// <summary><c>ecdsa-sha2-nistp521</c>.</summary>
    public static KeyType EcdsaNistP521 { get; } =
        new EcdsaKeyType("nistp521", ECCurve.NamedCurves.nistP521, 66, HashAlgorithmName.SHA512);

    /// <summary><c>ssh-rsa</c>, with SHA-2 signatures only (RFC 8332).</summary>
    public static KeyType Rsa { get; } = new RsaKeyType([RsaKeyType.Sha512Name, RsaKeyType.Sha256Name]);

    /// <summary>
    /// <c>ssh-rsa</c>, with SHA-1 signatures too, for old servers only. Certificates signed with SHA-1 are still refused.
    /// </summary>
    public static KeyType RsaWithSha1 { get; } =
        new RsaKeyType([RsaKeyType.Sha512Name, RsaKeyType.Sha256Name, RsaKeyType.Sha1Name]);

    /// <summary>The name in key blobs, such as <c>ssh-rsa</c>.</summary>
    public abstract string Name { get; }

    /// <summary>The names of the signature algorithms, in order of preference.</summary>
    public abstract IReadOnlyList<string> SignatureAlgorithms { get; }

    /// <summary>Reads the fields of a public key blob after its type.</summary>
    public abstract VerifyingKey ReadPublicKey(ref WireReader reader);

    /// <summary>Reads the fields of an OpenSSH private key (<c>PROTOCOL.key</c>) after its type.</summary>
    public abstract SigningKey ReadPrivateKey(ref WireReader reader);

    /// <summary>Generates a private key.</summary>
    public abstract SigningKey Generate();

    public override string ToString() => Name;

    private protected static SshCryptoException InvalidKey(string reason, Exception? inner = null)
    {
        var message = $"invalid {reason}";
        return inner is null
            ? new SshCryptoException(SshCryptoError.InvalidHostKey, message)
            : new SshCryptoException(SshCryptoError.InvalidHostKey, message, inner);
    }
}

/// <summary>A public key that checks signatures.</summary>
public abstract class VerifyingKey
{
    /// <summary>The size of an RSA modulus in bits, null for another key.</summary>
    public virtual int? RsaBits => null;

    /// <summary>
    /// Checks a signature, given without its algorithm name. <paramref name="algorithm"/> is one of its key type. Throws
    /// <see cref="SshCryptoException"/> when it is malformed.
    /// </summary>
    public abstract bool Verify(string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature);
}

/// <summary>A private key.</summary>
public abstract class SigningKey : IDisposable
{
    public abstract KeyType Type { get; }

    /// <summary>Writes the fields of the public key blob, after its type.</summary>
    public abstract void WritePublicKey(WireWriter writer);

    /// <summary>Writes the fields of an OpenSSH private key, after its type.</summary>
    public abstract void WritePrivateKey(WireWriter writer);

    /// <summary>Signs, giving a signature without its algorithm name.</summary>
    public abstract byte[] Sign(string algorithm, ReadOnlySpan<byte> data);

    public abstract void Dispose();
}

internal sealed class EcdsaKeyType(string curveName, ECCurve curve, int fieldLength, HashAlgorithmName hash) : KeyType
{
    public override string Name { get; } = $"ecdsa-sha2-{curveName}";

    public override IReadOnlyList<string> SignatureAlgorithms => [Name];

    public ECCurve Curve => curve;

    public override VerifyingKey ReadPublicKey(ref WireReader reader)
    {
        var identifier = reader.ReadSshString();
        if (identifier != curveName)
        {
            throw InvalidKey($"{Name} key: curve `{identifier}`");
        }

        if (!EcPoint.TryDecode(reader.ReadSshBytes(), fieldLength, out var point))
        {
            throw InvalidKey($"{Name} key: not an uncompressed point");
        }

        return new Verifier(this, point);
    }

    public override SigningKey ReadPrivateKey(ref WireReader reader)
    {
        ReadPublicKey(ref reader);
        return ReadPrivateKeyAfterPoint(ref reader);
    }

    public override SigningKey Generate()
    {
        using var process = ProcessUser.Enter();
        var key = ECDsa.Create(curve);

        // It is only created once it is used.
        key.ExportParameters(false);
        return new Signer(this, key);
    }

    public SigningKey Wrap(ECDsa key) => new Signer(this, key);

    private Signer ReadPrivateKeyAfterPoint(ref WireReader reader)
    {
        if (!reader.ReadMpint().TryGetUnsigned(out var scalar) || scalar.Length > fieldLength)
        {
            throw InvalidKey($"{Name} private key");
        }

        // The point comes from the scalar, not from the file, which could hold another one.
        var d = new byte[fieldLength];
        scalar.CopyTo(d.AsSpan(fieldLength - scalar.Length));
        try
        {
            using var process = ProcessUser.Enter();
            return new Signer(this, ECDsa.Create(new ECParameters { Curve = curve, D = d }));
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            throw InvalidKey($"{Name} private key", e);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(d);
        }
    }

    private sealed class Verifier(EcdsaKeyType type, ECPoint point) : VerifyingKey
    {
        public override bool Verify(string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            // Two mpints: the components of the signature.
            var fixedField = new byte[2 * type.FieldLength];
            var reader = new WireReader(signature);
            for (var end = type.FieldLength; end <= fixedField.Length; end += type.FieldLength)
            {
                if (!reader.ReadMpint().TryGetUnsigned(out var component) || component.Length > type.FieldLength)
                {
                    throw new SshCryptoException(SshCryptoError.InvalidSignature, "invalid ECDSA signature component");
                }

                component.CopyTo(fixedField.AsSpan(end - component.Length));
            }

            reader.EnsureEnd();
            try
            {
                using var process = ProcessUser.Enter();
                using var key = ECDsa.Create(new ECParameters { Curve = type.Curve, Q = point });
                return key.VerifyData(data, fixedField, type.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
            {
                // Windows reports a point off the curve as a curve the platform does not support.
                throw InvalidKey($"{type.Name} key", e);
            }
        }
    }

    private sealed class Signer(EcdsaKeyType type, ECDsa key) : SigningKey
    {
        public override KeyType Type => type;

        public override void WritePublicKey(WireWriter writer)
        {
            writer.WriteSshString(type.CurveName);
            using var process = ProcessUser.Enter();
            writer.WriteSshBytes(EcPoint.Encode(key.ExportParameters(false).Q));
        }

        public override void WritePrivateKey(WireWriter writer)
        {
            WritePublicKey(writer);
            using var process = ProcessUser.Enter();
            var parameters = key.ExportParameters(true);
            PrivateKeyFields.WriteSecretMpint(writer, parameters.D!);
        }

        public override byte[] Sign(string algorithm, ReadOnlySpan<byte> data)
        {
            byte[] signature;
            lock (key)
            {
                using var process = ProcessUser.Enter();
                signature = key.SignData(data, type.Hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            var writer = new WireWriter();
            writer.WriteMpint(Mpint.FromUnsigned(signature.AsSpan(0, signature.Length / 2)));
            writer.WriteMpint(Mpint.FromUnsigned(signature.AsSpan(signature.Length / 2)));
            return writer.ToArray();
        }

        public override void Dispose()
        {
            using var process = ProcessUser.Enter();
            key.Dispose();
        }
    }

    private string CurveName => curveName;

    private int FieldLength => fieldLength;

    private HashAlgorithmName Hash => hash;
}

internal sealed class RsaKeyType(IReadOnlyList<string> signatureAlgorithms) : KeyType
{
    /// <summary>The smallest modulus accepted, as OpenSSH does.</summary>
    public const int MinBits = 1024;

    /// <summary>The largest one, as OpenSSH does: a larger one only costs time.</summary>
    public const int MaxBits = 16384;

    /// <summary>Also the name of the type.</summary>
    public const string Sha1Name = "ssh-rsa";

    public const string Sha256Name = "rsa-sha2-256";
    public const string Sha512Name = "rsa-sha2-512";

    public override string Name => Sha1Name;

    public override IReadOnlyList<string> SignatureAlgorithms => signatureAlgorithms;

    public override VerifyingKey ReadPublicKey(ref WireReader reader)
    {
        var exponent = reader.ReadMpint();
        var modulus = reader.ReadMpint();
        if (!exponent.TryGetUnsigned(out var e) || !modulus.TryGetUnsigned(out var n) || e.IsEmpty || n.IsEmpty)
        {
            throw InvalidKey("RSA key: a component is not positive");
        }

        var bits = (n.Length * 8) - byte.LeadingZeroCount(n[0]);
        if (bits is < MinBits or > MaxBits)
        {
            throw InvalidKey($"RSA key: {bits} bits, not {MinBits} to {MaxBits}");
        }

        return new Verifier(new RSAParameters { Modulus = n.ToArray(), Exponent = e.ToArray() }, bits);
    }

    public override SigningKey ReadPrivateKey(ref WireReader reader)
    {
        var n = ReadUnsigned(ref reader);
        var e = ReadUnsigned(ref reader);
        byte[][] secrets = [ReadUnsigned(ref reader), ReadUnsigned(ref reader), ReadUnsigned(ref reader), ReadUnsigned(ref reader)];
        var (d, inverseQ, p, q) = (secrets[0], secrets[1], secrets[2], secrets[3]);
        var half = (n.Length + 1) / 2;
        if (n.Length * 8 is < MinBits or > MaxBits || e.Length == 0 || p.Length == 0 || q.Length == 0
            || d.Length > n.Length || p.Length > half || q.Length > half || inverseQ.Length > half)
        {
            throw InvalidKey("RSA private key");
        }

        // .NET wants every field at a fixed length, and the CRT exponents, which the file does not have.
        var parameters = new RSAParameters
        {
            Modulus = n,
            Exponent = e,
            D = Pad(d, n.Length),
            P = Pad(p, half),
            Q = Pad(q, half),
            DP = Pad(PrivateKeyFields.ModMinusOne(d, p), half),
            DQ = Pad(PrivateKeyFields.ModMinusOne(d, q), half),
            InverseQ = Pad(inverseQ, half),
        };
        try
        {
            return new Signer(this, RSA.Create(parameters));
        }
        catch (CryptographicException exception)
        {
            throw InvalidKey("RSA private key", exception);
        }
        finally
        {
            foreach (var secret in (byte[][])[.. secrets, parameters.D, parameters.P, parameters.Q, parameters.DP,
                parameters.DQ, parameters.InverseQ])
            {
                CryptographicOperations.ZeroMemory(secret);
            }
        }
    }

    public override SigningKey Generate() => Generate(3072);

    public SigningKey Generate(int bits) => new Signer(this, RSA.Create(bits));

    public SigningKey Wrap(RSA key) => new Signer(this, key);

    private static byte[] ReadUnsigned(ref WireReader reader) =>
        reader.ReadMpint().TryGetUnsigned(out var value) ? value.ToArray() : throw InvalidKey("RSA private key");

    private static byte[] Pad(byte[] value, int length)
    {
        var padded = new byte[length];
        value.CopyTo(padded, length - value.Length);
        return padded;
    }

    private static HashAlgorithmName HashOf(string algorithm) => algorithm switch
    {
        Sha256Name => HashAlgorithmName.SHA256,
        Sha512Name => HashAlgorithmName.SHA512,
        Sha1Name => HashAlgorithmName.SHA1,
        _ => throw SshCryptoException.Unsupported($"signature algorithm `{algorithm}` with an RSA key"),
    };

    private sealed class Verifier(RSAParameters parameters, int bits) : VerifyingKey
    {
        public override int? RsaBits => bits;

        public override bool Verify(string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            var hash = HashOf(algorithm);
            var length = parameters.Modulus!.Length;
            if (signature.Length > length)
            {
                return false;
            }

            // Some signers drop the leading zero bytes; OpenSSH puts them back.
            var padded = new byte[length];
            signature.CopyTo(padded.AsSpan(length - signature.Length));
            try
            {
                using var key = RSA.Create(parameters);
                return key.VerifyData(data, padded, hash, RSASignaturePadding.Pkcs1);
            }
            catch (CryptographicException e)
            {
                throw InvalidKey("RSA key", e);
            }
        }
    }

    private sealed class Signer(RsaKeyType type, RSA key) : SigningKey
    {
        public override KeyType Type => type;

        public override void WritePublicKey(WireWriter writer)
        {
            var parameters = key.ExportParameters(false);
            writer.WriteMpint(Mpint.FromUnsigned(parameters.Exponent));
            writer.WriteMpint(Mpint.FromUnsigned(parameters.Modulus));
        }

        public override void WritePrivateKey(WireWriter writer)
        {
            var parameters = key.ExportParameters(true);
            writer.WriteMpint(Mpint.FromUnsigned(parameters.Modulus));
            writer.WriteMpint(Mpint.FromUnsigned(parameters.Exponent));
            foreach (var secret in (byte[][])[parameters.D!, parameters.InverseQ!, parameters.P!, parameters.Q!])
            {
                PrivateKeyFields.WriteSecretMpint(writer, secret);
            }

            CryptographicOperations.ZeroMemory(parameters.DP);
            CryptographicOperations.ZeroMemory(parameters.DQ);
        }

        public override byte[] Sign(string algorithm, ReadOnlySpan<byte> data)
        {
            var hash = HashOf(algorithm);
            lock (key)
            {
                return key.SignData(data, hash, RSASignaturePadding.Pkcs1);
            }
        }

        public override void Dispose() => key.Dispose();
    }
}

internal static class PrivateKeyFields
{
    /// <summary>Writes a secret as an <c>mpint</c>, and clears it.</summary>
    public static void WriteSecretMpint(WireWriter writer, byte[] secret)
    {
        using (var encoded = SharedSecret.FromUnsigned(secret))
        {
            writer.WriteBytes(encoded.Encoded);
        }

        CryptographicOperations.ZeroMemory(secret);
    }

    /// <summary>
    /// <c>value mod (prime - 1)</c>, for the CRT exponents of an RSA key. Both are secrets, so this does not use
    /// <see cref="System.Numerics.BigInteger"/>: it shifts the value in bit by bit, and subtracts without branching on it.
    /// </summary>
    public static byte[] ModMinusOne(ReadOnlySpan<byte> value, ReadOnlySpan<byte> prime)
    {
        // An odd prime: subtracting 1 clears its last bit. One more limb takes the bit that the shift pushes out.
        var length = (prime.Length / sizeof(uint)) + 2;
        Span<uint> modulus = length <= 520 ? stackalloc uint[length] : new uint[length];
        Span<uint> remainder = length <= 520 ? stackalloc uint[length] : new uint[length];
        Span<uint> difference = length <= 520 ? stackalloc uint[length] : new uint[length];
        modulus.Clear();
        remainder.Clear();
        for (var i = 0; i < prime.Length; i++)
        {
            modulus[i / sizeof(uint)] |= (uint)prime[prime.Length - 1 - i] << (8 * (i % sizeof(uint)));
        }

        modulus[0] &= ~1u;
        foreach (var b in value)
        {
            for (var bit = 7; bit >= 0; bit--)
            {
                var carry = (uint)(b >> bit) & 1;
                for (var i = 0; i < length; i++)
                {
                    (remainder[i], carry) = ((remainder[i] << 1) | carry, remainder[i] >> 31);
                }

                ulong borrow = 0;
                for (var i = 0; i < length; i++)
                {
                    var limb = unchecked((ulong)remainder[i] - modulus[i] - borrow);
                    difference[i] = (uint)limb;
                    borrow = limb >> 63;
                }

                // All ones to keep the remainder, when the subtraction went below zero.
                var keep = unchecked(0u - (uint)borrow);
                for (var i = 0; i < length; i++)
                {
                    remainder[i] = (remainder[i] & keep) | (difference[i] & ~keep);
                }
            }
        }

        var result = new byte[prime.Length];
        for (var i = 0; i < result.Length; i++)
        {
            result[result.Length - 1 - i] = (byte)(remainder[i / sizeof(uint)] >> (8 * (i % sizeof(uint))));
        }

        modulus.Clear();
        remainder.Clear();
        difference.Clear();
        return result;
    }
}
