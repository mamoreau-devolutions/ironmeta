using System.Security.Cryptography;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// A Diffie-Hellman function, such as ECDH on P-256 or X25519. Derive from it to add one that .NET lacks,
/// then list the key exchange methods that use it in <see cref="SshAlgorithms.KexMethods"/>.
/// </summary>
public abstract class KeyAgreement
{
    /// <summary>ECDH on NIST P-256.</summary>
    public static KeyAgreement NistP256 { get; } = new NistKeyAgreement(ECCurve.NamedCurves.nistP256, 32);

    /// <summary>ECDH on NIST P-384.</summary>
    public static KeyAgreement NistP384 { get; } = new NistKeyAgreement(ECCurve.NamedCurves.nistP384, 48);

    /// <summary>ECDH on NIST P-521.</summary>
    public static KeyAgreement NistP521 { get; } = new NistKeyAgreement(ECCurve.NamedCurves.nistP521, 66);

    /// <summary>X25519 from the operating system: available on Windows, not through OpenSSL.</summary>
    public static KeyAgreement SystemX25519 { get; } = new SystemX25519KeyAgreement();

    /// <summary>Whether this system has it.</summary>
    public virtual bool IsSupported => true;

    /// <summary>Generates an ephemeral key pair.</summary>
    public abstract KeyAgreementKey Generate();
}

/// <summary>An ephemeral key pair of a <see cref="KeyAgreement"/>.</summary>
public abstract class KeyAgreementKey : IDisposable
{
    /// <summary>The public key as SSH sends it: an uncompressed SEC1 point, the 32 bytes of X25519, or an <c>mpint</c>.</summary>
    public abstract byte[] PublicKey { get; }

    /// <summary>
    /// The shared secret with the peer's key, at its full length. Throws <see cref="SshCryptoException"/> when the key is
    /// malformed or not on the curve, and when the result is the all-zero value of a low-order point.
    /// </summary>
    public abstract byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey);

    public abstract void Dispose();

    private protected static SshCryptoException InvalidPeer(string reason, Exception? inner = null)
    {
        var message = $"invalid ephemeral public key: {reason}";
        return inner is null
            ? new SshCryptoException(SshCryptoError.InvalidPublicKey, message)
            : new SshCryptoException(SshCryptoError.InvalidPublicKey, message, inner);
    }

    /// <summary>Runs ECDH with a peer's point; whatever refuses the point is an <see cref="SshCryptoException"/>.</summary>
    private protected static byte[] Derive(ECDiffieHellman key, ECParameters peer, int length)
    {
        byte[] secret;
        try
        {
            using var process = ProcessUser.Enter();
            using var other = ECDiffieHellman.Create(peer);
            using var otherPublic = other.PublicKey;
            secret = key.DeriveRawSecretAgreement(otherPublic);
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            // Windows reports a point it refuses as a curve the platform does not support.
            throw InvalidPeer("the point is refused", e);
        }

        if (secret.Length == length)
        {
            return secret;
        }

        // The hybrids hash the secret at its full length.
        var padded = new byte[length];
        secret.CopyTo(padded, length - secret.Length);
        CryptographicOperations.ZeroMemory(secret);
        return padded;
    }
}

internal sealed class NistKeyAgreement(ECCurve curve, int fieldLength) : KeyAgreement
{
    public override KeyAgreementKey Generate() => new Key(curve, fieldLength);

    private sealed class Key : KeyAgreementKey
    {
        private readonly ECDiffieHellman _key;
        private readonly ECCurve _curve;
        private readonly int _fieldLength;

        public Key(ECCurve curve, int fieldLength)
        {
            (_curve, _fieldLength) = (curve, fieldLength);
            using var process = ProcessUser.Enter();
            _key = ECDiffieHellman.Create(curve);
            PublicKey = EcPoint.Encode(_key.ExportParameters(false).Q);
        }

        public override byte[] PublicKey { get; }

        public override byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey)
        {
            if (!EcPoint.TryDecode(peerPublicKey, _fieldLength, out var point))
            {
                throw InvalidPeer("not an uncompressed point of the curve");
            }

            return Derive(_key, new ECParameters { Curve = _curve, Q = point }, _fieldLength);
        }

        public override void Dispose()
        {
            using var process = ProcessUser.Enter();
            _key.Dispose();
        }
    }
}

internal sealed class SystemX25519KeyAgreement : KeyAgreement
{
    private const int KeyLength = 32;

    private readonly Lazy<bool> _isSupported = new(Probe);

    public override bool IsSupported => _isSupported.Value;

    private static ECCurve Curve => ECCurve.CreateFromFriendlyName("curve25519");

    public override KeyAgreementKey Generate() =>
        IsSupported ? new Key() : throw SshCryptoException.Unsupported("X25519 on this system");

    private static bool Probe()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        try
        {
            using var a = new Key();
            using var b = new Key();
            return a.DeriveSecret(b.PublicKey).AsSpan().SequenceEqual(b.DeriveSecret(a.PublicKey));
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException or SshCryptoException)
        {
            return false;
        }
    }

    private sealed class Key : KeyAgreementKey
    {
        private readonly ECDiffieHellman _key;

        public Key()
        {
            using var process = ProcessUser.Enter();
            _key = ECDiffieHellman.Create(Curve);
            PublicKey = _key.ExportParameters(false).Q.X!;
        }

        public override byte[] PublicKey { get; }

        public override byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey)
        {
            if (peerPublicKey.Length != KeyLength)
            {
                throw InvalidPeer($"{peerPublicKey.Length} bytes, {KeyLength} expected");
            }

            // Windows refuses the low-order points itself; the all-zero check is what RFC 8731 section 3 asks for.
            var point = new ECPoint { X = peerPublicKey.ToArray(), Y = new byte[KeyLength] };
            var secret = Derive(_key, new ECParameters { Curve = Curve, Q = point }, KeyLength);
            return CryptographicOperations.FixedTimeEquals(secret, new byte[KeyLength])
                ? throw InvalidPeer("a low-order point")
                : secret;
        }

        public override void Dispose()
        {
            using var process = ProcessUser.Enter();
            _key.Dispose();
        }
    }
}

/// <summary>Uncompressed SEC1 points.</summary>
internal static class EcPoint
{
    public static byte[] Encode(ECPoint point) => [0x04, .. point.X!, .. point.Y!];

    public static bool TryDecode(ReadOnlySpan<byte> bytes, int fieldLength, out ECPoint point)
    {
        point = default;
        if (bytes.Length != 1 + (2 * fieldLength) || bytes[0] != 0x04)
        {
            return false;
        }

        point.X = bytes.Slice(1, fieldLength).ToArray();
        point.Y = bytes[(1 + fieldLength)..].ToArray();
        return true;
    }
}
