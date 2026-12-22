using System.Security.Cryptography;
using Devolutions.Cryptography;
using Devolutions.Cryptography.Signature;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Native;

/// <summary>
/// The formats of <c>Devolutions.Crypto</c>: an 8-byte header, which says what follows, then the raw key or signature.
/// </summary>
internal static class DevolutionsFormat
{
    public const int HeaderLength = 8;

    public static ReadOnlySpan<byte> X25519PublicKey => [0x0d, 0x0c, 1, 0, 2, 0, 1, 0];

    public static ReadOnlySpan<byte> Ed25519KeyPair => [0x0d, 0x0c, 5, 0, 1, 0, 1, 0];

    public static ReadOnlySpan<byte> Ed25519PublicKey => [0x0d, 0x0c, 5, 0, 2, 0, 1, 0];

    public static ReadOnlySpan<byte> Ed25519Signature => [0x0d, 0x0c, 6, 0, 0, 0, 1, 0];

    /// <summary>The raw value, once its header is the expected one: a new version of the library could write another.</summary>
    public static byte[] Unwrap(byte[]? value, ReadOnlySpan<byte> header) => value.AsSpan().StartsWith(header)
        ? value![HeaderLength..]
        : throw new SshCryptoException(SshCryptoError.Unsupported, "unknown Devolutions.Crypto format");
}

internal sealed class X25519KeyAgreement : KeyAgreement
{
    private const int KeyLength = 32;

    public static readonly X25519KeyAgreement Instance = new();

    public override bool IsSupported => NativeAlgorithms.IsSupported;

    public override KeyAgreementKey Generate() => new Key(Managed.GenerateKeyPair());

    private sealed class Key(KeyPair pair) : KeyAgreementKey
    {
        public override byte[] PublicKey { get; } =
            DevolutionsFormat.Unwrap(pair.PublicKey, DevolutionsFormat.X25519PublicKey);

        public override byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey)
        {
            if (peerPublicKey.Length != KeyLength)
            {
                throw Invalid($"{peerPublicKey.Length} bytes, {KeyLength} expected");
            }

            byte[] secret;
            try
            {
                secret = Managed.MixKeyExchange(
                    pair.PrivateKey, [.. DevolutionsFormat.X25519PublicKey, .. peerPublicKey]);
            }
            catch (DevolutionsCryptoException e)
            {
                throw Invalid("the point is refused", e);
            }

            // RFC 8731 section 3: a low-order point gives the all-zero value.
            return CryptographicOperations.FixedTimeEquals(secret, new byte[KeyLength])
                ? throw Invalid("a low-order point")
                : secret;
        }

        public override void Dispose() => CryptographicOperations.ZeroMemory(pair.PrivateKey);

        private static SshCryptoException Invalid(string reason, Exception? inner = null)
        {
            var message = $"invalid ephemeral public key: {reason}";
            return inner is null
                ? new SshCryptoException(SshCryptoError.InvalidPublicKey, message)
                : new SshCryptoException(SshCryptoError.InvalidPublicKey, message, inner);
        }
    }
}

internal sealed class Ed25519KeyType : KeyType
{
    private const int KeyLength = 32;
    private const int SignatureLength = 64;

    public static readonly Ed25519KeyType Instance = new();

    public override string Name => "ssh-ed25519";

    public override IReadOnlyList<string> SignatureAlgorithms { get; } = ["ssh-ed25519"];

    public override VerifyingKey ReadPublicKey(ref WireReader reader)
    {
        var key = reader.ReadSshBytes();
        return key.Length == KeyLength ? new Verifier(key.ToArray()) : throw Invalid();
    }

    public override SigningKey ReadPrivateKey(ref WireReader reader)
    {
        // The public key, then the seed followed by the public key again.
        var publicKey = reader.ReadSshBytes();
        var pair = reader.ReadSshBytes();
        if (publicKey.Length != KeyLength || pair.Length != 2 * KeyLength || !pair[KeyLength..].SequenceEqual(publicKey))
        {
            throw Invalid();
        }

        var key = new Signer(this, [.. DevolutionsFormat.Ed25519KeyPair, .. pair]);
        try
        {
            // The library checks that both halves match when it signs.
            key.Sign(Name, [0]);
            return key;
        }
        catch (DevolutionsCryptoException e)
        {
            key.Dispose();
            throw Invalid(e);
        }
    }

    public override SigningKey Generate()
    {
        var pair = Managed.GenerateSigningKeyPair(SignatureVersion.V1).ToByteArray()!;
        DevolutionsFormat.Unwrap(pair, DevolutionsFormat.Ed25519KeyPair);
        return new Signer(this, pair);
    }

    private static SshCryptoException Invalid(Exception? inner = null) => inner is null
        ? new SshCryptoException(SshCryptoError.InvalidHostKey, "invalid Ed25519 key")
        : new SshCryptoException(SshCryptoError.InvalidHostKey, "invalid Ed25519 key", inner);

    private sealed class Verifier(byte[] key) : VerifyingKey
    {
        public override bool Verify(string algorithm, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            if (signature.Length != SignatureLength)
            {
                throw new SshCryptoException(
                    SshCryptoError.InvalidSignature, $"Ed25519 signature of {signature.Length} bytes");
            }

            try
            {
                return Managed.VerifySignature(
                    data.ToArray(),
                    SigningPublicKey.FromByteArray([.. DevolutionsFormat.Ed25519PublicKey, .. key]),
                    [.. DevolutionsFormat.Ed25519Signature, .. signature]);
            }
            catch (DevolutionsCryptoException e)
            {
                throw Invalid(e);
            }
        }
    }

    private sealed class Signer(Ed25519KeyType type, byte[] pair) : SigningKey
    {
        public override KeyType Type => type;

        private ReadOnlySpan<byte> PublicKey => pair.AsSpan(DevolutionsFormat.HeaderLength + KeyLength);

        public override void WritePublicKey(WireWriter writer) => writer.WriteSshBytes(PublicKey);

        public override void WritePrivateKey(WireWriter writer)
        {
            writer.WriteSshBytes(PublicKey);
            writer.WriteSshBytes(pair.AsSpan(DevolutionsFormat.HeaderLength));
        }

        public override byte[] Sign(string algorithm, ReadOnlySpan<byte> data) => DevolutionsFormat.Unwrap(
            Managed.Sign(data.ToArray(), SigningKeyPair.FromByteArray(pair)!, SignatureVersion.V1),
            DevolutionsFormat.Ed25519Signature);

        public override void Dispose() => CryptographicOperations.ZeroMemory(pair);
    }
}
