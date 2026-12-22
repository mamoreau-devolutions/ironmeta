using System.Security.Cryptography;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// A post-quantum key encapsulation mechanism. Derive from it to add one that .NET lacks, such as sntrup761.
/// </summary>
public abstract class KeyEncapsulation
{
    /// <summary>ML-KEM-768 from .NET 10 and the operating system.</summary>
    public static KeyEncapsulation MlKem768 { get; } = new SystemMlKem(768, 1184, 1088);

    /// <summary>ML-KEM-1024 from .NET 10 and the operating system.</summary>
    public static KeyEncapsulation MlKem1024 { get; } = new SystemMlKem(1024, 1568, 1568);

    /// <summary>Whether this system has it.</summary>
    public virtual bool IsSupported => true;

    public abstract int PublicKeyLength { get; }

    public abstract int CiphertextLength { get; }

    public abstract KeyEncapsulationKey Generate();

    /// <summary>
    /// Encapsulates to a peer's key of <see cref="PublicKeyLength"/> bytes. Throws <see cref="SshCryptoException"/> when
    /// it is not a valid one.
    /// </summary>
    public abstract (byte[] Ciphertext, byte[] SharedKey) Encapsulate(ReadOnlySpan<byte> publicKey);
}

/// <summary>An ephemeral key pair of a <see cref="KeyEncapsulation"/>.</summary>
public abstract class KeyEncapsulationKey : IDisposable
{
    public abstract byte[] PublicKey { get; }

    /// <summary>
    /// The shared key of a ciphertext of <see cref="KeyEncapsulation.CiphertextLength"/> bytes. An altered one gives another
    /// key: the server's signature of the exchange hash is what catches it.
    /// </summary>
    public abstract byte[] Decapsulate(ReadOnlySpan<byte> ciphertext);

    public abstract void Dispose();
}

internal sealed class SystemMlKem(int parameterSet, int publicKeyLength, int ciphertextLength) : KeyEncapsulation
{
    public override int PublicKeyLength => publicKeyLength;

    public override int CiphertextLength => ciphertextLength;

#if NET10_0_OR_GREATER
    public override bool IsSupported => MLKem.IsSupported;

    private MLKemAlgorithm Algorithm => parameterSet == 768 ? MLKemAlgorithm.MLKem768 : MLKemAlgorithm.MLKem1024;

    public override KeyEncapsulationKey Generate() => new Key(MLKem.GenerateKey(Algorithm));

    public override (byte[] Ciphertext, byte[] SharedKey) Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        try
        {
            using var key = MLKem.ImportEncapsulationKey(Algorithm, publicKey);
            key.Encapsulate(out var ciphertext, out var sharedKey);
            return (ciphertext, sharedKey);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new SshCryptoException(SshCryptoError.InvalidPublicKey, "invalid ML-KEM encapsulation key", e);
        }
    }

    private sealed class Key(MLKem key) : KeyEncapsulationKey
    {
        public override byte[] PublicKey { get; } = key.ExportEncapsulationKey();

        public override byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
        {
            try
            {
                return key.Decapsulate(ciphertext.ToArray());
            }
            catch (Exception e) when (e is CryptographicException or ArgumentException)
            {
                throw new SshCryptoException(SshCryptoError.InvalidPublicKey, "invalid ML-KEM ciphertext", e);
            }
        }

        public override void Dispose() => key.Dispose();
    }
#else
    public override bool IsSupported => false;

    public override KeyEncapsulationKey Generate() => throw Unsupported();

    public override (byte[] Ciphertext, byte[] SharedKey) Encapsulate(ReadOnlySpan<byte> publicKey) =>
        throw Unsupported();

    private SshCryptoException Unsupported() =>
        SshCryptoException.Unsupported($"ML-KEM-{parameterSet} before .NET 10");
#endif
}
