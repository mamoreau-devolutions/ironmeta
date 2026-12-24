using System.Security.Cryptography;
using Devolutions.IronSsh.Crypto;

namespace Devolutions.IronSsh.Native;

/// <summary>
/// The algorithms of <see cref="SshAlgorithms.Default"/>, and those that native libraries add: Ed25519 keys, X25519 where the
/// system lacks it, private keys with a passphrase and PuTTY's
/// (from .NET 10 on).
/// </summary>
public static class NativeAlgorithms
{
    private static readonly Lazy<bool> s_isSupported = new(Probe);

    /// <summary>
    /// Everything available. Where the native libraries cannot load, that is <see cref="SshAlgorithms.Default"/>.
    /// </summary>
    public static SshAlgorithms Default { get; } = IsSupported
        ? SshAlgorithms.Default with
        {
            KexMethods = SshAlgorithms.CreateKexMethods(
                KeyAgreement.SystemX25519.IsSupported ? KeyAgreement.SystemX25519 : X25519),
            KeyTypes = [Ed25519, .. SshAlgorithms.Default.KeyTypes],
#if NET10_0_OR_GREATER
            PrivateKeyConverter = PickyKeys.Convert,
            PrivateKeyEncrypter = PickyKeys.Encrypt,
#endif
        }
        : SshAlgorithms.Default;

    /// <summary>Whether the native libraries load on this system.</summary>
    public static bool IsSupported => s_isSupported.Value;

    /// <summary>X25519 from <c>Devolutions.Crypto</c>.</summary>
    public static KeyAgreement X25519 => X25519KeyAgreement.Instance;

    /// <summary><c>ssh-ed25519</c> (RFC 8709), from <c>Devolutions.Crypto</c>.</summary>
    public static KeyType Ed25519 => Ed25519KeyType.Instance;

    private static bool Probe()
    {
        try
        {
            using var key = X25519KeyAgreement.Instance.Generate();
            return true;
        }
        catch (Exception e) when (e is DllNotFoundException or BadImageFormatException or TypeInitializationException
            or EntryPointNotFoundException or PlatformNotSupportedException or CryptographicException)
        {
            return false;
        }
    }
}
