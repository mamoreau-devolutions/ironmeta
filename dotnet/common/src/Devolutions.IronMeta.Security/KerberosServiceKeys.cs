using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// The AES keys of a <see cref="KerberosServiceKey"/>, from its password (RFC 3962 4). They are kept for as long as it lives,
/// because each takes thousands of hashes.
/// </summary>
internal sealed class KerberosServiceKeys
{
    /// <summary>What Active Directory uses, and the default of RFC 3962.</summary>
    private const int Iterations = 4096;

    private static readonly ConditionalWeakTable<KerberosServiceKey, KerberosServiceKeys> s_keys = [];

    private KerberosServiceKeys(KerberosServiceKey service)
    {
        ArgumentException.ThrowIfNullOrEmpty(service.Realm, nameof(service));
        if (service.ServicePrincipalName is not { } name
            || !IsUnicode(name)
            || name.Contains('\0', StringComparison.Ordinal)
            || name.Contains('@', StringComparison.Ordinal)
            || Array.Exists(name.Split('/'), static component => component.Length == 0))
        {
            throw new ArgumentException(
                "the service principal name must be without a realm, a null character or an empty part", nameof(service));
        }

        if (AccountName.Of(service.Account).User is not { Length: > 0 } user || user.Contains('@', StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "the service's account needs its sAMAccountName, not a user principal name", nameof(service));
        }

        // Anyone can derive the keys of an empty password, and so make tickets for any user.
        if (service.Account.Password.Length == 0)
        {
            throw new ArgumentException("the service's account has no password", nameof(service));
        }

        var salt = Encoding.UTF8.GetBytes(service.Salt ?? DefaultSalt(service));
        Aes256 = Derive(service.Account.Password, salt, 32);
        Aes128 = Derive(service.Account.Password, salt, 16);
    }

    /// <summary>Whether it has no half of a surrogate pair, which UTF-8 cannot have.</summary>
    private static bool IsUnicode(string name)
    {
        foreach (var rune in name.EnumerateRunes())
        {
            if (rune == Rune.ReplacementChar)
            {
                return false;
            }
        }

        return true;
    }

    internal byte[] Aes256 { get; }

    internal byte[] Aes128 { get; }

    internal static KerberosServiceKeys Of(KerberosServiceKey service) =>
        s_keys.GetValue(service, static service => new KerberosServiceKeys(service));

    /// <summary>
    /// The salt of Active Directory (MS-KILE 3.1.1.2): the realm and the name, and for a computer a name made of both.
    /// </summary>
    internal static string DefaultSalt(KerberosServiceKey service)
    {
        var user = AccountName.Of(service.Account).User;
        var realm = service.Realm.ToUpperInvariant();
        return user.EndsWith('$')
            ? string.Create(CultureInfo.InvariantCulture, $"{realm}host{user[..^1].ToLowerInvariant()}.{realm.ToLowerInvariant()}")
            : realm + user;
    }

    internal static byte[] Derive(string password, byte[] salt, int length)
    {
        var secret = Encoding.UTF8.GetBytes(password);
        byte[] seed = [];
        try
        {
            seed = Rfc2898DeriveBytes.Pbkdf2(secret, salt, Iterations, HashAlgorithmName.SHA1, length);
            return KerberosSignature.DeriveKey(seed, "kerberos"u8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(seed);
        }
    }
}
