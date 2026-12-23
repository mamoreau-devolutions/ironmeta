using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Kerberos;

/// <summary>
/// The keys of a <see cref="KerberosServiceKey"/>, which are kept for as long as it lives.
/// </summary>
internal sealed class ServiceKeys
{
    private static readonly ConditionalWeakTable<KerberosServiceKey, ServiceKeys> s_keys = [];

    private readonly PasswordKeys _values;

    private ServiceKeys(KerberosServiceKey service)
    {
        ArgumentException.ThrowIfNullOrEmpty(service.Realm, nameof(service));
        if (service.ServicePrincipalName is not { } name
            || !Ascii.IsValid(name)
            || name.Contains('\0', StringComparison.Ordinal)
            || name.Contains('@', StringComparison.Ordinal)
            || name.Split('/') is not { } parts
            || parts.Contains(string.Empty))
        {
            throw new ArgumentException(
                "the service principal name must be in ASCII, without a realm or an empty part", nameof(service));
        }

        ArgumentNullException.ThrowIfNull(service.Account, nameof(service));
        if (AccountName.Of(service.Account).User is not { Length: > 0 } user || user.Contains('@', StringComparison.Ordinal))
        {
            throw new ArgumentException(
                "the service's account needs its sAMAccountName, not a user principal name", nameof(service));
        }

        // Anyone can derive the keys of an empty password, and so make tickets for any user.
        var password = service.Account.Password;
        if (password.Length == 0)
        {
            throw new ArgumentException("the service's account has no password", nameof(service));
        }

        if (NtlmComputations.IsHash(password))
        {
            throw new ArgumentException("Kerberos needs the password, not its NT hash", nameof(service));
        }

        Name = new PrincipalName(PrincipalName.Service, parts);
        _values = new PasswordKeys(password, service.Salt ?? GetDefaultSalt(service));
    }

    internal PrincipalName Name { get; }

    /// <exception cref="ArgumentException">The key cannot be one.</exception>
    internal static ServiceKeys Of(KerberosServiceKey service) =>
        s_keys.GetValue(service, static service => new ServiceKeys(service));

    /// <summary>
    /// The salt of Active Directory (MS-KILE 3.1.1.2): the realm and the name, and for a computer a name made of both.
    /// </summary>
    internal static string GetDefaultSalt(KerberosServiceKey service)
    {
        var user = AccountName.Of(service.Account).User;
        var realm = service.Realm.ToUpperInvariant();
        return user.EndsWith('$')
            ? string.Create(CultureInfo.InvariantCulture, $"{realm}host{user[..^1].ToLowerInvariant()}.{realm.ToLowerInvariant()}")
            : realm + user;
    }

    /// <inheritdoc cref="PasswordKeys.CreateKey"/>
    internal KerberosKey CreateKey(EncryptionType type) => _values.CreateKey(type);
}
