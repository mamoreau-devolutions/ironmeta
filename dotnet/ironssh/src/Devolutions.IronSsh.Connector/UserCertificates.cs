using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;

namespace Devolutions.IronSsh.Connector;

/// <summary>Why <see cref="UserCertificates.Check"/> refused a key.</summary>
public enum UserCertificateError
{
    None,

    /// <summary>The blob does not parse, or the authority's signature does not verify.</summary>
    Malformed,

    /// <summary>A plain key.</summary>
    NotACertificate,

    HostCertificate,

    /// <summary>Signed by an authority that is not trusted.</summary>
    UntrustedAuthority,

    /// <summary>Not yet or no longer valid.</summary>
    OutsideValidity,

    /// <summary>The user is not among the principals; a certificate without principals is refused.</summary>
    Principal,

    /// <summary>A critical option that the caller does not honour.</summary>
    CriticalOption,
}

/// <summary>Checks the certificates presented for <c>publickey</c>, as sshd does with <c>TrustedUserCAKeys</c>.</summary>
public static class UserCertificates
{
    /// <summary>
    /// Checks a certificate for a login. The request's own signature is checked apart, with the certified key. The login may do
    /// only what <see cref="SshCertificate.Extensions"/> permit (<c>permit-pty</c>, <c>permit-port-forwarding</c>,
    /// <c>permit-agent-forwarding</c>, <c>permit-X11-forwarding</c>), which is for the caller to see to as well.
    /// </summary>
    /// <param name="publicKey">The key blob of the <c>publickey</c> request.</param>
    /// <param name="user">The user, who must be one of the principals.</param>
    /// <param name="trustedAuthorities">The blobs of the trusted authorities' public keys.</param>
    /// <param name="honouredOptions">The critical options that the caller enforces.</param>
    /// <param name="now">The time of the login.</param>
    /// <param name="key">The parsed key, with its certificate, when the result is <see cref="UserCertificateError.None"/>.</param>
    /// <param name="algorithms">The key types to accept.</param>
    public static UserCertificateError Check(
        ReadOnlySpan<byte> publicKey,
        string user,
        IEnumerable<byte[]> trustedAuthorities,
        IReadOnlyCollection<string> honouredOptions,
        DateTimeOffset now,
        out HostKey? key,
        SshAlgorithms? algorithms = null)
    {
        key = null;
        HostKey parsed;
        try
        {
            parsed = HostKey.Parse(publicKey, algorithms);
        }
        catch (WireFormatException)
        {
            return UserCertificateError.Malformed;
        }

        if (parsed.Certificate is not { } certificate)
        {
            return UserCertificateError.NotACertificate;
        }

        if (certificate.IsHost)
        {
            return UserCertificateError.HostCertificate;
        }

        if (!trustedAuthorities.Any(authority => authority.AsSpan().SequenceEqual(certificate.AuthorityKey)))
        {
            return UserCertificateError.UntrustedAuthority;
        }

        if (!certificate.IsValidAt(now))
        {
            return UserCertificateError.OutsideValidity;
        }

        if (!certificate.Principals.Contains(user))
        {
            return UserCertificateError.Principal;
        }

        if (certificate.CriticalOptions.Any(option => !honouredOptions.Contains(option.Name)))
        {
            return UserCertificateError.CriticalOption;
        }

        key = parsed;
        return UserCertificateError.None;
    }
}
