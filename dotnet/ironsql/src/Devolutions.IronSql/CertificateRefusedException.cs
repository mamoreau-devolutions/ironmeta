using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronSql;

/// <summary>The certificate of a server was refused, and why.</summary>
/// <param name="number">The error of SChannel for it, which SqlClient has as its number.</param>
internal sealed class CertificateRefusedException(string message, int number) : AuthenticationException(message)
{
    /// <summary>SEC_E_WRONG_PRINCIPAL.</summary>
    internal const int WrongPrincipal = unchecked((int)0x80090322);

    /// <summary>SEC_E_UNTRUSTED_ROOT.</summary>
    internal const int UntrustedRoot = unchecked((int)0x80090325);

    /// <summary>SEC_E_CERT_UNKNOWN.</summary>
    internal const int CertificateUnknown = unchecked((int)0x80090327);

    /// <summary>SEC_E_CERT_EXPIRED.</summary>
    internal const int CertificateExpired = unchecked((int)0x80090328);

    public int Number { get; } = number;

    /// <summary>What is wrong with a certificate, with everything in the text and the first in the number.</summary>
    public static CertificateRefusedException For(X509Chain? chain, SslPolicyErrors errors)
    {
        List<(int Number, string Text)> reasons = [];
        if ((errors & SslPolicyErrors.RemoteCertificateNotAvailable) != 0)
        {
            reasons.Add((CertificateUnknown, "The server has no certificate."));
        }

        if ((errors & SslPolicyErrors.RemoteCertificateChainErrors) != 0)
        {
            var status = X509ChainStatusFlags.NoError;
            foreach (var part in chain?.ChainStatus ?? [])
            {
                status |= part.Status;
            }

            if ((status & (X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain)) != 0)
            {
                reasons.Add((UntrustedRoot, "The certificate chain was issued by an authority that is not trusted."));
            }

            if ((status & X509ChainStatusFlags.NotTimeValid) != 0)
            {
                reasons.Add((CertificateExpired, "The received certificate has expired."));
            }

            if (reasons.Count == 0)
            {
                reasons.Add((CertificateUnknown, $"The certificate chain is not valid: {status}."));
            }
        }

        if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
        {
            reasons.Add((WrongPrincipal, "The target principal name is incorrect."));
        }

        return reasons.Count == 0
            ? new(message: "The certificate is not the one that is expected of the server.", CertificateUnknown)
            : new(string.Join(' ', reasons.Select(reason => reason.Text)), reasons[0].Number);
    }
}
