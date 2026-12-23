using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>
/// A smart card for the server to log the user on with, and where its key is (MS-CSSP 2.2.1.2.2). The names are those
/// that the server's Windows has for the card, which is redirected to it as a rule.
/// </summary>
public sealed class SmartCardCredential
{
    /// <summary><c>AT_KEYEXCHANGE</c>.</summary>
    private const int KeyExchange = 1;

    private const string RsaOid = "1.2.840.113549.1.1.1";

    public required string Pin { get; init; }

    /// <summary>
    /// What kind of key it is: see <see cref="GetKeySpec"/>. It is <c>AT_KEYEXCHANGE</c>, for RSA, unless it is set.
    /// </summary>
    public int KeySpec { get; init; } = KeyExchange;

    /// <summary>The type of the card; null to leave it out, as with the other names.</summary>
    public string? CardName { get; init; }

    public string? ReaderName { get; init; }

    /// <summary>The name of the key on the card.</summary>
    public string? ContainerName { get; init; }

    /// <summary>
    /// The library of Windows that knows the card, such as <c>Microsoft Smart Card Key Storage Provider</c>.
    /// </summary>
    public string? ProviderName { get; init; }

    /// <summary>The account, when the certificate does not name it.</summary>
    public string? UserName { get; init; }

    public string? Domain { get; init; }

    /// <summary>
    /// The <see cref="KeySpec"/> of a certificate's key: 0 for an elliptic curve, for Windows to find out itself, as
    /// any other would open it as a key for RSA.
    /// </summary>
    public static int GetKeySpec(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return certificate.PublicKey.Oid.Value == RsaOid ? KeyExchange : 0;
    }
}
