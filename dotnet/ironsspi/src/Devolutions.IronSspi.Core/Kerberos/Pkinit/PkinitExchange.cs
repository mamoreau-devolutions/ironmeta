using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Devolutions.IronSspi.Kerberos.Pkinit;

/// <summary>
/// What stands for the password of an account: a certificate with its private key, often on a smart card.
/// </summary>
/// <param name="Certificate">The caller's, who disposes it.</param>
/// <param name="Authorities">Whom to trust for the KDC, and nobody else; null for those of the system.</param>
/// <param name="KdcHostName">Whose certificate for a server is also enough; null to want one for a KDC.</param>
internal sealed record PkinitCredential(
    X509Certificate2 Certificate, X509Certificate2Collection? Authorities, string? KdcHostName);

/// <summary>
/// The client's side of PKINIT (RFC 4556) in one logon: it signs a new public key for the KDC, whose own one, signed
/// too, gives the key that the reply is encrypted with. The agreement is on an elliptic curve (RFC 5349).
/// </summary>
internal sealed class PkinitExchange(PkinitCredential credential) : IDisposable
{
    /// <summary>The first is what every KDC with elliptic curves has.</summary>
    private static readonly ECCurve[] s_curves =
        [ECCurve.NamedCurves.nistP256, ECCurve.NamedCurves.nistP384, ECCurve.NamedCurves.nistP521];

    private int _curve;
    private ECDiffieHellman _key = ECDiffieHellman.Create(s_curves[0]);

    public void Dispose() => _key.Dispose();

    /// <summary>Goes on to the next curve, for a KDC that does not accept this one.</summary>
    /// <returns>Whether there is one.</returns>
    internal bool TryNextCurve()
    {
        if (_curve + 1 == s_curves.Length)
        {
            return false;
        }

        _key.Dispose();
        _key = ECDiffieHellman.Create(s_curves[++_curve]);
        return true;
    }

    /// <param name="body">That of the request, encoded.</param>
    /// <param name="nonce">The number in the body.</param>
    /// <param name="freshnessToken">Of the KDC; null when it gave none.</param>
    internal PreAuthenticationData CreateRequest(byte[] body, uint nonce, DateTimeOffset now, byte[]? freshnessToken)
    {
        var pack = new AuthPack(now, nonce, body, _key.ExportSubjectPublicKeyInfo(), freshnessToken);
        try
        {
            return PkinitMessages.EncodeRequest(
                CmsSignedData.Sign(AuthPack.ContentType, pack.Encode(), credential.Certificate));
        }
        catch (CryptographicException e)
        {
            // The card is gone, its PIN is wrong, or the user does not want to give it.
            throw SspiError.LogonDenied("the private key of the certificate cannot be used", e);
        }
    }

    /// <summary>Checks who the KDC is, and returns the key of its reply.</summary>
    /// <param name="message">The <c>PA-PK-AS-REP</c>.</param>
    /// <param name="type">That of the encrypted part of the reply.</param>
    internal KerberosKey ReadReply(byte[] message, EncryptionType type, string realm, uint nonce, DateTimeOffset now)
    {
        using var signed = CmsSignedData.Verify(PkinitMessages.DecodeReply(message), KdcPublicKey.ContentType);
        KdcCertificate.Check(signed, realm, credential, now);
        var answer = KdcPublicKey.Decode(signed.Content);
        if (answer.Nonce != nonce)
        {
            throw SspiError.MessageAltered("the KDC's key is for another request");
        }

        var secret = Agree(_key, answer.PublicKey);
        try
        {
            return type.DeriveAgreedKey(secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    /// <summary>The secret that both sides have: the x-coordinate of the common point.</summary>
    /// <param name="point">The other side's, not compressed (SEC 1 2.3.3).</param>
    internal static byte[] Agree(ECDiffieHellman key, ReadOnlySpan<byte> point)
    {
        const byte uncompressed = 4;
        var size = (key.KeySize + 7) / 8;
        if (point.Length != (2 * size) + 1 || point[0] != uncompressed)
        {
            throw SspiError.InvalidToken("the public key of the KDC is not on the curve that it was asked for");
        }

        try
        {
            using var other = ECDiffieHellman.Create(new ECParameters
            {
                Curve = key.ExportParameters(includePrivateParameters: false).Curve,
                Q = new ECPoint { X = point.Slice(1, size).ToArray(), Y = point[(size + 1)..].ToArray() },
            });
            using var publicKey = other.PublicKey;
            return key.DeriveRawSecretAgreement(publicKey);
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            // .NET checks that the point is on the curve. On Windows it takes one that is not for a curve that it does
            // not have.
            throw SspiError.InvalidToken("the public key of the KDC is not on the curve that it was asked for", e);
        }
    }
}
