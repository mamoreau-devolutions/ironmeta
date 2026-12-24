using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronSsh.Connector;

namespace Devolutions.IronSsh;

/// <summary>
/// Logs in with the RSA and ECDSA keys of X.509 certificates, such as those of the user's store, where Windows also puts those of a
/// smart card. The private keys stay where they are. The server gets the plain public key, not the certificate. Use it as
/// <see cref="SshClientOptions.Agent"/>.
/// </summary>
public sealed class X509KeyAgent : ISshAgent, IDisposable
{
    private readonly List<(SshAgentIdentity Identity, X509Certificate2 Certificate)> _keys = [];
    private readonly string? _pin;
    private readonly bool _ownsCertificates;

    /// <param name="certificates">Those without a private key, or with one of another kind, are left out. They stay the caller's.</param>
    /// <param name="pin">
    /// The PIN of the smart card, on Windows; without it, Windows asks. Every key that signs gets it, so give it with the
    /// certificates of one card only.
    /// </param>
    public X509KeyAgent(IEnumerable<X509Certificate2> certificates, string? pin = null)
        : this(certificates, pin, false)
    {
    }

    private X509KeyAgent(IEnumerable<X509Certificate2> certificates, string? pin, bool ownsCertificates)
    {
        ArgumentNullException.ThrowIfNull(certificates);
        (_pin, _ownsCertificates) = (pin, ownsCertificates);
        foreach (var certificate in certificates)
        {
            if (certificate.HasPrivateKey && GetPublicKey(certificate) is { } publicKey)
            {
                var comment = certificate.GetNameInfo(X509NameType.SimpleName, false);
                _keys.Add((new SshAgentIdentity(publicKey, comment), certificate));
            }
            else if (ownsCertificates)
            {
                certificate.Dispose();
            }
        }
    }

    /// <summary>
    /// The certificates in the personal store of the current user, or only the one with this SHA-1 thumbprint: a server allows few
    /// attempts.
    /// </summary>
    /// <param name="thumbprint">In hexadecimal.</param>
    /// <param name="pin">The PIN of the smart card, on Windows; without it, Windows asks. Only with a thumbprint.</param>
    /// <exception cref="SshException">The store cannot be read (<see cref="SshError.Agent"/>).</exception>
    public static X509KeyAgent FromUserStore(string? thumbprint = null, string? pin = null)
    {
        if (pin != null && thumbprint == null)
        {
            throw new ArgumentException("A PIN is for the card of one certificate.", nameof(pin));
        }

        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
            return new X509KeyAgent(
                store.Certificates.Where(certificate =>
                {
                    var isWanted = thumbprint == null
                        || certificate.Thumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase);
                    if (!isWanted)
                    {
                        certificate.Dispose();
                    }

                    return isWanted;
                }),
                pin,
                true);
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException)
        {
            throw Error($"the certificates of the user: {e.Message}", e);
        }
    }

    public Task<IReadOnlyList<SshAgentIdentity>> GetIdentitiesAsync(CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<SshAgentIdentity>>([.. _keys.Select(key => key.Identity)]);

    /// <inheritdoc/>
    public async Task<byte[]> SignAsync(
        byte[] publicKey, byte[] data, string algorithm, CancellationToken cancellationToken = default)
    {
        var (_, certificate) = _keys.Find(key => key.Identity.PublicKey.AsSpan().SequenceEqual(publicKey));
        if (certificate == null)
        {
            throw Error("no such key");
        }

        // The card may take its time, and Windows may ask for its PIN.
        var hash = KeyBlobs.GetHash(algorithm);
        return await Task.Run(() => Sign(certificate, data, algorithm, hash), CancellationToken.None).WaitAsync(cancellationToken)
            .ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_ownsCertificates)
        {
            _keys.ForEach(key => key.Certificate.Dispose());
        }
    }

    private static byte[]? GetPublicKey(X509Certificate2 certificate)
    {
        try
        {
            using var rsa = certificate.GetRSAPublicKey();
            if (rsa != null)
            {
                var parameters = rsa.ExportParameters(false);
                return KeyBlobs.Rsa(parameters.Exponent, parameters.Modulus);
            }

            using var ecdsa = certificate.GetECDsaPublicKey();
            if (ecdsa != null)
            {
                var parameters = ecdsa.ExportParameters(false);
                var curve = parameters.Curve.Oid;
                return KeyBlobs.Ecdsa(
                    curve?.Value ?? Oid.FromFriendlyName(curve?.FriendlyName ?? "", OidGroup.PublicKeyAlgorithm).Value,
                    [4, .. parameters.Q.X!, .. parameters.Q.Y!]);
            }
        }
        catch (CryptographicException)
        {
            // A kind of key that .NET does not know.
        }

        return null;
    }

    private byte[] Sign(X509Certificate2 certificate, byte[] data, string algorithm, HashAlgorithmName hash)
    {
        try
        {
            using var rsa = certificate.GetRSAPrivateKey();
            if (rsa != null)
            {
                SetPin((rsa as RSACng)?.Key);
                return KeyBlobs.Signature(algorithm, rsa.SignData(data, hash, RSASignaturePadding.Pkcs1));
            }

            using var ecdsa = certificate.GetECDsaPrivateKey() ?? throw Error("the certificate has no private key");
            SetPin((ecdsa as ECDsaCng)?.Key);
            return KeyBlobs.Signature(
                algorithm, ecdsa.SignData(data, hash, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        }
        catch (CryptographicException e)
        {
            throw Error(e.Message, e);
        }
    }

    private void SetPin(CngKey? key)
    {
        if (_pin == null)
        {
            return;
        }

        if (!OperatingSystem.IsWindows() || key == null)
        {
            throw Error("a key that does not take a PIN");
        }

        key.SetProperty(new CngProperty("SmartCardPin", Encoding.Unicode.GetBytes(_pin + "\0"), CngPropertyOptions.None));
    }

    private static SshException Error(string message, Exception? inner = null) => new(SshError.Agent, message, inner);
}
