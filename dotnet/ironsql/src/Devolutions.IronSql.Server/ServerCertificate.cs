using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSql.Server;

/// <summary>The certificate of a server, ready for TLS.</summary>
internal sealed class ServerCertificate : IDisposable
{
    private readonly X509Certificate2 _given;
    private readonly X509Certificate2 _used;

    /// <param name="certificate">The certificate with its private key, which the caller still owns.</param>
    /// <param name="intermediates">The authorities between it and the root, which clients are sent.</param>
    public ServerCertificate(X509Certificate2 certificate, X509Certificate2Collection? intermediates = null)
    {
        // As TLS later: Windows may refuse the key and the chain to a user whom the caller impersonates.
        using var process = ProcessUser.Enter();
        _given = certificate;
        _used = WithUsableKey(certificate);
        Context = SslStreamCertificateContext.Create(_used, intermediates, offline: true);
    }

    public SslStreamCertificateContext Context { get; }

    public void Dispose()
    {
        if (!ReferenceEquals(_given, _used))
        {
            _used.Dispose();
        }
    }

    // On Windows, TLS cannot use a key that exists only in memory, such as that of a new self-signed certificate: a
    // copy imported from PKCS#12 has its key in a file until it is disposed of.
    private static X509Certificate2 WithUsableKey(X509Certificate2 certificate)
    {
        if (!OperatingSystem.IsWindows() || !HasEphemeralKey(certificate))
        {
            return certificate;
        }

        var pkcs12 = certificate.Export(X509ContentType.Pkcs12);
        try
        {
#if NET9_0_OR_GREATER
            return X509CertificateLoader.LoadPkcs12(pkcs12, null);
#else
            return new X509Certificate2(pkcs12);
#endif
        }
        finally
        {
            CryptographicOperations.ZeroMemory(pkcs12);
        }

        static bool HasEphemeralKey(X509Certificate2 certificate)
        {
            using AsymmetricAlgorithm? key =
                (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey();
            return OperatingSystem.IsWindows() && key switch
            {
                RSACng rsa => rsa.Key.IsEphemeral,
                ECDsaCng ecdsa => ecdsa.Key.IsEphemeral,
                _ => false,
            };
        }
    }
}
