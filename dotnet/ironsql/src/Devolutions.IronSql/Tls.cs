using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>TLS to SQL Server.</summary>
internal static class Tls
{
    /// <summary>What a client of TDS 8.0 offers, so that the server knows what comes.</summary>
    private static readonly SslApplicationProtocol Tds8 = new("tds/8.0");

    /// <summary>
    /// The largest write that <see cref="SslStream"/> makes one record of. On Android it cuts them at 2,048 bytes
    /// (dotnet/runtime#95295), and SQL Server ends sessions whose packets are cut.
    /// </summary>
    public static int MaxWrite => OperatingSystem.IsAndroid() ? 2048 : 16 * 1024;

    /// <summary>Does the handshake over <paramref name="connection"/>.</summary>
    /// <param name="inPreLogin">Whether it travels in PRELOGIN packets (TDS 7.x), rather than come first (TDS 8.0).</param>
    /// <param name="loginOnly">Whether only the login is encrypted.</param>
    public static async ValueTask<(TlsStream Tls, PreLoginStream Inner)> Handshake(
        bool async,
        Stream connection,
        SqlConfig config,
        ClientOptions options,
        bool inPreLogin,
        bool loginOnly,
        Deadline deadline)
    {
        var inner = new PreLoginStream(connection, inPreLogin);
        var tls = new TlsStream(inner, leaveTransportOpen: true);
        CertificateRefusedException? refused = null;
        var authentication = new SslClientAuthenticationOptions
        {
            TargetHost = config.TlsServerName,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,

            // SQL Server knows no resumption, and a resumed session gives no certificate to check.
            AllowTlsResume = false,

            // Session tickets of TLS 1.3 would come after the handshake, where no PRELOGIN packet can carry them.
            EnabledSslProtocols = inPreLogin ? SslProtocols.Tls12 : SslProtocols.Tls12 | SslProtocols.Tls13,
            ApplicationProtocols = inPreLogin ? null : [Tds8],
            RemoteCertificateValidationCallback = (sender, certificate, chain, errors) =>
            {
                var isAccepted = Validate(config, options, loginOnly, deadline, sender, certificate, chain, errors);
                refused = isAccepted ? null : CertificateRefusedException.For(chain, errors);
                return isAccepted;
            },
        };
        try
        {
            // Windows may refuse TLS to a user whom the caller impersonates. There is no client certificate that would be theirs.
            await ProcessUser.RunAsync(() =>
            {
                if (async)
                {
                    return tls.AuthenticateAsClientAsync(authentication, deadline.Token);
                }

                tls.AuthenticateAsClient(authentication);
                return Task.CompletedTask;
            }).ConfigureAwait(false);
            await inner.StopWrapping(async).ConfigureAwait(false);
            return (tls, inner);
        }
        catch (AuthenticationException) when (refused is not null)
        {
            // SslStream says only that the callback refused it.
            await tls.DisposeAsync().ConfigureAwait(false);
            throw refused;
        }
        catch
        {
            await tls.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static bool Validate(
        SqlConfig config,
        ClientOptions options,
        bool loginOnly,
        Deadline deadline,
        object sender,
        X509Certificate? certificate,
        X509Chain? chain,
        SslPolicyErrors errors)
    {
        if (certificate is null)
        {
            return false;
        }

        var der = certificate.GetRawCertData();
        if (config.ServerCertificateSha256 is { } pin)
        {
            return CryptographicOperations.FixedTimeEquals(SHA256.HashData(der), pin);
        }

        if (config.ServerCertificate is { } path)
        {
            // A file that the user can read, not the process.
            using var expected = ProcessUser.RunAsCaller(() => LoadCertificate(path));
            return expected.RawDataMemory.Span.SequenceEqual(der);
        }

        if (errors == SslPolicyErrors.None)
        {
            return true;
        }

        // As SqlClient does: Encrypt=Strict always checks, and Encrypt=False never does, since it accepts servers without
        // any encryption. A token is worth more than the login to one server, and must not go to just anyone.
        var isUnchecked = loginOnly || config.Encryption == EncryptionMode.Off;
        if ((isUnchecked && !config.Credentials.IsFederated)
            || (config.TrustServerCertificate && config.Encryption != EncryptionMode.Strict))
        {
            return true;
        }

        if (options.CertificateValidation is not { } decide)
        {
            return false;
        }

        deadline.Pause();
        try
        {
            return ProcessUser.RunAsCaller(() => decide(sender, certificate, chain, errors));
        }
        finally
        {
            deadline.Resume();
        }
    }

    internal static X509Certificate2 LoadCertificate(string path)
    {
        var data = File.ReadAllBytes(path);
        return data.AsSpan().StartsWith("-----BEGIN"u8)
            ? X509Certificate2.CreateFromPem(System.Text.Encoding.UTF8.GetString(data))
#if NET9_0_OR_GREATER
            : X509CertificateLoader.LoadCertificate(data);
#else
            : new X509Certificate2(data);
#endif
    }
}
