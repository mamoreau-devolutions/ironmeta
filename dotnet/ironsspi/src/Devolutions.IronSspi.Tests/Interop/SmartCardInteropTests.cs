using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos.Pkinit;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// The client of sspi-rs with its smart card in software, at our KDC. The environment of the process tells it about the
/// card, and it asks for nothing else then: so it has a process of its own.
/// </summary>
public sealed class SmartCardInteropTests
{
    private const string Pin = "12345678";
    private const string CardVariable = "SSPI_SCARD_TYPE";
    private const string UserVariable = "WINSCARD_CERTIFICATE_FILE_DATA";
    private const string KdcVariable = "IRONSSPI_TEST_KDC_CERTIFICATE";
    private const string KdcKeyVariable = "IRONSSPI_TEST_KDC_KEY";
    private const string DigestVariable = "IRONSSPI_TEST_KDC_DIGEST";

    /// <summary>It wants a certificate for an elliptic curve of the user to agree on one.</summary>
    [Theory]
    [InlineData("rsa", "SHA1")]
    [InlineData("rsa", "SHA256")]
    [InlineData("nistP256", "SHA256")]
    [InlineData("nistP384", "SHA384")]
    public async Task LogsOnTheClientOfSspiRs(string key, string digest)
    {
        using var certificate = TestPki.Issue(key, static names => names.AddDnsName("example.com"));
        var assembly = typeof(SmartCardInteropTests).Assembly.Location;
        var filter = $"FullyQualifiedName={typeof(SmartCardInteropTests).FullName}.{nameof(AuthenticatesInItsProcess)}";
        var start = new ProcessStartInfo(
            Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") ?? "dotnet",
            ["vstest", assembly, $"--TestCaseFilter:{filter}"])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var (name, value) in new[]
        {
            (CardVariable, "emulated"),
            (UserVariable, Convert.ToBase64String(TestPki.User.RawData)),
            ("WINSCARD_PRIVATE_KEY_FILE_DATA", ExportKey(TestPki.User)),
            ("WINSCARD_SMARTCARD_PIN", Pin),
            ("WINSCARD_SMARTCARD_CONTAINER_NAME", "container"),
            ("WINSCARD_SMARTCARD_READER_NAME", "reader"),
            ("SSPI_SCARD_CA_CERT_DATA", Convert.ToBase64String(TestPki.Authority.RawData)),
            (KdcVariable, Convert.ToBase64String(certificate.RawData)),
            (KdcKeyVariable, ExportKey(certificate)),
            (DigestVariable, digest),
            ("VSTEST_CONNECTION_TIMEOUT", "30"),
            ("DOTNET_CLI_UI_LANGUAGE", "en"),
        })
        {
            start.Environment[name] = value;
        }

        // The runner and its host talk over TCP, which Windows loses now and then on its way to itself. No test ran then.
        var (exitCode, output) = await RunAsync(start);
        for (var attempt = 1; attempt < 3 && output.Contains("failed to connect to testhost process"); attempt++)
        {
            (exitCode, output) = await RunAsync(start);
        }

        Assert.True(exitCode == 0, output);
        Assert.Matches(@"Passed: +2\b", output);
    }

    private static async Task<(int ExitCode, string Output)> RunAsync(ProcessStartInfo start)
    {
        using var process = Process.Start(start)!;
        using var limit = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(limit.Token);
            var errors = process.StandardError.ReadToEndAsync(limit.Token);
            await process.WaitForExitAsync(limit.Token);
            return (process.ExitCode, await output + await errors);
        }
        finally
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
    }

    [SkippableTheory]
    [InlineData("Kerberos")]
    [InlineData("Negotiate")]
    public async Task AuthenticatesInItsProcess(string package)
    {
        Skip.If(
            Environment.GetEnvironmentVariable(CardVariable) is null || Environment.GetEnvironmentVariable(KdcVariable) is null,
            "the other test runs it");
        using var user = X509CertificateLoader.LoadCertificate(ReadVariable(UserVariable));
        using var certificate = LoadKdc();
        var pkinit = new PkinitKdc(certificate, user)
        {
            Algorithm = new SignatureAlgorithm(
                certificate.GetRSAPublicKey() is not null,
                new[] { DigestAlgorithm.Sha1, DigestAlgorithm.Sha256, DigestAlgorithm.Sha384 }
                    .Single(static digest => digest.Name.Name == Environment.GetEnvironmentVariable(DigestVariable))),
        };
        await using var listener = new KdcListener(new TestKdc { Pkinit = pkinit, IsForAnyClient = true });
        using var client = new SspiPeer(
            false, package, new NetworkCredential("alice@example.com", Pin), TestKdc.ServiceName, 0, listener.Url);
        using var server = ManagedSecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = Enum.Parse<SecurityPackage>(package),
            Accounts = [],
            KerberosKey = TestKdc.Service,
        });
        byte[] token = [];
        while (!server.IsComplete || !client.IsComplete)
        {
            token = client.Step(token);
            token = server.IsComplete ? token : (await server.StepAsync(token)).Token.ToArray();
        }

        Assert.Equal("alice@EXAMPLE.COM", server.ClientName);
        Assert.Equal(["nistP256"], pkinit.Attempts);
        client.ExchangeMessages(server);
    }

    private static X509Certificate2 LoadKdc()
    {
        using var certificate = X509CertificateLoader.LoadCertificate(ReadVariable(KdcVariable));
        var encoded = ReadVariable(KdcKeyVariable);
        if (certificate.GetRSAPublicKey() is not null)
        {
            using var rsa = RSA.Create();
            rsa.ImportPkcs8PrivateKey(encoded, out _);
            return certificate.CopyWithPrivateKey(rsa);
        }

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportPkcs8PrivateKey(encoded, out _);
        return certificate.CopyWithPrivateKey(ecdsa);
    }

    private static byte[] ReadVariable(string name) => Convert.FromBase64String(Environment.GetEnvironmentVariable(name)!);

    private static string ExportKey(X509Certificate2 certificate)
    {
        using AsymmetricAlgorithm key =
            (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey()!;
        return Convert.ToBase64String(key.ExportPkcs8PrivateKey());
    }
}
