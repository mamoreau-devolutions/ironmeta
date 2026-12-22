using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Xunit;

namespace Devolutions.IronWmi.Tests.Interop;

/// <summary>
/// The Rust test server: <c>cargo build -p ironwmi-server --all-features --example wmi_test_server</c>, whose program
/// <c>IRONWMI_TEST_RUST_SERVER</c> names. Without it, the tests are skipped.
/// </summary>
internal sealed class RustServer : IDisposable
{
    public const string Password = "s3cret!";

    private readonly Process _process;
    private readonly DirectoryInfo _files;

    private RustServer(Process process, DirectoryInfo files, X509Certificate2 certificate)
    {
        _process = process;
        _files = files;
        Certificate = certificate;
    }

    public static NetworkCredential Account => new("alice", Password, "TEST");

    /// <summary>Self-signed, for <c>127.0.0.1</c>.</summary>
    public X509Certificate2 Certificate { get; }

    public int WinRmPort { get; private set; }

    public int HttpsPort { get; private set; }

    public int DcomPort { get; private set; }

    public static async Task<RustServer> StartAsync()
    {
        var program = Environment.GetEnvironmentVariable("IRONWMI_TEST_RUST_SERVER");
        Skip.If(string.IsNullOrEmpty(program), "IRONWMI_TEST_RUST_SERVER is not set");
        var files = Directory.CreateTempSubdirectory("ironwmi");
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var certificate = SelfSigned(key);
        var (certificatePath, keyPath) = (Path.Combine(files.FullName, "cert"), Path.Combine(files.FullName, "key"));
        await File.WriteAllBytesAsync(certificatePath, certificate.RawData);
        await File.WriteAllBytesAsync(keyPath, key.ExportPkcs8PrivateKey());
        var process = Process.Start(new ProcessStartInfo(
            program!,
            ["--password", Password, "--cert", certificatePath, "--key", keyPath])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        })!;
        var server = new RustServer(process, files, certificate);
        while (await process.StandardOutput.ReadLineAsync() is { } line && line != "ready")
        {
            var parts = line.Split(' ');
            var port = IPEndPoint.Parse(parts[1]).Port;
            switch (parts[0])
            {
                case "WinRM":
                    server.WinRmPort = port;
                    break;
                case "HTTPS":
                    server.HttpsPort = port;
                    break;
                default:
                    server.DcomPort = port;
                    break;
            }
        }

        Assert.NotEqual(0, server.DcomPort);
        return server;
    }

    private static X509Certificate2 SelfSigned(ECDsa key)
    {
        var request = new CertificateRequest($"CN=ironwmi test {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    public void Dispose()
    {
        // It ends with its standard input.
        _process.StandardInput.Close();
        _process.WaitForExit(5000);
        _process.Dispose();
        Certificate.Dispose();
        _files.Delete(true);
    }
}
