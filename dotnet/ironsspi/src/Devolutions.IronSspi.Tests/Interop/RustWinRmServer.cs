using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// A WinRM server with the CredSSP of sspi-rs: <c>cargo build -p ironwmi-server --all-features --example
/// wmi_test_server</c>, whose program <c>IRONWMI_TEST_RUST_SERVER</c> names. Without it, the tests are skipped.
/// </summary>
internal sealed class RustWinRmServer : IDisposable
{
    private const string Password = "s3cret!";

    private readonly DirectoryInfo _files = Directory.CreateTempSubdirectory("ironsspi");
    private readonly Process _process;

    private RustWinRmServer(string program)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = new CertificateRequest("CN=server.example.com", key, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
        var (certificatePath, keyPath) = (Path.Combine(_files.FullName, "cert"), Path.Combine(_files.FullName, "key"));
        File.WriteAllBytes(certificatePath, certificate.RawData);
        File.WriteAllBytes(keyPath, key.ExportPkcs8PrivateKey());
        var start = new ProcessStartInfo(
            program, ["--password", Password, "--cert", certificatePath, "--key", keyPath])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
        };
        _process = Process.Start(start)!;
    }

    internal static NetworkCredential Account => new("alice", Password, "TEST");

    internal Uri Url { get; private set; } = null!;

    internal static async Task<RustWinRmServer> StartAsync()
    {
        var program = Environment.GetEnvironmentVariable("IRONWMI_TEST_RUST_SERVER");
        Skip.If(string.IsNullOrEmpty(program), "IRONWMI_TEST_RUST_SERVER is not set");
        var server = new RustWinRmServer(program!);
        while (await server._process.StandardOutput.ReadLineAsync() is { } line && line != "ready")
        {
            if (line.StartsWith("WinRM ", StringComparison.Ordinal))
            {
                server.Url = new Uri($"http://{line[6..]}/wsman");
            }
        }

        Assert.NotNull(server.Url);
        return server;
    }

    /// <summary>
    /// Carries the records of the client in the headers of requests on one connection, until the server takes them all
    /// or refuses. Returns its last status.
    /// </summary>
    internal async Task<HttpStatusCode> CarryAsync(CredSsp.MemoryLink records)
    {
        const string scheme = "CredSSP ";
        using var handler = new SocketsHttpHandler { MaxConnectionsPerServer = 1, UseProxy = false };
        using var http = new HttpClient(handler);
        var status = HttpStatusCode.Unauthorized;
        while (await records.ReadPieceAsync() is { } flight)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, Url);
            request.Content = new StringContent(string.Empty, Encoding.UTF8, "application/soap+xml");
            Assert.True(request.Headers.TryAddWithoutValidation("Authorization", scheme + Convert.ToBase64String(flight)));
            using var response = await http.SendAsync(request);
            status = response.StatusCode;
            var answer = response.Headers.TryGetValues("WWW-Authenticate", out var values)
                ? values.FirstOrDefault(static value => value.StartsWith(scheme, StringComparison.Ordinal))
                : null;
            if (answer is null)
            {
                break;
            }

            await records.WriteAsync(Convert.FromBase64String(answer[scheme.Length..]));
        }

        records.Dispose();
        return status;
    }

    public void Dispose()
    {
        // It ends with its standard input.
        _process.StandardInput.Close();
        _process.WaitForExit(5000);
        _process.Dispose();
        _files.Delete(true);
    }
}
