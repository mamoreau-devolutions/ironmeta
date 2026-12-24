using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WinRm.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>
/// The server in one process with another TLS server that has the same certificate and asks for one of the client, as
/// <see cref="WinRmServer"/> does not. Windows would resume the TLS session of one with the other.
/// </summary>
public sealed class TlsSessionTests : IDisposable
{
    private static readonly TimeSpan Limit = TimeSpan.FromSeconds(30);

    private readonly Certificates _certificates = new();

    public void Dispose() => _certificates.Dispose();

    [Theory]
    [InlineData(SslProtocols.Tls12, true)]
    [InlineData(SslProtocols.Tls12, false)]
    [InlineData(SslProtocols.Tls13, true)]
    [InlineData(SslProtocols.Tls13, false)]
    public async Task WithAnotherServerThatAsksForCertificates(SslProtocols protocol, bool isWinRmFirst)
    {
        var certificate = _certificates.IssueServer();
        using var client = _certificates.Issue("client");
        var server = new WinRmServer(TestServer.Options(certificate: certificate), new WmiService(new Repository()));
        List<string> outcomes = [];
        List<string> expected = [];
        for (var i = 0; i < 6; i++)
        {
            var isWinRm = i % 2 == 0 == isWinRmFirst;
            foreach (var hasCertificate in (bool[])[false, true, false, true])
            {
                var name = $"{(isWinRm ? "WinRM" : "other")} {hasCertificate}: ";
                expected.Add(name + (isWinRm ? "HTTP/1.1 401" : hasCertificate ? client.Thumbprint : "no certificate"));
                try
                {
                    outcomes.Add(name + await AskAsync(hasCertificate ? client : null).WaitAsync(Limit));
                }
                catch (Exception e) when (e is IOException or AuthenticationException)
                {
                    outcomes.Add(name + e.Message);
                }

                async Task<string> AskAsync(X509Certificate2? own)
                {
                    using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
                    listener.Start();
                    using var near = new TcpClient();
                    await near.ConnectAsync((System.Net.IPEndPoint)listener.LocalEndpoint);
                    using var far = await listener.AcceptTcpClientAsync();
                    var serving = isWinRm
                        ? server.ServeAsync(far.GetStream(), WinRmServerTls.Accept)
                        : TellCertificateAsync(far.GetStream(), certificate);
                    string answer;
                    await using (var tls = new SslStream(near.GetStream()))
                    {
                        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                        {
                            TargetHost = "localhost",
                            EnabledSslProtocols = protocol,
                            ClientCertificates = own is null ? null : [own],
                            RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        });
                        await tls.WriteAsync("POST /wsman HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
                        var octets = new byte[4096];
                        var count = await tls.ReadAtLeastAsync(octets, 12, throwOnEndOfStream: false);
                        answer = Encoding.ASCII.GetString(octets, 0, count);
                        answer = isWinRm ? answer[..Math.Min(12, count)] : answer;
                    }

                    // The end of the connection is of no interest.
                    await Record.ExceptionAsync(() => serving);
                    return answer;
                }
            }
        }

        Assert.Equal(string.Join('\n', expected), string.Join('\n', outcomes));
    }

    private static async Task TellCertificateAsync(Stream stream, SslStreamCertificateContext certificate)
    {
        await using var tls = new SslStream(stream);
        await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificateContext = certificate,
            ClientCertificateRequired = true,

            // As the other server has: Windows keeps sessions by certificate and protocols.
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            RemoteCertificateValidationCallback = (_, _, _, _) => true,
        });
        await tls.ReadAtLeastAsync(new byte[4096], 1);
        var client = tls.RemoteCertificate as X509Certificate2;
        await tls.WriteAsync(Encoding.ASCII.GetBytes(client?.Thumbprint ?? "no certificate"));
    }
}
