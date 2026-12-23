using System.Net.Security;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Tests.Server;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

public class TlsStreamTests
{
    /// <summary>
    /// One side ends its writing while it decrypts what the other sends without a pause. A mere
    /// <see cref="SslStream"/> ends the process here.
    /// </summary>
    [Fact]
    public async Task EndsItsWritingWhileItReads()
    {
        using var certificates = new Certificates();
        var certificate = certificates.IssueServer();
        await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            for (var i = 0; i < 250; i++)
            {
                await RunAsync(certificate);
            }
        }))).WaitAsync(TimeSpan.FromMinutes(2));
    }

    private static async Task RunAsync(SslStreamCertificateContext certificate)
    {
        var (near, far) = Duplex.Create();
        await using var peer = new SslStream(far);
        using var timeout = new ConnectTimeout(ScriptedServer.Patience, CancellationToken.None);
        var accepting = peer.AuthenticateAsServerAsync(
            new SslServerAuthenticationOptions { ServerCertificateContext = certificate });
        await using var tls = await Tls.ConnectAsync(
            near,
            "localhost",
            new LdapTlsOptions { TrustServerCertificate = true },
            timeout);
        await accepting;
        using var stop = new CancellationTokenSource();
        var sending = Task.Run(SendAsync);
        var hasReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var reading = Task.Run(ReceiveAsync);
        await hasReceived.Task.WaitAsync(ScriptedServer.Patience);
        await tls.ShutdownAsync().WaitAsync(ScriptedServer.Patience);
        await stop.CancelAsync();
        await reading;
        await sending;

        async Task SendAsync()
        {
            var data = new byte[1000];
            try
            {
                while (!stop.IsCancellationRequested)
                {
                    await peer.WriteAsync(data, stop.Token);
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException)
            {
                // The test is over.
            }
        }

        async Task ReceiveAsync()
        {
            var buffer = new byte[500];
            var left = Random.Shared.Next(20_000, 100_000);
            try
            {
                while (await tls.ReadAsync(buffer, stop.Token) is > 0 and var count)
                {
                    left -= count;
                    if (left <= 0)
                    {
                        hasReceived.TrySetResult();
                    }
                }
            }
            catch (Exception e) when (e is IOException or OperationCanceledException)
            {
                // The test is over; or Windows, which decrypts nothing more.
            }
        }
    }
}
