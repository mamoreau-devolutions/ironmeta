using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.CredSsp;
using Xunit;

namespace Devolutions.IronSspi.Tests.CredSsp;

/// <summary>What our client of CredSSP takes from .NET's TLS, whose check of the certificate accepts any.</summary>
public sealed class CredSspTlsTests
{
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(60);

    /// <summary>The proof of the public key says nothing about a server that has the certificate without its key.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task EndsTheHandshakeWithoutTheKeyOfTheCertificate(bool isTls13, bool isRsa)
    {
        using var certificate = TlsPair.CreateCertificate(isRsa);
        using var other = TlsPair.CreateCertificate(isRsa);
        using var key = GetKey(other);
        var (link, records) = MemoryLink.Create();
        using var tls = new SslStream(link);
        using var server = new ScriptedTlsServer(records, [certificate.RawData], key, isTls13);
        var serving = server.AuthenticateAsync();

        await Assert.ThrowsAsync<AuthenticationException>(() => TlsPair.AuthenticateAsClientAsync(tls).WaitAsync(s_limit));
        await tls.DisposeAsync();

        await Assert.ThrowsAnyAsync<IOException>(() => serving.WaitAsync(s_limit));
        Assert.False(tls.IsAuthenticated);

        // Nothing but its greeting came, not even its own key.
        Assert.All(server.Received, static type => Assert.Equal(1, type));
    }

    /// <summary>The same server with the key, and what else it may send.</summary>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(true, true, true)]
    [InlineData(true, true, false, 24)]
    [InlineData(false, true, false, 24)]
    public async Task LogsOn(bool isTls13, bool isRsa, bool hasTickets = false, int others = 0)
    {
        using var certificate = TlsPair.CreateCertificate(isRsa);
        using var key = GetKey(certificate);
        var chain = Enumerable.Repeat(certificate.RawData, others + 1).ToArray();
        var (link, records) = MemoryLink.Create();
        using var tls = new SslStream(link);
        using var server = new ScriptedTlsServer(records, chain, key, isTls13);
        using var acceptor = Peers.Server(SecurityPackage.Negotiate);
        using var initiator = Peers.Client(SecurityPackage.Negotiate);
        var credSsp = new CredSspServer(acceptor, certificate.GetPublicKey());
        var serving = ServeAsync();
        await TlsPair.AuthenticateAsClientAsync(tls).WaitAsync(s_limit);
        Assert.Equal(isTls13 ? SslProtocols.Tls13 : SslProtocols.Tls12, tls.SslProtocol);

        await CredSspStream.AuthenticateAsClientAsync(tls, initiator, Peers.Account).WaitAsync(s_limit);

        await serving.WaitAsync(s_limit);
        Assert.Equal(Peers.Password, credSsp.Credential!.Password);
        Assert.Equal(others > 0, chain.Sum(static one => one.Length) > 16384);
        await CheckEndAsync(tls, server);

        async Task ServeAsync()
        {
            await server.AuthenticateAsync();
            await server.ServeAsync(credSsp, hasTickets ? server.WriteTicketAsync : null);
        }
    }

    /// <summary>What comes after the end is not of the session.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReadsNothingAfterTheEnd(bool isTls13)
    {
        using var certificate = TlsPair.CreateCertificate(isRsa: true);
        using var key = GetKey(certificate);
        var (link, records) = MemoryLink.Create();
        using var tls = new SslStream(link);
        using var server = new ScriptedTlsServer(records, [certificate.RawData], key, isTls13);
        using var acceptor = Peers.Server(SecurityPackage.Ntlm);
        using var initiator = Peers.Client(SecurityPackage.Ntlm);
        var serving = ServeAsync();
        await TlsPair.AuthenticateAsClientAsync(tls).WaitAsync(s_limit);

        await Assert.ThrowsAnyAsync<IOException>(
            () => CredSspStream.AuthenticateAsClientAsync(tls, initiator, Peers.Account).WaitAsync(s_limit));

        await serving.WaitAsync(s_limit);

        async Task ServeAsync()
        {
            await server.AuthenticateAsync();
            var step = await new CredSspServer(acceptor, certificate.GetPublicKey()).StepAsync(await server.ReadAsync());
            await server.CloseAsync();
            await server.WriteAsync(step.Token);
        }
    }

    /// <summary>The result of Remote Desktop, the end of the session, and something behind it.</summary>
    private static async Task CheckEndAsync(SslStream tls, ScriptedTlsServer server)
    {
        await server.WriteAsync(new byte[4]);
        await server.CloseAsync();
        await server.WriteAsync("behind"u8.ToArray());
        Assert.Equal(EarlyUserAuthorization.Success, await CredSspStream.ReadAuthorizationAsync(tls).WaitAsync(s_limit));
        Assert.Equal(0, await tls.ReadAsync(new byte[6]).AsTask().WaitAsync(s_limit));
    }

    private static AsymmetricAlgorithm GetKey(X509Certificate2 certificate) =>
        (AsymmetricAlgorithm?)certificate.GetRSAPrivateKey() ?? certificate.GetECDsaPrivateKey()!;
}
