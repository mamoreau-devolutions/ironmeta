using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.CredSsp;
using Devolutions.IronSspi.Tests.KdcServer;
using Devolutions.IronSspi.Tests.Kerberos;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>CredSSP with sspi-rs and with Windows, which have the TLS session in theirs.</summary>
public sealed class CredSspInteropTests
{
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(60);

    /// <summary>A user that no other test gives to Windows.</summary>
    private static readonly NetworkCredential s_user = new("erin", Peers.Password, "EXAMPLE");

    /// <summary>
    /// The CredSSP clients of sspi-rs, which only its library for Windows has, and of Windows itself, which does not have
    /// TLS 1.3 with the structure of the credentials here.
    /// </summary>
    [SkippableTheory]
    [InlineData(false, true, false)]
    [InlineData(false, false, false)]
    [InlineData(false, true, true)]
    [InlineData(false, false, true)]
    [InlineData(true, true, false)]
    [InlineData(true, false, false)]
    public async Task ServesTheClientsOfOthers(bool isWindows, bool isRsa, bool isTls13)
    {
        using var peer = Client(isWindows, s_user, "TERMSRV/server.example.com");
        using var acceptor = Server();

        var account = await ServeAsync(peer, acceptor, isRsa, isTls13);

        Assert.Equal((s_user.UserName, s_user.Password, s_user.Domain), (account!.UserName, account.Password, account.Domain));
        Assert.Equal(("NTLM", "EXAMPLE\\erin"), (acceptor.PackageName, acceptor.ClientName));
    }

    [SkippableFact]
    public async Task ServesTheClientOfRustWithKerberos()
    {
        using var kdc = KeyDistributionCenterTests.CreateForServer(out var service, out var user);
        await using var listener = new KdcListener(kdc.Answer);
        using var peer = Client(false, user, service.ServicePrincipalName, listener.Url);
        using var acceptor = IronSspiSecurityContextFactory.Instance.CreateServer(
            new ServerSecurityOptions { Accounts = [], KerberosKey = service },
            new KerberosServerOptions { AcceptUserToUser = true },
            listener.Url);

        var account = await ServeAsync(peer, acceptor, isRsa: true, isTls13: true);

        Assert.Equal((user.UserName, user.Password), (account!.UserName, account.Password));
        Assert.Equal(("Kerberos", "alice@EXAMPLE.COM"), (acceptor.PackageName, acceptor.ClientName));
    }

    /// <summary>What the clients of others make of the refusal: that of sspi-rs does not tell which it is.</summary>
    [SkippableTheory]
    [InlineData(false, "0x80090308")]
    [InlineData(true, "0x8009030C")]
    public async Task RefusesTheClientsOfOthers(bool isWindows, string status)
    {
        using var peer = Client(
            isWindows, new NetworkCredential(s_user.UserName, "wrong", s_user.Domain), "TERMSRV/server.example.com");
        using var acceptor = Server();

        var error = await Record.ExceptionAsync(() => ServeAsync(peer, acceptor, isRsa: true, isTls13: !isWindows));

        Assert.Equal(status, error!.Message);
    }

    /// <summary>Windows allows CredSSP for Remote Desktop, unless a policy says otherwise.</summary>
    private static SspiPeer Client(bool isWindows, NetworkCredential user, string target, Uri? kdc = null)
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has them");
        return new SspiPeer(isWindows, SspiPeer.CredSsp, user, target, SspiPeer.Delegate | SspiPeer.UseSessionKey, kdc);
    }

    private static ISecurityContext Server() => IronSspiSecurityContextFactory.Instance.CreateServer(
        new ServerSecurityOptions { Accounts = [s_user] });

    private static async Task<NetworkCredential?> ServeAsync(
        SspiPeer peer, ISecurityContext acceptor, bool isRsa, bool isTls13)
    {
        using var certificate = TlsPair.CreateCertificate(isRsa);
        var (link, records) = MemoryLink.Create();
        using var tls = new SslStream(link);
        var server = Task.Run(async () =>
        {
#pragma warning disable CA5398 // The version is the point.
            await TlsPair.AuthenticateAsServerAsync(tls, certificate, isTls13 ? SslProtocols.Tls13 : SslProtocols.Tls12);
#pragma warning restore CA5398
            return await CredSspStream.AuthenticateAsServerAsync(tls, acceptor);
        });
        byte[] flight = [];
        while (true)
        {
            try
            {
                await records.WriteAsync(peer.Step(flight));
            }
            catch (Exception e) when (e.Message is "0x8009035E" or "0x8009035F")
            {
                Skip.If(true, "a policy of this machine does not allow it");
            }

            if (peer.IsComplete)
            {
                return await server.WaitAsync(s_limit);
            }

            flight = await records.ReadPieceAsync().WaitAsync(s_limit) ?? throw new EndOfStreamException();
        }
    }
}
