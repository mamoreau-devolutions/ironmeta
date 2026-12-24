using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;
using Devolutions.IronSspi.Tests.CredSsp;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>Our client of CredSSP with the servers of others.</summary>
public sealed class CredSspClientInteropTests
{
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(60);

    /// <summary>That of sspi-rs, in a WinRM server.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Negotiate)]
    [InlineData(SecurityPackage.Ntlm)]
    public async Task LogsOnToRust(SecurityPackage package)
    {
        using var server = await RustWinRmServer.StartAsync();
        var (link, records) = MemoryLink.Create();
        using var tls = new SslStream(link);
        var carrier = server.CarryAsync(records);
        await TlsPair.AuthenticateAsClientAsync(tls).WaitAsync(s_limit);
        using var security = Create(package, RustWinRmServer.Account, "HTTP/server.example.com");

        await CredSspStream.AuthenticateAsClientAsync(tls, security, RustWinRmServer.Account, allowsNtlm: true)
            .WaitAsync(s_limit);

        // It takes the account, and looks at the request then, which has no body.
        Assert.NotEqual(HttpStatusCode.Unauthorized, await carrier.WaitAsync(s_limit));
    }

    /// <summary>The status of HTTP is all that it tells.</summary>
    [SkippableFact]
    public async Task IsRefusedByRust()
    {
        using var server = await RustWinRmServer.StartAsync();
        var (link, records) = MemoryLink.Create();
        using var tls = new SslStream(link);
        var carrier = server.CarryAsync(records);
        await TlsPair.AuthenticateAsClientAsync(tls).WaitAsync(s_limit);
        var account = new NetworkCredential("alice", "wrong", "TEST");
        using var security = Create(SecurityPackage.Negotiate, account, "HTTP/server.example.com");

        await Assert.ThrowsAnyAsync<IOException>(
            () => CredSspStream.AuthenticateAsClientAsync(tls, security, account, allowsNtlm: true).WaitAsync(s_limit));

        Assert.Equal(HttpStatusCode.Unauthorized, await carrier.WaitAsync(s_limit));
    }

    /// <summary>Remote Desktop of a Windows machine, up to where the session of the user would start.</summary>
    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, false)]
    [InlineData(SecurityPackage.Negotiate, false)]
    [InlineData(SecurityPackage.Kerberos, false)]
    [InlineData(SecurityPackage.Kerberos, true)]
    public async Task LogsOnToRemoteDesktop(SecurityPackage package, bool isUserToUser)
    {
        var live = LiveServer.Get();
        var host = LiveServer.Variable("IRONMETA_TEST_RDP");
        var isKerberos = package == SecurityPackage.Kerberos;
        var account = isKerberos ? InRealm(live.Credential) : live.Credential;
        using var tls = await ConnectAsync(host);
        using var security = Create(package, account, $"TERMSRV/{host}", isUserToUser, isKerberos ? live.KdcUrl : null);

        await CredSspStream.AuthenticateAsClientAsync(tls, security, account, allowsNtlm: !isKerberos).WaitAsync(s_limit);

        Assert.Equal(EarlyUserAuthorization.Success, await CredSspStream.ReadAuthorizationAsync(tls).WaitAsync(s_limit));
    }

    /// <summary>With a user that does not exist, as wrong passwords lock an account.</summary>
    [SkippableFact]
    public async Task IsRefusedByRemoteDesktop()
    {
        var live = LiveServer.Get();
        var host = LiveServer.Variable("IRONMETA_TEST_RDP");
        var account = new NetworkCredential("ironsspi-nobody", "wrong", live.Credential.Domain);
        using var tls = await ConnectAsync(host);
        using var security = Create(SecurityPackage.Ntlm, account, $"TERMSRV/{host}");

        var refused = await Assert.ThrowsAsync<SecurityContextException>(
            () => CredSspStream.AuthenticateAsClientAsync(tls, security, account, allowsNtlm: true).WaitAsync(s_limit));

        Assert.Equal((SecurityError.LogonDenied, 0xC000006D), (refused.Error, refused.Status));
    }

    private static NetworkCredential InRealm(NetworkCredential account) =>
        new(account.UserName, account.Password, LiveServer.Variable("IRONMETA_TEST_REALM"));

    private static ISecurityContext Create(
        SecurityPackage package, NetworkCredential account, string target, bool isUserToUser = false, Uri? kdc = null) =>
        IronSspiSecurityContextFactory.Instance.CreateClient(
            new ClientSecurityOptions { Package = package, Credential = account, TargetName = target, KdcUrl = kdc },
            new KerberosClientOptions { UserToUser = isUserToUser });

    /// <summary>The start of a connection of Remote Desktop (MS-RDPBCGR 2.2.1.1), which agrees on CredSSP.</summary>
    private static async Task<SslStream> ConnectAsync(string host)
    {
        const byte credSspWithAuthorization = 8;
        using var stop = new CancellationTokenSource(s_limit);
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await socket.ConnectAsync(host, 3389, stop.Token);
        var tcp = new NetworkStream(socket, ownsSocket: true);
        await tcp.WriteAsync(Convert.FromHexString("030000130EE00000000000010008000B000000"), stop.Token);
        var answer = new byte[19];
        await tcp.ReadExactlyAsync(answer, stop.Token);
        Assert.Equal((2, credSspWithAuthorization), (answer[11], answer[15]));
        var tls = new SslStream(tcp);
        await TlsPair.AuthenticateAsClientAsync(tls, host).WaitAsync(stop.Token);
        return tls;
    }
}
