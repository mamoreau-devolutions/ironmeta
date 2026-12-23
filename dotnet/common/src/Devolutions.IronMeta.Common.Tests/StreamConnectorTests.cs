using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public class StreamConnectorTests
{
    [Fact]
    public async Task TcpConnectsAndExchangesData()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var accepting = listener.AcceptTcpClientAsync();
        var connected = await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", port);
        await using var stream = connected.Stream;
        using var server = await accepting;

        Assert.False(connected.IsTlsTerminated);
        Assert.Null(connected.Credential);
        Assert.Null(connected.KdcUrl);
        await stream.WriteAsync(new byte[] { 1, 2, 3 });
        var received = new byte[3];
        await server.GetStream().ReadExactlyAsync(received);
        Assert.Equal([1, 2, 3], received);
    }

    /// <summary>Windows finds no host for a user whom the thread may only identify, nor for the anonymous one.</summary>
    [SkippableTheory]
    [MemberData(nameof(ImpersonationTests.Users), MemberType = typeof(ImpersonationTests))]
    public async Task FindsTheHostWhileTheCallerImpersonates(WindowsUserKind kind, bool flows)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has users to impersonate");
        }

        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Assert.Null(await ConnectAsAsync("localhost"));

        // Nobody listens at the addresses of the machine, which takes a while to notice; an unknown name fails at once.
        using var source = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
        var error = await ConnectAsAsync(Dns.GetHostName(), source.Token);
        Assert.True(
            error is OperationCanceledException or SocketException { SocketErrorCode: SocketError.ConnectionRefused },
            error?.ToString());

        Task<Exception?> ConnectAsAsync(string name, CancellationToken cancellationToken = default) =>
            WindowsUser.RunAsync(kind, flows, () => Record.ExceptionAsync(async () =>
            {
                var connected = await TcpStreamConnector.Instance.ConnectAsync(name, port, cancellationToken);
                await connected.Stream.DisposeAsync();
            }))!;
    }

    [Fact]
    public async Task ACancelledConnectionThrows()
    {
        using var cancelled = new CancellationTokenSource();
        await cancelled.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            async () => await TcpStreamConnector.Instance.ConnectAsync("127.0.0.1", 9, cancelled.Token));
    }

    [Fact]
    public void AConnectionDoesNotShowItsSecrets()
    {
        var connected = new ConnectedStream(Stream.Null, IsTlsTerminated: true)
        {
            Credential = new NetworkCredential("injected-user", "injected-password", "INJECTED"),
            KdcUrl = new Uri("https://gateway.example.com/kdc/injected-token"),
        };

        var text = connected.ToString();
        Assert.Contains("IsTlsTerminated = True", text, StringComparison.Ordinal);
        Assert.DoesNotContain("injected", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("gateway", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Credential", text, StringComparison.Ordinal);
    }

    [Fact]
    public void AConnectionReplacesOnlyWhatItGives()
    {
        var own = new NetworkCredential("alice", "x", "EXAMPLE");
        var injected = new NetworkCredential("injected", "y");
        var ownKdc = new Uri("tcp://kdc.example.com:88");
        var injectedKdc = new Uri("https://gateway.example.com/kdc/token");
        var options = Options(own, useCurrentUser: false, ownKdc);

        Check(options.For(new ConnectedStream(Stream.Null)), own, false, ownKdc);
        Check(options.For(new ConnectedStream(Stream.Null) { Credential = injected }), injected, false, ownKdc);
        Check(options.For(new ConnectedStream(Stream.Null) { KdcUrl = injectedKdc }), own, false, injectedKdc);
        Check(
            options.For(new ConnectedStream(Stream.Null) { Credential = injected, KdcUrl = injectedKdc }),
            injected,
            false,
            injectedKdc);

        var currentUser = Options(null, useCurrentUser: true, null);
        Check(currentUser.For(new ConnectedStream(Stream.Null)), null, true, null);
        Check(currentUser.For(new ConnectedStream(Stream.Null) { Credential = injected }), injected, false, null);

        // A blank credential is not the absence of one.
        Assert.Throws<ArgumentException>(() => SecurityContext.CreateClient(
            options.For(new ConnectedStream(Stream.Null) { Credential = new NetworkCredential() })));
        Assert.Throws<ArgumentException>(() => SecurityContext.CreateClient(
            currentUser.For(new ConnectedStream(Stream.Null) { Credential = new NetworkCredential() })));

        static ClientSecurityOptions Options(NetworkCredential? credential, bool useCurrentUser, Uri? kdcUrl) => new()
        {
            Package = SecurityPackage.Kerberos,
            Credential = credential,
            UseCurrentUser = useCurrentUser,
            TargetName = "host/server.example.com",
            KdcUrl = kdcUrl,
            ChannelBinding = [1, 2, 3],
            Sign = false,
            Encrypt = false,
            DceStyle = true,
        };

        static void Check(
            ClientSecurityOptions actual, NetworkCredential? credential, bool useCurrentUser, Uri? kdcUrl) =>
            Assert.Equivalent(Options(credential, useCurrentUser, kdcUrl), actual, strict: true);
    }

    /// <summary>The credential that the server knows is the injected one only.</summary>
    [Fact]
    public async Task AConnectionAuthenticatesWithItsOwnCredential()
    {
        var injected = new NetworkCredential("injected", "temporary", "EXAMPLE");
        using var server = SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Accounts = [injected],
        });
        using var client = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Package = SecurityPackage.Ntlm,
            Credential = new NetworkCredential("alice", "x", "EXAMPLE"),
            TargetName = "host/server.example.com",
        }.For(new ConnectedStream(Stream.Null) { Credential = injected }));

        var negotiate = await client.StepAsync(default);
        var challenge = await server.StepAsync(negotiate.Token);
        var authenticate = await client.StepAsync(challenge.Token);
        await server.StepAsync(authenticate.Token);
        Assert.Equal(@"EXAMPLE\injected", server.ClientName);
    }
}
