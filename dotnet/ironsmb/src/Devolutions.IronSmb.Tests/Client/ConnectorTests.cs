using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>What the <see cref="SmbClientOptions.Connector"/> of the application changes.</summary>
public class ConnectorTests
{
    private static readonly SmbCredential s_wrong = new("nobody", "nothing");

    /// <summary>
    /// The credential that comes with a connection is the one of its sessions, their reauthentications and its
    /// channels.
    /// </summary>
    [Fact]
    public async Task ConnectionsBringTheirCredential()
    {
        await using var server = LocalServer.Start();
        var account = new NetworkCredential(TestServer.User, TestServer.Password);
        var client = await server.ConnectAsync(options => options with { Connector = new Injecting(account) });
        var session = await client.AuthenticateAsync(s_wrong);
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        await session.ReauthenticateAsync();
        await session.AddChannelAsync(server.Address);
        await tree.WriteAllBytesAsync("injected.txt", "injected"u8.ToArray());
        Assert.Equal(2, session.ChannelCount);

        await using var again = await client.ReconnectAsync();
        await again.AuthenticateAsync(s_wrong);
    }

    /// <summary>Also of a client that would have been anonymous.</summary>
    [Fact]
    public async Task ConnectionsBringTheirCredentialForAnonymousClients()
    {
        await using var server = LocalServer.Start(customize: options => options with { AllowAnonymous = true });
        var account = new NetworkCredential(TestServer.User, TestServer.Password);
        var client = await server.ConnectAsync(options => options with { Connector = new Injecting(account) });
        var session = await client.AuthenticateAsync(SmbCredential.Anonymous);
        Assert.False(session.Info.IsAnonymous);
        await session.ReauthenticateAsync();
        await session.AddChannelAsync(server.Address);
    }

    [Fact]
    public async Task ConnectionsWithoutOneUseThatOfTheClient()
    {
        await using var server = LocalServer.Start();
        var client = await server.ConnectAsync(options => options with { Connector = new Injecting(null) });
        await client.AuthenticateAsync(TestServer.Credential);
        var error = await Assert.ThrowsAsync<SmbStatusException>(() => client.AuthenticateAsync(s_wrong));
        Assert.Equal(NtStatus.LogonFailure, error.Status);
    }

    /// <summary>
    /// The other tests of the server in this process go through <see cref="TestNetwork"/>: this one has both ends on
    /// TCP. On a loaded machine, those of the loopback interface may stand still longer than the server gives a login.
    /// </summary>
    [Fact]
    public async Task ConnectsOverTcpByDefault()
    {
        await using var server = LocalServer.Start(
            customize: options => options with { LoginTimeout = 2 * TestServer.Patience });
        var client = await server.ConnectAsync(options => options with { Connector = null });
        var session = await client.AuthenticateAsync(TestServer.Credential);
        await session.AddChannelAsync(server.Address);
        var tree = await session.ConnectTreeAsync(TestServer.Share);
        var data = new byte[1_000_000];
        Random.Shared.NextBytes(data);
        await tree.WriteAllBytesAsync("tcp.bin", data);
        Assert.Equal(data, await tree.ReadAllBytesAsync("tcp.bin"));
        Assert.Equal(2, session.ChannelCount);
    }

    private sealed class Injecting(NetworkCredential? credential) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            await TestNetwork.Instance.ConnectAsync(host, port, cancellationToken) with { Credential = credential };
    }
}
