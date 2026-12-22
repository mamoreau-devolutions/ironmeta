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

    private sealed class Injecting(NetworkCredential? credential) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            await SmbTcpConnector.Instance.ConnectAsync(host, port, cancellationToken) with { Credential = credential };
    }
}
