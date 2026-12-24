using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronMsrpc.Tests.NamedPipes;

/// <summary>RPC over the named pipes of an SMB server.</summary>
public class PipeTransportTests
{
    private const string Host = "server.example.com";

    private readonly RpcServer _rpc = new(
        [new EchoService(EchoService.First)], new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        });

    private static RpcConnectionOptions Options => new() { Credential = EchoService.Alice, Package = SecurityPackage.Ntlm };

    /// <summary>A pipe of this machine, as the user who runs the tests: over TCP, since it is a service of Windows.</summary>
    [SkippableFact]
    public async Task TheCurrentUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows());

        // This pipe refuses RPC authentication: the SMB session is what the server knows the user by.
        var options = new RpcConnectionOptions
        {
            UseCurrentUser = true,
            Package = SecurityPackage.Ntlm,
            Bind = new BindConfig { AuthLevel = AuthLevel.None },
        };
        await using var client = await PipeConnection
            .ConnectAsync("localhost", "srvsvc", ServerService.Interface, options).WaitAsync(EchoService.Limit);
        Assert.Equal(16, client.GetSessionKey()?.Length);
        Assert.NotEmpty(await new ServerServiceClient(client).GetSharesAsync());
    }

    /// <summary>The connection knows whether SMB encrypts the calls.</summary>
    [Theory]
    [InlineData(EncryptionMode.Auto, false)]
    [InlineData(EncryptionMode.Required, true)]
    public async Task EncryptedSessions(EncryptionMode encryption, bool isEncrypted)
    {
        using var smb = new SmbPipes((pipe, token) => _rpc.ServeAsync(pipe, token), SmbPipes.Account);
        var ipc = await smb.ConnectAsync(SmbPipes.Account, encryption);
        await using var smbClient = ipc.Session.Client;
        await using var client = await PipeConnection.BindAsync(ipc, SmbPipes.Name, EchoService.First);
        Assert.Equal(isEncrypted, client.IsTransportEncrypted);
        await CheckAsync(client);
    }

    /// <summary>The SMB session alone authenticates, then RPC does too, on another open of the pipe.</summary>
    [Fact]
    public async Task CallsOverASession()
    {
        using var smb = new SmbPipes((pipe, token) => _rpc.ServeAsync(pipe, token), SmbPipes.Account);
        var ipc = await smb.ConnectAsync(SmbPipes.Account);
        await using var smbClient = ipc.Session.Client;

        await using (var plain = await PipeConnection.BindAsync(ipc, SmbPipes.Name, EchoService.First))
        {
            Assert.Equal(AuthLevel.None, plain.AuthLevel);
            Assert.Equal(16, plain.GetSessionKey()?.Length);
            Assert.Equal(ipc.Session.GetApplicationKey(), plain.GetSessionKey());
            await CheckAsync(plain);
        }

        await using var sealedClient = await PipeConnection.BindAsync(ipc, SmbPipes.Name, EchoService.First, Options);
        Assert.Equal(AuthLevel.PacketPrivacy, sealedClient.AuthLevel);
        await CheckAsync(sealedClient);
        Assert.Equal(@"EXAMPLE\alice", await WhoAmIAsync(sealedClient), ignoreCase: true);

        var error = await Assert.ThrowsAsync<SmbStatusException>(
            () => PipeConnection.BindAsync(ipc, "missing", EchoService.First).WaitAsync(EchoService.Limit));
        Assert.Equal(NtStatus.ObjectNameNotFound, error.Status);
    }

    [Fact]
    public async Task TheClientOwnsItsConnection()
    {
        using var smb = new SmbPipes((pipe, token) => _rpc.ServeAsync(pipe, token), EchoService.Alice);
        var client = await PipeConnection
            .ConnectAsync(Host, SmbPipes.Name, EchoService.First, Options, smb.ClientOptions).WaitAsync(EchoService.Limit);
        await CheckAsync(client);
        await client.DisposeAsync().AsTask().WaitAsync(EchoService.Limit);

        await Assert.ThrowsAsync<SmbStatusException>(() => PipeConnection
            .ConnectAsync(Host, "missing", EchoService.First, Options, smb.ClientOptions).WaitAsync(EchoService.Limit));
        await Assert.ThrowsAsync<ArgumentException>(() => PipeConnection
            .ConnectAsync(Host, SmbPipes.Name, EchoService.First, new(), smb.ClientOptions).WaitAsync(EchoService.Limit));
    }

    /// <summary>The connector gives the account of the connection, for SMB and for RPC.</summary>
    [Fact]
    public async Task TheConnectorGivesTheAccount()
    {
        using var smb = new SmbPipes((pipe, token) => _rpc.ServeAsync(pipe, token), EchoService.Alice);
        var options = Options with
        {
            Credential = new NetworkCredential("nobody", "wrong"),
            Connector = new CredentialConnector(smb.Connector, EchoService.Alice),
        };
        await using var client = await PipeConnection
            .ConnectAsync(Host, SmbPipes.Name, EchoService.First, options).WaitAsync(EchoService.Limit);
        Assert.Equal(@"EXAMPLE\alice", await WhoAmIAsync(client), ignoreCase: true);
    }

    /// <summary>A call that waits fails when the SMB connection goes.</summary>
    [Fact]
    public async Task ALostConnectionEndsTheCalls()
    {
        using var smb = new SmbPipes((pipe, token) => _rpc.ServeAsync(pipe, token), EchoService.Alice);
        await using var client = await PipeConnection
            .ConnectAsync(Host, SmbPipes.Name, EchoService.First, Options, smb.ClientOptions).WaitAsync(EchoService.Limit);
        var waiting = client.CallAsync(EchoService.First, EchoService.Gated, new byte[4]);
        smb.Drop();
        var error = await Assert.ThrowsAsync<RpcException>(() => waiting.WaitAsync(EchoService.Limit));
        Assert.Equal(RpcError.ConnectionClosed, error.Error);
    }

    /// <summary>
    /// Pipes on both sides of a proxy that injects the credential of the server. The SMB sessions have accounts of their own.
    /// </summary>
    [Fact]
    public async Task ThroughATerminatingProxy()
    {
        using var target = new SmbPipes((pipe, token) => _rpc.ServeAsync(pipe, token), SmbPipes.Account);
        var clients = new ConcurrentQueue<ClientIdentity?>();
        using var proxy = new SmbPipes(
            (pipe, token) => RpcProxy.TerminateAsync(
                pipe,
                async (client, interfaces, cancel) =>
                {
                    clients.Enqueue(client);
                    var ipc = await target.ConnectAsync(SmbPipes.Account);
                    return await PipeConnection.BindAsync(
                        ipc,
                        SmbPipes.Name,
                        interfaces[0],
                        Options with { Bind = new BindConfig { Ndr64 = false } },
                        cancel);
                },
                new RpcServerOptions
                {
                    Accounts = [ProxyFixture.Bob],
                    SecurityContextFactory = SspiSecurityContextFactory.Instance,
                },
                new RecordingFilter(),
                token),
            ProxyFixture.Bob);
        await using var client = await PipeConnection
            .ConnectAsync(
                Host,
                SmbPipes.Name,
                EchoService.First,
                Options with { Credential = ProxyFixture.Bob },
                proxy.ClientOptions)
            .WaitAsync(EchoService.Limit);
        Assert.Equal(@"EXAMPLE\alice", await WhoAmIAsync(client), ignoreCase: true);
        var stub = Pattern(30_000);
        Assert.Equal(stub, await CallAsync(client, EchoService.Echo, stub));
        Assert.Equal(@"GATEWAY\bob", Assert.Single(clients)?.Name, ignoreCase: true);
    }

    private static async Task CheckAsync(RpcClient client)
    {
        // Larger than a fragment, than a read, and than the answers a pipe holds.
        foreach (var size in new[] { 0, 100, 20_000, 200_000 })
        {
            var stub = Pattern(size);
            Assert.Equal(stub, await CallAsync(client, EchoService.Echo, stub));
        }

        Assert.All(
            await Task.WhenAll(Enumerable.Range(1, 8).Select(i => CallAsync(client, EchoService.Echo, Pattern(i * 1000)))),
            (answer, i) => Assert.Equal(Pattern((i + 1) * 1000), answer));
        var fault = await Assert.ThrowsAsync<RpcException>(() => CallAsync(client, 99, []));
        Assert.Equal(RpcStatus.NcaSOpRngError, fault.Status);
    }

    private static async Task<string> WhoAmIAsync(RpcClient client) =>
        Encoding.UTF8.GetString(await CallAsync(client, EchoService.WhoAmI, []));

    private static async Task<byte[]> CallAsync(RpcClient client, ushort opnum, byte[] stub) =>
        (await client.CallAsync(EchoService.First, opnum, stub).WaitAsync(EchoService.Limit)).ToArray();

    private static byte[] Pattern(int length) => [.. Enumerable.Range(0, length).Select(i => (byte)(i % 251))];

    private sealed class CredentialConnector(IStreamConnector inner, NetworkCredential credential) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken) =>
            await inner.ConnectAsync(host, port, cancellationToken) with
            {
                Credential = credential,
            };
    }
}
