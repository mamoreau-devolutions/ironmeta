using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Server;

/// <summary>Clients of an <see cref="RpcServer"/> in this process.</summary>
internal static class TestServer
{
    /// <summary>A client on a connection in memory.</summary>
    public static async Task<RpcClient> ConnectAsync(RpcServer server, Binder binder)
    {
        var (client, other) = DuplexStream.Create();
        _ = ServeAsync(server, new StreamTransport(other));
        return await RpcClient.BindAsync(new StreamTransport(client), binder).WaitAsync(EchoService.Limit);
    }

    public static Task<RpcClient> ConnectAsync(RpcServer server, params SyntaxId[] interfaces) =>
        ConnectAsync(server, new Binder(new BindConfig(interfaces)));

    /// <summary>A client of some services, on a connection of its own.</summary>
    public static Task<RpcClient> ConnectAsync(params IRpcService[] services) =>
        ConnectAsync(new RpcServer(services), [.. services.Select(s => s.Interface)]);

    /// <summary>A bind that authenticates with NTLM, alone or in SPNEGO.</summary>
    public static Binder Authenticated(
        BindConfig config, SecurityPackage package = SecurityPackage.Ntlm, NetworkCredential? credential = null) => new(
        config,
        SspiSecurityContextFactory.Instance.CreateClient(new ClientSecurityOptions
        {
            Package = package,
            Credential = credential ?? EchoService.Alice,
            TargetName = "host/server.example.com",
            KdcUrl = AbsentKdc,
            DceStyle = true,
            Sign = true,
            Encrypt = true,
        }),
        BindConfig.AuthTypeOf(package));

    /// <summary>
    /// A KDC that closes every connection, with which Negotiate goes on with NTLM at once. Without one it looks for the KDC of
    /// the account's domain, and waits for the machine's DNS servers.
    /// </summary>
    public static Uri AbsentKdc { get; } = new($"tcp://127.0.0.1:{Listen(async listener =>
    {
        while (true)
        {
            (await listener.AcceptTcpClientAsync()).Dispose();
        }
    })}");

    /// <summary>
    /// Waits until the proxy has counted that many recycled channels: it counts one after it told the client to go on.
    /// </summary>
    public static async Task RecycledAsync(HttpProxyChannels channels, int atLeastIn, int atLeastOut)
    {
        using var limit = new CancellationTokenSource(EchoService.Limit);
        while (channels.Recycled.In < atLeastIn || channels.Recycled.Out < atLeastOut)
        {
            Assert.False(limit.IsCancellationRequested, $"recycled only {channels.Recycled}");
            await Task.Delay(10);
        }
    }

    /// <summary>Starts to listen on a free port of this machine; the server stops when the token is canceled.</summary>
    public static int Listen(Func<TcpListener, Task> listen)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _ = RunAsync();
        return ((IPEndPoint)listener.LocalEndpoint).Port;

        async Task RunAsync()
        {
            try
            {
                await listen(listener);
            }
            catch (OperationCanceledException)
            {
            }
            finally
            {
                listener.Stop();
            }
        }
    }

    private static async Task ServeAsync(RpcServer server, IRpcTransport transport)
    {
        try
        {
            await server.ServeAsync(transport);
        }
        catch (Exception e)
        {
            // As a listener does.
            server.Options.OnFailure?.Invoke(e);
        }
    }

    /// <summary>The client end of a <see cref="PipeServer"/>, as an SMB client and server would join them.</summary>
    public sealed class PipeTransport(PipeServer pipe) : IRpcTransport
    {
        public ValueTask<byte[]?> ReceiveAsync(CancellationToken cancellationToken = default) =>
            pipe.ReadAsync(cancellationToken);

        public ValueTask SendAsync(ReadOnlyMemory<byte> pdu, CancellationToken cancellationToken = default)
        {
            pipe.Write(pdu.Span);
            return ValueTask.CompletedTask;
        }

        public ValueTask DisposeAsync() => pipe.DisposeAsync();
    }
}
