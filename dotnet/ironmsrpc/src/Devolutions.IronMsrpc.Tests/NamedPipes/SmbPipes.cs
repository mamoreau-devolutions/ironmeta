using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronMsrpc.Tests.NamedPipes;

/// <summary>An SMB server of this process, whose pipe <see cref="Name"/> is served over RPC.</summary>
internal sealed class SmbPipes : IDisposable
{
    public const string Name = "echorpc";

    public static readonly NetworkCredential Account = new("carol", "Smb-Passw0rd!", "EXAMPLE");

    private readonly SmbServer _server;
    private readonly CancellationTokenSource _stop = new();

    /// <param name="serve">Serves a pipe that a client opened.</param>
    /// <param name="accounts">Who may open an SMB session.</param>
    public SmbPipes(Func<IRpcTransport, CancellationToken, Task> serve, params IReadOnlyList<NetworkCredential> accounts)
    {
        _server = new SmbServer(new SmbServerOptions
        {
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Accounts = accounts,
            Pipes = new Dictionary<string, Func<IPipeHandler>>
            {
                [Name] = AsyncPipe.Create((end, token) => ServeAsync(serve, end, token)),
            },
        });
        Port = TestServer.Listen(listener => _server.ListenAsync(listener, _stop.Token));
    }

    public int Port { get; }

    public SmbClientOptions ClientOptions => new() { Host = "127.0.0.1", Port = Port };

    /// <summary>Opens a session and connects to the share of the pipes.</summary>
    public async Task<SmbTree> ConnectAsync(NetworkCredential account)
    {
        var client = await SmbClient.ConnectAsync("server.example.com", ClientOptions).WaitAsync(EchoService.Limit);
        var session = await client
            .AuthenticateAsync(new SmbCredential(account) { Package = SecurityPackage.Ntlm }).WaitAsync(EchoService.Limit);
        return await session.ConnectTreeAsync("IPC$").WaitAsync(EchoService.Limit);
    }

    /// <summary>Drops the connections, as a server that stops does.</summary>
    public void Drop() => _server.CloseConnections();

    public void Dispose()
    {
        _stop.Cancel();
        _server.Dispose();
    }

    private static async Task ServeAsync(
        Func<IRpcTransport, CancellationToken, Task> serve, PipeEnd end, CancellationToken cancellationToken)
    {
        await using var pipe = new PipeServer(serve);
        var answering = AnswerAsync();
        await foreach (var written in end.Incoming.ReadAllAsync(CancellationToken.None))
        {
            pipe.Write(written);
        }

        await answering;

        async Task AnswerAsync()
        {
            try
            {
                while (await pipe.ReadAsync(cancellationToken) is { } message && end.Send(message))
                {
                }
            }
            catch (OperationCanceledException)
            {
            }
        }
    }
}
