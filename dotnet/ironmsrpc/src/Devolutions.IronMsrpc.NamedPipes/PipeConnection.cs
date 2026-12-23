using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronSmb;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronMsrpc.NamedPipes;

/// <summary>Connections to the named pipes of a server.</summary>
public static class PipeConnection
{
    /// <summary>
    /// Opens an SMB session and <paramref name="pipe"/> on it, then binds <paramref name="syntax"/>. The client that this
    /// returns closes the SMB connection too.
    /// </summary>
    /// <remarks>
    /// The account authenticates twice: to SMB, then to RPC inside the pipe. Without the second,
    /// <see cref="RpcConnectionOptions.Bind"/> has <see cref="AuthLevel.None"/>, and SMB alone protects the calls. For
    /// several pipes of a server, or another way to authenticate to it, open the SMB session and use
    /// <see cref="BindAsync"/>.
    /// </remarks>
    /// <param name="host">The server.</param>
    /// <param name="pipe">The name of the pipe, such as <c>lsarpc</c>.</param>
    /// <param name="syntax">The interface.</param>
    /// <param name="options">The account, and how to connect.</param>
    /// <param name="smbOptions">
    /// The settings of SMB. Its connector is that of <paramref name="options"/>, unless it has its own.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task<RpcClient> ConnectAsync(
        string host,
        string pipe,
        SyntaxId syntax,
        RpcConnectionOptions options,
        SmbClientOptions? smbOptions = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options = options.WithCapturedUser();
        smbOptions ??= new SmbClientOptions();
        var connector = smbOptions.Connector is null && options.Connector is not TcpStreamConnector
            ? new SingleConnector(options.Connector)
            : smbOptions.Connector is null ? null : new SingleConnector(smbOptions.Connector);
        var client = await SmbClient.ConnectAsync(host, smbOptions with { Connector = connector }, cancellationToken)
            .ConfigureAwait(false);
        PipeTransport transport;
        try
        {
            // The account of this connection, if its connector gave one, is for both authentications.
            options = connector is null ? options : options.For(connector.Connection);
            var session = await client.AuthenticateAsync(CredentialOf(options), 0, cancellationToken).ConfigureAwait(false);
            var ipc = await session.ConnectTreeAsync("IPC$", cancellationToken).ConfigureAwait(false);
            transport = new PipeTransport(
                await PipeTransport.OpenFileAsync(ipc, pipe, cancellationToken).ConfigureAwait(false), client);
        }
        catch
        {
            await client.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return await BindAsync(transport, host, syntax, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Opens <paramref name="pipe"/> on an SMB session, then binds <paramref name="syntax"/>. The client that this returns
    /// closes the pipe only.
    /// </summary>
    /// <param name="ipc">A connection to the share <c>IPC$</c>.</param>
    /// <param name="pipe">The name of the pipe, such as <c>lsarpc</c>.</param>
    /// <param name="syntax">The interface.</param>
    /// <param name="options">
    /// The account for RPC, and the settings of the bind; by default, the SMB session alone protects the calls.
    /// </param>
    /// <param name="cancellationToken">Gives up.</param>
    public static async Task<RpcClient> BindAsync(
        SmbTree ipc,
        string pipe,
        SyntaxId syntax,
        RpcConnectionOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(ipc);
        options = options?.WithCapturedUser();
        var transport = await PipeTransport.OpenAsync(ipc, pipe, cancellationToken).ConfigureAwait(false);
        return await BindAsync(
            transport, ipc.Session.Client.ServerName, syntax, options ?? new RpcConnectionOptions(), cancellationToken)
            .ConfigureAwait(false);
    }

    private static async Task<RpcClient> BindAsync(
        PipeTransport transport,
        string host,
        SyntaxId syntax,
        RpcConnectionOptions options,
        CancellationToken cancellationToken)
    {
        Connector.Binder binder;
        try
        {
            binder = options.CreateBinder(host, syntax);
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return await RpcClient.BindAsync(transport, binder, cancellationToken).ConfigureAwait(false);
    }

    private static SmbCredential CredentialOf(RpcConnectionOptions options)
    {
        if (options.Credential is { } credential)
        {
            return new SmbCredential(credential)
            {
                Package = options.Package,
                Backend = options.Backend,
                KdcUrl = options.KdcUrl,
            };
        }

        if (options is { UseCurrentUser: true, CapturedUser: { } user })
        {
            return new SmbCredential(user) { Package = options.Package, Backend = options.Backend, KdcUrl = options.KdcUrl };
        }

        return options.UseCurrentUser
            ? SmbCredential.CurrentUser with
            {
                Package = options.Package,
                Backend = options.Backend,
                KdcUrl = options.KdcUrl,
            }
            : throw new ArgumentException("a named pipe needs an account for its SMB session", nameof(options));
    }

    /// <summary>Remembers what came with the connection it opened.</summary>
    private sealed class SingleConnector(IStreamConnector inner) : IStreamConnector
    {
        public ConnectedStream Connection { get; private set; }

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default) =>
            Connection = await inner.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
    }
}
