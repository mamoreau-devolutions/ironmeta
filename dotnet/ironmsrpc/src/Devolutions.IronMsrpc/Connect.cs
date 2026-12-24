using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc;

/// <summary>How to connect to a server and authenticate to it.</summary>
public sealed record RpcConnectionOptions
{
    /// <summary>
    /// The account: the user name with its domain, or <c>DOMAIN\user</c>, or a UPN. Null for a bind without authentication.
    /// </summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Authenticates as the current Windows user, instead of <see cref="Credential"/>, which must be null: see
    /// <see cref="ClientSecurityOptions.UseCurrentUser"/>. Other systems throw <see cref="PlatformNotSupportedException"/>.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// Who the current user of <see cref="UseCurrentUser"/> is, once <see cref="WithCapturedUser"/> found out. Nobody
    /// disposes it, as connections may share it: its handle closes when nothing refers to it any more.
    /// </summary>
    public CapturedUser? CapturedUser { get; private init; }

    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The security library, also for the SMB session of a named pipe. By default, that of Windows for the current user, and
    /// the portable one for an account. What the chosen one cannot do, such as a KDC for that of Windows, which only takes a
    /// KDC proxy, is an error when a connection authenticates. A credential or a KDC that comes with a connection is for the
    /// portable one: see <see cref="For"/>. Without effect with <see cref="SecurityContextFactory"/>.
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>
    /// The service principal name of the server. By default <c>host/</c> and the host connected to, which most servers
    /// accept: set it when that is an address, or not the server's name.
    /// </summary>
    public string? TargetName { get; init; }

    /// <summary>
    /// The KDC or KDC proxy: <c>tcp://</c>, <c>udp://</c> or an <c>https://</c> MS-KKDCP URL. Null to find the KDC through
    /// DNS.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The authorities of an <c>https://</c> <see cref="KdcUrl"/> that the system does not trust: see
    /// <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>. The SMB session of a named pipe does not use them.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>Opens the connections: directly over TCP by default.</summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>
    /// The object UUID that the server registered the endpoint of the interface with, for the few that have one: the endpoint
    /// mapper does not find it otherwise.
    /// </summary>
    public Guid EndpointObject { get; init; }

    /// <summary>
    /// The settings of the bind. Its interfaces, if any, are bound along with the one the connection is for, when the server
    /// has them (<see cref="RpcClient.IsBound"/>).
    /// </summary>
    public BindConfig Bind { get; init; } = new();

    /// <summary>
    /// Creates the security context for a target name, instead of one from <see cref="Credential"/> and
    /// <see cref="Package"/>; <see cref="Package"/> still says what it is.
    /// </summary>
    public Func<string, ISecurityContext>? SecurityContextFactory { get; init; }

    /// <summary>Creates the contexts without <see cref="SecurityContextFactory"/>; the tests have others.</summary>
    internal ISecurityContextFactory Contexts { get; init; } = SspiSecurityContextFactory.Instance;

    /// <summary>
    /// These options for one connection: with the <see cref="ConnectedStream.Credential"/> and the
    /// <see cref="ConnectedStream.KdcUrl"/> that its connector gave, each if it did. A credential also replaces
    /// <see cref="UseCurrentUser"/> and <see cref="SecurityContextFactory"/>. What was given is for the portable security
    /// library, whatever the <see cref="Backend"/>; a KDC alone does not change the current user, whom only Windows can
    /// authenticate.
    /// </summary>
    public RpcConnectionOptions For(ConnectedStream connection) => this with
    {
        Credential = connection.Credential ?? Credential,
        Backend = BackendFor(connection, Backend, UseCurrentUser),
        UseCurrentUser = UseCurrentUser && connection.Credential is null,
        KdcUrl = connection.KdcUrl ?? KdcUrl,
        SecurityContextFactory = connection.Credential is null ? SecurityContextFactory : null,
    };

    /// <summary>As <see cref="ClientSecurityOptions.For"/> does.</summary>
    internal static SecurityBackend BackendFor(ConnectedStream connection, SecurityBackend backend, bool useCurrentUser)
    {
        var isGiven = connection.Credential is not null || (connection.KdcUrl is not null && !useCurrentUser);
        return isGiven && backend == SecurityBackend.System ? SecurityBackend.Portable : backend;
    }

    /// <summary>
    /// With <see cref="UseCurrentUser"/>, the same for the user of the calling thread from now on, on any thread; itself
    /// otherwise, or when this was done already. A connection does this when it starts, a DCOM client when it is made.
    /// </summary>
    public RpcConnectionOptions WithCapturedUser() =>
        OperatingSystem.IsWindows() && UseCurrentUser && CapturedUser is null
            ? this with { CapturedUser = CapturedUser.Capture() }
            : this;

    /// <summary>A binder of <paramref name="syntax"/> for a server.</summary>
    public Binder CreateBinder(string host, SyntaxId syntax)
    {
        var config = Bind with { Interfaces = [syntax, .. Bind.Interfaces] };
        var target = TargetName ?? $"host/{host}";
        var context = SecurityContextFactory?.Invoke(target);
        if (context is null && (Credential is not null || UseCurrentUser) && Bind.AuthLevel != AuthLevel.None)
        {
            var client = new ClientSecurityOptions
            {
                Credential = Credential,
                UseCurrentUser = UseCurrentUser,
                Package = Package,
                Backend = Backend,
                TargetName = target,
                KdcUrl = KdcUrl,
                KdcCertificateAuthorities = KdcCertificateAuthorities,
                DceStyle = true,
            };
            context = CapturedUser?.CreateClient(Contexts, client) ?? Contexts.CreateClient(client);
        }

        try
        {
            return context is null ? new Binder(config) : new Binder(config, context, BindConfig.AuthTypeOf(Package));
        }
        catch
        {
            context?.Dispose();
            throw;
        }
    }

    /// <summary>What <see cref="object.ToString"/> shows: the URL of a KDC proxy can have a token in it.</summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append($"{nameof(Package)} = {Package}, {nameof(TargetName)} = {TargetName}, {nameof(Bind)} = {Bind}");
        return true;
    }
}

/// <summary>Connections to the TCP endpoints of a server.</summary>
public static class RpcConnection
{
    /// <summary>
    /// Connects to <paramref name="host"/> on <paramref name="port"/> and binds <paramref name="syntax"/>.
    /// </summary>
    public static Task<RpcClient> ConnectAsync(
        string host,
        int port,
        SyntaxId syntax,
        RpcConnectionOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options = options.WithCapturedUser();
        return ConnectAsync(host, port, syntax, options, options.For, cancellationToken);
    }

    private static async Task<RpcClient> ConnectAsync(
        string host,
        int port,
        SyntaxId syntax,
        RpcConnectionOptions options,
        Func<ConnectedStream, RpcConnectionOptions> optionsFor,
        CancellationToken cancellationToken)
    {
        var connected = await options.Connector.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
        Binder binder;
        try
        {
            binder = optionsFor(connected).CreateBinder(host, syntax);
        }
        catch
        {
            await connected.Stream.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        return await RpcClient.BindAsync(new StreamTransport(connected.Stream), binder, cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Asks the endpoint mapper of <paramref name="host"/> for the port of <paramref name="syntax"/>, then connects to it and
    /// binds.
    /// </summary>
    public static async Task<RpcClient> ConnectAsync(
        string host, SyntaxId syntax, RpcConnectionOptions options, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        options = options.WithCapturedUser();
        var port = await MapTcpAsync(host, syntax, options, cancellationToken).ConfigureAwait(false);
        return await ConnectAsync(host, port, syntax, options, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The TCP port of <paramref name="syntax"/> on <paramref name="host"/>, from an unauthenticated <c>ept_map</c>; one that
    /// is authenticated if the connector gave a credential for the connection, as whatever checks it may insist.
    /// </summary>
    /// <param name="host">The server.</param>
    /// <param name="syntax">The interface.</param>
    /// <param name="connector">How to connect; directly over TCP when null.</param>
    /// <param name="objectId">See <see cref="RpcConnectionOptions.EndpointObject"/>.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    public static Task<int> MapTcpAsync(
        string host,
        SyntaxId syntax,
        IStreamConnector? connector = null,
        Guid objectId = default,
        CancellationToken cancellationToken = default) => MapTcpAsync(
        host,
        syntax,
        new RpcConnectionOptions { Connector = connector ?? TcpStreamConnector.Instance, EndpointObject = objectId },
        cancellationToken);

    private static async Task<int> MapTcpAsync(
        string host, SyntaxId syntax, RpcConnectionOptions options, CancellationToken cancellationToken)
    {
        var mapper = await ConnectAsync(host, Epm.Port, Epm.Interface, options, OptionsFor, cancellationToken)
            .ConfigureAwait(false);
        await using (mapper.ConfigureAwait(false))
        {
            return await MapTcpAsync(mapper, syntax, options.EndpointObject, cancellationToken).ConfigureAwait(false);
        }

        // Everybody may ask, so the account of the options stays out of it.
        RpcConnectionOptions OptionsFor(ConnectedStream connected) => connected.Credential is null
            ? new() { Bind = new BindConfig { AuthLevel = AuthLevel.None } }
            : options.For(connected) with { Bind = new BindConfig() };
    }

    /// <summary>The TCP port of <paramref name="syntax"/>, through a connection to an endpoint mapper.</summary>
    /// <param name="mapper">The connection.</param>
    /// <param name="syntax">The interface.</param>
    /// <param name="objectId">See <see cref="RpcConnectionOptions.EndpointObject"/>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public static async Task<int> MapTcpAsync(
        RpcClient mapper, SyntaxId syntax, Guid objectId = default, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(mapper);
        var transferSyntax = mapper.Context(Epm.Interface).Syntax;
        var stub = new EptMapRequest(Tower.OverTcp(syntax)) { Object = objectId }.Encode(transferSyntax);
        var response = EptMapResponse.Decode(
            transferSyntax,
            await mapper.CallAsync(Epm.Interface, Epm.OpnumMap, stub, null, cancellationToken).ConfigureAwait(false));
        if (response.Status != Epm.NotRegistered)
        {
            RpcException.ThrowIfFailed("ept_map", response.Status);
            foreach (var tower in response.Towers)
            {
                if (tower.TcpPort is { } port and not 0 && (tower.Interface is null || tower.Interface?.Uuid == syntax.Uuid))
                {
                    return port;
                }
            }
        }

        throw new RpcException(RpcError.EndpointNotFound, $"the endpoint mapper knows no endpoint for {syntax}");
    }
}
