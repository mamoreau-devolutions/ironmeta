using System.Net;
using System.Net.Sockets;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Server;

/// <summary>
/// Serves a <see cref="Repository"/> over DCOM ([MS-WMI]): the object resolver, and the WMI objects. Every client that
/// authenticates may do everything.
/// </summary>
/// <remarks>
/// <para>
/// Clients log in to a namespace that has instances or classes. The enumerators have <c>IWbemFetchSmartEnum</c>, and answer at
/// once: <c>WBEM_S_TIMEDOUT</c> when there is no event yet, whatever the timeout. Semisynchronous calls answer when the operation
/// is over.
/// </para>
/// <para>
/// Calls that deliver their results to a sink of the client fail with <c>WBEM_E_NOT_SUPPORTED</c>: the server does not connect to
/// its clients.
/// </para>
/// </remarks>
public sealed class WmiDcomServer
{
    /// <summary>The backups kept, and the client records.</summary>
    public const int MaxRecords = 64;

    /// <summary>The remote refreshers kept: the one not used for the longest is dropped beyond.</summary>
    public const int MaxRefreshers = 64;

    /// <summary>The objects and enumerations of a refresher.</summary>
    public const int MaxRefresherEntries = 256;

    private readonly DcomServer _dcom = new();
    private readonly DcomContext _context;
    private readonly RpcServer _server;

    /// <param name="repository">The data, which may also be served over WinRM.</param>
    /// <param name="options">
    /// Whom the server accepts. Set <see cref="RpcServerOptions.MinimumAuthLevel"/>: clients that do not authenticate are
    /// accepted otherwise.
    /// </param>
    public WmiDcomServer(Repository repository, RpcServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(repository);
        ArgumentNullException.ThrowIfNull(options);
        Repository = repository;
        _context = new DcomContext(_dcom, repository);
        _dcom
            .Add(new DcomClass(
                WmiId.ClsidWbemLevel1Login,
                [WmiId.IidWbemLevel1Login, WmiId.IidWbemLoginClientId, WmiId.IidWbemLoginHelper],
                () => Activate(new LoginObject(_context))))
            .Add(new DcomClass(
                WmiId.ClsidWbemBackupRestore,
                [WmiId.IidWbemBackupRestore, WmiId.IidWbemBackupRestoreEx],
                () => Activate(new BackupRestoreObject(_context))))
            .AddInterfaces(
                WmiId.IidWbemServices,
                WmiId.IidWbemRefreshingServices,
                WmiId.IidEnumWbemClassObject,
                WmiId.IidWbemFetchSmartEnum,
                WmiId.IidWbemWcoSmartEnum,
                WmiId.IidWbemCallResult,
                WmiId.IidWbemRemoteRefresher,
                WmiId.IidWbemObjectSink);
        Services = _dcom.CreateServices();
        _server = new RpcServer(Services, options);

        IDcomObject Activate(IDcomObject created)
        {
            _context.CheckRoom();
            return created;
        }
    }

    public Repository Repository { get; }

    /// <summary>The services, to give to an <see cref="RpcServer"/> along with others instead of using this one.</summary>
    public IReadOnlyList<IRpcService> Services { get; }

    /// <summary>
    /// The objects that may live at once, of all clients: the calls that return another one fail with
    /// <c>WBEM_E_QUOTA_VIOLATION</c> beyond.
    /// </summary>
    public int MaxObjects
    {
        get => _context.MaxObjects;
        init => _context.MaxObjects = value;
    }

    /// <summary>What the DCOM side did: activations, exports, pings.</summary>
    public DcomStatistics Statistics => _dcom.Statistics;

    /// <summary>The objects alive: logins, services, enumerators, call results and refreshers.</summary>
    public int LiveObjects => _dcom.LiveObjects;

    /// <summary>
    /// The machine names and numbers that the last clients gave with <c>IWbemLoginClientID::SetClientInfo</c>, in order.
    /// </summary>
    public IReadOnlyList<(string Machine, int ProcessId)> Clients => _context.Clients;

    /// <summary>
    /// Whether a client paused the server (<c>IWbemBackupRestoreEx::Pause</c>) and did not resume it. It answers anyway.
    /// </summary>
    public bool IsPaused => _context.IsPaused;

    /// <summary>
    /// The files that clients backed the repository up to, in lower case and sorted. They are kept in memory: nothing is
    /// written.
    /// </summary>
    public IReadOnlyList<string> Backups => _context.Backups;

    /// <summary>
    /// The TCP endpoint of the objects, that the resolver gives to clients: that of the listener by default.
    /// </summary>
    public void SetEndpoint(string host, int port) => _dcom.SetEndpoint(host, port);

    /// <summary>
    /// Serves the connections of a listener, already started, until cancelled. Clients reach the object resolver on its port
    /// instead of 135, and the objects there too.
    /// </summary>
    /// <param name="listener">The listener, which the caller still owns.</param>
    /// <param name="cancellationToken">Stops the server.</param>
    public Task ListenAsync(TcpListener listener, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(listener);
        var endpoint = (IPEndPoint)listener.LocalEndpoint;
        SetEndpoint(endpoint.Address.ToString(), endpoint.Port);
        return _server.ListenAsync(listener, cancellationToken);
    }

    /// <summary>Serves one connection until the client closes it: see <see cref="SetEndpoint"/>.</summary>
    public Task ServeAsync(IRpcTransport transport, CancellationToken cancellationToken = default) =>
        _server.ServeAsync(transport, cancellationToken);
}
