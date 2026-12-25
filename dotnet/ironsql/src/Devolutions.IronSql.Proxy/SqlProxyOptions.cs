using System.Security.Cryptography.X509Certificates;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Server;

namespace Devolutions.IronSql.Proxy;

/// <summary>
/// Chooses what to log in to the server with, for a client whose identity was verified. Null refuses the client, with
/// error 18456.
/// </summary>
public delegate ValueTask<SqlCredentials?> UpstreamCredentials(
    ClientIdentity identity,
    LoginRequest request,
    CancellationToken cancellationToken);

/// <summary>The settings of a <see cref="SqlProxy"/>.</summary>
public sealed record SqlProxyOptions
{
    /// <summary>
    /// The server, and the credentials the proxy logs in with. A client's database, language, application name, read-only
    /// intent and packet size replace those given here.
    /// </summary>
    public required SqlConfig Upstream { get; init; }

    /// <summary>How to reach the server, check its certificate, and get Entra ID tokens.</summary>
    public ClientOptions Client { get; init; } = new();

    /// <summary>
    /// What a terminating proxy says it is. It lets session recovery through when
    /// <see cref="AcceptorOptions.SessionRecovery"/> is set and the server supports it: the server restores the session.
    /// It never offers MARS or federated authentication.
    /// </summary>
    public AcceptorOptions Acceptor { get; init; } = new();

    /// <summary>
    /// The certificate of a terminating proxy, with its private key. Without one, it does not encrypt, and clients that
    /// require it leave.
    /// </summary>
    public X509Certificate2? Certificate { get; init; }

    /// <summary>The authorities between <see cref="Certificate"/> and its root, which clients are sent.</summary>
    public X509Certificate2Collection? IntermediateCertificates { get; init; }

    /// <summary>
    /// Whether something else, such as Devolutions Gateway, already runs TLS with the client: TDS 8.0 with no TLS of the
    /// proxy's own. A client that starts with TLS all the same is served too.
    /// </summary>
    public bool ClientTransportIsTls { get; init; }

    /// <summary>
    /// Chooses the credentials of each client. When null, they all log in with those of <see cref="Upstream"/>. The database in
    /// the login is the one that the session opens: that of the session when the client recovers one, even if its login names
    /// another.
    /// </summary>
    public UpstreamCredentials? CredentialsFor { get; init; }

    /// <summary>
    /// How long a client has to log in; zero for no limit. The time that the login to the server takes does not count: it
    /// has a limit of its own, <see cref="SqlConfig.ConnectTimeout"/>.
    /// </summary>
    public TimeSpan LoginTimeout { get; init; } = TimeSpan.FromMinutes(2);

    /// <summary>
    /// Whether responses are filtered, and which messages are kept in memory. A terminating proxy always sees everything:
    /// <see cref="RelayOptions.AllowOpaque"/> and <see cref="RelayOptions.AllowMars"/> are for relays.
    /// </summary>
    public RelayOptions Messages { get; init; } = new();

    /// <summary>
    /// Told why the proxy could not log in to the server. The client only learns what the server answered, or that it
    /// could not be reached. Called from any thread.
    /// </summary>
    public Action<Exception>? OnUpstreamFailure { get; init; }
}
