using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>
/// The encryption a server offers in PRELOGIN (TDS 7.x). TDS 8.0 connections start with TLS instead, and are always
/// encrypted.
/// </summary>
public enum ServerEncryption
{
    /// <summary>
    /// TLS is available: for the login only or for everything, as the client asks (<c>ENCRYPT_OFF</c>).
    /// </summary>
    Off,

    /// <summary>No TLS (<c>ENCRYPT_NOT_SUP</c>).</summary>
    NotSupported,

    /// <summary>Everything must be encrypted (<c>ENCRYPT_REQ</c>).</summary>
    Required,
}

/// <summary>Who the server says it is, and what it grants at login.</summary>
public sealed record AcceptorOptions
{
    public ServerEncryption Encryption { get; init; }

    /// <summary>The server name in errors and messages.</summary>
    public string ServerName { get; init; } = "ironsql";

    /// <summary>The product name, in LOGINACK.</summary>
    public string ProgramName { get; init; } = "Microsoft SQL Server";

    /// <summary>The product version, in PRELOGIN and LOGINACK.</summary>
    public PreLoginVersion Version { get; init; } = new(16, 0, 1000);

    /// <summary>
    /// The largest packet size to grant. An encrypted connection gets less, so that each packet fits in a TLS record:
    /// see <see cref="Packet.MaxSizeFor"/>.
    /// </summary>
    public int MaxPacketSize { get; init; } = Packet.MaxSize;

    /// <summary>
    /// Accepts MARS when the client asks for it. <see cref="SqlServer"/> then serves each [MC-SMP] session as a
    /// connection of its own, which shares the login, the session number and the transaction.
    /// </summary>
    public bool Mars { get; init; }

    /// <summary>The answer to <c>FEDAUTHREQUIRED</c>, for the clients that send that option.</summary>
    public bool FedAuthRequired { get; init; }

    /// <summary>Where the clients that ask the server for it get their access token.</summary>
    public FedAuthInfoToken FedAuthInfo { get; init; } =
        new("https://login.example.com/tenant", "https://database.example.com/");

    public Collation Collation { get; init; } = Collation.Default;

    /// <summary>The database of the logins that name none.</summary>
    public string DefaultDatabase { get; init; } = "master";

    /// <summary>The language of the logins that name none.</summary>
    public string DefaultLanguage { get; init; } = "us_english";

    /// <summary>Acknowledges session recovery, and accepts the logins that recover a session.</summary>
    public bool SessionRecovery { get; init; } = true;

    /// <summary>The session state sent to the clients that ask for session recovery.</summary>
    public IReadOnlyList<SessionStateEntry> InitialSessionState { get; init; } = [new(0, [0])];

    /// <summary>
    /// The features to acknowledge to the clients that ask for them, and with what: a proxy gives what the server
    /// behind it acknowledged. Null acknowledges all those this library knows. Neither session recovery nor federated
    /// authentication depends on it.
    /// </summary>
    public IReadOnlyList<FeatureAck>? FeatureAcks { get; init; }
}
