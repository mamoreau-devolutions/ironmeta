using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>What a client proves its identity with.</summary>
public abstract record LoginCredentials
{
    private LoginCredentials()
    {
    }

    /// <summary>A SQL Server login.</summary>
    public sealed record SqlLogin(string UserName, string Password) : LoginCredentials
    {
        public override string ToString() => $"SQL Server login {UserName}";
    }

    /// <summary>A Microsoft Entra ID access token, from LOGIN7 or sent after FEDAUTHINFO.</summary>
    public sealed record AccessToken(string Token) : LoginCredentials
    {
        public override string ToString() => "access token";
    }

    /// <summary>A token of Windows authentication: the first from LOGIN7, the others from SSPI messages.</summary>
    public sealed record Sspi(byte[] Token) : LoginCredentials
    {
        public override string ToString() => $"SSPI token ({Token.Length} bytes)";
    }
}

/// <summary>A login to decide on. An SSPI exchange makes one for each token of the client.</summary>
public sealed record LoginRequest(Login7 Login, LoginCredentials Credentials);

/// <summary>The answer to a <see cref="LoginRequest"/>.</summary>
public abstract record LoginDecision
{
    private LoginDecision()
    {
    }

    /// <summary>
    /// Accepts the login. <paramref name="Token"/> is the last SSPI token, if there is one (a Kerberos AP-REP, the end
    /// of SPNEGO).
    /// </summary>
    public sealed record Accept(ReadOnlyMemory<byte> Token = default) : LoginDecision;

    /// <summary>Refuses the login (usually with error 18456 of class 14), then closes the connection.</summary>
    public sealed record Reject(ServerMessage Message) : LoginDecision
    {
        public Reject(int number, string message)
            : this(new ServerMessage(number, 1, 14, message, Line: 1))
        {
        }
    }

    /// <summary>Accepts the login, but sends the client to another server.</summary>
    public sealed record Route(EnvChangeToken.Routing Target) : LoginDecision;

    /// <summary>Goes on with an SSPI exchange: the client answers this token with another.</summary>
    public sealed record ContinueSspi(ReadOnlyMemory<byte> Token) : LoginDecision;
}

/// <summary>A completed login.</summary>
public sealed record LoginInfo
{
    public required Login7 Login { get; init; }

    public required LoginCredentials Credentials { get; init; }

    public NegotiatedEncryption Encryption { get; init; }

    public int PacketSize { get; init; } = Packet.DefaultSize;

    public string Database { get; init; } = "";

    public string Language { get; init; } = "";

    public TdsVersion TdsVersion { get; init; } = TdsVersion.V7_4;

    public bool Mars { get; init; }

    /// <summary>Whether to report the state of the session, for the client to recover it.</summary>
    public bool SessionRecovery { get; init; }

    /// <summary>Whether result sets carry a key table (Always Encrypted).</summary>
    public bool ColumnEncryption { get; init; }

    /// <summary>The session this login recovers, as the client describes it; null for a new session.</summary>
    public SessionRecoveryFeature? Recovered { get; init; }
}
