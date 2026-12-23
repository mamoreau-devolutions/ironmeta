using System.Globalization;
using Devolutions.IronSql.Pdu;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSql.Connector;

/// <summary>How the TDS stream is protected with TLS.</summary>
public enum EncryptionMode
{
    /// <summary>TLS for the whole connection; fails when the server cannot encrypt (<c>Encrypt=Mandatory</c>).</summary>
    On,

    /// <summary>TDS 8.0: TLS comes first, before any TDS message (<c>Encrypt=Strict</c>).</summary>
    Strict,

    /// <summary>
    /// Only the login is encrypted, unless the server requires more (<c>Encrypt=Optional</c>). A login with a Microsoft
    /// Entra ID token encrypts the whole connection anyway, as in SqlClient.
    /// </summary>
    Off,

    /// <summary>
    /// No encryption at all: the password travels in clear. A login with a Microsoft Entra ID token is refused.
    /// </summary>
    NotSupported,
}

/// <summary>Whether the application only reads, for the read-only routing of availability groups.</summary>
public enum ApplicationIntent
{
    ReadWrite,
    ReadOnly,
}

/// <summary>The security package of integrated authentication.</summary>
public enum SspiPackage
{
    /// <summary>SPNEGO: Kerberos, or else NTLM.</summary>
    Negotiate,
    Kerberos,
    Ntlm,
}

/// <summary>The security library that authenticates, chosen for each connection.</summary>
public enum SspiBackend
{
    /// <summary>
    /// The system's when no user name is given, to log in as the current user, where there is one; sspi-rs otherwise.
    /// </summary>
    Auto,

    /// <summary>sspi-rs: portable, needs a user name and a password.</summary>
    Portable,

    /// <summary>The operating system's.</summary>
    System,
}

/// <summary>How to reach the server.</summary>
public enum SqlTransport
{
    /// <summary>
    /// TCP. For an instance of this computer given without a port, its named pipe first: SQL Server Express has nothing
    /// else by default.
    /// </summary>
    Auto,
    Tcp,
    NamedPipe,
}

/// <summary>How the client authenticates.</summary>
public abstract record SqlCredentials
{
    private SqlCredentials()
    {
    }

    /// <summary>Whether the login uses the federated authentication feature extension.</summary>
    public bool IsFederated => this is AccessToken or Entra;

    /// <summary>A login and password of SQL Server.</summary>
    public sealed record Login(string UserName, string Password) : SqlCredentials
    {
        public override string ToString() => $"SQL Server login {UserName}";
    }

    /// <summary>Windows authentication.</summary>
    public sealed record Integrated(SspiCredentials Options) : SqlCredentials
    {
        public override string ToString() => $"Windows authentication ({Options})";
    }

    /// <summary>A Microsoft Entra ID access token acquired beforehand.</summary>
    public sealed record AccessToken(string Token) : SqlCredentials
    {
        public override string ToString() => "access token";
    }

    /// <summary><c>Authentication=ActiveDirectory...</c>: a token is acquired once the server says for what.</summary>
    public sealed record Entra(EntraCredentials Options) : SqlCredentials
    {
        public override string ToString() => $"Microsoft Entra ID ({Options})";
    }
}

/// <summary>
/// An Entra ID method, and the user id and password of the connection string, whose meaning depends on it.
/// </summary>
public sealed record EntraCredentials(EntraMethod Method, string? UserId = null, string? Password = null)
{
    public override string ToString() => $"{Method}, user {UserId ?? "(none)"}";
}

/// <summary>What to authenticate with through SSPI.</summary>
public sealed record SspiCredentials
{
    public SspiPackage Package { get; init; }

    public SspiBackend Backend { get; init; }

    /// <summary>
    /// <c>user</c>, <c>DOMAIN\user</c> or <c>user@REALM</c>. Empty only with <see cref="UseCurrentUser"/>.
    /// </summary>
    public string UserName { get; init; } = "";

    /// <summary>
    /// Logs in as the user that runs the application, or that the thread impersonates, with the system's library. Nothing
    /// else means the current user: an empty user name is an error, so that a blank form never logs in as a service's own
    /// account.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// Who the current user was when the connection started, for all its logins: null until then, and the invalid handle for the
    /// user that runs the application.
    /// </summary>
    internal SafeAccessTokenHandle? UserToken { get; init; }

    public string Password { get; init; } = "";

    /// <summary>The domain, when it is not part of the user name.</summary>
    public string? Domain { get; init; }

    /// <summary>
    /// The KDC, such as <c>tcp://dc.example.com:88</c>, or a KDC proxy (MS-KKDCP), such as
    /// <c>https://gateway.example.com/KdcProxy</c>. When null, the KDC is discovered. sspi-rs only.
    /// </summary>
    public string? KdcUrl { get; init; }

    /// <summary>Another certificate to trust for an <c>https://</c> KDC proxy: the path of a PEM or DER file.</summary>
    public string? KdcProxyCertificate { get; init; }

    /// <summary>Trusts only <see cref="KdcProxyCertificate"/> for the KDC proxy, not the system's roots.</summary>
    public bool KdcProxyExcludeSystemRoots { get; init; }

    /// <summary>
    /// The service principal name. By default <c>MSSQLSvc/&lt;host&gt;:&lt;port&gt;</c>, then
    /// <c>MSSQLSvc/&lt;host&gt;:&lt;instance&gt;</c> for a named instance.
    /// </summary>
    public string? Spn { get; init; }

    /// <summary>
    /// Binds the authentication to the TLS certificate (Extended Protection). In a connection string, it is on by default
    /// with <c>Encrypt=Strict</c>, where SQL Server accepts this binding; over TDS 7.x it expects <c>tls-unique</c>.
    /// </summary>
    public bool ChannelBinding { get; init; }

    public override string ToString() =>
        $"{Package}, user {(UseCurrentUser ? "(current)" : UserName.Length == 0 ? "(none)" : UserName)}, KDC {HiddenKdc}";

    /// <summary>The path may hold a token, as the KDC proxy of Devolutions Gateway has.</summary>
    private string HiddenKdc => KdcUrl is null ? "(discovered)"
        : Uri.TryCreate(KdcUrl, UriKind.Absolute, out var url) ? $"{url.Scheme}://{url.Host}:{url.Port}/..." : "(given)";
}

/// <summary>Optional TDS features to ask for at login.</summary>
public sealed record SqlFeatures
{
    public bool Utf8 { get; init; } = true;

    /// <summary>The native <c>json</c> type of SQL Server 2025.</summary>
    public bool Json { get; init; } = true;

    /// <summary>The native <c>vector</c> type of SQL Server 2025.</summary>
    public bool Vector { get; init; } = true;

    /// <summary>Sensitivity labels.</summary>
    public bool DataClassification { get; init; }

    /// <summary>
    /// Session recovery data, even without reconnection attempts. Always asked for when <see cref="SqlConfig.ConnectRetryCount"/>
    /// is not 0.
    /// </summary>
    public bool SessionRecovery { get; init; }

    /// <summary>Redirections that also name a database (Azure SQL).</summary>
    public bool EnhancedRouting { get; init; } = true;

    /// <summary>Tells the server what the client is: its version, operating system and architecture.</summary>
    public bool UserAgent { get; init; } = true;
}

/// <summary>The configuration of a connection to SQL Server.</summary>
/// <remarks>It holds the password: <see cref="ToString"/> does not show it.</remarks>
public sealed record SqlConfig
{
    public const int DefaultPort = 1433;

    /// <summary>The name or address of the server.</summary>
    public string Host { get; init; } = "localhost";

    /// <summary>
    /// The TCP port. When null, <see cref="DefaultPort"/>, or what SQL Server Browser says for a named instance.
    /// </summary>
    public int? Port { get; init; }

    /// <summary>The named instance (<c>host\instance</c>).</summary>
    public string? Instance { get; init; }

    public SqlTransport Transport { get; init; }

    /// <summary>The pipe, without <c>\\host\pipe\</c>. When null, that of the instance.</summary>
    public string? PipeName { get; init; }

    /// <summary>The initial database.</summary>
    public string? Database { get; init; }

    public SqlCredentials Credentials { get; init; } = new SqlCredentials.Login("", "");

    public EncryptionMode Encryption { get; init; }

    /// <summary>
    /// Accepts any server certificate. Insecure: for development only. <see cref="EncryptionMode.Strict"/> ignores it, as
    /// SqlClient does.
    /// </summary>
    public bool TrustServerCertificate { get; init; }

    /// <summary>The name expected in the server's certificate, when it is not <see cref="Host"/>.</summary>
    public string? HostNameInCertificate { get; init; }

    /// <summary>
    /// The path of a PEM or DER file: the server's own certificate, or the authority that issued it.
    /// </summary>
    public string? ServerCertificate { get; init; }

    /// <summary>
    /// The SHA-256 thumbprint of the one certificate to accept. It replaces every other check of the certificate, and
    /// <see cref="TrustServerCertificate"/>.
    /// </summary>
    public byte[]? ServerCertificateSha256 { get; init; }

    public string ApplicationName { get; init; } = "ironsql";

    /// <summary>The client computer's name, as the server sees it.</summary>
    public string WorkstationId { get; init; } = Environment.MachineName;

    /// <summary>The initial language.</summary>
    public string? Language { get; init; }

    /// <summary>
    /// The packet size to ask for. An encrypted connection asks for no more than what fits in a TLS record (see
    /// <see cref="Packet.MaxSizeFor"/>).
    /// </summary>
    public int PacketSize { get; init; } = Packet.DefaultSize;

    public ApplicationIntent ApplicationIntent { get; init; }

    /// <summary>The time to establish the connection, name resolution included; zero for no limit.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(15);

    /// <summary>The routing redirections to follow at most.</summary>
    public int MaxRedirections { get; init; } = 5;

    /// <summary>Asks for Multiple Active Result Sets: several requests at once, each in its session.</summary>
    public bool Mars { get; init; }

    /// <summary>
    /// The attempts to reconnect when a connection is found dead before a request, with its session restored; 0 for none.
    /// </summary>
    public int ConnectRetryCount { get; init; } = 1;

    /// <summary>The time between those attempts, after the first, which is immediate.</summary>
    public TimeSpan ConnectRetryInterval { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>Tries every address of the host at once, as for an availability group over several subnets.</summary>
    public bool MultiSubnetFailover { get; init; }

    /// <summary>The database mirroring partner, to try when the server cannot be reached.</summary>
    public string? FailoverPartner { get; init; }

    public SqlFeatures Features { get; init; } = new();

    /// <summary>Always Encrypted; null when it is off.</summary>
    public ColumnEncryption? ColumnEncryption { get; init; }

    /// <summary>The default timeout of commands; zero for no limit.</summary>
    public TimeSpan CommandTimeout { get; init; } = TimeSpan.FromSeconds(30);

    public bool Pooling { get; init; } = true;

    public int MinPoolSize { get; init; }

    public int MaxPoolSize { get; init; } = 100;

    /// <summary>The age at which a connection is closed instead of returned to its pool; zero for no limit.</summary>
    public TimeSpan ConnectionLifetime { get; init; }

    /// <summary>Whether <c>ConnectionString</c> still shows the password once the connection is open.</summary>
    public bool PersistSecurityInfo { get; init; }

    /// <summary>The pipe to connect to: the given one, or that of the instance.</summary>
    public string EffectivePipeName =>
        PipeName ?? (Instance is null ? @"sql\query" : $@"MSSQL${Instance.ToUpperInvariant()}\sql\query");

    /// <summary>The name to check the server's certificate against.</summary>
    public string TlsServerName => HostNameInCertificate ?? Host;

    /// <summary>
    /// Points to the server a routing token names. The name in the certificate and the SPN follow the new host.
    /// </summary>
    public SqlConfig FollowRouting(EnvChangeToken.Routing routing) => this with
    {
        Host = routing.Host,
        Port = routing.Port,
        Instance = null,
        Transport = SqlTransport.Tcp,
        PipeName = null,
        Database = string.IsNullOrEmpty(routing.Database) ? Database : routing.Database,
    };

    /// <summary>
    /// Reads a connection string of SqlClient, such as
    /// <c>Server=tcp:db.example.com,1433;Database=app;User ID=sa;Password=...;Encrypt=Strict</c>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// It accepts SqlClient's keywords and their synonyms, and these of ironsql: <c>Domain</c>, <c>KDC Proxy</c>
    /// (<c>tcp://</c>, <c>udp://</c> or <c>https://</c>), <c>KDC Proxy Certificate</c>,
    /// <c>KDC Proxy Exclude System Roots</c>, <c>Channel Binding</c>, <c>SSPI Library</c> (<c>auto</c>, <c>sspi-rs</c>,
    /// <c>system</c>), <c>Server Certificate SHA256</c> and <c>Access Token</c>, and <c>Ntlm</c>, <c>Kerberos</c> or
    /// <c>Negotiate</c> as <c>Authentication</c>.
    /// </para>
    /// <para>
    /// The last value of a keyword wins, whichever of its names is used, and an empty one stands for the default.
    /// </para>
    /// </remarks>
    /// <exception cref="ArgumentException">A keyword is unknown, or a value is not valid. Values are not quoted.</exception>
    public static SqlConfig FromConnectionString(string connectionString)
    {
        var config = new SqlConfig();
        string user = "", password = "";
        string? domain = null, authentication = null, accessToken = null;
        var integrated = false;
        var transport = SqlTransport.Auto;
        bool? channelBinding = null;
        var sspi = new SspiCredentials();

        foreach (var (keyword, value) in ConnectionStringParser.Parse(connectionString))
        {
            switch (keyword)
            {
                case Keywords.DataSource:
                    config = config.WithServer(value);
                    break;
                case Keywords.InitialCatalog:
                    config = config with { Database = value };
                    break;
                case Keywords.UserId:
                    user = value;
                    break;
                case Keywords.Password:
                    password = value;
                    break;
                case Keywords.IntegratedSecurity:
                    integrated = value.Trim().Equals("sspi", StringComparison.OrdinalIgnoreCase) || Bool(keyword, value);
                    break;
                case Keywords.Authentication:
                    authentication = value;
                    break;
                case Keywords.Domain:
                    domain = value;
                    break;
                case Keywords.KdcProxy:
                    sspi = sspi with { KdcUrl = value };
                    break;
                case Keywords.KdcProxyCertificate:
                    sspi = sspi with { KdcProxyCertificate = value };
                    break;
                case Keywords.KdcProxyExcludeSystemRoots:
                    sspi = sspi with { KdcProxyExcludeSystemRoots = Bool(keyword, value) };
                    break;
                case Keywords.ServerSpn:
                    sspi = sspi with { Spn = value };
                    break;
                case Keywords.ChannelBinding:
                    channelBinding = Bool(keyword, value);
                    break;
                case Keywords.SspiLibrary:
                    sspi = sspi with
                    {
                        Backend = value.ToLowerInvariant() switch
                        {
                            "auto" => SspiBackend.Auto,
                            "sspi-rs" or "sspirs" or "portable" or "rust" => SspiBackend.Portable,
                            "system" or "native" or "windows" or "sspi" or "gssapi" => SspiBackend.System,
                            _ => throw Invalid(keyword),
                        },
                    };
                    break;
                case Keywords.Encrypt:
                    config = config with { Encryption = ParseEncryption(value) ?? throw Invalid(keyword) };
                    break;
                case Keywords.TrustServerCertificate:
                    config = config with { TrustServerCertificate = Bool(keyword, value) };
                    break;
                case Keywords.HostNameInCertificate:
                    config = config with { HostNameInCertificate = value };
                    break;
                case Keywords.ServerCertificate:
                    config = config with { ServerCertificate = value };
                    break;
                case Keywords.ServerCertificateSha256:
                    config = config with
                    {
                        ServerCertificateSha256 = Certificates.ParseSha256(value) ?? throw Invalid(keyword),
                    };
                    break;
                case Keywords.ApplicationName:
                    config = config with { ApplicationName = value };
                    break;
                case Keywords.WorkstationId:
                    config = config with { WorkstationId = value };
                    break;
                case Keywords.CurrentLanguage:
                    config = config with { Language = value };
                    break;
                case Keywords.PacketSize:
                    config = config with { PacketSize = Int(keyword, value, Packet.MinSize, 32_768) };
                    break;
                case Keywords.NetworkLibrary:
                    transport = value.ToLowerInvariant() switch
                    {
                        "dbmssocn" => SqlTransport.Tcp,
                        "dbnmpntw" or "dbmslpcn" => SqlTransport.NamedPipe,
                        _ => throw Invalid(keyword),
                    };
                    break;
                case Keywords.ApplicationIntent:
                    config = config with
                    {
                        ApplicationIntent = value.ToLowerInvariant() switch
                        {
                            "readonly" => ApplicationIntent.ReadOnly,
                            "readwrite" => ApplicationIntent.ReadWrite,
                            _ => throw Invalid(keyword),
                        },
                    };
                    break;
                case Keywords.ConnectTimeout:
                    config = config with { ConnectTimeout = Seconds(keyword, value, 0, int.MaxValue) };
                    break;
                case Keywords.CommandTimeout:
                    config = config with { CommandTimeout = Seconds(keyword, value, 0, int.MaxValue) };
                    break;
                case Keywords.AccessToken:
                    accessToken = value;
                    break;
                case Keywords.MultipleActiveResultSets:
                    config = config with { Mars = Bool(keyword, value) };
                    break;
                case Keywords.ConnectRetryCount:
                    config = config with { ConnectRetryCount = Int(keyword, value, 0, 255) };
                    break;
                case Keywords.ConnectRetryInterval:
                    config = config with { ConnectRetryInterval = Seconds(keyword, value, 1, 60) };
                    break;
                case Keywords.MultiSubnetFailover:
                    config = config with { MultiSubnetFailover = Bool(keyword, value) };
                    break;
                case Keywords.FailoverPartner:
                    config = config with { FailoverPartner = value };
                    break;
                case Keywords.ColumnEncryptionSetting:
                    config = config with
                    {
                        ColumnEncryption = value.ToLowerInvariant() switch
                        {
                            "enabled" => new ColumnEncryption(),
                            "disabled" => null,
                            _ => throw Invalid(keyword),
                        },
                    };
                    break;
                case Keywords.Pooling:
                    config = config with { Pooling = Bool(keyword, value) };
                    break;
                case Keywords.MinPoolSize:
                    config = config with { MinPoolSize = Int(keyword, value, 0, int.MaxValue) };
                    break;
                case Keywords.MaxPoolSize:
                    config = config with { MaxPoolSize = Int(keyword, value, 1, int.MaxValue) };
                    break;
                case Keywords.LoadBalanceTimeout:
                    config = config with { ConnectionLifetime = Seconds(keyword, value, 0, int.MaxValue) };
                    break;
                case Keywords.PersistSecurityInfo:
                    config = config with { PersistSecurityInfo = Bool(keyword, value) };
                    break;
                default:
                    Keywords.CheckIgnored(keyword);
                    break;
            }
        }

        if (config.MinPoolSize > config.MaxPoolSize)
        {
            throw new ArgumentException($"{Keywords.MinPoolSize} is larger than {Keywords.MaxPoolSize}");
        }

        if (config.Transport == SqlTransport.Auto)
        {
            // What the server's name says wins.
            config = config with { Transport = transport };
        }

        return config with
        {
            Credentials = Combine(user, password, authentication, accessToken, integrated, sspi with
            {
                Domain = domain,
                ChannelBinding = channelBinding ?? config.Encryption == EncryptionMode.Strict,
            }),
        };
    }

    /// <summary>
    /// The host, instance and port of a <c>Data Source</c>: <c>[tcp:]host[\instance][,port]</c>, or a named pipe,
    /// <c>np:\\host\pipe\name</c>, <c>np:host\instance</c> or <c>lpc:host\instance</c>.
    /// </summary>
    public SqlConfig WithServer(string dataSource)
    {
        var value = dataSource.Trim();
        var transport = SqlTransport.Auto;
        var colon = value.IndexOf(':');
        if (colon > 0 && !value.StartsWith('[') && value.IndexOf(':', colon + 1) < 0)
        {
            transport = value[..colon].TrimEnd().ToLowerInvariant() switch
            {
                "tcp" => SqlTransport.Tcp,

                // The local protocol, shared memory, is native only. The instance's pipe is as local.
                "np" or "lpc" => SqlTransport.NamedPipe,
                _ => throw new ArgumentException("the server is given with an unknown protocol (tcp, np or lpc)"),
            };
            value = value[(colon + 1)..].Trim();
        }
        else if (value.StartsWith("tcp:", StringComparison.OrdinalIgnoreCase))
        {
            value = value[4..].Trim(); // An IPv6 address.
            transport = SqlTransport.Tcp;
        }

        if (value.StartsWith(@"\\", StringComparison.Ordinal))
        {
            var parts = value[2..].Split('\\', 3);
            if (parts.Length != 3 || !parts[1].Equals("pipe", StringComparison.OrdinalIgnoreCase) || parts[2].Length == 0)
            {
                throw new ArgumentException(@"a named pipe is given as \\host\pipe\name");
            }

            return this with
            {
                Host = LocalHost(parts[0]),
                Port = null,
                Instance = null,
                Transport = SqlTransport.NamedPipe,
                PipeName = parts[2],
            };
        }

        int? port = null;
        var comma = value.LastIndexOf(',');
        if (comma >= 0)
        {
            port = ushort.TryParse(value[(comma + 1)..].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                ? number
                : throw new ArgumentException("the port of the server is not a number from 0 to 65535");
            value = value[..comma];
        }

        string? instance = null;
        var backslash = value.IndexOf('\\');
        if (backslash >= 0)
        {
            instance = value[(backslash + 1)..].Trim();
            value = value[..backslash];
            if (instance.Length == 0 || instance.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase))
            {
                instance = null;
            }
        }

        return this with
        {
            Host = LocalHost(value.Trim().TrimStart('[').TrimEnd(']')),
            Port = port,
            Instance = instance,
            Transport = transport,
            PipeName = null,
        };
    }

    public override string ToString() =>
        $"{Host}{(Instance is null ? "" : $"\\{Instance}")}{(Port is null ? "" : $",{Port}")}, {Credentials}, {Encryption}";

    internal static EncryptionMode? ParseEncryption(string value) => value.Trim().ToLowerInvariant() switch
    {
        "strict" => EncryptionMode.Strict,
        "true" or "yes" or "mandatory" or "on" or "required" => EncryptionMode.On,
        "false" or "no" or "optional" or "off" => EncryptionMode.Off,
        "none" or "notsupported" or "disabled" => EncryptionMode.NotSupported,
        _ => null,
    };

    private static string LocalHost(string host) => host is "" or "." || host.Equals("(local)", StringComparison.OrdinalIgnoreCase)
        ? "localhost"
        : host;

    private static SqlCredentials Combine(
        string user,
        string password,
        string? authentication,
        string? accessToken,
        bool integrated,
        SspiCredentials sspi)
    {
        var method = authentication is null ? null : EntraMethods.FromKeyword(authentication);
        SspiPackage? package = null;
        if (authentication is not null && method is null)
        {
            package = authentication.Replace(" ", "").ToLowerInvariant() switch
            {
                "ntlm" => SspiPackage.Ntlm,
                "kerberos" => SspiPackage.Kerberos,
                "negotiate" or "windows" => SspiPackage.Negotiate,
                "sqlpassword" or "notspecified" => null,
                _ => throw Invalid(Keywords.Authentication),
            };
        }

        if (integrated && (method is not null || (authentication is not null && IsSqlPassword(authentication))))
        {
            throw new ArgumentException($"Cannot use '{Keywords.Authentication}' with '{Keywords.IntegratedSecurity}'.");
        }

        if (method == EntraMethod.Integrated && password.Length != 0)
        {
            throw new ArgumentException(
                $"Cannot use '{Keywords.Authentication}=Active Directory Integrated' with '{Keywords.Password}'.");
        }

        if (accessToken is not null)
        {
            return method is null
                ? new SqlCredentials.AccessToken(accessToken)
                : throw new ArgumentException("an access token cannot be combined with an ActiveDirectory method");
        }

        if (method is { } entra)
        {
            return new SqlCredentials.Entra(new EntraCredentials(entra, NullIfEmpty(user), NullIfEmpty(password)));
        }

        if (!integrated && package is null)
        {
            return new SqlCredentials.Login(user, password);
        }

        // Half an account is a mistake, which must not log in as somebody else.
        var isCurrentUser = integrated && string.IsNullOrWhiteSpace(user);
        if (isCurrentUser ? password.Length != 0 || !string.IsNullOrEmpty(sspi.Domain) : string.IsNullOrWhiteSpace(user))
        {
            throw new ArgumentException(
                $"A Windows login needs a '{Keywords.UserId}', or '{Keywords.IntegratedSecurity}' without "
                + $"'{Keywords.Password}' and '{Keywords.Domain}' for the current user.");
        }

        return new SqlCredentials.Integrated(sspi with
        {
            Package = package ?? SspiPackage.Negotiate,
            UserName = isCurrentUser ? "" : user,
            Password = password,
            UseCurrentUser = isCurrentUser,
        });
    }

    private static bool IsSqlPassword(string authentication) =>
        authentication.Replace(" ", "").Equals("SqlPassword", StringComparison.OrdinalIgnoreCase);

    private static string? NullIfEmpty(string value) => value.Length == 0 ? null : value;

    private static ArgumentException Invalid(string keyword) => new($"the value of {keyword} is not valid");

    private static bool Bool(string keyword, string value) => value.Trim().ToLowerInvariant() switch
    {
        "true" or "yes" or "1" => true,
        "false" or "no" or "0" => false,
        _ => throw Invalid(keyword),
    };

    private static int Int(string keyword, string value, int min, int max) =>
        int.TryParse(value, NumberStyles.AllowLeadingWhite | NumberStyles.AllowTrailingWhite, CultureInfo.InvariantCulture, out var number)
        && number >= min
        && number <= max
            ? number
            : throw Invalid(keyword);

    private static TimeSpan Seconds(string keyword, string value, int min, int max) =>
        TimeSpan.FromSeconds((double)Int(keyword, value, min, max));
}
