using System.Text;

namespace Devolutions.IronSql.Connector;

/// <summary>The keywords of connection strings, under SqlClient's names.</summary>
public static class Keywords
{
    public const string AccessToken = "Access Token";
    public const string ApplicationIntent = "Application Intent";
    public const string ApplicationName = "Application Name";
    public const string Authentication = "Authentication";
    public const string ChannelBinding = "Channel Binding";
    public const string ColumnEncryptionSetting = "Column Encryption Setting";
    public const string CommandTimeout = "Command Timeout";
    public const string ConnectRetryCount = "Connect Retry Count";
    public const string ConnectRetryInterval = "Connect Retry Interval";
    public const string ConnectTimeout = "Connect Timeout";
    public const string CurrentLanguage = "Current Language";
    public const string DataSource = "Data Source";
    public const string Domain = "Domain";
    public const string Encrypt = "Encrypt";
    public const string FailoverPartner = "Failover Partner";
    public const string HostNameInCertificate = "Host Name In Certificate";
    public const string InitialCatalog = "Initial Catalog";
    public const string IntegratedSecurity = "Integrated Security";
    public const string KdcProxy = "KDC Proxy";
    public const string KdcProxyCertificate = "KDC Proxy Certificate";
    public const string KdcProxyExcludeSystemRoots = "KDC Proxy Exclude System Roots";
    public const string LoadBalanceTimeout = "Load Balance Timeout";
    public const string MaxPoolSize = "Max Pool Size";
    public const string MinPoolSize = "Min Pool Size";
    public const string MultipleActiveResultSets = "Multiple Active Result Sets";
    public const string MultiSubnetFailover = "Multi Subnet Failover";
    public const string NetworkLibrary = "Network Library";
    public const string PacketSize = "Packet Size";
    public const string Password = "Password";
    public const string PersistSecurityInfo = "Persist Security Info";
    public const string Pooling = "Pooling";
    public const string ServerCertificate = "Server Certificate";
    public const string ServerCertificateSha256 = "Server Certificate SHA256";
    public const string ServerSpn = "Server SPN";
    public const string SspiLibrary = "SSPI Library";
    public const string TrustServerCertificate = "Trust Server Certificate";
    public const string UserId = "User ID";
    public const string WorkstationId = "Workstation ID";

    /// <summary>
    /// Keywords of SqlClient without effect here. The string is still valid: an application keeps its strings.
    /// </summary>
    private static readonly string[] Ignored =
    [
        "Enlist", "Replication", "Transaction Binding", "Type System Version", "User Instance", "Pool Blocking Period",
        "IP Address Preference", "Context Connection",
    ];

    /// <summary>SqlClient keywords that change what the connection is, so that ignoring them would mislead.</summary>
    private static readonly string[] Unsupported =
    [
        "Attach DB Filename", "Enclave Attestation Url", "Attestation Protocol", "Failover Partner SPN",
    ];

    private static readonly Dictionary<string, string> Names = CreateNames();

    /// <summary>SqlClient's name of a keyword given by any of its names, spaces and case ignored; null when unknown.</summary>
    public static string? Find(string name) =>
        Names.GetValueOrDefault(string.Concat(name.Where(c => !char.IsWhiteSpace(c))));

    internal static void CheckIgnored(string keyword)
    {
        if (Unsupported.Contains(keyword))
        {
            throw new ArgumentException($"the keyword {keyword} is not supported");
        }
    }

    private static Dictionary<string, string> CreateNames()
    {
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string[] keywords =
        [
            AccessToken, ApplicationIntent, ApplicationName, Authentication, ChannelBinding, ColumnEncryptionSetting,
            CommandTimeout, ConnectRetryCount, ConnectRetryInterval, ConnectTimeout, CurrentLanguage, DataSource, Domain,
            Encrypt, FailoverPartner, HostNameInCertificate, InitialCatalog, IntegratedSecurity, KdcProxy,
            KdcProxyCertificate, KdcProxyExcludeSystemRoots, LoadBalanceTimeout, MaxPoolSize, MinPoolSize,
            MultipleActiveResultSets, MultiSubnetFailover, NetworkLibrary, PacketSize, Password, PersistSecurityInfo, Pooling,
            ServerCertificate, ServerCertificateSha256, ServerSpn, SspiLibrary, TrustServerCertificate, UserId,
            WorkstationId, .. Ignored, .. Unsupported,
        ];
        foreach (var keyword in keywords)
        {
            names.Add(keyword.Replace(" ", ""), keyword);
        }

        (string Name, string Keyword)[] synonyms =
        [
            ("app", ApplicationName), ("server", DataSource), ("address", DataSource), ("addr", DataSource),
            ("networkaddress", DataSource), ("database", InitialCatalog), ("uid", UserId), ("user", UserId),
            ("username", UserId), ("pwd", Password), ("trusted_connection", IntegratedSecurity), ("kdc", KdcProxy),
            ("kdcurl", KdcProxy), ("kdcproxyurl", KdcProxy), ("spn", ServerSpn), ("sspibackend", SspiLibrary),
            ("sspiprovider", SspiLibrary), ("mars", MultipleActiveResultSets),
            ("marsconnection", MultipleActiveResultSets), ("servercertificatethumbprint", ServerCertificateSha256),
            ("wsid", WorkstationId), ("language", CurrentLanguage), ("connectiontimeout", ConnectTimeout),
            ("timeout", ConnectTimeout), ("connectionlifetime", LoadBalanceTimeout),
            ("persistsecurityinfo", PersistSecurityInfo), ("net", NetworkLibrary), ("network", NetworkLibrary),
            ("extendedproperties", "Attach DB Filename"), ("initialfilename", "Attach DB Filename"),
        ];
        foreach (var (name, keyword) in synonyms)
        {
            names[name] = keyword;
        }

        return names;
    }
}

/// <summary>Splits connection strings.</summary>
public static class ConnectionStringParser
{
    /// <summary>
    /// The keywords of a connection string, under SqlClient's names, and their values, in order. A keyword whose last
    /// value is empty is left out: it has its default.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// The string is malformed or a keyword is unknown. Values are never quoted: they may be a piece of a password.
    /// </exception>
    public static IReadOnlyList<(string Keyword, string Value)> Parse(string connectionString)
    {
        ArgumentNullException.ThrowIfNull(connectionString);
        var values = new List<(string Keyword, string Value)>();
        var position = 0;
        while (ReadKey(connectionString, ref position) is { } key)
        {
            var value = ReadValue(connectionString, ref position);

            // The text before `=` may be the end of a password with a semicolon: it is not shown.
            var keyword = Keywords.Find(key)
                ?? throw new ArgumentException($"unknown keyword in the connection string (number {values.Count + 1})");
            if (value.Length == 0 && keyword == Keywords.ServerCertificateSha256)
            {
                // Without the pin asked for, the connection would be less protected than its author thinks.
                throw new ArgumentException($"{keyword} is empty");
            }

            values.RemoveAll(given => given.Keyword == keyword);
            if (value.Length != 0)
            {
                values.Add((keyword, value));
            }
        }

        return values;
    }

    /// <summary>Reads up to the equal sign, two of which stand for one; null at the end.</summary>
    private static string? ReadKey(string text, ref int position)
    {
        var key = new StringBuilder();
        while (position < text.Length)
        {
            var c = text[position++];
            if (c == '=')
            {
                if (position < text.Length && text[position] == '=')
                {
                    position++;
                    key.Append('=');
                    continue;
                }

                return key.ToString().Trim();
            }

            if (c != ';')
            {
                key.Append(c);
            }
            else if (string.IsNullOrWhiteSpace(key.ToString()))
            {
                key.Clear();
            }
            else
            {
                throw NoValue();
            }
        }

        return string.IsNullOrWhiteSpace(key.ToString()) ? null : throw NoValue();
    }

    private static string ReadValue(string text, ref int position)
    {
        while (position < text.Length && char.IsWhiteSpace(text[position]))
        {
            position++;
        }

        if (position == text.Length || text[position] is not ('"' or '\''))
        {
            var end = text.IndexOf(';', position);
            end = end < 0 ? text.Length : end;
            var plain = text[position..end].Trim();
            position = Math.Min(end + 1, text.Length);
            return plain;
        }

        var quote = text[position++];
        var value = new StringBuilder();
        while (true)
        {
            if (position == text.Length)
            {
                throw new ArgumentException("the connection string ends inside a quoted value");
            }

            var c = text[position++];
            if (c != quote)
            {
                value.Append(c);
            }
            else if (position < text.Length && text[position] == quote)
            {
                position++;
                value.Append(quote);
            }
            else
            {
                break;
            }
        }

        while (position < text.Length)
        {
            var c = text[position++];
            if (c == ';')
            {
                break;
            }

            if (!char.IsWhiteSpace(c))
            {
                throw new ArgumentException(
                    "the connection string has text after a closing quote: double the quotes inside a value");
            }
        }

        return value.ToString();
    }

    private static ArgumentException NoValue() =>
        new("the connection string has a keyword without an equal sign and a value");
}
