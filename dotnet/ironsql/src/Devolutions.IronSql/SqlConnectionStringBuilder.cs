using System.Collections;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>Reads and writes connection strings, with SqlClient's keywords and any of their other names.</summary>
[SuppressMessage("Naming", "CA1710", Justification = "The name of SqlClient.")]
public sealed class SqlConnectionStringBuilder : DbConnectionStringBuilder
{
    /// <summary>The values of keywords that are not given.</summary>
    private static readonly Dictionary<string, object> Defaults = new()
    {
        [Keywords.ApplicationIntent] = ApplicationIntent.ReadWrite,
        [Keywords.ApplicationName] = "ironsql",
        [Keywords.Authentication] = SqlAuthenticationMethod.NotSpecified,
        [Keywords.CommandTimeout] = 30,
        [Keywords.ConnectRetryCount] = 1,
        [Keywords.ConnectRetryInterval] = 10,
        [Keywords.ConnectTimeout] = 15,
        [Keywords.Encrypt] = "True",
        [Keywords.IntegratedSecurity] = false,
        [Keywords.LoadBalanceTimeout] = 0,
        [Keywords.MaxPoolSize] = 100,
        [Keywords.MinPoolSize] = 0,
        [Keywords.MultipleActiveResultSets] = false,
        [Keywords.MultiSubnetFailover] = false,
        [Keywords.PacketSize] = 4096,
        [Keywords.PersistSecurityInfo] = false,
        [Keywords.Pooling] = true,
        [Keywords.TrustServerCertificate] = false,
        [Keywords.KdcProxyExcludeSystemRoots] = false,
        ["Enlist"] = true,
        ["Replication"] = false,
        ["User Instance"] = false,
    };

    /// <summary>The numbers that are valid.</summary>
    private static readonly Dictionary<string, (int Min, int Max)> Ranges = new()
    {
        [Keywords.ConnectRetryCount] = (0, 255),
        [Keywords.ConnectRetryInterval] = (1, 60),
        [Keywords.MaxPoolSize] = (1, int.MaxValue),
        [Keywords.PacketSize] = (512, 32_768),
    };

    /// <summary>
    /// Written without spaces, which every version of SqlClient reads: System.Data.SqlClient knows no other form.
    /// </summary>
    private static readonly HashSet<string> Compact =
    [
        Keywords.TrustServerCertificate, Keywords.ConnectRetryCount, Keywords.ConnectRetryInterval,
        Keywords.MultipleActiveResultSets, Keywords.MultiSubnetFailover, Keywords.ApplicationIntent,
    ];

    public SqlConnectionStringBuilder()
    {
    }

    public SqlConnectionStringBuilder(string? connectionString) => ConnectionString = connectionString;

    public string DataSource
    {
        get => Text(Keywords.DataSource);
        set => this[Keywords.DataSource] = value;
    }

    public string InitialCatalog
    {
        get => Text(Keywords.InitialCatalog);
        set => this[Keywords.InitialCatalog] = value;
    }

    public string UserID
    {
        get => Text(Keywords.UserId);
        set => this[Keywords.UserId] = value;
    }

    public string Password
    {
        get => Text(Keywords.Password);
        set => this[Keywords.Password] = value;
    }

    public bool IntegratedSecurity
    {
        get => Flag(Keywords.IntegratedSecurity);
        set => this[Keywords.IntegratedSecurity] = value;
    }

    /// <summary>How to log in to Microsoft Entra ID, such as <c>Active Directory Interactive</c>.</summary>
    public SqlAuthenticationMethod Authentication
    {
        get => (SqlAuthenticationMethod)this[Keywords.Authentication];
        set => this[Keywords.Authentication] = value;
    }

    [AllowNull]
    public SqlConnectionEncryptOption Encrypt
    {
        get => SqlConnectionEncryptOption.Parse(Text(Keywords.Encrypt));
        set => this[Keywords.Encrypt] = (value ?? SqlConnectionEncryptOption.Mandatory).ToString();
    }

    public bool TrustServerCertificate
    {
        get => Flag(Keywords.TrustServerCertificate);
        set => this[Keywords.TrustServerCertificate] = value;
    }

    public string HostNameInCertificate
    {
        get => Text(Keywords.HostNameInCertificate);
        set => this[Keywords.HostNameInCertificate] = value;
    }

    /// <summary>The path of the certificate the server must have.</summary>
    public string ServerCertificate
    {
        get => Text(Keywords.ServerCertificate);
        set => this[Keywords.ServerCertificate] = value;
    }

    /// <summary>The SHA-256 hash of the certificate the server must have.</summary>
    public string ServerCertificateSha256
    {
        get => Text(Keywords.ServerCertificateSha256);
        set => this[Keywords.ServerCertificateSha256] = value;
    }

    public string ApplicationName
    {
        get => Text(Keywords.ApplicationName);
        set => this[Keywords.ApplicationName] = value;
    }

    public ApplicationIntent ApplicationIntent
    {
        get => (ApplicationIntent)this[Keywords.ApplicationIntent];
        set => this[Keywords.ApplicationIntent] = value;
    }

    public string WorkstationID
    {
        get => Text(Keywords.WorkstationId);
        set => this[Keywords.WorkstationId] = value;
    }

    public string CurrentLanguage
    {
        get => Text(Keywords.CurrentLanguage);
        set => this[Keywords.CurrentLanguage] = value;
    }

    public int ConnectTimeout
    {
        get => Number(Keywords.ConnectTimeout);
        set => this[Keywords.ConnectTimeout] = value;
    }

    public int CommandTimeout
    {
        get => Number(Keywords.CommandTimeout);
        set => this[Keywords.CommandTimeout] = value;
    }

    public int ConnectRetryCount
    {
        get => Number(Keywords.ConnectRetryCount);
        set => this[Keywords.ConnectRetryCount] = value;
    }

    public int ConnectRetryInterval
    {
        get => Number(Keywords.ConnectRetryInterval);
        set => this[Keywords.ConnectRetryInterval] = value;
    }

    public int PacketSize
    {
        get => Number(Keywords.PacketSize);
        set => this[Keywords.PacketSize] = value;
    }

    public bool Pooling
    {
        get => Flag(Keywords.Pooling);
        set => this[Keywords.Pooling] = value;
    }

    public int MinPoolSize
    {
        get => Number(Keywords.MinPoolSize);
        set => this[Keywords.MinPoolSize] = value;
    }

    public int MaxPoolSize
    {
        get => Number(Keywords.MaxPoolSize);
        set => this[Keywords.MaxPoolSize] = value;
    }

    public int LoadBalanceTimeout
    {
        get => Number(Keywords.LoadBalanceTimeout);
        set => this[Keywords.LoadBalanceTimeout] = value;
    }

    public bool PersistSecurityInfo
    {
        get => Flag(Keywords.PersistSecurityInfo);
        set => this[Keywords.PersistSecurityInfo] = value;
    }

    public bool MultipleActiveResultSets
    {
        get => Flag(Keywords.MultipleActiveResultSets);
        set => this[Keywords.MultipleActiveResultSets] = value;
    }

    public bool MultiSubnetFailover
    {
        get => Flag(Keywords.MultiSubnetFailover);
        set => this[Keywords.MultiSubnetFailover] = value;
    }

    public string FailoverPartner
    {
        get => Text(Keywords.FailoverPartner);
        set => this[Keywords.FailoverPartner] = value;
    }

    /// <summary>
    /// Whether to join the transaction of a <c>TransactionScope</c>, which is not supported: see
    /// <see cref="SqlConnection.Open"/>.
    /// </summary>
    public bool Enlist
    {
        get => Flag("Enlist");
        set => this["Enlist"] = value;
    }

    /// <summary>The URL of a KDC proxy (MS-KKDCP), or of a KDC, for Windows logins.</summary>
    public string KdcProxy
    {
        get => Text(Keywords.KdcProxy);
        set => this[Keywords.KdcProxy] = value;
    }

    /// <summary>
    /// <c>dbnmpntw</c> for named pipes or <c>dbmssocn</c> for TCP, unless <see cref="DataSource"/> says which.
    /// </summary>
    public string NetworkLibrary
    {
        get => Text(Keywords.NetworkLibrary);
        set => this[Keywords.NetworkLibrary] = value;
    }

    public string ServerSPN
    {
        get => Text(Keywords.ServerSpn);
        set => this[Keywords.ServerSpn] = value;
    }

    public override bool IsFixedSize => true;

    public override ICollection Keys => base.Keys.Cast<string>().ToArray();

    [AllowNull]
    public override object this[string keyword]
    {
        get
        {
            var name = Find(keyword);
            return base.TryGetValue(Written(name), out var value)
                ? Convert(name, value)
                : Defaults.GetValueOrDefault(name, "");
        }

        set
        {
            var name = Find(keyword);
            if (value is null)
            {
                base.Remove(Written(name));
            }
            else
            {
                base[Written(name)] = System.Convert.ToString(Convert(name, value), CultureInfo.InvariantCulture)!;
            }
        }
    }

    public override bool ContainsKey(string keyword) => Keywords.Find(keyword) is not null;

    public override bool ShouldSerialize(string keyword) =>
        Keywords.Find(keyword) is { } name && base.ShouldSerialize(Written(name));

    public override bool Remove(string keyword) => Keywords.Find(keyword) is { } name && base.Remove(Written(name));

    public override bool TryGetValue(string keyword, [NotNullWhen(true)] out object? value)
    {
        value = Keywords.Find(keyword) is { } name ? this[name] : null;
        return value is not null;
    }

    private static string Find(string keyword)
    {
        ArgumentNullException.ThrowIfNull(keyword);

        // Not shown: in a connection string, it may be the end of a password with a semicolon.
        return Keywords.Find(keyword) ?? throw new ArgumentException("Keyword not supported.", nameof(keyword));
    }

    private static string Written(string name) =>
        Compact.Contains(name) ? name.Replace(" ", "", StringComparison.Ordinal) : name;

    /// <summary>A value with the type of its keyword.</summary>
    private static object Convert(string name, object value)
    {
        var text = System.Convert.ToString(value, CultureInfo.InvariantCulture)!.Trim();
        switch (Defaults.GetValueOrDefault(name))
        {
            case bool:
                return text.ToLowerInvariant() switch
                {
                    "true" or "yes" => true,
                    "false" or "no" => false,
                    "sspi" when name == Keywords.IntegratedSecurity => true,
                    _ => throw Invalid(name),
                };
            case int:
                var (min, max) = Ranges.GetValueOrDefault(name, (0, int.MaxValue));
                return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number)
                    && number >= min
                    && number <= max
                        ? number
                        : throw Invalid(name);
            case SqlAuthenticationMethod:
                return Enum.TryParse<SqlAuthenticationMethod>(text.Replace(" ", ""), ignoreCase: true, out var method)
                    && Enum.IsDefined(method)
                        ? method
                        : throw Invalid(name);
            case Connector.ApplicationIntent:
                return Enum.TryParse<ApplicationIntent>(text, ignoreCase: true, out var intent) && Enum.IsDefined(intent)
                    ? intent
                    : throw Invalid(name);
            default:
                return name == Keywords.Encrypt
                    ? SqlConnectionEncryptOption.Parse(text).ToString()
                    : System.Convert.ToString(value, CultureInfo.InvariantCulture)!;
        }
    }

    private static ArgumentException Invalid(string name) => new($"Invalid value for key '{name}'.");

    private string Text(string keyword) => (string)this[keyword];

    private int Number(string keyword) => (int)this[keyword];

    private bool Flag(string keyword) => (bool)this[keyword];
}
