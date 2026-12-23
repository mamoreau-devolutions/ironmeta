namespace Devolutions.IronWmi.SqlServer;

/// <summary>What a service of SQL Server is.</summary>
public enum SqlServiceType
{
    SqlServer = 1,
    SqlAgent = 2,

    /// <summary>Full-text search of SQL Server 2005.</summary>
    Search = 3,
    IntegrationServices = 4,
    AnalysisServices = 5,
    ReportingServices = 6,
    SqlBrowser = 7,
    NotificationServices = 8,
    FullTextFilterDaemon = 9,
    PolyBaseEngine = 10,
    PolyBaseDataMovement = 11,
    Launchpad = 12,
    AzureArcExtension = 13,
}

public enum SqlServiceState
{
    Stopped = 1,
    StartPending = 2,
    StopPending = 3,
    Running = 4,
    ContinuePending = 5,
    PausePending = 6,
    Paused = 7,
}

/// <summary>When a service starts.</summary>
public enum SqlStartMode
{
    /// <summary>The server does not tell.</summary>
    Unknown = -1,
    Boot = 0,
    System = 1,
    Automatic = 2,
    Manual = 3,
    Disabled = 4,
}

/// <summary>A service of SQL Server (<c>SqlService</c>).</summary>
public sealed record SqlService
{
    internal SqlService(WmiRow row)
    {
        Name = row.Required("ServiceName");
        Type = (SqlServiceType)row.Number("SQLServiceType");
        DisplayName = row.Text("DisplayName");
        Description = row.Text("Description");
        BinaryPath = row.Text("BinaryPath");
        Account = row.Text("StartName");
        StartMode = row.GetValue<int>("StartMode") is { } mode ? (SqlStartMode)mode : SqlStartMode.Unknown;
        State = (SqlServiceState)row.Number("State");
        ProcessId = row.Number("ProcessId");
        ExitCode = row.Number("ExitCode");
        AcceptsPause = row.Flag("AcceptPause");
        AcceptsStop = row.Flag("AcceptStop");
        Dependencies = [.. row.GetArray<string?>("Dependencies").OfType<string>()];
        HostName = row.Text("HostName");
    }

    /// <summary>Such as <c>MSSQLSERVER</c> or <c>MSSQL$SQLEXPRESS</c>.</summary>
    public string Name { get; }

    public SqlServiceType Type { get; }

    public string DisplayName { get; }

    public string Description { get; }

    /// <summary>The command line of the service.</summary>
    public string BinaryPath { get; }

    /// <summary>The account that it runs as, such as <c>NT Service\MSSQLSERVER</c>.</summary>
    public string Account { get; }

    public SqlStartMode StartMode { get; }

    public SqlServiceState State { get; }

    /// <summary>0 when it does not run.</summary>
    public uint ProcessId { get; }

    public uint ExitCode { get; }

    public bool AcceptsPause { get; }

    public bool AcceptsStop { get; }

    /// <summary>The services that depend on it.</summary>
    public IReadOnlyList<string> Dependencies { get; }

    /// <summary>The computer, without its domain.</summary>
    public string HostName { get; }

    /// <summary>
    /// The instance that the service is of: <c>MSSQLSERVER</c> for the default one, null for a service that all share.
    /// </summary>
    public string? InstanceName => Type switch
    {
        SqlServiceType.IntegrationServices or SqlServiceType.SqlBrowser => null,
        < SqlServiceType.SqlServer or > SqlServiceType.Launchpad => null,
        _ => Name.IndexOf('$', StringComparison.Ordinal) is >= 0 and var i ? Name[(i + 1)..] : "MSSQLSERVER",
    };
}

/// <summary>The type of a property, which says what it can be set to.</summary>
public enum SqlPropertyKind
{
    /// <summary>A <see cref="string"/>.</summary>
    Text,

    /// <summary>A <see cref="bool"/>.</summary>
    Flag,

    /// <summary>A <see cref="uint"/>.</summary>
    Number,
}

/// <summary>A property of a service (<c>SqlServiceAdvancedProperty</c>), such as <c>STARTUPPARAMETERS</c>.</summary>
public sealed record SqlAdvancedProperty
{
    internal SqlAdvancedProperty(WmiRow row)
    {
        Name = row.Required("PropertyName");
        Kind = row.Number("PropertyValueType") switch
        {
            1 => SqlPropertyKind.Flag,
            2 or 3 => SqlPropertyKind.Number,
            _ => SqlPropertyKind.Text,
        };
        Value = row.Value(Kind, "PropertyStrValue", "PropertyNumValue");
        IsReadOnly = row.Flag("IsReadOnly");
        Index = row.RequiredNumber("PropertyIndex");
        ServiceName = row.Required("ServiceName");
        ServiceType = (SqlServiceType)row.RequiredNumber("SqlServiceType");
    }

    public string Name { get; }

    public SqlPropertyKind Kind { get; }

    /// <summary>
    /// A <see cref="string"/>, a <see cref="bool"/> or a <see cref="uint"/>; null when the server gives none, as for
    /// <c>VSNAME</c> outside a cluster.
    /// </summary>
    public object? Value { get; }

    public bool IsReadOnly { get; }

    /// <summary>Its place among those of the service.</summary>
    public uint Index { get; }

    public string ServiceName { get; }

    public SqlServiceType ServiceType { get; }
}

/// <summary>
/// The advanced properties of a service, by name without case: <c>REGROOT</c>, <c>VSNAME</c>, <c>CLUSTERED</c>,
/// <c>VERSION</c>, <c>SKUNAME</c>, <c>STARTUPPARAMETERS</c>...
/// </summary>
public sealed class SqlAdvancedProperties : IReadOnlyCollection<SqlAdvancedProperty>
{
    private readonly List<SqlAdvancedProperty> _properties;

    internal SqlAdvancedProperties(IEnumerable<WmiRow> rows) => _properties = [.. rows.Select(r => new SqlAdvancedProperty(r))];

    public int Count => _properties.Count;

    /// <summary>The property of this name, or null.</summary>
    public SqlAdvancedProperty? this[string name] =>
        _properties.Find(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    /// <summary>The value of a text; null without one.</summary>
    public string? GetString(string name) => this[name]?.Value as string;

    /// <summary>The value of a flag; null without one.</summary>
    public bool? GetFlag(string name) => this[name]?.Value as bool?;

    public IEnumerator<SqlAdvancedProperty> GetEnumerator() => _properties.GetEnumerator();

    System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => GetEnumerator();
}
