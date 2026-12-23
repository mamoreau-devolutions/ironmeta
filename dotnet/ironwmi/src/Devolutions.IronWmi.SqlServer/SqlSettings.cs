namespace Devolutions.IronWmi.SqlServer;

/// <summary>Another name for a server, for the clients on the computer (<c>SqlServerAlias</c>).</summary>
/// <param name="Name">The name.</param>
/// <param name="Server">The server that it stands for.</param>
/// <param name="Protocol">Such as <c>tcp</c> or <c>np</c>.</param>
/// <param name="ConnectionString">The port, or the pipe.</param>
public sealed record SqlServerAlias(string Name, string Server, string Protocol, string ConnectionString)
{
    internal SqlServerAlias(WmiRow row)
        : this(row.Required("AliasName"), row.Text("ServerName"), row.Text("ProtocolName"), row.Text("ConnectionString"))
    {
    }
}

/// <summary>Whether an instance can have Always On availability groups (<c>HADRServiceSettings</c>).</summary>
public sealed record SqlHadrSettings
{
    internal SqlHadrSettings(WmiRow row)
    {
        InstanceName = row.Required("InstanceName");
        IsEnabled = row.Flag("HADRServiceEnabled");
        CanChange = row.Flag("CanSetHADRService");
        IsClusterRequired = row.Flag("IsClusterRequired");
        ClusterName = row.Text("WindowsFailoverClusterName") is { Length: > 0 } name ? name : null;
    }

    public string InstanceName { get; }

    public bool IsEnabled { get; }

    /// <summary>Whether the server lets it be changed.</summary>
    public bool CanChange { get; }

    public bool IsClusterRequired { get; }

    public string? ClusterName { get; }
}

/// <summary>Who may use FILESTREAM.</summary>
public enum SqlFilestreamLevel
{
    Disabled = 0,
    TransactSql = 1,

    /// <summary>Also as files, from the server itself.</summary>
    LocalFiles = 2,

    /// <summary>Also as files, from other computers.</summary>
    RemoteFiles = 3,
}

/// <summary>
/// FILESTREAM of an instance (<c>FilestreamSettings</c>), as Windows has it: <c>sp_configure</c> has its own level.
/// </summary>
public sealed record SqlFilestreamSettings
{
    internal SqlFilestreamSettings(WmiRow row)
    {
        InstanceName = row.Required("InstanceName");
        Level = (SqlFilestreamLevel)row.Number("AccessLevel");
        ShareName = row.Text("ShareName");
        IsClustered = row.Flag("IsClustered");
        IsIncomplete = row.Flag("IncompleteOperation");
    }

    public string InstanceName { get; }

    public SqlFilestreamLevel Level { get; }

    public string ShareName { get; }

    public bool IsClustered { get; }

    /// <summary>Whether a change before did not complete.</summary>
    public bool IsIncomplete { get; }
}
