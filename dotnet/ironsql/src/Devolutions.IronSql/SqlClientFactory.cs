using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;

namespace Devolutions.IronSql;

/// <summary>Creates the objects of this provider, for code that works with any.</summary>
public sealed class SqlClientFactory : DbProviderFactory
{
    [SuppressMessage("Usage", "CA2211", Justification = "DbProviderFactories looks for a field of this name.")]
    public static readonly SqlClientFactory Instance = new();

    private SqlClientFactory()
    {
    }

    public override bool CanCreateDataSourceEnumerator => true;

    public override DbConnection CreateConnection() => new SqlConnection();

    public override DbCommand CreateCommand() => new SqlCommand();

    public override DbParameter CreateParameter() => new SqlParameter();

    public override DbDataAdapter CreateDataAdapter() => new SqlDataAdapter();

    public override DbConnectionStringBuilder CreateConnectionStringBuilder() => new SqlConnectionStringBuilder();

    public override DbDataSourceEnumerator CreateDataSourceEnumerator() => SqlDataSourceEnumerator.Instance;
}

/// <summary>Lists the servers of the local network whose SQL Server Browser answers.</summary>
public sealed class SqlDataSourceEnumerator : DbDataSourceEnumerator
{
    private static readonly TimeSpan Wait = TimeSpan.FromSeconds(3);

    private SqlDataSourceEnumerator()
    {
    }

    public static SqlDataSourceEnumerator Instance { get; } = new();

    /// <summary>
    /// The servers, with the columns <c>ServerName</c>, <c>InstanceName</c> (NULL for the default one), <c>IsClustered</c>
    /// and <c>Version</c>. It takes a few seconds.
    /// </summary>
    public override DataTable GetDataSources()
    {
        // There is no answer to wait for on this thread: any number of servers may answer, until the time is up.
        var instances = SqlServerBrowser.ListInstancesAsync(Wait).GetAwaiter().GetResult();
        var table = new DataTable("SqlDataSources") { Locale = CultureInfo.InvariantCulture };
        table.Columns.Add("ServerName", typeof(string));
        table.Columns.Add("InstanceName", typeof(string));
        table.Columns.Add("IsClustered", typeof(string));
        table.Columns.Add("Version", typeof(string));
        foreach (var instance in instances)
        {
            var isDefault = instance.InstanceName.Equals("MSSQLSERVER", StringComparison.OrdinalIgnoreCase);
            table.Rows.Add(
                instance.ServerName,
                isDefault ? DBNull.Value : instance.InstanceName,
                instance.IsClustered ? "Yes" : "No",
                instance.Version);
        }

        return table;
    }
}
