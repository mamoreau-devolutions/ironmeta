using System.Data;
using System.Data.Common;

namespace Devolutions.IronSql;

/// <summary>Fills tables from commands, and sends their changes.</summary>
public sealed class SqlDataAdapter : DbDataAdapter, ICloneable
{
    public SqlDataAdapter()
    {
    }

    public SqlDataAdapter(SqlCommand? selectCommand) => SelectCommand = selectCommand;

    public SqlDataAdapter(string? selectCommandText, SqlConnection? selectConnection) =>
        SelectCommand = new SqlCommand(selectCommandText, selectConnection);

    public SqlDataAdapter(string? selectCommandText, string? selectConnectionString)
        : this(selectCommandText, new SqlConnection(selectConnectionString))
    {
    }

    private SqlDataAdapter(SqlDataAdapter other)
        : base(other)
    {
    }

    public event EventHandler<RowUpdatingEventArgs>? RowUpdating;

    public event EventHandler<RowUpdatedEventArgs>? RowUpdated;

    public new SqlCommand? SelectCommand
    {
        get => (SqlCommand?)base.SelectCommand;
        set => base.SelectCommand = value;
    }

    public new SqlCommand? InsertCommand
    {
        get => (SqlCommand?)base.InsertCommand;
        set => base.InsertCommand = value;
    }

    public new SqlCommand? UpdateCommand
    {
        get => (SqlCommand?)base.UpdateCommand;
        set => base.UpdateCommand = value;
    }

    public new SqlCommand? DeleteCommand
    {
        get => (SqlCommand?)base.DeleteCommand;
        set => base.DeleteCommand = value;
    }

    object ICloneable.Clone() => new SqlDataAdapter(this);

    protected override void OnRowUpdating(RowUpdatingEventArgs value) => RowUpdating?.Invoke(this, value);

    protected override void OnRowUpdated(RowUpdatedEventArgs value) => RowUpdated?.Invoke(this, value);
}
