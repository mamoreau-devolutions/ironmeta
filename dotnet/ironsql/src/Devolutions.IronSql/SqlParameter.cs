using System.Collections;
using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>A parameter of a command.</summary>
public sealed class SqlParameter : DbParameter, ICloneable
{
    private SqlDbType? _type;
    private string _name = "";
    private string _sourceColumn = "";
    private int _size;

    public SqlParameter()
    {
    }

    public SqlParameter(string? parameterName, object? value)
    {
        ParameterName = parameterName;
        Value = value;
    }

    public SqlParameter(string? parameterName, SqlDbType dbType)
    {
        ParameterName = parameterName;
        SqlDbType = dbType;
    }

    public SqlParameter(string? parameterName, SqlDbType dbType, int size)
        : this(parameterName, dbType) => Size = size;

    public SqlParameter(string? parameterName, SqlDbType dbType, int size, string? sourceColumn)
        : this(parameterName, dbType, size) => SourceColumn = sourceColumn;

    public override DbType DbType
    {
        get => ClrTypes.ToDbType(SqlDbType);
        set => _type = ClrTypes.FromDbType(value);
    }

    /// <summary>The type; without one, that of the value.</summary>
    public SqlDbType SqlDbType
    {
        get => _type ?? ClrTypes.FromValue(Value);
        set => _type = value;
    }

    public override ParameterDirection Direction { get; set; } = ParameterDirection.Input;

    public override bool IsNullable { get; set; }

    [AllowNull]
    public override string ParameterName
    {
        get => _name;
        set => _name = value ?? "";
    }

    /// <summary>
    /// In characters or bytes; longer values are cut. -1 for <c>max</c>. Without one, it is that of the value.
    /// </summary>
    public override int Size
    {
        get => _size != 0
            ? _size
            : Value switch
            {
                string text => text.Length,
                char[] text => text.Length,
                byte[] bytes => bytes.Length,
                char or byte => 1,
                _ => 0,
            };
        set => _size = value >= -1 ? value : throw new ArgumentException($"Invalid value '{value}' for size.", nameof(value));
    }

    public override byte Precision { get; set; }

    public override byte Scale { get; set; }

    [AllowNull]
    public override string SourceColumn
    {
        get => _sourceColumn;
        set => _sourceColumn = value ?? "";
    }

    public override bool SourceColumnNullMapping { get; set; }

    public override DataRowVersion SourceVersion { get; set; } = DataRowVersion.Current;

    /// <summary>
    /// The value. <see cref="DBNull"/> is NULL, and null asks for the default value of the parameter of a procedure.
    /// </summary>
    public override object? Value { get; set; }

    /// <summary>The type of a table (<see cref="SqlDbType.Structured"/>), <c>schema.name</c>.</summary>
    public string TypeName { get; set; } = "";

    /// <summary>Whether a command has the parameter: another cannot, or a change for one would be a change for both.</summary>
    internal bool IsUsed { get; set; }

    internal string NameWithAt => _name.StartsWith('@') || _name.Length == 0 ? _name : "@" + _name;

    public override void ResetDbType() => _type = null;

    public void ResetSqlDbType() => _type = null;

    public object Clone() => new SqlParameter
    {
        _type = _type,
        _name = _name,
        _sourceColumn = _sourceColumn,
        _size = _size,
        Direction = Direction,
        IsNullable = IsNullable,
        Precision = Precision,
        Scale = Scale,
        SourceColumnNullMapping = SourceColumnNullMapping,
        SourceVersion = SourceVersion,
        Value = Value,
        TypeName = TypeName,
    };

    public override string ToString() => ParameterName;

    /// <summary>What to send.</summary>
    /// <param name="collation">That of the server, for <c>varchar</c> values.</param>
    internal RpcParam ToRpc(Collation collation)
    {
        var type = SqlDbType;
        var status = Direction is ParameterDirection.Output or ParameterDirection.InputOutput
            ? ParamStatus.ByRef
            : ParamStatus.None;
        if (type == SqlDbType.Structured)
        {
            // Without a value it is an empty table, which only a default can be.
            return new RpcParam(
                NameWithAt,
                new ParamValue.Table(TableParameters.Create(this)),
                Value is null ? ParamStatus.Default : ParamStatus.None);
        }

        // The value of an output parameter is not looked at, and may be anything.
        var value = Direction == ParameterDirection.Output
            ? SqlValue.Null
            : ClrTypes.Truncate(ClrTypes.ToSqlValue(Value, type), _size);
        if (Value is null && Direction == ParameterDirection.Input)
        {
            status |= ParamStatus.Default;
        }

        var info = ClrTypes.ToTypeInfo(type, _size, Precision, Scale, value, collation);
        value = ClrTypes.Fit(value, info);
        return new RpcParam(
            NameWithAt,
            new ParamValue.Scalar(type == SqlDbType.Variant && !value.IsNull ? SqlValue.Variant(value) : value, info),
            status);
    }
}

/// <summary>The parameters of a command.</summary>
public sealed class SqlParameterCollection : DbParameterCollection
{
    private readonly List<SqlParameter> _parameters = [];

    internal SqlParameterCollection()
    {
    }

    public override int Count => _parameters.Count;

    public override object SyncRoot => _parameters;

    public override bool IsFixedSize => false;

    public override bool IsReadOnly => false;

    public override bool IsSynchronized => false;

    public new SqlParameter this[int index]
    {
        get => _parameters[Checked(index)];
        set => Replace(Checked(index), value);
    }

    public new SqlParameter this[string parameterName]
    {
        get => _parameters[Find(parameterName)];
        set => Replace(Find(parameterName), value);
    }

    public SqlParameter Add(SqlParameter value)
    {
        Insert(Count, value);
        return value;
    }

    public override int Add(object value)
    {
        Add(Cast(value));
        return Count - 1;
    }

    public SqlParameter Add(string? parameterName, SqlDbType sqlDbType) => Add(new SqlParameter(parameterName, sqlDbType));

    public SqlParameter Add(string? parameterName, SqlDbType sqlDbType, int size) =>
        Add(new SqlParameter(parameterName, sqlDbType, size));

    public SqlParameter Add(string? parameterName, SqlDbType sqlDbType, int size, string? sourceColumn) =>
        Add(new SqlParameter(parameterName, sqlDbType, size, sourceColumn));

    public SqlParameter AddWithValue(string? parameterName, object? value) => Add(new SqlParameter(parameterName, value));

    public void AddRange(SqlParameter[] values)
    {
        ArgumentNullException.ThrowIfNull(values);
        AddRange((Array)values);
    }

    public override void AddRange(Array values)
    {
        ArgumentNullException.ThrowIfNull(values);
        foreach (var value in values)
        {
            Add(value!);
        }
    }

    public override void Clear()
    {
        _parameters.ForEach(parameter => parameter.IsUsed = false);
        _parameters.Clear();
    }

    public override bool Contains(object value) => IndexOf(value) >= 0;

    public override bool Contains(string value) => IndexOf(value) >= 0;

    public override void CopyTo(Array array, int index) => ((ICollection)_parameters).CopyTo(array, index);

    public override IEnumerator GetEnumerator() => _parameters.GetEnumerator();

    public override int IndexOf(object value) => value is SqlParameter parameter ? _parameters.IndexOf(parameter) : -1;

    public override int IndexOf(string parameterName)
    {
        var index = _parameters.FindIndex(parameter => parameter.ParameterName == parameterName);
        return index >= 0
            ? index
            : _parameters.FindIndex(parameter =>
                parameter.ParameterName.Equals(parameterName, StringComparison.OrdinalIgnoreCase));
    }

    public override void Insert(int index, object value)
    {
        var parameter = Unused(value);
        _parameters.Insert(index, parameter);
        parameter.IsUsed = true;
    }

    public override void Remove(object value) => RemoveAt(IndexOf(Cast(value)) is >= 0 and var index
        ? index
        : throw new ArgumentException("Attempted to remove an SqlParameter that is not contained by this SqlParameterCollection."));

    public override void RemoveAt(int index)
    {
        _parameters[Checked(index)].IsUsed = false;
        _parameters.RemoveAt(index);
    }

    public override void RemoveAt(string parameterName) => RemoveAt(Find(parameterName));

    protected override DbParameter GetParameter(int index) => this[index];

    protected override DbParameter GetParameter(string parameterName) => this[parameterName];

    protected override void SetParameter(int index, DbParameter value) => Replace(Checked(index), value);

    protected override void SetParameter(string parameterName, DbParameter value) =>
        Replace(Find(parameterName), value);

    private static SqlParameter Cast(object? value) => value as SqlParameter ?? throw new InvalidCastException(
        $"The SqlParameterCollection only accepts non-null SqlParameter type objects, not {value?.GetType().Name ?? "null"} objects.");

    private static SqlParameter Unused(object? value) => Cast(value) is { IsUsed: false } parameter
        ? parameter
        : throw new ArgumentException("The SqlParameter is already contained by another SqlParameterCollection.");

    private void Replace(int index, object? value)
    {
        if (!ReferenceEquals(_parameters[index], value))
        {
            var parameter = Unused(value);
            _parameters[index].IsUsed = false;
            _parameters[index] = parameter;
            parameter.IsUsed = true;
        }
    }

    private int Checked(int index) => (uint)index < (uint)Count
        ? index
        : throw new IndexOutOfRangeException($"Invalid index {index} for this SqlParameterCollection with Count={Count}.");

    private int Find(string name) => IndexOf(name) is >= 0 and var index
        ? index
        : throw new IndexOutOfRangeException($"A SqlParameter with ParameterName '{name}' is not contained by this SqlParameterCollection.");
}
