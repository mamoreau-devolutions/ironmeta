using System.Collections;
using System.Collections.ObjectModel;
using System.Data;
using System.Data.Common;
using System.Data.SqlTypes;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Xml;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// The rows of a command, as they come. A row is in memory as a whole, so <see cref="CommandBehavior.SequentialAccess"/> is
/// accepted and changes nothing.
/// </summary>
[SuppressMessage("Naming", "CA1710", Justification = "The name of SqlClient.")]
public sealed class SqlDataReader : DbDataReader, IDbColumnSchemaGenerator
{
    /// <summary>The command of a SELECT in DONE tokens: its count is that of the rows read.</summary>
    private const ushort SelectCommand = 0xC1;

    private readonly SqlCommand _command;
    private readonly SqlConnection _connection;
    private readonly CommandBehavior _behavior;
    private Client? _client;
    private IReadOnlyList<ColumnMetadata>? _columns;
    private QueryItem.Origins? _origins;
    private SqlRow? _row;

    /// <summary>The first row, read ahead for <see cref="HasRows"/>.</summary>
    private SqlRow? _ahead;

    /// <summary>What reading ahead found, for the <see cref="Read()"/> it belongs to, or the next result without one.</summary>
    private SqlException? _error;
    private bool _resultEnded = true;
    private bool _hasRead;
    private bool _hasOptions;
    private bool _closed;

    /// <summary>The last asynchronous read, which may still be in progress.</summary>
    private Task? _reading;
    private int _recordsAffected = -1;

    internal SqlDataReader(SqlCommand command, SqlConnection connection, CommandBehavior behavior)
    {
        _command = command;
        _connection = connection;
        _behavior = behavior;
    }

    public override int FieldCount => _closed ? throw Closed() : _columns?.Count ?? 0;

    /// <summary>Without the columns that the server adds to tell rows apart (<see cref="CommandBehavior.KeyInfo"/>).</summary>
    public override int VisibleFieldCount => FieldCount - (_origins?.Columns.Count(IsHidden) ?? 0);

    public override bool HasRows => _closed ? throw Closed() : _ahead is not null || _hasRead;

    public override bool IsClosed => _closed;

    public override int RecordsAffected => _recordsAffected;

    public override int Depth => 0;

    public override object this[int ordinal] => GetValue(ordinal);

    public override object this[string name] => GetValue(GetOrdinal(name));

    public override bool Read() => Read(async: false, default).GetAwaiter().GetResult();

    public override Task<bool> ReadAsync(CancellationToken cancellationToken) =>
        IsGivenUp(cancellationToken)
            ? Task.FromCanceled<bool>(cancellationToken)
            : Watched(Read(async: true, cancellationToken).AsTask());

    public override bool NextResult() => NextResult(async: false, default).GetAwaiter().GetResult();

    public override Task<bool> NextResultAsync(CancellationToken cancellationToken) =>
        IsGivenUp(cancellationToken)
            ? Task.FromCanceled<bool>(cancellationToken)
            : Watched(NextResult(async: true, cancellationToken).AsTask());

    /// <summary>
    /// Reads the rest of the results, for the statements behind them to run and the output parameters to get their values.
    /// Cancel the command first to stop it instead.
    /// </summary>
    public override void Close() => Close(async: false).GetAwaiter().GetResult();

    public override Task CloseAsync() => Close(async: true).AsTask();

    public override async ValueTask DisposeAsync() => await Close(async: true).ConfigureAwait(false);

    public override string GetName(int ordinal) => Column(ordinal).Name;

    public override int GetOrdinal(string name)
    {
        var ordinal = SqlRow.FindColumn(_columns ?? throw NoData(), name);
        return ordinal >= 0 ? ordinal : throw new IndexOutOfRangeException(name);
    }

    public override string GetDataTypeName(int ordinal) => ClrTypes.TypeName(Column(ordinal));

    [return: DynamicallyAccessedMembers(
        DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.PublicProperties)]
    [UnconditionalSuppressMessage("Trimming", "IL2073", Justification = "Types of the runtime that nobody trims.")]
    public override Type GetFieldType(int ordinal) => ClrTypes.FieldType(ClrTypes.ToSqlDbType(Column(ordinal)));

    public override object GetValue(int ordinal) => ClrTypes.ToObject(Value(ordinal));

    public override int GetValues(object[] values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var count = Math.Min(values.Length, FieldCount);
        for (var i = 0; i < count; i++)
        {
            values[i] = GetValue(i);
        }

        return count;
    }

    public override bool IsDBNull(int ordinal) => Value(ordinal).IsNull;

    public override bool GetBoolean(int ordinal) => NotNull(ordinal).AsBit();

    public override byte GetByte(int ordinal) => NotNull(ordinal).AsTinyInt();

    public override short GetInt16(int ordinal) => NotNull(ordinal).AsSmallInt();

    public override int GetInt32(int ordinal) => NotNull(ordinal).AsInt();

    public override long GetInt64(int ordinal) => NotNull(ordinal).AsBigInt();

    public override float GetFloat(int ordinal) => NotNull(ordinal).AsReal();

    public override double GetDouble(int ordinal) => NotNull(ordinal).AsFloat();

    public override decimal GetDecimal(int ordinal) => Get<decimal>(ordinal);

    public override Guid GetGuid(int ordinal) => NotNull(ordinal).AsGuid();

    /// <summary>
    /// The text of a column; that of a <c>geometry</c>, <c>geography</c> or <c>hierarchyid</c> is what its <c>ToString()</c>
    /// gives on the server.
    /// </summary>
    public override string GetString(int ordinal) => Text(ordinal, NotNull(ordinal));

    public override DateTime GetDateTime(int ordinal) => Get<DateTime>(ordinal);

    public DateTimeOffset GetDateTimeOffset(int ordinal) => Get<DateTimeOffset>(ordinal);

    public TimeSpan GetTimeSpan(int ordinal) => Get<TimeSpan>(ordinal);

    public override char GetChar(int ordinal) => throw new NotSupportedException("SQL Server has no type of one character");

    public override long GetBytes(int ordinal, long dataOffset, byte[]? buffer, int bufferOffset, int length)
    {
        var data = NotNull(ordinal).AsBinary();
        return Copy<byte>(data, dataOffset, buffer, bufferOffset, length);
    }

    public override long GetChars(int ordinal, long dataOffset, char[]? buffer, int bufferOffset, int length) =>
        Copy(NotNull(ordinal).AsString(), dataOffset, buffer, bufferOffset, length);

    /// <summary>The bytes of a value; none for NULL.</summary>
    public override Stream GetStream(int ordinal) =>
        new MemoryStream(Value(ordinal) is { IsNull: false } value ? value.Unwrapped.AsBinary() : [], writable: false);

    /// <summary>The text of a value; none for NULL.</summary>
    public override TextReader GetTextReader(int ordinal) =>
        new StringReader(Value(ordinal) is { IsNull: false } value ? Text(ordinal, value.Unwrapped) : "");

    public XmlReader GetXmlReader(int ordinal) => XmlReader.Create(
        GetTextReader(ordinal),
        new XmlReaderSettings { ConformanceLevel = ConformanceLevel.Fragment, DtdProcessing = DtdProcessing.Prohibit });

    /// <summary>
    /// Reads a value as the type of <see cref="GetValue"/>, or as another that holds it: <see cref="DateOnly"/>,
    /// <see cref="TimeOnly"/>, <see cref="Stream"/>, <see cref="TextReader"/>, <see cref="XmlReader"/> and those of
    /// <c>Devolutions.IronSql.Pdu</c>. Numbers are not converted, and NULL is no value of any type.
    /// </summary>
    /// <exception cref="SqlNullValueException">The value is NULL.</exception>
    public override T GetFieldValue<T>(int ordinal)
    {
        if (typeof(T) == typeof(object))
        {
            return (T)GetValue(ordinal);
        }

        if (typeof(T) == typeof(Stream))
        {
            return (T)(object)GetStream(ordinal);
        }

        if (typeof(T) == typeof(TextReader))
        {
            return (T)(object)GetTextReader(ordinal);
        }

        if (typeof(T) == typeof(XmlReader))
        {
            return (T)(object)GetXmlReader(ordinal);
        }

        var value = NotNull(ordinal);
        if (typeof(T) == typeof(string) && value.Kind == SqlValueKind.Udt)
        {
            return (T)(object)Text(ordinal, value);
        }

        if (ClrTypes.ToObject(value) is T result)
        {
            return result;
        }

        var type = Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T);
        return type.IsPrimitive || type == typeof(decimal) ? throw InvalidCast<T>(ordinal) : SqlConvert.To<T>(value);
    }

    public override object GetProviderSpecificValue(int ordinal) =>
        ClrTypes.ToSqlType(Value(ordinal), ClrTypes.ToSqlDbType(Column(ordinal)));

    [UnconditionalSuppressMessage("Trimming", "IL2073", Justification = "Types of the runtime that nobody trims.")]
    [return: DynamicallyAccessedMembers(
        DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.PublicProperties)]
    public override Type GetProviderSpecificFieldType(int ordinal) =>
        ClrTypes.SqlType(ClrTypes.ToSqlDbType(Column(ordinal)));

    public override int GetProviderSpecificValues(object[] values)
    {
        ArgumentNullException.ThrowIfNull(values);
        var count = Math.Min(values.Length, FieldCount);
        for (var i = 0; i < count; i++)
        {
            values[i] = GetProviderSpecificValue(i);
        }

        return count;
    }

    public override IEnumerator GetEnumerator() =>
        new DbEnumerator(this, (_behavior & CommandBehavior.CloseConnection) != 0);

    public ReadOnlyCollection<DbColumn> GetColumnSchema() =>
        (_columns ?? throw NoData()).Select((_, i) => (DbColumn)new SqlColumn(this, i)).ToList().AsReadOnly();

    /// <summary>Describes the columns; null when there is no result set.</summary>
    public override DataTable? GetSchemaTable()
    {
        if (_closed)
        {
            throw Closed();
        }

        if (_columns is null)
        {
            return null;
        }

        var table = new DataTable("SchemaTable") { Locale = CultureInfo.InvariantCulture };
        (string Name, Type Type, Func<DbColumn, object?> Value)[] properties =
        [
            (SchemaTableColumn.ColumnName, typeof(string), column => column.ColumnName),
            (SchemaTableColumn.ColumnOrdinal, typeof(int), column => column.ColumnOrdinal),
            (SchemaTableColumn.ColumnSize, typeof(int), column => column.ColumnSize),
            (SchemaTableColumn.NumericPrecision, typeof(short), column => (short)(column.NumericPrecision ?? 255)),
            (SchemaTableColumn.NumericScale, typeof(short), column => (short)(column.NumericScale ?? 255)),
            (SchemaTableColumn.IsUnique, typeof(bool), column => column.IsUnique),
            (SchemaTableColumn.IsKey, typeof(bool), column => column.IsKey),
            (SchemaTableOptionalColumn.BaseServerName, typeof(string), column => column.BaseServerName),
            (SchemaTableOptionalColumn.BaseCatalogName, typeof(string), column => column.BaseCatalogName),
            (SchemaTableColumn.BaseColumnName, typeof(string), column => column.BaseColumnName),
            (SchemaTableColumn.BaseSchemaName, typeof(string), column => column.BaseSchemaName),
            (SchemaTableColumn.BaseTableName, typeof(string), column => column.BaseTableName),
            (SchemaTableColumn.DataType, typeof(Type), column => column.DataType),
            (SchemaTableColumn.AllowDBNull, typeof(bool), column => column.AllowDBNull),
            (SchemaTableColumn.ProviderType, typeof(int), column => (int)((SqlColumn)column).SqlDbType),
            (SchemaTableColumn.IsAliased, typeof(bool), column => column.IsAliased),
            (SchemaTableColumn.IsExpression, typeof(bool), column => column.IsExpression),
            ("IsIdentity", typeof(bool), column => column.IsIdentity),
            (SchemaTableOptionalColumn.IsAutoIncrement, typeof(bool), column => column.IsAutoIncrement),
            (SchemaTableOptionalColumn.IsRowVersion, typeof(bool), column => ((SqlColumn)column).IsRowVersion),
            (SchemaTableOptionalColumn.IsHidden, typeof(bool), column => column.IsHidden),
            (SchemaTableColumn.IsLong, typeof(bool), column => column.IsLong),
            (SchemaTableOptionalColumn.IsReadOnly, typeof(bool), column => column.IsReadOnly),
            (SchemaTableOptionalColumn.ProviderSpecificDataType, typeof(Type), column => ((SqlColumn)column).SqlType),
            ("DataTypeName", typeof(string), column => column.DataTypeName),
            ("XmlSchemaCollectionDatabase", typeof(string), column => ((SqlColumn)column).XmlSchema?.DatabaseName),
            ("XmlSchemaCollectionOwningSchema", typeof(string), column => ((SqlColumn)column).XmlSchema?.OwningSchema),
            ("XmlSchemaCollectionName", typeof(string), column => ((SqlColumn)column).XmlSchema?.Collection),
            ("UdtAssemblyQualifiedName", typeof(string), column => column.UdtAssemblyQualifiedName),
            (SchemaTableColumn.NonVersionedProviderType, typeof(int), column => (int)((SqlColumn)column).SqlDbType),
            ("IsColumnSet", typeof(bool), column => ((SqlColumn)column).IsColumnSet),
        ];
        foreach (var (name, type, _) in properties)
        {
            table.Columns.Add(new DataColumn(name, type));
        }

        foreach (var column in GetColumnSchema())
        {
            table.Rows.Add([.. properties.Select(property => property.Value(column) ?? DBNull.Value)]);
        }

        return table;
    }

    internal void Attach(Client client) => _client = client;

    /// <summary>The connection closes: there is nothing left to read.</summary>
    internal void Detach()
    {
        _closed = true;
        _command.Finished(_client);
        _client = null;
        _row = null;
    }

    /// <summary>
    /// Stops the read that the caller left in progress, which fails, and waits for its end: only one may use the session. An
    /// event handler may close the reader too, inside a read that waits for nothing then.
    /// </summary>
    internal async ValueTask EndReading(bool async)
    {
        if (_reading is not { IsCompleted: false } reading || _client is not { IsBusy: true } client)
        {
            return;
        }

        client.Cancel();
        if (async)
        {
            await reading.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
        }
        else
        {
            ((IAsyncResult)reading).AsyncWaitHandle.WaitOne();
        }
    }

    /// <summary>
    /// Turns the behaviors that are settings of the session on or off: only the metadata, and where columns come from.
    /// </summary>
    internal async ValueTask SetOptions(bool async, bool on, CancellationToken cancellationToken)
    {
        var state = on ? "ON" : "OFF";
        var options = "";
        if ((_behavior & CommandBehavior.KeyInfo) != 0)
        {
            options += $"SET NO_BROWSETABLE {state};";
        }

        if ((_behavior & CommandBehavior.SchemaOnly) != 0)
        {
            options += $"SET FMTONLY {state};";
        }

        if (options.Length != 0 && (on || _hasOptions))
        {
            _hasOptions = on;
            await _client!.SendBatch(async, options, cancellationToken).ConfigureAwait(false);
            await _client.Complete(async, cancellationToken).ConfigureAwait(false);
        }
    }

    internal async ValueTask ReadFirstResult(bool async, CancellationToken cancellationToken)
    {
        try
        {
            await MoveToResult(async, cancellationToken).ConfigureAwait(false);
        }
        catch (SqlException e) when (_client is { HasPendingResponse: true })
        {
            // Nobody gets the reader: the rest is read for what else went wrong.
            await Complete(async, cancellationToken, e).ConfigureAwait(false);
        }
        catch
        {
            await Close(async).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Reads the rest, closes the reader, and throws the errors of all the statements together.</summary>
    internal async ValueTask Complete(bool async, CancellationToken cancellationToken, SqlException? error = null)
    {
        List<SqlError> errors = [.. (IEnumerable<SqlError>?)error?.Errors ?? []];
        var errorsLength = 0L;
        while (true)
        {
            try
            {
                while (await Next(async, cancellationToken).ConfigureAwait(false) is not null)
                {
                }

                break;
            }
            catch (SqlException e)
            {
                error ??= e;
                if (errorsLength < Client.MaxErrorsLength)
                {
                    errors.AddRange(e.Errors);
                    errorsLength += e.Errors.Sum(static one => (long)one.Message.Length + Client.MessageOverhead);
                }

                if (_client is not { HasPendingResponse: true, IsBroken: false })
                {
                    // Lost, or interrupted: nothing more comes.
                    break;
                }
            }
            catch
            {
                await Close(async).ConfigureAwait(false);
                throw;
            }
        }

        await Close(async).ConfigureAwait(false);
        if (error is not null)
        {
            throw errors.Count == error.Errors.Count
                ? error
                : new SqlException(errors, error.InnerException, error.IsConnectionError);
        }
    }

    internal async ValueTask<bool> Read(bool async, CancellationToken cancellationToken)
    {
        if (_closed)
        {
            throw Closed();
        }

        _row = null;
        if (_error is { } error)
        {
            _error = null;
            throw error;
        }

        if (_hasRead && (_behavior & CommandBehavior.SingleRow) != 0)
        {
            return false;
        }

        if (_ahead is not null)
        {
            _row = _ahead;
            _ahead = null;
        }
        else if (!_resultEnded)
        {
            _resultEnded = true;
            if (await Next(async, cancellationToken).ConfigureAwait(false) is QueryItem.Row row)
            {
                _row = row.Value;
                _resultEnded = false;
            }
        }

        _hasRead |= _row is not null;
        return _row is not null;
    }

    internal async ValueTask Close(bool async)
    {
        if (_closed)
        {
            return;
        }

        await EndReading(async).ConfigureAwait(false);
        var client = _client;
        while (client is { HasPendingResponse: true, IsBroken: false })
        {
            try
            {
                while (await Next(async, default).ConfigureAwait(false) is not null)
                {
                }
            }
            catch (Exception e) when (e is SqlException or ColumnEncryptionException)
            {
                // Results that nobody wants to see have errors that nobody wants to see.
            }
            catch (InvalidOperationException)
            {
                // Another thread reads.
                client.Abort();
            }
        }

        if (client is { IsBroken: false })
        {
            try
            {
                await SetOptions(async, on: false, default).ConfigureAwait(false);
            }
            catch (SqlException)
            {
                // The next command finds out.
            }
        }

        Detach();
        if (client is not null)
        {
            _connection.Release(client);
        }

        if ((_behavior & CommandBehavior.CloseConnection) != 0)
        {
            if (async)
            {
                await _connection.CloseAsync().ConfigureAwait(false);
            }
            else
            {
                _connection.Close();
            }
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Close();
        }

        base.Dispose(disposing);
    }

    private Task<bool> Watched(Task<bool> reading)
    {
        _reading = reading;
        return reading;
    }

    private static bool IsHidden(ColumnOrigin origin) => (origin.Status & SqlColumn.HiddenStatus) != 0;

    private static InvalidOperationException Closed([CallerMemberName] string caller = "") =>
        new($"Invalid attempt to call {caller} when reader is closed.");

    private static InvalidOperationException NoData() => new("Invalid attempt to read when no data is present.");

    private static long Copy<T>(ReadOnlySpan<T> data, long offset, T[]? buffer, int bufferOffset, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        if (buffer is null)
        {
            return data.Length;
        }

        if (offset >= data.Length)
        {
            return 0;
        }

        var part = data[(int)offset..];
        part = part[..Math.Min(length, part.Length)];
        part.CopyTo(buffer.AsSpan(bufferOffset));
        return part.Length;
    }

    /// <summary>
    /// Whether the caller gave up between two rows, which are in memory more often than not. The command stops as when it
    /// happens while waiting for one, so that closing the reader does not read the rest.
    /// </summary>
    private bool IsGivenUp(CancellationToken cancellationToken)
    {
        if (_closed || !cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        _client?.Cancel();
        return true;
    }

    private async ValueTask<bool> NextResult(bool async, CancellationToken cancellationToken)
    {
        if (_closed)
        {
            throw Closed();
        }

        if ((_behavior & (CommandBehavior.SingleResult | CommandBehavior.SingleRow)) == 0)
        {
            return await MoveToResult(async, cancellationToken).ConfigureAwait(false);
        }

        while (await MoveToResult(async, cancellationToken).ConfigureAwait(false))
        {
        }

        return false;
    }

    /// <summary>Goes to the next result set, and reads its first row ahead.</summary>
    private async ValueTask<bool> MoveToResult(bool async, CancellationToken cancellationToken)
    {
        _columns = null;
        _origins = null;
        _row = _ahead = null;
        if (_error is { } error)
        {
            // Nobody read the rows it came instead of. The next call goes on from here.
            _error = null;
            _resultEnded = true;
            throw error;
        }

        _hasRead = false;
        _resultEnded = true;
        while (await Next(async, cancellationToken).ConfigureAwait(false) is { } item)
        {
            if (item is not QueryItem.ResultSet result)
            {
                continue;
            }

            _columns = result.Columns;
            try
            {
                await ReadAhead(async, cancellationToken).ConfigureAwait(false);
            }
            catch (SqlException e)
            {
                _error = e;
            }

            return true;
        }

        return false;
    }

    private async ValueTask ReadAhead(bool async, CancellationToken cancellationToken)
    {
        var item = await Next(async, cancellationToken).ConfigureAwait(false);
        if (item is QueryItem.Origins origins)
        {
            _origins = origins;
            item = await Next(async, cancellationToken).ConfigureAwait(false);
        }

        if (item is QueryItem.Row row)
        {
            _ahead = row.Value;
            _resultEnded = false;
        }
    }

    /// <summary>The next result set, row, origin of columns or end of a statement; the rest goes where it belongs.</summary>
    private async ValueTask<QueryItem?> Next(bool async, CancellationToken cancellationToken)
    {
        while (true)
        {
            var item = _client is { } client ? await client.Next(async, cancellationToken).ConfigureAwait(false) : null;
            switch (item)
            {
                case QueryItem.Message message:
                    _connection.OnMessage(message.Value);
                    break;
                case QueryItem.ReturnStatus or QueryItem.ReturnValue:
                    _command.SetOutput(item);
                    break;
                case QueryItem.Done { Kind: not DoneKind.Procedure, Command: not SelectCommand, RowsAffected: { } rows }:
                    _recordsAffected = (int)Math.Min(int.MaxValue, (ulong)Math.Max(0, _recordsAffected) + rows);
                    return item;
                default:
                    return item;
            }
        }
    }

    private ColumnMetadata Column(int ordinal)
    {
        if (_closed)
        {
            throw Closed();
        }

        var columns = _columns ?? throw NoData();
        return (uint)ordinal < (uint)columns.Count
            ? columns[ordinal]
            : throw new IndexOutOfRangeException("Index was outside the bounds of the array.");
    }

    private SqlValue Value(int ordinal)
    {
        _ = Column(ordinal);
        return (_row ?? throw NoData())[ordinal];
    }

    private SqlValue NotNull(int ordinal)
    {
        var value = Value(ordinal).Unwrapped;
        return value.IsNull ? throw new SqlNullValueException() : value;
    }

    private string Text(int ordinal, SqlValue value) =>
        value.Kind == SqlValueKind.Udt && Column(ordinal).Type.Udt is { } udt && ClrText.Read(udt.TypeName, value.AsBinary()) is { } text
            ? text
            : value.AsString();

    private T Get<T>(int ordinal) => ClrTypes.ToObject(NotNull(ordinal)) is T value ? value : throw InvalidCast<T>(ordinal);

    private InvalidCastException InvalidCast<T>(int ordinal) =>
        new($"Unable to cast a value of type '{GetDataTypeName(ordinal)}' to type '{typeof(T)}'.");

    /// <summary>What the server tells about a column.</summary>
    private sealed class SqlColumn : DbColumn
    {
        /// <summary>The status of a column in COLINFO ([MS-TDS] 2.2.7.3).</summary>
        public const byte HiddenStatus = 0x10;
        private const byte ExpressionStatus = 0x04;
        private const byte KeyStatus = 0x08;

        public SqlColumn(SqlDataReader reader, int ordinal)
        {
            var column = reader._columns![ordinal];
            var type = column.Type;
            var origin = reader._origins?.Columns.FirstOrDefault(origin => origin.Column == ordinal + 1);
            var table = origin is { Table: > 0 } && origin.Table <= reader._origins!.Tables.Count
                ? reader._origins.Tables[origin.Table - 1]
                : [];
            string? Part(int fromEnd) => table.Length >= fromEnd && table[^fromEnd].Length != 0 ? table[^fromEnd] : null;

            SqlDbType = ClrTypes.ToSqlDbType(column);
            IsRowVersion = ClrTypes.IsRowVersion(column);
            ColumnName = column.Name;
            ColumnOrdinal = ordinal;
            DataType = reader.GetFieldType(ordinal);
            DataTypeName = ClrTypes.TypeName(column);
            ColumnSize = Size(type, SqlDbType);
            (NumericPrecision, NumericScale) = Precision(type, SqlDbType);
            AllowDBNull = (column.Flags & (ColumnFlags.Nullable | ColumnFlags.NullableUnknown)) != 0;
            IsIdentity = IsAutoIncrement = (column.Flags & ColumnFlags.Identity) != 0;
            IsReadOnly = (column.Flags & (ColumnFlags.UpdateableReadWrite | ColumnFlags.UpdateableUnknown)) == 0;
            IsLong = type.IsPlp || type.Type.IsTextPointerType();
            IsUnique = IsRowVersion;
            IsColumnSet = (column.Flags & ColumnFlags.SparseColumnSet) != 0;
            UdtAssemblyQualifiedName = type.Udt?.AssemblyQualifiedName;
            XmlSchema = type.XmlSchema;
            SqlType = reader.GetProviderSpecificFieldType(ordinal);
            if (reader._origins is not null)
            {
                var status = origin?.Status ?? 0;
                IsKey = (status & KeyStatus) != 0;
                IsHidden = (status & HiddenStatus) != 0;
                IsExpression = (status & ExpressionStatus) != 0;
                BaseColumnName = origin?.BaseName ?? column.Name;
                IsAliased = BaseColumnName != column.Name;
                BaseTableName = Part(1);
                BaseSchemaName = Part(2);
                BaseCatalogName = Part(3);
                BaseServerName = Part(4);
            }
            else
            {
                BaseColumnName = column.Name;
            }
        }

        public SqlDbType SqlDbType { get; }

        public bool IsRowVersion { get; }

        public bool IsColumnSet { get; }

        public XmlSchema? XmlSchema { get; }

        public Type SqlType { get; }

        private static int Size(TypeInfo type, SqlDbType sql) => type.Length.Kind switch
        {
            LengthKind.Plp => int.MaxValue,
            LengthKind.Scaled => sql switch
            {
                SqlDbType.Date => 3,
                SqlDbType.Time => TimeSize(type.Scale),
                SqlDbType.DateTimeOffset => TimeSize(type.Scale) + 5,
                _ => TimeSize(type.Scale) + 3,
            },
            _ when sql is SqlDbType.NChar or SqlDbType.NVarChar or SqlDbType.NText => (int)Math.Min(int.MaxValue, type.Length.Value / 2),
            _ => (int)Math.Min(int.MaxValue, type.Length.Value),
        };

        private static int TimeSize(byte scale) => scale <= 2 ? 3 : scale <= 4 ? 4 : 5;

        private static (int? Precision, int? Scale) Precision(TypeInfo type, SqlDbType sql) => sql switch
        {
            SqlDbType.Decimal => (type.Precision, type.Scale),
            SqlDbType.BigInt => (19, null),
            SqlDbType.Int => (10, null),
            SqlDbType.SmallInt => (5, null),
            SqlDbType.TinyInt => (3, null),
            SqlDbType.Float => (15, null),
            SqlDbType.Real => (7, null),
            SqlDbType.Money => (19, null),
            SqlDbType.SmallMoney => (10, null),
            SqlDbType.DateTime => (23, 3),
            SqlDbType.SmallDateTime => (16, 0),
            SqlDbType.Time or SqlDbType.DateTime2 or SqlDbType.DateTimeOffset => (null, type.Scale),
            _ => (null, null),
        };
    }
}
