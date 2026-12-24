using System.Data;
using System.Data.Common;
using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>What a server says that is not an error, such as the text of <c>PRINT</c>.</summary>
public sealed class SqlInfoMessageEventArgs : EventArgs
{
    internal SqlInfoMessageEventArgs(ServerMessage message) => Errors = new SqlErrorCollection([new SqlError(message)]);

    public SqlErrorCollection Errors { get; }

    public string Message => Errors[0].Message;

    public string Source => SqlException.ProviderName;

    public override string ToString() => Message;
}

/// <summary>
/// A connection to SQL Server or Azure SQL, pooled by its connection string, that behaves as SqlClient's.
/// </summary>
/// <remarks>
/// One thread at a time may use a connection, except for <see cref="Close"/>, which also gives up an <see cref="Open"/> in
/// progress.
/// </remarks>
public sealed class SqlConnection : DbConnection, ICloneable
{
    private readonly object _gate = new();
    private readonly List<Client> _sessions = [];

    /// <summary>Who uses each session: a reader, or a bulk copy, which is null.</summary>
    private readonly Dictionary<Client, SqlDataReader?> _readers = [];
    private string _connectionString = "";
    private SqlConfig _config = new();
    private bool _enlist = true;
    private bool _hidePassword;
    private string? _accessToken;
    private ClientOptions _options = new();
    private PooledClient? _pooled;
    private CancellationTokenSource? _opening;
    private SqlTransaction? _transaction;

    public SqlConnection()
    {
    }

    public SqlConnection(string? connectionString) => ConnectionString = connectionString;

    private SqlConnection(SqlConnection other)
    {
        _connectionString = other._connectionString;
        _config = other._config;
        _enlist = other._enlist;
        _hidePassword = other._hidePassword;
        _accessToken = other._accessToken;
        _options = other._options;
    }

    public event EventHandler<SqlInfoMessageEventArgs>? InfoMessage;

    /// <summary>
    /// The settings. Once the connection was opened, secrets are left out (the password, an access token, and the address of the
    /// KDC proxy, which may hold a token), unless <c>Persist Security Info</c> is set.
    /// </summary>
    [AllowNull]
    public override string ConnectionString
    {
        get
        {
            if (!_hidePassword || _config.PersistSecurityInfo)
            {
                return _connectionString;
            }

            var builder = new SqlConnectionStringBuilder(_connectionString);
            builder.Remove(Keywords.Password);
            builder.Remove(Keywords.AccessToken);
            builder.Remove(Keywords.KdcProxy);
            return builder.ConnectionString;
        }

        set
        {
            ThrowIfOpen();
            value ??= "";
            _config = SqlConfig.FromConnectionString(value);
            _enlist = new SqlConnectionStringBuilder(value).Enlist;
            _connectionString = value;
            _hidePassword = false;
        }
    }

    /// <summary>A token to log in with, got from Microsoft Entra ID for Azure SQL, instead of credentials.</summary>
    public string? AccessToken
    {
        get => _hidePassword && !_config.PersistSecurityInfo ? null : _accessToken;
        set
        {
            ThrowIfOpen();
            _accessToken = value;
        }
    }

    /// <summary>
    /// How to reach the server, check its certificate and get tokens. Connections share a pool only if they have equal
    /// options: use the same callbacks for all of them, not a new lambda for each.
    /// </summary>
    public ClientOptions Options
    {
        get => _options;
        set
        {
            ArgumentNullException.ThrowIfNull(value);
            ThrowIfOpen();
            _options = value;
        }
    }

    /// <summary>The same as <see cref="ClientOptions.SspiContextProvider"/> in <see cref="Options"/>, under SqlClient's name.</summary>
    public SspiContextProvider? SspiContextProvider
    {
        get => _options.SspiContextProvider;
        set => Options = _options with { SspiContextProvider = value };
    }

    public override string Database => CurrentClient?.Database ?? _config.Database ?? "";

    public override string DataSource
    {
        get
        {
            var builder = new SqlConnectionStringBuilder(_connectionString);
            return builder.DataSource;
        }
    }

    public override int ConnectionTimeout => (int)_config.ConnectTimeout.TotalSeconds;

    public int CommandTimeout => (int)_config.CommandTimeout.TotalSeconds;

    public int PacketSize => CurrentClient?.Info.PacketSize ?? _config.PacketSize;

    public string WorkstationId => _config.WorkstationId;

    public override string ServerVersion
    {
        get
        {
            var version = OpenClient.Info.LoginAck;
            return string.Create(
                CultureInfo.InvariantCulture,
                $"{version.Major:00}.{version.Minor:00}.{version.Build:0000}");
        }
    }

    /// <summary>A connection that the server ended is closed.</summary>
    public override ConnectionState State
    {
        get
        {
            lock (_gate)
            {
                return _pooled is { } pooled
                    ? pooled.Client.IsBroken ? ConnectionState.Closed : ConnectionState.Open
                    : _opening is null ? ConnectionState.Closed : ConnectionState.Connecting;
            }
        }
    }

    public override bool CanCreateBatch => false;

    protected override DbProviderFactory DbProviderFactory => SqlClientFactory.Instance;

    /// <summary>The first session of the connection, if it is open.</summary>
    internal Client? CurrentClient => _pooled?.Client;

    /// <exception cref="InvalidOperationException">The connection is not open.</exception>
    internal Client OpenClient => CurrentClient is { IsBroken: false } client
        ? client
        : throw new InvalidOperationException("Invalid operation. The connection is closed.");

    /// <summary>The transaction that commands must name; null when there is none.</summary>
    internal SqlTransaction? PendingTransaction => _transaction?.Connection is null ? null : _transaction;

    private ConnectionPool.Key PoolKey => new(
        _connectionString,
        _accessToken,
        _accessToken is null ? CurrentUser.Find(_config.Credentials) : null,
        _options);

    /// <summary>
    /// Closes the connections at rest of the pool of <paramref name="connection"/>, and the others when they come back.
    /// </summary>
    public static void ClearPool(SqlConnection connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ConnectionPool.Clear(connection.PoolKey);
    }

    public static void ClearAllPools() => ConnectionPool.ClearAll();

    /// <summary>Opens the connection.</summary>
    /// <exception cref="SqlException">The server cannot be reached, or refuses the login.</exception>
    /// <exception cref="InvalidOperationException">
    /// The connection is open, its settings are not valid, or its pool is exhausted.
    /// </exception>
    /// <exception cref="NotSupportedException">
    /// There is a <c>TransactionScope</c>, which the connection cannot join; <c>Enlist=False</c> stays out of it.
    /// </exception>
    public override void Open() => Open(async: false, default).GetAwaiter().GetResult();

    /// <inheritdoc cref="Open()"/>
    public override Task OpenAsync(CancellationToken cancellationToken) => Open(async: true, cancellationToken).AsTask();

    /// <summary>
    /// Closes the connection, which goes back to its pool. A transaction in progress is rolled back.
    /// </summary>
    public override void Close() => Close(async: false).GetAwaiter().GetResult();

    public override Task CloseAsync() => Close(async: true).AsTask();

    public override async ValueTask DisposeAsync()
    {
        await Close(async: true).ConfigureAwait(false);
        Dispose();
    }

    public override void ChangeDatabase(string databaseName) =>
        ChangeDatabase(async: false, databaseName, default).GetAwaiter().GetResult();

    public override Task ChangeDatabaseAsync(string databaseName, CancellationToken cancellationToken = default) =>
        ChangeDatabase(async: true, databaseName, cancellationToken).AsTask();

    public new SqlCommand CreateCommand() => new() { Connection = this };

    public new SqlTransaction BeginTransaction() => BeginTransaction(IsolationLevel.Unspecified);

    public new SqlTransaction BeginTransaction(IsolationLevel isolationLevel) =>
        Begin(async: false, isolationLevel, default).GetAwaiter().GetResult();

    /// <summary>A connection with the same settings, password included, and closed.</summary>
    public object Clone() => new SqlConnection(this);

    public override DataTable GetSchema() => GetSchema(DbMetaDataCollectionNames.MetaDataCollections, null);

    public override DataTable GetSchema(string collectionName) => GetSchema(collectionName, null);

    /// <summary>
    /// Lists things of the server: <c>MetaDataCollections</c>, <c>Databases</c>, <c>Tables</c> or <c>Columns</c>, with the
    /// columns SqlClient gives.
    /// </summary>
    public override DataTable GetSchema(string collectionName, string?[]? restrictionValues) =>
        SchemaCollections.Get(this, collectionName, restrictionValues ?? []);

    /// <summary>
    /// The session for a command: the connection's, or another one while a reader uses it (Multiple Active Result Sets).
    /// </summary>
    /// <param name="reader">Null for a bulk copy.</param>
    internal async ValueTask<Client> Acquire(bool async, SqlDataReader? reader)
    {
        var client = OpenClient;
        lock (_gate)
        {
            ThrowIfNotCurrent(client);
            foreach (var session in _sessions.Prepend(client))
            {
                if (!session.IsBroken && _readers.TryAdd(session, reader))
                {
                    return session;
                }
            }
        }

        if (!client.Info.Mars)
        {
            ThrowIfReading(client);
        }

        var added = await client.OpenSession(async).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                ThrowIfNotCurrent(client);
                _sessions.Add(added);
                _readers.Add(added, reader);
            }
        }
        catch
        {
            await added.Close(async).ConfigureAwait(false);
            throw;
        }

        return added;
    }

    internal void Release(Client client)
    {
        lock (_gate)
        {
            _readers.Remove(client);
        }
    }

    /// <summary>Whether a session taken by <see cref="Acquire"/> is still the caller's: the connection may have closed.</summary>
    internal bool IsAcquired(Client client)
    {
        lock (_gate)
        {
            return _readers.ContainsKey(client);
        }
    }

    /// <summary>Closes the readers and stops their commands, without reading the rest.</summary>
    internal async ValueTask AbandonReaders(bool async)
    {
        List<(Client Session, SqlDataReader Reader)> abandoned = [];
        lock (_gate)
        {
            foreach (var (session, reader) in _readers)
            {
                if (reader is not null)
                {
                    abandoned.Add((session, reader));
                }
            }
        }

        foreach (var (session, reader) in abandoned)
        {
            session.Cancel();
            await reader.Close(async).ConfigureAwait(false);
        }
    }

    internal void ThrowIfReading(Client client)
    {
        lock (_gate)
        {
            if (_readers.ContainsKey(client))
            {
                throw new InvalidOperationException(
                    "There is already an open DataReader associated with this Connection which must be closed first.");
            }
        }
    }

    internal void OnMessage(ServerMessage message)
    {
        try
        {
            InfoMessage?.Invoke(this, new SqlInfoMessageEventArgs(message));
        }
        catch (Exception)
        {
            // As SqlClient: the response goes on, whatever becomes of its messages.
        }
    }

    protected override DbCommand CreateDbCommand() => CreateCommand();

    protected override DbTransaction BeginDbTransaction(IsolationLevel isolationLevel) => BeginTransaction(isolationLevel);

    protected override async ValueTask<DbTransaction> BeginDbTransactionAsync(
        IsolationLevel isolationLevel,
        CancellationToken cancellationToken) =>
        await Begin(async: true, isolationLevel, cancellationToken).ConfigureAwait(false);

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            Close();
            _accessToken = null;
            if (_connectionString.Length != 0)
            {
                ConnectionString = "";
            }
        }
        else if (_pooled is { } leaked)
        {
            // Nobody closed it. The next Open would wait for its place in the pool.
            _pooled = null;
            if (leaked.Pool is { } pool)
            {
                pool.Abandon(leaked);
            }
            else
            {
                leaked.Client.Abort();
            }
        }

        base.Dispose(disposing);
    }

    private async ValueTask Open(bool async, CancellationToken cancellationToken)
    {
        if (_enlist && System.Transactions.Transaction.Current is not null)
        {
            throw new NotSupportedException(
                "the connection cannot join the current TransactionScope; Enlist=False in its settings stays out of it");
        }

        if (_config.Host.Length == 0 || _connectionString.Length == 0)
        {
            throw new InvalidOperationException("The ConnectionString property has not been initialized.");
        }

        // Before anything is waited for: another thread may go on.
        var key = PoolKey;
        var config = CurrentUser.Keep(_accessToken is null
            ? _config
            : _config with { Credentials = new SqlCredentials.AccessToken(_accessToken) });

        // What the server closed is out of the way first.
        if (CurrentClient is { IsBroken: true })
        {
            await Close(async).ConfigureAwait(false);
        }

        var opening = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        lock (_gate)
        {
            if (_pooled is not null || _opening is not null)
            {
                opening.Dispose();
                throw new InvalidOperationException(
                    "The connection was not closed. The connection's current state is "
                    + (_pooled is null ? "connecting." : "open."));
            }

            _opening = opening;
        }

        try
        {
            var pooled = config.Pooling
                ? await ConnectionPool.Get(key, config).Rent(async, config, opening.Token).ConfigureAwait(false)
                : new PooledClient(
                    await Client.Connect(async, config, _options, opening.Token).ConfigureAwait(false),
                    null,
                    0,
                    0);
            bool closed;
            lock (_gate)
            {
                closed = opening.IsCancellationRequested;
                if (!closed)
                {
                    _opening = null;
                    _pooled = pooled;
                    _hidePassword = true;
                }
            }

            if (closed)
            {
                await Return(async, pooled).ConfigureAwait(false);
                opening.Token.ThrowIfCancellationRequested();
            }
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new InvalidOperationException("the connection was closed while it was opening", e);
        }
        catch (OperationCanceledException e) when (e.CancellationToken != cancellationToken)
        {
            throw new OperationCanceledException(e.Message, e, cancellationToken);
        }
        finally
        {
            lock (_gate)
            {
                if (ReferenceEquals(_opening, opening))
                {
                    _opening = null;
                }

                opening.Dispose();
            }
        }

        OnStateChange(new StateChangeEventArgs(ConnectionState.Closed, ConnectionState.Open));
    }

    private async ValueTask Close(bool async)
    {
        PooledClient? pooled;
        List<Client> sessions;
        List<SqlDataReader?> readers;
        lock (_gate)
        {
            // Not in this thread: what goes on because of it may need the gate. The connection is closed from now on,
            // however long that takes.
            _ = _opening?.CancelAsync();
            _opening = null;
            pooled = _pooled;
            _pooled = null;
            sessions = [.. _sessions];
            _sessions.Clear();
            readers = [.. _readers.Values];
            _readers.Clear();
        }

        _transaction?.Detach();
        _transaction = null;
        if (pooled is null)
        {
            return;
        }

        // What is left of the responses is of no use to anyone.
        foreach (var reader in readers.OfType<SqlDataReader>())
        {
            await reader.EndReading(async).ConfigureAwait(false);
            reader.Detach();
        }

        foreach (var session in sessions)
        {
            await session.Close(async).ConfigureAwait(false);
        }

        pooled.Client.Cancel();
        await Return(async, pooled).ConfigureAwait(false);
        OnStateChange(new StateChangeEventArgs(ConnectionState.Open, ConnectionState.Closed));
    }

    private static ValueTask Return(bool async, PooledClient pooled) =>
        pooled.Pool is { } pool ? pool.Return(async, pooled) : pooled.Client.Close(async);

    private async ValueTask ChangeDatabase(bool async, string databaseName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databaseName);
        var client = OpenClient;
        ThrowIfReading(client);
        await client.SendBatch(async, $"USE {BulkPlan.QuoteName(databaseName)}", cancellationToken).ConfigureAwait(false);
        await client.Complete(async, cancellationToken).ConfigureAwait(false);
    }

    private async ValueTask<SqlTransaction> Begin(
        bool async,
        IsolationLevel isolationLevel,
        CancellationToken cancellationToken)
    {
        var client = OpenClient;
        ThrowIfReading(client);
        if (PendingTransaction is not null)
        {
            throw new InvalidOperationException("SqlConnection does not support parallel transactions.");
        }

        if (isolationLevel == IsolationLevel.Unspecified)
        {
            isolationLevel = IsolationLevel.ReadCommitted;
        }

        var level = isolationLevel switch
        {
            IsolationLevel.ReadUncommitted => TdsIsolationLevel.ReadUncommitted,
            IsolationLevel.ReadCommitted => TdsIsolationLevel.ReadCommitted,
            IsolationLevel.RepeatableRead => TdsIsolationLevel.RepeatableRead,
            IsolationLevel.Serializable => TdsIsolationLevel.Serializable,
            IsolationLevel.Snapshot => TdsIsolationLevel.Snapshot,
            _ => throw new ArgumentOutOfRangeException(nameof(isolationLevel), isolationLevel, "SQL Server has no such level"),
        };
        await client.Manage(async, new TmRequest.Begin(level, ""), cancellationToken).ConfigureAwait(false);
        return _transaction = new SqlTransaction(this, client, isolationLevel);
    }

    /// <summary>Holds the gate. The connection may have closed meanwhile, and <paramref name="client"/> be somebody else's.</summary>
    private void ThrowIfNotCurrent(Client client)
    {
        if (!ReferenceEquals(_pooled?.Client, client))
        {
            throw new InvalidOperationException("Invalid operation. The connection is closed.");
        }
    }

    private void ThrowIfOpen()
    {
        if (State != ConnectionState.Closed)
        {
            throw new InvalidOperationException("Not allowed to change this property while the connection is open.");
        }
    }
}
