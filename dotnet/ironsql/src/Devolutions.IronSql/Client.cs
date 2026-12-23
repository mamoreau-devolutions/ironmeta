using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>
/// A session with SQL Server, one request at a time: a connection, or one of several over it (Multiple Active Result Sets,
/// see <see cref="OpenSessionAsync"/>). <c>SqlConnection</c> is made of it.
/// </summary>
/// <remarks>
/// The methods that take <c>async</c> are truly synchronous without it: they wait on the socket, not on another thread.
/// A timeout, or the caller, interrupts them from the side: it sends an ATTENTION, and the reader goes on until the server
/// acknowledges it.
/// </remarks>
public sealed class Client : IAsyncDisposable, IDisposable
{
    /// <summary>
    /// From this size on, a token that is not complete is only decoded again once it has doubled.
    /// </summary>
    private const int LargeToken = 64 * 1024;

    /// <summary>
    /// How much text, in characters, the errors of a response may hold. What comes after so many tells nothing more, and a
    /// server may send them without an end.
    /// </summary>
    internal const int MaxErrorsLength = 16 * 1024 * 1024;

    /// <summary>What an error takes in memory besides its text, in characters.</summary>
    internal const int MessageOverhead = 128;

    private readonly SqlConfig _config;
    private readonly ClientOptions _options;

    /// <summary>What the sessions of a connection share.</summary>
    private readonly SharedState _shared;
    private readonly ByteQueue _buffer = new();
    private readonly List<ServerMessage> _errors = [];

    /// <summary>How long the texts of <see cref="_errors"/> are together.</summary>
    private long _errorsLength;
    private readonly Dictionary<PreparedStatement, PreparedHandle> _prepared = [];
    private readonly Watch _watch;

    private SmpMux? _mux;
    private PacketChannel _channel;
    private TokenDecoder _decoder;
    private SessionRecovery? _recovery;
    private long _required = 1;
    private bool _endOfMessage;
    private bool _resetPending;
    private DataClassificationToken? _classification;
    private IReadOnlyList<string[]>? _tables;
    private IReadOnlyList<ColumnMetadata>? _columns;
    private ParameterEncryption? _parameterEncryption;
    private (PreparedStatement Statement, string Declarations)? _preparing;
    private PacketType? _unfinished;
    private bool _closed;

    /// <summary>1 while something is sent or read: see <see cref="Enter"/>.</summary>
    private int _busy;

    private Client(SqlConfig config, ClientOptions options, Established established, SharedState shared)
    {
        _config = config.ColumnEncryption is not null && options.ColumnEncryption is { } keyStores
            ? config with { ColumnEncryption = keyStores }
            : config;
        _options = options;
        _shared = shared;
        _watch = new Watch(this);
        CommandTimeout = config.CommandTimeout;
        (_channel, _decoder) = Adopt(established);
        Info = established.Result;
        _mux = established.Mux;
        Certificate = established.Certificate;
        Address = established.Address;
        Database = Info.Database;
        _recovery = _mux is null ? SessionRecovery.FromLogin(Info) : null;
    }

    /// <summary>What the server said at the login.</summary>
    public ConnectionResult Info { get; private set; }

    /// <summary>The certificate of the server (DER), when TLS was used, even for the login only.</summary>
    public byte[]? Certificate { get; private set; }

    /// <summary>What the connection was made to, after redirections.</summary>
    public string Address { get; private set; }

    /// <summary>The current database.</summary>
    public string? Database { get; private set; }

    /// <summary>
    /// How long the server may take to answer, or to send the next part of an answer. Zero for no limit.
    /// </summary>
    public TimeSpan CommandTimeout { get; set; }

    /// <summary>Asks the server to tell when the result of the next request changes.</summary>
    public QueryNotification? Notification { get; set; }

    /// <summary>Whether the session is of no more use.</summary>
    public bool IsBroken { get; private set; }

    /// <summary>Whether a transaction is in progress, as far as the responses read so far tell.</summary>
    public bool InTransaction => _shared.Transaction != 0;

    /// <summary>What tells the transaction in progress from the others; 0 without one.</summary>
    internal ulong Transaction => _shared.Transaction;

    /// <summary>How many times a connection found dead was replaced.</summary>
    public int Reconnections { get; private set; }

    /// <summary>Whether a response is not read to its end.</summary>
    public bool HasPendingResponse => _watch.IsActive;

    internal SqlConfig Config => _config;

    /// <summary>What the server is called in errors.</summary>
    internal string Server => _config.Host;

    public static async Task<Client> ConnectAsync(
        SqlConfig config,
        ClientOptions? options = null,
        CancellationToken cancellationToken = default) =>
        await Connect(async: true, config, options ?? new(), cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// Logs in over <paramref name="stream"/>, which the client owns from now on. A lost connection is not made again.
    /// </summary>
    public static async Task<Client> ConnectAsync(
        ConnectedStream stream,
        SqlConfig config,
        ClientOptions? options = null,
        CancellationToken cancellationToken = default)
    {
        options ??= new();
        config = CurrentUser.Keep(config with { ConnectRetryCount = 0 });
        using var deadline = new Deadline(config.ConnectTimeout, cancellationToken);
        var established = await Establish.Over(async: true, stream, config, options, null, deadline).ConfigureAwait(false);
        return new Client(config, options, established, new SharedState());
    }

    /// <param name="timeout">What is left of the connect timeout, when some of it was spent waiting.</param>
    internal static async ValueTask<Client> Connect(
        bool async,
        SqlConfig config,
        ClientOptions options,
        CancellationToken cancellationToken,
        TimeSpan? timeout = null)
    {
        config = CurrentUser.Keep(config);
        using var deadline = new Deadline(timeout ?? config.ConnectTimeout, cancellationToken);
        var established = await Establish.Connect(async, config, options, null, deadline).ConfigureAwait(false);
        return new Client(config, options, established, new SharedState());
    }

    /// <summary>
    /// Opens another session on the same connection, with its own requests and its own settings, in the same transaction.
    /// </summary>
    /// <exception cref="NotSupportedException">The connection has no Multiple Active Result Sets.</exception>
    public async Task<Client> OpenSessionAsync() => await OpenSession(async: true).ConfigureAwait(false);

    internal async ValueTask<Client> OpenSession(bool async)
    {
        if (_mux is null)
        {
            throw new NotSupportedException("the connection has no Multiple Active Result Sets");
        }

        try
        {
            var transport = await _mux.Open(async).ConfigureAwait(false);
            return new Client(
                _config,
                _options,
                new Established(_mux, transport, Info, Certificate, Address),
                _shared)
            {
                Database = Database,
            };
        }
        catch (Exception e) when (IsTransportError(e))
        {
            throw Break(e, sending: true);
        }
    }

    /// <summary>Runs a batch, with parameters named <c>@P1</c>, <c>@P2</c>... if there are values.</summary>
    public async Task<QueryStream> QueryAsync(
        string sql,
        IReadOnlyList<SqlValue>? values = null,
        CancellationToken cancellationToken = default)
    {
        if (values is null or { Count: 0 })
        {
            await SendBatch(async: true, sql, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await SendCall(async: true, RpcCall.ExecuteSql(sql, [.. values]), sql, cancellationToken).ConfigureAwait(false);
        }

        return new QueryStream(this, cancellationToken);
    }

    /// <summary>Runs a batch and returns how many rows its statements affected.</summary>
    public async Task<ulong> ExecuteAsync(
        string sql,
        IReadOnlyList<SqlValue>? values = null,
        CancellationToken cancellationToken = default)
    {
        var response = await QueryAsync(sql, values, cancellationToken).ConfigureAwait(false);
        return await response.CompleteAsync().ConfigureAwait(false);
    }

    /// <summary>Calls a procedure, or another remote procedure of the server.</summary>
    public async Task<QueryStream> CallAsync(RpcCall call, CancellationToken cancellationToken = default)
    {
        await SendCall(async: true, call, null, cancellationToken).ConfigureAwait(false);
        return new QueryStream(this, cancellationToken);
    }

    /// <summary>Runs a statement that stays prepared on this session for the next time.</summary>
    public async Task<QueryStream> QueryAsync(
        PreparedStatement statement,
        IReadOnlyList<SqlValue> values,
        CancellationToken cancellationToken = default)
    {
        var call = RpcCall.ExecuteSql(statement.Sql, [.. values]);
        await SendPrepared(async: true, statement, [.. call.Parameters.Skip(2)], cancellationToken).ConfigureAwait(false);
        return new QueryStream(this, cancellationToken);
    }

    public Task BeginTransactionAsync(
        TdsIsolationLevel isolationLevel = TdsIsolationLevel.Unchanged,
        string name = "",
        CancellationToken cancellationToken = default) =>
        Manage(async: true, new TmRequest.Begin(isolationLevel, name), cancellationToken).AsTask();

    public Task CommitAsync(CancellationToken cancellationToken = default) =>
        Manage(async: true, new TmRequest.Commit(""), cancellationToken).AsTask();

    /// <summary>Rolls back the transaction, or back to the savepoint <paramref name="name"/>.</summary>
    public Task RollbackAsync(string name = "", CancellationToken cancellationToken = default) =>
        Manage(async: true, new TmRequest.Rollback(name), cancellationToken).AsTask();

    /// <summary>Makes a savepoint.</summary>
    public Task SaveAsync(string name, CancellationToken cancellationToken = default) =>
        Manage(async: true, new TmRequest.Save(name), cancellationToken).AsTask();

    /// <summary>Asks the server to stop what it is doing. The response ends with an error.</summary>
    public void Cancel() => _watch.Interrupt(Interruption.Cancelled);

    public async Task CloseAsync() => await Close(async: true).ConfigureAwait(false);

    public async ValueTask DisposeAsync() => await Close(async: true).ConfigureAwait(false);

    public void Dispose() => Close(async: false).AsTask().GetAwaiter().GetResult();

    internal async ValueTask Close(bool async)
    {
        if (_closed)
        {
            return;
        }

        _closed = true;
        IsBroken = true;
        _watch.Dispose();
        await _channel.Transport.Close(async).ConfigureAwait(false);
    }

    /// <summary>Closes the connection from another thread: what is in progress fails.</summary>
    internal void Abort()
    {
        IsBroken = true;
        _channel.Transport.Abort();
    }

    /// <summary>Whether an operation is in progress, which only its own caller knows the end of.</summary>
    internal bool IsBusy => Volatile.Read(ref _busy) != 0;

    /// <summary>Whether the connection looks open. Only for a session without a pending response.</summary>
    internal bool IsAlive() => !IsBroken && (HasPendingResponse || _channel.Transport.IsAlive());

    /// <summary>
    /// Makes the session as new for somebody else: the next request resets it on the server. A transaction in progress is
    /// rolled back now, for its locks would last until then.
    /// </summary>
    /// <exception cref="InvalidOperationException">An operation is in progress: it would get the answers of the next user.</exception>
    internal async ValueTask Recycle(bool async)
    {
        using (Enter())
        {
        }

        await FinishResponse(async, default).ConfigureAwait(false);
        if (InTransaction)
        {
            await Manage(async, new TmRequest.Rollback(""), default).ConfigureAwait(false);
        }

        _resetPending = true;
        Notification = null;
        CommandTimeout = _config.CommandTimeout;
    }

    internal async ValueTask SendBatch(bool async, string sql, CancellationToken cancellationToken)
    {
        await Prepare(async, cancellationToken).ConfigureAwait(false);
        await SendRequest(async, PacketType.SqlBatch, new SqlBatch(TakeHeaders(), sql).Encode(), cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Calls a procedure.</summary>
    /// <param name="statement">
    /// The statement whose parameters may have to be encrypted, for <c>sp_executesql</c>; null to make one of the call.
    /// </param>
    internal async ValueTask SendCall(bool async, RpcCall call, string? statement, CancellationToken cancellationToken)
    {
        await Prepare(async, cancellationToken).ConfigureAwait(false);
        if (_config.ColumnEncryption is not null && _decoder.ColumnEncryption)
        {
            var parameters = statement is null ? call.Parameters : call.Parameters.Skip(2).ToList();
            if (parameters.Count != 0)
            {
                statement ??= $"EXEC {call.Name} {string.Join(", ", parameters.Select(Argument))}";
                call = await Encrypt(async, call, statement, RpcCall.Declare(parameters), cancellationToken).ConfigureAwait(false);
            }
        }

        await SendCalls(async, [call], cancellationToken).ConfigureAwait(false);

        static string Argument(RpcParam parameter) =>
            $"{parameter.Name}={parameter.Name}{((parameter.Status & ParamStatus.ByRef) != 0 ? " OUTPUT" : "")}";
    }

    internal async ValueTask SendPrepared(
        bool async,
        PreparedStatement statement,
        RpcParam[] parameters,
        CancellationToken cancellationToken)
    {
        // The handle of the previous run comes after its rows, and a new connection knows none.
        await Prepare(async, cancellationToken).ConfigureAwait(false);
        var declarations = RpcCall.Declare(parameters);
        var calls = new List<RpcCall>();
        if (_prepared.TryGetValue(statement, out var prepared) && prepared.Declarations == declarations)
        {
            calls.Add(new RpcCall(ProcId.SpExecute, [new RpcParam("", prepared.Handle), .. parameters]));
        }
        else
        {
            if (prepared is not null)
            {
                // The types of the parameters changed.
                calls.Add(new RpcCall(ProcId.SpUnprepare, new RpcParam("", prepared.Handle)));
                _prepared.Remove(statement);
            }

            var handle = new ParamValue.Scalar(SqlValue.Null, new TypeInfo(DataType.IntN, TypeLength.Byte(4)));
            calls.Add(new RpcCall(
                ProcId.SpPrepExec,
                [
                    new RpcParam(PreparedStatement.HandleName, handle, ParamStatus.ByRef),
                    new RpcParam("", declarations),
                    new RpcParam("", statement.Sql),
                    .. parameters,
                ]));
        }

        var preparing = calls[^1].Id == ProcId.SpPrepExec;
        if (_config.ColumnEncryption is not null && _decoder.ColumnEncryption && parameters.Length != 0)
        {
            calls[^1] = await Encrypt(async, calls[^1], statement.Sql, declarations, cancellationToken).ConfigureAwait(false);
        }

        await SendCalls(async, calls, cancellationToken).ConfigureAwait(false);
        _preparing = preparing ? (statement, declarations) : null;
    }

    /// <summary>Forgets a prepared statement, here and on the server.</summary>
    internal async ValueTask Unprepare(bool async, PreparedStatement statement, CancellationToken cancellationToken)
    {
        await Prepare(async, cancellationToken).ConfigureAwait(false);
        if (_prepared.Remove(statement, out var prepared))
        {
            await SendCalls(
                async,
                [new RpcCall(ProcId.SpUnprepare, new RpcParam("", prepared.Handle))],
                cancellationToken).ConfigureAwait(false);
            await Complete(async, cancellationToken).ConfigureAwait(false);
        }
    }

    internal async ValueTask Manage(bool async, TmRequest request, CancellationToken cancellationToken)
    {
        await Prepare(async, cancellationToken).ConfigureAwait(false);
        await SendRequest(
            async,
            PacketType.TransactionManager,
            new TransactionManagerRequest(TakeHeaders(), request).Encode(),
            cancellationToken).ConfigureAwait(false);
        await Complete(async, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Reads the rest of the response, and returns how many rows were affected.</summary>
    internal async ValueTask<ulong> Complete(bool async, CancellationToken cancellationToken)
    {
        SqlException? error = null;
        ulong rows = 0;
        while (true)
        {
            try
            {
                switch (await Next(async, cancellationToken).ConfigureAwait(false))
                {
                    case null when error is not null:
                        throw error;
                    case null:
                        return rows;
                    case QueryItem.Done { Kind: not DoneKind.Procedure, RowsAffected: { } affected }:
                        rows += affected;
                        break;
                }
            }
            catch (SqlException e) when (HasPendingResponse && error is null)
            {
                // The statements behind it still run.
                error = e;
            }
        }
    }

    /// <summary>
    /// Reads the next part of the response; null at its end. The errors of a statement are thrown together where it ends,
    /// and the response goes on after them.
    /// </summary>
    internal async ValueTask<QueryItem?> Next(bool async, CancellationToken cancellationToken)
    {
        while (true)
        {
            var token = await NextToken(async, cancellationToken).ConfigureAwait(false);
            switch (token)
            {
                case null:
                    ThrowIfErrors();
                    return null;
                case MessageToken { IsError: true } message:
                    if (_errorsLength < MaxErrorsLength)
                    {
                        _errors.Add(message.Message);
                        _errorsLength += message.Message.Message.Length + MessageOverhead;
                    }

                    if (message.Message.IsFatal)
                    {
                        IsBroken = true;
                        ThrowIfErrors();
                    }

                    break;
                case MessageToken message:
                    return new QueryItem.Message(message.Message);
                case ColMetaDataToken { Columns.Count: not 0 } metadata:
                    _columns = _config.ColumnEncryption is null
                        ? metadata.Columns
                        : ColumnEncryption.PlaintextColumns(metadata.Columns);
                    var classification = _classification;
                    _classification = null;
                    return new QueryItem.ResultSet(_columns) { Classification = classification };
                case RowToken row:
                    _config.ColumnEncryption?.DecryptRow(_decoder.Columns!, row.Values);
                    return new QueryItem.Row(new SqlRow(_columns!, row.Values));
                case DataClassificationToken labels:
                    _classification = labels;
                    break;
                case TabNameToken tables:
                    _tables = tables.Tables;
                    break;
                case ColInfoToken origins:
                    return new QueryItem.Origins(_tables ?? [], origins.Columns);
                case ReturnStatusToken status:
                    return new QueryItem.ReturnStatus(status.Value);
                case ReturnValueToken value:
                    if (_preparing is { } preparing
                        && value.Name.Equals(PreparedStatement.HandleName, StringComparison.OrdinalIgnoreCase))
                    {
                        _preparing = null;
                        if (!value.Value.IsNull)
                        {
                            _prepared[preparing.Statement] = new PreparedHandle(value.Value.AsInt(), preparing.Declarations);
                        }

                        break;
                    }

                    return new QueryItem.ReturnValue(
                        _config.ColumnEncryption?.DecryptReturnValue(value, _parameterEncryption) ?? value);
                case DoneToken when _watch.Reason != Interruption.None:
                    // The end of an interrupted statement must not pass for that of its rows. The end of the response
                    // tells why it was interrupted.
                    break;
                case DoneToken { Status: var status } when (status & DoneStatus.Attention) != 0:
                    break;
                case DoneToken done:
                    ThrowIfErrors();
                    if (done.HasError)
                    {
                        throw SqlErrors.Severe(Server);
                    }

                    return new QueryItem.Done(done.Kind, done.RowsAffected, done.Command);
            }
        }
    }

    /// <summary>Starts the message of a bulk insert, which goes on until <see cref="FinishBulk"/>.</summary>
    internal async ValueTask StartBulk(bool async, string statement, CancellationToken cancellationToken)
    {
        await SendBatch(async, statement, cancellationToken).ConfigureAwait(false);
        await Complete(async, cancellationToken).ConfigureAwait(false);

        // From here on, the server takes nothing but the rows.
        _unfinished = PacketType.BulkLoad;
    }

    /// <summary>Whether column encryption was negotiated: metadata then has a table of keys, both ways.</summary>
    internal bool HasColumnEncryption => _decoder.ColumnEncryption;

    /// <summary>The key stores, when the connection asked for column encryption.</summary>
    internal ColumnEncryption? KeyStores => _config.ColumnEncryption;

    /// <summary>The columns of the current result set as the server sent them.</summary>
    internal IReadOnlyList<ColumnMetadata>? ReceivedColumns => _decoder.Columns;

    /// <summary>How much data a packet holds.</summary>
    internal int PayloadSize => _channel.PayloadSize;

    /// <summary>Sends full packets of a bulk insert.</summary>
    internal async ValueTask SendBulk(bool async, ReadOnlyMemory<byte> packets, CancellationToken cancellationToken)
    {
        using var watching = _watch.Start(CommandTimeout, cancellationToken);
        using (Enter())
        {
            try
            {
                await _channel.SendPart(async, PacketType.BulkLoad, packets).ConfigureAwait(false);
            }
            catch (Exception e) when (IsTransportError(e))
            {
                throw Break(e, sending: true, cancellationToken);
            }
        }

        var reason = _watch.Reason;
        if (reason != Interruption.None)
        {
            await FinishResponse(async, default).ConfigureAwait(false);
            throw Interrupted(reason, cancellationToken);
        }
    }

    /// <summary>Sends the last packet of a bulk insert.</summary>
    internal async ValueTask FinishBulk(bool async, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        _unfinished = null;
        await SendRequest(async, PacketType.BulkLoad, data, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Ends the response in progress, whoever left it: a bulk insert that was given up is withdrawn, and the rest of a
    /// response is read, for the statements behind the last one read are still to run.
    /// </summary>
    internal async ValueTask FinishResponse(bool async, CancellationToken cancellationToken)
    {
        if (_unfinished is { } type && !IsBroken)
        {
            _unfinished = null;
            await SendRequest(async, type, default, cancellationToken, PacketStatus.Ignore).ConfigureAwait(false);
        }

        while (HasPendingResponse && !IsBroken)
        {
            try
            {
                while (await NextToken(async, cancellationToken).ConfigureAwait(false) is not null)
                {
                }
            }
            catch (SqlException) when (!IsBroken)
            {
                // A timeout, that the server acknowledged.
            }
        }

        ClearErrors();
    }

    internal static bool IsTransportError(Exception e) =>
        e is IOException or SocketException or ObjectDisposedException or WireFormatException or InvalidOperationException;

    private static (PacketChannel Channel, TokenDecoder Decoder) Adopt(Established established)
    {
        var info = established.Result;
        return (
            new PacketChannel(established.Transport, info.PacketSize),
            new TokenDecoder(info.TdsVersion)
            {
                ColumnEncryption = info.FeatureVersion(FeatureId.ColumnEncryption) != 0,
                DataClassificationVersion = info.FeatureVersion(FeatureId.DataClassification),
            });
    }

    private AllHeaders TakeHeaders()
    {
        var headers = new AllHeaders(_shared.Transaction, 1, Notification);
        Notification = null;
        return headers;
    }

    private async ValueTask SendCalls(bool async, List<RpcCall> calls, CancellationToken cancellationToken) =>
        await SendRequest(async, PacketType.Rpc, new RpcRequest(TakeHeaders(), calls).Encode(), cancellationToken)
            .ConfigureAwait(false);

    /// <summary>
    /// Asks the server which parameters go to encrypted columns, and encrypts them.
    /// </summary>
    private async ValueTask<RpcCall> Encrypt(
        bool async,
        RpcCall call,
        string statement,
        string declarations,
        CancellationToken cancellationToken)
    {
        var notification = Notification;
        Notification = null;
        await SendCalls(async, [ParameterEncryption.Describe(statement, declarations)], cancellationToken).ConfigureAwait(false);
        var results = new List<List<SqlRow>>();
        while (await Next(async, cancellationToken).ConfigureAwait(false) is { } item)
        {
            switch (item)
            {
                case QueryItem.ResultSet:
                    results.Add([]);
                    break;
                case QueryItem.Row row:
                    results[^1].Add(row.Value);
                    break;
            }
        }

        if (results.Count < 2)
        {
            throw new ColumnEncryptionException("sp_describe_parameter_encryption gave no answer");
        }

        Notification = notification;
        var plan = ParameterEncryption.FromResults(
            results[0].Select(row => row.Values),
            results[1].Select(row => row.Values));
        var encrypted = _config.ColumnEncryption!.EncryptParameters(call, plan);
        _parameterEncryption = plan;
        return encrypted;
    }

    /// <summary>Gets the session ready for a request: nothing left of the last one, and a connection that lives.</summary>
    private async ValueTask Prepare(bool async, CancellationToken cancellationToken)
    {
        if (IsBroken)
        {
            throw new InvalidOperationException("the connection is closed");
        }

        // A request that was given up before it was sent must not run: a COMMIT could end before its ATTENTION.
        cancellationToken.ThrowIfCancellationRequested();
        await FinishResponse(async, cancellationToken).ConfigureAwait(false);
        if (IsBroken)
        {
            throw SqlErrors.Transport(Server, new IOException("the connection was lost"), sending: true);
        }

        if (_mux is null && !_channel.Transport.IsAlive() && CanRecover())
        {
            await Reconnect(async, cancellationToken).ConfigureAwait(false);
        }

        _parameterEncryption = null;
        _preparing = null;
        if (_resetPending)
        {
            _prepared.Clear();
            _shared.Transaction = 0;
        }
    }

    /// <summary>
    /// Whether the session can be made again on another connection without anyone noticing. A token may have expired, and a
    /// transaction is lost. The current user may be another one by now, but the login is for the one who connected.
    /// </summary>
    private bool CanRecover() =>
        _config.ConnectRetryCount > 0
        && !InTransaction
        && !_config.Credentials.IsFederated
        && (_resetPending || _recovery is { IsRecoverable: true });

    private async ValueTask Reconnect(bool async, CancellationToken cancellationToken)
    {
        await _channel.Transport.Close(async).ConfigureAwait(false);
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                using var deadline = new Deadline(_config.ConnectTimeout, cancellationToken);
                var established = await Establish
                    .Connect(async, _config, _options, _resetPending ? null : _recovery?.FeatureData(), deadline)
                    .ConfigureAwait(false);
                var recovered = !_resetPending;
                if (FindDifference(established.Result, recovered) is { } difference)
                {
                    await established.Transport.Close(async).ConfigureAwait(false);
                    throw SqlErrors.Protocol(Server, new SqlProtocolException(difference));
                }

                (_channel, _decoder) = Adopt(established);
                Certificate = established.Certificate;
                Address = established.Address;
                if (recovered)
                {
                    Database = established.Result.Database ?? _recovery?.Database;
                }
                else
                {
                    Info = established.Result;
                    Database = Info.Database;
                    _recovery = SessionRecovery.FromLogin(Info);
                    _resetPending = false;
                }

                Reconnections++;
                _prepared.Clear();
                return;
            }
            // A server that starts, or takes over from another one, may refuse the login at first.
            catch (SqlException e) when (attempt < _config.ConnectRetryCount && e.InnerException is not SqlProtocolException)
            {
                if (async)
                {
                    await Task.Delay(_config.ConnectRetryInterval, cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    cancellationToken.WaitHandle.WaitOne(_config.ConnectRetryInterval);
                    cancellationToken.ThrowIfCancellationRequested();
                }
            }
            catch
            {
                IsBroken = true;
                throw;
            }
        }
    }

    /// <summary>Why a new connection cannot take the place of this one without anyone noticing; null when it can.</summary>
    private string? FindDifference(ConnectionResult found, bool recovered)
    {
        if (found.TdsVersion != Info.TdsVersion)
        {
            return "the server changed its version of TDS";
        }

        if (found.Encryption != Info.Encryption)
        {
            return "the server changed the encryption of the connection";
        }

        // It would have the database and the settings of a new session.
        return recovered && found.Feature(FeatureId.SessionRecovery) is null ? "the server did not recover the session" : null;
    }

    private async ValueTask SendRequest(
        bool async,
        PacketType type,
        ReadOnlyMemory<byte> message,
        CancellationToken cancellationToken,
        PacketStatus status = PacketStatus.None)
    {
        using var turn = Enter();
        ClearErrors();
        _buffer.Clear();
        _decoder.Reset();
        _endOfMessage = false;
        _required = 1;
        if (_resetPending)
        {
            status |= PacketStatus.ResetConnection;
            _resetPending = false;
        }

        using var watching = _watch.Start(CommandTimeout, cancellationToken);
        try
        {
            await _channel.Send(async, type, message, status).ConfigureAwait(false);
        }
        catch (Exception e) when (IsTransportError(e))
        {
            throw Break(e, sending: true, cancellationToken);
        }

        _watch.ResponseStarts();
    }

    /// <summary>The next token, after what it changes in the session; null at the end of the response.</summary>
    private async ValueTask<Token?> NextToken(bool async, CancellationToken cancellationToken)
    {
        if (!HasPendingResponse)
        {
            return null;
        }

        using var turn = Enter();
        try
        {
            while (true)
            {
                if (TryDecode(out var token))
                {
                    return token;
                }

                if (_endOfMessage)
                {
                    if (_buffer.Length != 0)
                    {
                        throw new SqlProtocolException("a response ends inside a token");
                    }

                    if (_watch.ResponseEnds())
                    {
                        ThrowIfInterrupted(cancellationToken);
                        return null;
                    }

                    // An ATTENTION crossed the end of the response: its acknowledgement is another message.
                    _endOfMessage = false;
                }

                if (_buffer.Length > _options.MaxTokenLength - ushort.MaxValue)
                {
                    throw new SqlProtocolException($"a row or a value is larger than {_options.MaxTokenLength} bytes");
                }

                using var watching = _watch.Start(CommandTimeout, cancellationToken);
                var header = await _channel.ReadPacket(async, _buffer).ConfigureAwait(false);
                if (header.Type != PacketType.TabularResult)
                {
                    throw new SqlProtocolException($"a packet of type {header.Type} in a response");
                }

                _endOfMessage = header.IsEndOfMessage;
            }
        }
        catch (Exception e) when (IsTransportError(e))
        {
            throw Break(e, sending: false, cancellationToken);
        }
    }

    /// <summary>
    /// Starts to send or to read, until the result is disposed. Two operations at once would each get a part of the answer.
    /// </summary>
    private Turn Enter() => Interlocked.Exchange(ref _busy, 1) == 0
        ? new Turn(this)
        : throw new InvalidOperationException("another operation of the connection is in progress");

    private bool TryDecode([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out Token? token)
    {
        token = null;
        var data = _buffer.Span;
        if (data.IsEmpty || (data.Length < _required && !_endOfMessage))
        {
            return false;
        }

        _required = _decoder.RequiredLength(data);
        if (data.Length < _required)
        {
            return false;
        }

        var reader = new TdsReader(data);
        try
        {
            token = _decoder.Decode(ref reader);
        }
        catch (IncompleteDataException) when (!_endOfMessage)
        {
            _required = data.Length < LargeToken ? data.Length + 1 : data.Length * 2L;
            return false;
        }

        _buffer.Skip(reader.Position);
        _required = 1;
        Follow(token);
        return true;
    }

    private void Follow(Token token)
    {
        _recovery?.OnToken(token);
        switch (token)
        {
            case DoneToken done when (done.Status & DoneStatus.Attention) != 0:
                _watch.Acknowledged();
                ClearErrors();
                break;
            case EnvChangeToken.Transaction transaction:
                _shared.Transaction = transaction.Kind == EnvChangeToken.TransactionKind.Begin ? transaction.Descriptor : 0;
                break;
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Database } text:
                Database = text.New;
                break;
            case EnvChangeToken.ResetConnectionAck:
                // The session is as after its first login, and the server does not say which database that is.
                Database = _recovery is null ? Info.Database : _recovery.InitialDatabase;
                break;
            case EnvChangeToken.PacketSize size when Info.EffectivePacketSize(size.New) is { } effective:
                _channel.PacketSize = effective;
                break;
        }
    }

    private void ThrowIfErrors()
    {
        if (_watch.Reason != Interruption.None && !IsBroken)
        {
            // What fails now fails because it was interrupted, which the end of the response tells.
            ClearErrors();
        }

        if (_errors.Count != 0)
        {
            var error = SqlErrors.Server(_errors);
            ClearErrors();
            throw error;
        }
    }

    private void ClearErrors()
    {
        _errors.Clear();
        _errorsLength = 0;
    }

    private void ThrowIfInterrupted(CancellationToken cancellationToken)
    {
        var reason = _watch.TakeReason();
        if (reason != Interruption.None)
        {
            throw Interrupted(reason, cancellationToken);
        }
    }

    private Exception Interrupted(Interruption reason, CancellationToken cancellationToken) => reason switch
    {
        Interruption.TimedOut => SqlErrors.CommandTimeout(Server),
        _ when cancellationToken.IsCancellationRequested => new OperationCanceledException(cancellationToken),
        _ => SqlErrors.Cancelled(Server),
    };

    /// <summary>The session is lost: gives the exception for it.</summary>
    private Exception Break(Exception cause, bool sending, CancellationToken cancellationToken = default)
    {
        IsBroken = true;
        _channel.Transport.Abort();
        var reason = _watch.TakeReason();
        return reason != Interruption.None ? Interrupted(reason, cancellationToken)
            : cause is WireFormatException ? SqlErrors.Protocol(Server, cause)
            : SqlErrors.Transport(Server, cause, sending);
    }

    private async Task SendAttention()
    {
        try
        {
            await _channel.Send(async: true, PacketType.Attention, default).ConfigureAwait(false);
        }
        catch (Exception e) when (IsTransportError(e))
        {
            _channel.Transport.Abort();
        }
    }

    private readonly struct Turn(Client client) : IDisposable
    {
        public void Dispose() => Volatile.Write(ref client._busy, 0);
    }

    private enum Interruption
    {
        None,
        TimedOut,
        Cancelled,
    }

    /// <summary>What the sessions of a connection have in common.</summary>
    private sealed class SharedState
    {
        private ulong _transaction;

        /// <summary>The descriptor of the transaction in progress; 0 without one.</summary>
        public ulong Transaction
        {
            get => Volatile.Read(ref _transaction);
            set => Volatile.Write(ref _transaction, value);
        }
    }

    /// <summary>A statement prepared on this session, and the types it was prepared for.</summary>
    private sealed record PreparedHandle(int Handle, string Declarations);

    /// <summary>
    /// Watches over a request from another thread: sends an ATTENTION when the time is up or the caller gives up, and
    /// closes the connection when the server does not acknowledge it either.
    /// </summary>
    private sealed class Watch : IDisposable
    {
        private readonly Client _client;
        private readonly object _gate = new();
        private readonly Timer _timer;

        /// <summary>When the operation in progress times out, in ticks of the system; 0 for never.</summary>
        private long _due;

        /// <summary>When the connection closes, for want of an acknowledgement.</summary>
        private long _closing;

        /// <summary>When the timer fires; 0 when it does not.</summary>
        private long _scheduled;
        private bool _operating;

        /// <summary>The token of the operation in progress.</summary>
        private CancellationToken _token;
        private bool _attention;
        private bool _acknowledged;

        public Watch(Client client)
        {
            _client = client;

            // The timer must not keep whatever the caller has in its execution context.
            using (ExecutionContext.SuppressFlow())
            {
                _timer = new Timer(static state => ((Watch)state!).OnTimer(), this, Timeout.Infinite, Timeout.Infinite);
            }
        }

        /// <summary>Whether the response to a request is on its way.</summary>
        public bool IsActive { get; private set; }

        public Interruption Reason { get; private set; }

        /// <summary>An operation starts, which ends when the result is disposed.</summary>
        public Operation Start(TimeSpan timeout, CancellationToken cancellationToken)
        {
            lock (_gate)
            {
                _operating = true;
                _token = cancellationToken;
                _due = timeout > TimeSpan.Zero ? Environment.TickCount64 + (long)timeout.TotalMilliseconds : 0;
                SetTimer();
            }

            var registration = cancellationToken.CanBeCanceled
                ? cancellationToken.UnsafeRegister(static (state, token) => ((Watch)state!).OnCancelled(token), this)
                : default;
            return new Operation(this, registration);
        }

        public void Interrupt(Interruption reason)
        {
            lock (_gate)
            {
                if (!TryInterrupt(reason))
                {
                    return;
                }
            }

            _ = _client.SendAttention();
        }

        /// <summary>
        /// The caller gives up an operation. It may be over when this thread gets here, and the next one is not concerned.
        /// </summary>
        private void OnCancelled(CancellationToken token)
        {
            lock (_gate)
            {
                if (!_operating || _token != token || !TryInterrupt(Interruption.Cancelled))
                {
                    return;
                }
            }

            _ = _client.SendAttention();
        }

        /// <summary>Holds the gate. Returns whether an ATTENTION is to be sent now.</summary>
        private bool TryInterrupt(Interruption reason)
        {
            if (Reason != Interruption.None || !(IsActive || _operating))
            {
                return false;
            }

            Reason = reason;
            _closing = Environment.TickCount64 + (long)_client._options.CancelTimeout.TotalMilliseconds;
            SetTimer();

            // A request that is not all sent goes on, and ResponseStarts from here.
            _attention = IsActive;
            return _attention;
        }

        /// <summary>The request is sent.</summary>
        public void ResponseStarts()
        {
            lock (_gate)
            {
                IsActive = true;
                if (Reason == Interruption.None)
                {
                    return;
                }

                _attention = true;
            }

            _ = _client.SendAttention();
        }

        public void Acknowledged()
        {
            lock (_gate)
            {
                _acknowledged = true;
            }
        }

        /// <summary>A message ends. Returns whether the response does, or an acknowledgement is still to come.</summary>
        public bool ResponseEnds()
        {
            lock (_gate)
            {
                if (_attention && !_acknowledged)
                {
                    return false;
                }

                IsActive = false;
                _attention = _acknowledged = false;
                _closing = 0;
                SetTimer();
                return true;
            }
        }

        public Interruption TakeReason()
        {
            lock (_gate)
            {
                var reason = Reason;
                Reason = Interruption.None;
                return reason;
            }
        }

        public void Dispose() => _timer.Dispose();

        private void Stop()
        {
            lock (_gate)
            {
                _operating = false;
                _token = default;
                _due = 0;
            }
        }

        /// <summary>
        /// Holds the gate. The timer is only ever moved closer: there is an operation for each packet, and most end long
        /// before their time.
        /// </summary>
        private void SetTimer()
        {
            var next = (_due, _closing) switch
            {
                (0, 0) => 0,
                (0, var closing) => closing,
                (var due, 0) => due,
                var (due, closing) => Math.Min(due, closing),
            };
            if (next == 0 || (_scheduled != 0 && _scheduled <= next))
            {
                return;
            }

            _scheduled = next;
            try
            {
                _timer.Change(Math.Clamp(next - Environment.TickCount64, 0, int.MaxValue), Timeout.Infinite);
            }
            catch (ObjectDisposedException)
            {
                // The session closes.
            }
        }

        private void OnTimer()
        {
            lock (_gate)
            {
                _scheduled = 0;
                var now = Environment.TickCount64;
                if (_closing != 0 && _closing <= now)
                {
                    _closing = 0;
                    _client._channel.Transport.Abort();
                    return;
                }

                var timedOut = _due != 0 && _due <= now;
                if (timedOut)
                {
                    _due = 0;
                }

                SetTimer();
                if (!timedOut || !TryInterrupt(Interruption.TimedOut))
                {
                    return;
                }
            }

            _ = _client.SendAttention();
        }

        public readonly struct Operation(Watch watch, CancellationTokenRegistration registration) : IDisposable
        {
            public void Dispose()
            {
                registration.Unregister();
                watch.Stop();
            }
        }
    }
}
