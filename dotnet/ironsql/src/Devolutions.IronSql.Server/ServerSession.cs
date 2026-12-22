using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>A statement prepared on a session.</summary>
public sealed record PreparedStatement(string Sql, string Declarations);

/// <summary>
/// What the server knows of a connection; with MARS, of one of its sessions, which share the login, the session number
/// and the transaction. Only for use while a request of the session is being answered.
/// </summary>
public sealed class ServerSession
{
    private readonly Transaction _transaction;
    private readonly string _initialDatabase;
    private readonly string _initialLanguage;
    private readonly SortedDictionary<byte, byte[]> _initialStates;
    private readonly Dictionary<int, PreparedStatement> _prepared;
    private readonly SortedSet<byte> _changedStates = [];
    private SortedDictionary<byte, byte[]> _states;
    private int _nextHandle = 1;
    private uint _stateSequence;

    internal ServerSession(
        ushort id,
        LoginInfo info,
        IReadOnlyList<SessionStateEntry> initialStates,
        ClientIdentity? identity)
    {
        Id = id;
        LoginInfo = info;
        Identity = identity;
        Database = info.Database;
        Language = info.Language;

        // A login that recovers a session names only what changed, besides how it started.
        _initialDatabase = info.Recovered?.Initial.Database ?? info.Database;
        _initialLanguage = info.Recovered?.Initial.Language ?? info.Language;
        _initialStates = [];
        if (info.SessionRecovery)
        {
            Restore(_initialStates, info.Recovered?.Initial.States ?? initialStates);
        }

        _states = new SortedDictionary<byte, byte[]>(_initialStates);
        Restore(_states, info.Recovered?.Current.States ?? []);
        _prepared = [];
        _transaction = new Transaction((ulong)id << 32);
    }

    /// <summary>A MARS session of the same connection, with its own copy of what is not shared.</summary>
    private ServerSession(ServerSession other)
    {
        Id = other.Id;
        LoginInfo = other.LoginInfo;
        Identity = other.Identity;
        Database = other.Database;
        Language = other.Language;
        IsRecoverable = other.IsRecoverable;
        _transaction = other._transaction;
        _initialDatabase = other._initialDatabase;
        _initialLanguage = other._initialLanguage;
        _initialStates = other._initialStates;
        _states = new SortedDictionary<byte, byte[]>(other._states);
        _prepared = new Dictionary<int, PreparedStatement>(other._prepared);
        _nextHandle = other._nextHandle;
    }

    /// <summary>The session number (<c>@@SPID</c>).</summary>
    public ushort Id { get; }

    public LoginInfo LoginInfo { get; }

    /// <summary>Who the client is, when an <see cref="ILoginAuthenticator"/> verified it.</summary>
    public ClientIdentity? Identity { get; }

    public string Database { get; private set; }

    public string Language { get; private set; }

    /// <summary>The session this connection recovered, as the client sent it.</summary>
    public SessionRecoveryFeature? Recovered => LoginInfo.Recovered;

    /// <summary>
    /// The query notification the current request subscribes to ([MS-TDS] 2.2.5.3.1): the server is to notify it when
    /// the results of the queries change.
    /// </summary>
    public QueryNotification? QueryNotification { get; internal set; }

    /// <summary>The descriptor of the active transaction; null when there is none.</summary>
    public ulong? TransactionDescriptor => CurrentTransaction is > 0 and var current ? current : null;

    /// <summary>How many times the client reset the connection.</summary>
    public int Resets { get; private set; }

    public IReadOnlyDictionary<int, PreparedStatement> Prepared => _prepared;

    /// <summary>
    /// Whether clients may recover the session. They are told with the state of the session, at the end of the
    /// response.
    /// </summary>
    public bool IsRecoverable { get; private set; } = true;

    /// <summary>The number the requests of the client must give: 0 without a transaction.</summary>
    internal ulong CurrentTransaction
    {
        get => Interlocked.Read(ref _transaction.Current);
        set => Interlocked.Exchange(ref _transaction.Current, value);
    }

    /// <summary>Whether the client must send the data of an <c>INSERT BULK</c>, or abandon it.</summary>
    internal bool ExpectsBulkLoad { get; set; }

    /// <summary>
    /// A value of the state of the session (a SET option, for instance), opaque to clients; null when it has none.
    /// </summary>
    public byte[]? GetState(byte id) => _states.GetValueOrDefault(id);

    /// <summary>
    /// Changes a value of the state of the session. The clients that negotiated session recovery are told at the end of
    /// the response, and send it back to restore the session on a new connection.
    /// </summary>
    public void SetState(byte id, byte[] value)
    {
        _states[id] = value;
        _changedStates.Add(id);
    }

    public void SetRecoverable(bool recoverable)
    {
        IsRecoverable = recoverable;
        if (_changedStates.Count == 0)
        {
            // This travels with values only: send them again.
            _changedStates.UnionWith(_states.Keys);
        }
    }

    /// <summary>Starts a transaction, as <c>BEGIN TRANSACTION</c> does. The reply tells the client.</summary>
    public Reply BeginTransaction()
    {
        var descriptor = Interlocked.Increment(ref _transaction.Last);
        CurrentTransaction = descriptor;
        return new Reply.EnvChange(new EnvChangeToken.Transaction(EnvChangeToken.TransactionKind.Begin, descriptor));
    }

    internal ServerSession CreateMarsSession() => new(this);

    /// <summary>The SESSIONSTATE token for what changed since the last one; null when nothing did.</summary>
    internal SessionStateToken? TakeStateUpdate()
    {
        if (!LoginInfo.SessionRecovery || _changedStates.Count == 0)
        {
            return null;
        }

        var entries = _changedStates.Select(id => new SessionStateEntry(id, _states[id])).ToArray();
        _changedStates.Clear();
        var token = new SessionStateToken(_stateSequence, IsRecoverable, entries);
        _stateSequence = Math.Max(_stateSequence, unchecked(_stateSequence + 1)); // Stays at the last number.
        return token;
    }

    internal void Reset(bool keepTransaction)
    {
        if (!keepTransaction)
        {
            CurrentTransaction = 0;
        }

        Database = _initialDatabase;
        Language = _initialLanguage;
        _prepared.Clear();
        Resets++;

        // Both sides go back to the initial state of the session ([MS-TDS] 2.2.6.4).
        _states = new SortedDictionary<byte, byte[]>(_initialStates);
        _changedStates.Clear();
        IsRecoverable = true;
    }

    /// <summary>Follows a change the client is told about.</summary>
    internal void Apply(EnvChangeToken change)
    {
        switch (change)
        {
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Database } text:
                Database = text.New;
                break;
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Language } text:
                Language = text.New;
                break;
            case EnvChangeToken.Transaction { Kind: EnvChangeToken.TransactionKind.Begin } transaction:
                CurrentTransaction = transaction.Descriptor;
                break;
            case EnvChangeToken.Transaction
            {
                Kind: EnvChangeToken.TransactionKind.Commit or
                    EnvChangeToken.TransactionKind.Rollback or
                    EnvChangeToken.TransactionKind.Ended or
                    EnvChangeToken.TransactionKind.Defect,
            }:
                CurrentTransaction = 0;
                break;
        }
    }

    internal int Prepare(string sql, string declarations)
    {
        var handle = _nextHandle++;
        _prepared[handle] = new PreparedStatement(sql, declarations);
        return handle;
    }

    internal bool Unprepare(int handle) => _prepared.Remove(handle);

    private static void Restore(SortedDictionary<byte, byte[]> states, IReadOnlyList<SessionStateEntry> entries)
    {
        foreach (var entry in entries)
        {
            states[entry.Id] = entry.Value;
        }
    }

    /// <summary>The transaction of a connection: its descriptor (0 for none), and the last one given.</summary>
    private sealed class Transaction(ulong last)
    {
        public ulong Current;
        public ulong Last = last;
    }
}
