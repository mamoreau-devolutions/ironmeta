using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>
/// What a client keeps to recover its session on a new connection ([MS-TDS] 2.2.6.4): the session after the login, and its
/// changes since.
/// </summary>
public sealed class SessionRecovery
{
    private readonly Environment _initial;
    private readonly SortedDictionary<byte, byte[]> _initialStates = [];
    private readonly SortedDictionary<byte, State> _states = [];
    private Environment _current;

    /// <summary>The sequence number reached its maximum: this connection cannot be recovered any more.</summary>
    private bool _exhausted;

    private SessionRecovery(Environment initial, IEnumerable<SessionStateEntry> states)
    {
        _initial = initial;
        _current = initial;
        foreach (var entry in states)
        {
            _initialStates[entry.Id] = entry.Value;
            _states[entry.Id] = new State(entry.Value, IsRecoverable: true);
        }
    }

    /// <summary>Whether the server marked every state recoverable.</summary>
    public bool IsRecoverable => !_exhausted && _states.Values.All(state => state.IsRecoverable);

    /// <summary>The current database.</summary>
    public string? Database => _current.Database;

    /// <summary>
    /// The database a reset returns to. On a recovered connection it is the first login's, not the recovery login's.
    /// </summary>
    public string? InitialDatabase => _initial.Database;

    /// <summary>Starts to follow a session; null when the server does not offer to recover it.</summary>
    public static SessionRecovery? FromLogin(ConnectionResult result)
    {
        if (result.Feature(FeatureId.SessionRecovery) is not { } data)
        {
            return null;
        }

        List<SessionStateEntry> states;
        try
        {
            states = SessionStateEntry.DecodeSet(data);
        }
        catch (WireFormatException)
        {
            return null; // The session cannot be recovered, but it works.
        }

        var recovery = new SessionRecovery(new Environment(result.Database, result.Collation, result.Language), states);
        if (result.SessionState is { } state)
        {
            recovery.OnToken(state);
        }

        return recovery;
    }

    /// <summary>Follows a token of a response.</summary>
    public void OnToken(Token token)
    {
        switch (token)
        {
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Database } text:
                _current = _current with { Database = text.New };
                break;
            case EnvChangeToken.Text { Kind: EnvChangeToken.TextKind.Language } text:
                _current = _current with { Language = text.New };
                break;
            case EnvChangeToken.SqlCollation collation:
                _current = _current with { Collation = collation.New };
                break;
            case EnvChangeToken.ResetConnectionAck:
                Reset();
                break;
            case SessionStateToken state:
                _exhausted |= state.Sequence == uint.MaxValue;
                foreach (var entry in state.Entries)
                {
                    _states[entry.Id] = new State(entry.Value, state.IsRecoverable);
                }

                break;
        }
    }

    /// <summary>Returns to the session after the login, as a reset of the connection does.</summary>
    public void Reset()
    {
        if (_exhausted)
        {
            return;
        }

        _current = _initial;
        _states.Clear();
        foreach (var (id, value) in _initialStates)
        {
            _states[id] = new State(value, IsRecoverable: true);
        }
    }

    /// <summary>The data of the feature in the login that recovers the session: how it started, then what changed.</summary>
    public byte[] FeatureData()
    {
        var changed = _states
            .Where(state => !_initialStates.TryGetValue(state.Key, out var value) || !value.AsSpan().SequenceEqual(state.Value.Value))
            .Select(state => new SessionStateEntry(state.Key, state.Value.Value));
        var feature = new SessionRecoveryFeature(
            new SessionRecoveryData
            {
                Database = _initial.Database,
                Collation = _initial.Collation,
                Language = _initial.Language,
                States = NotEmpty(_initialStates.Select(state => new SessionStateEntry(state.Key, state.Value))),
            },
            new SessionRecoveryData
            {
                Database = _current.Database == _initial.Database ? null : _current.Database,
                Collation = _current.Collation == _initial.Collation ? null : _current.Collation,
                Language = _current.Language == _initial.Language ? null : _current.Language,
                States = NotEmpty(changed),
            });
        return feature.Encode();

        static SessionStateEntry[] NotEmpty(IEnumerable<SessionStateEntry> states) =>
            states.Where(state => state.Value.Length != 0).ToArray();
    }

    private readonly record struct Environment(string? Database, Collation? Collation, string? Language);

    private readonly record struct State(byte[] Value, bool IsRecoverable);
}
