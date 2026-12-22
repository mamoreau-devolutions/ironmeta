using System.Globalization;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Server;

/// <summary>What the objects of a <see cref="WmiDcomServer"/> share.</summary>
internal sealed class DcomContext(DcomServer dcom, Repository repository)
{
    /// <summary>The longest file or machine name kept.</summary>
    private const int MaxNameLength = 1024;

    private readonly object _lock = new();
    private readonly Queue<(string Machine, int ProcessId)> _clients = [];
    private readonly Dictionary<string, RepositorySnapshot> _backups = [];

    /// <summary>The remote refreshers, by the identifiers that clients chose, the last used at the end.</summary>
    private readonly List<(Guid Id, RemoteRefresher Refresher)> _refreshers = [];
    private int _lastRefresher = -1;
    private bool _isPaused;
    private int _generation;

    public Repository Repository => repository;

    public int MaxObjects { get; set; } = 10_000;

    /// <summary>
    /// Changes when the repository is restored: the namespaces that clients opened before are gone ([MS-WMI] 3.1.4.10.2).
    /// </summary>
    public int Generation => Volatile.Read(ref _generation);

    public IReadOnlyList<(string Machine, int ProcessId)> Clients
    {
        get
        {
            lock (_lock)
            {
                return [.. _clients];
            }
        }
    }

    public bool IsPaused
    {
        get
        {
            lock (_lock)
            {
                return _isPaused;
            }
        }
    }

    public IReadOnlyList<string> Backups
    {
        get
        {
            lock (_lock)
            {
                return [.. _backups.Keys.Order(StringComparer.Ordinal)];
            }
        }
    }

    /// <exception cref="RpcException">Too many objects live.</exception>
    public void CheckRoom()
    {
        if (dcom.LiveObjects >= MaxObjects)
        {
            throw RpcException.Fault("a new object", WbemStatus.QuotaViolation.Value);
        }
    }

    /// <summary>A reference to a new object, for its first interface.</summary>
    public ObjRef Export(IDcomObject target, params Guid[] iids)
    {
        CheckRoom();
        return dcom.Export(target, iids, iids[0]);
    }

    public ObjRef ExportServices(string ns) => Export(
        new ServicesObject(this, ns, Generation), WmiId.IidWbemServices, WmiId.IidWbemRefreshingServices);

    /// <param name="source">The results.</param>
    /// <param name="isForwardOnly">Whether they can be read once only.</param>
    public ObjRef ExportEnumerator(ResultSource source, bool isForwardOnly) => Export(
        new EnumeratorObject(this, source, isForwardOnly), WmiId.IidEnumWbemClassObject, WmiId.IidWbemFetchSmartEnum);

    public WbemStatus AddClient(string? machine, int processId)
    {
        if (machine is null || machine.Length > MaxNameLength)
        {
            return WbemStatus.InvalidParameter;
        }

        lock (_lock)
        {
            if (_clients.Count >= WmiDcomServer.MaxRecords)
            {
                _clients.Dequeue();
            }

            _clients.Enqueue((machine, processId));
            return WbemStatus.NoError;
        }
    }

    /// <summary>Keeps a copy of the repository, in place of the one of the same file.</summary>
    public WbemStatus Backup(string file)
    {
        if (file.Length > MaxNameLength)
        {
            return WbemStatus.InvalidParameter;
        }

        file = AsciiCase.ToLower(file);
        lock (_lock)
        {
            if (_backups.Count >= WmiDcomServer.MaxRecords && !_backups.ContainsKey(file))
            {
                return WbemStatus.QuotaViolation;
            }

            _backups[file] = repository.Snapshot();
            return WbemStatus.NoError;
        }
    }

    public WbemStatus Restore(string file, int flags)
    {
        if ((flags & WbemFlags.BackupRestoreForceShutdown) == 0)
        {
            return WbemStatus.InvalidParameter;
        }

        lock (_lock)
        {
            if (!_backups.TryGetValue(AsciiCase.ToLower(file), out var snapshot))
            {
                return WbemStatus.NotFound;
            }

            repository.Restore(snapshot);
            _generation++;
            return WbemStatus.NoError;
        }
    }

    public WbemStatus Pause(bool isPause)
    {
        lock (_lock)
        {
            if (_isPaused == isPause)
            {
                return WbemStatus.InvalidOperation;
            }

            _isPaused = isPause;
            return WbemStatus.NoError;
        }
    }

    /// <summary>The remote refresher of a client's refresher in a namespace, made at its first use.</summary>
    public RemoteRefresher Refresher(Guid id, string ns)
    {
        lock (_lock)
        {
            var index = _refreshers.FindIndex(r => r.Id == id && r.Refresher.Namespace == ns);
            RemoteRefresher refresher;
            if (index >= 0)
            {
                refresher = _refreshers[index].Refresher;
                _refreshers.RemoveAt(index);
            }
            else
            {
                refresher = new RemoteRefresher(repository, ns, ++_lastRefresher);
                if (_refreshers.Count >= WmiDcomServer.MaxRefreshers)
                {
                    _refreshers.RemoveAt(0);
                }
            }

            _refreshers.Add((id, refresher));
            return refresher;
        }
    }
}

/// <summary>
/// An object of the server, on whole stubs: what <see cref="Orpc"/> and the messages of <c>Devolutions.IronWmi.Pdu</c> encode.
/// </summary>
internal abstract class WmiDcomObject : IDcomObject
{
    /// <summary>An <c>ORPCTHIS</c>, in place of the one of the request that the server read already.</summary>
    private static readonly byte[] RequestPrefix = Orpc.EncodeRequest(new OrpcThis(), _ => { });

    /// <summary>The size of an <c>ORPCTHAT</c> without extensions, which the results start with already.</summary>
    private static readonly int ResponsePrefix = Orpc.EncodeResponse(_ => { }).Length;

    public async ValueTask CallAsync(
        RpcCall call, NdrDecoder parameters, NdrEncoder results, CancellationToken cancellationToken)
    {
        // No parameter of these interfaces is aligned to more than 4 bytes.
        parameters.Align(4);
        byte[] stub = [.. RequestPrefix, .. parameters.RemainingMemory.Span];
        var response = await RespondAsync(call.Interface.Uuid, call.Opnum, stub, cancellationToken).ConfigureAwait(false);
        results.WriteBytes(response.AsSpan(ResponsePrefix));
    }

    /// <summary>Runs an operation, on the stub of its request, and gives that of its response.</summary>
    /// <exception cref="RpcException">The fault to answer with.</exception>
    protected abstract ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken);

    protected static RpcException OutOfRange(ushort opnum) => RpcException.Fault(
        string.Create(CultureInfo.InvariantCulture, $"opnum {opnum}"), RpcStatus.NcaSOpRngError);

    protected static byte[] Status(WbemStatus status) => new StatusResponse(status).Encode();
}
