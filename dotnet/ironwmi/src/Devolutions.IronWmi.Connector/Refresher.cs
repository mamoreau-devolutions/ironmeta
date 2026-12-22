using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi.Connector;

/// <summary>What to add to a refresher.</summary>
public abstract record RefreshItem
{
    private RefreshItem()
    {
    }

    /// <summary>The path of an object, the class of an enumeration; null for a template without keys.</summary>
    internal string? Target => this switch
    {
        Object o => o.Path,
        Template t => t.Instance.RelativePath(),
        Enumeration e => e.ClassName,
        _ => null,
    };

    /// <summary>The instance at a path.</summary>
    public sealed record Object(string Path) : RefreshItem;

    /// <summary>The instance that has the keys of a template.</summary>
    public sealed record Template(InstanceType Instance) : RefreshItem;

    /// <summary>All the instances of a class.</summary>
    public sealed record Enumeration(string ClassName) : RefreshItem;
}

/// <summary>An object or enumeration of a refresher.</summary>
public sealed class RefreshEntry
{
    internal RefreshEntry(int id, RefreshItem item, RefreshInfo info, InstanceType template)
    {
        Id = id;
        IsEnumeration = item is RefreshItem.Enumeration;
        Path = item.Target;
        FallbackNamespace = (info as RefreshInfo.NonHiperf)?.Namespace;
        Template = template;
        CancelId = info.CancelId;
        RefresherId = (info as RefreshInfo.Remote)?.Id;
    }

    /// <summary>The number that the client gave it.</summary>
    public int Id { get; }

    public bool IsEnumeration { get; }

    /// <summary>The path of the object, or the class of the enumeration; null for a template without keys.</summary>
    public string? Path { get; }

    /// <summary>
    /// Whether the server refreshes it. Otherwise the client reads it, with <c>GetObject</c> or <c>CreateInstanceEnum</c>.
    /// </summary>
    public bool IsRemote => FallbackNamespace is null;

    /// <summary>The namespace where the client reads an entry that is not <see cref="IsRemote"/>.</summary>
    public string? FallbackNamespace { get; }

    /// <summary>An instance with default values, whose class is that of the refreshed instances.</summary>
    public InstanceType Template { get; }

    /// <summary>The number that the server gave it.</summary>
    internal int CancelId { get; set; }

    /// <summary>The remote refresher that gave it: another one gives the same numbers to other entries.</summary>
    internal Guid? RefresherId { get; set; }
}

/// <summary>The current instances of an entry of a refresher.</summary>
/// <param name="Id">The entry.</param>
/// <param name="Instances">
/// The instance of an object, or none if it could not be read; all those of an enumeration.
/// </param>
public sealed record Refreshed(int Id, IReadOnlyList<InstanceType> Instances);

/// <summary>
/// What a client keeps of its refresher ([MS-WMI] 3.2.4.5) between the calls on <c>IWbemRefreshingServices</c> and
/// <c>IWbemRemoteRefresher</c>. Not for concurrent use.
/// </summary>
public sealed class RefresherState
{
    private const string AddName = "IWbemRefreshingServices::AddObjectToRefresher";
    private const string GetRemoteName = "IWbemRefreshingServices::GetRemoteRefresher";
    private const string ReconnectName = "IWbemRefreshingServices::ReconnectRemoteRefresher";
    private const string RefreshName = "IWbemRemoteRefresher::RemoteRefresh";

    private readonly List<RefreshEntry> _entries = [];
    private int _nextId = 1;
    private Guid? _remoteId;

    public RefresherState(RefresherId id)
    {
        ArgumentNullException.ThrowIfNull(id);
        Id = id;
    }

    public RefresherId Id { get; }

    public IReadOnlyList<RefreshEntry> Entries => _entries;

    public RefreshEntry? Entry(int id) => _entries.Find(e => e.Id == id);

    /// <summary>
    /// Adds an object or enumeration, on <c>IWbemRefreshingServices</c>. With a remote entry comes the
    /// <c>IWbemRemoteRefresher</c>, whose references the caller owns, instead of the earlier one.
    /// </summary>
    public WmiOperation<(RefreshEntry Entry, ObjRef? Refresher)> Add(RefreshItem item, WbemContext? context = null)
    {
        var (opnum, encode) = item switch
        {
            RefreshItem.Object o => (
                RefreshingServicesOpnum.AddObjectToRefresher,
                (Func<OrpcThis, byte[]>)new AddToRefresherRequest(Id, o.Path, 0, context).Encode),
            RefreshItem.Template t => (
                RefreshingServicesOpnum.AddObjectToRefresherByTemplate,
                new AddTemplateToRefresherRequest(Id, t.Instance, 0, context).Encode),
            RefreshItem.Enumeration e => (
                RefreshingServicesOpnum.AddEnumToRefresher,
                new AddToRefresherRequest(Id, e.ClassName, 0, context).Encode),
            _ => throw new ArgumentNullException(nameof(item)),
        };
        return new(AddName, opnum, encode, stub => Added(item, RefreshInfoResponse.Decode(stub)));
    }

    private (RefreshEntry Entry, ObjRef? Refresher) Added(RefreshItem item, RefreshInfoResponse response)
    {
        WmiException.ThrowIfFailed(AddName, response.Status);
        EncodingUnit template;
        ObjRef? refresher = null;
        switch (response.Info)
        {
            case RefreshInfo.Remote remote:
                template = remote.Template;
                refresher = remote.Refresher;
                _remoteId = remote.Id;
                break;
            case RefreshInfo.NonHiperf nonHiperf:
                if (item.Target is null)
                {
                    throw new WireFormatException("a template without keys that the server does not refresh");
                }

                template = nonHiperf.Template;
                break;
            default:
                throw new WmiException(AddName, ((RefreshInfo.Invalid)response.Info).Status);
        }

        var instance = template.Object.AsInstance()
            ?? throw new WireFormatException("the template of a refreshed object is a class");
        var entry = new RefreshEntry(_nextId++, item, response.Info, instance);
        _entries.Add(entry);
        return (entry, refresher);
    }

    /// <summary>
    /// The current instances of the remote entries, on <c>IWbemRemoteRefresher</c>. An object that is not one of them, such as
    /// one removed since, is passed over. Entries that the server lost have none until <see cref="Reconnect"/>.
    /// </summary>
    public WmiOperation<IReadOnlyList<Refreshed>> Refresh() => new(
        RefreshName,
        RemoteRefresherOpnum.RemoteRefresh,
        new RemoteRefreshRequest().Encode,
        stub =>
        {
            var response = RemoteRefreshResponse.Decode(stub);
            WmiException.ThrowIfFailed(RefreshName, response.Status);
            var refreshed = new List<Refreshed>();
            foreach (var obj in response.Objects)
            {
                if (_entries.Find(e => IsCurrent(e) && e.CancelId == obj.RequestId) is { } entry)
                {
                    var classPart = entry.Template.Class;
                    refreshed.Add(new Refreshed(
                        entry.Id,
                        [.. obj.Instances(classPart).Select(i => new InstanceType { Class = classPart, Instance = i })]));
                }
            }

            return refreshed;
        });

    /// <summary>
    /// Forgets an entry; for a remote one that the server has, returns the operation that tells it, on
    /// <c>IWbemRemoteRefresher</c>.
    /// </summary>
    /// <exception cref="ArgumentException">There is no such entry.</exception>
    public WmiOperation<WbemStatus>? Remove(int id)
    {
        var entry = Entry(id) ?? throw new ArgumentException($"the refresher has no entry {id}", nameof(id));
        _entries.Remove(entry);
        return IsCurrent(entry)
            ? Operations.Status(
                "IWbemRemoteRefresher::StopRefreshing",
                RemoteRefresherOpnum.StopRefreshing,
                new StopRefreshingRequest([entry.CancelId]).Encode)
            : null;
    }

    /// <summary>
    /// Finds the <c>IWbemRemoteRefresher</c> again, on <c>IWbemRefreshingServices</c>. When it is a new one, it lost the
    /// entries: add them back with <see cref="Reconnect"/>. The caller owns the references.
    /// </summary>
    public WmiOperation<(ObjRef Refresher, bool IsNew)> GetRemoteRefresher() => new(
        GetRemoteName,
        RefreshingServicesOpnum.GetRemoteRefresher,
        new GetRemoteRefresherRequest(Id).Encode,
        stub =>
        {
            var response = RemoteRefresherResponse.Decode(stub);
            WmiException.ThrowIfFailed(GetRemoteName, response.Status);
            var refresher = Operations.Required(GetRemoteName, response.Refresher);
            var isNew = _remoteId != response.Id;
            _remoteId = response.Id;

            // Also when an earlier reconnection did not add them back.
            return (refresher, isNew || _entries.Exists(e => e.IsRemote && !IsCurrent(e)));
        });

    /// <summary>Whether the current remote refresher has the entry.</summary>
    private bool IsCurrent(RefreshEntry entry) => entry.IsRemote && entry.RefresherId == _remoteId;

    /// <summary>
    /// Adds the remote entries back, on <c>IWbemRefreshingServices</c>. It returns those that the server refused, with why;
    /// they are forgotten, and so are the templates without keys.
    /// </summary>
    public WmiOperation<IReadOnlyList<(int Id, WbemStatus Status)>> Reconnect()
    {
        RefreshEntry[] entries = [.. _entries.Where(e => e is { IsRemote: true, Path: not null })];
        return new(
            ReconnectName,
            RefreshingServicesOpnum.ReconnectRemoteRefresher,
            new ReconnectRequest(Id, [.. entries.Select(e => new ReconnectInfo(e.IsEnumeration, e.Path))]).Encode,
            stub =>
            {
                var response = ReconnectResponse.Decode(stub);
                WmiException.ThrowIfFailed(ReconnectName, response.Status);
                if (response.Results.Count != entries.Length)
                {
                    throw new WireFormatException(
                        $"{ReconnectName}: {response.Results.Count} results for {entries.Length} objects");
                }

                var failed = new List<(int Id, WbemStatus Status)>();
                foreach (var (entry, result) in entries.Zip(response.Results))
                {
                    if (result.Status.IsError)
                    {
                        failed.Add((entry.Id, result.Status));
                        _entries.Remove(entry);
                    }
                    else
                    {
                        entry.CancelId = result.CancelId;
                        entry.RefresherId = _remoteId;
                    }
                }

                _entries.RemoveAll(e => e is { IsRemote: true, Path: null });
                return failed;
            });
    }
}
