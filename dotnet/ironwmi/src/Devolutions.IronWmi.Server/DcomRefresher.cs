using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.Server;

/// <summary>What a refresher reads: the instance at a path, or the instances of a class and of its subclasses.</summary>
internal sealed record RefreshSource(bool IsEnumeration, string Path);

/// <summary>
/// <c>IWbemRefreshingServices</c> of a namespace. The objects of the classes that the repository defines are refreshed by a
/// remote refresher, which every client that knows the identifier of the refresher shares. The client reads the others itself.
/// </summary>
internal sealed class RefreshingServices(DcomContext context, string ns)
{
    /// <summary>Runs an operation; null when there is none of this number.</summary>
    public byte[]? Respond(ushort opnum, ReadOnlyMemory<byte> stub)
    {
        switch (opnum)
        {
            case RefreshingServicesOpnum.AddObjectToRefresher or RefreshingServicesOpnum.AddEnumToRefresher:
                var add = AddToRefresherRequest.Decode(stub, out _);
                var isEnumeration = opnum == RefreshingServicesOpnum.AddEnumToRefresher;
                return Add(add.Refresher, _ => new RefreshSource(isEnumeration, add.Target));

            case RefreshingServicesOpnum.AddObjectToRefresherByTemplate:
                var template = AddTemplateToRefresherRequest.Decode(stub, out _);
                return Add(
                    template.Refresher,
                    objects => new RefreshSource(false, objects.PathOf(objects.FromClient(template.Template))));

            case RefreshingServicesOpnum.RemoveObjectFromRefresher:
                // As Windows: clients use IWbemRemoteRefresher::StopRefreshing.
                _ = RemoveFromRefresherRequest.Decode(stub, out _);
                return new VersionResponse(RefresherVersion.Server, WbemStatus.NotAvailable).Encode();

            case RefreshingServicesOpnum.GetRemoteRefresher:
                var refresher = context.Refresher(GetRemoteRefresherRequest.Decode(stub, out _).Refresher.Id, ns);
                return new RemoteRefresherResponse(
                    context.Export(refresher, WmiId.IidWbemRemoteRefresher), refresher.Id, WbemStatus.NoError).Encode();

            case RefreshingServicesOpnum.ReconnectRemoteRefresher:
                var reconnect = ReconnectRequest.Decode(stub, out _);
                return new ReconnectResponse(
                    [.. reconnect.Objects.Select(o => Reconnect(reconnect.Refresher, o))], WbemStatus.NoError).Encode();

            default:
                return null;
        }
    }

    private ReconnectResult Reconnect(RefresherId id, ReconnectInfo info)
    {
        try
        {
            var source = new RefreshSource(info.IsEnumeration, info.Path ?? "");
            return new(Add(id, new WmiObjects(context.Repository, ns), source).CancelId, WbemStatus.NoError);
        }
        catch (WbemFailure e)
        {
            return new(0, e.Status);
        }
    }

    private byte[] Add(RefresherId id, Func<WmiObjects, RefreshSource> source)
    {
        try
        {
            var objects = new WmiObjects(context.Repository, ns);
            var added = Add(id, objects, source(objects));
            var template = objects.Decorate(ObjectBlock.Instance(InstanceType.OfClass(added.Class.Clone())));

            // Each answer has a reference of its own: a client that releases that of an earlier one keeps the others.
            RefreshInfo info = added.IsRemote
                ? new RefreshInfo.Remote(
                    context.Export(added.Refresher, WmiId.IidWbemRemoteRefresher), template, added.Refresher.Id)
                { CancelId = added.CancelId }
                : new RefreshInfo.NonHiperf(ns.Replace('/', '\\'), template) { CancelId = added.CancelId };
            return new RefreshInfoResponse(info, WbemStatus.NoError).Encode();
        }
        catch (WbemFailure e)
        {
            return new RefreshInfoResponse(new RefreshInfo.Invalid(e.Status), e.Status).Encode();
        }
    }

    private (RemoteRefresher Refresher, int CancelId, ClassPart Class, bool IsRemote) Add(
        RefresherId id, WmiObjects objects, RefreshSource source)
    {
        var className = source.IsEnumeration ? source.Path : objects.Find(source.Path).ClassName!;
        var definition = objects.Class(className) ?? throw new WbemFailure(WbemStatus.InvalidClass);
        var isRemote = objects.Schema(className) is not null;
        var refresher = context.Refresher(id.Id, ns);
        var cancelId = refresher.Add(source, definition.Current.Class, isRemote)
            ?? throw new WbemFailure(WbemStatus.QuotaViolation);
        return (refresher, cancelId, definition.Current.Class, isRemote);
    }
}

/// <summary><c>IWbemRemoteRefresher</c>.</summary>
/// <param name="repository">The data.</param>
/// <param name="ns">The namespace.</param>
/// <param name="number">Distinguishes it from the others of the server.</param>
internal sealed class RemoteRefresher(Repository repository, string ns, int number) : WmiDcomObject
{
    private readonly object _lock = new();
    private readonly List<Entry> _entries = [];
    private int _lastId;

    public string Namespace => ns;

    /// <summary>Tells a client that asks again whether the objects it added are still there.</summary>
    public Guid Id { get; } = new(number, 0x1F00, 0x4E1D, [.. "IRONWMI\0"u8]);

    /// <summary>Adds an object or an enumeration, and gives its number; null when there are too many.</summary>
    /// <param name="source">What to read.</param>
    /// <param name="template">The class of the template that the client got, which decodes the instances.</param>
    /// <param name="isRemote">Whether this refresher reads it, not the client.</param>
    public int? Add(RefreshSource source, ClassPart template, bool isRemote)
    {
        lock (_lock)
        {
            if (_entries.Count >= WmiDcomServer.MaxRefresherEntries)
            {
                return null;
            }

            _entries.Add(new Entry(++_lastId, source, template, isRemote));
            return _lastId;
        }
    }

    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        switch (opnum)
        {
            case RemoteRefresherOpnum.RemoteRefresh:
                _ = RemoteRefreshRequest.Decode(stub, out _);
                Entry[] entries;
                lock (_lock)
                {
                    entries = [.. _entries.Where(e => e.IsRemote)];
                }

                var objects = new WmiObjects(repository, ns);
                return new(new RemoteRefreshResponse(
                    Array.ConvertAll(entries, e => Refresh(objects, e)), WbemStatus.NoError).Encode());

            case RemoteRefresherOpnum.StopRefreshing:
                var ids = StopRefreshingRequest.Decode(stub, out _).CancelIds.ToHashSet();
                lock (_lock)
                {
                    var removed = _entries.RemoveAll(e => ids.Contains(e.Id));
                    return new(Status(removed == ids.Count ? WbemStatus.NoError : WbemStatus.NotFound));
                }

            default:
                throw OutOfRange(opnum);
        }
    }

    /// <summary>The current values of an entry.</summary>
    private RefreshedObject Refresh(WmiObjects objects, Entry entry)
    {
        try
        {
            return entry.Source.IsEnumeration
                ? RefreshedObject.Enumeration(
                    entry.Id, repository.InstancesOf(ns, entry.Source.Path, deep: true).ConvertAll(Project), entry.Class)
                : RefreshedObject.Single(entry.Id, Project(objects.Find(entry.Source.Path)), entry.Class);
        }
        catch (Exception e) when (e is WbemFailure or EncodeException)
        {
            return RefreshedObject.Failed(entry.Id);
        }

        // The class may have changed since the client got the template.
        InstancePart Project(Instance instance)
        {
            var current = objects.Instance(instance);
            var projected = InstanceType.OfClass(entry.Class);
            foreach (var property in entry.Class.Properties)
            {
                if (current.Get(property.Name) is { } value)
                {
                    try
                    {
                        projected.Set(property.Name, value);
                    }
                    catch (PropertyTypeException)
                    {
                        // Stays NULL.
                    }
                }
            }

            return projected.Instance;
        }
    }

    private sealed record Entry(int Id, RefreshSource Source, ClassPart Class, bool IsRemote);
}
