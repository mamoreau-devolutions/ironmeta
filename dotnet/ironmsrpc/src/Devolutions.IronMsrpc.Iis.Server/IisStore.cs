using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Iis.Server;

/// <summary>
/// An IIS of tests: its configuration in memory, as trees of <see cref="IisNode"/>, that DCOM clients administer.
/// </summary>
/// <remarks>
/// Each manager that a client activates has its own copy of the sections it reads, which a commit writes back.
/// </remarks>
public sealed class IisStore
{
    /// <summary>By section and configuration path, in lower case.</summary>
    private readonly SortedDictionary<(string Section, string Path), IisNode> _sections = [];

    private readonly List<(string Method, string Name)> _executed = [];

    /// <summary>The elements that clients hold, by OID, to know the one that <c>AddElement</c> gets.</summary>
    private readonly Dictionary<ulong, WeakReference<IisNode>> _elements = [];

    /// <summary>The methods that ran, each with the name of its application pool or site.</summary>
    public IReadOnlyList<(string Method, string Name)> Executed
    {
        get
        {
            lock (Lock)
            {
                return [.. _executed];
            }
        }
    }

    /// <summary>Held for the whole of a call: the elements of all managers.</summary>
    internal object Lock { get; } = new();

    /// <summary>Sets a section at a configuration path.</summary>
    public void SetSection(string section, string path, IisNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        lock (Lock)
        {
            _sections[Key(section, path)] = node.Clone();
        }
    }

    /// <summary>
    /// A copy of a section as it was committed, at <paramref name="path"/> or the closest path above it, or null.
    /// </summary>
    public IisNode? GetSection(string section, string path)
    {
        var key = Key(section, path);
        lock (Lock)
        {
            while (true)
            {
                if (_sections.TryGetValue(key, out var node))
                {
                    return node.Clone();
                }

                var end = key.Path.LastIndexOf('/');
                if (end < 0)
                {
                    return null;
                }

                key.Path = key.Path[..end];
            }
        }
    }

    /// <summary>
    /// The DCOM server of this configuration. Give it its endpoint, and its services to an <see cref="RpcServer"/>.
    /// </summary>
    public DcomServer CreateServer()
    {
        var server = new DcomServer();
        IDcomObject Create(bool isWritable) =>
            new IisObject(new IisManager(this, server, isWritable), new IisTarget.Manager());
        return server
            .Add(new(AppHostId.ClsidAdminManager, [AppHostId.IidAdminManager], () => Create(false)))
            .Add(new(
                AppHostId.ClsidWritableAdminManager,
                [AppHostId.IidAdminManager, AppHostId.IidWritableAdminManager],
                () => Create(true)))
            .AddInterfaces(
                AppHostId.IidElement,
                AppHostId.IidElementCollection,
                AppHostId.IidChildElementCollection,
                AppHostId.IidPropertyCollection,
                AppHostId.IidProperty,
                AppHostId.IidMethodCollection,
                AppHostId.IidMethod,
                AppHostId.IidMethodInstance);
    }

    internal static (string Section, string Path) Key(string section, string path)
    {
        ArgumentNullException.ThrowIfNull(section);
        ArgumentNullException.ThrowIfNull(path);
        return (section.ToLowerInvariant(), path.ToLowerInvariant());
    }

    internal IEnumerable<string> SectionNames() => _sections.Keys.Select(key => key.Section).Distinct();

    /// <summary>Remembers the element that a client got.</summary>
    internal void Know(ulong oid, IisNode element) => _elements[oid] = new(element);

    internal IisNode? FindElement(ulong oid) =>
        _elements.TryGetValue(oid, out var known) && known.TryGetTarget(out var element) ? element : null;

    /// <summary>Notes a method that ran, and the state it leaves, which no commit has to write.</summary>
    internal void Ran(string method, IisNode element, string? state)
    {
        _executed.Add((method, element.Key));
        if (state is null)
        {
            return;
        }

        element.Set("state", state);
        foreach (var item in _sections.Values.SelectMany(section => section.Items ?? []))
        {
            if (item.Name == element.Name && item.Key.Equals(element.Key, StringComparison.OrdinalIgnoreCase))
            {
                item.Set("state", state);
            }
        }
    }
}

/// <summary>A manager that a client activated.</summary>
internal sealed class IisManager(IisStore store, DcomServer server, bool isWritable)
{
    private readonly Dictionary<(string Section, string Path), IisNode> _sections = [];

    public IisStore Store => store;

    public DcomServer Server => server;

    public bool IsWritable => isWritable;

    /// <summary>Whether changes wait for a commit.</summary>
    public bool IsChanged { get; set; }

    public string CommitPath { get; set; } = AppHostPath.Server;

    public IisNode? GetSection(string section, string path)
    {
        var key = IisStore.Key(section, path);
        if (!_sections.TryGetValue(key, out var node) && store.GetSection(section, path) is { } committed)
        {
            _sections.Add(key, node = committed);
        }

        return node;
    }

    public void Commit()
    {
        foreach (var ((section, path), node) in _sections)
        {
            store.SetSection(section, path, node);
        }

        IsChanged = false;
    }
}
