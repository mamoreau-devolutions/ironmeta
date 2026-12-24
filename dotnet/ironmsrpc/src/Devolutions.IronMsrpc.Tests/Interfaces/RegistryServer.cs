using System.Text;
using Devolutions.IronMsrpc.Interfaces.Registry;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>A registry in memory, with one predefined key.</summary>
internal sealed class RegistryServer
{
    private const string LinkValue = "SymbolicLinkValue";

    private int _nextHandle = 1;

    public RegistryServer() => Service = new RpcService(RemoteRegistry.Interface)
        .Serve(RemoteRegistry.OpenLocalMachine, (_, _) => (Open(Root), 0u))
        .Serve(RemoteRegistry.CloseKey, (_, h) =>
            Handles.Remove(h.Uuid) ? (default, 0u) : (h, RegistryStatus.InvalidParameter))
        .Serve(RemoteRegistry.OpenKey, (_, r) =>
        {
            var options = (RegistryKeyOptions)r.Options;
            var key = Find(Handles[r.Key.Uuid], r.SubKey.ToString(), !options.HasFlag(RegistryKeyOptions.OpenLink));
            return key is null ? (default, RegistryStatus.FileNotFound)
                : key.CannotBeOpened ? (default, RegistryStatus.AccessDenied)
                : (Open(key), 0u);
        })
        .Serve(RemoteRegistry.EnumKey, (_, r) =>
        {
            var key = Handles[r.Key.Uuid];
            var name = r.Index < key.SubKeys.Count ? key.SubKeys[(int)r.Index].Name : null;
            var status = key.IsDeleted ? RegistryStatus.KeyDeleted : name is null ? RegistryStatus.NoMoreItems : 0;
            Enumerated?.Invoke(key, r.Index);
            return (status == 0 ? name : default(RrpString), null, 0, status);
        })
        .Serve(RemoteRegistry.QueryValue, (_, r) =>
        {
            var key = Handles[r.Key.Uuid];
            if (key.IsDeleted || !key.Values.TryGetValue(r.Name.ToString(), out var value))
            {
                return (0, null, 0, 0, key.IsDeleted ? RegistryStatus.KeyDeleted : RegistryStatus.FileNotFound);
            }

            var size = (uint)value.Value.Data.Length;
            return size > r.Size
                ? ((uint)value.Value.Type, null, size, 0, RegistryStatus.MoreData)
                : ((uint)value.Value.Type, new(value.Value.Data), size, size, 0u);
        })
        .Serve(RemoteRegistry.SetValue, (_, r) =>
        {
            var (key, name) = (Handles[r.Key.Uuid], r.Name.ToString());
            Changes.Add($"set {key.Name}");
            Setting?.Invoke(name);
            if (key.IsDeleted || (key.Target is not null && name != LinkValue) || RefusesToSet == name)
            {
                return key.IsDeleted ? RegistryStatus.KeyDeleted : RegistryStatus.AccessDenied;
            }

            // Writing a value keeps the case of its name.
            var stored = key.Values.TryGetValue(name, out var old) ? old.Name : name;
            key.Values[name] = (stored, new RegistryValue((RegistryValueType)r.Type, r.Data));
            return 0u;
        })
        .Serve(RemoteRegistry.DeleteValue, (_, r) =>
        {
            Changes.Add($"set {Handles[r.Key.Uuid].Name}");
            return RefusesToDelete == r.Name.ToString() ? RegistryStatus.AccessDenied
                : Handles[r.Key.Uuid].Values.Remove(r.Name.ToString()) ? 0u
                : RegistryStatus.FileNotFound;
        })
        .Serve(RemoteRegistry.DeleteKey, (_, r) =>
        {
            // As Windows, it follows a link: the target is deleted, or there is no such key.
            Changes.Add($"delete {r.SubKey}");
            var key = Find(Handles[r.Key.Uuid], r.SubKey.ToString(), true);
            Deleting?.Invoke(key);
            if (key is null or { IsDeleted: true })
            {
                return RegistryStatus.FileNotFound;
            }

            if (key.SubKeys.Count > 0 || key.CannotBeDeleted)
            {
                return RegistryStatus.AccessDenied;
            }

            key.Delete();
            return 0u;
        });

    public RpcService Service { get; }

    /// <summary>The key <c>\Registry\Machine</c>.</summary>
    public Key Root { get; } = new("Machine", null);

    public Dictionary<Guid, Key> Handles { get; } = [];

    /// <summary>The keys that it was told to delete, or whose values it was told to set or delete.</summary>
    public List<string> Changes { get; } = [];

    public string? RefusesToSet { get; set; }

    public string? RefusesToDelete { get; set; }

    /// <summary>Called after a subkey was listed, and before a key is deleted: somebody else may act then.</summary>
    public Action<Key, uint>? Enumerated { get; set; }

    public Action<Key?>? Deleting { get; set; }

    /// <summary>Called before a value of that name is written.</summary>
    public Action<string>? Setting { get; set; }

    private ContextHandle Open(Key key)
    {
        var handle = new ContextHandle(0, new Guid(_nextHandle++, 0, 0, new byte[8]));
        Handles.Add(handle.Uuid, key);
        return handle;
    }

    private Key? Find(Key key, string path, bool followsLast)
    {
        var names = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < names.Length; i++)
        {
            var next = key.SubKeys.Find(k => k.Name.Equals(names[i], StringComparison.OrdinalIgnoreCase));
            if (next?.Target is { } target && (followsLast || i < names.Length - 1))
            {
                const string Machine = @"\Registry\Machine\";
                next = target.StartsWith(Machine, StringComparison.Ordinal)
                    ? Find(Root, target[Machine.Length..], true)
                    : null;
            }

            if (next is null)
            {
                return null;
            }

            key = next;
        }

        return key;
    }

    public sealed class Key(string name, Key? parent)
    {
        public string Name => name;

        public List<Key> SubKeys { get; } = [];

        public Dictionary<string, (string Name, RegistryValue Value)> Values { get; } =
            new(StringComparer.OrdinalIgnoreCase);

        public bool IsDeleted { get; private set; }

        public bool CannotBeDeleted { get; set; }

        public bool CannotBeOpened { get; set; }

        /// <summary>What a symbolic link points to; null for another key.</summary>
        public string? Target => !IsLink ? null
            : Values.TryGetValue(LinkValue, out var link) ? Encoding.Unicode.GetString(link.Value.Data)
            : "";

        /// <summary>It stays a link without its value too.</summary>
        public bool IsLink { get; private set; }

        public Key Add(string subKey)
        {
            var key = new Key(subKey, this);
            SubKeys.Add(key);
            return key;
        }

        public Key AddLink(string subKey, string target)
        {
            var key = Add(subKey);
            key.IsLink = true;
            key.Values.Add(LinkValue, (LinkValue, new(RegistryValueType.Link, Encoding.Unicode.GetBytes(target))));
            return key;
        }

        public void Delete()
        {
            IsDeleted = true;
            parent!.SubKeys.Remove(this);
        }
    }
}
