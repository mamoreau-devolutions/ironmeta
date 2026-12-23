using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.Registry;

/// <summary>
/// Deletes a key with all that is under it, which takes a call for each key: from the bottom, with a stack of the keys
/// that are open. See <see cref="RegistryClient.DeleteTreeAsync"/>.
/// </summary>
internal sealed class RegistryTreeDeletion(RegistryClient client, CancellationToken cancellationToken)
{
    /// <summary>How many times the subkeys of a key are listed, when others come while it is emptied.</summary>
    private const int MaxPasses = 4;

    /// <summary>The value of a symbolic link that has its target.</summary>
    private const string LinkValue = "SymbolicLinkValue";

    public async Task RunAsync(RegistryKeyHandle parent, string path)
    {
        var levels = new Stack<Level>();
        try
        {
            levels.Push(await OpenAsync(parent, path, path).ConfigureAwait(false)
                ?? throw Failed(RemoteRegistry.OpenKey.Name, RegistryStatus.FileNotFound, path));
            while (levels.TryPeek(out var level))
            {
                if (level.SubKeys.TryDequeue(out var name))
                {
                    if (levels.Count == RemoteRegistry.MaxDepth)
                    {
                        throw new WireFormatException($"the registry has more than {RemoteRegistry.MaxDepth} levels");
                    }

                    if (await OpenAsync(level.Key, name, $@"{level.Path}\{name}").ConfigureAwait(false) is { } child)
                    {
                        levels.Push(child);
                    }
                }
                else if (await ListAsync(level).ConfigureAwait(false) || await DeleteAsync(level).ConfigureAwait(false))
                {
                    levels.Pop();
                    await level.Key.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
        finally
        {
            await Task.WhenAll(levels.Select(l => l.Key.DisposeAsync().AsTask())).ConfigureAwait(false);
        }
    }

    private static bool IsGone(uint status) => status is RegistryStatus.FileNotFound or RegistryStatus.KeyDeleted;

    private static RpcException Failed(string operation, uint status, string path, Exception? inner = null) =>
        new(RpcError.Status, $"{operation} failed with status 0x{status:X8} for the key {path}", status, inner);

    private static NotSupportedException IsLink(Level level) => new(
        $"the remote registry protocol cannot delete a symbolic link, which was left as it is: {level.Path}");

    /// <summary>Opens a key, a symbolic link itself and not its target; null if there is none.</summary>
    private async Task<Level?> OpenAsync(RegistryKeyHandle parent, string name, string path)
    {
        const RegistryAccess Access = RegistryAccess.EnumerateSubKeys | RegistryAccess.QueryValue;
        try
        {
            var key = await client.OpenKeyAsync(parent, name, Access, RegistryKeyOptions.OpenLink, cancellationToken)
                .ConfigureAwait(false);
            return new Level(parent, name, path, key);
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            return IsGone(e.Status) ? null : throw Failed(RemoteRegistry.OpenKey.Name, e.Status, path, e);
        }
    }

    /// <summary>
    /// Lists the subkeys before any is deleted, since that changes their indexes. Returns whether the key is gone.
    /// </summary>
    private async Task<bool> ListAsync(Level level)
    {
        if (!level.IsStale)
        {
            return false;
        }

        try
        {
            level.IsStale = false;
            level.Passes++;
            foreach (var subKey in await client.GetSubKeysAsync(level.Key, cancellationToken).ConfigureAwait(false))
            {
                // An empty name would be the key itself.
                if (subKey.Name.Length == 0 || subKey.Name.Contains('\\'))
                {
                    throw new WireFormatException("the name of a subkey is empty, or a path");
                }

                level.SubKeys.Enqueue(subKey.Name);
            }

            return false;
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            return IsGone(e.Status) ? true : throw Failed(RemoteRegistry.EnumKey.Name, e.Status, level.Path, e);
        }
    }

    /// <summary>
    /// Deletes a key whose subkeys are deleted. Returns whether it is gone: not when it has other subkeys by now.
    /// </summary>
    private async Task<bool> DeleteAsync(Level level)
    {
        if (level.SubKeys.Count > 0)
        {
            return false;
        }

        // Windows follows a link that it is told to delete: that would delete its target.
        if (await QueryLinkAsync(level).ConfigureAwait(false) == 0)
        {
            throw IsLink(level);
        }

        var status = await DeleteKeyAsync(level).ConfigureAwait(false);
        if (status == RegistryStatus.AccessDenied && level.Passes < MaxPasses)
        {
            // It may have subkeys that were not there, or that a deletion by somebody else hid from the list.
            level.IsStale = true;
            if (await ListAsync(level).ConfigureAwait(false))
            {
                return true;
            }

            if (level.SubKeys.Count > 0)
            {
                return false;
            }
        }

        if (status != 0 && !IsGone(status))
        {
            throw Failed(RemoteRegistry.DeleteKey.Name, status, level.Path);
        }

        // Windows does not find a link that has lost its target either, and that one is still there.
        return status != RegistryStatus.FileNotFound
            || await QueryLinkAsync(level).ConfigureAwait(false) == RegistryStatus.KeyDeleted
            ? true
            : throw IsLink(level);
    }

    /// <summary>Asks for the target of a link: 0 if the key is one, or else the status of its absence.</summary>
    private async Task<uint> QueryLinkAsync(Level level)
    {
        try
        {
            var value = await client.GetValueAsync(level.Key, LinkValue, cancellationToken).ConfigureAwait(false);
            return value.Type == RegistryValueType.Link ? 0 : RegistryStatus.FileNotFound;
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            return IsGone(e.Status) ? e.Status : throw Failed(RemoteRegistry.QueryValue.Name, e.Status, level.Path, e);
        }
    }

    private Task<uint> DeleteKeyAsync(Level level) => client.Rpc.CallAsync(
        RemoteRegistry.DeleteKey, (level.Parent.Value, new RrpString(level.Name)), cancellationToken);

    /// <summary>A key that is open.</summary>
    private sealed class Level(RegistryKeyHandle parent, string name, string path, RegistryKeyHandle key)
    {
        public RegistryKeyHandle Parent => parent;

        /// <summary>Its name under its parent.</summary>
        public string Name => name;

        /// <summary>Its path, for the errors.</summary>
        public string Path => path;

        public RegistryKeyHandle Key => key;

        /// <summary>The subkeys left to delete.</summary>
        public Queue<string> SubKeys { get; } = [];

        /// <summary>Whether to list the subkeys.</summary>
        public bool IsStale { get; set; } = true;

        public int Passes { get; set; }
    }
}
