using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Registry;

/// <summary>
/// The registry of a server, on a connection bound to <see cref="RemoteRegistry.Interface"/>. Open a predefined key,
/// then the keys under it, each with the access that the calls on it need, and dispose the handles. A failed call
/// throws an <see cref="RpcException"/> with its Win32 error (<see cref="RegistryStatus"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class RegistryClient(RpcClient rpc)
{
    /// <summary>How many names are tried for the copy of a value that is renamed.</summary>
    private const int MaxCopyNames = 16;

    /// <summary>How long a rename that failed may take to leave the value as it was.</summary>
    private static readonly TimeSpan UndoTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Room for a class.</summary>
    private const int ClassCapacity = 256;

    /// <summary>Room for the name of a key, of 255 characters at most.</summary>
    private const int KeyNameCapacity = 256;

    /// <summary>Room for the name of a value, of 16383 characters at most.</summary>
    private const int ValueNameCapacity = 16384;

    /// <summary>The first room for the data of a value: a call that needs more is made again.</summary>
    private const uint FirstDataSize = 1024;

    private const uint FirstDescriptorSize = 512;

    /// <summary>Far more subkeys or values than a key has: a server that returns more would never stop.</summary>
    private const uint MaxEntries = 1 << 20;

    /// <summary>What a call asks for by a pointer to it.</summary>
    private static readonly uint? Zero = 0;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>Opens a predefined key.</summary>
    public async Task<RegistryKeyHandle> OpenRootAsync(
        RegistryRoot root,
        RegistryAccess access = RegistryAccess.Read,
        CancellationToken cancellationToken = default)
    {
        var operation = RemoteRegistry.OpenRoot(root);
        var (key, status) = await Rpc.CallAsync(operation, (null, (uint)access), cancellationToken)
            .ConfigureAwait(false);
        return Opened(operation.Name, key, status);
    }

    /// <summary>Opens a key.</summary>
    /// <param name="key">An open key.</param>
    /// <param name="path">The path under it, with <c>\</c> between the names.</param>
    /// <param name="access">What the returned handle allows.</param>
    /// <param name="options">
    /// <see cref="RegistryKeyOptions.OpenLink"/> to open a symbolic link itself, and not its target.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RegistryKeyHandle> OpenKeyAsync(
        RegistryKeyHandle key,
        string path,
        RegistryAccess access = RegistryAccess.Read,
        RegistryKeyOptions options = RegistryKeyOptions.None,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(path);
        var (opened, status) = await Rpc.CallAsync(
            RemoteRegistry.OpenKey,
            (key.Value, new RrpString(path), (uint)options, (uint)access),
            cancellationToken).ConfigureAwait(false);
        return Opened(RemoteRegistry.OpenKey.Name, opened, status);
    }

    /// <summary>
    /// Opens a key, after creating it and its missing parents, with <see cref="RegistryAccess.CreateSubKey"/>.
    /// </summary>
    /// <param name="key">An open key.</param>
    /// <param name="path">The path under it, with <c>\</c> between the names.</param>
    /// <param name="access">What the returned handle allows.</param>
    /// <param name="options">
    /// How to create the key. If it exists, only <see cref="RegistryKeyOptions.OpenLink"/> counts, to open a symbolic
    /// link itself; <see cref="RegistryKeyOptions.CreateLink"/> then fails with
    /// <see cref="RegistryStatus.AlreadyExists"/>.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the key may have been created.</param>
    /// <returns>The key, and whether it is new.</returns>
    public async Task<(RegistryKeyHandle Key, bool IsNew)> CreateKeyAsync(
        RegistryKeyHandle key,
        string path,
        RegistryAccess access = RegistryAccess.Read | RegistryAccess.Write,
        RegistryKeyOptions options = RegistryKeyOptions.None,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(path);
        var (created, disposition, status) = await Rpc.CallAsync(
            RemoteRegistry.CreateKey,
            (key.Value, path, default, (uint)options, (uint)access, null, 0),
            cancellationToken).ConfigureAwait(false);
        return (Opened(RemoteRegistry.CreateKey.Name, created, status), disposition == 1);
    }

    /// <summary>
    /// Deletes a key and its values. Fails with <see cref="RegistryStatus.AccessDenied"/> if it has subkeys.
    /// </summary>
    /// <param name="key">An open key.</param>
    /// <param name="path">The path of the key to delete, under it.</param>
    /// <param name="cancellationToken">Cancels the call; the key may have been deleted.</param>
    public Task DeleteKeyAsync(RegistryKeyHandle key, string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentException.ThrowIfNullOrEmpty(path);
        return ActAsync(RemoteRegistry.DeleteKey, (key.Value, new RrpString(path)), cancellationToken);
    }

    /// <summary>
    /// Deletes a key with all its subkeys. The protocol has no such call: this lists the subkeys, and deletes them from
    /// the bottom, a few calls for each key.
    /// </summary>
    /// <remarks>
    /// A key that somebody else deletes meanwhile is no error. A key that the server refuses to delete fails the call,
    /// with its path in the message, and so does a symbolic link, the key itself or one under it: the protocol cannot
    /// delete a link, so it is neither followed nor changed. The keys deleted before that stay deleted.
    /// </remarks>
    /// <param name="key">An open key.</param>
    /// <param name="path">
    /// The path of the key to delete, under it. Neither it nor a part of it can be empty, which would be that key.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls; a part of the subkeys may have been deleted.</param>
    /// <exception cref="NotSupportedException">There is a symbolic link. The message has its path.</exception>
    public Task DeleteTreeAsync(RegistryKeyHandle key, string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(path);
        CheckName(path, nameof(path));
        if (path.Split('\\').Contains(""))
        {
            throw new ArgumentException("the path of the key to delete is empty or has an empty part", nameof(path));
        }

        return new RegistryTreeDeletion(this, cancellationToken).RunAsync(key, path);
    }

    /// <summary>How many subkeys and values a key has, and when it last changed.</summary>
    public async Task<RegistryKeyInformation> GetInformationAsync(
        RegistryKeyHandle key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var response = await Rpc
            .CallAsync(RemoteRegistry.QueryInfoKey, (key.Value, RrpString.Room(ClassCapacity)), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(RemoteRegistry.QueryInfoKey.Name, response.Status);
        return response.Information;
    }

    /// <summary>The subkeys of a key, one call each.</summary>
    public async Task<IReadOnlyList<RegistrySubKey>> GetSubKeysAsync(
        RegistryKeyHandle key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var keys = new List<RegistrySubKey>();
        for (var index = 0u; index < MaxEntries; index++)
        {
            var (name, @class, time, status) = await Rpc.CallAsync(
                RemoteRegistry.EnumKey,
                (
                    key.Value,
                    index,
                    RrpString.Room(KeyNameCapacity),
                    (RrpString?)RrpString.Room(ClassCapacity),
                    (long?)0),
                cancellationToken).ConfigureAwait(false);
            if (status == RegistryStatus.NoMoreItems)
            {
                return keys;
            }

            RpcException.ThrowIfFailed(RemoteRegistry.EnumKey.Name, status);
            keys.Add(new RegistrySubKey(
                name.ToString(), @class?.ToString() ?? "", WindowsTypes.ToFileTime(time ?? 0)));
        }

        throw Endless(RemoteRegistry.EnumKey.Name);
    }

    /// <summary>The values of a key with their data, one call each.</summary>
    public async Task<IReadOnlyList<RegistryNamedValue>> GetValuesAsync(
        RegistryKeyHandle key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var values = new List<RegistryNamedValue>();
        var room = FirstDataSize;
        while (values.Count < MaxEntries)
        {
            var (name, type, data, size, length, status) = await Rpc.CallAsync(
                RemoteRegistry.EnumValue,
                (key.Value, (uint)values.Count, RrpString.Room(ValueNameCapacity), Zero, Room(room), (uint?)room, Zero),
                cancellationToken).ConfigureAwait(false);
            if (status == RegistryStatus.NoMoreItems)
            {
                return values;
            }

            if (!Grow(status, size, ref room))
            {
                RpcException.ThrowIfFailed(RemoteRegistry.EnumValue.Name, status);
                values.Add(new RegistryNamedValue(name.ToString(), Value(type, data, length)));
            }
        }

        throw Endless(RemoteRegistry.EnumValue.Name);
    }

    /// <summary>
    /// A value of a key. Fails with <see cref="RegistryStatus.FileNotFound"/> if there is none of that name.
    /// </summary>
    /// <param name="key">The key.</param>
    /// <param name="name">The name of the value, empty for the default value.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RegistryValue> GetValueAsync(
        RegistryKeyHandle key, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(name);
        var room = FirstDataSize;
        while (true)
        {
            var (type, data, size, length, status) = await Rpc.CallAsync(
                RemoteRegistry.QueryValue,
                (key.Value, new RrpString(name), Zero, Room(room), (uint?)room, Zero),
                cancellationToken).ConfigureAwait(false);
            if (!Grow(status, size, ref room))
            {
                RpcException.ThrowIfFailed(RemoteRegistry.QueryValue.Name, status);
                return Value(type, data, length);
            }
        }
    }

    /// <summary>Creates or replaces a value, with <see cref="RegistryAccess.SetValue"/>.</summary>
    /// <param name="key">The key.</param>
    /// <param name="name">The name of the value, empty for the default value.</param>
    /// <param name="value">Its type and data.</param>
    /// <param name="cancellationToken">Cancels the call; the value may have been set.</param>
    public Task SetValueAsync(
        RegistryKeyHandle key, string name, RegistryValue value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(value);
        return ActAsync(
            RemoteRegistry.SetValue,
            (key.Value, new RrpString(name), (uint)value.Type, value.Data, (uint)value.Data.Length),
            cancellationToken);
    }

    /// <summary>Deletes a value, with <see cref="RegistryAccess.SetValue"/>.</summary>
    public Task DeleteValueAsync(RegistryKeyHandle key, string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(name);
        return ActAsync(RemoteRegistry.DeleteValue, (key.Value, new RrpString(name)), cancellationToken);
    }

    /// <summary>
    /// Renames a value, with <see cref="RegistryAccess.QueryValue"/> and <see cref="RegistryAccess.SetValue"/>. The
    /// protocol has no such call: this writes a copy, then deletes the old value. Fails with
    /// <see cref="RegistryStatus.AlreadyExists"/> if there is a value of the new name.
    /// </summary>
    /// <remarks>
    /// The names of values ignore case, and writing a value keeps the case that its name has. To change the case only,
    /// the value is deleted before it is written, with a copy beside it all the while, named
    /// <c>ironmsrpc-rename-</c> and a number: a connection that breaks in between leaves the copy.
    /// </remarks>
    /// <param name="key">The key.</param>
    /// <param name="name">The name of the value, empty for the default value.</param>
    /// <param name="newName">Its new name. Nothing is done if it is the same.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task RenameValueAsync(
        RegistryKeyHandle key, string name, string newName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(name);
        ArgumentNullException.ThrowIfNull(newName);
        CheckName(name, nameof(name));
        CheckName(newName, nameof(newName));
        if (name == newName)
        {
            return;
        }

        var value = await GetValueAsync(key, name, cancellationToken).ConfigureAwait(false);
        var isSameValue = name.Equals(newName, StringComparison.OrdinalIgnoreCase);
        var copy = newName;
        for (var i = 0; isSameValue; i++)
        {
            copy = $"ironmsrpc-rename-{i}";
            if (i == MaxCopyNames - 1 || await IsFreeAsync(copy).ConfigureAwait(false))
            {
                break;
            }
        }

        await CheckIsFreeAsync(copy).ConfigureAwait(false);
        await SetValueAsync(key, copy, value, cancellationToken).ConfigureAwait(false);
        try
        {
            await DeleteValueAsync(key, name, cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e) when (e.Error == RpcError.Status)
        {
            // The server refused: the old value is there.
            await UndoAsync(false).ConfigureAwait(false);
            throw;
        }

        if (isSameValue)
        {
            try
            {
                // The server may not agree that the two names are the same.
                await CheckIsFreeAsync(newName).ConfigureAwait(false);
                await SetValueAsync(key, newName, value, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception)
            {
                await UndoAsync(true).ConfigureAwait(false);
                throw;
            }

            await DeleteValueAsync(key, copy, cancellationToken).ConfigureAwait(false);
        }

        // Also after a cancellation, so with a time of its own. The copy stays if the value cannot be put back.
        async Task UndoAsync(bool isDeleted)
        {
            using var timeout = new CancellationTokenSource(UndoTimeout);
            try
            {
                if (isDeleted)
                {
                    await SetValueAsync(key, name, value, timeout.Token).ConfigureAwait(false);
                }

                await DeleteValueAsync(key, copy, timeout.Token).ConfigureAwait(false);
            }
            catch (Exception e) when (e is RpcException or OperationCanceledException or WireFormatException)
            {
                // The first error is the one to tell.
            }
        }

        async Task CheckIsFreeAsync(string free)
        {
            if (!await IsFreeAsync(free).ConfigureAwait(false))
            {
                RpcException.ThrowIfFailed(nameof(RenameValueAsync), RegistryStatus.AlreadyExists);
            }
        }

        async Task<bool> IsFreeAsync(string free)
        {
            var (_, _, _, _, status) = await Rpc.CallAsync(
                RemoteRegistry.QueryValue,
                (key.Value, new RrpString(free), Zero, Room(FirstDataSize), (uint?)FirstDataSize, Zero),
                cancellationToken).ConfigureAwait(false);
            if (status is not (RegistryStatus.FileNotFound or RegistryStatus.MoreData))
            {
                RpcException.ThrowIfFailed(RemoteRegistry.QueryValue.Name, status);
            }

            return status == RegistryStatus.FileNotFound;
        }
    }

    /// <summary>
    /// The security descriptor of a key, self-relative (MS-DTYP 2.4.6), with <see cref="RegistryAccess.ReadControl"/>.
    /// </summary>
    public async Task<byte[]> GetSecurityAsync(
        RegistryKeyHandle key,
        RegistrySecurityParts parts =
            RegistrySecurityParts.Owner | RegistrySecurityParts.Group | RegistrySecurityParts.Dacl,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var room = FirstDescriptorSize;
        while (true)
        {
            var request = new RpcSecurityDescriptor { Descriptor = Room(room), BufferSize = room };
            var (descriptor, status) = await Rpc
                .CallAsync(RemoteRegistry.GetKeySecurity, (key.Value, (uint)parts, request), cancellationToken)
                .ConfigureAwait(false);
            if (!Grow(status, descriptor.BufferSize, ref room))
            {
                RpcException.ThrowIfFailed(RemoteRegistry.GetKeySecurity.Name, status);
                return descriptor.Descriptor?.Items ?? [];
            }
        }
    }

    /// <summary>The version of the registry of the server: 5 on current Windows.</summary>
    public async Task<uint> GetVersionAsync(RegistryKeyHandle key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        var (version, status) = await Rpc.CallAsync(RemoteRegistry.GetVersion, key.Value, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(RemoteRegistry.GetVersion.Name, status);
        return version;
    }

    /// <summary>Writes the changes of a key to disk now, rather than soon.</summary>
    public Task FlushKeyAsync(RegistryKeyHandle key, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(key);
        return ActAsync(RemoteRegistry.FlushKey, key.Value, cancellationToken);
    }

    private static ConformantVaryingArray<byte> Room(uint size) => new([], size);

    /// <summary>
    /// Whether to call again, with more room. It at least doubles, for a server that does not say how much it needs, or
    /// that would ask for one more byte each time.
    /// </summary>
    private static bool Grow(uint status, uint? needed, ref uint room)
    {
        if (status is not (RegistryStatus.MoreData or RegistryStatus.InsufficientBuffer)
            || room >= RemoteRegistry.MaxDataSize
            || needed > RemoteRegistry.MaxDataSize)
        {
            return false;
        }

        room = Math.Min(Math.Max(needed ?? 0, room * 2), RemoteRegistry.MaxDataSize);
        return true;
    }

    private static RegistryValue Value(uint? type, ConformantVaryingArray<byte>? data, uint? length)
    {
        var bytes = data?.Items ?? [];
        return new(
            (RegistryValueType)(type ?? 0), (length ?? 0) < bytes.Length ? bytes[..(int)(length ?? 0)] : bytes);
    }

    private static WireFormatException Endless(string operation) =>
        new($"{operation} did not end after {MaxEntries} entries");

    private RegistryKeyHandle Opened(string operation, ContextHandle key, uint status)
    {
        RpcException.ThrowIfFailed(operation, status);
        return new RegistryKeyHandle(Rpc, key);
    }

    /// <summary>The server stops reading a name at a null character, and would take it for another one.</summary>
    private static void CheckName(string name, string parameter)
    {
        if (name.Contains('\0'))
        {
            throw new ArgumentException("a name of the registry has a null character", parameter);
        }
    }

    private async Task ActAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken)
    {
        var status = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
    }
}
