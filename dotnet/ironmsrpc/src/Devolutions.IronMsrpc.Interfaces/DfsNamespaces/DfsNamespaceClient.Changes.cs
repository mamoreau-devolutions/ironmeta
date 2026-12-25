using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Management = Devolutions.IronMsrpc.Interfaces.DfsNamespaces.DfsNamespaceManagement;

namespace Devolutions.IronMsrpc.Interfaces.DfsNamespaces;

/// <summary>The changes. The shared folders themselves always stay.</summary>
public sealed partial class DfsNamespaceClient
{
    /// <summary>Creates a folder with its first target.</summary>
    /// <param name="path">The path of the folder: <c>\\server or domain\namespace\folder</c>.</param>
    /// <param name="server">The server of the target.</param>
    /// <param name="share">The share, and the path in it if there is one.</param>
    /// <param name="comment">A description.</param>
    /// <param name="isUnchecked">Take a target that does not exist: the server may look whether it does.</param>
    /// <param name="cancellationToken">Cancels the call; the folder may have been created.</param>
    public Task CreateFolderAsync(
        string path,
        string server,
        string share,
        string comment = "",
        bool isUnchecked = false,
        CancellationToken cancellationToken = default) =>
        AddAsync(
            path,
            server,
            share,
            comment,
            DfsAddOptions.NewFolder | (isUnchecked ? DfsAddOptions.Unchecked : 0),
            cancellationToken);

    /// <summary>Adds a target to a folder. When there is no such folder, the server creates it.</summary>
    /// <param name="folder">The path of the folder.</param>
    /// <param name="server">The server of the target.</param>
    /// <param name="share">The share, and the path in it if there is one.</param>
    /// <param name="isUnchecked">Take a target that does not exist: the server may look whether it does.</param>
    /// <param name="cancellationToken">Cancels the call; the target may have been added.</param>
    public Task AddTargetAsync(
        string folder,
        string server,
        string share,
        bool isUnchecked = false,
        CancellationToken cancellationToken = default) =>
        AddAsync(
            folder, server, share, null, isUnchecked ? DfsAddOptions.Unchecked : DfsAddOptions.None, cancellationToken);

    /// <summary>Removes a folder from the namespace, with all its targets.</summary>
    public Task RemoveFolderAsync(string path, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return ChangeAsync(Management.Remove, (path, null, null), cancellationToken);
    }

    /// <summary>Removes a target from a folder. The folder goes with its last target.</summary>
    public Task RemoveTargetAsync(
        string folder, string server, string share, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(folder);
        ArgumentException.ThrowIfNullOrEmpty(server);
        ArgumentException.ThrowIfNullOrEmpty(share);
        return ChangeAsync(Management.Remove, (folder, server, share), cancellationToken);
    }

    /// <summary>
    /// Gives a folder another path in the same namespace, or does so for all the folders below a path.
    /// </summary>
    /// <param name="path">The path now.</param>
    /// <param name="newPath">The new path.</param>
    /// <param name="replace">Take the place of a folder that has the new path.</param>
    /// <param name="cancellationToken">Cancels the call; the folder may have been moved.</param>
    public Task MoveFolderAsync(
        string path, string newPath, bool replace = false, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(newPath);
        return ChangeAsync(
            Management.Move, (path, newPath, replace ? Management.MoveReplace : 0), cancellationToken);
    }

    /// <summary>Sets the comment of a root or a folder.</summary>
    public Task SetCommentAsync(string path, string comment, CancellationToken cancellationToken = default) =>
        SetAsync(path, 100, new() { Comment = comment }, cancellationToken);

    /// <summary>Sets the state of a root or a folder.</summary>
    public Task SetStateAsync(string path, DfsState state, CancellationToken cancellationToken = default) =>
        SetAsync(path, 101, new() { State = state }, cancellationToken);

    /// <summary>Sets how long clients keep the targets of a root or a folder, in whole seconds.</summary>
    /// <exception cref="ArgumentException">It is negative, or less than a second and not 0.</exception>
    public Task SetTimeToLiveAsync(
        string path, TimeSpan timeToLive, CancellationToken cancellationToken = default) =>
        SetAsync(path, 102, new() { TimeToLive = CheckTimeToLive(timeToLive) }, cancellationToken);

    /// <summary>Sets the properties of a root or a folder that are in a mask; the others stay.</summary>
    public Task SetPropertiesAsync(
        string path, DfsProperties mask, DfsProperties values, CancellationToken cancellationToken = default) =>
        SetAsync(path, 103, new() { PropertyMask = mask, Properties = values }, cancellationToken);

    /// <summary>
    /// Sets who sees a folder with access-based enumeration: a self-relative security descriptor (MS-DTYP 2.4.6) with only
    /// a DACL. Not for a root, nor in a domain-based namespace in Windows 2000 mode.
    /// </summary>
    public Task SetSecurityDescriptorAsync(
        string folder, byte[] securityDescriptor, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(securityDescriptor);
        CheckSecurityDescriptor(securityDescriptor);
        return SetAsync(folder, 150, new() { SecurityDescriptor = securityDescriptor }, cancellationToken);
    }

    /// <summary>
    /// Sets the comment, the state, the time to live, the properties and, if there is one, the security descriptor of a
    /// root or a folder together.
    /// </summary>
    public Task SetSettingsAsync(string path, DfsSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        CheckTimeToLive(settings.TimeToLive);
        CheckSecurityDescriptor(settings.SecurityDescriptor);
        return SetAsync(path, settings.SecurityDescriptor is null ? 105u : 107, settings, cancellationToken);
    }

    /// <summary>Sets whether clients get a target of a root or a folder.</summary>
    public Task SetTargetStateAsync(
        string path, string server, string share, bool isOnline, CancellationToken cancellationToken = default) =>
        SetTargetAsync(path, server, share, 101, new() { State = TargetState(isOnline) }, cancellationToken);

    /// <summary>Sets the place of a target of a root or a folder among the others.</summary>
    public Task SetTargetPriorityAsync(
        string path,
        string server,
        string share,
        DfsTargetPriority priority,
        CancellationToken cancellationToken = default) =>
        SetTargetAsync(path, server, share, 104, new() { Priority = priority }, cancellationToken);

    /// <summary>Sets whether clients get a target of a root or a folder, and its place, together.</summary>
    public Task SetTargetAsync(
        string path,
        string server,
        string share,
        bool isOnline,
        DfsTargetPriority priority,
        CancellationToken cancellationToken = default) =>
        SetTargetAsync(
            path,
            server,
            share,
            106,
            new() { State = TargetState(isOnline), Priority = priority },
            cancellationToken);

    /// <summary>Creates a domain-based namespace with its first target. Since Windows Server 2008.</summary>
    /// <remarks>
    /// This is one step of several: the client first makes the object of the namespace in the directory, over LDAP, and
    /// lets the server write to it (MS-DFSNM 3.1.4.1.9).
    /// </remarks>
    /// <param name="path"><c>\\domain\name</c>.</param>
    /// <param name="target"><c>\\server\share</c>: a share that must exist on the server that is asked.</param>
    /// <param name="version">1 for Windows 2000 mode, 2 for Windows Server 2008 mode.</param>
    /// <param name="comment">A description.</param>
    /// <param name="cancellationToken">Cancels the call; the namespace may have been created.</param>
    public Task CreateDomainNamespaceAsync(
        string path,
        string target,
        uint version = 2,
        string comment = "",
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(target);
        return ChangeAsync(Management.AddRootTarget, (path, target, version, comment, true, 0u), cancellationToken);
    }

    /// <summary>
    /// Adds a target to the root of a domain-based namespace: the server that is asked then hosts it too. Since Windows
    /// Server 2008.
    /// </summary>
    /// <param name="path"><c>\\domain\name</c>.</param>
    /// <param name="target"><c>\\server\share</c>.</param>
    /// <param name="cancellationToken">Cancels the call; the target may have been added.</param>
    public Task AddRootTargetAsync(string path, string target, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(target);
        return ChangeAsync(Management.AddRootTarget, (path, target, 0u, null, false, 0u), cancellationToken);
    }

    /// <summary>
    /// Removes a target from the root of a domain-based namespace. The namespace goes with its last target. Since Windows
    /// Server 2008.
    /// </summary>
    /// <remarks>
    /// After the last target of a namespace in Windows Server 2008 mode, the client deletes the object that is left in the
    /// directory, over LDAP.
    /// </remarks>
    /// <param name="path"><c>\\domain\name</c>.</param>
    /// <param name="target"><c>\\server\share</c>, of the server that is asked.</param>
    /// <param name="isForced">The server of the target is gone, and the one that is asked is a domain controller.</param>
    /// <param name="cancellationToken">Cancels the call; the target may have been removed.</param>
    public Task RemoveRootTargetAsync(
        string path, string target, bool isForced = false, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(target);
        return ChangeAsync(
            Management.RemoveRootTarget, (path, target, isForced ? Management.RemoveForced : 0), cancellationToken);
    }

    /// <summary>
    /// Creates a stand-alone namespace on the server that is asked, with the name of a share that must exist there.
    /// </summary>
    public Task CreateStandaloneNamespaceAsync(
        string server, string share, string comment = "", CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(server);
        ArgumentException.ThrowIfNullOrEmpty(share);
        return ChangeAsync(Management.AddStandaloneRoot, (server, share, comment, 0u), cancellationToken);
    }

    /// <summary>Removes a stand-alone namespace, with its folders.</summary>
    public Task RemoveStandaloneNamespaceAsync(
        string server, string share, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(server);
        ArgumentException.ThrowIfNullOrEmpty(share);
        return ChangeAsync(Management.RemoveStandaloneRoot, (server, share, 0u), cancellationToken);
    }

    /// <summary>The server would get 0.</summary>
    private static TimeSpan CheckTimeToLive(TimeSpan timeToLive) =>
        timeToLive == TimeSpan.Zero || timeToLive >= TimeSpan.FromSeconds(1)
            ? timeToLive
            : throw new ArgumentOutOfRangeException(nameof(timeToLive), "a time to live of less than a second");

    /// <summary>The server would get none.</summary>
    private static void CheckSecurityDescriptor(byte[]? securityDescriptor)
    {
        if (securityDescriptor is [])
        {
            throw new ArgumentException("an empty security descriptor", nameof(securityDescriptor));
        }
    }

    private static DfsState TargetState(bool isOnline) =>
        (DfsState)(isOnline ? DfsTargetState.Online : DfsTargetState.Offline);

    private Task AddAsync(
        string path,
        string server,
        string share,
        string? comment,
        DfsAddOptions options,
        CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(server);
        ArgumentException.ThrowIfNullOrEmpty(share);
        return ChangeAsync(Management.Add, (path, server, share, comment, (uint)options), cancellationToken);
    }

    private Task SetAsync(string path, uint level, DfsSettings settings, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var info = new LeveledInfo<DfsSettings> { Level = level, Value = settings };
        return ChangeAsync(Management.SetInfo, (path, null, null, level, info), cancellationToken);
    }

    private Task SetTargetAsync(
        string path, string server, string share, uint level, DfsSettings settings, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentException.ThrowIfNullOrEmpty(server);
        ArgumentException.ThrowIfNullOrEmpty(share);
        var info = new LeveledInfo<DfsSettings> { Level = level, Value = settings };
        return ChangeAsync(Management.SetInfo, (path, server, share, level, info), cancellationToken);
    }

    private async Task ChangeAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken) =>
        RpcException.ThrowIfFailed(
            operation.Name, await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false));
}
