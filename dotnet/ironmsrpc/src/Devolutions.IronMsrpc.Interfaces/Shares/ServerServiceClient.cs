using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.Shares;

/// <summary>
/// The shares of a server, and who uses them, on a connection bound to <see cref="ServerService.Interface"/>. A failed
/// call throws an <see cref="RpcException"/> with its Win32 error (<see cref="ServerStatus"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class ServerServiceClient(RpcClient rpc)
{
    /// <summary>How many bytes a page of an enumeration should have.</summary>
    private const uint PreferredLength = 0x1_0000;

    /// <summary>Far more entries than a server has: one that returns more would never stop.</summary>
    private const int MaxEntries = 1 << 20;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The shares, the administrative ones included.</summary>
    /// <param name="withDetails">Their paths and uses too (level 2), which only administrators can read.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IReadOnlyList<ShareInformation>> GetSharesAsync(
        bool withDetails = false, CancellationToken cancellationToken = default) =>
        EnumerateAsync<ShareInformation>(
            ServerService.ShareEnum.Name,
            withDetails ? 2u : 1,
            (info, resume) => Rpc.CallAsync(
                ServerService.ShareEnum, (null, info, PreferredLength, resume), cancellationToken));

    /// <summary>
    /// The shares of directories, without the printers, devices and <c>IPC$</c>. The administrative ones, such as
    /// <c>C$</c>, are there: <see cref="ShareInformation.IsSpecial"/> tells them apart.
    /// </summary>
    /// <param name="withDetails">Their paths and uses too (level 2), which only administrators can read.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<ShareInformation>> GetDiskSharesAsync(
        bool withDetails = false, CancellationToken cancellationToken = default) =>
        [.. (await GetSharesAsync(withDetails, cancellationToken).ConfigureAwait(false)).Where(s => s.IsDisk)];

    /// <summary>A share. Fails with <see cref="ServerStatus.ShareNotFound"/> if there is none of that name.</summary>
    /// <param name="name">Its name.</param>
    /// <param name="withDetails">Its path and uses too (level 2), which only administrators can read.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<ShareInformation> GetShareAsync(
        string name, bool withDetails = false, CancellationToken cancellationToken = default) =>
        GetShareAsync(name, withDetails ? 2u : 1, cancellationToken);

    /// <summary>
    /// A share with its details and its <see cref="ShareInformation.SecurityDescriptor"/> (level 502), which only
    /// administrators can read.
    /// </summary>
    public Task<ShareInformation> GetShareWithSecurityAsync(
        string name, CancellationToken cancellationToken = default) => GetShareAsync(name, 502u, cancellationToken);

    /// <summary>Shares a directory. For administrators.</summary>
    /// <param name="name">The name of the share, of 80 characters at most.</param>
    /// <param name="path">The directory on the server, which must exist.</param>
    /// <param name="remark">A description, of 48 characters at most.</param>
    /// <param name="maxUses">How many users can use the share at once.</param>
    /// <param name="securityDescriptor">
    /// Who may use the share: a self-relative security descriptor (MS-DTYP 2.4.6); the default of the server if null.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the share may have been added.</param>
    public async Task AddShareAsync(
        string name,
        string path,
        string remark = "",
        uint maxUses = ShareInformation.Unlimited,
        byte[]? securityDescriptor = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(path);
        ArgumentNullException.ThrowIfNull(remark);
        CheckDescriptor(securityDescriptor);
        var share = new ShareInformation
        {
            Name = name,
            Path = path,
            Remark = remark,
            MaxUses = maxUses,
            SecurityDescriptor = securityDescriptor,
        };
        var level = securityDescriptor is null ? 2u : 502;
        var (_, status) = await Rpc.CallAsync(
            ServerService.ShareAdd,
            (null, level, new LeveledInfo<ShareInformation> { Level = level, Value = share }, 0),
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServerService.ShareAdd.Name, status);
    }

    /// <summary>Changes the remark of a share.</summary>
    public Task SetShareRemarkAsync(string name, string remark, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(remark);
        return SetShareAsync(name, 1004, new ShareInformation { Remark = remark }, cancellationToken);
    }

    /// <summary>
    /// Changes how many users can use a share at once; <see cref="ShareInformation.Unlimited"/> for no limit. Those
    /// that use it stay.
    /// </summary>
    public Task SetShareMaxUsesAsync(string name, uint maxUses, CancellationToken cancellationToken = default) =>
        SetShareAsync(name, 1006, new ShareInformation { MaxUses = maxUses }, cancellationToken);

    /// <summary>Changes who may use a share.</summary>
    /// <param name="name">The name of the share.</param>
    /// <param name="securityDescriptor">
    /// A self-relative security descriptor (MS-DTYP 2.4.6), which replaces the one of the share.
    /// </param>
    /// <param name="cancellationToken">Cancels the call; the permissions may have changed.</param>
    public Task SetShareSecurityAsync(
        string name, byte[] securityDescriptor, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(securityDescriptor);
        CheckDescriptor(securityDescriptor);
        return SetShareAsync(
            name, 1501, new ShareInformation { SecurityDescriptor = securityDescriptor }, cancellationToken);
    }

    /// <summary>Stops sharing a directory, which stays.</summary>
    public Task DeleteShareAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        return ActAsync(ServerService.ShareDel, (null, name, 0), cancellationToken);
    }

    /// <summary>
    /// The SMB sessions, for administrators. Servers fail with <see cref="ServerStatus.SessionNotFound"/> or
    /// <see cref="ServerStatus.UserNotFound"/> when a filter matches none.
    /// </summary>
    /// <param name="client">Only those of this client: its name or address, with or without <c>\\</c>.</param>
    /// <param name="user">Only those of this user, without its domain.</param>
    /// <param name="withDetails">Also how many files they have open (level 502).</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IReadOnlyList<SessionInformation>> GetSessionsAsync(
        string? client = null,
        string? user = null,
        bool withDetails = false,
        CancellationToken cancellationToken = default) =>
        EnumerateAsync<SessionInformation>(
            ServerService.SessionEnum.Name,
            withDetails ? 502u : 10,
            (info, resume) => Rpc.CallAsync(
                ServerService.SessionEnum,
                (null, ClientName(client), NullIfEmpty(user), info, PreferredLength, resume),
                cancellationToken));

    /// <summary>
    /// Ends all the SMB sessions of a client, of a user, or of a user on a client, which closes their files. That may
    /// include the session of this connection. Fails with <see cref="ServerStatus.SessionNotFound"/> if there is none.
    /// </summary>
    /// <param name="client">The name or address, as <see cref="SessionInformation.Client"/>; any if null.</param>
    /// <param name="user">The user, as <see cref="SessionInformation.User"/>; any if null.</param>
    /// <param name="cancellationToken">Cancels the call; the sessions may have ended.</param>
    /// <exception cref="ArgumentException">Neither is given.</exception>
    public Task CloseSessionsAsync(string? client, string? user, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(client) && string.IsNullOrEmpty(user))
        {
            throw new ArgumentException("a client or a user is needed to close sessions");
        }

        return ActAsync(
            ServerService.SessionDel, (null, ClientName(client), NullIfEmpty(user)), cancellationToken);
    }

    /// <summary>The connections to a share, or those of a client.</summary>
    /// <param name="qualifier">The share, or the client as <c>\\name</c>.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IReadOnlyList<ShareConnection>> GetConnectionsAsync(
        string qualifier, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(qualifier);
        return EnumerateAsync<ShareConnection>(
            ServerService.ConnectionEnum.Name,
            1,
            (info, resume) => Rpc.CallAsync(
                ServerService.ConnectionEnum, (null, qualifier, info, PreferredLength, resume), cancellationToken));
    }

    /// <summary>The files, devices and named pipes that clients have open. For administrators.</summary>
    /// <param name="basePath">Only those whose path on the server starts so.</param>
    /// <param name="user">Only those of this user.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task<IReadOnlyList<OpenFile>> GetOpenFilesAsync(
        string? basePath = null, string? user = null, CancellationToken cancellationToken = default) =>
        EnumerateAsync<OpenFile>(
            ServerService.FileEnum.Name,
            3,
            (info, resume) => Rpc.CallAsync(
                ServerService.FileEnum, (null, basePath, user, info, PreferredLength, resume), cancellationToken));

    /// <summary>
    /// Closes an open file. Its client is not told, and may lose what it has not written. Fails with
    /// <see cref="ServerStatus.FileNotFound"/> if it is no longer open.
    /// </summary>
    /// <param name="id">Its <see cref="OpenFile.Id"/>.</param>
    /// <param name="cancellationToken">Cancels the call; the file may have been closed.</param>
    public Task CloseFileAsync(uint id, CancellationToken cancellationToken = default) =>
        ActAsync(ServerService.FileClose, (null, id), cancellationToken);

    /// <summary>The name, version, type and comment of the server.</summary>
    public async Task<ServerInformation> GetServerInformationAsync(CancellationToken cancellationToken = default)
    {
        var (info, status) = await Rpc.CallAsync(ServerService.ServerGetInfo, (null, 101), cancellationToken)
            .ConfigureAwait(false);
        return Returned(ServerService.ServerGetInfo.Name, info.Value, status);
    }

    /// <summary>The clock of the server.</summary>
    public async Task<ServerTime> GetTimeAsync(CancellationToken cancellationToken = default)
    {
        var (time, status) = await Rpc.CallAsync(ServerService.RemoteTod, null, cancellationToken)
            .ConfigureAwait(false);
        return Returned(ServerService.RemoteTod.Name, time, status);
    }

    /// <summary>
    /// The operations only find a client whose name starts with <c>\\</c>, but do not always return it so.
    /// </summary>
    private static string? ClientName(string? client) =>
        string.IsNullOrEmpty(client) ? null
        : client.StartsWith(@"\\", StringComparison.Ordinal) ? client
        : @"\\" + client;

    /// <summary>A server could take an empty security descriptor for none, which allows everybody.</summary>
    private static void CheckDescriptor(byte[]? securityDescriptor)
    {
        if (securityDescriptor is { Length: 0 })
        {
            throw new ArgumentException("the security descriptor is empty", nameof(securityDescriptor));
        }
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrEmpty(value) ? null : value;

    /// <summary>What an operation that succeeded must return.</summary>
    private static T Returned<T>(string operation, T? value, uint status)
        where T : class
    {
        RpcException.ThrowIfFailed(operation, status);
        return value ?? throw new WireFormatException($"{operation} did not return what it was asked for");
    }

    /// <summary>All the entries, page by page.</summary>
    private static async Task<IReadOnlyList<T>> EnumerateAsync<T>(
        string operation,
        uint level,
        Func<
            LeveledInfo<EntryContainer<T>>,
            uint?,
            Task<(LeveledInfo<EntryContainer<T>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)>> getPage)
    {
        var entries = new List<T>();
        uint? resume = 0;
        while (true)
        {
            var request = new LeveledInfo<EntryContainer<T>> { Level = level, Value = new EntryContainer<T>() };
            var page = await getPage(request, resume).ConfigureAwait(false);
            var added = page.Info.Value?.Entries ?? [];
            entries.AddRange(added);
            if (entries.Count > MaxEntries)
            {
                throw new WireFormatException($"{operation} did not end after {MaxEntries} entries");
            }

            // Without entries or a new resume handle, the server would send the same page for ever.
            var hasProgressed = added.Length > 0 && page.ResumeHandle is not null && page.ResumeHandle != resume;
            if (page.Status != ServerStatus.MoreData || !hasProgressed)
            {
                RpcException.ThrowIfFailed(operation, page.Status);
                return entries;
            }

            resume = page.ResumeHandle;
        }
    }

    private async Task<ShareInformation> GetShareAsync(string name, uint level, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        var (info, status) = await Rpc
            .CallAsync(ServerService.ShareGetInfo, (null, name, level), cancellationToken).ConfigureAwait(false);
        return Returned(ServerService.ShareGetInfo.Name, info.Value, status);
    }

    private async Task SetShareAsync(
        string name, uint level, ShareInformation share, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        var (_, status) = await Rpc.CallAsync(
            ServerService.ShareSetInfo,
            (null, name, level, new LeveledInfo<ShareInformation> { Level = level, Value = share }, 0),
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServerService.ShareSetInfo.Name, status);
    }

    private async Task ActAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken)
    {
        var status = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, status);
    }
}
