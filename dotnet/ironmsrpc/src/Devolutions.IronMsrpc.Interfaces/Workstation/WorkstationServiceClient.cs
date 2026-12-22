using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Shares;

namespace Devolutions.IronMsrpc.Interfaces.Workstation;

/// <summary>
/// The name, version, domain and logged-on users of a machine, on a connection bound to
/// <see cref="WorkstationService.Interface"/>. It only reads. Windows offers it on the named pipe
/// <see cref="WorkstationService.Pipe"/> only, with <c>AuthLevel.None</c>: it refuses RPC authentication, and the SMB
/// session has the caller. A failed call throws an <see cref="RpcException"/> with its Win32 error
/// (<see cref="WorkstationStatus"/>).
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class WorkstationServiceClient(RpcClient rpc)
{
    /// <summary>How many bytes a page of an enumeration should have.</summary>
    private const uint PreferredLength = 0x1_0000;

    /// <summary>Far more entries than a machine has: one that returns more would never stop.</summary>
    private const int MaxEntries = 1 << 20;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The name, domain and version of the machine.</summary>
    public async Task<WorkstationInformation> GetInformationAsync(CancellationToken cancellationToken = default)
    {
        var (info, status) = await Rpc.CallAsync(WorkstationService.GetInfo, (null, 100), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WorkstationService.GetInfo.Name, status);
        return info.Value
            ?? throw new WireFormatException($"{WorkstationService.GetInfo.Name} did not return what it was asked for");
    }

    /// <summary>The users logged on. For administrators. A user is there once for each logon.</summary>
    public Task<IReadOnlyList<LoggedOnUser>> GetLoggedOnUsersAsync(CancellationToken cancellationToken = default) =>
        EnumerateAsync(WorkstationService.UserEnum, 1, cancellationToken);

    /// <summary>The transports that the SMB client of the machine uses.</summary>
    public Task<IReadOnlyList<WorkstationTransport>> GetTransportsAsync(
        CancellationToken cancellationToken = default) =>
        EnumerateAsync(WorkstationService.TransportEnum, 0, cancellationToken);

    /// <summary>The domain or workgroup that the machine is joined to.</summary>
    public async Task<JoinInformation> GetJoinInformationAsync(CancellationToken cancellationToken = default)
    {
        var (name, join, status) = await Rpc
            .CallAsync(WorkstationService.GetJoinInformation, (null, null), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(WorkstationService.GetJoinInformation.Name, status);
        return new JoinInformation(name, (JoinStatus)join);
    }

    /// <summary>The DNS names of the machine. For administrators.</summary>
    public async Task<IReadOnlyList<string>> GetComputerNamesAsync(
        ComputerNameType type = ComputerNameType.All, CancellationToken cancellationToken = default)
    {
        var (names, status) = await Rpc
            .CallAsync(WorkstationService.EnumerateComputerNames, (null, (ushort)type, 0), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(WorkstationService.EnumerateComputerNames.Name, status);
        return [.. (names ?? []).OfType<string>()];
    }

    /// <summary>All the entries, page by page.</summary>
    private async Task<IReadOnlyList<T>> EnumerateAsync<T>(
        RpcOperation<
            (string?, LeveledInfo<EntryContainer<T>>, uint, uint?),
            (LeveledInfo<EntryContainer<T>> Info, uint TotalEntries, uint? ResumeHandle, uint Status)> operation,
        uint level,
        CancellationToken cancellationToken)
    {
        var entries = new List<T>();
        uint? resume = 0;
        while (true)
        {
            var request = new LeveledInfo<EntryContainer<T>> { Level = level, Value = new EntryContainer<T>() };
            var page = await Rpc
                .CallAsync(operation, (null, request, PreferredLength, resume), cancellationToken)
                .ConfigureAwait(false);
            var added = page.Info.Value?.Entries ?? [];
            entries.AddRange(added);
            if (entries.Count > MaxEntries)
            {
                throw new WireFormatException($"{operation.Name} did not end after {MaxEntries} entries");
            }

            // Without entries or a new resume handle, the server would send the same page for ever.
            var hasProgressed = added.Length > 0 && page.ResumeHandle is not null && page.ResumeHandle != resume;
            if (page.Status != WorkstationStatus.MoreData || !hasProgressed)
            {
                RpcException.ThrowIfFailed(operation.Name, page.Status);
                return entries;
            }

            resume = page.ResumeHandle;
        }
    }
}
