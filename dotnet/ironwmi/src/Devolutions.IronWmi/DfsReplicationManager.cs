using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi;

public enum DfsReplicationServiceState
{
    Starting = 0,
    Running = 1,

    /// <summary>Running, but not everything works.</summary>
    Degraded = 2,
    Stopping = 3,
}

/// <summary>How the replication service does: <c>DfsrInfo</c>.</summary>
/// <param name="State">What it does.</param>
/// <param name="Started">Since when.</param>
/// <param name="LastPoll">When it last read its configuration in the directory.</param>
/// <param name="Error">0 for none.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsReplicationService(
    DfsReplicationServiceState State, DateTimeOffset? Started, DateTimeOffset? LastPoll, uint Error, WmiRow Row)
{
    internal static DfsReplicationService From(WmiRow row) => new(
        (DfsReplicationServiceState)(row.GetValue<int>("State") ?? 0),
        DfsReplicationManager.Date(row, "ServiceStartTime"),
        DfsReplicationManager.Date(row, "LastDsPollTime"),
        row.GetValue<uint>("LastErrorCode") ?? 0,
        row);
}

/// <summary>Members that replicate folders with each other: <c>DfsrReplicationGroupConfig</c>.</summary>
/// <param name="Id">A GUID.</param>
/// <param name="Name">Its name.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="IsSysvol">Whether it is that of the <c>SYSVOL</c> share of domain controllers.</param>
/// <param name="DistinguishedName">Its place in the directory, with all its members, folders and connections.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsReplicationGroup(
    string Id, string Name, string Description, bool IsSysvol, string DistinguishedName, WmiRow Row)
{
    internal static DfsReplicationGroup From(WmiRow row) => new(
        row.GetString("ReplicationGroupGuid") ?? "",
        row.GetString("ReplicationGroupName") ?? "",
        row.GetString("Description") ?? "",
        row.GetValue<uint>("ReplicationGroupType") == 1,
        row.GetString("ReplicationGroupDn") ?? "",
        row);
}

/// <summary>The server as a member of a group: <c>DfsrLocalMemberConfig</c>.</summary>
/// <param name="Id">A GUID.</param>
/// <param name="GroupId">That of its group.</param>
/// <param name="Name">The name of the server.</param>
/// <param name="DnsName">Its name in DNS.</param>
/// <param name="DistinguishedName">Its place in the directory.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsReplicationMember(
    string Id, string GroupId, string Name, string DnsName, string DistinguishedName, WmiRow Row)
{
    internal static DfsReplicationMember From(WmiRow row) => new(
        row.GetString("MemberGuid") ?? "",
        row.GetString("ReplicationGroupGuid") ?? "",
        row.GetString("MemberName") ?? "",
        row.GetString("MemberDns") ?? "",
        row.GetString("MemberDn") ?? "",
        row);
}

/// <summary>How far a replicated folder is.</summary>
public enum DfsReplicatedFolderState
{
    Uninitialized = 0,
    Initialized = 1,

    /// <summary>It gets the files of another member for the first time.</summary>
    InitialSync = 2,
    AutoRecovery = 3,
    Normal = 4,
    Failed = 5,
}

/// <summary>
/// A folder of the server that is replicated: <c>DfsrReplicatedFolderConfig</c> and <c>DfsrReplicatedFolderInfo</c>.
/// </summary>
public sealed record DfsReplicatedFolder
{
    /// <summary>A GUID.</summary>
    public required string Id { get; init; }

    public required string GroupId { get; init; }

    public required string Name { get; init; }

    /// <summary>The folder on the server.</summary>
    public required string Folder { get; init; }

    /// <summary>Where files wait to be sent.</summary>
    public required string StagingFolder { get; init; }

    /// <summary>In MB.</summary>
    public required uint StagingLimit { get; init; }

    /// <summary>In MB.</summary>
    public required uint StagingUse { get; init; }

    /// <summary>In MB, of the files that lost a conflict and of those deleted.</summary>
    public required uint ConflictLimit { get; init; }

    /// <summary>In MB.</summary>
    public required uint ConflictUse { get; init; }

    /// <summary>Names that are not replicated, such as <c>~*,*.tmp</c>.</summary>
    public required string ExcludedFiles { get; init; }

    public required string ExcludedFolders { get; init; }

    public required bool IsEnabled { get; init; }

    public required bool IsReadOnly { get; init; }

    /// <summary>Whether its files win the first replication.</summary>
    public required bool IsPrimary { get; init; }

    /// <summary>Null when the service does not know the folder, such as one that is disabled.</summary>
    public required DfsReplicatedFolderState? State { get; init; }

    /// <summary>0 for none.</summary>
    public required uint Error { get; init; }

    /// <summary>The path of its <c>DfsrReplicatedFolderInfo</c>, for other calls; null without a state.</summary>
    public required string? Path { get; init; }

    /// <summary>All the properties of its configuration.</summary>
    public required WmiRow Row { get; init; }

    internal static DfsReplicatedFolder From(WmiRow row, WmiRow? state) => new()
    {
        Id = row.GetString("ReplicatedFolderGuid") ?? "",
        GroupId = row.GetString("ReplicationGroupGuid") ?? "",
        Name = row.GetString("ReplicatedFolderName") ?? "",
        Folder = row.GetString("RootPath") ?? "",
        StagingFolder = row.GetString("StagingPath") ?? "",
        StagingLimit = row.GetValue<uint>("StagingSizeInMb") ?? 0,
        StagingUse = state?.GetValue<uint>("CurrentStageSizeInMb") ?? 0,
        ConflictLimit = row.GetValue<uint>("ConflictSizeInMb") ?? 0,
        ConflictUse = state?.GetValue<uint>("CurrentConflictSizeInMb") ?? 0,
        ExcludedFiles = row.GetString("FileFilter") ?? "",
        ExcludedFolders = row.GetString("DirectoryFilter") ?? "",
        IsEnabled = row.GetValue<bool>("Enabled") ?? false,
        IsReadOnly = row.GetValue<bool>("ReadOnly") ?? false,
        IsPrimary = row.GetValue<bool>("IsPrimary") ?? false,
        State = (DfsReplicatedFolderState?)state?.GetValue<int>("State"),
        Error = state?.GetValue<uint>("LastErrorCode") ?? 0,
        Path = state?.Path,
        Row = row,
    };
}

public enum DfsReplicationConnectionState
{
    Connecting = 0,
    Online = 1,
    Offline = 2,
    Failed = 3,
}

/// <summary>
/// A connection with another member, in one direction: <c>DfsrConnectionConfig</c> and <c>DfsrConnectionInfo</c>.
/// </summary>
/// <param name="Id">A GUID.</param>
/// <param name="GroupId">That of its group.</param>
/// <param name="Partner">The name of the other member.</param>
/// <param name="PartnerDnsName">Its name in DNS.</param>
/// <param name="IsInbound">Whether the server gets files by it, instead of giving them.</param>
/// <param name="IsEnabled">Whether it is used.</param>
/// <param name="State">Null when the service does not know the connection, such as one that is disabled.</param>
/// <param name="LastSuccess">When it last worked.</param>
/// <param name="Error">0 for none.</param>
/// <param name="Path">The path of its <c>DfsrConnectionInfo</c>, for other calls; null without a state.</param>
/// <param name="Row">All the properties of its configuration.</param>
public sealed record DfsReplicationConnection(
    string Id,
    string GroupId,
    string Partner,
    string PartnerDnsName,
    bool IsInbound,
    bool IsEnabled,
    DfsReplicationConnectionState? State,
    DateTimeOffset? LastSuccess,
    uint Error,
    string? Path,
    WmiRow Row)
{
    internal static DfsReplicationConnection From(WmiRow row, WmiRow? state) => new(
        row.GetString("ConnectionGuid") ?? "",
        row.GetString("ReplicationGroupGuid") ?? "",
        row.GetString("PartnerName") ?? "",
        row.GetString("PartnerDns") ?? "",
        row.GetValue<bool>("Inbound") ?? false,
        row.GetValue<bool>("Enabled") ?? false,
        (DfsReplicationConnectionState?)state?.GetValue<int>("State"),
        state is null ? null : DfsReplicationManager.Date(state, "LastSuccessfulSyncTime"),
        state?.GetValue<uint>("LastErrorCode") ?? 0,
        state?.Path,
        row);
}

/// <summary>A file that another member does not have yet: <c>DfsrIdRecordInfo</c>.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Path">Empty when the service does not know it any more.</param>
/// <param name="Updated">When it changed.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsBacklogFile(string Name, string Path, DateTimeOffset? Updated, WmiRow Row);

/// <summary>The replication of DFS, over DCOM or WinRM.</summary>
/// <remarks>
/// Each server only knows itself: the groups that it is in, its folders, and the connections with its partners. The whole of a
/// group is in the directory (<see cref="DfsReplicationGroup.DistinguishedName"/>), and so is its configuration, which WMI
/// cannot change.
/// </remarks>
/// <param name="client">A client on the namespace <see cref="Namespace"/>.</param>
public sealed class DfsReplicationManager(IWmiRowClient client)
{
    /// <summary>The namespace of WMI that the client has to be on.</summary>
    public const string Namespace = @"root\MicrosoftDFS";

    /// <param name="client">A client, whatever its namespace.</param>
    public DfsReplicationManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    /// <summary>How the service does; null when it does not run.</summary>
    public async Task<DfsReplicationService?> GetServiceAsync(CancellationToken cancellationToken = default) =>
        (await AllAsync("DfsrInfo", cancellationToken).ConfigureAwait(false)).Select(DfsReplicationService.From).FirstOrDefault();

    /// <summary>The groups that the server is in.</summary>
    public async Task<IReadOnlyList<DfsReplicationGroup>> GetGroupsAsync(CancellationToken cancellationToken = default) =>
        [.. (await AllAsync("DfsrReplicationGroupConfig", cancellationToken).ConfigureAwait(false)).Select(DfsReplicationGroup.From)];

    /// <summary>
    /// The server itself, once for each group. Its partners are in <see cref="GetConnectionsAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<DfsReplicationMember>> GetMembersAsync(CancellationToken cancellationToken = default) =>
        [.. (await AllAsync("DfsrLocalMemberConfig", cancellationToken).ConfigureAwait(false)).Select(DfsReplicationMember.From)];

    public async Task<IReadOnlyList<DfsReplicatedFolder>> GetFoldersAsync(CancellationToken cancellationToken = default)
    {
        var rows = await AllAsync("DfsrReplicatedFolderConfig", cancellationToken).ConfigureAwait(false);
        var states = await AllAsync("DfsrReplicatedFolderInfo", cancellationToken).ConfigureAwait(false);
        return [.. rows.Select(r => DfsReplicatedFolder.From(r, Same(states, r, "ReplicatedFolderGuid")))];
    }

    public async Task<IReadOnlyList<DfsReplicationConnection>> GetConnectionsAsync(CancellationToken cancellationToken = default)
    {
        var rows = await AllAsync("DfsrConnectionConfig", cancellationToken).ConfigureAwait(false);
        var states = await AllAsync("DfsrConnectionInfo", cancellationToken).ConfigureAwait(false);
        return [.. rows.Select(r => DfsReplicationConnection.From(r, Same(states, r, "ConnectionGuid")))];
    }

    /// <summary>
    /// What this server has of a folder, for <see cref="GetBacklogAsync"/> of another one: ask the one that receives.
    /// </summary>
    public async Task<string> GetVersionVectorAsync(DfsReplicatedFolder folder, CancellationToken cancellationToken = default) =>
        (await OnFolderAsync(folder, "GetVersionVector", [], cancellationToken).ConfigureAwait(false)).GetString("VersionVector")
            ?? "";

    /// <summary>How many files of a folder this server has to send to another one.</summary>
    /// <param name="folder">The folder on this server.</param>
    /// <param name="received"><see cref="GetVersionVectorAsync"/> of the other one.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<uint> GetBacklogAsync(
        DfsReplicatedFolder folder, string received, CancellationToken cancellationToken = default)
    {
        var output = await OnFolderAsync(
            folder, "GetOutboundBacklogFileCount", [("VersionVector", received)], cancellationToken).ConfigureAwait(false);
        return output.GetValue<uint>("BacklogFileCount") ?? 0;
    }

    /// <summary>The first files of <see cref="GetBacklogAsync"/>, a hundred at most.</summary>
    /// <param name="folder">The folder on this server.</param>
    /// <param name="received"><see cref="GetVersionVectorAsync"/> of the other one.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<IReadOnlyList<DfsBacklogFile>> GetBacklogFilesAsync(
        DfsReplicatedFolder folder, string received, CancellationToken cancellationToken = default)
    {
        var output = await OnFolderAsync(
            folder, "GetOutboundBacklogFileIdRecords", [("VersionVector", received)], cancellationToken).ConfigureAwait(false);
        return
        [
            .. output.GetArray<WmiRow>("BacklogIdRecords").Select(r => new DfsBacklogFile(
                r.GetString("FileName") ?? "", r.GetString("FullPathName") ?? "", Date(r, "UpdateTime"), r)),
        ];
    }

    /// <summary>Lets the service read its configuration in the directory now.</summary>
    /// <param name="controller">The DNS name of a domain controller; null for any.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public Task ReadConfigurationAsync(string? controller = null, CancellationToken cancellationToken = default) =>
        CallAsync("DfsrConfig", "PollDsNow", [("DcDnsName", controller ?? "")], cancellationToken);

    /// <summary>Replicates by a connection for a time, a week at most, whatever its schedule.</summary>
    public Task ReplicateNowAsync(
        DfsReplicationConnection connection, TimeSpan time, CancellationToken cancellationToken = default) =>
        ForceAsync(connection, 2, time, cancellationToken);

    /// <summary>
    /// Stops the replication by a connection for a time, a week at most. Then its schedule counts again.
    /// </summary>
    public Task PauseAsync(
        DfsReplicationConnection connection, TimeSpan time, CancellationToken cancellationToken = default) =>
        ForceAsync(connection, 3, time, cancellationToken);

    /// <summary>
    /// Ends what <see cref="ReplicateNowAsync"/> and <see cref="PauseAsync"/> did: the schedule counts.
    /// </summary>
    public Task FollowScheduleAsync(DfsReplicationConnection connection, CancellationToken cancellationToken = default) =>
        ForceAsync(connection, 1, TimeSpan.Zero, cancellationToken);

    /// <summary>
    /// Lets the service clean up the folder of the files that lost a conflict and of those deleted: <b>they are lost</b>.
    /// </summary>
    public Task DeleteConflictFilesAsync(DfsReplicatedFolder folder, CancellationToken cancellationToken = default) =>
        OnFolderAsync(folder, "CleanupConflictDirectory", [], cancellationToken);

    internal static DateTimeOffset? Date(WmiRow row, string name) =>
        row.TryGetValue(name, out var value) ? value as DateTimeOffset? : null;

    /// <summary>The state with the same key as a configuration.</summary>
    private static WmiRow? Same(List<WmiRow> states, WmiRow row, string key) =>
        states.Find(s => string.Equals(s.GetString(key), row.GetString(key), StringComparison.OrdinalIgnoreCase));

    private async Task<List<WmiRow>> AllAsync(string className, CancellationToken cancellationToken)
    {
        var all = new List<WmiRow>();
        await foreach (var row in client.QueryRowsAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false))
        {
            all.Add(row);
        }

        return all;
    }

    private Task ForceAsync(
        DfsReplicationConnection connection, uint mode, TimeSpan time, CancellationToken cancellationToken)
    {
        // All of it, as in a schedule.
        const uint FullBandwidth = 15;
        ArgumentNullException.ThrowIfNull(connection);
        return CallAsync(
            connection.Path ?? throw new ArgumentException("the service does not know the connection", nameof(connection)),
            "ForceReplication",
            [("Mode", mode), ("DurationInMin", checked((uint)Math.Ceiling(time.TotalMinutes))), ("Bandwidth", FullBandwidth)],
            cancellationToken);
    }

    private Task<WmiRow> OnFolderAsync(
        DfsReplicatedFolder folder,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return CallAsync(
            folder.Path ?? throw new ArgumentException("the service does not know the folder", nameof(folder)),
            method,
            arguments,
            cancellationToken);
    }

    private async Task<WmiRow> CallAsync(
        string path, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var output = await client.InvokeRowAsync(path, method, arguments, cancellationToken).ConfigureAwait(false);
        WmiMethodException.CheckRow(method, output);
        return output;
    }
}
