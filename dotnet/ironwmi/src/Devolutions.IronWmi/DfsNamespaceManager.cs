using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi;

/// <summary>Where a namespace of DFS is kept.</summary>
public enum DfsNamespaceKind : uint
{
    /// <summary>On one server, or a cluster.</summary>
    Standalone = 0,

    /// <summary>In the directory of a domain, as Windows 2000 has it.</summary>
    DomainV1 = 1,

    /// <summary>In the directory of a domain, as Windows Server 2008 and later have it.</summary>
    DomainV2 = 2,
}

/// <summary>
/// How the servers of a namespace choose the targets that a client gets. A folder has only the two that say so.
/// </summary>
[Flags]
public enum DfsSettings : uint
{
    None = 0,

    /// <summary>Clients only get targets of their own site. Also of a folder.</summary>
    InSiteOnly = 1,

    /// <summary>
    /// Servers read the namespace from the nearest domain controller, instead of the one with the role of PDC.
    /// </summary>
    Scalable = 2,

    /// <summary>Targets of other sites come in the order of their cost, instead of any order.</summary>
    SiteCost = 4,

    /// <summary>Clients go back to their preferred target once it works again. Also of a folder.</summary>
    FailsBack = 8,

    /// <summary>The namespace is on a cluster. It cannot be changed.</summary>
    Cluster = 0x10,

    /// <summary>
    /// Users see only the folders that they may enumerate: <see cref="DfsNamespaceManager.GetAccessAsync"/>.
    /// </summary>
    HidesUnreadable = 0x20,
}

/// <summary>A namespace: <c>MSFT_DFSNamespace</c>.</summary>
/// <param name="Path">Such as <c>\\contoso.com\public</c>.</param>
/// <param name="Kind">Where it is kept.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="IsOnline">Whether clients get its targets.</param>
/// <param name="TimeToLive">How long clients keep the targets that they got.</param>
/// <param name="Settings">How targets are chosen.</param>
/// <param name="Administrators">Who may change it, from its own permissions.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsNamespace(
    string Path,
    DfsNamespaceKind Kind,
    string Description,
    bool IsOnline,
    TimeSpan TimeToLive,
    DfsSettings Settings,
    IReadOnlyList<string> Administrators,
    WmiRow Row)
{
    internal static DfsNamespace From(WmiRow row) => new(
        row.GetString("NamespacePath") ?? "",
        (DfsNamespaceKind)(row.GetValue<uint>("Type") ?? 0),
        row.GetString("Description") ?? "",
        DfsNamespaceManager.IsOnline(row),
        DfsNamespaceManager.TimeToLive(row),
        (DfsSettings)(row.GetValue<uint>("Flags") ?? 0),
        row.GetArray<string>("GrantAdminAccess"),
        row);
}

/// <summary>A folder of a namespace, which leads to shares: <c>MSFT_DfsNamespaceFolder</c>.</summary>
/// <param name="Path">Such as <c>\\contoso.com\public\tools\new</c>.</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="IsOnline">Whether clients get its targets.</param>
/// <param name="TimeToLive">How long clients keep the targets that they got.</param>
/// <param name="Settings">How targets are chosen.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsFolder(
    string Path, string Description, bool IsOnline, TimeSpan TimeToLive, DfsSettings Settings, WmiRow Row)
{
    internal static DfsFolder From(WmiRow row) => new(
        row.GetString("NamespacePath") ?? "",
        row.GetString("Description") ?? "",
        DfsNamespaceManager.IsOnline(row),
        DfsNamespaceManager.TimeToLive(row),
        (DfsSettings)(row.GetValue<uint>("Flags") ?? 0),
        row);
}

/// <summary>
/// When clients get a target, against the others. Those of the same class come by <see cref="DfsTarget.Rank"/>.
/// </summary>
public enum DfsPriority
{
    /// <summary>By the site of the client.</summary>
    Normal = 0,

    /// <summary>Before all others.</summary>
    First = 1,

    /// <summary>Before those of the same cost.</summary>
    FirstOfSameCost = 2,

    /// <summary>After those of the same cost.</summary>
    LastOfSameCost = 3,

    /// <summary>After all others.</summary>
    Last = 4,
}

/// <summary>
/// A share that a namespace or a folder leads to: <c>MSFT_DfsNamespaceRootTarget</c> or <c>MSFT_DfsNamespaceFolderTarget</c>.
/// </summary>
/// <param name="NamespacePath">The namespace, or the folder.</param>
/// <param name="Path">The share, such as <c>\\srv1\tools</c>.</param>
/// <param name="IsOnline">Whether clients get it.</param>
/// <param name="Priority">When clients get it.</param>
/// <param name="Rank">0 to 31, the first is 0.</param>
/// <param name="Row">All the properties.</param>
public sealed record DfsTarget(
    string NamespacePath, string Path, bool IsOnline, DfsPriority Priority, uint Rank, WmiRow Row)
{
    internal static DfsTarget From(WmiRow row) => new(
        row.GetString("NamespacePath") ?? "",
        row.GetString("TargetPath") ?? "",
        DfsNamespaceManager.IsOnline(row),
        row.GetValue<int>("ReferralPriorityClass") is { } priority and >= 0 and <= 4 ? (DfsPriority)priority : DfsPriority.Normal,
        row.GetValue<uint>("ReferralPriorityRank") ?? 0,
        row);
}

/// <summary>A namespace to create.</summary>
public sealed record NewDfsNamespace
{
    /// <summary>Such as <c>\\contoso.com\public</c>, or <c>\\srv1\public</c> for one of a server.</summary>
    public required string Path { get; init; }

    /// <summary>The share of its first server, which is there already, such as <c>\\srv1\public</c>.</summary>
    public required string Target { get; init; }

    public DfsNamespaceKind Kind { get; init; } = DfsNamespaceKind.DomainV2;

    public string Description { get; init; } = "";

    public DfsSettings Settings { get; init; }

    /// <summary>How long clients keep the targets that they got: five minutes by default.</summary>
    public TimeSpan? TimeToLive { get; init; }
}

/// <summary>A folder to create in a namespace.</summary>
public sealed record NewDfsFolder
{
    /// <summary>
    /// Such as <c>\\contoso.com\public\tools\new</c>. The folders before the last need not be there.
    /// </summary>
    public required string Path { get; init; }

    /// <summary>The first share that it leads to.</summary>
    public required string Target { get; init; }

    public string Description { get; init; } = "";

    public DfsSettings Settings { get; init; }

    /// <summary>How long clients keep the targets that they got: half an hour by default.</summary>
    public TimeSpan? TimeToLive { get; init; }
}

/// <summary>What to change in a namespace or a folder. What is null stays.</summary>
public sealed record DfsChanges
{
    public string? Description { get; init; }

    /// <summary>Offline, clients get no target of it any more.</summary>
    public bool? IsOnline { get; init; }

    public TimeSpan? TimeToLive { get; init; }

    public DfsSettings? Settings { get; init; }

    internal List<(string Name, object? Value)> Arguments(DfsSettings allowed) => DfsNamespaceManager.Given(
        ("Description", Description),
        ("State", DfsNamespaceManager.State(IsOnline)),
        ("TimeToLive", DfsNamespaceManager.Seconds(TimeToLive)),
        ("Flags", Settings is { } settings ? (uint)(settings & allowed) : null));
}

/// <summary>How clients get a target. What is null stays, or for a new target has its default.</summary>
public sealed record DfsTargetChanges
{
    public bool? IsOnline { get; init; }

    public DfsPriority? Priority { get; init; }

    /// <summary>0 to 31, the first is 0.</summary>
    public uint? Rank { get; init; }

    internal List<(string Name, object? Value)> Arguments() => DfsNamespaceManager.Given(
        ("State", DfsNamespaceManager.State(IsOnline)),
        ("ReferralPriorityClass", (int?)Priority),
        ("ReferralPriorityRank", Rank));
}

/// <summary>The namespaces of DFS that a server knows, over DCOM or WinRM.</summary>
/// <remarks>
/// The server answers for those of its domain and of other servers too, with the rights of the user there. It has the role, or
/// its management tools.
/// </remarks>
/// <param name="client">A client on the namespace <see cref="Namespace"/>.</param>
public sealed class DfsNamespaceManager(IWmiRowClient client)
{
    /// <summary>The namespace of WMI that the client has to be on.</summary>
    public const string Namespace = @"root\Microsoft\Windows\DFSN";

    private const string NamespaceClass = "MSFT_DFSNamespace";
    private const string FolderClass = "MSFT_DfsNamespaceFolder";
    private const string RootTargetClass = "MSFT_DfsNamespaceRootTarget";
    private const string FolderTargetClass = "MSFT_DfsNamespaceFolderTarget";
    private const string AccessClass = "MSFT_DfsNamespaceAccess";

    /// <summary>The settings that a folder has.</summary>
    private const DfsSettings OfFolder = DfsSettings.InSiteOnly | DfsSettings.FailsBack;

    /// <param name="client">A client, whatever its namespace.</param>
    public DfsNamespaceManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    /// <summary>The namespaces of the domain of the server, and its own.</summary>
    public async Task<IReadOnlyList<DfsNamespace>> ListAsync(CancellationToken cancellationToken = default)
    {
        var all = new List<DfsNamespace>();
        await foreach (var row in client.QueryRowsAsync($"SELECT * FROM {NamespaceClass}", cancellationToken).ConfigureAwait(false))
        {
            all.Add(DfsNamespace.From(row));
        }

        return all;
    }

    /// <summary>The namespaces of a domain, such as <c>contoso.com</c>.</summary>
    public Task<IReadOnlyList<DfsNamespace>> ListAsync(string domain, CancellationToken cancellationToken = default) =>
        GetAsync(NamespaceClass, "GetNamespaces", ("Domain", domain), DfsNamespace.From, cancellationToken);

    /// <summary>The namespace at a path, such as <c>\\contoso.com\public</c>, wherever it is.</summary>
    public async Task<DfsNamespace> GetAsync(string path, CancellationToken cancellationToken = default)
    {
        var found = await GetAsync(
            NamespaceClass, "GetNamespaces", ("NamespaceRoot", path), DfsNamespace.From, cancellationToken).ConfigureAwait(false);
        return found.Count > 0 ? found[0] : throw new WireFormatException("the method gave no namespace");
    }

    /// <summary>
    /// The folders of a namespace with targets, at any depth. Those that only hold others are not in the list. The answer for
    /// thousands of folders has more than the 512,000 octets that a client asks for over WinRM
    /// (<see cref="WinRmClient.MaxEnvelopeSize"/>) and that a server allows by default (<c>MaxEnvelopeSizekb</c>): it takes more in
    /// both, or DCOM.
    /// </summary>
    public Task<IReadOnlyList<DfsFolder>> GetFoldersAsync(DfsNamespace root, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(root);
        return GetAsync(
            FolderClass, "GetNamespaceFolder", ("NamespacePath", $@"{root.Path}\*"), DfsFolder.From, cancellationToken);
    }

    /// <summary>The servers of a namespace, by their shares.</summary>
    public Task<IReadOnlyList<DfsTarget>> GetTargetsAsync(DfsNamespace root, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(root);
        return GetAsync(
            RootTargetClass, "GetNamespaceRootTarget", ("NamespaceRoot", root.Path), DfsTarget.From, cancellationToken);
    }

    /// <summary>The shares that a folder leads to.</summary>
    public Task<IReadOnlyList<DfsTarget>> GetTargetsAsync(DfsFolder folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return GetAsync(
            FolderTargetClass, "GetNamespaceFolderTarget", ("NamespacePath", folder.Path), DfsTarget.From, cancellationToken);
    }

    /// <summary>
    /// The accounts that see a folder of a namespace that hides the others, <see cref="DfsSettings.HidesUnreadable"/>. None when
    /// the folder has the permissions of its shares.
    /// </summary>
    public Task<IReadOnlyList<string>> GetAccessAsync(DfsFolder folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return GetAsync(
            AccessClass,
            "GetNamespaceAccessRights",
            ("NamespacePath", folder.Path),
            row => row.GetString("AccountName") ?? "",
            cancellationToken);
    }

    /// <summary>Creates a namespace, of a share that is there.</summary>
    public async Task<DfsNamespace> CreateAsync(NewDfsNamespace root, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(root);
        await CallAsync(
            NamespaceClass,
            "NewNamespace",
            Given(
                ("NamespaceRoot", root.Path),
                ("NamespaceRootTarget", root.Target),
                ("Type", (uint)root.Kind),
                ("Description", root.Description),
                ("Flags", (uint)(root.Settings & ~DfsSettings.Cluster)),
                ("TimeToLive", Seconds(root.TimeToLive))),
            cancellationToken).ConfigureAwait(false);
        return await GetAsync(root.Path, cancellationToken).ConfigureAwait(false);
    }

    public Task ChangeAsync(DfsNamespace root, DfsChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(changes);
        return SetAsync(root, changes.Arguments(~DfsSettings.Cluster), cancellationToken);
    }

    /// <summary>Lets accounts (<c>DOMAIN\name</c>) administer a namespace.</summary>
    public Task GrantAdministrationAsync(
        DfsNamespace root, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        SetAsync(root, [("GrantAdminAccess", accounts.ToArray())], cancellationToken);

    /// <summary>Takes away what <see cref="GrantAdministrationAsync"/> gave.</summary>
    public Task RevokeAdministrationAsync(
        DfsNamespace root, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        SetAsync(root, [("RevokeAdminAccess", accounts.ToArray())], cancellationToken);

    /// <summary>Removes a namespace <b>with all its folders</b>. The shares and their files stay.</summary>
    public Task RemoveWithFoldersAsync(DfsNamespace root, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(root);
        return CallAsync(NamespaceClass, "RemoveNamespace", [("NamespaceRoot", root.Path)], cancellationToken);
    }

    /// <summary>Adds a server to a namespace, by a share that is there.</summary>
    public Task AddTargetAsync(
        DfsNamespace root, string target, DfsTargetChanges? settings = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(root);
        return CallAsync(
            RootTargetClass,
            "AddNamespaceRootTarget",
            [.. (settings ?? new()).Arguments(), ("NamespaceRoot", root.Path), ("RootTargetPath", target)],
            cancellationToken);
    }

    /// <summary>Creates a folder that leads to a share.</summary>
    public async Task<DfsFolder> CreateFolderAsync(NewDfsFolder folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        await CallAsync(
            FolderClass,
            "NewNamespaceFolder",
            Given(
                ("NamespacePath", folder.Path),
                ("TargetPath", folder.Target),
                ("Description", folder.Description),
                ("Flags", (uint)(folder.Settings & OfFolder)),
                ("TimeToLive", Seconds(folder.TimeToLive))),
            cancellationToken).ConfigureAwait(false);
        var found = await GetAsync(
            FolderClass, "GetNamespaceFolder", ("NamespacePath", folder.Path), DfsFolder.From, cancellationToken)
            .ConfigureAwait(false);
        return found.Count > 0 ? found[0] : throw new WireFormatException("the method gave no folder");
    }

    public async Task ChangeFolderAsync(DfsFolder folder, DfsChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(changes);
        if (changes.Arguments(OfFolder) is { Count: > 0 } arguments)
        {
            await CallAsync(
                FolderClass, "SetNamespaceFolder", [.. arguments, ("NamespacePath", folder.Path)], cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>Gives a folder another path in its namespace.</summary>
    public Task MoveFolderAsync(DfsFolder folder, string path, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return CallAsync(
            FolderClass, "MoveNamespaceFolder", [("NamespacePath", folder.Path), ("NewNamespacePath", path)], cancellationToken);
    }

    /// <summary>Removes a folder from its namespace, with all its targets. The shares and their files stay.</summary>
    public Task RemoveFolderAsync(DfsFolder folder, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return CallAsync(FolderClass, "RemoveNamespaceFolder", [("NamespacePath", folder.Path)], cancellationToken);
    }

    /// <summary>Lets a folder lead to one more share.</summary>
    public Task AddTargetAsync(
        DfsFolder folder, string target, DfsTargetChanges? settings = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(folder);
        return CallAsync(
            FolderTargetClass,
            "AddNamespaceFolderTarget",
            [.. (settings ?? new()).Arguments(), ("NamespacePath", folder.Path), ("TargetPath", target)],
            cancellationToken);
    }

    /// <summary>Changes how clients get a target, of a namespace or a folder.</summary>
    public async Task ChangeTargetAsync(
        DfsTarget target, DfsTargetChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(changes);
        if (changes.Arguments() is { Count: > 0 } arguments)
        {
            await OnTargetAsync(target, "Set", arguments, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Takes a target away, from a namespace or a folder. The share and its files stay.</summary>
    public Task RemoveTargetAsync(DfsTarget target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        return OnTargetAsync(target, "Remove", [], cancellationToken);
    }

    /// <summary>Lets accounts (<c>DOMAIN\name</c>) see a folder: <see cref="GetAccessAsync"/>.</summary>
    public Task GrantAccessAsync(
        DfsFolder folder, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        SetAccessAsync(folder, "GrantNamespaceAccessRights", accounts, cancellationToken);

    /// <summary>Hides a folder from accounts, whatever else lets them see it.</summary>
    public Task RefuseAccessAsync(
        DfsFolder folder, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        SetAccessAsync(folder, "RevokeNamespaceAccessRights", accounts, cancellationToken);

    /// <summary>Takes back what <see cref="GrantAccessAsync"/> and <see cref="RefuseAccessAsync"/> did.</summary>
    public Task RemoveAccessAsync(
        DfsFolder folder, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        SetAccessAsync(folder, "RemoveNamespaceAccessRights", accounts, cancellationToken);

    /// <summary>The arguments that have a value.</summary>
    internal static List<(string Name, object? Value)> Given(params (string Name, object? Value)[] arguments) =>
        [.. arguments.Where(a => a.Value is not null)];

    internal static uint? State(bool? isOnline) => isOnline is { } value ? value ? 4u : 3u : null;

    internal static uint? Seconds(TimeSpan? time) => time is { } value ? checked((uint)value.TotalSeconds) : null;

    internal static bool IsOnline(WmiRow row) => row.GetValue<uint>("State") != 3;

    internal static TimeSpan TimeToLive(WmiRow row) => TimeSpan.FromSeconds(row.GetValue<uint>("TimeToLive") ?? 0);

    private async Task SetAsync(
        DfsNamespace root, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(root);
        if (arguments.Count > 0)
        {
            await CallAsync(NamespaceClass, "SetNamespace", [.. arguments, ("NamespaceRoot", root.Path)], cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private Task SetAccessAsync(
        DfsFolder folder, string method, IReadOnlyList<string> accounts, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(folder);
        ArgumentNullException.ThrowIfNull(accounts);
        return CallAsync(
            AccessClass, method, [("NamespacePath", folder.Path), ("AccountName", accounts.ToArray())], cancellationToken);
    }

    /// <summary>The two classes have the same methods, and other names for what is alike.</summary>
    private Task OnTargetAsync(
        DfsTarget target, string verb, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken) =>
        string.Equals(target.Row.ClassName, RootTargetClass, StringComparison.OrdinalIgnoreCase)
            ? CallAsync(
                RootTargetClass,
                $"{verb}NamespaceRootTarget",
                [.. arguments, ("NamespaceRoot", target.NamespacePath), ("RootTargetPath", target.Path)],
                cancellationToken)
            : CallAsync(
                FolderTargetClass,
                $"{verb}NamespaceFolderTarget",
                [.. arguments, ("NamespacePath", target.NamespacePath), ("TargetPath", target.Path)],
                cancellationToken);

    private async Task<IReadOnlyList<T>> GetAsync<T>(
        string className,
        string method,
        (string Name, object? Value) argument,
        Func<WmiRow, T> from,
        CancellationToken cancellationToken) =>
        [.. (await CallAsync(className, method, [argument], cancellationToken).ConfigureAwait(false)).Select(from)];

    private async Task<IReadOnlyList<WmiRow>> CallAsync(
        string className, string method, IReadOnlyList<(string Name, object? Value)> arguments, CancellationToken cancellationToken)
    {
        var output = await client.InvokeRowAsync(className, method, arguments, cancellationToken).ConfigureAwait(false);

        // They give none: a failure is an error of WMI.
        if (output.GetValue<long>("ReturnValue") is not null)
        {
            WmiMethodException.CheckRow(method, output);
        }

        return output.GetArray<WmiRow>("cmdletOutput");
    }
}
