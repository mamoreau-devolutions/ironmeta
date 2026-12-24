using Devolutions.IronMeta.Core;

namespace Devolutions.IronWmi;

/// <summary>A share: <c>MSFT_SmbShare</c>.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Scope">The name of the server that has it: <c>*</c> for all its names, or one of a cluster.</param>
/// <param name="Folder">The folder on the server, empty for what is no folder (<c>IPC$</c>).</param>
/// <param name="Description">What people wrote about it.</param>
/// <param name="Type">0 is a folder, 1 a printer, 3 <c>IPC$</c>.</param>
/// <param name="IsSpecial">Whether Windows made it, such as <c>C$</c>.</param>
/// <param name="IsTemporary">Whether it ends when the server restarts.</param>
/// <param name="IsEncrypted">Whether clients have to encrypt.</param>
/// <param name="HidesUnreadable">Whether users see only what they may read.</param>
/// <param name="UserLimit">The most users at a time, 0 for no limit.</param>
/// <param name="CurrentUsers">How many use it.</param>
/// <param name="Security">
/// Who may use it, in SDDL. <see cref="SmbShareManager.GetAccessAsync"/> gives it with names.
/// </param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record SmbShare(
    string Name,
    string Scope,
    string Folder,
    string Description,
    uint Type,
    bool IsSpecial,
    bool IsTemporary,
    bool IsEncrypted,
    bool HidesUnreadable,
    uint UserLimit,
    uint CurrentUsers,
    string Security,
    WmiRow Row,
    string Path)
{
    internal static SmbShare From(WmiRow row) => new(
        row.GetString("Name") ?? "",
        row.GetString("ScopeName") ?? "",
        row.GetString("Path") ?? "",
        row.GetString("Description") ?? "",
        row.GetValue<uint>("ShareType") ?? 0,
        row.GetValue<bool>("Special") ?? false,
        row.GetValue<bool>("Temporary") ?? false,
        row.GetValue<bool>("EncryptData") ?? false,
        row.GetValue<uint>("FolderEnumerationMode") == 0,
        row.GetValue<uint>("ConcurrentUserLimit") ?? 0,
        row.GetValue<uint>("CurrentUsers") ?? 0,
        row.GetString("SecurityDescriptor") ?? "",
        row,
        SmbShareManager.PathOf(row));
}

/// <summary>What an account may do with a share. The permissions of the files apply too.</summary>
public enum SmbShareRight : uint
{
    Full = 0,
    Change = 1,
    Read = 2,

    /// <summary>Another set of rights, which only <see cref="SmbShare.Security"/> tells. It cannot be granted.</summary>
    Custom = 3,
}

/// <summary>An entry of the permissions of a share.</summary>
/// <param name="Account"><c>DOMAIN\name</c>, or a SID without a name.</param>
/// <param name="Right">What it is about.</param>
/// <param name="IsDenied">Whether the entry refuses the right instead of giving it.</param>
public sealed record SmbShareAccess(string Account, SmbShareRight Right, bool IsDenied);

/// <summary>A share to create, of a folder that is there. Without any account, Windows lets everyone read.</summary>
/// <param name="Name">Its name.</param>
/// <param name="Folder">The folder on the server, such as <c>D:\Data</c>.</param>
public sealed record NewSmbShare(string Name, string Folder)
{
    public string Description { get; init; } = "";

    public IReadOnlyList<string> FullAccess { get; init; } = [];

    public IReadOnlyList<string> ChangeAccess { get; init; } = [];

    public IReadOnlyList<string> ReadAccess { get; init; } = [];

    public IReadOnlyList<string> NoAccess { get; init; } = [];

    /// <summary>The most users at a time, 0 for no limit.</summary>
    public uint UserLimit { get; init; }

    public bool IsEncrypted { get; init; }

    public bool HidesUnreadable { get; init; }

    /// <summary>Whether it ends when the server restarts.</summary>
    public bool IsTemporary { get; init; }
}

/// <summary>What to change in a share; null leaves it as it is.</summary>
public sealed record SmbShareChanges
{
    public string? Description { get; init; }

    public uint? UserLimit { get; init; }

    public bool? IsEncrypted { get; init; }

    public bool? HidesUnreadable { get; init; }
}

/// <summary>A client that is connected: <c>MSFT_SmbSession</c>.</summary>
/// <param name="Id">Its number.</param>
/// <param name="Computer">The address or the name of the client.</param>
/// <param name="User">Who it is.</param>
/// <param name="Dialect">Such as <c>3.1.1</c>.</param>
/// <param name="OpenFiles">How many files it has open.</param>
/// <param name="Connected">For how long.</param>
/// <param name="Idle">Since when it asked for nothing.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record SmbShareSession(
    ulong Id,
    string Computer,
    string User,
    string Dialect,
    ulong OpenFiles,
    TimeSpan Connected,
    TimeSpan Idle,
    WmiRow Row,
    string Path)
{
    internal static SmbShareSession From(WmiRow row) => new(
        row.GetValue<ulong>("SessionId") ?? 0,
        row.GetString("ClientComputerName") ?? "",
        row.GetString("ClientUserName") ?? "",
        row.GetString("Dialect") ?? "",
        row.GetValue<ulong>("NumOpens") ?? 0,
        TimeSpan.FromSeconds(row.GetValue<uint>("SecondsExists") ?? 0),
        TimeSpan.FromSeconds(row.GetValue<uint>("SecondsIdle") ?? 0),
        row,
        SmbShareManager.PathOf(row));
}

/// <summary>A file or a folder that a client has open: <c>MSFT_SmbOpenFile</c>.</summary>
/// <param name="Id">Its number.</param>
/// <param name="SessionId">That of the <see cref="SmbShareSession"/>.</param>
/// <param name="File">On the server.</param>
/// <param name="Computer">The address or the name of the client.</param>
/// <param name="User">Who has it open.</param>
/// <param name="Locks">How many parts of it are locked.</param>
/// <param name="Row">All the properties.</param>
/// <param name="Path">Its path, for other calls.</param>
public sealed record SmbShareOpenFile(
    ulong Id, ulong SessionId, string File, string Computer, string User, uint Locks, WmiRow Row, string Path)
{
    internal static SmbShareOpenFile From(WmiRow row) => new(
        row.GetValue<ulong>("FileId") ?? 0,
        row.GetValue<ulong>("SessionId") ?? 0,
        row.GetString("Path") ?? "",
        row.GetString("ClientComputerName") ?? "",
        row.GetString("ClientUserName") ?? "",
        row.GetValue<uint>("Locks") ?? 0,
        row,
        SmbShareManager.PathOf(row));
}

/// <summary>The SMB shares of a server, who may use them, and who does, over DCOM or WinRM.</summary>
/// <param name="client">A client on the namespace <see cref="Namespace"/>.</param>
public sealed class SmbShareManager(IWmiRowClient client)
{
    /// <summary>The namespace of the shares.</summary>
    public const string Namespace = @"root\Microsoft\Windows\SMB";

    private const string ShareClass = "MSFT_SmbShare";

    /// <param name="client">A client, whatever its namespace.</param>
    public SmbShareManager(WmiQueryClient client)
        : this((client ?? throw new ArgumentNullException(nameof(client))).InNamespace(Namespace))
    {
    }

    public Task<IReadOnlyList<SmbShare>> GetSharesAsync(CancellationToken cancellationToken = default) =>
        AllAsync("SELECT * FROM MSFT_SmbShare", SmbShare.From, cancellationToken);

    /// <summary>The shares of that name, in any case: several when a cluster has it under several names.</summary>
    public Task<IReadOnlyList<SmbShare>> GetSharesAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        name = name.Replace(@"\", @"\\", StringComparison.Ordinal).Replace("'", @"\'", StringComparison.Ordinal);
        return AllAsync($"SELECT * FROM MSFT_SmbShare WHERE Name='{name}'", SmbShare.From, cancellationToken);
    }

    /// <summary>Who may use a share.</summary>
    public Task<IReadOnlyList<SmbShareAccess>> GetAccessAsync(
        SmbShare share, CancellationToken cancellationToken = default) =>
        AccessAsync(share, "GetAccessControlEntries", [], cancellationToken);

    /// <summary>Shares a folder, which is there already.</summary>
    public async Task<SmbShare> CreateAsync(NewSmbShare share, CancellationToken cancellationToken = default)
    {
        const string Method = "CreateShare";
        ArgumentNullException.ThrowIfNull(share);
        List<(string Name, object? Value)> arguments =
        [
            ("Name", share.Name),
            ("Path", share.Folder),
            ("Description", share.Description),
            ("ConcurrentUserLimit", share.UserLimit),
            ("EncryptData", share.IsEncrypted),
            ("FolderEnumerationMode", EnumerationMode(share.HidesUnreadable)),
            ("Temporary", share.IsTemporary),
        ];
        (string Name, IReadOnlyList<string> Accounts)[] permissions =
        [
            ("FullAccess", share.FullAccess),
            ("ChangeAccess", share.ChangeAccess),
            ("ReadAccess", share.ReadAccess),
            ("NoAccess", share.NoAccess),
        ];
        arguments.AddRange(permissions.Where(p => p.Accounts.Count > 0).Select(p => (p.Name, (object?)p.Accounts.ToArray())));

        // A cluster can have shares of the same name.
        var before = (await GetSharesAsync(share.Name, cancellationToken).ConfigureAwait(false)).Select(s => s.Path).ToHashSet();
        var output = await client.InvokeRowAsync(ShareClass, Method, arguments, cancellationToken).ConfigureAwait(false);
        WmiMethodException.CheckRow(Method, output);
        var shares = await GetSharesAsync(share.Name, cancellationToken).ConfigureAwait(false);
        if (shares.Count > 1)
        {
            shares = [.. shares.Where(s => !before.Contains(s.Path))];
        }

        return shares is [var created]
            ? created
            : throw new WireFormatException("the server does not tell which share it created");
    }

    /// <summary>Changes a share. <see cref="GrantAsync"/> and the others are for who may use it.</summary>
    public async Task ChangeAsync(SmbShare share, SmbShareChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(share);
        ArgumentNullException.ThrowIfNull(changes);
        (string Name, object? Value)[] values =
        [
            ("Description", changes.Description),
            ("ConcurrentUserLimit", changes.UserLimit),
            ("EncryptData", changes.IsEncrypted),
            ("FolderEnumerationMode", changes.HidesUnreadable is { } hides ? EnumerationMode(hides) : null),
        ];
        values = [.. values.Where(v => v.Value is not null)];
        if (values.Length > 0)
        {
            await client.UpdateRowAsync(share.Path, values, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Lets accounts (<c>DOMAIN\name</c>) use a share, and returns the permissions that it has then.
    /// </summary>
    /// <exception cref="ArgumentException">The right is <see cref="SmbShareRight.Custom"/>.</exception>
    public Task<IReadOnlyList<SmbShareAccess>> GrantAsync(
        SmbShare share, IReadOnlyList<string> accounts, SmbShareRight right, CancellationToken cancellationToken = default)
    {
        if (right == SmbShareRight.Custom)
        {
            throw new ArgumentException("a custom right cannot be granted", nameof(right));
        }

        return AccessAsync(share, "GrantAccess", [Accounts(accounts), ("AccessRight", (uint)right)], cancellationToken);
    }

    /// <summary>Takes away what <see cref="GrantAsync"/> gave.</summary>
    public Task<IReadOnlyList<SmbShareAccess>> RevokeAsync(
        SmbShare share, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        AccessAsync(share, "RevokeAccess", [Accounts(accounts)], cancellationToken);

    /// <summary>Refuses accounts, whatever else lets them in.</summary>
    public Task<IReadOnlyList<SmbShareAccess>> BlockAsync(
        SmbShare share, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        AccessAsync(share, "BlockAccess", [Accounts(accounts)], cancellationToken);

    /// <summary>Takes back what <see cref="BlockAsync"/> did.</summary>
    public Task<IReadOnlyList<SmbShareAccess>> UnblockAsync(
        SmbShare share, IReadOnlyList<string> accounts, CancellationToken cancellationToken = default) =>
        AccessAsync(share, "UnblockAccess", [Accounts(accounts)], cancellationToken);

    /// <summary>Ends a share, also for those who use it. The folder and its files stay.</summary>
    public Task RemoveAsync(SmbShare share, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(share);
        return client.DeleteRowAsync(share.Path, cancellationToken);
    }

    /// <summary>Who is connected.</summary>
    public Task<IReadOnlyList<SmbShareSession>> GetSessionsAsync(CancellationToken cancellationToken = default) =>
        AllAsync("SELECT * FROM MSFT_SmbSession", SmbShareSession.From, cancellationToken);

    /// <summary>
    /// Disconnects a client: it loses what it did not save. Most clients connect again by themselves.
    /// </summary>
    public Task CloseSessionAsync(SmbShareSession session, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(session);
        return CloseAsync(session.Path, cancellationToken);
    }

    public Task<IReadOnlyList<SmbShareOpenFile>> GetOpenFilesAsync(CancellationToken cancellationToken = default) =>
        AllAsync("SELECT * FROM MSFT_SmbOpenFile", SmbShareOpenFile.From, cancellationToken);

    /// <summary>Closes a file of a client, which loses what it did not save.</summary>
    public Task CloseFileAsync(SmbShareOpenFile file, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        return CloseAsync(file.Path, cancellationToken);
    }

    internal static string PathOf(WmiRow row) =>
        row.Path ?? throw new WireFormatException($"an object of {row.ClassName} without a path");

    private static uint EnumerationMode(bool hidesUnreadable) => hidesUnreadable ? 0u : 1u;

    private static (string Name, object? Value) Accounts(IReadOnlyList<string> accounts)
    {
        ArgumentNullException.ThrowIfNull(accounts);
        return ("AccountName", accounts.ToArray());
    }

    private async Task<IReadOnlyList<T>> AllAsync<T>(
        string query, Func<WmiRow, T> read, CancellationToken cancellationToken)
    {
        var all = new List<T>();
        await foreach (var row in client.QueryRowsAsync(query, cancellationToken).ConfigureAwait(false))
        {
            all.Add(read(row));
        }

        return all;
    }

    private async Task CloseAsync(string path, CancellationToken cancellationToken)
    {
        const string Method = "ForceClose";
        var output = await client.InvokeRowAsync(path, Method, null, cancellationToken).ConfigureAwait(false);
        WmiMethodException.CheckRow(Method, output);
    }

    private async Task<IReadOnlyList<SmbShareAccess>> AccessAsync(
        SmbShare share,
        string method,
        IReadOnlyList<(string Name, object? Value)> arguments,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(share);
        var output = await client.InvokeRowAsync(share.Path, method, arguments, cancellationToken).ConfigureAwait(false);
        WmiMethodException.CheckRow(method, output);
        return
        [
            .. output.GetArray<WmiRow>("Output").Select(entry => new SmbShareAccess(
                entry.GetString("AccountName") ?? "",
                (SmbShareRight)Math.Min(entry.GetValue<uint>("AccessRight") ?? 3, 3),
                entry.GetValue<uint>("AccessControlType") == 1)),
        ];
    }
}
