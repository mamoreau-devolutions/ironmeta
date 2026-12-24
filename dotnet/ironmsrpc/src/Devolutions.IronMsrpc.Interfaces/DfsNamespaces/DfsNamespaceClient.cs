using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Management = Devolutions.IronMsrpc.Interfaces.DfsNamespaces.DfsNamespaceManagement;

namespace Devolutions.IronMsrpc.Interfaces.DfsNamespaces;

/// <summary>
/// The DFS namespaces of a server or a domain, on a connection bound to
/// <see cref="DfsNamespaceManagement.Interface"/>. A failed call throws an <see cref="RpcException"/> with its Win32
/// error (<see cref="DfsStatus"/>).
/// </summary>
/// <remarks>
/// The service takes the account of the SMB session: Windows Server refuses a bind with RPC authentication, so bind
/// with <see cref="Pdu.AuthLevel.None"/>, and require the encryption of SMB for privacy.
/// </remarks>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed partial class DfsNamespaceClient(RpcClient rpc)
{
    /// <summary>The server divides it by the size of a structure: some hundred entries in each page.</summary>
    private const uint PreferredLength = 0x1_0000;

    /// <summary>Far more entries than a namespace has: a server that returns more would never stop.</summary>
    private const int MaxEntries = 1 << 20;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The version of the DFS service: 4 for Windows Server 2003, 6 since Windows Server 2008.</summary>
    public Task<uint> GetVersionAsync(CancellationToken cancellationToken = default) =>
        Rpc.CallAsync(Management.GetVersion, default, cancellationToken);

    /// <summary>
    /// The highest versions of namespaces that both the server and its domain have. It asks for both: Windows Server
    /// refuses the origin that the specification has for this.
    /// </summary>
    public async Task<DfsSupportedVersions> GetSupportedVersionsAsync(CancellationToken cancellationToken = default)
    {
        var server = await GetServerVersionsAsync(cancellationToken).ConfigureAwait(false);
        var domain = await GetDomainVersionsAsync(cancellationToken).ConfigureAwait(false);
        return server with
        {
            DomainBased = server.DomainBased < domain.DomainBased ? server.DomainBased : domain.DomainBased,
            DomainBasedCapabilities = server.DomainBasedCapabilities & domain.DomainBasedCapabilities,
        };
    }

    /// <summary>The versions of namespaces that the server has.</summary>
    public Task<DfsSupportedVersions> GetServerVersionsAsync(CancellationToken cancellationToken = default) =>
        GetVersionsAsync(1, cancellationToken);

    /// <summary>The versions of namespaces that the schema of the server's domain has.</summary>
    public Task<DfsSupportedVersions> GetDomainVersionsAsync(CancellationToken cancellationToken = default) =>
        GetVersionsAsync(2, cancellationToken);

    /// <summary>The namespaces that a server hosts.</summary>
    public IAsyncEnumerable<DfsRoot> GetRootsAsync(string server, CancellationToken cancellationToken = default) =>
        EnumerateRootsAsync(server, 300, cancellationToken);

    /// <summary>The domain-based namespaces of a domain. Only a domain controller has them.</summary>
    public IAsyncEnumerable<DfsRoot> GetDomainNamespacesAsync(
        string domain, CancellationToken cancellationToken = default) =>
        EnumerateRootsAsync(domain, 200, cancellationToken);

    /// <summary>
    /// The root of a namespace, then all its folders. The server must be one that hosts the namespace. Entries can be
    /// there twice or not at all when somebody changes the namespace between two pages.
    /// </summary>
    public IAsyncEnumerable<DfsEntry> GetEntriesAsync(
        string path, DfsDetail detail = DfsDetail.Full, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        return EnumerateAsync<DfsEntry>(
            (uint)detail,
            async (info, resume, token) => await Rpc.CallAsync(
                Management.EnumEntries, (path, (uint)detail, PreferredLength, info, resume), token).ConfigureAwait(false),
            Check,
            cancellationToken);
    }

    /// <summary>One root or folder.</summary>
    public async Task<DfsEntry> GetEntryAsync(
        string path, DfsDetail detail = DfsDetail.Full, CancellationToken cancellationToken = default)
    {
        var entry = await GetInfoAsync(path, (uint)detail, cancellationToken).ConfigureAwait(false);
        Check(entry);
        return entry;
    }

    /// <summary>
    /// The GUID of the current state of a namespace: another one after each change. Empty for a stand-alone namespace.
    /// </summary>
    public async Task<Guid> GetGenerationAsync(string path, CancellationToken cancellationToken = default) =>
        (await GetInfoAsync(path, 7, cancellationToken).ConfigureAwait(false)).Generation ?? default;

    /// <summary>The version of a namespace: 2.0 for a domain-based one in Windows Server 2008 mode.</summary>
    public async Task<Version> GetNamespaceVersionAsync(string path, CancellationToken cancellationToken = default) =>
        (await GetInfoAsync(path, 50, cancellationToken).ConfigureAwait(false)).NamespaceVersion ?? new Version(0, 0);

    /// <summary>The comment of a root or a folder.</summary>
    public async Task<string> GetCommentAsync(string path, CancellationToken cancellationToken = default) =>
        (await GetInfoAsync(path, 100, cancellationToken).ConfigureAwait(false)).Comment ?? "";

    /// <summary>
    /// The security descriptor of a folder, which says who sees it with access-based enumeration; null when the folder
    /// has none of its own. Self-relative (MS-DTYP 2.4.6).
    /// </summary>
    public async Task<byte[]?> GetSecurityDescriptorAsync(string path, CancellationToken cancellationToken = default) =>
        (await GetInfoAsync(path, 150, cancellationToken).ConfigureAwait(false)).SecurityDescriptor;

    private static void Check(DfsEntry entry)
    {
        if (entry.Path.Length == 0)
        {
            throw new WireFormatException("an entry without a path");
        }

        if (entry.Targets?.Any(t => t.Server.Length == 0 || t.Share.Length == 0) == true)
        {
            throw new WireFormatException("a target without a server or a share");
        }
    }

    private async Task<DfsSupportedVersions> GetVersionsAsync(ushort origin, CancellationToken cancellationToken)
    {
        var (versions, status) = await Rpc.CallAsync(
            Management.GetSupportedVersions, (origin, null), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Management.GetSupportedVersions.Name, status);
        return versions;
    }

    private async Task<DfsEntry> GetInfoAsync(string path, uint level, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var (info, status) = await Rpc.CallAsync(
            Management.GetInfo, (path, null, null, level), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Management.GetInfo.Name, status);
        return info.Level == level && info.Value is not null
            ? info.Value
            : throw new WireFormatException($"{Management.GetInfo.Name} returned nothing");
    }

    private IAsyncEnumerable<DfsRoot> EnumerateRootsAsync(string name, uint level, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return EnumerateAsync<DfsRoot>(
            level,
            async (info, resume, token) => await Rpc.CallAsync(
                Management.EnumRoots, (name, level, PreferredLength, info, resume), token).ConfigureAwait(false),
            r =>
            {
                if (r.Path.Length == 0)
                {
                    throw new WireFormatException("a namespace without a name");
                }
            },
            cancellationToken);
    }

    private static async IAsyncEnumerable<T> EnumerateAsync<T>(
        uint level,
        Func<LeveledInfo<EntryContainer<T>>, uint, CancellationToken,
            Task<(LeveledInfo<EntryContainer<T>>? Info, uint? ResumeHandle, uint Status)>> call,
        Action<T> check,
        [EnumeratorCancellation] CancellationToken cancellationToken)
    {
        var name = Management.EnumEntries.Name;
        var request = new LeveledInfo<EntryContainer<T>> { Level = level, Value = new EntryContainer<T>() };
        var seen = new HashSet<uint> { 0 };
        var count = 0;
        var handle = 0u;
        while (true)
        {
            var (info, resume, status) = await call(request, handle, cancellationToken).ConfigureAwait(false);
            if (status == DfsStatus.NoMoreItems)
            {
                yield break;
            }

            RpcException.ThrowIfFailed(name, status);
            var entries = info?.Value?.Entries;
            if (entries is null || info!.Level != level)
            {
                throw new WireFormatException($"{name} returned no entries of the level");
            }

            count += entries.Length;
            if (count > MaxEntries)
            {
                throw new WireFormatException($"{name} did not end after {MaxEntries} entries");
            }

            // A server without a handle gave all that it has.
            handle = resume ?? 0;
            if (handle != 0 && (entries.Length == 0 || !seen.Add(handle)))
            {
                throw new WireFormatException($"{name} does not advance");
            }

            foreach (var entry in entries)
            {
                check(entry);
                yield return entry;
            }

            if (handle == 0)
            {
                yield break;
            }
        }
    }
}
