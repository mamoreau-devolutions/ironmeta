using System.Net;
using Devolutions.IronMeta.Core;
using Management = Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpServerManagement;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <content>The calls for DHCPv6, on Windows Server 2008 and later. A scope goes by its prefix.</content>
public sealed partial class DhcpClient
{
    /// <summary>The settings of the server for all scopes, or of one scope.</summary>
    public Task<DhcpServerConfiguration6> GetConfiguration6Async(
        DhcpOptionLevel level, CancellationToken cancellationToken = default) =>
        GetAsync(
            Management.GetConfiguration6, new DhcpRequest<DhcpOptionLevel> { Value = level }, cancellationToken);

    public Task<DhcpStatistics6> GetStatistics6Async(CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetStatistics6, new DhcpRequest(), cancellationToken);

    /// <summary>The prefixes of the scopes.</summary>
    public IAsyncEnumerable<IPAddress> GetScopePrefixesAsync(CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumScopes6,
            new DhcpEnumerationRequest { PreferredMaximum = PageElements },
            p => p,
            cancellationToken);

    /// <summary>All the IPv6 scopes, with one call for each.</summary>
    public Task<IReadOnlyList<DhcpScope6>> GetScopes6Async(CancellationToken cancellationToken = default) =>
        GetEachAsync(GetScopePrefixesAsync(cancellationToken), GetScope6Async, cancellationToken);

    public Task<DhcpScope6> GetScope6Async(IPAddress prefix, CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetScope6, new DhcpRequest<IPAddress> { Value = prefix }, cancellationToken);

    public Task CreateScope6Async(DhcpScope6 scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var request = new DhcpScope6Request { Prefix = scope.Prefix, Information = scope };
        return DoAsync(Management.CreateScope6, request, cancellationToken);
    }

    /// <summary>Changes the name, the comment, the preference and the state of a scope.</summary>
    public Task UpdateScope6Async(DhcpScope6 scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var request = new DhcpScope6Request { Prefix = scope.Prefix, Information = scope };
        return DoAsync(Management.SetScope6, request, cancellationToken);
    }

    /// <summary>
    /// Deletes a scope. Unless <paramref name="withLeases"/> is set, the server refuses when it has leases.
    /// </summary>
    public Task DeleteScope6Async(
        IPAddress prefix, bool withLeases = false, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.DeleteScope6,
            new DhcpDeleteScopeRequest { Scope = prefix, Force = withLeases ? DhcpForce.Full : DhcpForce.None },
            cancellationToken);

    /// <summary>The addresses of the prefix that the scope does not give.</summary>
    public Task<IReadOnlyList<DhcpRange>> GetExclusions6Async(
        IPAddress prefix, CancellationToken cancellationToken = default) =>
        ToListAsync(EnumerateElements6Async(
            prefix,
            DhcpSubnetElement6.Exclusions,
            e => (e as DhcpSubnetElement6.Exclusion)?.Value ?? throw Unexpected("an exclusion"),
            cancellationToken));

    public Task AddExclusion6Async(IPAddress prefix, DhcpRange range, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.AddElement6,
            new DhcpElement6Request { Prefix = prefix, Element = new DhcpSubnetElement6.Exclusion(range) },
            cancellationToken);

    public Task RemoveExclusion6Async(
        IPAddress prefix, DhcpRange range, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.RemoveElement6,
            new DhcpElement6Request { Prefix = prefix, Element = new DhcpSubnetElement6.Exclusion(range) },
            cancellationToken);

    public IAsyncEnumerable<DhcpReservation6> GetReservations6Async(
        IPAddress prefix, CancellationToken cancellationToken = default) =>
        EnumerateElements6Async(
            prefix,
            DhcpSubnetElement6.Reservations,
            e => (e as DhcpSubnetElement6.Reservation)?.Value ?? throw Unexpected("a reservation"),
            cancellationToken);

    public Task AddReservation6Async(
        IPAddress prefix, DhcpReservation6 reservation, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.AddElement6,
            new DhcpElement6Request { Prefix = prefix, Element = new DhcpSubnetElement6.Reservation(reservation) },
            cancellationToken);

    /// <summary>Deletes a reservation and the lease of its client.</summary>
    public Task RemoveReservation6Async(
        IPAddress prefix, DhcpReservation6 reservation, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.RemoveElement6,
            new DhcpElement6Request
            {
                Prefix = prefix,
                Element = new DhcpSubnetElement6.Reservation(reservation),
                Force = DhcpForce.Full,
            },
            cancellationToken);

    /// <summary>The leases of a scope.</summary>
    public IAsyncEnumerable<DhcpLease6> GetLeases6Async(
        IPAddress prefix, CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumLeases6,
            new DhcpEnumLeases6Request { Prefix = prefix, PreferredMaximum = PageBytes },
            IPAddress.IPv6Any,
            (r, h) => r.ResumeHandle = h,
            l => l ?? throw Missing(Management.EnumLeases6.Name),
            cancellationToken);

    /// <summary>The lease at an address; null when there is none.</summary>
    public async Task<DhcpLease6?> FindLease6Async(IPAddress address, CancellationToken cancellationToken = default)
    {
        var request = new DhcpRequest<DhcpSearch> { Value = new DhcpSearch.ByAddress(address) };
        var response = await SendAsync(Management.GetLease6, request, cancellationToken).ConfigureAwait(false);
        return Found(Management.GetLease6.Name, response, DhcpError.JetError);
    }

    /// <summary>Deletes the lease at an address. The server refuses for a reservation.</summary>
    public Task DeleteLease6Async(IPAddress address, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.DeleteLease6,
            new DhcpRequest<DhcpSearch> { Value = new DhcpSearch.ByAddress(address) },
            cancellationToken);

    /// <summary>The definitions of the standard options, or those of a vendor class.</summary>
    public IAsyncEnumerable<DhcpOptionDefinition> GetOptionDefinitions6Async(
        string? vendorClass = null, CancellationToken cancellationToken = default) =>
        EnumerateAsync(Management.EnumOptions6, EnumOptions(null, null, vendorClass), d => d, cancellationToken);

    /// <summary>The standard options that have a value at a level.</summary>
    public IAsyncEnumerable<DhcpOption> GetOptions6Async(
        DhcpOptionLevel level, CancellationToken cancellationToken = default) =>
        EnumerateAsync(Management.EnumOptionValues6, EnumOptions(level, null, null), o => o, cancellationToken);

    /// <summary>Gives a standard option its value at a level.</summary>
    public Task SetOption6Async(
        DhcpOptionLevel level, DhcpOption option, CancellationToken cancellationToken = default) =>
        DoAsync(Management.SetOptionValue6, SetOption(level, option, null, null), cancellationToken);

    /// <summary>Takes the value of a standard option away from a level.</summary>
    public Task RemoveOption6Async(DhcpOptionLevel level, uint id, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.RemoveOptionValue6, SetOption(level, new DhcpOption(id), null, null), cancellationToken);

    private static WireFormatException Unexpected(string expected) => new($"another element than {expected}");

    private IAsyncEnumerable<TItem> EnumerateElements6Async<TItem>(
        IPAddress prefix, ushort type, Func<DhcpSubnetElement6, TItem> convert, CancellationToken cancellationToken) =>
        EnumerateAsync(
            Management.EnumElements6,
            new DhcpEnumElementsRequest { Scope = prefix, Type = type, PreferredMaximum = PageBytes },
            convert,
            cancellationToken);
}
