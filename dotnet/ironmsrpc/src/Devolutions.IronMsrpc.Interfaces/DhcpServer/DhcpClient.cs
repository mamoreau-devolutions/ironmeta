using System.Net;
using System.Runtime.CompilerServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Management = Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpServerManagement;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>
/// The management of a DHCP server, on a connection bound to <see cref="Management.Interface"/> and
/// <see cref="Management.Interface2"/>:
/// <code>
/// options = options with { Bind = new BindConfig(DhcpServerManagement.Interface2) };
/// await using var rpc = await RpcConnection.ConnectAsync(host, DhcpServerManagement.Interface, options);
/// var client = new DhcpClient(rpc);
/// foreach (var scope in await client.GetScopesAsync())
/// {
///     Console.WriteLine($"{scope.Address} {scope.Name}");
///     await foreach (var lease in client.GetLeasesAsync(scope.Address))
///     {
///         Console.WriteLine($"  {lease.Address} {lease.Client} {lease.Name} {lease.Ends}");
///     }
/// }
/// </code>
/// </summary>
/// <remarks>
/// <para>
/// A call that the server refuses throws an <see cref="RpcException"/> with one of the codes of <see cref="DhcpError"/>,
/// and one that the version of the server does not have throws one for the fault.
/// </para>
/// <para>
/// An enumeration asks for one page at a time, as it is read. A server that wants to go on from where it already was
/// gives a <see cref="WireFormatException"/>, not an endless loop.
/// </para>
/// </remarks>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed partial class DhcpClient(RpcClient rpc)
{
    /// <summary>The most that the server puts in a page, in bytes.</summary>
    private const uint PageBytes = 0x1_0000;

    /// <summary>For the methods that count elements.</summary>
    private const uint PageElements = 1000;

    /// <summary>The most free addresses that the server gives in one call.</summary>
    private const uint MaxFreeAddresses = 1024;

    private const int MaxEntries = 1 << 20;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The name of the server in the calls. It ignores it.</summary>
    public string? ServerName { get; init; }

    /// <summary>Calls a method and gives what it answers, whatever its status.</summary>
    public Task<TResponse> SendAsync<TRequest, TResponse>(
        RpcOperation<TRequest, TResponse> operation, TRequest request, CancellationToken cancellationToken = default)
        where TRequest : DhcpRequest
    {
        ArgumentNullException.ThrowIfNull(operation);
        ArgumentNullException.ThrowIfNull(request);
        request.ServerName ??= ServerName;
        return Rpc.CallAsync(operation, request, cancellationToken);
    }

    public Task<DhcpServerVersion> GetVersionAsync(CancellationToken cancellationToken = default) =>
        GetValueAsync(Management.GetVersion, new DhcpRequest(), cancellationToken);

    public Task<DhcpServerConfiguration> GetConfigurationAsync(CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetConfiguration, new DhcpRequest(), cancellationToken);

    /// <summary>Changes the fields of the configuration that the bits name.</summary>
    public Task SetConfigurationAsync(
        DhcpConfigurationFields fields,
        DhcpServerConfiguration configuration,
        CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.SetConfiguration,
            new DhcpSetConfigurationRequest { Fields = fields, Configuration = configuration },
            cancellationToken);

    /// <summary>How many times the server pings an address before it offers it: 0 to 5.</summary>
    public Task SetPingRetriesAsync(uint count, CancellationToken cancellationToken = default) =>
        SetConfigurationAsync(DhcpConfigurationFields.PingRetries, new() { PingRetries = count }, cancellationToken);

    /// <summary>Whether the server writes an audit log.</summary>
    public Task SetAuditLogAsync(bool isEnabled, CancellationToken cancellationToken = default) =>
        SetConfigurationAsync(DhcpConfigurationFields.AuditLog, new() { HasAuditLog = isEnabled }, cancellationToken);

    /// <summary>An attribute of the server; null when the server does not have it.</summary>
    public async Task<DhcpAttributeValue?> GetAttributeAsync(
        DhcpAttributeId id, CancellationToken cancellationToken = default)
    {
        var attributes = await GetListAsync(
            Management.QueryAttributes, new DhcpAttributesRequest { Ids = [id] }, cancellationToken)
            .ConfigureAwait(false);
        return attributes.FirstOrDefault(a => a.Id == id)?.Value;
    }

    /// <summary>Windows Server 2008 R2 and later.</summary>
    public Task<DhcpStatistics> GetStatisticsAsync(CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetStatistics, new DhcpRequest(), cancellationToken);

    public async Task<DhcpAuditLog> GetAuditLogAsync(CancellationToken cancellationToken = default)
    {
        var log = await SendAsync(Management.GetAuditLog, new DhcpRequest<uint>(), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(Management.GetAuditLog.Name, log.Status);
        return log;
    }

    /// <summary>The network connections of the server, and whether it answers DHCPv4 on them.</summary>
    public Task<IReadOnlyList<DhcpBinding>> GetBindingsAsync(CancellationToken cancellationToken = default) =>
        GetListAsync(Management.GetBindings, new DhcpRequest<uint>(), cancellationToken);

    /// <summary>The addresses of the scopes.</summary>
    public IAsyncEnumerable<IPAddress> GetScopeAddressesAsync(CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumScopes,
            new DhcpEnumerationRequest { PreferredMaximum = PageElements },
            a => a,
            cancellationToken);

    /// <summary>All the scopes, with one call for each.</summary>
    public Task<IReadOnlyList<DhcpScope>> GetScopesAsync(CancellationToken cancellationToken = default) =>
        GetEachAsync(GetScopeAddressesAsync(cancellationToken), GetScopeAsync, cancellationToken);

    public Task<DhcpScope> GetScopeAsync(IPAddress scope, CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetScope, new DhcpRequest<IPAddress> { Value = scope }, cancellationToken);

    /// <summary>Creates a scope, such as one of <see cref="DhcpScope.Create"/>.</summary>
    public Task CreateScopeAsync(DhcpScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var request = new DhcpScopeRequest { Scope = scope.Address, Information = scope };
        return DoAsync(Management.CreateScope, request, cancellationToken);
    }

    /// <summary>Changes the name, the comment and the state of a scope. The mask of a scope never changes.</summary>
    public Task UpdateScopeAsync(DhcpScope scope, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        var request = new DhcpScopeRequest { Scope = scope.Address, Information = scope };
        return DoAsync(Management.SetScope, request, cancellationToken);
    }

    /// <summary>Whether the server gives addresses of a scope.</summary>
    public async Task SetScopeActiveAsync(
        IPAddress scope, bool isActive, CancellationToken cancellationToken = default)
    {
        var information = await GetScopeAsync(scope, cancellationToken).ConfigureAwait(false);
        information.IsActive = isActive;
        await UpdateScopeAsync(information, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Deletes a scope. Unless <paramref name="withLeases"/> is set, the server refuses when it has leases.
    /// </summary>
    public Task DeleteScopeAsync(
        IPAddress scope, bool withLeases = false, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.DeleteScope,
            new DhcpDeleteScopeRequest { Scope = scope, Force = withLeases ? DhcpForce.Full : DhcpForce.None },
            cancellationToken);

    /// <summary>The elements of a scope of a type.</summary>
    public IAsyncEnumerable<DhcpSubnetElement> GetElementsAsync(
        IPAddress scope, DhcpElementType type, CancellationToken cancellationToken = default) =>
        EnumerateElementsAsync(scope, type, e => e, cancellationToken);

    public Task AddElementAsync(
        IPAddress scope, DhcpSubnetElement element, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.AddElement,
            new DhcpElementRequest { Scope = scope, Element = element },
            cancellationToken);

    public Task RemoveElementAsync(
        IPAddress scope,
        DhcpSubnetElement element,
        DhcpForce force = DhcpForce.None,
        CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.RemoveElement,
            new DhcpElementRequest { Scope = scope, Element = element, Force = force },
            cancellationToken);

    /// <summary>The addresses that a scope gives. A Windows server has one range for each scope.</summary>
    public Task<IReadOnlyList<DhcpScopeRange>> GetRangesAsync(
        IPAddress scope, CancellationToken cancellationToken = default) =>
        ToListAsync(
            EnumerateElementsAsync(
                scope, DhcpElementType.RangesDhcpAndBootp, e => e.ToRange(), cancellationToken));

    /// <summary>Gives a scope its range, or changes it.</summary>
    public Task SetRangeAsync(IPAddress scope, DhcpScopeRange range, CancellationToken cancellationToken = default) =>
        AddElementAsync(scope, DhcpSubnetElement.For(range), cancellationToken);

    public Task RemoveRangeAsync(
        IPAddress scope, DhcpScopeRange range, CancellationToken cancellationToken = default) =>
        RemoveElementAsync(scope, DhcpSubnetElement.For(range), cancellationToken: cancellationToken);

    /// <summary>The addresses of the range that the scope does not give.</summary>
    public Task<IReadOnlyList<DhcpRange>> GetExclusionsAsync(
        IPAddress scope, CancellationToken cancellationToken = default) =>
        ToListAsync(
            EnumerateElementsAsync(scope, DhcpElementType.Exclusions, e => e.ToExclusion(), cancellationToken));

    public Task AddExclusionAsync(IPAddress scope, DhcpRange range, CancellationToken cancellationToken = default) =>
        AddElementAsync(scope, DhcpSubnetElement.ForExclusion(range), cancellationToken);

    public Task RemoveExclusionAsync(
        IPAddress scope, DhcpRange range, CancellationToken cancellationToken = default) =>
        RemoveElementAsync(scope, DhcpSubnetElement.ForExclusion(range), cancellationToken: cancellationToken);

    /// <summary>
    /// The reservations of a scope. Their names are in its leases (<see cref="GetLeasesAsync"/>).
    /// </summary>
    public IAsyncEnumerable<DhcpReservation> GetReservationsAsync(
        IPAddress scope, CancellationToken cancellationToken = default) =>
        EnumerateElementsAsync(scope, DhcpElementType.Reservations, e => e.ToReservation(scope), cancellationToken);

    public Task AddReservationAsync(
        IPAddress scope, DhcpReservation reservation, CancellationToken cancellationToken = default) =>
        AddElementAsync(scope, DhcpSubnetElement.For(reservation), cancellationToken);

    /// <summary>Deletes a reservation and the lease of its client.</summary>
    public Task RemoveReservationAsync(
        IPAddress scope, DhcpReservation reservation, CancellationToken cancellationToken = default) =>
        RemoveElementAsync(scope, DhcpSubnetElement.For(reservation), DhcpForce.Full, cancellationToken);

    /// <summary>
    /// Changes the name and the comment of the client at an address. A reservation has none until this gives them.
    /// </summary>
    public async Task DescribeClientAsync(
        IPAddress address, string? name, string? comment, CancellationToken cancellationToken = default)
    {
        var search = new DhcpRequest<DhcpSearch> { Value = new DhcpSearch.ByAddress(address) };
        var lease = await GetAsync(Management.GetLeaseV4, search, cancellationToken).ConfigureAwait(false);
        (lease.Name, lease.Comment) = (name, comment);
        await DoAsync(Management.SetLeaseV4, new DhcpRequest<DhcpLease> { Value = lease }, cancellationToken)
            .ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<DhcpSuperscope>> GetSuperscopesAsync(CancellationToken cancellationToken = default) =>
        DhcpSuperscope.FromTable(
            await GetListAsync(Management.GetSuperscopes, new DhcpRequest(), cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Puts a scope in a superscope, which comes to be with its first scope and ends with its last one. Null takes the
    /// scope out.
    /// </summary>
    public Task SetSuperscopeAsync(
        IPAddress scope, string? superscope, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.SetSuperscope,
            new DhcpSetSuperscopeRequest { Scope = scope, Name = superscope, MayMove = true },
            cancellationToken);

    /// <summary>Deletes a superscope and leaves its scopes.</summary>
    public Task DeleteSuperscopeAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        return DoAsync(Management.DeleteSuperscope, new DhcpRequest<string> { Value = name }, cancellationToken);
    }

    /// <summary>
    /// Up to <paramref name="count"/> addresses that nobody has, 1024 at most, in a scope or in a part of its range.
    /// Windows Server 2012 and later.
    /// </summary>
    public async Task<IReadOnlyList<IPAddress>> GetFreeAddressesAsync(
        IPAddress scope, uint count = 1, DhcpRange? within = null, CancellationToken cancellationToken = default)
    {
        var request = new DhcpFreeAddressesRequest
        {
            Scope = scope,
            Start = within?.Start ?? IPAddress.Any,
            End = within?.End ?? IPAddress.Any,
            Count = Math.Min(count, MaxFreeAddresses),
        };
        var response = await SendAsync(Management.GetFreeAddresses, request, cancellationToken).ConfigureAwait(false);

        // The server says so when there are fewer.
        if (response.Status != DhcpError.ReachedEndOfSelection)
        {
            RpcException.ThrowIfFailed(Management.GetFreeAddresses.Name, response.Status);
        }

        return response.Value ?? [];
    }

    /// <summary>
    /// The leases of a scope, or of all scopes if that is null, reservations without a lease included. A scope that does
    /// not exist has none. Windows Server 2012 and later: see <see cref="GetLeasesV5Async"/>.
    /// </summary>
    public IAsyncEnumerable<DhcpLease> GetLeasesAsync(
        IPAddress? scope = null, CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumLeases,
            new DhcpEnumLeasesRequest { Scope = scope ?? IPAddress.Any, PreferredMaximum = PageBytes },
            l => l ?? throw Missing(Management.EnumLeases.Name),
            cancellationToken);

    /// <summary>As <see cref="GetLeasesAsync"/>, with the call of older servers.</summary>
    public IAsyncEnumerable<DhcpLease> GetLeasesV5Async(
        IPAddress? scope = null, CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumLeasesV5,
            new DhcpEnumLeasesRequest { Scope = scope ?? IPAddress.Any, PreferredMaximum = PageBytes },
            l => l ?? throw Missing(Management.EnumLeasesV5.Name),
            cancellationToken);

    /// <summary>A lease; null when there is none. Windows Server 2012 and later.</summary>
    public async Task<DhcpLease?> FindLeaseAsync(DhcpSearch search, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(search);
        var response = await SendAsync(
            Management.GetLease, new DhcpRequest<DhcpSearch> { Value = search }, cancellationToken)
            .ConfigureAwait(false);
        return Found(Management.GetLease.Name, response, DhcpError.JetError);
    }

    /// <summary>The lease at an address; null when there is none. Windows Server 2012 and later.</summary>
    public Task<DhcpLease?> FindLeaseAsync(IPAddress address, CancellationToken cancellationToken = default) =>
        FindLeaseAsync(new DhcpSearch.ByAddress(address), cancellationToken);

    /// <summary>Deletes the lease at an address. The server refuses for a reservation.</summary>
    public Task DeleteLeaseAsync(IPAddress address, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.DeleteLease,
            new DhcpRequest<DhcpSearch> { Value = new DhcpSearch.ByAddress(address) },
            cancellationToken);

    /// <summary>The definitions of the standard options, or those of a vendor class.</summary>
    public IAsyncEnumerable<DhcpOptionDefinition> GetOptionDefinitionsAsync(
        string? vendorClass = null, CancellationToken cancellationToken = default) =>
        EnumerateAsync(Management.EnumOptions, EnumOptions(null, null, vendorClass), d => d, cancellationToken);

    public Task DefineOptionAsync(
        DhcpOptionDefinition definition, string? vendorClass = null, CancellationToken cancellationToken = default) =>
        DoAsync(Management.CreateOption, Define(definition, vendorClass), cancellationToken);

    /// <summary>Changes the definition of an option.</summary>
    public Task UpdateOptionAsync(
        DhcpOptionDefinition definition, string? vendorClass = null, CancellationToken cancellationToken = default) =>
        DoAsync(Management.SetOption, Define(definition, vendorClass), cancellationToken);

    /// <summary>Deletes the definition of an option.</summary>
    public Task UndefineOptionAsync(
        uint id, string? vendorClass = null, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.RemoveOption,
            new DhcpOptionRequest { Id = id, Flags = VendorFlags(vendorClass), VendorClass = vendorClass },
            cancellationToken);

    /// <summary>
    /// The options that have a value at a level, for the clients without a user class or for those of one, and the
    /// standard ones or those of a vendor class. Those of the levels around it are not in there.
    /// </summary>
    public IAsyncEnumerable<DhcpOption> GetOptionsAsync(
        DhcpOptionLevel level,
        string? userClass = null,
        string? vendorClass = null,
        CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumOptionValues, EnumOptions(level, userClass, vendorClass), o => o, cancellationToken);

    /// <summary>The value of a standard option at a level; null when it has none there.</summary>
    public async Task<DhcpOption?> FindOptionAsync(
        DhcpOptionLevel level, uint id, CancellationToken cancellationToken = default)
    {
        var response = await SendAsync(
            Management.GetOptionValue, new DhcpOptionValueRequest { Id = id, Level = level }, cancellationToken)
            .ConfigureAwait(false);
        return Found(
            Management.GetOptionValue.Name, response, DhcpError.FileNotFound, DhcpError.OptionNotPresent);
    }

    /// <summary>Gives an option its value at a level.</summary>
    public Task SetOptionAsync(
        DhcpOptionLevel level,
        DhcpOption option,
        string? userClass = null,
        string? vendorClass = null,
        CancellationToken cancellationToken = default) =>
        DoAsync(Management.SetOptionValue, SetOption(level, option, userClass, vendorClass), cancellationToken);

    /// <summary>Takes the value of an option away from a level.</summary>
    public Task RemoveOptionAsync(
        DhcpOptionLevel level,
        uint id,
        string? userClass = null,
        string? vendorClass = null,
        CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.RemoveOptionValue,
            SetOption(level, new DhcpOption(id), userClass, vendorClass),
            cancellationToken);

    /// <summary>The user classes and the vendor classes that the server knows.</summary>
    public IAsyncEnumerable<DhcpClass> GetClassesAsync(CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumClasses,
            new DhcpEnumClassesRequest { PreferredMaximum = PageBytes },
            c => c,
            cancellationToken);

    /// <summary>
    /// Whether the server uses its lists of filters. Windows Server 2008 R2 and later, as the other calls on filters.
    /// </summary>
    public Task<DhcpFilterSettings> GetFilterSettingsAsync(CancellationToken cancellationToken = default) =>
        GetValueAsync(Management.GetFilterSettings, new DhcpRequest(), cancellationToken);

    /// <summary>With the list that allows, the server answers only the clients in it.</summary>
    public Task SetFilterSettingsAsync(DhcpFilterSettings settings, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.SetFilterSettings, new DhcpRequest<DhcpFilterSettings> { Value = settings }, cancellationToken);

    public IAsyncEnumerable<DhcpFilter> GetFiltersAsync(
        DhcpFilterList list, CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumFilters,
            new DhcpEnumFiltersRequest { List = list, PreferredMaximum = PageBytes },
            DhcpHardwarePattern.None,
            (r, h) => r.ResumeHandle = h,
            f =>
            {
                f.List = list;
                return f;
            },
            cancellationToken);

    /// <summary>Adds a filter to its list, or moves the one with the same pattern there.</summary>
    public Task AddFilterAsync(DhcpFilter filter, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.AddFilter, new DhcpAddFilterRequest { Filter = filter, MayReplace = true }, cancellationToken);

    /// <summary>Deletes a filter from the list that has it.</summary>
    public Task DeleteFilterAsync(DhcpHardwarePattern pattern, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.DeleteFilter, new DhcpRequest<DhcpHardwarePattern> { Value = pattern }, cancellationToken);

    /// <summary>
    /// The relationships with other servers. Windows Server 2012 and later, as the other calls on failover.
    /// </summary>
    public IAsyncEnumerable<DhcpFailoverRelationship> GetFailoverRelationshipsAsync(
        CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumFailoverRelationships,
            new DhcpEnumerationRequest { PreferredMaximum = PageBytes },
            WithoutSecret,
            cancellationToken);

    public async Task<DhcpFailoverRelationship> GetFailoverRelationshipAsync(
        string name, CancellationToken cancellationToken = default) =>
        WithoutSecret(await GetAsync(
            Management.GetFailoverRelationship, new DhcpRequest<string?> { Value = name }, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>The relationship that a scope is in. The server refuses for a scope that is in none.</summary>
    public async Task<DhcpFailoverRelationship> GetScopeFailoverRelationshipAsync(
        IPAddress scope, CancellationToken cancellationToken = default) =>
        WithoutSecret(await GetAsync(
            Management.GetScopeFailoverRelationship, new DhcpRequest<IPAddress> { Value = scope }, cancellationToken)
            .ConfigureAwait(false));

    /// <summary>How the partners share the addresses of a scope.</summary>
    public Task<DhcpFailoverStatistics> GetFailoverStatisticsAsync(
        IPAddress scope, CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetFailoverStatistics, new DhcpRequest<IPAddress> { Value = scope }, cancellationToken);

    /// <summary>
    /// Whether the server uses the policies of a scope, or its own if that is null. Windows Server 2012 and later, as
    /// the other calls on policies.
    /// </summary>
    public Task<bool> ArePoliciesEnforcedAsync(IPAddress? scope, CancellationToken cancellationToken = default) =>
        GetValueAsync(
            Management.GetPolicyEnforcement,
            new DhcpPolicyScopeRequest { IsServer = scope is null, Scope = scope ?? IPAddress.Any },
            cancellationToken);

    public Task SetPoliciesEnforcedAsync(
        IPAddress? scope, bool isEnforced, CancellationToken cancellationToken = default) =>
        DoAsync(
            Management.SetPolicyEnforcement,
            new DhcpEnforcePoliciesRequest
            {
                IsServer = scope is null,
                Scope = scope ?? IPAddress.Any,
                IsEnforced = isEnforced,
            },
            cancellationToken);

    /// <summary>The policies of a scope, or those of the server if that is null.</summary>
    public IAsyncEnumerable<DhcpPolicy> GetPoliciesAsync(
        IPAddress? scope, CancellationToken cancellationToken = default) =>
        EnumerateAsync(
            Management.EnumPolicies,
            new DhcpEnumPoliciesRequest
            {
                IsServer = scope is null,
                Scope = scope ?? IPAddress.Any,
                PreferredMaximum = PageElements,
            },
            p => p,
            cancellationToken);

    public Task<DhcpPolicy> GetPolicyAsync(
        IPAddress? scope, string name, CancellationToken cancellationToken = default) =>
        GetAsync(Management.GetPolicy, Policy(scope, name), cancellationToken);

    public Task CreatePolicyAsync(DhcpPolicy policy, CancellationToken cancellationToken = default) =>
        DoAsync(Management.CreatePolicy, new DhcpRequest<DhcpPolicy> { Value = policy }, cancellationToken);

    public Task DeletePolicyAsync(IPAddress? scope, string name, CancellationToken cancellationToken = default) =>
        DoAsync(Management.DeletePolicy, Policy(scope, name), cancellationToken);

    private static DhcpPolicyRequest Policy(IPAddress? scope, string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        return new() { IsServer = scope is null, Scope = scope ?? IPAddress.Any, Name = name };
    }

    private static uint VendorFlags(string? vendorClass) => vendorClass is null ? 0 : DhcpOptionRequest.VendorFlag;

    private static DhcpEnumOptionsRequest EnumOptions(DhcpOptionLevel? level, string? userClass, string? vendorClass) =>
        new()
        {
            Flags = VendorFlags(vendorClass),
            UserClass = userClass,
            VendorClass = vendorClass,
            Level = level ?? DhcpOptionLevel.Server,
            PreferredMaximum = PageBytes,
        };

    private static DhcpDefineOptionRequest Define(DhcpOptionDefinition definition, string? vendorClass)
    {
        ArgumentNullException.ThrowIfNull(definition);
        return new()
        {
            Flags = VendorFlags(vendorClass),
            Id = definition.Id,
            VendorClass = vendorClass,
            Definition = definition,
        };
    }

    private static DhcpOptionValueRequest SetOption(
        DhcpOptionLevel level, DhcpOption option, string? userClass, string? vendorClass)
    {
        ArgumentNullException.ThrowIfNull(option);
        return new()
        {
            Flags = VendorFlags(vendorClass),
            Id = option.Id,
            UserClass = userClass,
            VendorClass = vendorClass,
            Level = level,
            Value = option.Value,
        };
    }

    private static DhcpFailoverRelationship WithoutSecret(DhcpFailoverRelationship relationship)
    {
        relationship.SharedSecret = null;
        return relationship;
    }

    private static WireFormatException Missing(string operation) => new($"{operation} returned nothing");

    private static T? Found<T>(string operation, DhcpResponse<T?> response, params ReadOnlySpan<uint> absent)
        where T : class
    {
        if (absent.Contains(response.Status))
        {
            return null;
        }

        RpcException.ThrowIfFailed(operation, response.Status);
        return response.Value ?? throw Missing(operation);
    }

    private static async Task<IReadOnlyList<T>> ToListAsync<T>(IAsyncEnumerable<T> items)
    {
        var list = new List<T>();
        await foreach (var item in items.ConfigureAwait(false))
        {
            list.Add(item);
        }

        return list;
    }

    /// <summary>What a call gives for each scope, but for those that are deleted since.</summary>
    private static async Task<IReadOnlyList<T>> GetEachAsync<T>(
        IAsyncEnumerable<IPAddress> scopes,
        Func<IPAddress, CancellationToken, Task<T>> get,
        CancellationToken cancellationToken)
    {
        var list = new List<T>();
        foreach (var scope in await ToListAsync(scopes).ConfigureAwait(false))
        {
            try
            {
                list.Add(await get(scope, cancellationToken).ConfigureAwait(false));
            }
            catch (RpcException e) when (e.Error == RpcError.Status && e.Status == DhcpError.SubnetNotPresent)
            {
            }
        }

        return list;
    }

    private async Task DoAsync<TRequest>(
        RpcOperation<TRequest, uint> operation, TRequest request, CancellationToken cancellationToken)
        where TRequest : DhcpRequest =>
        RpcException.ThrowIfFailed(
            operation.Name, await SendAsync(operation, request, cancellationToken).ConfigureAwait(false));

    /// <summary>Calls a method that gives a pointer, and fails when it is null.</summary>
    private async Task<T> GetAsync<TRequest, T>(
        RpcOperation<TRequest, DhcpResponse<T?>> operation, TRequest request, CancellationToken cancellationToken)
        where TRequest : DhcpRequest
        where T : class =>
        await GetValueAsync(operation, request, cancellationToken).ConfigureAwait(false)
        ?? throw Missing(operation.Name);

    private async Task<T> GetValueAsync<TRequest, T>(
        RpcOperation<TRequest, DhcpResponse<T>> operation, TRequest request, CancellationToken cancellationToken)
        where TRequest : DhcpRequest
    {
        var response = await SendAsync(operation, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, response.Status);
        return response.Value;
    }

    private async Task<IReadOnlyList<T>> GetListAsync<TRequest, T>(
        RpcOperation<TRequest, DhcpResponse<T[]?>> operation, TRequest request, CancellationToken cancellationToken)
        where TRequest : DhcpRequest =>
        await GetValueAsync(operation, request, cancellationToken).ConfigureAwait(false) ?? [];

    private IAsyncEnumerable<TItem> EnumerateElementsAsync<TItem>(
        IPAddress scope,
        DhcpElementType type,
        Func<DhcpSubnetElement, TItem> convert,
        CancellationToken cancellationToken) =>
        EnumerateAsync(
            Management.EnumElements,
            new DhcpEnumElementsRequest { Scope = scope, Type = (ushort)type, PreferredMaximum = PageBytes },
            convert,
            cancellationToken);

    private IAsyncEnumerable<TItem> EnumerateAsync<TRequest, T, TItem>(
        RpcOperation<TRequest, DhcpPage<T, uint>> operation,
        TRequest request,
        Func<T, TItem> convert,
        CancellationToken cancellationToken)
        where TRequest : DhcpEnumerationRequest =>
        EnumerateAsync(operation, request, 0u, (r, h) => r.ResumeHandle = h, convert, cancellationToken);

    /// <summary>
    /// The items of all pages. The end is where the server says so, or a page that is not followed by more and has no
    /// elements, says that nothing is left or has no handle to go on from: the methods differ in this.
    /// </summary>
    private async IAsyncEnumerable<TItem> EnumerateAsync<TRequest, T, THandle, TItem>(
        RpcOperation<TRequest, DhcpPage<T, THandle>> operation,
        TRequest request,
        THandle first,
        Action<TRequest, THandle> setHandle,
        Func<T, TItem> convert,
        [EnumeratorCancellation] CancellationToken cancellationToken)
        where TRequest : DhcpRequest
    {
        // The request changes from page to page, and the caller may enumerate more than once.
        var seen = new HashSet<THandle> { first };
        setHandle(request, first);
        var count = 0;
        while (true)
        {
            var page = await SendAsync(operation, request, cancellationToken).ConfigureAwait(false);
            if (page.Status == DhcpError.NoMoreItems)
            {
                yield break;
            }

            var hasMore = page.Status == DhcpError.MoreData;
            if (!hasMore)
            {
                RpcException.ThrowIfFailed(operation.Name, page.Status);
            }

            var elements = page.Elements ?? [];
            count += elements.Length;
            if (count > MaxEntries)
            {
                throw new WireFormatException($"{operation.Name} did not end after {MaxEntries} entries");
            }

            var isFirst = EqualityComparer<THandle>.Default.Equals(page.ResumeHandle, first);
            var isEnd = !hasMore && (elements.Length == 0 || page.Total == 0 || isFirst);
            if (!isEnd && (elements.Length == 0 || !seen.Add(page.ResumeHandle)))
            {
                throw new WireFormatException($"{operation.Name} does not advance");
            }

            foreach (var element in elements)
            {
                yield return convert(element);
            }

            if (isEnd)
            {
                yield break;
            }

            setHandle(request, page.ResumeHandle);
        }
    }
}
