using System.Net;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DhcpServer;

/// <summary>The request of a method without parameters, and what every other one starts with.</summary>
public class DhcpRequest
{
    internal static readonly NdrParameters<DhcpRequest> Ndr = Header<DhcpRequest>();

    /// <summary>The name of the server, which it ignores.</summary>
    public string? ServerName { get; set; }

    private protected static NdrParameters<T> Header<T>()
        where T : DhcpRequest, new() =>
        ParametersOf<T>().With(Text, r => r.ServerName, (r, v) => r.ServerName = v);
}

/// <summary>A request with one more parameter.</summary>
public sealed class DhcpRequest<T> : DhcpRequest
{
    public T Value { get; set; } = default!;

    internal static NdrParameters<DhcpRequest<T>> Of(NdrType<T> type) =>
        Header<DhcpRequest<T>>().With(type, r => r.Value, (r, v) => r.Value = v);
}

/// <summary>The request to change the fields of a <see cref="DhcpServerConfiguration"/> that the bits name.</summary>
public sealed class DhcpSetConfigurationRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpSetConfigurationRequest> Ndr = Header<DhcpSetConfigurationRequest>()
        .With(U32, r => (uint)r.Fields, (r, v) => r.Fields = (DhcpConfigurationFields)v)
        .With(DhcpServerConfiguration.Ndr, r => r.Configuration, (r, v) => r.Configuration = v);

    public DhcpConfigurationFields Fields { get; set; }

    public DhcpServerConfiguration Configuration { get; set; } = new();
}

/// <summary>The request for attributes of the server.</summary>
public sealed class DhcpAttributesRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpAttributesRequest> Ndr = Header<DhcpAttributesRequest>()
        .With(U32, r => r.Reserved, (r, v) => r.Reserved = v)
        .With(U32, r => (uint)r.Ids.Length, (_, _) => { })
        .With(
            Conformant(Map(U32, i => (uint)i, v => (DhcpAttributeId)v)),
            r => r.Ids,
            (r, v) => r.Ids = v);

    public uint Reserved { get; set; }

    public DhcpAttributeId[] Ids { get; set; } = [];
}

/// <summary>What every enumeration has, whose handle is a number.</summary>
public class DhcpEnumerationRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpEnumerationRequest> Ndr = Paging(Header<DhcpEnumerationRequest>());

    /// <summary>Where to go on from; 0 for the first page.</summary>
    public uint ResumeHandle { get; set; }

    /// <summary>The size of a page, in elements for some methods and in bytes for others.</summary>
    public uint PreferredMaximum { get; set; }

    private protected static NdrParameters<T> Paging<T>(NdrParameters<T> parameters)
        where T : DhcpEnumerationRequest => parameters
        .With(U32, r => r.ResumeHandle, (r, v) => r.ResumeHandle = v)
        .With(U32, r => r.PreferredMaximum, (r, v) => r.PreferredMaximum = v);
}

/// <summary>The request to create a scope or to change it.</summary>
public sealed class DhcpScopeRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpScopeRequest> Ndr = Header<DhcpScopeRequest>()
        .With(Address, r => r.Scope, (r, v) => r.Scope = v)
        .With(DhcpScope.Ndr, r => r.Information, (r, v) => r.Information = v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    public DhcpScope Information { get; set; } = new();
}

/// <summary>The request to create an IPv6 scope or to change it.</summary>
public sealed class DhcpScope6Request : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpScope6Request> Ndr = Header<DhcpScope6Request>()
        .With(Address6, r => r.Prefix, (r, v) => r.Prefix = v)
        .With(DhcpScope6.Ndr, r => r.Information, (r, v) => r.Information = v);

    public IPAddress Prefix { get; set; } = IPAddress.IPv6Any;

    public DhcpScope6 Information { get; set; } = new();
}

/// <summary>What to do when what is to be deleted is in use (<c>DHCP_FORCE_FLAG</c>).</summary>
public enum DhcpForce
{
    /// <summary>Delete all that depends on it too.</summary>
    Full = 0,

    /// <summary>Refuse.</summary>
    None = 1,

    /// <summary>As <see cref="Full"/>, and leave the records in DNS.</summary>
    Failover = 2,
}

/// <summary>The request to delete a scope.</summary>
public sealed class DhcpDeleteScopeRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpDeleteScopeRequest> Ndr = Describe(Address);
    internal static readonly NdrParameters<DhcpDeleteScopeRequest> Ndr6 = Describe(Address6);

    /// <summary>The address, or the prefix.</summary>
    public IPAddress Scope { get; set; } = IPAddress.Any;

    public DhcpForce Force { get; set; } = DhcpForce.None;

    private static NdrParameters<DhcpDeleteScopeRequest> Describe(NdrType<IPAddress> address) =>
        Header<DhcpDeleteScopeRequest>()
            .With(address, r => r.Scope, (r, v) => r.Scope = v)
            .With(Enum16, r => (ushort)r.Force, (r, v) => r.Force = (DhcpForce)v);
}

/// <summary>The request to add an element to a scope, or to remove it.</summary>
public sealed class DhcpElementRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpElementRequest> Ndr = Describe();

    internal static readonly NdrParameters<DhcpElementRequest> NdrWithForce = Describe()
        .With(Enum16, r => (ushort)r.Force, (r, v) => r.Force = (DhcpForce)v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    public DhcpSubnetElement Element { get; set; } = new();

    /// <summary>Only to remove.</summary>
    public DhcpForce Force { get; set; } = DhcpForce.None;

    private static NdrParameters<DhcpElementRequest> Describe() => Header<DhcpElementRequest>()
        .With(Address, r => r.Scope, (r, v) => r.Scope = v)
        .With(DhcpSubnetElement.Ndr, r => r.Element, (r, v) => r.Element = v);
}

/// <summary>The request to add an element to an IPv6 scope, or to remove it.</summary>
public sealed class DhcpElement6Request : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpElement6Request> Ndr = Describe();

    internal static readonly NdrParameters<DhcpElement6Request> NdrWithForce = Describe()
        .With(Enum16, r => (ushort)r.Force, (r, v) => r.Force = (DhcpForce)v);

    public IPAddress Prefix { get; set; } = IPAddress.IPv6Any;

    public DhcpSubnetElement6 Element { get; set; } = new DhcpSubnetElement6.Range(null);

    /// <summary>Only to remove.</summary>
    public DhcpForce Force { get; set; } = DhcpForce.None;

    private static NdrParameters<DhcpElement6Request> Describe() => Header<DhcpElement6Request>()
        .With(Address6, r => r.Prefix, (r, v) => r.Prefix = v)
        .With(DhcpSubnetElement6.Ndr, r => r.Element, (r, v) => r.Element = v);
}

/// <summary>The request for the elements of a scope.</summary>
public sealed class DhcpEnumElementsRequest : DhcpEnumerationRequest
{
    internal static new readonly NdrParameters<DhcpEnumElementsRequest> Ndr = Describe(Address);
    internal static readonly NdrParameters<DhcpEnumElementsRequest> Ndr6 = Describe(Address6);

    /// <summary>The address, or the prefix.</summary>
    public IPAddress Scope { get; set; } = IPAddress.Any;

    /// <summary>
    /// A <see cref="DhcpElementType"/>; for an IPv6 scope 1 stands for reservations and 2 for exclusions.
    /// </summary>
    public ushort Type { get; set; }

    private static NdrParameters<DhcpEnumElementsRequest> Describe(NdrType<IPAddress> address) => Paging(
        Header<DhcpEnumElementsRequest>()
            .With(address, r => r.Scope, (r, v) => r.Scope = v)
            .With(Enum16, r => r.Type, (r, v) => r.Type = v));
}

/// <summary>The request to put a scope in a superscope.</summary>
public sealed class DhcpSetSuperscopeRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpSetSuperscopeRequest> Ndr = Header<DhcpSetSuperscopeRequest>()
        .With(Address, r => r.Scope, (r, v) => r.Scope = v)
        .With(Text, r => r.Name, (r, v) => r.Name = v)
        .With(Bool32, r => r.MayMove, (r, v) => r.MayMove = v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    /// <summary>Null takes the scope out of its superscope.</summary>
    public string? Name { get; set; }

    /// <summary>Whether the scope may be in another superscope.</summary>
    public bool MayMove { get; set; }
}

/// <summary>The request to change how long the server waits before it offers an address of a scope.</summary>
public sealed class DhcpSetDelayRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpSetDelayRequest> Ndr = Header<DhcpSetDelayRequest>()
        .With(Address, r => r.Scope, (r, v) => r.Scope = v)
        .With(U16, r => r.Milliseconds, (r, v) => r.Milliseconds = v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    /// <summary>At most 1000.</summary>
    public ushort Milliseconds { get; set; }
}

/// <summary>The request for addresses that nobody has.</summary>
public sealed class DhcpFreeAddressesRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpFreeAddressesRequest> Ndr = Header<DhcpFreeAddressesRequest>()
        .With(Address, r => r.Scope, (r, v) => r.Scope = v)
        .With(Address, r => r.Start, (r, v) => r.Start = v)
        .With(Address, r => r.End, (r, v) => r.End = v)
        .With(U32, r => r.Count, (r, v) => r.Count = v);

    public IPAddress Scope { get; set; } = IPAddress.Any;

    /// <summary>0.0.0.0, as <see cref="End"/>, for the whole range of the scope.</summary>
    public IPAddress Start { get; set; } = IPAddress.Any;

    public IPAddress End { get; set; } = IPAddress.Any;

    /// <summary>At most 1024.</summary>
    public uint Count { get; set; }
}

/// <summary>The request for the leases of a scope.</summary>
public sealed class DhcpEnumLeasesRequest : DhcpEnumerationRequest
{
    internal static new readonly NdrParameters<DhcpEnumLeasesRequest> Ndr = Paging(Header<DhcpEnumLeasesRequest>()
        .With(Address, r => r.Scope, (r, v) => r.Scope = v));

    /// <summary>0.0.0.0 for the leases of all scopes.</summary>
    public IPAddress Scope { get; set; } = IPAddress.Any;
}

/// <summary>The request for the leases of an IPv6 scope.</summary>
public sealed class DhcpEnumLeases6Request : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpEnumLeases6Request> Ndr = Header<DhcpEnumLeases6Request>()
        .With(Address6, r => r.Prefix, (r, v) => r.Prefix = v)
        .With(Address6, r => r.ResumeHandle, (r, v) => r.ResumeHandle = v)
        .With(U32, r => r.PreferredMaximum, (r, v) => r.PreferredMaximum = v);

    public IPAddress Prefix { get; set; } = IPAddress.IPv6Any;

    /// <summary>The last address of the page before.</summary>
    public IPAddress ResumeHandle { get; set; } = IPAddress.IPv6Any;

    /// <summary>In bytes. The server takes 1 KiB to 64 KiB.</summary>
    public uint PreferredMaximum { get; set; }
}

/// <summary>
/// The request for the definition of an option, or to delete it, and what the other requests on options start with.
/// </summary>
public class DhcpOptionRequest : DhcpRequest
{
    /// <summary>In <see cref="Flags"/>: the option is one of a vendor class.</summary>
    public const uint VendorFlag = 3;

    internal static new readonly NdrParameters<DhcpOptionRequest> Ndr = Option<DhcpOptionRequest>();

    /// <summary>0, or <see cref="VendorFlag"/>.</summary>
    public uint Flags { get; set; }

    public uint Id { get; set; }

    public string? UserClass { get; set; }

    public string? VendorClass { get; set; }

    private protected static NdrParameters<T> Option<T>()
        where T : DhcpOptionRequest, new() => Header<T>()
        .With(U32, r => r.Flags, (r, v) => r.Flags = v)
        .With(U32, r => r.Id, (r, v) => r.Id = v)
        .With(Text, r => r.UserClass, (r, v) => r.UserClass = v)
        .With(Text, r => r.VendorClass, (r, v) => r.VendorClass = v);
}

/// <summary>The request to define an option, or to change the definition.</summary>
public sealed class DhcpDefineOptionRequest : DhcpOptionRequest
{
    internal static new readonly NdrParameters<DhcpDefineOptionRequest> Ndr = Option<DhcpDefineOptionRequest>()
        .With(DhcpOptionDefinition.Ndr, r => r.Definition, (r, v) => r.Definition = v);

    public DhcpOptionDefinition Definition { get; set; } = new();
}

/// <summary>The request for the value of an option, to set it or to remove it.</summary>
public sealed class DhcpOptionValueRequest : DhcpOptionRequest
{
    internal static new readonly NdrParameters<DhcpOptionValueRequest> Ndr = Describe(DhcpOptionLevel.Ndr);
    internal static readonly NdrParameters<DhcpOptionValueRequest> Ndr6 = Describe(DhcpOptionLevel.Ndr6);
    internal static readonly NdrParameters<DhcpOptionValueRequest> NdrWithValue = WithValue(DhcpOptionLevel.Ndr);
    internal static readonly NdrParameters<DhcpOptionValueRequest> Ndr6WithValue = WithValue(DhcpOptionLevel.Ndr6);

    public DhcpOptionLevel Level { get; set; } = DhcpOptionLevel.Server;

    /// <summary>Only to set it.</summary>
    public DhcpOptionItem[] Value { get; set; } = [];

    private static NdrParameters<DhcpOptionValueRequest> Describe(NdrType<DhcpOptionLevel> level) =>
        Option<DhcpOptionValueRequest>().With(level, r => r.Level, (r, v) => r.Level = v);

    private static NdrParameters<DhcpOptionValueRequest> WithValue(NdrType<DhcpOptionLevel> level) =>
        Describe(level).With(Counted(DhcpOptionItem.Ndr), r => r.Value, (r, v) => r.Value = v);
}

/// <summary>The request for the definitions of options, or for the options of a level.</summary>
public sealed class DhcpEnumOptionsRequest : DhcpEnumerationRequest
{
    internal static new readonly NdrParameters<DhcpEnumOptionsRequest> Ndr = Paging(Classes());
    internal static readonly NdrParameters<DhcpEnumOptionsRequest> NdrWithLevel = WithLevel(DhcpOptionLevel.Ndr);
    internal static readonly NdrParameters<DhcpEnumOptionsRequest> Ndr6WithLevel = WithLevel(DhcpOptionLevel.Ndr6);

    /// <summary>0, or <see cref="DhcpOptionRequest.VendorFlag"/>.</summary>
    public uint Flags { get; set; }

    public string? UserClass { get; set; }

    public string? VendorClass { get; set; }

    /// <summary>Only for the options of a level.</summary>
    public DhcpOptionLevel Level { get; set; } = DhcpOptionLevel.Server;

    private static NdrParameters<DhcpEnumOptionsRequest> Classes() => Header<DhcpEnumOptionsRequest>()
        .With(U32, r => r.Flags, (r, v) => r.Flags = v)
        .With(Text, r => r.UserClass, (r, v) => r.UserClass = v)
        .With(Text, r => r.VendorClass, (r, v) => r.VendorClass = v);

    private static NdrParameters<DhcpEnumOptionsRequest> WithLevel(NdrType<DhcpOptionLevel> level) =>
        Paging(Classes().With(level, r => r.Level, (r, v) => r.Level = v));
}

/// <summary>The request for the user classes and the vendor classes.</summary>
public sealed class DhcpEnumClassesRequest : DhcpEnumerationRequest
{
    internal static new readonly NdrParameters<DhcpEnumClassesRequest> Ndr = Paging(Header<DhcpEnumClassesRequest>()
        .With(U32, r => r.Reserved, (r, v) => r.Reserved = v));

    public uint Reserved { get; set; }
}

/// <summary>The request for all the options of a level, those of all classes.</summary>
public sealed class DhcpAllOptionsRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpAllOptionsRequest> Ndr = Header<DhcpAllOptionsRequest>()
        .With(U32, r => r.Flags, (r, v) => r.Flags = v)
        .With(DhcpOptionLevel.Ndr, r => r.Level, (r, v) => r.Level = v);

    public uint Flags { get; set; }

    public DhcpOptionLevel Level { get; set; } = DhcpOptionLevel.Server;
}

/// <summary>The request to add a filter.</summary>
public sealed class DhcpAddFilterRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpAddFilterRequest> Ndr = Header<DhcpAddFilterRequest>()
        .With(DhcpFilter.NdrWithList, r => r.Filter, (r, v) => r.Filter = v)
        .With(Bool32, r => r.MayReplace, (r, v) => r.MayReplace = v);

    public DhcpFilter Filter { get; set; } = new();

    /// <summary>Whether to replace the filter with the same pattern, in either list.</summary>
    public bool MayReplace { get; set; }
}

/// <summary>The request for the filters of a list.</summary>
public sealed class DhcpEnumFiltersRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpEnumFiltersRequest> Ndr = Header<DhcpEnumFiltersRequest>()
        .With(DhcpHardwarePattern.Ndr, r => r.ResumeHandle, (r, v) => r.ResumeHandle = v)
        .With(U32, r => r.PreferredMaximum, (r, v) => r.PreferredMaximum = v)
        .With(Enum16, r => (ushort)r.List, (r, v) => r.List = (DhcpFilterList)v);

    /// <summary>The last filter of the page before.</summary>
    public DhcpHardwarePattern ResumeHandle { get; set; } = DhcpHardwarePattern.None;

    /// <summary>In bytes. The server takes 1 KiB to 64 KiB.</summary>
    public uint PreferredMaximum { get; set; }

    public DhcpFilterList List { get; set; }
}

/// <summary>
/// The request for whether policies are in use, and what the requests on one policy start with.
/// </summary>
public class DhcpPolicyScopeRequest : DhcpRequest
{
    internal static new readonly NdrParameters<DhcpPolicyScopeRequest> Ndr = Policies<DhcpPolicyScopeRequest>();

    /// <summary>Whether the policies are those of the server and not of a scope.</summary>
    public bool IsServer { get; set; }

    /// <summary>0.0.0.0 for the policies of the server.</summary>
    public IPAddress Scope { get; set; } = IPAddress.Any;

    private protected static NdrParameters<T> Policies<T>()
        where T : DhcpPolicyScopeRequest, new() => Header<T>()
        .With(Bool32, r => r.IsServer, (r, v) => r.IsServer = v)
        .With(Address, r => r.Scope, (r, v) => r.Scope = v);
}

/// <summary>The request to use policies or not.</summary>
public sealed class DhcpEnforcePoliciesRequest : DhcpPolicyScopeRequest
{
    internal static new readonly NdrParameters<DhcpEnforcePoliciesRequest> Ndr = Policies<DhcpEnforcePoliciesRequest>()
        .With(Bool32, r => r.IsEnforced, (r, v) => r.IsEnforced = v);

    public bool IsEnforced { get; set; }
}

/// <summary>The request for a policy, or to delete it.</summary>
public sealed class DhcpPolicyRequest : DhcpPolicyScopeRequest
{
    internal static new readonly NdrParameters<DhcpPolicyRequest> Ndr = Policies<DhcpPolicyRequest>()
        .With(Text, r => r.Name, (r, v) => r.Name = v);

    public string? Name { get; set; }
}

/// <summary>The request for the policies of a scope, or of the server.</summary>
public sealed class DhcpEnumPoliciesRequest : DhcpEnumerationRequest
{
    internal static new readonly NdrParameters<DhcpEnumPoliciesRequest> Ndr = Paging(Header<DhcpEnumPoliciesRequest>())
        .With(Bool32, r => r.IsServer, (r, v) => r.IsServer = v)
        .With(Address, r => r.Scope, (r, v) => r.Scope = v);

    public bool IsServer { get; set; }

    /// <summary>0.0.0.0 for the policies of the server.</summary>
    public IPAddress Scope { get; set; } = IPAddress.Any;
}

/// <summary>What a method answers: a value and a Win32 error, see <see cref="DhcpError"/>.</summary>
/// <remarks>When the call failed the value has no meaning; it may be null whatever its type.</remarks>
public sealed class DhcpResponse<T>
{
    public T Value { get; set; } = default!;

    public uint Status { get; set; }

    internal static NdrParameters<DhcpResponse<T>> Of(NdrType<T> type) => ParametersOf<DhcpResponse<T>>()
        .With(type, r => r.Value, (r, v) => r.Value = v)
        .With(U32, r => r.Status, (r, v) => r.Status = v);
}

/// <summary>A page of an enumeration, and where the next one starts.</summary>
public sealed class DhcpPage<T, THandle>
{
    public THandle ResumeHandle { get; set; } = default!;

    public T[]? Elements { get; set; }

    public uint Read { get; set; }

    /// <summary>How many elements follow. Some methods and versions of the server count others here.</summary>
    public uint Total { get; set; }

    /// <summary>
    /// A Win32 error. <see cref="DhcpError.MoreData"/> comes with elements, <see cref="DhcpError.NoMoreItems"/> with none.
    /// </summary>
    public uint Status { get; set; }

    internal static NdrParameters<DhcpPage<T, THandle>> Of(NdrType<T[]?> elements, NdrType<THandle> handle) =>
        ParametersOf<DhcpPage<T, THandle>>()
            .With(handle, r => r.ResumeHandle, (r, v) => r.ResumeHandle = v)
            .With(elements, r => r.Elements, (r, v) => r.Elements = v)
            .With(U32, r => r.Read, (r, v) => r.Read = v)
            .With(U32, r => r.Total, (r, v) => r.Total = v)
            .With(U32, r => r.Status, (r, v) => r.Status = v);
}

/// <summary>Where the audit log is, and its limits.</summary>
public sealed class DhcpAuditLog
{
    internal static readonly NdrParameters<DhcpAuditLog> Ndr = ParametersOf<DhcpAuditLog>()
        .With(Text, r => r.Folder, (r, v) => r.Folder = v)
        .With(U32, r => r.DiskCheckInterval, (r, v) => r.DiskCheckInterval = v)
        .With(U32, r => r.MaximumSize, (r, v) => r.MaximumSize = v)
        .With(U32, r => r.MinimumSpaceOnDisk, (r, v) => r.MinimumSpaceOnDisk = v)
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    /// <summary>The folder on the server.</summary>
    public string? Folder { get; set; }

    /// <summary>After how many events the server looks at the disk.</summary>
    public uint DiskCheckInterval { get; set; }

    /// <summary>In megabytes.</summary>
    public uint MaximumSize { get; set; }

    /// <summary>In megabytes.</summary>
    public uint MinimumSpaceOnDisk { get; set; }

    /// <summary>A Win32 error.</summary>
    public uint Status { get; set; }
}
