using System.Collections.Frozen;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Interfaces.Firewall.FirewallNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>
/// <c>RemoteFW</c>, the management of a Windows firewall (MS-FASP), on a dynamic port of TCP that the endpoint mapper
/// gives. The server takes only calls with <see cref="AuthLevel.PacketPrivacy"/>.
/// </summary>
/// <remarks>
/// The methods that are not here are those for IPsec, which <see cref="Operations"/> and its neighbors have for filters,
/// the queries by condition, the changes to the settings of the whole computer, and the two that can cut a computer off in
/// one call: restoring the defaults and deleting all rules.
/// </remarks>
public static class FirewallManagement
{
    public static readonly SyntaxId Interface = new("6b5bdd1e-528c-422c-af8c-a4079be4fe48", 1, 0);

    /// <summary><c>RRPC_FWOpenPolicyStore</c>.</summary>
    public static readonly RpcOperation<FirewallOpenStoreRequest, FirewallHandleResponse> OpenStore =
        new(Interface, 0, "RRPC_FWOpenPolicyStore", FirewallOpenStoreRequest.Ndr, FirewallHandleResponse.Ndr);

    /// <summary><c>RRPC_FWClosePolicyStore</c>.</summary>
    public static readonly RpcOperation<ContextHandle, FirewallHandleResponse> CloseStore =
        new(Interface, 1, "RRPC_FWClosePolicyStore", Parameters(ContextHandle.Ndr), FirewallHandleResponse.Ndr);

    /// <summary><c>RRPC_FWGetGlobalConfig</c>.</summary>
    public static readonly RpcOperation<FirewallGetGlobalSettingRequest, FirewallSettingResponse> GetGlobalSetting =
        new(Interface, 3, "RRPC_FWGetGlobalConfig", FirewallGetGlobalSettingRequest.Ndr, FirewallSettingResponse.Ndr);

    /// <summary><c>RRPC_FWGetGlobalConfig2_10</c>, which says where the setting comes from.</summary>
    public static readonly RpcOperation<FirewallGetGlobalSettingRequest, FirewallSettingResponse>
        GetGlobalSettingWithOrigin = new(
            Interface,
            44,
            "RRPC_FWGetGlobalConfig2_10",
            FirewallGetGlobalSettingRequest.Ndr,
            FirewallSettingResponse.NdrWithOrigin);

    /// <summary><c>RRPC_FWGetConfig</c>.</summary>
    public static readonly RpcOperation<FirewallGetProfileSettingRequest, FirewallSettingResponse> GetSetting =
        new(Interface, 10, "RRPC_FWGetConfig", FirewallGetProfileSettingRequest.Ndr, FirewallSettingResponse.Ndr);

    /// <summary><c>RRPC_FWGetConfig2_10</c>, which says where the setting comes from.</summary>
    public static readonly RpcOperation<FirewallGetProfileSettingRequest, FirewallSettingResponse> GetSettingWithOrigin =
        new(
            Interface,
            45,
            "RRPC_FWGetConfig2_10",
            FirewallGetProfileSettingRequest.Ndr,
            FirewallSettingResponse.NdrWithOrigin);

    /// <summary><c>RRPC_FWSetConfig</c>.</summary>
    public static readonly RpcOperation<FirewallSetSettingRequest, uint> SetSetting =
        new(Interface, 11, "RRPC_FWSetConfig", FirewallSetSettingRequest.Ndr, Parameters(U32));

    /// <summary><c>RRPC_FWDeleteFirewallRule</c>.</summary>
    public static readonly RpcOperation<FirewallDeleteRuleRequest, uint> DeleteRule =
        new(Interface, 7, "RRPC_FWDeleteFirewallRule", FirewallDeleteRuleRequest.Ndr, Parameters(U32));

    /// <summary><c>RRPC_FWEnumProducts</c>.</summary>
    public static readonly RpcOperation<ContextHandle, FirewallListResponse<FirewallProduct>> ListProducts =
        Lists(31, "RRPC_FWEnumProducts", FirewallProduct.Ndr);

    /// <summary><c>RRPC_FWEnumNetworks</c>.</summary>
    public static readonly RpcOperation<ContextHandle, FirewallListResponse<FirewallNetwork>> ListNetworks =
        Lists(42, "RRPC_FWEnumNetworks", FirewallNetwork.Ndr);

    /// <summary><c>RRPC_FWEnumAdapters</c>.</summary>
    public static readonly RpcOperation<ContextHandle, FirewallListResponse<FirewallAdapter>> ListAdapters =
        Lists(43, "RRPC_FWEnumAdapters", FirewallAdapter.Ndr);

    /// <summary>The operations on rules, for each structure that a rule has.</summary>
    public static IReadOnlyDictionary<FirewallRuleFormat, FirewallRuleOperations> Rules { get; } =
        new Dictionary<FirewallRuleFormat, FirewallRuleOperations>
        {
            [FirewallRuleFormat.V20] = new(FirewallRuleFormat.V20, "", 5, 6, 9),
            [FirewallRuleFormat.V210] = new(FirewallRuleFormat.V210, "2_10", 46, 47, 48),
            [FirewallRuleFormat.V220] = new(FirewallRuleFormat.V220, "2_20", 66, 67, 68),
            [FirewallRuleFormat.V224] = new(FirewallRuleFormat.V224, "2_24", 70, 71, 72),
            [FirewallRuleFormat.V225] = new(FirewallRuleFormat.V225, "2_25", 74, 75, 76),
            [FirewallRuleFormat.V226] = new(FirewallRuleFormat.V226, "2_26", 78, 79, 80),
            [FirewallRuleFormat.V227] = new(FirewallRuleFormat.V227, "2_27", 82, 83, 84),
            [FirewallRuleFormat.V231] = new(FirewallRuleFormat.V231, "2_31", 86, 87, 88),
            [FirewallRuleFormat.V233] = new(FirewallRuleFormat.V233, "2_33", 90, 91, 92),
        }.ToFrozenDictionary();

    /// <summary>
    /// What reads and what acts, for the rules of a proxy, but for <see cref="IpsecReadOperations"/> and
    /// <see cref="SecretOperations"/>, which are in neither set. A store may be opened to be written with what reads. That
    /// alone changes nothing. <c>RRPC_FWRestoreDefaults</c> (2) and the ones that delete all of something (8, 15, 20, 25,
    /// 35) can cut the computer off.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        reading:
        [
            0, 1, 3, 9, 10, 31, 37, 42, 43, 44, 45, 48, 68, 69, 72, 73, 76, 77, 80, 81, 84, 85, 88, 89, 92, 93,
        ],
        acting:
        [
            2, 4, 5, 6, 7, 8, 11, 12, 13, 14, 15, 17, 18, 19, 20, 22, 23, 24, 25, 29, 30, 32, 33, 34, 35, 46, 47, 49,
            50, 52, 53, 55, 56, 58, 59, 62, 63, 66, 67, 70, 71, 74, 75, 78, 79, 82, 83, 86, 87, 90, 91,
        ]);

    /// <summary>
    /// What reads the IPsec side: connection security and main mode rules, crypto sets and security associations.
    /// </summary>
    public static IReadOnlySet<ushort> IpsecReadOperations { get; } =
        new HashSet<ushort> { 16, 26, 27, 28, 36, 38, 39, 41, 51, 57, 60, 61 }.ToFrozenSet();

    /// <summary>
    /// What only reads, but gives an administrator the preshared keys in the authentication sets.
    /// </summary>
    public static IReadOnlySet<ushort> SecretOperations { get; } =
        new HashSet<ushort> { 21, 40, 54, 64, 65 }.ToFrozenSet();

    /// <summary>The number of elements is a parameter, and the array another one.</summary>
    private static RpcOperation<ContextHandle, FirewallListResponse<T>> Lists<T>(
        ushort opnum, string name, NdrType<T> element) => new(
        Interface, opnum, name, Parameters(ContextHandle.Ndr), FirewallListResponse<T>.Of(new CountedArrayType<T>(element)));
}

/// <summary>The operations on the rules of one structure.</summary>
public sealed class FirewallRuleOperations
{
    internal FirewallRuleOperations(FirewallRuleFormat format, string suffix, ushort add, ushort set, ushort list)
    {
        var id = FirewallManagement.Interface;
        var (request, response) = (FirewallRuleRequest.Of(format), FirewallRuleResponse.Of(format));
        Add = new(id, add, $"RRPC_FWAddFirewallRule{suffix}", request, response);
        Set = new(id, set, $"RRPC_FWSetFirewallRule{suffix}", request, response);
        List = new(
            id,
            list,
            $"RRPC_FWEnumFirewallRules{suffix}",
            FirewallListRulesRequest.Ndr,
            FirewallListResponse<FirewallRule>.Of(FirewallRuleNdr.Counted(format)));
    }

    /// <summary><c>RRPC_FWAddFirewallRule</c>.</summary>
    public RpcOperation<FirewallRuleRequest, FirewallRuleResponse> Add { get; }

    /// <summary><c>RRPC_FWSetFirewallRule</c>: replaces the rule with the same identifier.</summary>
    public RpcOperation<FirewallRuleRequest, FirewallRuleResponse> Set { get; }

    /// <summary><c>RRPC_FWEnumFirewallRules</c>.</summary>
    public RpcOperation<FirewallListRulesRequest, FirewallListResponse<FirewallRule>> List { get; }
}
