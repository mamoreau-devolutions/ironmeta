using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Management = Devolutions.IronMsrpc.Interfaces.Firewall.FirewallManagement;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>Whether the firewall is on in a profile, as the computer enforces it.</summary>
/// <param name="Profile">The profile.</param>
/// <param name="IsEnabled">Whether the firewall is on.</param>
/// <param name="IsInUse">Whether the computer is in this profile now.</param>
public sealed record FirewallProfileState(FirewallProfiles Profile, bool IsEnabled, bool IsInUse);

/// <summary>
/// The management of the Windows firewall of a computer, on a connection bound to <see cref="Management.Interface"/>:
/// <code>
/// await using var rpc = await RpcConnection.ConnectAsync(host, FirewallManagement.Interface, options);
/// var firewall = await FirewallClient.CreateAsync(rpc);
/// foreach (var state in await firewall.GetStateAsync())
/// {
///     Console.WriteLine($"{state.Profile}: on {state.IsEnabled}, in use {state.IsInUse}");
/// }
///
/// await using var store = await firewall.OpenStoreAsync(FirewallStoreKind.Dynamic);
/// foreach (var rule in await store.GetRulesAsync(FirewallRuleFilter.Readable))
/// {
///     Console.WriteLine($"{rule.Name} {rule.Direction} {rule.Action}");
/// }
/// </code>
/// </summary>
/// <remarks>
/// <para>
/// The interface is there only while the computer allows it: the rules of the group <em>Windows Defender Firewall Remote
/// Management</em> must be enabled there. Without them, the connection fails with
/// <see cref="RpcError.EndpointNotFound"/>. The server wants an administrator.
/// </para>
/// <para>
/// A call that the server refuses throws an <see cref="RpcException"/> with one of the codes of <see cref="FirewallError"/>.
/// </para>
/// </remarks>
public sealed class FirewallClient
{
    /// <summary>The first version of the protocol.</summary>
    private const ushort FirstVersion = 0x0200;

    /// <summary>The first version that has the binary version as a setting.</summary>
    private const ushort BinaryVersionSince = 0x0201;

    /// <summary>The latest version whose structures are here.</summary>
    private const ushort LatestVersion = (ushort)FirewallRuleFormat.V233;

    /// <summary>The buffer that settings are first read with.</summary>
    private const uint SettingSize = 1024;

    /// <summary>
    /// The buffer that the interfaces without a firewall are first read with: that of none, on a 32-bit server. Windows fills
    /// a larger buffer to its end, but says how much it needs when it is too small.
    /// </summary>
    private const uint InterfacesSize = 8;

    /// <summary>The largest buffer that a setting may take, in bytes.</summary>
    private const uint MaxSettingSize = 0x1_0000;

    private FirewallClient(RpcClient rpc, ushort serverVersion, ushort version, FirewallRuleFormat format)
    {
        Rpc = rpc;
        ServerVersion = serverVersion;
        Version = version;
        Format = format;
    }

    /// <summary>The connection, which the client does not own.</summary>
    public RpcClient Rpc { get; }

    /// <summary>The version of the server, such as 0x021F for 2.31.</summary>
    public ushort ServerVersion { get; }

    /// <summary>The version that both sides use.</summary>
    public ushort Version { get; }

    /// <summary>The structure of the rules.</summary>
    public FirewallRuleFormat Format { get; }

    /// <summary>The profiles that there are.</summary>
    internal static IReadOnlyList<FirewallProfiles> EachProfile { get; } =
        [FirewallProfiles.Domain, FirewallProfiles.Private, FirewallProfiles.Public];

    /// <summary>Asks the server for its version, and uses the latest one that both sides have.</summary>
    /// <param name="rpc">The connection, which the client does not own.</param>
    /// <param name="highestVersion">
    /// Uses this version when the server has a later one. Rules may then have conditions that are not seen: see
    /// <see cref="FirewallRule.GetUnseen"/>.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public static async Task<FirewallClient> CreateAsync(
        RpcClient rpc, ushort highestVersion = LatestVersion, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rpc);
        ArgumentOutOfRangeException.ThrowIfLessThan(highestVersion, FirstVersion);
        var serverVersion = await GetServerVersionAsync(rpc, cancellationToken).ConfigureAwait(false);

        // Another major version may have other structures.
        if (serverVersion >> 8 != FirstVersion >> 8)
        {
            throw new WireFormatException($"the server has version 0x{serverVersion:x} of the firewall protocol");
        }

        var version = Math.Min(Math.Min((ushort)serverVersion, LatestVersion), highestVersion);
        return new(rpc, (ushort)serverVersion, version, FirewallVersion.FormatOf(version)!.Value);
    }

    /// <summary>
    /// Opens a store. A group policy object cannot be opened: the protocol has no parameter to name it.
    /// </summary>
    public async Task<FirewallStore> OpenStoreAsync(
        FirewallStoreKind kind,
        FirewallAccess access = FirewallAccess.Read,
        CancellationToken cancellationToken = default)
    {
        var request = new FirewallOpenStoreRequest { Version = Version, Store = kind, Access = access };
        var response = await Rpc.CallAsync(Management.OpenStore, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Management.OpenStore.Name, response.Status);
        return response.Handle.IsNull
            ? throw new WireFormatException($"{Management.OpenStore.Name} returned no handle")
            : new FirewallStore(this, response.Handle, kind);
    }

    /// <summary>A setting of the whole computer that is a number; null when the store does not set it.</summary>
    public async Task<uint?> GetGlobalSettingAsync(
        FirewallStoreKind store, FirewallGlobalSetting setting, CancellationToken cancellationToken = default)
    {
        try
        {
            return await GetGlobalNumberAsync(Rpc, Version, store, setting, cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e) when (e is { Error: RpcError.Status, Status: FirewallError.FileNotFound })
        {
            return null;
        }
    }

    /// <summary>The profiles that the computer is in now.</summary>
    public async Task<FirewallProfiles> GetCurrentProfilesAsync(CancellationToken cancellationToken = default) =>
        (FirewallProfiles)await GetGlobalNumberAsync(
            Rpc, Version, FirewallStoreKind.Dynamic, FirewallGlobalSetting.CurrentProfile, cancellationToken)
            .ConfigureAwait(false);

    /// <summary>Whether the firewall is on, in each profile, as the computer enforces it.</summary>
    public async Task<IReadOnlyList<FirewallProfileState>> GetStateAsync(CancellationToken cancellationToken = default)
    {
        var current = await GetCurrentProfilesAsync(cancellationToken).ConfigureAwait(false);
        var store = await OpenStoreAsync(FirewallStoreKind.Dynamic, cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        await using (store.ConfigureAwait(false))
        {
            var states = new List<FirewallProfileState>();
            foreach (var profile in EachProfile)
            {
                var setting = await store.GetSettingAsync(
                    profile,
                    FirewallProfileSetting.EnableFirewall,
                    FirewallGetSettingRequest.DefaultIfNotSet,
                    cancellationToken).ConfigureAwait(false);
                states.Add(setting?.Value is FirewallSettingValue.Number(var number)
                    ? new(profile, number != 0, current.HasFlag(profile))
                    : throw new WireFormatException("the server does not say whether the firewall is on"));
            }

            return states;
        }
    }

    /// <summary>Reads a setting, again with a larger buffer when the server asks for it.</summary>
    internal static async Task<FirewallSettingResponse> GetSettingAsync<TRequest>(
        RpcClient rpc,
        RpcOperation<TRequest, FirewallSettingResponse> operation,
        TRequest request,
        CancellationToken cancellationToken)
        where TRequest : FirewallGetSettingRequest
    {
        var isInterfaces = request is FirewallGetProfileSettingRequest
        {
            Setting: FirewallProfileSetting.DisabledInterfaces,
        };
        request.Size = isInterfaces ? InterfacesSize : SettingSize;
        var response = await rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        if (response.Status == FirewallError.MoreData
            && response.Required > request.Size
            && response.Required <= MaxSettingSize)
        {
            request.Size = response.Required;
            response = await rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        }

        RpcException.ThrowIfFailed(operation.Name, response.Status);
        return response.Value.Length <= request.Size
            ? response
            : throw new WireFormatException(
                $"a setting of {response.Value.Length} bytes, in a buffer of {request.Size}");
    }

    private static async Task<uint> GetServerVersionAsync(RpcClient rpc, CancellationToken cancellationToken)
    {
        try
        {
            return await GetGlobalNumberAsync(
                rpc,
                BinaryVersionSince,
                FirewallStoreKind.Local,
                FirewallGlobalSetting.BinaryVersionSupported,
                cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e) when (e.Error == RpcError.Status && e.Status != FirewallError.AccessDenied)
        {
            // The first version does not have this setting.
            return await GetGlobalNumberAsync(
                rpc,
                FirstVersion,
                FirewallStoreKind.Local,
                FirewallGlobalSetting.PolicyVersionSupported,
                cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<uint> GetGlobalNumberAsync(
        RpcClient rpc,
        ushort version,
        FirewallStoreKind store,
        FirewallGlobalSetting setting,
        CancellationToken cancellationToken)
    {
        var request = new FirewallGetGlobalSettingRequest { Version = version, Store = store, Setting = setting };
        var response = await GetSettingAsync(rpc, Management.GetGlobalSetting, request, cancellationToken)
            .ConfigureAwait(false);
        return response.Value.Length == sizeof(uint)
            ? BinaryPrimitives.ReadUInt32LittleEndian(response.Value)
            : throw new WireFormatException($"{setting} has {response.Value.Length} bytes");
    }
}
