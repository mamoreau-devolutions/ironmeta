using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Management = Devolutions.IronMsrpc.Interfaces.Firewall.FirewallManagement;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>Which rules to list, and how. By default all, as they are stored.</summary>
public sealed record FirewallRuleFilter
{
    /// <summary>
    /// All rules, with their names and descriptions as texts instead of references. To show, not to write back.
    /// </summary>
    public static readonly FirewallRuleFilter Readable = new()
    {
        Flags = FirewallListFlags.ResolveName | FirewallListFlags.ResolveDescription | FirewallListFlags.ResolveGpoName,
    };

    /// <summary>Rules for at least one of these profiles.</summary>
    public FirewallProfiles Profiles { get; init; } = FirewallProfiles.All;

    /// <summary>
    /// The classes of the status. By default all, also the rules that the server does not understand.
    /// </summary>
    public FirewallRuleStatus Statuses { get; init; } = FirewallRuleStatus.All;

    public FirewallDirection? Direction { get; init; }

    public bool? IsEnabled { get; init; }

    public FirewallListFlags Flags { get; init; }

    /// <summary>A direction that is neither is not a reason to hide a rule.</summary>
    internal bool Takes(FirewallRule rule) =>
        (Direction is null || rule.Direction == Direction || !Enum.IsDefined(rule.Direction))
        && (IsEnabled is null || rule.IsEnabled == IsEnabled);
}

/// <summary>What a store has for a setting.</summary>
/// <param name="Value">The value.</param>
/// <param name="Origin">Where it comes from, when the version of the server says it.</param>
public sealed record FirewallSetting(FirewallSettingValue Value, FirewallOrigin? Origin);

/// <summary>
/// An open store of a <see cref="FirewallClient"/>. Disposing it closes it, as does the end of the connection.
/// </summary>
/// <remarks>
/// <para>
/// What changes a rule or a setting can cut the computer off, and the connection of this client with it.
/// </para>
/// <para>
/// There is no lock: between reading a rule and writing it back, another administrator can change it.
/// </para>
/// </remarks>
public sealed class FirewallStore : IAsyncDisposable
{
    private readonly FirewallClient _client;
    private readonly FirewallRuleOperations _rules;
    private int _isClosed;

    internal FirewallStore(FirewallClient client, ContextHandle handle, FirewallStoreKind kind)
    {
        _client = client;
        _rules = Management.Rules[client.Format];
        Handle = handle;
        Kind = kind;
    }

    public ContextHandle Handle { get; }

    public FirewallStoreKind Kind { get; }

    private RpcClient Rpc => _client.Rpc;

    /// <summary>
    /// One setting of one profile, and where it comes from; null when the store does not set it.
    /// </summary>
    public Task<FirewallSetting?> GetSettingAsync(
        FirewallProfiles profile, FirewallProfileSetting setting, CancellationToken cancellationToken = default) =>
        GetSettingAsync(profile, setting, 0, cancellationToken);

    /// <summary>
    /// The settings that the store has for one profile. The dynamic store has those that the computer enforces.
    /// </summary>
    public async Task<FirewallProfileSettings> GetSettingsAsync(
        FirewallProfiles profile, CancellationToken cancellationToken = default)
    {
        var settings = new FirewallProfileSettings();
        foreach (var setting in Enum.GetValues<FirewallProfileSetting>())
        {
            try
            {
                if (await GetSettingAsync(profile, setting, cancellationToken).ConfigureAwait(false) is { } read)
                {
                    settings.Set(setting, read.Value);
                }
            }
            catch (RpcException e) when (
                setting == FirewallProfileSetting.DisableStealthModeIpsecExemption
                && e is { Error: RpcError.Status, Status: FirewallError.InvalidParameter or FirewallError.NotSupported })
            {
                // An older server does not have this one.
            }
        }

        return settings;
    }

    /// <summary>
    /// Changes one setting of one profile, or takes it out of the store with null. This can cut the computer off.
    /// </summary>
    public async Task SetSettingAsync(
        FirewallProfiles profile,
        FirewallProfileSetting setting,
        FirewallSettingValue? value,
        CancellationToken cancellationToken = default)
    {
        var request = new FirewallSetSettingRequest
        {
            Handle = Handle,
            Setting = setting,
            Profile = profile,
            Value = value,
        };
        var status = await Rpc.CallAsync(Management.SetSetting, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(Management.SetSetting.Name, status);
    }

    /// <summary>The rules of the store.</summary>
    public async Task<IReadOnlyList<FirewallRule>> GetRulesAsync(
        FirewallRuleFilter? filter = null, CancellationToken cancellationToken = default)
    {
        filter ??= new();
        var request = new FirewallListRulesRequest
        {
            Handle = Handle,
            Statuses = filter.Statuses,
            Profiles = filter.Profiles,
            Flags = filter.Flags,
        };
        var rules = await GetListAsync(_rules.List, request, cancellationToken).ConfigureAwait(false);
        foreach (var rule in rules)
        {
            rule.Reading = new(_client.Format, filter.Flags);
        }

        return [.. rules.Where(filter.Takes)];
    }

    /// <summary>
    /// The rule with this identifier, as it is stored; null when there is none. Reads all rules of the store.
    /// </summary>
    public async Task<FirewallRule?> FindRuleAsync(string id, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        var rules = await GetRulesAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        return rules.FirstOrDefault(r => r.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Adds a rule. The identifier must be new.</summary>
    /// <exception cref="FirewallRuleException">
    /// The server refuses the rule, or would keep another one: a rule with a condition that the version of the server does
    /// not have is not sent, rather than written without it.
    /// </exception>
    public Task AddRuleAsync(FirewallRule rule, CancellationToken cancellationToken = default) =>
        WriteAsync(_rules.Add, rule, cancellationToken);

    /// <summary>
    /// Replaces the rule with the same identifier. Start from what <see cref="FindRuleAsync"/> gives: a rule that may not be
    /// whole (<see cref="FirewallRule.GetUnseen"/>) is not sent.
    /// </summary>
    /// <exception cref="FirewallRuleException">As for <see cref="AddRuleAsync"/>.</exception>
    public Task SetRuleAsync(FirewallRule rule, CancellationToken cancellationToken = default) =>
        WriteAsync(_rules.Set, rule, cancellationToken);

    /// <summary>Enables or disables a rule. Gives false when there is no such rule.</summary>
    /// <exception cref="FirewallRuleException">As for <see cref="AddRuleAsync"/>.</exception>
    public async Task<bool> SetRuleEnabledAsync(
        string id, bool isEnabled, CancellationToken cancellationToken = default)
    {
        if (await FindRuleAsync(id, cancellationToken).ConfigureAwait(false) is not { } rule)
        {
            return false;
        }

        if (rule.IsEnabled != isEnabled)
        {
            rule.IsEnabled = isEnabled;
            await SetRuleAsync(rule, cancellationToken).ConfigureAwait(false);
        }

        return true;
    }

    /// <summary>Deletes a rule. Gives false when there is no such rule.</summary>
    public async Task<bool> DeleteRuleAsync(string id, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(id);
        var request = new FirewallDeleteRuleRequest { Handle = Handle, Id = id };
        var status = await Rpc.CallAsync(Management.DeleteRule, request, cancellationToken).ConfigureAwait(false);
        if (status == FirewallError.FileNotFound)
        {
            return false;
        }

        RpcException.ThrowIfFailed(Management.DeleteRule.Name, status);
        return true;
    }

    /// <summary>The other firewalls that registered themselves.</summary>
    public async Task<IReadOnlyList<FirewallProduct>> GetProductsAsync(CancellationToken cancellationToken = default) =>
        await GetListAsync(Management.ListProducts, Handle, cancellationToken).ConfigureAwait(false);

    /// <summary>
    /// The networks that the computer is connected to, each with its profile. From the dynamic store.
    /// </summary>
    public async Task<IReadOnlyList<FirewallNetwork>> GetNetworksAsync(CancellationToken cancellationToken = default) =>
        await GetListAsync(Management.ListNetworks, Handle, cancellationToken).ConfigureAwait(false);

    /// <summary>The network adapters that the firewall can be off for. From the dynamic store.</summary>
    public async Task<IReadOnlyList<FirewallAdapter>> GetAdaptersAsync(CancellationToken cancellationToken = default) =>
        await GetListAsync(Management.ListAdapters, Handle, cancellationToken).ConfigureAwait(false);

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isClosed, 1) == 0)
        {
            await Rpc.CloseAsync(Management.CloseStore, Handle).ConfigureAwait(false);
        }
    }

    internal async Task<FirewallSetting?> GetSettingAsync(
        FirewallProfiles profile, FirewallProfileSetting setting, uint flags, CancellationToken cancellationToken)
    {
        var request = new FirewallGetProfileSettingRequest
        {
            Handle = Handle,
            Setting = setting,
            Profile = profile,
            Flags = flags,
        };
        var operation = _client.Format >= FirewallRuleFormat.V210
            ? Management.GetSettingWithOrigin
            : Management.GetSetting;
        FirewallSettingResponse response;
        try
        {
            response = await FirewallClient.GetSettingAsync(Rpc, operation, request, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (RpcException e) when (e is { Error: RpcError.Status, Status: FirewallError.FileNotFound })
        {
            return null;
        }

        return FirewallSettingValue.Decode(setting, response.Value) is { } value
            ? new(value, response.Origin)
            : throw new WireFormatException($"{setting} has a value of {response.Value.Length} bytes that is not one");
    }

    private async Task<T[]> GetListAsync<TRequest, T>(
        RpcOperation<TRequest, FirewallListResponse<T>> operation, TRequest request, CancellationToken cancellationToken)
    {
        var response = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, response.Status);
        return response.Items;
    }

    private async Task WriteAsync(
        RpcOperation<FirewallRuleRequest, FirewallRuleResponse> operation,
        FirewallRule rule,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(rule);
        var request = new FirewallRuleRequest { Handle = Handle, Rule = rule.ToWrite(_client.Version) };
        var response = await Rpc.CallAsync(operation, request, cancellationToken).ConfigureAwait(false);
        if (response.Status != FirewallError.Success)
        {
            var reason = response.RuleStatus is { } status ? $" ({status})" : "";
            throw new FirewallRuleException(
                FirewallRuleFailure.Refused,
                $"the server refused the rule with status 0x{response.Status:X8}{reason}",
                response.Status,
                response.RuleStatus);
        }

        if (response.RuleStatus is { IsOk: false, Value: not 0 } altered)
        {
            throw new FirewallRuleException(
                FirewallRuleFailure.Altered,
                $"the server took the rule, but not all of it ({altered})",
                ruleStatus: altered);
        }
    }
}
