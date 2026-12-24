using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Firewall;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>What the server of the firewall tests does wrong.</summary>
public enum FirewallFault
{
    None,

    /// <summary>It says that there is one more rule than it gives.</summary>
    Count,

    /// <summary>It asks for a larger buffer again and again.</summary>
    MoreData,

    /// <summary>It opens a store without a handle.</summary>
    NoHandle,

    /// <summary>It takes a rule, and says that it ignores a part of it.</summary>
    PartlyIgnored,
}

/// <summary>
/// A firewall in memory, which keeps what the calls change: the server of the tests of the Rust crate
/// <c>ironmsrpc-fasp</c>.
/// </summary>
internal sealed class FirewallServer
{
    /// <summary>The one without a firewall.</summary>
    public static readonly Guid Interface = new("04030201-0605-0807-090a-0b0c0d0e0f10");

    private readonly ushort _version;
    private readonly Dictionary<(FirewallProfiles, FirewallProfileSetting), FirewallSettingValue> _settings = new()
    {
        [(FirewallProfiles.Domain, FirewallProfileSetting.EnableFirewall)] = new FirewallSettingValue.Number(1),
        [(FirewallProfiles.Private, FirewallProfileSetting.EnableFirewall)] = new FirewallSettingValue.Number(0),
        [(FirewallProfiles.Public, FirewallProfileSetting.EnableFirewall)] = new FirewallSettingValue.Number(1),
        [(FirewallProfiles.Public, FirewallProfileSetting.LogFilePath)] =
            new FirewallSettingValue.Text(@"C:\" + string.Concat(Enumerable.Repeat(@"long\", 300))),
        [(FirewallProfiles.Public, FirewallProfileSetting.DisabledInterfaces)] =
            new FirewallSettingValue.Interfaces([Interface]),
        [(FirewallProfiles.Domain, FirewallProfileSetting.DisabledInterfaces)] = new FirewallSettingValue.Interfaces([]),
    };

    public FirewallServer(ushort version)
    {
        _version = version;
        Service = new RpcService(FirewallManagement.Interface)
            .Serve(FirewallManagement.OpenStore, (_, r) => Open(r))
            .Serve(FirewallManagement.CloseStore, (_, h) => Close(h))
            .Serve(FirewallManagement.GetGlobalSetting, (_, r) => GetGlobal(r))
            .Serve(FirewallManagement.GetSetting, (_, r) => Get(r, null))
            .Serve(FirewallManagement.GetSettingWithOrigin, (_, r) => Get(r, FirewallOrigin.Local))
            .Serve(FirewallManagement.SetSetting, (_, r) => Set(r))
            .Serve(FirewallManagement.DeleteRule, (_, r) => Delete(r))
            .Serve(FirewallManagement.ListProducts, (_, _) => new()
            {
                Items = [new() { Name = "Other firewall", Categories = [FirewallRuleCategory.Firewall] }],
            })
            .Serve(FirewallManagement.ListNetworks, (_, _) => new()
            {
                Items = [new() { Name = "Café", Profile = FirewallProfiles.Public }],
            })
            .Serve(FirewallManagement.ListAdapters, (_, _) => new());
        foreach (var (format, operations) in FirewallManagement.Rules.Where(r => (ushort)r.Key <= version))
        {
            Service.Serve(operations.Add, (_, r) => Write(r, isNew: true))
                .Serve(operations.Set, (_, r) => Write(r, isNew: false))
                .Serve(operations.List.Opnum, (call, stub, _) =>
                {
                    var request = operations.List.Request.Decode(call.Syntax, stub);
                    var bytes = operations.List.Response.Encode(call.Syntax, List(format, request));
                    bytes[0] += Fault == FirewallFault.Count ? (byte)1 : (byte)0;
                    return ValueTask.FromResult(bytes);
                });
        }
    }

    public RpcService Service { get; }

    public List<FirewallRule> Rules { get; } = [];

    public Dictionary<ContextHandle, FirewallAccess> Stores { get; } = [];

    public FirewallFault Fault { get; set; }

    /// <summary>How many times a setting was read.</summary>
    public int SettingReads { get; set; }

    private FirewallHandleResponse Open(FirewallOpenStoreRequest request)
    {
        if (request.Version > _version || Fault == FirewallFault.NoHandle)
        {
            return new();
        }

        var handle = new ContextHandle(0, Guid.NewGuid());
        Stores[handle] = request.Access;
        return new() { Handle = handle };
    }

    private FirewallHandleResponse Close(ContextHandle handle)
    {
        Access(handle);
        Stores.Remove(handle);
        return new();
    }

    private FirewallAccess Access(ContextHandle handle) => Stores.TryGetValue(handle, out var access)
        ? access
        : throw RpcException.Fault("no such store", RpcStatus.NcaSFaultContextMismatch);

    private FirewallSettingResponse GetGlobal(FirewallGetGlobalSettingRequest request)
    {
        var response = Answer(request, null, request.Setting switch
        {
            FirewallGlobalSetting.BinaryVersionSupported or FirewallGlobalSetting.PolicyVersionSupported =>
                new FirewallSettingValue.Number(_version),
            FirewallGlobalSetting.CurrentProfile when request.Store == FirewallStoreKind.Dynamic =>
                new FirewallSettingValue.Number((uint)FirewallProfiles.Public),
            _ => null,
        });
        if (request.Setting == FirewallGlobalSetting.BinaryVersionSupported && _version == 0x0200)
        {
            response.Value = [];
            response.Status = FirewallError.InvalidParameter;
        }

        return response;
    }

    private FirewallSettingResponse Get(FirewallGetProfileSettingRequest request, FirewallOrigin? origin)
    {
        Access(request.Handle);
        return Answer(request, origin, _settings.GetValueOrDefault((request.Profile, request.Setting)));
    }

    private FirewallSettingResponse Answer(
        FirewallGetSettingRequest request, FirewallOrigin? origin, FirewallSettingValue? value)
    {
        SettingReads++;
        var bytes = value?.Encode() ?? [];
        var required = Fault == FirewallFault.MoreData ? request.Size + 1 : (uint)bytes.Length;
        var status = value is null ? FirewallError.FileNotFound
            : required > request.Size ? FirewallError.MoreData
            : FirewallError.Success;
        if (value is FirewallSettingValue.Interfaces)
        {
            // As Windows does.
            Array.Resize(ref bytes, (int)request.Size);
        }

        return new()
        {
            Size = request.Size,
            Value = status == FirewallError.Success ? bytes : [],
            Required = required,
            Origin = origin,
            Status = status,
        };
    }

    private uint Set(FirewallSetSettingRequest request)
    {
        if (Access(request.Handle) != FirewallAccess.ReadWrite)
        {
            return FirewallError.AccessDenied;
        }

        var key = (request.Profile, request.Setting);
        if (request.Value is null)
        {
            _settings.Remove(key);
        }
        else
        {
            _settings[key] = request.Value;
        }

        return FirewallError.Success;
    }

    private uint Delete(FirewallDeleteRuleRequest request) =>
        Access(request.Handle) != FirewallAccess.ReadWrite ? FirewallError.AccessDenied
        : Rules.RemoveAll(r => r.Id == request.Id) == 0 ? FirewallError.FileNotFound
        : FirewallError.Success;

    private FirewallRuleResponse Write(FirewallRuleRequest request, bool isNew)
    {
        var rule = request.Rule;
        var index = Rules.FindIndex(r => r.Id == rule.Id);
        var response = new FirewallRuleResponse { RuleStatus = FirewallRuleStatus.Ok };
        if (Access(request.Handle) != FirewallAccess.ReadWrite)
        {
            response.Status = FirewallError.AccessDenied;
        }
        else if (rule.Direction == FirewallDirection.Outbound
            && rule.Protocol is FirewallProtocol.Udp { Local.Keywords: not 0 })
        {
            response.RuleStatus = new(0x0010_0021);
            response.Status = FirewallError.InvalidParameter;
        }
        else if (isNew != index < 0)
        {
            response.Status = isNew ? FirewallError.AlreadyExists : FirewallError.FileNotFound;
        }
        else if (isNew)
        {
            Rules.Add(rule);
        }
        else
        {
            Rules[index] = rule;
        }

        if (Fault == FirewallFault.PartlyIgnored)
        {
            response.RuleStatus = FirewallRuleStatus.PartiallyIgnored;
        }

        return response;
    }

    private FirewallListResponse<FirewallRule> List(FirewallRuleFormat format, FirewallListRulesRequest request)
    {
        Access(request.Handle);
        var withMetadata = request.Flags.HasFlag(FirewallListFlags.IncludeMetadata);
        var rules = Rules.Where(r => (r.Profiles & request.Profiles) != 0).Select(r =>
        {
            // What this server does for an older client: it leaves out what the client would not know.
            var copy = r.ToWrite(_version);
            copy.LocalUsers = r.Format > format ? null : r.LocalUsers;
            copy.Reserved = withMetadata ? 1u : 0;
            copy.Metadata = withMetadata
                ? new() { FilterContext = 7, States = [FirewallEnforcementState.DisabledObject] }
                : null;
            return copy;
        });
        return new() { Items = [.. rules] };
    }
}
