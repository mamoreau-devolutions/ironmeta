using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.Firewall.FirewallNdr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>The request to open a store.</summary>
public sealed class FirewallOpenStoreRequest
{
    internal static readonly NdrParameters<FirewallOpenStoreRequest> Ndr = ParametersOf<FirewallOpenStoreRequest>()
        .With(U16, r => r.Version, (r, v) => r.Version = v)
        .With(Enum16, r => (ushort)r.Store, (r, v) => r.Store = (FirewallStoreKind)v)
        .With(Enum16, r => (ushort)r.Access, (r, v) => r.Access = (FirewallAccess)v)
        .With(U32, r => r.Flags, (r, v) => r.Flags = v);

    /// <summary>The version of the structures that the client takes, not above that of the server.</summary>
    public ushort Version { get; set; }

    public FirewallStoreKind Store { get; set; }

    public FirewallAccess Access { get; set; }

    /// <summary>Must be 0.</summary>
    public uint Flags { get; set; }
}

/// <summary>The handle of a store.</summary>
public sealed class FirewallHandleResponse
{
    internal static readonly NdrParameters<FirewallHandleResponse> Ndr = ParametersOf<FirewallHandleResponse>()
        .With(ContextHandle.Ndr, r => r.Handle, (r, v) => r.Handle = v)
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    /// <summary>Null when the call failed, and when a store is closed.</summary>
    public ContextHandle Handle { get; set; }

    public uint Status { get; set; }
}

/// <summary>What the requests to read a setting share.</summary>
public abstract class FirewallGetSettingRequest
{
    /// <summary>
    /// In <see cref="Flags"/>: gives the default of a setting that a store does not have
    /// (<c>FW_CONFIG_FLAG_RETURN_DEFAULT_IF_NOT_FOUND</c>).
    /// </summary>
    public const uint DefaultIfNotSet = 1;

    /// <summary>0, or <see cref="DefaultIfNotSet"/>.</summary>
    public uint Flags { get; set; }

    /// <summary>The size of the buffer for the answer.</summary>
    public uint Size { get; set; }

    /// <summary>The buffer for the answer, of which nothing is sent, its size and how much of it is sent.</summary>
    private protected static NdrParameters<T> WithBuffer<T>(NdrParameters<T> parameters)
        where T : FirewallGetSettingRequest => parameters
        .With(U32, r => r.Flags, (r, v) => r.Flags = v)
        .With(Unique(ConformantVarying(U8)), r => new ConformantVaryingArray<byte>([], r.Size), (_, _) => { })
        .With(U32, r => r.Size, (r, v) => r.Size = v)
        .With(U32, _ => 0u, (_, _) => { });
}

/// <summary>The request to read a setting of the whole computer.</summary>
public sealed class FirewallGetGlobalSettingRequest : FirewallGetSettingRequest
{
    internal static readonly NdrParameters<FirewallGetGlobalSettingRequest> Ndr = WithBuffer(
        ParametersOf<FirewallGetGlobalSettingRequest>()
            .With(U16, r => r.Version, (r, v) => r.Version = v)
            .With(Enum16, r => (ushort)r.Store, (r, v) => r.Store = (FirewallStoreKind)v)
            .With(Enum16, r => (ushort)r.Setting, (r, v) => r.Setting = (FirewallGlobalSetting)v));

    public ushort Version { get; set; }

    public FirewallStoreKind Store { get; set; }

    public FirewallGlobalSetting Setting { get; set; }
}

/// <summary>The request to read a setting of a profile.</summary>
public sealed class FirewallGetProfileSettingRequest : FirewallGetSettingRequest
{
    internal static readonly NdrParameters<FirewallGetProfileSettingRequest> Ndr = WithBuffer(
        ParametersOf<FirewallGetProfileSettingRequest>()
            .With(ContextHandle.Ndr, r => r.Handle, (r, v) => r.Handle = v)
            .With(Enum16, r => (ushort)r.Setting, (r, v) => r.Setting = (FirewallProfileSetting)v)
            .With(U32, r => (uint)r.Profile, (r, v) => r.Profile = (FirewallProfiles)v));

    public ContextHandle Handle { get; set; }

    public FirewallProfileSetting Setting { get; set; }

    /// <summary>One profile.</summary>
    public FirewallProfiles Profile { get; set; }
}

/// <summary>The buffer of a setting.</summary>
public sealed class FirewallSettingResponse
{
    internal static readonly NdrParameters<FirewallSettingResponse> Ndr = Buffer()
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    internal static readonly NdrParameters<FirewallSettingResponse> NdrWithOrigin = Buffer()
        .With(Enum16, r => (ushort)(r.Origin ?? 0), (r, v) => r.Origin = (FirewallOrigin)v)
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    /// <summary>The size of the buffer in the request: for a server.</summary>
    public uint Size { get; set; }

    public byte[] Value { get; set; } = [];

    /// <summary>How large the buffer must be, with <see cref="FirewallError.MoreData"/>.</summary>
    public uint Required { get; set; }

    /// <summary>Only when the request asks for it.</summary>
    public FirewallOrigin? Origin { get; set; }

    public uint Status { get; set; }

    private static NdrParameters<FirewallSettingResponse> Buffer() => ParametersOf<FirewallSettingResponse>()
        .With(
            Unique(ConformantVarying(U8)),
            r => new ConformantVaryingArray<byte>(r.Value, r.Size),
            (r, v) =>
            {
                r.Value = v?.Items ?? [];
                r.Size = (uint)(v?.MaximumCount ?? 0);
            })
        .With(U32, r => (uint)r.Value.Length, (r, v) => r.CheckLength(v))
        .With(U32, r => r.Required, (r, v) => r.Required = v);

    private void CheckLength(uint length)
    {
        if (length != Value.Length)
        {
            throw new WireFormatException($"a setting of {length} bytes, with {Value.Length}");
        }
    }
}

/// <summary>The request to change a setting of a profile.</summary>
public sealed class FirewallSetSettingRequest
{
    internal static readonly NdrParameters<FirewallSetSettingRequest> Ndr = ParametersOf<FirewallSetSettingRequest>()
        .With(ContextHandle.Ndr, r => r.Handle, (r, v) => r.Handle = v)
        .With(Enum16, r => (ushort)r.Setting, (r, v) => r.Setting = (FirewallProfileSetting)v)
        .With(U32, r => (uint)r.Profile, (r, v) => r.Profile = (FirewallProfiles)v)
        .With(new UnionType(), r => (r.Setting, r.Value), (r, v) => r.Take(v.Setting, v.Value))
        .With(U32, r => r.Size, (_, _) => { });

    public ContextHandle Handle { get; set; }

    public FirewallProfileSetting Setting { get; set; }

    /// <summary>One profile.</summary>
    public FirewallProfiles Profile { get; set; }

    /// <summary>Null takes the setting out of the store.</summary>
    public FirewallSettingValue? Value { get; set; }

    private uint Size
    {
        get
        {
            var size = Value?.Encode().Length ?? 0;
            return size <= 10 * 1024
                ? (uint)size
                : throw new ArgumentException($"a setting of {size} bytes, above 10 KiB");
        }
    }

    private void Take(FirewallProfileSetting discriminant, FirewallSettingValue? value)
    {
        if (discriminant != Setting)
        {
            throw new WireFormatException($"a value of setting {(ushort)discriminant}, for setting {(ushort)Setting}");
        }

        Value = value;
    }

    /// <summary>The setting again, as the discriminant of a union, then a pointer to the value.</summary>
    private sealed class UnionType : NdrType<(FirewallProfileSetting Setting, FirewallSettingValue? Value)>
    {
        private static readonly NdrType<uint?> Number = UniqueValue(U32);
        private static readonly NdrType<Guid[]?> Interfaces = Unique(List(Uuid));

        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(
            NdrEncoder encoder, (FirewallProfileSetting Setting, FirewallSettingValue? Value) value)
        {
            var alignment = Alignment(encoder.Syntax);
            encoder.AlignNdr64(alignment);
            encoder.WriteEnum((ushort)value.Setting);
            encoder.AlignNdr64(alignment);
            switch (value)
            {
                case (_, null):
                    encoder.WritePointer(false);
                    break;
                case (FirewallProfileSetting.LogFilePath, FirewallSettingValue.Text(var text)):
                    if (text.Contains('\0'))
                    {
                        throw new ArgumentException("a setting with a NUL", nameof(value));
                    }

                    encoder.WriteValue(Text, text);
                    break;
                case (FirewallProfileSetting.DisabledInterfaces, FirewallSettingValue.Interfaces(var ids)):
                    encoder.WriteValue(Interfaces, ids);
                    break;
                case (not (FirewallProfileSetting.LogFilePath or FirewallProfileSetting.DisabledInterfaces),
                    FirewallSettingValue.Number(var number)):
                    encoder.WriteValue(Number, number);
                    break;
                default:
                    throw new ArgumentException(
                        $"{value.Setting} does not take a {value.Value.GetType().Name}", nameof(value));
            }
        }

        public override (FirewallProfileSetting Setting, FirewallSettingValue? Value) DecodeInline(NdrDecoder decoder)
        {
            var alignment = Alignment(decoder.Syntax);
            decoder.AlignNdr64(alignment);
            var setting = (FirewallProfileSetting)decoder.ReadEnum();
            if (!Enum.IsDefined(setting))
            {
                throw new WireFormatException($"unknown firewall setting {(ushort)setting}");
            }

            decoder.AlignNdr64(alignment);
            FirewallSettingValue? value = setting switch
            {
                FirewallProfileSetting.LogFilePath => decoder.ReadValue(Text) is { } text
                    ? new FirewallSettingValue.Text(text)
                    : null,
                FirewallProfileSetting.DisabledInterfaces => decoder.ReadValue(Interfaces) is { } ids
                    ? new FirewallSettingValue.Interfaces(ids)
                    : null,
                _ => decoder.ReadValue(Number) is { } number ? new FirewallSettingValue.Number(number) : null,
            };
            return (setting, value);
        }
    }
}

/// <summary>The request to add a rule, or to replace the one with the same identifier.</summary>
public sealed class FirewallRuleRequest
{
    public ContextHandle Handle { get; set; }

    public FirewallRule Rule { get; set; } = new();

    internal static NdrParameters<FirewallRuleRequest> Of(FirewallRuleFormat format) =>
        ParametersOf<FirewallRuleRequest>()
            .With(ContextHandle.Ndr, r => r.Handle, (r, v) => r.Handle = v)
            .With(FirewallRuleNdr.One(format), r => r.Rule, (r, v) => r.Rule = v);
}

/// <summary>What the server thinks of a rule.</summary>
public sealed class FirewallRuleResponse
{
    /// <summary>Null in the first version, which does not say it.</summary>
    public FirewallRuleStatus? RuleStatus { get; set; }

    public uint Status { get; set; }

    internal static NdrParameters<FirewallRuleResponse> Of(FirewallRuleFormat format)
    {
        var parameters = ParametersOf<FirewallRuleResponse>();
        if (format != FirewallRuleFormat.V20)
        {
            parameters = parameters.With(
                U32, r => r.RuleStatus?.Value ?? 0, (r, v) => r.RuleStatus = new FirewallRuleStatus(v));
        }

        return parameters.With(U32, r => r.Status, (r, v) => r.Status = v);
    }
}

/// <summary>The request to delete a rule.</summary>
public sealed class FirewallDeleteRuleRequest
{
    internal static readonly NdrParameters<FirewallDeleteRuleRequest> Ndr = ParametersOf<FirewallDeleteRuleRequest>()
        .With(ContextHandle.Ndr, r => r.Handle, (r, v) => r.Handle = v)
        .With(WideString, r => CheckId(r.Id), (r, v) => r.Id = v);

    public ContextHandle Handle { get; set; }

    public string Id { get; set; } = "";

    /// <summary>With a NUL, the server would delete the rule whose identifier ends there.</summary>
    private static string CheckId(string id) => id.Contains('\0') || FirewallRule.HasReplacement(id)
        ? throw new ArgumentException("the identifier has a character that cannot be written")
        : id;
}

/// <summary>The request to list rules.</summary>
public sealed class FirewallListRulesRequest
{
    internal static readonly NdrParameters<FirewallListRulesRequest> Ndr = ParametersOf<FirewallListRulesRequest>()
        .With(ContextHandle.Ndr, r => r.Handle, (r, v) => r.Handle = v)
        .With(U32, r => r.Statuses.Value, (r, v) => r.Statuses = new(v))
        .With(U32, r => (uint)r.Profiles, (r, v) => r.Profiles = (FirewallProfiles)v)
        .With(U16, r => (ushort)r.Flags, (r, v) => r.Flags = (FirewallListFlags)v);

    public ContextHandle Handle { get; set; }

    /// <summary>The classes of the rules to list, as bits.</summary>
    public FirewallRuleStatus Statuses { get; set; }

    public FirewallProfiles Profiles { get; set; }

    public FirewallListFlags Flags { get; set; }
}

/// <summary>A list, whose number of elements comes first.</summary>
public sealed class FirewallListResponse<T>
{
    public T[] Items { get; set; } = [];

    public uint Status { get; set; }

    /// <param name="items">The number of elements and the pointer to them, which are two parameters.</param>
    internal static NdrParameters<FirewallListResponse<T>> Of(NdrType<T[]> items) =>
        ParametersOf<FirewallListResponse<T>>()
            .With(items, r => r.Items, (r, v) => r.Items = v)
            .With(U32, r => r.Status, (r, v) => r.Status = v);
}

/// <summary>A network that the computer is connected to (<c>FW_NETWORK</c>).</summary>
public sealed class FirewallNetwork
{
    internal static readonly NdrType<FirewallNetwork> Ndr = Struct<FirewallNetwork>()
        .Field(FirewallNdr.Text, n => n.Name, (n, v) => n.Name = v)
        .Field(U32, n => (uint)n.Profile, (n, v) => n.Profile = (FirewallProfiles)v);

    public string? Name { get; set; }

    public FirewallProfiles Profile { get; set; }
}

/// <summary>A network adapter (<c>FW_ADAPTER</c>).</summary>
public sealed class FirewallAdapter
{
    internal static readonly NdrType<FirewallAdapter> Ndr = Struct<FirewallAdapter>()
        .Field(FirewallNdr.Text, a => a.Name, (a, v) => a.Name = v)
        .Field(Uuid, a => a.Id, (a, v) => a.Id = v);

    public string? Name { get; set; }

    public Guid Id { get; set; }
}

/// <summary>Another firewall that registered itself (<c>FW_PRODUCT</c>).</summary>
public sealed class FirewallProduct
{
    internal static readonly NdrType<FirewallProduct> Ndr = Struct<FirewallProduct>()
        .Field(U32, p => p.Flags, (p, v) => p.Flags = v)
        .Field(
            DhcpServer.DhcpNdr.CountedMembers(Map(U32, c => (uint)c, v => (FirewallRuleCategory)v)),
            p => p.Categories,
            (p, v) => p.Categories = v)
        .Field(Ref(WideString), p => p.Name, (p, v) => p.Name = v)
        .Field(FirewallNdr.Text, p => p.Path, (p, v) => p.Path = v);

    public uint Flags { get; set; }

    /// <summary>What it does in place of the firewall of Windows.</summary>
    public FirewallRuleCategory[] Categories { get; set; } = [];

    public string Name { get; set; } = "";

    public string? Path { get; set; }
}
