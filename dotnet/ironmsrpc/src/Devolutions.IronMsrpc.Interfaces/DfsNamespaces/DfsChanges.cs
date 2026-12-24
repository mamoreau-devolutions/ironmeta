using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.DfsNamespaces;

/// <summary><c>Flags</c> of <c>NetrDfsAdd</c>.</summary>
[Flags]
public enum DfsAddOptions : uint
{
    None = 0,

    /// <summary>Fail when the folder is already there, instead of adding a target to it.</summary>
    NewFolder = 1,

    /// <summary>Do not look whether the target exists.</summary>
    Unchecked = 2,
}

/// <summary>
/// The settings of a root, a folder or a target that change, from <c>DFS_INFO_100</c> to <c>DFS_INFO_107</c> and
/// <c>DFS_INFO_150</c>: the level says which.
/// </summary>
public sealed record DfsSettings
{
    internal static readonly (uint Level, NdrType<DfsSettings> Type)[] Levels =
    [
        (100, WithComment()),
        (101, WithState(Struct<DfsSettings>())),
        (102, WithTimeToLive(Struct<DfsSettings>())),
        (103, WithProperties(Struct<DfsSettings>())),
        (104, WithPriority(Struct<DfsSettings>())),
        (105, WithProperties(WithTimeToLive(WithState(WithComment())))),
        (106, WithPriority(WithState(Struct<DfsSettings>()))),
        (107, WithSecurity(WithProperties(WithTimeToLive(WithState(WithComment()))))),
        (150, WithSecurity(Struct<DfsSettings>())),
    ];

    public string Comment { get; set; } = "";

    /// <summary>For a target, the number of a <see cref="DfsTargetState"/>.</summary>
    public DfsState State { get; set; } = DfsState.Ok;

    /// <summary>In whole seconds.</summary>
    public TimeSpan TimeToLive { get; set; } = TimeSpan.FromSeconds(300);

    /// <summary>Which properties change; the others stay.</summary>
    public DfsProperties PropertyMask { get; set; }

    /// <summary>The new values of the properties in <see cref="PropertyMask"/>.</summary>
    public DfsProperties Properties { get; set; }

    /// <summary>
    /// Who sees a folder with access-based enumeration: self-relative (MS-DTYP 2.4.6), with only a DACL. Null to leave it.
    /// Not for a root, nor in a domain-based namespace in Windows 2000 mode.
    /// </summary>
    public byte[]? SecurityDescriptor { get; set; }

    /// <summary>Only for a target.</summary>
    public DfsTargetPriority Priority { get; set; }

    private static NdrStruct<DfsSettings> WithComment() => Struct<DfsSettings>()
        .Field(Unique(WideString), s => s.Comment, (s, v) => s.Comment = v ?? "");

    private static NdrStruct<DfsSettings> WithState(NdrStruct<DfsSettings> fields) =>
        fields.Field(U32, s => (uint)s.State, (s, v) => s.State = (DfsState)v);

    private static NdrStruct<DfsSettings> WithTimeToLive(NdrStruct<DfsSettings> fields) => fields.Field(
        U32,
        s => (uint)Math.Clamp(s.TimeToLive.TotalSeconds, 0, uint.MaxValue),
        (s, v) => s.TimeToLive = TimeSpan.FromSeconds(v));

    private static NdrStruct<DfsSettings> WithProperties(NdrStruct<DfsSettings> fields) => fields
        .Field(U32, s => (uint)s.PropertyMask, (s, v) => s.PropertyMask = (DfsProperties)v)
        .Field(U32, s => (uint)s.Properties, (s, v) => s.Properties = (DfsProperties)v);

    private static NdrStruct<DfsSettings> WithPriority(NdrStruct<DfsSettings> fields) => fields
        .Field(U32, s => (uint)s.Priority.Class, (s, v) => s.Priority = s.Priority with { Class = (DfsPriorityClass)v })
        .Field(U16, s => s.Priority.Rank, (s, v) => s.Priority = s.Priority with { Rank = v })
        .Field(U16, _ => (ushort)0, (_, _) => { });

    private static NdrStruct<DfsSettings> WithSecurity(NdrStruct<DfsSettings> fields) => fields.Field(
        DhcpNdr.CountedMembers(U8),
        s => s.SecurityDescriptor ?? [],
        (s, v) => s.SecurityDescriptor = v is { Length: > 0 } ? v : null);
}

/// <summary>
/// <c>DFSM_ROOT_LIST</c>, behind a pointer: the targets of a root that have to know of a change, which the server did not
/// tell itself.
/// </summary>
public sealed record DfsRootList
{
    internal static readonly NdrType<DfsRootList> Ndr = Struct<DfsRootList>()
        .Field(Unique(List.Ndr), l => l.Targets is null ? null : new List { Targets = [.. l.Targets] }, SetTargets);

    /// <summary><c>\\server\share</c> of each; null for none, as in a request.</summary>
    public IReadOnlyList<string>? Targets { get; set; }

    private static void SetTargets(DfsRootList list, List? value)
    {
        if (value is not null && value.Count != value.Targets.Length)
        {
            throw new WireFormatException($"{value.Targets.Length} targets of a root, not {value.Count}");
        }

        list.Targets = value?.Targets.Select(t => t ?? "").ToArray();
    }

    private sealed class List
    {
        public static readonly NdrType<List> Ndr = Struct<List>()
            .Field(U32, l => (uint)l.Targets.Length, (l, v) => l.Count = v)
            .Field(Conformant(Unique(WideString)), l => l.Targets, (l, v) => l.Targets = v);

        public uint Count { get; set; }

        public string?[] Targets { get; set; } = [];
    }
}

/// <summary>Two strings, one parameter after the other: for an operation with more parameters than a tuple has.</summary>
internal sealed class StringPair : NdrType<(string First, string Second)>
{
    public override int Alignment(NdrSyntax syntax) => 1;

    public override void EncodeInline(NdrEncoder encoder, (string First, string Second) value)
    {
        encoder.WriteValue(WideString, value.First);
        encoder.WriteValue(WideString, value.Second);
    }

    public override (string First, string Second) DecodeInline(NdrDecoder decoder) =>
        (decoder.ReadValue(WideString), decoder.ReadValue(WideString));
}
