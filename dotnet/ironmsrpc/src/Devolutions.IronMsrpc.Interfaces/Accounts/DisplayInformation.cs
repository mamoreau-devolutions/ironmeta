using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

/// <summary><c>SAMPR_DOMAIN_DISPLAY_USER</c>: what a list of user accounts shows of one.</summary>
public sealed record DisplayUser
{
    internal static readonly NdrType<DisplayUser> Ndr = Struct<DisplayUser>()
        .Field(U32, u => u.Index, (u, v) => u.Index = v)
        .Field(U32, u => u.Rid, (u, v) => u.Rid = v)
        .Field(U32, u => (uint)u.AccountControl, (u, v) => u.AccountControl = (UserAccountControl)v)
        .Field(UnicodeString, u => u.Name, (u, v) => u.Name = v ?? "")
        .Field(UnicodeString, u => u.Description, (u, v) => u.Description = v)
        .Field(UnicodeString, u => u.FullName, (u, v) => u.FullName = v);

    /// <summary>Where the enumeration goes on after this account.</summary>
    public uint Index { get; set; }

    public uint Rid { get; set; }

    public UserAccountControl AccountControl { get; set; }

    public string Name { get; set; } = "";

    /// <summary><c>AdminComment</c>.</summary>
    public string? Description { get; set; }

    public string? FullName { get; set; }
}

/// <summary><c>SAMPR_DOMAIN_DISPLAY_GROUP</c>: what a list of (global) groups shows of one.</summary>
public sealed record DisplayGroup
{
    internal static readonly NdrType<DisplayGroup> Ndr = Struct<DisplayGroup>()
        .Field(U32, g => g.Index, (g, v) => g.Index = v)
        .Field(U32, g => g.Rid, (g, v) => g.Rid = v)
        .Field(U32, g => (uint)g.Attributes, (g, v) => g.Attributes = (GroupAttributes)v)
        .Field(UnicodeString, g => g.Name, (g, v) => g.Name = v ?? "")
        .Field(UnicodeString, g => g.Description, (g, v) => g.Description = v);

    /// <summary>Where the enumeration goes on after this group.</summary>
    public uint Index { get; set; }

    public uint Rid { get; set; }

    public GroupAttributes Attributes { get; set; }

    public string Name { get; set; } = "";

    /// <summary><c>AdminComment</c>.</summary>
    public string? Description { get; set; }
}

/// <summary><c>SAMPR_DISPLAY_INFO_BUFFER</c>: the arms that are read here.</summary>
public abstract record DisplayInfoBuffer
{
    /// <summary><c>DomainDisplayUser</c>.</summary>
    internal const ushort UsersClass = 1;

    /// <summary><c>DomainDisplayGroup</c>.</summary>
    internal const ushort GroupsClass = 3;

    internal static readonly NdrUnion<DisplayInfoBuffer> Ndr = Union<DisplayInfoBuffer>(NdrDiscriminant.Enum)
        .Arm<Users, DisplayUser[]>(UsersClass, SamNdr.Counted(DisplayUser.Ndr), i => i.Entries, v => new Users(v))
        .Arm<Groups, DisplayGroup[]>(
            GroupsClass, SamNdr.Counted(DisplayGroup.Ndr), i => i.Entries, v => new Groups(v));

    private DisplayInfoBuffer()
    {
    }

    public sealed record Users(DisplayUser[] Entries) : DisplayInfoBuffer;

    public sealed record Groups(DisplayGroup[] Entries) : DisplayInfoBuffer;
}
