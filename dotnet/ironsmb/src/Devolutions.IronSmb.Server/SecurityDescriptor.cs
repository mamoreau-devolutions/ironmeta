using System.Buffers.Binary;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>
/// A security descriptor ([MS-DTYP] 2.4.6): who owns a file and the access control lists. The server keeps and returns
/// it, but does not enforce it.
/// </summary>
internal sealed record SecurityDescriptor
{
    private const int HeaderSize = 20;
    private const ushort SelfRelative = 0x8000;

    /// <summary>Present, inherited automatically, and protected from inheritance.</summary>
    private const ushort DaclControl = 0x0004 | 0x0400 | 0x1000;

    private const ushort SaclControl = 0x0010 | 0x0800 | 0x2000;

    /// <summary><c>BUILTIN\Administrators</c>.</summary>
    private static readonly byte[] s_administrators = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];

    /// <summary>An access control list that allows everything to everyone.</summary>
    private static readonly byte[] s_everyone =
    [
        2, 0, 28, 0, 1, 0, 0, 0,
        0, 0, 20, 0, 0xFF, 0x01, 0x1F, 0,
        1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0,
    ];

    /// <summary>What a file has until something else is set.</summary>
    public static readonly SecurityDescriptor Default = new()
    {
        Control = 0x0004,
        Owner = s_administrators,
        Group = s_administrators,
        Dacl = s_everyone,
    };

    private ushort Control { get; init; }

    private byte[] Owner { get; init; } = [];

    private byte[] Group { get; init; } = [];

    /// <summary>Empty when it is absent or null; <see cref="Control"/> tells which.</summary>
    private byte[] Dacl { get; init; } = [];

    private byte[] Sacl { get; init; } = [];

    /// <summary>Reads a self-relative descriptor, or null when it is not a valid one.</summary>
    public static SecurityDescriptor? Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length < HeaderSize || data[0] != 1)
        {
            return null;
        }

        var control = BinaryPrimitives.ReadUInt16LittleEndian(data[2..]);
        if ((control & SelfRelative) == 0
            || Part(data, 4, SidLength) is not { } owner
            || Part(data, 8, SidLength) is not { } group
            || Part(data, 12, AclLength) is not { } sacl
            || Part(data, 16, AclLength) is not { } dacl)
        {
            return null;
        }

        return new SecurityDescriptor
        {
            Control = (ushort)(control & (DaclControl | SaclControl)),
            Owner = owner,
            Group = group,
            Sacl = (control & 0x0010) != 0 ? sacl : [],
            Dacl = (control & 0x0004) != 0 ? dacl : [],
        };
    }

    /// <summary>The parts asked for, as a self-relative descriptor.</summary>
    public byte[] Encode(SecurityInformation parts)
    {
        var control = SelfRelative
            | (parts.HasFlag(SecurityInformation.Dacl) ? Control & DaclControl : 0)
            | (parts.HasFlag(SecurityInformation.Sacl) ? Control & SaclControl : 0);
        (int Field, SecurityInformation Part, byte[] Value)[] values =
        [
            (4, SecurityInformation.Owner, Owner), (8, SecurityInformation.Group, Group),
            (12, SecurityInformation.Sacl, Sacl), (16, SecurityInformation.Dacl, Dacl),
        ];
        var present = values.Where(value => parts.HasFlag(value.Part) && value.Value.Length != 0).ToList();
        var data = new byte[HeaderSize + present.Sum(value => value.Value.Length)];
        data[0] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(data.AsSpan(2), (ushort)control);
        var offset = HeaderSize;
        foreach (var (field, _, value) in present)
        {
            BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(field), offset);
            value.CopyTo(data, offset);
            offset += value.Length;
        }

        return data;
    }

    /// <summary>
    /// This descriptor with the <paramref name="parts"/> of another, or null when it lacks an owner or a group to set.
    /// </summary>
    public SecurityDescriptor? With(SecurityInformation parts, SecurityDescriptor other)
    {
        var result = this;
        if (parts.HasFlag(SecurityInformation.Owner))
        {
            result = result with { Owner = other.Owner };
        }

        if (parts.HasFlag(SecurityInformation.Group))
        {
            result = result with { Group = other.Group };
        }

        if (parts.HasFlag(SecurityInformation.Dacl))
        {
            result = result with
            {
                Dacl = other.Dacl,
                Control = (ushort)((result.Control & ~DaclControl) | (other.Control & DaclControl)),
            };
        }

        if (parts.HasFlag(SecurityInformation.Sacl))
        {
            result = result with
            {
                Sacl = other.Sacl,
                Control = (ushort)((result.Control & ~SaclControl) | (other.Control & SaclControl)),
            };
        }

        return result.Owner.Length == 0 || result.Group.Length == 0 ? null : result;
    }

    /// <summary>The part whose offset is at <paramref name="field"/>: empty when there is none, null when
    /// wrong.</summary>
    private static byte[]? Part(ReadOnlySpan<byte> data, int field, Func<ReadOnlyMemory<byte>, int> lengthOf)
    {
        var offset = BinaryPrimitives.ReadUInt32LittleEndian(data[field..]);
        if (offset == 0)
        {
            return [];
        }

        if (offset < HeaderSize || offset > (uint)data.Length - 8)
        {
            return null;
        }

        var rest = data[(int)offset..];
        var length = lengthOf(rest[..8].ToArray());
        return length < 8 || length > rest.Length ? null : rest[..length].ToArray();
    }

    /// <summary>The length of a SID from its header, or 0.</summary>
    private static int SidLength(ReadOnlyMemory<byte> header) =>
        header.Span[0] == 1 && header.Span[1] <= 15 ? 8 + (4 * header.Span[1]) : 0;

    private static int AclLength(ReadOnlyMemory<byte> header) =>
        header.Span[0] is 2 or 4 ? BinaryPrimitives.ReadUInt16LittleEndian(header.Span[2..]) : 0;
}
