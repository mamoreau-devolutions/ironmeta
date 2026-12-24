using System.Buffers.Binary;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Certificates;

/// <summary>An entry that allows or denies.</summary>
/// <param name="Sid">The account or the group.</param>
/// <param name="IsAllowed">Whether it allows.</param>
/// <param name="IsEnroll">It is about enrolment.</param>
/// <param name="IsAutoEnroll">It is about enrolment without the user.</param>
public sealed record EnrollmentAce(RpcSid Sid, bool IsAllowed, bool IsEnroll, bool IsAutoEnroll);

/// <summary>Who may enrol, from the DACL of a template or a CA (MS-CRTD 2.5).</summary>
/// <param name="Entries">
/// The entries about enrolment, in their order: the first that is about a right and an account decides. Null without a DACL,
/// which lets everyone do everything.
/// </param>
public sealed record EnrollmentPermissions(IReadOnlyList<EnrollmentAce>? Entries)
{
    private const ushort DaclPresent = 0x4;
    private const byte InheritOnly = 0x08;

    /// <summary>CONTROL_ACCESS or GENERIC_ALL.</summary>
    private const uint ExtendedRight = 0x1000_0100;

    private static readonly Guid Enroll = new("0e10c968-78fb-11d2-90d4-00c04f79dc55");
    private static readonly Guid AutoEnroll = new("a05b8cc2-17bc-4802-a710-e7c15ab866a2");

    /// <summary>
    /// Reads a self-relative security descriptor; null when it is malformed, or came without its DACL.
    /// </summary>
    public static EnrollmentPermissions? FromSecurityDescriptor(ReadOnlySpan<byte> descriptor)
    {
        if (descriptor.Length < 20
            || (BinaryPrimitives.ReadUInt16LittleEndian(descriptor[2..]) & DaclPresent) == 0)
        {
            return null;
        }

        var offset = BinaryPrimitives.ReadUInt32LittleEndian(descriptor[16..]);
        if (offset == 0)
        {
            return new((IReadOnlyList<EnrollmentAce>?)null);
        }

        if (offset > descriptor.Length - 8)
        {
            return null;
        }

        var acl = descriptor[(int)offset..];
        var size = BinaryPrimitives.ReadUInt16LittleEndian(acl[2..]);
        if (size < 8 || size > acl.Length)
        {
            return null;
        }

        var left = acl[8..size];
        var entries = new List<EnrollmentAce>();
        for (var count = BinaryPrimitives.ReadUInt16LittleEndian(acl[4..]); count > 0; count--)
        {
            var length = left.Length >= 4 ? BinaryPrimitives.ReadUInt16LittleEndian(left[2..]) : 0;
            if (length < 4 || length > left.Length || !TryReadAce(left[0], left[1], left[4..length], out var entry))
            {
                return null;
            }

            if (entry is not null)
            {
                entries.Add(entry);
            }

            left = left[length..];
        }

        return new(entries);
    }

    /// <summary>
    /// Whether an account may ask for a certificate: <paramref name="sids"/> are its own and those of its groups,
    /// <c>S-1-1-0</c> and <c>S-1-5-11</c> among them.
    /// </summary>
    public bool MayEnroll(IReadOnlyCollection<RpcSid> sids) => Decide(sids, entry => entry.IsEnroll);

    /// <summary>Whether a computer may do it for an account without asking.</summary>
    public bool MayAutoEnroll(IReadOnlyCollection<RpcSid> sids) => Decide(sids, entry => entry.IsAutoEnroll);

    /// <summary>
    /// Reads an ACE from after its header; no entry for one that is not about enrolment. False if it is malformed.
    /// </summary>
    private static bool TryReadAce(byte type, byte flags, ReadOnlySpan<byte> body, out EnrollmentAce? entry)
    {
        entry = null;
        if (type is not (0 or 1 or 5 or 6))
        {
            // Conditions and audits.
            return true;
        }

        if (body.Length < 4)
        {
            return false;
        }

        var mask = BinaryPrimitives.ReadUInt32LittleEndian(body);
        body = body[4..];
        Guid? right = null;
        if (type >= 5)
        {
            if (body.Length < 4)
            {
                return false;
            }

            var present = BinaryPrimitives.ReadUInt32LittleEndian(body);
            var length = 4 + (((present & 1) + ((present >> 1) & 1)) * 16);
            if (body.Length < length)
            {
                return false;
            }

            right = (present & 1) != 0 ? new Guid(body[4..20]) : null;
            body = body[(int)length..];
        }

        // An ACE can have more after its SID.
        if (body.Length < 8 || body.Length < 8 + (body[1] * 4))
        {
            return false;
        }

        if ((flags & InheritOnly) != 0 || (mask & ExtendedRight) == 0)
        {
            return true;
        }

        var parts = new uint[body[1]];
        for (var i = 0; i < parts.Length; i++)
        {
            parts[i] = BinaryPrimitives.ReadUInt32LittleEndian(body[(8 + (i * 4))..]);
        }

        var sid = new RpcSid
        {
            Revision = body[0],
            SubAuthorityCount = body[1],
            IdentifierAuthority = body[2..8].ToArray(),
            SubAuthority = parts,
        };
        var (isEnroll, isAutoEnroll) = (right is null || right == Enroll, right is null || right == AutoEnroll);
        entry = isEnroll || isAutoEnroll ? new(sid, type is 0 or 5, isEnroll, isAutoEnroll) : null;
        return true;
    }

    private bool Decide(IReadOnlyCollection<RpcSid> sids, Func<EnrollmentAce, bool> isAbout)
    {
        ArgumentNullException.ThrowIfNull(sids);
        return Entries is null
            || (Entries.FirstOrDefault(entry => isAbout(entry) && sids.Contains(entry.Sid))?.IsAllowed ?? false);
    }
}
