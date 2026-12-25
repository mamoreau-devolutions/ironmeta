using System.Buffers.Binary;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Core;

using Xunit;

namespace Devolutions.IronGpo.Tests;

/// <summary>The access lists that are written.</summary>
public class DescriptorTests
{
    private const string Admins = "S-1-5-21-1-2-3-512";
    private const string EnterpriseAdmins = "S-1-5-21-1-2-3-519";
    private const string Group = "S-1-5-21-1-2-3-1200";
    private const string Users = "S-1-5-11";

    /// <summary>What a new policy gets, with an entry that denies and one from above.</summary>
    private static readonly Item[] s_policy =
    [
        new(6, 2, 0x100, Group),
        new(0, 2, 0x000F_00FF, Admins),
        new(5, 2, 0x100, Users),
        new(0, 2, 0x0002_0094, Users),
        new(0, 0x0A, 0x000F_00FF, "S-1-3-0"),
        new(0, 0x12, 0x0002_0094, Group),
        new(0, 2, 0x0002_0094, "S-1-5-32-554"),
        new(0, 0x0A, 0x000F_00FF, EnterpriseAdmins),
    ];

    [Fact]
    public void OtherPermissions()
    {
        // The entry that denies goes, and the inherited one stays, after the new ones.
        Assert.Equal(
            Descriptor([new(0, 2, 0x0002_00B7, Group), new(5, 2, 0x100, Group), .. s_policy[1..]]),
            Set(Group, PermissionLevel.Edit, true));

        // Entries that deny come first.
        var permissions = PolicyPermissions.Parse(Set(Users, PermissionLevel.Read, false));
        Assert.False(permissions.Entries[0].IsAllow);
        Assert.Equal(Users, permissions.Entries[1].Sid.ToString());
        permissions = PolicyPermissions.Parse(Set(Users, PermissionLevel.None, false));
        Assert.DoesNotContain(permissions.Accounts, account => account.Sid.ToString() == Users);
        Assert.Equal(Descriptor(s_policy), Set("S-1-5-9", PermissionLevel.None, false));
    }

    [Fact]
    public void PermissionsOfFiles()
    {
        const uint Full = 0x001F_01FF;
        const uint Read = 0x0012_00A9;
        Assert.Equal(
            [
                (Admins, Full, false, false), (Users, Read, false, false), ("S-1-3-0", Full, false, true),
                (Group, Read, false, false), (EnterpriseAdmins, Full, false, true),
            ],
            List(SysvolItem.Root));
        Assert.Equal(
            [
                (Admins, Full, true, false), (Users, Read, true, false), (Group, Read, true, false),
                (EnterpriseAdmins, Full, true, false),
            ],
            List(SysvolItem.File));
        Assert.Equal(5, List(SysvolItem.Folder).Count());
        Assert.True(SysvolPermissions.AreInStep(
            Descriptor(s_policy), SysvolPermissions.Create(Descriptor(s_policy), SysvolItem.Root)));
        Assert.False(SysvolPermissions.AreInStep(
            Descriptor(s_policy[1..]), SysvolPermissions.Create(Descriptor(s_policy[2..]), SysvolItem.Root)));
        var open = Descriptor([]);
        open[2] = 0;
        Assert.Throws<WireFormatException>(() => SysvolPermissions.Create(open, SysvolItem.Root));

        static IEnumerable<(string, uint, bool, bool)> List(SysvolItem item) =>
            PolicyPermissions.Parse(SysvolPermissions.Create(Descriptor(s_policy), item)).Entries
                .Select(entry => (entry.Sid.ToString(), entry.Mask, entry.IsInherited, entry.IsInheritOnly));
    }

    /// <summary>The directory keeps the entries, and puts them in its own order.</summary>
    [Fact]
    public void TheOrderOfEntries()
    {
        Item[] wanted =
        [
            new(1, 2, 0x20, Group), new(0, 2, 0x0002_0094, Group), new(5, 2, 0x100, Group),
            new(0, 2, 0x000F_00FF, Admins), new(5, 2, 0x100, Users), new(0, 2, 0x0002_0094, Users),
        ];
        var stored = Of(0, 2, 4, 3, 1, 5);
        Assert.True(IsSame(Of(0, 1, 2, 3, 4, 5)));

        // Which of them denies first is not the same.
        Assert.False(IsSame(Of(1, 0, 2, 3, 4, 5)));
        Assert.False(IsSame(Of(0, 1, 2, 3, 4)));

        // The same permission again.
        var plan = PolicyPlan.SetPermission(
            "CN=x", "x", [("nTSecurityDescriptor", Of(2, 4, 3, 1, 5))], Sid.Parse(Group), PermissionLevel.Read, true);
        Assert.Empty(plan.Steps);

        byte[] Of(params int[] order) => Descriptor([.. order.Select(index => wanted[index])]);

        bool IsSame(byte[] other) => PolicyPermissions.Parse(other).IsSameAs(PolicyPermissions.Parse(stored));
    }

    private static byte[] Set(string account, PermissionLevel level, bool applies)
    {
        var plan = PolicyPlan.SetPermission(
            "CN=x", "x", [("nTSecurityDescriptor", Descriptor(s_policy))], Sid.Parse(account), level, applies);
        return plan.Steps.Count == 0 ? Descriptor(s_policy) : Assert.IsType<PolicyStep.SetSecurity>(plan.Steps[0]).To;
    }

    internal static byte[] Descriptor(Item[] items, byte control = 0x90, string account = "S-1-5-32-544")
    {
        var owner = Sid.Parse(account).ToBytes();
        byte[] list = [.. items.SelectMany(item => item.ToBytes())];
        return
        [
            1, 0, 4, control, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, .. Number(20 + (uint)owner.Length), .. owner,
            4, 0, .. Number((uint)list.Length + 8)[..2], .. Number((uint)items.Length)[..2], 0, 0, .. list,
        ];
    }

    private static byte[] Number(uint number)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, number);
        return bytes;
    }

    /// <summary>An entry; those of the kinds 5 and 6 are for "Apply Group Policy".</summary>
    internal sealed record Item(byte Kind, byte Flags, uint Mask, string Account)
    {
        public byte[] ToBytes()
        {
            byte[] type = Kind >= 5
                ? [1, 0, 0, 0, .. new Guid("EDACFD8F-FFB3-11D1-B41D-00A0C968F939").ToByteArray()]
                : [];
            byte[] contents = [.. Number(Mask), .. type, .. Sid.Parse(Account).ToBytes()];
            return [Kind, Flags, .. Number((uint)contents.Length + 4)[..2], .. contents];
        }
    }
}
