using System.Buffers.Binary;
using System.Globalization;
using System.Text;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Core;

using Xunit;

namespace Devolutions.IronGpo.Tests;

/// <summary>The attributes of policies in the directory, and which policies apply.</summary>
public class PolicyTests
{
    private const string Domain = "DC=example,DC=com";
    private const string Registry = "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{D02B1F72-3407-48AE-BA88-E8213C6761F1}]";
    private const string Security = "[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]";

    private static readonly Guid Apply = new("EDACFD8F-FFB3-11D1-B41D-00A0C968F939");
    private static readonly Entry Read = new(0, 0, 0x20094, null, 11);
    private static readonly Entry Grant = new(5, 0, 0x100, Apply, 11);

    private static string Name(int id) => $"CN={{00000000-0000-0000-0000-0000000000{id:X2}}},CN=Policies,CN=System,{Domain}";

    [Fact]
    public void Links()
    {
        var text = $"[LDAP://{Name(1)};0][ldap://{Name(2)};3][LDAP://{Name(3)};258]";
        var links = GpoLinks.Parse(text);
        Assert.Equal(text.Replace("ldap", "LDAP"), links.ToAttribute());

        // The last one of the attribute has the order 1.
        Assert.Equal(
            [(1, Name(3)), (2, Name(2)), (3, Name(1))],
            links.ByOrder().Select(item => (item.Order, item.Link.Gpo)));
        Assert.True(links.Links[1].IsDisabled && links.Links[2].IsEnforced);
        Assert.Equal(new Guid("00000000-0000-0000-0000-000000000001"), links.Links[0].GpoId);

        var link = links.Find(Name(3).ToLowerInvariant().Replace(",", ", "))!;
        Assert.Equal(257u, (link with { IsEnforced = false, IsDisabled = true }).Options);
        links.Insert(1, new GpoLink(Name(4)));
        links.Insert(99, new GpoLink(Name(5)));
        links.Insert(2, new GpoLink(Name(6)));
        Assert.Equal(((int[])[4, 6, 3, 2, 1, 5]).Select(Name), links.ByOrder().Select(item => item.Link.Gpo));
        Assert.Equal((1, 0), (links.Remove(Name(2)), links.Remove(Name(2))));

        Assert.Empty(GpoLinks.Parse("").Links);
        Assert.Empty(GpoLinks.Parse(" ").Links);
        foreach (var broken in (string[])
        [
            "x", "[LDAP://CN=a;0", "[LDAP://CN=a]", "[LDAP://CN=a;x]", "[LDAP://CN=a;-1]", "[CN=a;0]", "[LDAP://;0]",
            "[LDAP://CN=a;0]x", "[LDAP://CN=a;0;0]", "[[LDAP://CN=a;0]",
        ])
        {
            Assert.Throws<WireFormatException>(() => GpoLinks.Parse(broken));
        }

        var forged = new GpoLinks { Links = [new GpoLink("CN=a;0][LDAP://CN=b")] };
        Assert.Throws<ArgumentException>(forged.ToAttribute);
    }

    [Fact]
    public void Extensions()
    {
        var list = GpoExtensions.Parse(Registry + Security);
        Assert.Equal(Registry + Security, list.ToString());
        Assert.True(list.Contains(ExtensionIds.Registry) && !list.Contains(ExtensionIds.Scripts));
        list.Add(ExtensionIds.Scripts, ExtensionIds.ScriptsMachineTool);
        list.Add(ExtensionIds.Scripts, ExtensionIds.ScriptsMachineTool);
        list.Add(ExtensionIds.Registry, ExtensionIds.SecurityTool);
        Assert.Equal(
            "[{35378EAC-683F-11D2-A89A-00C04FBBCFA2}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}"
            + "{D02B1F72-3407-48AE-BA88-E8213C6761F1}]"
            + "[{42B5FAAE-6536-11D2-AE5A-0000F87571E3}{40B6664F-4972-11D1-A7CA-0000F87571E3}]" + Security,
            list.ToString());
        Assert.True(list.Remove(ExtensionIds.Registry) && !list.Remove(ExtensionIds.Registry));

        // A computer stops where the order ends: what comes later has no effect.
        list = GpoExtensions.Parse(Security + Registry);
        Assert.Single(list.Seen);
        Assert.False(list.Contains(ExtensionIds.Registry));
        Assert.Empty(GpoExtensions.Parse(" ").List);
        foreach (var text in (string[])
            ["[]", Registry[..^1], "[{x}]", "x", "[{35378EAC-683F-11D2-A89A-00C04FBBCFAé}]", "[{+5378EAC-683F-11D2-A89A-00C04FBBCFA2}]"])
        {
            Assert.Throws<WireFormatException>(() => GpoExtensions.Parse(text));
        }
    }

    [Fact]
    public void Container()
    {
        const string Filter = "[example.com;{00000000-0000-0000-0000-0000000000AA};0]";
        var gpo = GroupPolicyContainer.FromAttributes(Name(1),
        [
            ("displayname", "Café"u8.ToArray()),
            ("versionNumber", "-65535"u8.ToArray()),
            ("gPCFunctionalityVersion", "2"u8.ToArray()),
            ("flags", "6"u8.ToArray()),
            ("gPCMachineExtensionNames", Encoding.UTF8.GetBytes(Registry)),
            ("gPCWQLFilter", Encoding.UTF8.GetBytes(Filter)),
            ("gPCFileSysPath", @"\\example.com\sysvol\example.com\Policies\{1}"u8.ToArray()),
            ("new", [0xFF]),
        ]);
        Assert.Equal(new Guid("00000000-0000-0000-0000-000000000001"), gpo.Id);
        Assert.Equal("Café", gpo.DisplayName);
        Assert.Equal(new GpoVersion(1, 0xFFFF), gpo.Version);
        Assert.True(gpo.IsDisabled(PolicySides.Machine) && !gpo.IsDisabled(PolicySides.User));
        gpo.SetDisabled(PolicySides.Machine, false);
        gpo.SetDisabled(PolicySides.User, true);
        Assert.Equal((GpoFlags)5, gpo.Flags);
        Assert.Equal(Filter, gpo.WmiFilter!.ToString());
        Assert.Equal(("new", 0xFF), (gpo.Other[0].Name, gpo.Other[0].Value[0]));
        foreach (var (name, value) in ((string, byte[])[])
        [
            ("versionNumber", [(byte)'x']), ("flags", []), ("displayName", [0xFF]),
            ("gPCFileSysPath", @"\\a\b\..\c"u8.ToArray()), ("gPCWQLFilter", "[a;b]"u8.ToArray()),
            ("gPCUserExtensionNames", "[x]"u8.ToArray()),
        ])
        {
            Assert.Throws<WireFormatException>(() => GroupPolicyContainer.FromAttributes("", [(name, value)]));
        }
    }

    [Fact]
    public void Access()
    {
        var me = Sids(11, 500);
        foreach (var (access, entries) in ((PolicyAccess, Entry[])[])
        [
            (PolicyAccess.Granted, [Grant]),
            (PolicyAccess.NotGranted, []),
            // Another account, another right, only for what is below, all extended rights, everything.
            (PolicyAccess.NotGranted, [Grant with { Sid = 12 }]),
            (PolicyAccess.NotGranted, [Grant with { Type = Guid.Empty }]),
            (PolicyAccess.NotGranted, [Grant with { Mask = 0x10 }]),
            (PolicyAccess.NotGranted, [Grant with { Flags = 0x0A }]),
            (PolicyAccess.Granted, [new(0, 0, 0x100, null, 11)]),
            (PolicyAccess.Granted, [new(0, 0, 0x1000_0000, null, 11)]),
            // The first one that is about it counts.
            (PolicyAccess.Denied, [new(6, 0, 0x100, Apply, 500), Grant]),
            (PolicyAccess.Granted, [Grant, new(6, 0, 0x100, Apply, 500)]),
            // Conditions, and entries that are not known.
            (PolicyAccess.NotEvaluated, [new(9, 0, 0x100, null, 11)]),
            (PolicyAccess.Granted, [new(9, 0, 0x100, null, 11), Grant]),
            (PolicyAccess.NotEvaluated, [new(0x0A, 0, 0x100, null, 11), Grant]),
            (PolicyAccess.NotEvaluated, [new(9, 0, 0x100, null, 11), new(1, 0, 0x100, null, 11)]),
            (PolicyAccess.NotGranted, [new(0x0A, 0, 0x100, null, 11)]),
            (PolicyAccess.NotEvaluated, [new(0x55, 0, 0x100, null, 12), Grant]),
            (PolicyAccess.NotGranted, [new(2, 0, 0x100, null, 11)]),
        ])
        {
            Assert.Equal(access, PolicyAccessCheck.Check(Descriptor(entries), me, PolicyRight.Apply));
        }

        Assert.Equal(PolicyAccess.Granted, PolicyAccessCheck.Check(Descriptor(Read), me, PolicyRight.Read));

        // One property is not the policy.
        var property = Descriptor(new Entry(5, 0, 0x10, Guid.Empty, 11));
        Assert.Equal(PolicyAccess.NotGranted, PolicyAccessCheck.Check(property, me, PolicyRight.Read));

        // No list at all is for everybody.
        var open = Descriptor();
        open[2] = 0;
        Assert.Equal(PolicyAccess.Granted, PolicyAccessCheck.Check(open, me, PolicyRight.Apply));

        // Cut anywhere, or with sizes that lie, it is never granted.
        var whole = Descriptor(Read, Grant);
        for (var end = 0; end < whole.Length; end++)
        {
            Assert.Equal(PolicyAccess.NotEvaluated, PolicyAccessCheck.Check(whole.AsSpan(0, end), me, PolicyRight.Apply));
        }

        foreach (var (offset, value) in ((int, byte)[])
            [(16, 0xFF), (19, 0xFF), (22, 0xFF), (22, 7), (30, 0), (30, 0xFF), (0, 2), (3, 0)])
        {
            var forged = whole.ToArray();
            forged[offset] = value;
            Assert.Equal(PolicyAccess.NotEvaluated, PolicyAccessCheck.Check(forged, me, PolicyRight.Apply));
        }

        var shorter = Descriptor(Read);
        shorter[24] = 2;
        Assert.Equal(PolicyAccess.NotEvaluated, PolicyAccessCheck.Check(shorter, me, PolicyRight.Apply));
        foreach (var text in (string[])
        [
            "S-1", "S-1-5-x", "S-2-5-1", "S-1-5-4294967296", "S-1-281474976710656", "S-1-5-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1-1",
        ])
        {
            Assert.Throws<WireFormatException>(() => Sid.Parse(text));
        }
    }

    [Fact]
    public void ScopesOfATarget()
    {
        Assert.Equal(
            [
                (ScopeKind.OrganizationalUnit, @"OU=x\,DC=y,ou=z,DC=example,DC=com"),
                (ScopeKind.OrganizationalUnit, "ou=z,DC=example,DC=com"),
                (ScopeKind.Domain, Domain),
            ],
            AppliedPolicies.ScopesOf(@"CN=a\, b,CN=Users,OU=x\,DC=y, ou=z,DC=example,DC=com"));
        Assert.Empty(AppliedPolicies.ScopesOf("CN=a"));
    }

    [Fact]
    public void OrderOfPolicies()
    {
        PolicyScope[] scopes =
        [
            Scope(ScopeKind.OrganizationalUnit, 0, (1, 0), (2, 0), (3, 2)),
            // It blocks what comes from above.
            Scope(ScopeKind.OrganizationalUnit, 1, (4, 0), (5, 1)),
            Scope(ScopeKind.Domain, 0, (6, 0), (7, 2), (8, 2), (1, 3)),
            Scope(ScopeKind.Site, 0, (9, 2), (4, 0)),
        ];
        var result = AppliedPolicies.Find(scopes, Enumerable.Range(1, 9).Select(Policy), Target(PolicySides.Machine));

        // Enforced ones first, from the farthest container; then the nearest container. In one, the last link is the strongest.
        Assert.Equal(
            [(9, 3, 2), (8, 2, 2), (7, 2, 3), (3, 0, 1), (2, 0, 2), (1, 0, 3), (4, 1, 2)],
            result.Policies.Select(policy => (Number(policy.GpoName), Array.IndexOf(scopes, policy.Scope), policy.Order)));
        Assert.All(result.Policies, policy => Assert.True(policy.Outcome.Applies));
        Assert.Equal(
            [(5, null), (1, null), (6, scopes[1]), (4, scopes[1])],
            result.Ignored.Select(link => (Number(link.GpoName), link.BlockedBy)));
    }

    [Fact]
    public void Outcomes()
    {
        static PolicyOutcome Check(Action<GroupPolicyContainer> change, PolicySides side, GpoVersion? sysvol)
        {
            var gpo = Policy(1) with { SysvolVersion = sysvol };
            change(gpo.Container);
            var target = Target(side) with { ComputerSids = side == PolicySides.User ? Sids(515) : null };
            return Assert.Single(AppliedPolicies.Find([Scope(ScopeKind.Domain, 0, (1, 0))], [gpo], target).Policies).Outcome;
        }

        static PolicyOutcome Machine(Action<GroupPolicyContainer> change) =>
            Check(change, PolicySides.Machine, new GpoVersion(1, 1));

        static PolicyOutcome Secure(params Entry[] entries) =>
            Machine(container => container.SecurityDescriptor = Descriptor(entries));

        Assert.True(Machine(_ => { }).Applies);
        Assert.Equal(PolicyDenial.FunctionalityVersion, Machine(gpo => gpo.FunctionalityVersion = null).Denial);
        Assert.Equal(PolicyDenial.SideDisabled, Machine(gpo => gpo.Flags = GpoFlags.MachineDisabled).Denial);
        Assert.True(Machine(gpo => gpo.Flags = GpoFlags.UserDisabled).Applies);
        Assert.Equal(PolicyDenial.NotReadable, Secure(Grant).Denial);
        Assert.Equal(PolicyDenial.NotGranted, Secure(Read).Denial);
        Assert.Equal(PolicyDenial.Denied, Secure(new Entry(1, 0, 0x100, null, 500), Read, Grant).Denial);
        Assert.Equal(PolicyDenial.NotFound, Machine(gpo => gpo.DistinguishedName = "CN=x").Denial);

        // The computer of the user cannot read it.
        Assert.Equal(PolicyDenial.NotReadable, Check(_ => { }, PolicySides.User, new GpoVersion(1, 1)).Denial);
        var everybody = Descriptor(Read, Grant, Read with { Sid = 515 });
        Assert.True(Check(gpo => gpo.SecurityDescriptor = everybody, PolicySides.User, new GpoVersion(1, 1)).Applies);

        // One place is enough to apply it, and one that is not known is not taken for 0.
        static PolicyOutcome Old(GpoVersion? sysvol) =>
            Check(gpo => gpo.Version = new GpoVersion(0, 5), PolicySides.Machine, sysvol);

        Assert.Equal(PolicyDenial.Empty, Old(new GpoVersion(0, 5)).Denial);
        Assert.True(Old(new GpoVersion(1, 5)).Applies);
        Assert.Equal(new PolicyOutcome(null, PolicyConditions.SysvolVersion), Old(null));

        var filtered = Machine(gpo =>
        {
            gpo.WmiFilter = new WmiFilterLink("example.com", Guid.Empty, 0);
            gpo.SecurityDescriptor = null;
        });
        Assert.Equal(new PolicyOutcome(null, PolicyConditions.Security | PolicyConditions.WmiFilter), filtered);
        Assert.False(filtered.Applies);
    }

    /// <summary>A long list of links is not slow, and the same policy twice is there twice.</summary>
    [Fact]
    public void ManyLinks()
    {
        var links = Enumerable.Range(0, 20_000).Select(index => (index % 200, 0u)).ToArray();
        var policies = Enumerable.Range(0, 200).Select(Policy);
        var result = AppliedPolicies.Find([Scope(ScopeKind.Domain, 0, links)], policies, Target(PolicySides.Machine));
        Assert.Equal(20_000, result.Policies.Count);
    }

    private static byte[] Descriptor(params Entry[] entries)
    {
        var list = new WireWriter();
        foreach (var entry in entries)
        {
            var start = list.Length;
            list.WriteByte(entry.Kind);
            list.WriteByte(entry.Flags);
            list.WriteUInt16LittleEndian(0);
            list.WriteUInt32LittleEndian(entry.Mask);
            if (entry.Type is { } type)
            {
                list.WriteUInt32LittleEndian(1);
                list.WriteGuid(type);
            }

            list.WriteBytes([1, 1, 0, 0, 0, 0, 0, 5]);
            list.WriteUInt32LittleEndian(entry.Sid);
            BinaryPrimitives.WriteUInt16LittleEndian(list.Patch(start + 2, 2), (ushort)(list.Length - start));
        }

        var writer = new WireWriter();
        writer.WriteBytes([1, 0, 4, 0x80]);
        writer.WriteZeros(12);
        writer.WriteUInt32LittleEndian(20);
        writer.WriteUInt16LittleEndian(4);
        writer.WriteUInt16LittleEndian((ushort)(list.Length + 8));
        writer.WriteUInt16LittleEndian((ushort)entries.Length);
        writer.WriteUInt16LittleEndian(0);
        writer.WriteBytes(list.WrittenSpan);
        return writer.ToArray();
    }

    private static HashSet<Sid> Sids(params int[] last) => [.. last.Select(number => Sid.Parse($"S-1-5-{number}"))];

    private static GroupPolicy Policy(int id) => new(
        new GroupPolicyContainer(Name(id))
        {
            Version = new GpoVersion(1, 1),
            FunctionalityVersion = 2,
            SecurityDescriptor = Descriptor(Read, Grant),
        },
        new GpoVersion(1, 1));

    private static PolicyScope Scope(ScopeKind kind, uint options, params (int Id, uint Options)[] links) =>
        new(kind, "", new GpoLinks { Links = [.. links.Select(link => new GpoLink(Name(link.Id), link.Options))] }, options);

    private static PolicyTarget Target(PolicySides side) => new(side, Sids(11, 500));

    private static int Number(string name) => int.Parse(name.AsSpan(38, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    /// <param name="Sid">The last part of <c>S-1-5-n</c>.</param>
    private sealed record Entry(byte Kind, byte Flags, uint Mask, Guid? Type, uint Sid);
}
