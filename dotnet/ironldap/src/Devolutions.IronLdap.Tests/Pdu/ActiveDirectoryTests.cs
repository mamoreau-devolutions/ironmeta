using System.Buffers.Binary;
using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

public class ActiveDirectoryTests
{
    private static byte[] Hex(string text) => Convert.FromHexString(text);

    private static byte[] Sid(string text) => ActiveDirectory.SidFromString(text)!;

    private static byte[] UInt16(int value)
    {
        var bytes = new byte[2];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, (ushort)value);
        return bytes;
    }

    private static byte[] UInt32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
        return bytes;
    }

    private static byte[] Ace(
        byte kind,
        byte flags,
        uint mask,
        string trustee,
        byte[]? type = null,
        byte[]? inherited = null)
    {
        byte[] body = UInt32(mask);
        if (kind is >= 5 and <= 8)
        {
            body =
            [
                .. body,
                .. UInt32((type is null ? 0u : 1u) | (inherited is null ? 0u : 2u)),
                .. type ?? [],
                .. inherited ?? [],
            ];
        }

        body = [.. body, .. Sid(trustee)];
        return [kind, flags, .. UInt16(4 + body.Length), .. body];
    }

    private static byte[] Acl(params byte[][] aces)
    {
        var body = aces.SelectMany(a => a).ToArray();
        return [4, 0, .. UInt16(8 + body.Length), .. UInt16(aces.Length), 0, 0, .. body];
    }

    private static byte[] Descriptor(int control, string owner, string group, byte[]? sacl = null, byte[]? dacl = null)
    {
        List<byte> header = [1, 0, .. UInt16(control)];
        List<byte> parts = [];
        foreach (var part in new[] { Sid(owner), Sid(group), sacl, dacl })
        {
            header.AddRange(UInt32(part is null ? 0 : (uint)(20 + parts.Count)));
            parts.AddRange(part ?? []);
        }

        return [.. header, .. parts];
    }

    /// <summary>The example of MS-ADTS 3.1.1.3.1.5.1.</summary>
    [Fact]
    public void UnicodePwd()
    {
        var value = ActiveDirectory.EncodeUnicodePwd("new");
        Assert.Equal([0x22, 0, 0x6e, 0, 0x65, 0, 0x77, 0, 0x22, 0], value);
        Assert.Equal("new", ActiveDirectory.DecodeUnicodePwd(value));
        const string Accents = "pässwörd😀";
        Assert.Equal(Accents, ActiveDirectory.DecodeUnicodePwd(ActiveDirectory.EncodeUnicodePwd(Accents)));
        Assert.Null(ActiveDirectory.DecodeUnicodePwd("n\0e\0w\0"u8));
        Assert.Null(ActiveDirectory.DecodeUnicodePwd("\"\0"u8));
        Assert.Null(ActiveDirectory.DecodeUnicodePwd(value.AsSpan(1)));
        var change = ModifyRequest.ChangePassword("CN=a", "old", "new");
        Assert.Equal([ModifyOperation.Delete, ModifyOperation.Add], change.Changes.Select(c => c.Operation));
        Assert.Equal(value, change.Changes[1].Modification.FirstValue);
    }

    /// <summary>The example of MS-ADTS 3.1.1.3.4.1.5.</summary>
    [Fact]
    public void ExtendedDnStrings()
    {
        var guid = Hex("b3d4bfbd3c45ee4298e27b4a698a61b8");
        var sid = Hex("01050000000000051500000061eb5b8c50ef705befda808bf4010000");
        const string Dn = "CN=Administrator,CN=Users,DC=Fabrikam,DC=com";
        Assert.Equal("bdbfd4b3-453c-42ee-98e2-7b4a698a61b8", ActiveDirectory.GuidString(guid));
        Assert.Equal("S-1-5-21-2354834273-1534127952-2340477679-500", ActiveDirectory.SidString(sid));
        Assert.Equal(
            "<GUID=b3d4bfbd3c45ee4298e27b4a698a61b8>;"
            + $"<SID=01050000000000051500000061eb5b8c50ef705befda808bf4010000>;{Dn}",
            ActiveDirectory.FormatExtendedDn(ExtendedDnFormat.Hex, guid, sid, Dn));
        Assert.Equal(
            $"<GUID=bdbfd4b3-453c-42ee-98e2-7b4a698a61b8>;{Dn}",
            ActiveDirectory.FormatExtendedDn(ExtendedDnFormat.String, guid, null, Dn));
        Assert.Null(ActiveDirectory.GuidString(guid.AsSpan(1)));
        Assert.Null(ActiveDirectory.SidString(sid.AsSpan(0, sid.Length - 1)));
    }

    [Theory]
    [InlineData("S-1-5-21-1004336348-1177238915-682003330-512")]
    [InlineData("S-1-5-32-544")]
    [InlineData("S-1-0x123456789ABC-1")]
    public void SidsRoundTrip(string text) => Assert.Equal(text, ActiveDirectory.SidString(Sid(text)));

    [Theory]
    [InlineData("")]
    [InlineData("S-1")]
    [InlineData("S-1-5")]
    [InlineData("S-1-5-x")]
    [InlineData("S-1-5-32\0")]
    [InlineData("S-1-5\0-32")]
    [InlineData("X-1-5-32")]
    [InlineData("S-1-0x1000000000000-1")]
    public void NotASid(string text) => Assert.Null(ActiveDirectory.SidFromString(text));

    [Fact]
    public void DescriptorWithOwner()
    {
        var alone = ActiveDirectory.SecurityDescriptorWithOwner(null, Sid("S-1-5-32-544"));
        Assert.Equal("O:BA", Sddl.SecurityDescriptor(alone));

        // An owner, a group and an empty DACL: the owner changes, the rest stays.
        var descriptor = Descriptor(0x8004, "S-1-5-32-544", "S-1-5-18", null, Acl());
        var users = Sid("S-1-5-32-545");
        var changed = ActiveDirectory.SecurityDescriptorWithOwner(descriptor, users);
        Assert.Equal("O:BUG:SYD:", Sddl.SecurityDescriptor(changed));
        Assert.Null(ActiveDirectory.SecurityDescriptorWithOwner(descriptor[..10], users));
    }

    [Fact]
    public void DescriptorParts()
    {
        var descriptor = Descriptor(0x8014, "S-1-5-32-544", "S-1-5-18", Acl(), Acl());
        Assert.Equal(descriptor, ActiveDirectory.FilterSecurityDescriptor(descriptor, SecurityInformation.None));
        Assert.Equal(
            Hex("0100008014000000" + new string('0', 24) + "01020000000000052000000020020000"),
            ActiveDirectory.FilterSecurityDescriptor(descriptor, SecurityInformation.Owner));
        Assert.Equal(
            Hex("01000480" + new string('0', 24) + "140000000400080000000000"),
            ActiveDirectory.FilterSecurityDescriptor(descriptor, SecurityInformation.Dacl));
        Assert.Null(ActiveDirectory.FilterSecurityDescriptor(
            descriptor.AsSpan(0, 30),
            SecurityInformation.Owner | SecurityInformation.Group));
    }

    /// <summary>An ACL shorter than its header is refused: kept, it would leave an offset past the end of the result.
    /// </summary>
    [Fact]
    public void RefusesAnAclShorterThanItsHeader()
    {
        byte[] descriptor = [1, 0, 0x04, 0x80, .. new byte[12], 20, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];
        Assert.Null(ActiveDirectory.SecurityDescriptorWithOwner(descriptor, Sid("S-1-5-32-544")));
        Assert.Null(ActiveDirectory.FilterSecurityDescriptor(descriptor, SecurityInformation.Dacl));
        descriptor[22] = 8;
        var filtered = ActiveDirectory.FilterSecurityDescriptor(descriptor, SecurityInformation.Dacl);
        Assert.Equal(filtered, ActiveDirectory.FilterSecurityDescriptor(filtered, SecurityInformation.Dacl));

        // A NULL DACL (present, offset 0) stays one when the DACL is asked for, and goes when it is not.
        byte[] nullDacl = [1, 0, 0x04, 0x80, .. new byte[16]];
        Assert.Equal(0x04, ActiveDirectory.FilterSecurityDescriptor(nullDacl, SecurityInformation.Dacl)![2]);
        Assert.Equal(0, ActiveDirectory.FilterSecurityDescriptor(nullDacl, SecurityInformation.Owner)![2]);
    }

    [Fact]
    public void SddlSids()
    {
        Assert.Equal("BA", Sddl.Sid(Sid("S-1-5-32-544")));
        Assert.Equal("WD", Sddl.Sid(Sid("S-1-1-0")));
        const string Domain = "S-1-5-21-1004336348-1177238915-682003330-512";
        Assert.Equal(Domain, Sddl.Sid(Sid(Domain)));
        Assert.Null(Sddl.Sid([1, 2]));
    }

    [Fact]
    public void SddlDescriptors()
    {
        // The "user-Force-Change-Password" extended right and the "user" class, as AD stores GUIDs.
        var changePassword = Hex("7000ad00a59ad01185f800c04fb96a4a");
        var user = Hex("14cc28bf37d9d011a28500aa003049e2");
        const string Admins = "S-1-5-21-1-2-3-512";
        var dacl = Acl(
            Ace(0x00, 0x00, 0x000f_01ff, "S-1-5-18"),
            Ace(0x01, 0x00, 0x0000_0100, "S-1-1-0"),
            Ace(0x05, 0x12, 0x0000_0100, Admins, changePassword, user),
            Ace(0x05, 0x02, 0x0000_0010, "S-1-5-11", null, user),
            Ace(0x00, 0x00, 0x0010_0000, "S-1-5-32-545"));
        var sacl = Acl(Ace(0x02, 0x42, 0x000d_0127, "S-1-1-0"));
        Assert.Equal(
            $"O:{Admins}G:{Admins}D:AI(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(D;;CR;;;WD)"
            + "(OA;CIID;CR;00ad0070-9aa5-11d0-85f8-00c04fb96a4a;bf28cc14-d937-11d0-a285-00aa003049e2;"
            + $"{Admins})(OA;CI;RP;;bf28cc14-d937-11d0-a285-00aa003049e2;AU)(A;;0x100000;;;BU)"
            + "S:AI(AU;CISA;CCDCLCWPCRSDWDWO;;;WD)",
            Sddl.SecurityDescriptor(Descriptor(0x8c14, Admins, Admins, sacl, dacl)));

        // A protected DACL with no ACE; a NULL DACL; the owner and group alone; a mandatory label.
        const string Owner = "S-1-5-32-544";
        const string Group = "S-1-5-18";
        Assert.Equal("O:BAG:SYD:P", Sddl.SecurityDescriptor(Descriptor(0x9004, Owner, Group, null, Acl())));
        Assert.Equal("O:BAG:SYD:NO_ACCESS_CONTROL", Sddl.SecurityDescriptor(Descriptor(0x8004, Owner, Group)));
        Assert.Equal("O:BAG:SY", Sddl.SecurityDescriptor(Descriptor(0x8000, Owner, Group)));
        var label = Acl(Ace(0x11, 0x00, 0x1, "S-1-16-12288"));
        Assert.Equal("O:BAG:SYS:(ML;;NW;;;HI)", Sddl.SecurityDescriptor(Descriptor(0x8010, Owner, Group, label)));

        // Malformed: absolute, truncated, an unknown ACE type.
        Assert.Null(Sddl.SecurityDescriptor(Descriptor(0x0004, Owner, Group)));
        var one = Descriptor(0x8004, Owner, Group, null, Acl(Ace(0x00, 0, 1, "S-1-1-0")));
        for (var length = 0; length < one.Length; length++)
        {
            Assert.Null(Sddl.SecurityDescriptor(one.AsSpan(0, length)));
        }

        Assert.Null(Sddl.SecurityDescriptor(
            Descriptor(0x8004, Owner, Group, null, Acl(Ace(0x09, 0, 1, "S-1-1-0")))));
    }
}
