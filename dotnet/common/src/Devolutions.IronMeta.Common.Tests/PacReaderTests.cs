using System.Buffers.Binary;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>The reader alone: the native library checks the signature, the name and the time.</summary>
public sealed class PacReaderTests
{
    private static readonly string[] s_domainGroups = ["S-1-5-21-1-2-3-513", "S-1-5-21-1-2-3-1110"];

    /// <summary>MS-PAC 2.5 tells how the SIDs are made, and 2.2.1 that a group without its flag is not enabled.</summary>
    [Fact]
    public void ReadsTheAccountAndItsEnabledGroups()
    {
        var identity = Read(new TestPac());

        Assert.Equal("S-1-5-21-1-2-3-1105", identity.UserSid);
        Assert.Equal(
            [.. s_domainGroups, "S-1-5-21-7-8-9-1200", "S-1-5-32-544", "S-1-5-21-4-5-6-1300"], identity.GroupSids);
        Assert.Equal(["S-1-5-21-1-2-3-1111", "S-1-5-21-7-8-9-1201"], identity.DisabledGroupSids);
        Assert.Equal(TicketNameKind.Account, identity.TicketName);
        Assert.Equal("alice", identity.AccountName);
        Assert.Equal("EXAMPLE", identity.DomainName);
        Assert.Equal("alice@example.com", identity.UserPrincipalName);
        Assert.False(identity.IsUserPrincipalNameConstructed);
        Assert.Equal("EXAMPLE.COM", identity.DnsDomainName);
        Assert.True(Read(new TestPac { IsUpnConstructed = true }).IsUserPrincipalNameConstructed);
    }

    [Theory]
    [InlineData("alice", TicketNameKind.Account)]
    [InlineData("ALICE", TicketNameKind.Account)]
    [InlineData("alice@example.com", TicketNameKind.Account)]
    [InlineData("alice@EXAMPLE", TicketNameKind.Account)]
    [InlineData("alice@example.net", TicketNameKind.Other)]
    [InlineData("Alice.Smith@example.net", TicketNameKind.UserPrincipalName)]
    [InlineData("alice.smith", TicketNameKind.Other)]
    [InlineData("alice.smith@example.com", TicketNameKind.Other)]
    [InlineData("administrator", TicketNameKind.Other)]

    // The dotless i is not a letter of ASCII.
    [InlineData("al\u0131ce", TicketNameKind.Other)]
    [InlineData("", TicketNameKind.Other)]
    public void ComparesTheNameOfTheTicketWithTheAccount(string name, TicketNameKind expected) =>
        Assert.Equal(expected, Read(new TestPac { ClientName = name, Upn = "alice.smith@example.net" }).TicketName);

    /// <summary>An account whose user principal name is the name of another one, or that of a service.</summary>
    [Theory]
    [InlineData("administrator", "administrator", TicketNameKind.Other)]
    [InlineData("administrator", "administrator@example.com", TicketNameKind.Other)]
    [InlineData("administrator@example.com", "administrator@example.com", TicketNameKind.UserPrincipalName)]
    [InlineData("HTTP/web.example.com", "HTTP/web.example.com@EXAMPLE.COM", TicketNameKind.UserPrincipalName)]
    [InlineData("HTTP/web", "HTTP/web.example.com@EXAMPLE.COM", TicketNameKind.Other)]
    [InlineData("HTTP/web.example.com", "HTTP/web.example.com@example.net", TicketNameKind.Other)]
    [InlineData("administrator", "", TicketNameKind.Other)]
    public void ComparesTheNameOfTheTicketWithTheUserPrincipalName(string name, string upn, TicketNameKind expected) =>
        Assert.Equal(expected, Read(new TestPac { ClientName = name, AccountName = "mallory", Upn = upn }).TicketName);

    /// <summary>The upper case of the long s is a letter of ASCII.</summary>
    [Theory]
    [InlineData("smith", "SMITH", true)]
    [InlineData("\u017fmith", "smith", false)]
    [InlineData("Andr\u00c9", "andr\u00e9", true)]
    [InlineData("andre", "andr\u00e9", false)]
    public void ComparesNamesWithoutCase(string name, string account, bool isSame) => Assert.Equal(
        isSame ? TicketNameKind.Account : TicketNameKind.Other,
        Read(new TestPac { ClientName = name, AccountName = account }).TicketName);

    [Fact]
    public void AGroupInTwoListsIsEnabledIfOneSaysSo()
    {
        var identity = Read(
            new TestPac { Groups = [(1110, 0), (1110, 7), (513, 0)], ExtraSids = [], ResourceGroups = [] });

        Assert.Equal(s_domainGroups, identity.GroupSids);
        Assert.Empty(identity.DisabledGroupSids);
    }

    /// <summary>MS-PAC 2.5: flag D is for the extra SIDs, and flag H for the resource groups.</summary>
    [Fact]
    public void ExtraSidsAndResourceGroupsNeedTheirFlags() =>
        Assert.Equal(s_domainGroups, Read(new TestPac { UserFlags = 0 }).GroupSids);

    [Fact]
    public void ReadsEmptyLists() =>
        Assert.Equal(s_domainGroups[..1], Read(new TestPac { Groups = [], ExtraSids = [], ResourceGroups = [] }).GroupSids);

    /// <summary>MS-PAC 2.5: if the identifier of the account is zero, the first extra SID is that of the account.</summary>
    [Fact]
    public void AnAccountOfAnotherAuthorityIsTheFirstExtraSid()
    {
        var identity = Read(new TestPac { UserId = 0, UpnSid = [21, 7, 8, 9, 1200] });

        Assert.Equal("S-1-5-21-7-8-9-1200", identity.UserSid);
        Assert.DoesNotContain(identity.UserSid, identity.GroupSids);
        Assert.Throws<SecurityContextException>(() => Read(new TestPac { UserId = 0, ExtraSids = [] }));
    }

    [Fact]
    public void RefusesTwoDifferentAccounts()
    {
        var error = Assert.Throws<SecurityContextException>(() => Read(new TestPac { UpnSid = [21, 1, 2, 3, 500] }));

        Assert.Equal(SecurityError.InvalidToken, error.Error);
        Assert.Contains("two different accounts", error.Message, StringComparison.Ordinal);
    }

    /// <summary>MS-DTYP 2.4.2.1.</summary>
    [Fact]
    public void WritesALargeAuthorityInHexadecimal()
    {
        var pac = Build(new TestPac { UpnSid = [21, 1, 2, 3, 1105] });
        var logon = TestPac.Offset(pac, TestPac.LogonInfo);
        var names = TestPac.Offset(pac, TestPac.UpnDnsInfo);
        byte[] domain = [1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0];
        pac[logon + pac.AsSpan(logon).IndexOf(domain) + 2] = 1;
        byte[] account = [1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0];
        pac[names + pac.AsSpan(names).IndexOf(account) + 2] = 1;

        Assert.Equal("S-1-0x010000000005-21-1-2-3-1105", PacReader.Read(pac).UserSid);
    }

    /// <summary>MS-PAC 2.4: "Additional logon information buffers MUST be ignored".</summary>
    [Fact]
    public void IgnoresASecondLogonInformation()
    {
        var other = Build(new TestPac { UserId = 500 });
        var start = TestPac.Offset(other, TestPac.LogonInfo);
        var end = TestPac.Offset(other, TestPac.ClientInfo);

        var identity = Read(new TestPac { Others = [(TestPac.LogonInfo, other[start..end])] });

        Assert.Equal("S-1-5-21-1-2-3-1105", identity.UserSid);
    }

    /// <summary>Lengths and counts that do not agree fail in one way only, and take no memory for what is not there.</summary>
    [Fact]
    public void ReadsOrRefusesAnyChange()
    {
        var pac = Build(new TestPac());
        var refused = 0;
        for (var position = 0; position < pac.Length; position++)
        {
            foreach (var value in (byte[])[0, 1, 0x7F, 0xFF])
            {
                var changed = pac.ToArray();
                changed[position] = value;
                refused += TryRead(changed) ? 0 : 1;
            }

            refused += TryRead(pac[..position]) ? 0 : 1;
        }

        Assert.InRange(refused, 1000, pac.Length * 5);
    }

    [Fact]
    public void RefusesTooManyBuffers()
    {
        var pac = Build(new TestPac());
        BinaryPrimitives.WriteUInt32LittleEndian(pac, uint.MaxValue);

        Assert.False(TryRead(pac));
    }

    private static bool TryRead(byte[] pac)
    {
        try
        {
            _ = PacReader.Read(pac);
            return true;
        }
        catch (SecurityContextException e)
        {
            Assert.Equal(SecurityError.InvalidToken, e.Error);
            return false;
        }
    }

    private static KerberosIdentity Read(TestPac pac) => PacReader.Read(Build(pac));

    private static byte[] Build(TestPac pac) => pac.Build(new byte[32], DateTimeOffset.UnixEpoch);
}
