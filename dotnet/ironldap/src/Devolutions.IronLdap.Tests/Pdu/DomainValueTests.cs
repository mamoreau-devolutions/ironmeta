using System.Buffers.Binary;
using System.Text;
using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

/// <summary>LDAP pings, dates, and the passwords that Active Directory manages.</summary>
public class DomainValueTests
{
    private static readonly NetlogonResponse Response = new()
    {
        Flags = DomainControllerFlags.Writable | DomainControllerFlags.PrimaryDomainController,
        DomainGuid = new Guid("52f6c43b-99ec-4040-a2b0-e9ebf2ec02b8"),
        DnsForestName = "example.com",
        DnsDomainName = "corp.example.com",
        DnsHostName = "dc1.corp.example.com",
        NetBiosDomainName = "CORP",
        NetBiosComputerName = "DC1",
        SiteName = "Default-First-Site-Name",
        ClientSiteName = "Montréal",
    };

    /// <summary>As a domain controller writes it, with compressed names.</summary>
    [Fact]
    public void CompressedNetlogonResponse()
    {
        List<byte> value = [23, 0, 0, 0, 0xFD, 0xF3, 0x03, 0xE0, .. Response.DomainGuid.ToByteArray()];
        value.AddRange("\u0007example\u0003com\0"u8); // At 24.
        value.AddRange("\u0004corp"u8); // At 37.
        value.AddRange([0xC0, 24]);
        value.AddRange("\u0003dc1"u8);
        value.AddRange([0xC0, 37]);
        value.AddRange("\u0004CORP\0\u0003DC1\0\0"u8);
        var site = value.Count;
        value.AddRange("\u0005Site1\0"u8);
        value.AddRange([0xC0, (byte)site, 5, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        var decoded = NetlogonResponse.Decode([.. value]);
        Assert.Equal(
            Response with
            {
                Flags = (DomainControllerFlags)0xE003F3FD,
                SiteName = "Site1",
                ClientSiteName = "Site1",
            },
            decoded);
        Assert.False(decoded.IsPaused);
    }

    [Fact]
    public void NetlogonResponseRoundTrip()
    {
        NetlogonResponse[] responses =
        [
            Response, Response with { IsPaused = true, NextClosestSiteName = "Site.2" }, new NetlogonResponse(),
        ];
        foreach (var response in responses)
        {
            Assert.Equal(response, NetlogonResponse.Decode(response.Encode()));
        }

        Assert.Equal("corp.example.com", Response.FindDnsDomain("corp"));
        Assert.Equal("corp.example.com", Response.FindDnsDomain("Corp.Example.Com"));
        Assert.Null(Response.FindDnsDomain("OTHER"));
        Assert.Null(new NetlogonResponse().FindDnsDomain(""));
    }

    /// <summary>No input makes the decoder fail in another way, or run for ever.</summary>
    [Fact]
    public void MalformedNetlogonResponses()
    {
        var value = Response.Encode();
        for (var length = 0; length < value.Length; length++)
        {
            Assert.Throws<LdapFormatException>(() => NetlogonResponse.Decode(value.AsSpan(0, length)));
        }

        var random = new Random(1);
        for (var round = 0; round < 20_000; round++)
        {
            var mutated = (byte[])value.Clone();
            for (var i = random.Next(1, 5); i > 0; i--)
            {
                mutated[random.Next(24, mutated.Length - 8)] =
                    random.Next(3) == 0 ? (byte)0xC0 : (byte)random.Next(256);
            }

            try
            {
                NetlogonResponse.Decode(mutated);
            }
            catch (LdapFormatException)
            {
            }
        }
    }

    [Fact]
    public void CompressedNamesThatLoop()
    {
        byte[][] messages =
        [
            [0xC0, 0], [1, (byte)'a', 0xC0, 0], [0xC0, 2, 0], [0xC0], [3, (byte)'a'], [64], [1, 0xC0, 0], [1, 0, 0], [],
        ];
        foreach (var message in messages)
        {
            var position = 0;
            Assert.False(CompressedName.TryRead(message, ref position, out _), Convert.ToHexString(message));
        }

        // A dot in a label would show another host than the one DNS means.
        var dotted = 0;
        Assert.False(CompressedName.TryRead("\u0003a.b\0"u8, ref dotted, out _));
        Assert.True(CompressedName.TryRead("\u0003a.b\0"u8, ref dotted, out var name, allowDots: true));
        Assert.Equal("a.b", name);
        Assert.Throws<ArgumentException>(() => CompressedName.Write([], "a..b"));
        Assert.Throws<ArgumentException>(() => CompressedName.Write([], new string('a', 64)));
        Assert.Throws<ArgumentException>(
            () => CompressedName.Write([], string.Join('.', Enumerable.Repeat("abcdefg", 40))));
    }

    [Fact]
    public void Dates()
    {
        var time = new DateTimeOffset(2026, 12, 22, 17, 45, 1, TimeSpan.Zero);
        var fileTime = ActiveDirectory.FormatFileTime(time);
        Assert.Equal("134424351010000000", fileTime);
        Assert.Equal(time, ActiveDirectory.ParseFileTime(fileTime));
        foreach (var none in new[] { "0", "9223372036854775807", "-1", "", "x", null, "2650467744000000000" })
        {
            Assert.Null(ActiveDirectory.ParseFileTime(none));
        }

        Assert.Equal(9999, ActiveDirectory.ParseFileTime("2650467743999999999")!.Value.Year);
        Assert.Equal("20261222174501.0Z", ActiveDirectory.FormatGeneralizedTime(time.ToOffset(TimeSpan.FromHours(-5))));
        foreach (var text in new[]
        {
            "20261222174501.0Z", "20261222174501Z", "20261222124501-0500",
            "20261222174501.000Z", "20261222124501.0-0500",
        })
        {
            Assert.Equal(time, ActiveDirectory.ParseGeneralizedTime(text));
        }

        // The other forms of RFC 4517: a comma, an offset in hours, a fraction of a minute or an hour, a leap second.
        foreach (var (text, seconds) in new[]
        {
            ("202612221745Z", 0), ("20261222174501,000000000Z", 1), ("20261222124501-05", 1), ("202612221245-0500", 0),
            ("2026122217.75Z", 0), ("202612221745.5Z", 30), ("202612221744,25+00", -45), ("20261222174460Z", 0),
        })
        {
            Assert.Equal(time.AddSeconds(seconds - 1), ActiveDirectory.ParseGeneralizedTime(text));
        }

        foreach (var bad in new[]
        {
            "", "20261222174501", "20261222174501.Z", "20261222174501z", "20261222174501+5", "20261222174501+24",
            "20261222174501+0560", "20261222174501Z ", " 20261222174501Z", "20261322174501Z", "20260229174501Z",
            "2026122224Z", "202612221760Z", "20261222174561Z", "2026122217450Z", "00000101000000Z",
            "00010101000000+01", "99991231235959-01",
        })
        {
            Assert.Null(ActiveDirectory.ParseGeneralizedTime(bad));
        }

        Assert.Null(ActiveDirectory.ParseGeneralizedTime("2026-12-22"));
        Assert.Null(ActiveDirectory.ParseGeneralizedTime(null));
    }

    [Fact]
    public void Win32Errors()
    {
        Assert.Equal(0x52Du,
            ActiveDirectory.Win32Error("0000052D: Constraint violation - check_password_restrictions"));
        Assert.Equal(0x80090308, ActiveDirectory.Win32Error("80090308: LdapErr: DSID-0C09058A, data 52e, v4f7c"));
        Assert.Null(ActiveDirectory.Win32Error(""));
        Assert.Null(ActiveDirectory.Win32Error("no error: here"));
    }

    [Theory]
    [InlineData("52e", 0x52Eu)]
    [InlineData("773", 0x773u)]
    [InlineData("0", null)]
    [InlineData("", null)]
    [InlineData("+52e", null)]
    [InlineData("123456789", null)]
    public void LogonErrors(string code, uint? error)
    {
        Assert.Equal(
            error,
            ActiveDirectory.LogonError($"80090308: LdapErr: DSID-0C09058A, comment: error, data {code}, v4f7c"));
        Assert.Null(ActiveDirectory.LogonError($"invalid credentials {code}"));
    }

    /// <summary>The groups of the domain controller are not mistaken for those of the application.</summary>
    [Fact]
    public void LogonIdentities()
    {
        static LogonIdentity? Read(params string[] sids) => LogonIdentity.FromEntry(new SearchResultEntry(
            "",
            [
                new PartialAttribute("msDS-PrincipalName", @"EXAMPLE\alice"),
                new PartialAttribute("tokenGroups", Array.ConvertAll(sids, sid => ActiveDirectory.SidFromString(sid) ?? [])),
            ]));

        const string Account = "S-1-5-21-1-2-3-1105";
        var identity = Read(Account, "S-1-5-21-1-2-3-513", "S-1-5-32-544", "S-1-5-11", "S-1-5-21-7-8-9-1200")!;
        Assert.Equal((Account, @"EXAMPLE\alice"), (identity.UserSid, identity.Name));
        Assert.Equal(["S-1-5-21-1-2-3-513", "S-1-5-21-7-8-9-1200"], identity.GroupSids);
        Assert.Equal(["S-1-5-32-544", "S-1-5-11"], identity.ServerSids);

        // Nobody: anonymous, and the guest account.
        Assert.Null(Read("S-1-5-7"));
        Assert.Null(Read("S-1-5-21-1-2-3-501", "S-1-5-21-1-2-3-514"));

        // No answer is an error.
        Assert.Throws<LdapFormatException>(() => Read());
        Assert.Throws<LdapFormatException>(() => Read(Account, "not a SID"));
        Assert.Throws<LdapFormatException>(() => LogonIdentity.FromEntry(new SearchResultEntry("", [])));
    }

    [Theory]
    [InlineData("alice", "alice", null, false)]
    [InlineData(@"CORP\alice", "alice", "CORP", false)]
    [InlineData(@"corp.example.com\a@b", "a@b", "corp.example.com", false)]
    [InlineData("alice@example.com", "alice", "example.com", true)]
    [InlineData("a@b@example.com", "a@b", "example.com", true)]
    public void AccountNames(string name, string user, string? domain, bool isUserPrincipalName) =>
        Assert.Equal(new AccountName(user, domain, isUserPrincipalName), AccountName.TryParse(name));

    [Theory]
    [InlineData("CN=a,dc=Example,DC=com", 0)]
    [InlineData("DC=example,DC=com", 0)]
    [InlineData("CN=a,CN=Users,DC=child,DC=example,DC=com", 1)]
    [InlineData(@"CN=a\\,DC=child,DC=example,DC=com", 1)]
    [InlineData(@"CN=a\,DC=child,DC=example,DC=com", 0)]
    [InlineData(@"CN=a\,DC=example,DC=com", -1)]
    [InlineData("CN=aDC=example,DC=com", -1)]
    [InlineData("DC=com", -1)]
    [InlineData("", -1)]
    public void DomainOfAnEntry(string name, int expected)
    {
        ForestDomain[] domains = [new("", "", "DC=example,DC=com"), new("", "", "DC=child,DC=example,DC=com")];
        Assert.Equal(expected, Array.IndexOf(domains, ForestDomain.OfEntry(domains, name)));
    }

    [Theory]
    [InlineData("")]
    [InlineData(@"\alice")]
    [InlineData(@"CORP\")]
    [InlineData("@example.com")]
    [InlineData("alice@")]
    public void PartsOfAccountNames(string name) => Assert.Null(AccountName.TryParse(name));

    [Fact]
    public void LapsPasswords()
    {
        // The example of MS-ADA2 2.64.
        const string Json = """{"n":"Administrator","t":"1d8161b41c41cde","p":"A6a3#7%eb!5"}""";
        var password = LapsPassword.Parse(Encoding.UTF8.GetBytes(Json));
        Assert.Equal(("Administrator", "A6a3#7%eb!5"), (password.AccountName, password.Password));
        Assert.Equal(new DateTime(2022, 1, 30), password.UpdateTime!.Value.Date);
        Assert.DoesNotContain("A6a3", password.ToString(), StringComparison.Ordinal);
        Assert.Equal(password, LapsPassword.ParseDecrypted(Encoding.Unicode.GetBytes(Json + "\0")));

        var other = LapsPassword.Parse("""{"x":[1,{"p":"no"}],"p":"é\"","n":"a"}"""u8);
        Assert.Equal(("a", "é\"", null), (other.AccountName, other.Password, other.UpdateTime));
        foreach (var bad in new[] { "", "[]", "{", """{"n":"a"}""",
            """{"n":"a","p":1}""", """{"n":"a","p":"secret""", "null",
            """{"n":"a","p":"secret"}x""", """{"n":"a","p":"secret"}{}""" })
        {
            var error = Assert.Throws<LdapFormatException>(() => LapsPassword.Parse(Encoding.UTF8.GetBytes(bad)));
            Assert.DoesNotContain("secret", error.ToString(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void EncryptedLapsPassword()
    {
        byte[] value = [0xB4, 0x61, 0xD8, 0x01, 0xDE, 0x1C, 0xC4, 0x41, 3, 0, 0, 0, 0, 0, 0, 0, 7, 8, 9];
        var decoded = LapsEncryptedPassword.Decode(value);
        Assert.Equal([7, 8, 9], decoded.Blob);
        Assert.Equal(2022, decoded.UpdateTime!.Value.Year);
        for (var length = 0; length < value.Length; length++)
        {
            Assert.Throws<LdapFormatException>(() => LapsEncryptedPassword.Decode(value.AsSpan(0, length)));
        }
    }

    [Fact]
    public void ManagedPasswords()
    {
        var value = new byte[48];
        value[0] = 1;
        value[4] = 48;
        value[8] = 16;
        value[10] = 22;
        value[12] = 32;
        value[14] = 40;

        // A null byte that is half of a code unit does not end a password, and neither does half a surrogate pair.
        byte[] current = [0x00, 0xD8, 0x41, 0x00];
        current.CopyTo(value, 16);
        value[22] = 0x42;
        BinaryPrimitives.WriteInt64LittleEndian(value.AsSpan(32), TimeSpan.TicksPerDay);
        BinaryPrimitives.WriteInt64LittleEndian(value.AsSpan(40), TimeSpan.TicksPerHour);
        var decoded = ManagedPassword.Decode(value);
        Assert.Equal(current, decoded.Current);
        Assert.Equal([0x42, 0], decoded.Previous);
        Assert.Equal((TimeSpan.FromDays(1), TimeSpan.FromHours(1)), (decoded.QueryInterval, decoded.UnchangedInterval));

        Assert.Equal([current, [0x42, 0]], decoded.InOrder());

        // The last minutes of a password: the next one is there, and not in use.
        BinaryPrimitives.WriteInt64LittleEndian(value.AsSpan(40), TimeSpan.TicksPerDay + 1);
        decoded = ManagedPassword.Decode(value);
        Assert.Equal([[0x42, 0], current], decoded.InOrder());
        decoded.Clear();
        Assert.Equal([[0, 0], [0, 0, 0, 0]], decoded.InOrder());

        value[10] = 0;
        decoded = ManagedPassword.Decode(value);
        Assert.Null(decoded.Previous);
        Assert.Equal([current], decoded.InOrder());
        foreach (var (index, wrong) in new[] { (0, 2), (4, 47), (8, 0), (8, 47), (12, 41), (14, 8) })
        {
            var bad = (byte[])value.Clone();
            bad[index] = (byte)wrong;
            Assert.Throws<LdapFormatException>(() => ManagedPassword.Decode(bad));
        }
    }
}
