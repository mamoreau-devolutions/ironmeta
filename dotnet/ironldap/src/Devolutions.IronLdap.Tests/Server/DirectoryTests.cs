using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Names, the directory and its filters, without a connection.</summary>
public class DirectoryTests
{
    private const string Bob = "CN=Bob,DC=x";

    private static LdapDirectory Directory() => new LdapDirectory()
        .PutNamingContext("DC=x", new PartialAttribute("objectClass", "domain"))
        .Put(Bob, new("cn", "Bob"), new("userPassword", "old"));

    [Fact]
    public void Names()
    {
        Assert.Equal(["CN=a\\,b", "DC=Example", "DC=com"], DistinguishedName.Split("CN=a\\,b , DC=Example,DC=com"));
        Assert.Empty(DistinguishedName.Split(""));

        // The same name, however it is escaped.
        Assert.Equal(DistinguishedName.Normalize("cn=A\\2Cb, dc=X"), DistinguishedName.Normalize("CN=a\\,b,DC=x"));
        Assert.NotEqual(DistinguishedName.Normalize("CN=a,b=,DC=x"), DistinguishedName.Normalize("CN=a\\,b,DC=x"));

        // An escaped backslash or space before the comma does not escape it.
        foreach (var dn in new[] { "CN=a\\\\,DC=x", "CN=a\\ ,DC=x" })
        {
            var key = DistinguishedName.Normalize(dn)!;
            Assert.Equal(2, DistinguishedName.Split(key).Count);
            Assert.Equal("dc=x", DistinguishedName.Parent(key));
            Assert.True(DistinguishedName.IsUnder(key, "dc=x"));
            Assert.Equal(key, DistinguishedName.Normalize(key));
        }

        Assert.Equal("cn=alice,dc=example", DistinguishedName.Normalize("CN = Alice, DC=Example"));
        Assert.Equal("", DistinguishedName.Normalize(""));
        Assert.Null(DistinguishedName.Normalize("CN=a\\"));
        Assert.Null(DistinguishedName.Normalize("nothing"));
        Assert.Null(DistinguishedName.Normalize("CN=\\FF"));
        Assert.Equal("dc=example,dc=com", DistinguishedName.Parent("cn=a,dc=example,dc=com"));
        Assert.Null(DistinguishedName.Parent("dc=com"));
        Assert.True(DistinguishedName.IsUnder("cn=a,dc=example", "dc=example"));
        Assert.False(DistinguishedName.IsUnder("cn=a,xdc=example", "dc=example"));
        Assert.True(DistinguishedName.IsUnder("dc=example", ""));
    }

    [Theory]
    [InlineData("Smith, John", "Smith\\, John")]
    [InlineData(" both ends ", "\\ both ends\\ ")]
    [InlineData("#1 a#b", "\\#1 a#b")]
    [InlineData("a\0b\nc", "a\\00b\\0Ac")]
    [InlineData("\"<>\\+;=", "\\\"\\<\\>\\\\\\+\\;\\=")]
    [InlineData("é\u2028", "é\u2028")]
    public void Escapes(string value, string escaped)
    {
        Assert.Equal(escaped, DistinguishedName.Escape(value));
        Assert.Equal(("CN", value), DistinguishedName.ParseRdn($"CN={escaped}"));
        Assert.Equal(2, DistinguishedName.Split($"CN={escaped},DC=x").Count);
    }

    [Theory]
    [InlineData("(cn=alice)", true)]
    [InlineData("(mail=*@EXAMPLE.com)", true)]
    [InlineData("(mail=al*ce*.com)", true)]
    [InlineData("(&(cn=*)(!(cn=bob)))", true)]
    [InlineData("(|(cn=bob)(logonCount>=9))", true)]
    [InlineData("(logonCount<=12)", true)]
    [InlineData("(userAccountControl:1.2.840.113556.1.4.803:=2)", true)]
    [InlineData("(userAccountControl:1.2.840.113556.1.4.804:=3)", true)]
    [InlineData("(objectClass=*)", true)]
    [InlineData("(cn=bob)", false)]
    [InlineData("(mail=bob*)", false)]
    [InlineData("(mail=*.org)", false)]
    [InlineData("(mail=alice@example.com*.com)", false)]
    [InlineData("(logonCount>=100)", false)]
    [InlineData("(userAccountControl:1.2.840.113556.1.4.803:=3)", false)]
    [InlineData("(title=*)", false)]
    [InlineData("(cn:1.2.3:=alice)", false)]
    public void Filters(string filter, bool matches)
    {
        var entry = new LdapEntry(
            "CN=Alice,DC=example",
            [
                new("cn", "Alice"),
                new("mail", "alice@example.com"),
                new("userAccountControl", "514"),
                new("logonCount", "12"),
            ]);
        Assert.Equal(matches, entry.Matches(Filter.Parse(filter)));
    }

    /// <summary>Integers first: text and numbers compared as text would make 9 &lt; 10 &lt; 1a &lt; 9.</summary>
    [Fact]
    public void ValuesHaveATotalOrder()
    {
        byte[][] values = [.. new[] { "9", "10", "1a", "A", "b" }.Select(Encoding.UTF8.GetBytes)];
        for (var i = 0; i < values.Length; i++)
        {
            for (var j = 0; j < values.Length; j++)
            {
                Assert.Equal(i.CompareTo(j), Math.Sign(Matching.CompareValues(values[i], values[j])));
            }
        }
    }

    [Fact]
    public void EscapedNames()
    {
        var directory = Directory();
        directory.Add("CN=Smith\\, John,DC=x", [new("objectClass", "user")]);
        Assert.Equal(["Smith, John"u8.ToArray()], directory["cn=smith\\2c john,DC=x"]!.Values("cn"));
        directory.ModifyDn("CN=Smith\\, John,DC=x", "CN=Doe\\, John", deleteOldRdn: true);
        Assert.Equal(["Doe, John"u8.ToArray()], directory["CN=Doe\\, John,DC=x"]!.Values("cn"));
    }

    /// <summary>It would put the entry under a parent that does not exist.</summary>
    [Fact]
    public void NewRdnWithAComma()
    {
        var error = Assert.Throws<LdapResultException>(() => Directory().ModifyDn(Bob, "CN=Bob,OU=Nowhere", true));
        Assert.Equal(ResultCode.InvalidDnSyntax, error.ResultCode);
    }

    [Fact]
    public void PasswordHistoryFollowsTheEntry()
    {
        var directory = Directory();
        directory.RememberPassword(Bob, "old"u8.ToArray());
        directory.Modify(Bob, [Change.Replace("userPassword", "new")]);
        directory.ModifyDn(Bob, "CN=Rob", deleteOldRdn: true);
        Assert.True(directory.IsInPasswordHistory("CN=Rob,DC=x", "old"u8.ToArray(), 2));

        // Another entry of that name starts without one.
        directory.Delete("CN=Rob,DC=x");
        directory.Add("CN=Rob,DC=x", [new("objectClass", "user")]);
        Assert.False(directory.IsInPasswordHistory("CN=Rob,DC=x", "old"u8.ToArray(), 2));
    }

    [Fact]
    public void UndeleteIsAtomic()
    {
        var directory = Directory();
        directory.Delete(Bob);
        var deleted = directory.Deleted.Single().Dn;
        Assert.Throws<LdapResultException>(
            () => directory.Undelete(deleted, Bob, [Change.Delete("description", "none")]));
        Assert.Null(directory[Bob]);
        directory.Undelete(deleted, Bob, []);
        Assert.NotNull(directory[Bob]);
        Assert.Empty(directory.Deleted);
    }

    /// <summary>Many values, in a time that does not grow with their square.</summary>
    [Fact]
    public void ManyValues()
    {
        var directory = Directory();
        var values = Enumerable.Range(0, 100_000).Select(i => $"value {i}").ToArray();
        directory.Modify(Bob, [Change.Add("description", values)]);
        directory.Modify(Bob, [Change.Add("description", "one more"), Change.Delete("description", "VALUE 7")]);
        Assert.Equal(values.Length, directory[Bob]!.Values("description").Count);
        var error = Assert.Throws<LdapResultException>(
            () => directory.Modify(Bob, [Change.Add("description", "Value 8")]));
        Assert.Equal(ResultCode.AttributeOrValueExists, error.ResultCode);
    }

    [Fact]
    public void RdnValuesStay()
    {
        var directory = Directory();
        foreach (var change in new[] { Change.Delete("cn"), Change.Replace("cn", "Other") })
        {
            var error = Assert.Throws<LdapResultException>(() => directory.Modify(Bob, [change]));
            Assert.Equal(ResultCode.NotAllowedOnRdn, error.ResultCode);
        }

        directory.Modify(Bob, [Change.Add("cn", "Robert")]);
    }
}
