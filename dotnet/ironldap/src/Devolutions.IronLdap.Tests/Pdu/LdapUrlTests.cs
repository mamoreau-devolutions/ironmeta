using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

public class LdapUrlTests
{
    [Theory]
    [InlineData("http://host/")]
    [InlineData("host/dc=x")]
    [InlineData("ldap://host:99999/")]
    [InlineData("ldap://host:38\0/")] // .NET number parsing ignores trailing NULs
    [InlineData("ldap://host/dc=x??deep")]
    [InlineData("ldap://host/dc=x???(cn=")]
    [InlineData("ldap://host/%zz")]
    [InlineData("ldap://host/%ff")]
    [InlineData("ldap://[::1/")]
    [InlineData("ldap://[::1]x/")]
    [InlineData("ldap://fe80::1/")] // not the port 1 of a host "fe80:"
    [InlineData("ldap:///CN=%+f")] // RFC 4516 2.1: exactly two hex digits
    [InlineData("ldap://dc.example.com?cn")] // a `/` comes before the first `?`, or the attributes join the host
    [InlineData("ldap://dc.example.com:389?cn")]
    public void Errors(string url) => Assert.Throws<LdapUrlException>(() => LdapUrl.Parse(url));

    [Fact]
    public void ActiveDirectoryReference()
    {
        var url = LdapUrl.Parse("ldap://DomainDnsZones.contoso.com/DC=DomainDnsZones,DC=contoso,DC=com");
        Assert.False(url.IsSecure);
        Assert.Equal("DomainDnsZones.contoso.com", url.Host);
        Assert.Null(url.Port);
        Assert.Equal(389, url.PortOrDefault);
        Assert.Equal("DC=DomainDnsZones,DC=contoso,DC=com", url.Dn);
        Assert.Null(url.Scope);
        Assert.Equal(["cn"], LdapUrl.Parse("ldap://dc.example.com/?cn").Attributes);
        Assert.Equal("CN=,x", LdapUrl.Parse("ldap:///CN=%2Cx").Dn);
    }

    [Fact]
    public void EveryPart()
    {
        var url = LdapUrl.Parse(
            "ldaps://[2001:db8::1]:3269/OU=A%20B,DC=example,DC=com?cn,mail?one?(cn=J%2A)?!x-ext=1,bindname=cn%3Dx");
        Assert.True(url.IsSecure);
        Assert.Equal("2001:db8::1", url.Host);
        Assert.Equal(3269, url.PortOrDefault);
        Assert.Equal("OU=A B,DC=example,DC=com", url.Dn);
        Assert.Equal(["cn", "mail"], url.Attributes);
        Assert.Equal(SearchScope.SingleLevel, url.Scope);
        Assert.Equal("(cn=J*)", url.Filter!.ToString());
        Assert.Equal(2, url.Extensions.Count);
        Assert.Equal("x-ext", url.CriticalExtension!.Name);
        Assert.Equal("cn=x", url.Extensions[1].Value);

        var original = new SearchRequest("DC=example,DC=com", SearchScope.WholeSubtree, Filter.Parse("(cn=*)"), "sn");
        var next = url.ContinueSearch(original);
        Assert.Equal("OU=A B,DC=example,DC=com", next.BaseObject);
        Assert.Equal(SearchScope.SingleLevel, next.Scope);
        Assert.Equal("(cn=J*)", next.Filter.ToString());
        Assert.Equal(["sn"], next.Attributes);
    }

    [Fact]
    public void NoHostOrNoPath()
    {
        var url = LdapUrl.Parse("ldap:///DC=example,DC=com??base");
        Assert.Null(url.Host);
        Assert.Equal(SearchScope.BaseObject, url.Scope);
        url = LdapUrl.Parse("LDAP://host:1389");
        Assert.Equal(1389, url.Port);
        Assert.Equal("", url.Dn);
    }
}
