using System.Buffers.Binary;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Server;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>A forest of one domain and one domain controller, with groups in one another.</summary>
internal static class TestForest
{
    private const string Base = TestServer.Base;
    private const string Configuration = $"CN=Configuration,{Base}";
    private const string Service = $"CN=Directory Service,CN=Windows NT,CN=Services,{Configuration}";

    public const string Settings = $"CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,CN=Sites,{Configuration}";

    /// <summary>The SID of an account of the domain.</summary>
    public static byte[] Sid(int account)
    {
        var sid = new byte[28];
        (sid[0], sid[1], sid[7]) = (1, 5, 5);
        int[] parts = [21, 1, 2, 3, account];
        for (var i = 0; i < parts.Length; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(sid.AsSpan(8 + (i * 4)), parts[i]);
        }

        return sid;
    }

    public static LdapDirectory Create()
    {
        var domainSid = Sid(0)[..24];
        domainSid[1] = 4;
        byte id = 1;

        PartialAttribute[] With(params PartialAttribute[] attributes) =>
            [.. attributes, new("objectGUID", [Enumerable.Repeat(id++, 16).ToArray()])];
        PartialAttribute[] Account(int account, params PartialAttribute[] attributes) =>
            [.. With(attributes), new("objectSid", [Sid(account)])];

        return new LdapDirectory()
            .PutNamingContext(Base, With(
                new("objectClass", "top", "domainDNS"),
                new("objectSid", [domainSid]),
                new("fSMORoleOwner", Settings),
                new("msDS-Behavior-Version", "7"),
                new("msDS-LogonTimeSyncInterval", "14"),
                new("wellKnownObjects", $"B:32:A9D1CA15768811D1ADED00C04FD8D5CD:CN=Users,{Base}"),
                new("gPLink", $"[LDAP://CN=one,{Base};0][LDAP://CN=two,{Base};2]")))
            .PutNamingContext(Configuration, With(new PartialAttribute("objectClass", "configuration")))
            .Put($"CN=Admin,{Base}", Account(
                500,
                new("objectClass", "user"),
                new("sAMAccountName", "admin"),
                new("userPassword", TestServer.Password),
                new("primaryGroupID", "513")))
            .Put($"CN=DC1,{Base}", Account(
                1000, new("objectClass", "computer"), new("sAMAccountName", "DC1$"), new("operatingSystem", "Test")))
            .Put($"CN=Users,{Base}", Account(513, new("objectClass", "group"), new("groupType", "-2147483646")))
            .Put($"CN=Inner,{Base}", Account(
                1001,
                new("objectClass", "group"),
                new("groupType", "-2147483640"),
                new("member", $"CN=Admin,{Base}", $"CN=Outer,{Base}")))
            .Put($"CN=Outer,{Base}", Account(
                1002,
                new("objectClass", "group"),
                new("groupType", "-2147483644"),
                new("member", $"CN=Inner,{Base}", $"CN=DC1,{Base}", $"CN=Gone,{Base}")))
            .Put($"CN=Mail,{Base}", Account(
                1003, new("objectClass", "group"), new("groupType", "2"), new("member", $"CN=Admin,{Base}")))
            .Put($"CN=Partitions,{Configuration}", With(
                new("objectClass", "crossRefContainer"),
                new("fSMORoleOwner", Settings),
                new("uPNSuffixes", "example.net")))
            .Put($"CN=EXAMPLE,CN=Partitions,{Configuration}", With(
                new("objectClass", "crossRef"),
                new("systemFlags", "3"),
                new("nCName", Base),
                new("dnsRoot", "example.com"),
                new("nETBIOSName", "EXAMPLE")))
            .Put($"CN=Sites,{Configuration}", With())
            .Put($"CN=Paris,CN=Sites,{Configuration}", With(new PartialAttribute("objectClass", "site")))
            .Put($"CN=Servers,CN=Paris,CN=Sites,{Configuration}", With())
            .Put($"CN=DC1,CN=Servers,CN=Paris,CN=Sites,{Configuration}", With(
                new("dNSHostName", "dc1.example.com"), new("serverReference", $"CN=DC1,{Base}")))
            .Put(Settings, With(
                new("objectClass", "nTDSDSA"),
                new("options", "1"),
                new("msDS-HasDomainNCs", Base),
                new("msDS-hasMasterNCs", Base, Configuration)))
            .Put($"CN=Services,{Configuration}", With())
            .Put($"CN=Windows NT,CN=Services,{Configuration}", With())
            .Put(Service, With())
            .Put($"CN=Optional Features,{Service}", With())
            .Put($"CN=Recycle Bin Feature,CN=Optional Features,{Service}", With(
                new("objectClass", "msDS-OptionalFeature"),
                new("cn", "Recycle Bin Feature"),
                new("msDS-OptionalFeatureGUID", [OptionalFeature.RecycleBin.ToByteArray()]),
                new("msDS-OptionalFeatureFlags", "1"),
                new("msDS-EnabledFeatureBL", $"CN=Partitions,{Configuration}")));
    }
}
