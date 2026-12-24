using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Text;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronGpo.Tests;

/// <summary>A domain controller: the test servers of ironldap and ironsmb, in memory.</summary>
internal sealed class TestDomain : IStreamConnector, IDisposable
{
    public const string Base = "DC=example,DC=com";
    public const string Controller = "dc1.example.com";
    public const string Password = "P@ssw0rd";

    private const string Configuration = $"CN=Configuration,{Base}";

    private static readonly byte[] s_apply = new Guid("edacfd8f-ffb3-11d1-b41d-00a0c968f939").ToByteArray();

    private readonly DirectoryInfo _sysvol = Directory.CreateTempSubdirectory("irongpo");
    private readonly LdapDirectory _directory;

    public TestDomain()
    {
        _directory = new LdapDirectory()
            .PutNamingContext(Base, new("objectClass", "domainDNS"), new("gPLink", Links((1, 0))))
            .PutNamingContext(Configuration, new PartialAttribute("objectClass", "configuration"));
        foreach (var name in (string[])
            [$"CN=Policies,CN=System,{Base}", $"CN=Sites,{Configuration}", $"CN=Subnets,CN=Sites,{Configuration}"])
        {
            _directory.Put(name, new PartialAttribute("objectClass", "container"));
        }

        _directory
            .Put($"CN=HQ,CN=Sites,{Configuration}", new("objectClass", "site"), new("gPLink", Links((5, 0))))
            .Put(
                $"CN=10.0.0.0/8,CN=Subnets,CN=Sites,{Configuration}",
                new("cn", "10.0.0.0/8"),
                new("siteObject", $"CN=HQ,CN=Sites,{Configuration}"))
            .Put($"OU=Staff,{Base}", new("objectClass", "organizationalUnit"), new("gPLink", Links((2, 0), (3, 1))))
            .Put($"OU=Kiosks,{Base}", new("objectClass", "organizationalUnit"), new("gPLink", Links((4, 0), (99, 0))))
            .Put($"OU=Empty,{Base}", new("objectClass", "organizationalUnit"), new("gPLink", " "))
            .Put($"CN=Alice,OU=Staff,{Base}", Account("alice", 1101, 1200))
            .Put($"CN=PC1,OU=Kiosks,{Base}", Account("PC1$", 1102, 515));
        Add(1, "Default", new(3, 3), Descriptor(11), 1);
        Add(2, "staff", new(0, 5), Descriptor(21, 1, 2, 3, 1200));
        Add(3, "Off", new(1, 1), Descriptor(11));
        Add(4, "Kiosk", new(2, 7), Descriptor(11), 2);
        Add(5, "Site", new(1, 1), Descriptor(21, 1, 2, 3, 9999));
    }

    /// <summary>What DFS says.</summary>
    public IReadOnlyList<string> Targets { get; set; } = [$@"\{Controller}\SYSVOL"];

    /// <summary>Whether clients may write to SYSVOL.</summary>
    public bool IsWritable { get; init; }

    /// <summary>The KDC of the tickets for the directory and of those for SYSVOL. Without them, there is only NTLM.</summary>
    public (TestKdcAt Ldap, TestKdcAt Smb)? Kerberos { get; set; }

    /// <summary>The hosts and ports that clients asked for.</summary>
    public List<(string Host, int Port)> Asked { get; } = [];

    public GroupPolicyClientOptions Options => new()
    {
        Server = Controller,
        Credential = new NetworkCredential("alice", Password, "EXAMPLE"),
        Package = SecurityPackage.Ntlm,
        Connector = this,
    };

    public static Guid Id(int number) => new(number, 0, 0, new byte[8]);

    public static string PolicyName(int number) =>
        $"CN={Id(number).ToString("B").ToUpperInvariant()},CN=Policies,CN=System,{Base}";

    /// <summary>
    /// Owned by the administrators. All who have logged in may read, and <paramref name="appliesTo"/> gets the policy.
    /// </summary>
    public static byte[] Descriptor(params uint[] appliesTo)
    {
        byte[] list =
        [
            .. Entry(5, 0x100, [1, 0, 0, 0, .. s_apply], MakeSid(appliesTo)),
            .. Entry(0, 0x0002_0094, [], MakeSid(11)),
            .. Entry(0, 0x000F_00FF, [], MakeSid(32, 544)),
        ];
        var owner = MakeSid(32, 544);
        return
        [
            1, 0, 4, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (byte)(20 + owner.Length), 0, 0, 0,
            .. owner,
            4, 0, .. Number16(list.Length + 8), 3, 0, 0, 0,
            .. list,
        ];

        static byte[] Entry(byte kind, uint mask, byte[] type, byte[] sid) =>
            [kind, 0, .. Number16(8 + type.Length + sid.Length), .. Number32(mask), .. type, .. sid];
    }

    /// <summary>A policy, whose registry settings may turn on loopback processing.</summary>
    public void Add(int number, string name, GpoVersion version, byte[] descriptor, uint? loopback = null)
    {
        PutPolicy(number, name, version, descriptor, $@"\\example.com\sysvol\example.com\Policies\{Id(number):B}");
        Directory.CreateDirectory(PathOf(number, "Machine"));
        Directory.CreateDirectory(PathOf(number, "User"));

        // Names as clients ask for them: the server on Linux minds the case.
        File.WriteAllBytes(PathOf(number, "gpt.ini"), new GptIni(version).ToBytes());
        if (loopback is { } mode)
        {
            var policy = new RegistryPolicy();
            policy.Put(RegistryEntry.Set(
                @"Software\Policies\Microsoft\Windows\System", "UserPolicyMode", new RegistryValue.DWord(mode)));
            File.WriteAllBytes(PathOf(number, "Machine/registry.pol"), policy.ToBytes());
        }
    }

    public void PutPolicy(
        int number, string name, GpoVersion version, byte[] descriptor, string path, params PartialAttribute[] more) =>
        _directory.Put(PolicyName(number),
        [
            new("objectClass", "top", "groupPolicyContainer"),
            new("cn", Id(number).ToString("B").ToUpperInvariant()),
            new("displayName", name),
            new("gPCFileSysPath", path),
            new("gPCFunctionalityVersion", "2"),
            new("versionNumber", version.ToAttribute()),
            new("nTSecurityDescriptor", [descriptor]),
            .. more,
        ]);

    public void Put(string name, params PartialAttribute[] attributes) => _directory.Put(name, attributes);

    /// <summary>The folder with the policies on this machine.</summary>
    public string Policies => Path.Combine(_sysvol.FullName, "example.com", "Policies");

    /// <summary>The path of a file of a policy on this machine.</summary>
    public string PathOf(int number, string path) =>
        Path.Combine(Policies, Id(number).ToString("B").ToUpperInvariant(), path);

    public Task<GroupPolicyClient> ConnectAsync() => GroupPolicyClient.ConnectAsync(Options);

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        Asked.Add((host, port));
        var (near, far) = DuplexStream.Create();
        var isSmb = port == 445;
        _ = Task.Run(() => isSmb ? ServeSysvolAsync(far) : ServeDirectoryAsync(far), CancellationToken.None);
        return new(new ConnectedStream(near)
        {
            KdcUrl = Kerberos is { } kerberos ? (isSmb ? kerberos.Smb : kerberos.Ldap).Url : null,
        });
    }

    public void Dispose() => _sysvol.Delete(true);

    private static PartialAttribute[] Account(string name, uint last, uint group) =>
    [
        new("objectClass", "user"),
        new("sAMAccountName", name),
        new("userPassword", Password),
        new("objectSid", [MakeSid(21, 1, 2, 3, last)]),
        new("tokenGroups", [MakeSid(21, 1, 2, 3, group), MakeSid(32, 545)]),
    ];

    private static string Links(params (int Number, uint Options)[] items)
    {
        var links = new GpoLinks();
        links.Links.AddRange(items.Select(item => new GpoLink(PolicyName(item.Number), item.Options)));
        return links.ToString();
    }

    private static byte[] MakeSid(params uint[] parts) =>
        [1, (byte)parts.Length, 0, 0, 0, 0, 0, 5, .. parts.SelectMany(Number32)];

    private static byte[] Number32(uint number)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(bytes, number);
        return bytes;
    }

    private static byte[] Number16(int number) => Number32((uint)number)[..2];

    private async Task ServeDirectoryAsync(Stream stream)
    {
        var server = new LdapServer(_directory, new LdapServerOptions
        {
            Netlogon = new NetlogonResponse { DnsDomainName = "example.com", DnsHostName = Controller },
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            KerberosKey = Kerberos?.Ldap.Key,
        });
        await using (stream)
        {
            await server.ServeAsync(stream);
        }
    }

    private async Task ServeSysvolAsync(Stream stream)
    {
        using var server = new SmbServer(new SmbServerOptions
        {
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Accounts = [new NetworkCredential("alice", Password, Kerberos is null ? "EXAMPLE" : "")],
            Shares = [new SmbShare("SYSVOL", _sysvol.FullName) { ReadOnly = !IsWritable }],
            KerberosKey = Kerberos?.Smb.Key,
            DfsDomain = new DfsDomain("example.com", [Controller])
            {
                Namespaces = new Dictionary<string, IReadOnlyList<string>> { ["SYSVOL"] = Targets },
            },
        });
        await server.ServeAsync(stream);
    }
}

/// <summary>A KDC and the service that it has tickets for.</summary>
internal sealed record TestKdcAt(Uri Url, KerberosServiceKey Key);
