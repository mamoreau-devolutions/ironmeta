using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Netlogon;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-nrpc</c>: its unit tests, and its client against a domain controller in
/// memory, with a child domain and the trust of another forest.
/// </summary>
public class NetlogonTests
{
    private const string Site = "Default-First-Site-Name";
    private const uint Uplevel = 2;
    private const uint WithinForest = 0x20;
    private const uint ForestTransitive = 0x08;

    private const DomainControllerFlags ChildFlags = DomainControllerFlags.Ldap
        | DomainControllerFlags.DirectoryService
        | DomainControllerFlags.Kdc
        | DomainControllerFlags.TimeServer
        | DomainControllerFlags.Writable
        | DomainControllerFlags.DnsController
        | DomainControllerFlags.DnsDomain
        | DomainControllerFlags.DnsForest;

    /// <summary>The domain of the server, a child domain, and one of another forest.</summary>
    private static readonly DomainTrust[] Domains =
    [
        new()
        {
            NetBiosName = "CONTOSO",
            DnsName = "contoso.example",
            Flags = DomainTrustFlags.Primary | DomainTrustFlags.InForest | DomainTrustFlags.TreeRoot
                | DomainTrustFlags.NativeMode,
            TrustType = Uplevel,
            Sid = new RpcSid(5, 21, 1111, 2222, 3333),
            DomainGuid = GuidOf(1),
        },
        new()
        {
            NetBiosName = "EMEA",
            DnsName = "emea.contoso.example",
            Flags = DomainTrustFlags.InForest | DomainTrustFlags.DirectOutbound | DomainTrustFlags.DirectInbound,
            TrustType = Uplevel,
            TrustAttributes = WithinForest,
            Sid = new RpcSid(5, 21, 4444, 5555, 6666),
            DomainGuid = GuidOf(2),
        },
        new()
        {
            NetBiosName = "FABRIKAM",
            DnsName = "fabrikam.example",
            Flags = DomainTrustFlags.DirectOutbound,
            TrustType = Uplevel,
            TrustAttributes = ForestTransitive,
            Sid = new RpcSid(5, 21, 7777, 8888, 9999),
        },
    ];

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        CheckRequest("GetDcName", NetlogonService.GetDomainControllerName, syntax)(
            (null, null, 0, null, null, null, (uint)LocatorFlags.ReturnDnsName));
        CheckRequest("GetDcNameOfSite", NetlogonService.GetDomainControllerName, syntax)(
            (null, null, 0, "contoso.com", null, "Paris", (uint)LocatorFlags.KdcRequired));
        CheckRequest("GetSiteName", NetlogonService.GetSiteName, syntax)(null);
        CheckRequest("DomainTrusts", NetlogonService.EnumerateDomainTrusts, syntax)(
            (null, (uint)DomainTrustFlags.All));
    }

    [Fact]
    public void RequestBytes()
    {
        // Five null pointers around the account control bits, then the flags.
        byte[] expected = new byte[28];
        expected[^1] = 0x40;
        Assert.Equal(expected, Encode(null, null));

        // MS-NRPC bounds the names to 256 characters, the NUL included.
        var longest = new string('a', 255);
        Encode(longest, longest);
        Assert.Throws<ArgumentOutOfRangeException>(() => Encode(longest + "a", null));
        Assert.Throws<ArgumentOutOfRangeException>(() => Encode(null, longest + "a"));

        static byte[] Encode(string? domain, string? site) => NetlogonService.GetDomainControllerName.Request.Encode(
            NdrSyntax.Ndr20, (null, null, 0, domain, null, site, (uint)LocatorFlags.ReturnDnsName));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        var controller = new DomainControllerInformation
        {
            Name = @"\\dc1.contoso.com",
            Address = @"\\10.0.0.1",
            AddressType = 1,
            DomainGuid = GuidOf(1),
            DomainName = "contoso.com",
            ForestName = "contoso.com",
            Flags = (DomainControllerFlags)0xE000_F3FD,
            SiteName = Site,
        };
        Assert.Equal(
            controller,
            CheckResponse("GetDcNameResponse", NetlogonService.GetDomainControllerName, syntax)((controller, 0))
                .DomainController);
        Assert.Null(
            CheckResponse("GetDcNameFailed", NetlogonService.GetDomainControllerName, syntax)(
                (null, NetlogonStatus.NoSuchDomain)).DomainController);
        Assert.Equal(
            (Site, 0u), CheckResponse("GetSiteNameResponse", NetlogonService.GetSiteName, syntax)((Site, 0)));

        DomainTrust[] trusts =
        [
            new()
            {
                NetBiosName = "CONTOSO",
                DnsName = "contoso.com",
                Flags = DomainTrustFlags.Primary | DomainTrustFlags.InForest | DomainTrustFlags.TreeRoot,
                TrustType = Uplevel,
                Sid = new RpcSid(5, 21, 1, 2, 3),
                DomainGuid = GuidOf(1),
            },
            new()
            {
                NetBiosName = "OLD",
                Flags = DomainTrustFlags.DirectOutbound,
                ParentIndex = 1,
                TrustType = 1,
                TrustAttributes = ForestTransitive,
            },
        ];
        var decoded = CheckResponse("DomainTrustsResponse", NetlogonService.EnumerateDomainTrusts, syntax)(
            (new DomainTrustArray { Domains = trusts }, 0)).Domains.Domains!;
        Assert.Equal(trusts, decoded);
        Assert.Equal("S-1-5-21-1-2-3", decoded[0].Sid!.ToString());
        Assert.Null(
            CheckResponse("DomainTrustsFailed", NetlogonService.EnumerateDomainTrusts, syntax)(
                (new DomainTrustArray(), NetlogonStatus.AccessDenied)).Domains.Domains);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task AgainstTheTestServer(NdrSyntax syntax)
    {
        await using var rpc = await ConnectAsync(Service(), syntax);
        var client = new NetlogonClient(rpc);

        // The domain of the server.
        var controller = await client.LocateDomainControllerAsync();
        Assert.Equal(
            (@"\\dc1.contoso.example", @"\\10.0.0.3", 1u),
            (controller.Name, controller.Address, controller.AddressType));
        Assert.Equal(("contoso.example", GuidOf(1)), (controller.DomainName, controller.DomainGuid));
        Assert.True(controller.Flags.HasFlag(DomainControllerFlags.Primary));
        Assert.Equal(Site, controller.SiteName);

        // By NetBIOS name, returning NetBIOS names.
        controller = await client.LocateDomainControllerAsync(
            "emea", flags: LocatorFlags.IsNetBiosName | LocatorFlags.ReturnNetBiosName);
        Assert.Equal((@"\\EMEA-DC1", "EMEA"), (controller.Name, controller.DomainName));
        Assert.Equal("contoso.example", controller.ForestName);
        controller = await client.LocateDomainControllerAsync(
            "emea.contoso.example", Site, LocatorFlags.KdcRequired | LocatorFlags.ReturnDnsName);
        Assert.Equal(@"\\10.1.0.3", controller.Address);

        // The controller of the child domain is no global catalog, that of the root is.
        controller = await client.LocateDomainControllerAsync(
            "contoso.example", flags: LocatorFlags.GlobalCatalogRequired);
        Assert.True(controller.Flags.HasFlag(DomainControllerFlags.GlobalCatalog));
        await NoneAsync("emea.contoso.example", null, LocatorFlags.GlobalCatalogRequired);

        // A NetBIOS name is no DNS name; there is no controller in another site, nor for another forest.
        await NoneAsync("EMEA", null, LocatorFlags.IsDnsName);
        await NoneAsync("contoso.example", "Paris", LocatorFlags.None);
        await NoneAsync("fabrikam.example", null, LocatorFlags.None);

        Assert.Equal(Site, await client.GetSiteNameAsync());

        Assert.Equal(Domains, await client.GetDomainTrustsAsync());
        Assert.Equal(Domains[..2], await client.GetDomainTrustsAsync(DomainTrustFlags.InForest));
        Assert.Equal(Domains[..1], await client.GetDomainTrustsAsync(DomainTrustFlags.Primary));
        Assert.Empty(await client.GetDomainTrustsAsync(DomainTrustFlags.None));

        // An operation that the server lacks.
        var fault = await Assert.ThrowsAsync<RpcException>(
            () => rpc.CallAsync(NetlogonService.GetSiteName with { Opnum = 2 }, null));
        Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (fault.Error, fault.Status));

        Task NoneAsync(string domain, string? site, LocatorFlags flags) => FailsAsync(
            NetlogonStatus.NoSuchDomain, () => client.LocateDomainControllerAsync(domain, site, flags));
    }

    [Fact]
    public async Task HostileServers()
    {
        var status = 0u;
        await using var rpc = await TestServer.ConnectAsync(
            new RpcService(NetlogonService.Interface)
                .Serve(NetlogonService.GetDomainControllerName, (_, _) => (null, status))
                .Serve(NetlogonService.GetSiteName, (_, _) => (null, status))
                .Serve(NetlogonService.EnumerateDomainTrusts, (_, _) => (new DomainTrustArray(), status)));
        var client = new NetlogonClient(rpc);

        // Success, and nothing.
        await Assert.ThrowsAsync<WireFormatException>(() => client.LocateDomainControllerAsync());
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetSiteNameAsync());
        Assert.Empty(await client.GetDomainTrustsAsync());

        status = NetlogonStatus.NoSiteName;
        await FailsAsync(status, () => client.LocateDomainControllerAsync());
        await FailsAsync(status, () => client.GetSiteNameAsync());
        await FailsAsync(status, () => client.GetDomainTrustsAsync());
    }

    private static Guid GuidOf(int number) => new(number, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]);

    private static RpcService Service() => new RpcService(NetlogonService.Interface)
        .Serve(NetlogonService.GetDomainControllerName, (_, request) =>
        {
            Assert.Null(request.ServerName);
            var located = Locate(request.DomainName, request.SiteName, (LocatorFlags)request.Flags);
            return (located, located is null ? NetlogonStatus.NoSuchDomain : 0);
        })
        .Serve(NetlogonService.GetSiteName, (_, _) => (Site, 0u))
        .Serve(NetlogonService.EnumerateDomainTrusts, (_, request) => (
            new DomainTrustArray { Domains = [.. Domains.Where(d => ((uint)d.Flags & request.Flags) != 0)] }, 0u));

    private static DomainControllerInformation? Locate(string? name, string? site, LocatorFlags flags)
    {
        // The other forest has no controller that this server knows.
        var index = name is null ? 0 : Array.FindIndex(Domains, 0, 2, d =>
            (!flags.HasFlag(LocatorFlags.IsDnsName) && IsSame(d.NetBiosName, name))
            || (!flags.HasFlag(LocatorFlags.IsNetBiosName) && IsSame(d.DnsName, name)));
        if (index < 0 || (site is not null && !IsSame(site, Site)))
        {
            return null;
        }

        var has = index == 0
            ? ChildFlags | DomainControllerFlags.Primary | DomainControllerFlags.GlobalCatalog
            : ChildFlags;
        (LocatorFlags Asked, DomainControllerFlags Needed)[] requirements =
        [
            (LocatorFlags.GlobalCatalogRequired, DomainControllerFlags.GlobalCatalog),
            (LocatorFlags.PrimaryRequired, DomainControllerFlags.Primary),
            (LocatorFlags.KdcRequired, DomainControllerFlags.Kdc),
            (LocatorFlags.DirectoryServiceRequired, DomainControllerFlags.DirectoryService),
        ];
        if (requirements.Any(r => flags.HasFlag(r.Asked) && !has.HasFlag(r.Needed)))
        {
            return null;
        }

        var domain = Domains[index];
        var isNetBios = flags.HasFlag(LocatorFlags.ReturnNetBiosName);
        var controller = index == 0 ? "dc1" : "emea-dc1";
        return new DomainControllerInformation
        {
            Name = isNetBios ? $@"\\{controller.ToUpperInvariant()}" : $@"\\{controller}.{domain.DnsName}",
            Address = index == 0 ? @"\\10.0.0.3" : @"\\10.1.0.3",
            AddressType = 1,
            DomainGuid = domain.DomainGuid,
            DomainName = isNetBios ? domain.NetBiosName : domain.DnsName,
            ForestName = "contoso.example",
            Flags = has,
            SiteName = Site,
            ClientSiteName = Site,
        };
    }

    private static bool IsSame(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    /// <summary>With NTLM and packet privacy.</summary>
    private static async Task<RpcClient> ConnectAsync(RpcService service, NdrSyntax syntax)
    {
        var options = new RpcServerOptions
        {
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            Accounts = [EchoService.Alice],
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        return rpc;
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the request encodes to, then decodes and encodes it again.</summary>
    private static Action<TRequest> CheckRequest<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => request =>
    {
        var expected = NetlogonVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Request.Encode(syntax, request));
        Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
        CheckHostile(operation.Request, syntax, expected);
    };

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = NetlogonVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Response.Encode(syntax, response));
        CheckHostile(operation.Response, syntax, expected);
        var decoded = operation.Response.Decode(syntax, expected);
        Assert.Equal(expected, operation.Response.Encode(syntax, decoded));
        return decoded;
    };

    /// <summary>A stub cut short or with a wrong byte decodes to something, or fails as malformed.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
