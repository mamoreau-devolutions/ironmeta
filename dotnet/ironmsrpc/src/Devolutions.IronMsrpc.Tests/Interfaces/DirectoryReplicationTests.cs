using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DirectoryReplication;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-drsr</c>: its unit tests, and its client against a directory in memory.
/// </summary>
public class DirectoryReplicationTests
{
    private const string Domain = "contoso.example";
    private const string SiteDn = "CN=Default-First-Site-Name,CN=Sites,CN=Configuration,DC=contoso,DC=example";
    private const uint InvalidHandle = 6;
    private const uint InvalidParameter = 87;
    private const uint NoSuchDomain = 1355;

    private static readonly ContextHandle Handle = new(0, GuidOf(1));

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        CheckRequest("Bind", DirectoryReplicationService.Bind, syntax)((
            DirectoryReplicationService.ClientId,
            new DirectoryExtensions(DirectoryCapabilities.Base | DirectoryCapabilities.DomainControllerInfoV2)));
        CheckRequest("Unbind", DirectoryReplicationService.Unbind, syntax)(Handle);
        var names = new CrackNamesRequest
        {
            Offered = DirectoryNameFormat.AccountName,
            Desired = DirectoryNameFormat.DistinguishedName,
            Names = [@"CONTOSO\alice", "b"],
        };
        CheckRequest("CrackNames", DirectoryReplicationService.CrackNames, syntax)((Handle, 1, names));
        var info = new DomainControllerInfoRequest { DomainName = "contoso.com", Level = 2 };
        CheckRequest("DomainControllerInfo", DirectoryReplicationService.GetDomainControllerInfo, syntax)(
            (Handle, 1, info));
    }

    [Fact]
    public void BindBytes()
    {
        var extensions = new DirectoryExtensions(
            DirectoryCapabilities.Base | DirectoryCapabilities.DomainControllerInfoV2);
        var stub = DirectoryReplicationService.Bind.Request.Encode(
            NdrSyntax.Ndr20, (DirectoryReplicationService.ClientId, extensions));

        // The second pointer, the maximum count in front of the structure, the size, then the capabilities.
        Assert.Equal([4, 0, 2, 0, 28, 0, 0, 0, 28, 0, 0, 0, 1, 8, 0, 0], stub[20..36]);
        Assert.Equal(32 + 28, stub.Length);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        var bound = CheckResponse("BindResponse", DirectoryReplicationService.Bind, syntax)(
            (new DirectoryExtensions((DirectoryCapabilities)0x0400_0001), Handle, 0));
        Assert.Equal((DirectoryCapabilities)0x0400_0001, bound.Extensions!.Capabilities);
        Assert.Equal(Handle, bound.Handle);
        Assert.Null(
            CheckResponse("BindDenied", DirectoryReplicationService.Bind, syntax)((null, default, 5)).Extensions);
        CheckResponse("UnbindResponse", DirectoryReplicationService.Unbind, syntax)((default, 0));

        TranslatedName[] names =
        [
            new() { DomainName = "contoso.com", Name = "CN=Administrator,CN=Users,DC=contoso,DC=com" },
            new() { Status = DirectoryNameStatus.NotFound },
        ];
        var translated = CheckResponse("CrackNamesResponse", DirectoryReplicationService.CrackNames, syntax)(
            (1, new() { Result = new() { Items = names } }, 0));
        Assert.Equal(names, translated.Reply.Result!.Items!);
        Assert.Null(
            CheckResponse("CrackNamesFailed", DirectoryReplicationService.CrackNames, syntax)(
                (1, new(), InvalidHandle)).Reply.Result);

        var one = new DomainController
        {
            NetBiosName = "DC1",
            DnsHostName = "dc1.contoso.com",
            SiteName = "Site",
            ComputerObjectName = "CN=DC1",
            ServerObjectName = "CN=DC1,CN=Servers",
            IsPrimary = true,
            IsDirectoryEnabled = true,
        };
        var two = one with
        {
            SiteObjectName = "CN=Site",
            SettingsObjectName = "CN=NTDS Settings",
            IsGlobalCatalog = true,
            SiteObjectGuid = GuidOf(1),
            ComputerObjectGuid = GuidOf(2),
            ServerObjectGuid = GuidOf(3),
            SettingsObjectGuid = GuidOf(4),
        };
        var operation = DirectoryReplicationService.GetDomainControllerInfo;
        var reply = CheckResponse("DomainControllerInfoResponse1", operation, syntax)(
            (1, new DomainControllerInfoReplyV1 { Items = [one] }, 0)).Reply;
        Assert.IsType<DomainControllerInfoReplyV1>(reply);
        Assert.Equal([one], reply.Items!);
        reply = CheckResponse("DomainControllerInfoResponse2", operation, syntax)(
            (2, new DomainControllerInfoReplyV2 { Items = [two, new()] }, 0)).Reply;
        Assert.IsType<DomainControllerInfoReplyV2>(reply);
        Assert.Equal([two, new()], reply.Items!);
        Assert.Null(
            CheckResponse("DomainControllerInfoFailed", operation, syntax)(
                (2, new DomainControllerInfoReplyV2(), NoSuchDomain)).Reply.Items);
    }

    /// <summary>A server may send fewer capabilities than this client knows, or more.</summary>
    [Fact]
    public void ShortExtensions()
    {
        var full = new DirectoryExtensions(DirectoryCapabilities.Base, GuidOf(7), 4242, 3);
        Assert.Equal(28, full.Data.Length);
        Check(28, DirectoryCapabilities.Base, GuidOf(7), 3);
        Check(27, DirectoryCapabilities.Base, GuidOf(7), null);
        Check(20, DirectoryCapabilities.Base, GuidOf(7), null);
        Check(19, DirectoryCapabilities.Base, null, null);
        Check(4, DirectoryCapabilities.Base, null, null);
        Check(3, DirectoryCapabilities.None, null, null);
        Check(0, DirectoryCapabilities.None, null, null);
        full.Data = [.. full.Data, .. new byte[24]];
        Assert.Equal(3u, full.ReplicationEpoch);

        void Check(int length, DirectoryCapabilities capabilities, Guid? site, uint? epoch)
        {
            var extensions = new DirectoryExtensions { Data = full.Data[..length] };
            Assert.Equal(
                (capabilities, site, epoch),
                (extensions.Capabilities, extensions.SiteObjectGuid, extensions.ReplicationEpoch));
        }
    }

    [Fact]
    public void ReadOnlyOpnums()
    {
        ushort[] reading =
        [
            DirectoryReplicationService.Bind.Opnum,
            DirectoryReplicationService.Unbind.Opnum,
            DirectoryReplicationService.CrackNames.Opnum,
            DirectoryReplicationService.GetDomainControllerInfo.Opnum,
        ];
        Assert.Equal([0, 1, 12, 16], reading.Select(o => (int)o));
        Assert.All(reading, o => Assert.Contains(o, DirectoryReplicationService.ReadOnlyOpnums));

        // Replication, its consistency check, what starts or changes it, and the writes.
        Assert.All(
            (ushort[])
            [
                DirectoryReplicationService.GetChangesOpnum,
                23, 2, 4, 5, 6, 7, 10, 13, 14, 15, 17, 18, 20, 22, 25, 26, 27, 28, 29,
            ],
            o => Assert.DoesNotContain(o, DirectoryReplicationService.ReadOnlyOpnums));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task TranslatesNames(NdrSyntax syntax)
    {
        var server = new Directory();
        await using var rpc = await ConnectAsync(server.Service, syntax);
        await using var directory = await new DirectoryReplicationClient(rpc).BindAsync();
        Assert.Equal(Directory.Capabilities, directory.ServerExtensions.Capabilities);
        Assert.Equal(GuidOf(1), directory.ServerExtensions.SiteObjectGuid);
        Assert.Equal(3u, directory.ServerExtensions.ReplicationEpoch);
        Assert.True(server.ClientCapabilities.HasFlag(
            DirectoryCapabilities.DomainControllerInfoV2 | DirectoryCapabilities.StrongEncryption));

        Assert.Equal(
            [
                Found("CN=Alice Smith,CN=Users,DC=contoso,DC=example"),
                Found("CN=Bob,OU=Sales,DC=contoso,DC=example"),
                new() { Status = DirectoryNameStatus.NotFound },
                new() { Status = DirectoryNameStatus.TrustReferral, DomainName = "fabrikam.example" },
            ],
            await directory.TranslateNamesAsync(
                DirectoryNameFormat.AccountName,
                DirectoryNameFormat.DistinguishedName,
                [@"CONTOSO\alice", @"contoso\BOB", @"CONTOSO\nobody", @"FABRIKAM\carol"]));

        // Any format in, a GUID and a principal name out; a computer has no UPN, a user no SPN.
        var alice = GuidOf(10).ToString("B");
        Assert.Equal(
            [Found(alice), Found(GuidOf(11).ToString("B"))],
            await directory.TranslateNamesAsync(
                DirectoryNameFormat.Unknown,
                DirectoryNameFormat.UniqueId,
                ["alice@contoso.example", "contoso.example/Sales/Bob"]));
        Assert.Equal(
            [
                Found("alice@contoso.example"),
                new() { Status = DirectoryNameStatus.NoMapping, DomainName = Domain },
            ],
            await directory.TranslateNamesAsync(
                DirectoryNameFormat.UniqueId,
                DirectoryNameFormat.UserPrincipalName,
                [alice, GuidOf(13).ToString("B")]));
        Assert.Equal(
            [Found(@"CONTOSO\DC1$")],
            await directory.TranslateNamesAsync(
                DirectoryNameFormat.ServicePrincipalName,
                DirectoryNameFormat.AccountName,
                ["ldap/dc1.contoso.example"]));

        // Two objects share a display name.
        Assert.Equal(
            [new() { Status = DirectoryNameStatus.NotUnique }, Found("contoso.example/Users/Alice Smith")],
            await directory.TranslateNamesAsync(
                DirectoryNameFormat.DisplayName, DirectoryNameFormat.CanonicalName, ["Front desk", "Alice Smith"]));

        // No name makes no call: the protocol has no such request.
        var calls = server.Translations;
        Assert.Empty(await directory.TranslateNamesAsync(
            DirectoryNameFormat.AccountName, DirectoryNameFormat.DisplayName, []));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => directory.TranslateNamesAsync(
            DirectoryNameFormat.AccountName, DirectoryNameFormat.DisplayName, new string[10_001]));
        Assert.Equal(calls, server.Translations);
        var many = await directory.TranslateNamesAsync(
            DirectoryNameFormat.AccountName, DirectoryNameFormat.DisplayName, [.. Enumerable.Repeat("x", 10_000)]);
        Assert.Equal(10_000, many.Count);

        static TranslatedName Found(string name) => new() { DomainName = Domain, Name = name };
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task DomainControllersAndHandles(NdrSyntax syntax)
    {
        var server = new Directory();
        await using var rpc = await ConnectAsync(server.Service, syntax);
        var directory = await new DirectoryReplicationClient(rpc).BindAsync();
        var controllers = await directory.GetDomainControllersAsync(Domain);
        Assert.Equal(Directory.Controllers, controllers);
        Assert.Equal(["dc1.contoso.example", "dc2.contoso.example"], controllers.Select(c => c.DnsHostName));
        Assert.Equal([true, false], controllers.Select(c => c.IsPrimary));
        Assert.Equal([true, false], controllers.Select(c => c.IsGlobalCatalog));
        Assert.Equal($"CN=NTDS Settings,CN=DC2,CN=Servers,{SiteDn}", controllers[1].SettingsObjectName);
        Assert.Equal(controllers, await directory.GetDomainControllersAsync("CONTOSO"));
        await FailsAsync(NoSuchDomain, () => directory.GetDomainControllersAsync("fabrikam.example"));

        // Level 1, asked by hand: no site object, nTDSDSA object or global catalog.
        var operation = DirectoryReplicationService.GetDomainControllerInfo;
        var handle = directory.Handle;
        var (version, reply, status) = await rpc.CallAsync(
            operation, (handle, 1u, new DomainControllerInfoRequest { DomainName = Domain, Level = 1 }));
        Assert.Equal((1u, 0u), (version, status));
        Assert.Equal(
            controllers[0] with
            {
                SiteObjectName = null,
                SettingsObjectName = null,
                IsGlobalCatalog = false,
                SiteObjectGuid = default,
                ComputerObjectGuid = default,
                ServerObjectGuid = default,
                SettingsObjectGuid = default,
            },
            reply.Items![0]);

        // The server forgets the handle: the client says so, and closing it does not fail.
        Assert.Equal([handle.Uuid], server.Handles);
        server.Handles.Clear();
        await FailsAsync(InvalidHandle, () => directory.GetDomainControllersAsync(Domain));
        await FailsAsync(InvalidHandle, () => directory.TranslateNamesAsync(
            DirectoryNameFormat.AccountName, DirectoryNameFormat.DisplayName, [@"CONTOSO\alice"]));
        await directory.DisposeAsync();
        await directory.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => directory.GetDomainControllersAsync(Domain));

        // Disposing closes the handle.
        await using (await new DirectoryReplicationClient(rpc).BindAsync())
        {
            Assert.Single(server.Handles);
        }

        Assert.Empty(server.Handles);
        Assert.Equal(InvalidHandle, (await rpc.CallAsync(DirectoryReplicationService.Unbind, handle)).Status);

        // Replication, which the server lacks.
        var fault = await Assert.ThrowsAsync<RpcException>(() => rpc.CallAsync(
            DirectoryReplicationService.Unbind with { Opnum = DirectoryReplicationService.GetChangesOpnum }, handle));
        Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (fault.Error, fault.Status));
    }

    [Fact]
    public async Task HostileServers()
    {
        var bindStatus = 5u;
        CrackNamesReply names = new();
        DomainControllerInfoReply controllers = new DomainControllerInfoReplyV2();
        await using var rpc = await TestServer.ConnectAsync(
            new RpcService(DirectoryReplicationService.Interface)
                .Serve(DirectoryReplicationService.Bind, (_, _) => (null, Handle, bindStatus))
                .Serve(DirectoryReplicationService.Unbind, (_, _) => (default, 0u))
                .Serve(DirectoryReplicationService.CrackNames, (_, _) => (1u, names, 0u))
                .Serve(DirectoryReplicationService.GetDomainControllerInfo, (_, _) => (2u, controllers, 0u)));
        var client = new DirectoryReplicationClient(rpc);
        await FailsAsync(5, () => client.BindAsync());

        // A server without extensions has no capability.
        bindStatus = 0;
        await using var directory = await client.BindAsync();
        Assert.Equal(DirectoryCapabilities.None, directory.ServerExtensions.Capabilities);

        // Another number of names than asked for.
        CrackNamesResult?[] results =
            [null, new(), new() { Items = [] }, new() { Items = [new()] }, new() { Items = [new(), new(), new()] }];
        foreach (var result in results)
        {
            names = new CrackNamesReply { Result = result };
            await Assert.ThrowsAsync<WireFormatException>(() => directory.TranslateNamesAsync(
                DirectoryNameFormat.Unknown, DirectoryNameFormat.UniqueId, ["a", "b"]));
        }

        Assert.Empty(await directory.GetDomainControllersAsync(Domain));
        controllers = new DomainControllerInfoReplyV1 { Items = [new() { NetBiosName = "DC1" }] };
        Assert.Equal("DC1", Assert.Single(await directory.GetDomainControllersAsync(Domain)).NetBiosName);
    }

    private static Guid GuidOf(int number) => new(number, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]);

    /// <summary>A directory in memory, whose objects can be found by all their names.</summary>
    private sealed class Directory
    {
        public const DirectoryCapabilities Capabilities = DirectoryCapabilities.Base
            | DirectoryCapabilities.AsyncReplication
            | DirectoryCapabilities.RemoveApi
            | DirectoryCapabilities.DomainControllerInfoV1
            | DirectoryCapabilities.DomainControllerInfoV2
            | DirectoryCapabilities.GetReplicationInfo;

        public static readonly DomainController[] Controllers =
            [Controller("DC1", true, 100), Controller("DC2", false, 200)];

        private static readonly Dictionary<DirectoryNameFormat, string>[] Objects =
        [
            Names(
                @"CONTOSO\alice", "CN=Alice Smith,CN=Users,DC=contoso,DC=example",
                "contoso.example/Users/Alice Smith", "Alice Smith", 10, upn: "alice@contoso.example"),
            Names(
                @"CONTOSO\bob", "CN=Bob,OU=Sales,DC=contoso,DC=example",
                "contoso.example/Sales/Bob", "Front desk", 11, upn: "bob@contoso.example"),
            Names(
                @"CONTOSO\frontdesk", "CN=Front desk,OU=Sales,DC=contoso,DC=example",
                "contoso.example/Sales/Front desk", "Front desk", 12),
            Names(
                @"CONTOSO\DC1$", "CN=DC1,OU=Domain Controllers,DC=contoso,DC=example",
                "contoso.example/Domain Controllers/DC1", "DC1", 13, spn: "ldap/dc1.contoso.example"),
        ];

        private int _nextHandle = 1000;

        public Directory() => Service = new RpcService(DirectoryReplicationService.Interface)
            .Serve(DirectoryReplicationService.Bind, (_, r) => Bind(r.ClientId, r.Extensions))
            .Serve(DirectoryReplicationService.Unbind, (_, handle) =>
                Handles.Remove(handle.Uuid) ? (default, 0u) : (handle, InvalidHandle))
            .Serve(DirectoryReplicationService.CrackNames, (_, r) => Translate(r.Handle, r.Version, r.Request))
            .Serve(DirectoryReplicationService.GetDomainControllerInfo, (_, r) => GetControllers(r.Handle, r.Request));

        public RpcService Service { get; }

        public HashSet<Guid> Handles { get; } = [];

        public DirectoryCapabilities ClientCapabilities { get; private set; }

        public int Translations { get; private set; }

        private static Dictionary<DirectoryNameFormat, string> Names(
            string account,
            string dn,
            string canonical,
            string display,
            int guid,
            string? upn = null,
            string? spn = null)
        {
            var names = new Dictionary<DirectoryNameFormat, string>
            {
                [DirectoryNameFormat.AccountName] = account,
                [DirectoryNameFormat.DistinguishedName] = dn,
                [DirectoryNameFormat.CanonicalName] = canonical,
                [DirectoryNameFormat.DisplayName] = display,
                [DirectoryNameFormat.UniqueId] = GuidOf(guid).ToString("B"),
            };
            if (upn is not null)
            {
                names[DirectoryNameFormat.UserPrincipalName] = upn;
            }

            if (spn is not null)
            {
                names[DirectoryNameFormat.ServicePrincipalName] = spn;
            }

            return names;
        }

        private static DomainController Controller(string name, bool isPrimary, int guid) => new()
        {
            NetBiosName = name,
            DnsHostName = $"{name.ToLowerInvariant()}.{Domain}",
            SiteName = "Default-First-Site-Name",
            SiteObjectName = SiteDn,
            ComputerObjectName = $"CN={name},OU=Domain Controllers,DC=contoso,DC=example",
            ServerObjectName = $"CN={name},CN=Servers,{SiteDn}",
            SettingsObjectName = $"CN=NTDS Settings,CN={name},CN=Servers,{SiteDn}",
            IsPrimary = isPrimary,
            IsDirectoryEnabled = true,
            IsGlobalCatalog = isPrimary,
            SiteObjectGuid = GuidOf(1),
            ComputerObjectGuid = GuidOf(guid),
            ServerObjectGuid = GuidOf(guid + 1),
            SettingsObjectGuid = GuidOf(guid + 2),
        };

        private static TranslatedName Translate(DirectoryNameFormat offered, DirectoryNameFormat desired, string name)
        {
            var matches = Objects.Where(o => o.Any(n =>
                (offered == DirectoryNameFormat.Unknown || n.Key == offered)
                && n.Value.Equals(name, StringComparison.OrdinalIgnoreCase))).ToArray();
            return matches switch
            {
                [] when name.StartsWith(@"FABRIKAM\", StringComparison.OrdinalIgnoreCase) =>
                    new() { Status = DirectoryNameStatus.TrustReferral, DomainName = "fabrikam.example" },
                [] => new() { Status = DirectoryNameStatus.NotFound },
                [var found] => found.TryGetValue(desired, out var translated)
                    ? new() { DomainName = Domain, Name = translated }
                    : new() { Status = DirectoryNameStatus.NoMapping, DomainName = Domain },
                _ => new() { Status = DirectoryNameStatus.NotUnique },
            };
        }

        private (DirectoryExtensions? Extensions, ContextHandle Handle, uint Status) Bind(
            Guid? clientId, DirectoryExtensions? extensions)
        {
            ClientCapabilities = extensions?.Capabilities ?? DirectoryCapabilities.None;
            if (clientId != DirectoryReplicationService.ClientId
                || !ClientCapabilities.HasFlag(DirectoryCapabilities.Base))
            {
                return (null, default, InvalidParameter);
            }

            var handle = new ContextHandle(0, GuidOf(_nextHandle++));
            Handles.Add(handle.Uuid);
            return (new DirectoryExtensions(Capabilities, GuidOf(1), 4242, 3), handle, 0);
        }

        private (uint Version, CrackNamesReply Reply, uint Status) Translate(
            ContextHandle handle, uint version, CrackNamesRequest request)
        {
            Translations++;
            if (version != 1 || !Handles.Contains(handle.Uuid))
            {
                return (1, new CrackNamesReply(), InvalidHandle);
            }

            TranslatedName[] items =
                [.. (request.Names ?? []).Select(n => Translate(request.Offered, request.Desired, n ?? ""))];
            return (1, new CrackNamesReply { Result = new CrackNamesResult { Items = items } }, 0);
        }

        private (uint Version, DomainControllerInfoReply Reply, uint Status) GetControllers(
            ContextHandle handle, DomainControllerInfoRequest request)
        {
            var isKnown = new[] { Domain, "CONTOSO" }.Contains(request.DomainName, StringComparer.OrdinalIgnoreCase);
            var status = !Handles.Contains(handle.Uuid) ? InvalidHandle
                : !isKnown ? NoSuchDomain
                : request.Level is 1 or 2 ? 0
                : InvalidParameter;
            var items = status == 0 ? Controllers : null;
            return request.Level == 1
                ? (1, new DomainControllerInfoReplyV1 { Items = items }, status)
                : (2, new DomainControllerInfoReplyV2 { Items = items }, status);
        }
    }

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
        var expected = DirectoryReplicationVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Request.Encode(syntax, request));
        Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
        CheckHostile(operation.Request, syntax, expected);
    };

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = DirectoryReplicationVectors.Get(name, syntax);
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
