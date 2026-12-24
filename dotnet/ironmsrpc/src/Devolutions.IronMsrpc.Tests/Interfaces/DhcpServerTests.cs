using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.DhcpServer;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;
using Dhcp = Devolutions.IronMsrpc.Interfaces.DhcpServer.DhcpServerManagement;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The client over NTLM with packet privacy in both syntaxes: the calls of the server test of the Rust crate
/// <c>ironmsrpc-dhcpm</c>, byte for byte, with servers that misbehave, and through a proxy.
/// </summary>
public class DhcpServerTests
{
    private const string ServerName = "testserver";

    private static readonly IPAddress Scope = IPAddress.Parse("192.168.1.0");
    private static readonly IPAddress OtherScope = IPAddress.Parse("10.0.0.0");
    private static readonly IPAddress Mask = IPAddress.Parse("255.255.255.0");
    private static readonly DateTimeOffset EndOfLease = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    /// <summary>What a server does wrong when it lists leases, and how many calls the client makes before it stops.</summary>
    public static TheoryData<string, int> Faults => new()
    {
        { "same handle", 2 },
        { "first handle", 1 },
        { "empty page", 1 },
        { "circle", 3 },
        { "null pointer", 1 },
        { "endless", 1 + ((1 << 20) / 5000) },
    };

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task SameCallsAsRust(NdrSyntax syntax)
    {
        var exchanges = DhcpServerVectors.Get(syntax);
        var differences = new List<string>();
        var services = new[] { Dhcp.Interface, Dhcp.Interface2 }.Select(i => new Replay(i, exchanges, differences));
        await using var rpc = await ConnectAsync(syntax, [.. services]);
        var dhcp = new DhcpClient(rpc) { ServerName = ServerName };
        foreach (var part in (Func<DhcpClient, Task>[])
        [
            ServerAsync, ScopesAsync, LeasesAsync, OptionsAsync, FiltersPoliciesAndFailoverAsync, Ipv6Async,
        ])
        {
            var error = await Record.ExceptionAsync(() => part(dhcp));
            Assert.True(differences.Count == 0, string.Join(Environment.NewLine, differences));
            Assert.Null(error);
        }

        // The connection goes on after a fault.
        var fault = await Assert.ThrowsAsync<RpcException>(() => ToListAsync(dhcp.GetOptionDefinitions6Async()));
        Assert.Equal(RpcError.Fault, fault.Error);
        await dhcp.GetVersionAsync();
        Assert.Empty(exchanges);
    }

    [Theory]
    [MemberData(nameof(Faults))]
    public async Task HostilePages(string fault, int mostCalls)
    {
        var calls = 0;
        var service = new RpcService(Dhcp.Interface2).Serve(Dhcp.EnumLeases, (_, request) =>
        {
            calls++;
            return new()
            {
                Elements = fault switch
                {
                    "empty page" => null,
                    "null pointer" => new DhcpLease?[1],
                    "endless" => new DhcpLease?[5000].Select(_ => new DhcpLease()).ToArray(),
                    _ => [new DhcpLease()],
                },
                ResumeHandle = fault switch
                {
                    "first handle" => 0,
                    "circle" => 1 + (request.ResumeHandle % 2),
                    "endless" => request.ResumeHandle + 1,
                    _ => 7,
                },
                Total = 1,
                Status = DhcpError.MoreData,
            };
        });
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr20, service);
        await Assert.ThrowsAsync<WireFormatException>(async () =>
        {
            await foreach (var _ in new DhcpClient(rpc).GetLeasesAsync(Scope))
            {
            }
        });
        Assert.Equal(mostCalls, calls);
    }

    [Fact]
    public async Task StopsWhereTheCallerDoes()
    {
        var calls = 0;
        var service = new RpcService(Dhcp.Interface2).Serve(Dhcp.EnumLeases, (_, request) =>
        {
            calls++;
            return new()
            {
                Elements = [new DhcpLease(), new DhcpLease()],
                ResumeHandle = request.ResumeHandle + 1,
                Status = request.ResumeHandle < 2 ? DhcpError.MoreData : DhcpError.Success,
            };
        });
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr20, service);
        var leases = new DhcpClient(rpc).GetLeasesAsync();
        await foreach (var _ in leases)
        {
            break;
        }

        // From the start again.
        Assert.Equal(1, calls);
        Assert.Equal(6, (await ToListAsync(leases)).Count);
        Assert.Equal(4, calls);
    }

    [Fact]
    public async Task MissingValues()
    {
        var first = new RpcService(Dhcp.Interface).Serve(Dhcp.GetScope, (_, _) => new());
        var second = new RpcService(Dhcp.Interface2)
            .Serve(Dhcp.GetLease, (_, _) => new())
            .Serve(Dhcp.GetBindings, (_, _) => new());
        await using var rpc = await ConnectAsync(NdrSyntax.Ndr64, first, second);
        var dhcp = new DhcpClient(rpc);
        await Assert.ThrowsAsync<WireFormatException>(() => dhcp.GetScopeAsync(Scope));
        await Assert.ThrowsAsync<WireFormatException>(() => dhcp.FindLeaseAsync(Scope));
        Assert.Empty(await dhcp.GetBindingsAsync());
    }

    /// <summary>The policies that a gateway may have for a console that only looks, and for an administrator.</summary>
    [Fact]
    public async Task ThroughAProxy()
    {
        var acted = 0;
        var first = new RpcService(Dhcp.Interface)
            .Serve(Dhcp.EnumScopes, (_, _) => new() { Elements = [Scope], ResumeHandle = 1 })
            .Serve(Dhcp.GetScope, (_, _) => new() { Value = DhcpScope.Create(Scope, Mask, "Office") })
            .Serve(Dhcp.CreateScope, (_, _) => Act())
            .Serve(Dhcp.DeleteScope, (_, _) => Act())
            .Serve(Dhcp.DeleteLease, (_, _) => Act());
        var second = new RpcService(Dhcp.Interface2)
            .Serve(Dhcp.EnumLeases, (_, _) => new() { Elements = [new DhcpLease()] })
            .Serve(Dhcp.AddElement, (_, _) => Act())
            .Serve(Dhcp.EnumFailoverRelationships, (_, _) => new()
            {
                Elements = [new() { Name = "pair", SharedSecret = "secret" }],
            });
        var server = new RpcServer([first, second]);
        var scope = DhcpScope.Create(Scope, Mask, "Office");

        var readOnly = new RpcPolicy()
            .RequireAuthLevel(AuthLevel.PacketPrivacy)
            .AllowOperations(Dhcp.Interface, Dhcp.Operations.Reading)
            .AllowOperations(Dhcp.Interface2, Dhcp.Operations2.Reading);
        await using (var rpc = await ConnectThroughProxyAsync(server, readOnly))
        {
            var reader = new DhcpClient(rpc);
            Assert.Equal("Office", Assert.Single(await reader.GetScopesAsync()).Name);
            Assert.Single(await ToListAsync(reader.GetLeasesAsync(Scope)));
            Func<Task>[] calls =
            [
                () => reader.CreateScopeAsync(scope),
                () => reader.DeleteScopeAsync(Scope, withLeases: true),
                () => reader.DeleteLeaseAsync(Host(1)),
                () => reader.AddReservationAsync(Scope, Reservation(5)),

                // These answers have a secret.
                () => ToListAsync(reader.GetFailoverRelationshipsAsync()),
            ];
            foreach (var call in calls)
            {
                var error = await Assert.ThrowsAsync<RpcException>(call);
                Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
            }
        }

        Assert.Equal(0, acted);
        var full = new RpcPolicy()
            .RequireAuthLevel(AuthLevel.PacketPrivacy)
            .AllowInterface(Dhcp.Interface)
            .AllowInterface(Dhcp.Interface2);
        await using (var rpc = await ConnectThroughProxyAsync(server, full))
        {
            var administrator = new DhcpClient(rpc);
            await administrator.CreateScopeAsync(scope);
            await administrator.DeleteScopeAsync(Scope, withLeases: true);
            var relationship = Assert.Single(await ToListAsync(administrator.GetFailoverRelationshipsAsync()));
            Assert.Equal("pair", relationship.Name);
            Assert.Null(relationship.SharedSecret);
        }

        Assert.Equal(2, acted);

        uint Act()
        {
            acted++;
            return DhcpError.Success;
        }
    }

    /// <summary>The lists have what the client calls, and every operation once.</summary>
    [Fact]
    public void Operations()
    {
        Assert.Equal(
            Enumerable.Range(0, 51).Select(i => (ushort)i),
            Dhcp.Operations.Reading.Concat(Dhcp.Operations.Acting).Order());
        var all = Dhcp.Operations2.Reading.Concat(Dhcp.Operations2.Acting).Concat(Dhcp.SecretOperations).ToList();
        Assert.Equal(all.Count, all.Distinct().Count());
        var fields = typeof(Dhcp).GetFields().Where(f => f.FieldType.Name == "RpcOperation`2").ToList();
        Assert.Equal(70, fields.Count);
        foreach (var field in fields)
        {
            var operation = field.GetValue(null)!;
            var opnum = (ushort)operation.GetType().GetProperty("Opnum")!.GetValue(operation)!;
            var isFirst = operation.GetType().GetProperty("Interface")!.GetValue(operation)!.Equals(Dhcp.Interface);
            var isReading = field.Name.StartsWith("Get", StringComparison.Ordinal)
                || field.Name.StartsWith("Enum", StringComparison.Ordinal)
                || field.Name.StartsWith("Query", StringComparison.Ordinal);
            var operations = isFirst ? Dhcp.Operations : Dhcp.Operations2;
            Assert.True(
                (isReading ? operations.Reading : operations.Acting).Contains(opnum)
                || (!isFirst && isReading && Dhcp.SecretOperations.Contains(opnum)),
                field.Name);
        }
    }

    private static async Task ServerAsync(DhcpClient dhcp)
    {
        var version = await dhcp.GetVersionAsync();
        Assert.Equal((10u, "Windows Server 2016"), (version.Major, version.Release));
        await dhcp.SetPingRetriesAsync(2);
        var configuration = await dhcp.GetConfigurationAsync();
        Assert.Equal((2u, 60u), (configuration.PingRetries, configuration.BackupInterval));
        Assert.Equal("dhcp.mdb", configuration.DatabaseName);
        Assert.Equal("a,b,c\0", string.Concat(configuration.BootTable.Select(c => (char)c)));
        Assert.True(configuration.HasAuditLog);
        Assert.Equal(new DhcpAttributeValue.Flag(1), await dhcp.GetAttributeAsync(DhcpAttributeId.IsAdministrator));
        var log = await dhcp.GetAuditLogAsync();
        Assert.Equal(@"C:\Windows\System32\dhcp", log.Folder);
        Assert.Equal((50u, 70u, 20u), (log.DiskCheckInterval, log.MaximumSize, log.MinimumSpaceOnDisk));
        var binding = Assert.Single(await dhcp.GetBindingsAsync());
        Assert.Equal((true, Host(2), "Ethernet"), (binding.IsBound, binding.Address, binding.Description));
        Assert.Equal(16, binding.InterfaceId.Length);
    }

    private static async Task ScopesAsync(DhcpClient dhcp)
    {
        Assert.Empty(await dhcp.GetScopesAsync());
        var scope = DhcpScope.Create(Host(77), Mask, "Office", "First floor");
        Assert.Equal(Scope, scope.Address);
        await dhcp.CreateScopeAsync(scope);
        await FailsAsync(DhcpError.SubnetExists, () => dhcp.CreateScopeAsync(scope));
        for (byte i = 0; i < 4; i++)
        {
            var lab = DhcpScope.Create(new([10, 0, i, 0]), Mask, $"Lab {i}");
            lab.IsActive = true;
            await dhcp.CreateScopeAsync(lab);
        }

        // Three pages.
        var scopes = await dhcp.GetScopesAsync();
        Assert.Equal(5, scopes.Count);
        Assert.Equal(("Office", "First floor", Mask), (scopes[4].Name, scopes[4].Comment, scopes[4].SubnetMask));
        Assert.Equal((true, false), (scopes[0].IsActive, scopes[4].IsActive));

        await dhcp.SetScopeActiveAsync(Scope, true);
        Assert.True((await dhcp.GetScopeAsync(Scope)).IsActive);
        var range = new DhcpScopeRange { Start = Host(10), End = Host(200), ClientTypes = DhcpClientTypes.Both };
        await dhcp.SetRangeAsync(Scope, range);
        var read = Assert.Single(await dhcp.GetRangesAsync(Scope));
        AssertSame(DhcpScopeRange.Ndr, range, read);
        Assert.Equal(DhcpClientTypes.Both, read.ClientTypes);
        await dhcp.RemoveRangeAsync(Scope, range);
        range.ClientTypes = DhcpClientTypes.Dhcp;
        await dhcp.SetRangeAsync(Scope, range);
        var backwards = new DhcpScopeRange { Start = Host(10), End = Host(9) };
        await FailsAsync(DhcpError.InvalidRange, () => dhcp.SetRangeAsync(Scope, backwards));

        DhcpRange[] exclusions =
            [.. Enumerable.Range(2, 5).Select(i => new DhcpRange(Host(i * 10), Host((i * 10) + 1)))];
        foreach (var exclusion in exclusions)
        {
            await dhcp.AddExclusionAsync(Scope, exclusion);
        }

        Assert.Equal(exclusions, await dhcp.GetExclusionsAsync(Scope));
        await dhcp.RemoveExclusionAsync(Scope, exclusions[0]);
        Assert.Equal(exclusions[1..], await dhcp.GetExclusionsAsync(Scope));

        await dhcp.SetSuperscopeAsync(Scope, "Building");
        await dhcp.SetSuperscopeAsync(OtherScope, "Building");
        var superscope = Assert.Single(await dhcp.GetSuperscopesAsync());
        Assert.Equal("Building", superscope.Name);
        Assert.Equal([OtherScope, Scope], superscope.Scopes);
        await dhcp.SetSuperscopeAsync(Scope, null);
        Assert.Equal([OtherScope], Assert.Single(await dhcp.GetSuperscopesAsync()).Scopes);
        await dhcp.DeleteSuperscopeAsync("Building");
        Assert.Empty(await dhcp.GetSuperscopesAsync());

        var statistics = await dhcp.GetStatisticsAsync();
        Assert.Equal((7u, 5), (statistics.Acks, statistics.Scopes.Length));
        var usage = statistics.Scopes[4];
        Assert.Equal((Scope, 1u, 2u, 3u), (usage.Scope, usage.InUse, usage.Free, usage.PendingOffers));
        var last = IPAddress.Parse("10.0.3.0");
        await FailsAsync(DhcpError.ElementCantRemove, () => dhcp.DeleteScopeAsync(last));
        await dhcp.DeleteScopeAsync(last, withLeases: true);
        await FailsAsync(DhcpError.SubnetNotPresent, () => dhcp.GetScopeAsync(last));
    }

    private static async Task LeasesAsync(DhcpClient dhcp)
    {
        var reservation = Reservation(50);
        await dhcp.AddReservationAsync(Scope, reservation);
        await FailsAsync(DhcpError.ReservedIPExists, () => dhcp.AddReservationAsync(Scope, reservation));
        await dhcp.DescribeClientAsync(Host(50), "printer", null);

        // Without the scope that the server puts in front of the identifier.
        var reserved = Assert.Single(await ToListAsync(dhcp.GetReservationsAsync(Scope)));
        AssertSame(DhcpReservation.Ndr, reservation, reserved);

        var leases = await ToListAsync(dhcp.GetLeasesAsync(Scope));
        Assert.Equal(5, leases.Count);
        Assert.Equal((Host(1), "host1", Scope), (leases[0].Address, leases[0].Name, leases[0].Scope));
        Assert.Equal(Mac(1), leases[0].Client.HardwareAddress);
        Assert.Equal("00-15-5D-00-00-01", leases[0].Client.ToString());
        Assert.Equal(EndOfLease, leases[0].Ends.Value);
        Assert.Equal(DhcpTime.From(EndOfLease), leases[0].Ends);
        Assert.Equal(DhcpAddressState.Active, leases[0].State);
        Assert.Equal("printer", leases[4].Name);
        Assert.True(leases[4].Ends.IsNone);
        Assert.Equal((true, false), (leases[4].IsReservation, leases[0].IsReservation));
        Assert.Equal(5, (await ToListAsync(dhcp.GetLeasesAsync())).Count);
        Assert.Equal(5, (await ToListAsync(dhcp.GetLeasesV5Async())).Count);
        Assert.Empty(await ToListAsync(dhcp.GetLeasesAsync(IPAddress.Parse("172.16.0.0"))));

        AssertSame(DhcpLease.Ndr, leases[1], (await dhcp.FindLeaseAsync(Host(2)))!);
        var found = await dhcp.FindLeaseAsync(DhcpSearch.Client(new(Mac(3)), Scope));
        AssertSame(DhcpLease.Ndr, leases[2], found!);
        await dhcp.DeleteLeaseAsync(Host(2));
        Assert.Null(await dhcp.FindLeaseAsync(Host(2)));
        await FailsAsync(DhcpError.JetError, () => dhcp.DeleteLeaseAsync(Host(2)));
        await FailsAsync(DhcpError.ReservedClient, () => dhcp.DeleteLeaseAsync(Host(50)));
        Assert.Equal([Host(2)], await dhcp.GetFreeAddressesAsync(Scope));
        Assert.Equal([Host(2)], await dhcp.GetFreeAddressesAsync(Scope, uint.MaxValue));

        await dhcp.RemoveReservationAsync(Scope, reservation);
        Assert.Empty(await ToListAsync(dhcp.GetReservationsAsync(Scope)));
        Assert.Null(await dhcp.FindLeaseAsync(Host(50)));
    }

    private static async Task OptionsAsync(DhcpClient dhcp)
    {
        DhcpOptionDefinition[] definitions =
        [
            Define(3, "Router", new DhcpOptionItem.Address(IPAddress.Any)),
            Define(6, "DNS Servers", new DhcpOptionItem.Address(IPAddress.Any)),
            Define(15, "DNS Domain Name", new DhcpOptionItem.Text("")),
            Define(51, "Lease", new DhcpOptionItem.Dword(0)),
            Define(121, "Classless Static Routes", new DhcpOptionItem.Binary([0])),
            Define(200, "Site", new DhcpOptionItem.Byte(0)),
        ];
        foreach (var definition in definitions)
        {
            await dhcp.DefineOptionAsync(definition);
        }

        var defined = await ToListAsync(dhcp.GetOptionDefinitionsAsync());
        Assert.Equal(definitions.Length, defined.Count);
        Assert.All(defined, (d, i) => AssertSame(DhcpOptionDefinition.Ndr, definitions[i], d));
        await dhcp.UndefineOptionAsync(200);
        var site = new DhcpOption(200, new DhcpOptionItem.Byte(1));
        await FailsAsync(DhcpError.OptionNotPresent, () => dhcp.SetOptionAsync(DhcpOptionLevel.Server, site));

        Assert.Equal("RRAS"u8.ToArray(), Assert.Single(await ToListAsync(dhcp.GetClassesAsync())).Data);

        var scope = new DhcpOptionLevel.Scope(Scope);
        var reservation = new DhcpOptionLevel.Reservation(Scope, Host(50));
        var route = new DhcpClasslessRoute(OtherScope, 8, Host(1));
        DhcpOption[] options =
        [
            DhcpOption.Routers(Host(1)),
            DhcpOption.DnsServers(Host(2), Host(3)),
            DhcpOption.DomainName("example.com"),
            DhcpOption.LeaseTime(TimeSpan.FromDays(1)),
            DhcpOption.ClasslessRoutes(route),
        ];
        foreach (var option in options)
        {
            await dhcp.SetOptionAsync(scope, option);
        }

        await dhcp.SetOptionAsync(DhcpOptionLevel.Server, options[2]);
        await dhcp.SetOptionAsync(reservation, DhcpOption.Routers(Host(254)));
        var read = await ToListAsync(dhcp.GetOptionsAsync(scope));
        Assert.Equal(options.Select(o => o.Id), read.Select(o => o.Id));
        Assert.Equal([Host(2), Host(3)], read[1].Addresses);
        Assert.Equal("example.com", read[2].Text);
        Assert.Equal(86400u, read[3].Number);
        Assert.Equal([route], DhcpClasslessRoute.Decode(read[4].Bytes));
        Assert.Equal("example.com", Assert.Single(await ToListAsync(dhcp.GetOptionsAsync(DhcpOptionLevel.Server))).Text);
        Assert.Equal([Host(254)], Assert.Single(await ToListAsync(dhcp.GetOptionsAsync(reservation))).Addresses);
        Assert.Equal([Host(1)], (await dhcp.FindOptionAsync(scope, DhcpOptionId.Routers))!.Addresses);
        await dhcp.RemoveOptionAsync(scope, DhcpOptionId.Routers);
        Assert.Null(await dhcp.FindOptionAsync(scope, DhcpOptionId.Routers));
        await FailsAsync(DhcpError.OptionNotPresent, () => dhcp.RemoveOptionAsync(scope, DhcpOptionId.Routers));

        static DhcpOptionDefinition Define(uint id, string name, DhcpOptionItem value) =>
            new() { Id = id, Name = name, IsArray = id is 3 or 6, DefaultValue = [value] };
    }

    private static async Task FiltersPoliciesAndFailoverAsync(DhcpClient dhcp)
    {
        await dhcp.SetFilterSettingsAsync(new() { UsesDenyList = true });
        var settings = await dhcp.GetFilterSettingsAsync();
        Assert.Equal((false, true), (settings.UsesAllowList, settings.UsesDenyList));
        DhcpFilter[] filters =
        [
            .. Enumerable.Range(0, 5).Select(i => new DhcpFilter
            {
                Pattern = new(Mac(i)),
                Comment = $"machine {i}",
                List = DhcpFilterList.Deny,
            }),
        ];
        foreach (var filter in filters)
        {
            await dhcp.AddFilterAsync(filter);
        }

        Assert.Equal(filters.Select(Key), (await ToListAsync(dhcp.GetFiltersAsync(DhcpFilterList.Deny))).Select(Key));
        var allowed = new DhcpFilter
        {
            Pattern = filters[0].Pattern,
            Comment = filters[0].Comment,
            List = DhcpFilterList.Allow,
        };
        await dhcp.AddFilterAsync(allowed);
        Assert.Equal(
            filters[1..].Select(Key), (await ToListAsync(dhcp.GetFiltersAsync(DhcpFilterList.Deny))).Select(Key));
        await dhcp.DeleteFilterAsync(filters[0].Pattern);
        Assert.Empty(await ToListAsync(dhcp.GetFiltersAsync(DhcpFilterList.Allow)));

        await dhcp.SetPoliciesEnforcedAsync(null, true);
        Assert.True(await dhcp.ArePoliciesEnforcedAsync(null));
        var policy = new DhcpPolicy
        {
            Name = "Phones",
            Scope = Scope,
            ProcessingOrder = 1,
            Conditions =
            [
                new()
                {
                    Attribute = DhcpPolicyAttribute.HardwareAddress,
                    Comparison = DhcpPolicyComparison.BeginsWith,
                    Value = [0, 0x15, 0x5D],
                },
            ],
            Expressions = [new()],
            Ranges = [new(Host(10), Host(20))],
            IsEnabled = true,
        };
        await dhcp.CreatePolicyAsync(policy);
        CheckPolicy(await dhcp.GetPolicyAsync(Scope, "Phones"));
        CheckPolicy(Assert.Single(await ToListAsync(dhcp.GetPoliciesAsync(Scope))));
        await dhcp.DeletePolicyAsync(Scope, "Phones");
        Assert.Empty(await ToListAsync(dhcp.GetPoliciesAsync(Scope)));
        await FailsAsync(DhcpError.PolicyNotFound, () => dhcp.GetPolicyAsync(Scope, "Phones"));

        CheckRelationship(await dhcp.GetFailoverRelationshipAsync("pair"));
        CheckRelationship(await dhcp.GetScopeFailoverRelationshipAsync(Scope));
        CheckRelationship(Assert.Single(await ToListAsync(dhcp.GetFailoverRelationshipsAsync())));
        Assert.Equal(11u, (await dhcp.GetFailoverStatisticsAsync(Scope)).Addresses);

        static (DhcpHardwarePattern Pattern, string? Comment, DhcpFilterList List) Key(DhcpFilter filter) =>
            (filter.Pattern, filter.Comment, filter.List);

        static void CheckPolicy(DhcpPolicy read)
        {
            Assert.Equal(("Phones", Scope, 1u, true), (read.Name, read.Scope, read.ProcessingOrder, read.IsEnabled));
            var condition = Assert.Single(read.Conditions);
            Assert.Equal(DhcpPolicyComparison.BeginsWith, condition.Comparison);
            Assert.Equal([0, 0x15, 0x5D], condition.Value);
            Assert.False(Assert.Single(read.Expressions).IsAnd);
            Assert.Equal([new(Host(10), Host(20))], read.Ranges);
            Assert.False(read.IsServerPolicy);
        }

        static void CheckRelationship(DhcpFailoverRelationship read)
        {
            Assert.Equal((Host(2), Host(3)), (read.PrimaryServer, read.SecondaryServer));
            Assert.Equal((DhcpFailoverState.Normal, true, (byte)50), (read.State, read.IsPrimary, read.Percentage));
            Assert.Equal([Scope], read.Scopes);
            Assert.Null(read.SharedSecret);
        }
    }

    private static async Task Ipv6Async(DhcpClient dhcp)
    {
        var prefix = IPAddress.Parse("2001:db8:0:1::");
        var scope = new DhcpScope6 { Prefix = prefix, Name = "Office", Preference = 3 };
        await dhcp.CreateScope6Async(scope);
        scope = await dhcp.GetScope6Async(prefix);
        scope.State = DhcpScopeState.Enabled;
        await dhcp.UpdateScope6Async(scope);
        scope = Assert.Single(await dhcp.GetScopes6Async());
        Assert.Equal((prefix, (ushort)3, 64u), (scope.Prefix, scope.Preference, scope.PrefixLength));
        Assert.Equal(DhcpScopeState.Enabled, scope.State);

        var exclusion = new DhcpRange(IPAddress.Parse("2001:db8:0:1::1"), IPAddress.Parse("2001:db8:0:1::ff"));
        await dhcp.AddExclusion6Async(prefix, exclusion);
        Assert.Equal([exclusion], await dhcp.GetExclusions6Async(prefix));
        await dhcp.RemoveExclusion6Async(prefix, exclusion);
        Assert.Empty(await dhcp.GetExclusions6Async(prefix));
        DhcpReservation6[] reservations =
        [
            .. Enumerable.Range(0, 5).Select(i => new DhcpReservation6
            {
                Address = IPAddress.Parse($"2001:db8:0:1::1:{i}"),
                Client = new([0, 1, 0, 1, (byte)i]),
                Iaid = 7,
            }),
        ];
        foreach (var reservation in reservations)
        {
            await dhcp.AddReservation6Async(prefix, reservation);
        }

        Assert.Equal(
            reservations.Select(r => (r.Address, r.Client, r.Iaid)),
            (await ToListAsync(dhcp.GetReservations6Async(prefix))).Select(r => (r.Address, r.Client, r.Iaid)));
        await dhcp.RemoveReservation6Async(prefix, reservations[4]);
        Assert.Equal(4, (await ToListAsync(dhcp.GetReservations6Async(prefix))).Count);
        var leases = await ToListAsync(dhcp.GetLeases6Async(prefix));
        Assert.Equal(5, leases.Count);
        Assert.Equal((reservations[3].Address, 7u), (leases[3].Address, leases[3].Iaid));
        await dhcp.DeleteLease6Async(leases[0].Address);
        Assert.Null(await dhcp.FindLease6Async(leases[0].Address));
        Assert.Equal(leases[1].Client, (await dhcp.FindLease6Async(leases[1].Address))!.Client);

        var level = new DhcpOptionLevel.Scope(prefix);
        await dhcp.SetOption6Async(level, DhcpOption.DnsServers6(IPAddress.IPv6Loopback));
        Assert.Equal([IPAddress.IPv6Loopback], Assert.Single(await ToListAsync(dhcp.GetOptions6Async(level))).Addresses);
        Assert.Empty(await ToListAsync(dhcp.GetOptions6Async(DhcpOptionLevel.Server)));
        await dhcp.RemoveOption6Async(level, DhcpOptionId.DnsServers6);
        Assert.Empty(await ToListAsync(dhcp.GetOptions6Async(level)));
        Assert.Equal(1_036_800u, (await dhcp.GetConfiguration6Async(DhcpOptionLevel.Server)).ValidLifetime);
        Assert.Equal(ulong.MaxValue, Assert.Single((await dhcp.GetStatistics6Async()).Scopes).Free);
        await dhcp.DeleteScope6Async(prefix, withLeases: true);
        Assert.Empty(await dhcp.GetScopes6Async());
    }

    /// <summary>The same bytes, which have every field.</summary>
    private static void AssertSame<T>(NdrType<T> type, T expected, T actual)
    {
        Assert.Equal(Encode(expected), Encode(actual));

        byte[] Encode(T value)
        {
            var encoder = new NdrEncoder(NdrSyntax.Ndr20);
            encoder.WriteValue(type, value);
            return encoder.ToArray();
        }
    }

    private static IPAddress Host(int last) => new([192, 168, 1, (byte)last]);

    private static byte[] Mac(int last) => [0x00, 0x15, 0x5D, 0, 0, (byte)last];

    private static DhcpReservation Reservation(byte last) => new() { Address = Host(last), Client = new(Mac(last)) };

    private static async Task<List<T>> ToListAsync<T>(IAsyncEnumerable<T> items)
    {
        var list = new List<T>();
        await foreach (var item in items)
        {
            list.Add(item);
        }

        return list;
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    private static async Task<RpcClient> ConnectAsync(NdrSyntax syntax, params IRpcService[] services)
    {
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig([.. services.Select(s => s.Interface)])
        {
            Ndr64 = syntax == NdrSyntax.Ndr64,
            AuthLevel = AuthLevel.PacketPrivacy,
        };
        var rpc = await TestServer.ConnectAsync(new RpcServer(services, options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(services[0].Interface).Syntax);
        return rpc;
    }

    /// <summary>Through a proxy that ends the authentication of the client and opens its own connection.</summary>
    private static async Task<RpcClient> ConnectThroughProxyAsync(RpcServer server, RpcPolicy policy)
    {
        var (client, proxy) = DuplexStream.Create();
        var options = new RpcServerOptions
        {
            Accounts = [ProxyFixture.Bob],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };

        // It ends with the connection, however it ends.
        _ = RpcProxy.TerminateAsync(
            new StreamTransport(proxy),
            (_, bound, _) => TestServer.ConnectAsync(
                server, new Devolutions.IronMsrpc.Connector.Binder(new BindConfig([.. bound]) { Ndr64 = false })),
            options,
            policy.CreateFilter()).ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
        var binder = ProxyFixture.BinderFor(
            ProxyFixture.Bob, AuthLevel.PacketPrivacy, Dhcp.Interface, Dhcp.Interface2);
        return await RpcClient.BindAsync(new StreamTransport(client), binder).WaitAsync(EchoService.Limit);
    }

    /// <summary>Expects the requests of a conversation, which both interfaces share, and gives its answers.</summary>
    private sealed class Replay(
        SyntaxId syntax, Queue<DhcpServerVectors.Exchange> exchanges, List<string> differences) : IRpcService
    {
        public SyntaxId Interface => syntax;

        public ValueTask<byte[]> CallAsync(
            RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
        {
            if (call.Opnum == Dhcp.EnumOptions6.Opnum && syntax == Dhcp.Interface2)
            {
                throw RpcException.Fault("not in this version", RpcStatus.NcaSOpRngError);
            }

            // The transport adds zeros for its alignment.
            var next = exchanges.Peek();
            var padding = stub.Length - next.Request.Length;
            if (next.Opnum != call.Opnum
                || padding is < 0 or >= 16
                || !stub.Span.StartsWith(next.Request)
                || stub.Span[^padding..].ContainsAnyExcept((byte)0))
            {
                differences.Add(
                    $"{next.Name} {Convert.ToHexString(next.Request)}, not opnum {call.Opnum} "
                    + Convert.ToHexString(stub.Span));
                throw RpcException.Fault("another call", RpcStatus.ErrorAccessDenied);
            }

            exchanges.Dequeue();
            return ValueTask.FromResult(next.Response);
        }
    }
}
