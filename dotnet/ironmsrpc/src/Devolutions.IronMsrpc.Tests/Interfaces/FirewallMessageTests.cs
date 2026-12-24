using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Firewall;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The bytes and the values that the tests of the Rust crate <c>ironmsrpc-fasp</c> have, and answers that are damaged.
/// </summary>
public class FirewallMessageTests
{
    private const string HandleHex = "000000000102030405060708090A0B0C0D0E0F10";

    private static readonly ContextHandle Handle = new(0, new Guid("04030201-0605-0807-090a-0b0c0d0e0f10"));

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Fact]
    public void RequestBytes()
    {
        CheckRequest(
            FirewallManagement.OpenStore,
            new() { Version = 0x021F, Store = FirewallStoreKind.Local, Access = FirewallAccess.ReadWrite },
            "1F02 0200 0200 0000 00000000",
            "1F02 0000 02000000 02000000 00000000");
        var list = $"{HandleHex} 0000FFFF FFFFFF7F 0100";
        CheckRequest(
            FirewallManagement.Rules[FirewallRuleFormat.V231].List,
            new()
            {
                Handle = Handle,
                Statuses = FirewallRuleStatus.All,
                Profiles = FirewallProfiles.All,
                Flags = FirewallListFlags.ResolveName,
            },
            list,
            list);
        CheckRequest(
            FirewallManagement.DeleteRule,
            new() { Handle = Handle, Id = "ab" },
            $"{HandleHex} 03000000 00000000 03000000 6100 6200 0000",
            $"{HandleHex} 00000000 0300000000000000 0000000000000000 0300000000000000 6100 6200 0000");
        CheckRequest(
            FirewallManagement.GetSettingWithOrigin,
            new()
            {
                Handle = Handle,
                Setting = FirewallProfileSetting.EnableFirewall,
                Profile = FirewallProfiles.Public,
                Size = 8,
            },
            $"{HandleHex} 0100 0000 04000000 00000000 00000200 08000000 00000000 00000000 08000000 00000000",
            $"{HandleHex} 01000000 04000000 00000000 0000020000000000 0800000000000000 0000000000000000"
            + "0000000000000000 08000000 00000000");
        CheckRequest(
            FirewallManagement.SetSetting,
            new()
            {
                Handle = Handle,
                Setting = FirewallProfileSetting.LogDroppedPackets,
                Profile = FirewallProfiles.Public,
                Value = new FirewallSettingValue.Number(1),
            },
            $"{HandleHex} 0500 0000 04000000 0500 0000 00000200 01000000 04000000",
            $"{HandleHex} 05000000 04000000 00000000 05000000 00000000 0000020000000000 01000000 04000000");
    }

    /// <summary>All the structures of a rule, as the Rust crate writes them.</summary>
    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void SameRulesAsRust(NdrSyntax syntax)
    {
        var formats = new List<FirewallRuleFormat>();
        foreach (var (format, stub) in FirewallVectors.Get(syntax))
        {
            formats.Add(format);
            var response = FirewallManagement.Rules[format].List.Response;
            var read = response.Decode(syntax, stub);
            Assert.Equal(["{1}", "{2}", "{3}"], read.Items.Select(r => r.Id));
            CheckFullRule(format, read.Items[0]);
            var icmp = Assert.IsType<FirewallProtocol.IcmpV6>(read.Items[1].Protocol);
            Assert.Equal([new FirewallIcmpType(128)], icmp.Types);
            Assert.Equal(new FirewallProtocol.Other(47), read.Items[2].Protocol);
            Assert.Equal(FirewallDirection.Outbound, read.Items[2].Direction);
            Assert.Equal(format, read.Items[0].Format);
            Assert.Equal(Convert.ToHexString(stub), Convert.ToHexString(response.Encode(syntax, read)));

            // Cut anywhere, it is an error.
            for (var end = 0; end < stub.Length; end += 7)
            {
                Assert.ThrowsAny<WireFormatException>(() => response.Decode(syntax, stub.AsMemory(0, end)));
            }

            // An older structure has no room for the rule.
            foreach (var older in formats.Where(f => f < format))
            {
                Assert.Throws<ArgumentException>(
                    () => FirewallManagement.Rules[older].List.Response.Encode(syntax, new() { Items = [read.Items[0]] }));
            }
        }

        Assert.Equal(Enum.GetValues<FirewallRuleFormat>(), formats);
    }

    /// <summary>A long list neither overflows the stack nor takes more than its count.</summary>
    [Fact]
    public void LongLists()
    {
        const int Count = 20_000;
        var response = FirewallManagement.Rules[FirewallRuleFormat.V233].List.Response;
        var rules = Enumerable.Range(0, Count).Select(i => Rule($"{i}")).ToArray();
        var stub = response.Encode(NdrSyntax.Ndr64, new() { Items = rules });
        Assert.Equal(rules.Select(r => r.Id), response.Decode(NdrSyntax.Ndr64, stub).Items.Select(r => r.Id));
        foreach (var count in (uint[])[0, 1, Count - 1, Count + 1, 1 << 17, uint.MaxValue])
        {
            BitConverter.TryWriteBytes(stub, count);
            Assert.ThrowsAny<WireFormatException>(() => response.Decode(NdrSyntax.Ndr64, stub));
        }
    }

    [Theory]

    // Another rule, in the place of the texts of this one.
    [InlineData(8, "01")]

    // No list at all, then no identifier.
    [InlineData(4, "00000000")]
    [InlineData(16, "00000000")]

    // The conditions of UDP, or of a protocol without conditions, for TCP.
    [InlineData(36, "11")]
    [InlineData(36, "2F")]
    [InlineData(34, "11")]

    // Ports that are announced and not there, or there and not announced: the rule would look wider.
    [InlineData(44, "02")]
    [InlineData(44, "00")]
    [InlineData(48, "00000000")]
    [InlineData(44, "FFFFFFFF")]
    public void ForgedRules(int offset, string hex)
    {
        var response = FirewallManagement.Rules[FirewallRuleFormat.V20].List.Response;
        var rule = Rule("A");
        rule.Protocol = FirewallProtocol.TcpTo(80);
        var stub = response.Encode(NdrSyntax.Ndr20, new() { Items = [rule] });
        Assert.Single(response.Decode(NdrSyntax.Ndr20, stub).Items);
        Convert.FromHexString(hex).CopyTo(stub, offset);
        Assert.ThrowsAny<WireFormatException>(() => response.Decode(NdrSyntax.Ndr20, stub));
    }

    /// <summary>The server must not get another rule than the caller has.</summary>
    [Fact]
    public void WhatCannotBeWritten()
    {
        var written = Rule("{1}").ToWrite(0x021F);
        Assert.Equal((0x021F, false), (written.SchemaVersion, written.IsEnabled));

        // A rule of a group policy, read back.
        var (_, stub) = FirewallVectors.Get(NdrSyntax.Ndr20).Single(v => v.Format == FirewallRuleFormat.V231);
        var stored = FirewallManagement.Rules[FirewallRuleFormat.V231].List.Response.Decode(NdrSyntax.Ndr20, stub).Items[0];
        written = stored.ToWrite(0x021F);
        Assert.Equal((null, 0u, null), (written.Metadata, written.Reserved, written.GpoName));
        Assert.Equal(stored.Flags, written.Flags);
        Assert.NotNull(stored.Metadata);
        Refused(stored, 0x021B);

        // A condition of a later version takes the rule to this version.
        var old = Rule("{1}");
        old.SchemaVersion = 0x0200;
        old.LocalUsers = "O:LSD:(A;;CC;;;S-1-5-3)";
        Assert.Equal(0x0214, old.ToWrite(0x021F).SchemaVersion);
        Refused(old, 0x020A);

        foreach (var change in (Action<FirewallRule>[])
        [
            r => r.Status = FirewallRuleStatus.PartiallyIgnored,
            r => r.SchemaVersion = 0x021F,
            r => r.Name = "a\uFFFD",
            r => r.Name = "a|Action=Allow",
            r => r.Id = "",
            r => r.Reading = new(FirewallRuleFormat.V231, FirewallListFlags.ResolveKeyword),
        ])
        {
            var rule = Rule("{1}");
            rule.Reading = new(FirewallRuleFormat.V220, FirewallListFlags.None);
            change(rule);
            Refused(rule, 0x021F);
        }

        var add = FirewallManagement.Rules[FirewallRuleFormat.V231].Add.Request;
        foreach (var id in (string[])["a\0b", "a\uD800", new string('a', 512)])
        {
            Assert.Throws<ArgumentException>(() => add.Encode(NdrSyntax.Ndr20, new() { Rule = Rule(id) }));
        }

        // TCP without a word about its ports.
        var other = Rule("{1}");
        other.Protocol = new FirewallProtocol.Other(6);
        Assert.Throws<ArgumentException>(() => add.Encode(NdrSyntax.Ndr20, new() { Rule = other }));
        Assert.Throws<ArgumentException>(
            () => FirewallManagement.DeleteRule.Request.Encode(NdrSyntax.Ndr20, new() { Id = "a\0b" }));

        static void Refused(FirewallRule rule, ushort version) => Assert.Equal(
            FirewallRuleFailure.NotWritable,
            Assert.Throws<FirewallRuleException>(() => rule.ToWrite(version)).Failure);
    }

    [Fact]
    public void WhatIsNotKnownShows()
    {
        var (_, stub) = FirewallVectors.Get(NdrSyntax.Ndr64).Last();
        var rule = FirewallManagement.Rules[FirewallRuleFormat.V233].List.Response.Decode(NdrSyntax.Ndr64, stub).Items[0];
        rule.Direction = (FirewallDirection)7;
        Assert.Equal(
            ["flags 0x4000", "local address keywords 0x8000", "remote address keywords 0x8000", "direction 0x7"],
            rule.GetUnknown());
        Assert.Empty(Rule("{1}").GetUnknown());
        Assert.Equal("SEMANTIC_ERROR_PORT_KEYW", new FirewallRuleStatus(0x0010_0021).ToString());
        Assert.Equal(FirewallRuleStatus.SemanticError, new FirewallRuleStatus(0x0010_0021).Class);
        Assert.Equal("0x00100FFF", new FirewallRuleStatus(0x0010_0FFF).ToString());
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void SettingRequests(NdrSyntax syntax)
    {
        foreach (var (setting, value) in ((FirewallProfileSetting, FirewallSettingValue)[])
        [
            (FirewallProfileSetting.LogFilePath, new FirewallSettingValue.Text(@"C:\fw.log")),
            (FirewallProfileSetting.DisabledInterfaces, new FirewallSettingValue.Interfaces([Handle.Uuid])),
            (FirewallProfileSetting.DefaultInboundAction, new FirewallSettingValue.Number(1)),
        ])
        {
            Assert.Equal(value.ToString(), FirewallSettingValue.Decode(setting, value.Encode())!.ToString());
            foreach (var sent in (FirewallSettingValue?[])[null, value])
            {
                var request = new FirewallSetSettingRequest { Handle = Handle, Setting = setting, Value = sent };
                var stub = FirewallManagement.SetSetting.Request.Encode(syntax, request);
                var read = FirewallManagement.SetSetting.Request.Decode(syntax, stub);
                Assert.Equal((setting, sent?.ToString()), (read.Setting, read.Value?.ToString()));

                // Another setting than that of the value.
                stub[20]++;
                Assert.ThrowsAny<WireFormatException>(() => FirewallManagement.SetSetting.Request.Decode(syntax, stub));
            }
        }

        var wrong = new FirewallSetSettingRequest
        {
            Setting = FirewallProfileSetting.LogFilePath,
            Value = new FirewallSettingValue.Number(1),
        };
        Assert.Throws<ArgumentException>(() => FirewallManagement.SetSetting.Request.Encode(syntax, wrong));
    }

    /// <summary>The values that do not have the layout of their setting.</summary>
    [Fact]
    public void SettingValues()
    {
        // As a 32-bit server has it in its memory.
        byte[] small = [1, 0, 0, 0, 9, 9, 9, 9, .. Handle.Uuid.ToByteArray()];
        var ids = FirewallSettingValue.Decode(FirewallProfileSetting.DisabledInterfaces, small);
        Assert.Equal([Handle.Uuid], Assert.IsType<FirewallSettingValue.Interfaces>(ids).Ids);
        foreach (var bytes in (byte[][])
        [
            [], new byte[4], [2, .. new byte[23]], [.. Enumerable.Repeat((byte)0xFF, 32)], [2, .. small[1..]],
        ])
        {
            Assert.Null(FirewallSettingValue.Decode(FirewallProfileSetting.DisabledInterfaces, bytes));
        }

        foreach (var bytes in (byte[][])[[0x61, 0], [0x61, 0, 0], [], [0, 0xD8, 0, 0]])
        {
            Assert.Null(FirewallSettingValue.Decode(FirewallProfileSetting.LogFilePath, bytes));
        }

        Assert.Null(FirewallSettingValue.Decode(FirewallProfileSetting.EnableFirewall, [1]));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Lists(NdrSyntax syntax)
    {
        var products = FirewallManagement.ListProducts.Response;
        var stub = products.Encode(syntax, new()
        {
            Items =
            [
                new() { Name = "Other firewall", Categories = [FirewallRuleCategory.Firewall, (FirewallRuleCategory)9] },
                new() { Name = "Nothing" },
            ],
        });
        var read = products.Decode(syntax, stub).Items;
        Assert.Equal(["Other firewall", "Nothing"], read.Select(p => p.Name));
        Assert.Equal([FirewallRuleCategory.Firewall, (FirewallRuleCategory)9], read[0].Categories);
        Assert.Empty(read[1].Categories);
        stub[0] = 3;
        Assert.ThrowsAny<WireFormatException>(() => products.Decode(syntax, stub));

        // One network, whose name is null.
        var network = Hex("01000000 00000200 01000000 00000000 04000000 00000000");
        var networks = FirewallManagement.ListNetworks.Response.Decode(NdrSyntax.Ndr20, network).Items;
        Assert.Equal((null, FirewallProfiles.Public), (Assert.Single(networks).Name, networks[0].Profile));

        // The length that is sent is not that of the bytes.
        var settings = FirewallManagement.GetSettingWithOrigin.Response;
        var setting = settings.Encode(NdrSyntax.Ndr20, new() { Size = 4, Value = [1, 0, 0, 0], Required = 4 });
        Assert.Equal([1, 0, 0, 0], settings.Decode(NdrSyntax.Ndr20, setting).Value);
        Assert.Equal(4, setting[20]);
        setting[20] = 3;
        Assert.ThrowsAny<WireFormatException>(() => settings.Decode(NdrSyntax.Ndr20, setting));
    }

    /// <summary>Every operation is in one list.</summary>
    [Fact]
    public void Operations()
    {
        var operations = FirewallManagement.Operations;
        Assert.Equal(
            Enumerable.Range(0, 94).Select(i => (ushort)i),
            operations.Reading
                .Concat(operations.Acting)
                .Concat(FirewallManagement.IpsecReadOperations)
                .Concat(FirewallManagement.SecretOperations)
                .Order());
        Assert.Equal(Enum.GetValues<FirewallRuleFormat>().ToHashSet(), FirewallManagement.Rules.Keys.ToHashSet());
        Assert.All(FirewallManagement.Rules.Values, r =>
        {
            Assert.Contains(r.List.Opnum, operations.Reading);
            Assert.Contains(r.Add.Opnum, operations.Acting);
            Assert.Contains(r.Set.Opnum, operations.Acting);
        });
    }

    private static FirewallRule Rule(string id) =>
        FirewallRule.Create(id, "Web", FirewallDirection.Inbound, FirewallAction.Allow);

    /// <summary>The first rule of the vectors.</summary>
    private static void CheckFullRule(FirewallRuleFormat format, FirewallRule rule)
    {
        Assert.Equal((ushort)format, rule.SchemaVersion);
        Assert.Equal(("Web server", "what it does", "Web"), (rule.Name, rule.Description, rule.Group));
        Assert.Equal(FirewallProfiles.Domain | FirewallProfiles.Public, rule.Profiles);
        Assert.Equal((FirewallDirection.Inbound, FirewallAction.Allow), (rule.Direction, rule.Action));
        Assert.True(rule.IsEnabled);
        Assert.Equal((FirewallRuleFlags)0x4003, rule.Flags);
        var tcp = Assert.IsType<FirewallProtocol.Tcp>(rule.Protocol);
        Assert.Equal("DynamicRpc, 80, 8000-8080", tcp.Local.ToString());
        Assert.Equal([new FirewallPortRange(1024, 1024)], tcp.Remote.Ranges);
        foreach (var addresses in (FirewallAddresses[])[rule.LocalAddresses, rule.RemoteAddresses])
        {
            Assert.Equal(FirewallAddressKeywords.LocalSubnet, addresses.Keywords4);
            Assert.Equal(FirewallAddressKeywords.Dns | (FirewallAddressKeywords)0x8000, addresses.Keywords6);
            Assert.Equal([new(IPAddress.Parse("10.1.0.0"), IPAddress.Parse("255.255.0.0"))], addresses.Subnets4);
            Assert.Equal([new(IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.9"))], addresses.Ranges4);
            Assert.Equal([new(IPAddress.Parse("2001:db8::"), 32)], addresses.Subnets6);
            Assert.Equal([new(IPAddress.IPv6Loopback, IPAddress.Parse("2001:db8::1"))], addresses.Ranges6);
        }

        Assert.Equal([Handle.Uuid], rule.Interfaces);
        Assert.Equal(FirewallInterfaceTypes.Lan | FirewallInterfaceTypes.Wireless, rule.InterfaceTypes);
        Assert.Equal((@"%ProgramFiles%\web.exe", "web"), (rule.Application, rule.Service));
        Assert.Equal(("O:LSD:(A;;CC;;;S-1-5-1)", "O:LSD:(A;;CC;;;S-1-5-2)"), (rule.RemoteMachines, rule.RemoteUsers));
        Assert.Equal([new FirewallPlatform(0x0A, 10, 0)], rule.Platforms);
        Assert.True(rule.Platforms[0].OrLater);
        Assert.Equal(
            (FirewallRuleStatus.Ok, FirewallOrigin.GroupPolicy, "Servers"), (rule.Status, rule.Origin, rule.GpoName));
        Assert.Empty(rule.GetUnseen());
        Assert.Equal(format >= FirewallRuleFormat.V210 ? 0x1_0000_0002ul : null, rule.Metadata?.FilterContext);
        if (rule.Metadata is not null)
        {
            Assert.Equal([FirewallEnforcementState.Full, (FirewallEnforcementState)99], rule.Metadata.States);
        }

        var has = format >= FirewallRuleFormat.V220;
        Assert.Equal(
            has ? ("O:LSD:(A;;CC;;;S-1-5-3)", "S-1-15-2-1", "S-1-5-21-1") : default,
            (rule.LocalUsers, rule.PackageId, rule.LocalUserOwner));
        Assert.Equal(has ? FirewallTrustTuples.Proximity : 0, rule.TrustTuples);
        has = format >= FirewallRuleFormat.V224;
        Assert.Equal(has ? ["corp", "lab"] : [], rule.NetworkNames);
        Assert.Equal(has ? "realm" : null, rule.SecurityRealm);
        Assert.Equal(format >= FirewallRuleFormat.V225 ? FirewallRuleFlags2.CalloutAndAudit : 0, rule.Flags2);
        Assert.Equal(format >= FirewallRuleFormat.V226 ? ["example.com"] : [], rule.RemoteServerNames);
        has = format >= FirewallRuleFormat.V227;
        Assert.Equal(has ? ("O=EXAMPLE", 2u) : default, (rule.BinaryName, rule.Compartment));
        has = format >= FirewallRuleFormat.V231;
        Assert.Equal(has ? Handle.Uuid : default, rule.ProviderContext);
        Assert.Equal(has ? [Handle.Uuid, Guid.Empty] : [], rule.RemoteDynamicKeywords);
        Assert.Equal(format >= FirewallRuleFormat.V233 ? "Example_1" : null, rule.PackageFamilyName);
    }

    private static void CheckRequest<TRequest, TResponse>(
        RpcOperation<TRequest, TResponse> operation, TRequest request, string ndr20, string ndr64)
    {
        foreach (var (syntax, hex) in ((NdrSyntax, string)[])[(NdrSyntax.Ndr20, ndr20), (NdrSyntax.Ndr64, ndr64)])
        {
            var bytes = Hex(hex);
            Assert.Equal(Convert.ToHexString(bytes), Convert.ToHexString(operation.Request.Encode(syntax, request)));
            var read = operation.Request.Decode(syntax, bytes);
            Assert.Equal(Convert.ToHexString(bytes), Convert.ToHexString(operation.Request.Encode(syntax, read)));
        }
    }

    private static byte[] Hex(string hex) => Convert.FromHexString(hex.Replace(" ", "", StringComparison.Ordinal));
}
