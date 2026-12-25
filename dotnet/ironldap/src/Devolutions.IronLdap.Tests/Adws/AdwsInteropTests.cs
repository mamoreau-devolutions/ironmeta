using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Proxy;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Cli;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Adws;

/// <summary>
/// Active Directory Web Services between the Rust and C# implementations: the same commands give the same, whichever has the
/// client, the server or a proxy between them. The variable names the Rust program; without it, the tests with it are skipped.
/// </summary>
public class AdwsInteropTests
{
    /// <summary>
    /// <c>cargo build -p ironldap-server --example adws_interop</c>: <c>target/debug/examples/adws_interop</c>.
    /// </summary>
    private const string ProgramVariable = "IRONLDAP_TEST_RUST_ADWS";

    private const string Base = TestServer.Base;
    private const string Configuration = $"CN=Configuration,{Base}";
    private const string Partitions = $"CN=Partitions,{Configuration}";
    private const string Settings = $"CN=NTDS Settings,CN=DC1,CN=Servers,CN=Paris,CN=Sites,{Configuration}";
    private const string Features =
        $"CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{Configuration}";

    private const string RecycleBin = "766ddcd8-acd0-445e-f3b9-a7f9b6744f2a";
    private const string DomainSid = "0104000000000005150000000100000002000000030000";

    private static readonly string[] Commands =
    [
        // A user, groups in one another, and what refuses.
        Add($"OU=Paris,{Base}", 1, "objectClass=top", "objectClass=organizationalUnit"),
        Add($@"CN=Smith\, Zoé,OU=Paris,{Base}", 2, "objectClass=user", "cn=Smith, Zoé", "sAMAccountName=zoe",
            "description=<a> & b ", $"objectSid=hex:{Sid(1001)}", "primaryGroupID=513", "photo=hex:00ff10"),
        Add($"CN=Users,{Base}", 3, "objectClass=group", "groupType=-2147483646", $"objectSid=hex:{Sid(513)}"),
        Add($"CN=Inner,{Base}", 4, "objectClass=group", "cn=Inner", "groupType=-2147483640",
            $"objectSid=hex:{Sid(1002)}", $@"member=CN=Smith\, Zoé,OU=Paris,{Base}", $"member=CN=Outer,{Base}"),
        Add($"CN=Outer,{Base}", 5, "objectClass=group", "cn=Outer", "groupType=2", $"objectSid=hex:{Sid(1003)}",
            $"member=CN=Inner,{Base}"),
        Add($"CN=Outer,{Base}", 5, "objectClass=group"),
        $@"get|CN=Smith\, Zoé,OU=Paris,{Base}",
        $"get|CN=Nobody,{Base}",
        $"search|{Base}|(objectClass=group)",
        $"search|{Base}|(&(description=<a>*)(!(cn=x)))",
        $"members|CN=Outer,{Base}|true",
        $"members|CN=Outer,{Base}|false",
        $"members|CN=Nobody,{Base}|false",
        $@"direct|CN=Smith\, Zoé,OU=Paris,{Base}",
        $@"groups|CN=Smith\, Zoé,OU=Paris,{Base}",
        $@"names|canonical|CN=Smith\, Zoé,OU=Paris,{Base}|{Base}|nothing",
        "names|distinguished|example.com/Paris/Smith, Zoé|example.com/nobody",
        $"replace|CN=Outer,{Base}|description=one|description=two|info=three",
        $"rename|CN=Outer,{Base}|CN=Moved|OU=Paris,{Base}",
        $"get|CN=Moved,OU=Paris,{Base}",
        $"delete|CN=Inner,{Base}",
        $"delete|OU=Paris,{Base}",

        // Passwords, of an account that nobody uses.
        $@"password|CN=Smith\, Zoé,OU=Paris,{Base}|First-1",
        $@"password|CN=Smith\, Zoé,OU=Paris,{Base}|First-1|Sécond<1",
        $@"password|CN=Smith\, Zoé,OU=Paris,{Base}|First-1|Third-1",

        // A forest of one domain controller.
        $"replace|{Base}|objectGUID;binary=hex:0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b|msDS-Behavior-Version=7"
            + $"|msDS-LogonTimeSyncInterval=14|gPLink=[LDAP://CN=one,{Base};0][LDAP://CN=two,{Base};2]",
        Add(Partitions, 20, "objectClass=crossRefContainer"),
        Add($"CN=EXAMPLE,{Partitions}", 21, "objectClass=crossRef", "systemFlags=3", $"nCName={Base}",
            "dnsRoot=example.com", "nETBIOSName=EXAMPLE"),
        Add($"CN=Schema,{Configuration}", 22, "objectClass=dMD"),
        Add($"CN=Sites,{Configuration}", 23, "objectClass=sitesContainer"),
        Add($"CN=Paris,CN=Sites,{Configuration}", 24, "objectClass=site"),
        Add($"CN=Servers,CN=Paris,CN=Sites,{Configuration}", 25, "objectClass=serversContainer"),
        Add($"CN=DC1,CN=Servers,CN=Paris,CN=Sites,{Configuration}", 26, "objectClass=server",
            "dNSHostName=dc1.example.com"),
        Add(Settings, 27, "objectClass=nTDSDSA", "options=1", $"msDS-HasDomainNCs={Base}",
            $"msDS-hasMasterNCs={Base}", $"msDS-hasMasterNCs={Configuration}"),
        "transfer|PdcEmulator",
        "seize|PdcEmulator",
        "transfer|PdcEmulator",
        "seize|SchemaMaster",
        "seize|RidMaster",
        "domain",
        "forest",
        "controllers",
        Add($"CN=Services,{Configuration}", 30, "objectClass=container"),
        Add($"CN=Windows NT,CN=Services,{Configuration}", 31, "objectClass=container"),
        Add($"CN=Directory Service,CN=Windows NT,CN=Services,{Configuration}", 32, "objectClass=nTDSService"),
        Add(Features, 33, "objectClass=container"),
        Add($"CN=Recycle Bin Feature,{Features}", 34, "objectClass=msDS-OptionalFeature", "cn=Recycle Bin Feature",
            "msDS-OptionalFeatureGUID=hex:d8dc6d76d0ac5e44f3b9a7f9b6744f2a", "msDS-OptionalFeatureFlags=1"),
        $"disable|{Partitions}|{RecycleBin}",
        $"enable|{Base}|{RecycleBin}",
        $"enable|{Partitions}|{RecycleBin}",
        $"enable|{Partitions}|{RecycleBin}",
        "features",
    ];

    /// <summary>
    /// For a proxy with rules on names: the root DSE does not say there what the domain is, which two of them need, and nobody
    /// writes the description.
    /// </summary>
    private static readonly string[] PartCommands =
    [
        .. Commands.Where(command => command is not ("controllers" or "features"))
            .Select(command => command.Replace("|description=<a> & b ", "", StringComparison.Ordinal)),
        $"search|{Features}|(objectClass=*)",
    ];

    [SkippableFact]
    public async Task ClientsAndServers()
    {
        var program = Environment.GetEnvironmentVariable(ProgramVariable);
        Skip.If(string.IsNullOrEmpty(program), $"{ProgramVariable} is not set");
        var expected = await RecordAsync(null, null);

        // Not only failures.
        Assert.Contains("\nexample.com dc1.example.com\n", expected, StringComparison.Ordinal);
        Assert.Contains($"\nRecycle Bin Feature {RecycleBin} 1 {Partitions}\n", expected, StringComparison.Ordinal);
        Assert.Equal(expected, await RecordAsync(program, null));
        Assert.Equal(expected, await RecordAsync(null, program));
        Assert.Equal(expected, await RecordAsync(program, program));
    }

    [SkippableFact]
    public async Task Proxies()
    {
        var program = Environment.GetEnvironmentVariable(ProgramVariable);
        Skip.If(string.IsNullOrEmpty(program), $"{ProgramVariable} is not set");
        var expected = await RecordAsync(null, null);
        Assert.Equal(expected, await RecordThroughAsync(null, null, program, false));
        Assert.Equal(expected, await RecordThroughAsync(program, null, null, false));
        Assert.Equal(expected, await RecordThroughAsync(null, program, program, false));

        // Some of it is refused.
        var part = await RecordThroughAsync(null, null, null, true);
        Assert.Contains("\nfault AccessDenied 50\n", part, StringComparison.Ordinal);
        Assert.Contains($"\nCN=Recycle Bin Feature,{Features} msDS-OptionalFeature ", part, StringComparison.Ordinal);
        Assert.Contains(" photo=00ff10\n", part, StringComparison.Ordinal);
        Assert.Equal(part, await RecordThroughAsync(null, null, program, true));
        Assert.Equal(part, await RecordThroughAsync(program, program, null, true));
    }

    private static string Add(string dn, int id, params string[] attributes) =>
        $"add|{dn}|{string.Join('|', attributes)}|objectGUID=hex:{string.Concat(Enumerable.Repeat($"{id:x2}", 16))}";

    private static string Sid(int account) => "0105" + DomainSid[4..] + "00" + Convert.ToHexStringLower(BitConverter.GetBytes(account));

    /// <summary>What the commands give with the clients and servers of these programs; null for those of C#.</summary>
    private static Task<string> RecordAsync(string? clientProgram, string? serverProgram) =>
        ServeAsync(serverProgram, port => RunAsync(clientProgram, port, Commands));

    /// <summary>The same with a proxy, for everything or with rules on names and attributes.</summary>
    private static Task<string> RecordThroughAsync(
        string? clientProgram,
        string? serverProgram,
        string? proxyProgram,
        bool isPart) => ServeAsync(serverProgram, async server =>
    {
        var commands = isPart ? PartCommands : Commands;
        if (proxyProgram is not null)
        {
            await using var rust = await ServerProgram.StartAsync(
                proxyProgram, false, "proxy", $"{server}", isPart ? "part" : "open");
            return await RunAsync(clientProgram, rust.Port, commands);
        }

        var proxy = new AdwsProxy(new()
        {
            Upstream = OptionsOf(server),
            ClientAccounts = [OptionsOf(server).Credentials.Credential!],
            NetBiosDomainName = "EXAMPLE",
            Policy = !isPart ? new() : new()
            {
                Subtrees = [$"OU=Paris,{Base}", Configuration],
                HiddenAttributes = ["description"],
            },
        });
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serving = Task.Run(async () =>
        {
            while (true)
            {
                var client = await listener.AcceptTcpClientAsync();
                _ = proxy.ServeAsync(client.GetStream());
            }
        });
        try
        {
            return await RunAsync(clientProgram, ((IPEndPoint)listener.LocalEndpoint).Port, commands);
        }
        finally
        {
            listener.Stop();
            await serving.ContinueWith(_ => { }, TaskScheduler.Default);
        }
    });

    private static Task<string> RunAsync(string? program, int port, string[] commands) =>
        program is null ? RunAsync(port, commands) : RunProgramAsync(program, port, commands);

    private static async Task<string> ServeAsync(string? serverProgram, Func<int, Task<string>> run)
    {
        await using var rust = serverProgram is null ? null : await ServerProgram.StartAsync(serverProgram, false, "serve");
        using var stop = new CancellationTokenSource();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        var serving = Task.CompletedTask;
        if (rust is null)
        {
            var directory = new LdapDirectory()
                .PutNamingContext(Base, new PartialAttribute("objectClass", "top", "domainDNS"))
                .PutNamingContext(Configuration, new PartialAttribute("objectClass", "configuration"))
                .Put(
                    $"CN=Admin,{Base}",
                    new("objectClass", "user"),
                    new("sAMAccountName", "admin"),
                    new("userPassword", TestServer.Password));
            var options = new LdapServerOptions { SecurityContextFactory = SspiSecurityContextFactory.Instance };
            listener.Start();
            serving = new LdapServer(directory, options).ListenAdwsAsync(listener, stop.Token);
        }

        try
        {
            var port = rust?.Port ?? ((IPEndPoint)listener.LocalEndpoint).Port;
            return await run(port).WaitAsync(TimeSpan.FromMinutes(2));
        }
        finally
        {
            await stop.CancelAsync();
            await serving.ContinueWith(_ => { }, TaskScheduler.Default);
        }
    }

    private static async Task<string> RunProgramAsync(string program, int port, string[] commands)
    {
        using var process = Process.Start(new ProcessStartInfo(program, ["run", $"{port}"])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardInputEncoding = new UTF8Encoding(false),
            StandardOutputEncoding = Encoding.UTF8,
        })!;
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        await process.StandardInput.WriteAsync(string.Concat(commands.Select(command => $"{command}\n")));
        process.StandardInput.Close();
        await process.WaitForExitAsync();
        Assert.True(process.ExitCode == 0, await errors);
        return await output;
    }

    private static async Task<string> RunAsync(int port, string[] commands)
    {
        await using var client = new AdwsClient(OptionsOf(port));
        var text = new StringBuilder();
        foreach (var command in commands)
        {
            IEnumerable<string> lines;
            try
            {
                lines = await RunAsync(client, command.Split('|'));
            }
            catch (AdwsFaultException e)
            {
                lines = [$"fault {e.Fault.Subcode} {e.Fault.DirectoryError?.ResultCode?.Value ?? 0}"];
            }

            text.Append(CultureInfo.InvariantCulture, $"$ {command}\n");
            text.AppendJoin("", lines.Order(StringComparer.Ordinal).Select(line => $"{line}\n"));
        }

        return text.ToString();
    }

    private static AdwsClientOptions OptionsOf(int port) => new()
    {
        ServerName = "127.0.0.1",
        Port = port,
        Credentials = new LdapCredentials
        {
            Credential = new NetworkCredential("admin", TestServer.Password, "EXAMPLE"),
            Package = SecurityPackage.Ntlm,
        },
    };

    /// <summary>The same as in the Rust program.</summary>
    private static async Task<IEnumerable<string>> RunAsync(AdwsClient client, string[] command)
    {
        static OperationMasterRole Role(string name) => Enum.Parse<OperationMasterRole>(name);
        switch (command)
        {
            case ["add", var dn, .. var values]:
                return [await client.AddAsync(new(dn, Attributes(values)))];
            case ["replace", var dn, .. var values]:
                var changes = Attributes(values).Select(attribute => new Change(ModifyOperation.Replace, attribute));
                await client.ModifyAsync(new(dn, [.. changes]));
                return [];
            case ["rename", var dn, var rdn, var parent]:
                await client.RenameAsync(new(dn, rdn, true, parent));
                return [];
            case ["delete", var dn]:
                await client.DeleteAsync(dn);
                return [];
            case ["get", var dn]:
                return Describe(await client.GetAsync(dn));
            case ["search", var root, var filter]:
                var search = new SearchRequest(root, SearchScope.WholeSubtree, Filter.Parse(filter));
                return (await client.SearchAsync(search, new() { Sort = new("cn") })).SelectMany(Describe);
            case ["members", var group, var isRecursive]:
                return (await client.GetGroupMembersAsync(Base, group, isRecursive == "true"))
                    .Select(member => $"{member.DistinguishedName} {member.Class} {member.AccountName ?? "-"}");
            case ["direct", var account]:
                return Describe(await client.GetDirectGroupsAsync(Base, account));
            case ["groups", var account]:
                return Describe(await client.GetAuthorizationGroupsAsync(Base, account));
            case ["names", var form, .. var names]:
                var (offered, desired) = form == "canonical"
                    ? (AdwsNameFormat.DistinguishedName, AdwsNameFormat.CanonicalName)
                    : (AdwsNameFormat.CanonicalName, AdwsNameFormat.DistinguishedName);
                return (await client.TranslateNamesAsync(names, offered, desired))
                    .Select(name => $"{name.Name ?? "-"} {name.Result}");
            case ["domain"]:
                var domain = await client.GetDomainAsync();
                return
                [
                    $"{domain.DistinguishedName} {domain.NetbiosName ?? "-"} {domain.Level}",
                    $"{(long)(domain.LastLogonReplicationInterval ?? default).TotalSeconds}",
                    $"{domain.PdcEmulator ?? "-"} {string.Join(' ', domain.Controllers)}",
                    string.Join(' ', domain.LinkedGroupPolicies),
                ];
            case ["forest"]:
                var forest = await client.GetForestAsync();
                return
                [
                    $"{forest.RootDomain ?? "-"} {forest.SchemaMaster ?? "-"}",
                    $"{string.Join(' ', forest.Domains)} {string.Join(' ', forest.Sites)}",
                ];
            case ["controllers"]:
                return (await client.GetDomainControllersAsync()).Select(dc => string.Join(
                    ' ',
                    [
                        dc.HostName ?? "-",
                        dc.Site ?? "-",
                        $"[{string.Join(", ", dc.Roles)}]",
                        $"{dc.LdapPort}",
                        dc.IsGlobalCatalog ? "true" : "false",
                        .. dc.Partitions,
                    ]));
            case ["features"]:
                return (await client.GetOptionalFeaturesAsync()).Select(
                    feature => $"{feature.Name} {feature.Id} {(int)feature.Flags} {string.Join(' ', feature.EnabledScopes)}");
            case ["password", var account, var password]:
                await client.SetPasswordAsync(Base, account, password);
                return [];
            case ["password", var account, var old, var password]:
                await client.ChangePasswordAsync(Base, account, old, password);
                return [];
            case ["transfer", var role]:
                await client.TransferOperationMasterRoleForGoodAsync(Role(role));
                return [];
            case ["seize", var role]:
                return [await client.SeizeOperationMasterRoleForGoodAsync(Role(role)) ? "true" : "false"];
            case ["enable", var scope, var feature]:
                await client.EnableOptionalFeatureForGoodAsync(scope, Guid.Parse(feature));
                return [];
            case ["disable", var scope, var feature]:
                await client.DisableOptionalFeatureAsync(scope, Guid.Parse(feature));
                return [];
            default:
                throw new ArgumentException($"unknown command: {command[0]}", nameof(command));
        }
    }

    private static PartialAttribute[] Attributes(string[] values) =>
    [
        .. values.Select(value => value.Split('=', 2))
            .GroupBy(parts => parts[0], parts => parts[1])
            .Select(group => new PartialAttribute(
                group.Key,
                [
                    .. group.Select(value => value.StartsWith("hex:", StringComparison.Ordinal)
                        ? Convert.FromHexString(value[4..])
                        : Encoding.UTF8.GetBytes(value)),
                ])),
    ];

    private static IEnumerable<string> Describe(AdwsObject found)
    {
        var name = found.Entry.ObjectName;
        return found.Entry.Attributes
            .SelectMany(attribute => attribute.Values.Select(
                value => $"{name} {attribute.AttributeType.ToLowerInvariant()}={Convert.ToHexStringLower(value)}"))
            .Prepend($"{name} {found.Class} {found.Guid ?? "-"} {found.RelativeDn ?? "-"}");
    }

    private static IEnumerable<string> Describe(IEnumerable<AdwsGroup> groups) => groups.Select(group =>
        $"{group.DistinguishedName} {group.Guid} {group.Scope} {group.Kind} {Convert.ToHexStringLower(group.Sid ?? [])}");
}
