using System.Net;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Live;

/// <summary>
/// What <c>New-NetFirewallRule -LocalPort 51433,51434</c> does, with a rule that stays disabled: the provider takes the ports
/// as an array in the context. The variables are those of the other live tests.
/// </summary>
public class FirewallRuleTests
{
    private const string Namespace = @"root\StandardCimv2";
    private const string Rule = "MSFT_NetFirewallRule";
    private static readonly AssociationFilter Ports = new() { AssociationClass = "MSFT_NetFirewallRuleFilterByProtocolPort" };

    private static readonly WbemContext Context = new WbemContext()
        .Set("Protocol", new ContextValue.Bstr("TCP"))
        .Set("LocalPort", ContextValue.Strings("51433", "51434"));

    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    private static NetworkCredential Credential()
    {
        var user = Variable("IRONWMI_TEST_USER").Split('\\', 2);
        return new NetworkCredential(user[^1], Variable("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : "");
    }

    [SkippableFact]
    public async Task OverDcom()
    {
        await using var client = await WmiClient.ConnectAsync(new WmiClientOptions
        {
            ServerName = Variable("IRONWMI_TEST_SERVER"),
            Credential = Credential(),
            Namespace = Namespace,
        });
        var name = $"ironwmi-dcom-{Environment.ProcessId}";
        var rule = (await client.GetClassAsync(Rule)).SpawnInstance();
        rule.Set("InstanceID", new CimValue.String(name));
        rule.Set("ElementName", new CimValue.String(name));
        rule.Set("Enabled", new CimValue.Uint16(2));
        rule.Set("Direction", new CimValue.Uint16(1));
        rule.Set("Action", new CimValue.Uint16(2));
        rule.Set("Profiles", new CimValue.Uint16(0));
        await client.WithContext(Context).PutAsync(rule, PutMode.CreateOnly);
        var path = $"{Rule}.CreationClassName=\"MSFT|FW|FirewallRule|{name}\",PolicyRuleName=\"\","
            + "SystemCreationClassName=\"\",SystemName=\"\"";
        try
        {
            var filters = await client.AssociatorsAsync(path, Ports).ToListAsync();
            Assert.Equal(
                new CimValue.Array([new CimValue.String("51433"), new CimValue.String("51434")]),
                Assert.Single(filters).Get("LocalPort"));
        }
        finally
        {
            await client.DeleteAsync(path);
        }
    }

    [SkippableFact]
    public async Task OverWinRm()
    {
        await using var client = new WinRmClient(
            new WinRmOptions
            {
                ServerName = Variable("IRONWMI_WINRM_SERVER").Split(':')[0],
                Credential = Credential(),
                Authentication = WinRmAuthentication.Ntlm,
            },
            Namespace);
        var name = $"ironwmi-winrm-{Environment.ProcessId}";
        (string, Value)[] properties =
        [
            ("InstanceID", Value.Text(name)),
            ("ElementName", Value.Text(name)),
            ("Enabled", Value.Text("2")),
            ("Direction", Value.Text("1")),
            ("Action", Value.Text("2")),
            ("Profiles", Value.Text("0")),
        ];
        var created = await client.WithContext(Context).CreateAsync(Rule, properties);
        var keys = created.Selectors.Where(s => s.Name != "__cimnamespace").ToList();
        try
        {
            var filters = await client.AssociatorsAsync(Rule, keys, Ports).ToListAsync();
            Assert.Equal(
                new Value.ArrayValue([Value.Text("51433"), Value.Text("51434")]), Assert.Single(filters).Get("LocalPort"));
        }
        finally
        {
            await client.DeleteAsync(Rule, keys);
        }
    }

    /// <summary>The names and types that the cmdlets of Windows send.</summary>
    [Fact]
    public void Options()
    {
        var context = new WbemContext()
            .Set("LocalPort", ContextValue.Strings("51433", "51434"))
            .Set("Protocol", new ContextValue.Bstr("TCP"))
            .Set("Channels", new ContextValue.Array([new ContextValue.UI4(0)]))
            .Set("Mode", new ContextValue.I4(2))
            .Set("Force", new ContextValue.Bool(true))
            .Set("Nothing", new ContextValue.Null());
        IReadOnlyList<WsOption> expected =
        [
            .. WmiOption.Strings("LocalPort", ["51433", "51434"]),
            WmiOption.String("Protocol", "TCP"),
            WsOption.Typed("wmiarray:Channels", "0", "xs:unsignedInt"),
            WmiOption.Int("Mode", 2),
            WmiOption.Bool("Force", true),
        ];
        Assert.Equal(expected, WinRmClient.OptionsOf(context));
        Assert.Equal(WsOption.Typed("wmiarray:LocalPort", "51433", "xs:string"), expected[0]);
    }
}
