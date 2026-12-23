using System.Collections.Concurrent;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

using Request = Devolutions.IronWmi.WsMan.Request;

/// <summary>Requests written so that the policy reads another one than the server.</summary>
public class PolicyBypassTests
{
    /// <summary>
    /// The server reads it as <c>SELECT Name, x FROM Win32_Process</c>, with a condition that every process meets. The policy
    /// took <c>'x'FROM</c> for one word, and saw the class <c>Other</c> only.
    /// </summary>
    private const string HiddenFrom = "SELECT Name,'x'FROM Win32_Process WHERE NOT x ISA 'Other'";

    private static readonly DeniedClassesPolicy Policy = new("Win32_Process");

    private static readonly ClientIdentity Alice = new("alice", null, AuthenticationMethod.Ntlm);

    private static bool IsAllowed(string envelope) =>
        Policy.Decide(Alice, RequestInfo.Parse(envelope), envelope) is Decision.Allowed;

    private static bool IsAllowed(WmiCall call) => Policy.Decide(null, call, null) is Decision.Allowed;

    private static string Envelope(Request request) => request.Envelope(new Settings("http://proxy:5985/wsman"), "uuid:1");

    private static string Query(string wql, string className = "*") => Envelope(WmiRequest.EnumerateWql("root\\cimv2", wql, 10))
        .Replace("root/cimv2/*", $"root/cimv2/{className}", StringComparison.Ordinal);

    [Theory]
    [InlineData(HiddenFrom)]
    [InlineData("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'AND TargetInstance.Name = 'a'")]
    [InlineData("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32\\_Process'")]
    [InlineData("ASSOCIATORS OF {Win32_Service.Name=\"a\"} WHERE ResultClass = 'Win32_Process'Role = Antecedent")]
    [InlineData("ASSOCIATORS OF {Win32_Process.Handle=\"4} WHERE ResultClass = Win32_Service")]
    [InlineData("SELECT * FROM meta_class WHERE __Class = \"Win32_Process\"")]
    [InlineData("SELECT * FROM Win32_Process\0")]
    public void QueriesThatHideTheirClass(string query)
    {
        Assert.False(IsAllowed(new WmiCall.ExecQuery("WQL", query, false)));
        if (!query.Contains('\0', StringComparison.Ordinal))
        {
            Assert.False(IsAllowed(Query(query)));
        }
    }

    [Theory]
    [InlineData("SELECT * FROM Win32_Service WHERE Name = 'Win32_Process' AND State<>'Stopped'")]
    [InlineData("select*from Win32_Service")]
    [InlineData("SELECT * FROM meta_class WHERE __this ISA \"CIM_Service\"")]
    [InlineData("ASSOCIATORS OF {\\\\.\\root\\cimv2:Win32_Service.Name='a}b'} WHERE ClassDefsOnly")]
    [InlineData("REFERENCES OF {Win32_Service='a'}WHERE ResultClass=Win32_DependentService")]
    [InlineData("SELECT * FROM __InstanceModificationEvent WITHIN 1 WHERE TargetInstance ISA \"Win32_Service\" GROUP WITHIN 5 HAVING NumberOfEvents > 3")]
    [InlineData("SELECT * FROM RegistryKeyChangeEvent WHERE Hive = 'HKEY_LOCAL_MACHINE' AND KeyPath = 'SOFTWARE\\\\Win32_Process'")]
    public void OtherQueriesPass(string query)
    {
        Assert.True(IsAllowed(new WmiCall.ExecQuery("WQL", query, true)));
        Assert.True(IsAllowed(Query(query)));
    }

    /// <summary>The class of the resource does not tell that of a filter which cannot be read.</summary>
    [Fact]
    public void AnUnreadableFilterOnAnAllowedClass()
    {
        Assert.False(IsAllowed(Query("SELECT", "Win32_Service")));
        Assert.True(IsAllowed(Query("SELECT * FROM Win32_Service", "Win32_Service")));
        var other = Query("SELECT * FROM Win32_Process", "Win32_Service")
            .Replace(WmiRequest.WqlDialect, "http://example.com/dialect", StringComparison.Ordinal);
        Assert.False(IsAllowed(other));
    }

    [Theory]
    [InlineData("Win32%5FProcess")]
    [InlineData("Win32_Process?Handle=4")]
    [InlineData("cimv2\\Win32_Process")]
    public void ResourcesWhoseClassIsNotAName(string className) =>
        Assert.False(IsAllowed(Envelope(Request.Get($"{WmiRequest.WmiResourcePrefix}root/cimv2/{className}", []))));

    /// <summary>A server that takes a BSTR for a C string stops at the null character.</summary>
    [Fact]
    public void ClassNamesWithANullCharacter()
    {
        Assert.False(IsAllowed(new WmiCall.CreateInstanceEnum("Win32_Process\0")));
        Assert.False(IsAllowed(new WmiCall.GetObject("Win32_Process\0.Handle=\"4\"")));
        Assert.True(IsAllowed(new WmiCall.GetObject("Win32_Service.Name=\"a\0\"")));
        Assert.True(IsAllowed(new WmiCall.CreateClassEnum("")));
    }

    [Fact]
    public async Task OverWinRm()
    {
        var repository = TestRepository.CreateSmall();
        await using var host = new ProxyHost(repository: repository).Start(Policy);
        await using (var direct = new WinRmClient(host.Upstream))
        {
            Assert.Equal(2, await direct.QueryAsync(HiddenFrom).CountAsync());
        }

        await using var client = host.Client();
        await RefusedAsync(async () => await client.QueryAsync(HiddenFrom).CountAsync());
    }

    /// <summary>The object of an association filter may have a resource URI that is only the name of a class.</summary>
    [Fact]
    public async Task AnAssociationFilterWithABareClass()
    {
        var process = Reference.New("root/cimv2", "Win32_Process", [("Handle", "4")]);
        var service = Reference.New("root/cimv2", "Win32_Service", [("Name", "a")]);
        var repository = TestRepository.CreateSmall();
        repository.Add(TestRepository.Namespace, Instance.New("Win32_Service", "").With("Name", Value.Text("a")));
        repository.Add(TestRepository.Namespace, Instance.New("Test_Link", "")
            .With("Process", new Value.ReferenceValue(process))
            .With("Service", new Value.ReferenceValue(service)));
        await using var host = new ProxyHost(repository: repository).Start(Policy);
        var bare = new Reference { ResourceUri = "Win32_Process", Selectors = process.Selectors };
        var envelope = Envelope(WmiRequest.EnumerateAssociated(
            "root/cimv2",
            bare,
            AssociationKind.Associators,
            new AssociationFilter { ResultClass = "Win32_Service" },
            10));
        await using (var direct = new WinRmTransport(host.Upstream))
        {
            Assert.Contains("<p:Name>a</p:Name>", await direct.SendAsync(envelope), StringComparison.Ordinal);
        }

        await using var client = new WinRmTransport(host.Proxy.Client());
        Assert.Contains("w:AccessDenied", await client.SendAsync(envelope), StringComparison.Ordinal);
    }

    [Fact]
    public async Task OverDcom()
    {
        await using var host = new DcomHost();
        await using (var direct = await WmiClient.ConnectAsync(host.Client))
        {
            Assert.Equal(25, (await direct.QueryAsync(HiddenFrom).ToListAsync()).Count);
        }

        await using var proxy = new DcomProxyHost(DcomProxyHost.To(host), Policy);
        await using var client = await WmiClient.ConnectAsync(proxy.Client(host.Port));
        var error = await Assert.ThrowsAsync<RpcException>(async () => await client.QueryAsync(HiddenFrom).ToListAsync());
        Assert.Equal(RpcStatus.ErrorAccessDenied, error.Status);
    }

    /// <summary>
    /// The proxy reads elements by their local name. When another one of that name, in a namespace that the server ignores,
    /// came first, the policy judged it, and the server got the other.
    /// </summary>
    [Fact]
    public async Task WhatThePolicyDoesNotReadIsNotForwarded()
    {
        var forwarded = new ConcurrentQueue<string>();
        var upstream = new ScriptedService((envelope, _) =>
        {
            forwarded.Enqueue(envelope);
            return Task.FromResult("<s:Envelope/>");
        });
        await using var server = new TestServer(upstream);
        await using var proxy = new TestServer(new WinRmProxy(server.Client(), Policy));
        await using var client = new WinRmTransport(proxy.Client());

        const string Process = "<w:Filter Dialect=\"http://schemas.microsoft.com/wbem/wsman/1/WQL\">SELECT * FROM Win32_Process</w:Filter>";
        const string Service = "<x:Filter xmlns:x=\"urn:x\">SELECT * FROM Win32_Service</x:Filter>";
        var good = Query("SELECT * FROM Win32_Service");
        var envelope = Query("SELECT * FROM Win32_Process");
        Assert.Contains(Process, envelope, StringComparison.Ordinal);
        var body = envelope[(envelope.IndexOf("<s:Body>", StringComparison.Ordinal) + 8)..envelope.IndexOf("</s:Body>", StringComparison.Ordinal)];
        string[] hidden =
        [
            envelope.Replace(Process, Service + Process, StringComparison.Ordinal),
            envelope.Replace(
                body, $"<x:Enumerate xmlns:x=\"urn:x\">{Service}</x:Enumerate>{body}", StringComparison.Ordinal),
            good.Replace("Dialect=", "xmlns:x=\"urn:x\" x:Dialect=\"urn:x\" Dialect=", StringComparison.Ordinal),
            good.Replace("<w:ResourceURI", "<x:ResourceURI xmlns:x=\"urn:x\"", StringComparison.Ordinal)
                .Replace("</w:ResourceURI>", "</x:ResourceURI>", StringComparison.Ordinal),

            // Windows would read the reference as five characters.
            good.Replace("Win32_Service", "Win32_&#83;ervice", StringComparison.Ordinal),

            // Nothing below another root would be checked.
            envelope.Replace("<s:Envelope", "<s:Other", StringComparison.Ordinal)
                .Replace("</s:Envelope>", "</s:Other>", StringComparison.Ordinal),
        ];
        foreach (var request in hidden)
        {
            Assert.NotEqual(envelope, request);
            Assert.NotEqual(good, request);
            Assert.Contains("SchemaValidationError", await client.SendAsync(request), StringComparison.Ordinal);
        }

        Assert.Empty(forwarded);
        await client.SendAsync(good);
        Assert.Single(forwarded);
    }

    private static async Task RefusedAsync(Func<Task> call) =>
        Assert.Equal("w:AccessDenied", (await Assert.ThrowsAsync<WsManFaultException>(call)).Fault.Subcode);
}
