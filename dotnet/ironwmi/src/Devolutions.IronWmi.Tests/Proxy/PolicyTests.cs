using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.WinRm.Server;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

public class PolicyTests
{
    private const string Ns = "root\\cimv2";

    private static readonly ClientIdentity Alice = new("alice", null, AuthenticationMethod.Ntlm);

    private static Decision Decide(IWinRmPolicy policy, string envelope) =>
        policy.Decide(Alice, RequestInfo.Parse(envelope), envelope);

    private static string Envelope(Request request) => request.Envelope(new Settings("http://proxy:5985/wsman"), "uuid:1");

    private static string Query(string wql) => Envelope(WmiRequest.EnumerateWql(Ns, wql, 10));

    /// <summary>Replaces every query.</summary>
    internal sealed class RewriteQueries(string query) : IWinRmPolicy
    {
        public Decision Decide(ClientIdentity client, RequestInfo request, string envelope) =>
            request.Operation.Kind == OperationKind.Enumerate
                ? Decision.Rewrite(Inspect.ReplaceText(envelope, ["Body", "Enumerate", "Filter"], query)!)
                : Decision.Allow;

        public string FilterResponse(ClientIdentity client, RequestInfo request, string response) =>
            response.Replace("cmd.exe", "redacted.exe", StringComparison.Ordinal);
    }

    [Fact]
    public void ARequestWhoseClassCannotBeReadIsDenied()
    {
        var policy = new DeniedClassesPolicy("Win32_Process");
        foreach (var envelope in new[]
        {
            Envelope(Request.Get("http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd", [])),
            Query("SELECT"),
        })
        {
            Assert.IsType<Decision.Denied>(Decide(policy, envelope));
            Assert.Same(Decision.Allow, Decide(new DeniedClassesPolicy(), envelope));
        }

        Assert.Same(Decision.Allow, Decide(policy, Request.IdentifyEnvelope()));
        Assert.Same(Decision.Allow, Decide(policy, Query("SELECT * FROM Win32_Service")));
        var end = $"""
            <s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd"><s:Header>
            <a:Action>{DeniedClassesPolicy.EndAction}</a:Action><a:MessageID>uuid:2</a:MessageID>
            <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/wsman/FullDuplex</w:ResourceURI></s:Header><s:Body/></s:Envelope>
            """;
        Assert.Same(Decision.Allow, Decide(policy, end));
    }

    [Theory]
    [InlineData("SELECT * FROM win32_process")]
    [InlineData("SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'")]
    [InlineData("ASSOCIATORS OF {Win32_Process.Handle=\"4\"}")]
    public void DeniedClassesInQueries(string query) =>
        Assert.IsType<Decision.Denied>(Decide(new DeniedClassesPolicy("Win32_Process"), Query(query)));

    [Fact]
    public void ThePoliciesThatFollowSeeTheRewrittenRequest()
    {
        var envelope = Query("SELECT * FROM Win32_Service");
        var rewrite = new RewriteQueries("SELECT * FROM Win32_Process");
        var deny = new DeniedClassesPolicy("Win32_Process");
        Assert.IsType<Decision.Denied>(Decide(new PolicyChain(rewrite, deny), envelope));
        Assert.IsType<Decision.Rewritten>(Decide(new PolicyChain(deny, rewrite), envelope));
        Assert.Same(Decision.Allow, Decide(new PolicyChain(deny, new ReadOnlyPolicy()), envelope));
    }
}
