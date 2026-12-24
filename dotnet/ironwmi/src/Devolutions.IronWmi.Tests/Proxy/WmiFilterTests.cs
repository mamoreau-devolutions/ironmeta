using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Proxy;
using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Proxy;

/// <summary>The policies of WMI over DCOM, and the filter that asks them.</summary>
public class WmiFilterTests
{
    private static readonly OrpcThis This = new();

    /// <summary>A write whose object cannot be read, or a query, names no class: a policy on classes refuses it.</summary>
    [Fact]
    public void AWriteOfAnUnreadableObjectIsDenied()
    {
        var policy = new DeniedClassesPolicy("Win32_Process");
        Assert.True(IsDenied(policy, new WmiCall.PutInstance(null)));
        Assert.True(IsDenied(policy, new WmiCall.PutClass(null)));
        Assert.True(IsDenied(policy, new WmiCall.AddTemplateToRefresher(null)));
        Assert.True(IsDenied(policy, new WmiCall.ExecQuery("WQL", "SELECT", false)));
        Assert.True(IsDenied(policy, new WmiCall.GetObject("=")));
        Assert.True(IsDenied(policy, new WmiCall.ExecMethod("", "Create", [])));
        Assert.True(IsDenied(policy, new WmiCall.ReconnectRefresher([new(true, "Win32_Service"), new(true, "")])));
        Assert.False(IsDenied(policy, new WmiCall.ReconnectRefresher([new(true, "Win32_Service")])));
        Assert.False(IsDenied(policy, new WmiCall.GetObject("")));
        Assert.False(IsDenied(policy, new WmiCall.PutInstance("Win32_Share")));

        // The name of a class, as a path.
        Assert.True(IsDenied(policy, new WmiCall.DeleteClass("\\\\.\\root\\cimv2:Win32_Process")));
        Assert.True(IsDenied(policy, new WmiCall.CreateInstanceEnum(" win32_process ")));

        // With no class denied, the proxy forwards what it cannot read.
        Assert.False(IsDenied(new DeniedClassesPolicy(), new WmiCall.PutInstance(null)));

        static bool IsDenied(DeniedClassesPolicy policy, WmiCall call) => policy.Decide(null, call, null) is Decision.Denied;
    }

    [Fact]
    public void DecidesCalls()
    {
        var filter = new WmiFilter(new Policy((call, _) => call switch
        {
            WmiCall.ExecQuery { Query: var query } => !query.Contains("Win32_Process", StringComparison.Ordinal),
            WmiCall.AddEnumToRefresher { ClassName: "Win32_Process" } => false,
            _ => call.IsReadOnly,
        }));
        var query = Services(ServicesOpnum.ExecQuery);
        var allowed = Query("SELECT * FROM Win32_Service");
        var denied = Query("SELECT * FROM Win32_Process");
        Assert.True(filter.WantsStub(query));
        Assert.True(IsAllowed(filter, query, allowed));
        Assert.False(IsAllowed(filter, query, denied));
        var invoke = Services(ServicesOpnum.ExecMethod);
        Assert.False(IsAllowed(filter, invoke, new ExecMethodRequest("Win32_Process", "Create").Encode(This)));
        Assert.True(IsAllowed(
            filter,
            Request(WmiId.IidWbemLevel1Login, Level1LoginOpnum.NtlmLogin),
            new NtlmLoginRequest("//./root/cimv2").Encode(This)));

        // A refresher names its targets too.
        var refreshing = Request(WmiId.IidWbemRefreshingServices, RefreshingServicesOpnum.AddEnumToRefresher);
        Assert.True(filter.WantsStub(refreshing));
        Assert.False(IsAllowed(filter, refreshing, Add("Win32_Process")));
        Assert.True(IsAllowed(filter, refreshing, Add("Win32_Service")));

        // The policies of the library.
        var shared = new WmiFilter(new DcomPolicyChain(new ReadOnlyPolicy(), new DeniedClassesPolicy("win32_process")));
        Assert.False(IsAllowed(shared, refreshing, Add("Win32_Process")));
        Assert.False(IsAllowed(shared, query, denied));
        Assert.True(IsAllowed(shared, query, allowed));
        Assert.False(IsAllowed(
            shared, Services(ServicesOpnum.GetObject), new GetObjectRequest("Win32_Process.Handle=\"4\"").Encode(This)));
        Assert.False(IsAllowed(shared, invoke, new ExecMethodRequest("Win32_Service", "StopService").Encode(This)));

        // The classes of the objects given to a sink.
        var sink = Request(WmiId.IidWbemObjectSink, ObjectSinkOpnum.Indicate);
        Assert.True(shared.WantsStub(sink));
        Assert.False(IsAllowed(shared, sink, Indicate("Win32_Process")));
        Assert.True(IsAllowed(shared, sink, Indicate("Test_Event")));
        Assert.False(IsAllowed(
            shared, Services(ServicesOpnum.QueryObjectSink), new QueryObjectSinkRequest().Encode(This)));

        // What cannot be read is refused; other interfaces go through unread.
        Assert.False(IsAllowed(filter, query, [1, 2, 3]));
        var other = Request(Guid.NewGuid(), 3);
        Assert.False(filter.WantsStub(other));
        Assert.True(IsAllowed(filter, other, null));

        static byte[] Add(string name) =>
            new AddToRefresherRequest(new RefresherId("CLIENT", 1, Guid.NewGuid()), name).Encode(This);

        static byte[] Indicate(string name) => new IndicateRequest(
            [new EncodingUnit(ObjectBlock.Instance(InstanceType.OfClass(new ClassPart { Name = name })))]).Encode(This);
    }

    [Fact]
    public void SealedCallsAreDeniedUnlessAllowed()
    {
        var denials = new List<string>();
        var request = Services(ServicesOpnum.ExecQuery) with
        {
            AuthLevel = AuthLevel.PacketPrivacy,
            Visibility = StubVisibility.Sealed,
        };
        Assert.False(IsAllowed(
            new WmiFilter(new AllowAll()) { OnDenied = (_, _, reason) => denials.Add(reason) }, request, null));
        Assert.Equal(["the call is sealed"], denials);
        var open = new WmiFilter(new ReadOnlyPolicy()) { AllowSealed = true };
        Assert.True(IsAllowed(open, request, null));
        Assert.False(IsAllowed(
            open, Services(ServicesOpnum.ExecMethod), new ExecMethodRequest("Win32_Service", "StopService").Encode(This)));
    }

    /// <summary>A policy that refuses the methods of the 32-bit providers.</summary>
    [Fact]
    public void DecidesOnTheContext()
    {
        var filter = new WmiFilter(new DcomPolicyChain(new AllowAll(), new Policy((call, context) =>
            call is not WmiCall.ExecMethod
                || context?.Properties.Any(p => p.Name == "__ProviderArchitecture" && p.Value is ContextValue.I4 { Value: 32 }) != true)));
        var context = WbemContext.ForArchitecture(32);
        var invoke = Services(ServicesOpnum.ExecMethod);
        Assert.False(IsAllowed(
            filter, invoke, new ExecMethodRequest("StdRegProv", "CreateKey", null, 0, context).Encode(This)));
        Assert.True(IsAllowed(filter, invoke, new ExecMethodRequest("StdRegProv", "CreateKey").Encode(This)));
        Assert.True(IsAllowed(
            filter, Services(ServicesOpnum.ExecQuery), new ExecQueryRequest("SELECT * FROM A", 0, context).Encode(This)));
    }

    /// <summary>A decision that DCOM does not have refuses the call.</summary>
    [Fact]
    public void CallsAreNotRewritten()
    {
        var filter = new WmiFilter(new DcomPolicyChain(new AllowAll(), new Rewriting()));
        Assert.False(IsAllowed(filter, Services(ServicesOpnum.ExecQuery), Query("SELECT * FROM A")));
    }

    private static bool IsAllowed(WmiFilter filter, RequestInfo request, byte[]? stub) =>
        filter.OnRequest(request, stub is null ? default(ReadOnlyMemory<byte>?) : stub.AsMemory()) == Verdict.Allow;

    private static byte[] Query(string wql) => new ExecQueryRequest(wql).Encode(This);

    private static RequestInfo Services(ushort opnum) => Request(WmiId.IidWbemServices, opnum);

    private static RequestInfo Request(Guid iid, ushort opnum) => new()
    {
        CallId = 1,
        ContextId = 0,
        Interface = DcomId.Interface(iid),
        Opnum = opnum,
        AuthLevel = AuthLevel.Connect,
        Visibility = StubVisibility.Clear,
    };

    private sealed class Policy(Func<WmiCall, WbemContext?, bool> allows) : IDcomPolicy
    {
        public Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context) =>
            allows(call, context) ? Decision.Allow : Decision.Deny("no");
    }

    private sealed class Rewriting : IDcomPolicy
    {
        public Decision Decide(ClientIdentity? client, WmiCall call, WbemContext? context) => Decision.Rewrite("");
    }
}
