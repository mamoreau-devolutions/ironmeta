using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;

namespace Devolutions.IronMsrpc.Tests.Proxy;

public class RpcPolicyTests
{
    private static readonly SyntaxId Echo = new("12345678-9abc-def0-0102-030405060708", 1, 0);
    private static readonly Guid Allowed = new("8bc3f05e-d86b-11d0-a075-00c04fb68820");
    private static readonly Guid Other = new("00000001-0000-0000-c000-000000000046");

    [Fact]
    public void InterfacesAndOperations()
    {
        var denied = new List<string>();
        var filter = new RpcPolicy().AllowOperations(Echo, 0).AllowOperations(Echo, 2).CreateFilter(denied.Add);
        Assert.True(filter.OnBind(Bind(null, DcomId.ObjectExporter, Echo)));
        Assert.False(filter.OnBind(Bind(null, DcomId.ObjectExporter)));
        Assert.Same(Verdict.Allow, filter.OnRequest(Request(Echo, 0, StubVisibility.Sealed), null));
        Assert.Same(Verdict.Allow, filter.OnRequest(Request(Echo, 2, StubVisibility.Sealed), null));
        Assert.Same(Verdict.Deny, filter.OnRequest(Request(Echo, 1), null));

        // Another version of the interface is another interface.
        Assert.Same(Verdict.Deny, filter.OnRequest(Request(new SyntaxId(Echo.Uuid, 2), 0), null));
        Assert.Same(Verdict.Deny, filter.OnRequest(Request(Echo, 0) with { Interface = null }, null));
        Assert.Equal(4, denied.Count);
    }

    [Fact]
    public void AuthenticationLevel()
    {
        var filter = new RpcPolicy().AllowInterface(Echo).RequireAuthLevel(AuthLevel.PacketIntegrity).CreateFilter();
        Assert.False(filter.OnBind(Bind(null, Echo)));
        Assert.False(filter.OnBind(Bind((AuthType.WinNt, AuthLevel.Connect), Echo)));
        Assert.True(filter.OnBind(Bind((AuthType.WinNt, AuthLevel.PacketIntegrity), Echo)));
        Assert.True(filter.OnBind(Bind((AuthType.GssKerberos, AuthLevel.PacketPrivacy), Echo)));

        // An alter_context without authentication keeps the level of the bind.
        var alter = Bind(null, Echo) with { IsAlterContext = true };
        Assert.True(filter.OnBind(alter));
        Assert.False(filter.OnBind(Bind(null, Echo)));
        Assert.False(filter.OnBind(alter));
        Assert.Same(Verdict.Deny, filter.OnRequest(Request(Echo, 0) with { AuthLevel = AuthLevel.Connect }, null));
    }

    [Fact]
    public void Activations()
    {
        var orpcThis = new OrpcThis();
        var create = Request(DcomId.RemoteScmActivator, ActivationOpnum.RemoteCreateInstance, StubVisibility.Signed);
        var hidden = create with { Visibility = StubVisibility.Sealed };

        // Any class, without looking.
        var open = new RpcPolicy().AllowDcomRuntime().CreateFilter();
        Assert.False(open.WantsStub(hidden));
        Assert.Same(Verdict.Allow, open.OnRequest(hidden, null));

        var filter = new RpcPolicy().AllowDcomRuntime().AllowActivation(Allowed).CreateFilter();
        Assert.True(filter.WantsStub(create));
        Assert.Same(Verdict.Allow, filter.OnRequest(create, Stub(Allowed).Encode(orpcThis)));
        Assert.Same(Verdict.Deny, filter.OnRequest(create, Stub(Other).Encode(orpcThis)));
        Assert.Same(Verdict.Deny, filter.OnRequest(create, new byte[12]));

        // The class cannot be seen.
        Assert.Same(Verdict.Deny, filter.OnRequest(hidden, null));

        var legacy = Request(DcomId.Activation, ActivationOpnum.RemoteActivation);
        Assert.True(filter.WantsStub(legacy));
        Assert.Same(Verdict.Allow, filter.OnRequest(legacy, Stub(Allowed).EncodeRemoteActivation(orpcThis)));
        Assert.Same(Verdict.Deny, filter.OnRequest(legacy, Stub(Other).EncodeRemoteActivation(orpcThis)));

        // RemoteGetClassObject has its own layout.
        const ushort GetClass = ActivationOpnum.RemoteGetClassObject;
        var getClass = Request(DcomId.RemoteScmActivator, GetClass);
        Assert.Same(Verdict.Allow, filter.OnRequest(getClass, Stub(Allowed).Encode(orpcThis, GetClass)));

        var ping = Request(DcomId.ObjectExporter, 1, StubVisibility.Sealed);
        Assert.False(filter.WantsStub(ping));
        Assert.Same(Verdict.Allow, filter.OnRequest(ping, null));

        static ActivationRequest Stub(Guid clsid) => new(clsid, DcomId.RemUnknown.Uuid);
    }

    private static BindInfo Bind((AuthType, AuthLevel)? auth, params SyntaxId[] interfaces) =>
        new() { CallId = 1, IsAlterContext = false, Interfaces = interfaces, Auth = auth };

    private static RequestInfo Request(
        SyntaxId syntax, ushort opnum, StubVisibility visibility = StubVisibility.Clear) => new()
        {
            CallId = 1,
            ContextId = 0,
            Interface = syntax,
            Opnum = opnum,
            AuthLevel = AuthLevel.PacketIntegrity,
            Visibility = visibility,
        };
}
