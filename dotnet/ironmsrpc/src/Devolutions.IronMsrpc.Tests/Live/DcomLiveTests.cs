using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;

namespace Devolutions.IronMsrpc.Tests.Live;

public class DcomLiveTests
{
    private static readonly Guid ClsidWbemLevel1Login = new("8bc3f05e-d86b-11d0-a075-00c04fb68820");
    private static readonly Guid IidWbemLevel1Login = new("f309ad18-d86a-11d0-a075-00c04fb68820");

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ActivationAndPinging(SecurityPackage package)
    {
        await using var dcom = new DcomClient(
            LiveServer.Host, LiveServer.OptionsFor(package), pingPeriod: TimeSpan.FromMilliseconds(500));
        var login = await dcom.ActivateAsync(ClsidWbemLevel1Login, IidWbemLevel1Login);
        Assert.NotEqual(0ul, login.Oid);
        var unknown = await login.QueryInterfaceAsync(DcomId.IidUnknown);

        // Concurrent ORPC calls on the exporter connection.
        foreach (var other in await Task.WhenAll(
            unknown.QueryInterfaceAsync(DcomId.IidUnknown),
            login.QueryInterfaceAsync(DcomId.IidUnknown),
            unknown.QueryInterfaceAsync(DcomId.IidUnknown)))
        {
            await other.ReleaseAsync();
        }

        Assert.Equal((login.Oid, login.Oxid), (unknown.Oid, unknown.Oxid));
        Assert.Equal(1, dcom.ExporterConnections);

        // A ComplexPing creates the set, then SimplePings keep it.
        for (var i = 0; dcom.Pings < 3; i++)
        {
            Assert.True(i < 100, $"no three pings: {dcom.LastPingError}");
            await Task.Delay(100);
        }

        // A reference to the same object: unmarshaled on the shared connection, and by another client through ResolveOxid2.
        // Both use the references of `unknown`: they are not released.
        var reference = new ObjRef.Standard(DcomId.IidUnknown, unknown.Reference, new DualStringArray());
        var shared = await login.UnmarshalAsync(reference);
        Assert.Equal(unknown.Ipid, shared.Ipid);
        await using (var otherClient = new DcomClient(LiveServer.Host, LiveServer.OptionsFor(package)))
        {
            var resolved = await otherClient.UnmarshalAsync(reference);
            var again = await resolved.QueryInterfaceAsync(DcomId.IidUnknown);
            Assert.Equal(login.Oid, again.Oid);
            await again.ReleaseAsync();
        }

        await unknown.ReleaseAsync();
        await login.ReleaseAsync();
        await login.ReleaseAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => login.QueryInterfaceAsync(DcomId.IidUnknown));
    }

    [SkippableFact]
    public async Task LegacyActivation()
    {
        await using var dcom = new DcomClient(LiveServer.Host, LiveServer.Options);
        await using (var login = await dcom.ActivateLegacyAsync(ClsidWbemLevel1Login, IidWbemLevel1Login))
        {
            Assert.NotEqual(0ul, login.Oid);
        }

        // The connection to the exporter closed with its last object.
        Assert.Equal(0, dcom.ExporterConnections);
    }

    [SkippableFact]
    public async Task Failures()
    {
        await using var dcom = new DcomClient(LiveServer.Host, LiveServer.Options);
        var error = await Assert.ThrowsAsync<RpcException>(
            () => dcom.ActivateAsync(new Guid("0bad0bad-0000-0000-0000-000000000000"), DcomId.IidUnknown));
        Assert.Equal((RpcError.Status, HResult.ClassNotRegistered), (error.Error, error.Status));
        await using var login = await dcom.ActivateAsync(ClsidWbemLevel1Login, IidWbemLevel1Login);
        error = await Assert.ThrowsAsync<RpcException>(
            () => login.QueryInterfaceAsync(new Guid("0bad0bad-0000-0000-0000-000000000000")));
        Assert.Equal((RpcError.Status, HResult.NoInterface), (error.Error, error.Status));
    }
}
