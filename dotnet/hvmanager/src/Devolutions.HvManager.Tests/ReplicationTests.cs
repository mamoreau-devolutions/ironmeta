using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

public sealed class ReplicationTests
{
    private static ReplicationAuthEntry Entry(string server, string location = "") =>
        new() { AllowedPrimaryServer = server, StorageLocation = location };

    [Fact]
    public void RequestableStatesMatchTheWmiValueMap()
    {
        foreach (ushort code in new ushort[] { 1, 2, 3, 4, 7, 9 })
        {
            Assert.Equal(code, ReplicationStates.FromCode(code).RequestCode());
        }

        Assert.Null(ReplicationState.FailedOver.RequestCode());
    }

    [Fact]
    public void AuthorizationEntriesMatchNamesAndDomains()
    {
        Assert.True(Entry("*").Allows("hv1.corp.local"));
        Assert.True(Entry("HV1.corp.local").Allows("hv1.CORP.local"));
        Assert.True(Entry("*.corp.local").Allows("hv1.corp.local"));
        Assert.False(Entry("*.corp.local").Allows("corp.local"));
        Assert.False(Entry("*.corp.local").Allows("hv1.evilcorp.local"));
        Assert.False(Entry("hv2.corp.local").Allows("hv1.corp.local"));
    }

    [Fact]
    public void ReplicaServerSettingsAreCheckedOnlyWhenEnabled()
    {
        var settings = new HostReplicationSettings();
        Assert.Null(settings.Problem([]));
        settings = settings with { RecoveryServerEnabled = true };
        Assert.NotNull(settings.Problem([]));
        settings = settings with { KerberosHttpEnabled = true, HttpPort = 80, AllowAnyAuthenticatedServer = true };
        Assert.NotNull(settings.Problem([]));
        settings = settings with { DefaultStorageLocation = @"D:\Replica" };
        Assert.Null(settings.Problem([]));
        settings = settings with { CertHttpsEnabled = true, CertThumbprint = "00", HttpsPort = 80 };
        Assert.NotNull(settings.Problem([]));
    }

    [Fact]
    public void AuthorizationChangesTouchOnlyWhatDiffers()
    {
        ReplicationAuthEntry[] existing = [Entry("a", @"D:\A"), Entry("b", @"D:\B"), Entry("c", @"D:\C")];
        ReplicationAuthEntry[] wanted = [Entry("A", @"D:\A"), Entry("b", @"E:\B"), Entry("d", @"D:\D")];
        var changes = HyperVClient.AuthorizationChangesOf(existing, wanted);
        Assert.Equal(["c"], changes.Removed);
        Assert.Equal([Entry("b", @"E:\B")], changes.Modified);
        Assert.Equal([Entry("d", @"D:\D")], changes.Added);
    }
}
