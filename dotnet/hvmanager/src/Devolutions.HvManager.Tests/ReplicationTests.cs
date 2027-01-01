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

    private const string SomeTime = "2026-12-31 10:00:00";

    private static VmReplicationInfo Info(ReplicationMode mode, ReplicationState state) => new()
    {
        Mode = mode,
        Relationship = new ReplicationRelationship { State = state, LastReplicationTime = SomeTime },
    };

    [Fact]
    public void AVmWithoutReplicationCanOnlyEnableIt()
    {
        var vm = new VmReplicationInfo();
        Assert.Equal([ReplicationAction.Enable], vm.AvailableActions(false));
        Assert.Empty(vm.AvailableActions(true));
    }

    [Fact]
    public void AReplicatingPrimaryCanOnlyFailOverAsPlanned()
    {
        Assert.Equal(
            [
                ReplicationAction.PlannedFailover,
                ReplicationAction.Pause(ReplicationLink.Primary),
                ReplicationAction.ViewHealth,
                ReplicationAction.Remove,
            ],
            Info(ReplicationMode.Primary, ReplicationState.Replicating).AvailableActions(false));
    }

    [Fact]
    public void ATestFailoverInProgressCanBeStoppedAndNotStartedAgain()
    {
        var replica = Info(ReplicationMode.Replica, ReplicationState.Replicating);
        Assert.Contains(ReplicationAction.TestFailover, replica.AvailableActions(false));
        replica = replica with { TestReplicaId = "test" };
        var actions = replica.AvailableActions(false);
        Assert.Contains(ReplicationAction.StopTestFailover, actions);
        Assert.DoesNotContain(ReplicationAction.TestFailover, actions);
    }

    [Fact]
    public void AnExtendedReplicaThatFailedOverCanContinueWithTheThirdServer()
    {
        var replica = Info(ReplicationMode.Replica, ReplicationState.FailedOver) with
        {
            Extended = new ReplicationRelationship
            {
                Link = ReplicationLink.Extended,
                State = ReplicationState.Replicating,
                LastReplicationTime = SomeTime,
            },
        };
        var actions = replica.AvailableActions(false);
        Assert.Contains(ReplicationAction.ContinueWithExtendedReplica, actions);
        Assert.DoesNotContain(ReplicationAction.Pause(ReplicationLink.Extended), actions);
        Assert.DoesNotContain(ReplicationAction.Extend, actions);
    }

    [Fact]
    public void CsvReportsQuoteWhatNeedsIt()
    {
        var report = new ReplicationHealthReport { VmName = "web, \"front\"", Mode = ReplicationMode.Replica };
        var csv = report.ToCsv(ReplicationLink.Primary);
        Assert.StartsWith("Virtual machine,\"web, \"\"front\"\"\"\r\n", csv, StringComparison.Ordinal);
        Assert.Contains("Last test failover,", csv, StringComparison.Ordinal);
    }

    [Fact]
    public void RecoveryPointKindsComeFromTheSystemType()
    {
        Assert.Equal(
            RecoveryPointKind.PlannedFailover,
            RecoveryPointKinds.FromSystemType("Microsoft:Hyper-V:Snapshot:Replica:PlannedFailover"));
        Assert.Null(RecoveryPointKinds.FromSystemType("Microsoft:Hyper-V:Snapshot:Realized"));
    }

    [Fact]
    public void StatisticsComeFromThePropertiesThatWmiHas()
    {
        const string Xml = """
            <INSTANCE CLASSNAME="Msvm_ReplicationStatistics">
                <PROPERTY NAME="LastTestFailoverTime" TYPE="datetime"><VALUE>16010101000000.000000-000</VALUE></PROPERTY>
                <PROPERTY NAME="MaxReplicationSize" TYPE="uint64"><VALUE>4096</VALUE></PROPERTY>
                <PROPERTY NAME="NetworkFailureCount" TYPE="uint32"><VALUE>1</VALUE></PROPERTY>
                <PROPERTY NAME="ReplicationLatency" TYPE="uint32"><VALUE>21</VALUE></PROPERTY>
                <PROPERTY NAME="ReplicationMissCount" TYPE="uint32"><VALUE>2</VALUE></PROPERTY>
                <PROPERTY NAME="ReplicationSize" TYPE="uint64"><VALUE>6144</VALUE></PROPERTY>
                <PROPERTY NAME="ReplicationSuccessCount" TYPE="uint32"><VALUE>3</VALUE></PROPERTY>
            </INSTANCE>
            """;
        var stats = HyperVClient.ParseStatistics(Xml);
        Assert.Equal(3u, stats.Successful);
        Assert.Equal(5u, stats.Expected);
        Assert.Equal(1u, stats.Errors);
        Assert.Equal(2048ul, stats.AverageSizeBytes);
        Assert.Equal(4096ul, stats.MaxSizeBytes);
        Assert.Equal(7u, stats.AverageLatencySecs);
        Assert.Equal("", stats.LastTestFailoverTime);
    }

    [Fact]
    public void IdentifiersComeOutOfInstancesAndPaths()
    {
        const string Id = "018BA120-B018-4B4B-8892-7C3DAAD7DFBA";
        var instance = $@"Microsoft:{Id}\HVR\1";
        Assert.Equal(Id, HyperVClient.InstanceVmId(instance));
        Assert.Equal(ReplicationLink.Extended, HyperVClient.LinkOfInstance(instance));
        Assert.Equal(
            Id,
            HyperVClient.SystemIdOfPath(
                $@"root\virtualization\v2:Msvm_ComputerSystem.CreationClassName=""Msvm_ComputerSystem"",Name=""{Id}"""));
    }
}
