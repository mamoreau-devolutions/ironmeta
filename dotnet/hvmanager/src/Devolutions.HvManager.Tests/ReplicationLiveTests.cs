using Devolutions.HvManager.Core;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>Opt-in reads of Hyper-V Replica against the local host (<c>HVMANAGER_LIVE_LOCAL=1</c>).</summary>
public sealed class ReplicationLiveTests
{
    [Fact]
    public async Task LiveLocalReplicationReadOnly()
    {
        if (Environment.GetEnvironmentVariable("HVMANAGER_LIVE_LOCAL") != "1")
        {
            return;
        }

        var ct = CancellationToken.None;
        var client = await HyperVClient.ConnectAsync(ServerConnectionConfig.Local(), ct);
        await using (client)
        {
            // This host is in no failover cluster.
            Assert.Null(await client.ReplicaBrokerAsync(ct));

            var (settings, entries) = await client.ReplicaServerSettingsAsync(ct);
            Assert.NotEmpty(settings.SettingPath);
            Assert.DoesNotContain(entries, entry => entry.AllowedPrimaryServer == ReplicationConstants.AnyPrimaryServer);

            _ = await client.ReplicationCertificatesAsync(ct);

            var summaries = await client.ReplicationSummariesAsync(ct);
            foreach (var (id, summary) in summaries.Where(pair => Guid.TryParse(pair.Key, out _)))
            {
                var info = await client.VmReplicationInfoAsync(id, ct);
                Assert.Equal(summary.Mode, info.Mode);
                Assert.Equal(summary.Relationship.State, info.Relationship.State);

                var details = await client.ReplicationDetailsAsync(id, ct);
                Assert.Equal(id, details.VmId, ignoreCase: true);
                Assert.All(details.Disks, disk => Assert.NotEmpty(disk.FilePath));
                if (info.IsEnabled)
                {
                    var health = await client.ReplicationHealthAsync(id, ct);
                    Assert.Equal(info.Mode, health.Mode);
                }
            }
        }
    }
}
