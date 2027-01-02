using Avalonia.Controls;
using Avalonia.Platform.Storage;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>dialogs/replication_health.rs: the state, statistics and problems of each link of a virtual machine.</summary>
internal static class ReplicationHealthDialog
{
    internal sealed class HealthDraft(string vmId)
    {
        public string VmId { get; } = vmId;

        public ReplicationHealthReport? Report { get; set; }

        public ReplicationLink Link { get; set; } = ReplicationLink.Primary;
    }

    public static void Open(AppState state, string serverKey, VmSummary vm)
    {
        ArgumentNullException.ThrowIfNull(vm);
        var form = Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<HealthDraft>
            {
                Title = $"Replication Health of {vm.Name}",
                Size = (640, 620),
                Accept = "Close",
                Pages = [new Page<HealthDraft>("Health", HealthPage)],
                Submit = form => form.Close(),
            },
            new HealthDraft(vm.Id));
        Reload(form);
    }

    private static void Reload(Form<HealthDraft> form)
    {
        var vmId = form.Draft.VmId;
        form.Load(
            "Reading the replication health\u2026",
            client => client.ReplicationHealthAsync(vmId),
            (form, report) => form.Change(draft => draft.Report = report));
    }

    private static void HealthPage(Form<HealthDraft> form)
    {
        var draft = form.Draft;
        if (draft.Report is not { } report)
        {
            form.Note("Loading\u2026");
            return;
        }

        var health = report.Extended is { } extendedHealth && draft.Link == ReplicationLink.Extended ? extendedHealth : report.Primary;
        if (report.Extended is not null)
        {
            form.Choices(
                [
                    (ReplicationLink.Primary, "Replication from the primary server"),
                    (ReplicationLink.Extended, "Extended replication to a third server"),
                ],
                draft.Link,
                (draft, value) => draft.Link = value);
        }

        var relationship = health.Relationship;
        form.Fact("Role:", report.Mode.Label());
        form.Fact("State:", relationship.State.Label());
        form.Fact("Health:", relationship.Health.Label());
        form.Fact("Primary server:", health.PrimaryServer);
        form.Fact("Replica server:", health.ReplicaServer);
        form.Fact("Last replication:", relationship.LastReplicationTime);
        if (report.Mode.IsReplica())
        {
            form.Fact("Last change applied:", relationship.LastApplyTime);
            form.Fact("Last test failover:", health.Statistics.LastTestFailoverTime);
        }

        if (relationship.Health != ReplicationHealth.Normal || health.Issues.Count > 0)
        {
            form.Heading("Problems");
            if (health.Issues.Count == 0)
            {
                form.Note("Hyper-V reports no details. The event logs may have more.");
            }

            foreach (var issue in health.Issues)
            {
                form.Warning(issue);
            }
        }

        var stats = health.Statistics;
        form.Heading("Statistics");
        form.Fact("From:", stats.StartTime);
        form.Fact("To:", stats.EndTime);
        form.Fact("Average size:", Format.FormatBytes(stats.AverageSizeBytes));
        form.Fact("Largest size:", Format.FormatBytes(stats.MaxSizeBytes));
        form.Fact("Average latency:", FormatLatency(stats.AverageLatencySecs));
        form.Fact("Largest latency:", FormatLatency(stats.MaxLatencySecs));
        form.Fact("Replications:", $"{stats.Successful} of {stats.Expected} succeeded");
        form.Fact("Errors:", $"{stats.Errors}");
        form.Fact("Waiting to be sent:", Format.FormatBytes(stats.PendingSizeBytes));

        form.Buttons(
        [
            new("Refresh", Reload),
            new("Reset Statistics\u2026", Reset),
            new("Save As\u2026", Save),
            new("View Events\u2026", form => form.State.ReportFailure(() => JobsAndEvents.OpenEvents(form.State, form.ServerKey))),
        ]);
    }

    internal static string FormatLatency(uint seconds) =>
        seconds < 60 ? $"{seconds} s" : $"{seconds / 60} min {seconds % 60} s";

    private static void Reset(Form<HealthDraft> form) =>
        form.State.Confirm(
            Question.ResetReplicationStatistics,
            "Reset Statistics",
            "Start counting again from now? The statistics so far are lost.",
            _ =>
            {
                var (vmId, link) = (form.Draft.VmId, form.Draft.Link);
                form.Load(
                    "Resetting the statistics\u2026",
                    async client =>
                    {
                        await client.ResetReplicationStatisticsAsync(vmId, link).ConfigureAwait(false);
                        return default(Unit);
                    },
                    (form, _) => Reload(form));
            });

    /// <summary>Save the report as comma-separated values on this computer.</summary>
    private static async void Save(Form<HealthDraft> form)
    {
        if (form.Draft.Report is not { } report)
        {
            return;
        }

        var name = $"{report.VmName} replication.csv";
        var csv = report.ToCsv(form.Draft.Link);
        try
        {
            if (TopLevel.GetTopLevel(form.Window)?.StorageProvider is not { } storage)
            {
                return;
            }

            var picked = await storage.SaveFilePickerAsync(new FilePickerSaveOptions
            {
                Title = "Save Replication Health",
                SuggestedFileName = name,
                DefaultExtension = "csv",
                FileTypeChoices = [new FilePickerFileType("Comma-separated values") { Patterns = ["*.csv"] }],
            }).ConfigureAwait(true);
            if (picked?.TryGetLocalPath() is not { } path)
            {
                return;
            }

            try
            {
                await File.WriteAllTextAsync(path, csv).ConfigureAwait(true);
                form.ShowMessage($"Saved to {path}.");
            }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException)
            {
                form.ShowError($"Cannot save the report: {error.Message}");
            }
        }
        catch (Exception error) when (error is InvalidOperationException or NotSupportedException)
        {
            form.ShowError(AppState.ErrorText(error));
        }
    }
}
