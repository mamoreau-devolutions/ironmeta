using Avalonia.Controls;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>What the host is doing, and what it logged.</summary>
public static class JobsAndEvents
{
    // -----------------------------------------------------------------------
    // Jobs
    // -----------------------------------------------------------------------

    public static void OpenJobs(AppState state, string serverKey)
    {
        var dialog = new Dialog<JobsDraft>
        {
            Title = "Jobs",
            Size = (720, 540),
            Accept = "Close",
            Pages = [new Page<JobsDraft>("Jobs", RenderJobs)],
            Submit = form => form.Close(),
        };
        LoadJobs(Forms.OpenDialog(state, serverKey, dialog, new JobsDraft()));
    }

    private static void LoadJobs(Form<JobsDraft> form) =>
        form.Load(
            "Reading the jobs\u2026",
            client => client.ListJobsAsync(),
            (form, jobs) => form.Change(draft => draft.Jobs = jobs));

    private static void RenderJobs(Form<JobsDraft> form)
    {
        if (form.Draft.Jobs is not { } jobs)
        {
            return;
        }

        form.Buttons([new("Refresh", LoadJobs)]);
        if (jobs.Count == 0)
        {
            form.Note("The host is doing nothing, and did nothing in the last minutes.");
        }

        foreach (var job in jobs)
        {
            var title = $"{job.Name} \u2014 {job.StateLabel}, {job.PercentComplete} %";
            var buttons = new List<FormCommand<JobsDraft>>();
            if (job.Cancellable && job.IsRunning)
            {
                var path = job.Path;
                buttons.Add(new("Cancel", form => Cancel(form, path)));
            }

            form.Item(title, buttons);
            if (job.StartTime.Length > 0)
            {
                form.Note($"Started {job.StartTime}");
            }

            if (job.Description.Length > 0 && job.Description != job.Name)
            {
                form.Note(job.Description);
            }

            if (job.ErrorCode != 0)
            {
                form.Warning($"Error {job.ErrorCode}: {job.ErrorDescription}");
            }
        }
    }

    private static void Cancel(Form<JobsDraft> form, string path) =>
        form.Load(
            "Cancelling the job\u2026",
            async client =>
            {
                await client.CancelJobAsync(path).ConfigureAwait(false);
                return default(Unit);
            },
            (form, _) => LoadJobs(form));

    // -----------------------------------------------------------------------
    // Events
    // -----------------------------------------------------------------------

    private const int Events = 200;

    public static void OpenEvents(AppState state, string serverKey)
    {
        var dialog = new Dialog<EventsDraft>
        {
            Title = "Hyper-V Events",
            Size = (860, 620),
            Accept = "Close",
            Pages = [new Page<EventsDraft>("Events", RenderEvents)],
            Submit = form => form.Close(),
        };
        LoadEvents(Forms.OpenDialog(state, serverKey, dialog, new EventsDraft()));
    }

    private static void LoadEvents(Form<EventsDraft> form) =>
        form.Load(
            "Reading the events\u2026",
            client => client.ListHyperVEventsAsync(Events),
            (form, events) => form.Change(draft => draft.Events = events));

    private static void RenderEvents(Form<EventsDraft> form)
    {
        var draft = form.Draft;
        if (draft.Events is not { } events)
        {
            return;
        }

        var (level, search) = (draft.Level, draft.Search);
        if (events.ClassicReason is { } reason)
        {
            form.Warning(
                $"Only the System log was read: the event log service of the host could not be reached ({reason}). "
                + "On the host, enable the firewall rules \"Remote Event Log Management\".");
        }
        else
        {
            form.Note("The events that Hyper-V logged on the host in the last seven days, in all its logs.");
        }

        var levels = Enum.GetValues<EventLevel>();
        form.Select(
            "Level:",
            [.. levels.Select(Label)],
            Array.IndexOf(levels, level),
            (form, index) =>
            {
                var chosen = levels[index];
                if (chosen != level)
                {
                    form.Change(draft => draft.Level = chosen);
                }
            });
        form.Text("Text, source or number:", search, (draft, value) => draft.Search = value);
        form.Buttons([new("Search", form => form.Redraw()), new("Refresh", LoadEvents)]);
        var isEmpty = true;
        foreach (var entry in draft.Shown())
        {
            isEmpty = false;
            var title = new TextBlock
            {
                Text = $"{entry.TimeGenerated} \u2014 {entry.SourceName} {entry.EventCode}, {entry.EventType} ({entry.LogFile})",
            };
            switch (LevelOf(entry))
            {
                case EventLevel.Errors:
                    title.Foreground = Theme.Brush(Theme.Danger);
                    break;
                case EventLevel.Warnings:
                    title.Foreground = Theme.Brush(Theme.Warning);
                    break;
                default:
                    break;
            }

            form.Add(title);
            form.Note(entry.Message);
        }

        if (isEmpty)
        {
            form.Note("There is no such event.");
        }
    }

    private static string Label(EventLevel level) => level switch
    {
        EventLevel.All => "All events",
        EventLevel.Errors => "Errors",
        EventLevel.Warnings => "Warnings",
        _ => "Information",
    };

    internal static EventLevel LevelOf(HostEventLogEntry entry) => entry.EventType.ToLowerInvariant() switch
    {
        "error" or "critical" => EventLevel.Errors,
        "warning" => EventLevel.Warnings,
        _ => EventLevel.Information,
    };

    internal sealed class JobsDraft
    {
        /// <summary>Null until the host answers.</summary>
        public IReadOnlyList<HyperVJobInfo>? Jobs { get; set; }
    }

    internal enum EventLevel
    {
        All,
        Errors,
        Warnings,
        Information,
    }

    internal sealed class EventsDraft
    {
        public HostEvents? Events { get; set; }

        public EventLevel Level { get; set; }

        /// <summary>What the text of an event has.</summary>
        public string Search { get; set; } = "";

        public IEnumerable<HostEventLogEntry> Shown()
        {
            var wanted = Search.Trim().ToLowerInvariant();
            var level = Level;
            return (Events?.Events ?? []).Where(entry =>
            {
                var hasLevel = level == EventLevel.All || LevelOf(entry) == level;
                var text = $"{entry.EventCode} {entry.SourceName} {entry.LogFile} {entry.Message}";
                return hasLevel && text.ToLowerInvariant().Contains(wanted, StringComparison.Ordinal);
            });
        }
    }
}
