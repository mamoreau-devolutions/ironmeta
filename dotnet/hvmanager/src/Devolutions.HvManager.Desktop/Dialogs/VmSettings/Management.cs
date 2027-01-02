using System.Globalization;
using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Name, services, checkpoints, and what the virtual machine does when its server starts and stops: <c>vm_settings/management.rs</c>.</summary>
internal static class VmSettingsManagement
{
    public static void Name(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Name", Edit.Name);
        var settings = form.Draft.Wanted;
        form.Text("Name:", settings.Name, (draft, value) => draft.Wanted.Name = value);
        if (settings.IsCheckpoint)
        {
            form.Fact("Taken:", settings.CreationTime);
        }
        else
        {
            form.Fact("Generation:", settings.Generation.ToString(CultureInfo.InvariantCulture));
            form.Fact("Configuration version:", settings.Version);
        }

        form.Multiline("Notes:", settings.Notes, (draft, value) => draft.Wanted.Notes = value);
    }

    public static void IntegrationServices(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Integration Services", Edit.IntegrationServices);
        form.Note("Services that Hyper-V offers to the guest. Its operating system must support them too.");
        var services = form.Draft.Wanted.IntegrationServices;
        for (var index = 0; index < services.Count; index++)
        {
            var at = index;
            form.Check(services[index].DisplayName, services[index].Enabled, (draft, value) =>
            {
                var list = draft.Wanted.IntegrationServices;
                if (at < list.Count)
                {
                    list[at] = list[at] with { Enabled = value };
                }
            });
        }
    }

    public static void Checkpoints(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Checkpoints", Edit.CheckpointPolicy);
        var settings = form.Draft.Wanted;
        var policy = settings.CheckpointPolicy;
        form.Toggle("Enable checkpoints", policy != CheckpointPolicy.Disabled, (draft, value) =>
            draft.Wanted.CheckpointPolicy = value ? CheckpointPolicies.Default : CheckpointPolicy.Disabled);
        if (policy != CheckpointPolicy.Disabled)
        {
            var isStandard = policy == CheckpointPolicy.Standard;
            form.Choices<bool>(
                [
                    (false, "Production: consistent data, made with the backup services of the guest"),
                    (true, "Standard: with the memory and the running programs"),
                ],
                isStandard,
                (draft, value) => draft.Wanted.CheckpointPolicy = value ? CheckpointPolicy.Standard : CheckpointPolicies.Default);
            if (!isStandard)
            {
                form.Check(
                    "Make a standard checkpoint when the guest cannot make a production one",
                    policy == CheckpointPolicy.ProductionOrStandard,
                    (draft, value) => draft.Wanted.CheckpointPolicy =
                        value ? CheckpointPolicy.ProductionOrStandard : CheckpointPolicy.ProductionOnly);
            }

            form.Check(
                "Make a checkpoint automatically when the virtual machine starts",
                settings.HasAutomaticCheckpoints,
                (draft, value) => draft.Wanted.HasAutomaticCheckpoints = value);
        }

        form.Heading("Files");
        var reason = VmSettingsDialog.WhyNot(settings, Edit.CheckpointFolder);
        if (!settings.IsCheckpoint && reason is not null)
        {
            form.Note(reason);
        }

        form.SetEditable(reason is null);
        form.Path(
            "Folder for the configuration and the saved state of checkpoints:",
            settings.CheckpointFolder,
            PathKind.Folder,
            (draft, value) => draft.Wanted.CheckpointFolder = value);
    }

    public static void SmartPaging(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Smart Paging", Edit.SmartPaging);
        form.Note("When a virtual machine with dynamic memory restarts and the server is short of memory, Hyper-V pages to a file for a while.");
        form.Path("Folder for the file:", form.Draft.Wanted.SmartPagingFolder, PathKind.Folder, (draft, value) =>
            draft.Wanted.SmartPagingFolder = value);
    }

    public static void StartAction(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Automatic Start", Edit.StartAction);
        form.Note("What to do with the virtual machine when the server starts.");
        var (action, delay) = (form.Draft.Wanted.StartAction, form.Draft.Wanted.StartDelaySecs);
        var options = new[] { AutoStartAction.Nothing, AutoStartAction.StartIfRunning, AutoStartAction.AlwaysStart }
            .Select(action => (action, action.Label()))
            .ToList();
        form.Choices(options, action, (draft, value) => draft.Wanted.StartAction = value);
        if (action != AutoStartAction.Nothing)
        {
            form.Heading("Delay");
            form.Number("Seconds to wait before it starts:", delay, 0, 1_000_000_000, (draft, value) =>
                draft.Wanted.StartDelaySecs = VmSettingsDialog.Small(value));
            form.Note("Different delays keep the virtual machines from competing for the server when it starts.");
        }
    }

    public static void StopAction(Form<VmDraft> form)
    {
        VmSettingsDialog.Begin(form, "Automatic Stop", Edit.StopAction);
        form.Note("What to do with the virtual machine when the server shuts down.");
        var action = form.Draft.Wanted.StopAction;
        var options = new[] { AutoStopAction.Save, AutoStopAction.TurnOff, AutoStopAction.ShutDown }
            .Select(action => (action, action.Label()))
            .ToList();
        form.Choices(options, action, (draft, value) => draft.Wanted.StopAction = value);
        switch (action)
        {
            case AutoStopAction.Save:
                form.Note("While the virtual machine runs, Hyper-V keeps disk space free for all of its memory.");
                break;
            case AutoStopAction.TurnOff:
                form.Warning("The guest loses what it did not write to its disks.");
                break;
            default:
                form.Note("Needs the shutdown integration service in the guest.");
                break;
        }
    }
}
