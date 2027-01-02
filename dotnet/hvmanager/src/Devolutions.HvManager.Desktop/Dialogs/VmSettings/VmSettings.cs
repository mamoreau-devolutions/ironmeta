using Avalonia.Automation;
using Avalonia.Controls;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

public static partial class DialogLauncher
{
    public static partial void OpenVmSettings(AppState state, string serverKey, string vmId) =>
        VmSettingsDialog.Open(state, serverKey, new VmSubject(vmId, null), null);

    public static partial void OpenCheckpointSettings(AppState state, string serverKey, string vmId, string checkpointId) =>
        VmSettingsDialog.Open(state, serverKey, new VmSubject(vmId, checkpointId), SettingsPage.Name);
}

/// <summary>Which settings a dialog is about.</summary>
internal sealed record VmSubject(string VmId, string? CheckpointId);

internal sealed class VmDraft
{
    public VmDraft(VmSettings settings, VmSettingsHost host)
    {
        Saved = settings.Copy();
        Wanted = settings;
        Host = host;
    }

    /// <summary>Those that the host has, to know what changed.</summary>
    public VmSettings Saved { get; set; }

    public VmSettings Wanted { get; set; }

    public VmSettingsHost Host { get; set; }

    /// <summary>Certificates for replication, once a page asks for them.</summary>
    public List<HostCertificate>? Certificates { get; set; }

    /// <summary>The section shown; null until the dialog is open.</summary>
    public Signal<SettingsPage>? Page { get; set; }

    /// <summary>The sections shown before, and which of them is shown now.</summary>
    public List<SettingsPage> History { get; } = [];

    public int Position { get; set; }

    public NewHardware NewHardware { get; set; } = NewHardware.ScsiController;

    public DiskDriveKind NewDrive { get; set; } = DiskDriveKind.HardDisk;

    public int BootEntry { get; set; }

    public void Visit(SettingsPage page)
    {
        if (Position < History.Count && History[Position] == page)
        {
            return;
        }

        var keep = Math.Min(Position + 1, History.Count);
        History.RemoveRange(keep, History.Count - keep);
        History.Add(page);
        Position = History.Count - 1;
    }
}

/// <summary>Settings of a virtual machine, or of one of its checkpoints: <c>dialogs/vm_settings/mod.rs</c>.</summary>
internal static class VmSettingsDialog
{
    public static void Open(AppState state, string serverKey, VmSubject subject, SettingsPage? initial) =>
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading the settings\u2026",
            client => client.VmSettingsAsync(subject.VmId, subject.CheckpointId),
            (state, result) =>
            {
                if (!result.IsOk)
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                    return;
                }

                try
                {
                    Show(state, serverKey, result.Value.Settings, result.Value.Host, initial);
                }
                catch (InvalidOperationException ex)
                {
                    state.ReportError(ex.Message);
                }
            });

    private static string Title(VmSettings settings, VmSettingsHost host)
    {
        var what = settings.IsCheckpoint ? "Checkpoint" : "Virtual Machine";
        return $"Settings of {what} {settings.Name} on {host.Name}";
    }

    private static void Show(AppState state, string serverKey, VmSettings settings, VmSettingsHost host, SettingsPage? initial)
    {
        initial ??= settings.Generation == 2 ? SettingsPage.Firmware : SettingsPage.Bios;
        var (form, page) = Sections.OpenSections(
            state,
            serverKey,
            new SectionDialog<VmDraft, SettingsPage>
            {
                Title = Title(settings, host),
                Size = (980, 720),
                Sections = SectionsOf,
                Render = Render,
                Problem = draft => draft.Wanted.Problem(draft.Saved, draft.Host),
                Save = Save,
                Toolbar = settings.IsCheckpoint ? null : Toolbar,
            },
            new VmDraft(settings, host),
            initial);
        form.Draft.Page = page;
    }

    /// <summary>Show another section.</summary>
    public static void Go(Form<VmDraft> form, SettingsPage page) => form.Draft.Page?.Set(page);

    // ---------------------------------------------------------------------
    // Saving and loading
    // ---------------------------------------------------------------------

    /// <summary>What a save leaves: the settings read again, or the error of a change that the host refused after it may have accepted others.</summary>
    private sealed record Saved((VmSettings Settings, VmSettingsHost Host)? Read, VmSettings? Before, VmSettings? After, string? Error);

    private static void Save(Form<VmDraft> form, bool closes)
    {
        var saved = form.Draft.Saved.Copy();
        var wanted = form.Draft.Wanted.Copy();
        if (saved == wanted)
        {
            if (closes)
            {
                form.Close();
            }
            else
            {
                form.ShowMessage("Nothing changed.");
            }

            return;
        }

        form.SubmitThen(
            Lane.Dedicated,
            $"Saving the settings of {saved.Name}\u2026",
            "The settings are saved.",
            async client =>
            {
                try
                {
                    await client.SaveVmSettingsAsync(saved, wanted).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    return new Saved(null, saved, wanted, AppState.ErrorText(ex));
                }

                if (closes)
                {
                    return new Saved(null, null, null, null);
                }

                var checkpoint = wanted.IsCheckpoint ? wanted.Id : null;
                var read = await client.VmSettingsAsync(wanted.VmId, checkpoint).ConfigureAwait(false);
                return new Saved(read, null, null, null);
            },
            (form, result) =>
            {
                if (result.Error is { } error)
                {
                    form.Change(draft =>
                    {
                        draft.Saved = result.Before!;
                        draft.Wanted = result.After!;
                    });
                    form.State.StatusText.Set(error);
                    form.ShowError(error);
                }
                else if (result.Read is { } read)
                {
                    Replace(form, read);
                    form.ShowMessage("The settings are saved.");
                }
                else
                {
                    form.Close();
                }
            });
    }

    /// <summary>Show settings that were read again, or those of another virtual machine.</summary>
    private static void Replace(Form<VmDraft> form, (VmSettings Settings, VmSettingsHost Host) read)
    {
        var (settings, host) = read;
        form.Window.Title = Title(settings, host);

        // A device that was just added has another identifier now: stay on it, or on its place in the list.
        var page = form.Draft.Page?.GetUntracked() is { } shown ? SamePage(shown, form.Draft.Wanted, settings) : null;
        form.Change(draft =>
        {
            draft.Saved = settings.Copy();
            draft.Wanted = settings;
            draft.Host = host;
        });
        if (page is not null)
        {
            Go(form, page);
        }
    }

    /// <summary>The page in the new settings for what <paramref name="page"/> was about in the old ones.</summary>
    internal static SettingsPage SamePage(SettingsPage page, VmSettings old, VmSettings @new)
    {
        string? Controller(string id)
        {
            var index = old.Controllers.FindIndex(controller => controller.Id == id);
            return index >= 0 && index < @new.Controllers.Count ? @new.Controllers[index].Id : null;
        }

        string? DriveOf(string id)
        {
            if (@new.Drive(id) is not null)
            {
                return id;
            }

            return old.Drive(id) is { } drive
                ? @new.Drives.Find(other => other.Media == drive.Media && other.Location == drive.Location)?.Id
                : null;
        }

        string? Adapter(string id)
        {
            if (@new.NetworkAdapter(id) is not null)
            {
                return id;
            }

            return @new.NetworkAdapters.Find(adapter => old.NetworkAdapter(adapter.Id) is null)?.Id;
        }

        var moved = page.Kind switch
        {
            SettingsPageKind.Controller => Controller(page.Id),
            SettingsPageKind.Drive or SettingsPageKind.DriveQuality => DriveOf(page.Id),
            SettingsPageKind.Network or SettingsPageKind.NetworkAcceleration or SettingsPageKind.NetworkAdvanced => Adapter(page.Id),
            _ => null,
        };
        return moved is null ? page : page with { Id = moved };
    }

    private static void ReadAgain(Form<VmDraft> form, VmSubject subject) =>
        form.Load("Reading the settings\u2026", client => client.VmSettingsAsync(subject.VmId, subject.CheckpointId), Replace);

    /// <summary>Read settings in place of the ones shown, once the user agrees to lose the changes.</summary>
    private static void LeaveFor(Form<VmDraft> form, VmSubject subject)
    {
        var draft = form.Draft;
        if (draft.Saved == draft.Wanted)
        {
            ReadAgain(form, subject);
            return;
        }

        // The list shows the choice already: put it back until the user confirms it.
        form.Redraw();
        Questions.OpenConfirm(
            form.State,
            "Unsaved Changes",
            $"The changes to the settings of {draft.Saved.Name} are not saved. Discard them?",
            "Discard",
            true,
            () => ReadAgain(form, subject));
    }

    /// <summary>The virtual machine that the dialog is about, the sections shown before, and reading again.</summary>
    private static void Toolbar(Form<VmDraft> form, StackPanel bar)
    {
        var draft = form.Draft;
        var (vmId, position, count) = (draft.Wanted.VmId, draft.Position, draft.History.Count);
        var machines = form.State.Servers.GetUntracked()
            .FirstOrDefault(server => server.Key == form.ServerKey)?.Vms
            .Select(vm => (vm.Name, vm.Id))
            .OrderBy(vm => vm.Name, StringComparer.Ordinal)
            .ThenBy(vm => vm.Id, StringComparer.Ordinal)
            .ToList() ?? [];
        var list = new ComboBox { Width = 300 };
        AutomationProperties.SetName(list, "Virtual machine");
        foreach (var (name, _) in machines)
        {
            list.Items.Add(new ComboBoxItem { Content = name });
        }

        list.SelectedIndex = machines.FindIndex(vm => string.Equals(vm.Id, vmId, StringComparison.OrdinalIgnoreCase));
        list.SelectionChanged += (_, _) =>
        {
            if (list.SelectedIndex >= 0 && list.SelectedIndex < machines.Count)
            {
                LeaveFor(form, new VmSubject(machines[list.SelectedIndex].Id, null));
            }
        };
        bar.Children.Add(list);

        void AddButton(string label, bool isEnabled, Action clicked)
        {
            var button = new Button { Content = label, IsEnabled = isEnabled };
            button.Click += (_, _) => clicked();
            bar.Children.Add(button);
        }

        void Step(int offset)
        {
            var draft = form.Draft;
            var to = draft.Position + offset;
            if (to < 0 || to >= draft.History.Count)
            {
                return;
            }

            draft.Position = to;
            Go(form, draft.History[to]);
        }

        AddButton("< Back", position > 0, () => Step(-1));
        AddButton("Forward >", position + 1 < count, () => Step(1));
        AddButton("Refresh", true, () => LeaveFor(form, new VmSubject(vmId, null)));
    }

    // ---------------------------------------------------------------------
    // Sections
    // ---------------------------------------------------------------------

    internal static string FileName(string path)
    {
        var trimmed = path.Trim();
        return trimmed[(trimmed.LastIndexOfAny(['\\', '/']) + 1)..];
    }

    internal static string DriveSummary(DriveMedia media, VmSettingsHost host) => media switch
    {
        DriveMedia.FileMedia file when file.Path.Trim().Length == 0 => "No file chosen",
        DriveMedia.FileMedia file => FileName(file.Path),
        DriveMedia.PhysicalMedia physical => host.Disks.Concat(host.DvdDrives)
            .FirstOrDefault(device => string.Equals(device.Id, physical.Id, StringComparison.OrdinalIgnoreCase))?.Name
            ?? "Drive of the server",
        _ => "Empty",
    };

    private static List<SettingsSection<SettingsPage>> SectionsOf(VmDraft draft)
    {
        var (settings, host) = (draft.Wanted, draft.Host);
        var isSecond = settings.Generation == 2;
        List<SettingsSection<SettingsPage>> lines = [SettingsSection<SettingsPage>.Group("Hardware")];
        if (!settings.IsCheckpoint)
        {
            lines.Add(Line(SettingsPage.AddHardware, Icons.Plus, "Add Hardware"));
        }

        if (isSecond)
        {
            var first = settings.BootOrder.Count > 0 ? settings.BootOrder[0].Kind.Label() : "No boot entry";
            lines.Add(Line(SettingsPage.Firmware, Icons.Cpu, "Firmware").WithSummary($"Starts from: {first}"));
        }
        else
        {
            var first = settings.BiosBootOrder.Count > 0 ? settings.BiosBootOrder[0].Label : "";
            lines.Add(Line(SettingsPage.Bios, Icons.Cpu, "BIOS").WithSummary($"Starts from: {first}"));
        }

        if (isSecond || settings.SupportsEncryption)
        {
            var security = settings.Security;
            var summary = security.IsShielded ? "Shielded"
                : security.HasTpm ? "TPM"
                : security.EncryptsState ? "Encrypted state"
                : security.HasSecureBoot ? "Secure Boot"
                : "None";
            lines.Add(Line(SettingsPage.Security, Icons.Shield, "Security").WithSummary(summary));
        }

        var memory = settings.Memory;
        lines.Add(Line(SettingsPage.Memory, Icons.Memory, "Memory")
            .WithSummary(memory.IsDynamic ? $"{memory.StartupMb} MB, dynamic" : $"{memory.StartupMb} MB"));
        var count = settings.Processor.Count;
        lines.Add(Line(SettingsPage.Processor, Icons.Cpu, "Processor")
            .WithSummary($"{count} virtual processor{(count == 1 ? "" : "s")}"));
        lines.Add(Line(SettingsPage.ProcessorCompatibility, Icons.Cpu, "Compatibility")
            .WithSummary(settings.Processor.IsCompatible ? "Same on other processors" : "All features")
            .Nested(1));
        lines.Add(Line(SettingsPage.Numa, Icons.Cpu, "NUMA").Nested(1));
        foreach (var controller in settings.Controllers)
        {
            var icon = controller.Kind == ControllerKind.Ide ? Icons.Controller : Icons.San;
            lines.Add(Line(SettingsPage.Controller(controller.Id), icon, settings.ControllerName(controller.Id)));
            foreach (var drive in settings.DrivesOf(controller.Id))
            {
                var driveIcon = drive.Kind switch
                {
                    DiskDriveKind.Dvd => Icons.Dvd,
                    DiskDriveKind.KeyStorage => Icons.Shield,
                    _ => Icons.Disk,
                };
                var line = Line(SettingsPage.Drive(drive.Id), driveIcon, drive.Kind.Label()).Nested(1);
                if (drive.Kind != DiskDriveKind.KeyStorage)
                {
                    line = line.WithSummary(DriveSummary(drive.Media, host));
                }

                lines.Add(line);
                if (drive.Kind == DiskDriveKind.HardDisk)
                {
                    lines.Add(Line(SettingsPage.DriveQuality(drive.Id), Icons.Settings, "Quality of Service").Nested(2));
                }
            }
        }

        foreach (var adapter in settings.NetworkAdapters)
        {
            NetworkSections(lines, draft, adapter);
        }

        foreach (var adapter in settings.FibreChannelAdapters)
        {
            var san = host.Sans.Find(san => san.Id == adapter.San);
            lines.Add(Line(SettingsPage.FibreChannel(adapter.Id), Icons.San, adapter.Name)
                .WithSummary(san?.Name ?? "Not connected"));
        }

        if (!isSecond)
        {
            for (var index = 0; index < settings.ComPorts.Count; index++)
            {
                var pipe = settings.ComPorts[index].Pipe;
                lines.Add(Line(SettingsPage.ComPort(index), Icons.ComPort, $"COM {index + 1}")
                    .WithSummary(pipe.Length == 0 ? "None" : pipe));
            }

            if (settings.FloppyDrivePath.Length != 0)
            {
                var floppy = settings.Floppy.Length == 0 ? "Empty" : FileName(settings.Floppy);
                lines.Add(Line(SettingsPage.Floppy, Icons.Save, "Diskette Drive").WithSummary(floppy));
            }
        }

        ManagementSections(lines, settings);
        return lines;
    }

    private static SettingsSection<SettingsPage> Line(SettingsPage page, string icon, string title) =>
        SettingsSection<SettingsPage>.New(page, icon, title);

    private static void NetworkSections(List<SettingsSection<SettingsPage>> lines, VmDraft draft, NetworkAdapter adapter)
    {
        var id = adapter.Id;
        var @switch = draft.Host.Switches.Find(@switch => @switch.Id == adapter.Switch);
        var summary = @switch is not null ? @switch.Name
            : adapter.Pool.Length != 0 ? adapter.Pool
            : adapter.Switch.Length == 0 ? "Not connected"
            : "The virtual switch is missing";
        lines.Add(Line(SettingsPage.Network(id), Icons.Network, adapter.Name).WithSummary(summary));
        if (!adapter.IsLegacy)
        {
            lines.Add(Line(SettingsPage.NetworkAcceleration(id), Icons.Settings, "Hardware Acceleration").Nested(1));
        }

        lines.Add(Line(SettingsPage.NetworkAdvanced(id), Icons.Settings, "Advanced Features").Nested(1));
        var mode = draft.Saved.Replication?.Info.Mode;
        if (!adapter.IsLegacy && mode is { } some && some != ReplicationMode.None)
        {
            lines.Add(Line(SettingsPage.NetworkFailover(id), Icons.Settings, "Failover TCP/IP").Nested(1));
        }

        if (mode is { } replica && replica.IsReplica())
        {
            lines.Add(Line(SettingsPage.NetworkTestFailover(id), Icons.Settings, "Test Failover").Nested(1));
        }
    }

    private static void ManagementSections(List<SettingsSection<SettingsPage>> lines, VmSettings settings)
    {
        var offered = settings.IntegrationServices.Count(service => service.Enabled);
        var all = settings.IntegrationServices.Count;
        lines.Add(SettingsSection<SettingsPage>.Group("Management"));
        lines.Add(Line(SettingsPage.Name, Icons.Rename, "Name").WithSummary(settings.Name));
        lines.Add(Line(SettingsPage.IntegrationServices, Icons.Settings, "Integration Services")
            .WithSummary(offered == 0 ? "None offered" : offered == all ? "All offered" : "Some offered"));
        lines.Add(Line(SettingsPage.Checkpoints, Icons.Checkpoint, "Checkpoints").WithSummary(settings.CheckpointPolicy.Label()));
        lines.Add(Line(SettingsPage.SmartPaging, Icons.Disk, "Smart Paging").WithSummary(settings.SmartPagingFolder));
        lines.Add(Line(SettingsPage.StartAction, Icons.Play, "Automatic Start").WithSummary(settings.StartAction.Label()));
        lines.Add(Line(SettingsPage.StopAction, Icons.Stop, "Automatic Stop").WithSummary(settings.StopAction.Label()));
        if (settings.Replication is not { } details || details.Info.Mode is ReplicationMode.None or ReplicationMode.TestReplica)
        {
            return;
        }

        void Link(ReplicationLink link, string title, string server)
        {
            lines.Add(Line(SettingsPage.Replication(link), Icons.Refresh, title).WithSummary(server));
            lines.Add(Line(SettingsPage.RecoveryPoints(link), Icons.Checkpoint, "Recovery Points").Nested(1));
            if (link == ReplicationLink.Primary)
            {
                lines.Add(Line(SettingsPage.ReplicatedDisks, Icons.Disk, "Virtual Hard Disks").Nested(1));
            }

            lines.Add(Line(SettingsPage.Resynchronization(link), Icons.Refresh, "Resynchronization").Nested(1));
        }

        Link(ReplicationLink.Primary, "Replication", details.Info.Mode.Label());
        if (details.ExtendedSettings is { } extended)
        {
            Link(ReplicationLink.Extended, "Extended Replication", extended.ReplicaServer);
        }
    }

    private static void Render(Form<VmDraft> form, SettingsPage page)
    {
        form.Draft.Visit(page);
        switch (page.Kind)
        {
            case SettingsPageKind.AddHardware: VmSettingsHardware.AddHardware(form); break;
            case SettingsPageKind.Bios: VmSettingsHardware.Bios(form); break;
            case SettingsPageKind.Firmware: VmSettingsHardware.Firmware(form); break;
            case SettingsPageKind.Security: VmSettingsHardware.Security(form); break;
            case SettingsPageKind.Memory: VmSettingsHardware.Memory(form); break;
            case SettingsPageKind.Processor: VmSettingsHardware.Processor(form); break;
            case SettingsPageKind.ProcessorCompatibility: VmSettingsHardware.ProcessorCompatibility(form); break;
            case SettingsPageKind.Numa: VmSettingsHardware.Numa(form); break;
            case SettingsPageKind.Controller: VmSettingsStorage.Controller(form, page.Id); break;
            case SettingsPageKind.Drive: VmSettingsStorage.Drive(form, page.Id); break;
            case SettingsPageKind.DriveQuality: VmSettingsStorage.Quality(form, page.Id); break;
            case SettingsPageKind.Floppy: VmSettingsStorage.Floppy(form); break;
            case SettingsPageKind.Network: VmSettingsNetwork.Adapter(form, page.Id); break;
            case SettingsPageKind.NetworkAcceleration: VmSettingsNetwork.Acceleration(form, page.Id); break;
            case SettingsPageKind.NetworkAdvanced: VmSettingsNetwork.Advanced(form, page.Id); break;
            case SettingsPageKind.NetworkFailover: VmSettingsNetwork.Failover(form, page.Id); break;
            case SettingsPageKind.NetworkTestFailover: VmSettingsNetwork.TestFailover(form, page.Id); break;
            case SettingsPageKind.FibreChannel: VmSettingsNetwork.FibreChannel(form, page.Id); break;
            case SettingsPageKind.ComPort: VmSettingsHardware.ComPort(form, page.Index); break;
            case SettingsPageKind.Name: VmSettingsManagement.Name(form); break;
            case SettingsPageKind.IntegrationServices: VmSettingsManagement.IntegrationServices(form); break;
            case SettingsPageKind.Checkpoints: VmSettingsManagement.Checkpoints(form); break;
            case SettingsPageKind.SmartPaging: VmSettingsManagement.SmartPaging(form); break;
            case SettingsPageKind.StartAction: VmSettingsManagement.StartAction(form); break;
            case SettingsPageKind.StopAction: VmSettingsManagement.StopAction(form); break;
            case SettingsPageKind.Replication: VmSettingsReplication.Connection(form, page.Link); break;
            case SettingsPageKind.ReplicatedDisks: VmSettingsReplication.Disks(form); break;
            case SettingsPageKind.RecoveryPoints: VmSettingsReplication.RecoveryPoints(form, page.Link); break;
            case SettingsPageKind.Resynchronization: VmSettingsReplication.Resynchronization(form, page.Link); break;
        }
    }

    /// <summary>The title of a page. What follows cannot be used when the state does not allow <paramref name="edit"/>.</summary>
    public static void Begin(Form<VmDraft> form, string title, Edit edit)
    {
        form.Title(title);
        var reason = WhyNot(form.Draft.Wanted, edit);
        if (reason is not null)
        {
            form.Note(reason);
        }

        form.SetEditable(reason is null);
    }

    public static string? WhyNot(VmSettings settings, Edit edit)
    {
        if (settings.Allows(edit))
        {
            return null;
        }

        if (settings.IsCheckpoint)
        {
            return "A checkpoint keeps these settings as they were.";
        }

        return edit == Edit.CheckpointFolder
            ? "The folder cannot change while the virtual machine has checkpoints."
            : $"Some of this cannot change in the state of the virtual machine: {settings.State.Label()}.";
    }

    public static uint Small(ulong value) => value > uint.MaxValue ? uint.MaxValue : (uint)value;
}
