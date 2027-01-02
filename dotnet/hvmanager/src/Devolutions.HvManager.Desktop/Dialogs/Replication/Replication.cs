using Avalonia.Threading;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Hyper-V Replica: the wizard, the failover dialogs, and what each operation of the menu does.

public static partial class DialogLauncher
{
    public static partial void OpenReplicationAction(AppState state, string serverKey, VmSummary vm, ReplicationAction action) =>
        state.ReportFailure(() => ReplicationDialogs.OpenReplicationAction(state, serverKey, vm, action));
}

internal static partial class ReplicationDialogs
{
    /// <summary>When to start something that takes long: now, or at a time of the host's clock.</summary>
    internal sealed class Schedule
    {
        public Schedule()
        {
        }

        public Schedule(HostTime now)
        {
            Now = now;
            Start = now;
        }

        public bool IsLater { get; set; }

        public HostTime Now { get; set; }

        public HostTime Start { get; set; }

        public string? Problem()
        {
            if (!IsLater)
            {
                return null;
            }

            if (!Start.IsAfter(Now))
            {
                return "The start time is in the past.";
            }

            // Hyper-V accepts a week at most.
            var days = DaysSinceEpoch(Start) - DaysSinceEpoch(Now);
            return days > 7 ? "The start time must be within the next seven days." : null;
        }

        public string? ToDmtf() => IsLater ? Start.ToDmtf() : null;

        public string Label() => IsLater ? $"On {Start} (time of the server)" : "Immediately";

        public void SetStart(DateOnly date, TimeOnly time) => Start = ReplicationDialogs.HostTimeOf(date, time, Now.UtcOffsetMins);

        /// <summary>Day number of a civil date (proleptic Gregorian).</summary>
        private static long DaysSinceEpoch(HostTime time)
        {
            long month = time.Month;
            var year = time.Year - (month <= 2 ? 1L : 0L);
            var dayOfYear = ((153 * ((month + 9) % 12)) + 2) / 5 + time.Day - 1;
            return (365 * year) + FloorDiv(year, 4) - FloorDiv(year, 100) + FloorDiv(year, 400) + dayOfYear;
        }

        private static long FloorDiv(long value, long divisor) => (long)Math.Floor((double)value / divisor);
    }

    /// <summary>A draft that has a <see cref="Schedule"/>.</summary>
    internal interface IHasSchedule
    {
        Schedule Schedule { get; }
    }

    internal enum InitialMethod
    {
        Network,
        Media,
        Existing,
    }

    /// <summary>The replication wizard: enable, extend or reverse.</summary>
    internal sealed class WizardDraft : IHasSchedule
    {
        public WizardDraft(
            ReplicationWizardKind kind, VmReplicationDetails details, IReadOnlyList<HostCertificate> certificates, HostTime now)
        {
            ArgumentNullException.ThrowIfNull(details);
            var settings = details.Settings;
            MinIntervalSecs = kind == ReplicationWizardKind.Extend ? Math.Max(settings.IntervalSecs, (ushort)300) : (ushort)30;
            IReadOnlyList<string> allDisks = [.. details.Disks.Select(disk => disk.SettingPath)];
            settings = kind switch
            {
                ReplicationWizardKind.Extend => settings with
                {
                    Link = ReplicationLink.Extended,
                    ReplicaServer = "",
                    ReplicaHost = "",
                    IncludedDisks = allDisks,
                    AppConsistentIntervalHours = 0,
                    IntervalSecs = MinIntervalSecs,
                },

                // The former primary becomes the replica.
                ReplicationWizardKind.Reverse => settings with
                {
                    ReplicaServer = settings.PrimaryServer,
                    ReplicaHost = settings.PrimaryHost,
                    PrimaryServer = "",
                    PrimaryHost = "",
                    IncludedDisks = allDisks,
                },
                _ => settings with { IncludedDisks = allDisks },
            };
            VmId = details.VmId;
            VmName = details.VmName;
            Kind = kind;
            KeepsRecoveryPoints = settings.RecoveryHistory > 0;
            MakesConsistentPoints = settings.AppConsistentIntervalHours > 0;
            NeedsInitial = !(kind == ReplicationWizardKind.Reverse && details.Info.Relationship.FailedOverKind == ReplicationKind.Planned);
            Settings = settings;
            Disks = details.Disks;
            Certificates = certificates;
            Schedule = new Schedule(now);
        }

        public string VmId { get; }

        public string VmName { get; }

        public ReplicationWizardKind Kind { get; }

        public ReplicationSettings Settings { get; set; }

        public IReadOnlyList<ReplicableDisk> Disks { get; }

        public IReadOnlyList<HostCertificate> Certificates { get; }

        public bool KeepsRecoveryPoints { get; set; }

        public bool MakesConsistentPoints { get; set; }

        /// <summary>An extended link cannot be faster than the one that feeds it, nor use 30 seconds.</summary>
        public ushort MinIntervalSecs { get; }

        /// <summary>Nothing is missing on the other side of a planned failover.</summary>
        public bool NeedsInitial { get; }

        public InitialMethod Method { get; set; }

        public string ExportPath { get; set; } = "";

        public Schedule Schedule { get; set; }

        public EnableReplicationSpec Spec()
        {
            var settings = Settings;
            if (!KeepsRecoveryPoints)
            {
                settings = settings with { RecoveryHistory = 0 };
            }

            if (!MakesConsistentPoints || !KeepsRecoveryPoints)
            {
                settings = settings with { AppConsistentIntervalHours = 0 };
            }

            return new EnableReplicationSpec
            {
                VmId = VmId,
                Kind = Kind,
                Settings = settings,
                Initial = NeedsInitial ? new InitialReplicationSpec { Method = InitialReplicationMethod(), StartTime = StartTime() } : null,
            };
        }

        public InitialReplicationMethod InitialReplicationMethod() => Method switch
        {
            InitialMethod.Media => Core.InitialReplicationMethod.ExternalMedia(ExportPath.Trim()),
            InitialMethod.Existing => Core.InitialReplicationMethod.ExistingReplica,
            _ => Core.InitialReplicationMethod.OverNetwork,
        };

        /// <summary>An export starts at once.</summary>
        public string? StartTime() => Method != InitialMethod.Media ? Schedule.ToDmtf() : null;

        public string? InitialProblem()
        {
            if (Method == InitialMethod.Media)
            {
                return ExportPath.Trim().Length == 0 ? "Enter the folder to export the initial copy to." : null;
            }

            return Schedule.Problem();
        }

        public string MethodLabel() => Method switch
        {
            InitialMethod.Media => $"Export to {ExportPath.Trim()}",
            InitialMethod.Existing => "From the copy that the Replica server already has",
            _ => "Over the network",
        };
    }

    internal sealed class ImportDraft(string vmId)
    {
        public string VmId { get; } = vmId;

        public string Folder { get; set; } = "";
    }

    internal sealed class ResyncDraft(string vmId) : IHasSchedule
    {
        public string VmId { get; } = vmId;

        public Schedule Schedule { get; set; } = new();
    }

    internal sealed class FailoverDraft(string vmId, bool isTest)
    {
        public string VmId { get; } = vmId;

        public bool IsTest { get; } = isTest;

        public IReadOnlyList<RecoveryPoint> Points { get; set; } = [];

        /// <summary>Position in <see cref="Points"/>; the first is the latest.</summary>
        public int Selected { get; set; }
    }

    internal sealed class PlannedFailoverDraft(PlannedFailoverSpec spec)
    {
        public PlannedFailoverSpec Spec { get; set; } = spec;

        /// <summary>The step that runs, or the last one when it failed.</summary>
        public PlannedFailoverStep? Step { get; set; }
    }

    internal sealed class RemoveDraft(string vmId)
    {
        public string VmId { get; } = vmId;

        public bool OnlyExtended { get; set; } = true;
    }
}

/// <summary>dialogs/replication.rs.</summary>
internal static partial class ReplicationDialogs
{
    /// <summary>Do an operation of the Replication menu, after the questions that it needs.</summary>
    public static void OpenReplicationAction(AppState state, string serverKey, VmSummary vm, ReplicationAction action)
    {
        ArgumentNullException.ThrowIfNull(vm);
        var name = vm.Name;
        switch (action.Kind)
        {
            case ReplicationActionKind.Enable:
                OpenWizard(state, serverKey, vm, ReplicationWizardKind.Enable);
                break;
            case ReplicationActionKind.Extend:
                OpenWizard(state, serverKey, vm, ReplicationWizardKind.Extend);
                break;
            case ReplicationActionKind.Reverse:
                OpenWizard(state, serverKey, vm, ReplicationWizardKind.Reverse);
                break;
            case ReplicationActionKind.StartInitialReplication:
                OpenInitialReplication(state, serverKey, vm);
                break;
            case ReplicationActionKind.ImportInitialReplica:
                OpenImportInitialReplica(state, serverKey, vm);
                break;
            case ReplicationActionKind.PlannedFailover:
                OpenPlannedFailover(state, serverKey, vm);
                break;
            case ReplicationActionKind.Failover:
                OpenFailover(state, serverKey, vm, false);
                break;
            case ReplicationActionKind.TestFailover:
                OpenFailover(state, serverKey, vm, true);
                break;
            case ReplicationActionKind.ViewHealth:
                ReplicationHealthDialog.Open(state, serverKey, vm);
                break;
            case ReplicationActionKind.Resume when LinkState(vm, action.Link) == ReplicationState.ResynchronizationRequired:
                OpenResynchronize(state, serverKey, vm);
                break;
            case ReplicationActionKind.Remove:
                OpenRemove(state, serverKey, vm);
                break;
            case ReplicationActionKind.CommitFailover:
                Confirm(
                    state,
                    serverKey,
                    vm,
                    action,
                    $"Remove the recovery points of '{name}'? The failover becomes final: it can no longer be cancelled, and no other recovery point can be chosen.");
                break;
            case ReplicationActionKind.CancelFailover:
                Confirm(
                    state,
                    serverKey,
                    vm,
                    action,
                    $"Cancel the failover of '{name}'? Everything that changed in it since the failover is lost, and it waits for changes of the primary server again.");
                break;
            case ReplicationActionKind.StopTestFailover:
                Confirm(
                    state,
                    serverKey,
                    vm,
                    action,
                    $"Stop testing? The test virtual machine of '{name}' is turned off and deleted. The replica itself stays.");
                break;
            case ReplicationActionKind.StopInitialReplication:
                Confirm(
                    state,
                    serverKey,
                    vm,
                    action,
                    $"Cancel the initial replication of '{name}'? What was already sent is sent again next time.");
                break;
            case ReplicationActionKind.ContinueWithExtendedReplica:
                Confirm(
                    state,
                    serverKey,
                    vm,
                    action,
                    $"Replicate '{name}' to '{vm.Replication.ExtendedReplicaServer}' from now on? This server becomes its primary, and the link to '{vm.Replication.PrimaryServer}' is removed.");
                break;
            default:
                // Pause, Resume, StopResynchronization, StopDiskUpdate and CancelPlannedFailover.
                RunAction(state, serverKey, vm, action);
                break;
        }
    }

    private static ReplicationState LinkState(VmSummary vm, ReplicationLink link) => link switch
    {
        ReplicationLink.Primary => vm.Replication.Relationship.State,
        _ => vm.Replication.Extended?.State ?? default,
    };

    private static string TitleOf(ReplicationAction action) => action.Label.TrimEnd('\u2026');

    private static void Confirm(AppState state, string serverKey, VmSummary vm, ReplicationAction action, string question)
    {
        var title = TitleOf(action);
        if (action == ReplicationAction.Remove)
        {
            state.Confirm(Question.RemoveReplication, title, question, state => RunAction(state, serverKey, vm, action));
            return;
        }

        Questions.OpenConfirm(state, title, question, title, true, () => RunAction(state, serverKey, vm, action));
    }

    private static void RunAction(AppState state, string serverKey, VmSummary vm, ReplicationAction action)
    {
        var title = TitleOf(action);
        var vmId = vm.Id;
        state.RunOperation(
            serverKey,
            Lane.Dedicated,
            $"{title}: {vm.Name}\u2026",
            $"{title}: {vm.Name} succeeded.",
            client => client.ReplicationActionAsync(vmId, action));
    }

    // -------------------------------------------------------------------------
    // Schedules
    // -------------------------------------------------------------------------

    internal static (DateOnly Date, TimeOnly Time) DateTimeOf(HostTime time)
    {
        var date = IsDate(time.Year, time.Month, time.Day) ? new DateOnly(time.Year, time.Month, time.Day) : new DateOnly(2000, 1, 1);
        var clock = time.Hour < 24 && time.Minute < 60 ? new TimeOnly(time.Hour, time.Minute) : TimeOnly.MinValue;
        return (date, clock);
    }

    private static bool IsDate(int year, int month, int day) =>
        year is >= 1 and <= 9999 && month is >= 1 and <= 12 && day >= 1 && day <= System.DateTime.DaysInMonth(year, month);

    internal static HostTime HostTimeOf(DateOnly date, TimeOnly time, short utcOffsetMins) =>
        new((ushort)date.Year, (byte)date.Month, (byte)date.Day, (byte)time.Hour, (byte)time.Minute, utcOffsetMins);

    /// <summary>Draws the schedule of a draft that has one.</summary>
    private static void ScheduleControls<D>(Form<D> form)
        where D : class, IHasSchedule
    {
        var schedule = form.Draft.Schedule;
        form.Heading("Start");
        form.Choices([(false, "Immediately"), (true, "At a scheduled time")], schedule.IsLater, (draft, value) => draft.Schedule.IsLater = value);
        if (schedule.IsLater)
        {
            var (date, time) = DateTimeOf(schedule.Start);
            form.DateTime("Date and time on the server:", date, time, (draft, date, time) => draft.Schedule.SetStart(date, time));
        }
    }

    // -------------------------------------------------------------------------
    // Wizard
    // -------------------------------------------------------------------------

    private static void OpenWizard(AppState state, string serverKey, VmSummary vm, ReplicationWizardKind kind)
    {
        var vmId = vm.Id;
        state.Run(
            serverKey,
            Lane.Shared,
            $"Reading the replication settings of {vm.Name}\u2026",
            async client =>
            {
                var details = await client.ReplicationDetailsAsync(vmId).ConfigureAwait(false);
                var certificates = await CertificatesOf(client).ConfigureAwait(false);
                var now = await client.HostTimeAsync().ConfigureAwait(false);
                return new WizardDraft(kind, details, certificates, now);
            },
            (state, result) =>
            {
                if (result.IsOk)
                {
                    state.ReportFailure(() => ShowWizard(state, serverKey, result.Value!));
                }
                else
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                }
            });
    }

    /// <summary>Only certificate authentication needs them.</summary>
    private static async Task<IReadOnlyList<HostCertificate>> CertificatesOf(HyperVClient client)
    {
        try
        {
            return await client.ReplicationCertificatesAsync().ConfigureAwait(false);
        }
#pragma warning disable CA1031 // A host without certificates still replicates with Kerberos.
        catch (Exception)
#pragma warning restore CA1031
        {
            return [];
        }
    }

    private static void ShowWizard(AppState state, string serverKey, WizardDraft draft)
    {
        var verb = draft.Kind switch
        {
            ReplicationWizardKind.Extend => "Extend",
            ReplicationWizardKind.Reverse => "Reverse",
            _ => "Enable",
        };
        Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<WizardDraft>
            {
                Title = $"{verb} Replication of {draft.VmName}",
                Size = (760, 560),
                Accept = "Finish",
                Pages =
                [
                    new Page<WizardDraft>("Replica Server", ServerPage).Checked(draft =>
                        draft.Settings.ReplicaServer.Trim().Length == 0 ? "Enter the name of the Replica server." : null),
                    new Page<WizardDraft>("Connection", ConnectionPage).Checked(ConnectionProblem),
                    new Page<WizardDraft>("Virtual Hard Disks", DisksPage)
                        .ShownIf(draft => draft.Kind == ReplicationWizardKind.Enable)
                        .Checked(draft => draft.Settings.Problem()),
                    new Page<WizardDraft>("Replication Frequency", FrequencyPage),
                    new Page<WizardDraft>("Recovery Points", RecoveryPointsPage),
                    new Page<WizardDraft>("Initial Replication", InitialPage)
                        .ShownIf(draft => draft.NeedsInitial)
                        .Checked(draft => draft.InitialProblem()),
                    new Page<WizardDraft>("Summary", SummaryPage).Checked(draft => draft.Spec().Settings.Problem()),
                ],
                Submit = form =>
                {
                    var spec = form.Draft.Spec();
                    form.Submit(
                        Lane.Dedicated,
                        "Setting up the replication\u2026",
                        "Replication is set up.",
                        client => client.EnableReplicationAsync(spec));
                },
            },
            draft);
    }

    private static void ServerPage(Form<WizardDraft> form)
    {
        var draft = form.Draft;
        form.Note(draft.Kind switch
        {
            ReplicationWizardKind.Extend => "A third server that receives the changes from this Replica server.",
            ReplicationWizardKind.Reverse => "The server that receives the changes from now on: usually the former primary.",
            _ => "The Replica server receives the changes of the virtual machine, and can run it when this server fails.",
        });
        form.Text("Replica server:", draft.Settings.ReplicaServer, (draft, value) => draft.Settings = draft.Settings with { ReplicaServer = value });
        form.Note("The name must be the one in the server's certificate or Kerberos account. For a cluster, enter the name of its Replica Broker.");
    }

    private static string? ConnectionProblem(WizardDraft draft)
    {
        var settings = draft.Settings;
        if (settings.ReplicaPort == 0)
        {
            return "The port must be between 1 and 65535.";
        }

        return settings.Authentication == ReplicationAuthentication.Certificate && settings.CertificateThumbprint.Length == 0
            ? "Select a certificate."
            : null;
    }

    private static void ConnectionPage(Form<WizardDraft> form)
    {
        var settings = form.Draft.Settings;
        var certificates = form.Draft.Certificates;
        form.Fact("Replica server:", settings.ReplicaServer);
        form.Heading("Authentication");
        form.Choices(
            [
                (ReplicationAuthentication.Kerberos, "Kerberos, over HTTP: the data is not encrypted"),
                (ReplicationAuthentication.Certificate, "Certificates, over HTTPS: the data is encrypted"),
            ],
            settings.Authentication,
            (draft, value) =>
            {
                var settings = draft.Settings;

                // Follow the default port, but keep one that was chosen.
                var port = settings.ReplicaPort == settings.Authentication.DefaultPort() ? value.DefaultPort() : settings.ReplicaPort;
                draft.Settings = settings with { ReplicaPort = port, Authentication = value };
            });
        form.Number(
            "Port of the Replica server:",
            settings.ReplicaPort,
            1,
            65535,
            (draft, value) => draft.Settings = draft.Settings with { ReplicaPort = (ushort)Math.Min(value, ushort.MaxValue) });
        if (settings.Authentication == ReplicationAuthentication.Certificate)
        {
            CertificateChoice(
                form,
                certificates,
                settings.CertificateThumbprint,
                (draft, thumbprint) => draft.Settings = draft.Settings with { CertificateThumbprint = thumbprint });
        }

        form.Check(
            "Compress the data sent over the network",
            settings.Compression,
            (draft, value) => draft.Settings = draft.Settings with { Compression = value });
        form.Check(
            "Connect directly, without the proxy server of this host",
            settings.BypassProxy,
            (draft, value) => draft.Settings = draft.Settings with { BypassProxy = value });
        form.Buttons([new("Test Connection", TestConnection)]);
    }

    private static void TestConnection(Form<WizardDraft> form)
    {
        if (ConnectionProblem(form.Draft) is { } problem)
        {
            form.ShowError(problem);
            return;
        }

        var settings = form.Draft.Settings;
        form.Load(
            "Connecting to the Replica server\u2026",
            async client =>
            {
                await client.TestReplicationConnectionAsync(settings).ConfigureAwait(false);
                return default(Unit);
            },
            (form, _) => form.ShowMessage("The Replica server accepts this server."));
    }

    /// <summary>A list of the host's certificates that can authenticate replication.</summary>
    internal static void CertificateChoice<D>(Form<D> form, IReadOnlyList<HostCertificate> certificates, string current, Action<D, string> set)
        where D : class
    {
        ArgumentNullException.ThrowIfNull(form);
        ArgumentNullException.ThrowIfNull(certificates);
        ArgumentNullException.ThrowIfNull(current);
        ArgumentNullException.ThrowIfNull(set);
        if (certificates.Count == 0)
        {
            form.Warning(
                "No certificate of this server can be used. It needs one in its personal store with its private key, for client and server authentication, issued to the name of the server.");
            return;
        }

        string[] labels = [.. certificates.Select(certificate =>
            $"{certificate.Subject} \u2014 issued by {certificate.Issuer}, valid until {certificate.NotAfter}")];
        int? selected = null;
        for (var index = 0; index < certificates.Count; index++)
        {
            if (certificates[index].Thumbprint.Equals(current, StringComparison.OrdinalIgnoreCase))
            {
                selected = index;
                break;
            }
        }

        string[] thumbprints = [.. certificates.Select(certificate => certificate.Thumbprint)];
        form.Select("Certificate:", labels, selected, (form, index) =>
        {
            if (index < thumbprints.Length)
            {
                set(form.Draft, thumbprints[index]);
            }
        });
        if (selected is null && current.Length > 0)
        {
            form.Warning($"The certificate in use, {current}, is not among the usable certificates of this server.");
        }
    }

    private static void DisksPage(Form<WizardDraft> form)
    {
        form.Note(
            "Clear the disks that the replica can do without, such as one that only has a paging file. A failover without a disk that the system needs does not start.");
        DiskChoice(
            form,
            draft => (draft.Disks, draft.Settings.IncludedDisks),
            (draft, included) => draft.Settings = draft.Settings with { IncludedDisks = included });
    }

    /// <summary>Check boxes for the disks to replicate.</summary>
    internal static void DiskChoice<D>(
        Form<D> form,
        Func<D, (IReadOnlyList<ReplicableDisk> Disks, IReadOnlyList<string> Included)> get,
        Action<D, IReadOnlyList<string>> setIncluded)
        where D : class
    {
        ArgumentNullException.ThrowIfNull(form);
        ArgumentNullException.ThrowIfNull(get);
        ArgumentNullException.ThrowIfNull(setIncluded);
        var (disks, selected) = get(form.Draft);
        if (disks.Count == 0)
        {
            form.Warning("This virtual machine has no virtual hard disk that can be replicated.");
        }

        foreach (var disk in disks)
        {
            var isIncluded = selected.Any(path => path.Equals(disk.SettingPath, StringComparison.OrdinalIgnoreCase));
            form.CheckBox(disk.FilePath, isIncluded, (form, value) =>
            {
                var list = get(form.Draft).Included
                    .Where(path => !path.Equals(disk.SettingPath, StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (value)
                {
                    list.Add(disk.SettingPath);
                }

                setIncluded(form.Draft, list);
            });
        }
    }

    internal static string IntervalLabel(ushort seconds) => seconds switch
    {
        30 => "30 seconds",
        900 => "15 minutes",
        _ => "5 minutes",
    };

    private static void FrequencyPage(Form<WizardDraft> form)
    {
        var minimum = form.Draft.MinIntervalSecs;
        var interval = form.Draft.Settings.IntervalSecs;
        form.Note("How often the changes are sent. What changed since the last time is lost in an unplanned failover.");
        (ushort, string)[] options = [.. ReplicationSettings.IntervalsSecs
            .Where(seconds => seconds >= minimum)
            .Select(seconds => (seconds, IntervalLabel(seconds)))];
        form.Choices(options, interval, (draft, value) => draft.Settings = draft.Settings with { IntervalSecs = value });
    }

    private static void RecoveryPointsPage(Form<WizardDraft> form)
    {
        var draft = form.Draft;
        var (kind, settings, keeps, consistent) = (draft.Kind, draft.Settings, draft.KeepsRecoveryPoints, draft.MakesConsistentPoints);
        form.Note(
            "A failover starts from a recovery point. Older ones help when a problem was replicated too, and take room on the Replica server.");
        form.Choices(
            [(false, "Keep only the latest recovery point"), (true, "Keep more recovery points, one for each hour")],
            keeps,
            (draft, value) =>
            {
                draft.KeepsRecoveryPoints = value;
                if (value && draft.Settings.RecoveryHistory == 0)
                {
                    draft.Settings = draft.Settings with { RecoveryHistory = 4 };
                }
            });
        if (!keeps)
        {
            return;
        }

        form.Number(
            "Hours to keep:",
            settings.RecoveryHistory,
            1,
            ReplicationSettings.MaxRecoveryHistory,
            (draft, value) => draft.Settings = draft.Settings with { RecoveryHistory = value <= ushort.MaxValue ? (ushort)value : (ushort)1 });

        // They are made on the primary server only.
        if (kind == ReplicationWizardKind.Extend)
        {
            return;
        }

        form.Toggle(
            "Also make application-consistent recovery points, with the Volume Shadow Copy Service of the guest",
            consistent,
            (draft, value) =>
            {
                draft.MakesConsistentPoints = value;
                if (value && draft.Settings.AppConsistentIntervalHours == 0)
                {
                    draft.Settings = draft.Settings with { AppConsistentIntervalHours = 4 };
                }
            });
        if (consistent)
        {
            form.Number(
                "Hours between them:",
                settings.AppConsistentIntervalHours,
                1,
                ReplicationSettings.MaxAppConsistentIntervalHours,
                (draft, value) => draft.Settings = draft.Settings with
                {
                    AppConsistentIntervalHours = value <= ushort.MaxValue ? (ushort)value : (ushort)1,
                });
        }
    }

    private static void InitialPage(Form<WizardDraft> form)
    {
        form.Note("The Replica server needs a full copy of the selected disks before it can receive changes.");
        InitialControls(form);
    }

    private static void InitialControls(Form<WizardDraft> form)
    {
        var method = form.Draft.Method;
        form.Choices(
            [
                (InitialMethod.Network, "Send it over the network"),
                (InitialMethod.Media, "Export it to a folder, to carry it on an external drive"),
                (InitialMethod.Existing, "Use a copy of the virtual machine that is on the Replica server already"),
            ],
            method,
            (draft, value) => draft.Method = value);
        switch (method)
        {
            case InitialMethod.Media:
                form.Path("Export to:", form.Draft.ExportPath, PathKind.Folder, (draft, value) => draft.ExportPath = value);
                form.Note("Then use \"Import Initial Replica\" on the Replica server.");
                break;
            case InitialMethod.Existing:
                form.Note(
                    "Restore a backup of the virtual machine there first, turned off and with the same identifier. Only the differences are sent.");
                ScheduleControls(form);
                break;
            default:
                ScheduleControls(form);
                break;
        }
    }

    private static void SummaryPage(Form<WizardDraft> form)
    {
        var draft = form.Draft;
        var settings = draft.Spec().Settings;
        form.Fact("Virtual machine:", draft.VmName);
        form.Fact("Replica server:", $"{settings.ReplicaServer.Trim()}, port {settings.ReplicaPort}");
        form.Fact("Authentication:", settings.Authentication.Label());
        if (settings.Authentication == ReplicationAuthentication.Certificate)
        {
            form.Fact("Certificate:", settings.CertificateThumbprint);
        }

        form.Fact("Compression:", settings.Compression ? "On" : "Off");
        form.Fact("Frequency:", IntervalLabel(settings.IntervalSecs));
        form.Fact("Recovery points:", settings.RecoveryHistory == 0 ? "The latest only" : $"The latest and {settings.RecoveryHistory} hourly");
        if (settings.AppConsistentIntervalHours > 0)
        {
            form.Fact("Application-consistent:", $"Every {settings.AppConsistentIntervalHours} hours");
        }

        foreach (var disk in draft.Disks)
        {
            var isIncluded = settings.IncludedDisks.Any(path => path.Equals(disk.SettingPath, StringComparison.OrdinalIgnoreCase));
            form.Fact(isIncluded ? "Replicated disk:" : "Not replicated:", disk.FilePath);
        }

        if (draft.NeedsInitial)
        {
            form.Fact("Initial copy:", draft.MethodLabel());
            if (draft.Method != InitialMethod.Media)
            {
                form.Fact("Start:", draft.Schedule.Label());
            }
        }
        else
        {
            form.Note("After a planned failover both servers have the same data: nothing has to be copied first.");
        }
    }

    // -------------------------------------------------------------------------
    // Dialogs
    // -------------------------------------------------------------------------

    /// <summary>Start the initial replication of a relationship that exists already.</summary>
    private static void OpenInitialReplication(AppState state, string serverKey, VmSummary vm)
    {
        var vmId = vm.Id;
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading the replication settings\u2026",
            async client =>
            {
                var details = await client.ReplicationDetailsAsync(vmId).ConfigureAwait(false);
                var now = await client.HostTimeAsync().ConfigureAwait(false);
                return new WizardDraft(ReplicationWizardKind.Enable, details, [], now);
            },
            (state, result) =>
            {
                if (!result.IsOk)
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                    return;
                }

                var draft = result.Value!;
                state.ReportFailure(() => Forms.OpenDialog(
                    state,
                    serverKey,
                    new Dialog<WizardDraft>
                    {
                        Title = $"Start Initial Replication of {draft.VmName}",
                        Size = (560, 460),
                        Accept = "Start",
                        Pages = [new Page<WizardDraft>("Initial Replication", InitialPage).Checked(draft => draft.InitialProblem())],
                        Submit = form =>
                        {
                            var draft = form.Draft;
                            var vmId = draft.VmId;
                            var spec = new InitialReplicationSpec { Method = draft.InitialReplicationMethod(), StartTime = draft.StartTime() };
                            form.Submit(
                                Lane.Dedicated,
                                "Starting the initial replication\u2026",
                                "The initial replication is started or scheduled.",
                                client => client.StartInitialReplicationAsync(vmId, spec));
                        },
                    },
                    draft));
            });
    }

    private static void OpenImportInitialReplica(AppState state, string serverKey, VmSummary vm) =>
        Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<ImportDraft>
            {
                Title = $"Import Initial Replica of {vm.Name}",
                Size = (560, 260),
                Accept = "Import",
                Pages =
                [
                    new Page<ImportDraft>("Import", form =>
                    {
                        form.Note("Select the folder that the primary server exported, once it is copied to this server.");
                        form.Path("Folder:", form.Draft.Folder, PathKind.Folder, (draft, value) => draft.Folder = value);
                    }).Checked(draft => draft.Folder.Trim().Length == 0 ? "Enter the folder that holds the initial copy." : null),
                ],
                Submit = form =>
                {
                    var (vmId, folder) = (form.Draft.VmId, form.Draft.Folder);
                    form.Submit(
                        Lane.Dedicated,
                        "Importing the initial copy\u2026",
                        "The initial copy is imported.",
                        client => client.ImportInitialReplicaAsync(vmId, folder));
                },
            },
            new ImportDraft(vm.Id));

    private static void OpenResynchronize(AppState state, string serverKey, VmSummary vm)
    {
        var form = Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<ResyncDraft>
            {
                Title = $"Resynchronize {vm.Name}",
                Size = (540, 380),
                Accept = "Resynchronize",
                Pages =
                [
                    new Page<ResyncDraft>("Resynchronize", form =>
                    {
                        form.Note(
                            "Replication cannot go on from where it stopped. Resynchronizing compares the disks of both servers block by block and sends the differences, which takes long and loads their disks.");
                        ScheduleControls(form);
                    }).Checked(draft => draft.Schedule.Problem()),
                ],
                Submit = form =>
                {
                    var (vmId, start) = (form.Draft.VmId, form.Draft.Schedule.ToDmtf());
                    form.Submit(
                        Lane.Dedicated,
                        "Starting the resynchronization\u2026",
                        "The resynchronization is started or scheduled.",
                        client => client.ResynchronizeAsync(vmId, start));
                },
            },
            new ResyncDraft(vm.Id));
        form.Load(
            "Reading the clock of the server\u2026",
            client => client.HostTimeAsync(),
            (form, now) => form.Change(draft => draft.Schedule = new Schedule(now)));
    }

    private static void OpenFailover(AppState state, string serverKey, VmSummary vm, bool isTest)
    {
        var vmId = vm.Id;
        var form = Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<FailoverDraft>
            {
                Title = $"{(isTest ? "Test Failover" : "Failover")} of {vm.Name}",
                Size = (560, 340),
                Accept = isTest ? "Test Failover" : "Fail Over",
                IsDanger = !isTest,
                Pages = [new Page<FailoverDraft>("Failover", FailoverPage)],
                Submit = form =>
                {
                    var draft = form.Draft;
                    var point = draft.Selected < draft.Points.Count ? draft.Points[draft.Selected].Path : null;
                    var (vmId, isTest) = (draft.VmId, draft.IsTest);
                    var (label, done) = isTest
                        ? ("Creating the test virtual machine\u2026", "The test virtual machine is created.")
                        : ("Failing over\u2026", "The virtual machine failed over to this server.");
                    form.Submit(
                        Lane.Dedicated,
                        label,
                        done,
                        client => isTest ? client.TestFailoverAsync(vmId, point) : client.FailoverAsync(vmId, point));
                },
            },
            new FailoverDraft(vmId, isTest));
        form.Load(
            "Reading the recovery points\u2026",
            client => client.ReplicationDetailsAsync(vmId),
            (form, details) => form.Change(draft => draft.Points = details.RecoveryPoints));
    }

    private static void FailoverPage(Form<FailoverDraft> form)
    {
        var draft = form.Draft;
        if (draft.IsTest)
        {
            form.Note(
                "Creates a separate virtual machine from a recovery point, to check that it works. The replication goes on. Use \"Stop Test Failover\" to delete it.");
        }
        else
        {
            form.Warning(
                "Use a failover only when the primary virtual machine is lost: what was not replicated yet is lost with it. When it still runs, use a planned failover on the primary server.");
            form.Note("The virtual machine starts on this server once it failed over.");
        }

        string[] labels = [.. draft.Points.Select((point, index) =>
            $"{(index == 0 ? "Latest: " : "")}{point.CreationTime} \u2014 {point.Kind.Label()}")];
        if (labels.Length == 0)
        {
            form.Note("The latest recovery point is used.");
        }
        else
        {
            form.Select("Recovery point:", labels, draft.Selected, (form, index) => form.Draft.Selected = index);
        }
    }

    private static void OpenPlannedFailover(AppState state, string serverKey, VmSummary vm) =>
        Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<PlannedFailoverDraft>
            {
                Title = $"Planned Failover of {vm.Name}",
                Size = (560, 460),
                Accept = "Fail Over",
                Pages = [new Page<PlannedFailoverDraft>("Planned Failover", PlannedFailoverPage)],
                Submit = form =>
                {
                    var spec = form.Draft.Spec;
                    void Progress(PlannedFailoverStep step) =>
                        Dispatcher.UIThread.Post(() =>
                        {
                            if (!form.Scope.IsDisposed)
                            {
                                form.Change(draft => draft.Step = step);
                            }
                        });
                    form.Submit(
                        Lane.Dedicated,
                        "Failing over\u2026",
                        "The virtual machine failed over to the Replica server.",
                        client => client.PlannedFailoverAsync(spec, Progress));
                },
            },
            new PlannedFailoverDraft(new PlannedFailoverSpec { VmId = vm.Id, ReverseReplication = true, StartVm = true }));

    private static void PlannedFailoverPage(Form<PlannedFailoverDraft> form)
    {
        var (spec, step) = (form.Draft.Spec, form.Draft.Step);
        form.Note("Moves the virtual machine to the Replica server without losing anything. It must be turned off first.");
        form.Toggle(
            "Reverse the replication direction after the failover",
            spec.ReverseReplication,
            (draft, value) => draft.Spec = draft.Spec with { ReverseReplication = value });
        form.Toggle(
            "Start the virtual machine on the Replica server",
            spec.StartVm,
            (draft, value) => draft.Spec = draft.Spec with { StartVm = value });
        form.Heading("Steps");
        var all = PlannedFailoverSteps.All;
        int? current = step is { } running ? IndexOf(all, running) : null;
        for (var index = 0; index < all.Count; index++)
        {
            if (!all[index].IsNeeded(spec))
            {
                continue;
            }

            var mark = current switch
            {
                { } at when index < at => "\u2713",
                { } at when index == at => ">",
                _ => "\u25cb",
            };
            form.Paragraph($"{mark}  {all[index].Label()}");
        }
    }

    private static int? IndexOf(IReadOnlyList<PlannedFailoverStep> steps, PlannedFailoverStep step)
    {
        for (var index = 0; index < steps.Count; index++)
        {
            if (steps[index] == step)
            {
                return index;
            }
        }

        return null;
    }

    private static void OpenRemove(AppState state, string serverKey, VmSummary vm)
    {
        if (!vm.Replication.IsExtended)
        {
            Confirm(
                state,
                serverKey,
                vm,
                ReplicationAction.Remove,
                $"Remove the replication of '{vm.Name}'? Its recovery points are deleted. The virtual machine itself stays, on the other server too, where replication has to be removed as well.");
            return;
        }

        Forms.OpenDialog(
            state,
            serverKey,
            new Dialog<RemoveDraft>
            {
                Title = $"Remove Replication of {vm.Name}",
                Size = (540, 280),
                Accept = "Remove",
                IsDanger = true,
                Pages =
                [
                    new Page<RemoveDraft>("Remove", form =>
                    {
                        form.Note(
                            "Two replications use this virtual machine: the one that it receives, and the one that it sends to a third server.");
                        form.Choices(
                            [(true, "Remove only the extended replication"), (false, "Remove both")],
                            form.Draft.OnlyExtended,
                            (draft, value) => draft.OnlyExtended = value);
                    }),
                ],
                Submit = form =>
                {
                    var (vmId, onlyExtended) = (form.Draft.VmId, form.Draft.OnlyExtended);
                    form.Submit(
                        Lane.Dedicated,
                        "Removing the replication\u2026",
                        "The replication is removed.",
                        client => onlyExtended
                            ? client.RemoveReplicationAsync(vmId, ReplicationLink.Extended)
                            : client.RemoveAllReplicationAsync(vmId));
                },
            },
            new RemoveDraft(vm.Id));
    }
}
