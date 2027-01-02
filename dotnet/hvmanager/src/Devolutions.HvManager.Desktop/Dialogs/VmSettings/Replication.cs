using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>When a replica is compared in full with its primary again.</summary>
internal enum Resynchronization
{
    Manual,
    Always,
    Window,
}

/// <summary>Settings of a replication that is set up already: <c>vm_settings/replication.rs</c>.</summary>
internal static class VmSettingsReplication
{
    /// <summary>The last minute of a day: a window from midnight to it is the whole day.</summary>
    internal const ushort LastMinute = (23 * 60) + 59;

    private static ReplicationSettings? SettingsOf(VmReplicationDetails details, ReplicationLink link) =>
        link == ReplicationLink.Primary ? details.Settings : details.ExtendedSettings;

    private static Action<VmDraft, T> OnLink<T>(ReplicationLink link, Func<ReplicationSettings, T, ReplicationSettings> change) =>
        (draft, value) =>
        {
            if (draft.Wanted.Replication is not { } details || SettingsOf(details, link) is not { } settings)
            {
                return;
            }

            var changed = change(settings, value);
            draft.Wanted.Replication = link == ReplicationLink.Primary
                ? details with { Settings = changed }
                : details with { ExtendedSettings = changed };
        };

    /// <summary>The page of a link, and its settings. Only the server that sends the changes can edit them.</summary>
    private static ReplicationSettings? Open(Form<VmDraft> form, string title, ReplicationLink link)
    {
        VmSettingsDialog.Begin(form, title, Edit.Replication);
        if (form.Draft.Wanted.Replication is not { } details)
        {
            return null;
        }

        var isSender = link == ReplicationLink.Primary
            ? details.Info.Mode == ReplicationMode.Primary
            : details.Info.Mode == ReplicationMode.Replica;
        if (!isSender)
        {
            form.Note("These settings can only change on the server that sends the changes.");
            form.SetEditable(false);
        }

        return SettingsOf(details, link);
    }

    public static void Connection(Form<VmDraft> form, ReplicationLink link)
    {
        if (Open(form, "Replication", link) is not { } settings)
        {
            return;
        }

        form.Fact("Primary server:", settings.PrimaryServer);
        form.Fact("Replica server:", settings.ReplicaServer);
        form.Number("Port of the Replica server:", settings.ReplicaPort, 1, 65535, OnLink<ulong>(link, (settings, value) =>
            settings with { ReplicaPort = value <= ushort.MaxValue ? (ushort)value : ushort.MaxValue }));
        form.Heading("Authentication");
        form.Choices<ReplicationAuthentication>(
            [
                (ReplicationAuthentication.Kerberos, "Kerberos, over HTTP: the data is not encrypted"),
                (ReplicationAuthentication.Certificate, "Certificates, over HTTPS: the data is encrypted"),
            ],
            settings.Authentication,
            OnLink<ReplicationAuthentication>(link, (settings, value) => settings with
            {
                // Follow the default port, but keep one that was chosen.
                ReplicaPort = settings.ReplicaPort == settings.Authentication.DefaultPort() ? value.DefaultPort() : settings.ReplicaPort,
                Authentication = value,
            }));
        if (settings.Authentication == ReplicationAuthentication.Certificate)
        {
            Certificates(form, link, settings.CertificateThumbprint);
        }

        form.Heading("Transfer");
        form.Note("How often the changes are sent:");
        form.Choices(
            ReplicationSettings.IntervalsSecs.Select(seconds => (seconds, IntervalLabel(seconds))).ToList(),
            settings.IntervalSecs,
            OnLink<ushort>(link, (settings, value) => settings with { IntervalSecs = value }));
        form.Check("Compress the data sent over the network", settings.Compression, OnLink<bool>(link, (settings, value) =>
            settings with { Compression = value }));
        form.Check("Connect directly, without the proxy server of this host", settings.BypassProxy, OnLink<bool>(link, (settings, value) =>
            settings with { BypassProxy = value }));
    }

    // A copy of interval_label of dialogs/replication.rs, whose port is another dialog.
    private static string IntervalLabel(ushort seconds) => seconds switch
    {
        30 => "30 seconds",
        900 => "15 minutes",
        _ => "5 minutes",
    };

    private static void Certificates(Form<VmDraft> form, ReplicationLink link, string current)
    {
        if (!form.IsEditable)
        {
            form.Fact("Certificate:", current);
            return;
        }

        if (form.Draft.Certificates is { } known)
        {
            CertificateChoice(form, known, current, OnLink<string>(link, (settings, thumbprint) =>
                settings with { CertificateThumbprint = thumbprint }));
            return;
        }

        form.Fact("Certificate:", current);
        form.Load(
            "Reading the certificates of the server\u2026",
            client => client.ReplicationCertificatesAsync(),
            (form, certificates) => form.Change(draft => draft.Certificates = certificates));
    }

    // A copy of certificate_choice of dialogs/replication.rs, whose port is another dialog.
    private static void CertificateChoice(Form<VmDraft> form, List<HostCertificate> certificates, string current, Action<VmDraft, string> set)
    {
        if (certificates.Count == 0)
        {
            form.Warning("No certificate of this server can be used. It needs one in its personal store with its private key, for client and server authentication, issued to the name of the server.");
            return;
        }

        var labels = certificates
            .Select(certificate => $"{certificate.Subject} \u2014 issued by {certificate.Issuer}, valid until {certificate.NotAfter}")
            .ToList();
        var selected = certificates.FindIndex(certificate =>
            string.Equals(certificate.Thumbprint, current, StringComparison.OrdinalIgnoreCase));
        var thumbprints = certificates.Select(certificate => certificate.Thumbprint).ToList();
        form.Select("Certificate:", labels, selected < 0 ? null : selected, (form, index) =>
        {
            if (index < thumbprints.Count)
            {
                set(form.Draft, thumbprints[index]);
            }
        });
        if (selected < 0 && current.Length != 0)
        {
            form.Warning($"The certificate in use, {current}, is not among the usable certificates of this server.");
        }
    }

    public static void Disks(Form<VmDraft> form)
    {
        form.Title("Replicated Virtual Hard Disks");
        form.Note("The disks to replicate are chosen when replication is enabled. To change them, remove the replication and enable it again.");
        if (form.Draft.Saved.Replication is not { } details)
        {
            return;
        }

        bool IsIncluded(ReplicableDisk disk) =>
            details.Settings.IncludedDisks.Any(path => string.Equals(path, disk.SettingPath, StringComparison.OrdinalIgnoreCase));
        var groups = new[]
        {
            ("Replicated", details.Disks.Where(IsIncluded).ToList()),
            ("Not replicated", details.Disks.Where(disk => !IsIncluded(disk)).ToList()),
        };
        foreach (var (title, disks) in groups)
        {
            form.Heading(title);
            if (disks.Count == 0)
            {
                form.Note("None");
            }

            foreach (var disk in disks)
            {
                form.Paragraph(disk.FilePath);
            }
        }
    }

    public static void RecoveryPoints(Form<VmDraft> form, ReplicationLink link)
    {
        if (Open(form, "Recovery Points", link) is not { } settings)
        {
            return;
        }

        form.Note("A failover starts from a recovery point. Older ones help when a problem was replicated too, and take room on the Replica server.");
        var keepsMore = settings.RecoveryHistory != 0;
        form.Choices<bool>(
            [(false, "Keep only the latest recovery point"), (true, "Keep more recovery points, one for each hour")],
            keepsMore,
            OnLink<bool>(link, (settings, value) => settings with
            {
                RecoveryHistory = value ? (ushort)4 : (ushort)0,
                AppConsistentIntervalHours = value ? settings.AppConsistentIntervalHours : (ushort)0,
            }));
        if (!keepsMore)
        {
            return;
        }

        form.Number("Hours to keep:", settings.RecoveryHistory, 1, ReplicationSettings.MaxRecoveryHistory, OnLink<ulong>(link, (settings, value) =>
            settings with { RecoveryHistory = value <= ushort.MaxValue ? (ushort)value : (ushort)1 }));

        // They are made on the primary server only.
        if (link == ReplicationLink.Extended)
        {
            return;
        }

        var isConsistent = settings.AppConsistentIntervalHours != 0;
        form.Toggle(
            "Also make application-consistent recovery points, with the Volume Shadow Copy Service of the guest",
            isConsistent,
            OnLink<bool>(link, (settings, value) => settings with { AppConsistentIntervalHours = value ? (ushort)4 : (ushort)0 }));
        if (isConsistent)
        {
            form.Number(
                "Hours between them:",
                settings.AppConsistentIntervalHours,
                1,
                ReplicationSettings.MaxAppConsistentIntervalHours,
                OnLink<ulong>(link, (settings, value) =>
                    settings with { AppConsistentIntervalHours = value <= ushort.MaxValue ? (ushort)value : (ushort)1 }));
        }
    }

    internal static Resynchronization ResynchronizationOf(ReplicationSettings settings) =>
        !settings.AutoResynchronize ? Dialogs.Resynchronization.Manual
        : settings.AutoResynchronizeStartMins == 0 && settings.AutoResynchronizeEndMins >= LastMinute ? Dialogs.Resynchronization.Always
        : Dialogs.Resynchronization.Window;

    internal static TimeOnly Clock(ushort minutes) => new(minutes / 60 % 24, minutes % 60);

    internal static ushort Minutes(TimeOnly time) => (ushort)((time.Hour * 60) + time.Minute);

    public static void Resynchronization(Form<VmDraft> form, ReplicationLink link)
    {
        if (Open(form, "Resynchronization", link) is not { } settings)
        {
            return;
        }

        form.Note("After some failures both copies must be compared in full, which takes long and loads the disks and the network. Choose when this starts.");
        var current = ResynchronizationOf(settings);
        form.Choices<Resynchronization>(
            [
                (Dialogs.Resynchronization.Manual, "Only when \"Resume Replication\" is used"),
                (Dialogs.Resynchronization.Always, "Automatically, at any time"),
                (Dialogs.Resynchronization.Window, "Automatically, between these hours:"),
            ],
            current,
            OnLink<Resynchronization>(link, (settings, value) =>
            {
                var (start, end) = value == Dialogs.Resynchronization.Window ? ((18 * 60) + 30, 6 * 60) : (0, LastMinute);
                return settings with
                {
                    AutoResynchronize = value != Dialogs.Resynchronization.Manual,
                    AutoResynchronizeStartMins = (ushort)start,
                    AutoResynchronizeEndMins = (ushort)end,
                };
            }));
        if (current == Dialogs.Resynchronization.Window)
        {
            form.Time("From:", Clock(settings.AutoResynchronizeStartMins), OnLink<TimeOnly>(link, (settings, time) =>
                settings with { AutoResynchronizeStartMins = Minutes(time) }));
            form.Time("To:", Clock(settings.AutoResynchronizeEndMins), OnLink<TimeOnly>(link, (settings, time) =>
                settings with { AutoResynchronizeEndMins = Minutes(time) }));
        }
    }
}
