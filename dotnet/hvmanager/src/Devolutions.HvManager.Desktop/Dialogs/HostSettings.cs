using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;
using Devolutions.HvManager.Desktop.Ui;

namespace Devolutions.HvManager.Desktop.Dialogs;

// Settings of a Hyper-V host, and those of this application for its user.

public static partial class DialogLauncher
{
    public static partial void OpenHostSettings(AppState state, string serverKey) => HostSettingsDialog.Open(state, serverKey);
}

internal enum HostKey
{
    VirtualHardDisks,
    VirtualMachines,
    Gpus,
    Numa,
    LiveMigrations,
    StorageMigrations,
    EnhancedSessionPolicy,
    Replication,
    Keyboard,
    MouseRelease,
    EnhancedSession,
    ResetChecks,
}

/// <summary>The preferences of the user that the dialog edits.</summary>
internal sealed record HostPreferences(KeyboardMode KeyboardMode, string ReleaseKey, bool PrefersEnhancedSession, bool HasHiddenQuestions);

internal sealed class HostDraft
{
    /// <summary>As read from the host, to know what changed.</summary>
    public required HostSettings Saved { get; set; }

    public required HostSettings Settings { get; set; }

    public required HostPreferences Preferences { get; set; }

    public required IReadOnlyList<HostCertificate> Certificates { get; init; }
}

internal sealed class NetworkDraft
{
    /// <summary>Of the settings dialog, that gets the network.</summary>
    public required Form<HostDraft> Owner { get; init; }

    public int? Index { get; init; }

    public string Text { get; set; } = "";
}

internal sealed class EntryDraft
{
    public required Form<HostDraft> Owner { get; init; }

    public int? Index { get; init; }

    public required ReplicationAuthEntry Entry { get; set; }
}

internal static class HostSettingsDialog
{
    /// <summary>Read the settings of a host and open their dialog.</summary>
    public static void Open(AppState state, string serverKey)
    {
        ArgumentNullException.ThrowIfNull(state);
        state.Run(
            serverKey,
            Lane.Shared,
            "Reading the Hyper-V settings\u2026",
            async client =>
            {
                var settings = await client.HostSettingsAsync().ConfigureAwait(false);
                IReadOnlyList<HostCertificate> certificates;
                try
                {
                    certificates = await client.ReplicationCertificatesAsync().ConfigureAwait(false);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    certificates = [];
                }

                return (settings, certificates);
            },
            (state, result) =>
            {
                if (result.IsOk)
                {
                    state.ReportFailure(() => Show(state, serverKey, result.Value.settings, result.Value.certificates));
                }
                else
                {
                    state.ReportError(AppState.ErrorText(result.Error));
                }
            });
    }

    private static void Show(AppState state, string serverKey, HostSettings settings, IReadOnlyList<HostCertificate> certificates)
    {
        var preferences = state.Preferences;
        var draft = new HostDraft
        {
            Saved = settings,
            Settings = settings,
            Preferences = new(
                preferences.KeyboardMode,
                preferences.VmConnectReleaseKey,
                preferences.PreferEnhancedSession,
                preferences.HiddenQuestions.Count > 0),
            Certificates = certificates,
        };
        Sections.OpenSections(
            state,
            serverKey,
            new SectionDialog<HostDraft, HostKey>
            {
                Title = $"Hyper-V Settings of {settings.HostName}",
                Size = (900, 640),
                Sections = SectionsOf,
                Render = Render,
                Problem = Problem,
                Save = Save,
            },
            draft,
            HostKey.VirtualHardDisks);
    }

    private static void Save(Form<HostDraft> form, bool closes)
    {
        var draft = form.Draft;
        var preferences = form.State.Preferences;

        // Only what this dialog edits: the rest may have changed since it opened.
        preferences.KeyboardMode = draft.Preferences.KeyboardMode;
        preferences.VmConnectReleaseKey = draft.Preferences.ReleaseKey;
        preferences.PreferEnhancedSession = draft.Preferences.PrefersEnhancedSession;

        // The dialog can only ask them again.
        if (!draft.Preferences.HasHiddenQuestions)
        {
            preferences.HiddenQuestions.Clear();
        }

        try
        {
            preferences.Save();
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or JsonException)
        {
            form.ShowError($"Cannot save the user settings: {error.Message}");
            return;
        }

        var settings = draft.Settings;
        if (AreSame(settings, draft.Saved))
        {
            if (closes)
            {
                form.Close();
            }
            else
            {
                form.ShowMessage("The settings are saved.");
            }

            return;
        }

        var done = FirewallReminder(draft.Saved, settings) ?? "The Hyper-V settings are saved.";
        var state = form.State;
        form.SubmitThen(
            Lane.Shared,
            "Saving the Hyper-V settings\u2026",
            done,
            async client =>
            {
                await client.SaveHostSettingsAsync(settings).ConfigureAwait(false);
                return await client.HostSettingsAsync().ConfigureAwait(false);
            },
            (form, settings) =>
            {
                if (closes)
                {
                    form.Close();
                    state.StatusText.Set(done);
                }
                else
                {
                    form.Change(draft =>
                    {
                        draft.Saved = settings;
                        draft.Settings = settings;
                    });
                }
            });
    }

    /// <summary>Whether two settings have the same values, also in their lists.</summary>
    internal static bool AreSame(HostSettings left, HostSettings right) =>
        left.MigrationNetworks.SequenceEqual(right.MigrationNetworks)
        && left.PhysicalGpus.SequenceEqual(right.PhysicalGpus)
        && left.ReplicationAuthEntries.SequenceEqual(right.ReplicationAuthEntries)
        && left with
        {
            MigrationNetworks = right.MigrationNetworks,
            PhysicalGpus = right.PhysicalGpus,
            ReplicationAuthEntries = right.ReplicationAuthEntries,
        } == right;

    /// <summary>The firewall of the host is not changed: say which port it has to let in.</summary>
    internal static string? FirewallReminder(HostSettings old, HostSettings @new)
    {
        static List<ushort> Ports(HostSettings settings)
        {
            var replica = settings.Replication;
            var ports = new List<ushort>();
            if (replica.RecoveryServerEnabled && replica.KerberosHttpEnabled)
            {
                ports.Add(replica.HttpPort);
            }

            if (replica.RecoveryServerEnabled && replica.CertHttpsEnabled)
            {
                ports.Add(replica.HttpsPort);
            }

            return ports;
        }

        var before = Ports(old);
        var opened = Ports(@new).Where(port => !before.Contains(port)).Select(port => port.ToString(CultureInfo.InvariantCulture)).ToList();
        return opened.Count == 0
            ? null
            : $"Saved. Check that the firewall of the server lets in TCP port {string.Join(" and ", opened)}: Windows has a \"Hyper-V Replica\" listener rule for it, off by default.";
    }

    private static (HostKey Section, string Text)? Problem(HostDraft draft)
    {
        var settings = draft.Settings;
        if (settings.DefaultVhdPath.Trim().Length == 0)
        {
            return (HostKey.VirtualHardDisks, "Enter a folder.");
        }

        if (settings.DefaultVmPath.Trim().Length == 0)
        {
            return (HostKey.VirtualMachines, "Enter a folder.");
        }

        if (settings.LiveMigrationEnabled && !settings.UsesAnyMigrationNetwork && settings.MigrationNetworks.Count == 0)
        {
            return (HostKey.LiveMigrations, "Add a network for incoming live migrations, or accept any network.");
        }

        return settings.Replication.Problem(settings.ReplicationAuthEntries) is { } text ? (HostKey.Replication, text) : null;
    }

    private static string YesNo(bool value, string yes, string no) => value ? yes : no;

    private static IReadOnlyList<SettingsSection<HostKey>> SectionsOf(HostDraft draft)
    {
        var settings = draft.Settings;
        var preferences = draft.Preferences;
        return
        [
            SettingsSection<HostKey>.Group("Server"),
            SettingsSection<HostKey>.New(HostKey.VirtualHardDisks, Icons.Disk, "Virtual Hard Disks").WithSummary(settings.DefaultVhdPath),
            SettingsSection<HostKey>.New(HostKey.VirtualMachines, Icons.Vm, "Virtual Machines").WithSummary(settings.DefaultVmPath),
            SettingsSection<HostKey>.New(HostKey.Gpus, Icons.Cpu, "Physical GPUs").WithSummary($"{settings.PhysicalGpus.Count} found"),
            SettingsSection<HostKey>.New(HostKey.Numa, Icons.Memory, "NUMA Spanning")
                .WithSummary(YesNo(settings.NumaSpanningEnabled, "Allowed", "Not allowed")),
            SettingsSection<HostKey>.New(HostKey.LiveMigrations, Icons.Switch, "Live Migrations")
                .WithSummary(settings.LiveMigrationEnabled ? $"{settings.MaxLiveMigrations} at a time" : "Off"),
            SettingsSection<HostKey>.New(HostKey.StorageMigrations, Icons.Disk, "Storage Migrations")
                .WithSummary($"{settings.MaxStorageMigrations} at a time"),
            SettingsSection<HostKey>.New(HostKey.EnhancedSessionPolicy, Icons.ConnectConsole, "Enhanced Session Mode Policy")
                .WithSummary(YesNo(settings.EnhancedSessionModeEnabled, "Allowed", "Not allowed")),
            SettingsSection<HostKey>.New(HostKey.Replication, Icons.Shield, "Replication")
                .WithSummary(YesNo(settings.Replication.RecoveryServerEnabled, "Replica server", "Not a Replica server")),
            SettingsSection<HostKey>.Group("User"),
            SettingsSection<HostKey>.New(HostKey.Keyboard, Icons.Settings, "Keyboard").WithSummary(preferences.KeyboardMode.Label()),
            SettingsSection<HostKey>.New(HostKey.MouseRelease, Icons.Settings, "Mouse Release Key").WithSummary(preferences.ReleaseKey),
            SettingsSection<HostKey>.New(HostKey.EnhancedSession, Icons.ConnectConsole, "Enhanced Session Mode")
                .WithSummary(YesNo(preferences.PrefersEnhancedSession, "Used when available", "Not used")),
            SettingsSection<HostKey>.New(HostKey.ResetChecks, Icons.Refresh, "Reset Check Boxes"),
        ];
    }

    private static void Render(Form<HostDraft> form, HostKey key)
    {
        var settings = form.Draft.Settings;
        switch (key)
        {
            case HostKey.VirtualHardDisks:
                form.Title("Virtual Hard Disks");
                form.Note("Where new virtual hard disks are stored unless another folder is chosen.");
                form.Path("Folder:", settings.DefaultVhdPath, PathKind.Folder, (draft, value) =>
                    draft.Settings = draft.Settings with { DefaultVhdPath = value });
                break;
            case HostKey.VirtualMachines:
                form.Title("Virtual Machines");
                form.Note("Where the configuration of new virtual machines is stored unless another folder is chosen.");
                form.Path("Folder:", settings.DefaultVmPath, PathKind.Folder, (draft, value) =>
                    draft.Settings = draft.Settings with { DefaultVmPath = value });
                break;
            case HostKey.Gpus:
                form.Title("Physical GPUs");
                form.Note("Graphics processors of the server, and whether they can be shared between virtual machines.");
                if (settings.PhysicalGpus.Count == 0)
                {
                    form.Note("None was found.");
                }

                foreach (var gpu in settings.PhysicalGpus)
                {
                    form.Heading(gpu.Name);
                    form.Fact("Partitions:", gpu.Partitionable ? $"Up to {gpu.MaxPartitions}" : "Cannot be partitioned");
                    form.Fact("Memory:", Format.FormatBytes(gpu.AvailableVramMb * 1024 * 1024));
                    form.Fact("Device:", gpu.DevicePath);
                }

                break;
            case HostKey.Numa:
                form.Title("NUMA Spanning");
                form.Note("Lets a virtual machine use memory of several NUMA nodes. More virtual machines can run at once, some of them slower.");
                form.Toggle("Allow virtual machines to span NUMA nodes", settings.NumaSpanningEnabled, (draft, value) =>
                    draft.Settings = draft.Settings with { NumaSpanningEnabled = value });
                form.Note("A change applies once the Virtual Machine Management service restarts.");
                break;
            case HostKey.LiveMigrations:
                LiveMigrations(form, settings);
                break;
            case HostKey.StorageMigrations:
                form.Title("Storage Migrations");
                form.Number("Storage migrations at the same time:", settings.MaxStorageMigrations, 1, 100, (draft, value) =>
                    draft.Settings = draft.Settings with { MaxStorageMigrations = ToCount(value) });
                break;
            case HostKey.EnhancedSessionPolicy:
                form.Title("Enhanced Session Mode Policy");
                form.Note("An enhanced session signs in to the guest with Remote Desktop: it has audio, the clipboard and local drives.");
                form.Toggle("Allow enhanced session mode on this server", settings.EnhancedSessionModeEnabled, (draft, value) =>
                    draft.Settings = draft.Settings with { EnhancedSessionModeEnabled = value });
                break;
            case HostKey.Replication:
                Replication(form, settings);
                break;
            case HostKey.Keyboard:
                form.Title("Keyboard");
                form.Note("Where Windows key combinations such as Alt+Tab go while a virtual machine has the focus.");
                form.Choices(
                    [.. KeyboardModes.All.Select(mode => (mode, mode.Label()))],
                    form.Draft.Preferences.KeyboardMode,
                    (draft, value) => draft.Preferences = draft.Preferences with { KeyboardMode = value });
                break;
            case HostKey.MouseRelease:
                {
                    form.Title("Mouse Release Key");
                    form.Note("Keys that give the mouse back when a virtual machine without integration services captured it.");
                    var keys = AppPreferences.MouseReleaseKeys;
                    var current = form.Draft.Preferences.ReleaseKey;
                    var selected = keys.Select((key, index) => (key, index)).Where(pair => pair.key == current).Select(pair => (int?)pair.index).FirstOrDefault();
                    form.Select("Release key:", keys, selected, (form, index) =>
                    {
                        if (index < keys.Count)
                        {
                            form.Draft.Preferences = form.Draft.Preferences with { ReleaseKey = keys[index] };
                        }
                    });
                    break;
                }

            case HostKey.EnhancedSession:
                form.Title("Enhanced Session Mode");
                form.Toggle("Use an enhanced session when the guest offers it", form.Draft.Preferences.PrefersEnhancedSession, (draft, value) =>
                    draft.Preferences = draft.Preferences with { PrefersEnhancedSession = value });
                break;
            case HostKey.ResetChecks:
                form.Title("Reset Check Boxes");
                form.Note("Asks again the questions that were hidden with \"Do not ask again\".");
                if (!form.Draft.Preferences.HasHiddenQuestions)
                {
                    form.Note("Every question is asked now.");
                }
                else
                {
                    form.Buttons([new("Reset", form => form.Change(draft =>
                        draft.Preferences = draft.Preferences with { HasHiddenQuestions = false }))]);
                }

                break;
        }
    }

    private static uint ToCount(ulong value) => value <= uint.MaxValue ? (uint)value : 1;

    private static ushort ToPort(ulong value) => value <= ushort.MaxValue ? (ushort)value : ushort.MaxValue;

    private static void LiveMigrations(Form<HostDraft> form, HostSettings settings)
    {
        form.Title("Live Migrations");
        form.Toggle("Allow live migrations from and to this server", settings.LiveMigrationEnabled, (draft, value) =>
            draft.Settings = draft.Settings with
            {
                LiveMigrationEnabled = value,
                UsesAnyMigrationNetwork = draft.Settings.UsesAnyMigrationNetwork || (value && draft.Settings.MigrationNetworks.Count == 0),
            });
        if (!settings.LiveMigrationEnabled)
        {
            return;
        }

        form.Number("Live migrations at the same time:", settings.MaxLiveMigrations, 1, 100, (draft, value) =>
            draft.Settings = draft.Settings with { MaxLiveMigrations = ToCount(value) });

        form.Heading("Authentication");
        form.Choices<uint>(
            [
                (0, "CredSSP: a move can be started only by a user signed in to the source server"),
                (1, "Kerberos: moves can be started remotely, with constrained delegation set up in the domain"),
            ],
            settings.LiveMigrationAuthType,
            (draft, value) => draft.Settings = draft.Settings with { LiveMigrationAuthType = value });

        form.Heading("Performance");
        var transport = (settings.LiveMigrationCompression, settings.LiveMigrationSmb) switch
        {
            (_, true) => 2,
            (true, false) => 1,
            _ => 0,
        };
        form.Choices(
            [
                (0, "TCP/IP: the memory is copied as it is"),
                (1, "Compression: the memory is compressed first, which uses the processor"),
                (2, "SMB: the memory is copied over SMB, with RDMA when the network has it"),
            ],
            transport,
            (draft, value) => draft.Settings = draft.Settings with
            {
                LiveMigrationCompression = value == 1,
                LiveMigrationSmb = value == 2,
            });

        form.Heading("Incoming live migrations");
        form.Choices(
            [(true, "Use any available network"), (false, "Use these networks, in this order")],
            settings.UsesAnyMigrationNetwork,
            (draft, value) => draft.Settings = draft.Settings with { UsesAnyMigrationNetwork = value });
        if (settings.UsesAnyMigrationNetwork)
        {
            return;
        }

        for (var index = 0; index < settings.MigrationNetworks.Count; index++)
        {
            var network = settings.MigrationNetworks[index];
            var at = index;
            form.Item(
                $"{network.SubnetNumber}/{network.PrefixLength}",
                [
                    new("\u25b2", form => MoveNetwork(form, at, at - 1)),
                    new("\u25bc", form => MoveNetwork(form, at, at + 1)),
                    new("Edit\u2026", form => EditNetwork(form, at)),
                    new("Remove", form => form.Change(draft =>
                    {
                        List<HostMigrationNetwork> networks = [.. draft.Settings.MigrationNetworks];
                        networks.RemoveAt(at);
                        draft.Settings = draft.Settings with { MigrationNetworks = networks };
                    })),
                ]);
        }

        form.Buttons([new("Add\u2026", form => EditNetwork(form, null))]);
    }

    private static void MoveNetwork(Form<HostDraft> form, int from, int to) =>
        form.Change(draft =>
        {
            List<HostMigrationNetwork> networks = [.. draft.Settings.MigrationNetworks];
            if (to >= 0 && to < networks.Count)
            {
                (networks[from], networks[to]) = (networks[to], networks[from]);
                draft.Settings = draft.Settings with { MigrationNetworks = NumberNetworks(networks) };
            }
        });

    /// <summary>The metric is the order of preference.</summary>
    private static List<HostMigrationNetwork> NumberNetworks(IEnumerable<HostMigrationNetwork> networks) =>
        [.. networks.Select((network, index) => network with { Metric = (uint)index + 1 })];

    private static void EditNetwork(Form<HostDraft> owner, int? index)
    {
        var networks = owner.Draft.Settings.MigrationNetworks;
        var text = index is { } at && at < networks.Count ? $"{networks[at].SubnetNumber}/{networks[at].PrefixLength}" : "";
        var dialog = new Dialog<NetworkDraft>
        {
            Title = "Live Migration Network",
            Size = (460, 240),
            Accept = "OK",
            Pages =
            [
                new Page<NetworkDraft>("Network", form =>
                {
                    form.Note("An IPv4 or IPv6 address of this server, or a network with its prefix length: 10.0.10.0/24.");
                    form.Text("Address:", form.Draft.Text, (draft, value) => draft.Text = value);
                }).Checked(NetworkProblem),
            ],
            Submit = form =>
            {
                var draft = form.Draft;
                if (ParseNetwork(draft.Text) is { Problem: null } parsed)
                {
                    draft.Owner.Change(host =>
                    {
                        List<HostMigrationNetwork> networks = [.. host.Settings.MigrationNetworks];
                        if (draft.Index is { } at && at < networks.Count)
                        {
                            networks[at] = networks[at] with { SubnetNumber = parsed.Subnet, PrefixLength = parsed.Prefix };
                        }
                        else
                        {
                            networks.Add(new HostMigrationNetwork { SubnetNumber = parsed.Subnet, PrefixLength = parsed.Prefix });
                            networks = NumberNetworks(networks);
                        }

                        host.Settings = host.Settings with { MigrationNetworks = networks };
                    });
                }

                form.Close();
            },
        };
        OpenFrom(owner, () => Forms.OpenDialog(owner.State, owner.ServerKey, dialog, new NetworkDraft { Owner = owner, Index = index, Text = text }));
    }

    private static string? NetworkProblem(NetworkDraft draft)
    {
        var (subnet, prefix, problem) = ParseNetwork(draft.Text);
        if (problem is not null)
        {
            return problem;
        }

        var networks = draft.Owner.Draft.Settings.MigrationNetworks;
        var isListed = networks
            .Where((_, index) => index != draft.Index)
            .Any(other => other.SubnetNumber == subnet && other.PrefixLength == prefix);
        return isListed ? "This network is in the list already." : null;
    }

    /// <summary>Open a dialog from another one, which shows why it could not be.</summary>
    private static void OpenFrom(Form<HostDraft> owner, Action open)
    {
        try
        {
            open();
        }
        catch (Exception error) when (error is InvalidOperationException or ArgumentException)
        {
            owner.ShowError(error.Message);
        }
    }

    /// <summary>An address, or a network in CIDR notation. An address alone is a network of one.</summary>
    internal static (string Subnet, byte Prefix, string? Problem) ParseNetwork(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        text = text.Trim();
        var slash = text.IndexOf('/', StringComparison.Ordinal);
        var (addressText, prefixText) = slash < 0 ? (text, null) : (text[..slash].Trim(), text[(slash + 1)..].Trim());
        if (ParseAddress(addressText) is not { } address)
        {
            return ("", 0, "This is not an IP address.");
        }

        var isV4 = address.AddressFamily == AddressFamily.InterNetwork;
        byte longest = isV4 ? (byte)32 : (byte)128;
        var prefix = longest;
        if (prefixText is not null
            && (!byte.TryParse(prefixText, NumberStyles.None, CultureInfo.InvariantCulture, out prefix) || prefix > longest))
        {
            return ("", 0, "The prefix length is not valid.");
        }

        var bytes = address.GetAddressBytes();
        var isLinkLocal = isV4 ? bytes[0] == 169 && bytes[1] == 254 : address.IsIPv6LinkLocal;
        var isMulticast = isV4 ? bytes[0] >= 224 && bytes[0] <= 239 : address.IsIPv6Multicast;
        if (IPAddress.IsLoopback(address) || isMulticast || isLinkLocal)
        {
            return ("", 0, "Hyper-V does not accept loopback, link-local and multicast addresses.");
        }

        return (address.ToString(), prefix, null);
    }

    /// <summary>An address in its usual form only: <see cref="IPAddress.TryParse(string, out IPAddress)"/> takes more.</summary>
    private static IPAddress? ParseAddress(string text)
    {
        if (text.Contains(':', StringComparison.Ordinal))
        {
            var isPlain = !text.Contains('%', StringComparison.Ordinal) && !text.Contains('[', StringComparison.Ordinal);
            return isPlain && IPAddress.TryParse(text, out var v6) && v6.AddressFamily == AddressFamily.InterNetworkV6 ? v6 : null;
        }

        var parts = text.Split('.');
        if (parts.Length != 4)
        {
            return null;
        }

        var bytes = new byte[4];
        for (var index = 0; index < 4; index++)
        {
            var part = parts[index];
            var isNumber = part.Length is >= 1 and <= 3
                && (part.Length == 1 || part[0] != '0')
                && byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out bytes[index]);
            if (!isNumber)
            {
                return null;
            }
        }

        return new IPAddress(bytes);
    }

    private static void Replication(Form<HostDraft> form, HostSettings settings)
    {
        var replica = settings.Replication;
        form.Title("Replication");
        if (replica.SettingPath.Length == 0)
        {
            form.Warning("The replication settings of this server cannot be read.");
            return;
        }

        if (settings.ReplicaBroker is { } broker)
        {
            form.Warning(
                $"This server is a node of a failover cluster. Its Hyper-V Replica Broker, {broker}, sets replication for all "
                + $"the nodes: change it in Failover Cluster Manager. Other servers replicate to {broker}, not to this node.");
            form.SetEditable(false);
        }

        form.Toggle("Use this computer as a Replica server", replica.RecoveryServerEnabled, (draft, value) =>
            ChangeReplica(draft, replica => replica with { RecoveryServerEnabled = value }));
        if (!replica.RecoveryServerEnabled)
        {
            return;
        }

        form.Heading("Authentication and ports");
        form.Toggle("Kerberos, over HTTP: the data is not encrypted", replica.KerberosHttpEnabled, (draft, value) =>
            ChangeReplica(draft, replica => replica with
            {
                KerberosHttpEnabled = value,
                HttpPort = replica.HttpPort == 0 ? ReplicationAuthentication.Kerberos.DefaultPort() : replica.HttpPort,
            }));
        if (replica.KerberosHttpEnabled)
        {
            form.Number("HTTP port:", replica.HttpPort, 1, 65535, (draft, value) =>
                ChangeReplica(draft, replica => replica with { HttpPort = ToPort(value) }));
        }

        form.Toggle("Certificates, over HTTPS: the data is encrypted", replica.CertHttpsEnabled, (draft, value) =>
            ChangeReplica(draft, replica => replica with
            {
                CertHttpsEnabled = value,
                HttpsPort = replica.HttpsPort == 0 ? ReplicationAuthentication.Certificate.DefaultPort() : replica.HttpsPort,
            }));
        if (replica.CertHttpsEnabled)
        {
            form.Number("HTTPS port:", replica.HttpsPort, 1, 65535, (draft, value) =>
                ChangeReplica(draft, replica => replica with { HttpsPort = ToPort(value) }));
            CertificateChoice(form, form.Draft.Certificates, replica.CertThumbprint, (draft, thumbprint) =>
                ChangeReplica(draft, replica => replica with { CertThumbprint = thumbprint }));
        }

        form.Heading("Servers that may replicate to this one");
        form.Choices(
            [(true, "Any server that authenticates"), (false, "Only these servers")],
            replica.AllowAnyAuthenticatedServer,
            (draft, value) => ChangeReplica(draft, replica => replica with { AllowAnyAuthenticatedServer = value }));
        if (replica.AllowAnyAuthenticatedServer)
        {
            form.Path("Folder for the replicas:", replica.DefaultStorageLocation, PathKind.Folder, (draft, value) =>
                ChangeReplica(draft, replica => replica with { DefaultStorageLocation = value }));
            return;
        }

        for (var index = 0; index < settings.ReplicationAuthEntries.Count; index++)
        {
            var entry = settings.ReplicationAuthEntries[index];
            var at = index;
            form.Item(
                $"{entry.AllowedPrimaryServer} \u2014 {entry.StorageLocation} (trust group {entry.TrustGroup})",
                [
                    new("Edit\u2026", form => EditEntry(form, at)),
                    new("Remove", form => form.Change(draft =>
                    {
                        List<ReplicationAuthEntry> entries = [.. draft.Settings.ReplicationAuthEntries];
                        entries.RemoveAt(at);
                        draft.Settings = draft.Settings with { ReplicationAuthEntries = entries };
                    })),
                ]);
        }

        form.Buttons([new("Add\u2026", form => EditEntry(form, null))]);
    }

    private static void ChangeReplica(HostDraft draft, Func<HostReplicationSettings, HostReplicationSettings> change) =>
        draft.Settings = draft.Settings with { Replication = change(draft.Settings.Replication) };

    /// <summary>The certificate of the server for replication, as dialogs/replication.rs chooses it.</summary>
    private static void CertificateChoice(
        Form<HostDraft> form, IReadOnlyList<HostCertificate> certificates, string current, Action<HostDraft, string> set)
    {
        if (certificates.Count == 0)
        {
            form.Warning(
                "No certificate of this server can be used. It needs one in its personal store with its private key, for "
                + "client and server authentication, issued to the name of the server.");
            return;
        }

        var labels = certificates
            .Select(certificate => $"{certificate.Subject} \u2014 issued by {certificate.Issuer}, valid until {certificate.NotAfter}")
            .ToList();
        var position = certificates.ToList().FindIndex(certificate => certificate.Thumbprint.Equals(current, StringComparison.OrdinalIgnoreCase));
        int? selected = position < 0 ? null : position;
        form.Select("Certificate:", labels, selected, (form, index) =>
        {
            if (index < certificates.Count)
            {
                set(form.Draft, certificates[index].Thumbprint);
            }
        });
        if (selected is null && current.Length > 0)
        {
            form.Warning($"The certificate in use, {current}, is not among the usable certificates of this server.");
        }
    }

    internal static string? EntryProblem(EntryDraft draft)
    {
        ArgumentNullException.ThrowIfNull(draft);
        var entry = draft.Entry;
        var server = entry.AllowedPrimaryServer.Trim();
        if (server.Length == 0)
        {
            return "Enter the name of the primary server.";
        }

        if (!server.Contains('.', StringComparison.Ordinal))
        {
            return "Enter the full name of the server, with its domain.";
        }

        if (entry.StorageLocation.Trim().Length == 0)
        {
            return "Enter the folder for its replicas.";
        }

        if (entry.TrustGroup.Trim().Length == 0)
        {
            return "Enter a trust group.";
        }

        var isListed = draft.Owner.Draft.Settings.ReplicationAuthEntries
            .Where((_, index) => index != draft.Index)
            .Any(other => other.AllowedPrimaryServer.Equals(server, StringComparison.OrdinalIgnoreCase));
        return isListed ? "This server is in the list already." : null;
    }

    private static void EditEntry(Form<HostDraft> owner, int? index)
    {
        var entries = owner.Draft.Settings.ReplicationAuthEntries;
        var entry = index is { } at && at < entries.Count
            ? entries[at]
            : new ReplicationAuthEntry { StorageLocation = owner.Draft.Settings.Replication.DefaultStorageLocation };
        var dialog = new Dialog<EntryDraft>
        {
            Title = "Primary Server",
            Size = (520, 380),
            Accept = "OK",
            Pages =
            [
                new Page<EntryDraft>("Server", form =>
                {
                    var entry = form.Draft.Entry;
                    form.Text(
                        "Primary server (*.example.com stands for a whole domain):",
                        entry.AllowedPrimaryServer,
                        (draft, value) => draft.Entry = draft.Entry with { AllowedPrimaryServer = value });
                    form.Path("Folder for its replicas:", entry.StorageLocation, PathKind.Folder, (draft, value) =>
                        draft.Entry = draft.Entry with { StorageLocation = value });
                    form.Text("Trust group:", entry.TrustGroup, (draft, value) => draft.Entry = draft.Entry with { TrustGroup = value });
                    form.Note("Give the same trust group to the servers between which a virtual machine may move, such as the nodes of a cluster.");
                }).Checked(EntryProblem),
            ],
            Submit = form =>
            {
                var draft = form.Draft;
                var entry = draft.Entry with
                {
                    AllowedPrimaryServer = draft.Entry.AllowedPrimaryServer.Trim(),
                    StorageLocation = draft.Entry.StorageLocation.Trim(),
                    TrustGroup = draft.Entry.TrustGroup.Trim(),
                };
                draft.Owner.Change(host =>
                {
                    List<ReplicationAuthEntry> entries = [.. host.Settings.ReplicationAuthEntries];
                    if (draft.Index is { } at && at < entries.Count)
                    {
                        entries[at] = entry;
                    }
                    else
                    {
                        entries.Add(entry);
                    }

                    host.Settings = host.Settings with { ReplicationAuthEntries = entries };
                });
                form.Close();
            },
        };
        OpenFrom(owner, () => Forms.OpenDialog(owner.State, owner.ServerKey, dialog, new EntryDraft { Owner = owner, Index = index, Entry = entry }));
    }
}
