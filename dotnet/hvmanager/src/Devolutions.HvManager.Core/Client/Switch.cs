using System.Globalization;
using Devolutions.IronWmi;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.HvManager.Core;

// Virtual switches, their extensions and the connection of the host to them, with
// Msvm_VirtualEthernetSwitchManagementService: the Rust client/switch.rs.
public sealed partial class HyperVClient
{
    private const string SwitchSettingsClass = "Msvm_VirtualEthernetSwitchSettingData";

    /// <summary><c>ProductType</c> of Windows for a desktop computer.</summary>
    private const uint Workstation = 1;

    private const ushort Operational = 2;

    /// <summary>The virtual switches of the host, in the order of their names.</summary>
    public async Task<IReadOnlyList<VirtualSwitchInfo>> ListSwitchesAsync(CancellationToken cancellationToken = default)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_VirtualEthernetSwitch", cancellationToken).ConfigureAwait(false);
        var ports = await EthernetConnectionsAsync(cancellationToken).ConfigureAwait(false);
        var switches = new List<VirtualSwitchInfo>(rows.Count);
        foreach (var row in rows)
        {
            var id = row.Text("Name");
            switches.Add(new VirtualSwitchInfo
            {
                Id = id,
                Path = RowPath(row),
                Name = row.Text("ElementName"),
                SwitchType = new SwitchPorts(ports, id).SwitchType,
            });
        }

        return [.. switches.OrderBy(s => s.Name.ToLowerInvariant(), StringComparer.Ordinal)];
    }

    private Task<List<WmiRow>> EthernetConnectionsAsync(CancellationToken cancellationToken) =>
        QueryAsync("SELECT * FROM Msvm_EthernetPortAllocationSettingData", cancellationToken);

    /// <summary>The virtual switches, all about them, and what they can use.</summary>
    public async Task<(SwitchSettings Settings, SwitchHost Host)> SwitchSettingsAsync(
        CancellationToken cancellationToken = default)
    {
        var infos = await ListSwitchesAsync(cancellationToken).ConfigureAwait(false);
        var ports = await EthernetConnectionsAsync(cancellationToken).ConfigureAwait(false);
        var systems = await QueryAsync($"SELECT * FROM {SwitchSettingsClass}", cancellationToken).ConfigureAwait(false);
        var vlans = await QueryAsync($"SELECT * FROM {Feature.Vlan}", cancellationToken).ConfigureAwait(false);
        var extensions = await SwitchExtensionsAsync(cancellationToken).ConfigureAwait(false);

        var switches = new List<VirtualSwitch>(infos.Count);
        foreach (var info in infos)
        {
            var system = systems.FirstOrDefault(
                    row => row.Text("VirtualSystemIdentifier").Equals(info.Id, StringComparison.OrdinalIgnoreCase))
                ?? throw HvException.NotFound("Settings of the virtual switch", info.Id);
            var switchPorts = new SwitchPorts(ports, info.Id);
            var vlan = switchPorts.Host.Count == 1 ? PartOf(vlans, switchPorts.Host[0].Text("InstanceID")) : null;
            var vlanId = vlan?.Number<ushort>("AccessVlanId") ?? 0;
            switches.Add(new VirtualSwitch
            {
                Id = info.Id,
                Path = info.Path,
                Name = info.Name,
                Notes = Notes(system),
                SwitchType = info.SwitchType,
                Adapter = switchPorts.External?.Adapter ?? "",
                IsShared = switchPorts.External is not null && switchPorts.Host.Count > 0,
                VlanId = vlanId == 0 ? null : vlanId,
                HasSriov = RowBool(system, "IOVPreferred"),
                HostPorts = switchPorts.Host.Count,
                HasTeaming = RowBool(system, "TeamingEnabled"),
                Extensions = OrderedExtensions(system, info.Id, extensions),
            });
        }

        var service = await ServiceSettingsAsync(cancellationToken).ConfigureAwait(false);
        var settings = new SwitchSettings
        {
            Switches = switches,
            MinMacAddress = Format.FormatMacAddress(service.Text("MinimumMacAddress")),
            MaxMacAddress = Format.FormatMacAddress(service.Text("MaximumMacAddress")),
        };
        var windows = (await QueryInAsync(Cimv2Ns, "SELECT CSName, ProductType FROM Win32_OperatingSystem", cancellationToken)
            .ConfigureAwait(false)).FirstOrDefault();
        var host = new SwitchHost
        {
            Name = windows?.Text("CSName") ?? "",
            Adapters = await PhysicalNetworkAdaptersAsync(cancellationToken).ConfigureAwait(false),
            SupportsSriov = windows is not null && windows.Number<uint>("ProductType") != Workstation,
        };
        return (settings, host);
    }

    private async Task<List<PhysicalNetworkAdapter>> PhysicalNetworkAdaptersAsync(CancellationToken cancellationToken)
    {
        var rows = await QueryAsync("SELECT * FROM Msvm_ExternalEthernetPort", cancellationToken).ConfigureAwait(false);
        rows.AddRange(await QueryAsync("SELECT * FROM Msvm_WiFiPort", cancellationToken).ConfigureAwait(false));
        return
        [
            .. rows
                .Select(row => new PhysicalNetworkAdapter
                {
                    Id = row.Text("DeviceID"),
                    Path = FullObjectPath(row) ?? "",
                    Name = NonEmpty(row.Text("ElementName"), row.Text("Name")),
                    MacAddress = row.Text("PermanentAddress"),
                    IsEnabled = row.Number<ushort>("EnabledState") == Enabled,
                })
                .OrderBy(adapter => adapter.Name.ToLowerInvariant(), StringComparer.Ordinal),
        ];
    }

    /// <summary>The extensions of all switches, each with the identifier of its switch.</summary>
    private async Task<List<(string Switch, SwitchExtension Extension)>> SwitchExtensionsAsync(
        CancellationToken cancellationToken)
    {
        var relations = await QueryAsync("SELECT * FROM Msvm_ParentEthernetSwitchExtension", cancellationToken)
            .ConfigureAwait(false);
        var parents = new Dictionary<(string, string), string>();
        foreach (var row in relations)
        {
            if (row.GetReference("Dependent") is { } dependent && ExtensionKey(dependent) is { } child
                && row.GetReference("Antecedent") is { } antecedent && ExtensionKey(antecedent) is { } parent)
            {
                parents[child] = parent.Id;
            }
        }

        var rows = await QueryAsync("SELECT * FROM Msvm_EthernetSwitchExtension", cancellationToken).ConfigureAwait(false);
        return
        [
            .. rows.Select(row =>
            {
                var switchId = row.Text("SystemName").ToUpperInvariant();
                var id = row.Text("Name").ToUpperInvariant();
                var extension = new SwitchExtension
                {
                    Id = id,
                    Path = FullObjectPath(row) ?? "",
                    Name = NonEmpty(row.Text("ElementName"), id),
                    Description = row.Text("Description"),
                    Vendor = row.Text("Vendor"),
                    Version = row.Text("Version"),
                    Kind = SwitchExtensionKinds.FromCim(row.Number<ushort>("ExtensionType")),
                    IsEnabled = row.Number<ushort>("EnabledState") == Enabled,
                    IsRunning = FirstStatusIs(row, Operational),
                    Parent = parents.GetValueOrDefault((switchId, id), ""),
                };
                return (switchId, extension);
            }),
        ];
    }

    /// <summary>
    /// Save the settings of the virtual switches. The switches that are created get their identifiers in
    /// <paramref name="wanted"/>, and what is done already is skipped: after an error, the same settings can be saved again.
    /// </summary>
    public async Task SaveSwitchSettingsAsync(
        SwitchSettings old, SwitchSettings wanted, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(old);
        ArgumentNullException.ThrowIfNull(wanted);
        if (wanted.Problem() is not null)
        {
            throw HvException.InvalidInput("These virtual switches are not valid.");
        }

        var (live, host) = await SwitchSettingsAsync(cancellationToken).ConfigureAwait(false);
        foreach (var existing in old.Switches)
        {
            if (wanted.Switch(existing.Id) is null && live.Switch(existing.Id) is not null)
            {
                await DeleteSwitchAsync(existing.Path, cancellationToken).ConfigureAwait(false);
            }
        }

        foreach (var target in wanted.Switches)
        {
            var wantedSwitch = target.Copy();
            if (wantedSwitch.IsNew)
            {
                var (id, path) = await CreateSwitchAsync(wantedSwitch, host, cancellationToken).ConfigureAwait(false);
                target.Id = id;
                target.Path = path;
                continue;
            }

            var liveSwitch = live.Switch(wantedSwitch.Id) ?? throw HvException.NotFound("Virtual switch", wantedSwitch.Name);
            await ModifySwitchAsync(liveSwitch, wantedSwitch, host, cancellationToken).ConfigureAwait(false);
        }

        static (string, string) Range(SwitchSettings settings) =>
            (HexDigits(settings.MinMacAddress), HexDigits(settings.MaxMacAddress));
        if (Range(live) != Range(wanted))
        {
            var (first, last) = Range(wanted);
            await ModifyServiceSettingsAsync([("MinimumMacAddress", first), ("MaximumMacAddress", last)], cancellationToken)
                .ConfigureAwait(false);
        }
    }

    /// <summary>Create a switch, and delete it again when it cannot be connected. Returns its identifier and path.</summary>
    private async Task<(string Id, string Path)> CreateSwitchAsync(
        VirtualSwitch wanted, SwitchHost host, CancellationToken cancellationToken)
    {
        var service = await SingletonServiceAsync(SwitchManagementService, cancellationToken).ConfigureAwait(false);
        var properties = new List<(string Name, object? Value)>
        {
            ("ElementName", wanted.Name.Trim()),
            ("Notes", NotesValue(wanted.Notes)),
        };
        if (wanted.SwitchType == VirtualSwitchType.External && wanted.HasSriov)
        {
            properties.Add(("IOVPreferred", true));
        }

        var xml = await _wmi.ToCimXmlAsync(SwitchSettingsClass, properties, cancellationToken).ConfigureAwait(false);
        var before = await ListSwitchesAsync(cancellationToken).ConfigureAwait(false);
        var output = await RunJobAsync(service, "DefineSystem", [("SystemSettings", xml)], cancellationToken)
            .ConfigureAwait(false);
        var path = output.GetReference("ResultingSystem");
        if (path is null)
        {
            // A job does not say what it made.
            var after = await ListSwitchesAsync(cancellationToken).ConfigureAwait(false);
            var created = after.FirstOrDefault(n => !before.Any(o => o.Id == n.Id))
                ?? throw HvException.NotFound("Virtual switch", wanted.Name);
            path = created.Path;
        }

        var id = (await _wmi.GetAsync(path, cancellationToken).ConfigureAwait(false)).Text("Name");
        var connected = wanted.Copy();
        connected.Id = id;
        try
        {
            await ConnectSwitchAsync(service, connected, host, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            try
            {
                await DeleteSwitchAsync(path, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception err) when (err is not OperationCanceledException)
            {
                Log.Warn("Cannot delete the switch that was not connected", err);
            }

            throw;
        }

        return (id, path);
    }

    /// <summary>The settings of a switch.</summary>
    private async Task<WmiRow> SwitchSystemAsync(string id, CancellationToken cancellationToken)
    {
        var rows = await QueryAsync(
            $"SELECT * FROM {SwitchSettingsClass} WHERE VirtualSystemIdentifier='{id}'", cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault() ?? throw HvException.NotFound("Virtual switch", id);
    }

    /// <summary>Add the ports of a switch that has none, and give that of the host its virtual LAN.</summary>
    private async Task ConnectSwitchAsync(
        string service, VirtualSwitch target, SwitchHost host, CancellationToken cancellationToken)
    {
        var external = target.SwitchType == VirtualSwitchType.External;
        await AddSwitchPortsAsync(service, target, host, external, target.ReachesHost, cancellationToken).ConfigureAwait(false);
        await SaveSwitchVlanAsync(service, target, cancellationToken).ConfigureAwait(false);
    }

    private async Task AddSwitchPortsAsync(
        string service,
        VirtualSwitch target,
        SwitchHost host,
        bool external,
        bool internalPort,
        CancellationToken cancellationToken)
    {
        if (!external && !internalPort)
        {
            return;
        }

        var template = await DefaultResourceTemplateAsync(Subtype.EthernetConnection, cancellationToken).ConfigureAwait(false);
        var adapter = target.SwitchType == VirtualSwitchType.External ? NetworkAdapterOf(host, target) : null;
        var name = target.Name.Trim();
        var ports = new List<List<(string Name, object? Value)>>();
        if (adapter is not null && external)
        {
            ports.Add([("ElementName", $"{name}_External"), ("HostResource", HostResource(adapter.Path))]);
        }

        if (internalPort)
        {
            var hostPath = await HostComputerSystemPathAsync(cancellationToken).ConfigureAwait(false);
            var hostRow = await _wmi.GetAsync(hostPath, cancellationToken).ConfigureAwait(false);
            var port = new List<(string Name, object? Value)>
            {
                ("ElementName", name),
                ("HostResource", HostResource(FullObjectPath(hostRow) ?? "")),
            };

            // The host keeps its address on the network.
            if (adapter is not null)
            {
                port.Add(("Address", adapter.MacAddress));
            }

            ports.Add(port);
        }

        var xmls = new List<string>(ports.Count);
        foreach (var port in ports)
        {
            xmls.Add(await _wmi.ToCimXmlAsync(template, port, cancellationToken).ConfigureAwait(false));
        }

        var system = RowPath(await SwitchSystemAsync(target.Id, cancellationToken).ConfigureAwait(false));
        await AddResourceSettingsAsync(service, system, xmls, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Give the port of the host its virtual LAN.</summary>
    private async Task SaveSwitchVlanAsync(string service, VirtualSwitch target, CancellationToken cancellationToken)
    {
        var rows = await EthernetConnectionsAsync(cancellationToken).ConfigureAwait(false);
        var ports = new SwitchPorts(rows, target.Id);
        if (ports.Host.Count != 1)
        {
            return;
        }

        List<(string Name, object? Value)>? changes = target.VlanId is { } id
            ? [("OperationMode", VlanAccessMode), ("AccessVlanId", id)]
            : null;
        await SavePortFeatureAsync(service, RowPath(ports.Host[0]), Feature.Vlan, changes, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task ModifySwitchAsync(
        VirtualSwitch old, VirtualSwitch wanted, SwitchHost host, CancellationToken cancellationToken)
    {
        var service = await SingletonServiceAsync(SwitchManagementService, cancellationToken).ConfigureAwait(false);
        var name = wanted.Name.Trim();
        if (old.Name != name || old.Notes != wanted.Notes)
        {
            await ModifySwitchSystemAsync(
                service, wanted.Id, [("ElementName", name), ("Notes", NotesValue(wanted.Notes))], cancellationToken)
                .ConfigureAwait(false);
        }

        if (old.Name != name)
        {
            await RenameSwitchPortsAsync(service, old, name, cancellationToken).ConfigureAwait(false);
        }

        if (wanted.LockedConnection is null)
        {
            await ReconnectSwitchAsync(service, old, wanted, host, cancellationToken).ConfigureAwait(false);
        }

        await SaveSwitchExtensionsAsync(service, old, wanted, cancellationToken).ConfigureAwait(false);
    }

    private async Task ModifySwitchSystemAsync(
        string service, string id, IReadOnlyList<(string Name, object? Value)> changes, CancellationToken cancellationToken)
    {
        var system = await SwitchSystemAsync(id, cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(system, changes, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifySystemSettings", [("SystemSettings", xml)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The network adapters of the host on a switch have its name.</summary>
    private async Task RenameSwitchPortsAsync(
        string service, VirtualSwitch old, string name, CancellationToken cancellationToken)
    {
        var rows = await EthernetConnectionsAsync(cancellationToken).ConfigureAwait(false);
        var xmls = new List<string>();
        foreach (var port in new SwitchPorts(rows, old.Id).Host)
        {
            if (port.Text("ElementName") == old.Name)
            {
                xmls.Add(await _wmi.ToCimXmlAsync(port, [("ElementName", name)], cancellationToken).ConfigureAwait(false));
            }
        }

        if (xmls.Count > 0)
        {
            await ModifyResourceSettingsAsync(service, xmls, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task ReconnectSwitchAsync(
        string service, VirtualSwitch old, VirtualSwitch wanted, SwitchHost host, CancellationToken cancellationToken)
    {
        const VirtualSwitchType external = VirtualSwitchType.External;

        if (old.SwitchType == wanted.SwitchType)
        {
            var isExternal = wanted.SwitchType == external;
            if (isExternal && old.Adapter != wanted.Adapter)
            {
                var adapter = NetworkAdapterOf(host, wanted);
                var rows = await EthernetConnectionsAsync(cancellationToken).ConfigureAwait(false);
                if (new SwitchPorts(rows, wanted.Id).External is { } port)
                {
                    var xml = await _wmi.ToCimXmlAsync(port.Row, [("HostResource", HostResource(adapter.Path))], cancellationToken)
                        .ConfigureAwait(false);
                    await ModifyResourceSettingsAsync(service, [xml], cancellationToken).ConfigureAwait(false);
                }
            }

            var isToggled = isExternal && old.IsShared != wanted.IsShared;
            if (isToggled && wanted.IsShared)
            {
                await AddSwitchPortsAsync(service, wanted, host, false, true, cancellationToken).ConfigureAwait(false);
            }
            else if (isToggled)
            {
                await RemoveSwitchPortsAsync(service, wanted.Id, false, cancellationToken).ConfigureAwait(false);
            }

            if (wanted.ReachesHost && (isToggled || old.VlanId != wanted.VlanId))
            {
                await SaveSwitchVlanAsync(service, wanted, cancellationToken).ConfigureAwait(false);
            }

            return;
        }

        if (old.HasSriov && old.SwitchType == external)
        {
            throw HvException.InvalidInput("A switch with single-root I/O virtualization stays external.");
        }

        await RemoveSwitchPortsAsync(service, wanted.Id, true, cancellationToken).ConfigureAwait(false);
        try
        {
            await ConnectSwitchAsync(service, wanted, host, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // What was added of the new connection is in the way of the earlier one.
            try
            {
                await RemoveSwitchPortsAsync(service, wanted.Id, true, cancellationToken).ConfigureAwait(false);
                await ConnectSwitchAsync(service, old, host, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception err) when (err is not OperationCanceledException)
            {
                Log.Warn($"Cannot give {wanted.Name} its earlier connection again", err);
            }

            throw;
        }
    }

    private async Task RemoveSwitchPortsAsync(
        string service, string switchId, bool withExternal, CancellationToken cancellationToken)
    {
        var rows = await EthernetConnectionsAsync(cancellationToken).ConfigureAwait(false);
        var ports = new SwitchPorts(rows, switchId);
        var paths = new List<string>();
        if (withExternal && ports.External is { } external)
        {
            paths.Add(RowPath(external.Row));
        }

        paths.AddRange(ports.Host.Select(RowPath));
        if (paths.Count > 0)
        {
            await RemoveResourceSettingsAsync(service, paths, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task SaveSwitchExtensionsAsync(
        string service, VirtualSwitch old, VirtualSwitch wanted, CancellationToken cancellationToken)
    {
        bool WasEnabled(string id) => old.Extensions.Any(other => other.Id == id && other.IsEnabled);
        IEnumerable<SwitchExtension> Changed(bool isEnabled) =>
            wanted.Extensions
                .Where(extension => extension.Parent.Length == 0 && extension.IsEnabled == isEnabled)
                .Where(extension => WasEnabled(extension.Id) != isEnabled);

        // Only one forwarding extension is enabled at once: disable first.
        var changes = Changed(false).Concat(Changed(true)).Select(e => (e.Path, e.IsEnabled)).ToList();
        for (var done = 0; done < changes.Count; done++)
        {
            try
            {
                await EnableSwitchExtensionAsync(changes[done].Path, changes[done].IsEnabled, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                await UndoExtensionChangesAsync(changes.Take(done), cancellationToken).ConfigureAwait(false);
                throw;
            }
        }

        static List<string> Order(VirtualSwitch s) =>
            [.. s.Extensions.Where(extension => extension.Parent.Length == 0).Select(extension => extension.Path)];
        if (!Order(old).SequenceEqual(Order(wanted)))
        {
            try
            {
                await ModifySwitchSystemAsync(
                    service, wanted.Id, [("ExtensionOrder", Order(wanted).ToArray())], cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                await UndoExtensionChangesAsync(changes, cancellationToken).ConfigureAwait(false);
                throw;
            }
        }
    }

    private Task EnableSwitchExtensionAsync(string path, bool isEnabled, CancellationToken cancellationToken) =>
        RunJobAsync(path, "RequestStateChange", [("RequestedState", isEnabled ? Enabled : Disabled)], cancellationToken);

    private async Task UndoExtensionChangesAsync(
        IEnumerable<(string Path, bool IsEnabled)> changes, CancellationToken cancellationToken)
    {
        foreach (var (path, wasEnabled) in changes.Reverse())
        {
            try
            {
                await EnableSwitchExtensionAsync(path, !wasEnabled, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception err) when (err is not OperationCanceledException)
            {
                Log.Warn("Cannot undo the change of a switch extension", err);
            }
        }
    }

    /// <summary>Delete a virtual switch by its path.</summary>
    public async Task DeleteSwitchAsync(string path, CancellationToken cancellationToken = default)
    {
        var service = await SingletonServiceAsync(SwitchManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "DestroySystem", [("AffectedSystem", path)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The settings of the Hyper-V service.</summary>
    internal async Task<WmiRow> ServiceSettingsAsync(CancellationToken cancellationToken)
    {
        const string className = "Msvm_VirtualSystemManagementServiceSettingData";

        var rows = await QueryAsync($"SELECT * FROM {className}", cancellationToken).ConfigureAwait(false);
        return rows.FirstOrDefault() ?? throw HvException.NotFound("Settings of the host", className);
    }

    internal async Task ModifyServiceSettingsAsync(
        IReadOnlyList<(string Name, object? Value)> changes, CancellationToken cancellationToken)
    {
        var row = await ServiceSettingsAsync(cancellationToken).ConfigureAwait(false);
        var xml = await _wmi.ToCimXmlAsync(row, changes, cancellationToken).ConfigureAwait(false);
        var service = await SingletonServiceAsync(VmManagementService, cancellationToken).ConfigureAwait(false);
        await RunJobAsync(service, "ModifyServiceSettings", [("SettingData", xml)], cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The instances of <paramref name="className"/> that an association connects to an object.</summary>
    internal Task<List<WmiRow>> RelatedAsync(
        string path, string association, string className, CancellationToken cancellationToken) =>
        AssociatorsAsync(path, association, className, cancellationToken);

    private static string[] HostResource(string path) => [path];

    private static PhysicalNetworkAdapter NetworkAdapterOf(SwitchHost host, VirtualSwitch target) =>
        host.Adapters.FirstOrDefault(adapter => adapter.Id == target.Adapter)
            ?? throw HvException.NotFound("Network adapter", target.Adapter);

    /// <summary>The identifiers, in upper case, of the switch and of the extension in the path of an extension.</summary>
    internal static (string Switch, string Id)? ExtensionKey(string path)
    {
        if (PathParts.Parse(path) is not { } parts)
        {
            return null;
        }

        string? Key(string name) =>
            parts.Keys.Where(k => k.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                .Select(k => k.Value.ToUpperInvariant())
                .FirstOrDefault();
        return Key("SystemName") is { } switchId && Key("Name") is { } id ? (switchId, id) : null;
    }

    /// <summary>The extensions of a switch in their order, each followed by its parts.</summary>
    private static List<SwitchExtension> OrderedExtensions(
        WmiRow system, string switchId, IReadOnlyList<(string Switch, SwitchExtension Extension)> all)
    {
        var own = all
            .Where(item => item.Switch.Equals(switchId, StringComparison.OrdinalIgnoreCase))
            .Select(item => item.Extension)
            .ToList();
        var ordered = new List<SwitchExtension>();
        foreach (var path in ArrayStrings(system, "ExtensionOrder"))
        {
            if (ExtensionKey(path) is not { } key)
            {
                continue;
            }

            ordered.AddRange(own.Where(extension => extension.Id == key.Id));
            ordered.AddRange(own.Where(extension => extension.Parent == key.Id));
        }

        return ordered;
    }

    /// <summary>The name of a pool, a switch or another object in its path; its <c>InstanceID</c> without one.</summary>
    internal static string ObjectName(string path)
    {
        if (PathParts.Parse(path) is not { } parts)
        {
            return "";
        }

        foreach (var (name, value) in parts.Keys)
        {
            if (name.Equals("Name", StringComparison.OrdinalIgnoreCase))
            {
                return value;
            }
        }

        return InstanceId(path);
    }

    /// <summary>Whether the first of the <c>OperationalStatus</c> of a row is <paramref name="code"/>.</summary>
    internal static bool FirstStatusIs(WmiRow row, ushort code)
    {
        row.TryGetValue("OperationalStatus", out var value);
        return value is Array { Length: > 0 } states && states.GetValue(0) switch
        {
            ushort state => state == code,
            string text => ushort.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var state)
                && state == code,
            _ => false,
        };
    }

    /// <summary>What a port of a switch is connected to, if not to a virtual machine: an adapter (its id) or the host.</summary>
    private static (bool IsHost, string Adapter)? PortTarget(WmiRow row)
    {
        if (FirstStringInArray(row, "HostResource") is not { } resource || PathParts.Parse(resource) is not { } parts)
        {
            return null;
        }

        switch (parts.Class)
        {
            case "Msvm_ExternalEthernetPort" or "Msvm_WiFiPort":
                foreach (var (name, value) in parts.Keys)
                {
                    if (name.Equals("DeviceID", StringComparison.OrdinalIgnoreCase))
                    {
                        return (false, value);
                    }
                }

                return null;
            case "Msvm_ComputerSystem":
                return (true, "");
            default:
                return null;
        }
    }

    /// <summary>The ports of a switch that are not those of virtual machines.</summary>
    private sealed class SwitchPorts
    {
        public SwitchPorts(IEnumerable<WmiRow> rows, string switchId)
        {
            foreach (var row in rows)
            {
                if (!OwnerId(row.Text("InstanceID")).Equals(switchId, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                switch (PortTarget(row))
                {
                    case (false, var adapter):
                        External = (row, adapter);
                        break;
                    case (true, _):
                        Host.Add(row);
                        break;
                }
            }
        }

        public (WmiRow Row, string Adapter)? External { get; }

        public List<WmiRow> Host { get; } = [];

        public VirtualSwitchType SwitchType =>
            External is not null ? VirtualSwitchType.External
            : Host.Count == 0 ? VirtualSwitchType.Private
            : VirtualSwitchType.Internal;
    }
}
