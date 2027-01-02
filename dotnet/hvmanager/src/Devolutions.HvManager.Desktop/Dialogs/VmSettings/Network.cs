using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.Dialogs;

/// <summary>Network and Fibre Channel adapters: <c>vm_settings/network.rs</c>.</summary>
internal static class VmSettingsNetwork
{
    private static Action<VmDraft, T> OnAdapter<T>(string id, Action<NetworkAdapter, T> change) => (draft, value) =>
    {
        if (draft.Wanted.NetworkAdapter(id) is { } adapter)
        {
            change(adapter, value);
        }
    };

    /// <summary>The list of virtual switches. <paramref name="choose"/> gets the position in the list of the host, or null for no switch.</summary>
    private static void SwitchList(
        Form<VmDraft> form, VmSettingsHost host, Predicate<VirtualSwitchInfo> isCurrent, bool isConnected, Action<Form<VmDraft>, int?> choose)
    {
        List<string> names = ["Not connected", .. host.Switches.Select(@switch => @switch.Name)];
        var selected = host.Switches.FindIndex(isCurrent) + 1;
        var isMissing = isConnected && selected == 0;
        if (isMissing)
        {
            selected = names.Count;
            names.Add("Missing virtual switch");
        }

        var count = host.Switches.Count;
        form.Select("Virtual switch:", names, selected, (form, index) =>
        {
            if (index == 0)
            {
                choose(form, null);
            }
            else if (index <= count)
            {
                choose(form, index - 1);
            }
        });
        if (isMissing)
        {
            form.Warning("The virtual switch of this adapter does not exist any more. Choose another one.");
        }
    }

    public static void Adapter(Form<VmDraft> form, string id)
    {
        var (settings, host) = (form.Draft.Wanted, form.Draft.Host);
        if (settings.NetworkAdapter(id) is not { } adapter)
        {
            return;
        }

        VmSettingsDialog.Begin(form, adapter.Name, Edit.NetworkConnection);
        VmSettingsStorage.PoolList(form, host.PoolsOf(VmSettingsHost.NetworkPool), adapter.Pool, (form, pool) =>
            form.Change(OnAdapter<string>(id, (adapter, pool) =>
            {
                // The pool chooses the switch.
                if (pool.Length != 0)
                {
                    adapter.Switch = "";
                }

                adapter.Pool = pool;
            }).Bind(pool)));
        if (adapter.Pool.Length == 0)
        {
            var ids = host.Switches.Select(@switch => @switch.Id).ToList();
            var current = adapter.Switch;
            SwitchList(
                form,
                host,
                @switch => string.Equals(@switch.Id, current, StringComparison.OrdinalIgnoreCase),
                current.Length != 0,
                (form, index) =>
                {
                    if (form.Draft.Wanted.NetworkAdapter(id) is { } adapter)
                    {
                        adapter.Switch = index is { } at && at < ids.Count ? ids[at] : "";
                    }
                });
        }

        form.SetEditable(settings.Allows(Edit.NetworkFeatures));
        form.Heading("VLAN");
        form.Toggle("Use a virtual LAN identifier", adapter.VlanId is not null, OnAdapter<bool>(id, (adapter, value) =>
        {
            const ushort FirstVlan = 2;
            adapter.VlanId = value ? FirstVlan : null;
        }));
        if (adapter.VlanId is { } vlan)
        {
            form.Number("Virtual LAN of the adapter:", vlan, 1, 4094, OnAdapter<ulong>(id, (adapter, value) =>
                adapter.VlanId = value <= ushort.MaxValue ? (ushort)value : null));
        }

        if (!adapter.IsLegacy)
        {
            form.Heading("Bandwidth");
            form.Toggle("Manage the bandwidth", adapter.LimitsBandwidth, OnAdapter<bool>(id, (adapter, value) =>
            {
                const ulong FirstLimit = 100;
                adapter.LimitsBandwidth = value;
                adapter.MinMbps = 0;
                adapter.MaxMbps = value ? FirstLimit : 0;
            }));
            if (adapter.LimitsBandwidth)
            {
                form.Number("Minimum (Mbps):", adapter.MinMbps, 0, 1_000_000, OnAdapter<ulong>(id, (adapter, value) => adapter.MinMbps = value));
                form.Number("Maximum (Mbps):", adapter.MaxMbps, 0, 1_000_000, OnAdapter<ulong>(id, (adapter, value) => adapter.MaxMbps = value));
                form.Note("0 sets no minimum or no maximum.");
            }
        }

        form.Heading("Remove");
        form.SetEditable(settings.Allows(adapter.IsLegacy ? Edit.Hardware : Edit.NetworkAdapter));
        form.Note(adapter.IsLegacy
            ? "A legacy adapter is slow: keep it only to start from the network, or for a guest without integration services."
            : "Removes the adapter from the virtual machine.");
        VmSettingsStorage.RemoveButton(form, id, SettingsPage.AddHardware);
    }

    public static void Acceleration(Form<VmDraft> form, string id)
    {
        VmSettingsDialog.Begin(form, "Hardware Acceleration", Edit.NetworkFeatures);
        if (form.Draft.Wanted.NetworkAdapter(id) is not { } adapter)
        {
            return;
        }

        form.Note("Work that a physical network adapter with these features can take over from the processors.");
        form.Heading("Virtual machine queue");
        form.Check("Enable the virtual machine queue (VMQ)", adapter.HasVmq, OnAdapter<bool>(id, (adapter, value) => adapter.HasVmq = value));
        form.Heading("IPsec");
        form.Toggle("Enable IPsec task offloading", adapter.IpsecAssociations is not null, OnAdapter<bool>(id, (adapter, value) => adapter.ToggleIpsec(value)));
        if (adapter.IpsecAssociations is { } count)
        {
            form.Number("Most security associations to offload (1 to 4096):", count, 1, 4096, OnAdapter<ulong>(id, (adapter, value) =>
                adapter.IpsecAssociations = VmSettingsDialog.Small(value)));
            form.Note("Beyond that the guest encrypts in software. Its system must support the offload.");
        }

        form.Heading("Single-root I/O virtualization");
        form.Check("Enable SR-IOV", adapter.HasSriov, OnAdapter<bool>(id, (adapter, value) => adapter.HasSriov = value));
        form.Note("Gives the guest direct access to the physical adapter. The virtual switch must have been created with SR-IOV, and the guest needs the driver. Without free resources, the traffic goes through the switch.");
    }

    public static void Advanced(Form<VmDraft> form, string id)
    {
        var settings = form.Draft.Wanted;
        if (settings.NetworkAdapter(id) is not { } adapter)
        {
            return;
        }

        VmSettingsDialog.Begin(form, "Advanced Features", Edit.MacAddress);
        form.Heading("MAC address");
        form.Choices<bool>(
            [(false, "Dynamic: the server chooses it"), (true, "Static")],
            adapter.HasStaticMac,
            OnAdapter<bool>(id, (adapter, value) => adapter.HasStaticMac = value));
        if (adapter.HasStaticMac)
        {
            form.Text("MAC address:", adapter.MacAddress, OnAdapter<string>(id, (adapter, value) => adapter.MacAddress = value));
        }
        else
        {
            form.Fact("Current address:", adapter.MacAddress);
        }

        form.SetEditable(settings.Allows(Edit.NetworkFeatures));
        form.Check("Allow MAC address spoofing", adapter.AllowsMacSpoofing, OnAdapter<bool>(id, (adapter, value) => adapter.AllowsMacSpoofing = value));
        form.Note("The guest can send from other addresses than its own, for nested virtual machines or network load balancing.");
        form.Heading("Protection");
        form.Check(
            "DHCP guard: drop what this virtual machine sends as a DHCP server",
            adapter.HasDhcpGuard,
            OnAdapter<bool>(id, (adapter, value) => adapter.HasDhcpGuard = value));
        form.Check(
            "Router guard: drop the router advertisements and redirections that it sends",
            adapter.HasRouterGuard,
            OnAdapter<bool>(id, (adapter, value) => adapter.HasRouterGuard = value));
        form.Check(
            "Protected network: in a cluster, move the virtual machine when this network is lost",
            adapter.IsProtected,
            OnAdapter<bool>(id, (adapter, value) => adapter.IsProtected = value));
        form.Heading("Port mirroring");
        var modes = PortMirrorings.All;
        var current = modes.ToList().IndexOf(adapter.Mirroring);
        form.Select("Mirroring mode:", modes.Select(mode => mode.Label()).ToList(), current < 0 ? null : current, (form, index) =>
        {
            if (form.Draft.Wanted.NetworkAdapter(id) is { } adapter && index < modes.Count)
            {
                adapter.Mirroring = modes[index];
            }
        });
        form.Note("The switch copies the packets of the sources to the destinations, where another virtual machine can analyze them.");
        if (adapter.IsLegacy)
        {
            return;
        }

        form.Heading("Guest");
        form.Check("Let the guest put this adapter in a team", adapter.AllowsTeaming, OnAdapter<bool>(id, (adapter, value) => adapter.AllowsTeaming = value));
        form.Note("Without it, a team in the guest loses its network when a physical adapter fails.");
        form.Check(
            "Device naming: tell the name of this adapter to the guest",
            adapter.HasDeviceNaming,
            OnAdapter<bool>(id, (adapter, value) => adapter.HasDeviceNaming = value));
    }

    private static void AddressControls(
        Form<VmDraft> form, string id, string version, string subnet, FailoverAddress address, Func<NetworkAdapter, FailoverAddress> of)
    {
        Action<VmDraft, T> On<T>(Action<FailoverAddress, T> change) => OnAdapter<T>(id, (adapter, value) => change(of(adapter), value));

        form.Toggle($"Give this {version} address to the virtual machine", address.IsUsed, On<bool>((address, value) => address.IsUsed = value));
        if (!address.IsUsed)
        {
            return;
        }

        form.Text($"{version} address:", address.Address, On<string>((address, value) => address.Address = value));
        form.Text(subnet, address.Subnet, On<string>((address, value) => address.Subnet = value));
        form.Text("Default gateway:", address.Gateway, On<string>((address, value) => address.Gateway = value));
        form.Text("Preferred DNS server:", address.PreferredDns, On<string>((address, value) => address.PreferredDns = value));
        form.Text("Alternate DNS server:", address.AlternateDns, On<string>((address, value) => address.AlternateDns = value));
    }

    public static void Failover(Form<VmDraft> form, string id)
    {
        VmSettingsDialog.Begin(form, "Failover TCP/IP", Edit.Replication);
        if (form.Draft.Wanted.NetworkAdapter(id) is not { } adapter)
        {
            return;
        }

        form.Note("The addresses that the guest gets when this server takes over from the other one, whose network may differ. The integration services of the guest set them.");
        form.Heading("IPv4");
        AddressControls(form, id, "IPv4", "Subnet mask:", adapter.FailoverIpv4, adapter => adapter.FailoverIpv4);
        form.Heading("IPv6");
        AddressControls(form, id, "IPv6", "Length of the subnet prefix:", adapter.FailoverIpv6, adapter => adapter.FailoverIpv6);
    }

    public static void TestFailover(Form<VmDraft> form, string id)
    {
        VmSettingsDialog.Begin(form, "Test Failover", Edit.Replication);
        var host = form.Draft.Host;
        if (form.Draft.Wanted.NetworkAdapter(id) is not { } adapter)
        {
            return;
        }

        form.Note("The switch for the virtual machine that a test failover creates. Choose one that the production network cannot reach.");
        var names = host.Switches.Select(@switch => @switch.Name).ToList();
        var current = adapter.TestSwitch;
        SwitchList(form, host, @switch => @switch.Name == current, current.Length != 0, (form, index) =>
        {
            if (form.Draft.Wanted.NetworkAdapter(id) is { } adapter)
            {
                adapter.TestSwitch = index is { } at && at < names.Count ? names[at] : "";
            }
        });
    }

    private static Action<VmDraft, T> OnPort<T>(string id, Action<FibreChannelAdapter, T> change) => (draft, value) =>
    {
        if (draft.Wanted.FibreChannelAdapter(id) is { } adapter)
        {
            change(adapter, value);
        }
    };

    public static void FibreChannel(Form<VmDraft> form, string id)
    {
        var host = form.Draft.Host;
        if (form.Draft.Wanted.FibreChannelAdapter(id) is not { } adapter)
        {
            return;
        }

        VmSettingsDialog.Begin(form, adapter.Name, Edit.FibreChannel);
        List<string> names = ["Not connected", .. host.Sans.Select(san => san.Name)];
        var san = host.Sans.FindIndex(san => san.Id == adapter.San);
        var ids = host.Sans.Select(san => san.Id).ToList();
        form.Select("Virtual SAN:", names, san + 1, (form, index) =>
        {
            var chosen = index >= 1 && index - 1 < ids.Count ? ids[index - 1] : "";
            form.Change(OnPort<string>(id, (port, value) => port.San = value).Bind(chosen));
        });
        if (san < 0 && adapter.San.Length != 0)
        {
            form.Warning("The virtual SAN of this adapter does not exist any more.");
        }

        if (san >= 0 && host.Sans[san].Ports.Count == 0)
        {
            form.Warning("This virtual SAN has no host bus adapter: the virtual machine will not start with it.");
        }

        form.Heading("Port addresses");
        form.Note("Live migration needs both sets: the server that receives the virtual machine connects with one while the other is still in use.");
        (string Set, string[] Names, Func<FibreChannelAdapter, string[]> Of)[] sets =
        [
            ("Set A", adapter.Primary, port => port.Primary),
            ("Set B", adapter.Secondary, port => port.Secondary),
        ];
        string[] kinds = ["node name (WWNN)", "port name (WWPN)"];
        foreach (var (set, values, of) in sets)
        {
            for (var index = 0; index < kinds.Length; index++)
            {
                var at = index;
                form.Text($"{set}, world wide {kinds[index]}:", values[index], OnPort<string>(id, (port, value) => of(port)[at] = value));
            }
        }

        form.Buttons(
        [
            new("Create Addresses", form => form.Load(
                "Creating the addresses\u2026",
                client => client.GenerateWorldWideNamesAsync(1),
                (form, names) =>
                {
                    if (names is [var node, var first, var second])
                    {
                        form.Change(OnPort<int>(id, (port, _) =>
                        {
                            port.Primary = [node, first];
                            port.Secondary = [node, second];
                        }).Bind(0));
                    }
                })),
        ]);
        var canRemove = form.IsEditable;
        form.SetEditable(true);
        form.Buttons(
        [
            new("Copy Addresses", form =>
            {
                if (form.Draft.Wanted.FibreChannelAdapter(id) is { } port)
                {
                    form.Copy($"Set A: WWNN {port.Primary[0]}, WWPN {port.Primary[1]}\r\nSet B: WWNN {port.Secondary[0]}, WWPN {port.Secondary[1]}");
                }
            }),
        ]);
        form.Heading("Remove");
        form.SetEditable(canRemove);
        VmSettingsStorage.RemoveButton(form, id, SettingsPage.AddHardware);
    }
}
