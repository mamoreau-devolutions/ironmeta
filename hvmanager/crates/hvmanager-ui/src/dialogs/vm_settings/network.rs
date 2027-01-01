//! Network and Fibre Channel adapters.

use hvmanager_core::{
    Edit, FailoverAddress, FibreChannelAdapter, NetworkAdapter, PortMirroring, SettingsPage, VmSettingsHost,
};
use rustolonia::Result;

use super::storage::{pool_list, remove_button};
use super::{VmDraft, VmForm, begin, small};

fn on_adapter<T>(id: &str, change: impl Fn(&mut NetworkAdapter, T) + 'static) -> impl Fn(&mut VmDraft, T) + 'static {
    let id = id.to_owned();
    move |draft, value| {
        if let Some(adapter) = draft.wanted.network_adapter_mut(&id) {
            change(adapter, value);
        }
    }
}

/// The list of virtual switches. `choose` gets the position in the list of the host, or `None` for no switch.
fn switch_list(
    form: &VmForm,
    host: &VmSettingsHost,
    is_current: impl Fn(&hvmanager_core::VirtualSwitchInfo) -> bool,
    is_connected: bool,
    choose: impl Fn(&VmForm, Option<usize>) + 'static,
) -> Result<()> {
    let mut names = vec!["Not connected".to_owned()];
    names.extend(host.switches.iter().map(|switch| switch.name.clone()));
    let mut selected = host.switches.iter().position(is_current).map_or(0, |index| index + 1);
    let is_missing = is_connected && selected == 0;
    if is_missing {
        selected = names.len();
        names.push("Missing virtual switch".to_owned());
    }
    let count = host.switches.len();
    form.select(
        "Virtual switch:",
        &names,
        Some(selected),
        move |form, index| match index {
            0 => choose(form, None),
            index if index <= count => choose(form, Some(index - 1)),
            _ => {}
        },
    )?;
    if is_missing {
        form.warning("The virtual switch of this adapter does not exist any more. Choose another one.")?;
    }
    Ok(())
}

pub(super) fn adapter(form: &VmForm, id: &str) -> Result<()> {
    let (settings, host) = {
        let draft = form.draft();
        (draft.wanted.clone(), draft.host.clone())
    };
    let Some(adapter) = settings.network_adapter(id).cloned() else {
        return Ok(());
    };
    begin(form, &adapter.name, Edit::NetworkConnection)?;
    {
        let id = adapter.id.clone();
        pool_list(
            form,
            &host.pools_of(VmSettingsHost::NETWORK_POOL),
            &adapter.pool,
            move |form, pool| {
                form.change(|draft| {
                    on_adapter(&id, |adapter, pool: String| {
                        // The pool chooses the switch.
                        if !pool.is_empty() {
                            adapter.switch.clear();
                        }
                        adapter.pool = pool;
                    })(draft, pool);
                });
            },
        )?;
    }
    if adapter.pool.is_empty() {
        let ids: Vec<String> = host.switches.iter().map(|switch| switch.id.clone()).collect();
        let target = adapter.id.clone();
        switch_list(
            form,
            &host,
            |switch| switch.id.eq_ignore_ascii_case(&adapter.switch),
            !adapter.switch.is_empty(),
            move |form, index| {
                let switch = index.and_then(|index| ids.get(index)).cloned().unwrap_or_default();
                if let Some(adapter) = form.draft_mut().wanted.network_adapter_mut(&target) {
                    adapter.switch = switch;
                }
            },
        )?;
    }

    form.set_editable(settings.allows(Edit::NetworkFeatures));
    form.heading("VLAN")?;
    form.toggle(
        "Use a virtual LAN identifier",
        adapter.vlan_id.is_some(),
        on_adapter(id, |adapter, value: bool| {
            const FIRST_VLAN: u16 = 2;

            adapter.vlan_id = value.then_some(FIRST_VLAN);
        }),
    )?;
    if let Some(vlan) = adapter.vlan_id {
        form.number(
            "Virtual LAN of the adapter:",
            u64::from(vlan),
            1..=4094,
            on_adapter(id, |adapter, value| {
                adapter.vlan_id = u16::try_from(value).ok();
            }),
        )?;
    }

    if !adapter.is_legacy {
        form.heading("Bandwidth")?;
        form.toggle(
            "Manage the bandwidth",
            adapter.limits_bandwidth,
            on_adapter(id, |adapter, value| {
                const FIRST_LIMIT: u64 = 100;

                adapter.limits_bandwidth = value;
                adapter.min_mbps = 0;
                adapter.max_mbps = if value { FIRST_LIMIT } else { 0 };
            }),
        )?;
        if adapter.limits_bandwidth {
            form.number(
                "Minimum (Mbps):",
                adapter.min_mbps,
                0..=1_000_000,
                on_adapter(id, |adapter, value| adapter.min_mbps = value),
            )?;
            form.number(
                "Maximum (Mbps):",
                adapter.max_mbps,
                0..=1_000_000,
                on_adapter(id, |adapter, value| adapter.max_mbps = value),
            )?;
            form.note("0 sets no minimum or no maximum.")?;
        }
    }

    form.heading("Remove")?;
    form.set_editable(settings.allows(if adapter.is_legacy {
        Edit::Hardware
    } else {
        Edit::NetworkAdapter
    }));
    form.note(if adapter.is_legacy {
        "A legacy adapter is slow: keep it only to start from the network, or for a guest without integration services."
    } else {
        "Removes the adapter from the virtual machine."
    })?;
    remove_button(form, id, SettingsPage::AddHardware)
}

pub(super) fn acceleration(form: &VmForm, id: &str) -> Result<()> {
    begin(form, "Hardware Acceleration", Edit::NetworkFeatures)?;
    let Some(adapter) = form.draft().wanted.network_adapter(id).cloned() else {
        return Ok(());
    };
    form.note("Work that a physical network adapter with these features can take over from the processors.")?;
    form.heading("Virtual machine queue")?;
    form.check(
        "Enable the virtual machine queue (VMQ)",
        adapter.has_vmq,
        on_adapter(id, |adapter, value| adapter.has_vmq = value),
    )?;
    form.heading("IPsec")?;
    form.toggle(
        "Enable IPsec task offloading",
        adapter.ipsec_associations.is_some(),
        on_adapter(id, NetworkAdapter::toggle_ipsec),
    )?;
    if let Some(count) = adapter.ipsec_associations {
        form.number(
            "Most security associations to offload (1 to 4096):",
            u64::from(count),
            1..=4096,
            on_adapter(id, |adapter, value| {
                adapter.ipsec_associations = Some(small(value));
            }),
        )?;
        form.note("Beyond that the guest encrypts in software. Its system must support the offload.")?;
    }
    form.heading("Single-root I/O virtualization")?;
    form.check(
        "Enable SR-IOV",
        adapter.has_sriov,
        on_adapter(id, |adapter, value| adapter.has_sriov = value),
    )?;
    form.note("Gives the guest direct access to the physical adapter. The virtual switch must have been created with SR-IOV, and the guest needs the driver. Without free resources, the traffic goes through the switch.")
}

pub(super) fn advanced(form: &VmForm, id: &str) -> Result<()> {
    let settings = form.draft().wanted.clone();
    let Some(adapter) = settings.network_adapter(id).cloned() else {
        return Ok(());
    };
    begin(form, "Advanced Features", Edit::MacAddress)?;
    form.heading("MAC address")?;
    form.choices(
        &[(false, "Dynamic: the server chooses it"), (true, "Static")],
        &adapter.has_static_mac,
        on_adapter(id, |adapter, value| adapter.has_static_mac = value),
    )?;
    if adapter.has_static_mac {
        form.text(
            "MAC address:",
            &adapter.mac_address,
            on_adapter(id, |adapter, value| adapter.mac_address = value),
        )?;
    } else {
        form.fact("Current address:", &adapter.mac_address)?;
    }
    form.set_editable(settings.allows(Edit::NetworkFeatures));
    form.check(
        "Allow MAC address spoofing",
        adapter.allows_mac_spoofing,
        on_adapter(id, |adapter, value| adapter.allows_mac_spoofing = value),
    )?;
    form.note(
        "The guest can send from other addresses than its own, for nested virtual machines or network load balancing.",
    )?;
    form.heading("Protection")?;
    form.check(
        "DHCP guard: drop what this virtual machine sends as a DHCP server",
        adapter.has_dhcp_guard,
        on_adapter(id, |adapter, value| adapter.has_dhcp_guard = value),
    )?;
    form.check(
        "Router guard: drop the router advertisements and redirections that it sends",
        adapter.has_router_guard,
        on_adapter(id, |adapter, value| adapter.has_router_guard = value),
    )?;
    form.check(
        "Protected network: in a cluster, move the virtual machine when this network is lost",
        adapter.is_protected,
        on_adapter(id, |adapter, value| adapter.is_protected = value),
    )?;
    form.heading("Port mirroring")?;
    let names = PortMirroring::ALL.map(|mode| mode.label().to_owned());
    let current = PortMirroring::ALL.iter().position(|mode| *mode == adapter.mirroring);
    let target = adapter.id.clone();
    form.select("Mirroring mode:", &names, current, move |form, index| {
        if let (Some(adapter), Some(mode)) = (
            form.draft_mut().wanted.network_adapter_mut(&target),
            PortMirroring::ALL.get(index),
        ) {
            adapter.mirroring = *mode;
        }
    })?;
    form.note("The switch copies the packets of the sources to the destinations, where another virtual machine can analyze them.")?;
    if adapter.is_legacy {
        return Ok(());
    }
    form.heading("Guest")?;
    form.check(
        "Let the guest put this adapter in a team",
        adapter.allows_teaming,
        on_adapter(id, |adapter, value| adapter.allows_teaming = value),
    )?;
    form.note("Without it, a team in the guest loses its network when a physical adapter fails.")?;
    form.check(
        "Device naming: tell the name of this adapter to the guest",
        adapter.has_device_naming,
        on_adapter(id, |adapter, value| adapter.has_device_naming = value),
    )?;
    Ok(())
}

fn address_controls(
    form: &VmForm,
    id: &str,
    version: &str,
    subnet: &str,
    address: &FailoverAddress,
    of: fn(&mut NetworkAdapter) -> &mut FailoverAddress,
) -> Result<()> {
    form.toggle(
        &format!("Give this {version} address to the virtual machine"),
        address.is_used,
        on_adapter(id, move |adapter, value| of(adapter).is_used = value),
    )?;
    if !address.is_used {
        return Ok(());
    }
    form.text(
        &format!("{version} address:"),
        &address.address,
        on_adapter(id, move |adapter, value| of(adapter).address = value),
    )?;
    form.text(
        subnet,
        &address.subnet,
        on_adapter(id, move |adapter, value| of(adapter).subnet = value),
    )?;
    form.text(
        "Default gateway:",
        &address.gateway,
        on_adapter(id, move |adapter, value| of(adapter).gateway = value),
    )?;
    form.text(
        "Preferred DNS server:",
        &address.preferred_dns,
        on_adapter(id, move |adapter, value| of(adapter).preferred_dns = value),
    )?;
    form.text(
        "Alternate DNS server:",
        &address.alternate_dns,
        on_adapter(id, move |adapter, value| of(adapter).alternate_dns = value),
    )?;
    Ok(())
}

pub(super) fn failover(form: &VmForm, id: &str) -> Result<()> {
    begin(form, "Failover TCP/IP", Edit::Replication)?;
    let Some(adapter) = form.draft().wanted.network_adapter(id).cloned() else {
        return Ok(());
    };
    form.note("The addresses that the guest gets when this server takes over from the other one, whose network may differ. The integration services of the guest set them.")?;
    form.heading("IPv4")?;
    address_controls(form, id, "IPv4", "Subnet mask:", &adapter.failover_ipv4, |adapter| {
        &mut adapter.failover_ipv4
    })?;
    form.heading("IPv6")?;
    address_controls(
        form,
        id,
        "IPv6",
        "Length of the subnet prefix:",
        &adapter.failover_ipv6,
        |adapter| &mut adapter.failover_ipv6,
    )
}

pub(super) fn test_failover(form: &VmForm, id: &str) -> Result<()> {
    begin(form, "Test Failover", Edit::Replication)?;
    let (adapter, host) = {
        let draft = form.draft();
        (draft.wanted.network_adapter(id).cloned(), draft.host.clone())
    };
    let Some(adapter) = adapter else {
        return Ok(());
    };
    form.note("The switch for the virtual machine that a test failover creates. Choose one that the production network cannot reach.")?;
    let names: Vec<String> = host.switches.iter().map(|switch| switch.name.clone()).collect();
    let target = adapter.id.clone();
    switch_list(
        form,
        &host,
        |switch| switch.name == adapter.test_switch,
        !adapter.test_switch.is_empty(),
        move |form, index| {
            let switch = index.and_then(|index| names.get(index)).cloned().unwrap_or_default();
            if let Some(adapter) = form.draft_mut().wanted.network_adapter_mut(&target) {
                adapter.test_switch = switch;
            }
        },
    )
}

fn on_port<T>(id: &str, change: impl Fn(&mut FibreChannelAdapter, T) + 'static) -> impl Fn(&mut VmDraft, T) + 'static {
    let id = id.to_owned();
    move |draft, value| {
        if let Some(adapter) = draft.wanted.fibre_channel_adapter_mut(&id) {
            change(adapter, value);
        }
    }
}

pub(super) fn fibre_channel(form: &VmForm, id: &str) -> Result<()> {
    let (adapter, host) = {
        let draft = form.draft();
        (draft.wanted.fibre_channel_adapter(id).cloned(), draft.host.clone())
    };
    let Some(adapter) = adapter else {
        return Ok(());
    };
    begin(form, &adapter.name, Edit::FibreChannel)?;
    let mut names = vec!["Not connected".to_owned()];
    names.extend(host.sans.iter().map(|san| san.name.clone()));
    let san = host.sans.iter().position(|san| san.id == adapter.san);
    let ids: Vec<String> = host.sans.iter().map(|san| san.id.clone()).collect();
    let target = adapter.id.clone();
    form.select(
        "Virtual SAN:",
        &names,
        Some(san.map_or(0, |index| index + 1)),
        move |form, index| {
            let san = index.checked_sub(1).and_then(|index| ids.get(index)).cloned();
            form.change(|draft| {
                on_port(&target, |port, san: String| port.san = san)(draft, san.unwrap_or_default());
            });
        },
    )?;
    if san.is_none() && !adapter.san.is_empty() {
        form.warning("The virtual SAN of this adapter does not exist any more.")?;
    }
    if san.is_some_and(|index| host.sans[index].hba_ports.is_empty()) {
        form.warning("This virtual SAN has no host bus adapter: the virtual machine will not start with it.")?;
    }
    form.heading("Port addresses")?;
    form.note("Live migration needs both sets: the server that receives the virtual machine connects with one while the other is still in use.")?;
    type Names = fn(&mut FibreChannelAdapter) -> &mut [String; 2];
    let sets: [(&str, &[String; 2], Names); 2] = [
        ("Set A", &adapter.primary, |port| &mut port.primary),
        ("Set B", &adapter.secondary, |port| &mut port.secondary),
    ];
    for (set, names, of) in sets {
        for (index, kind) in ["node name (WWNN)", "port name (WWPN)"].into_iter().enumerate() {
            form.text(
                &format!("{set}, world wide {kind}:"),
                &names[index],
                on_port(id, move |port, value| of(port)[index] = value),
            )?;
        }
    }
    let target = adapter.id.clone();
    form.buttons(vec![(
        "Create Addresses",
        Box::new(move |form| {
            let target = target.clone();
            form.load(
                "Creating the addresses…",
                |client| Box::pin(async move { client.generate_world_wide_names(1).await }),
                move |form, names| {
                    if let Ok([node, first, second]) = <[String; 3]>::try_from(names) {
                        form.change(|draft| {
                            on_port(&target, |port, (node, first, second): (String, String, String)| {
                                port.primary = [node.clone(), first];
                                port.secondary = [node, second];
                            })(draft, (node, first, second));
                        });
                    }
                },
            );
        }),
    )])?;
    let can_remove = form.is_editable();
    form.set_editable(true);
    let target = adapter.id.clone();
    form.buttons(vec![(
        "Copy Addresses",
        Box::new(move |form| {
            let text = form.draft().wanted.fibre_channel_adapter(&target).map(|port| {
                let [node_a, port_a] = &port.primary;
                let [node_b, port_b] = &port.secondary;
                format!("Set A: WWNN {node_a}, WWPN {port_a}\r\nSet B: WWNN {node_b}, WWPN {port_b}")
            });
            if let Some(text) = text {
                form.copy(text);
            }
        }),
    )])?;
    form.heading("Remove")?;
    form.set_editable(can_remove);
    remove_button(form, id, SettingsPage::AddHardware)
}
