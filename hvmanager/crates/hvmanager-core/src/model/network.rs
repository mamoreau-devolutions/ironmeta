//! Virtual switches and virtual Fibre Channel SANs of a host, and what is refused when they are edited.

use serde::{Deserialize, Serialize};

use super::hex_digits;

/// Identifier of the switch that Windows makes itself, with network address translation.
pub const DEFAULT_SWITCH: &str = "C08CB7B8-9B3C-408E-8E30-5E16A3AEB444";

const MAC_DIGITS: usize = 12;
const WORLD_WIDE_NAME_DIGITS: usize = 16;
const MAX_SAN_NAME: usize = 127;

/// What a virtual switch is connected to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VirtualSwitchType {
    External,
    #[default]
    Internal,
    Private,
}

impl VirtualSwitchType {
    pub const fn label(self) -> &'static str {
        match self {
            Self::External => "External",
            Self::Internal => "Internal",
            Self::Private => "Private",
        }
    }

    pub const ALL: [Self; 3] = [Self::External, Self::Internal, Self::Private];
}

/// A virtual switch, as the lists of switches show it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualSwitchInfo {
    /// `Msvm_VirtualEthernetSwitch.Name`.
    pub id: String,
    pub path: String,
    pub name: String,
    pub switch_type: VirtualSwitchType,
}

/// A network adapter of the host that a virtual switch can use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhysicalNetworkAdapter {
    /// `DeviceID`, which identifies it.
    pub id: String,
    pub path: String,
    pub name: String,
    pub mac_address: String,
    pub is_enabled: bool,
}

/// `ExtensionType` of `Msvm_EthernetSwitchExtension`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SwitchExtensionKind {
    #[default]
    Other,
    Capture,
    Filter,
    Forwarding,
    Monitoring,
    Native,
}

impl SwitchExtensionKind {
    pub const fn from_cim(code: u16) -> Self {
        match code {
            1 => Self::Capture,
            2 => Self::Filter,
            3 => Self::Forwarding,
            4 => Self::Monitoring,
            5 => Self::Native,
            _ => Self::Other,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Other => "Extension",
            Self::Capture => "Capturing",
            Self::Filter => "Filtering",
            Self::Forwarding => "Forwarding",
            Self::Monitoring => "Monitoring",
            Self::Native => "Built-in",
        }
    }

    /// Whether the extensions of this kind can be put in another order.
    pub const fn is_ordered(self) -> bool {
        matches!(self, Self::Capture | Self::Filter)
    }
}

/// An extension of a virtual switch.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchExtension {
    pub id: String,
    pub path: String,
    pub name: String,
    pub description: String,
    pub vendor: String,
    pub version: String,
    pub kind: SwitchExtensionKind,
    pub is_enabled: bool,
    pub is_running: bool,
    /// Identifier of the extension that it is a part of; empty for the others.
    pub parent: String,
}

/// A virtual switch, as the host has it or as it is wanted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualSwitch {
    /// Identifier of the switch. That of a switch to create is only known by the editor.
    pub id: String,
    /// Empty for a switch to create.
    pub path: String,
    pub name: String,
    pub notes: String,
    pub switch_type: VirtualSwitchType,
    /// [`PhysicalNetworkAdapter::id`] of an external switch; empty for the others.
    pub adapter: String,
    /// Whether the host uses the adapter of an external switch too.
    pub is_shared: bool,
    /// Virtual LAN of the host on this switch.
    pub vlan_id: Option<u16>,
    pub has_sriov: bool,
    /// Ports of the host. More than one is made by other tools only.
    pub host_ports: usize,
    pub has_teaming: bool,
    /// In the order that the traffic goes through them, each one before its parts.
    pub extensions: Vec<SwitchExtension>,
}

impl VirtualSwitch {
    pub const fn is_new(&self) -> bool {
        self.path.is_empty()
    }

    pub fn is_default_switch(&self) -> bool {
        self.id.eq_ignore_ascii_case(DEFAULT_SWITCH)
    }

    /// Whether the host is on the network of this switch.
    pub const fn reaches_host(&self) -> bool {
        match self.switch_type {
            VirtualSwitchType::External => self.is_shared,
            VirtualSwitchType::Internal => true,
            VirtualSwitchType::Private => false,
        }
    }

    /// Why this editor cannot change what the switch is connected to.
    pub fn locked_connection(&self) -> Option<&'static str> {
        if self.is_default_switch() {
            Some(
                "Windows manages this switch, which shares the network of the host with the virtual machines by address translation. It cannot be changed.",
            )
        } else if self.has_teaming {
            Some("The switch uses a team of network adapters. Only PowerShell can change its connection.")
        } else if self.host_ports > 1 {
            Some("The host has several adapters on this switch. Only PowerShell can change its connection.")
        } else {
            None
        }
    }

    /// Move an extension before or after the next one of its kind, with its parts.
    pub fn move_extension(&mut self, id: &str, is_earlier: bool) {
        // Each extension with its parts.
        let mut groups: Vec<Vec<SwitchExtension>> = Vec::new();
        for extension in self.extensions.drain(..) {
            match groups.last_mut() {
                Some(group) if !extension.parent.is_empty() => group.push(extension),
                _ => groups.push(vec![extension]),
            }
        }
        let index = groups.iter().position(|group| group[0].id == id);
        let other = index.and_then(|index| {
            if is_earlier {
                index.checked_sub(1)
            } else {
                Some(index + 1)
            }
        });
        if let (Some(index), Some(other)) = (index, other)
            && groups
                .get(other)
                .is_some_and(|group| group[0].kind == groups[index][0].kind)
            && groups[index][0].kind.is_ordered()
        {
            groups.swap(index, other);
        }
        self.extensions = groups.into_iter().flatten().collect();
    }

    pub fn can_move_extension(&self, id: &str, is_earlier: bool) -> bool {
        let mut moved = self.clone();
        moved.move_extension(id, is_earlier);
        moved.extensions != self.extensions
    }

    /// The forwarding extension that keeps another one from being enabled: a switch has one at most.
    pub fn blocking_extension(&self, id: &str) -> Option<&SwitchExtension> {
        let wanted = self.extensions.iter().find(|extension| extension.id == id)?;
        if wanted.kind != SwitchExtensionKind::Forwarding {
            return None;
        }
        self.extensions.iter().find(|other| {
            other.kind == SwitchExtensionKind::Forwarding
                && other.is_enabled
                && other.parent.is_empty()
                && other.id != id
                && other.id != wanted.parent
        })
    }

    fn problem(&self) -> Option<&'static str> {
        if self.name.trim().is_empty() {
            Some("Enter the name of the virtual switch.")
        } else if self.switch_type == VirtualSwitchType::External && self.adapter.is_empty() {
            Some("Choose the network adapter of the external switch.")
        } else if self.vlan_id.is_some_and(|vlan| !(1..=4094).contains(&vlan)) {
            Some("The identifier of a virtual LAN is between 1 and 4094.")
        } else {
            None
        }
    }
}

/// What a change of the virtual switches can do to the network of the host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetworkDisruption {
    /// The connections through an adapter can break for a moment.
    Interrupts,
    /// The host stops using an adapter.
    Disconnects,
}

/// The virtual switches of a host and the addresses that it gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchSettings {
    pub switches: Vec<VirtualSwitch>,
    pub min_mac_address: String,
    pub max_mac_address: String,
}

/// What the switches of a host can use.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwitchHost {
    pub name: String,
    pub adapters: Vec<PhysicalNetworkAdapter>,
    /// Windows clients have no single-root I/O virtualization.
    pub supports_sriov: bool,
}

/// What [`SwitchSettings::problem`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchProblem {
    /// The identifier of a switch, and what is wrong with it.
    Switch(String, String),
    MacAddresses(String),
}

impl SwitchSettings {
    pub fn switch(&self, id: &str) -> Option<&VirtualSwitch> {
        self.switches.iter().find(|switch| switch.id == id)
    }

    pub fn switch_mut(&mut self, id: &str) -> Option<&mut VirtualSwitch> {
        self.switches.iter_mut().find(|switch| switch.id == id)
    }

    /// What Hyper-V would refuse.
    pub fn problem(&self) -> Option<SwitchProblem> {
        for (index, switch) in self.switches.iter().enumerate() {
            if let Some(text) = switch.problem() {
                return Some(SwitchProblem::Switch(switch.id.clone(), text.to_owned()));
            }
            let other = self.switches[..index]
                .iter()
                .find(|other| !other.adapter.is_empty() && other.adapter == switch.adapter);
            if let Some(other) = other {
                let text = format!("The network adapter is used by {} already.", other.name);
                return Some(SwitchProblem::Switch(switch.id.clone(), text));
            }
        }
        range_problem(&self.min_mac_address, &self.max_mac_address, MAC_DIGITS)
            .map(|text| SwitchProblem::MacAddresses(format!("{text} A MAC address has 12 hexadecimal digits.")))
    }

    /// What saving `wanted` over these settings does to the network of the host.
    pub fn disruption(&self, wanted: &Self) -> Option<NetworkDisruption> {
        const EXTERNAL: VirtualSwitchType = VirtualSwitchType::External;

        let removed = self
            .switches
            .iter()
            .filter(|old| old.switch_type == EXTERNAL && wanted.switch(&old.id).is_none())
            .map(|_| NetworkDisruption::Interrupts);
        let changed = wanted.switches.iter().filter_map(|new| {
            let old = self.switch(&new.id).filter(|old| old.switch_type == EXTERNAL);
            if new.switch_type != EXTERNAL {
                return old.map(|_| NetworkDisruption::Interrupts);
            }
            if let Some(old) = old
                && old.adapter == new.adapter
                && old.is_shared == new.is_shared
            {
                let traffic = |switch: &VirtualSwitch| -> Vec<(String, bool)> {
                    let extensions = switch.extensions.iter();
                    extensions
                        .map(|extension| (extension.id.clone(), extension.is_enabled))
                        .collect()
                };
                let is_changed = traffic(old) != traffic(new) || old.vlan_id != new.vlan_id;
                return is_changed.then_some(NetworkDisruption::Interrupts);
            }
            Some(if new.is_shared {
                NetworkDisruption::Interrupts
            } else {
                NetworkDisruption::Disconnects
            })
        });
        removed.chain(changed).max()
    }
}

/// A port of a Fibre Channel adapter of the host.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FibreChannelHostPort {
    /// Identifier of the virtual switch that Hyper-V makes for the port. The SANs are made of these.
    pub switch: String,
    pub switch_path: String,
    pub node_name: String,
    pub port_name: String,
    pub is_present: bool,
    pub is_supported: bool,
}

/// A virtual Fibre Channel SAN: a pool of ports.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VirtualSan {
    /// The name of the SAN on the host, which identifies it. That of a SAN to create is only known by the editor.
    pub id: String,
    /// Empty for a SAN to create.
    pub path: String,
    pub name: String,
    pub notes: String,
    /// [`FibreChannelHostPort::switch`] of its ports.
    pub ports: Vec<String>,
}

/// The virtual Fibre Channel SANs of a host and the World Wide Names that it gives.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SanSettings {
    pub sans: Vec<VirtualSan>,
    pub node_name: String,
    pub min_port_name: String,
    pub max_port_name: String,
}

/// What [`SanSettings::problem`] is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanProblem {
    /// The identifier of a SAN, and what is wrong with it.
    San(String, String),
    WorldWideNames(String),
}

impl SanSettings {
    pub fn san(&self, id: &str) -> Option<&VirtualSan> {
        self.sans.iter().find(|san| san.id == id)
    }

    pub fn san_mut(&mut self, id: &str) -> Option<&mut VirtualSan> {
        self.sans.iter_mut().find(|san| san.id == id)
    }

    /// Give a port to a SAN, or take it away.
    pub fn assign_port(&mut self, san: &str, port: &str, is_assigned: bool) {
        let Some(san) = self.san_mut(san) else { return };
        san.ports.retain(|other| other != port);
        if is_assigned {
            san.ports.push(port.to_owned());
        }
    }

    /// The SAN that has a port.
    pub fn owner(&self, port: &str) -> Option<&VirtualSan> {
        self.sans.iter().find(|san| san.ports.iter().any(|other| other == port))
    }

    /// What Hyper-V would refuse.
    pub fn problem(&self) -> Option<SanProblem> {
        for (index, san) in self.sans.iter().enumerate() {
            let name = san.name.trim();
            let is_taken = self.sans[..index]
                .iter()
                .any(|other| other.name.trim().eq_ignore_ascii_case(name));
            let problem = if name.is_empty() {
                "Enter the name of the virtual SAN."
            } else if name.chars().count() > MAX_SAN_NAME {
                "The name of a virtual SAN has 127 characters at most."
            } else if is_taken {
                "Another virtual SAN has this name."
            } else {
                continue;
            };
            return Some(SanProblem::San(san.id.clone(), problem.to_owned()));
        }
        let text = range_problem(&self.min_port_name, &self.max_port_name, WORLD_WIDE_NAME_DIGITS).or_else(|| {
            (!is_address(&self.node_name, WORLD_WIDE_NAME_DIGITS)).then_some("Correct the World Wide Node Name.")
        })?;
        Some(SanProblem::WorldWideNames(format!(
            "{text} A World Wide Name has 16 hexadecimal digits."
        )))
    }
}

fn is_address(address: &str, length: usize) -> bool {
    hex_digits(address).len() == length
}

fn range_problem(first: &str, last: &str, length: usize) -> Option<&'static str> {
    if !is_address(first, length) {
        Some("Correct the first address of the range.")
    } else if !is_address(last, length) {
        Some("Correct the last address of the range.")
    } else if hex_digits(first) > hex_digits(last) {
        Some("The first address of the range is after the last one.")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn switch(id: &str, switch_type: VirtualSwitchType, adapter: &str) -> VirtualSwitch {
        VirtualSwitch {
            id: id.to_owned(),
            path: "path".to_owned(),
            name: id.to_owned(),
            switch_type,
            adapter: adapter.to_owned(),
            is_shared: true,
            ..Default::default()
        }
    }

    fn settings(switches: Vec<VirtualSwitch>) -> SwitchSettings {
        SwitchSettings {
            switches,
            min_mac_address: "00-15-5D-00-00-00".to_owned(),
            max_mac_address: "00-15-5D-00-00-FF".to_owned(),
        }
    }

    fn extension(id: &str, kind: SwitchExtensionKind, parent: &str) -> SwitchExtension {
        SwitchExtension {
            id: id.to_owned(),
            kind,
            parent: parent.to_owned(),
            ..Default::default()
        }
    }

    #[test]
    fn switches_need_a_name_and_their_own_adapter() {
        let mut wanted = settings(vec![
            switch("a", VirtualSwitchType::External, "nic"),
            switch("b", VirtualSwitchType::External, "nic"),
        ]);
        assert!(matches!(wanted.problem(), Some(SwitchProblem::Switch(id, _)) if id == "b"));
        wanted.switches[1].adapter = String::new();
        assert!(matches!(wanted.problem(), Some(SwitchProblem::Switch(id, _)) if id == "b"));
        wanted.switches[1].switch_type = VirtualSwitchType::Private;
        assert_eq!(wanted.problem(), None);
        wanted.switches[0].name = " ".to_owned();
        assert!(matches!(wanted.problem(), Some(SwitchProblem::Switch(id, _)) if id == "a"));
    }

    #[test]
    fn address_ranges_are_checked() {
        let mut wanted = settings(Vec::new());
        assert_eq!(wanted.problem(), None);
        wanted.max_mac_address = "00155CFFFFFF".to_owned();
        assert!(matches!(wanted.problem(), Some(SwitchProblem::MacAddresses(_))));
        wanted.max_mac_address = "00-15-5D-00-FF".to_owned();
        assert!(matches!(wanted.problem(), Some(SwitchProblem::MacAddresses(_))));
    }

    #[test]
    fn only_external_switches_disturb_the_network() {
        let old = settings(vec![
            switch("a", VirtualSwitchType::External, "nic"),
            switch("b", VirtualSwitchType::Internal, ""),
        ]);
        assert_eq!(old.disruption(&old), None);
        let mut new = old.clone();
        new.switches.remove(1);
        new.switches[0].notes = "changed".to_owned();
        assert_eq!(old.disruption(&new), None);
        new.switches[0].is_shared = false;
        assert_eq!(old.disruption(&new), Some(NetworkDisruption::Disconnects));
        new.switches[0].switch_type = VirtualSwitchType::Private;
        assert_eq!(old.disruption(&new), Some(NetworkDisruption::Interrupts));
        assert_eq!(
            settings(Vec::new()).disruption(&old),
            Some(NetworkDisruption::Interrupts)
        );
    }

    #[test]
    fn extensions_move_with_their_parts_within_their_kind() {
        let mut switch = VirtualSwitch {
            extensions: vec![
                extension("capture", SwitchExtensionKind::Capture, ""),
                extension("f1", SwitchExtensionKind::Filter, ""),
                extension("f1-part", SwitchExtensionKind::Filter, "f1"),
                extension("f2", SwitchExtensionKind::Filter, ""),
                extension("forward", SwitchExtensionKind::Forwarding, ""),
            ],
            ..Default::default()
        };
        assert!(!switch.can_move_extension("f1", true));
        assert!(!switch.can_move_extension("f2", false));
        assert!(!switch.can_move_extension("forward", true));
        switch.move_extension("f2", true);
        let ids: Vec<&str> = switch
            .extensions
            .iter()
            .map(|extension| extension.id.as_str())
            .collect();
        assert_eq!(ids, ["capture", "f2", "f1", "f1-part", "forward"]);
    }

    #[test]
    fn a_switch_has_one_forwarding_extension() {
        let mut switch = VirtualSwitch {
            extensions: vec![
                extension("one", SwitchExtensionKind::Forwarding, ""),
                extension("two", SwitchExtensionKind::Forwarding, ""),
            ],
            ..Default::default()
        };
        assert_eq!(switch.blocking_extension("two"), None);
        switch.extensions[0].is_enabled = true;
        let blocking = switch.blocking_extension("two").map(|other| other.id.as_str());
        assert_eq!(blocking, Some("one"));
        assert_eq!(switch.blocking_extension("one"), None);
    }

    #[test]
    fn san_names_are_unique() {
        let san = |id: &str, name: &str| VirtualSan {
            id: id.to_owned(),
            name: name.to_owned(),
            ..Default::default()
        };
        let mut wanted = SanSettings {
            sans: vec![san("1", "Production"), san("2", "production")],
            node_name: "C003FF0000FFFF00".to_owned(),
            min_port_name: "C003FF1234560000".to_owned(),
            max_port_name: "C003FF123456FFFF".to_owned(),
        };
        assert!(matches!(wanted.problem(), Some(SanProblem::San(id, _)) if id == "2"));
        wanted.sans[1].name = "Test".to_owned();
        assert_eq!(wanted.problem(), None);
        wanted.node_name.pop();
        assert!(matches!(wanted.problem(), Some(SanProblem::WorldWideNames(_))));
        wanted.assign_port("2", "port", true);
        assert_eq!(wanted.owner("port").map(|san| san.id.as_str()), Some("2"));
        wanted.assign_port("2", "port", false);
        assert_eq!(wanted.owner("port"), None);
    }
}
