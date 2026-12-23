//! [`NewZone`]: what `ZoneCreate` needs to know, for the zones that a console makes.

use std::net::IpAddr;

use crate::structures::{DnsAddressArray, ZoneCreateInfo, dynamic_update, partition_flags, zone_type};
use crate::text::DnsText;

/// The type of a new zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneKind {
    Primary,
    /// A copy that these servers transfer.
    Secondary(Vec<IpAddr>),
    /// The name servers of a zone, from these servers.
    Stub(Vec<IpAddr>),
}

/// A directory partition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Partition {
    /// All DNS servers of the domain.
    Domain,
    /// All DNS servers of the forest.
    Forest,
    /// All domain controllers of the domain, as Windows 2000 does.
    Legacy,
    /// An application partition, by its DNS name.
    Named(DnsText),
}

/// Where the server keeps a zone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneStorage {
    /// A file in the folder of the server, by its name without a path. `None` is the name of the zone and `.dns`.
    File(Option<DnsText>),
    Directory(Partition),
}

/// A zone to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewZone {
    pub name: DnsText,
    pub kind: ZoneKind,
    pub storage: ZoneStorage,
    /// A value of [`dynamic_update`]. Secure updates need a zone in the directory.
    pub dynamic_update: u32,
    /// The server may delete records that are no longer refreshed.
    pub aging: bool,
    /// Take the zone from a file that is there already, rather than make a new one.
    pub load_existing: bool,
    /// The mailbox in the SOA record. `None` is `hostmaster` in the zone.
    pub administrator: Option<DnsText>,
}

impl NewZone {
    /// A primary zone without dynamic updates or aging.
    pub fn primary(name: impl Into<DnsText>, storage: ZoneStorage) -> Self {
        Self::new(name.into(), ZoneKind::Primary, storage)
    }

    /// A secondary zone. Windows keeps them in files only.
    pub fn secondary(name: impl Into<DnsText>, masters: Vec<IpAddr>, storage: ZoneStorage) -> Self {
        Self::new(name.into(), ZoneKind::Secondary(masters), storage)
    }

    pub fn stub(name: impl Into<DnsText>, masters: Vec<IpAddr>, storage: ZoneStorage) -> Self {
        Self::new(name.into(), ZoneKind::Stub(masters), storage)
    }

    fn new(name: DnsText, kind: ZoneKind, storage: ZoneStorage) -> Self {
        Self {
            name,
            kind,
            storage,
            dynamic_update: dynamic_update::OFF,
            aging: false,
            load_existing: false,
            administrator: None,
        }
    }

    /// The structure for the call.
    pub fn to_create_info(&self) -> ZoneCreateInfo {
        let (kind, masters) = match &self.kind {
            ZoneKind::Primary => (zone_type::PRIMARY, None),
            ZoneKind::Secondary(masters) => (zone_type::SECONDARY, Some(masters)),
            ZoneKind::Stub(masters) => (zone_type::STUB, Some(masters)),
        };
        let mut info = ZoneCreateInfo {
            structure_version: 2,
            zone_name: Some(self.name.clone()),
            zone_type: kind,
            allow_update: self.dynamic_update,
            aging: self.aging.into(),
            load_existing: self.load_existing.into(),
            admin: self.administrator.clone(),
            masters: masters.map(|masters| DnsAddressArray::new(masters)),
            ..ZoneCreateInfo::default()
        };
        match &self.storage {
            ZoneStorage::File(name) => {
                info.data_file = Some(name.clone().unwrap_or_else(|| {
                    let zone = self.name.as_bytes();
                    let zone = zone.strip_suffix(b".").unwrap_or(zone);
                    DnsText::new([zone, b".dns"].concat())
                }));
            }
            ZoneStorage::Directory(partition) => {
                info.is_ds_integrated = 1;
                match partition {
                    Partition::Domain => info.partition_flags = partition_flags::DOMAIN_DEFAULT,
                    Partition::Forest => info.partition_flags = partition_flags::FOREST_DEFAULT,
                    Partition::Legacy => info.partition_flags = partition_flags::LEGACY,
                    Partition::Named(name) => info.partition = Some(name.clone()),
                }
            }
        }
        info
    }
}
