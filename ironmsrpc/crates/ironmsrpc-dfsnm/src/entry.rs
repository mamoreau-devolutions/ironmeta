//! Roots, folders and their targets, from the structures of any level.

use core::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::WideString;

use crate::structures::{
    Info1, Info2, Info3, Info4, Info5, Info6, Info8, Info9, Info300, StorageInfo, StorageInfo1, TargetPriorityInfo,
    target_state, volume,
};

/// How much to read of each root or folder: the level of the call. More takes a server that has the level, and the
/// server more time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Detail {
    /// Level 1: the path.
    Path,
    /// Level 2: also the comment, the state and the number of targets.
    Summary,
    /// Level 3: also the targets, without their priority.
    Targets,
    /// Level 4: also the time to live and the GUID.
    Identity,
    /// Level 5: all but the targets and the security descriptor.
    Settings,
    /// Level 6: all but the security descriptor.
    #[default]
    Full,
    /// Level 8: all but the targets. Not for a domain-based namespace in Windows 2000 mode.
    SettingsWithSecurity,
    /// Level 9: all. Not for a domain-based namespace in Windows 2000 mode.
    FullWithSecurity,
}

impl Detail {
    /// The number of the level.
    pub const fn level(self) -> u32 {
        match self {
            Self::Path => 1,
            Self::Summary => 2,
            Self::Targets => 3,
            Self::Identity => 4,
            Self::Settings => 5,
            Self::Full => 6,
            Self::SettingsWithSecurity => 8,
            Self::FullWithSecurity => 9,
        }
    }
}

/// The state of a root or a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeState {
    /// The state from the start: clients get its targets.
    Ok,
    /// Clients get none of its targets.
    Offline,
    Online,
    /// A value that the specification does not have.
    Other(u32),
}

impl VolumeState {
    fn read(state: u32) -> Self {
        match state & volume::STATES {
            1 => Self::Ok,
            3 => Self::Offline,
            4 => Self::Online,
            other => Self::Other(other),
        }
    }

    pub(crate) fn write(self) -> u32 {
        match self {
            Self::Ok => 1,
            Self::Offline => 3,
            Self::Online => 4,
            Self::Other(other) => other,
        }
    }
}

/// Where the configuration of a namespace is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamespaceKind {
    /// On its server.
    Standalone,
    /// In the directory.
    DomainBased,
}

impl NamespaceKind {
    fn of(flags: u32) -> Option<Self> {
        match flags & volume::FLAVORS {
            volume::STANDALONE => Some(Self::Standalone),
            volume::AD_BLOB => Some(Self::DomainBased),
            _ => None,
        }
    }
}

/// `DFS_TARGET_PRIORITY_CLASS`, from the class that clients get first to the last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriorityClass {
    GlobalHigh,
    SiteCostHigh,
    /// The one that a target has from the start.
    SiteCostNormal,
    SiteCostLow,
    GlobalLow,
    /// A number that the specification does not have.
    Other(u32),
}

/// The place of a target among the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TargetPriority {
    pub class: PriorityClass,
    /// The place in the class: from 0, the first, to 31.
    pub rank: u16,
}

impl TargetPriority {
    fn read(info: TargetPriorityInfo) -> Self {
        let class = match info.class {
            0 => PriorityClass::SiteCostNormal,
            1 => PriorityClass::GlobalHigh,
            2 => PriorityClass::SiteCostHigh,
            3 => PriorityClass::SiteCostLow,
            4 => PriorityClass::GlobalLow,
            other => PriorityClass::Other(other),
        };
        Self { class, rank: info.rank }
    }

    pub(crate) fn write(self) -> TargetPriorityInfo {
        TargetPriorityInfo {
            class: match self.class {
                PriorityClass::SiteCostNormal => 0,
                PriorityClass::GlobalHigh => 1,
                PriorityClass::SiteCostHigh => 2,
                PriorityClass::SiteCostLow => 3,
                PriorityClass::GlobalLow => 4,
                PriorityClass::Other(other) => other,
            },
            rank: self.rank,
            reserved: 0,
        }
    }
}

/// A shared folder behind a root or a folder of a namespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub server: String,
    /// The share, and the path in it if there is one.
    pub share: String,
    /// See [`target_state`].
    pub state: u32,
    /// With [`Detail::Full`] and [`Detail::FullWithSecurity`].
    pub priority: Option<TargetPriority>,
}

impl Target {
    /// Whether clients get this target.
    pub fn is_online(&self) -> bool {
        self.state & target_state::ONLINE != 0
    }
}

/// The root of a namespace, or one of its folders (links). What the [`Detail`] does not have is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// `\\server or domain\namespace`, and for a folder its path in the namespace.
    pub path: String,
    pub comment: Option<String>,
    pub state: Option<VolumeState>,
    /// Which kind of namespace it is in, if the server says so.
    pub kind: Option<NamespaceKind>,
    /// How long clients keep the targets that they got.
    pub time_to_live: Option<Duration>,
    pub guid: Option<Uuid>,
    /// See [`property`](crate::property).
    pub properties: Option<u32>,
    /// The size of the whole namespace in bytes, for a root; 0 for a folder.
    pub metadata_size: Option<u32>,
    /// Self-relative ([MS-DTYP] 2.4.6). `None` too when the folder has none of its own.
    pub security_descriptor: Option<Vec<u8>>,
    pub target_count: Option<u32>,
    pub targets: Option<Vec<Target>>,
}

/// A namespace that a server hosts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// `\\server or domain\namespace`.
    pub path: String,
    pub kind: Option<NamespaceKind>,
}

/// What a structure lacks that it must have, or what does not fit together.
pub(crate) type Checked<T> = Result<T, &'static str>;

pub(crate) fn text(value: Option<WideString>, or: &'static str) -> Checked<String> {
    value.map(|v| v.0).filter(|text| !text.is_empty()).ok_or(or)
}

/// An array with the number that stands beside it.
pub(crate) fn counted<T>(count: u32, elements: Option<Vec<T>>, or: &'static str) -> Checked<Vec<T>> {
    let elements = elements.unwrap_or_default();
    if u32::try_from(elements.len()) == Ok(count) {
        Ok(elements)
    } else {
        Err(or)
    }
}

pub(crate) fn descriptor(length: u32, bytes: Option<Vec<u8>>) -> Checked<Option<Vec<u8>>> {
    let bytes = counted(length, bytes, "a security descriptor of another length")?;
    Ok((!bytes.is_empty()).then_some(bytes))
}

impl Entry {
    fn new(path: Option<WideString>) -> Checked<Self> {
        Ok(Self {
            path: text(path, "an entry without a path")?,
            comment: None,
            state: None,
            kind: None,
            time_to_live: None,
            guid: None,
            properties: None,
            metadata_size: None,
            security_descriptor: None,
            target_count: None,
            targets: None,
        })
    }

    fn summary(path: Option<WideString>, comment: Option<WideString>, state: u32, targets: u32) -> Checked<Self> {
        Ok(Self {
            comment: Some(comment.unwrap_or_default().0),
            state: Some(VolumeState::read(state)),
            kind: NamespaceKind::of(state),
            target_count: Some(targets),
            ..Self::new(path)?
        })
    }

    fn identity(mut self, timeout: u32, guid: Uuid) -> Self {
        self.time_to_live = Some(Duration::from_secs(timeout.into()));
        self.guid = Some(guid);
        self
    }

    fn settings(mut self, properties: u32, metadata_size: u32) -> Self {
        self.properties = Some(properties);
        self.metadata_size = Some(metadata_size);
        self
    }

    fn with_targets<T>(mut self, storage: Option<Vec<T>>) -> Checked<Self>
    where
        Target: ReadTarget<T>,
    {
        let count = self.target_count.unwrap_or_default();
        let storage = counted(count, storage, "another number of targets than it says")?;
        self.targets = Some(storage.into_iter().map(Target::read).collect::<Checked<_>>()?);
        Ok(self)
    }
}

trait ReadTarget<T>: Sized {
    fn read(info: T) -> Checked<Self>;
}

impl ReadTarget<StorageInfo> for Target {
    fn read(info: StorageInfo) -> Checked<Self> {
        Ok(Self {
            server: text(info.server_name, "a target without a server")?,
            share: text(info.share_name, "a target without a share")?,
            state: info.state,
            priority: None,
        })
    }
}

impl ReadTarget<StorageInfo1> for Target {
    fn read(info: StorageInfo1) -> Checked<Self> {
        Ok(Self {
            server: text(info.server_name, "a target without a server")?,
            share: text(info.share_name, "a target without a share")?,
            state: info.state,
            priority: Some(TargetPriority::read(info.priority)),
        })
    }
}

impl TryFrom<Info1> for Entry {
    type Error = &'static str;

    fn try_from(i: Info1) -> Checked<Self> {
        Self::new(i.entry_path)
    }
}

impl TryFrom<Info2> for Entry {
    type Error = &'static str;

    fn try_from(i: Info2) -> Checked<Self> {
        Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)
    }
}

impl TryFrom<Info3> for Entry {
    type Error = &'static str;

    fn try_from(i: Info3) -> Checked<Self> {
        Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)?.with_targets(i.storage)
    }
}

impl TryFrom<Info4> for Entry {
    type Error = &'static str;

    fn try_from(i: Info4) -> Checked<Self> {
        Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)?
            .identity(i.timeout, i.guid)
            .with_targets(i.storage)
    }
}

impl TryFrom<Info5> for Entry {
    type Error = &'static str;

    fn try_from(i: Info5) -> Checked<Self> {
        Ok(Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)?
            .identity(i.timeout, i.guid)
            .settings(i.property_flags, i.metadata_size))
    }
}

impl TryFrom<Info6> for Entry {
    type Error = &'static str;

    fn try_from(i: Info6) -> Checked<Self> {
        Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)?
            .identity(i.timeout, i.guid)
            .settings(i.property_flags, i.metadata_size)
            .with_targets(i.storage)
    }
}

impl TryFrom<Info8> for Entry {
    type Error = &'static str;

    fn try_from(i: Info8) -> Checked<Self> {
        let security_descriptor = descriptor(i.security_descriptor_length, i.security_descriptor)?;
        let entry = Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)?
            .identity(i.timeout, i.guid)
            .settings(i.property_flags, i.metadata_size);
        Ok(Self {
            security_descriptor,
            ..entry
        })
    }
}

impl TryFrom<Info9> for Entry {
    type Error = &'static str;

    fn try_from(i: Info9) -> Checked<Self> {
        let security_descriptor = descriptor(i.security_descriptor_length, i.security_descriptor)?;
        let entry = Self::summary(i.entry_path, i.comment, i.state, i.number_of_storages)?
            .identity(i.timeout, i.guid)
            .settings(i.property_flags, i.metadata_size)
            .with_targets(i.storage)?;
        Ok(Self {
            security_descriptor,
            ..entry
        })
    }
}

impl TryFrom<Info300> for Root {
    type Error = &'static str;

    fn try_from(i: Info300) -> Checked<Self> {
        Ok(Self {
            path: text(i.name, "a root without a name")?,
            kind: NamespaceKind::of(i.flags),
        })
    }
}
