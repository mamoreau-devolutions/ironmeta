//! What to change in a root, a folder or a target, and the structures that say so.

use core::time::Duration;

use crate::entry::{Checked, TargetPriority, VolumeState};
use crate::structures::{
    Info, Info100, Info101, Info102, Info103, Info104, Info105, Info106, Info107, Info150, count_of, target_state,
};

/// A change of some bits of the properties; the others stay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PropertyChange {
    /// Which bits change, see [`property`](crate::property).
    pub mask: u32,
    /// Their new values.
    pub flags: u32,
}

impl PropertyChange {
    pub const fn set(flags: u32) -> Self {
        Self { mask: flags, flags }
    }

    pub const fn clear(flags: u32) -> Self {
        Self { mask: flags, flags: 0 }
    }
}

/// All the settings of a root or a folder, which change together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    pub comment: String,
    pub state: VolumeState,
    /// In whole seconds.
    pub time_to_live: Duration,
    pub properties: PropertyChange,
}

/// A change of a root or a folder: the level of `NetrDfsSetInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// Level 100.
    Comment(String),
    /// Level 101.
    State(VolumeState),
    /// Level 102, in whole seconds: less than one, but not 0, is refused.
    TimeToLive(Duration),
    /// Level 103.
    Properties(PropertyChange),
    /// Level 105.
    Settings(Settings),
    /// Level 107: the settings, and a security descriptor as in [`SecurityDescriptor`](Self::SecurityDescriptor).
    SettingsWithSecurity(Settings, Vec<u8>),
    /// Level 150: who sees a folder with access-based enumeration. Self-relative ([MS-DTYP] 2.4.6), with only a DACL,
    /// and not empty.
    /// Not for a root, nor in a domain-based namespace in Windows 2000 mode.
    SecurityDescriptor(Vec<u8>),
}

/// A change of a target of a root or a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetChange {
    /// Level 101: whether clients get it.
    Online(bool),
    /// Level 104.
    Priority(TargetPriority),
    /// Level 106.
    OnlineAndPriority(bool, TargetPriority),
}

impl Change {
    /// What is refused here, because the server would get something else than what was asked for.
    pub(crate) fn check(&self) -> Checked<()> {
        let time_to_live = match self {
            Self::TimeToLive(time_to_live) => Some(*time_to_live),
            Self::Settings(settings) | Self::SettingsWithSecurity(settings, _) => Some(settings.time_to_live),
            _ => None,
        };
        if time_to_live.is_some_and(|time| !time.is_zero() && time < Duration::from_secs(1)) {
            return Err("a time to live of less than a second");
        }
        match self {
            Self::SecurityDescriptor(descriptor) | Self::SettingsWithSecurity(_, descriptor)
                if descriptor.is_empty() =>
            {
                Err("an empty security descriptor")
            }
            _ => Ok(()),
        }
    }
}

/// Above 136 years there is only the highest number.
fn seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

fn target_state(online: bool) -> u32 {
    if online {
        target_state::ONLINE
    } else {
        target_state::OFFLINE
    }
}

impl From<Change> for Info {
    fn from(change: Change) -> Self {
        match change {
            Change::Comment(comment) => Self::Level100(Some(Info100 {
                comment: Some(comment.as_str().into()),
            })),
            Change::State(state) => Self::Level101(Some(Info101 { state: state.write() })),
            Change::TimeToLive(duration) => Self::Level102(Some(Info102 {
                timeout: seconds(duration),
            })),
            Change::Properties(properties) => Self::Level103(Some(Info103 {
                property_flag_mask: properties.mask,
                property_flags: properties.flags,
            })),
            Change::Settings(settings) => Self::Level105(Some(Info105 {
                comment: Some(settings.comment.as_str().into()),
                state: settings.state.write(),
                timeout: seconds(settings.time_to_live),
                property_flag_mask: settings.properties.mask,
                property_flags: settings.properties.flags,
            })),
            Change::SettingsWithSecurity(settings, descriptor) => Self::Level107(Some(Info107 {
                comment: Some(settings.comment.as_str().into()),
                state: settings.state.write(),
                timeout: seconds(settings.time_to_live),
                property_flag_mask: settings.properties.mask,
                property_flags: settings.properties.flags,
                security_descriptor_length: count_of(&descriptor),
                security_descriptor: Some(descriptor),
            })),
            Change::SecurityDescriptor(descriptor) => Self::Level150(Some(Info150 {
                security_descriptor_length: count_of(&descriptor),
                security_descriptor: Some(descriptor),
            })),
        }
    }
}

impl From<TargetChange> for Info {
    fn from(change: TargetChange) -> Self {
        match change {
            TargetChange::Online(online) => Self::Level101(Some(Info101 {
                state: target_state(online),
            })),
            TargetChange::Priority(priority) => Self::Level104(Some(Info104 {
                priority: priority.write(),
            })),
            TargetChange::OnlineAndPriority(online, priority) => Self::Level106(Some(Info106 {
                state: target_state(online),
                priority: priority.write(),
            })),
        }
    }
}
