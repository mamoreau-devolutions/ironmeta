use std::fmt;

use crate::{Error, Result};

/// The two halves of a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Side {
    /// The settings of the computer, in the folder `Machine`.
    Machine,
    /// The settings of the user, in the folder `User`.
    User,
}

impl Side {
    /// The name of its folder.
    pub const fn folder(self) -> &'static str {
        match self {
            Self::Machine => "Machine",
            Self::User => "User",
        }
    }
}

/// None, one or both halves of a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Sides {
    pub machine: bool,
    pub user: bool,
}

impl Sides {
    pub const BOTH: Self = Self {
        machine: true,
        user: true,
    };

    pub const fn is_empty(self) -> bool {
        !self.machine && !self.user
    }

    pub(crate) const fn set(&mut self, side: Side) {
        match side {
            Side::Machine => self.machine = true,
            Side::User => self.user = true,
        }
    }
}

impl fmt::Display for Sides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match (self.machine, self.user) {
            (true, true) => "machine and user",
            (true, false) => "machine",
            (false, true) => "user",
            (false, false) => "none",
        })
    }
}

impl From<Side> for Sides {
    fn from(side: Side) -> Self {
        Self {
            machine: side == Side::Machine,
            user: side == Side::User,
        }
    }
}

/// The version of a policy: `versionNumber` in the directory, and `Version` in `gpt.ini`.
///
/// Each half counts the changes of its side. A computer applies a side again when its version is another one than the last
/// time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct GpoVersion {
    pub machine: u16,
    pub user: u16,
}

impl GpoVersion {
    /// The user has the upper half.
    pub const fn from_u32(version: u32) -> Self {
        let [a, b, c, d] = version.to_le_bytes();
        Self {
            machine: u16::from_le_bytes([a, b]),
            user: u16::from_le_bytes([c, d]),
        }
    }

    pub const fn to_u32(self) -> u32 {
        let ([a, b], [c, d]) = (self.machine.to_le_bytes(), self.user.to_le_bytes());
        u32::from_le_bytes([a, b, c, d])
    }

    /// Reads the decimal text of both places. The directory has a signed number: it is negative after 32767 changes for
    /// users.
    pub fn parse(text: &str) -> Result<Self> {
        let error = || Error::malformed("version", format!("{text:?}"));
        text.parse::<u32>()
            .or_else(|_| text.parse::<i32>().map(i32::cast_unsigned))
            .map(Self::from_u32)
            .map_err(|_| error())
    }

    /// The text for `versionNumber`, which is a signed number.
    pub fn to_attribute(self) -> String {
        self.to_u32().cast_signed().to_string()
    }

    pub const fn side(self, side: Side) -> u16 {
        match side {
            Side::Machine => self.machine,
            Side::User => self.user,
        }
    }
}

impl fmt::Display for GpoVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "machine {}, user {}", self.machine, self.user)
    }
}

/// The version of one policy in both places, read at the same time from the same domain controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Versions {
    /// `versionNumber`.
    pub directory: GpoVersion,
    /// Of `gpt.ini`.
    pub sysvol: GpoVersion,
}

/// What to do for a change of a policy, in this order:
///
/// 1. In the directory, in one modification: delete the value `directory.from` of `versionNumber` and add `directory.to`,
///    with the new lists of extensions. If somebody else changed the policy since it was read, the server refuses this, and
///    nothing has happened yet: read it again.
/// 2. In SYSVOL, write the files of the change.
/// 3. In SYSVOL, write `sysvol.to` to `gpt.ini`.
///
/// Whatever interrupts this, the versions are apart from the first step to the last, which [`Versions::apart`] shows. To
/// write the files first would leave, after an interruption, a changed policy with versions that agree, and computers that
/// never apply it. Between two domain controllers the versions are also apart while one of them has not replicated yet:
/// use one for all steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VersionChange {
    pub directory: VersionStep,
    pub sysvol: VersionStep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct VersionStep {
    pub from: GpoVersion,
    pub to: GpoVersion,
}

/// The next version, which is new in both places. It is never 0, which stands for a side without settings.
const fn next(directory: u16, sysvol: u16) -> u16 {
    let mut next = if directory > sysvol { directory } else { sysvol };
    loop {
        next = match next.checked_add(1) {
            Some(next) => next,
            None => 1,
        };
        if next != directory && next != sysvol {
            return next;
        }
    }
}

impl Versions {
    /// The change of the versions for a change of these sides. The other side stays as it is in both places, also when it
    /// was apart: see [`repair`](Self::repair).
    pub const fn raise(self, sides: Sides) -> VersionChange {
        let (mut directory, mut sysvol) = (self.directory, self.sysvol);
        if sides.machine {
            directory.machine = next(directory.machine, sysvol.machine);
            sysvol.machine = directory.machine;
        }
        if sides.user {
            directory.user = next(directory.user, sysvol.user);
            sysvol.user = directory.user;
        }
        VersionChange {
            directory: VersionStep {
                from: self.directory,
                to: directory,
            },
            sysvol: VersionStep {
                from: self.sysvol,
                to: sysvol,
            },
        }
    }

    /// The sides whose versions differ: a change was interrupted, or has not replicated yet.
    pub const fn apart(self) -> Sides {
        Sides {
            machine: self.directory.machine != self.sysvol.machine,
            user: self.directory.user != self.sysvol.user,
        }
    }

    /// Brings the versions together after an interrupted change, with versions that no computer has seen, so that all apply
    /// the policy again. It says nothing about the files, which may be those of before the change.
    pub const fn repair(self) -> VersionChange {
        self.raise(self.apart())
    }
}
