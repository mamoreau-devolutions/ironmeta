//! The CIM status of an error (DSP0200, `MI_Result`), as Windows' own client gives it.

use core::fmt;

/// The status of a CIM operation: 1 to 20 are those of DSP0200, the later ones those of WS-Management operations.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct CimStatus(pub u32);

macro_rules! statuses {
    ($($name:ident = $value:literal,)*) => {
        impl CimStatus {
            $(pub const $name: Self = Self($value);)*

            /// The name of the value, if it has one.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(stringify!($name)),)*
                    _ => None,
                }
            }
        }
    };
}

statuses! {
    OK = 0,
    FAILED = 1,
    ACCESS_DENIED = 2,
    INVALID_NAMESPACE = 3,
    INVALID_PARAMETER = 4,
    INVALID_CLASS = 5,
    NOT_FOUND = 6,
    NOT_SUPPORTED = 7,
    CLASS_HAS_CHILDREN = 8,
    CLASS_HAS_INSTANCES = 9,
    INVALID_SUPERCLASS = 10,
    ALREADY_EXISTS = 11,
    NO_SUCH_PROPERTY = 12,
    TYPE_MISMATCH = 13,
    QUERY_LANGUAGE_NOT_SUPPORTED = 14,
    INVALID_QUERY = 15,
    METHOD_NOT_AVAILABLE = 16,
    METHOD_NOT_FOUND = 17,
    NAMESPACE_NOT_EMPTY = 20,
    INVALID_ENUMERATION_CONTEXT = 21,
    INVALID_OPERATION_TIMEOUT = 22,
    PULL_HAS_BEEN_ABANDONED = 23,
    PULL_CANNOT_BE_ABANDONED = 24,
    FILTERED_ENUMERATION_NOT_SUPPORTED = 25,
    CONTINUATION_ON_ERROR_NOT_SUPPORTED = 26,
    SERVER_LIMITS_EXCEEDED = 27,
    SERVER_IS_SHUTTING_DOWN = 28,
}

impl CimStatus {
    /// The status that Windows gives for an `HRESULT`: [`CimStatus::FAILED`] for those without one of their own, such as
    /// `E_ACCESSDENIED`.
    pub const fn from_hresult(hresult: u32) -> Self {
        match hresult {
            0..=0x7FFF_FFFF => Self::OK,
            0x8004_1002 => Self::NOT_FOUND,
            0x8004_1003 => Self::ACCESS_DENIED,
            0x8004_1005 => Self::TYPE_MISMATCH,
            0x8004_1006 => Self::SERVER_LIMITS_EXCEEDED,
            0x8004_1007 => Self::INVALID_ENUMERATION_CONTEXT,
            0x8004_1008 => Self::INVALID_PARAMETER,
            0x8004_100C => Self::NOT_SUPPORTED,
            0x8004_100D => Self::INVALID_SUPERCLASS,
            0x8004_100E => Self::INVALID_NAMESPACE,
            0x8004_1010 => Self::INVALID_CLASS,
            0x8004_1017 => Self::INVALID_QUERY,
            0x8004_1018 => Self::QUERY_LANGUAGE_NOT_SUPPORTED,
            0x8004_1019 => Self::ALREADY_EXISTS,
            0x8004_1025 => Self::CLASS_HAS_CHILDREN,
            0x8004_1026 => Self::CLASS_HAS_INSTANCES,
            0x8004_1027 => Self::FILTERED_ENUMERATION_NOT_SUPPORTED,
            0x8004_102E => Self::METHOD_NOT_FOUND,
            0x8004_1031 => Self::NO_SUCH_PROPERTY,
            0x8004_1033 => Self::SERVER_IS_SHUTTING_DOWN,
            0x8004_1055 => Self::METHOD_NOT_AVAILABLE,
            _ => Self::FAILED,
        }
    }
}

impl fmt::Debug for CimStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CimStatus({self})")
    }
}

impl fmt::Display for CimStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({})", self.0),
            None => write!(f, "{}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn of_hresults() {
        // What Windows' client gives over DCOM.
        for (hresult, status) in [
            (0x8004_1010, 5),
            (0x8004_100E, 3),
            (0x8004_1017, 15),
            (0x8004_1002, 6),
            (0x8004_1019, 11),
            (0x8004_1024, 1),
            (0x8007_0005, 1),
            (0x8007_06BA, 1),
            (0, 0),
        ] {
            assert_eq!(CimStatus::from_hresult(hresult).0, status, "{hresult:#x}");
        }
        assert_eq!(CimStatus::INVALID_CLASS.to_string(), "INVALID_CLASS (5)");
        assert_eq!(CimStatus(99).to_string(), "99");
    }
}
