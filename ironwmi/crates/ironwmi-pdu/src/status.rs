//! `WBEMSTATUS` ([MS-WMI] 2.2.11): the HRESULTs of WMI calls.

use core::fmt;

/// An HRESULT returned by a WMI call, with the names of the `WBEMSTATUS` values.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct WbemStatus(pub u32);

macro_rules! statuses {
    ($($name:ident = $value:literal,)*) => {
        impl WbemStatus {
            $(pub const $name: Self = Self($value);)*

            /// The `WBEMSTATUS` name of the value, if it has one.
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
    WBEM_S_NO_ERROR = 0x0000_0000,
    WBEM_S_FALSE = 0x0000_0001,
    WBEM_S_TIMEDOUT = 0x0004_0004,
    WBEM_S_NEW_STYLE = 0x0004_00FF,
    WBEM_S_PARTIAL_RESULTS = 0x0004_0010,
    WBEM_E_FAILED = 0x8004_1001,
    WBEM_E_NOT_FOUND = 0x8004_1002,
    WBEM_E_ACCESS_DENIED = 0x8004_1003,
    WBEM_E_PROVIDER_FAILURE = 0x8004_1004,
    WBEM_E_TYPE_MISMATCH = 0x8004_1005,
    WBEM_E_OUT_OF_MEMORY = 0x8004_1006,
    WBEM_E_INVALID_CONTEXT = 0x8004_1007,
    WBEM_E_INVALID_PARAMETER = 0x8004_1008,
    WBEM_E_NOT_AVAILABLE = 0x8004_1009,
    WBEM_E_CRITICAL_ERROR = 0x8004_100A,
    WBEM_E_NOT_SUPPORTED = 0x8004_100C,
    WBEM_E_PROVIDER_NOT_FOUND = 0x8004_1011,
    WBEM_E_INVALID_PROVIDER_REGISTRATION = 0x8004_1012,
    WBEM_E_PROVIDER_LOAD_FAILURE = 0x8004_1013,
    WBEM_E_INITIALIZATION_FAILURE = 0x8004_1014,
    WBEM_E_TRANSPORT_FAILURE = 0x8004_1015,
    WBEM_E_INVALID_OPERATION = 0x8004_1016,
    WBEM_E_ALREADY_EXISTS = 0x8004_1019,
    WBEM_E_UNEXPECTED = 0x8004_101D,
    WBEM_E_INCOMPLETE_CLASS = 0x8004_1020,
    WBEM_E_SHUTTING_DOWN = 0x8004_1033,
    WBEM_E_INVALID_SUPERCLASS = 0x8004_100D,
    WBEM_E_INVALID_NAMESPACE = 0x8004_100E,
    WBEM_E_INVALID_OBJECT = 0x8004_100F,
    WBEM_E_INVALID_CLASS = 0x8004_1010,
    WBEM_E_INVALID_QUERY = 0x8004_1017,
    WBEM_E_INVALID_QUERY_TYPE = 0x8004_1018,
    WBEM_E_PROVIDER_NOT_CAPABLE = 0x8004_1024,
    WBEM_E_CLASS_HAS_CHILDREN = 0x8004_1025,
    WBEM_E_CLASS_HAS_INSTANCES = 0x8004_1026,
    WBEM_E_ILLEGAL_NULL = 0x8004_1028,
    WBEM_E_INVALID_CIM_TYPE = 0x8004_102D,
    WBEM_E_INVALID_METHOD = 0x8004_102E,
    WBEM_E_INVALID_METHOD_PARAMETERS = 0x8004_102F,
    WBEM_E_INVALID_PROPERTY = 0x8004_1031,
    WBEM_E_CALL_CANCELLED = 0x8004_1032,
    WBEM_E_INVALID_OBJECT_PATH = 0x8004_103A,
    WBEM_E_OUT_OF_DISK_SPACE = 0x8004_103B,
    WBEM_E_UNSUPPORTED_PUT_EXTENSION = 0x8004_103D,
    WBEM_E_QUOTA_VIOLATION = 0x8004_106C,
    WBEM_E_SERVER_TOO_BUSY = 0x8004_1045,
    WBEM_E_METHOD_NOT_IMPLEMENTED = 0x8004_1055,
    WBEM_E_METHOD_DISABLED = 0x8004_1056,
    WBEM_E_UNPARSABLE_QUERY = 0x8004_1058,
    WBEM_E_NOT_EVENT_CLASS = 0x8004_1059,
    WBEM_E_MISSING_GROUP_WITHIN = 0x8004_105A,
    WBEM_E_MISSING_AGGREGATION_LIST = 0x8004_105B,
    WBEM_E_PROPERTY_NOT_AN_OBJECT = 0x8004_105C,
    WBEM_E_AGGREGATING_BY_OBJECT = 0x8004_105D,
    WBEM_E_BACKUP_RESTORE_WINMGMT_RUNNING = 0x8004_1060,
    WBEM_E_QUEUE_OVERFLOW = 0x8004_1061,
    WBEM_E_PRIVILEGE_NOT_HELD = 0x8004_1062,
    WBEM_E_INVALID_OPERATOR = 0x8004_1063,
    WBEM_E_CANNOT_BE_ABSTRACT = 0x8004_1065,
    WBEM_E_AMENDED_OBJECT = 0x8004_1066,
    WBEM_E_VETO_PUT = 0x8004_107A,
    WBEM_E_PROVIDER_SUSPENDED = 0x8004_1081,
    WBEM_E_ENCRYPTED_CONNECTION_REQUIRED = 0x8004_1087,
    WBEM_E_PROVIDER_TIMED_OUT = 0x8004_1088,
    WBEM_E_NO_KEY = 0x8004_1089,
    WBEM_E_PROVIDER_DISABLED = 0x8004_108A,
    WBEM_E_REGISTRATION_TOO_BROAD = 0x8004_2001,
    WBEM_E_REGISTRATION_TOO_PRECISE = 0x8004_2002,
    E_ACCESSDENIED = 0x8007_0005,
}

impl WbemStatus {
    /// Whether the status is a failure (its severity bit is set).
    pub const fn is_error(self) -> bool {
        self.0 & 0x8000_0000 != 0
    }
}

impl fmt::Debug for WbemStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WbemStatus({self})")
    }
}

impl fmt::Display for WbemStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({:#010x})", self.0),
            None => write!(f, "{:#010x}", self.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(WbemStatus(0x8004_1017).to_string(), "WBEM_E_INVALID_QUERY (0x80041017)");
        assert_eq!(WbemStatus(0x1234).to_string(), "0x00001234");
        assert!(WbemStatus::WBEM_E_FAILED.is_error());
        assert!(!WbemStatus::WBEM_S_FALSE.is_error());
    }
}
