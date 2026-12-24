//! Identifiers and opnums ([MC-IISA] 1.9 and 3.1.4).

use ironmsrpc_core::Uuid;

/// The class of the read-only manager.
pub const CLSID_ADMIN_MANAGER: Uuid = Uuid::new(
    0x228F_B8F7,
    0xFB53,
    0x4FD5,
    [0x8C, 0x7B, 0xFF, 0x59, 0xDE, 0x60, 0x6C, 0x5B],
);
/// The class of the manager that also writes.
pub const CLSID_WRITABLE_ADMIN_MANAGER: Uuid = Uuid::new(
    0x2B72_133B,
    0x3F5B,
    0x4602,
    [0x89, 0x52, 0x80, 0x35, 0x46, 0xCE, 0x33, 0x44],
);
pub const IID_ADMIN_MANAGER: Uuid = Uuid::new(
    0x9BE7_7978,
    0x73ED,
    0x4A9A,
    [0x87, 0xFD, 0x13, 0xF0, 0x9F, 0xEC, 0x1B, 0x13],
);
pub const IID_WRITABLE_ADMIN_MANAGER: Uuid = Uuid::new(
    0xFA76_60F6,
    0x7B3F,
    0x4237,
    [0xA8, 0xBF, 0xED, 0x0A, 0xD0, 0xDC, 0xBB, 0xD9],
);
pub const IID_ELEMENT: Uuid = Uuid::new(
    0x64FF_8CCC,
    0xB287,
    0x4DAE,
    [0xB0, 0x8A, 0xA7, 0x2C, 0xBF, 0x45, 0xF4, 0x53],
);
pub const IID_ELEMENT_COLLECTION: Uuid = Uuid::new(
    0xC855_0BFF,
    0x5281,
    0x4B1E,
    [0xAC, 0x34, 0x99, 0xB6, 0xFA, 0x38, 0x46, 0x4D],
);
pub const IID_CHILD_ELEMENT_COLLECTION: Uuid = Uuid::new(
    0x08A9_0F5F,
    0x0702,
    0x48D6,
    [0xB4, 0x5F, 0x02, 0xA9, 0x88, 0x5A, 0x97, 0x68],
);
pub const IID_PROPERTY_COLLECTION: Uuid = Uuid::new(
    0x0191_775E,
    0xBCFF,
    0x445A,
    [0xB4, 0xF4, 0x3B, 0xDD, 0xA5, 0x4E, 0x28, 0x16],
);
pub const IID_PROPERTY: Uuid = Uuid::new(
    0xED35_F7A1,
    0x5024,
    0x4E7B,
    [0xA4, 0x4D, 0x07, 0xDD, 0xAF, 0x4B, 0x52, 0x4D],
);
pub const IID_METHOD_COLLECTION: Uuid = Uuid::new(
    0xD6C7_CD8F,
    0xBB8D,
    0x4F96,
    [0xB5, 0x91, 0xD3, 0xA5, 0xF1, 0x32, 0x02, 0x69],
);
pub const IID_METHOD: Uuid = Uuid::new(
    0x7883_CA1C,
    0x1112,
    0x4447,
    [0x84, 0xC3, 0x52, 0xFB, 0xEB, 0x38, 0x06, 0x9D],
);
pub const IID_METHOD_INSTANCE: Uuid = Uuid::new(
    0xB80F_3C42,
    0x60E0,
    0x4AE0,
    [0x90, 0x07, 0xF5, 0x28, 0x52, 0xD3, 0xDB, 0xED],
);

/// The configuration of the whole server (`applicationHost.config`). A site or a directory of it is
/// `MACHINE/WEBROOT/APPHOST/<site>/<path>`.
pub const APPHOST: &str = "MACHINE/WEBROOT/APPHOST";
/// The section of the application pools.
pub const APPLICATION_POOLS: &str = "system.applicationHost/applicationPools";
/// The section of the sites, their applications and virtual directories.
pub const SITES: &str = "system.applicationHost/sites";

/// Opnums. Each `COUNT` and `ITEM` holds for every collection.
pub mod opnum {
    pub const COUNT: u16 = 3;
    pub const ITEM: u16 = 4;

    pub const MANAGER_GET_ADMIN_SECTION: u16 = 3;
    pub const MANAGER_GET_METADATA: u16 = 4;
    pub const MANAGER_SET_METADATA: u16 = 5;
    pub const MANAGER_CONFIG_MANAGER: u16 = 6;
    pub const MANAGER_COMMIT_CHANGES: u16 = 7;
    pub const MANAGER_GET_COMMIT_PATH: u16 = 8;
    pub const MANAGER_SET_COMMIT_PATH: u16 = 9;

    pub const ELEMENT_NAME: u16 = 3;
    pub const ELEMENT_COLLECTION: u16 = 4;
    pub const ELEMENT_PROPERTIES: u16 = 5;
    pub const ELEMENT_CHILD_ELEMENTS: u16 = 6;
    pub const ELEMENT_GET_METADATA: u16 = 7;
    pub const ELEMENT_SET_METADATA: u16 = 8;
    pub const ELEMENT_SCHEMA: u16 = 9;
    pub const ELEMENT_GET_ELEMENT_BY_NAME: u16 = 10;
    pub const ELEMENT_GET_PROPERTY_BY_NAME: u16 = 11;
    pub const ELEMENT_CLEAR: u16 = 12;
    pub const ELEMENT_METHODS: u16 = 13;

    pub const COLLECTION_ADD_ELEMENT: u16 = 5;
    pub const COLLECTION_DELETE_ELEMENT: u16 = 6;
    pub const COLLECTION_CLEAR: u16 = 7;
    pub const COLLECTION_CREATE_NEW_ELEMENT: u16 = 8;
    pub const COLLECTION_SCHEMA: u16 = 9;

    pub const PROPERTY_NAME: u16 = 3;
    pub const PROPERTY_GET_VALUE: u16 = 4;
    pub const PROPERTY_SET_VALUE: u16 = 5;
    pub const PROPERTY_CLEAR: u16 = 6;
    pub const PROPERTY_STRING_VALUE: u16 = 7;
    pub const PROPERTY_EXCEPTION: u16 = 8;
    pub const PROPERTY_GET_METADATA: u16 = 9;
    pub const PROPERTY_SET_METADATA: u16 = 10;
    pub const PROPERTY_SCHEMA: u16 = 11;

    pub const METHOD_NAME: u16 = 3;
    pub const METHOD_SCHEMA: u16 = 4;
    pub const METHOD_CREATE_INSTANCE: u16 = 5;

    pub const INSTANCE_INPUT: u16 = 3;
    pub const INSTANCE_OUTPUT: u16 = 4;
    pub const INSTANCE_EXECUTE: u16 = 5;
}

/// HRESULTs of the interfaces.
pub mod hresult {
    /// `ERROR_FILE_NOT_FOUND`: no such configuration path.
    pub const FILE_NOT_FOUND: u32 = 0x8007_0002;
    pub const ACCESS_DENIED: u32 = 0x8007_0005;
    /// `ERROR_INVALID_DATA`: a value that the schema refuses, or a damaged configuration.
    pub const INVALID_DATA: u32 = 0x8007_000D;
    /// `ERROR_LOCK_VIOLATION`: the element cannot be changed, as with the read-only manager.
    pub const LOCK_VIOLATION: u32 = 0x8007_0021;
    pub const NOT_SUPPORTED: u32 = 0x8007_0032;
    pub const INVALID_PARAMETER: u32 = 0x8007_0057;
    /// `ERROR_ALREADY_EXISTS`: a collection holds an element with this key.
    pub const ALREADY_EXISTS: u32 = 0x8007_00B7;
    /// `ERROR_FILE_CHECKED_OUT`: the commit path cannot change with changes that are not committed (the
    /// number is that of [MC-IISA] 3.1.4.30.3).
    pub const FILE_CHECKED_OUT: u32 = 0x8007_00DD;
    /// `ERROR_SERVICE_ALREADY_RUNNING`.
    pub const ALREADY_RUNNING: u32 = 0x8007_0420;
    /// `ERROR_SERVICE_NOT_ACTIVE`.
    pub const NOT_ACTIVE: u32 = 0x8007_0426;
    /// `ERROR_INVALID_INDEX`: nothing with this index or name.
    pub const INVALID_INDEX: u32 = 0x8007_0585;
}
