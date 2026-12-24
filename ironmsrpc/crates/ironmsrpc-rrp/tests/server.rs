//! The winreg client against an in-memory registry implemented on the test server of ironmsrpc-server: the
//! request stubs as the server decodes them, the responses as the client decodes them, the `ERROR_MORE_DATA` and
//! `ERROR_INSUFFICIENT_BUFFER` retries, access checks, and NTLM with packet privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_rrp::{
    FileTime, OPNUM_BASE_REG_CLOSE_KEY, OPNUM_BASE_REG_CREATE_KEY, OPNUM_BASE_REG_DELETE_KEY,
    OPNUM_BASE_REG_DELETE_VALUE, OPNUM_BASE_REG_ENUM_KEY, OPNUM_BASE_REG_ENUM_VALUE, OPNUM_BASE_REG_FLUSH_KEY,
    OPNUM_BASE_REG_GET_KEY_SECURITY, OPNUM_BASE_REG_GET_VERSION, OPNUM_BASE_REG_OPEN_KEY,
    OPNUM_BASE_REG_QUERY_INFO_KEY, OPNUM_BASE_REG_QUERY_VALUE, OPNUM_BASE_REG_SET_VALUE, OPNUM_OPEN_CLASSES_ROOT,
    OPNUM_OPEN_CURRENT_CONFIG, OPNUM_OPEN_CURRENT_USER, OPNUM_OPEN_LOCAL_MACHINE, OPNUM_OPEN_USERS, RegValue,
    RegistryClient, RpcSecurityDescriptor, RrpString, SYMBOLIC_LINK_VALUE, SubKey, WINREG, access, disposition, error,
    key_options, security_information, value_type,
};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_tokio::{Error, RpcClient, StreamTransport, sspi_binder};
use tokio::io::DuplexStream;

/// The size of every key's security descriptor: more than the client's first buffer of 512 bytes.
const SECURITY_DESCRIPTOR_SIZE: usize = 600;
const LAST_WRITE: FileTime = FileTime {
    low_date_time: 0xD53E_8000,
    high_date_time: 0x01DB_1B5E,
};
/// The status of a call on a handle the server does not know.
const INVALID_HANDLE: u32 = 6;

#[derive(Default)]
struct Key {
    /// The name with its case.
    name: String,
    /// In creation order: `(name, type, data)`.
    values: Vec<(String, u32, Vec<u8>)>,
    /// A symbolic link to this path.
    link: Option<String>,
}

/// What somebody else does while the subkeys of a key are listed.
#[derive(Debug, Clone, Default)]
struct Meanwhile {
    listed: String,
    deleted: Vec<String>,
    created: Vec<(String, String)>,
}

/// An open key: its path (lowercase, `\`-separated, from the root) and the access it was opened with.
struct Handle {
    path: String,
    access: u32,
}

struct Winreg {
    /// By lowercase path: `hklm`, `hklm\software`, ...
    keys: Mutex<BTreeMap<String, Key>>,
    handles: Mutex<HashMap<Uuid, Handle>>,
    next_handle: AtomicU32,
    calls: AtomicUsize,
    /// The calls to delete a link, or to set or delete a value of one.
    link_changes: AtomicU32,
    meanwhile: Mutex<Option<Meanwhile>>,
    /// The key that may not be deleted, and the value that may not be written, by their lowercase names.
    protected_key: Mutex<Option<String>>,
    protected_value: Mutex<Option<String>>,
    /// Deleting a value fails.
    keeps_values: AtomicBool,
    /// Deletes a value, and then fails the call with a fault.
    faults_after_deletion: AtomicBool,
}

fn granted(access: u32, wanted: u32) -> bool {
    access & access::MAXIMUM_ALLOWED != 0 || access & wanted == wanted
}

fn blob() -> Vec<u8> {
    (0..5000u32).map(|i| u8::try_from(i % 251).unwrap()).collect()
}

impl Winreg {
    fn new() -> Self {
        let registry = Self {
            keys: Mutex::new(BTreeMap::new()),
            handles: Mutex::new(HashMap::new()),
            next_handle: AtomicU32::new(1),
            calls: AtomicUsize::new(0),
            link_changes: AtomicU32::new(0),
            meanwhile: Mutex::default(),
            protected_key: Mutex::default(),
            protected_value: Mutex::default(),
            keeps_values: AtomicBool::new(false),
            faults_after_deletion: AtomicBool::new(false),
        };
        {
            let mut keys = registry.keys.lock().unwrap();
            for root in ["HKLM", "HKU", "HKCR", "HKCU", "HKCC"] {
                keys.insert(
                    root.to_lowercase(),
                    Key {
                        name: root.to_owned(),
                        ..Key::default()
                    },
                );
            }
            for (root, path) in [
                ("hklm", "SOFTWARE\\Contoso\\App"),
                ("hklm", "SOFTWARE\\Microsoft"),
                ("hklm", "SYSTEM"),
                ("hku", ".DEFAULT"),
            ] {
                Self::insert(&mut keys, root, path);
            }
            let app = keys.get_mut("hklm\\software\\contoso\\app").unwrap();
            for (name, value) in [
                ("", RegValue::String("default".to_owned())),
                ("Version", RegValue::String("2.5.1".to_owned())),
                (
                    "InstallDir",
                    RegValue::ExpandString("%ProgramFiles%\\Contoso".to_owned()),
                ),
                ("Count", RegValue::Dword(42)),
                ("Big", RegValue::Qword(0x0123_4567_89AB_CDEF)),
                (
                    "Paths",
                    RegValue::MultiString(vec!["C:\\a".to_owned(), "D:\\b".to_owned()]),
                ),
                // More than the client's first 1024-byte buffer: one ERROR_MORE_DATA round.
                ("Blob", RegValue::Binary(blob())),
            ] {
                let (value_type, data) = value.encode();
                app.values.push((name.to_owned(), value_type, data));
            }
        }
        registry
    }

    /// Creates `path` (with its case) under the key at `parent` and the missing keys between; the new path and
    /// whether its last key is new.
    fn insert(keys: &mut BTreeMap<String, Key>, parent: &str, path: &str) -> (String, bool) {
        let mut full = parent.to_owned();
        let mut created = false;
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            full = format!("{full}\\{}", part.to_lowercase());
            created = !keys.contains_key(&full);
            keys.entry(full.clone()).or_insert_with(|| Key {
                name: part.to_owned(),
                ..Key::default()
            });
        }
        (full, created)
    }

    fn open_handle(&self, path: String, access: u32) -> ContextHandle {
        let n = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let uuid = Uuid::new(n, 0x7265, 0x6731, [0x80, 0, 0, 0, 0, 0, 0, 1]);
        self.handles.lock().unwrap().insert(uuid, Handle { path, access });
        ContextHandle { attributes: 0, uuid }
    }

    /// The path and access of an open handle.
    fn handle(&self, handle: &ContextHandle) -> Option<(String, u32)> {
        let handles = self.handles.lock().unwrap();
        handles.get(&handle.uuid).map(|h| (h.path.clone(), h.access))
    }

    fn children(keys: &BTreeMap<String, Key>, path: &str) -> Vec<String> {
        let prefix = format!("{path}\\");
        keys.keys()
            .filter(|k| k.strip_prefix(&prefix).is_some_and(|rest| !rest.contains('\\')))
            .cloned()
            .collect()
    }

    fn open_or_create(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder, create: bool) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let sub_key = d.read_value::<RrpString>()?.to_string_lossy();
        let mut want_disposition = false;
        let opens_link = if create {
            let _class: RrpString = d.read_value()?;
            let options: u32 = d.read_value()?;
            assert_eq!(options & !key_options::OPEN_LINK, key_options::NON_VOLATILE);
            options & key_options::OPEN_LINK != 0
        } else {
            let options: u32 = d.read_value()?;
            options & key_options::OPEN_LINK != 0
        };
        let wanted: u32 = d.read_value()?;
        if create {
            let security: Option<u32> = d.read_value()?;
            assert!(security.is_none(), "no security attributes");
            want_disposition = d.read_value::<Option<u32>>()?.is_some();
        }
        let result = match self.handle(&key) {
            None => Err(INVALID_HANDLE),
            Some((path, granted_access)) => {
                let mut keys = self.keys.lock().unwrap();
                let full = sub_key
                    .split('\\')
                    .filter(|p| !p.is_empty())
                    .fold(path.clone(), |full, part| format!("{full}\\{}", part.to_lowercase()));
                let target = keys.get(&full).and_then(|k| k.link.clone()).filter(|_| !opens_link);
                let full = target.unwrap_or(full);
                if keys.contains_key(&full) {
                    Ok((full, disposition::OPENED_EXISTING_KEY))
                } else if !create {
                    Err(error::FILE_NOT_FOUND)
                } else if !granted(granted_access, access::KEY_CREATE_SUB_KEY) {
                    Err(error::ACCESS_DENIED)
                } else {
                    let (full, created) = Self::insert(&mut keys, &path, &sub_key);
                    assert!(created);
                    Ok((full, disposition::CREATED_NEW_KEY))
                }
            }
        };
        match result {
            Ok((full, created)) => {
                e.write_value(&self.open_handle(full, wanted)).unwrap();
                if create {
                    e.write_value(&want_disposition.then_some(created)).unwrap();
                }
                e.write_value(&error::SUCCESS).unwrap();
            }
            Err(status) => {
                e.write_value(&ContextHandle::default()).unwrap();
                if create {
                    e.write_value(&None::<u32>).unwrap();
                }
                e.write_value(&status).unwrap();
            }
        }
        Ok(())
    }

    fn query_info(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let _class: RrpString = d.read_value()?;
        let Some((path, _)) = self.handle(&key) else {
            e.write_value(&RrpString::default()).unwrap();
            for _ in 0..7 {
                e.write_value(&0u32).unwrap();
            }
            e.write_value(&FileTime::default()).unwrap();
            e.write_value(&INVALID_HANDLE).unwrap();
            return Ok(());
        };
        let keys = self.keys.lock().unwrap();
        let children = Self::children(&keys, &path);
        let values = &keys[&path].values;
        let chars = |s: &str| u32::try_from(s.encode_utf16().count()).unwrap();
        let count = |n: usize| u32::try_from(n).unwrap();
        e.write_value(&RrpString::new("")).unwrap();
        e.write_value(&count(children.len())).unwrap();
        e.write_value(&children.iter().map(|c| chars(&keys[c].name)).max().unwrap_or(0))
            .unwrap();
        e.write_value(&0u32).unwrap();
        e.write_value(&count(values.len())).unwrap();
        e.write_value(&values.iter().map(|v| chars(&v.0)).max().unwrap_or(0))
            .unwrap();
        e.write_value(&values.iter().map(|v| count(v.2.len())).max().unwrap_or(0))
            .unwrap();
        e.write_value(&count(SECURITY_DESCRIPTOR_SIZE)).unwrap();
        e.write_value(&LAST_WRITE).unwrap();
        e.write_value(&error::SUCCESS).unwrap();
        Ok(())
    }

    fn enum_key(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let index: u32 = d.read_value()?;
        let _name: RrpString = d.read_value()?;
        let class: Option<RrpString> = d.read_value()?;
        let time: Option<FileTime> = d.read_value()?;
        let mut keys = self.keys.lock().unwrap();
        let path = self.handle(&key).map(|(path, _)| path).unwrap_or_default();
        if index == 1 {
            let mut meanwhile = self.meanwhile.lock().unwrap();
            if let Some(change) = meanwhile.take_if(|m| m.listed == path) {
                keys.retain(|k, _| !change.deleted.contains(k));
                for (parent, name) in &change.created {
                    Self::insert(&mut keys, parent, name);
                }
            }
        }
        let is_deleted = !keys.contains_key(&path);
        let child = self.handle(&key).and_then(|(path, granted_access)| {
            if granted(granted_access, access::KEY_ENUMERATE_SUB_KEYS) {
                Self::children(&keys, &path).get(index as usize).cloned()
            } else {
                None
            }
        });
        match child {
            Some(child) => {
                e.write_value(&RrpString::new(&keys[&child].name)).unwrap();
                e.write_value(&class.map(|_| RrpString::new(""))).unwrap();
                e.write_value(&time.map(|_| LAST_WRITE)).unwrap();
                e.write_value(&error::SUCCESS).unwrap();
            }
            None => {
                e.write_value(&RrpString::default()).unwrap();
                e.write_value(&class).unwrap();
                e.write_value(&time).unwrap();
                e.write_value(&if is_deleted {
                    error::KEY_DELETED
                } else {
                    error::NO_MORE_ITEMS
                })
                .unwrap();
            }
        }
        Ok(())
    }

    /// `BaseRegEnumValue` (`enumerate`) or `BaseRegQueryValue`.
    fn read_value(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder, enumerate: bool) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let (index, name) = if enumerate {
            let index: u32 = d.read_value()?;
            let _name: RrpString = d.read_value()?;
            (index, String::new())
        } else {
            (0, d.read_value::<RrpString>()?.to_string_lossy())
        };
        let _type: Option<u32> = d.read_value()?;
        let buffer: Option<ConformantVaryingArray<u8>> = d.read_value()?;
        let room = d.read_value::<Option<u32>>()?.unwrap_or(0);
        let _len: Option<u32> = d.read_value()?;
        assert_eq!(
            buffer.map(|b| b.max_count),
            Some(room as usize),
            "the buffer is lpcbData long"
        );
        let value = self.handle(&key).and_then(|(path, _)| {
            let keys = self.keys.lock().unwrap();
            let values = &keys.get(&path)?.values;
            if enumerate {
                values.get(index as usize).cloned()
            } else {
                values.iter().find(|v| v.0.eq_ignore_ascii_case(&name)).cloned()
            }
        });
        let buffer = |items: Vec<u8>| ConformantVaryingArray {
            max_count: room as usize,
            offset: 0,
            items,
        };
        let (value_name, value_type, data, needed, result) = match value {
            None if enumerate => (String::new(), 0, Vec::new(), 0, error::NO_MORE_ITEMS),
            None => (String::new(), 0, Vec::new(), 0, error::FILE_NOT_FOUND),
            Some((name, value_type, data)) => {
                let needed = u32::try_from(data.len()).unwrap();
                if needed > room {
                    (name, value_type, Vec::new(), needed, error::MORE_DATA)
                } else {
                    (name, value_type, data, needed, error::SUCCESS)
                }
            }
        };
        if enumerate {
            e.write_value(&RrpString::new(&value_name)).unwrap();
        }
        let len = u32::try_from(data.len()).unwrap();
        e.write_value(&Some(value_type)).unwrap();
        e.write_value(&Some(buffer(data))).unwrap();
        e.write_value(&Some(needed)).unwrap();
        e.write_value(&Some(len)).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn set_value(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let name = d.read_value::<RrpString>()?.to_string_lossy();
        let value_type: u32 = d.read_value()?;
        let data: Vec<u8> = d.read_value()?;
        let size: u32 = d.read_value()?;
        assert_eq!(size as usize, data.len(), "cbData");
        let result = match self.handle(&key) {
            None => INVALID_HANDLE,
            Some((_, granted_access)) if !granted(granted_access, access::KEY_SET_VALUE) => error::ACCESS_DENIED,
            Some(_) if self.protected_value.lock().unwrap().as_deref() == Some(name.to_lowercase().as_str()) => {
                error::ACCESS_DENIED
            }
            Some((path, _)) => {
                let mut keys = self.keys.lock().unwrap();
                let key = keys.get_mut(&path).unwrap();
                if key.link.is_some() {
                    self.link_changes.fetch_add(1, Ordering::SeqCst);
                }
                let values = &mut key.values;
                match values.iter_mut().find(|v| v.0.eq_ignore_ascii_case(&name)) {
                    // The case that is there stays.
                    Some(v) => (v.1, v.2) = (value_type, data),
                    None => values.push((name, value_type, data)),
                }
                error::SUCCESS
            }
        };
        e.write_value(&result).unwrap();
        Ok(())
    }

    /// `BaseRegDeleteKey`, or `BaseRegDeleteValue` (`value`).
    fn delete(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder, value: bool) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let name = d.read_value::<RrpString>()?.to_string_lossy();
        let handle = self.handle(&key);
        let mut keys = self.keys.lock().unwrap();
        let result = match handle {
            None => INVALID_HANDLE,
            Some((_, granted_access)) if value && !granted(granted_access, access::KEY_SET_VALUE) => {
                error::ACCESS_DENIED
            }
            Some(_) if value && self.keeps_values.load(Ordering::SeqCst) => error::ACCESS_DENIED,
            Some((path, _)) if value => {
                let key = keys.get_mut(&path).unwrap();
                if key.link.is_some() {
                    self.link_changes.fetch_add(1, Ordering::SeqCst);
                }
                let values = &mut key.values;
                let before = values.len();
                values.retain(|v| !v.0.eq_ignore_ascii_case(&name));
                if values.len() < before {
                    error::SUCCESS
                } else {
                    error::FILE_NOT_FOUND
                }
            }
            Some((path, _)) => {
                assert!(!name.is_empty(), "the key of the handle itself");
                let mut target = format!("{path}\\{}", name.to_lowercase());
                // As Windows does: it follows a link, and does not find one without a target.
                if let Some(link) = keys.get(&target).and_then(|k| k.link.clone()) {
                    self.link_changes.fetch_add(1, Ordering::SeqCst);
                    target = link;
                }
                if !keys.contains_key(&target) {
                    error::FILE_NOT_FOUND
                } else if self.protected_key.lock().unwrap().as_ref() == Some(&target) {
                    error::ACCESS_DENIED
                } else if !Self::children(&keys, &target).is_empty() {
                    // A key with subkeys is not deleted.
                    error::ACCESS_DENIED
                } else {
                    keys.remove(&target);
                    error::SUCCESS
                }
            }
        };
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn key_security(&self, d: &mut NdrDecoder<'_>, e: &mut NdrEncoder) -> Result<(), DecodeError> {
        let key: ContextHandle = d.read_value()?;
        let information: u32 = d.read_value()?;
        let request: RpcSecurityDescriptor = d.read_value()?;
        assert_eq!(information, security_information::OWNER | security_information::DACL);
        let size = u32::try_from(SECURITY_DESCRIPTOR_SIZE).unwrap();
        let room = request.cb_in;
        let descriptor = |items: Vec<u8>, cb_out: u32| RpcSecurityDescriptor {
            security_descriptor: Some(ConformantVaryingArray {
                max_count: room as usize,
                offset: 0,
                items,
            }),
            cb_in: size,
            cb_out,
        };
        let (descriptor, result) = if self.handle(&key).is_none() {
            (RpcSecurityDescriptor::default(), INVALID_HANDLE)
        } else if room < size {
            (descriptor(Vec::new(), 0), error::INSUFFICIENT_BUFFER)
        } else {
            (descriptor(security_descriptor(), size), error::SUCCESS)
        };
        e.write_value(&descriptor).unwrap();
        e.write_value(&result).unwrap();
        Ok(())
    }

    fn dispatch(&self, syntax: NdrSyntax, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let mut e = NdrEncoder::new(syntax);
        let status_of = |known: bool| if known { error::SUCCESS } else { INVALID_HANDLE };
        match opnum {
            OPNUM_OPEN_CLASSES_ROOT
            | OPNUM_OPEN_CURRENT_USER
            | OPNUM_OPEN_CURRENT_CONFIG
            | OPNUM_OPEN_LOCAL_MACHINE
            | OPNUM_OPEN_USERS => {
                let _server: Option<u16> = d.read_value()?;
                let wanted: u32 = d.read_value()?;
                let root = match opnum {
                    OPNUM_OPEN_CLASSES_ROOT => "hkcr",
                    OPNUM_OPEN_CURRENT_USER => "hkcu",
                    OPNUM_OPEN_CURRENT_CONFIG => "hkcc",
                    OPNUM_OPEN_USERS => "hku",
                    _ => "hklm",
                };
                e.write_value(&self.open_handle(root.to_owned(), wanted)).unwrap();
                e.write_value(&error::SUCCESS).unwrap();
            }
            OPNUM_BASE_REG_CLOSE_KEY => {
                let key: ContextHandle = d.read_value()?;
                let closed = self.handles.lock().unwrap().remove(&key.uuid).is_some();
                e.write_value(&ContextHandle::default()).unwrap();
                e.write_value(&status_of(closed)).unwrap();
            }
            OPNUM_BASE_REG_OPEN_KEY => self.open_or_create(&mut d, &mut e, false)?,
            OPNUM_BASE_REG_CREATE_KEY => self.open_or_create(&mut d, &mut e, true)?,
            OPNUM_BASE_REG_QUERY_INFO_KEY => self.query_info(&mut d, &mut e)?,
            OPNUM_BASE_REG_ENUM_KEY => self.enum_key(&mut d, &mut e)?,
            OPNUM_BASE_REG_ENUM_VALUE => self.read_value(&mut d, &mut e, true)?,
            OPNUM_BASE_REG_QUERY_VALUE => self.read_value(&mut d, &mut e, false)?,
            OPNUM_BASE_REG_SET_VALUE => self.set_value(&mut d, &mut e)?,
            OPNUM_BASE_REG_DELETE_VALUE => self.delete(&mut d, &mut e, true)?,
            OPNUM_BASE_REG_DELETE_KEY => self.delete(&mut d, &mut e, false)?,
            OPNUM_BASE_REG_GET_KEY_SECURITY => self.key_security(&mut d, &mut e)?,
            OPNUM_BASE_REG_GET_VERSION => {
                let key: ContextHandle = d.read_value()?;
                e.write_value(&5u32).unwrap();
                e.write_value(&status_of(self.handle(&key).is_some())).unwrap();
            }
            OPNUM_BASE_REG_FLUSH_KEY => {
                let key: ContextHandle = d.read_value()?;
                e.write_value(&status_of(self.handle(&key).is_some())).unwrap();
            }
            _ => return Ok(Vec::new()),
        }
        Ok(e.into_inner())
    }
}

/// A self-relative security descriptor (revision 1, `SE_SELF_RELATIVE`), padded with a pattern.
fn security_descriptor() -> Vec<u8> {
    let mut sd = vec![1, 0, 0x00, 0x80];
    sd.resize(SECURITY_DESCRIPTOR_SIZE, 0);
    for (i, b) in sd.iter_mut().enumerate().skip(20) {
        *b = u8::try_from(i % 253).unwrap();
    }
    sd
}

impl Service for Winreg {
    fn interface(&self) -> SyntaxId {
        WINREG
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        match self.dispatch(call.syntax, opnum, stub) {
            Ok(response) if response.is_empty() => Err(status::NCA_S_OP_RNG_ERROR),
            Ok(_) if opnum == OPNUM_BASE_REG_DELETE_VALUE && self.faults_after_deletion.load(Ordering::SeqCst) => {
                Err(status::RPC_X_BAD_STUB_DATA)
            }
            Ok(response) => Ok(response),
            Err(_) => Err(status::RPC_X_BAD_STUB_DATA),
        }
    }
}

fn status_of(error: Error) -> u32 {
    match error {
        Error::Status { status, .. } => status,
        other => panic!("expected a status, got {other:?}"),
    }
}

fn names(keys: Vec<SubKey>) -> Vec<String> {
    keys.into_iter().map(|k| k.name).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn winreg_against_the_test_server() {
    let winreg = Arc::new(Winreg::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&winreg) as Arc<dyn Service>]);
    let server = Server::new(services, config);

    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![WINREG])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        assert_eq!(
            rpc.context(&WINREG).unwrap().syntax,
            if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 }
        );
        let reg = RegistryClient::new(rpc);

        let hklm = reg.open_local_machine(access::MAXIMUM_ALLOWED).await.unwrap();
        assert_eq!(reg.version(&hklm).await.unwrap(), 5);
        assert_eq!(names(reg.sub_keys(&hklm).await.unwrap()), ["SOFTWARE", "SYSTEM"]);

        // Reads, with the case of the path ignored.
        let app = reg
            .open_key(&hklm, "software\\CONTOSO\\App", access::KEY_READ)
            .await
            .unwrap();
        let info = reg.query_info(&app).await.unwrap();
        assert_eq!((info.sub_keys, info.values, info.max_value_len), (0, 7, 5000));
        assert_eq!(info.max_value_name_len, 10, "InstallDir");
        assert_eq!(info.last_write_time, LAST_WRITE);
        assert_eq!(
            reg.query_value(&app, "").await.unwrap(),
            RegValue::String("default".to_owned())
        );
        assert_eq!(reg.query_value(&app, "count").await.unwrap(), RegValue::Dword(42));
        assert_eq!(reg.query_value(&app, "Blob").await.unwrap(), RegValue::Binary(blob()));
        let values = reg.values(&app).await.unwrap();
        let value_names: Vec<&str> = values.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            value_names,
            ["", "Version", "InstallDir", "Count", "Big", "Paths", "Blob"]
        );
        assert_eq!(
            values[2].1,
            RegValue::ExpandString("%ProgramFiles%\\Contoso".to_owned())
        );
        assert_eq!(values[4].1, RegValue::Qword(0x0123_4567_89AB_CDEF));
        assert_eq!(
            values[5].1,
            RegValue::MultiString(vec!["C:\\a".to_owned(), "D:\\b".to_owned()])
        );
        assert_eq!(values[6].1, RegValue::Binary(blob()));
        let missing = reg.query_value(&app, "Missing").await.unwrap_err();
        assert_eq!(status_of(missing), error::FILE_NOT_FOUND);
        let missing = reg
            .open_key(&hklm, "SOFTWARE\\Nope", access::KEY_READ)
            .await
            .unwrap_err();
        assert_eq!(status_of(missing), error::FILE_NOT_FOUND);

        // KEY_READ does not set values.
        let denied = reg.set_value(&app, "Count", &RegValue::Dword(1)).await.unwrap_err();
        assert_eq!(status_of(denied), error::ACCESS_DENIED);
        // The security descriptor takes a second call: 600 bytes, 512 at first.
        let sd = reg
            .key_security(&app, security_information::OWNER | security_information::DACL)
            .await
            .unwrap();
        assert_eq!(sd, security_descriptor());
        reg.close_key(&app).await.unwrap();
        // A closed handle is gone.
        assert_eq!(status_of(reg.version(&app).await.unwrap_err()), INVALID_HANDLE);

        // Create, write, flush, read back, delete.
        let software = reg.open_key(&hklm, "SOFTWARE", access::MAXIMUM_ALLOWED).await.unwrap();
        let parent = if ndr64 { "Test64" } else { "Test20" };
        let path = format!("{parent}\\Child");
        let (child, created) = reg
            .create_key(&software, &path, key_options::NON_VOLATILE, access::MAXIMUM_ALLOWED)
            .await
            .unwrap();
        assert_eq!(created, disposition::CREATED_NEW_KEY);
        let (again, opened) = reg
            .create_key(&software, &path, key_options::NON_VOLATILE, access::KEY_READ)
            .await
            .unwrap();
        assert_eq!(opened, disposition::OPENED_EXISTING_KEY);
        reg.close_key(&again).await.unwrap();
        for (name, value) in [
            ("Name", RegValue::String("ironmsrpc".to_owned())),
            ("Large", RegValue::Binary(vec![7; 3000])),
            ("Number", RegValue::Dword(7)),
        ] {
            reg.set_value(&child, name, &value).await.unwrap();
        }
        reg.set_value(&child, "Number", &RegValue::Dword(8)).await.unwrap();
        reg.flush_key(&child).await.unwrap();
        assert_eq!(reg.query_value(&child, "Number").await.unwrap(), RegValue::Dword(8));
        assert_eq!(reg.values(&child).await.unwrap().len(), 3);
        reg.delete_value(&child, "Large").await.unwrap();
        let gone = reg.delete_value(&child, "Large").await.unwrap_err();
        assert_eq!(status_of(gone), error::FILE_NOT_FOUND);
        reg.close_key(&child).await.unwrap();

        assert!(names(reg.sub_keys(&software).await.unwrap()).contains(&parent.to_owned()));
        // A key with subkeys stays.
        let denied = reg.delete_key(&software, parent).await.unwrap_err();
        assert_eq!(status_of(denied), error::ACCESS_DENIED);
        let parent_key = reg.open_key(&software, parent, access::MAXIMUM_ALLOWED).await.unwrap();
        reg.delete_key(&parent_key, "child").await.unwrap();
        reg.close_key(&parent_key).await.unwrap();
        reg.delete_key(&software, parent).await.unwrap();
        assert_eq!(names(reg.sub_keys(&software).await.unwrap()), ["Contoso", "Microsoft"]);
        reg.close_key(&software).await.unwrap();
        reg.close_key(&hklm).await.unwrap();

        let hku = reg.open_users(access::KEY_READ).await.unwrap();
        assert_eq!(names(reg.sub_keys(&hku).await.unwrap()), [".DEFAULT"]);
        reg.close_key(&hku).await.unwrap();
        for root in [
            reg.open_classes_root(access::KEY_READ).await,
            reg.open_current_user(access::KEY_READ).await,
            reg.open_current_config(access::KEY_READ).await,
        ] {
            let root = root.unwrap();
            assert!(reg.sub_keys(&root).await.unwrap().is_empty());
            reg.close_key(&root).await.unwrap();
        }
        reg.into_rpc().close().await.unwrap();
    }
    assert!(winreg.handles.lock().unwrap().is_empty(), "every handle closed");
    assert!(winreg.calls.load(Ordering::Relaxed) > 50);
}

/// Answers every call with the stub that a function makes of the request, and counts them.
struct Scripted {
    calls: AtomicU32,
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
}

impl Service for Scripted {
    fn interface(&self) -> SyntaxId {
        WINREG
    }

    fn call(&self, call: &CallInfo<'_>, _opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let mut e = NdrEncoder::new(call.syntax);
        (self.answer)(&mut NdrDecoder::new(call.syntax, stub), &mut e);
        Ok(e.into_inner())
    }
}

async fn scripted(
    answer: fn(&mut NdrDecoder<'_>, &mut NdrEncoder),
) -> (RegistryClient<StreamTransport<DuplexStream>>, Arc<Scripted>) {
    let service = Arc::new(Scripted {
        calls: AtomicU32::new(0),
        answer,
    });
    let services = Services::new(vec![Arc::clone(&service) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![WINREG])).unwrap();
    let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
    (RegistryClient::new(rpc), service)
}

/// A server that always wants one byte more: the client followed it for thousands of calls, or millions.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_always_wants_more() {
    let (client, service) = scripted(|d, e| {
        let _key: ContextHandle = d.read_value().unwrap();
        let _information: u32 = d.read_value().unwrap();
        let mut descriptor: RpcSecurityDescriptor = d.read_value().unwrap();
        descriptor.cb_in += 1;
        e.write_value(&descriptor).unwrap();
        e.write_value(&error::INSUFFICIENT_BUFFER).unwrap();
    })
    .await;
    let handle = ContextHandle::default();
    let asking = client.key_security(&handle, 4);
    let error = tokio::time::timeout(std::time::Duration::from_secs(20), asking)
        .await
        .expect("the client gives up");
    assert_eq!(status_of(error.unwrap_err()), error::INSUFFICIENT_BUFFER);
    assert!(service.calls.load(Ordering::Relaxed) < 30);
}

/// A client of `winreg`, and `SOFTWARE` opened.
async fn software(
    winreg: &Arc<Winreg>,
    ndr64: bool,
) -> (
    RegistryClient<StreamTransport<DuplexStream>>,
    ContextHandle,
    ContextHandle,
) {
    let services = Services::new(vec![Arc::clone(winreg) as Arc<dyn Service>]);
    let server = Server::new(services, ConnectionConfig::new(Vec::new()));
    let binder = Binder::new(BindConfig::new(vec![WINREG]).with_ndr64(ndr64)).unwrap();
    let reg = RegistryClient::new(RpcClient::bind(server.connect_in_memory(), binder).await.unwrap());
    let hklm = reg.open_local_machine(access::MAXIMUM_ALLOWED).await.unwrap();
    let software = reg.open_key(&hklm, "SOFTWARE", access::MAXIMUM_ALLOWED).await.unwrap();
    (reg, hklm, software)
}

impl Winreg {
    /// `HKLM\SOFTWARE\Tree`, with subkeys at three levels, and `HKLM\SOFTWARE\Target`.
    fn plant(&self) {
        let mut keys = self.keys.lock().unwrap();
        for path in [
            "Tree\\A\\1",
            "Tree\\A\\2",
            "Tree\\A\\3\\Deep",
            "Tree\\B",
            "Tree\\C",
            "Target",
        ] {
            Self::insert(&mut keys, "hklm\\software", path);
        }
    }

    /// A link at `path` under `HKLM\SOFTWARE`, to a key beside it.
    fn plant_link(&self, path: &str, target: &str) {
        let mut keys = self.keys.lock().unwrap();
        let (link, _) = Self::insert(&mut keys, "hklm\\software", path);
        let data = format!(r"\Registry\Machine\SOFTWARE\{target}");
        let data = data.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let link = keys.get_mut(&link).unwrap();
        link.link = Some(format!("hklm\\software\\{}", target.to_lowercase()));
        link.values = vec![(SYMBOLIC_LINK_VALUE.to_owned(), value_type::LINK, data)];
    }

    /// The keys under `HKLM\SOFTWARE\Tree`, and it.
    fn tree(&self) -> Vec<String> {
        let keys = self.keys.lock().unwrap();
        keys.keys()
            .filter_map(|k| k.strip_prefix("hklm\\software\\"))
            .filter(|k| k.starts_with("tree"))
            .map(str::to_owned)
            .collect()
    }

    fn has(&self, path: &str) -> bool {
        self.keys.lock().unwrap().contains_key(path)
    }

    fn open_handles(&self) -> usize {
        self.handles.lock().unwrap().len()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_a_tree() {
    for ndr64 in [false, true] {
        let winreg = Arc::new(Winreg::new());
        let (reg, _, software) = software(&winreg, ndr64).await;
        winreg.plant();
        reg.delete_tree(&software, "tree").await.unwrap();
        assert_eq!(winreg.tree(), [""; 0]);
        assert!(winreg.has("hklm\\software\\target"));
        assert_eq!(winreg.open_handles(), 2, "handles left open");

        // No name, or one that the server would read as none: nothing is sent.
        let calls = winreg.calls.load(Ordering::SeqCst);
        for path in ["", "\\", "Tree\\", "\\Tree", "a\\\\b", "\0Tree"] {
            let refused = reg.delete_tree(&software, path).await;
            assert!(matches!(refused, Err(Error::Protocol(_))), "{path:?}: {refused:?}");
        }
        assert_eq!(winreg.calls.load(Ordering::SeqCst), calls);
        let missing = reg.delete_tree(&software, "Nope").await.unwrap_err();
        assert_eq!(status_of(missing), error::FILE_NOT_FOUND);
    }
}

/// A link is neither followed nor changed, and no call that could do so is sent for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_tree_with_a_link() {
    for ndr64 in [false, true] {
        // The key to delete, the link that stops it, and what is left: the last subkeys go first.
        for (path, link, left) in [
            ("Tree", r"Tree\Link", 9),
            ("Tree", r"Tree\0Link", 2),
            ("Tree", r"Tree\B\Link", 8),
            (r"Tree\Link", r"Tree\Link", 9),
        ] {
            for target in ["Target", "Nowhere"] {
                let winreg = Arc::new(Winreg::new());
                let (reg, _, software) = software(&winreg, ndr64).await;
                winreg.plant();
                winreg.plant_link(link, target);
                let full = format!("hklm\\software\\{}", link.to_lowercase());
                let before = winreg.keys.lock().unwrap()[&full].values.clone();
                let result = reg.delete_tree(&software, path).await;
                let expected = format!("{link} is a symbolic link");
                assert!(
                    matches!(&result, Err(Error::Protocol(reason)) if reason.starts_with(&expected)),
                    "{result:?}"
                );
                assert_eq!(winreg.link_changes.load(Ordering::SeqCst), 0);
                assert!(winreg.has("hklm\\software\\target"));
                assert_eq!(winreg.tree().len(), left, "{:?}", winreg.tree());
                assert_eq!(winreg.keys.lock().unwrap()[&full].values, before);
                assert_eq!(winreg.open_handles(), 2, "handles left open");
            }
        }

        // One without its value looks like a key: the server does not find it, but it is there.
        let winreg = Arc::new(Winreg::new());
        let (reg, _, software) = software(&winreg, ndr64).await;
        winreg.plant_link(r"Tree\Link", "Nowhere");
        let full = "hklm\\software\\tree\\link";
        winreg.keys.lock().unwrap().get_mut(full).unwrap().values.clear();
        let result = reg.delete_tree(&software, "Tree").await;
        assert!(
            matches!(&result, Err(Error::Protocol(reason)) if reason.starts_with(r"Tree\Link is")),
            "{result:?}"
        );
        assert!(winreg.has(full));
        assert_eq!(winreg.open_handles(), 2, "handles left open");

        // Opened itself, or followed.
        winreg.plant();
        winreg.plant_link(r"Tree\Link", "Target");
        let options = key_options::OPEN_LINK;
        let link = reg.open_key_with_options(&software, r"Tree\Link", options, access::KEY_READ);
        let link = link.await.unwrap();
        let target = reg.query_value_data(&link, SYMBOLIC_LINK_VALUE).await.unwrap();
        assert_eq!(target.value_type, value_type::LINK);
        reg.close_key(&link).await.unwrap();
        let followed = reg.open_key(&software, r"Tree\Link", access::KEY_READ).await.unwrap();
        assert!(reg.values(&followed).await.unwrap().is_empty());
        reg.close_key(&followed).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_a_tree_that_changes() {
    let winreg = Arc::new(Winreg::new());
    let (reg, _, software) = software(&winreg, false).await;
    let paths = |names: &[&str]| -> Vec<String> { names.iter().map(|n| format!("hklm\\software\\{n}")).collect() };

    // Somebody deletes the first subkey during the listing, which then misses the next one, and creates another.
    for listed in ["tree", "tree\\a"] {
        winreg.plant();
        *winreg.meanwhile.lock().unwrap() = Some(Meanwhile {
            listed: format!("hklm\\software\\{listed}"),
            deleted: paths(&["tree\\a", "tree\\a\\1", "tree\\a\\2", "tree\\a\\3", "tree\\a\\3\\deep"]),
            created: vec![("hklm\\software\\tree".to_owned(), "0New\\Child".to_owned())],
        });
        reg.delete_tree(&software, "Tree").await.unwrap();
        assert!(winreg.meanwhile.lock().unwrap().is_none(), "{listed}");
        assert_eq!(winreg.tree(), [""; 0]);
        assert_eq!(winreg.open_handles(), 2);
    }

    // A key that the server does not delete ends it, and what is above stays.
    winreg.plant();
    *winreg.protected_key.lock().unwrap() = Some("hklm\\software\\tree\\a\\2".to_owned());
    let refused = reg.delete_tree(&software, "Tree").await.unwrap_err();
    assert_eq!(status_of(refused), error::ACCESS_DENIED);
    assert!(winreg.has("hklm\\software\\tree\\a\\2"));
    assert_eq!(winreg.open_handles(), 2, "handles left open");
}

/// 512 levels are deleted; a server that has a subkey in every key does not keep the client for ever.
#[tokio::test(flavor = "multi_thread")]
async fn delete_a_deep_tree() {
    let winreg = Arc::new(Winreg::new());
    let (reg, _, software) = software(&winreg, false).await;
    let deep = |levels: usize| vec!["tree"; levels].join("\\");
    Winreg::insert(&mut winreg.keys.lock().unwrap(), "hklm\\software", &deep(512));
    reg.delete_tree(&software, "tree").await.unwrap();
    assert_eq!(winreg.tree(), [""; 0]);

    Winreg::insert(&mut winreg.keys.lock().unwrap(), "hklm\\software", &deep(513));
    let refused = reg.delete_tree(&software, "tree").await;
    assert!(matches!(refused, Err(Error::Protocol(_))), "{refused:?}");
    assert_eq!(winreg.open_handles(), 2, "handles left open");
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_a_value() {
    for ndr64 in [false, true] {
        let winreg = Arc::new(Winreg::new());
        let (reg, _, software) = software(&winreg, ndr64).await;
        let names = || -> Vec<String> {
            let keys = winreg.keys.lock().unwrap();
            let values = keys["hklm\\software\\contoso\\app"].values.iter();
            values.map(|v| v.0.clone()).collect()
        };
        let rights = access::KEY_QUERY_VALUE | access::KEY_SET_VALUE;
        let app = reg.open_key(&software, "Contoso\\App", rights).await.unwrap();

        // The type and the bytes stay, also those of a string without terminator.
        let odd = RegValue::Other {
            value_type: value_type::EXPAND_SZ,
            data: vec![b'a', 0, b'b'],
        };
        reg.set_value(&app, "Odd", &odd).await.unwrap();
        reg.rename_value(&app, "odd", "Strange").await.unwrap();
        let data = reg.query_value_data(&app, "Strange").await.unwrap();
        assert_eq!((data.value_type, data.data.as_slice()), (2, &[b'a', 0, b'b'][..]));
        reg.rename_value(&app, "Blob", "Large").await.unwrap();
        assert_eq!(reg.query_value(&app, "Large").await.unwrap(), RegValue::Binary(blob()));
        let before = ["", "Version", "InstallDir", "Count", "Big", "Paths", "Strange", "Large"];
        assert_eq!(names(), before);

        let exists = reg.rename_value(&app, "Count", "VERSION").await.unwrap_err();
        assert_eq!(status_of(exists), error::ALREADY_EXISTS);
        let missing = reg.rename_value(&app, "Nope", "New").await.unwrap_err();
        assert_eq!(status_of(missing), error::FILE_NOT_FOUND);
        let calls = winreg.calls.load(Ordering::SeqCst);
        reg.rename_value(&app, "Count", "Count").await.unwrap();
        assert!(matches!(
            reg.rename_value(&app, "Count", "a\0b").await,
            Err(Error::Protocol(_))
        ));
        assert_eq!(winreg.calls.load(Ordering::SeqCst), calls);

        // The old value cannot be deleted: there are not two of them.
        winreg.keeps_values.store(true, Ordering::SeqCst);
        let refused = reg.rename_value(&app, "Count", "COUNT").await.unwrap_err();
        assert_eq!(status_of(refused), error::ACCESS_DENIED);
        winreg.keeps_values.store(false, Ordering::SeqCst);
        reg.delete_value(&app, "ironmsrpc-rename-0").await.unwrap();
        assert_eq!(names(), before);

        // Only the case changes, and the name of a copy is taken.
        reg.set_value(&app, "IronMsrpc-Rename-0", &RegValue::Dword(1))
            .await
            .unwrap();
        reg.rename_value(&app, "Count", "COUNT").await.unwrap();
        reg.delete_value(&app, "ironmsrpc-rename-0").await.unwrap();
        assert_eq!(names().last().unwrap(), "COUNT");
        assert_eq!(names().len(), before.len());
        assert_eq!(reg.query_value(&app, "count").await.unwrap(), RegValue::Dword(42));

        // The value cannot be written again: its copy is what is left of it.
        *winreg.protected_value.lock().unwrap() = Some("count".to_owned());
        let refused = reg.rename_value(&app, "COUNT", "Count").await.unwrap_err();
        assert_eq!(status_of(refused), error::ACCESS_DENIED);
        let copy = reg.query_value(&app, "ironmsrpc-rename-0").await.unwrap();
        assert_eq!(copy, RegValue::Dword(42));
        reg.close_key(&app).await.unwrap();
        assert_eq!(winreg.open_handles(), 2);
    }
}

/// Without the server's word that the old value is still there, the copy of it is not deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_rename_with_a_fault_loses_nothing() {
    for to in ["Number", "COUNT"] {
        let winreg = Arc::new(Winreg::new());
        let (reg, _, software) = software(&winreg, false).await;
        let app = reg
            .open_key(&software, "Contoso\\App", access::MAXIMUM_ALLOWED)
            .await
            .unwrap();
        winreg.faults_after_deletion.store(true, Ordering::SeqCst);
        let failed = reg.rename_value(&app, "Count", to).await;
        assert!(matches!(failed, Err(Error::Fault { .. })), "{failed:?}");
        let keys = winreg.keys.lock().unwrap();
        let mut values = keys["hklm\\software\\contoso\\app"].values.iter();
        assert!(values.any(|v| v.1 == value_type::DWORD && v.2 == [42, 0, 0, 0]), "{to}");
    }
}
