//! The winreg client against an in-memory registry implemented on the test server of ironmsrpc-server: the
//! request stubs as the server decodes them, the responses as the client decodes them, the `ERROR_MORE_DATA` and
//! `ERROR_INSUFFICIENT_BUFFER` retries, access checks, and NTLM with packet privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Binder, Credentials};
use ironmsrpc_core::{DecodeError, Uuid};
use ironmsrpc_ndr::{ConformantVaryingArray, ContextHandle, NdrDecoder, NdrEncoder, NdrSyntax};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_rrp::{
    FileTime, OPNUM_BASE_REG_CLOSE_KEY, OPNUM_BASE_REG_CREATE_KEY, OPNUM_BASE_REG_DELETE_KEY,
    OPNUM_BASE_REG_DELETE_VALUE, OPNUM_BASE_REG_ENUM_KEY, OPNUM_BASE_REG_ENUM_VALUE, OPNUM_BASE_REG_FLUSH_KEY,
    OPNUM_BASE_REG_GET_KEY_SECURITY, OPNUM_BASE_REG_GET_VERSION, OPNUM_BASE_REG_OPEN_KEY,
    OPNUM_BASE_REG_QUERY_INFO_KEY, OPNUM_BASE_REG_QUERY_VALUE, OPNUM_BASE_REG_SET_VALUE, OPNUM_OPEN_LOCAL_MACHINE,
    OPNUM_OPEN_USERS, RegValue, RegistryClient, RpcSecurityDescriptor, RrpString, SubKey, WINREG, access, disposition,
    error, key_options, security_information,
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
        };
        {
            let mut keys = registry.keys.lock().unwrap();
            for root in ["HKLM", "HKU"] {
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
        if create {
            let _class: RrpString = d.read_value()?;
            let options: u32 = d.read_value()?;
            assert_eq!(options, key_options::NON_VOLATILE);
        } else {
            let _options: u32 = d.read_value()?;
        }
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
        let keys = self.keys.lock().unwrap();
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
                e.write_value(&error::NO_MORE_ITEMS).unwrap();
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
            Some((path, _)) => {
                let mut keys = self.keys.lock().unwrap();
                let values = &mut keys.get_mut(&path).unwrap().values;
                match values.iter_mut().find(|v| v.0.eq_ignore_ascii_case(&name)) {
                    Some(v) => *v = (name, value_type, data),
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
            Some((path, _)) if value => {
                let values = &mut keys.get_mut(&path).unwrap().values;
                let before = values.len();
                values.retain(|v| !v.0.eq_ignore_ascii_case(&name));
                if values.len() < before {
                    error::SUCCESS
                } else {
                    error::FILE_NOT_FOUND
                }
            }
            Some((path, _)) => {
                let target = format!("{path}\\{}", name.to_lowercase());
                if !keys.contains_key(&target) {
                    error::FILE_NOT_FOUND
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
            OPNUM_OPEN_LOCAL_MACHINE | OPNUM_OPEN_USERS => {
                let _server: Option<u16> = d.read_value()?;
                let wanted: u32 = d.read_value()?;
                let root = if opnum == OPNUM_OPEN_USERS { "hku" } else { "hklm" };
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
