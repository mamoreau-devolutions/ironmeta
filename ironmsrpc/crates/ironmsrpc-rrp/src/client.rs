//! The winreg calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport, check_entries};

use crate::stubs::{
    KeyInfo, OPNUM_BASE_REG_CLOSE_KEY, OPNUM_BASE_REG_CREATE_KEY, OPNUM_BASE_REG_DELETE_KEY,
    OPNUM_BASE_REG_DELETE_VALUE, OPNUM_BASE_REG_ENUM_KEY, OPNUM_BASE_REG_ENUM_VALUE, OPNUM_BASE_REG_FLUSH_KEY,
    OPNUM_BASE_REG_GET_KEY_SECURITY, OPNUM_BASE_REG_GET_VERSION, OPNUM_BASE_REG_OPEN_KEY,
    OPNUM_BASE_REG_QUERY_INFO_KEY, OPNUM_BASE_REG_QUERY_VALUE, OPNUM_BASE_REG_SET_VALUE, OPNUM_OPEN_CLASSES_ROOT,
    OPNUM_OPEN_CURRENT_CONFIG, OPNUM_OPEN_CURRENT_USER, OPNUM_OPEN_LOCAL_MACHINE, OPNUM_OPEN_USERS, RegValue, SubKey,
    ValueData, WINREG, create_key_response, create_key_stub, enum_key_response, enum_key_stub, enum_value_response,
    enum_value_stub, error, error_response, get_key_security_response, get_key_security_stub, get_version_response,
    key_and_name_stub, key_response, key_stub, open_key_with_options_stub, open_root_stub, query_info_key_response,
    query_info_key_stub, query_value_response, query_value_stub, set_value_stub,
};

/// The first room for value data; calls grow it to what the server asks for.
const FIRST_DATA_SIZE: u32 = 1024;
/// The most value data one call asks for.
const MAX_DATA_SIZE: u32 = 0x400_0000;

/// A remote registry client on a connection bound to [`WINREG`].
#[derive(Debug)]
pub struct RegistryClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

/// The next data size after `ERROR_MORE_DATA`, if the server asked for more. At least twice the last one: a server that
/// always wants a byte more would be asked millions of times.
fn grow(current: u32, needed: u32) -> Option<u32> {
    (needed > current && needed <= MAX_DATA_SIZE).then(|| needed.max(current.saturating_mul(2)).min(MAX_DATA_SIZE))
}

impl<T: Transport> RegistryClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&WINREG)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&WINREG, opnum, None, &stub).await?))
    }

    async fn open_root(&self, operation: &'static str, opnum: u16, desired_access: u32) -> Result<ContextHandle> {
        let (syntax, stub) = self.call(opnum, |s| open_root_stub(s, desired_access)).await?;
        let (key, status) = key_response(syntax, &stub)?;
        check(operation, status)?;
        Ok(key)
    }

    /// `OpenLocalMachine`: `HKEY_LOCAL_MACHINE`.
    pub async fn open_local_machine(&self, desired_access: u32) -> Result<ContextHandle> {
        self.open_root("OpenLocalMachine", OPNUM_OPEN_LOCAL_MACHINE, desired_access)
            .await
    }

    /// `OpenUsers`: `HKEY_USERS`.
    pub async fn open_users(&self, desired_access: u32) -> Result<ContextHandle> {
        self.open_root("OpenUsers", OPNUM_OPEN_USERS, desired_access).await
    }

    /// `OpenClassesRoot`: `HKEY_CLASSES_ROOT`.
    pub async fn open_classes_root(&self, desired_access: u32) -> Result<ContextHandle> {
        self.open_root("OpenClassesRoot", OPNUM_OPEN_CLASSES_ROOT, desired_access)
            .await
    }

    /// `OpenCurrentUser`: `HKEY_CURRENT_USER`, that of the account of the connection.
    pub async fn open_current_user(&self, desired_access: u32) -> Result<ContextHandle> {
        self.open_root("OpenCurrentUser", OPNUM_OPEN_CURRENT_USER, desired_access)
            .await
    }

    /// `OpenCurrentConfig`: `HKEY_CURRENT_CONFIG`.
    pub async fn open_current_config(&self, desired_access: u32) -> Result<ContextHandle> {
        self.open_root("OpenCurrentConfig", OPNUM_OPEN_CURRENT_CONFIG, desired_access)
            .await
    }

    /// `BaseRegOpenKey`: the subkey at `path` (with `\` separators) under `key`.
    pub async fn open_key(&self, key: &ContextHandle, path: &str, desired_access: u32) -> Result<ContextHandle> {
        self.open_key_with_options(key, path, 0, desired_access).await
    }

    /// `BaseRegOpenKey` with [`key_options`](crate::key_options):
    /// [`OPEN_LINK`](crate::key_options::OPEN_LINK) opens a symbolic link itself.
    pub async fn open_key_with_options(
        &self,
        key: &ContextHandle,
        path: &str,
        options: u32,
        desired_access: u32,
    ) -> Result<ContextHandle> {
        let (syntax, stub) = self
            .call(OPNUM_BASE_REG_OPEN_KEY, |s| {
                open_key_with_options_stub(s, key, path, options, desired_access)
            })
            .await?;
        let (key, status) = key_response(syntax, &stub)?;
        check("BaseRegOpenKey", status)?;
        Ok(key)
    }

    /// `BaseRegCloseKey`.
    pub async fn close_key(&self, key: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_BASE_REG_CLOSE_KEY, |s| key_stub(s, key)).await?;
        let (_, status) = key_response(syntax, &stub)?;
        check("BaseRegCloseKey", status)
    }

    /// `BaseRegQueryInfoKey`.
    pub async fn query_info(&self, key: &ContextHandle) -> Result<KeyInfo> {
        let (syntax, stub) = self
            .call(OPNUM_BASE_REG_QUERY_INFO_KEY, |s| query_info_key_stub(s, key))
            .await?;
        let (info, status) = query_info_key_response(syntax, &stub)?;
        check("BaseRegQueryInfoKey", status)?;
        Ok(info)
    }

    /// `BaseRegEnumKey` from index 0 until `ERROR_NO_MORE_ITEMS`: the subkeys of `key`.
    pub async fn sub_keys(&self, key: &ContextHandle) -> Result<Vec<SubKey>> {
        let mut keys = Vec::new();
        for index in 0.. {
            let (syntax, stub) = self
                .call(OPNUM_BASE_REG_ENUM_KEY, |s| enum_key_stub(s, key, index))
                .await?;
            let (sub_key, status) = enum_key_response(syntax, &stub)?;
            if status == error::NO_MORE_ITEMS {
                break;
            }
            check("BaseRegEnumKey", status)?;
            keys.push(sub_key);
            check_entries("BaseRegEnumKey", keys.len())?;
        }
        Ok(keys)
    }

    /// `BaseRegEnumValue` from index 0 until `ERROR_NO_MORE_ITEMS`: the names and values of `key`.
    pub async fn values(&self, key: &ContextHandle) -> Result<Vec<(String, RegValue)>> {
        let mut values = Vec::new();
        let mut size = FIRST_DATA_SIZE;
        let mut index = 0;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_BASE_REG_ENUM_VALUE, |s| enum_value_stub(s, key, index, size))
                .await?;
            let (name, data, status) = enum_value_response(syntax, &stub)?;
            match status {
                error::NO_MORE_ITEMS => return Ok(values),
                error::MORE_DATA => match grow(size, data.size) {
                    Some(bigger) => size = bigger,
                    None => {
                        return Err(Error::Status {
                            operation: "BaseRegEnumValue",
                            status,
                        });
                    }
                },
                _ => {
                    check("BaseRegEnumValue", status)?;
                    values.push((name, data.value()));
                    check_entries("BaseRegEnumValue", values.len())?;
                    index += 1;
                }
            }
        }
    }

    /// `BaseRegQueryValue`: the value `name` of `key` (`""` for the default value), with its type and data.
    pub async fn query_value_data(&self, key: &ContextHandle, name: &str) -> Result<ValueData> {
        let mut size = FIRST_DATA_SIZE;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_BASE_REG_QUERY_VALUE, |s| query_value_stub(s, key, name, size))
                .await?;
            let (data, status) = query_value_response(syntax, &stub)?;
            match (status, grow(size, data.size)) {
                (error::MORE_DATA, Some(bigger)) => size = bigger,
                _ => {
                    check("BaseRegQueryValue", status)?;
                    return Ok(data);
                }
            }
        }
    }

    /// `BaseRegQueryValue`, decoded.
    pub async fn query_value(&self, key: &ContextHandle, name: &str) -> Result<RegValue> {
        Ok(self.query_value_data(key, name).await?.value())
    }

    /// `BaseRegCreateKey`: opens `path` under `key`, creating the missing keys with `options` (of
    /// [`key_options`](crate::key_options)); the key and the [`disposition`](crate::disposition). `key` needs
    /// [`KEY_CREATE_SUB_KEY`](crate::access::KEY_CREATE_SUB_KEY).
    pub async fn create_key(
        &self,
        key: &ContextHandle,
        path: &str,
        options: u32,
        desired_access: u32,
    ) -> Result<(ContextHandle, u32)> {
        let (syntax, stub) = self
            .call(OPNUM_BASE_REG_CREATE_KEY, |s| {
                create_key_stub(s, key, path, options, desired_access)
            })
            .await?;
        let (key, disposition, status) = create_key_response(syntax, &stub)?;
        check("BaseRegCreateKey", status)?;
        Ok((key, disposition.unwrap_or_default()))
    }

    /// `BaseRegDeleteKey`: deletes the subkey `name` of `key`, which must have no subkeys of its own
    /// ([`delete_tree`](Self::delete_tree) deletes them too). The
    /// server does not delete a symbolic link by its name: it looks for the target.
    pub async fn delete_key(&self, key: &ContextHandle, name: &str) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_BASE_REG_DELETE_KEY, |s| key_and_name_stub(s, key, name))
            .await?;
        check("BaseRegDeleteKey", error_response(syntax, &stub)?)
    }

    /// `BaseRegSetValue` (with [`KEY_SET_VALUE`](crate::access::KEY_SET_VALUE)); `""` is the default value.
    pub async fn set_value(&self, key: &ContextHandle, name: &str, value: &RegValue) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_BASE_REG_SET_VALUE, |s| set_value_stub(s, key, name, value))
            .await?;
        check("BaseRegSetValue", error_response(syntax, &stub)?)
    }

    /// `BaseRegDeleteValue` (with [`KEY_SET_VALUE`](crate::access::KEY_SET_VALUE)).
    pub async fn delete_value(&self, key: &ContextHandle, name: &str) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_BASE_REG_DELETE_VALUE, |s| key_and_name_stub(s, key, name))
            .await?;
        check("BaseRegDeleteValue", error_response(syntax, &stub)?)
    }

    /// `BaseRegGetKeySecurity` (with `READ_CONTROL`, which [`KEY_READ`](crate::access::KEY_READ) holds): the
    /// key's self-relative security descriptor, with the parts [`security_information`](crate::security_information)
    /// asks for.
    pub async fn key_security(&self, key: &ContextHandle, security_information: u32) -> Result<Vec<u8>> {
        let mut size = 512;
        loop {
            let (syntax, stub) = self
                .call(OPNUM_BASE_REG_GET_KEY_SECURITY, |s| {
                    get_key_security_stub(s, key, security_information, size)
                })
                .await?;
            let (descriptor, status) = get_key_security_response(syntax, &stub)?;
            match (status, grow(size, descriptor.cb_in)) {
                (error::INSUFFICIENT_BUFFER, Some(bigger)) => size = bigger,
                _ => {
                    check("BaseRegGetKeySecurity", status)?;
                    return Ok(descriptor.security_descriptor.map(|sd| sd.items).unwrap_or_default());
                }
            }
        }
    }

    /// `BaseRegGetVersion`: the registry version of the server (5 on current Windows).
    pub async fn version(&self, key: &ContextHandle) -> Result<u32> {
        let (syntax, stub) = self.call(OPNUM_BASE_REG_GET_VERSION, |s| key_stub(s, key)).await?;
        let (version, status) = get_version_response(syntax, &stub)?;
        check("BaseRegGetVersion", status)?;
        Ok(version)
    }

    /// `BaseRegFlushKey`: writes the key's changes to disk.
    pub async fn flush_key(&self, key: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_BASE_REG_FLUSH_KEY, |s| key_stub(s, key)).await?;
        check("BaseRegFlushKey", error_response(syntax, &stub)?)
    }
}
