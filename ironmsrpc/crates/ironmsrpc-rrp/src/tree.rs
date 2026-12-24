//! What takes several calls: deleting a key with its subkeys, and renaming a value.

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, Transport};

use crate::client::RegistryClient;
use crate::stubs::{RegValue, SYMBOLIC_LINK_VALUE, access, error, key_options, value_type};

/// The levels that a registry has on Windows.
const MAX_DEPTH: usize = 512;
/// How many times the subkeys of a key are listed: somebody may delete or create some while they are listed.
const MAX_LISTINGS: u32 = 4;
/// How many names are tried for the copy of a value that is renamed.
const MAX_COPY_NAMES: u32 = 16;

/// A key whose subkeys are being deleted.
struct Level {
    name: String,
    handle: ContextHandle,
    /// The subkeys left to delete, from the last one.
    pending: Vec<String>,
    listings: u32,
}

/// Whether a call failed because its key is not there any more.
fn is_gone(error: &Error) -> bool {
    matches!(
        error,
        Error::Status {
            status: error::FILE_NOT_FOUND | error::KEY_DELETED,
            ..
        }
    )
}

/// `None` for a key or a value that is not there.
fn if_there<V>(result: Result<V>) -> Result<Option<V>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if is_gone(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The server stops reading a name at a null character: it would take the name for another one, or for none.
fn check_name(name: &str) -> Result<()> {
    if name.contains('\0') {
        return Err(Error::Protocol(String::from("a registry name has a null character")));
    }
    Ok(())
}

/// An error of its own: a status that says that there is no such key would pass for a key that is deleted.
fn is_link(path: &str) -> Error {
    Error::Protocol(format!(
        "{path} is a symbolic link, which the protocol cannot delete: it was left alone"
    ))
}

/// The path of the key `name` under the last level.
fn path_of(levels: &[Level], name: &str) -> String {
    let above = levels.iter().map(|level| level.name.as_str());
    above.chain([name]).collect::<Vec<_>>().join("\\")
}

/// Whether the registry may take two names for the same one.
fn same_name(a: &str, b: &str) -> bool {
    fn upper(name: &str) -> impl Iterator<Item = char> + '_ {
        name.chars().flat_map(char::to_uppercase)
    }
    upper(a).eq(upper(b))
}

/// Whether the server says that it did not do it. After another error, such as a fault, it may have.
fn is_refused(result: &Result<()>) -> bool {
    matches!(result, Err(Error::Status { .. }))
}

impl<T: Transport> RegistryClient<T> {
    /// Deletes the key at `path` under `key` with all its subkeys, from the bottom up.
    ///
    /// The protocol has no such call, so this is not atomic: after an error, or when the future is dropped, some of the
    /// subkeys are gone. It stops at the first key that the server refuses to delete, with the error of the server. A
    /// key that somebody else deletes meanwhile is no error, but `path` must exist at first. An empty path, or one with
    /// an empty part, is refused before any call: it would name `key` itself.
    ///
    /// A symbolic link is never followed or changed, and fails the call with an [`Error::Protocol`] that has its path,
    /// also when it is the key at `path`: the protocol cannot delete one ([MS-RRP] 3.1.1.11). The keys deleted before
    /// it stay deleted. A link in the middle of `path` is one that the caller chose, and the server follows it.
    ///
    /// The caller needs the rights to read, to list and to delete each key. `key` stays open.
    ///
    /// [MS-RRP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rrp/
    pub async fn delete_tree(&self, key: &ContextHandle, path: &str) -> Result<()> {
        check_name(path)?;
        if path.split('\\').any(str::is_empty) {
            return Err(Error::Protocol(String::from(
                "the path of a key to delete is empty or has an empty part",
            )));
        }
        let mut levels = Vec::new();
        let result = self.delete_levels(key, path, &mut levels).await;
        // Only after a failure is one still open. The failure matters more than that of closing it.
        while let Some(level) = levels.pop() {
            let _ = self.close_key(&level.handle).await;
        }
        result
    }

    async fn delete_levels(&self, key: &ContextHandle, path: &str, levels: &mut Vec<Level>) -> Result<()> {
        let top = self.enter(key, path.to_owned(), levels).await?;
        levels.push(top);
        while let Some(level) = levels.last_mut() {
            if let Some(name) = level.pending.pop() {
                let parent = level.handle;
                // An empty name would open, then delete, the parent.
                if name.is_empty() || name.contains('\\') {
                    return Err(Error::Protocol(format!("the server lists a subkey named {name:?}")));
                }
                if levels.len() >= MAX_DEPTH {
                    return Err(Error::Protocol(format!("a key has more than {MAX_DEPTH} levels")));
                }
                let child = if_there(self.enter(&parent, name, levels).await)?;
                levels.extend(child);
                continue;
            }
            let (name, handle) = (level.name.clone(), level.handle);
            let parent = match levels.len() {
                0 | 1 => *key,
                n => levels[n - 2].handle,
            };
            match self.delete_key(&parent, &name).await {
                Ok(()) => {}
                // Somebody else deleted it, or it is a link without its value, which cannot be told from a key before.
                Err(e) if is_gone(&e) => {
                    let options = key_options::OPEN_LINK;
                    let again = self.open_key_with_options(&parent, &name, options, access::KEY_QUERY_VALUE);
                    if let Some(there) = if_there(again.await)? {
                        let _ = self.close_key(&there).await;
                        let above = levels.len() - 1;
                        return Err(is_link(&path_of(&levels[..above], &name)));
                    }
                }
                // A subkey that came, or that the listing missed because another one went.
                Err(
                    refused @ Error::Status {
                        status: error::ACCESS_DENIED,
                        ..
                    },
                ) => {
                    if self.list_again(levels).await? {
                        continue;
                    }
                    return Err(refused);
                }
                Err(e) => return Err(e),
            }
            levels.pop();
            // The key is deleted: its handle is of no use, whatever the server says of it.
            let _ = self.close_key(&handle).await;
        }
        Ok(())
    }

    /// Opens a key and lists its subkeys; an error for a link.
    async fn enter(&self, parent: &ContextHandle, name: String, above: &[Level]) -> Result<Level> {
        let rights = access::KEY_QUERY_VALUE | access::KEY_ENUMERATE_SUB_KEYS;
        let handle = self
            .open_key_with_options(parent, &name, key_options::OPEN_LINK, rights)
            .await?;
        match self.look(&handle, &name, above).await {
            Ok(pending) => Ok(Level {
                name,
                handle,
                pending,
                listings: 1,
            }),
            Err(e) => {
                let _ = self.close_key(&handle).await;
                Err(e)
            }
        }
    }

    async fn look(&self, handle: &ContextHandle, name: &str, above: &[Level]) -> Result<Vec<String>> {
        let link = if_there(self.query_value_data(handle, SYMBOLIC_LINK_VALUE).await)?;
        if link.is_some_and(|link| link.value_type == value_type::LINK) {
            return Err(is_link(&path_of(above, name)));
        }
        self.names_of_sub_keys(handle).await
    }

    async fn names_of_sub_keys(&self, handle: &ContextHandle) -> Result<Vec<String>> {
        let keys = if_there(self.sub_keys(handle).await)?.unwrap_or_default();
        Ok(keys.into_iter().map(|key| key.name).collect())
    }

    /// Lists the subkeys of the last level again; whether there is something to try.
    async fn list_again(&self, levels: &mut [Level]) -> Result<bool> {
        let Some(level) = levels.last_mut().filter(|level| level.listings < MAX_LISTINGS) else {
            return Ok(false);
        };
        level.listings += 1;
        level.pending = self.names_of_sub_keys(&level.handle).await?;
        Ok(!level.pending.is_empty())
    }

    /// Renames the value `from` of `key` to `to`, with its type and its data as they are. The protocol has no such
    /// call: the value is written under its new name, then the old one is deleted.
    ///
    /// Fails with [`ALREADY_EXISTS`](error::ALREADY_EXISTS) if there is a value `to`. The same name is nothing to do,
    /// and no call. `""` is the default value of the key. `key` needs [`KEY_QUERY_VALUE`](access::KEY_QUERY_VALUE) and
    /// [`KEY_SET_VALUE`](access::KEY_SET_VALUE).
    ///
    /// For the registry, a name that differs only in case is the same one, and writing keeps the case that is there.
    /// The value is then deleted before it is written, with a copy beside it all the while, named
    /// `ironmsrpc-rename-<number>`: a connection that breaks in between leaves the copy.
    pub async fn rename_value(&self, key: &ContextHandle, from: &str, to: &str) -> Result<()> {
        check_name(from)?;
        check_name(to)?;
        if from == to {
            return Ok(());
        }
        let data = self.query_value_data(key, from).await?;
        let value = RegValue::Other {
            value_type: data.value_type,
            data: data.data,
        };
        if same_name(from, to) {
            return self.rename_case(key, from, to, &value).await;
        }
        self.check_free(key, to).await?;
        self.set_value(key, to, &value).await?;
        let deleted = self.delete_value(key, from).await;
        if is_refused(&deleted) {
            let _ = self.delete_value(key, to).await;
        }
        deleted
    }

    async fn check_free(&self, key: &ContextHandle, name: &str) -> Result<()> {
        match if_there(self.query_value_data(key, name).await)? {
            None => Ok(()),
            Some(_) => Err(Error::Status {
                operation: "RegistryClient::rename_value",
                status: error::ALREADY_EXISTS,
            }),
        }
    }

    async fn rename_case(&self, key: &ContextHandle, from: &str, to: &str, value: &RegValue) -> Result<()> {
        let mut number = 0;
        let copy = loop {
            let copy = format!("ironmsrpc-rename-{number}");
            match self.check_free(key, &copy).await {
                Ok(()) => break copy,
                Err(Error::Status {
                    status: error::ALREADY_EXISTS,
                    ..
                }) if number + 1 < MAX_COPY_NAMES => number += 1,
                Err(e) => return Err(e),
            }
        };
        self.set_value(key, &copy, value).await?;
        let deleted = self.delete_value(key, from).await;
        if is_refused(&deleted) {
            let _ = self.delete_value(key, &copy).await;
        }
        deleted?;
        // A server whose table of cases is not ours may have a value `to` beside `from`.
        let written = match self.check_free(key, to).await {
            Ok(()) => self.set_value(key, to, value).await,
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            // The copy stays if the value cannot be put back.
            if self.set_value(key, from, value).await.is_ok() {
                let _ = self.delete_value(key, &copy).await;
            }
            return Err(e);
        }
        self.delete_value(key, &copy).await
    }
}
