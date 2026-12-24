//! The JavaScript-facing API.

use core::ops::ControlFlow;

use gloo_net::websocket::futures::WebSocket;
use ironsmb_async::connector::SspiPackage;
use ironsmb_async::{
    Client, ClientConfig, Credentials, DirectoryEntry, EncryptionMode, File, OpenOptions, Pipe, Session, Tree,
};
use ironsmb_pdu::fscc::{FileAttributes, FileTime};
use wasm_bindgen::prelude::*;

use crate::network::{FetchNetworkClient, without_url};

pub(crate) fn js_error(e: impl core::fmt::Display) -> JsValue {
    JsError::new(&e.to_string()).into()
}

/// Milliseconds since 1970 (a JavaScript `Date` value) of a `FILETIME`; 0 when not set.
fn unix_millis(time: FileTime) -> f64 {
    const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
    if time.0 == 0 {
        return 0.0;
    }
    #[expect(clippy::cast_precision_loss, reason = "a date in milliseconds fits in a double")]
    let millis = (i128::from(time.0) - i128::from(UNIX_EPOCH_FILETIME)) as f64 / 10_000.0;
    millis
}

/// How to connect and authenticate.
#[wasm_bindgen]
#[derive(Clone, Default)]
pub struct ConnectOptions {
    server_name: Option<String>,
    username: Option<String>,
    password: Option<String>,
    domain: Option<String>,
    package: Option<String>,
    kdc_proxy_url: Option<String>,
    spn: Option<String>,
    require_encryption: bool,
    compress: bool,
    anonymous: bool,
}

/// Without the password, and without the URL of the KDC proxy, which may have a token.
impl core::fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("server_name", &self.server_name)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("package", &self.package)
            .finish_non_exhaustive()
    }
}

#[wasm_bindgen]
impl ConnectOptions {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// The server's name, for tree paths (`\\server\share`) and the default SPN (`cifs/server`).
    #[wasm_bindgen(js_name = serverName)]
    pub fn server_name(mut self, name: String) -> Self {
        self.server_name = Some(name);
        self
    }

    /// Authenticates as `username` (`DOMAIN\user`, `user@REALM` or `user` with a domain).
    pub fn credentials(mut self, username: String, password: String) -> Self {
        self.username = Some(username);
        self.password = Some(password);
        self
    }

    /// Logs in as nobody, instead of [`ConnectOptions::credentials`].
    pub fn anonymous(mut self) -> Self {
        self.anonymous = true;
        self
    }

    pub fn domain(mut self, domain: String) -> Self {
        self.domain = Some(domain);
        self
    }

    /// `"negotiate"` (default), `"kerberos"` or `"ntlm"`.
    pub fn package(mut self, package: String) -> Self {
        self.package = Some(package);
        self
    }

    /// The KDC proxy for Kerberos: `https://gateway/jet/KdcProxy/{token}`.
    #[wasm_bindgen(js_name = kdcProxyUrl)]
    pub fn kdc_proxy_url(mut self, url: String) -> Self {
        self.kdc_proxy_url = Some(url);
        self
    }

    /// The server's SPN, `cifs/server.example.com` by default.
    pub fn spn(mut self, spn: String) -> Self {
        self.spn = Some(spn);
        self
    }

    /// Fails unless the session is encrypted (SMB 3.x).
    #[wasm_bindgen(js_name = requireEncryption)]
    pub fn require_encryption(mut self, require: bool) -> Self {
        self.require_encryption = require;
        self
    }

    /// Compresses reads and writes on every share when the server negotiates compression (SMB 3.1.1), not only
    /// on the shares that ask for it.
    #[wasm_bindgen(js_name = compressData)]
    pub fn compress_data(mut self, compress: bool) -> Self {
        self.compress = compress;
        self
    }
}

impl ConnectOptions {
    fn credentials_for(&self) -> Result<Credentials, String> {
        if self.anonymous {
            return Ok(Credentials::anonymous());
        }
        let (Some(username), Some(password)) = (&self.username, &self.password) else {
            return Err(String::from("credentials are required"));
        };
        let mut credentials = Credentials::new(username.clone(), password.clone());
        credentials.domain.clone_from(&self.domain);
        credentials.kdc_url.clone_from(&self.kdc_proxy_url);
        credentials.spn.clone_from(&self.spn);
        credentials.package = match self.package.as_deref().unwrap_or("negotiate") {
            "negotiate" => SspiPackage::Negotiate,
            "kerberos" => SspiPackage::Kerberos,
            "ntlm" => SspiPackage::Ntlm,
            other => return Err(format!("unknown security package {other:?}")),
        };
        if credentials.package == SspiPackage::Kerberos && credentials.kdc_url.is_none() {
            return Err(String::from("Kerberos in a browser needs a KDC proxy URL"));
        }
        Ok(credentials)
    }
}

/// An SMB session over a WebSocket to Devolutions Gateway (`wss://gateway/jet/fwd/tcp/{id}?token=...`, the
/// token's destination on port 445), or any WebSocket that carries the TCP byte stream.
#[wasm_bindgen]
pub struct SmbSession {
    session: Option<Session>,
}

#[wasm_bindgen]
impl SmbSession {
    /// Opens the WebSocket at `url`, negotiates and authenticates. The connection runs in the background of
    /// the page until the session is closed.
    pub async fn connect(url: String, options: ConnectOptions) -> Result<SmbSession, JsValue> {
        let credentials = options.credentials_for().map_err(js_error)?;
        let server_name = options.server_name.clone().unwrap_or_else(|| String::from("localhost"));
        let socket = WebSocket::open(&url).map_err(|e| js_error(without_url(e, &url)))?;
        let config = ClientConfig {
            encryption: if options.require_encryption {
                EncryptionMode::Required
            } else {
                EncryptionMode::Auto
            },
            compress_data: options.compress,
            ..ClientConfig::default()
        };
        let (client, driver) = Client::connect_local(socket, &server_name, config)
            .await
            .map_err(js_error)?;
        wasm_bindgen_futures::spawn_local(async move {
            if let Err(error) = driver.await {
                tracing::debug!(%error, "SMB connection ended");
            }
        });
        let session = client
            .authenticate(&credentials, &FetchNetworkClient)
            .await
            .map_err(js_error)?;
        Ok(Self { session: Some(session) })
    }

    fn session(&self) -> Result<&Session, JsValue> {
        self.session.as_ref().ok_or_else(|| js_error("the session is closed"))
    }

    /// The negotiated dialect, such as `"3.1.1"`.
    pub fn dialect(&self) -> Result<String, JsValue> {
        let dialect = self.session()?.client().dialect();
        Ok(format!(
            "{}.{}.{}",
            dialect.0 >> 8,
            (dialect.0 >> 4) & 0xF,
            dialect.0 & 0xF
        ))
    }

    /// Whether the session encrypts its messages.
    #[wasm_bindgen(js_name = isEncrypted)]
    pub fn is_encrypted(&self) -> Result<bool, JsValue> {
        Ok(self.session()?.is_encrypted())
    }

    /// Connects to a share, by name (`data`) or path (`\\server\data`).
    #[wasm_bindgen(js_name = treeConnect)]
    pub async fn tree_connect(&self, share: String) -> Result<SmbTree, JsValue> {
        let tree = self.session()?.tree_connect(&share).await.map_err(js_error)?;
        Ok(SmbTree { tree })
    }

    /// Logs off; the connection closes once the trees and files are gone.
    pub async fn close(&mut self) -> Result<(), JsValue> {
        match self.session.take() {
            Some(session) => session.logoff().await.map_err(js_error),
            None => Ok(()),
        }
    }
}

/// A directory entry.
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct SmbEntry {
    name: String,
    size: u64,
    attributes: FileAttributes,
    last_write: FileTime,
}

#[wasm_bindgen]
impl SmbEntry {
    #[wasm_bindgen(getter)]
    pub fn name(&self) -> String {
        self.name.clone()
    }

    /// The size in bytes (a `Number`: exact below 2^53).
    #[wasm_bindgen(getter)]
    pub fn size(&self) -> f64 {
        #[expect(clippy::cast_precision_loss, reason = "JavaScript numbers")]
        let size = self.size as f64;
        size
    }

    #[wasm_bindgen(getter, js_name = isDirectory)]
    pub fn is_directory(&self) -> bool {
        self.attributes.contains(FileAttributes::DIRECTORY)
    }

    /// The last write time, in milliseconds since 1970 (`new Date(entry.lastWriteTime)`).
    #[wasm_bindgen(getter, js_name = lastWriteTime)]
    pub fn last_write_time(&self) -> f64 {
        unix_millis(self.last_write)
    }
}

impl From<DirectoryEntry> for SmbEntry {
    fn from(entry: DirectoryEntry) -> Self {
        Self {
            name: entry.file_name,
            size: entry.end_of_file,
            attributes: entry.file_attributes,
            last_write: entry.last_write_time,
        }
    }
}

/// A connected share. Paths are relative to it, with `\` or `/`.
#[wasm_bindgen]
pub struct SmbTree {
    tree: Tree,
}

fn path(path: &str) -> String {
    path.replace('/', "\\").trim_matches('\\').to_owned()
}

#[wasm_bindgen]
impl SmbTree {
    /// The entries of a directory (`""` for the share root), without `.` and `..`.
    #[wasm_bindgen(js_name = listDirectory)]
    pub async fn list_directory(&self, directory: String) -> Result<Vec<SmbEntry>, JsValue> {
        let entries = self.tree.list_directory(&path(&directory)).await.map_err(js_error)?;
        Ok(entries
            .into_iter()
            .filter(|e| e.file_name != "." && e.file_name != "..")
            .map(SmbEntry::from)
            .collect())
    }

    /// The whole content of a file.
    #[wasm_bindgen(js_name = readFile)]
    pub async fn read_file(&self, file: String) -> Result<Vec<u8>, JsValue> {
        self.tree.read_file(&path(&file)).await.map_err(js_error)
    }

    /// Creates or replaces a file with `data`.
    #[wasm_bindgen(js_name = writeFile)]
    pub async fn write_file(&self, file: String, data: Vec<u8>) -> Result<(), JsValue> {
        self.tree.write_file(&path(&file), &data).await.map_err(js_error)
    }

    /// Creates a directory, and its parents with `recursive`.
    #[wasm_bindgen(js_name = createDirectory)]
    pub async fn create_directory(&self, directory: String, recursive: bool) -> Result<(), JsValue> {
        let directory = path(&directory);
        let result = if recursive {
            self.tree.create_directory_all(&directory).await
        } else {
            self.tree.create_directory(&directory).await
        };
        result.map_err(js_error)
    }

    #[wasm_bindgen(js_name = removeFile)]
    pub async fn remove_file(&self, file: String) -> Result<(), JsValue> {
        self.tree.remove_file(&path(&file)).await.map_err(js_error)
    }

    /// Removes an empty directory.
    #[wasm_bindgen(js_name = removeDirectory)]
    pub async fn remove_directory(&self, directory: String) -> Result<(), JsValue> {
        self.tree.remove_directory(&path(&directory)).await.map_err(js_error)
    }

    pub async fn rename(&self, from: String, to: String, replace: bool) -> Result<(), JsValue> {
        self.tree
            .rename(&path(&from), &path(&to), replace)
            .await
            .map_err(js_error)
    }

    /// Has the server copy a file within the share: its data does not come here. `onProgress`, if given, is called
    /// with the bytes copied so far; when it returns `false`, the copy stops and what it wrote is deleted.
    #[wasm_bindgen(js_name = copyFile)]
    pub async fn copy_file(
        &self,
        from: String,
        to: String,
        replace: bool,
        #[wasm_bindgen(js_name = onProgress)] on_progress: Option<js_sys::Function>,
    ) -> Result<(), JsValue> {
        let mut thrown = None;
        let copied = self
            .tree
            .copy_file_with(&path(&from), &path(&to), replace, |bytes| {
                #[expect(clippy::cast_precision_loss, reason = "JavaScript numbers")]
                let bytes = JsValue::from_f64(bytes as f64);
                let answer = on_progress.as_ref().map(|f| f.call1(&JsValue::UNDEFINED, &bytes));
                match answer {
                    Some(Err(error)) => {
                        thrown = Some(error);
                        ControlFlow::Break(())
                    }
                    Some(Ok(answer)) if answer.as_bool() == Some(false) => ControlFlow::Break(()),
                    _ => ControlFlow::Continue(()),
                }
            })
            .await;
        match thrown {
            Some(error) => Err(error),
            None => copied.map_err(js_error),
        }
    }

    pub async fn exists(&self, file: String) -> Result<bool, JsValue> {
        self.tree.exists(&path(&file)).await.map_err(js_error)
    }

    /// Size, attributes and last write time of a file or directory.
    pub async fn stat(&self, file: String) -> Result<SmbEntry, JsValue> {
        let file = path(&file);
        let metadata = self.tree.metadata(&file).await.map_err(js_error)?;
        Ok(SmbEntry {
            name: file.rsplit('\\').next().unwrap_or_default().to_owned(),
            size: metadata.end_of_file,
            attributes: metadata.attributes,
            last_write: metadata.last_write_time,
        })
    }

    /// Opens a file for reading, and for writing with `write` (created if missing with `create`).
    pub async fn open(&self, file: String, write: bool, create: bool) -> Result<SmbFile, JsValue> {
        let options = OpenOptions::new().read(true).write(write).create(create);
        let file = self.tree.open(&path(&file), &options).await.map_err(js_error)?;
        Ok(SmbFile { file: Some(file) })
    }

    /// Opens a named pipe of `IPC$` (`srvsvc`, or `\pipe\srvsvc`), in message mode.
    #[wasm_bindgen(js_name = openPipe)]
    pub async fn open_pipe(&self, name: String) -> Result<SmbPipe, JsValue> {
        let pipe = self.tree.open_pipe(&name).await.map_err(js_error)?;
        Ok(SmbPipe { pipe: Some(pipe) })
    }

    /// Disconnects from the share.
    pub async fn disconnect(self) -> Result<(), JsValue> {
        self.tree.disconnect().await.map_err(js_error)
    }
}

/// An open file.
#[wasm_bindgen]
pub struct SmbFile {
    file: Option<File>,
}

fn offset(offset: f64) -> Result<u64, JsValue> {
    if (0.0..=9_007_199_254_740_991.0).contains(&offset) && offset.fract() == 0.0 {
        #[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "checked above")]
        Ok(offset as u64)
    } else {
        Err(js_error("the offset must be a non-negative integer"))
    }
}

#[wasm_bindgen]
impl SmbFile {
    fn file(&self) -> Result<&File, JsValue> {
        self.file.as_ref().ok_or_else(|| js_error("the file is closed"))
    }

    /// Reads up to `length` bytes at `position`; fewer at the end of the file.
    #[wasm_bindgen(js_name = readAt)]
    pub async fn read_at(&self, position: f64, length: u32) -> Result<Vec<u8>, JsValue> {
        self.file()?.read_at(offset(position)?, length).await.map_err(js_error)
    }

    /// Writes all of `data` at `position`.
    #[wasm_bindgen(js_name = writeAt)]
    pub async fn write_at(&self, position: f64, data: Vec<u8>) -> Result<(), JsValue> {
        self.file()?
            .write_all_at(offset(position)?, &data)
            .await
            .map_err(js_error)
    }

    /// The current size of the file.
    pub async fn size(&self) -> Result<f64, JsValue> {
        let metadata = self.file()?.metadata().await.map_err(js_error)?;
        #[expect(clippy::cast_precision_loss, reason = "JavaScript numbers")]
        let size = metadata.end_of_file as f64;
        Ok(size)
    }

    /// Sets the size of the file.
    #[wasm_bindgen(js_name = setLength)]
    pub async fn set_length(&self, length: f64) -> Result<(), JsValue> {
        self.file()?.set_len(offset(length)?).await.map_err(js_error)
    }

    pub async fn close(&mut self) -> Result<(), JsValue> {
        match self.file.take() {
            Some(file) => file.close().await.map_err(js_error),
            None => Ok(()),
        }
    }
}

/// An open named pipe.
#[wasm_bindgen]
pub struct SmbPipe {
    pipe: Option<Pipe>,
}

#[wasm_bindgen]
impl SmbPipe {
    fn pipe(&self) -> Result<&Pipe, JsValue> {
        self.pipe.as_ref().ok_or_else(|| js_error("the pipe is closed"))
    }

    /// Writes a message and reads the reply in one exchange (`FSCTL_PIPE_TRANSCEIVE`).
    pub async fn transact(&self, message: Vec<u8>) -> Result<Vec<u8>, JsValue> {
        self.pipe()?.transact(&message).await.map_err(js_error)
    }

    /// Writes a message.
    pub async fn write(&self, message: Vec<u8>) -> Result<(), JsValue> {
        self.pipe()?.write_all(&message).await.map_err(js_error)
    }

    /// Reads the next whole message.
    #[wasm_bindgen(js_name = readMessage)]
    pub async fn read_message(&self) -> Result<Vec<u8>, JsValue> {
        self.pipe()?.read_message().await.map_err(js_error)
    }

    pub async fn close(&mut self) -> Result<(), JsValue> {
        match self.pipe.take() {
            Some(pipe) => pipe.close().await.map_err(js_error),
            None => Ok(()),
        }
    }
}
