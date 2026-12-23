//! The JavaScript-facing API. Every method borrows its object shared (`&self`), so JavaScript may run calls
//! side by side, such as a shell's `read` while it calls `write`.

use std::cell::{Cell, RefCell};

use futures_util::lock::Mutex;
use ironssh_async::{
    AuthMethodKind, Channel, ChannelEvent, ChannelWriter, Client, Config, Credentials, FileAttributes, HostKeyPolicy,
    KerberosSettings, SftpClient, SftpPath, UserKey,
};
use wasm_bindgen::prelude::*;

use crate::network::FetchNetworkClient;
use crate::socket::Socket;

fn js_error(e: impl core::fmt::Display) -> JsValue {
    JsError::new(&e.to_string()).into()
}

/// How to log in and which server keys to trust. `Debug` does not print the password, the key or the path of the KDC proxy.
#[wasm_bindgen]
#[derive(Clone, Default)]
pub struct SshOptions {
    username: String,
    password: Option<ironssh_connector::Zeroizing<String>>,
    private_key: Option<(String, Option<String>)>,
    kerberos: Option<(String, String)>,
    host_key_fingerprints: Vec<Vec<u8>>,
    accept_any_host_key: bool,
    update_host_keys: bool,
    compression: bool,
}

impl core::fmt::Debug for SshOptions {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let kerberos = self
            .kerberos
            .as_ref()
            .map(|(service_host, url)| (service_host, ironssh_connector::url_origin(url)));
        f.debug_struct("SshOptions")
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .field("private_key", &self.private_key.as_ref().map(|_| "<redacted>"))
            .field("kerberos", &kerberos)
            .field("host_key_fingerprints", &self.host_key_fingerprints.len())
            .field("accept_any_host_key", &self.accept_any_host_key)
            .field("update_host_keys", &self.update_host_keys)
            .field("compression", &self.compression)
            .finish()
    }
}

#[wasm_bindgen]
impl SshOptions {
    #[wasm_bindgen(constructor)]
    pub fn new(username: String) -> Self {
        Self {
            username,
            ..Self::default()
        }
    }

    /// The password, for `password` and `keyboard-interactive` (and Kerberos, with [`kerberos`](Self::kerberos)).
    pub fn password(mut self, password: String) -> Self {
        self.password = Some(password.into());
        self
    }

    /// An OpenSSH private key (`-----BEGIN OPENSSH PRIVATE KEY-----`), with its passphrase if encrypted.
    #[wasm_bindgen(js_name = privateKey)]
    pub fn private_key(mut self, pem: String, passphrase: Option<String>) -> Self {
        self.private_key = Some((pem, passphrase));
        self
    }

    /// Logs in with Kerberos (`gssapi-with-mic`) first, as the user name (`user@REALM` or `DOMAIN\user`) with the
    /// password, for the service `host/{service_host}`, through the KDC proxy `kdc_proxy_url`
    /// (`https://gateway/jet/KdcProxy/{token}`).
    pub fn kerberos(mut self, service_host: String, kdc_proxy_url: String) -> Self {
        self.kerberos = Some((service_host, kdc_proxy_url));
        self
    }

    /// Trusts the server key whose blob has this SHA-256 fingerprint (32 bytes); may be given several times.
    #[wasm_bindgen(js_name = hostKeySha256)]
    pub fn host_key_sha256(mut self, fingerprint: Vec<u8>) -> Self {
        self.host_key_fingerprints.push(fingerprint);
        self
    }

    /// Trusts any server key: open to man-in-the-middle attacks, for tests and first contact only (read
    /// [`SshSession::host_key_sha256`] and keep it).
    #[wasm_bindgen(js_name = acceptAnyHostKey)]
    pub fn accept_any_host_key(mut self) -> Self {
        self.accept_any_host_key = true;
        self
    }

    /// Asks the server for every host key it holds after the login (`hostkeys-00@openssh.com`, as OpenSSH's
    /// `UpdateHostKeys`): read them with [`SshSession::host_keys_sha256`].
    #[wasm_bindgen(js_name = updateHostKeys)]
    pub fn update_host_keys(mut self) -> Self {
        self.update_host_keys = true;
        self
    }

    /// Compresses the traffic after the login (`zlib@openssh.com`, as OpenSSH's `Compression yes`) when the
    /// server supports it: worth it on slow links, for text-heavy sessions.
    pub fn compression(mut self) -> Self {
        self.compression = true;
        self
    }
}

impl SshOptions {
    fn config(&self) -> Result<Config, JsValue> {
        let policy = if !self.host_key_fingerprints.is_empty() {
            HostKeyPolicy::Sha256Fingerprints(self.host_key_fingerprints.clone())
        } else if self.accept_any_host_key {
            HostKeyPolicy::AcceptAny
        } else {
            return Err(js_error(
                "give the server's key fingerprint (hostKeySha256) or acceptAnyHostKey()",
            ));
        };
        let mut private_keys = Vec::new();
        if let Some((pem, passphrase)) = &self.private_key {
            private_keys.push(UserKey::from_openssh(pem, passphrase.as_deref()).map_err(js_error)?);
        }
        let credentials = Credentials {
            username: self.username.clone(),
            password: self.password.clone(),
            private_keys,
            external_keys: Vec::new(),
        };
        let mut config = Config::new(credentials, policy);
        config.update_host_keys = self.update_host_keys;
        if self.compression {
            config.algorithms.prefer_compression();
        }
        if let Some((service_host, kdc_proxy_url)) = &self.kerberos {
            if !kdc_proxy_url.starts_with("https://") && !kdc_proxy_url.starts_with("http://") {
                return Err(js_error("Kerberos in a browser needs a KDC proxy URL (https://...)"));
            }
            config.kerberos = Some(KerberosSettings {
                principal: self.username.clone(),
                password: self.password.clone().unwrap_or_default(),
                service_host: service_host.clone(),
                kdc_url: Some(kdc_proxy_url.clone()),
                client_computer_name: "browser".to_owned(),
                kdc_proxy_ca_certificate: None,
                kdc_proxy_exclude_system_roots: false,
            });
            config.auth_methods.insert(0, AuthMethodKind::GssapiWithMic);
        }
        Ok(config)
    }
}

/// An SSH connection over a WebSocket to Devolutions Gateway (`wss://gateway/jet/fwd/tcp/{id}?token=...`), or any
/// WebSocket that carries the TCP byte stream.
#[wasm_bindgen]
pub struct SshSession {
    client: RefCell<Option<Client>>,
}

#[wasm_bindgen]
impl SshSession {
    /// Opens the WebSocket at `url`, runs the key exchange and logs in; the connection then runs in the
    /// background of the page.
    pub async fn connect(url: String, options: SshOptions) -> Result<SshSession, JsValue> {
        let config = options.config()?;
        let socket = Socket::open(&url).map_err(js_error)?;
        let (client, connection) = ironssh_async::connect(socket, config, &FetchNetworkClient)
            .await
            .map_err(js_error)?;
        wasm_bindgen_futures::spawn_local(async move {
            let _ = connection.run_with_timer(crate::timer::sleep).await;
        });
        Ok(Self {
            client: RefCell::new(Some(client)),
        })
    }

    fn client(&self) -> Result<Client, JsValue> {
        self.client
            .borrow()
            .clone()
            .ok_or_else(|| js_error("the session is closed"))
    }

    /// The server's identification string (`SSH-2.0-...`).
    #[wasm_bindgen(js_name = serverIdentification)]
    pub fn server_identification(&self) -> Result<String, JsValue> {
        Ok(self.client()?.info().server_identification.clone())
    }

    /// The negotiated key exchange method, such as `mlkem768x25519-sha256`.
    #[wasm_bindgen(js_name = keyExchange)]
    pub fn key_exchange(&self) -> Result<String, JsValue> {
        Ok(self.client()?.info().negotiated.kex_name.clone())
    }

    /// The negotiated compression of the server's traffic: `none` or `zlib@openssh.com` (with
    /// [`SshOptions::compression`]).
    pub fn compression(&self) -> Result<String, JsValue> {
        Ok(self
            .client()?
            .info()
            .negotiated
            .compression_server_to_client
            .name()
            .to_owned())
    }

    /// The SHA-256 fingerprint of the server's key blob, to keep for [`SshOptions::host_key_sha256`].
    #[wasm_bindgen(js_name = hostKeySha256)]
    pub fn host_key_sha256(&self) -> Result<Vec<u8>, JsValue> {
        Ok(self.client()?.info().host_key_fingerprint_sha256.clone())
    }

    /// With [`SshOptions::update_host_keys`]: waits for the server's host keys, each proven, and gives the
    /// SHA-256 fingerprint of each (the values [`SshOptions::host_key_sha256`] takes), to keep in place of
    /// the ones known before. Fails if the connection ends first.
    #[wasm_bindgen(js_name = hostKeysSha256)]
    pub async fn host_keys_sha256(&self) -> Result<js_sys::Array, JsValue> {
        let keys = self
            .client()?
            .wait_host_keys()
            .await
            .ok_or_else(|| js_error("the connection ended before the server sent its host keys"))?;
        let fingerprints = js_sys::Array::new();
        for blob in keys {
            let key = ironssh_async::HostKey::parse(&blob).map_err(js_error)?;
            fingerprints.push(&js_sys::Uint8Array::from(key.fingerprint_sha256().as_slice()));
        }
        Ok(fingerprints)
    }

    /// Runs `command` and collects its output and exit status.
    pub async fn exec(&self, command: String) -> Result<ExecResult, JsValue> {
        let output = self.client()?.exec(&command).await.map_err(js_error)?;
        Ok(ExecResult {
            stdout: output.stdout,
            stderr: output.stderr,
            exit_status: output.exit_status,
            exit_signal: output.exit_signal,
        })
    }

    /// Starts the user's shell on a pseudo-terminal of `columns` x `rows` with the `TERM` value `term`.
    pub async fn shell(&self, term: String, columns: u32, rows: u32) -> Result<Shell, JsValue> {
        let mut channel = self.client()?.open_session().await.map_err(js_error)?;
        channel.request_pty(&term, columns, rows).await.map_err(js_error)?;
        channel.shell().await.map_err(js_error)?;
        Ok(Shell::new(channel))
    }

    /// Starts `command` with its input and output as a [`Shell`] (no pseudo-terminal).
    #[wasm_bindgen(js_name = execInteractive)]
    pub async fn exec_interactive(&self, command: String) -> Result<Shell, JsValue> {
        let mut channel = self.client()?.open_session().await.map_err(js_error)?;
        channel.exec(&command).await.map_err(js_error)?;
        Ok(Shell::new(channel))
    }

    /// Opens a TCP connection from the server to `host:port` (a `direct-tcpip` channel, the browser's form
    /// of local port forwarding): `read` gives what the target sends, `write` sends to it, `eof` ends the
    /// sending side. Fails if the server refuses (its `AllowTcpForwarding`, or a target that cannot be
    /// reached).
    #[wasm_bindgen(js_name = openTcp)]
    pub async fn open_tcp(&self, host: String, port: u16) -> Result<Shell, JsValue> {
        // A browser has no address of its own to report: the server only logs this.
        let channel = self
            .client()?
            .open_direct_tcpip(&host, port, ("127.0.0.1", 0))
            .await
            .map_err(js_error)?;
        Ok(Shell::new(channel))
    }

    /// Opens a connection from the server to its Unix socket `socketPath` (a
    /// `direct-streamlocal@openssh.com` channel, OpenSSH servers only), used like [`open_tcp`](Self::open_tcp).
    #[wasm_bindgen(js_name = openUnixSocket)]
    pub async fn open_unix_socket(&self, socket_path: String) -> Result<Shell, JsValue> {
        let channel = self
            .client()?
            .open_direct_streamlocal(&socket_path)
            .await
            .map_err(js_error)?;
        Ok(Shell::new(channel))
    }

    /// Remote port forwarding: the server listens on `address:port` (0 lets it choose; read
    /// [`RemoteListener::port`]) and each connection to it comes from [`RemoteListener::accept`], for the page
    /// to answer. Fails if the server refuses (its `AllowTcpForwarding` or `GatewayPorts`).
    #[wasm_bindgen(js_name = forwardRemote)]
    pub async fn forward_remote(&self, address: String, port: u32) -> Result<RemoteListener, JsValue> {
        let listener = self.client()?.forward_remote(&address, port).await.map_err(js_error)?;
        Ok(RemoteListener::new(listener))
    }

    /// Remote forwarding of a Unix socket on the server (`streamlocal-forward@openssh.com`, OpenSSH servers
    /// only), like [`forward_remote`](Self::forward_remote).
    #[wasm_bindgen(js_name = forwardRemoteSocket)]
    pub async fn forward_remote_socket(&self, socket_path: String) -> Result<RemoteListener, JsValue> {
        let listener = self
            .client()?
            .forward_remote_socket(&socket_path)
            .await
            .map_err(js_error)?;
        Ok(RemoteListener::new(listener))
    }

    /// Starts SFTP on a new channel.
    pub async fn sftp(&self) -> Result<SftpSession, JsValue> {
        let sftp = self.client()?.sftp().await.map_err(js_error)?;
        Ok(SftpSession { sftp })
    }

    /// Sends a keepalive; call it from a timer (`setInterval`) to detect a dead connection.
    pub async fn keepalive(&self) -> Result<(), JsValue> {
        self.client()?.keepalive().await.map_err(js_error)
    }

    /// Disconnects. Shells and SFTP sessions stop working.
    pub async fn close(&self) -> Result<(), JsValue> {
        let client = self.client.borrow_mut().take();
        match client {
            Some(client) => client.disconnect().await.map_err(js_error),
            None => Ok(()),
        }
    }
}

/// What [`SshSession::exec`] collects.
#[wasm_bindgen]
#[derive(Debug, Clone)]
pub struct ExecResult {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    exit_signal: Option<String>,
}

#[wasm_bindgen]
impl ExecResult {
    #[wasm_bindgen(getter)]
    pub fn stdout(&self) -> Vec<u8> {
        self.stdout.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn stderr(&self) -> Vec<u8> {
        self.stderr.clone()
    }

    /// Standard output decoded as UTF-8 (invalid sequences replaced).
    #[wasm_bindgen(getter, js_name = stdoutText)]
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// `undefined` when the server sent none (a command killed by a signal).
    #[wasm_bindgen(getter, js_name = exitStatus)]
    pub fn exit_status(&self) -> Option<u32> {
        self.exit_status
    }

    #[wasm_bindgen(getter, js_name = exitSignal)]
    pub fn exit_signal(&self) -> Option<String> {
        self.exit_signal.clone()
    }
}

/// An interactive channel (a shell, a command, or a forwarded connection from [`SshSession::open_tcp`] or
/// [`SshSession::open_unix_socket`]): `read` its output while `write`ing its input.
#[wasm_bindgen]
pub struct Shell {
    reader: Mutex<Channel>,
    writer: ChannelWriter,
    exit_status: Cell<Option<u32>>,
    /// Whether `read` has seen the channel's close.
    ended: Cell<bool>,
    /// For a connection from a [`RemoteListener`]: the peer that connected to the server.
    peer: (String, u32),
}

impl Shell {
    fn new(channel: Channel) -> Self {
        Self {
            writer: channel.writer(),
            reader: Mutex::new(channel),
            exit_status: Cell::new(None),
            ended: Cell::new(false),
            peer: (String::new(), 0),
        }
    }
}

#[wasm_bindgen]
impl Shell {
    /// The next output (standard output and error, in order), or `undefined` once the channel is closed. Fails
    /// if the connection is lost before that: the output read so far may not be all of it.
    pub async fn read(&self) -> Result<Option<Vec<u8>>, JsValue> {
        let mut channel = self.reader.lock().await;
        if self.ended.get() {
            return Ok(None);
        }
        loop {
            match channel.next_event().await {
                Some(ChannelEvent::Data(data) | ChannelEvent::ExtendedData { data, .. }) => return Ok(Some(data)),
                Some(ChannelEvent::ExitStatus(status)) => self.exit_status.set(Some(status)),
                Some(ChannelEvent::Closed) => {
                    self.ended.set(true);
                    return Ok(None);
                }
                Some(_) => {}
                None => return Err(js_error("the connection ended before the channel was closed")),
            }
        }
    }

    /// Sends input.
    pub async fn write(&self, data: Vec<u8>) -> Result<(), JsValue> {
        self.writer.write(&data).await.map_err(js_error)
    }

    /// Ends the input (EOF).
    pub async fn eof(&self) -> Result<(), JsValue> {
        self.writer.eof().await.map_err(js_error)
    }

    /// Tells the server the terminal's new size.
    pub async fn resize(&self, columns: u32, rows: u32) -> Result<(), JsValue> {
        self.writer.window_change(columns, rows).await.map_err(js_error)
    }

    /// Sends a signal (`INT`, `TERM`, ...); many servers ignore it.
    pub async fn signal(&self, name: String) -> Result<(), JsValue> {
        self.writer.signal(&name).await.map_err(js_error)
    }

    /// For a connection from [`RemoteListener::accept`]: the address of the peer that connected to the
    /// server (empty for a socket or another channel).
    #[wasm_bindgen(getter, js_name = peerAddress)]
    pub fn peer_address(&self) -> String {
        self.peer.0.clone()
    }

    /// ... and its port (0 if none).
    #[wasm_bindgen(getter, js_name = peerPort)]
    pub fn peer_port(&self) -> u32 {
        self.peer.1
    }

    /// The exit status, once `read` has seen it.
    #[wasm_bindgen(getter, js_name = exitStatus)]
    pub fn exit_status(&self) -> Option<u32> {
        self.exit_status.get()
    }

    /// Closes the channel.
    pub async fn close(&self) -> Result<(), JsValue> {
        self.writer.close().await.map_err(js_error)
    }
}

/// What the server listens on for the page (remote forwarding), from [`SshSession::forward_remote`] or
/// [`SshSession::forward_remote_socket`].
#[wasm_bindgen]
pub struct RemoteListener {
    listener: Mutex<ironssh_async::RemoteListener>,
    canceller: ironssh_async::RemoteCanceller,
    port: u32,
}

impl RemoteListener {
    fn new(listener: ironssh_async::RemoteListener) -> Self {
        Self {
            canceller: listener.canceller(),
            port: listener.port(),
            listener: Mutex::new(listener),
        }
    }
}

#[wasm_bindgen]
impl RemoteListener {
    /// The port the server listens on (0 for a socket).
    #[wasm_bindgen(getter)]
    pub fn port(&self) -> u32 {
        self.port
    }

    /// The next connection to the server's port or socket, as a channel (`peerAddress` and `peerPort` name
    /// who connected), or `undefined` once the forwarding is closed or the session ends.
    pub async fn accept(&self) -> Option<Shell> {
        let (channel, peer) = self.listener.lock().await.accept().await?;
        let mut shell = Shell::new(channel);
        shell.peer = peer;
        Some(shell)
    }

    /// Stops the forwarding (a pending `accept` gives `undefined`); connections already accepted stay.
    pub fn close(&self) {
        self.canceller.cancel();
    }
}

/// An attributes object: `size`, `permissions`, `mtime`, `atime` (seconds), `uid`, `gid`, `isDirectory`,
/// `isSymlink`, each present when the server gave it.
fn attributes_object(attrs: &FileAttributes) -> js_sys::Object {
    let object = js_sys::Object::new();
    let set = |key: &str, value: JsValue| {
        let _ = js_sys::Reflect::set(&object, &JsValue::from_str(key), &value);
    };
    if let Some(size) = attrs.size {
        // Exact up to 2^53 bytes.
        set("size", JsValue::from_f64(size as f64));
    }
    if let Some(permissions) = attrs.permissions {
        set("permissions", JsValue::from(permissions));
        set("isDirectory", JsValue::from_bool(permissions & 0o170_000 == 0o040_000));
        set("isSymlink", JsValue::from_bool(permissions & 0o170_000 == 0o120_000));
    }
    if let Some((atime, mtime)) = attrs.atime_mtime {
        set("atime", JsValue::from(atime));
        set("mtime", JsValue::from(mtime));
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        set("uid", JsValue::from(uid));
        set("gid", JsValue::from(gid));
    }
    object
}

/// A path of the page, as text or as bytes.
fn path_of(path: &JsValue) -> Result<SftpPath, JsValue> {
    if let Some(text) = path.as_string() {
        return Ok(text.into());
    }
    path.dyn_ref::<js_sys::Uint8Array>()
        .map(|bytes| bytes.to_vec().into())
        .ok_or_else(|| js_sys::TypeError::new("a path is a string or a Uint8Array").into())
}

/// An SFTP session. Paths are the server's (`/home/user/file`, or relative to the login directory).
/// They are strings, or for a name that is not UTF-8 a `Uint8Array` with its bytes.
#[wasm_bindgen]
pub struct SftpSession {
    sftp: SftpClient,
}

#[wasm_bindgen]
impl SftpSession {
    /// A whole file.
    #[wasm_bindgen(js_name = readFile)]
    pub async fn read_file(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<Vec<u8>, JsValue> {
        self.sftp.read_file(path_of(&path)?).await.map_err(js_error)
    }

    /// Creates or replaces a file.
    #[wasm_bindgen(js_name = writeFile)]
    pub async fn write_file(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
        data: Vec<u8>,
    ) -> Result<(), JsValue> {
        self.sftp.write_file(path_of(&path)?, &data).await.map_err(js_error)
    }

    /// The entries of a directory: objects with `name`, `longname` and the attributes of [`stat`](Self::stat).
    /// `nameBytes` has the bytes of the name: those of a name that is not UTF-8 are escaped in `name`.
    pub async fn list(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<js_sys::Array, JsValue> {
        let entries = self.sftp.read_dir(path_of(&path)?).await.map_err(js_error)?;
        let list = js_sys::Array::new();
        for entry in entries {
            let object = attributes_object(&entry.attrs);
            let _ = js_sys::Reflect::set(
                &object,
                &JsValue::from_str("name"),
                &JsValue::from_str(&entry.filename.to_string()),
            );
            let bytes = js_sys::Uint8Array::from(entry.filename.as_bytes());
            let _ = js_sys::Reflect::set(&object, &JsValue::from_str("nameBytes"), &bytes);
            let _ = js_sys::Reflect::set(
                &object,
                &JsValue::from_str("longname"),
                &JsValue::from_str(&entry.longname),
            );
            list.push(&object);
        }
        Ok(list)
    }

    /// The attributes of `path`, following links: `size`, `permissions`, `mtime`, `isDirectory`, ...
    pub async fn stat(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<js_sys::Object, JsValue> {
        let attrs = self.sftp.stat(path_of(&path)?).await.map_err(js_error)?;
        Ok(attributes_object(&attrs))
    }

    /// The canonical absolute form of `path` (`.` gives the login directory): its bytes when it is not UTF-8.
    #[wasm_bindgen(unchecked_return_type = "string | Uint8Array")]
    pub async fn realpath(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<JsValue, JsValue> {
        let path = self.sftp.realpath(path_of(&path)?).await.map_err(js_error)?;
        Ok(match path.to_str() {
            Some(text) => JsValue::from_str(text),
            None => js_sys::Uint8Array::from(path.as_bytes()).into(),
        })
    }

    pub async fn mkdir(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<(), JsValue> {
        self.sftp.mkdir(path_of(&path)?).await.map_err(js_error)
    }

    pub async fn rmdir(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<(), JsValue> {
        self.sftp.rmdir(path_of(&path)?).await.map_err(js_error)
    }

    /// Removes a file.
    pub async fn remove(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] path: JsValue,
    ) -> Result<(), JsValue> {
        self.sftp.remove(path_of(&path)?).await.map_err(js_error)
    }

    pub async fn rename(
        &self,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] from: JsValue,
        #[wasm_bindgen(unchecked_param_type = "string | Uint8Array")] to: JsValue,
    ) -> Result<(), JsValue> {
        self.sftp.rename(path_of(&from)?, path_of(&to)?).await.map_err(js_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The private key, its passphrase and the token of the gateway were in the `Debug` output.
    #[test]
    fn debug_hides_the_secrets() {
        let options = SshOptions::new("alice".to_owned())
            .password("s3cr3t-password".to_owned())
            .private_key("s3cr3t-key".to_owned(), Some("s3cr3t-passphrase".to_owned()))
            .kerberos(
                "server.test".to_owned(),
                "https://gateway.test:7171/jet/KdcProxy/s3cr3t-token".to_owned(),
            );
        let debug = format!("{options:?}");
        assert!(!debug.contains("s3cr3t"), "{debug}");
        assert!(
            debug.contains("alice") && debug.contains("https://gateway.test:7171"),
            "{debug}"
        );
    }
}
