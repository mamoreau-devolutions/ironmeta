//! `SftpClient` against an in-process SFTP server on an in-memory pipe.
//!
//! The server keeps files in memory, returns at most [`MAX_READ`] bytes per read (so the client must handle
//! short reads), lists two directory entries per `READDIR`, and answers each batch of requests that arrive
//! together in reverse order (so replies are matched by id, not by order).

mod common;

use std::collections::{BTreeMap, HashMap};

use ironssh_sftp::{
    FileAttributes, Hello, NameEntry, OpenFlags, PacketReader, Request, Response, StatusCode, packet_type,
};
use ironssh_tokio::{SftpClient, TokioError};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

const MAX_READ: usize = 1000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;
const S_IFLNK: u32 = 0o120_000;

#[derive(Debug, Clone)]
enum Node {
    File(Vec<u8>),
    Dir,
    Symlink(String),
}

enum Handle {
    File { path: String, flags: OpenFlags },
    Dir { entries: Vec<String> },
}

#[derive(Default)]
struct Server {
    nodes: BTreeMap<String, Node>,
    handles: HashMap<Vec<u8>, Handle>,
    next_handle: u32,
}

fn status(code: StatusCode) -> Response {
    Response::Status {
        code,
        message: code.name().to_owned(),
        language_tag: String::new(),
    }
}

fn attrs_of(node: &Node) -> FileAttributes {
    let (kind, size) = match node {
        Node::File(data) => (S_IFREG, data.len() as u64),
        Node::Dir => (S_IFDIR, 0),
        Node::Symlink(target) => (S_IFLNK, target.len() as u64),
    };
    FileAttributes {
        size: Some(size),
        permissions: Some(kind | 0o644),
        ..FileAttributes::default()
    }
}

impl Server {
    fn new() -> Self {
        let mut server = Self::default();
        server.nodes.insert("/".to_owned(), Node::Dir);
        server
    }

    fn resolve(&self, path: &str) -> Option<&Node> {
        match self.nodes.get(path)? {
            Node::Symlink(target) => self.nodes.get(target),
            node => Some(node),
        }
    }

    fn handle(&mut self, request: Request) -> Response {
        match request {
            Request::Open { path, flags, .. } => {
                // A symbolic link opens its target.
                let path = match self.nodes.get(&path) {
                    Some(Node::Symlink(target)) => target.clone(),
                    _ => path,
                };
                let exists = self.nodes.contains_key(&path);
                if flags.contains(OpenFlags::CREATE) && flags.contains(OpenFlags::EXCLUSIVE) && exists {
                    return status(StatusCode::FAILURE);
                }
                if !exists {
                    if !flags.contains(OpenFlags::CREATE) {
                        return status(StatusCode::NO_SUCH_FILE);
                    }
                    self.nodes.insert(path.clone(), Node::File(Vec::new()));
                }
                if flags.contains(OpenFlags::TRUNCATE) {
                    self.nodes.insert(path.clone(), Node::File(Vec::new()));
                }
                self.new_handle(Handle::File { path, flags })
            }
            Request::Opendir { path } => {
                if !matches!(self.resolve(&path), Some(Node::Dir)) {
                    return status(StatusCode::NO_SUCH_FILE);
                }
                let prefix = if path.ends_with('/') { path } else { format!("{path}/") };
                let entries = self
                    .nodes
                    .keys()
                    .filter_map(|key| key.strip_prefix(&prefix))
                    .filter(|rest| !rest.is_empty() && !rest.contains('/'))
                    .map(str::to_owned)
                    .collect();
                self.new_handle(Handle::Dir { entries })
            }
            Request::Readdir { handle } => {
                let Some(Handle::Dir { entries }) = self.handles.get_mut(&handle) else {
                    return status(StatusCode::FAILURE);
                };
                if entries.is_empty() {
                    return status(StatusCode::EOF);
                }
                let batch: Vec<String> = entries.drain(..entries.len().min(2)).collect();
                Response::Name(
                    batch
                        .into_iter()
                        .map(|name| NameEntry {
                            longname: format!("-rw-r--r-- {name}"),
                            filename: name,
                            attrs: FileAttributes::default(),
                        })
                        .collect(),
                )
            }
            Request::Close { handle } => match self.handles.remove(&handle) {
                Some(_) => status(StatusCode::OK),
                None => status(StatusCode::FAILURE),
            },
            Request::Read { handle, offset, len } => {
                let Some(Handle::File { path, flags }) = self.handles.get(&handle) else {
                    return status(StatusCode::FAILURE);
                };
                if !flags.contains(OpenFlags::READ) {
                    return status(StatusCode::PERMISSION_DENIED);
                }
                let Some(Node::File(data)) = self.nodes.get(path) else {
                    return status(StatusCode::FAILURE);
                };
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if start >= data.len() {
                    return status(StatusCode::EOF);
                }
                let end = data.len().min(start + (len as usize).min(MAX_READ));
                Response::Data(data[start..end].to_vec())
            }
            Request::Write {
                handle,
                offset,
                data: bytes,
            } => {
                let Some(Handle::File { path, flags }) = self.handles.get(&handle) else {
                    return status(StatusCode::FAILURE);
                };
                if !flags.contains(OpenFlags::WRITE) {
                    return status(StatusCode::PERMISSION_DENIED);
                }
                let Some(Node::File(data)) = self.nodes.get_mut(path) else {
                    return status(StatusCode::FAILURE);
                };
                let start = usize::try_from(offset).unwrap_or(usize::MAX);
                if data.len() < start + bytes.len() {
                    data.resize(start + bytes.len(), 0);
                }
                data[start..start + bytes.len()].copy_from_slice(&bytes);
                status(StatusCode::OK)
            }
            Request::Fstat { handle } => match self.handles.get(&handle) {
                Some(Handle::File { path, .. }) => Response::Attrs(attrs_of(&self.nodes[path])),
                _ => status(StatusCode::FAILURE),
            },
            Request::Stat { path } => match self.resolve(&path) {
                Some(node) => Response::Attrs(attrs_of(node)),
                None => status(StatusCode::NO_SUCH_FILE),
            },
            Request::Lstat { path } => match self.nodes.get(&path) {
                Some(node) => Response::Attrs(attrs_of(node)),
                None => status(StatusCode::NO_SUCH_FILE),
            },
            Request::Setstat { path, attrs } => {
                // Only the size is applied, as a truncation.
                match (self.nodes.get_mut(&path), attrs.size) {
                    (Some(Node::File(data)), Some(size)) => {
                        data.resize(usize::try_from(size).unwrap_or(0), 0);
                        status(StatusCode::OK)
                    }
                    (Some(_), _) => status(StatusCode::OK),
                    (None, _) => status(StatusCode::NO_SUCH_FILE),
                }
            }
            Request::Remove { path } => match self.nodes.get(&path) {
                Some(Node::File(_) | Node::Symlink(_)) => {
                    self.nodes.remove(&path);
                    status(StatusCode::OK)
                }
                Some(Node::Dir) => status(StatusCode::FAILURE),
                None => status(StatusCode::NO_SUCH_FILE),
            },
            Request::Mkdir { path, .. } => {
                if self.nodes.contains_key(&path) {
                    return status(StatusCode::FAILURE);
                }
                self.nodes.insert(path, Node::Dir);
                status(StatusCode::OK)
            }
            Request::Rmdir { path } => {
                let prefix = format!("{path}/");
                if self.nodes.keys().any(|key| key.starts_with(&prefix)) {
                    return status(StatusCode::FAILURE);
                }
                match self.nodes.remove(&path) {
                    Some(Node::Dir) => status(StatusCode::OK),
                    Some(other) => {
                        self.nodes.insert(path, other);
                        status(StatusCode::FAILURE)
                    }
                    None => status(StatusCode::NO_SUCH_FILE),
                }
            }
            Request::Realpath { path } => {
                let absolute = if path == "." {
                    "/".to_owned()
                } else if path.starts_with('/') {
                    path
                } else {
                    format!("/{path}")
                };
                Response::Name(vec![NameEntry {
                    longname: absolute.clone(),
                    filename: absolute,
                    attrs: FileAttributes::default(),
                }])
            }
            Request::Rename { from, to } => {
                if self.nodes.contains_key(&to) {
                    return status(StatusCode::FAILURE);
                }
                match self.nodes.remove(&from) {
                    Some(node) => {
                        self.nodes.insert(to, node);
                        status(StatusCode::OK)
                    }
                    None => status(StatusCode::NO_SUCH_FILE),
                }
            }
            Request::Symlink { link, target } => {
                self.nodes.insert(link, Node::Symlink(target));
                status(StatusCode::OK)
            }
            Request::Readlink { path } => match self.nodes.get(&path) {
                Some(Node::Symlink(target)) => Response::Name(vec![NameEntry {
                    filename: target.clone(),
                    longname: target.clone(),
                    attrs: FileAttributes::default(),
                }]),
                _ => status(StatusCode::NO_SUCH_FILE),
            },
            Request::Extended { name, data } if name == "posix-rename@openssh.com" => {
                let mut src = ironssh_pdu::ReadCursor::new(&data);
                let from = src.read_utf8().expect("mock server").to_owned();
                let to = src.read_utf8().expect("mock server").to_owned();
                match self.nodes.remove(&from) {
                    Some(node) => {
                        self.nodes.insert(to, node);
                        status(StatusCode::OK)
                    }
                    None => status(StatusCode::NO_SUCH_FILE),
                }
            }
            Request::Fsetstat { .. } | Request::Extended { .. } => status(StatusCode::OP_UNSUPPORTED),
        }
    }

    fn new_handle(&mut self, handle: Handle) -> Response {
        let id = self.next_handle.to_be_bytes().to_vec();
        self.next_handle += 1;
        self.handles.insert(id.clone(), handle);
        Response::Handle(id)
    }
}

/// Runs the server until the client closes its end; returns the files left, for checks.
async fn serve(mut stream: DuplexStream, mut server: Server) -> BTreeMap<String, Node> {
    let mut reader = PacketReader::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut hello_done = false;
    loop {
        let mut replies = Vec::new();
        while let Some(packet) = reader.next_packet().expect("server: framing") {
            if !hello_done {
                Hello::decode_packet(&packet, packet_type::INIT).expect("server: INIT");
                let version = Hello {
                    version: 3,
                    extensions: vec![("posix-rename@openssh.com".to_owned(), "1".to_owned())],
                };
                stream
                    .write_all(&version.encode_packet(packet_type::VERSION).expect("encode"))
                    .await
                    .expect("server: write");
                hello_done = true;
                continue;
            }
            let (id, request) = Request::decode_packet(&packet).expect("server: request");
            replies.push((id, server.handle(request)));
        }
        // Replies of one batch go out in reverse order.
        for (id, response) in replies.into_iter().rev() {
            if stream
                .write_all(&response.encode_packet(id).expect("encode"))
                .await
                .is_err()
            {
                return server.nodes;
            }
        }
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => return server.nodes,
            Ok(n) => reader.push(&buf[..n]),
        }
    }
}

async fn start(server: Server) -> (SftpClient, tokio::task::JoinHandle<BTreeMap<String, Node>>) {
    let (client_end, server_end) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(serve(server_end, server));
    let client = SftpClient::start_on(client_end).await.expect("start");
    (client, task)
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 % 251) as u8).collect()
}

fn code(result: Result<impl core::fmt::Debug, TokioError>) -> StatusCode {
    match result {
        Err(TokioError::Sftp { code, .. }) => code,
        other => panic!("expected an SFTP status, got {other:?}"),
    }
}

#[tokio::test]
async fn version_and_extensions() {
    let (client, _server) = start(Server::new()).await;
    assert_eq!(client.version(), 3);
    assert_eq!(
        client.extensions(),
        [("posix-rename@openssh.com".to_owned(), "1".to_owned())]
    );
    assert_eq!(client.realpath(".").await.unwrap(), "/");
}

#[tokio::test]
async fn large_file_round_trip_with_short_reads() {
    let (client, server) = start(Server::new()).await;
    // Several pipelined windows of reads and writes, none aligned to the server's short reads.
    let data = pattern(700 * 1024 + 123);
    client.write_file("/big.bin", &data).await.unwrap();
    assert_eq!(client.stat("/big.bin").await.unwrap().size, Some(data.len() as u64));
    assert_eq!(client.read_file("/big.bin").await.unwrap(), data);

    let file = client.open("/big.bin", OpenFlags::READ).await.unwrap();
    assert_eq!(file.read(5000, 100).await.unwrap(), Some(data[5000..5100].to_vec()));
    // At most MAX_READ bytes come back for a larger request.
    assert_eq!(file.read(0, 4096).await.unwrap().map(|d| d.len()), Some(MAX_READ));
    assert_eq!(file.read(data.len() as u64, 10).await.unwrap(), None);
    assert_eq!(file.stat().await.unwrap().size, Some(data.len() as u64));
    file.close().await.unwrap();

    drop(client);
    let nodes = server.await.unwrap();
    assert!(matches!(&nodes["/big.bin"], Node::File(d) if *d == data));
}

#[tokio::test]
async fn write_at_offsets_and_errors() {
    let (client, _server) = start(Server::new()).await;
    let file = client
        .open("/f.txt", OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::TRUNCATE)
        .await
        .unwrap();
    file.write_all(0, b"hello world").await.unwrap();
    file.write(6, b"WORLD").await.unwrap();
    // Reading a handle opened for writing only is refused by this server.
    assert_eq!(code(file.read(0, 5).await), StatusCode::PERMISSION_DENIED);
    file.close().await.unwrap();
    assert_eq!(client.read_file("/f.txt").await.unwrap(), b"hello WORLD");

    assert_eq!(
        code(client.open("/missing", OpenFlags::READ).await),
        StatusCode::NO_SUCH_FILE
    );
    assert_eq!(
        code(
            client
                .open("/f.txt", OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE)
                .await
        ),
        StatusCode::FAILURE
    );
    assert_eq!(code(client.remove("/missing").await), StatusCode::NO_SUCH_FILE);
    assert_eq!(code(client.stat("/missing").await), StatusCode::NO_SUCH_FILE);
    let truncate = FileAttributes {
        size: Some(5),
        ..FileAttributes::default()
    };
    client.setstat("/f.txt", truncate).await.unwrap();
    assert_eq!(client.read_file("/f.txt").await.unwrap(), b"hello");
}

#[tokio::test]
async fn directories_links_and_renames() {
    let (client, _server) = start(Server::new()).await;
    client.mkdir("/d").await.unwrap();
    assert_eq!(code(client.mkdir("/d").await), StatusCode::FAILURE);
    for name in ["a", "b", "c", "d", "e"] {
        client.write_file(&format!("/d/{name}"), name.as_bytes()).await.unwrap();
    }
    // Five entries come in three READDIR replies.
    let mut names: Vec<String> = client
        .read_dir("/d")
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.filename)
        .filter(|name| name != "." && name != "..")
        .collect();
    names.sort();
    assert_eq!(names, ["a", "b", "c", "d", "e"]);
    assert!(client.stat("/d").await.unwrap().is_dir());
    assert_eq!(code(client.rmdir("/d").await), StatusCode::FAILURE);

    client.symlink("/link", "/d/a").await.unwrap();
    assert_eq!(client.readlink("/link").await.unwrap(), "/d/a");
    assert!(client.lstat("/link").await.unwrap().is_symlink());
    assert!(client.stat("/link").await.unwrap().is_file());
    assert_eq!(client.read_file("/link").await.unwrap(), b"a");

    client.rename("/d/b", "/b-moved").await.unwrap();
    assert_eq!(client.read_file("/b-moved").await.unwrap(), b"b");
    assert_eq!(code(client.stat("/d/b").await), StatusCode::NO_SUCH_FILE);
    for name in ["a", "c", "d", "e"] {
        client.remove(&format!("/d/{name}")).await.unwrap();
    }
    client.rmdir("/d").await.unwrap();
}

#[tokio::test]
async fn concurrent_requests_from_clones() {
    let (client, _server) = start(Server::new()).await;
    let tasks: Vec<_> = (0..8)
        .map(|i| {
            let client = client.clone();
            tokio::spawn(async move {
                let data = pattern(40 * 1024 + i * 1000);
                let path = format!("/file-{i}");
                client.write_file(&path, &data).await.unwrap();
                assert_eq!(client.read_file(&path).await.unwrap(), data);
            })
        })
        .collect();
    for task in tasks {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn server_ending_fails_pending_requests() {
    let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(async move {
        // Answer the version, then read one request and close without answering.
        let mut reader = PacketReader::new();
        let mut buf = vec![0u8; 4096];
        let mut answered = false;
        loop {
            let n = server_end.read(&mut buf).await.unwrap();
            reader.push(&buf[..n]);
            while let Some(packet) = reader.next_packet().unwrap() {
                if answered {
                    return;
                }
                Hello::decode_packet(&packet, packet_type::INIT).unwrap();
                let version = Hello {
                    version: 3,
                    extensions: Vec::new(),
                };
                server_end
                    .write_all(&version.encode_packet(packet_type::VERSION).unwrap())
                    .await
                    .unwrap();
                answered = true;
            }
        }
    });
    let client = SftpClient::start_on(client_end).await.unwrap();
    let result = client.stat("/x").await;
    server.await.unwrap();
    assert!(matches!(result, Err(TokioError::Closed { .. })), "{result:?}");
    // Later requests fail too.
    assert!(client.stat("/y").await.is_err());
}

#[tokio::test]
async fn announced_extensions_only() {
    let (client, server) = start(Server::new()).await;
    client.write_file("/a", b"a").await.unwrap();
    client.write_file("/b", b"b").await.unwrap();
    assert!(client.rename("/a", "/b").await.is_err());
    client.posix_rename("/a", "/b").await.unwrap();
    assert_eq!(client.read_file("/b").await.unwrap(), b"a");
    // Not announced: refused without asking the server.
    assert!(!client.has_extension("hardlink@openssh.com"));
    let error = client.hardlink("/b", "/c").await.unwrap_err();
    assert!(
        matches!(
            error,
            TokioError::Sftp {
                code: StatusCode::OP_UNSUPPORTED,
                ..
            }
        ),
        "{error}"
    );
    drop(client);
    let nodes = server.await.unwrap();
    assert!(nodes.contains_key("/b") && !nodes.contains_key("/a") && !nodes.contains_key("/c"));
}

/// The same server behind a real SSH connection: `Client::sftp` opens a session channel, asks for the
/// `sftp` subsystem, and the test server pipes the channel to it.
#[tokio::test]
async fn over_an_ssh_channel() {
    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        tokio::spawn(serve(stream, Server::default()));
        true
    });
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("user", "secret"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let client = common::connect_with_subsystems(common::server_config(&[]), config, handler)
        .await
        .expect("connect");
    let sftp = client.sftp().await.expect("sftp");
    let data = pattern(300_000);
    sftp.write_file("/big", &data).await.expect("write");
    assert!(sftp.read_file("/big").await.expect("read") == data);
    assert_eq!(sftp.stat("/big").await.expect("stat").size, Some(300_000));
    sftp.remove("/big").await.expect("remove");
    // A second SFTP session on the same connection, then an unknown subsystem.
    let second = client.sftp().await.expect("second sftp");
    assert_eq!(code(second.stat("/big").await), StatusCode::NO_SUCH_FILE);
    let mut channel = client.open_session().await.expect("session");
    assert!(channel.subsystem("nope").await.is_ok(), "accepted, then exits 127");
    assert_eq!(channel.collect().await.expect("collect").exit_status, Some(127));
}

/// SFTP through the proxy (`proxy::relay`) to the same server: the proxy sees every request and response,
/// and refuses removals under `/protected` itself.
#[tokio::test]
async fn through_the_proxy() {
    let handler: common::SubsystemHandler = Box::new(|name, stream| {
        if name != "sftp" {
            return false;
        }
        tokio::spawn(serve(stream, Server::default()));
        true
    });
    let mut config = ironssh_tokio::Config::new(
        ironssh_tokio::Credentials::password("alice", "proxy-pass"),
        ironssh_tokio::HostKeyPolicy::AcceptAny,
    );
    config.auth_methods = vec![ironssh_tokio::AuthMethodKind::Password];
    let (client, log) = common::connect_through_proxy(config, Some(handler), None).await;
    let client = client.expect("login through the proxy");
    let sftp = client.sftp().await.expect("sftp");
    let data = pattern(200_000);
    sftp.write_file("/protected-data", &data).await.expect("write");
    sftp.write_file("/scratch", b"x").await.expect("write");
    assert!(sftp.read_file("/protected-data").await.expect("read") == data);
    assert_eq!(
        code(sftp.remove("/protected-data").await),
        StatusCode::PERMISSION_DENIED
    );
    sftp.remove("/scratch").await.expect("an unprotected path is removed");
    // The refused removal never reached the server: the file is still there.
    assert_eq!(sftp.stat("/protected-data").await.expect("stat").size, Some(200_000));

    let log = log.lock().expect("log");
    assert_eq!(log.sftp_refused, ["Remove /protected-data"]);
    assert!(log.sftp.iter().any(|r| r == "Remove /scratch"), "{:?}", log.sftp);
    assert!(log.sftp.iter().any(|r| r == "Open /protected-data"));
    // Every request let through got its response back through the proxy.
    assert_eq!(log.sftp_responses, log.sftp.len());
}
