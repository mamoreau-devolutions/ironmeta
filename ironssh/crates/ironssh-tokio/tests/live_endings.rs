//! How commands, copies and connections end with a real Windows server, straight and through the proxy.
//!
//! What arrives is compared, not only the exit status. Skipped unless `IRONSSH_TEST_SERVER`, `RDP_USERNAME` and `RDP_PASSWORD`
//! are set, as `live.rs`.

mod common;

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use ironssh_tokio::proxy::{Upstream, relay};
use ironssh_tokio::{Client, Config, Credentials, HostKeyPolicy, OpenFlags, SftpClient, TokioError};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::time::{Instant, timeout};

const LIMIT: Duration = Duration::from_secs(120);

fn setup() -> Option<(String, Config)> {
    let var = |name| std::env::var(name).ok().filter(|v: &String| !v.is_empty());
    let server = var("IRONSSH_TEST_SERVER")?;
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:22")
    };
    let credentials = Credentials::password(var("RDP_USERNAME")?, var("RDP_PASSWORD")?);
    Some((server, Config::new(credentials, HostKeyPolicy::AcceptAny)))
}

/// Bytes that do not repeat.
fn bytes(len: usize) -> Vec<u8> {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Lines that are all different.
fn lines(count: usize) -> Vec<u8> {
    (0..count)
        .flat_map(|i| format!("{i} {:060}\r\n", i * 7919).into_bytes())
        .collect()
}

/// Reads at most a few packets at a time, and rests after each.
struct SlowReader<S> {
    inner: S,
    rest: Pin<Box<tokio::time::Sleep>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for SlowReader<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        std::task::ready!(self.rest.as_mut().poll(cx));
        let mut data = vec![0; buf.remaining().min(60_000)];
        let mut part = ReadBuf::new(&mut data);
        std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, &mut part))?;
        buf.put_slice(part.filled());
        let next = Instant::now() + Duration::from_millis(2);
        self.rest.as_mut().reset(next);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SlowReader<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn slow<S>(inner: S) -> SlowReader<S> {
    SlowReader {
        inner,
        rest: Box::pin(tokio::time::sleep(Duration::ZERO)),
    }
}

/// A connection to the server, straight or through the proxy.
struct Live {
    client: Client,
    proxy: Option<tokio::task::JoinHandle<()>>,
}

impl Live {
    async fn open(through_proxy: bool, slow_reader: bool, rekey_after_bytes: Option<u64>) -> Option<Self> {
        let (server, mut config) = setup()?;
        config.rekey_after_bytes = rekey_after_bytes;
        if !through_proxy {
            let stream = tokio::net::TcpStream::connect(&server).await.expect("connect");
            let client = if slow_reader {
                Client::connect_stream(slow(stream), config).await
            } else {
                Client::connect_stream(stream, config).await
            };
            return Some(Self {
                client: client.expect("login"),
                proxy: None,
            });
        }
        let filter = common::TestFilter {
            log: std::sync::Arc::default(),
            alice_key: None,
            upstream: Box::new(move || {
                let tcp = std::net::TcpStream::connect(&server).ok()?;
                tcp.set_nonblocking(true).ok()?;
                let stream = tokio::net::TcpStream::from_std(tcp).ok()?;
                Some(Upstream::new(Box::new(stream), config.clone()))
            }),
            recorders: std::collections::HashMap::new(),
        };
        let (near, far) = tokio::io::duplex(256 * 1024);
        let proxy = tokio::spawn(async move {
            let _ = relay(far, common::proxy_config(), filter).await;
        });
        let mut alice = Config::new(Credentials::password("alice", "proxy-pass"), HostKeyPolicy::AcceptAny);
        alice.rekey_after_bytes = rekey_after_bytes;
        let client = if slow_reader {
            Client::connect_stream(slow(near), alice).await
        } else {
            Client::connect_stream(near, alice).await
        };
        Some(Self {
            client: client.expect("login through the proxy"),
            proxy: Some(proxy),
        })
    }

    /// Leaves, and sees that nobody waits longer than the limits.
    async fn leave(self) {
        let start = Instant::now();
        let _ = timeout(LIMIT, self.client.disconnect()).await.expect("the client ends");
        if let Some(proxy) = self.proxy {
            timeout(LIMIT, proxy).await.expect("the proxy ends").expect("proxy");
        }
        let elapsed = start.elapsed();
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    }
}

/// A temporary folder of the server.
struct Folder {
    client: Client,
    sftp: SftpClient,
    /// As SFTP names it: `/C:/...`.
    name: String,
}

impl Folder {
    async fn create(client: &Client, test: &str) -> Self {
        let sftp = client.sftp().await.expect("sftp");
        let home = sftp.realpath(".").await.expect("realpath").to_string();
        let name = format!("{home}/ironssh-endings-{test}-{}", std::process::id());
        sftp.mkdir(&name).await.expect("mkdir");
        Self {
            client: client.clone(),
            sftp,
            name,
        }
    }

    fn file(&self, name: &str) -> String {
        format!("{}/{name}", self.name)
    }

    /// As Windows names it.
    fn path(&self, name: &str) -> String {
        self.file(name).trim_start_matches('/').replace('/', "\\")
    }

    /// Until no program of the server has the folder in its command line, but the one that looks.
    async fn wait_until_unused(&self) {
        let id = self.name.rsplit_once('/').expect("a path").1;
        let script = format!(
            "powershell -NoProfile -Command \"@(Get-CimInstance Win32_Process|?{{$_.CommandLine -like '*{id}*' -and \
             $_.CommandLine -notlike '*Win32_Process*'}}).Count\""
        );
        for _ in 0..20 {
            let output = timeout(LIMIT, self.client.exec(&script))
                .await
                .expect("in time")
                .expect("exec");
            if String::from_utf8_lossy(&output.stdout).trim() == "0" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        panic!("programs of clients that left still run");
    }

    /// A file that a program of a client that left may still hold for a moment.
    async fn read_released(&self, name: &str) -> Vec<u8> {
        for _ in 0..20 {
            match self.sftp.read_file(&self.file(name)).await {
                Err(TokioError::Sftp { .. }) => tokio::time::sleep(Duration::from_millis(500)).await,
                result => return result.expect("read_file"),
            }
        }
        panic!("the file is still in use");
    }

    async fn remove(self) {
        for entry in self.sftp.read_dir(&self.name).await.expect("read_dir") {
            let name = entry.filename.to_string();
            if name != "." && name != ".." {
                self.sftp.remove(&self.file(&name)).await.expect("remove");
            }
        }
        self.sftp.rmdir(&self.name).await.expect("rmdir");
    }
}

/// A command that prints a file, and is over at once.
fn print(path: &str) -> String {
    format!(
        "powershell -NoProfile -Command \"$b=[IO.File]::ReadAllBytes('{path}');\
         [Console]::OpenStandardOutput().Write($b,0,$b.Length);exit 3\""
    )
}

/// Some output goes in one burst, and some has to wait for the window, while nobody reads yet.
#[tokio::test]
async fn commands_that_print_much_and_end_at_once() {
    for through_proxy in [false, true] {
        let Some(live) = Live::open(through_proxy, false, None).await else {
            return;
        };
        let folder = Folder::create(&live.client, "commands").await;
        for len in [1, 70_000, 2 << 20, 9_000_001] {
            let data = bytes(len);
            folder
                .sftp
                .write_file(&folder.file("out.bin"), &data)
                .await
                .expect("write");
            for delay in [0, 1500] {
                let mut channel = live.client.open_session().await.expect("open");
                channel.exec(&print(&folder.path("out.bin"))).await.expect("exec");
                let mut stream = channel.into_stream();
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let mut output = Vec::new();
                timeout(LIMIT, stream.read_to_end(&mut output))
                    .await
                    .expect("in time")
                    .expect("read");
                assert!(output == data, "{} bytes of {len}, or others", output.len());
                assert_eq!(
                    timeout(LIMIT, stream.wait()).await.expect("in time").expect("wait"),
                    Some(3)
                );
            }
        }

        // A program that is over within milliseconds, with a text just above the buffer of a pipe.
        let text = lines(1200);
        folder
            .sftp
            .write_file(&folder.file("out.txt"), &text)
            .await
            .expect("write");
        for _ in 0..10 {
            let command = format!("type \"{}\"", folder.path("out.txt"));
            let output = timeout(LIMIT, live.client.exec(&command))
                .await
                .expect("in time")
                .expect("exec");
            assert!(
                output.stdout == text,
                "{} bytes of {}, or others",
                output.stdout.len(),
                text.len()
            );
            assert_eq!(output.exit_status, Some(0));
        }
        folder.remove().await;
        live.leave().await;
    }
}

/// Both ways over a client that reads slowly, with new keys again and again meanwhile.
#[tokio::test]
async fn large_files_with_a_slow_reader() {
    for through_proxy in [false, true] {
        let Some(live) = Live::open(through_proxy, true, Some(1 << 20)).await else {
            return;
        };
        let folder = Folder::create(&live.client, "files").await;
        let data = bytes((24 << 20) + 7);
        let file = folder.file("copy.bin");
        timeout(LIMIT, folder.sftp.write_file(&file, &data))
            .await
            .expect("in time")
            .expect("write");
        let copy = timeout(LIMIT, folder.sftp.read_file(&file))
            .await
            .expect("in time")
            .expect("read");
        assert!(copy == data, "{} bytes of {}, or others", copy.len(), data.len());
        // Over another connection, which has none of this one's state.
        let other = Live::open(false, false, None).await.expect("set up");
        let sftp = other.client.sftp().await.expect("sftp");
        assert!(sftp.read_file(&file).await.expect("read") == data);
        other.leave().await;
        folder.remove().await;
        live.leave().await;
    }
}

/// Input for a command that saves its lines as they come. Not one of PowerShell: OpenSSH for Windows (9.5) stops for good, for
/// OpenSSH's own client too, when much input is there before the program reads.
async fn save(client: &Client, path: &str) -> ironssh_tokio::ChannelStream {
    let mut channel = client.open_session().await.expect("open");
    channel.exec(&format!("findstr . > \"{path}\"")).await.expect("exec");
    channel.into_stream()
}

/// Input whose end the client announces: all of it is there once the command is over.
#[tokio::test]
async fn input_up_to_its_end() {
    for through_proxy in [false, true] {
        let Some(live) = Live::open(through_proxy, false, None).await else {
            return;
        };
        let folder = Folder::create(&live.client, "input").await;
        let data = lines(80_000);
        let mut stream = save(&live.client, &folder.path("in.txt")).await;
        timeout(LIMIT, stream.write_all(&data))
            .await
            .expect("in time")
            .expect("write");
        stream.shutdown().await.expect("shutdown");
        assert_eq!(
            timeout(LIMIT, stream.wait()).await.expect("in time").expect("wait"),
            Some(0)
        );
        let saved = folder.sftp.read_file(&folder.file("in.txt")).await.expect("read");
        assert!(saved == data, "{} bytes of {}, or others", saved.len(), data.len());
        folder.remove().await;
        live.leave().await;
    }
}

/// A client that leaves in the middle: what got there is the beginning of what it sent, the proxy ends, and the server keeps no
/// command.
#[tokio::test]
async fn a_client_that_leaves_in_the_middle() {
    for through_proxy in [false, true] {
        let Some(observer) = Live::open(false, false, None).await else {
            return;
        };
        let folder = Folder::create(&observer.client, "leaving").await;
        let (data, input) = (bytes(16 << 20), lines(50_000));
        folder
            .sftp
            .write_file(&folder.file("big.bin"), &data)
            .await
            .expect("write");

        // Input for a command, all written, but not ended. At the goodbye, OpenSSH drops what it has not passed on, all of it
        // if the program had no time to start.
        let leaving = Live::open(through_proxy, false, None).await.expect("set up");
        let mut stream = save(&leaving.client, &folder.path("in.txt")).await;
        timeout(LIMIT, stream.write_all(&input))
            .await
            .expect("in time")
            .expect("write");
        leaving.leave().await;
        folder.wait_until_unused().await;
        let saved = folder.read_released("in.txt").await;
        // The program ends the line that it got in part.
        let same = saved.iter().zip(&input).take_while(|(a, b)| a == b).count();
        assert!(
            matches!(&saved[same..], b"" | b"\r\n"),
            "{same} bytes of {}",
            saved.len()
        );

        // An upload, whose writes the server confirmed.
        let leaving = Live::open(through_proxy, false, None).await.expect("set up");
        let sftp = leaving.client.sftp().await.expect("sftp");
        let file = sftp
            .open(&folder.file("up.bin"), OpenFlags::WRITE | OpenFlags::CREATE)
            .await
            .expect("open");
        file.write_all(0, &data[..5 << 20]).await.expect("write");
        leaving.leave().await;
        assert!(folder.read_released("up.bin").await == data[..5 << 20]);

        // A download and a command's output, while both are on their way.
        let leaving = Live::open(through_proxy, false, None).await.expect("set up");
        let sftp = leaving.client.sftp().await.expect("sftp");
        let big = folder.file("big.bin");
        let downloading = tokio::spawn(async move { sftp.read_file(&big).await });
        let mut channel = leaving.client.open_session().await.expect("open");
        channel.exec(&print(&folder.path("big.bin"))).await.expect("exec");
        let mut stream = channel.into_stream();
        let mut start = vec![0; 100_000];
        timeout(LIMIT, stream.read_exact(&mut start))
            .await
            .expect("in time")
            .expect("read");
        assert!(start == data[..start.len()]);
        leaving.leave().await;
        // Whole, if it was over just before.
        if let Ok(copy) = timeout(LIMIT, downloading).await.expect("in time").expect("task") {
            assert!(copy == data);
        }
        folder.wait_until_unused().await;
        folder.remove().await;
        observer.leave().await;
    }
}
