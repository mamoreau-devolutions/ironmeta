//! Random SFTP requests answered by OpenSSH's `sftp-server`, by [`LocalFs`] and by [`MemoryFs`]: the same
//! statuses, data, sizes and listings, whatever was done before.
//!
//! Runs when `IRONSSH_TEST_SFTP_SERVER` gives the path of an `sftp-server`; `IRONSSH_SFTP_SESSIONS` sets the
//! number of sessions and `IRONSSH_SFTP_SEED` the first seed.

#![allow(clippy::unwrap_used, clippy::print_stdout, reason = "tests")]

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use ironssh_sftp::extensions::ExtendedRequest;
use ironssh_sftp::local::LocalFs;
use ironssh_sftp::memory::MemoryFs;
use ironssh_sftp::server::{FileSystem, SftpServer};
use ironssh_sftp::{FileAttributes, Hello, OpenFlags, PacketReader, Request, Response, SftpPath, packet_type};

/// xorshift64*
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) % n
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[usize::try_from(self.below(items.len() as u64)).unwrap()]
    }

    fn path(&mut self) -> SftpPath {
        // Two names that are one name when decoded as text.
        #[cfg(target_os = "linux")]
        if self.below(6) == 0 {
            return self.pick(&[b"\xE8".as_slice(), b"\xE9", b"d/\xE8", b"d/\xE9"]).into();
        }
        const PATHS: &[&str] = &[
            "a", "a", "b", "b", "c", "d", "d", "d/a", "d/a", "d/b", "d/e", "d/e", "d/e/a", "d/e/b", "e", "e/a", "./a",
            "d//a", "a/b", "a/b/c", "nope/a",
        ];
        self.pick(PATHS).into()
    }
}

/// A server and its handles, in the order they were opened.
trait Server {
    fn ask(&mut self, request: Request) -> Response;
}

impl<F: FileSystem> Server for SftpServer<F> {
    fn ask(&mut self, request: Request) -> Response {
        self.handle(request)
    }
}

struct OpenSsh {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    reader: PacketReader,
    id: u32,
}

impl OpenSsh {
    fn start(program: &str, root: &Path) -> Self {
        let mut child = Command::new(program)
            .arg("-e")
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut server = Self {
            stdin: child.stdin.take().unwrap(),
            stdout: child.stdout.take().unwrap(),
            child,
            reader: PacketReader::new(),
            id: 0,
        };
        server
            .stdin
            .write_all(&Hello::init().encode_packet(packet_type::INIT).unwrap())
            .unwrap();
        let version = server.packet();
        Hello::decode_packet(&version, packet_type::VERSION).unwrap();
        server
    }

    fn packet(&mut self) -> Vec<u8> {
        loop {
            if let Some(packet) = self.reader.next_packet().unwrap() {
                return packet;
            }
            let mut buffer = [0; 65536];
            let len = self.stdout.read(&mut buffer).unwrap();
            assert_ne!(len, 0, "sftp-server ended");
            self.reader.push(&buffer[..len]);
        }
    }
}

impl Drop for OpenSsh {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server for OpenSsh {
    fn ask(&mut self, request: Request) -> Response {
        self.id += 1;
        self.stdin.write_all(&request.encode_packet(self.id).unwrap()).unwrap();
        let packet = self.packet();
        let (id, response) = Response::decode_packet(&packet).unwrap();
        assert_eq!(id, self.id);
        response
    }
}

/// One of our servers (`None` once it is no longer comparable) and the handles it gave.
type Compared = (&'static str, Option<Box<dyn Server>>, Vec<Vec<u8>>);

/// A request naming handles by number.
#[derive(Debug, Clone)]
enum Step {
    Path(Request),
    Handle(usize, HandleStep),
    CopyData(usize, u64, u64, usize, u64),
    List(SftpPath),
}

#[derive(Debug, Clone)]
enum HandleStep {
    Read(u64, u32),
    Write(u64, Vec<u8>),
    Fstat,
    SetSize(u64),
    Fsync,
    Close,
}

fn size(size: u64) -> FileAttributes {
    FileAttributes {
        size: Some(size),
        ..FileAttributes::default()
    }
}

fn step(rng: &mut Rng, handles: usize) -> Step {
    let handle = usize::try_from(rng.below(handles.max(1) as u64)).unwrap();
    // Mostly the latest ones.
    let handle = if rng.below(3) == 0 {
        handle
    } else {
        handles.saturating_sub(1 + usize::try_from(rng.below(3)).unwrap())
    };
    let offset = |rng: &mut Rng| if rng.below(3) == 0 { rng.below(40) } else { 0 };
    match rng.below(30) {
        0..=6 => {
            let mut flags = OpenFlags(u32::try_from(rng.below(64)).unwrap());
            if !flags.contains(OpenFlags::WRITE) {
                // Appending and truncating without writing are up to the system.
                flags = OpenFlags(flags.0 & (OpenFlags::READ | OpenFlags::CREATE | OpenFlags::EXCLUSIVE).0);
            }
            Step::Path(Request::Open {
                path: rng.path(),
                flags,
                attrs: FileAttributes::default(),
            })
        }
        7..=9 => Step::Handle(
            handle,
            HandleStep::Read(offset(rng), u32::try_from(rng.below(50)).unwrap()),
        ),
        10..=13 => {
            let byte = u8::try_from(rng.below(26)).unwrap() + b'a';
            Step::Handle(
                handle,
                HandleStep::Write(offset(rng), vec![byte; usize::try_from(1 + rng.below(30)).unwrap()]),
            )
        }
        14 => Step::Handle(handle, HandleStep::Fstat),
        15 => Step::Handle(handle, HandleStep::SetSize(rng.below(60))),
        16 => Step::Handle(handle, HandleStep::Fsync),
        17..=18 => Step::Handle(handle, HandleStep::Close),
        19 => Step::CopyData(
            handle,
            offset(rng),
            rng.below(3) * 10,
            usize::try_from(rng.below(handles.max(1) as u64)).unwrap(),
            offset(rng),
        ),
        20 => Step::List(rng.path()),
        21 => Step::Path(Request::Stat { path: rng.path() }),
        22 => Step::Path(Request::Lstat { path: rng.path() }),
        23 => Step::Path(Request::Setstat {
            path: rng.path(),
            attrs: size(rng.below(60)),
        }),
        24 => Step::Path(Request::Remove { path: rng.path() }),
        25 | 26 => Step::Path(Request::Mkdir {
            path: rng.path(),
            attrs: FileAttributes::default(),
        }),
        27 => Step::Path(Request::Rmdir { path: rng.path() }),
        28 => {
            let (from, to) = (rng.path(), rng.path());
            Step::Path(if rng.below(2) == 0 {
                Request::Rename { from, to }
            } else {
                ExtendedRequest::PosixRename { from, to }.to_request().unwrap()
            })
        }
        _ => Step::Path(
            ExtendedRequest::Hardlink {
                existing: rng.path(),
                new: rng.path(),
            }
            .to_request()
            .unwrap(),
        ),
    }
}

/// The outcome in words, without what may differ (handles, times, modes, order of listings).
fn outcome(response: &Response) -> String {
    match response {
        Response::Status { code, .. } => code.name().to_owned(),
        Response::Handle(_) => "handle".to_owned(),
        Response::Data(data) => format!("{:?}", String::from_utf8_lossy(data)),
        Response::Name(names) => format!("{names:?}"),
        Response::Attrs(attrs) => attributes(attrs),
        Response::ExtendedReply(_) => "reply".to_owned(),
    }
}

fn attributes(attrs: &FileAttributes) -> String {
    if attrs.is_dir() {
        "directory".to_owned()
    } else {
        format!("file of {:?}", attrs.size)
    }
}

/// Which error it was matters when looking something up only: clients act on `SSH_FX_NO_SUCH_FILE`.
fn comparable<'a>(step: &Step, outcome: &'a str) -> &'a str {
    let lookup = matches!(
        step,
        Step::List(_) | Step::Path(Request::Open { .. } | Request::Stat { .. } | Request::Lstat { .. })
    );
    match outcome {
        "no such file" if lookup => outcome,
        "no such file" | "failure" | "permission denied" | "bad message" => "error",
        outcome => outcome,
    }
}

/// Performs `step`, with `handles` those the server gave.
fn perform(server: &mut dyn Server, handles: &mut Vec<Vec<u8>>, step: &Step) -> String {
    let handle = |handles: &Vec<Vec<u8>>, i: usize| handles.get(i).cloned().unwrap_or_else(|| b"none".to_vec());
    let request = match step.clone() {
        Step::Path(request) => request,
        Step::Handle(i, step) => {
            let handle = handle(handles, i);
            match step {
                HandleStep::Read(offset, len) => Request::Read { handle, offset, len },
                HandleStep::Write(offset, data) => Request::Write { handle, offset, data },
                HandleStep::Fstat => Request::Fstat { handle },
                HandleStep::SetSize(len) => Request::Fsetstat {
                    handle,
                    attrs: size(len),
                },
                HandleStep::Fsync => ExtendedRequest::Fsync { handle }.to_request().unwrap(),
                HandleStep::Close => {
                    // Numbers are reused: name the closed one no more.
                    if let Some(slot) = handles.get_mut(i) {
                        *slot = b"none".to_vec();
                    }
                    Request::Close { handle }
                }
            }
        }
        Step::CopyData(from, from_offset, length, to, to_offset) => ExtendedRequest::CopyData {
            from: handle(handles, from),
            from_offset,
            length,
            to: handle(handles, to),
            to_offset,
        }
        .to_request()
        .unwrap(),
        Step::List(path) => {
            let handle = match server.ask(Request::Opendir { path }) {
                Response::Handle(handle) => handle,
                other => return outcome(&other),
            };
            let mut names = Vec::new();
            let end = loop {
                match server.ask(Request::Readdir { handle: handle.clone() }) {
                    Response::Name(entries) => names.extend(entries),
                    other => break outcome(&other),
                }
            };
            server.ask(Request::Close { handle });
            let mut names: Vec<String> = names
                .iter()
                .filter(|entry| entry.filename != "." && entry.filename != "..")
                .map(|entry| format!("{} ({})", entry.filename, attributes(&entry.attrs)))
                .collect();
            names.sort();
            return format!("{names:?}, {end}");
        }
    };
    let response = server.ask(request);
    if let Response::Handle(handle) = &response {
        handles.push(handle.clone());
    }
    outcome(&response)
}

/// `step` for OpenSSH: a copy to the end of a file into the same file, through another handle, grows it as fast as it is
/// read, and OpenSSH goes on until the disk is full. It gets the length that is there now.
fn bounded(step: &Step, openssh: &mut OpenSsh, handles: &[Vec<u8>]) -> Step {
    if let Step::CopyData(from, from_offset, 0, to, to_offset) = *step
        && let Some(handle) = handles.get(from).cloned()
        && let Response::Attrs(attrs) = openssh.ask(Request::Fstat { handle })
    {
        let left = attrs.size.unwrap_or(0).saturating_sub(from_offset);
        return Step::CopyData(from, from_offset, left, to, to_offset);
    }
    step.clone()
}

fn temporary(name: &str, seed: u64) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("ironssh-sftp-{}-{seed}-{name}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn random_requests_are_answered_as_by_openssh() {
    let Some(program) = std::env::var("IRONSSH_TEST_SFTP_SERVER").ok().filter(|p| !p.is_empty()) else {
        return;
    };
    let number = |name: &str| -> Option<u64> { std::env::var(name).ok().and_then(|n| n.parse().ok()) };
    let first = number("IRONSSH_SFTP_SEED").unwrap_or(0);
    let mut differences: std::collections::BTreeMap<String, (u32, String)> = std::collections::BTreeMap::new();
    for seed in first..first + number("IRONSSH_SFTP_SESSIONS").unwrap_or(60) {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let (theirs, ours) = (temporary("openssh", seed), temporary("local", seed));
        let mut openssh = OpenSsh::start(&program, &theirs);
        let mut servers: Vec<Compared> = vec![
            (
                "LocalFs",
                Some(Box::new(SftpServer::new(LocalFs::new(&ours).unwrap()))),
                Vec::new(),
            ),
            ("MemoryFs", Some(Box::new(SftpServer::new(MemoryFs::new()))), Vec::new()),
        ];
        let mut handles = Vec::new();
        let mut log = Vec::new();
        for _ in 0..80 {
            let step = step(&mut rng, handles.len());
            let theirs_to_do = bounded(&step, &mut openssh, &handles);
            let expected = perform(&mut openssh, &mut handles, &theirs_to_do);
            log.push(format!("{step:?} -> {expected}").replace(
                "size: None, uid_gid: None, permissions: None, atime_mtime: None, extended: []",
                "",
            ));
            let moves = match &step {
                Step::Path(Request::Remove { .. } | Request::Rename { .. }) => true,
                Step::Path(Request::Extended { name, .. }) => name != "fsync@openssh.com",
                _ => false,
            };
            for (name, server, handles) in &mut servers {
                let Some(open) = server else { continue };
                let got = perform(open.as_mut(), handles, &step);
                if matches!(step, Step::CopyData(..)) && got != expected {
                    // OpenSSH calls a short copy a success and refuses one within a file.
                    *server = None;
                    continue;
                }
                if matches!(step, Step::Handle(_, HandleStep::Fsync)) {
                    // Whether a file open for reading can be flushed is up to the system.
                    continue;
                }
                if let Step::Path(Request::Open { path, .. }) = &step
                    && got != expected
                    && outcome(&openssh.ask(Request::Stat { path: path.clone() })) == "directory"
                {
                    // So is whether a directory opens as a file.
                    *server = None;
                    continue;
                }
                if comparable(&step, &got) == comparable(&step, &expected) {
                    if moves && expected == "ok" && *name == "MemoryFs" {
                        // Its handles follow the path, not the file.
                        *server = None;
                    }
                } else {
                    // What follows differs because of this.
                    *server = None;
                    let what = match &step {
                        Step::Path(Request::Extended { name, .. }) => name.clone(),
                        step => format!("{step:?}")
                            .chars()
                            .take_while(|c| !c.is_ascii_digit())
                            .take(40)
                            .collect(),
                    };
                    let kind = |s: &str| s.split([' ', '"']).next().unwrap_or_default().to_owned();
                    let key = format!("{name}: {what}: {} instead of {}", kind(&got), kind(&expected));
                    let entry = differences.entry(key).or_insert_with(|| {
                        (
                            0,
                            format!(
                                "seed {seed}: {got}\n    {}",
                                log[log.len().saturating_sub(14)..].join("\n    ")
                            ),
                        )
                    });
                    entry.0 += 1;
                }
            }
        }
        drop((openssh, servers));
        std::fs::remove_dir_all(theirs).unwrap();
        std::fs::remove_dir_all(ours).unwrap();
    }
    for (what, (count, example)) in &differences {
        println!("{count} x {what}\n  {example}");
    }
    assert!(differences.is_empty(), "{} kinds of differences", differences.len());
}
