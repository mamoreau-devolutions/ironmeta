//! Files through the server's `scp`, for servers without SFTP.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ironssh_sftp::SftpPath;
use ironssh_sftp::scp::{ScpMessage, quote_for_shell};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{Channel, ChannelEvent, Client, TokioError, TokioResult};

/// The bytes of a file sent at once.
const CHUNK: usize = 32 * 1024;
/// No path is longer.
const MAX_LINE: usize = 64 * 1024;
const MAX_STDERR: usize = 4096;
/// The failures that an error of a whole tree tells one by one.
const MAX_FAILURES: usize = 10;

/// How to copy with `scp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScpOptions {
    /// The program on the server, `scp` by default. It goes to the shell as it is: `sudo scp` works too.
    pub program: String,
    /// Directories, with what is in them.
    pub recursive: bool,
    /// The files keep their times, and their permissions whatever the umask is.
    pub preserve: bool,
}

impl Default for ScpOptions {
    fn default() -> Self {
        Self {
            program: "scp".to_owned(),
            recursive: false,
            preserve: false,
        }
    }
}

impl ScpOptions {
    fn command(&self, direction: &str, path: &[u8]) -> TokioResult<String> {
        let mut command = format!("{} {direction}", self.program);
        if self.recursive {
            command += " -r";
        }
        if self.preserve {
            command += " -p";
        }
        command += if path.starts_with(b"-") { " -- " } else { " " };
        // The command of a channel request is text here.
        command += &String::from_utf8(quote_for_shell(path)).map_err(|_| failed("the path is not UTF-8"))?;
        Ok(command)
    }
}

/// When a file was last changed and read, to the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScpTimes {
    pub modified: SystemTime,
    pub accessed: SystemTime,
}

/// Something the server sends ([`ScpReceiver::next_entry`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScpEntry {
    /// Its contents wait for [`ScpReceiver::copy_to`].
    File {
        /// Never empty, `.` or `..`, and without a slash.
        name: SftpPath,
        mode: u32,
        size: u64,
        times: Option<ScpTimes>,
    },
    /// The entries up to its [`EndDirectory`](Self::EndDirectory) are in it.
    Directory {
        name: SftpPath,
        mode: u32,
        times: Option<ScpTimes>,
    },
    EndDirectory,
}

fn failed(message: impl Into<String>) -> TokioError {
    TokioError::Scp {
        message: message.into(),
    }
}

/// The channel to the server's `scp`.
#[derive(Debug)]
struct Link {
    channel: Channel,
    input: Vec<u8>,
    position: usize,
    stderr: Vec<u8>,
    exit_status: Option<u32>,
    /// The server's `scp` goes on after its last complaint.
    is_usable: bool,
}

impl Link {
    async fn start(client: &Client, command: &str) -> TokioResult<Self> {
        let mut channel = client.open_session().await?;
        channel.exec(command).await?;
        Ok(Self {
            channel,
            input: Vec::new(),
            position: 0,
            stderr: Vec::new(),
            exit_status: None,
            is_usable: true,
        })
    }

    /// Waits for more input; `false` at its end.
    async fn fill(&mut self) -> TokioResult<bool> {
        while self.position == self.input.len() {
            match self.channel.next_event().await {
                Some(ChannelEvent::Data(data)) => (self.input, self.position) = (data, 0),
                Some(ChannelEvent::ExtendedData { data, .. }) => {
                    let room = MAX_STDERR.saturating_sub(self.stderr.len());
                    self.stderr.extend(data.into_iter().take(room));
                }
                Some(ChannelEvent::ExitStatus(status)) => self.exit_status = Some(status),
                Some(ChannelEvent::Closed) | None if self.channel.lost => return Err(TokioError::closed()),
                Some(ChannelEvent::Closed) | None => return Ok(false),
                // The error output and the status may still follow the end of the output.
                Some(_) => {}
            }
        }
        Ok(true)
    }

    async fn byte(&mut self) -> TokioResult<Option<u8>> {
        if !self.fill().await? {
            return Ok(None);
        }
        let byte = self.input.get(self.position).copied();
        self.position += 1;
        Ok(byte)
    }

    /// The rest of a line.
    async fn line(&mut self) -> TokioResult<Vec<u8>> {
        let mut line = Vec::new();
        loop {
            match self.byte().await? {
                Some(b'\n') => return Ok(line),
                None if line.is_empty() => return Err(self.ended()),
                None => return Ok(line),
                Some(byte) if line.len() < MAX_LINE => line.push(byte),
                Some(_) => {
                    self.is_usable = false;
                    return Err(failed("the server sent a line without an end"));
                }
            }
        }
    }

    /// The error for a server that ended too early: what it wrote about it.
    fn ended(&mut self) -> TokioError {
        self.is_usable = false;
        let stderr = String::from_utf8_lossy(&self.stderr);
        failed(match (stderr.trim(), self.exit_status) {
            ("", Some(status)) => format!("the server's program ended with status {status}"),
            ("", None) => "the server's program ended".to_owned(),
            (text, _) => text.to_owned(),
        })
    }

    /// The error for a byte that starts no answer: 1 or 2, or what a login script writes.
    async fn complaint(&mut self, first: u8) -> TokioError {
        // After a 1, the other side goes on.
        self.is_usable = first == 1;
        let line = match self.line().await {
            Ok(line) => line,
            Err(e) => return e,
        };
        if matches!(first, 1 | 2) {
            let text = String::from_utf8_lossy(&line);
            let text = text.trim();
            return failed(text.strip_prefix("scp: ").unwrap_or(text));
        }
        let text = [&[first], line.as_slice()].concat();
        failed(format!(
            "the server sent something else than an answer: {}",
            String::from_utf8_lossy(&text).trim()
        ))
    }

    async fn answer(&mut self) -> TokioResult<()> {
        match self.byte().await? {
            Some(0) => Ok(()),
            Some(first) => Err(self.complaint(first).await),
            None => Err(self.ended()),
        }
    }

    async fn write(&mut self, data: &[u8]) -> TokioResult<()> {
        if self.channel.write(data).await.is_ok() {
            return Ok(());
        }
        self.is_usable = false;
        // The program has ended, and may have told why.
        while let Some(byte) = self.byte().await? {
            if byte != 0 {
                return Err(self.complaint(byte).await);
            }
        }
        Err(self.ended())
    }

    /// Tells a side that sends files to go on. If it has ended, what it sent until then is still to be read.
    async fn go_on(&mut self) {
        let _ = self.channel.write(&[0]).await;
    }

    async fn say(&mut self, message: &ScpMessage) -> TokioResult<()> {
        let line = message
            .encode()
            .ok_or_else(|| failed("scp cannot send a file with this name"))?;
        self.write(&line).await?;
        self.answer().await
    }

    /// Ends the input, and waits for the end of the program.
    async fn finish(mut self) -> TokioResult<()> {
        // It may have ended already.
        let _ = self.channel.eof().await;
        while let Some(byte) = self.byte().await? {
            if byte != 0 {
                return Err(self.complaint(byte).await);
            }
        }
        match self.exit_status {
            Some(0) | None => Ok(()),
            Some(_) => Err(self.ended()),
        }
    }
}

/// Sends files to the server's `scp`, from anywhere: [`Client::scp_upload`] sends those of the local disk.
///
/// After a [`TokioError::Scp`], [`is_usable`](Self::is_usable) tells whether the next file can still be sent.
#[derive(Debug)]
pub struct ScpSender {
    link: Link,
}

impl ScpSender {
    /// Starts `scp -t` on the server. `path` is where things go: a directory, or the name of the file, or of the directory
    /// when there is none yet.
    pub async fn start(client: &Client, path: impl AsRef<[u8]>, options: &ScpOptions) -> TokioResult<Self> {
        let mut link = Link::start(client, &options.command("-t", path.as_ref())?).await?;
        link.answer().await?;
        Ok(Self { link })
    }

    pub fn is_usable(&self) -> bool {
        self.link.is_usable
    }

    /// Sends a file of `size` bytes. Its times need [`ScpOptions::preserve`]. When `contents` has less, or fails, the
    /// transfer cannot go on.
    pub async fn file(
        &mut self,
        name: impl AsRef<[u8]>,
        mode: u32,
        size: u64,
        times: Option<ScpTimes>,
        contents: &mut (impl AsyncRead + Unpin),
    ) -> TokioResult<()> {
        self.times(times).await?;
        let name = name.as_ref().to_vec();
        self.link.say(&ScpMessage::File { mode, size, name }).await?;
        // Until the contents are out.
        self.link.is_usable = false;
        let mut buf = vec![0; CHUNK];
        let mut left = size;
        while left > 0 {
            let len = usize::try_from(left).map_or(CHUNK, |left| left.min(CHUNK));
            let len = contents.read(&mut buf[..len]).await?;
            if len == 0 {
                return Err(failed(format!("the file ends {left} bytes before its size")));
            }
            self.link.write(&buf[..len]).await?;
            left -= len as u64;
        }
        self.link.write(&[0]).await?;
        self.link.is_usable = true;
        self.link.answer().await
    }

    /// What follows goes into this directory, which is made when there is none. It needs [`ScpOptions::recursive`].
    pub async fn enter_directory(
        &mut self,
        name: impl AsRef<[u8]>,
        mode: u32,
        times: Option<ScpTimes>,
    ) -> TokioResult<()> {
        self.times(times).await?;
        let name = name.as_ref().to_vec();
        self.link.say(&ScpMessage::Directory { mode, name }).await
    }

    pub async fn leave_directory(&mut self) -> TokioResult<()> {
        self.link.say(&ScpMessage::EndDirectory).await
    }

    /// Waits for the end of the server's `scp`. It fails when something was not written.
    pub async fn finish(self) -> TokioResult<()> {
        self.link.finish().await
    }

    async fn times(&mut self, times: Option<ScpTimes>) -> TokioResult<()> {
        let Some(times) = times else {
            return Ok(());
        };
        let seconds = |time: SystemTime| time.duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
        self.link
            .say(&ScpMessage::Times {
                modified: seconds(times.modified),
                accessed: seconds(times.accessed),
            })
            .await
    }
}

/// Receives files from the server's `scp`, to anywhere: [`Client::scp_download`] writes them to the local disk.
#[derive(Debug)]
pub struct ScpReceiver {
    link: Link,
    depth: usize,
    /// The size of a file whose contents were not asked for yet.
    contents: Option<u64>,
    /// The server waits for an answer before it goes on. It does not after a complaint about a file it leaves out.
    is_waiting: bool,
}

impl ScpReceiver {
    /// Starts `scp -f` on the server for a file, or for a directory with [`ScpOptions::recursive`].
    pub async fn start(client: &Client, path: impl AsRef<[u8]>, options: &ScpOptions) -> TokioResult<Self> {
        let link = Link::start(client, &options.command("-f", path.as_ref())?).await?;
        Ok(Self {
            link,
            depth: 0,
            contents: None,
            is_waiting: true,
        })
    }

    /// Whether more can come after the last [`TokioError::Scp`]: the server may only lack one file of many.
    pub fn is_usable(&self) -> bool {
        self.link.is_usable
    }

    /// The next file or directory, or `None` at the end. The contents of a file that were not copied are dropped.
    pub async fn next_entry(&mut self) -> TokioResult<Option<ScpEntry>> {
        if self.contents.is_some() {
            self.copy_to(&mut tokio::io::sink()).await?;
        }
        let mut times = None;
        if core::mem::take(&mut self.is_waiting) {
            self.link.go_on().await;
        }
        loop {
            let first = match self.link.byte().await? {
                None if self.depth == 0 && self.link.exit_status.unwrap_or_default() == 0 => return Ok(None),
                None => return Err(self.link.ended()),
                Some(first @ (1 | 2)) => return Err(self.link.complaint(first).await),
                Some(first) => first,
            };
            let line = [&[first], self.link.line().await?.as_slice()].concat();
            let time = |seconds| UNIX_EPOCH.checked_add(Duration::from_secs(seconds));
            return match ScpMessage::decode(&line) {
                Some(ScpMessage::Times { modified, accessed }) => {
                    times = time(modified)
                        .zip(time(accessed))
                        .map(|(modified, accessed)| ScpTimes { modified, accessed });
                    self.link.go_on().await;
                    continue;
                }
                Some(ScpMessage::File { mode, size, name }) => {
                    self.contents = Some(size);
                    let name = name.into();
                    Ok(Some(ScpEntry::File {
                        name,
                        mode,
                        size,
                        times,
                    }))
                }
                Some(ScpMessage::Directory { mode, name }) => {
                    self.depth += 1;
                    self.is_waiting = true;
                    let name = name.into();
                    Ok(Some(ScpEntry::Directory { name, mode, times }))
                }
                Some(ScpMessage::EndDirectory) if self.depth > 0 => {
                    self.depth -= 1;
                    self.is_waiting = true;
                    Ok(Some(ScpEntry::EndDirectory))
                }
                _ => {
                    self.link.is_usable = false;
                    Err(failed(format!(
                        "the server sent something else than a file: {}",
                        String::from_utf8_lossy(&line).trim()
                    )))
                }
            };
        }
    }

    /// Copies the contents of the file that [`next_entry`](Self::next_entry) just gave. When the server could not read all of
    /// it, this fails after the copy, and the rest of it is not what the file has.
    pub async fn copy_to(&mut self, to: &mut (impl AsyncWrite + Unpin)) -> TokioResult<()> {
        let Some(mut left) = self.contents.take() else {
            return Ok(());
        };
        // Until the contents are in.
        self.link.is_usable = false;
        self.link.go_on().await;
        while left > 0 {
            if !self.link.fill().await? {
                return Err(self.link.ended());
            }
            let data = &self.link.input[self.link.position..];
            let data = &data[..usize::try_from(left).map_or(data.len(), |left| left.min(data.len()))];
            to.write_all(data).await?;
            left -= data.len() as u64;
            self.link.position += data.len();
        }
        to.flush().await?;
        self.link.is_usable = true;
        self.is_waiting = true;
        self.link.answer().await
    }
}

/// What went wrong with files of a tree, whose others are copied nevertheless.
#[derive(Default)]
struct Failures {
    messages: Vec<String>,
    count: usize,
}

impl Failures {
    fn add(&mut self, message: String) {
        self.count += 1;
        if self.count <= MAX_FAILURES {
            self.messages.push(message);
        }
    }

    /// Keeps a failure of one file; gives back one that ends the transfer.
    fn keep(&mut self, result: TokioResult<()>, is_usable: bool) -> TokioResult<()> {
        match result {
            Err(TokioError::Scp { message }) if is_usable => {
                self.add(message);
                Ok(())
            }
            result => result,
        }
    }

    fn into_result(self) -> TokioResult<()> {
        if self.count == 0 {
            return Ok(());
        }
        let mut message = self.messages.join("; ");
        if self.count > self.messages.len() {
            message += &format!("; and {} more", self.count - self.messages.len());
        }
        Err(failed(message))
    }
}

fn local_failure(path: &Path, error: &std::io::Error) -> String {
    format!("{}: {error}", path.display())
}

impl Client {
    /// Copies a file, or a directory with [`ScpOptions::recursive`], to the server with its `scp`. Like that program, this puts
    /// it into `remote` when that is a directory, under its own name, and otherwise gives it that name. Links are followed.
    ///
    /// Files that cannot be copied do not keep the others from it: the error at the end tells which.
    pub async fn scp_upload(
        &self,
        local: impl AsRef<Path>,
        remote: impl AsRef<[u8]>,
        options: &ScpOptions,
    ) -> TokioResult<()> {
        enum Step {
            Send(PathBuf, Vec<u8>),
            Leave,
        }

        let local = local.as_ref();
        let first = tokio::fs::canonicalize(local).await?;
        if !options.recursive && tokio::fs::metadata(&first).await?.is_dir() {
            return Err(failed(format!("{}: a directory", local.display())));
        }
        let name = local.file_name().or_else(|| first.file_name()).unwrap_or_default();
        let mut steps = vec![Step::Send(local.to_owned(), remote_name(name))];
        let mut sender = ScpSender::start(self, remote, options).await?;
        let mut failures = Failures::default();
        // The directories around the current one: a link to one of them would never end.
        let mut parents = Vec::new();
        while let Some(step) = steps.pop() {
            let (path, name) = match step {
                Step::Send(path, name) => (path, name),
                Step::Leave => {
                    parents.pop();
                    let result = sender.leave_directory().await;
                    failures.keep(result, sender.is_usable())?;
                    continue;
                }
            };
            let metadata = match tokio::fs::metadata(&path).await {
                Ok(metadata) => metadata,
                Err(e) => {
                    failures.add(local_failure(&path, &e));
                    continue;
                }
            };
            let times = metadata
                .modified()
                .ok()
                .filter(|_| options.preserve)
                .map(|modified| ScpTimes {
                    modified,
                    accessed: metadata.accessed().unwrap_or(modified),
                });
            if !ScpMessage::is_name(&name) {
                failures.add(format!("{}: scp cannot send this name", path.display()));
            } else if metadata.is_dir() {
                let entries = async {
                    let mut entries = Vec::new();
                    let mut directory = tokio::fs::read_dir(&path).await?;
                    while let Some(entry) = directory.next_entry().await? {
                        entries.push(Step::Send(entry.path(), remote_name(&entry.file_name())));
                    }
                    std::io::Result::Ok((tokio::fs::canonicalize(&path).await?, entries))
                };
                match entries.await {
                    Ok((real, _)) if parents.contains(&real) => {
                        failures.add(format!("{}: a link to a directory it is in", path.display()));
                    }
                    Ok((real, entries)) => {
                        let result = sender.enter_directory(name, mode_of(&metadata), times).await;
                        if result.is_ok() {
                            parents.push(real);
                            steps.push(Step::Leave);
                            steps.extend(entries);
                        }
                        failures.keep(result, sender.is_usable())?;
                    }
                    Err(e) => failures.add(local_failure(&path, &e)),
                }
            } else if metadata.is_file() {
                match tokio::fs::File::open(&path).await {
                    Ok(mut file) => {
                        let result = sender
                            .file(name, mode_of(&metadata), metadata.len(), times, &mut file)
                            .await;
                        failures.keep(result, sender.is_usable())?;
                    }
                    Err(e) => failures.add(local_failure(&path, &e)),
                }
            } else {
                failures.add(format!("{}: not a regular file", path.display()));
            }
        }
        let end = sender.finish().await;
        failures.into_result().and(end)
    }

    /// Copies a file, or a directory with [`ScpOptions::recursive`], from the server with its `scp`. `local` is its new name: a
    /// file there is replaced, and a directory gets the files besides those it has.
    ///
    /// Files that cannot be copied do not keep the others from it: the error at the end tells which.
    pub async fn scp_download(
        &self,
        remote: impl AsRef<[u8]>,
        local: impl AsRef<Path>,
        options: &ScpOptions,
    ) -> TokioResult<()> {
        let mut receiver = ScpReceiver::start(self, remote, options).await?;
        let mut failures = Failures::default();
        // With what to give each once its files are in it.
        let mut directories: Vec<(PathBuf, u32, Option<ScpTimes>)> = Vec::new();
        loop {
            let entry = match receiver.next_entry().await {
                Ok(Some(entry)) => entry,
                Ok(None) => break,
                Err(e) if receiver.is_usable() => {
                    failures.keep(Err(e), true)?;
                    continue;
                }
                // The end of a program whose complaints came before.
                Err(TokioError::Scp { .. }) if failures.count > 0 && receiver.link.exit_status.is_some() => break,
                Err(e) => return Err(e),
            };
            let place = |name: &SftpPath| match directories.last() {
                None => Ok(local.as_ref().to_owned()),
                Some((directory, ..)) => local_name(name).map(|name| directory.join(name)),
            };
            match entry {
                ScpEntry::File { name, mode, times, .. } => {
                    let path = place(&name)?;
                    let mut file = tokio::fs::File::create(&path).await?;
                    let result = receiver.copy_to(&mut file).await;
                    failures.keep(result, receiver.is_usable())?;
                    let file = file.into_std().await;
                    finish_local(&file, mode, times.filter(|_| options.preserve), options.preserve)?;
                }
                ScpEntry::Directory { name, mode, times } => {
                    if !options.recursive {
                        return Err(failed("the server sent a directory"));
                    }
                    let path = place(&name)?;
                    match tokio::fs::create_dir(&path).await {
                        Err(_) if tokio::fs::metadata(&path).await.is_ok_and(|metadata| metadata.is_dir()) => {}
                        result => result?,
                    }
                    directories.push((path, mode, times));
                }
                ScpEntry::EndDirectory => {
                    if let Some((path, mode, times)) = directories.pop()
                        && options.preserve
                    {
                        finish_local(&open_directory(&path)?, mode, times, true)?;
                    }
                }
            }
        }
        failures.into_result()
    }
}

#[cfg(unix)]
fn remote_name(name: &OsStr) -> Vec<u8> {
    std::os::unix::ffi::OsStrExt::as_bytes(name).to_vec()
}

#[cfg(not(unix))]
fn remote_name(name: &OsStr) -> Vec<u8> {
    // Empty, which is no name, when it is not Unicode.
    name.to_str().unwrap_or_default().as_bytes().to_vec()
}

#[cfg(unix)]
fn local_name(name: &SftpPath) -> TokioResult<PathBuf> {
    let name: &OsStr = std::os::unix::ffi::OsStrExt::from_bytes(name.as_bytes());
    Ok(name.into())
}

/// The name of a file here. Windows gives some names another meaning: a stream of a file, a device, a path.
#[cfg(not(unix))]
fn local_name(name: &SftpPath) -> TokioResult<PathBuf> {
    let refused = || failed(format!("{name}: no name for a file on this system"));
    let text = name.to_str().ok_or_else(refused)?;
    let stem = text
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    let is_device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ["COM", "LPT"].iter().any(|device| {
            stem.strip_prefix(device).is_some_and(|number| {
                number.chars().count() == 1 && !number.starts_with(|c: char| c.is_ascii_alphabetic())
            })
        });
    if is_device || text.ends_with(['.', ' ']) || text.contains(|c: char| c.is_control() || r#"\/:*?"<>|"#.contains(c))
    {
        return Err(refused());
    }
    Ok(text.into())
}

#[cfg(unix)]
fn mode_of(metadata: &std::fs::Metadata) -> u32 {
    std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o7777
}

#[cfg(not(unix))]
fn mode_of(metadata: &std::fs::Metadata) -> u32 {
    if metadata.is_dir() { 0o755 } else { 0o644 }
}

/// Gives what was copied its times, and its mode: with `preserve` all of it, and otherwise the right to run a program.
fn finish_local(file: &std::fs::File, mode: u32, times: Option<ScpTimes>, preserve: bool) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let current = file.metadata()?.permissions().mode();
        // Whoever may read it, as the umask has it, may run it.
        let mode = if preserve {
            mode & 0o777
        } else {
            current | (mode & 0o111 & (current >> 2))
        };
        if mode != current {
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
    }
    #[cfg(not(unix))]
    let _ = (mode, preserve);
    if let Some(times) = times {
        file.set_times(
            std::fs::FileTimes::new()
                .set_accessed(times.accessed)
                .set_modified(times.modified),
        )?;
    }
    Ok(())
}

#[cfg(windows)]
fn open_directory(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;

    const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    std::fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
}

#[cfg(not(windows))]
fn open_directory(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_of_a_file_and_a_directory() {
        let directory = std::env::temp_dir().join(format!("ironssh-scp-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("file");
        let file = std::fs::File::create(&path).unwrap();
        let time = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        let times = Some(ScpTimes {
            modified: time,
            accessed: time,
        });
        finish_local(&file, 0o600, times, true).unwrap();
        finish_local(&open_directory(&directory).unwrap(), 0o700, times, true).unwrap();
        for path in [&path, &directory] {
            assert_eq!(std::fs::metadata(path).unwrap().modified().unwrap(), time);
        }
        drop(file);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[cfg(not(unix))]
    #[test]
    fn names_that_mean_something_else() {
        for name in ["a:b", r"..\a", "NUL", "nul.txt", "COM1", "a.", "...", "a ", "a*"] {
            assert!(local_name(&SftpPath::from(name)).is_err(), "{name}");
        }
        assert!(local_name(&SftpPath::from(&b"\xe9"[..])).is_err());
        for name in ["a b.txt", ".hidden", "COMB", "null"] {
            assert_eq!(local_name(&SftpPath::from(name)).unwrap(), PathBuf::from(name));
        }
    }
}
