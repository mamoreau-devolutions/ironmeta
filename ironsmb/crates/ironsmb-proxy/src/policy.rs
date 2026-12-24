//! A [`Filter`] from rules, as a gateway configures one.

use ironsmb_pdu::ReadCursor;
use ironsmb_pdu::fscc::{AccessMask, CreateDisposition, CreateOptions, FileRenameInformation, InfoType, fsctl};
use ironsmb_pdu::{ChangeNotifyFlags, Command, RequestBody};

use crate::filter::{Filter, OpaqueFrame, RequestInfo, Verdict, is_tree_path, share_name};

/// FSCTLs a client needs on any share: `FSCTL_VALIDATE_NEGOTIATE_INFO`, `FSCTL_DFS_GET_REFERRALS(_EX)`,
/// `FSCTL_QUERY_NETWORK_INTERFACE_INFO`, and `FSCTL_PIPE_TRANSCEIVE`/`FSCTL_PIPE_WAIT` for named pipes.
pub const BASELINE_FSCTLS: [u32; 6] = [
    0x0014_0204,
    0x0006_0194,
    0x0006_01B0,
    0x0014_01FC,
    0x0011_C017,
    0x0011_0018,
];

/// A filter that denies what its rules do not allow.
///
/// - Shares: only those allowed by name (`allow_share`, case-insensitive), or any (`allow_any_share`). `IPC$` is a
///   share like the others: allow it for named pipes.
/// - Named pipes: when `allow_pipe` was called, only those pipes may be opened on `IPC$`.
/// - Paths: with `allow_path_prefix`, a CREATE on a disk share must name a path under one of the prefixes.
/// - `read_only`: denies opening for writing or deleting, creating or overwriting, WRITE, SET_INFO and copies by the
///   server (except on named pipes).
///   Setting a reparse point, which could lead out of the prefix, is denied unless `allow_fsctl` allows it.
/// - Commands: `deny_command` refuses a command outright; refusing WRITE refuses the copies by the server
///   (`FSCTL_SRV_COPYCHUNK`, `FSCTL_SRV_COPYCHUNK_WRITE`) too.
/// - IOCTLs: when `allow_fsctl` was called, only [`BASELINE_FSCTLS`] and those codes pass.
/// - Encrypted or compressed frames cannot be inspected: refused (the connection ends) unless `allow_opaque`.
///   With session encryption (`SMB2_SESSION_FLAG_ENCRYPT_DATA`) every request after SESSION_SETUP is encrypted,
///   so share and path rules cannot be enforced: terminate and re-originate instead.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    any_share: bool,
    shares: Vec<String>,
    pipes: Option<Vec<String>>,
    path_prefixes: Option<Vec<String>>,
    read_only: bool,
    denied_commands: Vec<Command>,
    fsctls: Option<Vec<u32>>,
    allow_opaque: bool,
}

impl Policy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_share(mut self, share: &str) -> Self {
        self.shares.push(share.trim_start_matches('\\').to_ascii_lowercase());
        self
    }

    pub fn allow_any_share(mut self) -> Self {
        self.any_share = true;
        self
    }

    pub fn allow_pipe(mut self, pipe: &str) -> Self {
        self.pipes
            .get_or_insert_with(Vec::new)
            .push(pipe.trim_start_matches('\\').to_ascii_lowercase());
        self
    }

    /// Allows paths under `prefix` (backslashes, relative to the share, case-insensitive): `docs` allows `docs`
    /// and `docs\a.txt`, not `docs2`. The share root stays reachable, for listing it.
    pub fn allow_path_prefix(mut self, prefix: &str) -> Self {
        self.path_prefixes.get_or_insert_with(Vec::new).push(normalize(prefix));
        self
    }

    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    pub fn deny_command(mut self, command: Command) -> Self {
        self.denied_commands.push(command);
        self
    }

    pub fn allow_fsctl(mut self, code: u32) -> Self {
        self.fsctls.get_or_insert_with(|| BASELINE_FSCTLS.to_vec()).push(code);
        self
    }

    pub fn allow_opaque(mut self, allow: bool) -> Self {
        self.allow_opaque = allow;
        self
    }

    fn share_allowed(&self, share: Option<&str>) -> bool {
        if share.is_some_and(|path| !is_tree_path(path)) {
            return false;
        }
        self.any_share || share.is_some_and(|s| self.shares.iter().any(|allowed| *allowed == share_name(s)))
    }

    fn path_allowed(&self, path: &str) -> bool {
        let Some(prefixes) = &self.path_prefixes else {
            return true;
        };
        let path = normalize(path);
        // Servers that resolve `..` (Samba) would leave the prefix: no dot components at all under prefixes.
        if path
            .split('\\')
            .any(|part| part.trim_end_matches(['.', ' ']).is_empty() && !part.is_empty())
        {
            return false;
        }
        path.is_empty()
            || prefixes
                .iter()
                .any(|p| path == *p || path.strip_prefix(p.as_str()).is_some_and(|rest| rest.starts_with('\\')))
    }

    /// The name of a CREATE. In a DFS operation a DFS share takes the first two components (`server\share`) off, and
    /// any other share takes the name as it is: both readings must be allowed, unless the server said that the share is
    /// a DFS one and the name starts with it.
    fn create_allowed(&self, name: &str, request: &RequestInfo) -> bool {
        if !request.dfs {
            return self.path_allowed(name);
        }
        let name = normalize(name);
        let mut parts = name.split('\\').filter(|part| !part.is_empty());
        let (_, share) = (parts.next(), parts.next());
        let rest = parts.collect::<Vec<_>>().join("\\");
        let prefixed = share.is_some() && share == request.share_name().as_deref();
        self.path_allowed(&rest) && ((prefixed && request.dfs_share) || self.path_allowed(&name))
    }

    /// Whether a name a CREATE used may mean the root of the share (see [`Policy::create_allowed`]).
    fn may_be_root(name: &str, request: &RequestInfo) -> bool {
        let name = normalize(name);
        let prefixed = request
            .share_name()
            .is_some_and(|share| name.split('\\').filter(|part| !part.is_empty()).nth(1) == Some(share.as_str()));
        let rest = name.split('\\').filter(|part| !part.is_empty()).count();
        rest == 0 || (prefixed && rest == 2)
    }

    fn decide(&self, request: &RequestInfo) -> Result<(), &'static str> {
        // CANCEL is never denied: it carries the MessageId of the request it cancels, and an error answered in its
        // place would be taken for that request's response.
        if self.denied_commands.contains(&request.command) && request.command != Command::Cancel {
            return Err("command denied");
        }
        let Some(body) = &request.body else {
            return Err("request not understood");
        };
        let ipc = request.share_name().as_deref() == Some("ipc$");
        match body {
            RequestBody::Negotiate(_)
            | RequestBody::SessionSetup(_)
            | RequestBody::Logoff
            | RequestBody::Echo
            | RequestBody::Cancel
            | RequestBody::TreeDisconnect
            | RequestBody::OplockBreak(_) => return Ok(()),
            RequestBody::TreeConnect(tc) => {
                return if self.share_allowed(Some(&tc.path)) {
                    Ok(())
                } else {
                    Err("share not allowed")
                };
            }
            _ => {}
        }
        if !self.share_allowed(request.share.as_deref()) {
            return Err("share not allowed");
        }
        match body {
            RequestBody::Create(create) if ipc => {
                if let Some(pipes) = &self.pipes
                    && !pipes.contains(&normalize(&create.name))
                {
                    return Err("pipe not allowed");
                }
            }
            RequestBody::Create(create) => {
                if !self.create_allowed(&create.name, request) {
                    return Err("path not allowed");
                }
                if self.read_only && writes(create.desired_access, create.create_disposition, create.create_options) {
                    return Err("read-only");
                }
            }
            // The share root stays reachable; watching the tree under it would tell of every path in the share.
            RequestBody::ChangeNotify(notify)
                if self.path_prefixes.is_some()
                    && !ipc
                    && notify.flags.contains(ChangeNotifyFlags::WATCH_TREE)
                    && request
                        .path
                        .as_deref()
                        .is_none_or(|path| Self::may_be_root(path, request)) =>
            {
                return Err("recursive watch outside of the allowed paths");
            }
            RequestBody::Write(_) | RequestBody::SetInfo(_) if self.read_only && !ipc => return Err("read-only"),
            // A rename or a hard link names a second path, which must be allowed too.
            RequestBody::SetInfo(set)
                if set.info_type == InfoType::FILE && NAMING_CLASSES.contains(&set.file_info_class) =>
            {
                let target = FileRenameInformation::decode(&mut ReadCursor::new(&set.buffer))
                    .map_err(|_| "rename or link not understood")?;
                if !self.path_allowed(&target.file_name) {
                    return Err("path not allowed");
                }
            }
            RequestBody::Ioctl(ioctl) => {
                if matches!(ioctl.ctl_code, fsctl::SRV_COPYCHUNK | fsctl::SRV_COPYCHUNK_WRITE) {
                    if self.denied_commands.contains(&Command::Write) {
                        return Err("command denied");
                    }
                    if self.read_only {
                        return Err("read-only");
                    }
                }
                // A junction or a link under a prefix would lead the server out of it.
                if ioctl.ctl_code == fsctl::SET_REPARSE_POINT && self.path_prefixes.is_some() && self.fsctls.is_none() {
                    return Err("reparse points not allowed under path prefixes");
                }
                if let Some(codes) = &self.fsctls
                    && !codes.contains(&ioctl.ctl_code)
                {
                    return Err("FSCTL not allowed");
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// `FileRenameInformation`, `FileLinkInformation` and their `Ex` forms ([MS-FSCC] 2.4.42.2, 2.4.27.2, 2.4.43,
/// 2.4.28): the target name sits at the same place in all four.
const NAMING_CLASSES: [u8; 4] = [10, 11, 65, 72];

fn normalize(path: &str) -> String {
    path.replace('/', "\\").trim_matches('\\').to_ascii_lowercase()
}

/// Whether a CREATE may change the file system.
fn writes(access: AccessMask, disposition: CreateDisposition, options: CreateOptions) -> bool {
    let write = AccessMask::FILE_WRITE_DATA
        | AccessMask::FILE_APPEND_DATA
        | AccessMask::FILE_WRITE_EA
        | AccessMask::FILE_WRITE_ATTRIBUTES
        | AccessMask::FILE_DELETE_CHILD
        | AccessMask::DELETE
        | AccessMask::WRITE_DAC
        | AccessMask::WRITE_OWNER
        | AccessMask::GENERIC_WRITE
        | AccessMask::GENERIC_ALL
        | AccessMask::MAXIMUM_ALLOWED;
    access.intersects(write)
        || disposition != CreateDisposition::OPEN
        || options.contains(CreateOptions::DELETE_ON_CLOSE)
}

impl Filter for Policy {
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        match self.decide(request) {
            Ok(()) => Verdict::Allow,
            Err(reason) => {
                tracing::info!(
                    command = ?request.command,
                    share = request.share.as_deref(),
                    path = request.path.as_deref(),
                    reason,
                    "request denied by the policy"
                );
                Verdict::deny()
            }
        }
    }

    fn on_opaque(&mut self, frame: &OpaqueFrame) -> bool {
        let _ = frame;
        self.allow_opaque
    }
}
