//! What a proxy sees of a request, and what it decides.

use ironsmb_pdu::{Command, FileId, NtStatus, RequestBody, ShareCapabilities, ShareFlags, TreeConnectResponse};

/// How much of a request a relay can see and change ([MS-SMB2] 3.1.4.1, 3.1.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Visibility {
    /// Not signed: the request can be read, rewritten, and denied with an error response.
    Clear,
    /// Signed (`SMB2_FLAGS_SIGNED`): the request can be read, but a change breaks its signature, and the client
    /// expects a signed answer the relay cannot make. Rewriting or denying it ends the connection.
    Signed,
    /// Terminated by the proxy (re-origination): read, rewrite and deny freely.
    Terminated,
}

/// A request from the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestInfo {
    pub command: Command,
    pub message_id: u64,
    pub session_id: u64,
    pub tree_id: u32,
    /// The share of the tree (`\\server\share`, as the client named it in its TREE_CONNECT), when the relay saw
    /// it connected; the share being connected for a TREE_CONNECT.
    pub share: Option<String>,
    /// The path in the share: the name of a CREATE, or the name of the open a handle-based request uses
    /// (`None` when the relay did not see it opened). Empty for the share root.
    pub path: Option<String>,
    /// The request carries `SMB2_FLAGS_DFS_OPERATIONS`: the name of a CREATE starts with the server and the share,
    /// which a DFS share takes off ([MS-SMB2] 3.3.5.9).
    pub dfs: bool,
    /// The server said that the share is a DFS one, when the proxy saw it connected.
    pub dfs_share: bool,
    /// The handle the request uses, if any.
    pub file_id: Option<FileId>,
    pub visibility: Visibility,
    /// The decoded request; `None` when ironsmb-pdu cannot decode it.
    pub body: Option<RequestBody>,
}

impl RequestInfo {
    /// The share name alone (`share` of `\\server\share`), lowercase.
    pub fn share_name(&self) -> Option<String> {
        self.share.as_deref().map(share_name)
    }

    /// The FSCTL or IOCTL code of an IOCTL request.
    pub fn ctl_code(&self) -> Option<u32> {
        match &self.body {
            Some(RequestBody::Ioctl(ioctl)) => Some(ioctl.ctl_code),
            _ => None,
        }
    }
}

/// Whether the server of a TREE_CONNECT answered that the share is a DFS one.
pub(crate) fn is_dfs_share(response: &TreeConnectResponse) -> bool {
    response.share_flags.intersects(ShareFlags::DFS | ShareFlags::DFS_ROOT)
        || response.capabilities.contains(ShareCapabilities::DFS)
}

/// Whether a tree path is just `\\server\\share`: servers may not agree on the share of a longer one.
pub(crate) fn is_tree_path(path: &str) -> bool {
    let mut parts = path.trim_start_matches('\\').split('\\');
    let named = |part: Option<&str>| part.is_some_and(|part| !part.is_empty());
    named(parts.next()) && named(parts.next()) && parts.next().is_none() && !path.contains('/')
}

/// The share name of a tree path (`\\server\share` → `share`), lowercase.
pub fn share_name(path: &str) -> String {
    path.trim_start_matches('\\')
        .split('\\')
        .nth(1)
        .unwrap_or(path)
        .to_ascii_lowercase()
}

/// What to do with a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Forward it unchanged.
    Allow,
    /// Do not forward it: the client gets an error response with this status (such as `STATUS_ACCESS_DENIED`).
    Deny(NtStatus),
    /// Forward this body instead (same header). Only for a [`Visibility::Clear`] or [`Visibility::Terminated`]
    /// request; otherwise the request is denied.
    Rewrite(RequestBody),
}

impl Verdict {
    /// [`Verdict::Deny`] with `STATUS_ACCESS_DENIED`.
    pub const fn deny() -> Self {
        Self::Deny(NtStatus::ACCESS_DENIED)
    }
}

/// A frame the relay cannot read: encrypted (`TRANSFORM_HEADER`), compressed, or SMB1 (other than NEGOTIATE).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpaqueFrame {
    /// The session of an encrypted frame.
    pub session_id: Option<u64>,
    /// `true` when encrypted, `false` when SMB1 or compressed with an algorithm the relay does not know (it reads the
    /// other compressed frames).
    pub encrypted: bool,
}

/// The decisions of a proxy. Every method has a default that lets everything through.
pub trait Filter: Send {
    /// A request: allowed, denied, or rewritten.
    fn on_request(&mut self, request: &RequestInfo) -> Verdict {
        let _ = request;
        Verdict::Allow
    }

    /// A frame from the client the relay cannot read: forwarded (`true`), or the connection ends (`false`).
    fn on_opaque(&mut self, frame: &OpaqueFrame) -> bool {
        let _ = frame;
        true
    }

    /// The final response to a forwarded request, with its status.
    fn on_response(&mut self, request: &RequestInfo, status: NtStatus) {
        let _ = (request, status);
    }
}

/// A filter that lets everything through.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowAll;

impl Filter for AllowAll {}

/// The handle a request uses, if any.
pub(crate) fn request_file_id(body: &RequestBody) -> Option<FileId> {
    Some(match body {
        RequestBody::Close(r) => r.file_id,
        RequestBody::Flush(r) => r.file_id,
        RequestBody::Read(r) => r.file_id,
        RequestBody::Write(r) => r.file_id,
        RequestBody::Lock(r) => r.file_id,
        RequestBody::Ioctl(r) => r.file_id,
        RequestBody::QueryDirectory(r) => r.file_id,
        RequestBody::ChangeNotify(r) => r.file_id,
        RequestBody::QueryInfo(r) => r.file_id,
        RequestBody::SetInfo(r) => r.file_id,
        _ => return None,
    })
}

/// Replaces the handle of a request (a related compound's `FileId::RELATED`).
#[cfg(feature = "tokio")]
pub(crate) fn set_request_file_id(body: &mut RequestBody, file_id: FileId) {
    match body {
        RequestBody::Close(r) => r.file_id = file_id,
        RequestBody::Flush(r) => r.file_id = file_id,
        RequestBody::Read(r) => r.file_id = file_id,
        RequestBody::Write(r) => r.file_id = file_id,
        RequestBody::Lock(r) => r.file_id = file_id,
        RequestBody::Ioctl(r) => r.file_id = file_id,
        RequestBody::QueryDirectory(r) => r.file_id = file_id,
        RequestBody::ChangeNotify(r) => r.file_id = file_id,
        RequestBody::QueryInfo(r) => r.file_id = file_id,
        RequestBody::SetInfo(r) => r.file_id = file_id,
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_names() {
        assert_eq!(share_name(r"\\server\Share"), "share");
        assert_eq!(share_name(r"\\10.0.0.1\IPC$"), "ipc$");
        assert_eq!(share_name("plain"), "plain");
    }
}
