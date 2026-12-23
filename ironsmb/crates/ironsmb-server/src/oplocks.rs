//! Oplocks and leases ([MS-SMB2] 3.3.1.11, 3.3.1.12, 3.3.4.6, 3.3.4.7, 3.3.5.22), shared by the connections.
//!
//! A simplified version of the object store rules of [MS-FSA] 2.1.5.18:
//! - an open of a file that another client caches breaks `BATCH` and `EXCLUSIVE` oplocks to level II, and
//!   removes write caching from leases; the open waits until the holders acknowledge (or the break times out);
//! - an open granted while other opens exist gets at most level II, or a lease without write caching;
//! - a write or a truncation breaks the level II oplocks and read caching leases of the other opens, without
//!   waiting;
//! - directories get leases only (read, or read and handle caching: [MS-SMB2] 3.3.5.9.11), which break to
//!   nothing, without waiting, when an entry of the directory is added, removed, renamed or has its size or
//!   attributes changed, unless the open that changes it names that lease as its parent ([MS-FSA] 2.1.4.12,
//!   `ParentOplockKey`).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ironsmb_pdu::fscc::{AccessMask, OplockLevel, ShareAccess};
use ironsmb_pdu::oplock::{
    LeaseBreakNotification, LeaseContext, LeaseFlags, LeaseKey, LeaseState, OplockBreak, OplockBreakResponse,
};
use ironsmb_pdu::{FileId, NtStatus};
use tokio::sync::{Notify, mpsc};
use tracing::debug;

use crate::fs::{file_key, rename_keys};
use crate::locks::Owner;

/// A break notification for a connection to send.
#[derive(Debug)]
pub(crate) struct Notice {
    /// Session of the open: the notification is encrypted with its key when `encrypt` is set.
    pub(crate) session_id: u64,
    pub(crate) encrypt: bool,
    pub(crate) body: OplockBreakResponse,
}

/// What a CREATE asks for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Requested {
    None,
    Oplock(OplockLevel),
    Lease(LeaseContext),
}

/// Who asks for an open, to tell which caching conflicts with it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Requester {
    pub(crate) client_guid: [u8; 16],
    pub(crate) lease_key: Option<LeaseKey>,
}

/// The open a grant is for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct OpenInfo {
    pub(crate) owner: Owner,
    pub(crate) session_id: u64,
    pub(crate) file_id: FileId,
    pub(crate) client_guid: [u8; 16],
    pub(crate) encrypt: bool,
    pub(crate) access: AccessMask,
    pub(crate) share: ShareAccess,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OpenCaching {
    None,
    Oplock {
        level: OplockLevel,
        breaking_to: Option<(OplockLevel, Instant)>,
    },
    Lease(LeaseKey),
}

#[derive(Debug)]
struct OpenEntry {
    info: OpenInfo,
    caching: OpenCaching,
    /// The lease of the parent directory the open's client holds (`ParentLeaseKey`).
    parent_key: Option<LeaseKey>,
}

/// Who changes an entry of a directory: the directory's lease of this client with this key does not break.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Actor {
    pub(crate) client_guid: [u8; 16],
    pub(crate) parent_key: Option<LeaseKey>,
}

impl Actor {
    /// The actor of a CREATE, from its lease request.
    pub(crate) fn of_request(client_guid: [u8; 16], requested: Requested) -> Self {
        let parent_key = match requested {
            Requested::Lease(lease) if lease.flags.contains(LeaseFlags::PARENT_LEASE_KEY_SET) => Some(lease.parent_key),
            _ => None,
        };
        Self {
            client_guid,
            parent_key,
        }
    }
}

#[derive(Debug)]
struct Lease {
    client_guid: [u8; 16],
    key: LeaseKey,
    state: LeaseState,
    v2: bool,
    epoch: u16,
    breaking_to: Option<(LeaseState, Instant)>,
    /// What it caches changed during a break that lets it go on reading: it breaks again after that one.
    outdated: bool,
    parent_key: Option<LeaseKey>,
}

impl Lease {
    /// Takes all it has, as what it caches changes ([MS-FSA] 2.1.4.12: read caching never goes alone). Only a lease
    /// for reads breaks without an acknowledgment. `None` when it reads from no cache, or has a break to finish
    /// first.
    fn break_reads(&mut self) -> Option<LeaseBreakNotification> {
        if !self.state.contains(LeaseState::READ) {
            return None;
        }
        if let Some((state, _)) = self.breaking_to {
            self.outdated |= state.contains(LeaseState::READ);
            return None;
        }
        let ack_required = self.state != LeaseState::READ;
        if self.v2 {
            self.epoch = self.epoch.wrapping_add(1);
        }
        let notification = LeaseBreakNotification {
            new_epoch: if self.v2 { self.epoch } else { 0 },
            ack_required,
            lease_key: self.key,
            current_state: self.state,
            new_state: LeaseState::empty(),
        };
        if ack_required {
            self.breaking_to = Some((LeaseState::empty(), Instant::now() + READ_BREAK_TIMEOUT));
        } else {
            self.state = LeaseState::empty();
        }
        Some(notification)
    }

    /// Ends a break nobody acknowledged: the holder gets what it offered, if that is still good.
    fn give_up(&mut self, offered: LeaseState) {
        self.breaking_to = None;
        self.state = if core::mem::take(&mut self.outdated) {
            LeaseState::empty()
        } else {
            offered
        };
    }
}

/// How long the holders of read caching have to acknowledge its break.
const READ_BREAK_TIMEOUT: Duration = Duration::from_secs(35);

#[derive(Debug, Default)]
struct FileEntry {
    opens: Vec<OpenEntry>,
    leases: Vec<Lease>,
    /// An open that deletes the file closed: the file goes with the last open, and gets no new one.
    delete_pending: bool,
}

/// Oplock and lease grants of every file.
#[derive(Debug, Default)]
pub(crate) struct OplockTable {
    files: Mutex<HashMap<PathBuf, FileEntry>>,
    connections: Mutex<HashMap<u64, mpsc::UnboundedSender<Notice>>>,
    changed: Notify,
}

/// What the other opens must share with an open that has `access`.
fn uses(access: AccessMask) -> ShareAccess {
    let mut uses = ShareAccess::empty();
    if access.intersects(AccessMask::FILE_READ_DATA | AccessMask::FILE_EXECUTE) {
        uses |= ShareAccess::READ;
    }
    if access.intersects(AccessMask::FILE_WRITE_DATA | AccessMask::FILE_APPEND_DATA) {
        uses |= ShareAccess::WRITE;
    }
    if access.contains(AccessMask::DELETE) {
        uses |= ShareAccess::DELETE;
    }
    uses
}

/// Order of oplock levels.
fn rank(level: OplockLevel) -> u8 {
    match level {
        OplockLevel::BATCH => 3,
        OplockLevel::EXCLUSIVE => 2,
        OplockLevel::II => 1,
        _ => 0,
    }
}

/// Lease states a server grants: R, RH, RW and RWH.
fn valid_lease_state(state: LeaseState) -> LeaseState {
    if state.contains(LeaseState::READ) {
        state & LeaseState::RWH
    } else {
        LeaseState::empty()
    }
}

impl OplockTable {
    fn lock_files(&self) -> MutexGuard<'_, HashMap<PathBuf, FileEntry>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_connections(&self) -> MutexGuard<'_, HashMap<u64, mpsc::UnboundedSender<Notice>>> {
        self.connections.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Resolves when a break is acknowledged or an open goes away. Enable it before checking.
    pub(crate) fn changed(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }

    pub(crate) fn add_connection(&self, connection: u64) -> mpsc::UnboundedReceiver<Notice> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.lock_connections().insert(connection, tx);
        rx
    }

    /// Forgets a connection and its opens, except the durable opens in `keep`, which keep their grants without a
    /// connection.
    pub(crate) fn remove_connection(&self, connection: u64, keep: &[Owner]) {
        self.lock_connections().remove(&connection);
        let connected = self.connected();
        let mut files = self.lock_files();
        for entry in files.values_mut() {
            entry
                .opens
                .retain(|o| o.info.owner.connection != connection || keep.contains(&o.info.owner));
            settle_disconnected(entry, &connected);
        }
        Self::prune(&mut files);
        drop(files);
        self.changed.notify_waiters();
    }

    fn send(&self, open: &OpenInfo, body: OplockBreakResponse) {
        let notice = Notice {
            session_id: open.session_id,
            encrypt: open.encrypt,
            body,
        };
        if let Some(tx) = self.lock_connections().get(&open.owner.connection) {
            let _ = tx.send(notice);
        }
    }

    /// Removes the leases nobody uses and the files nobody opens.
    fn prune(files: &mut HashMap<PathBuf, FileEntry>) {
        for entry in files.values_mut() {
            let opens = &entry.opens;
            entry.leases.retain(|lease| {
                opens
                    .iter()
                    .any(|o| o.caching == OpenCaching::Lease(lease.key) && o.info.client_guid == lease.client_guid)
            });
        }
        files.retain(|_, entry| !entry.opens.is_empty());
    }

    /// Breaks what conflicts with a new open of `path` by `requester`. Returns when the open has to wait for
    /// acknowledgments, the time the last of these breaks expires. Holders whose connection is gone (durable
    /// opens) lose what the break takes at once. `leases` is `false` for an open that leases do not mind.
    pub(crate) fn break_for_open(
        &self,
        path: &Path,
        requester: Requester,
        timeout: Duration,
        leases: bool,
    ) -> Option<Instant> {
        let now = Instant::now();
        let connected = self.connected();
        let mut notices = Vec::new();
        let wait = {
            let mut files = self.lock_files();
            let entry = files.get_mut(&file_key(path))?;
            for open in &mut entry.opens {
                if let OpenCaching::Oplock {
                    level,
                    breaking_to: breaking_to @ None,
                } = &mut open.caching
                    && rank(*level) > rank(OplockLevel::II)
                {
                    *breaking_to = Some((OplockLevel::II, now + timeout));
                    notices.push((
                        open.info,
                        OplockBreakResponse::Oplock(OplockBreak {
                            oplock_level: OplockLevel::II,
                            file_id: open.info.file_id,
                        }),
                    ));
                }
            }
            for lease in &mut entry.leases {
                let same = requester.lease_key == Some(lease.key) && requester.client_guid == lease.client_guid;
                if !leases || same || lease.breaking_to.is_some() || !lease.state.contains(LeaseState::WRITE) {
                    continue;
                }
                let new_state = lease.state - LeaseState::WRITE;
                lease.breaking_to = Some((new_state, now + timeout));
                if lease.v2 {
                    lease.epoch = lease.epoch.wrapping_add(1);
                }
                let notification = LeaseBreakNotification {
                    new_epoch: if lease.v2 { lease.epoch } else { 0 },
                    ack_required: true,
                    lease_key: lease.key,
                    current_state: lease.state,
                    new_state,
                };
                if let Some(open) = lease_holder(&entry.opens, lease, &connected) {
                    notices.push((open.info, OplockBreakResponse::LeaseNotification(notification)));
                }
            }
            settle_disconnected(entry, &connected);
            pending_deadline(entry)
        };
        for (open, body) in notices {
            debug!(?body, "break for an open");
            self.send(&open, body);
        }
        wait
    }

    /// Breaks the handle caching of the other leases on `path`, whose holders may have kept the open that a new one
    /// conflicts with only to use it again ([MS-FSA] 2.1.5.1.2, "OPEN_BREAK_H"). Returns when to stop waiting for them.
    pub(crate) fn break_handles(&self, path: &Path, requester: Requester, timeout: Duration) -> Option<Instant> {
        let now = Instant::now();
        let connected = self.connected();
        let mut notices = Vec::new();
        let wait = {
            let mut files = self.lock_files();
            let entry = files.get_mut(&file_key(path))?;
            for lease in &mut entry.leases {
                let same = requester.lease_key == Some(lease.key) && requester.client_guid == lease.client_guid;
                if same || lease.breaking_to.is_some() || !lease.state.contains(LeaseState::HANDLE) {
                    continue;
                }
                let new_state = lease.state - LeaseState::HANDLE;
                lease.breaking_to = Some((new_state, now + timeout));
                if lease.v2 {
                    lease.epoch = lease.epoch.wrapping_add(1);
                }
                let notification = LeaseBreakNotification {
                    new_epoch: if lease.v2 { lease.epoch } else { 0 },
                    ack_required: true,
                    lease_key: lease.key,
                    current_state: lease.state,
                    new_state,
                };
                if let Some(open) = lease_holder(&entry.opens, lease, &connected) {
                    notices.push((open.info, OplockBreakResponse::LeaseNotification(notification)));
                }
            }
            settle_disconnected(entry, &connected);
            pending_deadline(entry)
        };
        for (open, body) in notices {
            debug!(?body, "break for a sharing violation");
            self.send(&open, body);
        }
        wait
    }

    /// Whether the client holds a lease with this key on another file ([MS-SMB2] 3.3.5.9.8).
    pub(crate) fn lease_elsewhere(&self, path: &Path, client_guid: [u8; 16], key: LeaseKey) -> bool {
        let path = file_key(path);
        self.lock_files().iter().any(|(file, entry)| {
            *file != path
                && !entry.delete_pending
                && entry
                    .leases
                    .iter()
                    .any(|lease| lease.key == key && lease.client_guid == client_guid)
        })
    }

    fn connected(&self) -> HashSet<u64> {
        self.lock_connections().keys().copied().collect()
    }

    /// Moves an open to another connection of its session, which gets its break notifications.
    pub(crate) fn rehome(&self, path: &Path, old: Owner, connection: u64) {
        let mut files = self.lock_files();
        if let Some(open) = files
            .get_mut(&file_key(path))
            .and_then(|entry| entry.opens.iter_mut().find(|o| o.info.owner == old))
        {
            open.info.owner.connection = connection;
        }
    }

    /// `true` while the open keeps what a durable handle needs: a batch oplock, or a lease with handle caching
    /// ([MS-SMB2] 3.3.5.9.7).
    pub(crate) fn durable_qualifies(&self, path: &Path, owner: Owner) -> bool {
        let files = self.lock_files();
        let Some(entry) = files.get(&file_key(path)) else {
            return false;
        };
        let Some(open) = entry.opens.iter().find(|o| o.info.owner == owner) else {
            return false;
        };
        match open.caching {
            OpenCaching::Oplock { level, .. } => level == OplockLevel::BATCH,
            OpenCaching::Lease(key) => entry.leases.iter().any(|l| {
                l.key == key && l.client_guid == open.info.client_guid && l.state.contains(LeaseState::HANDLE)
            }),
            OpenCaching::None => false,
        }
    }

    /// The oplock level and lease an open holds now (for a replayed CREATE), after moving it to `connection`.
    pub(crate) fn current(
        &self,
        path: &Path,
        owner: Owner,
        connection: u64,
        lease_v2: bool,
    ) -> (OplockLevel, Option<LeaseContext>) {
        let mut info = None;
        {
            let files = self.lock_files();
            if let Some(open) = files
                .get(&file_key(path))
                .and_then(|entry| entry.opens.iter().find(|o| o.info.owner == owner))
            {
                let mut moved = open.info;
                moved.owner.connection = connection;
                info = Some(moved);
            }
        }
        info.and_then(|info| self.reattach(path, owner, info, lease_v2))
            .unwrap_or((OplockLevel::NONE, None))
    }

    /// Moves a reclaimed durable open to its new connection; returns its oplock level and lease.
    pub(crate) fn reattach(
        &self,
        path: &Path,
        old: Owner,
        info: OpenInfo,
        lease_v2: bool,
    ) -> Option<(OplockLevel, Option<LeaseContext>)> {
        let mut files = self.lock_files();
        let entry = files.get_mut(&file_key(path))?;
        let open = entry.opens.iter_mut().find(|o| o.info.owner == old)?;
        open.info = OpenInfo {
            access: open.info.access,
            share: open.info.share,
            ..info
        };
        let caching = open.caching;
        match caching {
            OpenCaching::Oplock { level, .. } => Some((level, None)),
            OpenCaching::Lease(key) => {
                let lease = entry
                    .leases
                    .iter()
                    .find(|l| l.key == key && l.client_guid == info.client_guid)?;
                let context = LeaseContext {
                    key,
                    state: lease.state,
                    v2: lease_v2,
                    epoch: if lease_v2 { lease.epoch } else { 0 },
                    ..LeaseContext::default()
                };
                Some((OplockLevel::LEASE, Some(context)))
            }
            OpenCaching::None => Some((OplockLevel::NONE, None)),
        }
    }

    /// Breaks the level II oplocks and the read caching of the other opens of `path`, before `writer` changes
    /// the file. Nothing waits for these breaks.
    pub(crate) fn break_for_write(&self, path: &Path, writer: Owner) {
        let writer_lease = self.lock_files().get(&file_key(path)).and_then(|entry| {
            let open = entry.opens.iter().find(|o| o.info.owner == writer)?;
            match open.caching {
                OpenCaching::Lease(key) => Some((open.info.client_guid, key)),
                _ => None,
            }
        });
        self.break_reads(path, Some(writer), writer_lease);
    }

    /// Like [`OplockTable::break_for_write`], for a CREATE about to truncate the file: `requester` has no open yet,
    /// only the lease it asks for.
    pub(crate) fn break_for_overwrite(&self, path: &Path, requester: Requester) {
        let lease = requester.lease_key.map(|key| (requester.client_guid, key));
        self.break_reads(path, None, lease);
    }

    fn break_reads(&self, path: &Path, writer: Option<Owner>, writer_lease: Option<([u8; 16], LeaseKey)>) {
        let mut notices = Vec::new();
        {
            let mut files = self.lock_files();
            let Some(entry) = files.get_mut(&file_key(path)) else {
                return;
            };
            for open in &mut entry.opens {
                if Some(open.info.owner) == writer {
                    continue;
                }
                if let OpenCaching::Oplock {
                    level,
                    breaking_to: None,
                } = open.caching
                    && level == OplockLevel::II
                {
                    open.caching = OpenCaching::Oplock {
                        level: OplockLevel::NONE,
                        breaking_to: None,
                    };
                    notices.push((
                        open.info,
                        OplockBreakResponse::Oplock(OplockBreak {
                            oplock_level: OplockLevel::NONE,
                            file_id: open.info.file_id,
                        }),
                    ));
                }
            }
            let mut lease_notices = Vec::new();
            for lease in &mut entry.leases {
                if writer_lease != Some((lease.client_guid, lease.key))
                    && let Some(notification) = lease.break_reads()
                {
                    lease_notices.push(((lease.client_guid, lease.key), notification));
                }
            }
            let connected = self.connected();
            settle_disconnected(entry, &connected);
            for ((guid, key), notification) in lease_notices {
                if let Some(open) = entry
                    .opens
                    .iter()
                    .find(|o| o.caching == OpenCaching::Lease(key) && o.info.client_guid == guid)
                {
                    notices.push((open.info, OplockBreakResponse::LeaseNotification(notification)));
                }
            }
        }
        for (open, body) in notices {
            debug!(?body, "break for a write");
            self.send(&open, body);
        }
    }

    /// Ends the breaks of `path` that expired: their holders get what the break offered.
    pub(crate) fn expire(&self, path: &Path, now: Instant) {
        let mut files = self.lock_files();
        let Some(entry) = files.get_mut(&file_key(path)) else {
            return;
        };
        for open in &mut entry.opens {
            if let OpenCaching::Oplock {
                breaking_to: Some((level, deadline)),
                ..
            } = open.caching
                && deadline <= now
            {
                debug!(?level, "oplock break timed out");
                open.caching = OpenCaching::Oplock {
                    level,
                    breaking_to: None,
                };
            }
        }
        for lease in &mut entry.leases {
            if let Some((state, deadline)) = lease.breaking_to
                && deadline <= now
            {
                debug!(?state, "lease break timed out");
                lease.give_up(state);
            }
        }
    }

    /// Records a new open of `path` and grants what it can of `requested`; returns the oplock level of the
    /// response and its lease context.
    /// Directories get leases only, without write caching.
    pub(crate) fn grant(
        &self,
        path: &Path,
        info: OpenInfo,
        requested: Requested,
        directory: bool,
    ) -> (OplockLevel, Option<LeaseContext>) {
        let parent_key = Actor::of_request(info.client_guid, requested).parent_key;
        let requested = match requested {
            Requested::Oplock(_) if directory => Requested::None,
            Requested::Lease(mut lease) if directory => {
                lease.state -= LeaseState::WRITE;
                Requested::Lease(lease)
            }
            other => other,
        };
        let mut files = self.lock_files();
        let entry = files.entry(file_key(path)).or_default();
        let others = |key: Option<LeaseKey>| {
            entry.opens.iter().any(|o| match (o.caching, key) {
                (OpenCaching::Lease(other), Some(key)) => other != key || o.info.client_guid != info.client_guid,
                _ => true,
            })
        };
        // An open for attributes only broke nothing: nobody caches beside one who caches writes ([MS-FSA] 2.1.5.18.2).
        let writes_cached = entry.opens.iter().any(|o| match o.caching {
            OpenCaching::Oplock { level, .. } => matches!(level, OplockLevel::BATCH | OplockLevel::EXCLUSIVE),
            _ => false,
        }) || entry.leases.iter().any(|lease| {
            let same = matches!(requested, Requested::Lease(request) if request.key == lease.key)
                && lease.client_guid == info.client_guid;
            !same && lease.state.contains(LeaseState::WRITE)
        });
        let requested = match requested {
            Requested::Oplock(_) if writes_cached => Requested::None,
            Requested::Lease(mut lease) if writes_cached => {
                lease.state = LeaseState::empty();
                Requested::Lease(lease)
            }
            other => other,
        };
        let (caching, level, context) = match requested {
            Requested::None => (OpenCaching::None, OplockLevel::NONE, None),
            Requested::Oplock(level) => {
                let level = match level {
                    OplockLevel::BATCH | OplockLevel::EXCLUSIVE if !others(None) => level,
                    OplockLevel::BATCH | OplockLevel::EXCLUSIVE | OplockLevel::II => OplockLevel::II,
                    _ => OplockLevel::NONE,
                };
                (
                    OpenCaching::Oplock {
                        level,
                        breaking_to: None,
                    },
                    level,
                    None,
                )
            }
            Requested::Lease(request) => {
                let alone = !others(Some(request.key));
                let wanted = valid_lease_state(request.state);
                let possible = valid_lease_state(if alone { wanted } else { wanted - LeaseState::WRITE });
                let existing = entry
                    .leases
                    .iter_mut()
                    .find(|l| l.key == request.key && l.client_guid == info.client_guid);
                let lease = match existing {
                    Some(lease) => {
                        // [MS-SMB2] 3.3.5.9.8, 3.3.5.9.11: only a request for all the lease has, and more, promotes it.
                        if lease.breaking_to.is_none() && possible.contains(lease.state) && possible != lease.state {
                            lease.state = possible;
                            if lease.v2 {
                                lease.epoch = lease.epoch.wrapping_add(1);
                            }
                        }
                        lease
                    }
                    None => {
                        entry.leases.push(Lease {
                            client_guid: info.client_guid,
                            key: request.key,
                            state: possible,
                            v2: request.v2,
                            epoch: request.epoch.wrapping_add(1),
                            breaking_to: None,
                            outdated: false,
                            parent_key: parent_key.filter(|_| request.v2),
                        });
                        entry.leases.last_mut().expect("just pushed")
                    }
                };
                let mut flags = LeaseFlags::empty();
                if lease.breaking_to.is_some() {
                    flags |= LeaseFlags::BREAK_IN_PROGRESS;
                }
                if lease.parent_key.is_some() && request.v2 {
                    flags |= LeaseFlags::PARENT_LEASE_KEY_SET;
                }
                let context = LeaseContext {
                    key: lease.key,
                    state: lease.state,
                    flags,
                    v2: request.v2,
                    parent_key: lease.parent_key.unwrap_or_default(),
                    epoch: if request.v2 { lease.epoch } else { 0 },
                };
                (OpenCaching::Lease(request.key), OplockLevel::LEASE, Some(context))
            }
        };
        entry.opens.push(OpenEntry {
            info,
            caching,
            parent_key,
        });
        (level, context)
    }

    /// Who has an open, to spare its own caching.
    pub(crate) fn requester(&self, path: &Path, owner: Owner) -> Option<Requester> {
        let files = self.lock_files();
        let entry = files.get(&file_key(path))?;
        let open = entry.opens.iter().find(|o| o.info.owner == owner)?;
        Some(Requester {
            client_guid: open.info.client_guid,
            lease_key: match open.caching {
                OpenCaching::Lease(key) => Some(key),
                _ => None,
            },
        })
    }

    /// The actor of changes made through an open.
    pub(crate) fn actor(&self, path: &Path, owner: Owner) -> Actor {
        let files = self.lock_files();
        files
            .get(&file_key(path))
            .and_then(|entry| entry.opens.iter().find(|o| o.info.owner == owner))
            .map_or_else(Actor::default, |open| Actor {
                client_guid: open.info.client_guid,
                parent_key: open.parent_key,
            })
    }

    /// Breaks the leases on the directory of `child`, which `actor` changed (added, removed, renamed, resized or
    /// changed the attributes of). Nothing waits for these breaks.
    pub(crate) fn break_parent(&self, child: &Path, actor: Actor) {
        let Some(directory) = child.parent() else {
            return;
        };
        let mut notices = Vec::new();
        {
            let mut files = self.lock_files();
            let Some(entry) = files.get_mut(&file_key(directory)) else {
                return;
            };
            let mut lease_notices = Vec::new();
            for lease in &mut entry.leases {
                let own = actor.parent_key == Some(lease.key) && actor.client_guid == lease.client_guid;
                if !own && let Some(notification) = lease.break_reads() {
                    lease_notices.push(((lease.client_guid, lease.key), notification));
                }
            }
            let connected = self.connected();
            settle_disconnected(entry, &connected);
            for ((guid, key), notification) in lease_notices {
                if let Some(open) = entry
                    .opens
                    .iter()
                    .find(|o| o.caching == OpenCaching::Lease(key) && o.info.client_guid == guid)
                {
                    notices.push((open.info, OplockBreakResponse::LeaseNotification(notification)));
                }
            }
        }
        for (open, body) in notices {
            debug!(?body, "break of a directory lease");
            self.send(&open, body);
        }
    }

    /// Whether an open with `access` and `share` conflicts with one there is: one reads, writes or deletes what the
    /// other does not share ([MS-FSA] 2.1.5.1.2.2).
    pub(crate) fn sharing_violation(&self, path: &Path, access: AccessMask, share: ShareAccess) -> bool {
        let files = self.lock_files();
        files.get(&file_key(path)).is_some_and(|entry| {
            entry.opens.iter().any(|open| {
                // An open for attributes only takes no part in it.
                !uses(access).is_empty()
                    && !uses(open.info.access).is_empty()
                    && (!open.info.share.contains(uses(access)) || !share.contains(uses(open.info.access)))
            })
        })
    }

    pub(crate) fn is_open(&self, path: &Path) -> bool {
        self.lock_files().contains_key(&file_key(path))
    }

    /// The opens of a renamed file or directory, and those below it, follow the rename.
    pub(crate) fn renamed(&self, source: &Path, target: &Path) {
        rename_keys(&mut self.lock_files(), source, target);
    }

    /// Whether the file is only waiting for its last open to close to be deleted.
    pub(crate) fn is_delete_pending(&self, path: &Path) -> bool {
        self.lock_files()
            .get(&file_key(path))
            .is_some_and(|entry| entry.delete_pending)
    }

    /// FileDispositionInformation ([MS-FSA] 2.1.5.15.3): the file is deleted, or no longer, whichever open says so.
    /// Returns `false` when no open of the file is known here (a directory).
    pub(crate) fn set_delete_pending(&self, path: &Path, delete: bool) -> bool {
        let mut files = self.lock_files();
        let Some(entry) = files.get_mut(&file_key(path)).filter(|entry| !entry.opens.is_empty()) else {
            return false;
        };
        entry.delete_pending = delete;
        true
    }

    /// Forgets a closed open, which `delete`s the file or not. Returns `true` when the file is to be deleted now:
    /// this was its last open, and this one or one closed before deletes it ([MS-FSA] 2.1.5.5).
    pub(crate) fn close(&self, path: &Path, owner: Owner, delete: bool) -> bool {
        let mut files = self.lock_files();
        let mut delete_now = delete;
        if let Some(entry) = files.get_mut(&file_key(path)) {
            entry.opens.retain(|o| o.info.owner != owner);
            entry.delete_pending |= delete;
            delete_now = entry.delete_pending && entry.opens.is_empty();
        }
        Self::prune(&mut files);
        drop(files);
        self.changed.notify_waiters();
        delete_now
    }

    /// Oplock Break Acknowledgment ([MS-SMB2] 3.3.5.22.1).
    pub(crate) fn acknowledge_oplock(
        &self,
        path: &Path,
        owner: Owner,
        level: OplockLevel,
    ) -> Result<OplockLevel, NtStatus> {
        let mut files = self.lock_files();
        let open = files
            .get_mut(&file_key(path))
            .and_then(|entry| entry.opens.iter_mut().find(|o| o.info.owner == owner))
            .ok_or(NtStatus::INVALID_OPLOCK_PROTOCOL)?;
        let OpenCaching::Oplock {
            breaking_to: Some((offered, _)),
            ..
        } = open.caching
        else {
            return Err(NtStatus::INVALID_OPLOCK_PROTOCOL);
        };
        let result = if rank(level) <= rank(offered) {
            Ok(level)
        } else {
            Err(NtStatus::INVALID_OPLOCK_PROTOCOL)
        };
        open.caching = OpenCaching::Oplock {
            level: result.unwrap_or(OplockLevel::NONE),
            breaking_to: None,
        };
        drop(files);
        self.changed.notify_waiters();
        result
    }

    /// Lease Break Acknowledgment ([MS-SMB2] 3.3.5.22.2).
    pub(crate) fn acknowledge_lease(
        &self,
        client_guid: [u8; 16],
        key: LeaseKey,
        state: LeaseState,
    ) -> Result<LeaseState, NtStatus> {
        let connected = self.connected();
        let mut files = self.lock_files();
        let (opens, lease) = files
            .values_mut()
            .find_map(|entry| {
                let opens = &entry.opens;
                let mut leases = entry.leases.iter_mut();
                leases
                    .find(|l| l.key == key && l.client_guid == client_guid)
                    .map(|lease| (opens, lease))
            })
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let Some((offered, _)) = lease.breaking_to else {
            return Err(NtStatus::UNSUCCESSFUL);
        };
        if !offered.contains(state) {
            return Err(NtStatus::REQUEST_NOT_ACCEPTED);
        }
        lease.state = state;
        lease.breaking_to = None;
        // What it goes on reading changed in the meantime.
        let again = if core::mem::take(&mut lease.outdated) {
            lease.break_reads()
        } else {
            None
        };
        let holder = lease_holder(opens, lease, &connected).map(|open| open.info);
        drop(files);
        if let (Some(notification), Some(open)) = (again, holder) {
            debug!(?notification, "break for a write during another break");
            self.send(&open, OplockBreakResponse::LeaseNotification(notification));
        }
        self.changed.notify_waiters();
        Ok(state)
    }

    #[cfg(test)]
    fn lease_state(&self, path: &Path, key: LeaseKey) -> Option<LeaseState> {
        let files = self.lock_files();
        let entry = files.get(&file_key(path))?;
        let lease = entry.leases.iter().find(|l| l.key == key)?;
        Some(lease.state)
    }
}

/// An open of `lease` to send its break to: one whose connection is alive.
fn lease_holder<'a>(opens: &'a [OpenEntry], lease: &Lease, connected: &HashSet<u64>) -> Option<&'a OpenEntry> {
    opens.iter().find(|o| {
        o.caching == OpenCaching::Lease(lease.key)
            && o.info.client_guid == lease.client_guid
            && connected.contains(&o.info.owner.connection)
    })
}

/// Ends at once the breaks no connection can acknowledge: the holders get what the break offered.
fn settle_disconnected(entry: &mut FileEntry, connected: &HashSet<u64>) {
    for open in &mut entry.opens {
        if let OpenCaching::Oplock {
            breaking_to: Some((level, _)),
            ..
        } = open.caching
            && !connected.contains(&open.info.owner.connection)
        {
            open.caching = OpenCaching::Oplock {
                level,
                breaking_to: None,
            };
        }
    }
    for lease in &mut entry.leases {
        if let Some((state, _)) = lease.breaking_to
            && lease_holder(&entry.opens, lease, connected).is_none()
        {
            lease.give_up(state);
        }
    }
}

/// When the last break of a file in progress expires.
fn pending_deadline(entry: &FileEntry) -> Option<Instant> {
    let opens = entry.opens.iter().filter_map(|o| match o.caching {
        OpenCaching::Oplock {
            breaking_to: Some((_, deadline)),
            ..
        } => Some(deadline),
        _ => None,
    });
    let leases = entry
        .leases
        .iter()
        .filter_map(|l| l.breaking_to.map(|(_, deadline)| deadline));
    opens.chain(leases).max()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GUID_A: [u8; 16] = [0xA; 16];
    const GUID_B: [u8; 16] = [0xB; 16];

    fn info(connection: u64, file: u64, client_guid: [u8; 16]) -> OpenInfo {
        OpenInfo {
            owner: Owner { connection, file },
            session_id: 1,
            file_id: FileId {
                persistent: file,
                volatile: file,
            },
            client_guid,
            encrypt: false,
            access: AccessMask::FILE_READ_DATA,
            share: ShareAccess::READ | ShareAccess::WRITE | ShareAccess::DELETE,
        }
    }

    fn lease(key: u8, state: LeaseState) -> Requested {
        Requested::Lease(LeaseContext {
            key: [key; 16],
            state,
            ..LeaseContext::default()
        })
    }

    #[test]
    fn oplocks_break_to_level_ii() {
        let table = OplockTable::default();
        let mut notices = table.add_connection(1);
        let path = Path::new("/f");
        let (level, _) = table.grant(path, info(1, 1, GUID_A), Requested::Oplock(OplockLevel::BATCH), false);
        assert_eq!(level, OplockLevel::BATCH);

        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        let deadline = table.break_for_open(path, requester, Duration::from_secs(1), true);
        assert!(deadline.is_some(), "waits for the acknowledgment");
        let notice = notices.try_recv().expect("notification");
        assert!(matches!(notice.body, OplockBreakResponse::Oplock(b) if b.oplock_level == OplockLevel::II));

        let owner = Owner { connection: 1, file: 1 };
        assert_eq!(
            table.acknowledge_oplock(path, owner, OplockLevel::BATCH),
            Err(NtStatus::INVALID_OPLOCK_PROTOCOL),
            "more than offered"
        );
        assert!(
            table
                .break_for_open(path, requester, Duration::from_secs(1), true)
                .is_none()
        );
        let (level, _) = table.grant(path, info(2, 1, GUID_B), Requested::Oplock(OplockLevel::BATCH), false);
        assert_eq!(level, OplockLevel::II, "another open exists");
    }

    #[test]
    fn leases_lose_write_caching_and_share_keys() {
        let table = OplockTable::default();
        let _notices = table.add_connection(1);
        let path = Path::new("/f");
        let (_, context) = table.grant(path, info(1, 1, GUID_A), lease(1, LeaseState::RWH), false);
        assert_eq!(context.expect("lease").state, LeaseState::RWH);
        // A second open with the same key shares the lease without breaking it.
        let same = Requester {
            client_guid: GUID_A,
            lease_key: Some([1; 16]),
        };
        assert!(table.break_for_open(path, same, Duration::from_secs(1), true).is_none());
        table.grant(path, info(1, 2, GUID_A), lease(1, LeaseState::RWH), false);

        let other = Requester {
            client_guid: GUID_B,
            lease_key: Some([2; 16]),
        };
        assert!(
            table
                .break_for_open(path, other, Duration::from_secs(1), true)
                .is_some()
        );
        assert_eq!(
            table.acknowledge_lease(GUID_A, [1; 16], LeaseState::RW),
            Err(NtStatus::REQUEST_NOT_ACCEPTED)
        );
        assert_eq!(
            table.acknowledge_lease(GUID_A, [1; 16], LeaseState::RH),
            Ok(LeaseState::RH)
        );
        let (_, context) = table.grant(path, info(2, 1, GUID_B), lease(2, LeaseState::RWH), false);
        assert_eq!(context.expect("lease").state, LeaseState::RH);

        table.break_for_write(path, Owner { connection: 2, file: 1 });
        assert_eq!(
            table.lease_state(path, [1; 16]),
            Some(LeaseState::RH),
            "waits for the acknowledgment"
        );
        assert_eq!(
            table.acknowledge_lease(GUID_A, [1; 16], LeaseState::empty()),
            Ok(LeaseState::empty())
        );

        table.close(path, Owner { connection: 1, file: 1 }, false);
        table.close(path, Owner { connection: 1, file: 2 }, false);
        assert_eq!(
            table.lease_state(path, [1; 16]),
            None,
            "the lease goes with its last open"
        );
    }

    /// What a lease goes on reading after a break must be what there is: a write during the break takes it too.
    #[test]
    fn writes_during_a_break_break_again() {
        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        let writer = info(2, 1, GUID_B);
        let holder = || {
            let table = OplockTable::default();
            let notices = table.add_connection(1);
            let path = Path::new("/f");
            table.grant(path, info(1, 1, GUID_A), lease(1, LeaseState::RH), false);
            table.grant(path, writer, Requested::None, false);
            table
                .break_handles(path, requester, Duration::from_secs(1))
                .expect("waits");
            table.break_for_write(path, writer.owner);
            (table, notices)
        };
        let path = Path::new("/f");
        let taken = |notices: &mut mpsc::UnboundedReceiver<Notice>| match notices.try_recv().expect("a break").body {
            OplockBreakResponse::LeaseNotification(b) => (b.current_state, b.new_state, b.ack_required),
            other => panic!("{other:?}"),
        };

        let (table, mut notices) = holder();
        assert_eq!(taken(&mut notices), (LeaseState::RH, LeaseState::READ, true));
        assert!(notices.try_recv().is_err(), "one break at a time");
        table
            .acknowledge_lease(GUID_A, [1; 16], LeaseState::READ)
            .expect("acknowledged");
        assert_eq!(taken(&mut notices), (LeaseState::READ, LeaseState::empty(), false));
        assert_eq!(table.lease_state(path, [1; 16]), Some(LeaseState::empty()));

        // One that keeps nothing has nothing more to lose.
        let (table, mut notices) = holder();
        taken(&mut notices);
        table
            .acknowledge_lease(GUID_A, [1; 16], LeaseState::empty())
            .expect("acknowledged");
        assert!(notices.try_recv().is_err());

        let (table, _notices) = holder();
        table.expire(path, Instant::now() + Duration::from_secs(2));
        assert_eq!(table.lease_state(path, [1; 16]), Some(LeaseState::empty()));
    }

    /// [MS-SMB2] 3.3.5.9.11: a request that lacks some of what the lease has does not promote it.
    #[test]
    fn leases_are_promoted_by_supersets_only() {
        let table = OplockTable::default();
        let path = Path::new("/f");
        table.grant(path, info(1, 1, GUID_A), lease(1, LeaseState::RW), false);
        let (_, context) = table.grant(path, info(1, 2, GUID_A), lease(1, LeaseState::RH), false);
        assert_eq!(context.expect("lease").state, LeaseState::RW);
        let (_, context) = table.grant(path, info(1, 3, GUID_A), lease(1, LeaseState::RWH), false);
        assert_eq!(context.expect("lease").state, LeaseState::RWH);
        // Beside another open, a lease is still promoted to what it can have.
        let path = Path::new("/g");
        table.grant(path, info(1, 4, GUID_A), lease(3, LeaseState::READ), false);
        table.grant(path, info(2, 1, GUID_B), lease(2, LeaseState::READ), false);
        let (_, context) = table.grant(path, info(1, 5, GUID_A), lease(3, LeaseState::RWH), false);
        assert_eq!(context.expect("lease").state, LeaseState::RH);
    }

    /// [MS-SMB2] 3.3.5.9.11: the epoch goes on from the one the client asks with.
    #[test]
    fn lease_epochs_start_at_the_clients() {
        let table = OplockTable::default();
        let request = Requested::Lease(LeaseContext {
            key: [1; 16],
            state: LeaseState::RWH,
            v2: true,
            epoch: 41,
            ..LeaseContext::default()
        });
        let (_, context) = table.grant(Path::new("/f"), info(1, 1, GUID_A), request, false);
        assert_eq!(context.expect("lease").epoch, 42);
    }

    #[test]
    fn expired_breaks_downgrade() {
        let table = OplockTable::default();
        let _notices = table.add_connection(1);
        let path = Path::new("/f");
        table.grant(
            path,
            info(1, 1, GUID_A),
            Requested::Oplock(OplockLevel::EXCLUSIVE),
            false,
        );
        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        let deadline = table
            .break_for_open(path, requester, Duration::ZERO, true)
            .expect("waits");
        table.expire(path, deadline);
        assert!(table.break_for_open(path, requester, Duration::ZERO, true).is_none());
    }

    #[test]
    fn disconnected_holders_lose_caching_at_once() {
        let table = OplockTable::default();
        let _notices = table.add_connection(1);
        let path = Path::new("/f");
        let batch = info(1, 1, GUID_A);
        let leased = info(1, 2, GUID_A);
        table.grant(path, batch, Requested::Oplock(OplockLevel::BATCH), false);
        assert!(table.durable_qualifies(path, batch.owner));
        // The connection goes; both opens stay, as durable opens do.
        table.remove_connection(1, &[batch.owner]);
        assert!(table.durable_qualifies(path, batch.owner), "nothing broke yet");
        let requester = Requester {
            client_guid: GUID_B,
            lease_key: None,
        };
        assert!(
            table
                .break_for_open(path, requester, Duration::from_secs(1), true)
                .is_none(),
            "no connection to wait for"
        );
        assert!(!table.durable_qualifies(path, batch.owner), "level II is not enough");
        assert!(!table.durable_qualifies(path, leased.owner), "never granted");
    }
}
