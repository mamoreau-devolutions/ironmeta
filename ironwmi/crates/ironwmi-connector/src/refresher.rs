//! Refreshers ([MS-WMI] 3.2.4.5): objects and enumerations added once through `IWbemRefreshingServices`,
//! then read together with `IWbemRemoteRefresher::RemoteRefresh`.
//!
//! [`RefresherState`] keeps what a client needs between calls: the refresher id, the entries with the
//! class of their template (which decodes the refreshed instances), and the GUID of the remote refresher.
//! Entries the server cannot refresh ([`RefreshMode::Fallback`]) are read by the client with `GetObject`
//! or `CreateInstanceEnum` instead, as [MS-WMI] requires.

use std::collections::BTreeMap;

use ironmsrpc_core::Uuid;
use ironmsrpc_dcom::{ObjRef, OrpcThis};
use ironmsrpc_ndr::WideString;
use ironwmi_pdu::{
    OPNUM_ADD_ENUM_TO_REFRESHER, OPNUM_ADD_OBJECT_BY_TEMPLATE, OPNUM_ADD_OBJECT_TO_REFRESHER,
    OPNUM_GET_REMOTE_REFRESHER, OPNUM_RECONNECT_REMOTE_REFRESHER, OPNUM_REMOTE_REFRESH, OPNUM_STOP_REFRESHING,
    RECONNECT_TYPE_ENUM, RECONNECT_TYPE_OBJECT, ReconnectInfo, ReconnectResponse, RefreshInfoKind, RefreshInfoResponse,
    RefresherId, RemoteRefreshResponse, RemoteRefresherResponse, WbemContext, WbemStatus,
    add_enum_to_refresher_request, add_object_by_template_request, add_object_to_refresher_request, decode_status,
    get_remote_refresher_request, reconnect_remote_refresher_request, remote_refresh_request, stop_refreshing_request,
};
use ironwmi_wmio::{ClassPart, Encoding, EncodingUnit, InstanceType, PageBudget};

use crate::error::{Error, Result, check};

/// What to add to a refresher.
#[derive(Debug, Clone, PartialEq)]
pub enum RefreshTarget {
    /// The instance at a path (`AddObjectToRefresher`).
    Object(String),
    /// The instance a template identifies by its keys (`AddObjectToRefresherByTemplate`).
    Template(Box<EncodingUnit>),
    /// All the instances of a class (`AddEnumToRefresher`).
    Enum(String),
}

impl RefreshTarget {
    /// The path of an object target, the class of an enumeration.
    fn path(&self) -> Option<String> {
        match self {
            Self::Object(path) | Self::Enum(path) => Some(path.clone()),
            Self::Template(unit) => match &unit.object.encoding {
                Encoding::Instance(instance) => instance.relative_path(),
                Encoding::Class(_) => None,
            },
        }
    }
}

/// How an entry is refreshed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshMode {
    /// By the remote refresher (`WBEM_REFRESH_TYPE_REMOTE`).
    Remote,
    /// By the client, with `GetObject` (an object, at `path`) or `CreateInstanceEnum` (an enumeration of the
    /// class `path`), in `namespace` (`WBEM_REFRESH_TYPE_NON_HIPERF`).
    Fallback { namespace: String, path: String },
}

/// One object or enumeration of a refresher.
#[derive(Debug, Clone, PartialEq)]
pub struct RefreshEntry {
    /// The id the client gives it.
    pub id: u32,
    pub enumeration: bool,
    pub mode: RefreshMode,
    /// The template the server returned: an instance with default values.
    pub template: EncodingUnit,
    /// The id the server gave it (`m_lCancelId`).
    pub server_id: i32,
    /// How `ReconnectRemoteRefresher` adds it back: `None` for a template without keys.
    pub reconnect: Option<ReconnectInfo>,
}

impl RefreshEntry {
    /// The class of the refreshed instances.
    pub fn class(&self) -> Option<&ClassPart> {
        match &self.template.object.encoding {
            Encoding::Instance(instance) => Some(&instance.class),
            Encoding::Class(_) => None,
        }
    }
}

/// The current instances of one entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Refreshed {
    /// The id of the entry.
    pub id: u32,
    /// One instance for an object (none if it could not be read), all those of an enumeration.
    pub instances: Vec<InstanceType>,
}

/// The answer to an `Add*` call.
#[derive(Debug, Clone, PartialEq)]
pub struct Added {
    /// The id of the new entry.
    pub id: u32,
    /// The remote refresher of a remote entry, to unmarshal (in place of the earlier one, to release).
    pub refresher: Option<ObjRef>,
}

/// The client state of a refresher.
#[derive(Debug, Clone, PartialEq)]
pub struct RefresherState {
    id: RefresherId,
    entries: Vec<RefreshEntry>,
    next_id: u32,
    /// The current remote refresher.
    remote_guid: Option<Uuid>,
    /// The remote refresher that gave each remote entry its `server_id`, by entry id: another one gives the same
    /// numbers to other entries.
    origins: BTreeMap<u32, Uuid>,
}

impl RefresherState {
    pub const REFRESH_OPNUM: u16 = OPNUM_REMOTE_REFRESH;
    pub const STOP_OPNUM: u16 = OPNUM_STOP_REFRESHING;
    pub const GET_REMOTE_OPNUM: u16 = OPNUM_GET_REMOTE_REFRESHER;
    pub const RECONNECT_OPNUM: u16 = OPNUM_RECONNECT_REMOTE_REFRESHER;

    /// A refresher of `machine_name` (the NetBIOS name of the client), `process_id` and `refresher_id`
    /// (both unique within the client).
    pub fn new(machine_name: &str, process_id: u32, refresher_id: Uuid) -> Self {
        Self {
            id: RefresherId::new(machine_name, process_id, refresher_id),
            entries: Vec::new(),
            next_id: 1,
            remote_guid: None,
            origins: BTreeMap::new(),
        }
    }

    pub fn id(&self) -> &RefresherId {
        &self.id
    }

    pub fn entries(&self) -> &[RefreshEntry] {
        &self.entries
    }

    pub fn entry(&self, id: u32) -> Option<&RefreshEntry> {
        self.entries.iter().find(|e| e.id == id)
    }

    /// Whether some entry is refreshed by the remote refresher.
    pub fn has_remote(&self) -> bool {
        self.entries.iter().any(|e| e.mode == RefreshMode::Remote)
    }

    /// The opnum and stub of the call that adds `target`.
    pub fn add_request(
        &self,
        orpc_this: &OrpcThis,
        target: &RefreshTarget,
        context: Option<&WbemContext>,
    ) -> Result<(u16, Vec<u8>)> {
        Ok(match target {
            RefreshTarget::Object(path) => (
                OPNUM_ADD_OBJECT_TO_REFRESHER,
                add_object_to_refresher_request(orpc_this, &self.id, path, 0, context)?,
            ),
            RefreshTarget::Template(template) => (
                OPNUM_ADD_OBJECT_BY_TEMPLATE,
                add_object_by_template_request(orpc_this, &self.id, template, 0, context)?,
            ),
            RefreshTarget::Enum(class) => (
                OPNUM_ADD_ENUM_TO_REFRESHER,
                add_enum_to_refresher_request(orpc_this, &self.id, class, 0, context)?,
            ),
        })
    }

    /// Records the entry the server added for `target`.
    pub fn add_response(&mut self, target: &RefreshTarget, stub: &[u8]) -> Result<Added> {
        let response = RefreshInfoResponse::decode(stub)?;
        check("IWbemRefreshingServices::Add", response.status)?;
        let path = target.path();
        let enumeration = matches!(target, RefreshTarget::Enum(_));
        let (mode, template, refresher) = match response.info.kind()? {
            RefreshInfoKind::Remote {
                refresher,
                template,
                guid,
            } => {
                self.remote_guid = Some(guid);
                (RefreshMode::Remote, template, Some(refresher))
            }
            RefreshInfoKind::NonHiperf { namespace, template } => {
                let path = path.clone().ok_or_else(|| {
                    Error::Protocol("a template without keys cannot be refreshed by the client".into())
                })?;
                (RefreshMode::Fallback { namespace, path }, template, None)
            }
            RefreshInfoKind::Invalid(status) => {
                return Err(Error::Wbem {
                    operation: "IWbemRefreshingServices::Add",
                    status,
                });
            }
        };
        let id = self.next_id;
        self.next_id += 1;
        if mode == RefreshMode::Remote {
            self.origins.extend(self.remote_guid.map(|guid| (id, guid)));
        }
        self.entries.push(RefreshEntry {
            id,
            enumeration,
            mode,
            template,
            server_id: response.info.cancel_id,
            reconnect: path.map(|path| ReconnectInfo {
                kind: if enumeration {
                    RECONNECT_TYPE_ENUM
                } else {
                    RECONNECT_TYPE_OBJECT
                },
                path: Some(WideString::from(path.as_str())),
            }),
        });
        Ok(Added { id, refresher })
    }

    /// The stub of `RemoteRefresh`.
    pub fn refresh_request(orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(remote_refresh_request(orpc_this)?)
    }

    /// The instances of the remote entries, decoded with the class of their template. Entries that the server lost
    /// have none until they are added back (see [`RefresherState::get_remote_response`]).
    pub fn refresh_response(&self, stub: &[u8]) -> Result<Vec<Refreshed>> {
        let response = RemoteRefreshResponse::decode(stub)?;
        check("IWbemRemoteRefresher::RemoteRefresh", response.status)?;
        let length = response.objects.iter().flat_map(|o| &o.blob).map(Vec::len).sum();
        let _budget = PageBudget::new(length);
        let mut refreshed = Vec::with_capacity(response.objects.len());
        for object in &response.objects {
            let Some(entry) = self
                .entries
                .iter()
                .find(|e| self.is_current(e) && e.server_id == object.request_id)
            else {
                // An entry stopped since, or of another client of the same refresher.
                continue;
            };
            let class = entry
                .class()
                .ok_or_else(|| Error::Protocol("the template of a refreshed object is a class".into()))?;
            let instances = object
                .instances(class)?
                .into_iter()
                .map(|instance| InstanceType {
                    class: class.clone(),
                    instance,
                })
                .collect();
            refreshed.push(Refreshed {
                id: entry.id,
                instances,
            });
        }
        Ok(refreshed)
    }

    /// Forgets the entry `id`; for a remote entry that the server has, the stub of the `StopRefreshing` call to make.
    pub fn remove(&mut self, orpc_this: &OrpcThis, id: u32) -> Result<Option<Vec<u8>>> {
        let index = self
            .entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| Error::Protocol(format!("no refresher entry {id}")))?;
        let current = self.is_current(&self.entries[index]);
        let entry = self.entries.remove(index);
        self.origins.remove(&id);
        Ok(if current {
            Some(stop_refreshing_request(orpc_this, &[entry.server_id])?)
        } else {
            None
        })
    }

    /// The response of `StopRefreshing`.
    pub fn stop_response(stub: &[u8]) -> Result<()> {
        check("IWbemRemoteRefresher::StopRefreshing", decode_status(stub)?)
    }

    /// The stub of `GetRemoteRefresher`, to find the remote refresher again after a lost connection.
    pub fn get_remote_request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        Ok(get_remote_refresher_request(orpc_this, &self.id, 0)?)
    }

    /// The remote refresher, and whether it is a new one: its entries are then gone, and must be added back
    /// with [`RefresherState::reconnect_request`]. It is new until they are, so a reconnection that failed is made
    /// again.
    pub fn get_remote_response(&mut self, stub: &[u8]) -> Result<(ObjRef, bool)> {
        let response = RemoteRefresherResponse::decode(stub)?;
        check("IWbemRefreshingServices::GetRemoteRefresher", response.status)?;
        let refresher = response
            .refresher
            .ok_or_else(|| Error::Protocol("GetRemoteRefresher returned no refresher".into()))?;
        let new = self.remote_guid != Some(response.guid);
        self.remote_guid = Some(response.guid);
        let lost = self.remote_entries().any(|e| !self.is_current(e));
        Ok((refresher, new || lost))
    }

    /// The stub of `ReconnectRemoteRefresher`, which adds back the remote entries.
    pub fn reconnect_request(&self, orpc_this: &OrpcThis) -> Result<Vec<u8>> {
        let objects: Vec<ReconnectInfo> = self.remote_entries().filter_map(|e| e.reconnect.clone()).collect();
        Ok(reconnect_remote_refresher_request(orpc_this, &self.id, 0, &objects)?)
    }

    /// Records the new server ids of the remote entries; the entries that failed are dropped and returned
    /// with their status.
    pub fn reconnect_response(&mut self, stub: &[u8]) -> Result<Vec<(u32, WbemStatus)>> {
        let response = ReconnectResponse::decode(stub)?;
        check("IWbemRefreshingServices::ReconnectRemoteRefresher", response.status)?;
        let ids: Vec<u32> = self
            .remote_entries()
            .filter(|e| e.reconnect.is_some())
            .map(|e| e.id)
            .collect();
        if ids.len() != response.results.len() {
            return Err(Error::Protocol(format!(
                "{} objects reconnected, {} results",
                ids.len(),
                response.results.len()
            )));
        }
        let mut failed = Vec::new();
        for (id, result) in ids.into_iter().zip(&response.results) {
            let status = WbemStatus(result.status);
            if status.is_error() {
                failed.push((id, status));
            } else if let Some(entry) = self.entries.iter_mut().find(|e| e.id == id) {
                entry.server_id = result.id;
                self.origins.extend(self.remote_guid.map(|guid| (id, guid)));
            }
        }
        self.entries.retain(|e| {
            !failed.iter().any(|(id, _)| *id == e.id) && (e.mode != RefreshMode::Remote || e.reconnect.is_some())
        });
        self.origins.retain(|id, _| self.entries.iter().any(|e| e.id == *id));
        Ok(failed)
    }

    /// Whether the current remote refresher has `entry`.
    fn is_current(&self, entry: &RefreshEntry) -> bool {
        entry.mode == RefreshMode::Remote && self.origins.get(&entry.id) == self.remote_guid.as_ref()
    }

    fn remote_entries(&self) -> impl Iterator<Item = &RefreshEntry> {
        self.entries.iter().filter(|e| e.mode == RefreshMode::Remote)
    }
}
