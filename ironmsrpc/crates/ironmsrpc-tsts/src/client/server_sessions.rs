//! The sessions of a server in one call.

use std::collections::HashMap;
use std::net::SocketAddr;

use ironmsrpc_lsa::access::{POLICY_LOOKUP_NAMES, POLICY_VIEW_LOCAL_INFORMATION};
use ironmsrpc_lsa::{LSARPC, LsaClient, Translation, lookup_level};
use ironmsrpc_ndr::{RpcSid, WideString};
use ironmsrpc_pdu::SyntaxId;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use super::{RemoteConnectionClient, TerminalServicesClient, WinStationClient};
use crate::{
    FileTime, PIPE, ProcessInformation, RCM_PIPE, RCM_PUBLIC, SessionClient, TERMSRV_ENUMERATION, TERMSRV_SESSION,
    WINSTATION, WINSTATION_PIPE, state,
};

/// `HRESULT_FROM_WIN32(ERROR_CTX_WINSTATION_NOT_FOUND)`.
const WINSTATION_NOT_FOUND: u32 = 0x8007_1B6E;
/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`.
const FILE_NOT_FOUND: u32 = 0x8007_0002;
/// `HRESULT_FROM_WIN32(ERROR_NOT_CONNECTED)`.
const NOT_CONNECTED: u32 = 0x8007_08CA;
/// `nca_s_fault_invalid_tag`: the address of a session without a remote client.
const INVALID_TAG: u32 = 0x1C00_0006;

/// Whether [`server_sessions`] reads the processes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Processes {
    #[default]
    Read,
    Skip,
}

/// A process of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionProcess {
    pub information: ProcessInformation,
    /// `None` if the server does not say.
    pub owner_sid: Option<RpcSid>,
    /// `DOMAIN\name`; `None` if the server does not know the SID.
    pub owner: Option<String>,
}

/// A session with all that the server let the caller read of it. What it did not is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerSession {
    pub session_id: i32,
    /// The name of its WinStation, such as `RDP-Tcp#0`; empty for one that is disconnected.
    pub name: String,
    /// A [`state`].
    pub state: i32,
    /// `None` too if nobody is logged on.
    pub user_name: Option<String>,
    /// The domain or computer of the user.
    pub domain: Option<String>,
    pub is_desktop_locked: Option<bool>,
    pub connect_time: Option<FileTime>,
    pub disconnect_time: Option<FileTime>,
    pub logon_time: Option<FileTime>,
    /// `None` too for a disconnected session: Windows Server 2025 does not say then.
    pub last_input_time: Option<FileTime>,
    /// What the remote client says of itself, among it the name of its computer.
    pub client: Option<SessionClient>,
    /// The address that the client connects from. Windows Server 2025 gives no port (0).
    pub remote_address: Option<SocketAddr>,
    pub processes: Option<Vec<SessionProcess>>,
}

/// Something that the server did not let the caller read.
#[derive(Debug)]
pub struct SessionFailure {
    /// `None` for something of all the sessions.
    pub session_id: Option<i32>,
    /// What was read.
    pub operation: &'static str,
    pub error: Error,
}

/// What [`server_sessions`] read.
#[derive(Debug, Default)]
pub struct ServerSessions {
    /// Without the listeners.
    pub sessions: Vec<ServerSession>,
    /// What could not be read: an account that is not an administrator sees less, and the pipes may be closed to it.
    pub failures: Vec<SessionFailure>,
}

/// Adds the failures to a list.
struct Failures(Vec<SessionFailure>);

impl Failures {
    fn check<V>(&mut self, session_id: Option<i32>, operation: &'static str, result: Result<V>) -> Option<V> {
        result
            .map_err(|error| {
                self.0.push(SessionFailure {
                    session_id,
                    operation,
                    error,
                });
            })
            .ok()
    }
}

/// Reads the sessions of a server, their times and their clients, and their processes with the names of the owners, from
/// the interfaces that each know a part.
///
/// `connect` connects to a named pipe of the server and binds the interfaces there, with packet privacy. It is called
/// for each pipe, up to four times, one after the other, and the connections are closed at the end.
///
/// # Errors
///
/// Only a server that does not list its sessions is an error: all else is in [`ServerSessions::failures`].
pub async fn server_sessions<T: Transport>(
    connect: impl AsyncFn(&'static str, Vec<SyntaxId>) -> Result<RpcClient<T>>,
    processes: Processes,
) -> Result<ServerSessions> {
    let mut failures = Failures(Vec::new());
    let client = TerminalServicesClient::new(connect(PIPE, vec![TERMSRV_ENUMERATION, TERMSRV_SESSION]).await?);
    let sessions = read_sessions(&client, &mut failures).await;
    let _closed = client.into_rpc().close().await;
    let mut sessions = sessions?;

    let rpc = connect(RCM_PIPE, vec![RCM_PUBLIC]).await;
    if let Some(rpc) = failures.check(None, "connections", rpc) {
        let client = RemoteConnectionClient::new(rpc);
        for session in &mut sessions {
            read_connection(&client, session, &mut failures).await;
        }
        let _closed = client.into_rpc().close().await;
    }

    if processes == Processes::Read {
        let read = read_processes(&connect, &mut failures).await;
        if let Some(mut found) = failures.check(None, "processes", read) {
            for session in &mut sessions {
                session.processes = Some(found.remove(&session.session_id).unwrap_or_default());
            }
        }
    }
    Ok(ServerSessions {
        sessions,
        failures: failures.0,
    })
}

async fn read_sessions<T: Transport>(
    client: &TerminalServicesClient<T>,
    failures: &mut Failures,
) -> Result<Vec<ServerSession>> {
    let text = |text: Option<WideString>| text.map(|t| t.0).filter(|t| !t.is_empty());
    let time = |time: i64| Some(FileTime(time)).filter(|t| t.0 > 0);
    let mut sessions = Vec::new();
    for session in client.sessions().await? {
        if session.state == state::LISTEN {
            continue;
        }
        let information = match client.session_information(session.session_id).await {
            // It ended since it was listed.
            Err(Error::Status {
                status: WINSTATION_NOT_FOUND | FILE_NOT_FOUND,
                ..
            }) => continue,
            result => failures.check(Some(session.session_id), "information", result),
        };
        let known = ServerSession {
            session_id: session.session_id,
            name: session.name,
            state: session.state,
            ..ServerSession::default()
        };
        sessions.push(match information {
            None => known,
            Some(information) => ServerSession {
                user_name: text(information.user_name),
                domain: text(information.domain),
                is_desktop_locked: Some(information.desktop_locked != 0),
                connect_time: time(information.connect_time),
                disconnect_time: time(information.disconnect_time),
                logon_time: time(information.logon_time),
                ..known
            },
        });
    }
    Ok(sessions)
}

async fn read_connection<T: Transport>(
    client: &RemoteConnectionClient<T>,
    session: &mut ServerSession,
    failures: &mut Failures,
) {
    let id = session.session_id;
    if session.user_name.is_some() {
        // Windows has none for the services, or while nobody is logged on.
        session.last_input_time = match client.last_input_time(id).await {
            Err(Error::Status {
                status: NOT_CONNECTED, ..
            }) => None,
            result => failures
                .check(Some(id), "last input", result)
                .map(FileTime)
                .filter(|t| t.0 > 0),
        };
    }
    if !matches!(
        session.state,
        state::ACTIVE | state::CONNECTED | state::CONNECT_QUERY | state::SHADOW
    ) {
        // A session keeps nothing of a client that left. One with a client may have no user yet.
        return;
    }
    session.client = failures.check(Some(id), "client", client.session_client(id).await);
    session.remote_address = match client.remote_address(id).await {
        // The console has no remote client.
        Err(Error::Fault {
            status: INVALID_TAG, ..
        }) => None,
        result => failures.check(Some(id), "address", result),
    };
}

/// The processes by session.
async fn read_processes<T: Transport>(
    connect: &impl AsyncFn(&'static str, Vec<SyntaxId>) -> Result<RpcClient<T>>,
    failures: &mut Failures,
) -> Result<HashMap<i32, Vec<SessionProcess>>> {
    let client = WinStationClient::new(connect(WINSTATION_PIPE, vec![WINSTATION]).await?);
    let processes = client.processes().await;
    let _closed = client.into_rpc().close().await;

    let mut sids = Vec::new();
    let mut found: HashMap<i32, Vec<SessionProcess>> = HashMap::new();
    for process in processes? {
        let Some(information) = process.information else {
            continue;
        };
        let owner_sid = process.sid.as_deref().and_then(RpcSid::from_bytes);
        if let Some(sid) = &owner_sid
            && !sids.contains(sid)
        {
            sids.push(sid.clone());
        }
        found.entry(information.session_id).or_default().push(SessionProcess {
            information,
            owner_sid,
            owner: None,
        });
    }
    if sids.is_empty() {
        return Ok(found);
    }
    let names = read_names(connect, &sids).await;
    for name in failures.check(None, "owners", names).unwrap_or_default() {
        let Some(owner) = display_name(&name) else {
            continue;
        };
        for process in found.values_mut().flatten().filter(|p| p.owner_sid == name.sid) {
            process.owner = Some(owner.clone());
        }
    }
    Ok(found)
}

async fn read_names<T: Transport>(
    connect: &impl AsyncFn(&'static str, Vec<SyntaxId>) -> Result<RpcClient<T>>,
    sids: &[RpcSid],
) -> Result<Vec<Translation>> {
    let client = LsaClient::new(connect(ironmsrpc_lsa::PIPE, vec![LSARPC]).await?);
    let names = async {
        let policy = client
            .open_policy(POLICY_VIEW_LOCAL_INFORMATION | POLICY_LOOKUP_NAMES)
            .await?;
        let names = client.lookup_sids2(&policy, sids, lookup_level::WKSTA).await;
        let _closed = client.close(&policy).await;
        names
    };
    let names = names.await;
    let _closed = client.into_rpc().close().await;
    names
}

fn display_name(name: &Translation) -> Option<String> {
    name.is_mapped()
        .then(|| match name.domain.as_deref().filter(|d| !d.is_empty()) {
            Some(domain) => format!(r"{domain}\{}", name.name),
            None => name.name.clone(),
        })
}
