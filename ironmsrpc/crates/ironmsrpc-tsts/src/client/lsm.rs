//! The local session manager: the sessions, what happens to them, and what to do with them.

use core::time::Duration;

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{ContextHandle, NdrEnum, WideString};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use super::{call, exchange};
use crate::enumeration::{
    CloseEnumRequest, EnumAddFilterRequest, ExecEnvExLevel1, ExecEnvInfo, ExecEnvInfoEx, FilterByCallersNameRequest,
    FilterBySessionTypeRequest, FilterByStateRequest, GetAllSessionsExRequest, GetAllSessionsRequest,
    GetEnumResultExRequest, GetEnumResultRequest, GetSessionIdsRequest, OpenEnumRequest, Session, SessionInfo,
    SessionInfoEx,
};
use crate::notification::{
    RegisterAsyncNotificationRequest, SessionChange, UnregisterAsyncNotificationRequest, WaitAsyncNotificationRequest,
    WaitForSessionStateRequest,
};
use crate::session::{
    CloseSessionRequest, ConnectSessionRequest, DisconnectSessionRequest, GetActivityIdRequest,
    GetLoggedOnCountRequest, GetSessionCountersRequest, GetSessionInformationExRequest, GetSessionInformationRequest,
    GetSessionTypeRequest, GetStateRequest, GetTerminalNameRequest, GetTimesRequest, GetUserNameRequest,
    IsSessionDesktopLockedRequest, LogoffSessionRequest, LsmSessionInformation, MessageBox, OpenSessionRequest,
    SessionCounter, SessionInformationEx, SessionInformationLevels, SessionTimes, ShowMessageBoxRequest, state,
};
use crate::text::SecretText;

/// A session with its user, from `RpcGetSessionInformation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionDetails {
    pub session: Session,
    pub information: LsmSessionInformation,
}

/// The user of a session, from `RpcGetUserName`. Both are empty when nobody is logged on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionUser {
    pub domain: String,
    pub user_name: String,
}

/// The connected sessions of a server, from `RpcGetLoggedOnCount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LoggedOnCount {
    /// Those with a desktop, another shell or a RemoteApp.
    pub user_sessions: u32,
    /// Those of media center extenders.
    pub device_sessions: u32,
}

/// Which sessions an enumeration keeps. Several filters keep the sessions that pass them all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFilter {
    /// Those in a [`state`](crate::state).
    State(i32),
    /// Those in any other state.
    NotState(i32),
    /// Those of the user who calls.
    CallersName,
    /// Those of one of the [`terminal_type`](crate::terminal_type) values.
    SessionType(Uuid),
}

/// A client of the LSM interfaces, on a connection bound to those it uses:
/// [`TERMSRV_ENUMERATION`](crate::TERMSRV_ENUMERATION), [`TERMSRV_SESSION`](crate::TERMSRV_SESSION) and
/// [`TERMSRV_NOTIFICATION`](crate::TERMSRV_NOTIFICATION).
#[derive(Debug)]
pub struct TerminalServicesClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn text(text: Option<WideString>) -> String {
    text.map(|text| text.0).unwrap_or_default()
}

impl<T: Transport> TerminalServicesClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// `RpcOpenEnum`, `RpcGetEnumResult` at level 1 and `RpcCloseEnum`: the sessions the caller may query.
    /// Windows Server 2025 leaves the listeners out.
    pub async fn sessions(&self) -> Result<Vec<Session>> {
        let enumeration = self.open_enumeration().await?;
        let result = self.enumeration_result(&enumeration, 1).await;
        let closed = self.close_enumeration(&enumeration).await;
        let sessions = result?;
        closed?;
        Ok(sessions.iter().map(SessionInfo::session).collect())
    }

    /// The sessions that pass all the filters, at a level of `RpcGetEnumResultEx`: 1 to 3. The enumeration is
    /// closed again, after a failure too.
    pub async fn filtered_sessions(&self, filters: &[SessionFilter], level: u32) -> Result<Vec<SessionInfoEx>> {
        let enumeration = self.open_enumeration().await?;
        let result = async {
            for filter in filters {
                self.filter(&enumeration, *filter).await?;
            }
            self.enumeration_result_ex(&enumeration, level).await
        }
        .await;
        let closed = self.close_enumeration(&enumeration).await;
        let sessions = result?;
        closed?;
        Ok(sessions)
    }

    /// `RpcOpenEnum`: an enumeration, to filter and to close with
    /// [`close_enumeration`](Self::close_enumeration). [`filtered_sessions`](Self::filtered_sessions) does it all.
    pub async fn open_enumeration(&self) -> Result<ContextHandle> {
        Ok(call(&self.rpc, &OpenEnumRequest {}).await?.handle)
    }

    /// `RpcCloseEnum`.
    pub async fn close_enumeration(&self, enumeration: &ContextHandle) -> Result<()> {
        let enumeration = *enumeration;
        call(&self.rpc, &CloseEnumRequest { enumeration }).await?;
        Ok(())
    }

    /// Adds a filter to an enumeration.
    async fn filter(&self, enumeration: &ContextHandle, filter: SessionFilter) -> Result<()> {
        match filter {
            SessionFilter::State(state) => self.filter_by_state(enumeration, state, false).await,
            SessionFilter::NotState(state) => self.filter_by_state(enumeration, state, true).await,
            SessionFilter::CallersName => self.filter_by_callers_name(enumeration).await,
            SessionFilter::SessionType(session_type) => self.filter_by_session_type(enumeration, session_type).await,
        }
    }

    /// `RpcFilterByState`: keeps the sessions in a [`state`](crate::state), or in any other one.
    /// The listeners are in no enumeration of Windows Server 2025, and a filter for their state changes nothing.
    pub async fn filter_by_state(&self, enumeration: &ContextHandle, state: i32, invert: bool) -> Result<()> {
        let request = FilterByStateRequest {
            enumeration: *enumeration,
            state,
            invert: invert.into(),
        };
        call(&self.rpc, &request).await?;
        Ok(())
    }

    /// `RpcFilterByCallersName`: keeps the sessions of the user who calls.
    pub async fn filter_by_callers_name(&self, enumeration: &ContextHandle) -> Result<()> {
        let enumeration = *enumeration;
        call(&self.rpc, &FilterByCallersNameRequest { enumeration }).await?;
        Ok(())
    }

    /// `RpcFilterBySessionType`: keeps the sessions of one of the [`terminal_type`](crate::terminal_type) values.
    pub async fn filter_by_session_type(&self, enumeration: &ContextHandle, session_type: Uuid) -> Result<()> {
        let request = FilterBySessionTypeRequest {
            enumeration: *enumeration,
            session_type,
        };
        call(&self.rpc, &request).await?;
        Ok(())
    }

    /// `RpcEnumAddFilter`: adds the filters of another enumeration.
    pub async fn add_filter(&self, enumeration: &ContextHandle, filter: &ContextHandle) -> Result<()> {
        let request = EnumAddFilterRequest {
            enumeration: *enumeration,
            filter: *filter,
        };
        call(&self.rpc, &request).await?;
        Ok(())
    }

    /// `RpcGetEnumResult`, at level 1 or 2. The server may lower the level. Windows Server
    /// 2025 leaves the session type of level 2 empty.
    pub async fn enumeration_result(&self, enumeration: &ContextHandle, level: u32) -> Result<Vec<SessionInfo>> {
        let request = GetEnumResultRequest {
            enumeration: *enumeration,
            level,
        };
        let sessions = call(&self.rpc, &request).await?.sessions.unwrap_or_default();
        Ok(sessions.into_iter().map(|session| session.data).collect())
    }

    /// `RpcGetEnumResultEx`, at level 1, 2 or 3. The server may lower the level. Windows
    /// Server 2025 leaves the session type empty, also for the sessions that a filter by type finds.
    pub async fn enumeration_result_ex(&self, enumeration: &ContextHandle, level: u32) -> Result<Vec<SessionInfoEx>> {
        let request = GetEnumResultExRequest {
            enumeration: *enumeration,
            level,
        };
        let sessions = call(&self.rpc, &request).await?.sessions.unwrap_or_default();
        Ok(sessions.into_iter().map(|session| session.data).collect())
    }

    /// `RpcGetSessionIds`: the IDs of the sessions of a filter,
    /// [`SERVICES_SESSION_POPUP`](crate::SERVICES_SESSION_POPUP), 65535 at most. Windows Server 2025 does not have it:
    /// 0x80004001.
    pub async fn session_ids(&self, filter: u16, max_entries: u32) -> Result<Vec<i32>> {
        let request = GetSessionIdsRequest {
            filter: NdrEnum(filter),
            max_entries,
        };
        Ok(call(&self.rpc, &request).await?.session_ids.unwrap_or_default())
    }

    /// `RpcGetAllSessions`, at level 1 or 2: the sessions of the server and of the virtual machines on it. A server
    /// that does not know the level answers with an error.
    pub async fn all_sessions(&self, level: u32) -> Result<Vec<ExecEnvInfo>> {
        let response = call(&self.rpc, &GetAllSessionsRequest { level }).await?;
        let sessions = response.sessions.unwrap_or_default();
        Ok(sessions.into_iter().map(|session| session.data).collect())
    }

    /// `RpcGetAllSessionsEx`: the same with longer names, from Windows 8 on.
    pub async fn all_sessions_ex(&self) -> Result<Vec<ExecEnvExLevel1>> {
        let response = call(&self.rpc, &GetAllSessionsExRequest { level: 1 }).await?;
        let sessions = response.sessions.unwrap_or_default();
        Ok(sessions
            .into_iter()
            .map(|session| {
                let ExecEnvInfoEx::Level1(session) = session.data;
                session
            })
            .collect())
    }

    /// `RpcGetSessionInformation`: the user, client and times of a session.
    pub async fn session_information(&self, session_id: i32) -> Result<LsmSessionInformation> {
        let request = GetSessionInformationRequest { session_id };
        Ok(call(&self.rpc, &request).await?.information)
    }

    /// `RpcGetSessionInformationEx`: the same with the last input, the traffic, and whether the desktop is locked.
    pub async fn session_information_ex(&self, session_id: i32) -> Result<SessionInformationEx> {
        let request = GetSessionInformationExRequest { session_id, level: 1 };
        let SessionInformationLevels::Level1(information) = call(&self.rpc, &request).await?.information.data;
        Ok(information)
    }

    /// `RpcOpenSession`: a handle to the session, for the methods that take one; close it with
    /// [`close_session`](Self::close_session). A session that is gone is the failure 0x80070002.
    pub async fn open_session(&self, session_id: i32) -> Result<ContextHandle> {
        Ok(call(&self.rpc, &OpenSessionRequest { session_id }).await?.handle)
    }

    /// `RpcCloseSession`.
    pub async fn close_session(&self, session: &ContextHandle) -> Result<()> {
        call(&self.rpc, &CloseSessionRequest { session: *session }).await?;
        Ok(())
    }

    /// `RpcConnect`: the client of the target session goes over to `session`, which becomes active; the target is left
    /// disconnected. A target without a client is the failure 0x80071B9D. The password is that of the user of the
    /// session, where the caller needs one: an administrator does not for two sessions of the same user.
    pub async fn connect_session(
        &self,
        session: &ContextHandle,
        target_session_id: i32,
        password: Option<&str>,
    ) -> Result<()> {
        let request = ConnectSessionRequest {
            session: *session,
            target_session_id,
            password: SecretText::from(password.unwrap_or_default()),
        };
        call(&self.rpc, &request).await?;
        Ok(())
    }

    /// `RpcGetUserName`: the user of the session. Without one, Windows fails with 0x800703F0.
    pub async fn user_name(&self, session: &ContextHandle) -> Result<SessionUser> {
        let response = call(&self.rpc, &GetUserNameRequest { session: *session }).await?;
        Ok(SessionUser {
            domain: text(response.domain),
            user_name: text(response.user_name),
        })
    }

    /// `RpcGetTerminalName`: the name of the terminal of the session, such as `RDP-Tcp#3`.
    pub async fn terminal_name(&self, session: &ContextHandle) -> Result<String> {
        let response = call(&self.rpc, &GetTerminalNameRequest { session: *session }).await?;
        Ok(text(response.terminal_name))
    }

    /// `RpcGetState`: the session's [`state`](crate::state).
    pub async fn state(&self, session: &ContextHandle) -> Result<i32> {
        Ok(call(&self.rpc, &GetStateRequest { session: *session }).await?.state)
    }

    /// `RpcIsSessionDesktopLocked`: S_OK when locked, a negative HRESULT otherwise (including errors).
    pub async fn is_desktop_locked(&self, session: &ContextHandle) -> Result<bool> {
        let request = IsSessionDesktopLockedRequest { session: *session };
        Ok(exchange(&self.rpc, &request).await?.status == 0)
    }

    /// `RpcGetTimes`: when the session was last connected, disconnected and logged on.
    pub async fn times(&self, session: &ContextHandle) -> Result<SessionTimes> {
        Ok(call(&self.rpc, &GetTimesRequest { session: *session }).await?.times)
    }

    /// `RpcGetActivityId`: the ID that the events of the session have in the logs of the server, from Windows 11 22H2
    /// on.
    pub async fn activity_id(&self, session: &ContextHandle) -> Result<Uuid> {
        let request = GetActivityIdRequest { session: *session };
        Ok(call(&self.rpc, &request).await?.activity_id)
    }

    /// `RpcGetSessionCounters`: the performance counters of these [`counter`](crate::counter) identifiers. One that
    /// the server does not know has not `succeeded`.
    pub async fn session_counters(&self, identifiers: &[u32]) -> Result<Vec<SessionCounter>> {
        let counters = identifiers.iter().copied().map(SessionCounter::query).collect();
        Ok(call(&self.rpc, &GetSessionCountersRequest { counters }).await?.counters)
    }

    /// `RpcGetLoggedOnCount`: the connected sessions.
    pub async fn logged_on_count(&self) -> Result<LoggedOnCount> {
        let response = call(&self.rpc, &GetLoggedOnCountRequest {}).await?;
        Ok(LoggedOnCount {
            user_sessions: response.user_sessions,
            device_sessions: response.device_sessions,
        })
    }

    /// `RpcLogoff`: logs off the session. The server does it after it answered, and what the user did not save is
    /// lost: [`RemoteConnectionClient::session_client`](crate::RemoteConnectionClient::session_client) tells whose
    /// session it is.
    pub async fn logoff(&self, session: &ContextHandle) -> Result<()> {
        call(&self.rpc, &LogoffSessionRequest { session: *session }).await?;
        Ok(())
    }

    /// `RpcDisconnect`: disconnects the client of the session, which goes on.
    pub async fn disconnect(&self, session: &ContextHandle) -> Result<()> {
        call(&self.rpc, &DisconnectSessionRequest { session: *session }).await?;
        Ok(())
    }

    /// `RpcShowMessageBox`: shows a message box in the session. The button (`IDOK`, ...), `IDTIMEOUT` (32000), or
    /// `IDASYNC` (32001) when the call does not wait.
    pub async fn show_message_box(&self, session: &ContextHandle, message_box: &MessageBox<'_>) -> Result<u32> {
        let request = ShowMessageBoxRequest {
            session: *session,
            title: SecretText::from(message_box.title),
            message: SecretText::from(message_box.message),
            style: message_box.style,
            timeout: message_box.timeout,
            do_not_wait: (!message_box.wait).into(),
        };
        Ok(call(&self.rpc, &request).await?.value)
    }

    /// `RpcGetSessionType`: the [`session_type`](crate::session_type) of a session.
    pub async fn session_type(&self, session_id: i32) -> Result<u32> {
        Ok(call(&self.rpc, &GetSessionTypeRequest { session_id }).await?.value)
    }

    /// `RpcWaitForSessionState`: waits until a session is in a [`state`](crate::state), for `timeout` at most.
    ///
    /// Windows does not take a session with a locked desktop for an active or a disconnected one here, although
    /// [`state`](Self::state) says it is. As it locks a session that it disconnects, a wait for that often ends with
    /// the timeout: [`register_notification`](Self::register_notification) tells of it always.
    ///
    /// The server answers when that happens, or with an error at the timeout (0x80070102). Other calls on this
    /// connection go on meanwhile, if the server runs the calls of a connection side by side; one that does not
    /// answers them after this one, so a wait is better on a connection of its own. The future may be dropped: the
    /// answer is then discarded when it comes.
    pub async fn wait_for_session_state(&self, session_id: i32, state: i32, timeout: Duration) -> Result<()> {
        let request = WaitForSessionStateRequest {
            session_id,
            state,
            timeout: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        };
        call(&self.rpc, &request).await?;
        Ok(())
    }

    /// `RpcRegisterAsyncNotification`: registers for the [`notify`](crate::notify) events of a session, or of
    /// [`ALL_SESSIONS`](crate::ALL_SESSIONS). End it with [`unregister_notification`](Self::unregister_notification).
    pub async fn register_notification(&self, session_id: i32, mask: u32) -> Result<ContextHandle> {
        let request = RegisterAsyncNotificationRequest { session_id, mask };
        Ok(call(&self.rpc, &request).await?.handle)
    }

    /// `RpcWaitAsyncNotification`: waits for the next events of a registration.
    ///
    /// What happens at once may come in one list or in several: a disconnection, then a lock. The server answers
    /// when there is something, which may be never: put a timeout around it. After one, drop the
    /// future and unregister; a second wait on the same handle while the server still has the first one is not
    /// defined. As with [`wait_for_session_state`](Self::wait_for_session_state), a connection of its own keeps it
    /// from the other calls.
    pub async fn wait_notification(&self, notification: &ContextHandle) -> Result<Vec<SessionChange>> {
        let request = WaitAsyncNotificationRequest {
            notification: *notification,
        };
        Ok(call(&self.rpc, &request).await?.changes.unwrap_or_default())
    }

    /// `RpcUnRegisterAsyncNotification`. A wait that is still open ends.
    pub async fn unregister_notification(&self, notification: &ContextHandle) -> Result<()> {
        let request = UnregisterAsyncNotificationRequest {
            notification: *notification,
        };
        call(&self.rpc, &request).await?;
        Ok(())
    }

    /// The sessions with a user (not the listeners and services session), with their information. Sessions that end
    /// in the meantime are left out.
    pub async fn user_sessions(&self) -> Result<Vec<SessionDetails>> {
        let mut details = Vec::new();
        for session in self.sessions().await? {
            if session.state == state::LISTEN {
                continue;
            }
            let information = match self.session_information(session.session_id).await {
                Ok(information) => information,
                Err(error @ Error::Status { .. }) => {
                    // It may have ended since it was listed.
                    let still_there = self
                        .sessions()
                        .await?
                        .iter()
                        .any(|s| s.session_id == session.session_id);
                    if still_there {
                        return Err(error);
                    }
                    continue;
                }
                Err(error) => return Err(error),
            };
            if information.user_name.as_ref().is_some_and(|u| !u.0.is_empty()) {
                details.push(SessionDetails { session, information });
            }
        }
        Ok(details)
    }
}
