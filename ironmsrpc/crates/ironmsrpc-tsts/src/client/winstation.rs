//! The legacy interface: the sessions and processes of a server, and its shutdown.

use core::time::Duration;

use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use super::{call, check, exchange};
use crate::cstruct::CStruct as _;
use crate::information::{Information, MachinePolicy, SessionId, information_class};
use crate::message::{Request, Response as _};
use crate::session::{MessageBox, SessionCounter};
use crate::text::{Characters, FileTime, RoomyText};
use crate::winstation::{
    CURRENT_SESSION, ConnectCallbackRequest, IcaServerPingRequest, LogonIdFromWinStationNameRequest, MAX_PROCESSES,
    OldWinStationEnumerateProcessesRequest, SESSION_DIRECTORY_ROOM, ServerProcess, WinStationBreakPointRequest,
    WinStationCheckLoopBackRequest, WinStationCloseServerExRequest, WinStationCloseServerRequest,
    WinStationConnectRequest, WinStationDisconnectRequest, WinStationEnumerateProcessesRequest,
    WinStationEnumerateRequest, WinStationGetAllProcessesNt6Request, WinStationGetAllProcessesRequest,
    WinStationGetLanAdapterNameRequest, WinStationGetMachinePolicyRequest, WinStationGetProcessSidRequest,
    WinStationGetTermSrvCountersValueRequest, WinStationIsHelpAssistantSessionRequest,
    WinStationNameFromLogonIdRequest, WinStationOpenServerRequest, WinStationOpenSessionDirectoryRequest,
    WinStationQueryInformationRequest, WinStationQueryInformationResponse, WinStationReInitializeSecurityRequest,
    WinStationReadRegistryRequest, WinStationRenameRequest, WinStationResetRequest, WinStationSendMessageRequest,
    WinStationSetInformationRequest, WinStationShadowRequest, WinStationShadowStopRequest,
    WinStationShutdownSystemRequest, WinStationTerminateProcessRequest, WinStationUpdateSettingsRequest,
    WinStationWaitSystemEventRequest, ntstatus,
};

/// The sessions and processes of a server, and its shutdown, on a connection bound to
/// [`WINSTATION`](crate::WINSTATION). Each call opens a handle to the server and closes it, but for
/// [`wait_system_event`](Self::wait_system_event).
///
/// A session ID may be [`CURRENT_SESSION`]. A failure has the NTSTATUS of the server, or an HRESULT for a few. A method
/// that the server no longer has is an [`Error::Protocol`] that says so: ping, shadow and its end, the names of the LAN
/// adapters, and the methods that make the server read its settings again, on Windows Server 2025.
#[derive(Debug)]
pub struct WinStationClient<T: Transport> {
    rpc: RpcClient<T>,
}

impl<T: Transport> WinStationClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// Calls a method with a handle to the server. The response may be that of a failure.
    async fn exchange<Q: Request>(&self, request: impl FnOnce(ContextHandle) -> Q) -> Result<Q::Response> {
        let server = self.open_server().await?;
        let result = exchange(&self.rpc, &request(server)).await;
        // The answer of the operation matters more; a server that shuts down may not answer this one.
        let _closed = exchange(&self.rpc, &WinStationCloseServerRequest { server }).await;
        result
    }

    async fn call<Q: Request>(&self, request: impl FnOnce(ContextHandle) -> Q) -> Result<Q::Response> {
        check::<Q>(self.exchange(request).await?)
    }

    /// `RpcWinStationOpenServer`: a handle to the server, for [`wait_system_event`](Self::wait_system_event). Close it
    /// with [`close_server`](Self::close_server).
    pub async fn open_server(&self) -> Result<ContextHandle> {
        Ok(call(&self.rpc, &WinStationOpenServerRequest {}).await?.server)
    }

    /// `RpcWinStationCloseServerEx`. A wait on the handle ends.
    pub async fn close_server(&self, server: &ContextHandle) -> Result<()> {
        call(&self.rpc, &WinStationCloseServerExRequest { server: *server }).await?;
        Ok(())
    }

    /// `RpcIcaServerPing`: whether the server answers. Windows Vista and later do not support it.
    pub async fn ping(&self) -> Result<()> {
        self.call(|server| IcaServerPingRequest { server }).await?;
        Ok(())
    }

    /// `RpcWinStationEnumerate`, until there is no more: the sessions that the caller may query.
    pub async fn sessions(&self) -> Result<Vec<SessionId>> {
        let server = self.open_server().await?;
        let result = self.enumerate(server).await;
        let _closed = exchange(&self.rpc, &WinStationCloseServerRequest { server }).await;
        result
    }

    async fn enumerate(&self, server: ContextHandle) -> Result<Vec<SessionId>> {
        /// The sessions to ask for in a call.
        const ENTRIES: u16 = 128;
        /// More than a server has: one that counts for ever ends.
        const MAX_SESSIONS: usize = 0x1_0000;
        let mut sessions = Vec::new();
        let mut index = 0;
        loop {
            let request = WinStationEnumerateRequest {
                server,
                entries: ENTRIES.into(),
                sessions: Some(vec![0; SessionId::SIZE * usize::from(ENTRIES)]),
                index,
            };
            let response = exchange(&self.rpc, &request).await?;
            if response.status == ntstatus::NO_MORE_ENTRIES {
                return Ok(sessions);
            }
            let response = check::<WinStationEnumerateRequest>(response)?;
            let page = SessionId::read_all(&response.sessions.unwrap_or_default(), response.entries)?;
            // One that does not go on would never end.
            if page.is_empty() || response.index <= index || sessions.len() >= MAX_SESSIONS {
                sessions.extend(page);
                return Ok(sessions);
            }
            sessions.extend(page);
            index = response.index;
        }
    }

    /// `RpcWinStationRename`: gives a session another name. Windows Server 2003 is the last that does.
    pub async fn rename(&self, old_name: &str, new_name: &str) -> Result<()> {
        self.call(|server| WinStationRenameRequest {
            server,
            old_name: Characters::terminated(old_name),
            new_name: Characters::terminated(new_name),
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationQueryInformation` for a class of which this crate knows the layout:
    /// `query::<WinStationInformation>(session_id)`. `None` when the server succeeds with nothing, as Windows Server
    /// 2025 does for the transport driver. It refuses many classes with 0x80070001.
    pub async fn query<I: Information>(&self, session_id: i32) -> Result<Option<I>> {
        self.query_typed(session_id, I::query_buffer()?).await
    }

    /// `RpcWinStationQueryInformation` for a class that takes its parameters from the buffer, such as the driver of
    /// [`PdParams`](crate::PdParams).
    pub async fn query_with<I: Information>(&self, session_id: i32, input: &I) -> Result<Option<I>> {
        self.query_typed(session_id, input.to_buffer()?).await
    }

    async fn query_typed<I: Information>(&self, session_id: i32, buffer: Vec<u8>) -> Result<Option<I>> {
        let response = self.query_buffer(session_id, I::CLASS, buffer).await?;
        if response.return_length == 0 {
            return Ok(None);
        }
        Ok(Some(I::from_buffer(&response.buffer.unwrap_or_default())?))
    }

    /// `RpcWinStationQueryInformation` for any [`information_class`](crate::information_class), as bytes: `buffer` is
    /// the room for the answer, with what the class reads in it. The answer has the bytes that the server filled.
    /// Windows wants the exact size, and fails with 0xC00000E8 otherwise.
    pub async fn query_information(&self, session_id: i32, class: u32, buffer: Vec<u8>) -> Result<Vec<u8>> {
        let response = self.query_buffer(session_id, class, buffer).await?;
        let mut buffer = response.buffer.unwrap_or_default();
        buffer.truncate(usize::try_from(response.return_length).unwrap_or(usize::MAX));
        Ok(buffer)
    }

    async fn query_buffer(
        &self,
        session_id: i32,
        class: u32,
        buffer: Vec<u8>,
    ) -> Result<WinStationQueryInformationResponse> {
        self.call(|server| WinStationQueryInformationRequest {
            server,
            session_id,
            class,
            buffer: Some(buffer),
        })
        .await
    }

    /// `RpcWinStationSetInformation` for a class of which this crate knows the layout.
    pub async fn set<I: Information>(&self, session_id: i32, information: &I) -> Result<()> {
        self.set_information(session_id, I::CLASS, information.to_buffer()?)
            .await
    }

    /// `RpcWinStationSetInformation` for any [`information_class`](crate::information_class).
    pub async fn set_information(&self, session_id: i32, class: u32, buffer: Vec<u8>) -> Result<()> {
        self.call(|server| WinStationSetInformationRequest {
            server,
            session_id,
            class,
            buffer: Some(buffer),
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationSetInformation` for `NT_SECURITY`: sends CTRL+ALT+DEL to the logon service of a session. The class
    /// has no data, but there must be some.
    pub async fn send_secure_attention(&self, session_id: i32) -> Result<()> {
        self.set_information(session_id, information_class::NT_SECURITY, vec![0; 4])
            .await
    }

    /// `RpcWinStationSendMessage`: shows a message box in a session, with 512 characters at most in each text. The
    /// button (`IDOK`, ...), `IDTIMEOUT` (32000), or `IDASYNC` (32001) when the call does not wait.
    pub async fn send_message(&self, session_id: i32, message_box: &MessageBox<'_>) -> Result<u32> {
        let response = self
            .call(|server| WinStationSendMessageRequest {
                server,
                session_id,
                title: Characters::in_bytes(message_box.title),
                message: Characters::in_bytes(message_box.message),
                style: message_box.style,
                timeout: message_box.timeout,
                do_not_wait: !message_box.wait,
            })
            .await?;
        Ok(response.value)
    }

    /// `RpcLogonIdFromWinStationName`: the ID of the session with a name.
    pub async fn session_id(&self, name: &str) -> Result<i32> {
        let name = Characters::terminated(name);
        let response = self
            .call(|server| LogonIdFromWinStationNameRequest { server, name })
            .await?;
        Ok(response.value.cast_signed())
    }

    /// `RpcWinStationNameFromLogonId`: the name of a session.
    pub async fn session_name(&self, session_id: i32) -> Result<String> {
        /// 33 characters, in bytes.
        const ROOM: usize = 66;
        let response = self
            .call(|server| WinStationNameFromLogonIdRequest {
                server,
                session_id,
                name: Characters::room(ROOM),
            })
            .await?;
        Ok(response.name.text())
    }

    /// `RpcWinStationConnect`: the client of the target session goes over to `session_id`, which becomes active, as in
    /// [`connect_session`](crate::TerminalServicesClient::connect_session). The text of the method has it the other way
    /// round, but Windows Server 2025 does it so, and a target without a client is the failure 0x80071B9D. The password
    /// is that of the user of the session, empty when it is the same user.
    pub async fn connect(&self, session_id: i32, target_session_id: i32, password: &str, wait: bool) -> Result<()> {
        self.call(|server| WinStationConnectRequest {
            server,
            client_session_id: session_id,
            connect_session_id: session_id,
            target_session_id,
            password: Characters::terminated(password),
            wait,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationDisconnect`: disconnects the client of a session, which goes on.
    pub async fn disconnect(&self, session_id: i32, wait: bool) -> Result<()> {
        self.call(|server| WinStationDisconnectRequest {
            server,
            session_id,
            wait,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationReset`: ends a session and what runs in it. For a listener, all its sessions.
    pub async fn reset(&self, session_id: i32, wait: bool) -> Result<()> {
        self.call(|server| WinStationResetRequest {
            server,
            session_id,
            wait,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationShutdownSystem`: shuts down or restarts the server at once, by its
    /// [`shutdown`](crate::shutdown) flags.
    pub async fn shutdown(&self, flags: u32) -> Result<()> {
        self.call(|server| WinStationShutdownSystemRequest {
            server,
            // No session of the server is the caller's.
            client_session_id: CURRENT_SESSION,
            flags,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationWaitSystemEvent`: waits for one of the [`system_event`](crate::system_event) values, on a
    /// handle of [`open_server`](Self::open_server). The answer has those that happened.
    ///
    /// The server has no timeout: put one around it. After one, call it again with
    /// [`system_event::NONE`](crate::system_event::NONE), which ends the wait on the server, or close the handle. A
    /// handle has one wait at a time. Other calls on this connection go on meanwhile, if the server runs the calls of
    /// a connection side by side; a connection of its own is safer.
    pub async fn wait_system_event(&self, server: &ContextHandle, event_mask: u32) -> Result<u32> {
        let request = WinStationWaitSystemEventRequest {
            server: *server,
            event_mask,
        };
        Ok(call(&self.rpc, &request).await?.value)
    }

    /// `RpcWinStationShadow`: a session sees and controls another one, of this server or of `target_server`, until the
    /// hot key. Windows Server 2003 is the last that does it.
    pub async fn shadow(
        &self,
        session_id: i32,
        target_server: Option<&str>,
        target_session_id: i32,
        hot_key: u8,
        hot_key_modifiers: u16,
    ) -> Result<()> {
        self.call(|server| WinStationShadowRequest {
            server,
            session_id,
            target_server: target_server.map(Characters::terminated_in_bytes),
            target_session_id,
            hot_key,
            hot_key_modifiers,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationShadowStop`: ends the remote control by and of a session. Windows Server 2025 no longer has it.
    pub async fn shadow_stop(&self, session_id: i32, wait: bool) -> Result<()> {
        self.call(|server| WinStationShadowStopRequest {
            server,
            session_id,
            wait,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationGetAllProcesses_NT6`: the processes of all the sessions, as far as the caller may see them.
    pub async fn processes(&self) -> Result<Vec<ServerProcess>> {
        let response = self
            .call(|server| WinStationGetAllProcessesNt6Request {
                server,
                level: 0,
                process_count: MAX_PROCESSES,
            })
            .await?;
        Ok(response.processes.unwrap_or_default())
    }

    /// `RpcWinStationGetAllProcesses`, which came before the method of [`processes`](Self::processes).
    pub async fn legacy_processes(&self) -> Result<Vec<ServerProcess>> {
        let response = self
            .call(|server| WinStationGetAllProcessesRequest {
                server,
                level: 0,
                process_count: MAX_PROCESSES,
            })
            .await?;
        let processes = response.processes.unwrap_or_default();
        Ok(processes.into_iter().map(Into::into).collect())
    }

    /// `RpcWinStationEnumerateProcesses`, or `OldRpcWinStationEnumerateProcesses`: the structures of Windows NT 4.0, in
    /// a buffer of `byte_count`, 32768 at most.
    pub async fn enumerate_processes(&self, byte_count: u32, old: bool) -> Result<Vec<u8>> {
        let response = if old {
            self.call(|server| OldWinStationEnumerateProcessesRequest { server, byte_count })
                .await?
        } else {
            self.call(|server| WinStationEnumerateProcessesRequest { server, byte_count })
                .await?
        };
        Ok(response.buffer)
    }

    /// `RpcWinStationGetProcessSid`: the SID of the user of a process, in its binary form. The start time is the
    /// `create_time` of the process.
    pub async fn process_sid(&self, process_id: u32, start_time: FileTime) -> Result<Vec<u8>> {
        /// The largest SID (`SECURITY_MAX_SID_SIZE`).
        const ROOM: usize = 68;
        /// `HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER)`, of Windows Vista and later.
        const INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
        let query = async |room: usize| {
            self.exchange(|server| WinStationGetProcessSidRequest {
                server,
                process_id,
                start_time,
                sid: Some(vec![0; room]),
                size_needed: 0,
            })
            .await
        };
        let mut response = query(ROOM).await?;
        if matches!(
            response.failure(),
            Some(INSUFFICIENT_BUFFER | ntstatus::BUFFER_TOO_SMALL)
        ) {
            let needed = usize::try_from(response.size_needed).unwrap_or(usize::MAX);
            if (ROOM + 1..=1024).contains(&needed) {
                response = query(needed).await?;
            }
        }
        let mut sid = check::<WinStationGetProcessSidRequest>(response)?
            .sid
            .unwrap_or_default();
        // The buffer comes back whole. The second byte of a SID counts its 32-bit parts, after 8 bytes.
        let length = sid.get(1).map_or(0, |&count| 8 + 4 * usize::from(count));
        sid.truncate(length);
        Ok(sid)
    }

    /// `RpcWinStationTerminateProcess`.
    pub async fn terminate_process(&self, process_id: u32, exit_code: u32) -> Result<()> {
        self.call(|server| WinStationTerminateProcessRequest {
            server,
            process_id,
            exit_code,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationGetTermSrvCountersValue`: the performance counters of these [`counter`](crate::counter)
    /// identifiers. One that the server does not know has not `succeeded`.
    pub async fn counters(&self, identifiers: &[u32]) -> Result<Vec<SessionCounter>> {
        let counters = identifiers.iter().copied().map(SessionCounter::query).collect();
        let response = self
            .call(|server| WinStationGetTermSrvCountersValueRequest { server, counters })
            .await?;
        Ok(response.counters)
    }

    /// `RpcWinStationReInitializeSecurity`: reads the security descriptors of the listeners again.
    /// Windows Server 2025 no longer has it.
    pub async fn reinitialize_security(&self) -> Result<()> {
        self.call(|server| WinStationReInitializeSecurityRequest { server })
            .await?;
        Ok(())
    }

    /// `RpcWinStationReadRegistry`: reads the settings of the listeners again. Obsolete.
    /// Windows Server 2025 no longer has it.
    pub async fn read_registry(&self) -> Result<()> {
        self.call(|server| WinStationReadRegistryRequest { server }).await?;
        Ok(())
    }

    /// `RpcWinStationUpdateSettings`: reads one of the [`settings_class`](crate::settings_class) values again.
    /// Windows Server 2025 no longer has it.
    pub async fn update_settings(&self, class: u32) -> Result<()> {
        self.call(|server| WinStationUpdateSettingsRequest {
            server,
            class,
            parameters: 0,
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationGetLanAdapterName`: the name of a LAN adapter for `tcp`, `netbios`, `ipx` or `spx`; adapter 0
    /// stands for all. Windows Server 2025 no longer has it.
    pub async fn lan_adapter_name(&self, protocol: &str, lan_adapter: u32) -> Result<String> {
        let response = self
            .call(|server| WinStationGetLanAdapterNameRequest {
                server,
                protocol: Characters::terminated_in_bytes(protocol),
                lan_adapter,
            })
            .await?;
        Ok(response.name.map(|name| name.text()).unwrap_or_default())
    }

    /// `RpcWinStationIsHelpAssistantSession`: whether a session is one of Remote Assistance.
    pub async fn is_help_assistant_session(&self, session_id: i32) -> Result<bool> {
        let response = self
            .exchange(|server| WinStationIsHelpAssistantSessionRequest { server, session_id })
            .await?;
        // FALSE is also the answer for a failure, which the status tells apart.
        if response.succeeded || response.status == ntstatus::SUCCESS {
            Ok(response.succeeded)
        } else {
            Err(Error::Status {
                operation: WinStationIsHelpAssistantSessionRequest::NAME,
                status: response.status,
            })
        }
    }

    /// `RpcWinStationGetMachinePolicy`: the policy of the server. Obsolete.
    pub async fn machine_policy(&self) -> Result<MachinePolicy> {
        let response = self
            .call(|server| WinStationGetMachinePolicyRequest {
                server,
                policy: vec![0; MachinePolicy::SIZE],
            })
            .await?;
        Ok(MachinePolicy::from_bytes(&response.policy)?)
    }

    /// `RpcWinStationCheckLoopBack`: whether a client in a session of the server would connect to itself.
    pub async fn check_loop_back(
        &self,
        client_session_id: i32,
        target_session_id: i32,
        target_server: &str,
    ) -> Result<bool> {
        let response = self
            .exchange(|server| WinStationCheckLoopBackRequest {
                server,
                client_session_id,
                target_session_id,
                target_server: Characters::terminated(target_server),
            })
            .await?;
        // TRUE is also the answer for a failure, and the status of a loopback is one of those.
        match (response.succeeded, response.status) {
            (false, _) => Ok(false),
            (true, ntstatus::SUCCESS | ntstatus::ACCESS_DENIED) => Ok(true),
            (true, status) => Err(Error::Status {
                operation: WinStationCheckLoopBackRequest::NAME,
                status,
            }),
        }
    }

    /// `RpcConnectCallback`: the server connects to a client of Remote Assistance, at a `TDI_ADDRESS_IP`. Only SYSTEM
    /// may call it.
    pub async fn connect_callback(&self, timeout: Duration, address: &[u8]) -> Result<()> {
        /// `TDI_ADDRESS_TYPE_IP`.
        const ADDRESS_TYPE_IP: u32 = 2;
        self.call(|server| ConnectCallbackRequest {
            server,
            timeout: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
            address_type: ADDRESS_TYPE_IP,
            address: address.to_vec(),
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationOpenSessionDirectory`: whether the session directory on another server answers. Its name has 64
    /// characters at most.
    pub async fn open_session_directory(&self, server_name: &str) -> Result<()> {
        self.call(|server| WinStationOpenSessionDirectoryRequest {
            server,
            server_name: RoomyText::new(SESSION_DIRECTORY_ROOM, server_name),
        })
        .await?;
        Ok(())
    }

    /// `RpcWinStationBreakPoint`: breaks into the debugger of the server. Obsolete.
    pub async fn break_point(&self, session_id: i32, kernel: bool) -> Result<()> {
        self.call(|server| WinStationBreakPointRequest {
            server,
            session_id,
            kernel,
        })
        .await?;
        Ok(())
    }
}
