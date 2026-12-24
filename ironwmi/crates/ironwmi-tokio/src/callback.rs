//! Asynchronous WMI calls ([MS-WMI] 3.1.1.1.3): the client hosts an `IWbemObjectSink` and the server calls it
//! back with the results (`Indicate`) and the final status (`SetStatus`).
//!
//! The sinks live on a callback server of the client: an object resolver and exporter (ironmsrpc-server) on a local
//! port, whose address each sink's OBJREF carries (`saResAddr`), so the WMI server resolves and connects to it there.
//! Windows refuses an address with a port there, and resolves at 135, the object resolver's well-known endpoint
//! ([MS-DCOM] 3.2.4.1.2.2): against Windows, the callback server needs port 135 ([`WmiClient::set_callback_port`]), so a
//! client that is not Windows itself. The callback server accepts unauthenticated calls only: Windows calls back as
//! its machine account, which a client cannot verify, and falls back to an unauthenticated call when the server's
//! `HKLM\SOFTWARE\Microsoft\WBEM\CIMOM` has `AllowAnonymousCallback` = 1 and `UnsecAppAccessControlDefault` = 0. Anyone
//! who reaches the port and knows a sink's IPID (random, never sent in clear above packet privacy) can deliver results
//! to it; bind it to the address the server reaches the client on.
//!
//! [MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
//! [MS-DCOM]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dcom/

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use ironmsrpc_server::dcom::{ComObject as HostedObject, DcomServer};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Services};
use ironmsrpc_tokio::dcom::orpc_this;
use ironmsrpc_tokio::dcom_pdu::{DualStringArray, ObjRef, ObjRefKind, StringBinding, tower_id};
use ironmsrpc_tokio::ndr::{NdrDecoder, NdrEncoder};
use ironmsrpc_tokio::pdu::status;
use ironwmi_pdu::{
    AsyncCall, IID_IWBEM_OBJECT_SINK, Indicate, OPNUM_CANCEL_ASYNC_CALL, OPNUM_INDICATE, OPNUM_SET_STATUS, SetStatus,
    WbemStatus, cancel_async_call_request, decode_status,
};
use ironwmi_wmio::EncodingUnit;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::object::Object;

/// How often sinks that no server pings any more are looked for.
const COLLECT_EVERY: Duration = Duration::from_secs(30);

/// What the server delivers to a sink.
#[derive(Debug, Clone, PartialEq)]
pub enum SinkEvent {
    /// Result objects (`Indicate`).
    Objects(Vec<EncodingUnit>),
    /// Progress (`SetStatus` with `WBEM_STATUS_PROGRESS`, when the call asked for it with
    /// [`SEND_STATUS`](ironwmi_pdu::flags::SEND_STATUS)).
    Progress(SetStatus),
    /// The end of the operation (`SetStatus` with `WBEM_STATUS_COMPLETE`).
    Done(SetStatus),
}

/// A sink: forwards what the server delivers to its [`AsyncOperation`].
struct Sink {
    events: mpsc::UnboundedSender<SinkEvent>,
}

impl HostedObject for Sink {
    fn call(
        &self,
        _call: &CallInfo<'_>,
        _iid: ironwmi_pdu::Uuid,
        opnum: u16,
        params: &mut NdrDecoder<'_>,
        results: &mut NdrEncoder,
    ) -> core::result::Result<(), u32> {
        let event = match opnum {
            OPNUM_INDICATE => SinkEvent::Objects(
                Indicate::decode(params)
                    .map_err(|_| status::RPC_X_BAD_STUB_DATA)?
                    .objects,
            ),
            OPNUM_SET_STATUS => {
                let set_status = SetStatus::decode(params).map_err(|_| status::RPC_X_BAD_STUB_DATA)?;
                if set_status.is_complete() {
                    SinkEvent::Done(set_status)
                } else {
                    SinkEvent::Progress(set_status)
                }
            }
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        };
        // An operation nobody waits for any more: the server stops when the call fails.
        let result = if self.events.send(event).is_ok() {
            WbemStatus::WBEM_S_NO_ERROR.0
        } else {
            WbemStatus::WBEM_E_CALL_CANCELLED.0
        };
        results.write_u32(result);
        Ok(())
    }
}

/// The object resolver and exporter of a client's sinks.
#[derive(Debug)]
pub(crate) struct CallbackServer {
    dcom: Arc<DcomServer>,
    address: SocketAddr,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for CallbackServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl CallbackServer {
    /// Listens on `address` (a free port when its port is 0).
    pub(crate) async fn start(address: SocketAddr) -> Result<Self> {
        Self::start_collecting(address, COLLECT_EVERY).await
    }

    async fn start_collecting(address: SocketAddr, every: Duration) -> Result<Self> {
        let listener = TcpListener::bind(address).await.map_err(Error::Io)?;
        let address = listener.local_addr().map_err(Error::Io)?;
        let dcom = DcomServer::with_interfaces(Vec::new(), vec![IID_IWBEM_OBJECT_SINK]);
        dcom.set_endpoint(&address.ip().to_string(), address.port());
        // No authenticator: authenticated binds are refused, so Windows retries without authentication.
        let config = ConnectionConfig::new(Vec::new()).with_secondary_address(address.port().to_string());
        let server = Server::new(Services::new(dcom.services()), config);
        let serving = tokio::spawn(async move {
            if let Err(error) = server.serve_tcp(listener).await {
                tracing::warn!(%error, "the callback server stopped accepting");
            }
        });
        // Calls to the sinks do this too, but a server that is gone makes none: its operations would never end.
        let collecting = tokio::spawn({
            let dcom = Arc::clone(&dcom);
            async move {
                loop {
                    tokio::time::sleep(every).await;
                    dcom.collect_unpinged();
                }
            }
        });
        Ok(Self {
            dcom,
            address,
            tasks: [serving, collecting],
        })
    }

    /// The address it listens on.
    pub(crate) fn address(&self) -> SocketAddr {
        self.address
    }

    /// A new sink, and its OBJREF naming this server as its object resolver.
    fn sink(&self) -> Result<(ObjRef, mpsc::UnboundedReceiver<SinkEvent>)> {
        let (events, receiver) = mpsc::unbounded_channel();
        let mut objref = self
            .dcom
            .export(
                Arc::new(Sink { events }),
                vec![IID_IWBEM_OBJECT_SINK],
                IID_IWBEM_OBJECT_SINK,
            )
            .map_err(|status| {
                Error::Wmi(ironwmi_connector::Error::Protocol(format!(
                    "the sink could not be exported: {status:#010x}"
                )))
            })?;
        if let ObjRefKind::Standard { resolver_address, .. } = &mut objref.kind {
            *resolver_address = DualStringArray {
                string_bindings: vec![StringBinding::new(
                    tower_id::NCACN_IP_TCP,
                    if self.address.port() == 135 {
                        self.address.ip().to_string()
                    } else {
                        format!("{}[{}]", self.address.ip(), self.address.port())
                    },
                )],
                security_bindings: Vec::new(),
            };
        }
        Ok((objref, receiver))
    }
}

/// The local address that reaches `host` (port 135), as a UDP socket connected to it picks it; nothing is sent.
pub(crate) async fn local_address_toward(host: &str) -> Result<IpAddr> {
    let target = tokio::net::lookup_host((host, 135))
        .await
        .map_err(Error::Io)?
        .next()
        .ok_or_else(|| Error::Io(std::io::Error::other(format!("{host} does not resolve"))))?;
    let any: SocketAddr = if target.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = tokio::net::UdpSocket::bind(any).await.map_err(Error::Io)?;
    socket.connect(target).await.map_err(Error::Io)?;
    Ok(socket.local_addr().map_err(Error::Io)?.ip())
}

/// An asynchronous call in progress: what the server delivers to its sink, until [`SinkEvent::Done`].
#[derive(Debug)]
pub struct AsyncOperation<'a> {
    client: &'a WmiClient,
    sink: ObjRef,
    events: mpsc::UnboundedReceiver<SinkEvent>,
    done: bool,
}

impl AsyncOperation<'_> {
    /// The next delivery; `None` after [`SinkEvent::Done`], or once the server has not pinged the sink for 6 minutes:
    /// it is gone.
    pub async fn next(&mut self) -> Option<SinkEvent> {
        if self.done {
            return None;
        }
        let event = self.events.recv().await;
        self.done = matches!(event, Some(SinkEvent::Done(_)) | None);
        event
    }

    /// Every object, then the final status; fails with the final status when it is a failure.
    pub async fn finish(mut self) -> Result<(Vec<EncodingUnit>, SetStatus)> {
        let mut objects = Vec::new();
        while let Some(event) = self.next().await {
            match event {
                SinkEvent::Objects(batch) => objects.extend(batch),
                SinkEvent::Progress(_) => {}
                SinkEvent::Done(status) if status.status.is_error() => {
                    return Err(Error::Wmi(ironwmi_connector::Error::Wbem {
                        operation: "asynchronous call",
                        status: status.status,
                    }));
                }
                SinkEvent::Done(status) => return Ok((objects, status)),
            }
        }
        Err(Error::Wmi(ironwmi_connector::Error::Protocol(
            "the sink was released without a final status".into(),
        )))
    }

    /// `IWbemServices::CancelAsyncCall`: the server stops delivering; a final `SetStatus` with
    /// `WBEM_E_CALL_CANCELLED` may still come.
    pub async fn cancel(&self) -> Result<()> {
        let stub = cancel_async_call_request(&orpc_this(), &self.sink).map_err(wmi)?;
        let response = self.client.services().call(OPNUM_CANCEL_ASYNC_CALL, &stub).await?;
        check("CancelAsyncCall", decode_status(&response).map_err(wmi)?)
    }
}

/// A stub that does not encode or decode.
fn wmi(error: impl Into<ironwmi_connector::Error>) -> Error {
    Error::Wmi(error.into())
}

fn check(operation: &'static str, status: WbemStatus) -> Result<()> {
    if status.is_error() {
        Err(Error::Wmi(ironwmi_connector::Error::Wbem { operation, status }))
    } else {
        Ok(())
    }
}

impl WmiClient {
    /// Starts the asynchronous call `call` with `flags`; the server delivers its results to a sink this
    /// client hosts. The first call starts the callback server (see [`WmiClient::set_callback_address`]).
    pub async fn call_async(&self, call: AsyncCall<'_>, flags: i32) -> Result<AsyncOperation<'_>> {
        let callbacks = self.callbacks().await?;
        let (sink, events) = callbacks.sink()?;
        let stub = call.request(&orpc_this(), flags, self.context(), &sink).map_err(wmi)?;
        let response = self.services().call(call.opnum(), &stub).await?;
        check("asynchronous call", decode_status(&response).map_err(wmi)?)?;
        Ok(AsyncOperation {
            client: self,
            sink,
            events,
            done: false,
        })
    }

    /// `ExecQueryAsync`: the objects of the WQL query `wql`, delivered to a sink.
    pub async fn exec_query_async(&self, wql: &str) -> Result<AsyncOperation<'_>> {
        self.call_async(AsyncCall::ExecQuery { query: wql }, 0).await
    }

    /// The address of the callback server, once started.
    pub fn callback_address(&self) -> Option<SocketAddr> {
        self.callback_server().map(CallbackServer::address)
    }
}

impl crate::QueryResults {
    /// `IEnumWbemClassObject::NextAsync`: the next `count` objects of the enumeration (of `client`'s
    /// connection), delivered to a sink `client` hosts. The final status is `WBEM_S_FALSE` when the
    /// enumeration ended first.
    pub async fn next_async<'a>(&self, client: &'a WmiClient, count: u32) -> Result<AsyncOperation<'a>> {
        next_async(self.enumerator.as_ref(), client, count).await
    }
}

impl crate::EventSubscription {
    /// `IEnumWbemClassObject::NextAsync`: the next `count` events, delivered to a sink `client` hosts as they
    /// come (stop waiting with [`AsyncOperation::cancel`]).
    pub async fn next_async<'a>(&self, client: &'a WmiClient, count: u32) -> Result<AsyncOperation<'a>> {
        next_async(self.enumerator.as_ref(), client, count).await
    }
}

async fn next_async<'a>(enumerator: Option<&Object>, client: &'a WmiClient, count: u32) -> Result<AsyncOperation<'a>> {
    {
        let enumerator =
            enumerator.ok_or_else(|| wmi(ironwmi_connector::Error::Protocol("the enumeration is closed".into())))?;
        let callbacks = client.callbacks().await?;
        let (sink, events) = callbacks.sink()?;
        let stub = ironwmi_pdu::next_async_request(&orpc_this(), count, &sink).map_err(wmi)?;
        let response = enumerator.call(ironwmi_pdu::OPNUM_ENUM_NEXT_ASYNC, &stub).await?;
        let status = decode_status(&response).map_err(wmi)?;
        check("IEnumWbemClassObject::NextAsync", status)?;
        let events = if status == WbemStatus::WBEM_S_FALSE {
            // A count of zero: nothing comes back, so the final status is the call's.
            let (sender, events) = mpsc::unbounded_channel();
            let _ = sender.send(SinkEvent::Done(SetStatus::complete(status)));
            events
        } else {
            events
        };
        Ok(AsyncOperation {
            client,
            sink,
            events,
            done: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A server that went away calls nothing, which is when unpinged sinks used to be looked for.
    #[tokio::test]
    async fn an_operation_ends_when_its_server_is_gone() {
        let every = Duration::from_millis(20);
        let server = CallbackServer::start_collecting((std::net::Ipv4Addr::LOCALHOST, 0).into(), every)
            .await
            .expect("callback server");
        server.dcom.set_ping_timeout(Duration::from_millis(100));
        let (_sink, mut events) = server.sink().expect("sink");
        let event = tokio::time::timeout(Duration::from_secs(20), events.recv()).await;
        assert_eq!(event.expect("the sink is let go"), None);
    }
}
