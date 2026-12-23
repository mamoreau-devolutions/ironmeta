//! DCE/RPC over named pipes, and share enumeration through srvsvc ([MS-SRVS] 3.1.4.8).

use ironsmb_pdu::rpc::{
    MAX_FRAGMENT, NDR, NetShareEnumRequest, NetShareEnumResponse, OPNUM_NETR_SHARE_ENUM, Pdu, SRVSVC, ShareInfo1,
    SyntaxId,
};

use crate::client::Session;
use crate::file::File;
use crate::tree::OpenOptions;
use crate::{Error, Result};

/// The longest reply accepted, over all its fragments: far more than any list of shares.
const MAX_REPLY: usize = 64 * 1024 * 1024;

/// A bound RPC interface on an open named pipe.
struct PipeRpc<'a> {
    pipe: &'a File,
    next_call_id: u32,
    max_recv: u16,
    max_xmit: u16,
}

impl<'a> PipeRpc<'a> {
    /// Binds `interface` with the NDR transfer syntax.
    async fn bind(pipe: &'a File, interface: SyntaxId) -> Result<Self> {
        let mut rpc = Self {
            pipe,
            next_call_id: 1,
            max_recv: MAX_FRAGMENT,
            max_xmit: MAX_FRAGMENT,
        };
        let call_id = rpc.call_id();
        let bind = Pdu::Bind {
            call_id,
            max_xmit_frag: MAX_FRAGMENT,
            max_recv_frag: MAX_FRAGMENT,
            contexts: vec![(0, interface, vec![NDR])],
        };
        let replies = rpc.exchange(&bind).await?;
        match replies.into_iter().next() {
            Some(Pdu::BindAck {
                max_xmit_frag,
                max_recv_frag,
                results,
                ..
            }) => {
                if results.first().is_none_or(|(result, _, _)| *result != 0) {
                    return Err(Error::Rpc {
                        operation: "RPC bind",
                        code: results.first().map_or(0, |(_, reason, _)| u32::from(*reason)),
                    });
                }
                // The server's receive size limits what we send, and the other way around.
                rpc.max_xmit = max_recv_frag.clamp(64, MAX_FRAGMENT);
                rpc.max_recv = max_xmit_frag.clamp(64, MAX_FRAGMENT);
                Ok(rpc)
            }
            Some(Pdu::BindNak { reason, .. }) => Err(Error::Rpc {
                operation: "RPC bind",
                code: u32::from(reason),
            }),
            _ => Err(Error::protocol("unexpected answer to an RPC bind")),
        }
    }

    fn call_id(&mut self) -> u32 {
        let id = self.next_call_id;
        self.next_call_id += 1;
        id
    }

    /// Calls `opnum` with an NDR stub; returns the response stub.
    async fn call(&mut self, operation: &'static str, opnum: u16, stub: Vec<u8>) -> Result<Vec<u8>> {
        let call_id = self.call_id();
        // Request header (16) and fields (8).
        if stub.len() + 24 > usize::from(self.max_xmit) {
            return Err(Error::InvalidInput(format!("{operation} request is too large")));
        }
        let request = Pdu::Request {
            call_id,
            context_id: 0,
            opnum,
            first: true,
            last: true,
            stub,
        };
        let mut output = Vec::new();
        for reply in self.exchange(&request).await? {
            match reply {
                Pdu::Response { call_id: id, stub, .. } if id == call_id => output.extend(stub),
                Pdu::Fault { status, .. } => {
                    return Err(Error::Rpc {
                        operation,
                        code: status,
                    });
                }
                _ => return Err(Error::protocol(format!("unexpected PDU in the {operation} response"))),
            }
        }
        Ok(output)
    }

    /// Writes a PDU and reads PDUs until one carries the last fragment of the reply. Requests on a pipe have no
    /// timeout: the exchange gets that of the connection.
    async fn exchange(&self, pdu: &Pdu) -> Result<Vec<Pdu>> {
        let timeout = self.pipe.tree().session().client().connection().request_timeout();
        let exchange = self.exchange_untimed(pdu);
        match timeout {
            Some(timeout) => tokio::time::timeout(timeout, exchange)
                .await
                .unwrap_or(Err(Error::Timeout)),
            None => exchange.await,
        }
    }

    async fn exchange_untimed(&self, pdu: &Pdu) -> Result<Vec<Pdu>> {
        let mut buffer = self.pipe.transceive(pdu.encode()?, u32::from(self.max_recv)).await?;
        let mut replies = Vec::new();
        let mut total = 0;
        loop {
            while let Some(len) = Pdu::frame_len(&buffer)
                && buffer.len() >= len
            {
                if len < 16 {
                    return Err(Error::protocol("RPC fragment shorter than its header"));
                }
                let reply = Pdu::decode(&buffer[..len])?;
                buffer.drain(..len);
                let last = match &reply {
                    Pdu::Response { last, .. } => *last,
                    _ => true,
                };
                replies.push(reply);
                if last {
                    return Ok(replies);
                }
                total += len;
                if total > MAX_REPLY {
                    return Err(Error::protocol("the RPC reply is too large"));
                }
            }
            let more = self.pipe.read_at(0, u32::from(self.max_recv)).await?;
            if more.is_empty() {
                return Err(Error::protocol("the pipe ended in the middle of an RPC reply"));
            }
            buffer.extend(more);
        }
    }
}

impl Session {
    /// Lists the shares of the server, hidden ones (`C$`, `IPC$`...) included, through srvsvc
    /// `NetrShareEnum` on the `\PIPE\srvsvc` named pipe. An ordinary user may do it;
    /// [`Error::is_access_denied`] tells when the server does not let this one. [`ShareInfo1::is_disk`] and
    /// [`ShareInfo1::is_special`] tell the shares apart.
    pub async fn list_shares(&self) -> Result<Vec<ShareInfo1>> {
        let ipc = self.tree_connect("IPC$").await?;
        let result = async {
            let pipe = ipc.open("srvsvc", &OpenOptions::new().read(true).write(true)).await?;
            let result = async {
                let mut rpc = PipeRpc::bind(&pipe, SRVSVC).await?;
                let request = NetShareEnumRequest::new(format!("\\\\{}", self.client().connection_info().server_name));
                let stub = rpc
                    .call("NetrShareEnum", OPNUM_NETR_SHARE_ENUM, request.encode())
                    .await?;
                let response = NetShareEnumResponse::decode(&stub)?;
                if response.status != 0 {
                    return Err(Error::Rpc {
                        operation: "NetrShareEnum",
                        code: response.status,
                    });
                }
                Ok(response.shares)
            }
            .await;
            if let Err(error) = pipe.close().await {
                tracing::debug!(%error, "closing the srvsvc pipe failed");
            }
            result
        }
        .await;
        if let Err(error) = ipc.disconnect().await {
            tracing::debug!(%error, "IPC$ disconnect failed");
        }
        result
    }
}
