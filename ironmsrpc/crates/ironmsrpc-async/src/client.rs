//! The client: one call at a time on a futures I/O stream.

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironmsrpc_connector::{Association, AsyncNetworkClient, BindStep, Binder, PresentationContext, Received};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecode, NdrEncode};
use ironmsrpc_pdu::{HEADER_SIZE, SyntaxId, frame_len};

use crate::{Error, Result};

/// Reads one PDU from `stream`, delimited by its `frag_length`.
pub async fn read_pdu<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut pdu = vec![0; HEADER_SIZE];
    stream.read_exact(&mut pdu).await?;
    let len = frame_len(&pdu).ok_or_else(|| Error::protocol("PDU header truncated"))?;
    if len < HEADER_SIZE {
        return Err(Error::protocol("frag_length shorter than the PDU header"));
    }
    pdu.resize(len, 0);
    stream.read_exact(&mut pdu[HEADER_SIZE..]).await?;
    Ok(pdu)
}

async fn write_pdus<S: AsyncWrite + Unpin>(stream: &mut S, pdus: &[Vec<u8>]) -> Result<()> {
    for pdu in pdus {
        stream.write_all(pdu).await?;
    }
    stream.flush().await?;
    Ok(())
}

/// An MS-RPC association over any `futures` byte stream: a TCP socket through a compatibility layer, a TLS
/// stream, a browser WebSocket to Devolutions Gateway (`/jet/fwd/tcp`), an SMB named pipe.
///
/// Calls are made one at a time (`&mut self`); nothing is spawned and no timer is used, so the client runs on
/// any executor, the browser's included. Wrap a call in the caller's own timeout where one is needed.
#[derive(Debug)]
pub struct AsyncRpcClient<S> {
    stream: S,
    association: Association,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRpcClient<S> {
    /// Binds on `stream`. Kerberos sends its network requests through `network` (a KDC proxy, with `fetch` in a
    /// browser); without one, they block the calling thread, which only suits NTLM or native code.
    pub async fn bind(mut stream: S, mut binder: Binder, network: Option<&dyn AsyncNetworkClient>) -> Result<Self> {
        let bind = match network {
            Some(network) => binder.start_async(network).await?,
            None => binder.start()?,
        };
        write_pdus(&mut stream, &[bind]).await?;
        loop {
            let reply = read_pdu(&mut stream).await?;
            let step = match network {
                Some(network) => binder.step_async(&reply, network).await?,
                None => binder.step(&reply)?,
            };
            match step {
                BindStep::Send(pdus) => write_pdus(&mut stream, &pdus).await?,
                BindStep::Done { auth3, association } => {
                    if let Some(auth3) = auth3 {
                        write_pdus(&mut stream, &[auth3]).await?;
                    }
                    return Ok(Self {
                        stream,
                        association: *association,
                    });
                }
            }
        }
    }

    /// The association: presentation contexts, fragment sizes, authentication level.
    pub fn association(&self) -> &Association {
        &self.association
    }

    /// The presentation context of `interface`.
    pub fn context(&self, interface: &SyntaxId) -> Result<PresentationContext> {
        self.association
            .context(interface)
            .copied()
            .ok_or(Error::InterfaceNotBound)
    }

    /// Reads PDUs until the answer to `call_id`.
    async fn answer(&mut self, call_id: u32) -> Result<Received> {
        loop {
            let pdu = read_pdu(&mut self.stream).await?;
            match self.association.receive(&pdu)? {
                Received::Fragment { .. } => {}
                Received::Shutdown => return Err(Error::Closed),
                Received::Response { call_id: id, .. } | Received::Fault { call_id: id, .. } if id != call_id => {
                    return Err(Error::protocol(format!("an answer to call {id} instead of {call_id}")));
                }
                received => return Ok(received),
            }
        }
    }

    /// Adds `interface` to the association; fails with [`Error::InterfaceNotBound`] if the server rejects it.
    pub async fn alter_context(&mut self, interface: SyntaxId, ndr64: bool) -> Result<PresentationContext> {
        let pdu = self.association.alter_context(interface, ndr64)?;
        write_pdus(&mut self.stream, core::slice::from_ref(&pdu)).await?;
        let reply = read_pdu(&mut self.stream).await?;
        match self.association.receive(&reply)? {
            Received::ContextsAltered(added) => added.into_iter().next().ok_or(Error::InterfaceNotBound),
            Received::Fault { status, .. } => Err(Error::Fault { opnum: 0, status }),
            Received::Shutdown => Err(Error::Closed),
            other => Err(Error::protocol(format!("unexpected {other:?} during alter_context"))),
        }
    }

    /// Calls `opnum` of `interface` with a marshaled stub, on `object` (an IPID for DCOM); returns the response
    /// stub.
    pub async fn call(
        &mut self,
        interface: &SyntaxId,
        opnum: u16,
        object: Option<Uuid>,
        stub: &[u8],
    ) -> Result<Vec<u8>> {
        let context = self.context(interface)?;
        let call = self.association.request(context.context_id, opnum, object, stub)?;
        write_pdus(&mut self.stream, &call.fragments).await?;
        match self.answer(call.call_id).await? {
            Received::Response { stub_data, .. } => Ok(stub_data),
            Received::Fault { status, .. } => Err(Error::Fault { opnum, status }),
            other => Err(Error::protocol(format!("unexpected {other:?} in a call"))),
        }
    }

    /// Calls `opnum` with `request` marshaled in the context's transfer syntax, and decodes the response as `R`.
    pub async fn call_ndr<Q: NdrEncode + ?Sized, R: NdrDecode>(
        &mut self,
        interface: &SyntaxId,
        opnum: u16,
        request: &Q,
    ) -> Result<R> {
        let syntax = self.context(interface)?.syntax;
        let stub = ironmsrpc_ndr::encode(syntax, request)?;
        let response = self.call(interface, opnum, None, &stub).await?;
        Ok(ironmsrpc_ndr::decode(syntax, &response)?)
    }

    /// Closes the stream.
    pub async fn close(mut self) -> Result<()> {
        self.stream.close().await?;
        Ok(())
    }

    /// The stream, to reuse it after the association.
    pub fn into_inner(self) -> S {
        self.stream
    }
}
