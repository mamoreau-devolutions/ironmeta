//! The client: one call at a time on a futures I/O stream.

use core::pin::Pin;
use core::task::{Context, Poll, Waker};

use futures_util::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use ironmsrpc_connector::{
    Association, AsyncNetworkClient, BindStep, Binder, PresentationContext, Received, RequestStream,
};
use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::{NdrDecode, NdrEncode};
use ironmsrpc_pdu::status::NCA_S_OUT_ARGS_TOO_BIG;
use ironmsrpc_pdu::{HEADER_SIZE, PacketType, SyntaxId, frame_len};

use crate::{Error, Result};

/// The length of the PDU that starts `bytes`, once it is known.
fn checked_len(bytes: &[u8]) -> Result<Option<usize>> {
    frame_len(bytes).map_err(|e| Error::protocol(e.to_string()))
}

/// Reads one PDU from `stream`, delimited by its `frag_length`.
pub async fn read_pdu<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Vec<u8>> {
    let mut pdu = vec![0; HEADER_SIZE];
    stream.read_exact(&mut pdu).await?;
    let len = checked_len(&pdu)?.ok_or_else(|| Error::protocol("PDU header truncated"))?;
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
/// any executor, the browser's included. Wrap a call in the caller's own timeout where one is needed: calls are
/// cancel-safe. The client keeps what it read and what it has yet to write, so a call dropped part-way (a timeout)
/// leaves the stream in step: the next operation writes the rest of its request and abandons it
/// ([`Association::orphan`]: its answer is discarded, and an orphaned PDU tells the server when the bind
/// negotiated `KEEP_CONNECTION_ON_ORPHAN`).
#[derive(Debug)]
pub struct AsyncRpcClient<S> {
    stream: S,
    association: Association,
    /// Bytes read and not yet cut into PDUs.
    inbound: Vec<u8>,
    /// What each read fills, before it goes to `inbound` (on the heap, to keep the futures small).
    chunk: Vec<u8>,
    /// Bytes to write, from `written` on.
    outbound: Vec<u8>,
    written: usize,
    /// The call whose answer is awaited: still set when its future was dropped.
    in_flight: Option<u32>,
    /// The alter_context whose answer is awaited: still set when its future was dropped.
    pending_alter: Option<u32>,
    /// The request of a streaming call, until it is finished: still set when the call was dropped.
    open_request: Option<RequestStream>,
}

/// The size of each read.
const READ_CHUNK: usize = 8192;

/// The most [`AsyncRpcClient::is_closed`] reads: an idle connection has at most the end of an abandoned answer.
const MAX_IDLE_READS: usize = 16;

/// The call ID of a PDU.
fn call_id_of(pdu: &[u8]) -> u32 {
    pdu.get(12..16)
        .and_then(|id| id.try_into().ok())
        .map_or(0, u32::from_le_bytes)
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
                        inbound: Vec::new(),
                        chunk: vec![0; READ_CHUNK],
                        outbound: Vec::new(),
                        written: 0,
                        in_flight: None,
                        pending_alter: None,
                        open_request: None,
                    });
                }
            }
        }
    }

    /// The association: presentation contexts, fragment sizes, authentication level.
    pub fn association(&self) -> &Association {
        &self.association
    }

    /// Whether the server closed the connection, or asked to, as far as the client can tell without waiting: an idle
    /// connection ends without a call to notice it. What it reads is kept for the next call.
    pub fn is_closed(&mut self) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..MAX_IDLE_READS {
            match Pin::new(&mut self.stream).poll_read(&mut cx, &mut self.chunk) {
                Poll::Ready(Ok(0) | Err(_)) => return true,
                Poll::Ready(Ok(read)) => self.inbound.extend_from_slice(&self.chunk[..read]),
                Poll::Pending => break,
            }
        }
        self.inbound.get(2) == Some(&(PacketType::Shutdown as u8))
    }

    /// The presentation context of `interface`.
    pub fn context(&self, interface: &SyntaxId) -> Result<PresentationContext> {
        self.association
            .context(interface)
            .copied()
            .ok_or(Error::InterfaceNotBound)
    }

    /// Reads the next PDU. Cancel-safe: the bytes read stay in `inbound` until a whole PDU is there.
    async fn receive(&mut self) -> Result<Vec<u8>> {
        loop {
            if let Some(len) = checked_len(&self.inbound)?.filter(|&len| self.inbound.len() >= len) {
                return Ok(self.inbound.drain(..len).collect());
            }
            let read = self.stream.read(&mut self.chunk).await?;
            if read == 0 {
                return Err(Error::Closed);
            }
            self.inbound.extend_from_slice(&self.chunk[..read]);
        }
    }

    /// Writes PDUs. Cancel-safe: what is not written yet stays in `outbound`.
    async fn send(&mut self, pdus: Vec<Vec<u8>>) -> Result<()> {
        for pdu in pdus {
            self.outbound.extend_from_slice(&pdu);
        }
        self.flush_outbound().await
    }

    async fn flush_outbound(&mut self) -> Result<()> {
        while self.written < self.outbound.len() {
            let written = self.stream.write(&self.outbound[self.written..]).await?;
            if written == 0 {
                return Err(Error::Closed);
            }
            self.written += written;
        }
        self.outbound.clear();
        self.written = 0;
        self.stream.flush().await?;
        Ok(())
    }

    /// Before an operation, finishes what a dropped one left: the rest of its request, then abandons its call, or
    /// reads its alter_context's answer.
    async fn settle(&mut self) -> Result<()> {
        self.flush_outbound().await?;
        if let Some(request) = self.open_request.take() {
            // A streaming call dropped before its end: its request ends with what was sent.
            let fragments = self.association.finish_request(request, &[])?;
            self.send(fragments).await?;
        }
        if let Some(call_id) = self.in_flight.take()
            && let Some(orphaned) = self.association.orphan(call_id)
        {
            self.send(vec![orphaned]).await?;
        }
        while let Some(alter) = self.pending_alter {
            let pdu = self.receive().await?;
            match self.association.receive(&pdu)? {
                Received::ContextsAltered(_) => self.pending_alter = None,
                Received::Fault { call_id, .. } if call_id == alter => self.pending_alter = None,
                Received::Shutdown => return Err(Error::Closed),
                _ => {}
            }
        }
        Ok(())
    }

    /// Reads PDUs until the answer to `call_id`.
    async fn answer(&mut self, call_id: u32) -> Result<Received> {
        loop {
            let pdu = self.receive().await?;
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
        self.settle().await?;
        let pdu = self.association.alter_context(interface, ndr64)?;
        self.pending_alter = Some(call_id_of(&pdu));
        self.send(vec![pdu]).await?;
        let reply = loop {
            let pdu = self.receive().await?;
            match self.association.receive(&pdu)? {
                // The answer to an abandoned call.
                Received::Fragment { .. } => {}
                reply => break reply,
            }
        };
        self.pending_alter = None;
        match reply {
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
        self.settle().await?;
        let context = self.context(interface)?;
        let call = self.association.request(context.context_id, opnum, object, stub)?;
        self.in_flight = Some(call.call_id);
        self.send(call.fragments).await?;
        let answer = self.answer(call.call_id).await;
        // A response that is too large goes on: the next operation abandons the call.
        if !matches!(
            answer,
            Ok(Received::Fault {
                status: NCA_S_OUT_ARGS_TOO_BIG,
                ..
            })
        ) {
            self.in_flight = None;
        }
        match answer? {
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

    /// Starts a call whose request and response stream, for `[in]` and `[out]` pipes: send the request's stub
    /// data in parts with [`AsyncStreamingCall::send`] (cut with
    /// [`NdrEncoder::take_written`](ironmsrpc_ndr::NdrEncoder::take_written)), end it with
    /// [`AsyncStreamingCall::finish`], then read the response fragment by fragment (with
    /// [`StreamDecoder`](ironmsrpc_ndr::StreamDecoder) for pipe chunks). Each send writes its fragments before
    /// it returns, and the response is read as it is asked for: the stream is the backpressure.
    ///
    /// A streaming call dropped before its end ends its request with what was sent (the server fails to unmarshal
    /// it) and is abandoned at the next operation.
    pub async fn start_call(
        &mut self,
        interface: &SyntaxId,
        opnum: u16,
        object: Option<Uuid>,
    ) -> Result<AsyncStreamingCall<'_, S>> {
        self.settle().await?;
        let context = self.context(interface)?;
        let request = self.association.start_request(context.context_id, opnum, object)?;
        let call_id = request.call_id();
        self.association.stream_response(call_id)?;
        self.in_flight = Some(call_id);
        self.open_request = Some(request);
        Ok(AsyncStreamingCall {
            client: self,
            call_id,
            opnum,
        })
    }

    /// Writes what a dropped call left, then closes the stream.
    pub async fn close(mut self) -> Result<()> {
        self.flush_outbound().await?;
        self.stream.close().await?;
        Ok(())
    }

    /// The stream, to reuse it after the association (bytes read past the last PDU are lost).
    pub fn into_inner(self) -> S {
        self.stream
    }
}

/// A call whose request is being sent in parts ([`AsyncRpcClient::start_call`]).
#[derive(Debug)]
pub struct AsyncStreamingCall<'a, S> {
    client: &'a mut AsyncRpcClient<S>,
    call_id: u32,
    opnum: u16,
}

impl<'a, S: AsyncRead + AsyncWrite + Unpin> AsyncStreamingCall<'a, S> {
    /// Sends more of the request's stub data: the fragments it completes are written before it returns (the
    /// last one waits for [`finish`](Self::finish)).
    pub async fn send(&mut self, stub: &[u8]) -> Result<()> {
        let request = self.client.open_request.as_mut().ok_or(Error::Closed)?;
        let fragments = self.client.association.request_part(request, stub)?;
        self.client.send(fragments).await
    }

    /// Ends the request with its last stub data; the response is read from what this returns.
    pub async fn finish(self, stub: &[u8]) -> Result<AsyncStreamingResponse<'a, S>> {
        let request = self.client.open_request.take().ok_or(Error::Closed)?;
        let fragments = self.client.association.finish_request(request, stub)?;
        self.client.send(fragments).await?;
        Ok(AsyncStreamingResponse {
            client: self.client,
            call_id: self.call_id,
            opnum: self.opnum,
            done: false,
        })
    }
}

/// The response of a streaming call, read fragment by fragment. Dropped before its end, the call is abandoned at
/// the next operation.
#[derive(Debug)]
pub struct AsyncStreamingResponse<'a, S> {
    client: &'a mut AsyncRpcClient<S>,
    call_id: u32,
    opnum: u16,
    done: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncStreamingResponse<'_, S> {
    /// The stub data of the next response fragment, `None` after the last one. A fault fails it with
    /// [`Error::Fault`].
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>> {
        if self.done {
            return Ok(None);
        }
        loop {
            let pdu = self.client.receive().await?;
            let received = self.client.association.receive(&pdu)?;
            match received {
                // The answer to an abandoned call.
                Received::Fragment { .. } => {}
                Received::ResponsePart {
                    call_id,
                    stub_data,
                    last,
                } if call_id == self.call_id => {
                    if last {
                        self.done = true;
                        self.client.in_flight = None;
                    }
                    return Ok(Some(stub_data));
                }
                Received::Fault { call_id, status } if call_id == self.call_id => {
                    self.done = true;
                    self.client.in_flight = None;
                    return Err(Error::Fault {
                        opnum: self.opnum,
                        status,
                    });
                }
                Received::Shutdown => return Err(Error::Closed),
                other => return Err(Error::protocol(format!("unexpected {other:?} in a streaming call"))),
            }
        }
    }

    /// The rest of the response, whole.
    pub async fn collect(mut self) -> Result<Vec<u8>> {
        let mut stub = Vec::new();
        while let Some(part) = self.next().await? {
            stub.extend_from_slice(&part);
        }
        Ok(stub)
    }
}
