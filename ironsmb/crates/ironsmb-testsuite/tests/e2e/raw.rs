//! A client whose frames the test makes itself, to send what a correct client never does. The tests of
//! ironsmb-proxy use it too (`#[path]`).

use std::sync::Arc;
use std::time::Duration;

use ironsmb_tokio::connector::codec::{SessionCrypto, open_frame};
use ironsmb_tokio::connector::{KdcClient, Negotiator, SessionSetup, SessionStep};
use ironsmb_tokio::pdu::{
    Command, Dialect, Header, Message, NtStatus, RequestBody, ResponseBody, chain_compound, transport_frame,
    transport_frame_len,
};
use ironsmb_tokio::{ClientConfig, ConnectionInfo, Credentials};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

const PATIENCE: Duration = Duration::from_secs(60);

/// What a client runs on: a stream in memory, or a socket.
pub(crate) trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}

impl<S: AsyncRead + AsyncWrite + Send + Unpin> Stream for S {}

pub(crate) struct RawClient {
    pub(crate) stream: Box<dyn Stream>,
    pub(crate) info: ConnectionInfo,
    crypto: Option<SessionCrypto>,
    pub(crate) session_id: u64,
    next_message_id: u64,
}

impl RawClient {
    /// A connection past NEGOTIATE.
    pub(crate) async fn connect(stream: impl Stream + 'static, config: ClientConfig) -> Self {
        Self::negotiate(stream, config, 0).await
    }

    /// A connection past NEGOTIATE, begun as Windows clients do: in SMB1, offering SMB2 ([MS-SMB2] 3.3.5.3.1).
    pub(crate) async fn connect_from_smb1(mut stream: impl Stream + 'static, config: ClientConfig) -> Self {
        let response = smb1_negotiate(&mut stream).await.expect("an SMB2 response");
        assert_eq!((response.header.message_id, response.header.credits), (0, 1));
        let ResponseBody::Negotiate(body) = response.body else {
            panic!("{response:?}");
        };
        assert_eq!(body.dialect, Dialect::WILDCARD);
        Self::negotiate(stream, config, 1).await
    }

    async fn negotiate(mut stream: impl Stream + 'static, config: ClientConfig, message_id: u64) -> Self {
        let mut negotiator = Negotiator::new(config, "localhost").expect("negotiator");
        let mut header = Header::new(Command::Negotiate);
        header.credits = 1;
        header.message_id = message_id;
        let body = RequestBody::Negotiate(negotiator.request().clone());
        let message = body.encode_request(&header).expect("encode");
        write(&mut stream, &message).await;
        negotiator.request_sent(&message);
        let response = read(&mut stream).await.expect("NEGOTIATE response");
        Self {
            stream: Box::new(stream),
            info: negotiator.response_received(&response).expect("negotiated"),
            crypto: None,
            session_id: 0,
            next_message_id: message_id + 1,
        }
    }

    /// Opens a session, whose keys the later messages use.
    pub(crate) async fn authenticate(&mut self, credentials: &Credentials) {
        let mut setup = SessionSetup::new(&self.info, credentials, Arc::new(KdcClient)).expect("setup");
        let mut request = setup.start().expect("first token");
        loop {
            self.session_id = setup.session_id();
            let header = self.header(Command::SessionSetup);
            let message = RequestBody::SessionSetup(request)
                .encode_request(&header)
                .expect("encode");
            write(&mut self.stream, &message).await;
            setup.request_sent(&message);
            let response = read(&mut self.stream).await.expect("SESSION_SETUP response");
            match setup.response_received(&response).expect("accepted") {
                SessionStep::Send(next) => request = next,
                SessionStep::Established(info) => {
                    self.session_id = info.session_id;
                    self.crypto = Some(SessionCrypto::from_session(&info));
                    return;
                }
                other => panic!("unexpected step {other:?}"),
            }
        }
    }

    /// The header of the next request: one credit charged, 64 asked for.
    pub(crate) fn header(&mut self, command: Command) -> Header {
        let mut header = Header::new(command);
        header.message_id = self.next_message_id;
        header.credit_charge = 1;
        header.credits = 64;
        header.session_id = self.session_id;
        self.next_message_id += 1;
        header
    }

    /// Sends a request in clear, unsigned.
    pub(crate) async fn send_clear(&mut self, header: Header, body: RequestBody) {
        let message = Message::request(header, body).encode().expect("encode");
        write(&mut self.stream, &message).await;
    }

    /// Starts authenticating new sessions, none to the end, until the server refuses one; returns how many it took.
    pub(crate) async fn start_sessions(&mut self, credentials: &Credentials, most: usize) -> usize {
        for started in 0..most {
            let mut setup = SessionSetup::new(&self.info, credentials, Arc::new(KdcClient)).expect("setup");
            let request = setup.start().expect("first token");
            let mut header = self.header(Command::SessionSetup);
            header.session_id = 0;
            self.send_clear(header, RequestBody::SessionSetup(request)).await;
            let response = self.receive().await.expect("a response").remove(0);
            if response.header.status != NtStatus::MORE_PROCESSING_REQUIRED {
                assert_eq!(response.header.status, NtStatus::INSUFFICIENT_RESOURCES);
                return started;
            }
        }
        most
    }

    /// Sends the requests as one encrypted chain, in the session of this client whatever their headers say.
    pub(crate) async fn send_encrypted(&mut self, requests: Vec<(Header, RequestBody)>) {
        let key = self
            .crypto
            .as_ref()
            .and_then(|c| c.encryption.as_ref())
            .expect("encryption key");
        let mut chain: Vec<Vec<u8>> = requests
            .into_iter()
            .map(|(header, body)| Message::request(header, body).encode().expect("encode"))
            .collect();
        chain_compound(&mut chain);
        let frame = key.encrypt(self.session_id, &chain.concat()).expect("encrypt");
        write(&mut self.stream, &frame).await;
    }

    /// The messages of the next frame, or `None` once the server closed the connection.
    pub(crate) async fn receive(&mut self) -> Option<Vec<Message<ResponseBody>>> {
        let frame = read(&mut self.stream).await?;
        let opened = open_frame(frame, |_| self.crypto.as_ref().and_then(|c| c.decryption.clone())).expect("open");
        let messages = opened.messages().expect("messages");
        Some(
            messages
                .into_iter()
                .map(|m| Message::decode_response(m).expect("response"))
                .collect(),
        )
    }
}

/// Sends the SMB1 NEGOTIATE of Windows clients; returns the response, or `None` once the server closed the connection.
pub(crate) async fn smb1_negotiate(stream: &mut impl Stream) -> Option<Message<ResponseBody>> {
    let mut frame = b"\xFFSMB\x72".to_vec();
    frame.resize(33, 0);
    frame.extend(b"\x22\0\x02NT LM 0.12\0\x02SMB 2.002\0\x02SMB 2.???\0");
    write(stream, &frame).await;
    let response = read(stream).await?;
    Some(Message::decode_response(&response).expect("response"))
}

async fn write(stream: &mut impl Stream, message: &[u8]) {
    let frame = transport_frame(message).expect("frame");
    stream.write_all(&frame).await.expect("write");
}

async fn read(stream: &mut impl Stream) -> Option<Vec<u8>> {
    let mut prefix = [0u8; 4];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut prefix))
        .await
        .expect("the server answers or closes")
        .ok()?;
    let mut frame = vec![0u8; transport_frame_len(prefix).expect("length")];
    stream.read_exact(&mut frame).await.ok()?;
    Some(frame)
}
