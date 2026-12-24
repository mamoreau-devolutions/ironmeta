//! A logged-in connection that carries whole TDS messages, for proxies that relay a client's requests.

use ironsql_connector::{Config, ConnectionResult};
use ironsql_pdu::packet::{PacketHeader, PacketStatus, PacketType};

use crate::Result;
use crate::client::{establish, handshake_over};
use crate::clock::ConnectClock;
use crate::transport::{BoxedStream, PacketIo, Stream};

/// A connection to SQL Server, logged in with the configuration's credentials, that sends and receives raw TDS
/// messages: what a proxy that injects credentials needs on its server side. It keeps no session state: the
/// messages it carries are the client's.
///
/// MARS is never negotiated, so messages are plain TDS.
#[derive(Debug)]
pub struct RawConnection {
    io: PacketIo,
    info: ConnectionResult,
    /// The message being read: its payload so far and the type and status of its first packet.
    payload: Vec<u8>,
    first: Option<(PacketType, PacketStatus)>,
}

impl RawConnection {
    /// Connects and logs in (following routing).
    pub async fn connect(config: Config) -> Result<Self> {
        Self::connect_recovering(config, None).await
    }

    /// Logs in over a stream the caller opened (see [`Client::connect_over`](crate::Client::connect_over)).
    pub async fn connect_over<S: Stream>(stream: S, config: Config) -> Result<Self> {
        Self::connect_over_recovering(stream, config, None).await
    }

    /// As [`RawConnection::connect`], with the session recovery data of the login ([MS-TDS] 2.2.6.4: the
    /// `SESSIONRECOVERY` feature's data, empty for a new session): a proxy passes on its client's, so that the
    /// server restores the client's session. The server's state of the session then flows through the responses
    /// (`SESSIONSTATE` tokens) and the `SESSIONRECOVERY` acknowledgement
    /// ([`ConnectionResult::feature`](ironsql_connector::ConnectionResult::feature)).
    pub async fn connect_recovering(config: Config, recovery: Option<&[u8]>) -> Result<Self> {
        Self::connect_with_entra(config, recovery, None).await
    }

    /// As [`RawConnection::connect_recovering`], acquiring the token for `Credentials::Entra` through `entra`
    /// (a proxy's upstream login with Microsoft Entra ID).
    pub async fn connect_with_entra(
        mut config: Config,
        recovery: Option<&[u8]>,
        entra: Option<&crate::EntraAuthenticator>,
    ) -> Result<Self> {
        config.mars = false;
        let timeout = config.connect_timeout;
        let mut token_provider = crate::entra::token_callback(&config, entra);
        let (io, info, _) = ConnectClock::run(timeout, |clock| async move {
            establish(config, &mut token_provider, recovery, &clock).await
        })
        .await?;
        Ok(Self::new(io, info))
    }

    /// As [`RawConnection::connect_over`], with session recovery data (see [`RawConnection::connect_recovering`]).
    pub async fn connect_over_recovering<S: Stream>(
        stream: S,
        config: Config,
        recovery: Option<&[u8]>,
    ) -> Result<Self> {
        Self::connect_over_with_entra(stream, config, recovery, None).await
    }

    /// As [`RawConnection::connect_over_recovering`], acquiring the token for `Credentials::Entra` through `entra`.
    pub async fn connect_over_with_entra<S: Stream>(
        stream: S,
        mut config: Config,
        recovery: Option<&[u8]>,
        entra: Option<&crate::EntraAuthenticator>,
    ) -> Result<Self> {
        config.mars = false;
        let mut token_provider = crate::entra::token_callback(&config, entra);
        let stream = BoxedStream::new(stream);
        let (io, info) = ConnectClock::run(config.connect_timeout, |clock| async move {
            handshake_over(stream, &config, &mut token_provider, recovery, &clock).await
        })
        .await?;
        Ok(Self::new(io, info))
    }

    fn new(io: PacketIo, info: ConnectionResult) -> Self {
        Self {
            io,
            info,
            payload: Vec::new(),
            first: None,
        }
    }

    /// Login information: server version, database, collation, packet size.
    pub fn connection_info(&self) -> &ConnectionResult {
        &self.info
    }

    /// The packet size messages are split into, which fits in a TLS record on an encrypted connection.
    pub fn packet_size(&self) -> usize {
        self.io.packet_size
    }

    /// `true` while the transport is encrypted.
    pub fn is_encrypted(&self) -> bool {
        self.io.transport.is_tls()
    }

    /// Sends a whole message; `status` goes on its first packet (such as `RESETCONNECTION`).
    pub async fn send(&mut self, ty: PacketType, status: PacketStatus, payload: &[u8]) -> Result<()> {
        self.io.send(ty, payload, status).await
    }

    /// Reads one packet: its header and payload.
    ///
    /// Cancel safe. Do not mix with [`RawConnection::read_message`] inside a message.
    pub async fn read_packet(&mut self) -> Result<(PacketHeader, Vec<u8>)> {
        let header = self.io.read_packet(&mut self.payload).await?;
        Ok((header, core::mem::take(&mut self.payload)))
    }

    /// Reads one whole message: its type, the status of its first packet and its payload.
    ///
    /// Cancel safe: the packets read so far are kept for the next call.
    pub async fn read_message(&mut self) -> Result<(PacketType, PacketStatus, Vec<u8>)> {
        loop {
            let header = self.io.read_packet(&mut self.payload).await?;
            let (ty, status) = *self.first.get_or_insert((header.ty, header.status));
            if header.is_end_of_message() {
                self.first = None;
                let status = status - PacketStatus::END_OF_MESSAGE;
                return Ok((ty, status, core::mem::take(&mut self.payload)));
            }
        }
    }

    /// Closes the connection.
    pub async fn shutdown(&mut self) -> Result<()> {
        use tokio::io::AsyncWriteExt as _;
        self.io.transport.shutdown().await?;
        Ok(())
    }

    /// Closes the connection after requests whose responses nobody waits for: tells the server that nothing more comes, then
    /// reads and drops what it still sends, until it closes too, for five seconds at most. A connection that is dropped before
    /// it read everything is reset, and the server may not get those requests.
    pub async fn close(mut self) {
        let _ = tokio::time::timeout(core::time::Duration::from_secs(5), async {
            let _ = self.shutdown().await;
            while self.read_packet().await.is_ok() {}
        })
        .await;
    }
}
