//! RTS PDUs of RPC over HTTP v2 ([MS-RPCH] 2.2.3, 2.2.4): connection-oriented PDUs of type 20 that set up
//! and run the virtual connection made of an IN and an OUT channel.

use std::net::IpAddr;

use ironmsrpc_core::{DecodeError, DecodeResult, Uuid};

/// `PTYPE` of RTS PDUs.
pub const PTYPE_RTS: u8 = 20;
/// The header: the common header (16 bytes), then `Flags` and `NumberOfCommands`.
pub const RTS_HEADER_SIZE: usize = 20;
/// The RPC over HTTP v2 version this implementation speaks.
pub const RTS_VERSION: u32 = 1;

/// `Flags` of the RTS header ([MS-RPCH] 2.2.3.6.1).
pub mod flags {
    pub const NONE: u16 = 0x0000;
    pub const PING: u16 = 0x0001;
    pub const OTHER_CMD: u16 = 0x0002;
    pub const RECYCLE_CHANNEL: u16 = 0x0004;
    pub const IN_CHANNEL: u16 = 0x0008;
    pub const OUT_CHANNEL: u16 = 0x0010;
    pub const EOF: u16 = 0x0020;
    pub const ECHO: u16 = 0x0040;
}

/// Forward destinations ([MS-RPCH] 2.2.3.3).
pub mod destination {
    pub const CLIENT: u32 = 0;
    pub const IN_PROXY: u32 = 1;
    pub const SERVER: u32 = 2;
    pub const OUT_PROXY: u32 = 3;
}

/// Flow control acknowledgment ([MS-RPCH] 2.2.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowControlAck {
    pub bytes_received: u32,
    pub available_window: u32,
    pub channel_cookie: Uuid,
}

/// RTS commands ([MS-RPCH] 2.2.3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtsCommand {
    ReceiveWindowSize(u32),
    FlowControlAck(FlowControlAck),
    /// In milliseconds.
    ConnectionTimeout(u32),
    Cookie(Uuid),
    /// In bytes.
    ChannelLifetime(u32),
    /// In milliseconds.
    ClientKeepalive(u32),
    Version(u32),
    Empty,
    Padding(u32),
    NegativeAnce,
    Ance,
    ClientAddress(IpAddr),
    AssociationGroupId(Uuid),
    Destination(u32),
    PingTrafficSentNotify(u32),
}

impl RtsCommand {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut put = |v: u32| out.extend_from_slice(&v.to_le_bytes());
        match self {
            Self::ReceiveWindowSize(v) => {
                put(0);
                put(*v);
            }
            Self::FlowControlAck(ack) => {
                put(1);
                put(ack.bytes_received);
                put(ack.available_window);
                out.extend_from_slice(&ack.channel_cookie.to_le_bytes());
            }
            Self::ConnectionTimeout(v) => {
                put(2);
                put(*v);
            }
            Self::Cookie(cookie) => {
                put(3);
                out.extend_from_slice(&cookie.to_le_bytes());
            }
            Self::ChannelLifetime(v) => {
                put(4);
                put(*v);
            }
            Self::ClientKeepalive(v) => {
                put(5);
                put(*v);
            }
            Self::Version(v) => {
                put(6);
                put(*v);
            }
            Self::Empty => put(7),
            Self::Padding(len) => {
                put(8);
                put(*len);
                out.resize(out.len() + *len as usize, 0);
            }
            Self::NegativeAnce => put(9),
            Self::Ance => put(10),
            Self::ClientAddress(address) => {
                put(11);
                match address {
                    IpAddr::V4(v4) => {
                        put(0);
                        out.extend_from_slice(&v4.octets());
                    }
                    IpAddr::V6(v6) => {
                        put(1);
                        out.extend_from_slice(&v6.octets());
                    }
                }
                out.extend_from_slice(&[0; 12]);
            }
            Self::AssociationGroupId(id) => {
                put(12);
                out.extend_from_slice(&id.to_le_bytes());
            }
            Self::Destination(v) => {
                put(13);
                put(*v);
            }
            Self::PingTrafficSentNotify(v) => {
                put(14);
                put(*v);
            }
        }
    }
}

/// An RTS PDU: the header's `Flags` and the commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtsPdu {
    pub flags: u16,
    pub commands: Vec<RtsCommand>,
}

const CTX: &str = "RTS PDU";

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> DecodeResult<&[u8]> {
        let end = self.pos.checked_add(n).filter(|&end| end <= self.bytes.len());
        let end =
            end.ok_or_else(|| DecodeError::not_enough_bytes(CTX, self.bytes.len(), self.pos.saturating_add(n)))?;
        let slice = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn u32(&mut self) -> DecodeResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn uuid(&mut self) -> DecodeResult<Uuid> {
        let mut b = [0; 16];
        b.copy_from_slice(self.take(16)?);
        Ok(Uuid::from_le_bytes(b))
    }
}

impl RtsPdu {
    pub fn new(flags: u16, commands: Vec<RtsCommand>) -> Self {
        Self { flags, commands }
    }

    /// Whether a PDU (at least its common header) is an RTS PDU.
    pub fn is_rts(pdu: &[u8]) -> bool {
        pdu.get(2) == Some(&PTYPE_RTS)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![5, 0, PTYPE_RTS, 0x03, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(&self.flags.to_le_bytes());
        let count = u16::try_from(self.commands.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&count.to_le_bytes());
        for command in &self.commands {
            command.encode(&mut out);
        }
        let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[8..10].copy_from_slice(&len.to_le_bytes());
        out
    }

    pub fn decode(pdu: &[u8]) -> DecodeResult<Self> {
        if pdu.len() < RTS_HEADER_SIZE {
            return Err(DecodeError::not_enough_bytes(CTX, pdu.len(), RTS_HEADER_SIZE));
        }
        if pdu[2] != PTYPE_RTS {
            return Err(DecodeError::invalid_field(
                CTX,
                "PTYPE",
                format!("{} is not RTS", pdu[2]),
            ));
        }
        let frag_len = usize::from(u16::from_le_bytes([pdu[8], pdu[9]]));
        if frag_len < RTS_HEADER_SIZE || frag_len > pdu.len() {
            return Err(DecodeError::invalid_field(CTX, "frag_length", format!("{frag_len}")));
        }
        let flags = u16::from_le_bytes([pdu[16], pdu[17]]);
        let count = u16::from_le_bytes([pdu[18], pdu[19]]);
        let mut r = Reader {
            bytes: &pdu[..frag_len],
            pos: RTS_HEADER_SIZE,
        };
        let mut commands = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let command = match r.u32()? {
                0 => RtsCommand::ReceiveWindowSize(r.u32()?),
                1 => RtsCommand::FlowControlAck(FlowControlAck {
                    bytes_received: r.u32()?,
                    available_window: r.u32()?,
                    channel_cookie: r.uuid()?,
                }),
                2 => RtsCommand::ConnectionTimeout(r.u32()?),
                3 => RtsCommand::Cookie(r.uuid()?),
                4 => RtsCommand::ChannelLifetime(r.u32()?),
                5 => RtsCommand::ClientKeepalive(r.u32()?),
                6 => RtsCommand::Version(r.u32()?),
                7 => RtsCommand::Empty,
                8 => {
                    let len = r.u32()?;
                    r.take(len as usize)?;
                    RtsCommand::Padding(len)
                }
                9 => RtsCommand::NegativeAnce,
                10 => RtsCommand::Ance,
                11 => {
                    let address = match r.u32()? {
                        0 => {
                            let b = r.take(4)?;
                            IpAddr::from([b[0], b[1], b[2], b[3]])
                        }
                        1 => {
                            let mut b = [0; 16];
                            b.copy_from_slice(r.take(16)?);
                            IpAddr::from(b)
                        }
                        other => {
                            return Err(DecodeError::invalid_field(CTX, "AddressType", format!("{other}")));
                        }
                    };
                    r.take(12)?;
                    RtsCommand::ClientAddress(address)
                }
                12 => RtsCommand::AssociationGroupId(r.uuid()?),
                13 => RtsCommand::Destination(r.u32()?),
                14 => RtsCommand::PingTrafficSentNotify(r.u32()?),
                other => return Err(DecodeError::invalid_field(CTX, "CommandType", format!("{other}"))),
            };
            commands.push(command);
        }
        Ok(Self { flags, commands })
    }

    /// The first command matching `f`.
    pub fn find<T>(&self, f: impl FnMut(&RtsCommand) -> Option<T>) -> Option<T> {
        self.commands.iter().find_map(f)
    }

    /// CONN/A1: client to outbound proxy, on the OUT channel.
    pub fn conn_a1(connection: Uuid, out_channel: Uuid, receive_window: u32) -> Self {
        Self::new(
            flags::NONE,
            vec![
                RtsCommand::Version(RTS_VERSION),
                RtsCommand::Cookie(connection),
                RtsCommand::Cookie(out_channel),
                RtsCommand::ReceiveWindowSize(receive_window),
            ],
        )
    }

    /// CONN/A2: outbound proxy to server, on the OUT channel.
    pub fn conn_a2(connection: Uuid, out_channel: Uuid, channel_lifetime: u32, receive_window: u32) -> Self {
        Self::new(
            flags::OUT_CHANNEL,
            vec![
                RtsCommand::Version(RTS_VERSION),
                RtsCommand::Cookie(connection),
                RtsCommand::Cookie(out_channel),
                RtsCommand::ChannelLifetime(channel_lifetime),
                RtsCommand::ReceiveWindowSize(receive_window),
            ],
        )
    }

    /// CONN/B1: client to inbound proxy, on the IN channel.
    pub fn conn_b1(
        connection: Uuid,
        in_channel: Uuid,
        channel_lifetime: u32,
        keepalive: u32,
        association_group: Uuid,
    ) -> Self {
        Self::new(
            flags::NONE,
            vec![
                RtsCommand::Version(RTS_VERSION),
                RtsCommand::Cookie(connection),
                RtsCommand::Cookie(in_channel),
                RtsCommand::ChannelLifetime(channel_lifetime),
                RtsCommand::ClientKeepalive(keepalive),
                RtsCommand::AssociationGroupId(association_group),
            ],
        )
    }

    /// CONN/B2: inbound proxy to server, on the IN channel.
    pub fn conn_b2(
        connection: Uuid,
        in_channel: Uuid,
        receive_window: u32,
        connection_timeout: u32,
        association_group: Uuid,
        client: IpAddr,
    ) -> Self {
        Self::new(
            flags::IN_CHANNEL,
            vec![
                RtsCommand::Version(RTS_VERSION),
                RtsCommand::Cookie(connection),
                RtsCommand::Cookie(in_channel),
                RtsCommand::ReceiveWindowSize(receive_window),
                RtsCommand::ConnectionTimeout(connection_timeout),
                RtsCommand::AssociationGroupId(association_group),
                RtsCommand::ClientAddress(client),
            ],
        )
    }

    /// IN_R1/A1 (identical to IN_R2/A1): client to inbound proxy, on the successor IN channel.
    pub fn in_r1_a1(connection: Uuid, predecessor: Uuid, successor: Uuid) -> Self {
        Self::new(
            flags::RECYCLE_CHANNEL,
            vec![
                RtsCommand::Version(RTS_VERSION),
                RtsCommand::Cookie(connection),
                RtsCommand::Cookie(predecessor),
                RtsCommand::Cookie(successor),
            ],
        )
    }

    /// IN_R1/A4: outbound proxy to client, on the OUT channel, when a new inbound proxy took the IN channel.
    pub fn in_r1_a4(version: u32, receive_window: u32, connection_timeout: u32) -> Self {
        Self::new(
            flags::NONE,
            vec![
                RtsCommand::Destination(destination::CLIENT),
                RtsCommand::Version(version),
                RtsCommand::ReceiveWindowSize(receive_window),
                RtsCommand::ConnectionTimeout(connection_timeout),
            ],
        )
    }

    /// IN_R2/A4: outbound proxy to client, on the OUT channel, when the same inbound proxy took the IN channel.
    pub fn in_r2_a4() -> Self {
        Self::new(flags::NONE, vec![RtsCommand::Destination(destination::CLIENT)])
    }

    /// IN_R1/A5 (identical to IN_R2/A5): client to inbound proxy, on the predecessor IN channel, its last PDU.
    pub fn in_r1_a5(successor: Uuid) -> Self {
        Self::new(flags::NONE, vec![RtsCommand::Cookie(successor)])
    }

    /// OUT_R1/A2 (identical to OUT_R2/A2): outbound proxy to client, on the OUT channel, to recycle it.
    pub fn out_r1_a2() -> Self {
        Self::new(
            flags::RECYCLE_CHANNEL,
            vec![RtsCommand::Destination(destination::CLIENT)],
        )
    }

    /// OUT_R1/A3 (identical to OUT_R2/A3): client to outbound proxy, on the successor OUT channel.
    pub fn out_r1_a3(connection: Uuid, predecessor: Uuid, successor: Uuid, receive_window: u32) -> Self {
        Self::new(
            flags::RECYCLE_CHANNEL,
            vec![
                RtsCommand::Version(RTS_VERSION),
                RtsCommand::Cookie(connection),
                RtsCommand::Cookie(predecessor),
                RtsCommand::Cookie(successor),
                RtsCommand::ReceiveWindowSize(receive_window),
            ],
        )
    }

    /// OUT_R1/A6: predecessor outbound proxy to client, when a new outbound proxy took the OUT channel.
    pub fn out_r1_a6(version: u32, connection_timeout: u32) -> Self {
        Self::new(
            flags::OUT_CHANNEL,
            vec![
                RtsCommand::Destination(destination::CLIENT),
                RtsCommand::Version(version),
                RtsCommand::ConnectionTimeout(connection_timeout),
            ],
        )
    }

    /// OUT_R1/A7: client to server, on the IN channel.
    pub fn out_r1_a7(successor: Uuid) -> Self {
        Self::new(
            flags::OUT_CHANNEL,
            vec![
                RtsCommand::Destination(destination::SERVER),
                RtsCommand::Cookie(successor),
            ],
        )
    }

    /// OUT_R1/A10: predecessor outbound proxy to client; OUT_R1/A11: client to successor outbound proxy. The
    /// successor OUT channel is established.
    pub fn out_r1_a10() -> Self {
        Self::new(flags::NONE, vec![RtsCommand::Ance])
    }

    /// OUT_R2/A6: outbound proxy to client, on the predecessor OUT channel, when the same proxy took the OUT
    /// channel.
    pub fn out_r2_a6() -> Self {
        Self::new(
            flags::NONE,
            vec![RtsCommand::Destination(destination::CLIENT), RtsCommand::Ance],
        )
    }

    /// OUT_R2/A7: client to server, on the IN channel.
    pub fn out_r2_a7(successor: Uuid) -> Self {
        Self::new(
            flags::OUT_CHANNEL,
            vec![
                RtsCommand::Destination(destination::SERVER),
                RtsCommand::Cookie(successor),
                RtsCommand::Version(RTS_VERSION),
            ],
        )
    }

    /// OUT_R2/B3: outbound proxy to client, the last PDU of the predecessor OUT channel.
    pub fn out_r2_b3() -> Self {
        Self::new(flags::EOF, vec![RtsCommand::Ance])
    }

    /// OUT_R2/C1: client to outbound proxy, on the successor OUT channel, filling its request body (as long as
    /// OUT_R1/A11).
    pub fn out_r2_c1() -> Self {
        Self::new(flags::PING, vec![RtsCommand::Empty])
    }

    /// FlowControlAck: to the sender of the acknowledged traffic.
    pub fn flow_control_ack(ack: FlowControlAck) -> Self {
        Self::new(flags::OTHER_CMD, vec![RtsCommand::FlowControlAck(ack)])
    }

    /// FlowControlAckWithDestination: the client acknowledges OUT channel traffic through the IN channel.
    pub fn flow_control_ack_to(destination: u32, ack: FlowControlAck) -> Self {
        Self::new(
            flags::OTHER_CMD,
            vec![RtsCommand::Destination(destination), RtsCommand::FlowControlAck(ack)],
        )
    }
}
