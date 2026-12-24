//! Channel requests ([RFC 4254] sections 6 and 7) and the encoded terminal modes (section 8).
//!
//! [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-6

use ironssh_core::{Decode, DecodeError, DecodeResult, Encode, EncodeResult, ReadCursor, Size, WriteBuf};

use crate::msg;
use crate::wire::expect_number;

pub const REQUEST_PTY: &str = "pty-req";
pub const REQUEST_X11: &str = "x11-req";
pub const REQUEST_ENV: &str = "env";
pub const REQUEST_SHELL: &str = "shell";
pub const REQUEST_EXEC: &str = "exec";
pub const REQUEST_SUBSYSTEM: &str = "subsystem";
pub const REQUEST_WINDOW_CHANGE: &str = "window-change";
pub const REQUEST_XON_XOFF: &str = "xon-xoff";
pub const REQUEST_SIGNAL: &str = "signal";
pub const REQUEST_EXIT_STATUS: &str = "exit-status";
pub const REQUEST_EXIT_SIGNAL: &str = "exit-signal";

/// Terminal mode opcodes ([RFC 4254] section 8); a few common ones.
///
/// [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-8
pub mod tty {
    /// Ends the list.
    pub const TTY_OP_END: u8 = 0;
    pub const VINTR: u8 = 1;
    pub const VERASE: u8 = 3;
    pub const VEOF: u8 = 5;
    pub const ISIG: u8 = 50;
    pub const ICANON: u8 = 51;
    pub const ECHO: u8 = 53;
    pub const ONLCR: u8 = 72;
    pub const CS8: u8 = 91;
    pub const TTY_OP_ISPEED: u8 = 128;
    pub const TTY_OP_OSPEED: u8 = 129;
    /// Opcodes from this value on are undefined and stop the parsing.
    pub const FIRST_UNDEFINED: u8 = 160;
}

/// The encoded terminal modes of a `pty-req` request: opcodes with their `uint32` argument.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TerminalModes {
    pub modes: Vec<(u8, u32)>,
}

impl TerminalModes {
    /// Parses encoded terminal modes, stopping at `TTY_OP_END`, at the end of the data, or at an undefined
    /// opcode, as the specification requires.
    pub fn parse(bytes: &[u8]) -> DecodeResult<Self> {
        let mut src = ReadCursor::new(bytes);
        let mut modes = Vec::new();
        while !src.is_empty() {
            let opcode = src.read_u8()?;
            if opcode == tty::TTY_OP_END || opcode >= tty::FIRST_UNDEFINED {
                break;
            }
            modes.push((opcode, src.read_u32()?));
        }
        Ok(Self { modes })
    }

    /// The encoded modes, ending with `TTY_OP_END`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut dst = WriteBuf::with_capacity(self.modes.len() * 5 + 1);
        for &(opcode, value) in &self.modes {
            dst.write_u8(opcode);
            dst.write_u32(value);
        }
        dst.write_u8(tty::TTY_OP_END);
        dst.into_inner()
    }
}

/// Fields of a `pty-req` request.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PtyRequest {
    /// `TERM` environment variable value, such as `xterm-256color`.
    pub term: String,
    pub width_chars: u32,
    pub height_rows: u32,
    pub width_pixels: u32,
    pub height_pixels: u32,
    pub modes: TerminalModes,
}

/// The request of `SSH_MSG_CHANNEL_REQUEST` and its request specific fields. `Debug` does not print the X11
/// cookie, the values of variables, nor the data of unknown requests.
#[derive(Clone, PartialEq, Eq)]
pub enum ChannelRequestKind {
    Pty(PtyRequest),
    X11 {
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
    },
    Env {
        name: String,
        value: String,
    },
    Shell,
    Exec {
        command: String,
    },
    /// `subsystem`, such as `sftp`.
    Subsystem {
        name: String,
    },
    WindowChange {
        width_chars: u32,
        height_rows: u32,
        width_pixels: u32,
        height_pixels: u32,
    },
    XonXoff {
        client_can_do: bool,
    },
    /// `signal`; the name has no `SIG` prefix (such as `INT` or `TERM`).
    Signal {
        signal_name: String,
    },
    ExitStatus {
        exit_status: u32,
    },
    ExitSignal {
        signal_name: String,
        core_dumped: bool,
        error_message: String,
        language_tag: String,
    },
    /// Any other request, such as `auth-agent-req@openssh.com`, with its fields undecoded.
    Other {
        name: String,
        data: Vec<u8>,
    },
}

impl core::fmt::Debug for ChannelRequestKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        ironssh_core::debug_variants!(
            self, f,
            {
                Self::X11 { single_connection, auth_protocol, auth_cookie: _, screen_number } => f
                    .debug_struct("X11")
                    .field("single_connection", single_connection)
                    .field("auth_protocol", auth_protocol)
                    .field("screen_number", screen_number)
                    .finish_non_exhaustive(),
                Self::Env { name, value } => f
                    .debug_struct("Env")
                    .field("name", name)
                    .field("value", &Size(value.as_bytes()))
                    .finish(),
                Self::Other { name, data } => f
                    .debug_struct("Other")
                    .field("name", name)
                    .field("data", &Size(data))
                    .finish(),
            }
            unit: [Shell]
            tuple: [Pty]
            fields: [
                Exec { command },
                Subsystem { name },
                WindowChange { width_chars, height_rows, width_pixels, height_pixels },
                XonXoff { client_can_do },
                Signal { signal_name },
                ExitStatus { exit_status },
                ExitSignal { signal_name, core_dumped, error_message, language_tag },
            ]
        )
    }
}

impl ChannelRequestKind {
    pub fn name(&self) -> &str {
        match self {
            Self::Pty(_) => REQUEST_PTY,
            Self::X11 { .. } => REQUEST_X11,
            Self::Env { .. } => REQUEST_ENV,
            Self::Shell => REQUEST_SHELL,
            Self::Exec { .. } => REQUEST_EXEC,
            Self::Subsystem { .. } => REQUEST_SUBSYSTEM,
            Self::WindowChange { .. } => REQUEST_WINDOW_CHANGE,
            Self::XonXoff { .. } => REQUEST_XON_XOFF,
            Self::Signal { .. } => REQUEST_SIGNAL,
            Self::ExitStatus { .. } => REQUEST_EXIT_STATUS,
            Self::ExitSignal { .. } => REQUEST_EXIT_SIGNAL,
            Self::Other { name, .. } => name,
        }
    }
}

/// `SSH_MSG_CHANNEL_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRequest {
    pub recipient_channel: u32,
    pub want_reply: bool,
    pub request: ChannelRequestKind,
}

impl ChannelRequest {
    pub const NUMBER: u8 = msg::CHANNEL_REQUEST;
    const NAME: &'static str = "ChannelRequest";
}

fn write_dimensions(dst: &mut WriteBuf, dimensions: [u32; 4]) {
    for value in dimensions {
        dst.write_u32(value);
    }
}

impl Encode for ChannelRequest {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        use ChannelRequestKind as K;

        dst.write_u8(Self::NUMBER);
        dst.write_u32(self.recipient_channel);
        dst.write_utf8(self.request.name())?;
        dst.write_bool(self.want_reply);
        match &self.request {
            K::Pty(pty) => {
                dst.write_utf8(&pty.term)?;
                write_dimensions(
                    dst,
                    [pty.width_chars, pty.height_rows, pty.width_pixels, pty.height_pixels],
                );
                dst.write_string(&pty.modes.to_bytes())?;
            }
            K::X11 {
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            } => {
                dst.write_bool(*single_connection);
                dst.write_utf8(auth_protocol)?;
                dst.write_utf8(auth_cookie)?;
                dst.write_u32(*screen_number);
            }
            K::Env { name, value } => {
                dst.write_utf8(name)?;
                dst.write_utf8(value)?;
            }
            K::Shell => {}
            K::Exec { command } => dst.write_utf8(command)?,
            K::Subsystem { name } => dst.write_utf8(name)?,
            K::WindowChange {
                width_chars,
                height_rows,
                width_pixels,
                height_pixels,
            } => write_dimensions(dst, [*width_chars, *height_rows, *width_pixels, *height_pixels]),
            K::XonXoff { client_can_do } => dst.write_bool(*client_can_do),
            K::Signal { signal_name } => dst.write_utf8(signal_name)?,
            K::ExitStatus { exit_status } => dst.write_u32(*exit_status),
            K::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                language_tag,
            } => {
                dst.write_utf8(signal_name)?;
                dst.write_bool(*core_dumped);
                dst.write_utf8(error_message)?;
                dst.write_utf8(language_tag)?;
            }
            K::Other { data, .. } => dst.write_slice(data),
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for ChannelRequest {
    /// A request of a known type whose own fields do not decode (such as an `exec` command that is not
    /// UTF-8: RFC 4254 only says `string`) becomes a [`ChannelRequestKind::Other`] with that name, which
    /// [`ChannelRequestKind::is_malformed`] tells: it concerns one request, to refuse, not the connection.
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let recipient_channel = src.read_u32()?;
        let name = src.read_utf8()?;
        let want_reply = src.read_bool()?;
        let data = src.read_remaining();
        let request = match ChannelRequestKind::decode_known(name, data) {
            Ok(Some(request)) => request,
            Ok(None) | Err(_) => ChannelRequestKind::Other {
                name: name.to_owned(),
                data: data.to_vec(),
            },
        };
        Ok(Self {
            recipient_channel,
            want_reply,
            request,
        })
    }
}

impl ChannelRequestKind {
    /// Whether this is a request of a known type whose fields did not decode. It must be refused, and never
    /// passed on: a check on the known types would not see it.
    pub fn is_malformed(&self) -> bool {
        matches!(self, Self::Other { name, data } if !matches!(Self::decode_known(name, data), Ok(None)))
    }

    /// The fields of a request of a known type; `None` for an unknown one.
    fn decode_known(name: &str, data: &[u8]) -> DecodeResult<Option<Self>> {
        use ChannelRequestKind as K;

        let src = &mut ReadCursor::new(data);
        let request = match name {
            REQUEST_PTY => K::Pty(PtyRequest {
                term: src.read_utf8()?.to_owned(),
                width_chars: src.read_u32()?,
                height_rows: src.read_u32()?,
                width_pixels: src.read_u32()?,
                height_pixels: src.read_u32()?,
                modes: TerminalModes::parse(src.read_string()?)?,
            }),
            REQUEST_X11 => K::X11 {
                single_connection: src.read_bool()?,
                auth_protocol: src.read_utf8()?.to_owned(),
                auth_cookie: src.read_utf8()?.to_owned(),
                screen_number: src.read_u32()?,
            },
            REQUEST_ENV => K::Env {
                name: src.read_utf8()?.to_owned(),
                value: src.read_utf8()?.to_owned(),
            },
            REQUEST_SHELL => K::Shell,
            REQUEST_EXEC => K::Exec {
                command: src.read_utf8()?.to_owned(),
            },
            REQUEST_SUBSYSTEM => K::Subsystem {
                name: src.read_utf8()?.to_owned(),
            },
            REQUEST_WINDOW_CHANGE => K::WindowChange {
                width_chars: src.read_u32()?,
                height_rows: src.read_u32()?,
                width_pixels: src.read_u32()?,
                height_pixels: src.read_u32()?,
            },
            REQUEST_XON_XOFF => K::XonXoff {
                client_can_do: src.read_bool()?,
            },
            REQUEST_SIGNAL => K::Signal {
                signal_name: src.read_utf8()?.to_owned(),
            },
            REQUEST_EXIT_STATUS => K::ExitStatus {
                exit_status: src.read_u32()?,
            },
            REQUEST_EXIT_SIGNAL => K::ExitSignal {
                signal_name: src.read_utf8()?.to_owned(),
                core_dumped: src.read_bool()?,
                // For people to read: better mangled than lost with the rest of the request.
                error_message: String::from_utf8_lossy(src.read_string()?).into_owned(),
                language_tag: src.read_utf8()?.to_owned(),
            },
            _ => return Ok(None),
        };
        if !src.is_empty() {
            return Err(DecodeError::invalid_field(
                ChannelRequest::NAME,
                "request",
                "trailing bytes",
            ));
        }
        Ok(Some(request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::{hex, roundtrip};

    fn request(want_reply: bool, request: ChannelRequestKind) -> ChannelRequest {
        ChannelRequest {
            recipient_channel: 0,
            want_reply,
            request,
        }
    }

    /// Round 3 bug: a command that is not UTF-8 (Latin-1 here) failed the whole message, and with it the
    /// connection. It is now a malformed request, to refuse.
    #[test]
    fn a_malformed_known_request_is_kept_apart() {
        let mut bytes = vec![98, 0, 0, 0, 5, 0, 0, 0, 4];
        bytes.extend(b"exec\x01\0\0\0\x04caf\xe9");
        let decoded = ChannelRequest::decode(&mut ReadCursor::new(&bytes)).expect("decodes");
        assert_eq!((decoded.recipient_channel, decoded.want_reply), (5, true));
        assert!(decoded.request.is_malformed(), "{:?}", decoded.request);
        let unknown = ChannelRequestKind::Other {
            name: "keepalive@openssh.com".to_owned(),
            data: vec![0xe9],
        };
        assert!(!unknown.is_malformed());
        assert!(!ChannelRequestKind::Shell.is_malformed());
    }

    #[test]
    fn exec() {
        roundtrip(
            &request(
                true,
                ChannelRequestKind::Exec {
                    command: "uname -a".to_owned(),
                },
            ),
            Some(&hex("62 00000000 00000004 65786563 01 00000008 756e616d65202d61")),
        );
    }

    #[test]
    fn pty() {
        let pty = request(
            true,
            ChannelRequestKind::Pty(PtyRequest {
                term: "xterm".to_owned(),
                width_chars: 80,
                height_rows: 24,
                width_pixels: 0,
                height_pixels: 0,
                modes: TerminalModes {
                    modes: vec![(tty::ECHO, 1), (tty::TTY_OP_ISPEED, 38400)],
                },
            }),
        );
        roundtrip(
            &pty,
            Some(&hex("62 00000000 00000007 7074792d726571 01 00000005 787465726d
                 00000050 00000018 00000000 00000000
                 0000000b 35 00000001 80 00009600 00")),
        );
    }

    #[test]
    fn terminal_modes_parsing() {
        assert_eq!(TerminalModes::parse(&[]).unwrap(), TerminalModes::default());
        // An undefined opcode stops the parsing, ignoring what follows.
        let modes = TerminalModes::parse(&hex("35 00000001 a0 ffff")).unwrap();
        assert_eq!(modes.modes, [(tty::ECHO, 1)]);
        assert!(TerminalModes::parse(&hex("35 0000")).is_err());
    }

    #[test]
    fn all_kinds() {
        let kinds = [
            ChannelRequestKind::X11 {
                single_connection: false,
                auth_protocol: "MIT-MAGIC-COOKIE-1".to_owned(),
                auth_cookie: "00ff".to_owned(),
                screen_number: 0,
            },
            ChannelRequestKind::Env {
                name: "LANG".to_owned(),
                value: "C.UTF-8".to_owned(),
            },
            ChannelRequestKind::Shell,
            ChannelRequestKind::Subsystem {
                name: "sftp".to_owned(),
            },
            ChannelRequestKind::WindowChange {
                width_chars: 120,
                height_rows: 40,
                width_pixels: 0,
                height_pixels: 0,
            },
            ChannelRequestKind::XonXoff { client_can_do: true },
            ChannelRequestKind::Signal {
                signal_name: "INT".to_owned(),
            },
            ChannelRequestKind::ExitSignal {
                signal_name: "KILL".to_owned(),
                core_dumped: false,
                error_message: String::new(),
                language_tag: String::new(),
            },
            ChannelRequestKind::Other {
                name: "auth-agent-req@openssh.com".to_owned(),
                data: vec![],
            },
        ];
        for kind in kinds {
            roundtrip(&request(false, kind), None);
        }
        roundtrip(
            &request(false, ChannelRequestKind::ExitStatus { exit_status: 2 }),
            Some(&hex("62 00000000 0000000b 657869742d737461747573 00 00000002")),
        );
    }
}
