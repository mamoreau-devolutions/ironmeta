//! Extension negotiation ([RFC 8308]).
//!
//! [RFC 8308]: https://www.rfc-editor.org/rfc/rfc8308

use ironssh_core::{Decode, DecodeResult, Encode, EncodeError, EncodeResult, NameList, ReadCursor, WriteBuf};

use crate::msg;
use crate::wire::expect_number;

/// `server-sig-algs`: the public key algorithms the server accepts for user authentication (a name-list).
pub const SERVER_SIG_ALGS: &str = "server-sig-algs";
/// `delay-compression`: compression algorithms enabled only after authentication.
pub const DELAY_COMPRESSION: &str = "delay-compression";
/// `no-flow-control`: whether channel flow control can be disabled.
pub const NO_FLOW_CONTROL: &str = "no-flow-control";
/// `elevation`: whether the server should elevate the session (Windows).
pub const ELEVATION: &str = "elevation";
/// OpenSSH host-bound public key authentication.
pub const PUBLICKEY_HOSTBOUND: &str = "publickey-hostbound@openssh.com";
/// OpenSSH transport-level ping.
pub const PING: &str = "ping@openssh.com";

/// One extension of `SSH_MSG_EXT_INFO`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extension {
    pub name: String,
    /// The value; its format depends on the extension.
    pub value: Vec<u8>,
}

impl Extension {
    /// An extension whose value is a name-list, such as `server-sig-algs`.
    pub fn with_name_list(name: impl Into<String>, list: &NameList) -> EncodeResult<Self> {
        let mut buf = WriteBuf::new();
        buf.write_name_list(list)?;
        let mut value = buf.into_inner();
        // A name-list value is written without its own length: the extension value string already has one.
        value.drain(..4);
        Ok(Self {
            name: name.into(),
            value,
        })
    }

    /// Parses the value as a name-list.
    pub fn value_as_name_list(&self) -> DecodeResult<NameList> {
        NameList::parse(&self.value)
    }
}

/// `SSH_MSG_EXT_INFO`, sent right after the first `SSH_MSG_NEWKEYS` (and by a server before
/// `SSH_MSG_USERAUTH_SUCCESS`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtInfo {
    pub extensions: Vec<Extension>,
}

impl ExtInfo {
    pub const NUMBER: u8 = msg::EXT_INFO;
    const NAME: &'static str = "ExtInfo";

    pub fn get(&self, name: &str) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.name == name)
    }

    /// The `server-sig-algs` list, when present and valid.
    pub fn server_sig_algs(&self) -> Option<NameList> {
        self.get(SERVER_SIG_ALGS)?.value_as_name_list().ok()
    }
}

impl Encode for ExtInfo {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        let count = u32::try_from(self.extensions.len())
            .map_err(|_| EncodeError::invalid_field(Self::NAME, "nr-extensions", "too many extensions"))?;
        dst.write_u32(count);
        for extension in &self.extensions {
            dst.write_utf8(&extension.name)?;
            dst.write_string(&extension.value)?;
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for ExtInfo {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let count = src.read_u32()? as usize;
        // Each extension takes at least 8 bytes: do not trust the count for the allocation.
        let mut extensions = Vec::with_capacity(count.min(src.len() / 8));
        for _ in 0..count {
            extensions.push(Extension {
                name: src.read_utf8()?.to_owned(),
                value: src.read_string()?.to_vec(),
            });
        }
        Ok(Self { extensions })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::roundtrip;

    #[test]
    fn server_sig_algs() {
        let algs = NameList::from(["ssh-ed25519", "rsa-sha2-256"]);
        let message = ExtInfo {
            extensions: vec![
                Extension::with_name_list(SERVER_SIG_ALGS, &algs).unwrap(),
                Extension {
                    name: PING.to_owned(),
                    value: b"0".to_vec(),
                },
            ],
        };
        let mut expected = vec![7, 0, 0, 0, 2];
        expected.extend(b"\x00\x00\x00\x0fserver-sig-algs");
        expected.extend(b"\x00\x00\x00\x18ssh-ed25519,rsa-sha2-256");
        expected.extend(b"\x00\x00\x00\x10ping@openssh.com\x00\x00\x00\x010");
        roundtrip(&message, Some(&expected));
        assert_eq!(message.server_sig_algs(), Some(algs));
        assert!(message.get(DELAY_COMPRESSION).is_none());
    }

    #[test]
    fn huge_count_is_incomplete() {
        let err = ironssh_core::decode_exact::<ExtInfo>(&[7, 0xff, 0xff, 0xff, 0xff]).unwrap_err();
        assert!(err.is_incomplete());
    }
}
