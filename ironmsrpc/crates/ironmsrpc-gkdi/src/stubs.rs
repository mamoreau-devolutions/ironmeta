//! The messages of `GetKey` ([MS-GKDI] 3.1.4.1).

use std::fmt;

use ironmsrpc_core::{DecodeError, DecodeResult, EncodeError, EncodeResult, Uuid};
use ironmsrpc_ndr::{NdrDecoder, NdrEncoder, NdrSyntax};
use ironmsrpc_pdu::SyntaxId;

/// `ISDKey` v1.0.
pub const ISDKEY: SyntaxId = SyntaxId::new(
    Uuid::new(
        0xB978_5960,
        0x524F,
        0x11DF,
        [0x8B, 0x6D, 0x83, 0xDC, 0xDE, 0xD7, 0x20, 0x85],
    ),
    1,
    0,
);

/// The group key of a security descriptor.
pub const OPNUM_GET_KEY: u16 = 0;

/// What reads in [`ISDKEY`], for a filter such as the `Policy` of `ironmsrpc-proxy`: nothing, see [`ISDKEY_ACTIONS`].
pub const ISDKEY_READS: &[u16] = &[];
/// The only operation counts among what acts: it gives secret keys, so it is for clients that decrypt, and in a forest
/// without any root key, the first call has the server make one.
pub const ISDKEY_ACTIONS: &[u16] = &[OPNUM_GET_KEY];

/// Which key is asked for. The three indices are all -1, for the latest key, or all of a period of time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GetKeyRequest {
    /// The security descriptor that the key is for, self-relative. Those to whom it gives the access 2 get a public
    /// key; those to whom it gives 3, the seed key.
    pub target_security_descriptor: Vec<u8>,
    /// The root key to derive from; `None` to let the server choose.
    pub root_key_id: Option<Uuid>,
    pub l0: i32,
    /// Up to 31.
    pub l1: i32,
    /// Up to 31.
    pub l2: i32,
}

impl Default for GetKeyRequest {
    fn default() -> Self {
        Self {
            target_security_descriptor: Vec::new(),
            root_key_id: None,
            l0: -1,
            l1: -1,
            l2: -1,
        }
    }
}

impl GetKeyRequest {
    /// The stub data, for a proxy or a client.
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&size_of_buffer(&self.target_security_descriptor)?)?;
        e.write_value(&self.target_security_descriptor)?;
        e.write_value(&self.root_key_id)?;
        e.write_value(&self.l0)?;
        e.write_value(&self.l1)?;
        e.write_value(&self.l2)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let size = d.read_value()?;
        Ok(Self {
            target_security_descriptor: sized("pbTargetSD", d.read_value()?, size)?,
            root_key_id: d.read_value()?,
            l0: d.read_value()?,
            l1: d.read_value()?,
            l2: d.read_value()?,
        })
    }
}

/// The answer to a [`GetKeyRequest`]. Its `Debug` leaves the envelope out.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct GetKeyResponse {
    /// A Group Key Envelope ([MS-GKDI] 2.2.4), which has secret keys, unless it is of a public key; `None` after a
    /// failure.
    pub envelope: Option<Vec<u8>>,
    /// An HRESULT: 0, or why there is no key.
    pub status: u32,
}

impl fmt::Debug for GetKeyResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetKeyResponse")
            .field("envelope_len", &self.envelope.as_ref().map(Vec::len))
            .field("status", &format_args!("{:#010X}", self.status))
            .finish()
    }
}

impl GetKeyResponse {
    /// The stub data, for a server or a proxy.
    pub fn encode(&self, syntax: NdrSyntax) -> EncodeResult<Vec<u8>> {
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&size_of_buffer(self.envelope.as_deref().unwrap_or_default())?)?;
        e.write_value(&self.envelope)?;
        e.write_value(&self.status)?;
        Ok(e.into_inner())
    }

    pub fn decode(syntax: NdrSyntax, stub: &[u8]) -> DecodeResult<Self> {
        let mut d = NdrDecoder::new(syntax, stub);
        let size = d.read_value()?;
        let envelope: Option<Vec<u8>> = d.read_value()?;
        let envelope = match envelope {
            None if size == 0 => None,
            envelope => Some(sized("ppbOut", envelope.unwrap_or_default(), size)?),
        };
        Ok(Self {
            envelope,
            status: d.read_value()?,
        })
    }
}

fn size_of_buffer(bytes: &[u8]) -> EncodeResult<u32> {
    u32::try_from(bytes.len()).map_err(|_| EncodeError::invalid_field("GetKey", "size", "a buffer of 4 GiB or more"))
}

/// The bytes of a buffer whose size came before. [MS-GKDI] 3.1.4 asks for a strict check of them.
fn sized(field: &'static str, bytes: Vec<u8>, size: u32) -> DecodeResult<Vec<u8>> {
    if u32::try_from(bytes.len()) == Ok(size) {
        Ok(bytes)
    } else {
        Err(DecodeError::invalid_field(
            "GetKey",
            field,
            "a buffer of another length than its size",
        ))
    }
}
