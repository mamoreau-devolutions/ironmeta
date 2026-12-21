//! Packet compression ([RFC 4253] section 6.2): `zlib`, and OpenSSH's `zlib@openssh.com`, the same but
//! started only once the user is authenticated, so an unauthenticated peer cannot reach the decompressor.
//!
//! Each direction keeps one zlib stream for as long as its keys: every payload is compressed with a sync
//! flush, so the peer can decompress it whole, and the stream (with its dictionary) carries over to the next
//! packet. A new stream starts at each `SSH_MSG_NEWKEYS`, as OpenSSH does. The backend is flate2 over
//! miniz_oxide, pure Rust.
//!
//! [RFC 4253]: https://www.rfc-editor.org/rfc/rfc4253#section-6.2

use flate2::{Compress, Decompress, FlushCompress, FlushDecompress, Status};

use crate::{ConnectorError, ConnectorResult};

/// No compression.
pub const NONE: &str = "none";
/// `zlib`, from the first packet after `SSH_MSG_NEWKEYS`.
pub const ZLIB: &str = "zlib";
/// `zlib@openssh.com`, from the first packet after `SSH_MSG_USERAUTH_SUCCESS`.
pub const ZLIB_OPENSSH: &str = "zlib@openssh.com";
/// The methods offered by default, in order: `none` first, so compression is used only when the
/// application puts a zlib method first (see [`Algorithms::prefer_compression`](crate::Algorithms::prefer_compression)).
/// Like OpenSSH's server, plain `zlib` (compression before authentication) is not offered unless asked for.
pub const COMPRESSION: &[&str] = &[NONE, ZLIB_OPENSSH];
/// Every method this crate implements.
pub const ALL_COMPRESSION: &[&str] = &[NONE, ZLIB_OPENSSH, ZLIB];

/// Largest payload accepted after decompression: a compressed packet must not expand past what an
/// uncompressed one may carry.
const MAX_PAYLOAD: usize = ironssh_pdu::packet::MAX_PACKET_LENGTH;

/// A compression method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Compression {
    #[default]
    None,
    Zlib,
    /// `zlib@openssh.com`.
    ZlibOpenssh,
}

impl Compression {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            NONE => Some(Self::None),
            ZLIB => Some(Self::Zlib),
            ZLIB_OPENSSH => Some(Self::ZlibOpenssh),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::None => NONE,
            Self::Zlib => ZLIB,
            Self::ZlibOpenssh => ZLIB_OPENSSH,
        }
    }

    /// Whether the method compresses once the given authentication state is reached.
    fn active(self, authenticated: bool) -> bool {
        match self {
            Self::None => false,
            Self::Zlib => true,
            Self::ZlibOpenssh => authenticated,
        }
    }
}

fn compression_error(reason: String) -> ConnectorError {
    ConnectorError::protocol(format!("compression: {reason}"))
}

/// One direction's outgoing zlib stream, as SSH compression uses it: each payload ends with a sync flush.
/// The connectors keep one per direction; public for tools that handle SSH payloads themselves.
pub struct Compressor(Compress);

impl Default for Compressor {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Compressor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Compressor").finish_non_exhaustive()
    }
}

impl Compressor {
    pub fn new() -> Self {
        // zlib's default level, with the zlib header, as OpenSSH.
        Self(Compress::new(flate2::Compression::new(6), true))
    }

    /// Compresses one payload, ending with a sync flush.
    pub fn compress(&mut self, input: &[u8]) -> ConnectorResult<Vec<u8>> {
        let mut output = Vec::with_capacity(input.len() / 2 + 64);
        let start = self.0.total_in();
        loop {
            if output.capacity() - output.len() < 64 {
                output.reserve(output.capacity().max(64));
            }
            let consumed = usize::try_from(self.0.total_in() - start).unwrap_or(usize::MAX);
            let rest = input.get(consumed..).unwrap_or_default();
            self.0
                .compress_vec(rest, &mut output, FlushCompress::Sync)
                .map_err(|e| compression_error(e.to_string()))?;
            let consumed = usize::try_from(self.0.total_in() - start).unwrap_or(usize::MAX);
            // The flush is complete once all the input is in and the output did not fill up.
            if consumed >= input.len() && output.len() < output.capacity() {
                return Ok(output);
            }
        }
    }
}

/// One direction's incoming zlib stream: the payloads of a [`Compressor`], in order.
pub struct Decompressor(Decompress);

impl Default for Decompressor {
    fn default() -> Self {
        Self::new()
    }
}

impl core::fmt::Debug for Decompressor {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decompressor").finish_non_exhaustive()
    }
}

impl Decompressor {
    pub fn new() -> Self {
        Self(Decompress::new(true))
    }

    /// Decompresses one payload, refusing one that expands past 256 KiB (the largest packet).
    pub fn decompress(&mut self, input: &[u8]) -> ConnectorResult<Vec<u8>> {
        let too_large = || compression_error(format!("a payload expands past {MAX_PAYLOAD} bytes"));
        // Room for one byte past the limit, to tell a payload of exactly the limit from a larger one.
        let limit = MAX_PAYLOAD + 1;
        let mut output = Vec::with_capacity((input.len() * 4).clamp(256, limit));
        let start = self.0.total_in();
        loop {
            if output.capacity() == output.len() {
                if output.len() >= limit {
                    return Err(too_large());
                }
                output.reserve_exact(output.len().clamp(256, limit - output.len()));
            }
            let consumed = usize::try_from(self.0.total_in() - start).unwrap_or(usize::MAX);
            let rest = input.get(consumed..).unwrap_or_default();
            let status = self
                .0
                .decompress_vec(rest, &mut output, FlushDecompress::Sync)
                .map_err(|e| compression_error(e.to_string()))?;
            if output.len() > MAX_PAYLOAD {
                return Err(too_large());
            }
            if status == Status::StreamEnd {
                return Err(compression_error("the peer ended its zlib stream".to_owned()));
            }
            let consumed = usize::try_from(self.0.total_in() - start).unwrap_or(usize::MAX);
            if consumed >= input.len() && output.len() < output.capacity() {
                return Ok(output);
            }
        }
    }
}

/// The compression state of both directions of a connection.
#[derive(Default)]
pub(crate) struct CompressionState {
    outgoing: Compression,
    incoming: Compression,
    compressor: Option<Compressor>,
    decompressor: Option<Decompressor>,
    authenticated: bool,
}

impl CompressionState {
    /// New outgoing keys: a new stream with the method they were negotiated with.
    pub(crate) fn set_outgoing(&mut self, method: Compression) {
        self.outgoing = method;
        self.compressor = method.active(self.authenticated).then(Compressor::new);
    }

    /// New incoming keys.
    pub(crate) fn set_incoming(&mut self, method: Compression) {
        self.incoming = method;
        self.decompressor = method.active(self.authenticated).then(Decompressor::new);
    }

    /// The user is authenticated: `zlib@openssh.com` starts in both directions (the server right after
    /// sending `SSH_MSG_USERAUTH_SUCCESS`, the client right after receiving it).
    pub(crate) fn authenticated(&mut self) {
        self.authenticated = true;
        if self.compressor.is_none() && self.outgoing.active(true) {
            self.compressor = Some(Compressor::new());
        }
        if self.decompressor.is_none() && self.incoming.active(true) {
            self.decompressor = Some(Decompressor::new());
        }
    }

    pub(crate) fn compressor(&mut self) -> Option<&mut Compressor> {
        self.compressor.as_mut()
    }

    pub(crate) fn decompressor(&mut self) -> Option<&mut Decompressor> {
        self.decompressor.as_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_across_packets() {
        let mut compressor = Compressor::new();
        let mut decompressor = Decompressor::new();
        let payloads: Vec<Vec<u8>> = vec![
            b"hello hello hello hello".to_vec(),
            Vec::new(),
            vec![7u8; 100_000],
            (0..=255u8).cycle().take(70_000).collect(),
            b"hello hello hello hello".to_vec(),
        ];
        for payload in &payloads {
            let compressed = compressor.compress(payload).unwrap();
            assert_eq!(&decompressor.decompress(&compressed).unwrap(), payload);
        }
        // The dictionary carries over: the last, repeated payload compresses to a few bytes.
        let again = compressor.compress(&payloads[0]).unwrap();
        assert!(again.len() < 12, "{}", again.len());
        assert_eq!(decompressor.decompress(&again).unwrap(), payloads[0]);
    }

    #[test]
    fn bombs_and_garbage_are_refused() {
        let mut compressor = Compressor::new();
        let bomb = compressor.compress(&vec![0u8; MAX_PAYLOAD + 1]).unwrap();
        assert!(Decompressor::new().decompress(&bomb).is_err());
        assert!(Decompressor::new().decompress(b"not zlib at all").is_err());
    }

    #[test]
    fn delayed_compression_waits_for_authentication() {
        let mut state = CompressionState::default();
        state.set_outgoing(Compression::ZlibOpenssh);
        state.set_incoming(Compression::Zlib);
        assert!(state.compressor().is_none());
        assert!(state.decompressor().is_some());
        state.authenticated();
        assert!(state.compressor().is_some());
        // A rekey restarts the stream, already active once authenticated.
        state.set_outgoing(Compression::ZlibOpenssh);
        assert!(state.compressor().is_some());
        state.set_outgoing(Compression::None);
        assert!(state.compressor().is_none());
    }
}
