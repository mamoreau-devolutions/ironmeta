//! Sans-I/O protection of the messages of a connection ([MS-SMB2] 3.2.4.1.1, 3.2.4.1.8, 3.2.4.1.9, 3.2.5.1):
//! signing, compressing and encrypting requests, decrypting, decompressing and verifying responses. The drivers
//! (Tokio, futures) only frame and move the bytes.

use ironsmb_core::ReadCursor;
use ironsmb_crypto::{EncryptionKey, Signer, transform_session_id};
use ironsmb_pdu::compression::{CompressionContext, compress_message, decompress_message};
use ironsmb_pdu::{
    COMPRESSION_PROTOCOL_ID, Command, FrameKind, HEADER_SIZE, Header, HeaderFlags, MAX_TRANSPORT_FRAME, NtStatus,
    RequestBody, split_compound,
};

use crate::session::SessionInfo;
use crate::{ConnectorError, ConnectorResult};

/// The keys that protect the messages of one session on one connection.
#[derive(Debug, Clone)]
pub struct SessionCrypto {
    /// Signs the requests and verifies the responses; `None` for guest and anonymous sessions.
    pub signer: Option<Signer>,
    /// Client to server.
    pub encryption: Option<EncryptionKey>,
    /// Server to client.
    pub decryption: Option<EncryptionKey>,
    /// Every response must be signed (or encrypted).
    pub signing_required: bool,
    /// Requests are signed (when not encrypted).
    pub sign_requests: bool,
}

impl SessionCrypto {
    /// The keys of an established session.
    pub fn from_session(info: &SessionInfo) -> Self {
        Self {
            signer: info.keys.as_ref().map(|k| k.signer.clone()),
            encryption: info.keys.as_ref().and_then(|k| k.client_to_server.clone()),
            decryption: info.keys.as_ref().and_then(|k| k.server_to_client.clone()),
            signing_required: info.signing_required,
            sign_requests: info.sign_requests,
        }
    }
}

/// A request ready to be written.
#[derive(Debug)]
pub struct SealedRequest {
    /// The message as signed, before compression and encryption: what the preauthentication hash covers.
    pub message: Vec<u8>,
    /// The compressed message (COMPRESSION_TRANSFORM_HEADER), when compressing made it smaller.
    pub compressed: Option<Vec<u8>>,
    /// The TRANSFORM_HEADER and the encrypted message (compressed or not), when the request is encrypted.
    pub encrypted: Option<Vec<u8>>,
}

impl SealedRequest {
    /// The payload of the transport frame.
    pub fn frame(&self) -> &[u8] {
        self.encrypted
            .as_deref()
            .or(self.compressed.as_deref())
            .unwrap_or(&self.message)
    }

    /// The payload of the transport frame, by value.
    pub fn into_frame(self) -> Vec<u8> {
        self.encrypted.or(self.compressed).unwrap_or(self.message)
    }
}

/// How much of a request stays uncompressed: the SMB2 header and the fixed part of the body, so that only the
/// data (of a WRITE) is compressed, as Windows does.
fn uncompressed_prefix(body: &RequestBody) -> usize {
    match body {
        // StructureSize 49 includes the first byte of the buffer.
        RequestBody::Write(_) => HEADER_SIZE + 48,
        _ => HEADER_SIZE,
    }
}

/// Encodes a request with `header` (command, message id, credits, session and tree ids, flags), then signs it
/// with the session's key, or encrypts it when `encrypt` is set. An encrypted request is not signed.
pub fn seal_request(
    header: Header,
    body: &RequestBody,
    session: Option<&SessionCrypto>,
    encrypt: bool,
) -> ConnectorResult<SealedRequest> {
    seal_request_with(header, body, session, encrypt, None)
}

/// [`seal_request`], compressing the signed message with `compression` when that makes it smaller ([MS-SMB2]
/// 3.1.4.4: signed, then compressed, then encrypted).
pub fn seal_request_with(
    mut header: Header,
    body: &RequestBody,
    session: Option<&SessionCrypto>,
    encrypt: bool,
    compression: Option<&CompressionContext>,
) -> ConnectorResult<SealedRequest> {
    let encryption = if encrypt {
        Some(
            session
                .and_then(|s| s.encryption.as_ref())
                .ok_or_else(|| ConnectorError::protocol("encryption required but the session has no key"))?,
        )
    } else {
        None
    };
    let signer = match (encryption, session) {
        (None, Some(s)) if s.sign_requests => s.signer.as_ref(),
        _ => None,
    };
    if signer.is_some() {
        header.flags |= HeaderFlags::SIGNED;
    } else {
        header.flags.remove(HeaderFlags::SIGNED);
    }
    let session_id = header.session_id;
    let mut message = body.encode_request(&header)?;
    if let Some(signer) = signer {
        signer.sign(&mut message)?;
    }
    let compressed = compression.and_then(|c| compress_message(&message, uncompressed_prefix(body), c));
    let encrypted = match encryption {
        Some(key) => Some(key.encrypt(session_id, compressed.as_deref().unwrap_or(&message))?),
        None => None,
    };
    Ok(SealedRequest {
        message,
        compressed,
        encrypted,
    })
}

/// A frame from the server, decrypted.
#[derive(Debug)]
pub struct OpenedFrame {
    /// The plain message or compound chain.
    pub plain: Vec<u8>,
    /// The frame was encrypted.
    pub encrypted: bool,
    /// The frame was compressed.
    pub compressed: bool,
}

impl OpenedFrame {
    /// The messages of the frame (one, or several for a compound response).
    pub fn messages(&self) -> ConnectorResult<Vec<&[u8]>> {
        Ok(split_compound(&self.plain)?)
    }
}

/// Decrypts a frame from the server when it is encrypted; `decryption` gives the key of a session id.
pub fn open_frame(
    frame: Vec<u8>,
    decryption: impl FnOnce(u64) -> Option<EncryptionKey>,
) -> ConnectorResult<OpenedFrame> {
    open_frame_with(frame, decryption, None)
}

/// [`open_frame`], decompressing a compressed message (also inside an encrypted one) with the algorithms of
/// `compression`; without it, a compressed frame is an error.
pub fn open_frame_with(
    frame: Vec<u8>,
    decryption: impl FnOnce(u64) -> Option<EncryptionKey>,
    compression: Option<&CompressionContext>,
) -> ConnectorResult<OpenedFrame> {
    let decompress = |plain: Vec<u8>, encrypted: bool| -> ConnectorResult<OpenedFrame> {
        if !plain.starts_with(&COMPRESSION_PROTOCOL_ID) {
            return Ok(OpenedFrame {
                plain,
                encrypted,
                compressed: false,
            });
        }
        let context = compression.ok_or_else(|| {
            ConnectorError::protocol("compressed message on a connection that did not negotiate compression")
        })?;
        Ok(OpenedFrame {
            plain: decompress_message(&plain, context, MAX_TRANSPORT_FRAME)?,
            encrypted,
            compressed: true,
        })
    };
    match FrameKind::detect(&frame)? {
        FrameKind::Smb2 => Ok(OpenedFrame {
            plain: frame,
            encrypted: false,
            compressed: false,
        }),
        FrameKind::Transform => {
            let session_id = transform_session_id(&frame).unwrap_or(0);
            let key = decryption(session_id).ok_or_else(|| {
                ConnectorError::protocol(format!("encrypted message for unknown session {session_id:#x}"))
            })?;
            decompress(key.decrypt(&frame)?, true)
        }
        FrameKind::Compressed => decompress(frame, false),
        FrameKind::Smb1 => Err(ConnectorError::protocol(
            "the server answered with SMB1, which is not supported",
        )),
    }
}

/// The header of a message.
pub fn message_header(message: &[u8]) -> ConnectorResult<Header> {
    Ok(Header::decode(&mut ReadCursor::new(message))?)
}

/// Checks the signature of a response of `session` ([MS-SMB2] 3.2.5.1.3). An encrypted response needs none;
/// interim responses, session expiry and the intermediate SESSION_SETUP responses are not signed.
pub fn verify_response(
    message: &[u8],
    header: &Header,
    session: Option<&SessionCrypto>,
    encrypted: bool,
) -> ConnectorResult<()> {
    let Some(session) = session else { return Ok(()) };
    if encrypted {
        return Ok(());
    }
    if header.flags.contains(HeaderFlags::SIGNED) {
        if let Some(signer) = &session.signer
            && !signer.verify(message)
        {
            return Err(ConnectorError::protocol("invalid response signature"));
        }
        return Ok(());
    }
    let exempt = matches!(
        header.status,
        NtStatus::PENDING | NtStatus::USER_SESSION_DELETED | NtStatus::NETWORK_SESSION_EXPIRED
    ) || (header.command == Command::SessionSetup as u16
        && header.status == NtStatus::MORE_PROCESSING_REQUIRED);
    if session.signing_required && !exempt {
        return Err(ConnectorError::protocol(
            "unsigned response on a session that requires signing",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use ironsmb_crypto::{Cipher, SessionKeys, SigningAlgorithm};
    use ironsmb_pdu::Dialect;

    use super::*;

    fn crypto() -> SessionCrypto {
        let keys = SessionKeys::derive(
            Dialect::SMB_3_1_1,
            &[7u8; 16],
            None,
            Some(Cipher::Aes128Gcm),
            SigningAlgorithm::AesGmac,
        );
        SessionCrypto {
            signer: Some(keys.signer.clone()),
            encryption: keys.client_to_server.clone(),
            decryption: keys.client_to_server,
            signing_required: true,
            sign_requests: true,
        }
    }

    fn header() -> Header {
        let mut header = Header::new(Command::Echo);
        header.session_id = 0x1234;
        header.message_id = 3;
        header
    }

    #[test]
    fn signed_request_verifies() {
        let crypto = crypto();
        let sealed = seal_request(header(), &RequestBody::Echo, Some(&crypto), false).expect("seal");
        assert!(sealed.encrypted.is_none());
        let header = message_header(sealed.frame()).expect("header");
        assert!(header.flags.contains(HeaderFlags::SIGNED));
        // The same key both ways is enough to check the signature path.
        verify_response(sealed.frame(), &header, Some(&crypto), false).expect("valid signature");
        let mut tampered = sealed.message;
        *tampered.last_mut().expect("body") ^= 1;
        assert!(verify_response(&tampered, &header, Some(&crypto), false).is_err());
    }

    #[test]
    fn encrypted_request_opens() {
        let crypto = crypto();
        let sealed = seal_request(header(), &RequestBody::Echo, Some(&crypto), true).expect("seal");
        let frame = sealed.encrypted.clone().expect("encrypted");
        let opened = open_frame(frame, |id| {
            assert_eq!(id, 0x1234);
            crypto.decryption.clone()
        })
        .expect("open");
        assert!(opened.encrypted);
        assert_eq!(opened.plain, sealed.message);
        assert!(
            !message_header(&opened.plain)
                .expect("header")
                .flags
                .contains(HeaderFlags::SIGNED)
        );
        assert!(open_frame(sealed.into_frame(), |_| None).is_err());
    }

    #[test]
    fn unsigned_responses() {
        let crypto = crypto();
        let sealed = seal_request(header(), &RequestBody::Echo, None, false).expect("seal");
        let mut header = message_header(sealed.frame()).expect("header");
        assert!(verify_response(sealed.frame(), &header, Some(&crypto), false).is_err());
        assert!(verify_response(sealed.frame(), &header, None, false).is_ok());
        assert!(verify_response(sealed.frame(), &header, Some(&crypto), true).is_ok());
        header.status = NtStatus::PENDING;
        assert!(verify_response(sealed.frame(), &header, Some(&crypto), false).is_ok());
    }
}
