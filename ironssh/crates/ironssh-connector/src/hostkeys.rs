//! Host key rotation (OpenSSH `PROTOCOL`, section 2.5): after authentication the server lists all its host
//! keys in `hostkeys-00@openssh.com`, and the client asks it to prove possession of the ones it does not
//! know with `hostkeys-prove-00@openssh.com`.

use ironssh_crypto::HostKey;
use ironssh_pdu::{ReadCursor, WriteBuf};

use crate::{ConnectorError, ConnectorResult};

/// The global request listing the server's host keys (no reply).
pub const HOSTKEYS: &str = "hostkeys-00@openssh.com";
/// The global request asking the server to sign for some of them.
pub const HOSTKEYS_PROVE: &str = "hostkeys-prove-00@openssh.com";

/// The most keys a list may hold; OpenSSH servers have a handful.
const MAX_KEYS: usize = 64;

/// A sequence of `string`s, as both requests and the proof reply carry them.
pub(crate) fn encode_strings<T: AsRef<[u8]>>(items: &[T]) -> ConnectorResult<Vec<u8>> {
    let mut dst = WriteBuf::new();
    for item in items {
        dst.write_string(item.as_ref())?;
    }
    Ok(dst.into_inner())
}

pub(crate) fn decode_strings(data: &[u8]) -> ConnectorResult<Vec<Vec<u8>>> {
    let mut src = ReadCursor::new(data);
    let mut items = Vec::new();
    while !src.is_empty() {
        if items.len() == MAX_KEYS {
            return Err(ConnectorError::protocol("too many host keys"));
        }
        items.push(src.read_string()?.to_vec());
    }
    Ok(items)
}

/// What a host key signs to prove it is the server's: `string "hostkeys-prove-00@openssh.com"`,
/// `string session identifier`, `string key`.
pub(crate) fn prove_data(session_id: &[u8], key: &[u8]) -> ConnectorResult<Vec<u8>> {
    encode_strings(&[HOSTKEYS_PROVE.as_bytes(), session_id, key])
}

/// Checks the server's proof for one key: RSA keys sign with SHA-2 (`rsa-sha2-256` or `rsa-sha2-512`),
/// others with their own algorithm.
pub(crate) fn verify_proof(key: &HostKey, session_id: &[u8], signature: &[u8]) -> ConnectorResult<()> {
    let algorithm = ReadCursor::new(signature).read_utf8()?;
    let acceptable = match key.key_type() {
        "ssh-rsa" => matches!(algorithm, "rsa-sha2-256" | "rsa-sha2-512"),
        key_type => algorithm == key_type,
    };
    if !acceptable {
        return Err(ConnectorError::protocol(format!(
            "host key proof with `{algorithm}` for a `{}` key",
            key.key_type()
        )));
    }
    key.verify(algorithm, &prove_data(session_id, key.blob())?, signature)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use ironssh_crypto::UserKey;
    use picky::ssh::SshPrivateKey;

    use super::*;

    fn key() -> UserKey {
        UserKey::from_picky(SshPrivateKey::generate_ed25519(None, None).expect("key")).expect("key")
    }

    #[test]
    fn proofs_are_bound_to_the_session_and_the_key() {
        let signer = key();
        let blob = signer.public_key_blob();
        let host_key = HostKey::parse(blob).expect("parse");
        let signature = signer
            .sign("ssh-ed25519", &prove_data(b"session", blob).expect("data"))
            .expect("sign");
        assert!(verify_proof(&host_key, b"session", &signature).is_ok());
        assert!(verify_proof(&host_key, b"another session", &signature).is_err());
        let other = HostKey::parse(key().public_key_blob()).expect("parse");
        assert!(verify_proof(&other, b"session", &signature).is_err());
        assert!(verify_proof(&host_key, b"session", b"garbage").is_err());
    }

    #[test]
    fn string_lists() {
        let encoded = encode_strings(&[b"a".as_slice(), b"bc"]).expect("encode");
        assert_eq!(
            decode_strings(&encoded).expect("decode"),
            [b"a".to_vec(), b"bc".to_vec()]
        );
        assert!(decode_strings(b"\x00\x00\x00\x05ab").is_err());
        assert!(decode_strings(&encode_strings(&vec![b"k"; 65]).expect("encode")).is_err());
    }
}
