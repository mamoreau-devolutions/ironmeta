//! Keys that sign in this process but never leave where they are, such as a smart card: they are used as an agent in memory.

use std::io;
use std::sync::Arc;

use ironssh_pdu::{ReadCursor, WriteBuf};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};

use crate::AgentIdentity;
use crate::agent::{
    MAX_MESSAGE_LEN, SSH_AGENT_FAILURE, SSH_AGENT_IDENTITIES_ANSWER, SSH_AGENT_RSA_SHA2_256, SSH_AGENT_RSA_SHA2_512,
    SSH_AGENT_SIGN_RESPONSE, SSH_AGENTC_REQUEST_IDENTITIES, SSH_AGENTC_SIGN_REQUEST,
};

/// Signs with keys that never leave it. Its calls may block, for the user or for the device.
pub trait Signer: Send + Sync + 'static {
    /// The keys, in the order to try them.
    fn identities(&self) -> io::Result<Vec<AgentIdentity>>;

    /// Signs `data` with the key of `public_key`, using `algorithm`, such as `rsa-sha2-256`. Returns the signature blob
    /// (`string algorithm, string signature`).
    fn sign(&self, public_key: &[u8], data: &[u8], algorithm: &str) -> io::Result<Vec<u8>>;
}

/// The other end of the stream talks to `signer` as to an agent.
pub(crate) async fn serve(mut stream: DuplexStream, signer: Arc<dyn Signer>) -> io::Result<()> {
    loop {
        let len = usize::try_from(stream.read_u32().await?).unwrap_or(usize::MAX);
        if len > MAX_MESSAGE_LEN {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut request = vec![0; len];
        stream.read_exact(&mut request).await?;
        let signer = Arc::clone(&signer);
        let answer = tokio::task::spawn_blocking(move || answer(&*signer, &request))
            .await?
            .unwrap_or_else(|_| vec![SSH_AGENT_FAILURE]);
        stream
            .write_u32(u32::try_from(answer.len()).map_err(io::Error::other)?)
            .await?;
        stream.write_all(&answer).await?;
    }
}

fn answer(signer: &dyn Signer, request: &[u8]) -> io::Result<Vec<u8>> {
    let mut src = ReadCursor::new(request);
    let mut answer = WriteBuf::new();
    match src.read_u8().map_err(io::Error::other)? {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            let identities = signer.identities()?;
            answer.write_u8(SSH_AGENT_IDENTITIES_ANSWER);
            answer.write_u32(u32::try_from(identities.len()).map_err(io::Error::other)?);
            for identity in identities {
                answer.write_string(&identity.public_key).map_err(io::Error::other)?;
                answer
                    .write_string(identity.comment.as_bytes())
                    .map_err(io::Error::other)?;
            }
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let public_key = src.read_string().map_err(io::Error::other)?;
            let data = src.read_string().map_err(io::Error::other)?;
            let flags = src.read_u32().map_err(io::Error::other)?;
            let algorithm = match ReadCursor::new(public_key).read_utf8().map_err(io::Error::other)? {
                "ssh-rsa" if flags & SSH_AGENT_RSA_SHA2_512 != 0 => "rsa-sha2-512",
                "ssh-rsa" if flags & SSH_AGENT_RSA_SHA2_256 != 0 => "rsa-sha2-256",
                // SHA-1.
                "ssh-rsa" => return Err(io::ErrorKind::Unsupported.into()),
                other => other,
            };
            let signature = signer.sign(public_key, data, algorithm)?;
            answer.write_u8(SSH_AGENT_SIGN_RESPONSE);
            answer.write_string(&signature).map_err(io::Error::other)?;
        }
        _ => return Err(io::ErrorKind::Unsupported.into()),
    }
    Ok(answer.as_slice().to_vec())
}

/// The blob of an RSA key, from its numbers in big endian.
pub(crate) fn rsa_blob(exponent: &[u8], modulus: &[u8]) -> io::Result<Vec<u8>> {
    let mut blob = WriteBuf::new();
    blob.write_string(b"ssh-rsa").map_err(io::Error::other)?;
    for number in [exponent, modulus] {
        blob.write_string(&mpint(number)).map_err(io::Error::other)?;
    }
    Ok(blob.as_slice().to_vec())
}

/// The blob of a key on one of the curves of NIST, from the encoded identifier of the curve and the uncompressed point.
pub(crate) fn ecdsa_blob(curve: &[u8], point: &[u8]) -> io::Result<Vec<u8>> {
    let (name, len) = match curve {
        [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07] => ("nistp256", 32),
        [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22] => ("nistp384", 48),
        [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23] => ("nistp521", 66),
        _ => return Err(io::Error::new(io::ErrorKind::Unsupported, "the curve of the key")),
    };
    if point.len() != 2 * len + 1 || point[0] != 4 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "the point of the key"));
    }
    let mut blob = WriteBuf::new();
    for field in [format!("ecdsa-sha2-{name}").as_bytes(), name.as_bytes(), point] {
        blob.write_string(field).map_err(io::Error::other)?;
    }
    Ok(blob.as_slice().to_vec())
}

pub(crate) fn hash(algorithm: &str, data: &[u8]) -> io::Result<Vec<u8>> {
    match algorithm {
        "rsa-sha2-256" | "ecdsa-sha2-nistp256" => Ok(Sha256::digest(data).to_vec()),
        "ecdsa-sha2-nistp384" => Ok(Sha384::digest(data).to_vec()),
        "rsa-sha2-512" | "ecdsa-sha2-nistp521" => Ok(Sha512::digest(data).to_vec()),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("signatures with `{algorithm}`"),
        )),
    }
}

/// The signature blob, from what a device gives: for ECDSA, both numbers one after the other.
pub(crate) fn signature_blob(algorithm: &str, signature: &[u8]) -> io::Result<Vec<u8>> {
    let mut fields = WriteBuf::new();
    let signature = if algorithm.starts_with("ecdsa-") {
        for number in [&signature[..signature.len() / 2], &signature[signature.len() / 2..]] {
            fields.write_string(&mpint(number)).map_err(io::Error::other)?;
        }
        fields.as_slice()
    } else {
        signature
    };
    let mut blob = WriteBuf::new();
    blob.write_string(algorithm.as_bytes()).map_err(io::Error::other)?;
    blob.write_string(signature).map_err(io::Error::other)?;
    Ok(blob.as_slice().to_vec())
}

fn mpint(number: &[u8]) -> Vec<u8> {
    let start = number.iter().position(|&byte| byte != 0).unwrap_or(number.len());
    let number = &number[start..];
    let sign: &[u8] = if number.first().is_some_and(|&byte| byte >= 0x80) {
        &[0]
    } else {
        &[]
    };
    [sign, number].concat()
}

#[cfg(test)]
pub(crate) mod tests {
    use ironssh_connector::{HostKey, UserKey, UserKeyKind};

    use super::*;
    use crate::Agent;

    pub(crate) fn verify(public_key: &[u8], algorithm: &str, data: &[u8], signature: &[u8]) {
        HostKey::parse(public_key)
            .unwrap()
            .verify(algorithm, data, signature)
            .unwrap();
    }

    struct Key(UserKey);

    impl Signer for Key {
        fn identities(&self) -> io::Result<Vec<AgentIdentity>> {
            Ok(vec![AgentIdentity {
                public_key: self.0.public_key_blob().to_vec(),
                comment: "one".to_owned(),
            }])
        }

        fn sign(&self, public_key: &[u8], data: &[u8], algorithm: &str) -> io::Result<Vec<u8>> {
            if public_key != self.0.public_key_blob() {
                return Err(io::ErrorKind::NotFound.into());
            }
            self.0.sign(algorithm, data).map_err(io::Error::other)
        }
    }

    #[tokio::test]
    async fn as_an_agent() {
        for (kind, algorithm) in [
            (UserKeyKind::Ed25519, "ssh-ed25519"),
            (UserKeyKind::Rsa { bits: 2048 }, "rsa-sha2-256"),
            (UserKeyKind::Rsa { bits: 2048 }, "rsa-sha2-512"),
        ] {
            let mut agent = Agent::from_signer(Key(UserKey::generate(kind).unwrap()));
            let identity = agent.identities().await.unwrap().remove(0);
            assert_eq!(identity.comment, "one");
            // A failure does not end it.
            agent.sign(b"\0\0\0\x01x", b"data", algorithm).await.unwrap_err();
            let signature = agent.sign(&identity.public_key, b"data", algorithm).await.unwrap();
            verify(&identity.public_key, algorithm, b"data", &signature);
        }
    }

    #[test]
    fn blobs() {
        // Zeros in front go away, and one is added where the number would be negative.
        assert_eq!(
            rsa_blob(&[1, 0, 1], &[0, 0, 0x80]).unwrap()[11..],
            [0, 0, 0, 3, 1, 0, 1, 0, 0, 0, 2, 0, 0x80]
        );
        let blob = signature_blob("ecdsa-sha2-nistp256", &[0, 1, 0x90, 2]).unwrap();
        assert_eq!(blob[23..], [0, 0, 0, 12, 0, 0, 0, 1, 1, 0, 0, 0, 3, 0, 0x90, 2]);
        ecdsa_blob(&[6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7], &[4; 64]).unwrap_err();
        ecdsa_blob(&[6, 1, 1], &[4; 65]).unwrap_err();
    }
}
