//! X11 forwarding ([RFC 4254] section 6.3): the authorization cookie, and the rewrite of each X client's
//! connection setup, whose fake cookie (the one sent to the server in `x11-req`) is replaced with the real
//! one, as OpenSSH does, so the real cookie never reaches the server.
//!
//! [RFC 4254]: https://www.rfc-editor.org/rfc/rfc4254#section-6.3

use crate::{ConnectorError, ConnectorResult};

/// The authorization protocol of X11 cookies.
pub const MIT_MAGIC_COOKIE: &str = "MIT-MAGIC-COOKIE-1";

/// The longest authorization name or data accepted in a connection setup.
const MAX_AUTH_FIELD: usize = 1024;

/// An X11 authorization cookie: the protocol (`MIT-MAGIC-COOKIE-1`) and its data, as `xauth list` shows it
/// (in hex there). `Debug` does not print the data.
#[derive(Clone, PartialEq, Eq)]
pub struct X11Cookie {
    pub protocol: String,
    pub data: Vec<u8>,
}

impl X11Cookie {
    /// A random `MIT-MAGIC-COOKIE-1` of 16 bytes: the fake cookie to send in `x11-req`.
    pub fn random() -> ConnectorResult<Self> {
        let mut data = vec![0u8; 16];
        getrandom::fill(&mut data)
            .map_err(|e| ConnectorError::Crypto(ironssh_crypto::CryptoError::Random { reason: e.to_string() }))?;
        Ok(Self {
            protocol: MIT_MAGIC_COOKIE.to_owned(),
            data,
        })
    }

    /// The data in hex, as `x11-req` and `xauth` carry it.
    pub fn hex(&self) -> String {
        self.data.iter().map(|b| format!("{b:02x}")).collect()
    }
}

impl core::fmt::Debug for X11Cookie {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("X11Cookie")
            .field("protocol", &self.protocol)
            .finish_non_exhaustive()
    }
}

fn padded(len: usize) -> usize {
    len.div_ceil(4) * 4
}

/// Rewrites the connection setup at the start of `input` (what an X client sent on an `x11` channel so far):
/// `Ok(None)` until all of it is there, then the setup with `fake` replaced by `real` (or by no
/// authorization when `real` is `None`) and the number of bytes of `input` it replaces; the bytes after
/// those pass unchanged. A setup carrying anything but the fake cookie is an error: close the channel.
pub fn rewrite_x11_setup(
    input: &[u8],
    fake: &X11Cookie,
    real: Option<&X11Cookie>,
) -> ConnectorResult<Option<(Vec<u8>, usize)>> {
    let Some(header) = input.get(..12) else {
        return Ok(None);
    };
    let big_endian = match header[0] {
        b'B' => true,
        b'l' => false,
        _ => return Err(ConnectorError::protocol("bad X11 byte order")),
    };
    let read_u16 = |at: usize| {
        let bytes = [header[at], header[at + 1]];
        usize::from(if big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    };
    let (name_len, data_len) = (read_u16(6), read_u16(8));
    if name_len > MAX_AUTH_FIELD || data_len > MAX_AUTH_FIELD {
        return Err(ConnectorError::protocol("X11 authorization too long"));
    }
    let total = 12 + padded(name_len) + padded(data_len);
    let Some(setup) = input.get(..total) else {
        return Ok(None);
    };
    let name = &setup[12..12 + name_len];
    let data_start = 12 + padded(name_len);
    let data = &setup[data_start..data_start + data_len];
    let same_data =
        data.len() == fake.data.len() && data.iter().zip(&fake.data).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0;
    if name != fake.protocol.as_bytes() || !same_data {
        return Err(ConnectorError::protocol(
            "X11 connection with another authorization than the forwarded one",
        ));
    }
    let (new_name, new_data) = real.map_or((&[][..], &[][..]), |real| (real.protocol.as_bytes(), &real.data[..]));
    let encode_u16 = |value: usize| -> ConnectorResult<[u8; 2]> {
        let value = u16::try_from(value).map_err(|_| ConnectorError::protocol("X11 authorization too long"))?;
        Ok(if big_endian {
            value.to_be_bytes()
        } else {
            value.to_le_bytes()
        })
    };
    let mut rewritten = header[..6].to_vec();
    rewritten.extend_from_slice(&encode_u16(new_name.len())?);
    rewritten.extend_from_slice(&encode_u16(new_data.len())?);
    rewritten.extend_from_slice(&header[10..12]);
    for field in [new_name, new_data] {
        rewritten.extend_from_slice(field);
        rewritten.resize(rewritten.len() + padded(field.len()) - field.len(), 0);
    }
    Ok(Some((rewritten, total)))
}

/// An X client connection setup (little-endian, protocol 11.0) with this authorization: what an X client
/// sends first, for tests and test servers.
pub fn x11_setup_with(cookie: &X11Cookie) -> Vec<u8> {
    let len = |field: &[u8]| u16::try_from(field.len()).unwrap_or(u16::MAX).to_le_bytes();
    let mut setup = vec![b'l', 0, 11, 0, 0, 0];
    setup.extend_from_slice(&len(cookie.protocol.as_bytes()));
    setup.extend_from_slice(&len(&cookie.data));
    setup.extend_from_slice(&[0, 0]);
    for field in [cookie.protocol.as_bytes(), &cookie.data[..]] {
        setup.extend_from_slice(field);
        setup.resize(setup.len() + padded(field.len()) - field.len(), 0);
    }
    setup
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_fake_cookie_is_replaced() {
        let fake = X11Cookie::random().expect("cookie");
        let real = X11Cookie {
            protocol: MIT_MAGIC_COOKIE.to_owned(),
            data: vec![7; 16],
        };
        let mut input = x11_setup_with(&fake);
        let setup_len = input.len();
        input.extend_from_slice(b"requests");
        for cut in [0, 11, 12, setup_len - 1] {
            assert_eq!(
                rewrite_x11_setup(&input[..cut], &fake, Some(&real)).expect("partial"),
                None
            );
        }
        let (setup, used) = rewrite_x11_setup(&input, &fake, Some(&real))
            .expect("rewrite")
            .expect("whole");
        assert_eq!((setup, used), (x11_setup_with(&real), setup_len));

        let (stripped, _) = rewrite_x11_setup(&input, &fake, None).expect("rewrite").expect("whole");
        assert_eq!(stripped, [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

        let other = X11Cookie::random().expect("cookie");
        assert!(rewrite_x11_setup(&x11_setup_with(&other), &fake, Some(&real)).is_err());
        assert!(rewrite_x11_setup(b"Xbad header!", &fake, None).is_err());
        assert!(!format!("{fake:?}").contains(&format!("{:?}", fake.data)));
    }
}
