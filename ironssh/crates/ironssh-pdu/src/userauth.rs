//! User authentication messages ([RFC 4252], and keyboard-interactive from [RFC 4256]).
//!
//! The method specific messages share numbers from 60, so [`Message`](crate::Message) decodes them as
//! [`Message::UserauthMethod`](crate::Message::UserauthMethod); decode them with the type of the current
//! method.
//!
//! [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252
//! [RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256

use core::fmt;

use ironssh_core::{Decode, DecodeResult, Encode, EncodeError, EncodeResult, NameList, ReadCursor, Size, WriteBuf};

use crate::msg;
use crate::wire::{expect_number, read_text, ssh_message};

pub const METHOD_NONE: &str = "none";
pub const METHOD_PASSWORD: &str = "password";
pub const METHOD_PUBLICKEY: &str = "publickey";
pub const METHOD_HOSTBASED: &str = "hostbased";
pub const METHOD_KEYBOARD_INTERACTIVE: &str = "keyboard-interactive";
pub const METHOD_GSSAPI_WITH_MIC: &str = "gssapi-with-mic";

/// The Kerberos V5 GSS-API mechanism, `1.2.840.113554.1.2.2`, DER-encoded (tag and length included) as
/// `gssapi-with-mic` carries mechanism OIDs.
pub const KRB5_MECHANISM_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];

/// Fields of the `password` method. `Debug` does not print the passwords.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct PasswordAuth {
    pub password: String,
    /// The new password, when answering `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`.
    pub new_password: Option<String>,
}

impl fmt::Debug for PasswordAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordAuth")
            .field("password", &"<redacted>")
            .field("new_password", &self.new_password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// The method of `SSH_MSG_USERAUTH_REQUEST` and its method specific fields. `Debug` prints no password and no data of an unknown
/// method.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthMethod {
    /// `none`: asks for the list of methods that can continue.
    None,
    Password(PasswordAuth),
    PublicKey {
        /// Public key algorithm name, such as `ssh-ed25519` or `rsa-sha2-256`.
        algorithm: String,
        /// Public key blob.
        public_key: Vec<u8>,
        /// Signature of [`UserauthRequest::signed_data`]; `None` to ask whether the key is acceptable.
        signature: Option<Vec<u8>>,
    },
    HostBased {
        algorithm: String,
        host_key: Vec<u8>,
        client_host_name: String,
        client_user_name: String,
        signature: Vec<u8>,
    },
    /// `keyboard-interactive` ([RFC 4256] section 3.1).
    ///
    /// [RFC 4256]: https://www.rfc-editor.org/rfc/rfc4256#section-3.1
    /// `gssapi-with-mic` ([RFC 4462] section 3.2): the GSS-API mechanisms the client supports, as DER-encoded
    /// OIDs.
    ///
    /// [RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462#section-3.2
    GssapiWithMic {
        mechanisms: Vec<Vec<u8>>,
    },
    KeyboardInteractive {
        /// Deprecated, should be empty.
        language_tag: String,
        submethods: String,
    },
    /// Any other method, such as `gssapi-with-mic`, with its fields undecoded.
    Other {
        name: String,
        data: Vec<u8>,
    },
}

impl fmt::Debug for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        ironssh_core::debug_variants!(
            self, f,
            {
                Self::Other { name, data } => f
                    .debug_struct("Other")
                    .field("name", name)
                    .field("data", &Size(data))
                    .finish(),
            }
            unit: [None]
            tuple: [Password]
            fields: [
                PublicKey { algorithm, public_key, signature },
                HostBased { algorithm, host_key, client_host_name, client_user_name, signature },
                GssapiWithMic { mechanisms },
                KeyboardInteractive { language_tag, submethods },
            ]
        )
    }
}

impl AuthMethod {
    pub fn name(&self) -> &str {
        match self {
            Self::None => METHOD_NONE,
            Self::Password(_) => METHOD_PASSWORD,
            Self::PublicKey { .. } => METHOD_PUBLICKEY,
            Self::HostBased { .. } => METHOD_HOSTBASED,
            Self::KeyboardInteractive { .. } => METHOD_KEYBOARD_INTERACTIVE,
            Self::GssapiWithMic { .. } => METHOD_GSSAPI_WITH_MIC,
            Self::Other { name, .. } => name,
        }
    }
}

/// `SSH_MSG_USERAUTH_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserauthRequest {
    pub user_name: String,
    /// The service to start after authentication, usually `ssh-connection`.
    pub service_name: String,
    pub method: AuthMethod,
}

impl UserauthRequest {
    pub const NUMBER: u8 = msg::USERAUTH_REQUEST;
    const NAME: &'static str = "UserauthRequest";

    /// The data signed by the `publickey` method ([RFC 4252] section 7): the session identifier followed by
    /// this request with the signature flag set and without the signature.
    ///
    /// [RFC 4252]: https://www.rfc-editor.org/rfc/rfc4252#section-7
    pub fn signed_data(&self, session_id: &[u8]) -> EncodeResult<Vec<u8>> {
        let AuthMethod::PublicKey {
            algorithm, public_key, ..
        } = &self.method
        else {
            return Err(EncodeError::invalid_field(
                Self::NAME,
                "method",
                "only the publickey method is signed",
            ));
        };
        let mut dst = WriteBuf::new();
        dst.write_string(session_id)?;
        let unsigned = Self {
            user_name: self.user_name.clone(),
            service_name: self.service_name.clone(),
            method: AuthMethod::PublicKey {
                algorithm: algorithm.clone(),
                public_key: public_key.clone(),
                signature: None,
            },
        };
        unsigned.encode_fields(&mut dst, true)?;
        Ok(dst.into_inner())
    }

    /// Writes the message; `force_signature_flag` sets the `publickey` flag to TRUE even without a signature.
    fn encode_fields(&self, dst: &mut WriteBuf, force_signature_flag: bool) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_utf8(&self.user_name)?;
        dst.write_utf8(&self.service_name)?;
        dst.write_utf8(self.method.name())?;
        match &self.method {
            AuthMethod::None => {}
            AuthMethod::Password(auth) => {
                dst.write_bool(auth.new_password.is_some());
                dst.write_utf8(&auth.password)?;
                if let Some(new_password) = &auth.new_password {
                    dst.write_utf8(new_password)?;
                }
            }
            AuthMethod::PublicKey {
                algorithm,
                public_key,
                signature,
            } => {
                dst.write_bool(force_signature_flag || signature.is_some());
                dst.write_utf8(algorithm)?;
                dst.write_string(public_key)?;
                if let Some(signature) = signature {
                    dst.write_string(signature)?;
                }
            }
            AuthMethod::HostBased {
                algorithm,
                host_key,
                client_host_name,
                client_user_name,
                signature,
            } => {
                dst.write_utf8(algorithm)?;
                dst.write_string(host_key)?;
                dst.write_utf8(client_host_name)?;
                dst.write_utf8(client_user_name)?;
                dst.write_string(signature)?;
            }
            AuthMethod::KeyboardInteractive {
                language_tag,
                submethods,
            } => {
                dst.write_utf8(language_tag)?;
                dst.write_utf8(submethods)?;
            }
            AuthMethod::GssapiWithMic { mechanisms } => {
                dst.write_u32(
                    u32::try_from(mechanisms.len())
                        .map_err(|_| EncodeError::invalid_field(Self::NAME, "mechanisms", "too many mechanisms"))?,
                );
                for mechanism in mechanisms {
                    dst.write_string(mechanism)?;
                }
            }
            AuthMethod::Other { data, .. } => dst.write_slice(data),
        }
        Ok(())
    }
}

impl Encode for UserauthRequest {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        self.encode_fields(dst, false)
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for UserauthRequest {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let user_name = src.read_utf8()?.to_owned();
        let service_name = src.read_utf8()?.to_owned();
        let method_name = src.read_utf8()?;
        let method = match method_name {
            METHOD_NONE => AuthMethod::None,
            METHOD_PASSWORD => {
                let change = src.read_bool()?;
                let password = src.read_utf8()?.to_owned();
                let new_password = if change {
                    Some(src.read_utf8()?.to_owned())
                } else {
                    None
                };
                AuthMethod::Password(PasswordAuth { password, new_password })
            }
            METHOD_PUBLICKEY => {
                let has_signature = src.read_bool()?;
                let algorithm = src.read_utf8()?.to_owned();
                let public_key = src.read_string()?.to_vec();
                let signature = if has_signature {
                    Some(src.read_string()?.to_vec())
                } else {
                    None
                };
                AuthMethod::PublicKey {
                    algorithm,
                    public_key,
                    signature,
                }
            }
            METHOD_HOSTBASED => AuthMethod::HostBased {
                algorithm: src.read_utf8()?.to_owned(),
                host_key: src.read_string()?.to_vec(),
                client_host_name: src.read_utf8()?.to_owned(),
                client_user_name: src.read_utf8()?.to_owned(),
                signature: src.read_string()?.to_vec(),
            },
            METHOD_KEYBOARD_INTERACTIVE => AuthMethod::KeyboardInteractive {
                language_tag: src.read_utf8()?.to_owned(),
                submethods: src.read_utf8()?.to_owned(),
            },
            METHOD_GSSAPI_WITH_MIC => {
                let count = src.read_u32()?;
                let mut mechanisms = Vec::new();
                for _ in 0..count {
                    mechanisms.push(src.read_string()?.to_vec());
                }
                AuthMethod::GssapiWithMic { mechanisms }
            }
            other => AuthMethod::Other {
                name: other.to_owned(),
                data: src.read_remaining().to_vec(),
            },
        };
        Ok(Self {
            user_name,
            service_name,
            method,
        })
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_FAILURE`.
    pub struct UserauthFailure = msg::USERAUTH_FAILURE;
    {
        pub authentications_that_can_continue: NameList,
        /// Whether the request succeeded but more authentication is required.
        pub partial_success: bool,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_BANNER`: text to show to the user before authentication.
    pub struct UserauthBanner = msg::USERAUTH_BANNER;
    {
        pub message: String => read_text,
        pub language_tag: String,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_PK_OK` (`publickey` method): the key is acceptable.
    pub struct UserauthPkOk = msg::USERAUTH_PK_OK;
    {
        pub algorithm: String,
        pub public_key: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_GSSAPI_RESPONSE` (`gssapi-with-mic`): the mechanism the server chose.
    pub struct UserauthGssapiResponse = msg::USERAUTH_GSSAPI_RESPONSE;
    {
        /// DER-encoded OID.
        pub mechanism: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_GSSAPI_TOKEN` (`gssapi-with-mic`): a context establishment token, either way.
    pub struct UserauthGssapiToken = msg::USERAUTH_GSSAPI_TOKEN;
    {
        pub token: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_GSSAPI_ERROR` (`gssapi-with-mic`): a GSS-API error the server reports.
    pub struct UserauthGssapiError = msg::USERAUTH_GSSAPI_ERROR;
    {
        pub major_status: u32,
        pub minor_status: u32,
        pub message: String => read_text,
        pub language_tag: String,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_GSSAPI_ERRTOK` (`gssapi-with-mic`): an error token from the peer's context.
    pub struct UserauthGssapiErrtok = msg::USERAUTH_GSSAPI_ERRTOK;
    {
        pub token: Vec<u8>,
    }
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_GSSAPI_MIC` (`gssapi-with-mic`): the MIC of [`gssapi_mic_data`].
    pub struct UserauthGssapiMic = msg::USERAUTH_GSSAPI_MIC;
    {
        pub mic: Vec<u8>,
    }
}

/// The data the client signs with GSS_GetMIC at the end of `gssapi-with-mic` ([RFC 4462] section 3.5).
///
/// [RFC 4462]: https://www.rfc-editor.org/rfc/rfc4462#section-3.5
pub fn gssapi_mic_data(session_id: &[u8], user_name: &str, service_name: &str) -> EncodeResult<Vec<u8>> {
    let mut dst = WriteBuf::new();
    dst.write_string(session_id)?;
    dst.write_u8(msg::USERAUTH_REQUEST);
    dst.write_utf8(user_name)?;
    dst.write_utf8(service_name)?;
    dst.write_utf8(METHOD_GSSAPI_WITH_MIC)?;
    Ok(dst.into_inner())
}

ssh_message! {
    /// `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ` (`password` method): the password has expired.
    pub struct UserauthPasswdChangereq = msg::USERAUTH_PASSWD_CHANGEREQ;
    {
        pub prompt: String => read_text,
        pub language_tag: String,
    }
}

/// A prompt of `SSH_MSG_USERAUTH_INFO_REQUEST`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Prompt {
    pub prompt: String,
    /// Whether the client should echo the user's input.
    pub echo: bool,
}

/// `SSH_MSG_USERAUTH_INFO_REQUEST` (`keyboard-interactive` method).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserauthInfoRequest {
    pub name: String,
    pub instruction: String,
    /// Deprecated, should be empty.
    pub language_tag: String,
    pub prompts: Vec<Prompt>,
}

impl UserauthInfoRequest {
    pub const NUMBER: u8 = msg::USERAUTH_INFO_REQUEST;
    const NAME: &'static str = "UserauthInfoRequest";
}

impl Encode for UserauthInfoRequest {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_utf8(&self.name)?;
        dst.write_utf8(&self.instruction)?;
        dst.write_utf8(&self.language_tag)?;
        dst.write_u32(count_u32(Self::NAME, self.prompts.len())?);
        for prompt in &self.prompts {
            dst.write_utf8(&prompt.prompt)?;
            dst.write_bool(prompt.echo);
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for UserauthInfoRequest {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let name = read_text(src)?;
        let instruction = read_text(src)?;
        let language_tag = src.read_utf8()?.to_owned();
        let count = src.read_u32()? as usize;
        let mut prompts = Vec::with_capacity(count.min(src.len() / 5));
        for _ in 0..count {
            prompts.push(Prompt {
                prompt: read_text(src)?,
                echo: src.read_bool()?,
            });
        }
        Ok(Self {
            name,
            instruction,
            language_tag,
            prompts,
        })
    }
}

/// `SSH_MSG_USERAUTH_INFO_RESPONSE` (`keyboard-interactive` method). `Debug` does not print the responses.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct UserauthInfoResponse {
    pub responses: Vec<String>,
}

impl UserauthInfoResponse {
    pub const NUMBER: u8 = msg::USERAUTH_INFO_RESPONSE;
    const NAME: &'static str = "UserauthInfoResponse";
}

impl fmt::Debug for UserauthInfoResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserauthInfoResponse")
            .field("responses", &format_args!("<{} redacted>", self.responses.len()))
            .finish()
    }
}

impl Encode for UserauthInfoResponse {
    fn encode(&self, dst: &mut WriteBuf) -> EncodeResult<()> {
        dst.write_u8(Self::NUMBER);
        dst.write_u32(count_u32(Self::NAME, self.responses.len())?);
        for response in &self.responses {
            dst.write_utf8(response)?;
        }
        Ok(())
    }

    fn name(&self) -> &'static str {
        Self::NAME
    }
}

impl Decode<'_> for UserauthInfoResponse {
    fn decode(src: &mut ReadCursor<'_>) -> DecodeResult<Self> {
        expect_number(src, Self::NAME, Self::NUMBER)?;
        let count = src.read_u32()? as usize;
        let mut responses = Vec::with_capacity(count.min(src.len() / 4));
        for _ in 0..count {
            responses.push(src.read_utf8()?.to_owned());
        }
        Ok(Self { responses })
    }
}

fn count_u32(context: &'static str, count: usize) -> EncodeResult<u32> {
    u32::try_from(count).map_err(|_| EncodeError::invalid_field(context, "count", "too many entries"))
}

/// Encodes the `publickey` signed data without building a request first.
pub fn publickey_signed_data(
    session_id: &[u8],
    user_name: &str,
    service_name: &str,
    algorithm: &str,
    public_key: &[u8],
) -> EncodeResult<Vec<u8>> {
    UserauthRequest {
        user_name: user_name.to_owned(),
        service_name: service_name.to_owned(),
        method: AuthMethod::PublicKey {
            algorithm: algorithm.to_owned(),
            public_key: public_key.to_vec(),
            signature: None,
        },
    }
    .signed_data(session_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::test_util::{hex, roundtrip};

    fn request(method: AuthMethod) -> UserauthRequest {
        UserauthRequest {
            user_name: "u".to_owned(),
            service_name: "ssh-connection".to_owned(),
            method,
        }
    }

    const PREFIX: &str = "32 00000001 75 0000000e 7373682d636f6e6e656374696f6e";

    #[test]
    fn none() {
        roundtrip(
            &request(AuthMethod::None),
            Some(&hex(&format!("{PREFIX} 00000004 6e6f6e65"))),
        );
    }

    #[test]
    fn password() {
        let message = request(AuthMethod::Password(PasswordAuth {
            password: "pw".to_owned(),
            new_password: None,
        }));
        roundtrip(
            &message,
            Some(&hex(&format!("{PREFIX} 00000008 70617373776f7264 00 00000002 7077"))),
        );
        let change = request(AuthMethod::Password(PasswordAuth {
            password: "pw".to_owned(),
            new_password: Some("new".to_owned()),
        }));
        roundtrip(
            &change,
            Some(&hex(&format!(
                "{PREFIX} 00000008 70617373776f7264 01 00000002 7077 00000003 6e6577"
            ))),
        );
        let debug = format!("{change:?}");
        assert!(!debug.contains("pw") && !debug.contains("new\""), "{debug}");
    }

    #[test]
    fn publickey() {
        let query = request(AuthMethod::PublicKey {
            algorithm: "ssh-ed25519".to_owned(),
            public_key: vec![0xaa, 0xbb],
            signature: None,
        });
        let query_bytes = roundtrip(
            &query,
            Some(&hex(&format!(
                "{PREFIX} 00000009 7075626c69636b6579 00 0000000b 7373682d65643235353139 00000002 aabb"
            ))),
        );

        let signed = query.signed_data(&[1, 2, 3]).unwrap();
        let mut expected = hex("00000003 010203");
        let mut with_flag = query_bytes;
        let flag = with_flag.len() - (4 + 11) - (4 + 2) - 1;
        with_flag[flag] = 1;
        expected.extend(with_flag);
        assert_eq!(signed, expected);
        assert_eq!(
            publickey_signed_data(&[1, 2, 3], "u", "ssh-connection", "ssh-ed25519", &[0xaa, 0xbb]).unwrap(),
            signed
        );

        let mut signed_request = query;
        if let AuthMethod::PublicKey { signature, .. } = &mut signed_request.method {
            *signature = Some(vec![0xcc]);
        }
        let bytes = roundtrip(&signed_request, None);
        assert!(bytes.ends_with(&hex("00000002 aabb 00000001 cc")));
        assert!(request(AuthMethod::None).signed_data(&[]).is_err());
    }

    #[test]
    fn other_methods() {
        roundtrip(
            &request(AuthMethod::KeyboardInteractive {
                language_tag: String::new(),
                submethods: String::new(),
            }),
            None,
        );
        roundtrip(
            &request(AuthMethod::HostBased {
                algorithm: "ssh-ed25519".to_owned(),
                host_key: vec![1],
                client_host_name: "h".to_owned(),
                client_user_name: "u".to_owned(),
                signature: vec![2],
            }),
            None,
        );
        let other = request(AuthMethod::Other {
            name: "gssapi-keyex".to_owned(),
            data: hex("00000001 00000002 0605"),
        });
        roundtrip(&other, None);
        assert_eq!(other.method.name(), "gssapi-keyex");
    }

    #[test]
    fn replies() {
        roundtrip(
            &UserauthFailure {
                authentications_that_can_continue: NameList::from(["publickey", "password"]),
                partial_success: false,
            },
            Some(&hex("33 00000012 7075626c69636b65792c70617373776f7264 00")),
        );
        roundtrip(
            &UserauthBanner {
                message: "hello\r\n".to_owned(),
                language_tag: String::new(),
            },
            None,
        );
        roundtrip(
            &UserauthRequest {
                user_name: "alice".to_owned(),
                service_name: "ssh-connection".to_owned(),
                method: AuthMethod::GssapiWithMic {
                    mechanisms: vec![KRB5_MECHANISM_OID.to_vec()],
                },
            },
            Some(&hex(concat!(
                "32 00000005 616c696365 0000000e 7373682d636f6e6e656374696f6e",
                " 0000000f 6773736170692d776974682d6d6963",
                " 00000001 0000000b 06092a864886f712010202",
            ))),
        );
        roundtrip(
            &UserauthGssapiToken {
                token: vec![0x60, 1, 2],
            },
            Some(&hex("3d 00000003 600102")),
        );
        roundtrip(
            &UserauthGssapiError {
                major_status: 0xd0000,
                minor_status: 5,
                message: "no".to_owned(),
                language_tag: String::new(),
            },
            None,
        );
        roundtrip(
            &UserauthGssapiResponse {
                mechanism: KRB5_MECHANISM_OID.to_vec(),
            },
            None,
        );
        roundtrip(&UserauthGssapiErrtok { token: vec![9] }, None);
        roundtrip(&UserauthGssapiMic { mic: vec![4, 4] }, Some(&hex("42 00000002 0404")));
        assert_eq!(
            gssapi_mic_data(&[0xaa], "u", "s").unwrap(),
            [0, 0, 0, 1, 0xaa, 50, 0, 0, 0, 1, b'u', 0, 0, 0, 1, b's', 0, 0, 0, 15]
                .into_iter()
                .chain(*b"gssapi-with-mic")
                .collect::<Vec<u8>>()
        );
        roundtrip(
            &UserauthPkOk {
                algorithm: "ssh-ed25519".to_owned(),
                public_key: vec![1, 2],
            },
            None,
        );
        roundtrip(
            &UserauthPasswdChangereq {
                prompt: "expired".to_owned(),
                language_tag: String::new(),
            },
            None,
        );
    }

    #[test]
    fn keyboard_interactive() {
        let request = UserauthInfoRequest {
            name: String::new(),
            instruction: String::new(),
            language_tag: String::new(),
            prompts: vec![Prompt {
                prompt: "Password: ".to_owned(),
                echo: false,
            }],
        };
        roundtrip(
            &request,
            Some(&hex(
                "3c 00000000 00000000 00000000 00000001 0000000a 50617373776f72643a20 00",
            )),
        );
        let response = UserauthInfoResponse {
            responses: vec!["secret".to_owned()],
        };
        roundtrip(&response, Some(&hex("3d 00000001 00000006 736563726574")));
        assert!(!format!("{response:?}").contains("secret"));
    }
}
