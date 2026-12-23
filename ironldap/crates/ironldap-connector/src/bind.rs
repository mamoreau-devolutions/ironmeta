//! The bind exchange ([RFC 4511] 4.2): anonymous, simple, SASL `GSS-SPNEGO` and `GSSAPI`, and Sicily NTLM binds.
//!
//! [RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511

use std::sync::Arc;

use ironldap_pdu::{Authentication, BindRequest, BindResponse, LdapResult, ResultCode};
use sspi::network_client::NetworkClient;

use crate::config::{Credentials, SaslMechanism, SaslOptions, SecurityLayer};
use crate::network::{AsyncNetworkClient, now};
use crate::sasl::{DEFAULT_MAX_BUFFER, SaslLayer, peer_max_buffer};
use crate::sspi_auth::{Mechanism, SspiSession};
use crate::{ConnectorError, ConnectorResult};

/// The SASL mechanism of SSPI binds ([MS-ADTS] 3.1.1.3.4.5.2).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
pub const GSS_SPNEGO: &str = "GSS-SPNEGO";

/// The Kerberos SASL mechanism ([RFC 4752]).
///
/// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
pub const GSSAPI: &str = "GSSAPI";

/// Security layers of the `GSSAPI` negotiation ([RFC 4752] 3.3).
///
/// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
const LAYER_NONE: u8 = 1;
const LAYER_CONFIDENTIALITY: u8 = 4;

/// What the driver does next.
#[derive(Debug)]
pub enum BindStep {
    /// Send this bind request, in a new message, and pass the response to [`Bind::handle_response`].
    Send(BindRequest),
    /// The bind succeeded.
    Done(Bound),
}

/// A successful bind.
#[derive(Debug)]
pub struct Bound {
    /// The server's final result.
    pub result: LdapResult,
    /// The SASL security layer that protects every message from now on, in both directions; `None` without one.
    pub security_layer: Option<SaslLayer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Initial,
    AwaitingResponse,
    Done,
}

/// Where a `GSSAPI` bind stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GssapiPhase {
    /// Establishing the Kerberos context.
    Context,
    /// The context is established: the server's next token offers the security layers.
    AwaitingOffer,
    /// The client chose a security layer; the server's next answer ends the bind.
    /// `max_send` is the largest SASL buffer the server accepts.
    LayerChosen { max_send: Option<usize> },
}

/// The Sicily package name of NTLM ([MS-ADTS] 5.1.1.1.3).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
pub const SICILY_NTLM: &str = "NTLM";

/// The SASL mechanism that takes the identity the transport established, such as a TLS client certificate
/// ([RFC 4422] appendix A).
///
/// [RFC 4422]: https://www.rfc-editor.org/rfc/rfc4422
pub const EXTERNAL: &str = "EXTERNAL";

#[derive(Debug)]
enum Method {
    Request(Option<BindRequest>),
    /// Sicily NTLM: the NEGOTIATE request, then (`responded`) the AUTHENTICATE one.
    Sicily {
        sspi: Box<SspiSession>,
        security_layer: SecurityLayer,
        responded: bool,
    },
    Sasl {
        sspi: Box<SspiSession>,
        security_layer: SecurityLayer,
        mechanism: SaslMechanism,
        phase: GssapiPhase,
    },
}

/// Client side of the bind exchange.
///
/// The driver assigns the message ids and sends the requests like any other message: through the security layer
/// of an earlier bind, if there is one. Active Directory accepts a new bind on a connection with a security layer
/// only when its rootDSE lists `LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID` ([MS-ADTS] 5.1.1.1.2).
///
/// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
#[derive(Debug)]
pub struct Bind {
    method: Method,
    state: State,
}

impl Bind {
    /// An anonymous bind (empty name and password).
    pub fn anonymous() -> Self {
        Self::request(BindRequest::anonymous())
    }

    /// A simple bind with a DN (or, with Active Directory, a UPN or `DOMAIN\user`) and a password. Send it only on
    /// a TLS connection: the password goes in clear.
    pub fn simple(name: impl Into<String>, password: impl Into<Vec<u8>>) -> ConnectorResult<Self> {
        let password = password.into();
        if password.is_empty() {
            // An unauthenticated bind ([RFC 4513] 5.1.2): servers treat it as anonymous, which hides a missing
            // password.
            return Err(ConnectorError::config("a simple bind needs a password"));
        }
        Ok(Self::request(BindRequest::simple(name, password)))
    }

    /// A SASL bind through sspi-rs (`GSS-SPNEGO` or `GSSAPI`, as `options.mechanism` says), to the server
    /// `server_name` (the host name in the default SPN, `ldap/<server_name>`). `network` reaches the KDC for Kerberos, such as [`KdcClient`](crate::KdcClient).
    pub fn sasl(
        credentials: &Credentials,
        server_name: &str,
        options: &SaslOptions,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        let target = credentials.spn.clone().unwrap_or_else(|| format!("ldap/{server_name}"));
        let sspi = SspiSession::new(
            credentials,
            target,
            &options.client_name,
            options.security_layer == SecurityLayer::Seal,
            match options.mechanism {
                SaslMechanism::GssSpnego => Mechanism::Spnego,
                SaslMechanism::Gssapi => Mechanism::Kerberos,
            },
            options.channel_bindings.as_deref(),
            network,
        )?;
        Ok(Self {
            method: Method::Sasl {
                sspi: Box::new(sspi),
                security_layer: options.security_layer,
                mechanism: options.mechanism,
                phase: GssapiPhase::Context,
            },
            state: State::Initial,
        })
    }

    /// A Sicily NTLM bind ([MS-ADTS] 5.1.1.1.3), Active Directory's legacy NTLM bind without SASL or SPNEGO.
    /// `options.security_layer` and `options.channel_bindings` apply as for SASL; the mechanism is ignored.
    /// `server_name` gives the target name, `ldap/<server_name>`, unless the credentials set an SPN.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub fn sicily(
        credentials: &Credentials,
        server_name: &str,
        options: &SaslOptions,
        network: Arc<dyn NetworkClient + Send + Sync>,
    ) -> ConnectorResult<Self> {
        let target = credentials.spn.clone().unwrap_or_else(|| format!("ldap/{server_name}"));
        let sspi = SspiSession::new(
            credentials,
            target,
            &options.client_name,
            options.security_layer == SecurityLayer::Seal,
            Mechanism::Ntlm,
            options.channel_bindings.as_deref(),
            network,
        )?;
        Ok(Self {
            method: Method::Sicily {
                sspi: Box::new(sspi),
                security_layer: options.security_layer,
                responded: false,
            },
            state: State::Initial,
        })
    }

    /// A SASL `EXTERNAL` bind ([RFC 4513] 5.2.3): the server authenticates the client with the TLS client
    /// certificate. `authorization_id` asks for another identity (`dn:...` or `u:...`); `None` takes the
    /// certificate's.
    ///
    /// [RFC 4513]: https://www.rfc-editor.org/rfc/rfc4513
    pub fn external(authorization_id: Option<&str>) -> Self {
        Self::request(BindRequest::sasl(
            EXTERNAL,
            authorization_id.map(|id| id.as_bytes().to_vec()),
        ))
    }

    fn request(request: BindRequest) -> Self {
        Self {
            method: Method::Request(Some(request)),
            state: State::Initial,
        }
    }

    /// `true` when a step may block: run it outside an async executor. It is so for Kerberos, which talks to the KDC,
    /// and for the system library, also with NTLM: the steps of an account wait for one another there. Creating
    /// a bind may block too then ([`Credentials::uses_system_library`]).
    pub fn may_block(&self) -> bool {
        match &self.method {
            Method::Sasl { sspi, .. } | Method::Sicily { sspi, .. } => sspi.may_block(),
            Method::Request(_) => false,
        }
    }

    /// The first bind request.
    ///
    /// This may block ([`Bind::may_block`]). [`Bind::start_async`] does not for sspi-rs's Kerberos.
    pub fn start(&mut self) -> ConnectorResult<BindRequest> {
        now(self.start_with(None)).unwrap_or_else(|| Err(pending()))
    }

    /// [`Bind::start`], with sspi-rs's network requests (Kerberos) sent through `network`, asynchronously: the
    /// path of runtimes that must not block, such as a browser's.
    pub async fn start_async(&mut self, network: &dyn AsyncNetworkClient) -> ConnectorResult<BindRequest> {
        self.start_with(Some(network)).await
    }

    async fn start_with(&mut self, network: Option<&dyn AsyncNetworkClient>) -> ConnectorResult<BindRequest> {
        if self.state != State::Initial {
            return Err(ConnectorError::InvalidState("the bind already started"));
        }
        let request = match &mut self.method {
            Method::Request(request) => request.take().ok_or(ConnectorError::InvalidState("no bind request"))?,
            Method::Sasl { sspi, mechanism, .. } => {
                let token = sspi.step(None, network).await?;
                BindRequest::sasl(mechanism.name(), Some(token))
            }
            Method::Sicily { sspi, .. } => BindRequest {
                version: 3,
                name: String::from(SICILY_NTLM),
                authentication: Authentication::SicilyNegotiate(sspi.step(None, network).await?),
            },
        };
        self.state = State::AwaitingResponse;
        Ok(request)
    }

    /// Handles the response to the last request.
    ///
    /// This may block ([`Bind::may_block`]). [`Bind::handle_response_async`] does not for sspi-rs's Kerberos.
    pub fn handle_response(&mut self, response: BindResponse) -> ConnectorResult<BindStep> {
        now(self.handle_response_with(response, None)).unwrap_or_else(|| Err(pending()))
    }

    /// [`Bind::handle_response`], with sspi-rs's network requests (Kerberos) sent through `network`,
    /// asynchronously.
    pub async fn handle_response_async(
        &mut self,
        response: BindResponse,
        network: &dyn AsyncNetworkClient,
    ) -> ConnectorResult<BindStep> {
        self.handle_response_with(response, Some(network)).await
    }

    /// Whether `response`, not yet given to [`Bind::handle_response`], ends the bind at the server, and with it the
    /// security layer in effect: not `saslBindInProgress`, nor the success that carries a Sicily challenge.
    pub fn is_final_response(&self, response: &BindResponse) -> bool {
        let code = response.result.result_code;
        let challenge = matches!(&self.method, Method::Sicily { responded: false, .. }) && code == ResultCode::SUCCESS;
        code != ResultCode::SASL_BIND_IN_PROGRESS && !challenge
    }

    async fn handle_response_with(
        &mut self,
        response: BindResponse,
        network: Option<&dyn AsyncNetworkClient>,
    ) -> ConnectorResult<BindStep> {
        if self.state != State::AwaitingResponse {
            return Err(ConnectorError::InvalidState(
                "no bind request is waiting for a response",
            ));
        }
        let BindResponse {
            result,
            server_sasl_creds,
        } = response;
        let code = result.result_code;

        if let Method::Sicily { sspi, responded, .. } = &mut self.method {
            if code != ResultCode::SUCCESS {
                self.state = State::Done;
                return Err(refused(result));
            }
            if !*responded {
                // The CHALLENGE sits where matchedDN is.
                let challenge = BindResponse {
                    result,
                    server_sasl_creds,
                };
                let token = sspi
                    .step(Some(challenge.sicily_server_creds()), network)
                    .await
                    .inspect_err(|_| self.state = State::Done)?;
                *responded = true;
                return Ok(BindStep::Send(BindRequest {
                    version: 3,
                    name: String::new(),
                    authentication: Authentication::SicilyResponse(token),
                }));
            }
            self.state = State::Done;
            let Method::Sicily {
                sspi, security_layer, ..
            } = core::mem::replace(&mut self.method, Method::Request(None))
            else {
                return Err(ConnectorError::InvalidState("not a Sicily bind"));
            };
            let security_layer = match security_layer {
                SecurityLayer::None => None,
                SecurityLayer::Seal => Some(SaslLayer::new(sspi)),
            };
            return Ok(BindStep::Done(Bound { result, security_layer }));
        }

        let Method::Sasl {
            sspi,
            security_layer,
            mechanism,
            phase,
        } = &mut self.method
        else {
            self.state = State::Done;
            return if code == ResultCode::SUCCESS {
                Ok(BindStep::Done(Bound {
                    result,
                    security_layer: None,
                }))
            } else {
                Err(refused(result))
            };
        };

        if code == ResultCode::SASL_BIND_IN_PROGRESS {
            let server_token = server_sasl_creds.unwrap_or_default();
            let token = match mechanism {
                SaslMechanism::GssSpnego => spnego_continue(sspi, &server_token, network).await,
                SaslMechanism::Gssapi => gssapi_continue(sspi, phase, *security_layer, &server_token, network).await,
            }
            .inspect_err(|_| self.state = State::Done)?;
            return Ok(BindStep::Send(BindRequest::sasl(mechanism.name(), Some(token))));
        }

        self.state = State::Done;
        if code != ResultCode::SUCCESS {
            return Err(refused(result));
        }
        if *mechanism == SaslMechanism::Gssapi {
            let GssapiPhase::LayerChosen { max_send } = *phase else {
                return Err(ConnectorError::protocol(
                    "the server accepted the GSSAPI bind before the security layer negotiation",
                ));
            };
            let Method::Sasl {
                sspi, security_layer, ..
            } = core::mem::replace(&mut self.method, Method::Request(None))
            else {
                return Err(ConnectorError::InvalidState("not a SASL bind"));
            };
            let security_layer = match security_layer {
                SecurityLayer::None => None,
                SecurityLayer::Seal => Some(SaslLayer::new(sspi).with_max_send(max_send)),
            };
            return Ok(BindStep::Done(Bound { result, security_layer }));
        }
        // The final token (SPNEGO accept-completed with mechListMIC, Kerberos AP-REP) completes the context.
        if let Some(token) = server_sasl_creds.filter(|t| !t.is_empty())
            && !sspi.is_complete()
        {
            sspi.step(Some(&token), network).await?;
        }

        let Method::Sasl {
            sspi, security_layer, ..
        } = core::mem::replace(&mut self.method, Method::Request(None))
        else {
            return Err(ConnectorError::InvalidState("not a SASL bind"));
        };
        // Without integrity (no security layer, over TLS), Windows ends SPNEGO with accept-completed and no
        // mechListMIC, which is optional when the client's preferred mechanism was chosen ([RFC 4178] 5): sspi
        // completes the context then.
        //
        // [RFC 4178]: https://www.rfc-editor.org/rfc/rfc4178
        if !sspi.is_complete() {
            return Err(ConnectorError::protocol(
                "the server accepted the SASL bind before the security context completed",
            ));
        }
        let security_layer = match security_layer {
            SecurityLayer::None => None,
            SecurityLayer::Seal => Some(SaslLayer::new(sspi)),
        };
        Ok(BindStep::Done(Bound { result, security_layer }))
    }
}

/// The next `GSS-SPNEGO` token.
async fn spnego_continue(
    sspi: &mut SspiSession,
    server_token: &[u8],
    network: Option<&dyn AsyncNetworkClient>,
) -> ConnectorResult<Vec<u8>> {
    if sspi.is_complete() {
        return Err(ConnectorError::protocol(
            "the server continues a SASL bind whose security context is complete",
        ));
    }
    sspi.step(Some(server_token), network).await
}

/// The next `GSSAPI` response ([RFC 4752] 3.1): the context tokens, an empty response once the context is
/// established, then the wrapped choice of security layer.
///
/// [RFC 4752]: https://www.rfc-editor.org/rfc/rfc4752
async fn gssapi_continue(
    sspi: &mut SspiSession,
    phase: &mut GssapiPhase,
    security_layer: SecurityLayer,
    server_token: &[u8],
    network: Option<&dyn AsyncNetworkClient>,
) -> ConnectorResult<Vec<u8>> {
    match *phase {
        GssapiPhase::Context => {
            let token = sspi.step(Some(server_token), network).await?;
            if sspi.is_complete() {
                *phase = GssapiPhase::AwaitingOffer;
            }
            Ok(token)
        }
        GssapiPhase::AwaitingOffer => {
            // Signed, and not encrypted ([RFC 4752] 3.2).
            let offer = sspi.unwrap_signed(server_token)?;
            let offer = <[u8; 4]>::try_from(offer.as_slice())
                .map_err(|_| ConnectorError::protocol(format!("GSSAPI layer offer of {} bytes", offer.len())))?;
            let [offered, ..] = offer;
            let (layer, max) = match security_layer {
                SecurityLayer::Seal => (LAYER_CONFIDENTIALITY, u32::try_from(DEFAULT_MAX_BUFFER).unwrap_or(0)),
                SecurityLayer::None => (LAYER_NONE, 0),
            };
            if offered & layer == 0 {
                return Err(ConnectorError::protocol(format!(
                    "the server does not offer the {security_layer:?} security layer (it offers 0x{offered:02x})"
                )));
            }
            let mut answer = max.to_be_bytes();
            answer[0] = layer;
            *phase = GssapiPhase::LayerChosen {
                max_send: peer_max_buffer(offer),
            };
            sspi.seal(&answer)
        }
        GssapiPhase::LayerChosen { .. } => Err(ConnectorError::protocol(
            "the server continues the GSSAPI bind after the security layer negotiation",
        )),
    }
}

/// A blocking step whose future was not ready: a network client that is not blocking.
fn pending() -> ConnectorError {
    ConnectorError::InvalidState("a blocking bind step did not complete")
}

fn refused(result: LdapResult) -> ConnectorError {
    ConnectorError::Refused {
        operation: "bind",
        result,
    }
}

#[cfg(test)]
mod tests {
    use ironldap_pdu::Authentication;

    use super::*;
    use crate::{KdcClient, SspiPackage};

    fn response(code: ResultCode, creds: Option<&[u8]>) -> BindResponse {
        BindResponse {
            result: LdapResult::new(code, ""),
            server_sasl_creds: creds.map(<[u8]>::to_vec),
        }
    }

    #[test]
    fn simple_bind() {
        let mut bind = Bind::simple("cn=admin,dc=example,dc=com", "secret").unwrap();
        assert!(!bind.may_block());
        let request = bind.start().unwrap();
        assert!(matches!(request.authentication, Authentication::Simple(ref p) if p == b"secret"));
        assert!(bind.start().is_err());
        let BindStep::Done(bound) = bind.handle_response(response(ResultCode::SUCCESS, None)).unwrap() else {
            panic!("expected the end of the bind");
        };
        assert!(bound.security_layer.is_none());
        assert!(bind.handle_response(response(ResultCode::SUCCESS, None)).is_err());

        assert!(Bind::simple("cn=admin", "").is_err());
    }

    #[test]
    fn refused_bind() {
        let mut bind = Bind::anonymous();
        assert_eq!(bind.start().unwrap(), BindRequest::anonymous());
        let error = bind
            .handle_response(response(ResultCode::INVALID_CREDENTIALS, None))
            .unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::INVALID_CREDENTIALS));
        assert!(error.to_string().contains("invalidCredentials"), "{error}");
    }

    fn ntlm_bind() -> Bind {
        let credentials = Credentials::new("CONTOSO\\alice", "password").with_package(SspiPackage::Ntlm);
        Bind::sasl(
            &credentials,
            "dc.contoso.com",
            &SaslOptions::default(),
            Arc::new(KdcClient),
        )
        .unwrap()
    }

    #[test]
    fn sasl_first_request() {
        let mut bind = ntlm_bind();
        assert!(!bind.may_block());
        let request = bind.start().unwrap();
        let Authentication::Sasl(sasl) = &request.authentication else {
            panic!("expected a SASL bind");
        };
        assert_eq!(sasl.mechanism, GSS_SPNEGO);
        assert_eq!(sasl.credentials.as_ref().and_then(|c| c.first()), Some(&0x60));
        assert!(request.name.is_empty());
    }

    #[test]
    fn gssapi_is_kerberos_only() {
        let credentials = Credentials::new("CONTOSO\\alice", "password").with_package(SspiPackage::Ntlm);
        let options = SaslOptions {
            mechanism: SaslMechanism::Gssapi,
            ..SaslOptions::default()
        };
        let error = Bind::sasl(&credentials, "dc.contoso.com", &options, Arc::new(KdcClient)).unwrap_err();
        assert!(matches!(error, ConnectorError::Config(_)), "{error}");
        assert_eq!(SaslMechanism::Gssapi.name(), GSSAPI);
        assert_eq!(SaslMechanism::GssSpnego.name(), GSS_SPNEGO);
    }

    #[test]
    fn sasl_protocol_errors() {
        // Success before the context completes.
        let mut bind = ntlm_bind();
        bind.start().unwrap();
        let error = bind.handle_response(response(ResultCode::SUCCESS, None)).unwrap_err();
        assert!(matches!(error, ConnectorError::Protocol(_)), "{error}");

        // A garbage challenge.
        let mut bind = ntlm_bind();
        bind.start().unwrap();
        assert!(
            bind.handle_response(response(
                ResultCode::SASL_BIND_IN_PROGRESS,
                Some(&[0xA1, 0x03, 0x30, 0x01, 0x00])
            ))
            .is_err()
        );
        assert!(bind.handle_response(response(ResultCode::SUCCESS, None)).is_err());

        // The server's refusal comes back as such.
        let mut bind = ntlm_bind();
        bind.start().unwrap();
        let error = bind
            .handle_response(response(ResultCode::STRONGER_AUTH_REQUIRED, None))
            .unwrap_err();
        assert_eq!(error.result_code(), Some(ResultCode::STRONGER_AUTH_REQUIRED));
    }

    /// The success that carries a Sicily challenge does not end the bind, nor the security layer in effect.
    #[test]
    fn a_sicily_challenge_is_not_the_end() {
        let answer = |code: ResultCode| BindResponse {
            result: LdapResult::new(code, ""),
            server_sasl_creds: None,
        };
        let credentials = Credentials::new("EXAMPLE\\user", "password").with_package(SspiPackage::Ntlm);
        let network = Arc::new(KdcClient);
        let mut sicily = Bind::sicily(&credentials, "server", &SaslOptions::default(), network).unwrap();
        sicily.start().unwrap();
        assert!(!sicily.is_final_response(&answer(ResultCode::SUCCESS)));
        assert!(sicily.is_final_response(&answer(ResultCode::INVALID_CREDENTIALS)));
        let anonymous = Bind::anonymous();
        assert!(anonymous.is_final_response(&answer(ResultCode::SUCCESS)));
        assert!(!anonymous.is_final_response(&answer(ResultCode::SASL_BIND_IN_PROGRESS)));
    }

    /// As the system library does with Kerberos: a message says whether it is encrypted, and `unwrap` refuses it when it
    /// is only signed.
    #[cfg(windows)]
    struct SystemKerberos;

    #[cfg(windows)]
    impl crate::sspi_auth::SystemContext for SystemKerberos {
        fn step(&mut self, server_token: Option<&[u8]>) -> Result<system_sspi::Step, system_sspi::Error> {
            Ok(system_sspi::Step {
                token: Vec::new(),
                complete: server_token.is_some(),
            })
        }

        fn wrap(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, system_sspi::Error> {
            Ok([b"sealed:", plaintext].concat())
        }

        fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>, system_sspi::Error> {
            let data = token.strip_prefix(b"sealed:");
            data.map(<[u8]>::to_vec).ok_or(system_sspi::Error::NotEncrypted)
        }

        fn unwrap_signed(&mut self, token: &[u8]) -> Result<Vec<u8>, system_sspi::Error> {
            let data = token.strip_prefix(b"signed:");
            data.map_or_else(|| self.unwrap(token), |data| Ok(data.to_vec()))
        }
    }

    /// The offer of a `GSSAPI` bind is only signed; the messages of the layer never are.
    #[cfg(windows)]
    #[test]
    fn gssapi_offer_is_signed() {
        for (security_layer, choice) in [(SecurityLayer::None, 1), (SecurityLayer::Seal, 4)] {
            for offer in [b"signed:\x05\0\x40\0", b"sealed:\x05\0\x40\0"] {
                let sspi = SspiSession::from_system(
                    Box::new(SystemKerberos),
                    String::from("ldap/dc.contoso.com"),
                    Arc::new(KdcClient),
                );
                let mut bind = Bind {
                    method: Method::Sasl {
                        sspi: Box::new(sspi),
                        security_layer,
                        mechanism: SaslMechanism::Gssapi,
                        phase: GssapiPhase::Context,
                    },
                    state: State::Initial,
                };
                bind.start().unwrap();
                let in_progress = |token| response(ResultCode::SASL_BIND_IN_PROGRESS, Some(token));
                bind.handle_response(in_progress(b"AP-REP")).unwrap();
                let BindStep::Send(request) = bind.handle_response(in_progress(offer)).unwrap() else {
                    panic!("expected the choice of a layer");
                };
                let Authentication::Sasl(sasl) = request.authentication else {
                    panic!("expected a SASL bind");
                };
                let answer = sasl.credentials.unwrap();
                assert_eq!(answer.strip_prefix(b"sealed:").unwrap()[0], choice);

                let BindStep::Done(bound) = bind.handle_response(response(ResultCode::SUCCESS, None)).unwrap() else {
                    panic!("expected the end of the bind");
                };
                assert_eq!(bound.security_layer.is_some(), security_layer == SecurityLayer::Seal);
                if let Some(mut layer) = bound.security_layer {
                    assert_eq!(layer.unwrap(b"\0\0\0\x0bsealed:data").unwrap(), b"data");
                    let error = layer.unwrap(b"\0\0\0\x0bsigned:data").unwrap_err();
                    assert!(error.to_string().contains("not encrypted"), "{error}");
                }
            }
        }
    }
}
