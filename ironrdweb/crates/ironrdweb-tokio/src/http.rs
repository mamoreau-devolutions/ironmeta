use core::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ironrdweb_core::{Http, Request, Response};
use ironwmi_tokio::{AuthPackage, Credentials, KdcProxyConfig};
use ironwmi_winrm::HttpSecurity;
use ironwmi_winrm::http::{Reply, base64_encode};
use ironwmi_winrm::sspi::network_client::NetworkClient;

use crate::connection::{Connection, host};
use crate::{HttpError, Result, tls};

/// NTLM takes two, Kerberos one or two.
const MAX_LOGIN_STEPS: usize = 8;

#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    /// Certificates (PEM, or one in DER) that are trusted besides those of the system.
    pub ca_certificate: Option<Vec<u8>>,
    /// Trusts only [`ca_certificate`](Self::ca_certificate).
    pub exclude_system_roots: bool,
    /// Takes any certificate: whoever is on the way can be the server. For tests.
    pub trust_server_certificate: bool,
}

#[derive(Clone)]
pub struct HttpConfig {
    /// `None` when a cookie logs in, or nothing does.
    pub credentials: Option<Credentials>,
    pub tls: TlsOptions,
    /// How to reach a KDC proxy, when that is the KDC of the credentials. It is trusted as the server is, unless this says
    /// otherwise.
    pub kdc_proxy: KdcProxyConfig,
    /// For one request, its login included.
    pub timeout: Duration,
    pub user_agent: String,
}

impl HttpConfig {
    pub fn new(credentials: Credentials) -> Self {
        Self {
            credentials: Some(credentials),
            ..Self::default()
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            credentials: None,
            tls: TlsOptions::default(),
            kdc_proxy: KdcProxyConfig::default(),
            timeout: Duration::from_secs(30),
            user_agent: "ironrdweb".to_owned(),
        }
    }
}

impl fmt::Debug for HttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpConfig")
            .field("timeout", &self.timeout)
            .field("user_agent", &self.user_agent)
            .finish_non_exhaustive()
    }
}

/// HTTP/1.1 with Windows authentication, bound to the TLS connection. One connection is kept for the next request; several
/// requests at the same time have one each.
pub struct TokioHttp {
    config: HttpConfig,
    tls: Arc<rustls::ClientConfig>,
    network: Arc<dyn NetworkClient + Send + Sync>,
    idle: Mutex<Option<Connection>>,
}

impl fmt::Debug for TokioHttp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokioHttp")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TokioHttp {
    /// The current Windows user, when the credentials stand for that, is the user of this thread.
    pub fn new(mut config: HttpConfig) -> Result<Self> {
        if !config.user_agent.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            let reason = std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the user agent has special characters",
            );
            return Err(HttpError::Io(reason));
        }
        let tls = tls::client_config(&config.tls).map_err(HttpError::Tls)?;
        config.credentials = config.credentials.map(Credentials::with_current_logon);
        let mut kdc_proxy = config.kdc_proxy.clone();
        if kdc_proxy.tls.is_none() && kdc_proxy.ca_certificate.is_none() {
            kdc_proxy.tls = Some(Arc::clone(&tls));
        }
        Ok(Self {
            network: kdc_proxy.network_client(),
            config,
            tls,
            idle: Mutex::new(None),
        })
    }

    async fn send(&self, request: &Request) -> Result<Reply> {
        // Only connections to the host of the feed are kept: another host never gets one that somebody logged in on.
        let kept = request
            .allow_credentials
            .then(|| self.idle.lock().unwrap_or_else(PoisonError::into_inner).take())
            .flatten()
            .filter(|connection| connection.is_to(&request.url));
        let mut received = false;
        let first = match kept {
            Some(mut connection) => match self.get(&mut connection, request, None, &mut received).await {
                Ok(reply) => Some((connection, reply)),
                // The server closed it meanwhile. Asking again changes nothing there.
                Err(_) if !received => None,
                Err(error) => return Err(error),
            },
            None => None,
        };
        let (mut connection, mut reply) = match first {
            Some(first) => first,
            None => {
                let mut connection = Connection::open(&request.url, &self.tls).await?;
                let reply = self.get(&mut connection, request, None, &mut received).await?;
                (connection, reply)
            }
        };
        if reply.status == 401
            && request.allow_credentials
            && let Some(credentials) = &self.config.credentials
            && let Some((scheme, credentials)) = choose(&reply, credentials)
        {
            if !reply.reusable {
                connection = Connection::open(&request.url, &self.tls).await?;
            }
            reply = self.log_in(&mut connection, request, scheme, credentials).await?;
        }
        if reply.reusable && request.allow_credentials {
            *self.idle.lock().unwrap_or_else(PoisonError::into_inner) = Some(connection);
        }
        Ok(reply)
    }

    async fn get(
        &self,
        connection: &mut Connection,
        request: &Request,
        authorization: Option<&str>,
        received: &mut bool,
    ) -> Result<Reply> {
        connection
            .get(request, &self.config.user_agent, authorization, received)
            .await
    }

    /// The exchange of tokens, on one connection ([RFC 4559]). A 401 in the end is the server's no.
    ///
    /// [RFC 4559]: https://www.rfc-editor.org/rfc/rfc4559
    async fn log_in(
        &self,
        connection: &mut Connection,
        request: &Request,
        scheme: &'static str,
        credentials: Credentials,
    ) -> Result<Reply> {
        let (spn, certificate) = (format!("HTTP/{}", host(&request.url)), connection.certificate.clone());
        let mut security = blocking(move || {
            let mut security = HttpSecurity::new(&credentials, spn)?;
            if let Some(certificate) = certificate {
                security.bind_to_certificate(&certificate);
            }
            Ok(security)
        })
        .await?;
        let mut server_token = None;
        for _ in 0..MAX_LOGIN_STEPS {
            let token;
            (security, token) = self.step(security, server_token).await?;
            let authorization = format!("{scheme} {}", base64_encode(&token));
            let reply = self.get(connection, request, Some(&authorization), &mut false).await?;
            server_token = reply.token(scheme);
            if reply.status == 401 {
                if security.is_complete() || server_token.is_none() {
                    return Ok(reply);
                }
                if !reply.reusable {
                    return Err(HttpError::Login {
                        reason: "the server closes the connection in the middle of it",
                    });
                }
                continue;
            }
            if server_token.is_some() && !security.is_complete() {
                (security, _) = self.step(security, server_token).await?;
            }
            if !security.is_complete() {
                return Err(HttpError::Login {
                    reason: "the server did not prove who it is",
                });
            }
            return Ok(reply);
        }
        Err(HttpError::Login {
            reason: "it does not end",
        })
    }

    async fn step(&self, mut security: HttpSecurity, token: Option<Vec<u8>>) -> Result<(HttpSecurity, Vec<u8>)> {
        let network = Arc::clone(&self.network);
        blocking(move || {
            let token = security.step(token.as_deref(), network.as_ref())?;
            Ok((security, token))
        })
        .await
    }
}

/// The scheme of the server for the package of `credentials`.
fn choose(reply: &Reply, credentials: &Credentials) -> Option<(&'static str, Credentials)> {
    let mut credentials = credentials.clone();
    let (negotiate, ntlm) = (reply.offers("Negotiate"), reply.offers("NTLM"));
    let scheme = match credentials.package {
        AuthPackage::Ntlm if ntlm => "NTLM",
        _ if negotiate => "Negotiate",
        AuthPackage::Negotiate if ntlm => {
            credentials.package = AuthPackage::Ntlm;
            "NTLM"
        }
        _ => return None,
    };
    Some((scheme, credentials))
}

/// Where it may wait for the KDC or for Windows.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|error| HttpError::Io(std::io::Error::other(error)))?
}

impl Http for TokioHttp {
    type Error = HttpError;

    async fn get(&self, request: Request) -> Result<Response> {
        let reply = tokio::time::timeout(self.config.timeout, self.send(&request))
            .await
            .map_err(|_| HttpError::TimedOut)??;
        Ok(Response {
            status: reply.status,
            headers: reply.headers,
            body: reply.body,
        })
    }
}
