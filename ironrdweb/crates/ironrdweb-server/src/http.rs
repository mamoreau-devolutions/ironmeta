use std::io;

use ironmsrpc_pdu::AuthType;
use ironmsrpc_server::{Authenticator as _, ServerSecurityProvider, SspiAuthenticator};
use ironrdweb_core::{COOKIE_TYPE, FEED_PATH, FEED_TYPE, Response, SchemaVersion};
use ironwmi_winrm::http::{base64_decode, base64_encode};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

use crate::{Asked, LOGIN_PATH, Login, ServerConfig, Shared, lock};

const MAX_HEAD: usize = 64 * 1024;
const COMPUTER_NAME: &str = "RDWEB";

/// Who logged in on a connection, and who is about to.
struct Connection<'a> {
    shared: &'a Shared,
    bindings: Option<Vec<u8>>,
    acceptor: Option<Box<dyn ServerSecurityProvider>>,
    user: Option<String>,
}

pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    shared: &Shared,
    index: usize,
    certificate: Option<&[u8]>,
) -> io::Result<()> {
    let mut connection = Connection {
        shared,
        bindings: certificate.map(channel_bindings),
        acceptor: None,
        user: None,
    };
    let mut buffer = Vec::new();
    loop {
        let end = loop {
            if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
            if buffer.len() > MAX_HEAD || stream.read_buf(&mut buffer).await? == 0 {
                return Ok(());
            }
        };
        let head: Vec<u8> = buffer.drain(..end + 4).collect();
        let head = String::from_utf8_lossy(&head);
        let mut lines = head.split("\r\n");
        let mut request = lines.next().unwrap_or_default().split(' ');
        let (method, target) = (request.next(), request.next().unwrap_or_default().to_owned());
        let headers = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(name, value)| (name.to_owned(), value.trim().to_owned()))
            .collect();
        let mut asked = Asked {
            connection: index,
            target,
            headers,
            status: 0,
        };
        let response = match method {
            Some("GET") => connection.answer(&asked),
            _ => response(405, &[], Vec::new()),
        };
        asked.status = response.status;
        lock(&shared.asked).push(asked);
        let close = lock(&shared.config).close;
        stream.write_all(&encode(&response, close)).await?;
        stream.flush().await?;
        if close {
            return stream.shutdown().await;
        }
    }
}

fn response(status: u16, headers: &[(&str, &str)], body: Vec<u8>) -> Response {
    let headers = headers.iter().map(|(n, v)| ((*n).to_owned(), (*v).to_owned()));
    Response {
        status,
        headers: headers.collect(),
        body,
    }
}

fn encode(response: &Response, close: bool) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {} -\r\nContent-Length: {}\r\n",
        response.status,
        response.body.len()
    );
    if close {
        head.push_str("Connection: close\r\n");
    }
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str("\r\n");
    [head.as_bytes(), &response.body].concat()
}

/// The `SEC_CHANNEL_BINDINGS` of `tls-server-end-point` (RFC 5929 section 4).
fn channel_bindings(certificate: &[u8]) -> Vec<u8> {
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend(ironwmi_winrm::certificate_hash(certificate));
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    [&[0; 24][..], &length.to_le_bytes(), &32_u32.to_le_bytes(), &data].concat()
}

impl Connection<'_> {
    fn answer(&mut self, asked: &Asked) -> Response {
        let path = asked.target.split('?').next().unwrap_or_default();
        let config = lock(&self.shared.config).clone();
        if let Some(page) = config.pages.get(path) {
            return page.clone();
        }
        let mut last_token = None;
        let user = match config.login {
            Login::None => None,
            Login::Cookie if path == LOGIN_PATH => match self.log_in(asked) {
                Ok((user, token)) => {
                    let mut cookies = lock(&self.shared.cookies);
                    let cookie = format!("{:08X}{}", cookies.len() + 1, "AB".repeat(32));
                    cookies.insert(cookie.clone(), user);
                    let content_type = format!("{COOKIE_TYPE}; charset=utf-8");
                    let mut answer = response(200, &[("Content-Type", &content_type)], cookie.into_bytes());
                    answer.headers.extend(token);
                    return answer;
                }
                Err(answer) => return answer,
            },
            Login::Cookie => {
                let cookies = asked.header("cookie").unwrap_or_default().split("; ");
                let cookie = cookies.filter_map(|c| c.strip_prefix(".ASPXAUTH=")).next();
                let user = cookie.and_then(|cookie| lock(&self.shared.cookies).get(cookie).cloned());
                if user.is_none() {
                    let to = format!("{LOGIN_PATH}?ReturnUrl={path}");
                    let page = b"<html>Object moved</html>".to_vec();
                    return response(302, &[("Content-Type", "text/html"), ("Location", &to)], page);
                }
                user
            }
            Login::Windows => match self.log_in(asked) {
                Ok((user, token)) => {
                    last_token = token;
                    Some(user)
                }
                Err(answer) => return answer,
            },
        };
        let mut answer = Self::content(asked, path, config, user.as_deref());
        answer.headers.extend(last_token);
        answer
    }

    fn content(asked: &Asked, path: &str, config: ServerConfig, user: Option<&str>) -> Response {
        if path == FEED_PATH {
            let hidden = config.users.iter().find(|u| Some(u.name.as_str()) == user);
            let hidden = hidden.map(|u| u.hidden.as_slice()).unwrap_or_default();
            let mut feed = config.feed;
            for publisher in &mut feed.publishers {
                publisher.resources.retain(|resource| !hidden.contains(&resource.id));
            }
            let is_new = asked
                .header("accept")
                .is_some_and(|a| a.starts_with(FEED_TYPE) && a.contains("radc_schema_version=2.0"));
            if !is_new {
                feed.version = SchemaVersion::V1_1;
            }
            let content_type = if is_new { FEED_TYPE } else { "text/xml" };
            return response(200, &[("Content-Type", content_type)], feed.to_xml().into_bytes());
        }
        match config.files.get(path) {
            Some(file) => response(200, &[("Content-Type", "application/octet-stream")], file.clone()),
            None => response(404, &[("Content-Type", "text/html")], b"<html>404</html>".to_vec()),
        }
    }

    /// The user, and the last token for the client; or the 401 to send.
    fn log_in(&mut self, asked: &Asked) -> Result<(String, Option<(String, String)>), Response> {
        let config = lock(&self.shared.config).clone();
        let refused = || {
            let headers: Vec<_> = config.schemes.iter().map(|s| ("WWW-Authenticate", *s)).collect();
            response(401, &headers, Vec::new())
        };
        let Some((scheme, token)) = asked.header("authorization").and_then(|a| a.split_once(' ')) else {
            return self.user.clone().map(|user| (user, None)).ok_or_else(refused);
        };
        self.user = None;
        let Some(scheme) = config.schemes.iter().copied().find(|s| *s == scheme) else {
            return Err(refused());
        };
        let mut acceptor = match self.acceptor.take() {
            Some(acceptor) => acceptor,
            None => {
                let users = config.users.iter();
                let users = users.map(|u| ironmsrpc_server::User::new(&u.name, &u.domain, &u.password));
                let kind = if scheme == "NTLM" {
                    AuthType::WINNT
                } else {
                    AuthType::GSS_NEGOTIATE
                };
                let acceptor = SspiAuthenticator::new(COMPUTER_NAME, users.collect()).acceptor(kind);
                let mut acceptor = acceptor.ok_or_else(refused)?;
                if let Some(bindings) = &self.bindings {
                    acceptor.set_channel_bindings(bindings.clone());
                }
                acceptor
            }
        };
        let step = base64_decode(token).and_then(|token| acceptor.accept(&token).ok());
        let step = step.ok_or_else(refused)?;
        let value = format!("{scheme} {}", base64_encode(&step.token));
        if !step.complete {
            self.acceptor = Some(acceptor);
            return Err(response(401, &[("WWW-Authenticate", &value)], Vec::new()));
        }
        if config.require_channel_binding && acceptor.channel_bound() != Some(true) {
            return Err(refused());
        }
        let name = acceptor.client_name().unwrap_or_default();
        let name = name.rsplit('\\').next().unwrap_or_default();
        let user = config.users.iter().find(|u| u.name.eq_ignore_ascii_case(name));
        let user = user.ok_or_else(refused)?.name.clone();
        self.user = Some(user.clone());
        let token = (!step.token.is_empty()).then(|| ("WWW-Authenticate".to_owned(), value.clone()));
        Ok((user, token))
    }
}
