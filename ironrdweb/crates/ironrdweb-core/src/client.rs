use core::fmt;
use core::future::Future;
use std::sync::{Mutex, MutexGuard, PoisonError};

use url::Url;

use crate::{
    Error, Exchange, Feed, File, Icon, Options, RdpFile, Request, ResourceFile, Response, Result, Secret, Session,
};

/// An HTTP client: gets one URL.
///
/// - It does not follow redirects, and keeps no cookies: [`Session`] does, and knows who may have what.
/// - It checks the certificate of the server.
/// - It logs in after a 401 (NTLM, Kerberos, Basic), when [`Request::allow_credentials`] is set and only then.
/// - It reads no more than [`Request::max_len`] bytes of a body.
pub trait Http {
    type Error;

    fn get(&self, request: Request) -> impl Future<Output = core::result::Result<Response, Self::Error>> + Send;
}

#[derive(Debug)]
pub enum ClientError<E> {
    /// What the server answered, or what it was to be asked, is wrong.
    Feed(Error),
    /// The HTTP client has no answer.
    Http(E),
}

impl<E: fmt::Display> fmt::Display for ClientError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Feed(error) => error.fmt(f),
            Self::Http(error) => error.fmt(f),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for ClientError<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Feed(error) => Some(error),
            Self::Http(error) => Some(error),
        }
    }
}

impl<E> From<Error> for ClientError<E> {
    fn from(error: Error) -> Self {
        Self::Feed(error)
    }
}

/// A feed, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Workspace {
    pub feed: Feed,
    /// After redirects. The relative links of the feed start here.
    pub url: Url,
}

/// Gets a feed and its files through an [`Http`] client.
#[derive(Debug)]
pub struct Client<H> {
    http: H,
    session: Mutex<Session>,
}

impl<H: Http> Client<H> {
    pub fn new(http: H, feed: Url, options: Options) -> Result<Self> {
        Ok(Self::with_session(http, Session::new(feed, options)?))
    }

    pub fn with_session(http: H, session: Session) -> Self {
        Self {
            http,
            session: Mutex::new(session),
        }
    }

    /// The cookie of the login, once there is one. Give it to [`Session::set_cookie`] as `.ASPXAUTH` in another run.
    pub fn login_cookie(&self) -> Option<Secret> {
        self.session().login_cookie().cloned()
    }

    pub async fn feed(&self) -> core::result::Result<Workspace, ClientError<H::Error>> {
        let exchange = self.session().feed();
        let (url, body) = self.run(exchange).await?;
        Ok(Workspace {
            feed: Feed::parse(&body)?,
            url,
        })
    }

    /// The `.rdp` file of a resource. Files of other types are refused.
    pub async fn rdp_file(
        &self,
        workspace: &Workspace,
        file: &ResourceFile,
    ) -> core::result::Result<RdpFile, ClientError<H::Error>> {
        if !file.is_rdp() {
            let extension = file.extension.clone();
            return Err(Error::UnsafeFile { extension }.into());
        }
        let exchange = self.session().file(&workspace.url, &file.url, File::Rdp)?;
        let (_, body) = self.run(exchange).await?;
        Ok(RdpFile::parse(&body)?)
    }

    /// The bytes of an icon, as the server gives them: an ICO or a PNG, which nobody checked.
    pub async fn icon(
        &self,
        workspace: &Workspace,
        icon: &Icon,
    ) -> core::result::Result<Vec<u8>, ClientError<H::Error>> {
        let exchange = self.session().file(&workspace.url, &icon.url, File::Icon)?;
        Ok(self.run(exchange).await?.1)
    }

    async fn run(&self, mut exchange: Exchange) -> core::result::Result<(Url, Vec<u8>), ClientError<H::Error>> {
        loop {
            let request = exchange.request(&self.session());
            let response = self.http.get(request).await.map_err(ClientError::Http)?;
            if let Some(body) = exchange.answer(&mut self.session(), response)? {
                return Ok((exchange.url().clone(), body));
            }
        }
    }

    fn session(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
