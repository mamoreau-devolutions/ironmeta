use core::fmt;

use url::Url;

use crate::discovery::check;
use crate::{Error, MAX_FEED_LEN, MAX_RDP_LEN, Result, SchemaVersion, Secret};

/// The media type of a feed whose version was asked for.
pub const FEED_TYPE: &str = "application/x-msts-radc+xml";

/// The media type of the answer to a login, whose body is the cookie.
pub const COOKIE_TYPE: &str = "application/x-msts-webfeed-login";

/// The cookie that the login gives.
const LOGIN_COOKIE: &str = ".ASPXAUTH";

pub const MAX_ICON_LEN: usize = 4 * 1024 * 1024;

const MAX_REDIRECTS: usize = 10;
const MAX_COOKIES: usize = 50;
const MAX_COOKIE_LEN: usize = 16 * 1024;

/// What to do with links to another host than that of the feed. Neither the credentials nor the cookies ever go there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OtherHosts {
    /// [`Error::OtherHost`]
    #[default]
    Refuse,
    /// Gets icons and `.rdp` files from there, without logging in. A server can so have this client make requests in the
    /// network where it runs. Redirects of the feed itself are refused.
    WithoutCredentials,
}

#[derive(Debug, Clone)]
pub struct Options {
    /// The schema to ask for: with 2.0 (default), servers give 2.0 or 2.1; those that know only 1.1 give that.
    pub version: SchemaVersion,
    /// Takes `http://`, where anybody on the way reads the cookie and changes the files. For tests.
    pub allow_http: bool,
    pub other_hosts: OtherHosts,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            version: SchemaVersion::V2_0,
            allow_http: false,
            other_hosts: OtherHosts::default(),
        }
    }
}

/// What a request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum File {
    Feed,
    Rdp,
    Icon,
}

impl File {
    fn max_len(self) -> usize {
        match self {
            Self::Feed => MAX_FEED_LEN,
            Self::Rdp => MAX_RDP_LEN,
            Self::Icon => MAX_ICON_LEN,
        }
    }

    fn what(self) -> &'static str {
        match self {
            Self::Feed => "the feed",
            Self::Rdp => "the .rdp file",
            Self::Icon => "the icon",
        }
    }
}

/// A `GET` for the HTTP client to send. It must not follow redirects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: Url,
    /// `Accept`
    pub accept: Option<String>,
    /// `Cookie`
    pub cookie: Option<Secret>,
    /// The HTTP client may answer a 401 with the user's credentials. Never when this is `false`: the host is another one than
    /// that of the feed.
    pub allow_credentials: bool,
    /// The longest body to read.
    pub max_len: usize,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Its body can be a cookie.
impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("status", &self.status)
            .field("body", &self.body.len())
            .finish_non_exhaustive()
    }
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    fn is_type(&self, media_type: &str) -> bool {
        self.header("content-type")
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case(media_type))
    }
}

/// The feed that a client uses, and the cookies that it got there.
#[derive(Debug, Clone)]
pub struct Session {
    feed: Url,
    options: Options,
    cookies: Vec<(String, Secret)>,
}

impl Session {
    pub fn new(feed: Url, options: Options) -> Result<Self> {
        check(&feed)?;
        if feed.scheme() != "https" && !options.allow_http {
            return Err(Error::NotEncrypted { url: feed });
        }
        Ok(Self {
            feed,
            options,
            cookies: Vec::new(),
        })
    }

    pub fn url(&self) -> &Url {
        &self.feed
    }

    /// Adds a cookie, such as one that the user got from a login page or that was kept from before.
    pub fn set_cookie(&mut self, name: &str, value: Secret) -> Result<()> {
        let is_name = !name.is_empty() && name.bytes().all(|b| b.is_ascii_graphic() && !b"=;,\"".contains(&b));
        let is_value = value.as_str().bytes().all(|b| (b' '..=b'~').contains(&b) && b != b';');
        if !is_name || !is_value || value.as_str().len() > MAX_COOKIE_LEN {
            return Err(Error::malformed(
                "cookie",
                "characters that do not belong there, or too many",
            ));
        }
        self.cookies.retain(|(n, _)| n != name);
        if value.is_empty() {
            return Ok(());
        }
        if self.cookies.len() == MAX_COOKIES {
            self.cookies.remove(0);
        }
        self.cookies.push((name.to_owned(), value));
        Ok(())
    }

    /// The cookie of the login, to keep it for the next session.
    pub fn login_cookie(&self) -> Option<&Secret> {
        self.cookies.iter().find(|(n, _)| n == LOGIN_COOKIE).map(|(_, v)| v)
    }

    /// Starts to get the feed.
    pub fn feed(&self) -> Exchange {
        Exchange::new(self.feed.clone(), File::Feed)
    }

    /// Starts to get a file that the feed names with `link`. `document` is the URL that the feed came from, after redirects:
    /// links can be relative to it.
    pub fn file(&self, document: &Url, link: &str, file: File) -> Result<Exchange> {
        let url = Self::resolve(document, link)?;
        self.check(&url, file)?;
        Ok(Exchange::new(url, file))
    }

    fn resolve(document: &Url, link: &str) -> Result<Url> {
        let url = document
            .join(link)
            .map_err(|e| Error::InvalidUrl { reason: e.to_string() })?;
        check(&url)?;
        Ok(url)
    }

    /// Whether `url` is on the host of the feed, port and scheme included.
    fn is_home(&self, url: &Url) -> bool {
        self.feed.origin() == url.origin()
    }

    fn check(&self, url: &Url, file: File) -> Result<()> {
        if self.is_home(url) {
            return Ok(());
        }
        if self.options.other_hosts == OtherHosts::Refuse || file == File::Feed {
            return Err(Error::OtherHost { url: url.clone() });
        }
        if url.scheme() != "https" && !self.options.allow_http {
            return Err(Error::NotEncrypted { url: url.clone() });
        }
        Ok(())
    }

    /// The cookies of an answer. Their attributes do not count: they go to the one host of the feed, for as long as the
    /// session lives.
    fn keep_cookies(&mut self, response: &Response) {
        for (name, value) in &response.headers {
            if name.eq_ignore_ascii_case("set-cookie")
                && let Some((name, value)) = value.split(';').next().and_then(|cookie| cookie.split_once('='))
            {
                // One that cannot go back is as good as none.
                let _ = self.set_cookie(name.trim(), value.trim().into());
            }
        }
    }

    fn cookie_header(&self) -> Option<Secret> {
        let cookies: Vec<String> = self
            .cookies
            .iter()
            .map(|(n, v)| format!("{n}={}", v.as_str()))
            .collect();
        (!cookies.is_empty()).then(|| cookies.join("; ").into())
    }
}

/// The requests until a feed or a file is there: through redirects and the login ([MS-TSWP] section 3.1.5).
///
/// Send [`request`](Self::request), give the response to [`answer`](Self::answer), and go on until that gives the file.
///
/// [MS-TSWP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tswp/
#[derive(Debug, Clone)]
pub struct Exchange {
    /// What was asked for: the login leads back to it.
    target: Url,
    url: Url,
    file: File,
    redirects: usize,
    has_logged_in: bool,
}

impl Exchange {
    fn new(target: Url, file: File) -> Self {
        Self {
            url: target.clone(),
            target,
            file,
            redirects: 0,
            has_logged_in: false,
        }
    }

    /// Where the last request goes: relative links in a feed start there.
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn request(&self, session: &Session) -> Request {
        let is_home = session.is_home(&self.url);
        let accept = || {
            // The parameter has these two values, and 2.0 stands for 2.1 too.
            let version = if session.options.version < SchemaVersion::V2_0 {
                "1.1"
            } else {
                "2.0"
            };
            format!("{FEED_TYPE}; radc_schema_version={version}")
        };
        Request {
            url: self.url.clone(),
            accept: (self.file == File::Feed).then(accept),
            cookie: session.cookie_header().filter(|_| is_home),
            allow_credentials: is_home,
            max_len: self.file.max_len(),
        }
    }

    /// The body of the feed or the file. `None` to send another request.
    pub fn answer(&mut self, session: &mut Session, response: Response) -> Result<Option<Vec<u8>>> {
        let is_home = session.is_home(&self.url);
        if is_home {
            session.keep_cookies(&response);
        }
        match response.status {
            200 => {}
            301 | 302 | 303 | 307 | 308 => return self.redirect(session, &response).map(|()| None),
            401 => return Err(Error::Unauthorized),
            404 => return Err(Error::NotFound { url: self.url.clone() }),
            status => {
                return Err(Error::Status {
                    status,
                    url: self.url.clone(),
                });
            }
        }
        if response.body.len() > self.file.max_len() {
            return Err(Error::TooLarge {
                what: self.file.what(),
                max: self.file.max_len(),
            });
        }
        if response.is_type(COOKIE_TYPE) {
            if !is_home {
                return Err(Error::OtherHost { url: self.url.clone() });
            }
            if self.has_logged_in {
                return Err(Error::LoginLoop);
            }
            let cookie = String::from_utf8(response.body).map_err(|_| Error::malformed("cookie", "not text"))?;
            if cookie.trim().is_empty() {
                return Err(Error::malformed("cookie", "it is empty"));
            }
            session.set_cookie(LOGIN_COOKIE, cookie.trim().into())?;
            self.has_logged_in = true;
            self.url = self.target.clone();
            return Ok(None);
        }
        if response.is_type("text/html") || response.is_type("application/xhtml+xml") {
            return Err(Error::WebPage { url: self.url.clone() });
        }
        Ok(Some(response.body))
    }

    fn redirect(&mut self, session: &Session, response: &Response) -> Result<()> {
        self.redirects += 1;
        if self.redirects > MAX_REDIRECTS {
            return Err(Error::TooManyRedirects);
        }
        let location = response
            .header("location")
            .ok_or_else(|| Error::malformed("redirect", "it does not say where"))?;
        let url = Session::resolve(&self.url, location)?;
        session.check(&url, self.file)?;
        self.url = url;
        Ok(())
    }
}
