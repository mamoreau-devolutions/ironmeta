//! Finding a feed: by the name of its server, or by the e-mail address of the user.

use url::Url;

use crate::{Error, Result};

/// Where RD Web Access has its feed.
pub const FEED_PATH: &str = "/RDWeb/Feed/webfeed.aspx";

/// The feed of RD Web Access on `host` (`rds.example.com`, or with a port).
pub fn feed_url(host: &str) -> Result<Url> {
    let host = host.trim();
    // An address, and nothing else of a URL.
    if host.is_empty() || host.contains(['/', '\\', '?', '#', '@']) {
        return Err(Error::InvalidUrl {
            reason: "not the name of a host".to_owned(),
        });
    }
    parse(&format!("https://{host}{FEED_PATH}"))
}

/// The domain of an e-mail address.
pub fn email_domain(email: &str) -> Result<&str> {
    let domain = email
        .trim()
        .rsplit_once('@')
        .map(|(user, domain)| (user.trim(), domain));
    let is_label = |label: &str| {
        (1..=63).contains(&label.len()) && !label.contains(|c: char| c.is_whitespace() || c.is_ascii_control())
    };
    match domain {
        Some((user, domain)) if !user.is_empty() && domain.split('.').all(is_label) => Ok(domain),
        _ => Err(Error::malformed("e-mail address", "it is not user@domain")),
    }
}

/// The name of the DNS record that has the feed of an e-mail address: ask for its TXT, and give the text to [`url_from_txt`].
pub fn txt_name(email: &str) -> Result<String> {
    Ok(format!("_msradc.{}", email_domain(email)?))
}

/// The feed that the text of a `_msradc` record names.
///
/// DNS is seldom protected: whoever answers in its place chooses the server that the user logs in to. Show the host to the
/// user before that.
pub fn url_from_txt(text: &str) -> Result<Url> {
    let url = parse(text.trim().trim_matches('"').trim())?;
    if url.scheme() != "https" {
        return Err(Error::NotEncrypted { url });
    }
    Ok(url)
}

fn parse(text: &str) -> Result<Url> {
    let url = Url::parse(text).map_err(|e| Error::InvalidUrl { reason: e.to_string() })?;
    check(&url)?;
    Ok(url)
}

/// HTTP or HTTPS, and no account in it: browsers used to show such a URL as another host.
pub(crate) fn check(url: &Url) -> Result<()> {
    let reason = if !matches!(url.scheme(), "http" | "https") {
        format!("the scheme `{}`", url.scheme())
    } else if !url.username().is_empty() || url.password().is_some() {
        "a user name in it".to_owned()
    } else {
        return Ok(());
    };
    Err(Error::InvalidUrl { reason })
}
