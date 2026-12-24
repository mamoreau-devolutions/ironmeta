//! For a proxy between a client and a feed: links that lead to the proxy, and `.rdp` files that go through a gateway.

use std::collections::HashMap;

use url::Url;

use crate::discovery::check;
use crate::{Error, Feed, Icon, RdpFile, Resource, ResourceFile, Result, Secret, Session};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    Rdp,
    Icon,
}

/// What a link of the rewritten feed stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// On the server, for [`Session::file`].
    pub url: Url,
    pub kind: LinkKind,
}

/// The links of a rewritten feed. A proxy asks the server for these and nothing else: it does so with an account of its own,
/// which may see more than the client should.
#[derive(Debug, Clone, Default)]
pub struct Links(HashMap<String, Destination>);

impl Links {
    /// What `target`, the path and the query of a client's request, stands for.
    pub fn get(&self, target: &str) -> Option<&Destination> {
        self.0.get(target)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// A link that the client does not get to see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedLink {
    /// The [`Resource::id`].
    pub resource: String,
    pub url: String,
    pub reason: Error,
}

/// Rewrites a feed so that its links lead to a proxy.
#[derive(Debug, Clone)]
pub struct FeedRewriter {
    base: Url,
}

impl FeedRewriter {
    /// `base` is where the client reaches the proxy, such as `https://gateway.example.com/feeds/office/`.
    pub fn new(mut base: Url) -> Result<Self> {
        check(&base)?;
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        base.set_query(None);
        base.set_fragment(None);
        Ok(Self { base })
    }

    /// Leaves in `feed`, which came from `document`, the resources that `is_allowed` lets through, and has their links lead to
    /// the proxy, under the paths that they have on the server. Links to other hosts, and files that are not `.rdp`, are
    /// taken out. What a feed says that this library does not know is not there either: it could hold a link.
    pub fn rewrite(
        &self,
        feed: &mut Feed,
        document: &Url,
        mut is_allowed: impl FnMut(&Resource) -> bool,
    ) -> Result<(Links, Vec<RemovedLink>)> {
        // The session has the rules for links.
        let session = Session::new(
            document.clone(),
            crate::Options {
                allow_http: true,
                ..crate::Options::default()
            },
        )?;
        let mut links = Links::default();
        let mut removed = Vec::new();
        for publisher in &mut feed.publishers {
            publisher.resources.retain(|resource| is_allowed(resource));
            for resource in &mut publisher.resources {
                let id = resource.id.clone();
                let mut keep = |url: &mut String, extension: Option<&str>| {
                    let link = match extension {
                        Some(extension) if !extension.eq_ignore_ascii_case(".rdp") => Err(Error::UnsafeFile {
                            extension: extension.to_owned(),
                        }),
                        Some(_) => self.link(&session, document, url, LinkKind::Rdp),
                        None => self.link(&session, document, url, LinkKind::Icon),
                    };
                    match link {
                        Ok((target, link, destination)) => {
                            links.0.insert(target, destination);
                            *url = link;
                            true
                        }
                        Err(reason) => {
                            removed.push(RemovedLink {
                                resource: id.clone(),
                                url: url.clone(),
                                reason,
                            });
                            false
                        }
                    }
                };
                for host in &mut resource.hosts {
                    let mut keep = |f: &mut ResourceFile| keep(&mut f.url, Some(&f.extension));
                    if host.file.as_mut().is_some_and(|file| !keep(file)) {
                        host.file = None;
                    }
                }
                let mut keep_icon = |icon: &mut Icon| !icon.url.is_empty() && keep(&mut icon.url, None);
                resource.icons.retain_mut(&mut keep_icon);
                for extension in &mut resource.file_extensions {
                    extension.icons.retain_mut(&mut keep_icon);
                }
            }
        }
        Ok((links, removed))
    }

    /// The path and query for the client, the whole link, and what it stands for.
    fn link(
        &self,
        session: &Session,
        document: &Url,
        url: &str,
        kind: LinkKind,
    ) -> Result<(String, String, Destination)> {
        let file = match kind {
            LinkKind::Rdp => crate::File::Rdp,
            LinkKind::Icon => crate::File::Icon,
        };
        let mut url = session.file(document, url, file)?.url().clone();
        url.set_fragment(None);
        let mut link = self.base.clone();
        link.set_path(&format!(
            "{}{}",
            self.base.path(),
            url.path().strip_prefix('/').unwrap_or_default()
        ));
        link.set_query(url.query());
        let target = match link.query() {
            Some(query) => format!("{}?{query}", link.path()),
            None => link.path().to_owned(),
        };
        Ok((target, link.into(), Destination { url, kind }))
    }
}

/// When a client goes through the gateway (`gatewayusagemethod`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GatewayUsage {
    #[default]
    Always,
    /// Only when the server cannot be reached without it.
    WhenNeeded,
}

/// How a client logs in to the gateway (`gatewaycredentialssource`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GatewayCredentials {
    Password,
    SmartCard,
    /// The user chooses.
    #[default]
    Any,
    /// The token in the file.
    Token,
}

/// Has a `.rdp` file go through an RD gateway.
#[derive(Debug, Clone)]
pub struct GatewayRewrite {
    /// `gateway.example.com`, or with a port.
    pub host: String,
    pub usage: GatewayUsage,
    pub credentials: GatewayCredentials,
    /// The token of the file, with [`GatewayCredentials::Token`]. Any other token in the file is for another gateway, and is
    /// taken out.
    pub access_token: Option<Secret>,
}

impl GatewayRewrite {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            usage: GatewayUsage::default(),
            credentials: GatewayCredentials::default(),
            access_token: None,
        }
    }

    /// Changes `file`, and takes out its signature, which would no longer be right. The client then warns that nobody signed
    /// the file, unless the proxy signs it again.
    pub fn apply(&self, file: &mut RdpFile) -> Result<()> {
        if self.host.trim().is_empty() {
            return Err(Error::malformed("gateway", "it has no name"));
        }
        file.set("gatewayhostname", self.host.trim())?;
        file.set(
            "gatewayusagemethod",
            match self.usage {
                GatewayUsage::Always => 1,
                GatewayUsage::WhenNeeded => 2,
            },
        )?;
        // The settings of the file, not those that the client has.
        file.set("gatewayprofileusagemethod", 1)?;
        file.set(
            "gatewaycredentialssource",
            match self.credentials {
                GatewayCredentials::Password => 0,
                GatewayCredentials::SmartCard => 1,
                GatewayCredentials::Any => 4,
                GatewayCredentials::Token => 5,
            },
        )?;
        file.remove("gatewayaccesstoken");
        if let Some(token) = &self.access_token {
            file.set("gatewayaccesstoken", token.as_str())?;
        }
        file.remove_signature();
        Ok(())
    }
}
