//! The calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::Uuid;
use ironmsrpc_ndr::NdrEnum;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::entry::{Checked, Detail, Entry, Root, counted, descriptor, text};
use crate::message::{EnumEx, GetInfo, GetSupportedNamespaceVersion, ManagerGetVersion, Method, Reply as _};
use crate::pages::Pages;
use crate::structures::{Container, EnumInfo, Info, Info50, NETDFS, SupportedVersions, error};

/// The server divides it by the size of a structure: some hundred entries in each page.
const PAGE_LENGTH: u32 = 0x1_0000;

/// A DFS namespace client on a connection bound to [`NETDFS`].
///
/// A call that the server refuses gives an [`Error::Status`] with one of the codes of [`error`]. A call that the
/// version of the server does not have gives an [`Error::Fault`].
#[derive(Debug)]
pub struct DfsClient<T: Transport> {
    rpc: RpcClient<T>,
}

pub(crate) fn unusable(operation: &str, what: &str) -> Error {
    Error::Protocol(format!("{operation} returned {what}"))
}

const NOTHING: &str = "nothing";
const OTHER_LEVEL: &str = "another level than asked for";
const WRONG_COUNT: &str = "another number of entries than it says";

fn all<E, I: TryFrom<E, Error = &'static str>>(count: u32, elements: Option<Vec<E>>) -> Checked<Vec<I>> {
    counted(count, elements, WRONG_COUNT)?
        .into_iter()
        .map(I::try_from)
        .collect()
}

/// The entries of a container of any level that has them.
fn entries(container: Container) -> Checked<Vec<Entry>> {
    macro_rules! read {
        ($($level:ident),*) => {
            match container {
                $(Container::$level(c) => {
                    let c = c.ok_or(NOTHING)?;
                    all(c.entries_read, c.buffer)
                })*
                Container::Level200(_) | Container::Level300(_) => Err(OTHER_LEVEL),
            }
        };
    }
    read!(Level1, Level2, Level3, Level4, Level5, Level6, Level8, Level9)
}

fn names(container: Container) -> Checked<Vec<String>> {
    let Container::Level200(container) = container else {
        return Err(OTHER_LEVEL);
    };
    let container = container.ok_or(NOTHING)?;
    counted(container.entries_read, container.buffer, WRONG_COUNT)?
        .into_iter()
        .map(|info| text(info.name, "a namespace without a name"))
        .collect()
}

fn hosted(container: Container) -> Checked<Vec<Root>> {
    let Container::Level300(container) = container else {
        return Err(OTHER_LEVEL);
    };
    let container = container.ok_or(NOTHING)?;
    all(container.entries_read, container.buffer)
}

fn container(detail: Detail) -> Container {
    match detail {
        Detail::Path => Container::Level1(Some(Default::default())),
        Detail::Summary => Container::Level2(Some(Default::default())),
        Detail::Targets => Container::Level3(Some(Default::default())),
        Detail::Identity => Container::Level4(Some(Default::default())),
        Detail::Settings => Container::Level5(Some(Default::default())),
        Detail::Full => Container::Level6(Some(Default::default())),
        Detail::SettingsWithSecurity => Container::Level8(Some(Default::default())),
        Detail::FullWithSecurity => Container::Level9(Some(Default::default())),
    }
}

fn enumeration(path: &str, level: u32, container: Container) -> EnumEx {
    EnumEx {
        entry_path: path.into(),
        level,
        preferred_length: PAGE_LENGTH,
        info: Some(EnumInfo { level, container }),
        resume_handle: Some(0),
    }
}

impl<T: Transport> DfsClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    /// Calls a method and gives what it answers, whatever its status.
    pub async fn send<M: Method>(&self, request: &M) -> Result<M::Response> {
        let syntax = self.rpc.context(&NETDFS)?.syntax;
        let response = self.rpc.call(&NETDFS, M::OPNUM, None, &request.encode(syntax)?).await?;
        Ok(<M::Response as crate::message::Reply>::decode(syntax, &response)?)
    }

    /// Calls a method and gives what it answers if its status is 0.
    pub async fn call<M: Method>(&self, request: &M) -> Result<M::Response> {
        let response = self.send(request).await?;
        match response.status() {
            error::SUCCESS => Ok(response),
            status => Err(Error::Status {
                operation: M::NAME,
                status,
            }),
        }
    }

    /// The version of the DFS service: 4 for Windows Server 2003, 6 since Windows Server 2008.
    pub async fn version(&self) -> Result<u32> {
        Ok(self.call(&ManagerGetVersion).await?.version)
    }

    /// The highest versions of namespaces that both the server and its domain have.
    ///
    /// It asks for both: Windows Server refuses the origin that the specification has for this.
    pub async fn supported_versions(&self) -> Result<SupportedVersions> {
        let server = self.server_versions().await?;
        let domain = self.domain_versions().await?;
        let (domain_major, domain_minor) =
            (server.domain_major, server.domain_minor).min((domain.domain_major, domain.domain_minor));
        Ok(SupportedVersions {
            domain_major,
            domain_minor,
            domain_capabilities: server.domain_capabilities & domain.domain_capabilities,
            ..server
        })
    }

    /// The versions of namespaces that the server has.
    pub async fn server_versions(&self) -> Result<SupportedVersions> {
        self.versions(1).await
    }

    /// The versions of namespaces that the schema of the server's domain has.
    pub async fn domain_versions(&self) -> Result<SupportedVersions> {
        self.versions(2).await
    }

    async fn versions(&self, origin: u16) -> Result<SupportedVersions> {
        let request = GetSupportedNamespaceVersion {
            origin: NdrEnum(origin),
            name: None,
        };
        Ok(self.call(&request).await?.versions)
    }

    /// The namespaces that a server hosts.
    pub fn roots(&self, server: &str) -> Pages<'_, T, Root> {
        let container = Container::Level300(Some(Default::default()));
        Pages::new(self, enumeration(server, 300, container), hosted)
    }

    /// The names of the domain-based namespaces of a domain. Only a domain controller has them.
    pub fn domain_namespaces(&self, domain: &str) -> Pages<'_, T, String> {
        let container = Container::Level200(Some(Default::default()));
        Pages::new(self, enumeration(domain, 200, container), names)
    }

    /// The root of a namespace, then all its folders. The server must be one that hosts the namespace.
    ///
    /// Entries can be there twice or not at all when somebody changes the namespace between two pages.
    pub fn entries(&self, namespace: &str, detail: Detail) -> Pages<'_, T, Entry> {
        Pages::new(self, enumeration(namespace, detail.level(), container(detail)), entries)
    }

    async fn info(&self, path: &str, level: u32) -> Result<Info> {
        let request = GetInfo {
            entry_path: path.into(),
            server_name: None,
            share_name: None,
            level,
        };
        Ok(self.call(&request).await?.info)
    }

    /// One root or folder.
    pub async fn entry(&self, path: &str, detail: Detail) -> Result<Entry> {
        let info = self.info(path, detail.level()).await?;
        let entry = match info {
            Info::Level1(Some(info)) => info.try_into(),
            Info::Level2(Some(info)) => info.try_into(),
            Info::Level3(Some(info)) => info.try_into(),
            Info::Level4(Some(info)) => info.try_into(),
            Info::Level5(Some(info)) => info.try_into(),
            Info::Level6(Some(info)) => info.try_into(),
            Info::Level8(Some(info)) => info.try_into(),
            Info::Level9(Some(info)) => info.try_into(),
            _ => Err(NOTHING),
        };
        entry.map_err(|what| unusable(GetInfo::NAME, what))
    }

    /// The GUID of the current state of a namespace: another one after each change. Null for a stand-alone namespace.
    pub async fn generation(&self, namespace: &str) -> Result<Uuid> {
        match self.info(namespace, 7).await? {
            Info::Level7(Some(info)) => Ok(info.generation),
            _ => Err(unusable(GetInfo::NAME, NOTHING)),
        }
    }

    /// The version of a namespace: 2 for a domain-based one in Windows Server 2008 mode.
    pub async fn namespace_version(&self, namespace: &str) -> Result<Info50> {
        match self.info(namespace, 50).await? {
            Info::Level50(Some(info)) => Ok(info),
            _ => Err(unusable(GetInfo::NAME, NOTHING)),
        }
    }

    /// The comment of a root or a folder.
    pub async fn comment(&self, path: &str) -> Result<String> {
        match self.info(path, 100).await? {
            Info::Level100(Some(info)) => Ok(info.comment.unwrap_or_default().0),
            _ => Err(unusable(GetInfo::NAME, NOTHING)),
        }
    }

    /// The security descriptor of a folder, which says who sees it with access-based enumeration; `None` when the folder
    /// has none of its own. Self-relative ([MS-DTYP] 2.4.6).
    pub async fn security_descriptor(&self, folder: &str) -> Result<Option<Vec<u8>>> {
        match self.info(folder, 150).await? {
            Info::Level150(Some(info)) => descriptor(info.security_descriptor_length, info.security_descriptor)
                .map_err(|what| unusable(GetInfo::NAME, what)),
            _ => Err(unusable(GetInfo::NAME, NOTHING)),
        }
    }
}
