//! The namespaces of DFS: folders of a domain or a server that lead to shares of any server.

use ironwmi_wmio::CimValue;

use crate::access::{RowClient, RowError};
use crate::row::Row;

const NAMESPACE: &str = "MSFT_DFSNamespace";
const FOLDER: &str = "MSFT_DfsNamespaceFolder";
const ROOT_TARGET: &str = "MSFT_DfsNamespaceRootTarget";
const FOLDER_TARGET: &str = "MSFT_DfsNamespaceFolderTarget";
const ACCESS: &str = "MSFT_DfsNamespaceAccess";

/// The parameter that has what the methods of these classes give.
const OUTPUT: &str = "cmdletOutput";

/// Where a namespace is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DfsKind {
    /// On one server, or a cluster.
    Standalone,
    /// In the directory of a domain, as Windows 2000 has it.
    DomainV1,
    /// In the directory of a domain, as Windows Server 2008 and later have it.
    DomainV2,
}

impl DfsKind {
    fn read(code: u32) -> Self {
        match code {
            0 => Self::Standalone,
            1 => Self::DomainV1,
            _ => Self::DomainV2,
        }
    }
}

/// How the servers of a namespace choose the targets that a client gets. A folder has only the two that say so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DfsSettings {
    /// Whether clients only get targets of their own site. Also of a folder.
    pub is_in_site_only: bool,
    /// Whether clients go back to their preferred target once it works again. Also of a folder.
    pub fails_back: bool,
    /// Whether targets of other sites come in the order of their cost, instead of any order.
    pub uses_site_cost: bool,
    /// Whether servers read the namespace from the nearest domain controller, instead of the one with the role of PDC.
    pub is_scalable: bool,
    /// Whether users see only the folders that they may enumerate: [`DfsNamespaces::access`].
    pub hides_unreadable: bool,
}

impl DfsSettings {
    const IN_SITE: u32 = 1;
    const SCALABLE: u32 = 2;
    const SITE_COST: u32 = 4;
    const FAILBACK: u32 = 8;
    const HIDES: u32 = 0x20;

    fn read(row: &Row) -> Self {
        let bits: u32 = row.number("Flags");
        Self {
            is_in_site_only: bits & Self::IN_SITE != 0,
            fails_back: bits & Self::FAILBACK != 0,
            uses_site_cost: bits & Self::SITE_COST != 0,
            is_scalable: bits & Self::SCALABLE != 0,
            hides_unreadable: bits & Self::HIDES != 0,
        }
    }
}

/// A namespace: `MSFT_DFSNamespace`.
#[derive(Debug, Clone, PartialEq)]
pub struct DfsNamespace {
    /// Such as `\\contoso.com\public`.
    pub path: String,
    pub kind: DfsKind,
    pub description: String,
    /// Whether clients get its targets.
    pub is_online: bool,
    /// How many seconds clients keep the targets that they got.
    pub time_to_live: u32,
    pub settings: DfsSettings,
    /// Who may change it, from its own permissions.
    pub administrators: Vec<String>,
    /// All the properties.
    pub row: Row,
}

impl DfsNamespace {
    fn read(row: Row) -> Self {
        Self {
            path: row.text("NamespacePath").to_owned(),
            kind: DfsKind::read(row.number("Type")),
            description: row.text("Description").to_owned(),
            is_online: is_online(&row),
            time_to_live: row.number("TimeToLive"),
            settings: DfsSettings::read(&row),
            administrators: row.texts("GrantAdminAccess"),
            row,
        }
    }
}

/// A folder of a namespace, which leads to shares: `MSFT_DfsNamespaceFolder`.
#[derive(Debug, Clone, PartialEq)]
pub struct DfsFolder {
    /// Such as `\\contoso.com\public\tools\new`.
    pub path: String,
    pub description: String,
    /// Whether clients get its targets.
    pub is_online: bool,
    /// How many seconds clients keep the targets that they got.
    pub time_to_live: u32,
    pub settings: DfsSettings,
    /// All the properties.
    pub row: Row,
}

impl DfsFolder {
    fn read(row: Row) -> Self {
        Self {
            path: row.text("NamespacePath").to_owned(),
            description: row.text("Description").to_owned(),
            is_online: is_online(&row),
            time_to_live: row.number("TimeToLive"),
            settings: DfsSettings::read(&row),
            row,
        }
    }
}

/// When clients get a target, against the others. Those of the same class come by [`DfsTarget::rank`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum DfsPriority {
    /// By the site of the client.
    #[default]
    Normal,
    /// Before all others.
    First,
    /// Before those of the same cost.
    FirstOfSameCost,
    /// After those of the same cost.
    LastOfSameCost,
    /// After all others.
    Last,
}

impl DfsPriority {
    fn read(code: u32) -> Self {
        match code {
            1 => Self::First,
            2 => Self::FirstOfSameCost,
            3 => Self::LastOfSameCost,
            4 => Self::Last,
            _ => Self::Normal,
        }
    }
}

/// A share that a namespace or a folder leads to: `MSFT_DfsNamespaceRootTarget` or `MSFT_DfsNamespaceFolderTarget`.
#[derive(Debug, Clone, PartialEq)]
pub struct DfsTarget {
    /// The namespace, or the folder.
    pub namespace_path: String,
    /// The share, such as `\\srv1\tools`.
    pub path: String,
    /// Whether clients get it.
    pub is_online: bool,
    pub priority: DfsPriority,
    /// 0 to 31, the first is 0.
    pub rank: u32,
    /// All the properties.
    pub row: Row,
}

impl DfsTarget {
    fn read(row: Row) -> Self {
        Self {
            namespace_path: row.text("NamespacePath").to_owned(),
            path: row.text("TargetPath").to_owned(),
            is_online: is_online(&row),
            priority: DfsPriority::read(row.number("ReferralPriorityClass")),
            rank: row.number("ReferralPriorityRank"),
            row,
        }
    }
}

/// The namespaces of DFS that a server knows, over DCOM or WinRM: `client.dfs_namespaces()`.
///
/// The server answers for those of its domain and of other servers too, with the rights of the user there.
#[derive(Debug, Clone, Copy)]
pub struct DfsNamespaces<C> {
    client: C,
}

impl<C: RowClient> DfsNamespaces<C> {
    /// Those of the server of `client`, which is on the namespace `root\Microsoft\Windows\DFSN`.
    pub fn new(client: C) -> Self {
        Self { client }
    }

    /// The namespaces of the domain of the server, and its own.
    pub async fn list(&mut self) -> Result<Vec<DfsNamespace>, C::Error> {
        let rows = self.client.rows("SELECT * FROM MSFT_DFSNamespace").await?;
        Ok(rows.into_iter().map(DfsNamespace::read).collect())
    }

    /// The namespace at a path, such as `\\contoso.com\public`, wherever it is.
    pub async fn named(&mut self, path: &str) -> Result<DfsNamespace, C::Error> {
        let found = self.get(NAMESPACE, "GetNamespaces", &[("NamespaceRoot", path)]).await?;
        Ok(DfsNamespace::read(one(found)?))
    }

    /// The namespaces of a domain, such as `contoso.com`.
    pub async fn of_domain(&mut self, domain: &str) -> Result<Vec<DfsNamespace>, C::Error> {
        let found = self.get(NAMESPACE, "GetNamespaces", &[("Domain", domain)]).await?;
        Ok(found.into_iter().map(DfsNamespace::read).collect())
    }

    /// The folders of a namespace with targets, at any depth. Those that only hold others are not in the list.
    pub async fn folders(&mut self, namespace: &DfsNamespace) -> Result<Vec<DfsFolder>, C::Error> {
        let path = format!("{}\\*", namespace.path);
        let found = self
            .get(FOLDER, "GetNamespaceFolder", &[("NamespacePath", &path)])
            .await?;
        Ok(found.into_iter().map(DfsFolder::read).collect())
    }

    /// The servers of a namespace, by their shares.
    pub async fn targets(&mut self, namespace: &DfsNamespace) -> Result<Vec<DfsTarget>, C::Error> {
        let arguments = [("NamespaceRoot", namespace.path.as_str())];
        let found = self.get(ROOT_TARGET, "GetNamespaceRootTarget", &arguments).await?;
        Ok(found.into_iter().map(DfsTarget::read).collect())
    }

    /// The shares that a folder leads to.
    pub async fn folder_targets(&mut self, folder: &DfsFolder) -> Result<Vec<DfsTarget>, C::Error> {
        let arguments = [("NamespacePath", folder.path.as_str())];
        let found = self.get(FOLDER_TARGET, "GetNamespaceFolderTarget", &arguments).await?;
        Ok(found.into_iter().map(DfsTarget::read).collect())
    }

    /// The accounts that see a folder of a namespace that hides the others: [`DfsSettings::hides_unreadable`]. None when the
    /// folder has the permissions of its shares.
    pub async fn access(&mut self, folder: &DfsFolder) -> Result<Vec<String>, C::Error> {
        let arguments = [("NamespacePath", folder.path.as_str())];
        let found = self.get(ACCESS, "GetNamespaceAccessRights", &arguments).await?;
        Ok(found.iter().map(|row| row.text("AccountName").to_owned()).collect())
    }

    async fn get(&mut self, class: &str, method: &str, arguments: &[(&str, &str)]) -> Result<Vec<Row>, C::Error> {
        let arguments: Vec<_> = arguments
            .iter()
            .map(|(name, value)| (*name, CimValue::String((*value).to_owned())))
            .collect();
        let output = self.client.call(class, method, &arguments).await?;
        // They give none: a failure is an error of WMI.
        if output.return_value().is_some() {
            output.check(method)?;
        }
        Ok(output.objects(OUTPUT).to_vec())
    }
}

fn is_online(row: &Row) -> bool {
    row.number::<u32>("State") != 3
}

fn one(rows: Vec<Row>) -> Result<Row, RowError> {
    let row = rows.into_iter().next();
    row.ok_or_else(|| crate::access::protocol("the method gave no object"))
}
