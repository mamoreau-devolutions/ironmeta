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

    fn code(self) -> u32 {
        match self {
            Self::Standalone => 0,
            Self::DomainV1 => 1,
            Self::DomainV2 => 2,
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
    /// Those that a folder has.
    const OF_FOLDER: u32 = Self::IN_SITE | Self::FAILBACK;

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

    fn bits(self) -> u32 {
        let bits = [
            (self.is_in_site_only, Self::IN_SITE),
            (self.fails_back, Self::FAILBACK),
            (self.uses_site_cost, Self::SITE_COST),
            (self.is_scalable, Self::SCALABLE),
            (self.hides_unreadable, Self::HIDES),
        ];
        bits.iter().filter(|(is_set, _)| *is_set).map(|(_, bit)| bit).sum()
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

    fn code(self) -> i32 {
        match self {
            Self::Normal => 0,
            Self::First => 1,
            Self::FirstOfSameCost => 2,
            Self::LastOfSameCost => 3,
            Self::Last => 4,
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

    /// Whether it is one of a namespace, instead of a folder.
    fn is_of_root(&self) -> bool {
        self.row.class_name().eq_ignore_ascii_case(ROOT_TARGET)
    }

    /// The arguments that say which one it is.
    fn key(&self) -> [(&'static str, CimValue); 2] {
        let (namespace, target) = if self.is_of_root() {
            ("NamespaceRoot", "RootTargetPath")
        } else {
            ("NamespacePath", "TargetPath")
        };
        [(namespace, string(&self.namespace_path)), (target, string(&self.path))]
    }
}

/// A namespace to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDfsNamespace {
    /// Such as `\\contoso.com\public`, or `\\srv1\public` for one of a server.
    pub path: String,
    /// The share of its first server, which is there already, such as `\\srv1\public`.
    pub target: String,
    pub kind: DfsKind,
    pub description: String,
    pub settings: DfsSettings,
    /// How many seconds clients keep the targets that they got: five minutes by default.
    pub time_to_live: Option<u32>,
}

impl NewDfsNamespace {
    /// One of a domain, as Windows Server 2008 and later have it.
    pub fn new(path: impl Into<String>, target: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            target: target.into(),
            kind: DfsKind::DomainV2,
            description: String::new(),
            settings: DfsSettings::default(),
            time_to_live: None,
        }
    }
}

/// A folder to create in a namespace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewDfsFolder {
    /// Such as `\\contoso.com\public\tools\new`. The folders before the last need not be there.
    pub path: String,
    /// The first share that it leads to.
    pub target: String,
    pub description: String,
    pub settings: DfsSettings,
    /// How many seconds clients keep the targets that they got: half an hour by default.
    pub time_to_live: Option<u32>,
}

/// What to change in a namespace or a folder. The rest stays.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DfsChanges {
    pub description: Option<String>,
    /// Offline, clients get no target of it any more.
    pub is_online: Option<bool>,
    pub time_to_live: Option<u32>,
    pub settings: Option<DfsSettings>,
}

impl DfsChanges {
    fn arguments(&self, settings: u32) -> Vec<(&'static str, CimValue)> {
        let mut arguments = Vec::new();
        if let Some(description) = &self.description {
            arguments.push(("Description", string(description)));
        }
        if let Some(is_online) = self.is_online {
            arguments.push(("State", state(is_online)));
        }
        if let Some(time) = self.time_to_live {
            arguments.push(("TimeToLive", CimValue::Uint32(time)));
        }
        if let Some(changed) = self.settings {
            arguments.push(("Flags", CimValue::Uint32(changed.bits() & settings)));
        }
        arguments
    }
}

/// How clients get a target.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DfsTargetChanges {
    pub is_online: Option<bool>,
    pub priority: Option<DfsPriority>,
    /// 0 to 31, the first is 0.
    pub rank: Option<u32>,
}

impl DfsTargetChanges {
    fn arguments(&self) -> Vec<(&'static str, CimValue)> {
        let mut arguments = Vec::new();
        if let Some(is_online) = self.is_online {
            arguments.push(("State", state(is_online)));
        }
        if let Some(priority) = self.priority {
            arguments.push(("ReferralPriorityClass", CimValue::Sint32(priority.code())));
        }
        if let Some(rank) = self.rank {
            arguments.push(("ReferralPriorityRank", CimValue::Uint32(rank)));
        }
        arguments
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
    ///
    /// They come in one answer. That of thousands of folders has more than the 512,000 octets that a client asks for over WinRM and
    /// that a server allows by default (`MaxEnvelopeSizekb`): it takes more in both, or DCOM.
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

    /// Creates a namespace, of a share that is there.
    pub async fn create(&mut self, namespace: &NewDfsNamespace) -> Result<DfsNamespace, C::Error> {
        let mut arguments = vec![
            ("NamespaceRoot", string(&namespace.path)),
            ("NamespaceRootTarget", string(&namespace.target)),
            ("Type", CimValue::Uint32(namespace.kind.code())),
            ("Description", string(&namespace.description)),
            ("Flags", CimValue::Uint32(namespace.settings.bits())),
        ];
        arguments.extend(
            namespace
                .time_to_live
                .map(|time| ("TimeToLive", CimValue::Uint32(time))),
        );
        self.call(NAMESPACE, "NewNamespace", &arguments).await?;
        self.named(&namespace.path).await
    }

    pub async fn change(&mut self, namespace: &DfsNamespace, changes: &DfsChanges) -> Result<(), C::Error> {
        self.set(namespace, changes.arguments(u32::MAX)).await
    }

    /// Lets accounts (`DOMAIN\name`) administer a namespace.
    pub async fn grant_administration(
        &mut self,
        namespace: &DfsNamespace,
        accounts: &[String],
    ) -> Result<(), C::Error> {
        self.set(namespace, vec![("GrantAdminAccess", strings(accounts))]).await
    }

    /// Takes away what [`DfsNamespaces::grant_administration`] gave.
    pub async fn revoke_administration(
        &mut self,
        namespace: &DfsNamespace,
        accounts: &[String],
    ) -> Result<(), C::Error> {
        self.set(namespace, vec![("RevokeAdminAccess", strings(accounts))])
            .await
    }

    /// Removes a namespace **with all its folders**. The shares and their files stay.
    pub async fn remove_with_folders(&mut self, namespace: &DfsNamespace) -> Result<(), C::Error> {
        let arguments = [("NamespaceRoot", string(&namespace.path))];
        self.call(NAMESPACE, "RemoveNamespace", &arguments).await?;
        Ok(())
    }

    /// Adds a server to a namespace, by a share that is there.
    pub async fn add_target(
        &mut self,
        namespace: &DfsNamespace,
        target: &str,
        settings: &DfsTargetChanges,
    ) -> Result<(), C::Error> {
        let mut arguments = settings.arguments();
        arguments.push(("NamespaceRoot", string(&namespace.path)));
        arguments.push(("RootTargetPath", string(target)));
        self.call(ROOT_TARGET, "AddNamespaceRootTarget", &arguments).await?;
        Ok(())
    }

    /// Creates a folder that leads to a share.
    pub async fn create_folder(&mut self, folder: &NewDfsFolder) -> Result<DfsFolder, C::Error> {
        let flags = folder.settings.bits() & DfsSettings::OF_FOLDER;
        let mut arguments = vec![
            ("NamespacePath", string(&folder.path)),
            ("TargetPath", string(&folder.target)),
            ("Description", string(&folder.description)),
            ("Flags", CimValue::Uint32(flags)),
        ];
        arguments.extend(folder.time_to_live.map(|time| ("TimeToLive", CimValue::Uint32(time))));
        self.call(FOLDER, "NewNamespaceFolder", &arguments).await?;
        let found = self
            .get(FOLDER, "GetNamespaceFolder", &[("NamespacePath", &folder.path)])
            .await?;
        Ok(DfsFolder::read(one(found)?))
    }

    pub async fn change_folder(&mut self, folder: &DfsFolder, changes: &DfsChanges) -> Result<(), C::Error> {
        let mut arguments = changes.arguments(DfsSettings::OF_FOLDER);
        if arguments.is_empty() {
            return Ok(());
        }
        arguments.push(("NamespacePath", string(&folder.path)));
        self.call(FOLDER, "SetNamespaceFolder", &arguments).await?;
        Ok(())
    }

    /// Gives a folder another path in its namespace.
    pub async fn move_folder(&mut self, folder: &DfsFolder, path: &str) -> Result<(), C::Error> {
        let arguments = [
            ("NamespacePath", string(&folder.path)),
            ("NewNamespacePath", string(path)),
        ];
        self.call(FOLDER, "MoveNamespaceFolder", &arguments).await?;
        Ok(())
    }

    /// Removes a folder from its namespace, with all its targets. The shares and their files stay.
    pub async fn remove_folder(&mut self, folder: &DfsFolder) -> Result<(), C::Error> {
        let arguments = [("NamespacePath", string(&folder.path))];
        self.call(FOLDER, "RemoveNamespaceFolder", &arguments).await?;
        Ok(())
    }

    /// Lets a folder lead to one more share.
    pub async fn add_folder_target(
        &mut self,
        folder: &DfsFolder,
        target: &str,
        settings: &DfsTargetChanges,
    ) -> Result<(), C::Error> {
        let mut arguments = settings.arguments();
        arguments.push(("NamespacePath", string(&folder.path)));
        arguments.push(("TargetPath", string(target)));
        self.call(FOLDER_TARGET, "AddNamespaceFolderTarget", &arguments).await?;
        Ok(())
    }

    /// Changes how clients get a target, of a namespace or a folder.
    pub async fn change_target(&mut self, target: &DfsTarget, changes: &DfsTargetChanges) -> Result<(), C::Error> {
        let mut arguments = changes.arguments();
        if arguments.is_empty() {
            return Ok(());
        }
        arguments.extend(target.key());
        let (class, method) = if target.is_of_root() {
            (ROOT_TARGET, "SetNamespaceRootTarget")
        } else {
            (FOLDER_TARGET, "SetNamespaceFolderTarget")
        };
        self.call(class, method, &arguments).await?;
        Ok(())
    }

    /// Takes a target away, from a namespace or a folder. The share and its files stay.
    pub async fn remove_target(&mut self, target: &DfsTarget) -> Result<(), C::Error> {
        let (class, method) = if target.is_of_root() {
            (ROOT_TARGET, "RemoveNamespaceRootTarget")
        } else {
            (FOLDER_TARGET, "RemoveNamespaceFolderTarget")
        };
        self.call(class, method, &target.key()).await?;
        Ok(())
    }

    /// Lets accounts (`DOMAIN\name`) see a folder: [`DfsNamespaces::access`].
    pub async fn grant_access(&mut self, folder: &DfsFolder, accounts: &[String]) -> Result<(), C::Error> {
        self.set_access(folder, "GrantNamespaceAccessRights", accounts).await
    }

    /// Hides a folder from accounts, whatever else lets them see it.
    pub async fn refuse_access(&mut self, folder: &DfsFolder, accounts: &[String]) -> Result<(), C::Error> {
        self.set_access(folder, "RevokeNamespaceAccessRights", accounts).await
    }

    /// Takes back what [`DfsNamespaces::grant_access`] and [`DfsNamespaces::refuse_access`] did.
    pub async fn remove_access(&mut self, folder: &DfsFolder, accounts: &[String]) -> Result<(), C::Error> {
        self.set_access(folder, "RemoveNamespaceAccessRights", accounts).await
    }

    async fn set(
        &mut self,
        namespace: &DfsNamespace,
        mut arguments: Vec<(&'static str, CimValue)>,
    ) -> Result<(), C::Error> {
        if arguments.is_empty() {
            return Ok(());
        }
        arguments.push(("NamespaceRoot", string(&namespace.path)));
        self.call(NAMESPACE, "SetNamespace", &arguments).await?;
        Ok(())
    }

    async fn set_access(&mut self, folder: &DfsFolder, method: &str, accounts: &[String]) -> Result<(), C::Error> {
        let arguments = [
            ("NamespacePath", string(&folder.path)),
            ("AccountName", strings(accounts)),
        ];
        self.call(ACCESS, method, &arguments).await?;
        Ok(())
    }

    async fn get(&mut self, class: &str, method: &str, arguments: &[(&str, &str)]) -> Result<Vec<Row>, C::Error> {
        let arguments: Vec<_> = arguments.iter().map(|(name, value)| (*name, string(value))).collect();
        let output = self.call(class, method, &arguments).await?;
        Ok(output.objects(OUTPUT).to_vec())
    }

    async fn call(&mut self, class: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row, C::Error> {
        let output = self.client.call(class, method, arguments).await?;
        // They give none: a failure is an error of WMI.
        if output.return_value().is_some() {
            output.check(method)?;
        }
        Ok(output)
    }
}

fn string(text: &str) -> CimValue {
    CimValue::String(text.to_owned())
}

fn strings(texts: &[String]) -> CimValue {
    CimValue::Array(texts.iter().map(|text| string(text)).collect())
}

fn state(is_online: bool) -> CimValue {
    CimValue::Uint32(if is_online { 4 } else { 3 })
}

fn is_online(row: &Row) -> bool {
    row.number::<u32>("State") != 3
}

fn one(rows: Vec<Row>) -> Result<Row, RowError> {
    let row = rows.into_iter().next();
    row.ok_or_else(|| crate::access::protocol("the method gave no object"))
}
