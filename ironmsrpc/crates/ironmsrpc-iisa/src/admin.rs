//! Application pools, sites, and the accounts that they use.

use ironmsrpc_tokio::dcom::DcomClient;
use ironmsrpc_tokio::{Error, Result};

use crate::constants::{APPHOST, APPLICATION_POOLS, SITES, hresult};
use crate::objects::{AdminManager, Element};
use crate::value::Value;

/// The state of an application pool or a site.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunState {
    Starting,
    Started,
    Stopping,
    Stopped,
    /// The server does not know, as when its services are stopped.
    Unknown,
}

impl RunState {
    fn parse(name: &str) -> Self {
        match name {
            "Starting" => Self::Starting,
            "Started" => Self::Started,
            "Stopping" => Self::Stopping,
            "Stopped" => Self::Stopped,
            _ => Self::Unknown,
        }
    }
}

/// The account that the processes of an application pool run as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolIdentity {
    LocalSystem,
    LocalService,
    NetworkService,
    /// The virtual account `IIS AppPool\<pool>`.
    ApplicationPoolIdentity,
    /// The account of this name.
    SpecificUser(String),
    /// A kind of identity that this crate does not know.
    Other(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationPool {
    pub name: String,
    pub state: RunState,
    pub auto_start: bool,
    /// `Integrated` or `Classic`.
    pub pipeline_mode: String,
    /// `v4.0`, or empty without managed code.
    pub runtime_version: String,
    pub identity: PoolIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub name: String,
    pub id: u32,
    pub state: RunState,
    pub auto_start: bool,
    /// Each protocol with its binding, such as `http` and `*:80:`.
    pub bindings: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualDirectory {
    pub site: String,
    /// The path of the application in the site, such as `/`.
    pub application: String,
    /// The application pool of the application.
    pub application_pool: String,
    /// The path of the directory in the application, such as `/`.
    pub path: String,
    pub physical_path: String,
    /// The account that reads the physical path, or empty.
    pub user_name: String,
}

/// Where the configuration of a server holds a user name and its password.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdentityPlace {
    ApplicationPool(String),
    /// What the application pools have that do not set it themselves.
    ApplicationPoolDefaults,
    VirtualDirectory {
        site: String,
        application: String,
        path: String,
    },
    /// What the virtual directories have that do not set it themselves.
    VirtualDirectoryDefaults,
}

/// An account that the configuration uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityUse {
    pub place: IdentityPlace,
    /// As it is written there: `DOMAIN\user`, `user@domain`, `.\user` or `user`.
    pub user_name: String,
}

/// The IIS of a server.
///
/// Changes are kept by the server until [`commit`](Self::commit), and lost if it is not called; starting, stopping
/// and recycling happen at once. Passwords are sent, and no result, error or `Debug` form holds one.
#[derive(Debug)]
pub struct IisAdmin {
    manager: AdminManager,
}

/// The error for something that the configuration does not have, as the server gives for a name it lacks.
fn missing(operation: &'static str) -> Error {
    Error::Status {
        operation,
        status: hresult::INVALID_INDEX,
    }
}

async fn text(element: &Element, name: &str) -> Result<String> {
    element.property(name).await?.string_value().await
}

async fn flag(element: &Element, name: &str) -> Result<bool> {
    Ok(element.property(name).await?.value().await?.as_bool() == Some(true))
}

async fn state(element: &Element) -> Result<RunState> {
    // The server computes this one, and fails when its services do not run.
    match text(element, "state").await {
        Ok(state) => Ok(RunState::parse(&state)),
        Err(Error::Status { .. }) => Ok(RunState::Unknown),
        Err(error) => Err(error),
    }
}

async fn items(element: &Element) -> Result<Vec<Element>> {
    match element.collection().await? {
        Some(collection) => collection.items().await,
        None => Ok(Vec::new()),
    }
}

/// The item of `element`'s collection whose property `key` is `value`, without regard to case.
async fn find(element: &Element, key: &str, value: &str, operation: &'static str) -> Result<Element> {
    for item in items(element).await? {
        if text(&item, key).await?.to_lowercase() == value.to_lowercase() {
            return Ok(item);
        }
    }
    Err(missing(operation))
}

impl IisAdmin {
    /// Administers the server of `dcom`, whose account must be an administrator of it.
    pub async fn connect(dcom: &DcomClient) -> Result<Self> {
        let manager = AdminManager::writable(dcom).await?;
        manager.set_commit_path(APPHOST).await?;
        Ok(Self { manager })
    }

    /// Reads, starts, stops and recycles; changing the configuration fails.
    pub async fn connect_read_only(dcom: &DcomClient) -> Result<Self> {
        Ok(Self {
            manager: AdminManager::read_only(dcom).await?,
        })
    }

    pub const fn manager(&self) -> &AdminManager {
        &self.manager
    }

    /// Any section, to read and change; see [`AdminManager::section`].
    pub async fn section(&self, section: &str, path: &str) -> Result<Element> {
        self.manager.section(section, path).await
    }

    /// Writes the changes.
    pub async fn commit(&self) -> Result<()> {
        self.manager.commit_changes().await
    }

    pub async fn application_pools(&self) -> Result<Vec<ApplicationPool>> {
        let mut pools = Vec::new();
        for pool in items(&self.section(APPLICATION_POOLS, APPHOST).await?).await? {
            let process = pool.element("processModel").await?;
            let identity = match text(&process, "identityType").await?.as_str() {
                "LocalSystem" => PoolIdentity::LocalSystem,
                "LocalService" => PoolIdentity::LocalService,
                "NetworkService" => PoolIdentity::NetworkService,
                "ApplicationPoolIdentity" => PoolIdentity::ApplicationPoolIdentity,
                "SpecificUser" => PoolIdentity::SpecificUser(text(&process, "userName").await?),
                other => PoolIdentity::Other(other.to_owned()),
            };
            pools.push(ApplicationPool {
                name: text(&pool, "name").await?,
                state: state(&pool).await?,
                auto_start: flag(&pool, "autoStart").await?,
                pipeline_mode: text(&pool, "managedPipelineMode").await?,
                runtime_version: text(&pool, "managedRuntimeVersion").await?,
                identity,
            });
        }
        Ok(pools)
    }

    pub async fn sites(&self) -> Result<Vec<Site>> {
        let mut sites = Vec::new();
        for site in items(&self.section(SITES, APPHOST).await?).await? {
            let id = site.property("id").await?.value().await?.as_i64();
            let mut bindings = Vec::new();
            for binding in items(&site.element("bindings").await?).await? {
                bindings.push((
                    text(&binding, "protocol").await?,
                    text(&binding, "bindingInformation").await?,
                ));
            }
            sites.push(Site {
                name: text(&site, "name").await?,
                id: id.and_then(|id| u32::try_from(id).ok()).unwrap_or_default(),
                state: state(&site).await?,
                auto_start: flag(&site, "serverAutoStart").await?,
                bindings,
            });
        }
        Ok(sites)
    }

    /// The virtual directories of every application of every site.
    pub async fn virtual_directories(&self) -> Result<Vec<VirtualDirectory>> {
        let mut directories = Vec::new();
        for site in items(&self.section(SITES, APPHOST).await?).await? {
            let site_name = text(&site, "name").await?;
            for application in items(&site).await? {
                let path = text(&application, "path").await?;
                let application_pool = text(&application, "applicationPool").await?;
                for directory in items(&application).await? {
                    directories.push(VirtualDirectory {
                        site: site_name.clone(),
                        application: path.clone(),
                        application_pool: application_pool.clone(),
                        path: text(&directory, "path").await?,
                        physical_path: text(&directory, "physicalPath").await?,
                        user_name: text(&directory, "userName").await?,
                    });
                }
            }
        }
        Ok(directories)
    }

    /// Every account that the application pools, the virtual directories and their defaults use.
    pub async fn identities(&self) -> Result<Vec<IdentityUse>> {
        let mut uses = Vec::new();
        for pool in self.application_pools().await? {
            if let PoolIdentity::SpecificUser(user_name) = pool.identity {
                uses.push(IdentityUse {
                    place: IdentityPlace::ApplicationPool(pool.name),
                    user_name,
                });
            }
        }
        for directory in self.virtual_directories().await? {
            uses.push(IdentityUse {
                place: IdentityPlace::VirtualDirectory {
                    site: directory.site,
                    application: directory.application,
                    path: directory.path,
                },
                user_name: directory.user_name,
            });
        }
        for place in [
            IdentityPlace::ApplicationPoolDefaults,
            IdentityPlace::VirtualDirectoryDefaults,
        ] {
            let holder = self.holder(&place).await?;
            // The name stays there when the defaults change to an account of the system.
            if place == IdentityPlace::ApplicationPoolDefaults && text(&holder, "identityType").await? != "SpecificUser"
            {
                continue;
            }
            let user_name = text(&holder, "userName").await?;
            uses.push(IdentityUse { place, user_name });
        }
        uses.retain(|used| !used.user_name.is_empty());
        Ok(uses)
    }

    /// The element whose `userName` and `password` are those of `place`.
    async fn holder(&self, place: &IdentityPlace) -> Result<Element> {
        match place {
            IdentityPlace::ApplicationPool(name) => self.pool(name).await?.element("processModel").await,
            IdentityPlace::ApplicationPoolDefaults => {
                let pools = self.section(APPLICATION_POOLS, APPHOST).await?;
                let defaults = pools.element("applicationPoolDefaults").await?;
                defaults.element("processModel").await
            }
            IdentityPlace::VirtualDirectory {
                site,
                application,
                path,
            } => {
                let site = self.site(site).await?;
                let application = find(&site, "path", application, "finding the application").await?;
                find(&application, "path", path, "finding the virtual directory").await
            }
            IdentityPlace::VirtualDirectoryDefaults => {
                let sites = self.section(SITES, APPHOST).await?;
                sites.element("virtualDirectoryDefaults").await
            }
        }
    }

    async fn pool(&self, name: &str) -> Result<Element> {
        let pools = self.section(APPLICATION_POOLS, APPHOST).await?;
        find(&pools, "name", name, "finding the application pool").await
    }

    async fn site(&self, name: &str) -> Result<Element> {
        let sites = self.section(SITES, APPHOST).await?;
        find(&sites, "name", name, "finding the site").await
    }

    /// Sets the password of the account that `place` uses. [`commit`](Self::commit) writes it; a pool that runs takes
    /// it when it starts new processes, as after [`recycle_pool`](Self::recycle_pool).
    pub async fn set_password(&self, place: &IdentityPlace, password: &str) -> Result<()> {
        let holder = self.holder(place).await?;
        holder.property("password").await?.set_value(&password.into()).await
    }

    /// Makes `place` use the account `user_name` with `password`, which is empty for a group-managed service account.
    /// [`commit`](Self::commit) writes it.
    pub async fn set_identity(&self, place: &IdentityPlace, user_name: &str, password: &str) -> Result<()> {
        let holder = self.holder(place).await?;
        if matches!(
            place,
            IdentityPlace::ApplicationPool(_) | IdentityPlace::ApplicationPoolDefaults
        ) {
            let kind = holder.property("identityType").await?;
            kind.set_value(&"SpecificUser".into()).await?;
        }
        holder.property("userName").await?.set_value(&user_name.into()).await?;
        holder.property("password").await?.set_value(&password.into()).await
    }

    /// Makes application pool `pool` run as an account of the system, without a name or password.
    /// [`commit`](Self::commit) writes it.
    pub async fn set_system_identity(&self, pool: &str, identity: &PoolIdentity) -> Result<()> {
        let kind = match identity {
            PoolIdentity::LocalSystem => "LocalSystem",
            PoolIdentity::LocalService => "LocalService",
            PoolIdentity::NetworkService => "NetworkService",
            PoolIdentity::ApplicationPoolIdentity => "ApplicationPoolIdentity",
            PoolIdentity::Other(kind) => kind,
            PoolIdentity::SpecificUser(_) => {
                return Err(Error::Protocol(String::from(
                    "an account needs its password: set_identity",
                )));
            }
        };
        let process = self.pool(pool).await?.element("processModel").await?;
        process.property("identityType").await?.set_value(&kind.into()).await?;
        process.property("userName").await?.clear().await?;
        process.property("password").await?.clear().await
    }

    /// Starts application pool `name`, which fails for one that runs.
    pub async fn start_pool(&self, name: &str) -> Result<()> {
        run(&self.pool(name).await?, "Start").await
    }

    /// Stops application pool `name`, which fails for one that is stopped.
    pub async fn stop_pool(&self, name: &str) -> Result<()> {
        run(&self.pool(name).await?, "Stop").await
    }

    /// Replaces the processes of application pool `name`, which fails for one that is stopped.
    pub async fn recycle_pool(&self, name: &str) -> Result<()> {
        run(&self.pool(name).await?, "Recycle").await
    }

    pub async fn start_site(&self, name: &str) -> Result<()> {
        run(&self.site(name).await?, "Start").await
    }

    pub async fn stop_site(&self, name: &str) -> Result<()> {
        run(&self.site(name).await?, "Stop").await
    }

    /// Values of a section or of one of its elements, by name; one that the server refuses to give is left out.
    /// A password among them comes in clear.
    pub async fn values(element: &Element) -> Result<Vec<(String, Value)>> {
        let mut values = Vec::new();
        for property in element.properties().await? {
            match property.value().await {
                Ok(value) => values.push((property.name().await?, value)),
                Err(Error::Status { .. }) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(values)
    }
}

async fn run(element: &Element, method: &str) -> Result<()> {
    element.method(method).await?.execute(&[]).await.map(drop)
}
