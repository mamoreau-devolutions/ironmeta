//! The roles and features of a server: `MSFT_ServerManagerDeploymentTasks`.

use core::hash::BuildHasher as _;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use std::collections::hash_map::RandomState;

use ironwmi_wmio::CimValue;

use crate::access::{RowClient, RowError, fail, protocol};
use crate::jobs::JobStatus;
use crate::row::Row;

const TASKS: &str = "MSFT_ServerManagerDeploymentTasks";
const REQUEST: &str = "MSFT_ServerManagerRequestGuid";

/// A role, a service of a role, or a feature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerFeature {
    /// Such as `Web-Server`.
    pub name: String,
    /// In the language of the server.
    pub display_name: String,
    pub description: String,
    pub kind: FeatureKind,
    pub state: FeatureState,
    /// The one that it is a part of.
    pub parent: Option<String>,
    /// Its parts.
    pub parts: Vec<String>,
    /// The others that it needs, besides those that it is a part of.
    pub needs: Vec<String>,
    /// Whether adding the one that it is a part of is meant to add it too.
    pub is_default: bool,
    /// Whether it is installed and waits for someone to configure it.
    pub is_configuration_needed: bool,
    /// The class that stands for it in the calls that add and remove it.
    pub descriptor: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeatureKind {
    Role,
    RoleService,
    Feature,
    Other(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FeatureState {
    Available,
    Installed,
    /// Removed once the server has restarted.
    RemovePending,
    /// Installed once the server has restarted.
    AddPending,
    /// The server does not know it.
    NotPresent,
    /// Its files are not on the server: adding it takes a source, or Windows Update.
    FilesRemoved,
    Other(u8),
}

impl ServerFeature {
    pub fn is_installed(&self) -> bool {
        self.state == FeatureState::Installed
    }

    /// What to add of `all` for the features `names` to work: they, those that they are a part of and those that they need,
    /// without the installed ones.
    ///
    /// # Errors
    ///
    /// The name that is not in `all`.
    pub fn to_add<'a>(all: &'a [ServerFeature], names: &[&str]) -> Result<Vec<&'a ServerFeature>, String> {
        let related = |feature: &'a ServerFeature| feature.parent.iter().chain(&feature.needs).collect();
        closure(all, names, related, |feature| {
            !matches!(feature.state, FeatureState::Installed | FeatureState::AddPending)
        })
    }

    /// What to remove of `all` with the features `names`: they, their parts, and those that need one of these. Only the
    /// installed ones.
    ///
    /// # Errors
    ///
    /// The name that is not in `all`.
    pub fn to_remove<'a>(all: &'a [ServerFeature], names: &[&str]) -> Result<Vec<&'a ServerFeature>, String> {
        let related = |feature: &'a ServerFeature| {
            let others = all.iter().filter(|other| {
                let mut needs = other.parent.iter().chain(&other.needs);
                needs.any(|name| name.eq_ignore_ascii_case(&feature.name))
            });
            others.map(|other| &other.name).collect()
        };
        closure(all, names, related, ServerFeature::is_installed)
    }

    fn read(row: &Row) -> Result<Self, RowError> {
        let descriptor = row.object("Descriptor").map(Row::class_name).unwrap_or_default();
        let name = row.text("UniqueName").to_owned();
        if descriptor.is_empty() || name.is_empty() {
            return Err(protocol("a feature without name or descriptor"));
        }
        let kind = match row.number("FeatureType") {
            0 => FeatureKind::Role,
            1 => FeatureKind::RoleService,
            2 => FeatureKind::Feature,
            other => FeatureKind::Other(other),
        };
        let state = match row.number("Installed") {
            0 => FeatureState::Available,
            1 => FeatureState::Installed,
            2 => FeatureState::RemovePending,
            3 => FeatureState::AddPending,
            4 => FeatureState::NotPresent,
            5 => FeatureState::FilesRemoved,
            other => FeatureState::Other(other),
        };
        const NOT_CONFIGURED: u8 = 1;
        Ok(Self {
            display_name: row.text("DisplayName").to_owned(),
            description: row.text("Description").to_owned(),
            kind,
            state,
            parent: Some(row.text("ParentName").to_owned()).filter(|parent| !parent.is_empty()),
            parts: texts(row, "SubFeatures"),
            needs: texts(row, "NonAncestorDependencies"),
            is_default: row.get("InstallWithParentByDefault") == Some(&CimValue::Boolean(true)),
            is_configuration_needed: state == FeatureState::Installed
                && row.number::<u8>("ConfigurationStatus") == NOT_CONFIGURED,
            descriptor: descriptor.to_owned(),
            name,
        })
    }
}

/// A change that goes on in the server, whatever becomes of the client: [`Features::wait`] follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureRequest {
    high: u64,
    low: u64,
}

impl FeatureRequest {
    /// Another number than any other request: the server knows it by that alone.
    fn new<C: RowClient>() -> Self {
        static COUNT: AtomicU64 = AtomicU64::new(0);
        // A browser gives every client the same keys: the time tells them apart.
        let number = |part: u8| RandomState::new().hash_one((part, C::now(), COUNT.fetch_add(1, Ordering::Relaxed)));
        Self {
            high: number(0),
            low: number(1),
        }
    }

    async fn argument<C: RowClient>(self, client: &mut C) -> Result<CimValue, C::Error> {
        let parts = [
            ("HighHalf", CimValue::Uint64(self.high)),
            ("LowHalf", CimValue::Uint64(self.low)),
        ];
        client.new_object(REQUEST, &parts).await
    }
}

/// How far a change is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureStatus {
    pub is_finished: bool,
    pub percent_complete: u8,
    /// Whether the server has to restart before the change is complete. Nothing here restarts it.
    pub is_restart_needed: bool,
    /// In the language of the server.
    pub warnings: Vec<String>,
}

/// What a change came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureChange {
    /// Whether the server has to restart before the change is complete. Nothing here restarts it.
    pub is_restart_needed: bool,
    /// In the language of the server.
    pub warnings: Vec<String>,
    /// The features with their new state, those that the server tells.
    pub features: Vec<ServerFeature>,
}

/// The roles and features of a server, over DCOM or WinRM: `client.features()`.
///
/// The server adds and removes what it is told to, no more: [`ServerFeature::to_add`] and [`ServerFeature::to_remove`] complete a choice.
/// It never restarts by itself: [`FeatureChange::is_restart_needed`] says that it should.
#[derive(Debug, Clone, Copy)]
pub struct Features<C> {
    client: C,
    limit: Option<Duration>,
}

impl<C: RowClient> Features<C> {
    /// Those of the server of `client`, which is on the namespace `root\Microsoft\Windows\ServerManager`.
    pub fn new(client: C) -> Self {
        Self { client, limit: None }
    }

    /// Waits no longer than `limit` for the server, which goes on: the error is [`RowError::Timeout`]. By default there is no
    /// limit: some features take an hour.
    #[must_use]
    pub fn with_limit(self, limit: Duration) -> Self {
        Self {
            limit: Some(limit),
            ..self
        }
    }

    /// All roles and features, installed or not. The first call after a while can take minutes: the server prepares the answer.
    ///
    /// The answer has more than half a million octets: over WinRM, a server refuses it by default. It takes a larger
    /// `MaxEnvelopeSizekb` in its configuration, and as much in the client, or DCOM.
    pub async fn list(&mut self) -> Result<Vec<ServerFeature>, C::Error> {
        let request = FeatureRequest::new::<C>();
        let arguments = [("RequestGuid", request.argument(&mut self.client).await?)];
        let methods = ("GetServerComponentsAsync", "GetEnumerationRequestState");
        let first = self.call(methods.0, &arguments).await?;
        let (_, features) = self
            .follow(Some(first), methods.1, &arguments, "EnumerationState", |_| ())
            .await?;
        Ok(features)
    }

    /// Adds features, those of [`ServerFeature::to_add`], and waits: see [`Features::start_add`] and [`Features::wait`].
    pub async fn add(
        &mut self,
        features: &[&ServerFeature],
        sources: &[&str],
        on_progress: impl FnMut(&FeatureStatus),
    ) -> Result<FeatureChange, C::Error> {
        let request = self.start_add(features, sources).await?;
        self.wait(&request, on_progress).await
    }

    /// Asks the server to add features. `sources` are folders that it can read, with the files of those that are
    /// [`FeatureState::FilesRemoved`]: without any, it asks Windows Update.
    pub async fn start_add(
        &mut self,
        features: &[&ServerFeature],
        sources: &[&str],
    ) -> Result<FeatureRequest, C::Error> {
        let mut arguments = vec![("ScanForUpdates", CimValue::Boolean(false))];
        if !sources.is_empty() {
            let sources = sources.iter().map(|source| CimValue::String((*source).to_owned()));
            arguments.push(("Source", CimValue::Array(sources.collect())));
        }
        self.start("AddServerComponentAsync", features, arguments).await
    }

    /// Removes features, those of [`ServerFeature::to_remove`], and waits: see [`Features::start_remove`] and [`Features::wait`].
    pub async fn remove(
        &mut self,
        features: &[&ServerFeature],
        deletes_files: bool,
        on_progress: impl FnMut(&FeatureStatus),
    ) -> Result<FeatureChange, C::Error> {
        let request = self.start_remove(features, deletes_files).await?;
        self.wait(&request, on_progress).await
    }

    /// Asks the server to remove features. With `deletes_files`, also their files: adding them again takes a source.
    pub async fn start_remove(
        &mut self,
        features: &[&ServerFeature],
        deletes_files: bool,
    ) -> Result<FeatureRequest, C::Error> {
        let arguments = vec![("DeleteComponents", CimValue::Boolean(deletes_files))];
        self.start("RemoveServerComponentAsync", features, arguments).await
    }

    /// Asks for the state of a change until it ends. `on_progress` gets each state. The change goes on when the future is
    /// dropped: nothing stops it.
    ///
    /// # Errors
    ///
    /// [`RowError::Job`] when the change failed, and [`RowError::Timeout`] after [`Features::with_limit`].
    pub async fn wait(
        &mut self,
        request: &FeatureRequest,
        on_progress: impl FnMut(&FeatureStatus),
    ) -> Result<FeatureChange, C::Error> {
        let arguments = [
            ("KeepAlterationStateOnRestartRequired", CimValue::Boolean(false)),
            ("RequestGuid", request.argument(&mut self.client).await?),
        ];
        let method = "GetAlterationRequestState";
        let (status, features) = self
            .follow(None, method, &arguments, "AlterationState", on_progress)
            .await?;
        Ok(FeatureChange {
            is_restart_needed: status.is_restart_needed,
            warnings: status.warnings,
            features,
        })
    }

    async fn start(
        &mut self,
        method: &str,
        features: &[&ServerFeature],
        mut arguments: Vec<(&str, CimValue)>,
    ) -> Result<FeatureRequest, C::Error> {
        if features.is_empty() {
            return fail(protocol("no feature to change"));
        }
        let request = FeatureRequest::new::<C>();
        let mut descriptors = Vec::with_capacity(features.len());
        for feature in features {
            descriptors.push(self.client.new_object(&feature.descriptor, &[]).await?);
        }
        arguments.push(("RequestGuid", request.argument(&mut self.client).await?));
        arguments.push(("ServerComponentDescriptors", CimValue::Array(descriptors)));
        let output = self.call(method, &arguments).await?;
        read_status(&output, "AlterationState")?;
        Ok(request)
    }

    async fn call(&mut self, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row, C::Error> {
        let output = self.client.call(TASKS, method, arguments).await?;
        output.check(method)?;
        Ok(output)
    }

    /// Calls `method` until the request ends, `output` being the first answer if there is one already.
    async fn follow(
        &mut self,
        mut output: Option<Row>,
        method: &str,
        arguments: &[(&str, CimValue)],
        state: &str,
        mut on_progress: impl FnMut(&FeatureStatus),
    ) -> Result<(FeatureStatus, Vec<ServerFeature>), C::Error> {
        let start = C::now();
        let mut pause = Duration::from_millis(250);
        let mut features = Vec::new();
        loop {
            let output = match output.take() {
                Some(output) => output,
                None => self.call(method, arguments).await?,
            };
            for row in output.objects("ServerComponents") {
                features.push(ServerFeature::read(row)?);
            }
            let status = read_status(&output, state)?;
            on_progress(&status);
            if status.is_finished {
                return Ok((status, features));
            }
            if let Some(limit) = self.limit {
                let left = limit.saturating_sub(C::now().saturating_sub(start));
                if left.is_zero() {
                    let percent = status.percent_complete;
                    let message = format!("the server goes on with the features after {limit:?}, at {percent} %");
                    return fail(RowError::Timeout(message));
                }
                pause = pause.min(left);
            }
            C::sleep(pause).await;
            pause = (pause * 5 / 4).min(Duration::from_secs(2));
        }
    }
}

/// The state of a request.
fn read_status(output: &Row, name: &str) -> Result<FeatureStatus, RowError> {
    const COMPLETED: u8 = 1;
    const FAILED: u8 = 2;
    let row = output
        .object(name)
        .ok_or_else(|| protocol("a request for features without state"))?;
    let (done, total) = (row.number::<u64>("ProgressTicks"), row.number::<u64>("TotalTicks"));
    let state = row.number::<u8>("RequestState");
    let percent = (done * 100).checked_div(total).unwrap_or_default().min(100);
    let percent_complete = percent.try_into().unwrap_or(100);
    if state >= FAILED {
        let error = row.object("Error");
        let text = |name| error.map(|error| error.text(name)).unwrap_or_default();
        let (id, message) = (text("ErrorId"), text("ErrorMessage"));
        return Err(RowError::Job(JobStatus {
            // Exception.
            state: 10,
            percent_complete: percent_complete.into(),
            description: id.to_owned(),
            error_code: 0,
            error_description: if message.is_empty() { id } else { message }.to_owned(),
        }));
    }
    Ok(FeatureStatus {
        is_finished: state == COMPLETED,
        percent_complete,
        is_restart_needed: row.get("RestartRequired") == Some(&CimValue::Boolean(true)),
        warnings: texts(row, "Warnings"),
    })
}

fn texts(row: &Row, name: &str) -> Vec<String> {
    let items = match row.get(name) {
        Some(CimValue::Array(items)) => items.as_slice(),
        _ => &[],
    };
    items.iter().filter_map(CimValue::as_str).map(str::to_owned).collect()
}

/// The features `names`, those related to them, those related to these, and so on, of which it keeps some, in the order of `all`.
fn closure<'a>(
    all: &'a [ServerFeature],
    names: &[&str],
    related: impl Fn(&'a ServerFeature) -> Vec<&'a String>,
    keeps: impl Fn(&ServerFeature) -> bool,
) -> Result<Vec<&'a ServerFeature>, String> {
    let find = |name: &str| {
        let position = all.iter().position(|feature| feature.name.eq_ignore_ascii_case(name));
        position.ok_or_else(|| name.to_owned())
    };
    let mut is_found = vec![false; all.len()];
    let mut left = names.iter().map(|name| find(name)).collect::<Result<Vec<_>, _>>()?;
    while let Some(position) = left.pop() {
        if !core::mem::replace(&mut is_found[position], true) {
            for name in related(&all[position]) {
                left.push(find(name)?);
            }
        }
    }
    let found = all
        .iter()
        .zip(is_found)
        .filter(|(feature, is_found)| *is_found && keeps(feature));
    Ok(found.map(|(feature, _)| feature).collect())
}
