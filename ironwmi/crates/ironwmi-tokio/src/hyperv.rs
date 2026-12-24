//! Virtual machines of Hyper-V: their state and their checkpoints.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use ironwmi_wmio::{CimValue, PathParts};
use tokio::time::Instant;

use crate::access::RowClient;
use crate::admin::{is_no_method, protocol};
use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::jobs::{JOB_STARTED, JobStatus, Jobs};
use crate::row::Row;

/// A virtual machine: `Msvm_ComputerSystem`.
#[derive(Debug, Clone, PartialEq)]
pub struct VirtualMachine {
    /// The GUID, which does not change.
    pub id: String,
    /// The name that people gave it; several can have the same.
    pub name: String,
    /// `EnabledState`: 2 is running, 3 is off, 6 is saved, 9 is paused, 10 is starting.
    pub state: u16,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

impl VirtualMachine {
    fn read(row: Row) -> Result<Self> {
        Ok(Self {
            id: row.text("Name").to_owned(),
            name: row.text("ElementName").to_owned(),
            state: state(&row),
            path: path(&row)?,
            row,
        })
    }
}

/// What a list of virtual machines shows of one: `Msvm_SummaryInformation`. What a machine that is off does not have is 0 or
/// empty.
#[derive(Debug, Clone, PartialEq)]
pub struct MachineSummary {
    /// The GUID: [`VirtualMachine::id`].
    pub id: String,
    pub name: String,
    /// As [`VirtualMachine::state`].
    pub state: u16,
    pub processors: u16,
    /// The use of its processors, in percent.
    pub processor_load: u16,
    /// The memory that it has now, in MB.
    pub memory: u64,
    /// The memory that it could still use, in percent of what it asks for; negative when it lacks some. None without dynamic
    /// memory.
    pub available_memory: Option<i32>,
    pub uptime: Duration,
    /// `OperationalStatus`, of which the first is the whole: 2 is well.
    pub status: Vec<u16>,
    /// The same in the language of the server.
    pub status_descriptions: Vec<String>,
    /// Its system, as the integration services name it.
    pub system: String,
    /// All that Hyper-V told, such as `CreationTime` and `Heartbeat`.
    pub row: Row,
}

impl MachineSummary {
    /// The `MemoryAvailable` of a machine without dynamic memory.
    const NOT_DYNAMIC: i64 = i32::MAX as i64;

    fn read(row: &Row) -> Self {
        let items = |name| match row.get(name) {
            Some(CimValue::Array(items)) => items.as_slice(),
            _ => &[],
        };
        let status = items("OperationalStatus").iter();
        let descriptions = items("StatusDescriptions").iter();
        let available = row.get("MemoryAvailable").and_then(CimValue::as_i64);
        Self {
            id: row.text("Name").to_owned(),
            name: row.text("ElementName").to_owned(),
            state: state(row),
            processors: row.number("NumberOfProcessors"),
            processor_load: row.number("ProcessorLoad"),
            memory: row.number("MemoryUsage"),
            available_memory: available
                .filter(|percent| *percent != Self::NOT_DYNAMIC)
                .and_then(|percent| percent.try_into().ok()),
            uptime: Duration::from_millis(row.number("UpTime")),
            status: status.filter_map(|s| s.as_u64()?.try_into().ok()).collect(),
            status_descriptions: descriptions.filter_map(|s| s.as_str().map(str::to_owned)).collect(),
            system: row.text("GuestOperatingSystem").to_owned(),
            row: row.clone(),
        }
    }
}

/// What to do with a virtual machine: the `RequestedState` of `RequestStateChange`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MachineAction {
    /// Starts it, or resumes it.
    Start = 2,
    /// Cuts its power: [`HyperV::shut_down`] asks its system.
    TurnOff = 3,
    Save = 6,
    Pause = 9,
    /// Restarts it without asking its system, which [`HyperV::restart`] does.
    Reset = 11,
}

/// The [`VirtualMachine::state`] of a machine that runs.
pub const RUNNING: u16 = 2;
/// The [`VirtualMachine::state`] of a machine that is off.
pub const OFF: u16 = 3;

/// Why the system of a virtual machine cannot be shut down or restarted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MachineError {
    /// The machine is off, saved, paused or changing: its [`VirtualMachine::state`].
    NotRunning { state: u16 },
    /// Its system has no integration services, has not started them yet, or the shutdown is not among those allowed.
    NoIntegrationServices,
    /// Its system is not ready, such as while it starts.
    NotReady,
    /// Somebody has locked it: only a forced shutdown works.
    Locked,
    /// It shuts down already.
    ShuttingDown,
    /// The Hyper-V of the server cannot ask for a restart.
    NoRestart,
}

impl MachineError {
    /// The code that Hyper-V has for it.
    pub(crate) const fn code(self) -> u32 {
        match self {
            Self::NotRunning { .. } => 32775,
            Self::NoIntegrationServices | Self::NoRestart => 32770,
            Self::NotReady => 32780,
            Self::Locked => 32781,
            Self::ShuttingDown => 32782,
        }
    }
}

impl std::fmt::Display for MachineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning { state } => write!(f, "the virtual machine does not run (state {state})"),
            Self::NoIntegrationServices => f.write_str(
                "the system of the virtual machine has no integration service for the shutdown, or it does not answer",
            ),
            Self::NotReady => f.write_str("the system of the virtual machine is not ready"),
            Self::Locked => f.write_str("the virtual machine is locked: only a forced shutdown works"),
            Self::ShuttingDown => f.write_str("the system of the virtual machine shuts down already"),
            Self::NoRestart => f.write_str("the Hyper-V of the server cannot ask a system to restart"),
        }
    }
}

/// A checkpoint of a virtual machine: `Msvm_VirtualSystemSettingData`.
#[derive(Debug, Clone, PartialEq)]
pub struct Checkpoint {
    /// It does not change.
    pub id: String,
    pub name: String,
    /// The [`Checkpoint::id`] of the checkpoint it was made from.
    pub parent: Option<String>,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

/// The virtual machines of a server, over DCOM or WinRM: `client.hyperv()`. The calls wait for the jobs that Hyper-V
/// gives, whose states `on_progress` gets.
#[derive(Debug, Clone, Copy)]
pub struct HyperV<C> {
    jobs: Jobs<C>,
}

impl WmiClient {
    /// The virtual machines of the server. The client is on the namespace `root\virtualization\v2`.
    pub fn hyperv(&self) -> HyperV<&Self> {
        HyperV { jobs: self.jobs() }
    }
}

#[cfg(feature = "winrm")]
impl crate::WinRmClient {
    /// The virtual machines of the server. The client is on the namespace `root\virtualization\v2`.
    pub fn hyperv(&mut self) -> HyperV<&mut Self> {
        HyperV { jobs: self.jobs() }
    }
}

#[cfg(feature = "winrm")]
impl crate::WmiQueryClient {
    /// The virtual machines of the server, whatever the namespace of the client.
    pub fn hyperv(&mut self) -> HyperV<crate::access::InNamespace<'_>> {
        let client = crate::access::InNamespace {
            client: self,
            namespace: "root\\virtualization\\v2".to_owned(),
        };
        HyperV {
            jobs: Jobs::new(client),
        }
    }
}

impl<C: RowClient> HyperV<C> {
    /// Waits no longer than `limit` for a job: see [`Jobs::with_limit`].
    #[must_use]
    pub fn with_limit(self, limit: Duration) -> Self {
        Self {
            jobs: self.jobs.with_limit(limit),
        }
    }

    pub async fn machines(&mut self) -> Result<Vec<VirtualMachine>> {
        let systems = self.jobs.client.rows("SELECT * FROM Msvm_ComputerSystem").await?;
        // The server itself is one, whose name is no GUID.
        let machines = systems.into_iter().filter(|system| is_guid(system.text("Name")));
        machines.map(VirtualMachine::read).collect()
    }

    /// The machine whose GUID is `id`, in any case; None when the server does not have it.
    pub async fn machine(&mut self, id: &str) -> Result<Option<VirtualMachine>> {
        if !is_guid(id) {
            return Err(protocol("the identifier of a virtual machine is a GUID"));
        }
        let id = id.to_ascii_uppercase();
        let query = format!("SELECT * FROM Msvm_ComputerSystem WHERE Name='{id}'");
        let machines = self.jobs.client.rows(&query).await?;
        machines.into_iter().next().map(VirtualMachine::read).transpose()
    }

    /// What a list of machines shows, for all of them in one call.
    pub async fn summaries(&mut self) -> Result<Vec<MachineSummary>> {
        const METHOD: &str = "GetSummaryInformation";
        // Name, ElementName, CreationTime, NumberOfProcessors, EnabledState, ProcessorLoad, MemoryUsage, Heartbeat, Uptime,
        // GuestOperatingSystem, OperationalStatus, StatusDescriptions, MemoryAvailable, AvailableMemoryBuffer.
        let codes = [0, 1, 2, 4, 100, 101, 103, 104, 105, 106, 110, 111, 112, 113];
        let codes = codes.map(CimValue::Uint32).to_vec();
        // Without settings, of all machines.
        let arguments = [("RequestedInformation", CimValue::Array(codes))];
        let service = self.service(MANAGEMENT).await?;
        let output = self.jobs.client.call(&service, METHOD, &arguments).await?;
        output.check(METHOD)?;
        let summaries = output.objects("SummaryInformation").iter();
        Ok(summaries.map(MachineSummary::read).collect())
    }

    /// The IP addresses of the machines that run, by [`VirtualMachine::id`], as their integration services tell them.
    pub async fn addresses(&mut self) -> Result<BTreeMap<String, Vec<IpAddr>>> {
        let query = "SELECT InstanceID, IPAddresses FROM Msvm_GuestNetworkAdapterConfiguration";
        let mut addresses = BTreeMap::<_, Vec<_>>::new();
        for adapter in self.jobs.client.rows(query).await? {
            // `Microsoft:GuestNetwork\<machine>\<adapter>`.
            let mut parts = adapter.text("InstanceID").split('\\');
            let Some(id) = parts.find(|part| is_guid(part)) else {
                continue;
            };
            let Some(CimValue::Array(items)) = adapter.get("IPAddresses") else {
                continue;
            };
            let items = items.iter().filter_map(|item| item.as_str()?.parse::<IpAddr>().ok());
            addresses.entry(id.to_ascii_uppercase()).or_default().extend(items);
        }
        Ok(addresses)
    }

    /// Changes the state of a machine. It returns when Hyper-V has done it, which is before the system of the machine has
    /// started.
    pub async fn request(
        &mut self,
        machine: &VirtualMachine,
        action: MachineAction,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let arguments = [("RequestedState", CimValue::Uint16(action as u16))];
        self.jobs
            .run(&machine.path, "RequestStateChange", &arguments, on_progress)
            .await?;
        Ok(())
    }

    /// Asks the system of a machine to shut down, through its integration services. `reason` is for its event log. A system
    /// that nobody has locked shuts down; with `is_forced` a locked one does too, and the programs that do not agree end.
    ///
    /// It returns when the system has begun: [`HyperV::wait_for_state`] with [`OFF`] waits for the end. A program or a user
    /// may still stop it.
    ///
    /// # Errors
    ///
    /// [`Error::Machine`] when the machine does not run, or its system cannot be asked.
    pub async fn shut_down(&mut self, machine: &VirtualMachine, is_forced: bool, reason: &str) -> Result<()> {
        self.ask_system(machine, "InitiateShutdown", is_forced, reason).await
    }

    /// Asks the system of a machine to restart: as [`HyperV::shut_down`]. The state of the machine does not change.
    ///
    /// # Errors
    ///
    /// [`Error::Machine`], also for a server whose Hyper-V cannot ask for it.
    pub async fn restart(&mut self, machine: &VirtualMachine, is_forced: bool, reason: &str) -> Result<()> {
        let result = self.ask_system(machine, "InitiateReboot", is_forced, reason).await;
        result.map_err(|error| match error {
            error if is_no_method(&error) => Error::Machine(MachineError::NoRestart),
            error => error,
        })
    }

    async fn ask_system(
        &mut self,
        machine: &VirtualMachine,
        method: &'static str,
        is_forced: bool,
        reason: &str,
    ) -> Result<()> {
        let state = self.state(machine).await?;
        if state != RUNNING {
            return Err(Error::Machine(MachineError::NotRunning { state }));
        }
        let query = format!("SELECT * FROM Msvm_ShutdownComponent WHERE SystemName='{}'", machine.id);
        let components = self.jobs.client.rows(&query).await?;
        let component = components
            .first()
            .filter(|component| !has_lost_contact(component))
            .ok_or(Error::Machine(MachineError::NoIntegrationServices))?;
        let arguments = [
            ("Force", CimValue::Boolean(is_forced)),
            ("Reason", CimValue::String(reason.to_owned())),
        ];
        let output = self.jobs.client.call(&path(component)?, method, &arguments).await?;
        match output.return_value() {
            // The method has no job among its results.
            Some(0 | JOB_STARTED) => Ok(()),
            Some(32780) => Err(Error::Machine(MachineError::NotReady)),
            Some(32781) => Err(Error::Machine(MachineError::Locked)),
            Some(32782) => Err(Error::Machine(MachineError::ShuttingDown)),
            _ => output.check(method),
        }
    }

    /// The `EnabledState` that a machine has now.
    pub async fn state(&mut self, machine: &VirtualMachine) -> Result<u16> {
        Ok(state(&self.jobs.client.row(&machine.path).await?))
    }

    /// Asks once a second for the state of a machine until it is `state`, such as [`OFF`] after [`HyperV::shut_down`].
    ///
    /// # Errors
    ///
    /// [`Error::Timeout`] when it is not after `limit`.
    pub async fn wait_for_state(&mut self, machine: &VirtualMachine, state: u16, limit: Duration) -> Result<()> {
        let start = Instant::now();
        while self.state(machine).await? != state {
            let left = limit.saturating_sub(start.elapsed());
            if left.is_zero() {
                let message = format!("the virtual machine is not in state {state} after {limit:?}");
                return Err(Error::Timeout(message));
            }
            tokio::time::sleep(left.min(Duration::from_secs(1))).await;
        }
        Ok(())
    }

    /// The checkpoints of a machine, in the order of the server.
    pub async fn checkpoints(&mut self, machine: &VirtualMachine) -> Result<Vec<Checkpoint>> {
        let query = format!(
            "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{}'",
            machine.id
        );
        let settings = self.jobs.client.rows(&query).await?;
        // The others are the settings that the machine has, or will have.
        let checkpoints = settings.into_iter().filter(|settings| {
            let kind = settings.text("VirtualSystemType");
            kind.starts_with("Microsoft:Hyper-V:Snapshot:")
        });
        checkpoints
            .map(|row| {
                // A path as text, whose only key is the identifier.
                let parent = PathParts::parse(row.text("Parent")).and_then(|mut path| path.keys.pop());
                Ok(Checkpoint {
                    id: row.text("InstanceID").to_owned(),
                    name: row.text("ElementName").to_owned(),
                    parent: parent.map(|(_, id)| id),
                    path: path(&row)?,
                    row,
                })
            })
            .collect()
    }

    /// Makes a checkpoint, with the memory of a machine that runs. Hyper-V names it: [`HyperV::rename_checkpoint`].
    pub async fn create_checkpoint(
        &mut self,
        machine: &VirtualMachine,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        const FULL: u16 = 2;
        let arguments = [
            ("AffectedSystem", CimValue::Reference(machine.path.clone())),
            ("SnapshotSettings", CimValue::String(String::new())),
            ("SnapshotType", CimValue::Uint16(FULL)),
        ];
        self.call_service(SNAPSHOTS, "CreateSnapshot", &arguments, on_progress)
            .await
            .map(drop)
    }

    /// Takes a machine back to a checkpoint: what it did since is lost. The machine has to be off or saved.
    pub async fn apply_checkpoint(
        &mut self,
        checkpoint: &Checkpoint,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let arguments = [("Snapshot", CimValue::Reference(checkpoint.path.clone()))];
        self.call_service(SNAPSHOTS, "ApplySnapshot", &arguments, on_progress)
            .await
            .map(drop)
    }

    /// Deletes a checkpoint, and with `is_tree` those that were made from it.
    pub async fn delete_checkpoint(
        &mut self,
        checkpoint: &Checkpoint,
        is_tree: bool,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let (method, parameter) = if is_tree {
            ("DestroySnapshotTree", "SnapshotSettingData")
        } else {
            ("DestroySnapshot", "AffectedSnapshot")
        };
        let arguments = [(parameter, CimValue::Reference(checkpoint.path.clone()))];
        self.call_service(SNAPSHOTS, method, &arguments, on_progress)
            .await
            .map(drop)
    }

    pub async fn rename_checkpoint(
        &mut self,
        checkpoint: &Checkpoint,
        name: &str,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let changes = [("ElementName", CimValue::String(name.to_owned()))];
        let settings = self.jobs.client.text_of(&checkpoint.row, &changes).await?;
        let arguments = [("SystemSettings", CimValue::String(settings))];
        self.call_service(MANAGEMENT, "ModifySystemSettings", &arguments, on_progress)
            .await
            .map(drop)
    }

    /// The path of the only instance of `class`.
    async fn service(&mut self, class: &str) -> Result<String> {
        let services = self.jobs.client.rows(&format!("SELECT * FROM {class}")).await?;
        let service = services.first();
        path(service.ok_or_else(|| protocol(&format!("the server has no {class}")))?)
    }

    async fn call_service(
        &mut self,
        class: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<Row> {
        let service = self.service(class).await?;
        self.jobs.run(&service, method, arguments, on_progress).await
    }
}

const SNAPSHOTS: &str = "Msvm_VirtualSystemSnapshotService";
const MANAGEMENT: &str = "Msvm_VirtualSystemManagementService";

fn path(row: &Row) -> Result<String> {
    let path = row.path().map(str::to_owned);
    path.ok_or_else(|| protocol("an instance without key"))
}

fn state(machine: &Row) -> u16 {
    machine.number("EnabledState")
}

/// Whether the integration service of a system does not answer.
fn has_lost_contact(component: &Row) -> bool {
    const NO_CONTACT: u64 = 12;
    const LOST_COMMUNICATION: u64 = 13;
    match component.get("OperationalStatus") {
        Some(CimValue::Array(status)) => {
            let status = status.first().and_then(CimValue::as_u64);
            matches!(status, Some(NO_CONTACT | LOST_COMMUNICATION))
        }
        _ => false,
    }
}

fn is_guid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}
