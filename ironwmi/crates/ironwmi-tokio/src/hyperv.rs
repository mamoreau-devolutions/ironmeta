//! Virtual machines of Hyper-V: their state and their checkpoints.

use std::time::Duration;

use ironwmi_wmio::{CimValue, InstanceType};

use crate::admin::{check, is_no_method, protocol, return_value};
use crate::client::WmiClient;
use crate::error::{Error, Result};
use crate::jobs::{JOB_STARTED, JobStatus};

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
    pub instance: InstanceType,
    /// Its path, for the methods of [`WmiClient`].
    pub path: String,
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
    pub instance: InstanceType,
    /// Its path, for the methods of [`WmiClient`].
    pub path: String,
}

/// The virtual machines of a server: see [`WmiClient::hyperv`]. The calls wait for the jobs that Hyper-V gives, whose
/// states `on_progress` gets.
#[derive(Debug, Clone, Copy)]
pub struct HyperV<'a> {
    client: &'a WmiClient,
}

impl WmiClient {
    /// The virtual machines of the server. The client is on the namespace `root\virtualization\v2`.
    pub fn hyperv(&self) -> HyperV<'_> {
        HyperV { client: self }
    }
}

impl HyperV<'_> {
    pub async fn machines(&self) -> Result<Vec<VirtualMachine>> {
        let systems = self.client.query_instances("SELECT * FROM Msvm_ComputerSystem").await?;
        // The server itself is one, whose name is no GUID.
        let machines = systems.into_iter().filter(|system| is_guid(text(system, "Name")));
        machines
            .map(|instance| {
                Ok(VirtualMachine {
                    id: text(&instance, "Name").to_owned(),
                    name: text(&instance, "ElementName").to_owned(),
                    state: state(&instance),
                    path: path(&instance)?,
                    instance,
                })
            })
            .collect()
    }

    /// Changes the state of a machine. It returns when Hyper-V has done it, which is before the system of the machine has
    /// started.
    pub async fn request(
        &self,
        machine: &VirtualMachine,
        action: MachineAction,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let arguments = [("RequestedState", CimValue::Uint16(action as u16))];
        self.client
            .call_and_wait(&machine.path, "RequestStateChange", arguments, on_progress)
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
    pub async fn shut_down(&self, machine: &VirtualMachine, is_forced: bool, reason: &str) -> Result<()> {
        self.ask_system(machine, "InitiateShutdown", is_forced, reason).await
    }

    /// Asks the system of a machine to restart: as [`HyperV::shut_down`]. The state of the machine does not change.
    ///
    /// # Errors
    ///
    /// [`Error::Machine`], also for a server whose Hyper-V cannot ask for it.
    pub async fn restart(&self, machine: &VirtualMachine, is_forced: bool, reason: &str) -> Result<()> {
        let result = self.ask_system(machine, "InitiateReboot", is_forced, reason).await;
        result.map_err(|error| match error {
            error if is_no_method(&error) => Error::Machine(MachineError::NoRestart),
            error => error,
        })
    }

    async fn ask_system(
        &self,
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
        let components = self.client.query_instances(&query).await?;
        let component = components
            .first()
            .filter(|component| !has_lost_contact(component))
            .ok_or(Error::Machine(MachineError::NoIntegrationServices))?;
        let arguments = [
            ("Force", CimValue::Boolean(is_forced)),
            ("Reason", CimValue::String(reason.to_owned())),
        ];
        let output = self.client.call_method(&path(component)?, method, arguments).await?;
        match output.as_ref().and_then(return_value) {
            // The method has no job among its results.
            Some(0 | JOB_STARTED) => Ok(()),
            Some(32780) => Err(Error::Machine(MachineError::NotReady)),
            Some(32781) => Err(Error::Machine(MachineError::Locked)),
            Some(32782) => Err(Error::Machine(MachineError::ShuttingDown)),
            _ => check(method, output).map(drop),
        }
    }

    /// The `EnabledState` that a machine has now.
    pub async fn state(&self, machine: &VirtualMachine) -> Result<u16> {
        Ok(state(&self.client.get_instance(&machine.path).await?))
    }

    /// Asks once a second for the state of a machine until it is `state`, such as [`OFF`] after [`HyperV::shut_down`].
    ///
    /// # Errors
    ///
    /// [`Error::Timeout`] when it is not after `limit`.
    pub async fn wait_for_state(&self, machine: &VirtualMachine, state: u16, limit: Duration) -> Result<()> {
        let wait = async {
            while self.state(machine).await? != state {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Ok(())
        };
        let message = || format!("the virtual machine is not in state {state} after {limit:?}");
        tokio::time::timeout(limit, wait)
            .await
            .map_err(|_| Error::Timeout(message()))?
    }

    /// The checkpoints of a machine, in the order of the server.
    pub async fn checkpoints(&self, machine: &VirtualMachine) -> Result<Vec<Checkpoint>> {
        let query = format!(
            "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{}'",
            machine.id
        );
        let settings = self.client.query_instances(&query).await?;
        // The others are the settings that the machine has, or will have.
        let checkpoints = settings.into_iter().filter(|settings| {
            let kind = text(settings, "VirtualSystemType");
            kind.starts_with("Microsoft:Hyper-V:Snapshot:")
        });
        checkpoints
            .map(|instance| {
                // A path, whose only key is the identifier.
                let parent = instance.get("Parent").and_then(CimValue::as_str);
                let parent = parent.and_then(|path| {
                    let (_, id) = path.split_once("InstanceID=\"")?;
                    Some(id.trim_end_matches('"').replace("\\\\", "\\"))
                });
                Ok(Checkpoint {
                    id: text(&instance, "InstanceID").to_owned(),
                    name: text(&instance, "ElementName").to_owned(),
                    parent,
                    path: path(&instance)?,
                    instance,
                })
            })
            .collect()
    }

    /// Makes a checkpoint, with the memory of a machine that runs. Hyper-V names it: [`HyperV::rename_checkpoint`].
    pub async fn create_checkpoint(&self, machine: &VirtualMachine, on_progress: impl FnMut(&JobStatus)) -> Result<()> {
        const FULL: u16 = 2;
        let arguments = [
            ("AffectedSystem", CimValue::Reference(machine.path.clone())),
            ("SnapshotSettings", CimValue::String(String::new())),
            ("SnapshotType", CimValue::Uint16(FULL)),
        ];
        self.call_service(SNAPSHOTS, "CreateSnapshot", arguments, on_progress)
            .await
    }

    /// Takes a machine back to a checkpoint: what it did since is lost. The machine has to be off or saved.
    pub async fn apply_checkpoint(&self, checkpoint: &Checkpoint, on_progress: impl FnMut(&JobStatus)) -> Result<()> {
        let arguments = [("Snapshot", CimValue::Reference(checkpoint.path.clone()))];
        self.call_service(SNAPSHOTS, "ApplySnapshot", arguments, on_progress)
            .await
    }

    /// Deletes a checkpoint, and with `is_tree` those that were made from it.
    pub async fn delete_checkpoint(
        &self,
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
        self.call_service(SNAPSHOTS, method, arguments, on_progress).await
    }

    pub async fn rename_checkpoint(
        &self,
        checkpoint: &Checkpoint,
        name: &str,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let mut settings = checkpoint.instance.clone();
        settings.set("ElementName", CimValue::String(name.to_owned()))?;
        let settings = settings.to_cim_xml().map_err(|e| protocol(&e.to_string()))?;
        let arguments = [("SystemSettings", CimValue::String(settings))];
        self.call_service(MANAGEMENT, "ModifySystemSettings", arguments, on_progress)
            .await
    }

    async fn call_service<'a>(
        &self,
        class: &str,
        method: &str,
        arguments: impl IntoIterator<Item = (&'a str, CimValue)>,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<()> {
        let services = self.client.instances(class).await?;
        let service = path(
            services
                .first()
                .ok_or_else(|| protocol("the server has no such service"))?,
        )?;
        self.client
            .call_and_wait(&service, method, arguments, on_progress)
            .await?;
        Ok(())
    }
}

const SNAPSHOTS: &str = "Msvm_VirtualSystemSnapshotService";
const MANAGEMENT: &str = "Msvm_VirtualSystemManagementService";

fn text<'a>(instance: &'a InstanceType, name: &str) -> &'a str {
    instance.get(name).and_then(CimValue::as_str).unwrap_or_default()
}

fn path(instance: &InstanceType) -> Result<String> {
    instance
        .relative_path()
        .ok_or_else(|| protocol("an instance without key"))
}

fn state(machine: &InstanceType) -> u16 {
    let state = machine.get("EnabledState").and_then(CimValue::as_u64);
    state.and_then(|n| u16::try_from(n).ok()).unwrap_or_default()
}

/// Whether the integration service of a system does not answer.
fn has_lost_contact(component: &InstanceType) -> bool {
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
