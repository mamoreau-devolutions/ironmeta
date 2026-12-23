//! Virtual machines of Hyper-V: their state and their checkpoints.

use ironwmi_wmio::{CimValue, InstanceType};

use crate::admin::protocol;
use crate::client::WmiClient;
use crate::error::Result;
use crate::jobs::JobStatus;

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
    /// Cuts its power.
    TurnOff = 3,
    /// Asks its system to shut down.
    ShutDown = 4,
    Save = 6,
    Pause = 9,
    /// Asks its system to restart.
    Restart = 10,
    /// Restarts it without asking its system.
    Reset = 11,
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
                let state = instance.get("EnabledState").and_then(CimValue::as_u64);
                Ok(VirtualMachine {
                    id: text(&instance, "Name").to_owned(),
                    name: text(&instance, "ElementName").to_owned(),
                    state: state.and_then(|n| u16::try_from(n).ok()).unwrap_or_default(),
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

fn is_guid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(index, b)| match index {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}
