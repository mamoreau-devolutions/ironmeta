//! Virtual machines of Hyper-V: their state and their checkpoints.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use ironwmi_wmio::{CimValue, PathParts};

use crate::access::{RowClient, RowError, fail, protocol};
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
    fn read(row: Row) -> Result<Self, RowError> {
        Ok(Self {
            id: row.text("Name").to_owned(),
            name: row.text("ElementName").to_owned(),
            state: state(&row),
            path: path(&row)?,
            row,
        })
    }
}

/// A subscription to the changes of the machines: [`HyperV::watch`].
#[derive(Debug)]
pub struct MachineWatch<E> {
    events: E,
}

/// Another state or name of a virtual machine.
#[derive(Debug, Clone, PartialEq)]
pub struct MachineChange {
    /// The GUID: [`VirtualMachine::id`].
    pub id: String,
    pub name: String,
    /// As [`VirtualMachine::state`].
    pub state: u16,
    pub previous_state: u16,
    /// All the properties of the machine.
    pub row: Row,
}

impl MachineChange {
    fn read(event: &Row) -> Option<Self> {
        let machine = event.object("TargetInstance")?;
        Some(Self {
            id: machine.text("Name").to_owned(),
            name: machine.text("ElementName").to_owned(),
            state: state(machine),
            previous_state: event.object("PreviousInstance").map(state).unwrap_or_default(),
            row: machine.clone(),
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

/// Why something cannot be done with a virtual machine.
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
    /// The answer with the picture is larger than an envelope of WinRM: see [`Thumbnail::size_for_envelope`].
    PictureTooLarge,
}

impl MachineError {
    /// The code that Hyper-V has for it.
    pub const fn code(self) -> u32 {
        match self {
            Self::NotRunning { .. } => 32775,
            Self::NoIntegrationServices | Self::NoRestart => 32770,
            Self::NotReady => 32780,
            Self::Locked => 32781,
            Self::ShuttingDown => 32782,
            // ERROR_INSUFFICIENT_BUFFER.
            Self::PictureTooLarge => 122,
        }
    }
}

impl core::fmt::Display for MachineError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotRunning { state } => write!(f, "the virtual machine does not run (state {state})"),
            Self::NoIntegrationServices => f.write_str(
                "the system of the virtual machine has no integration service for the shutdown, or it does not answer",
            ),
            Self::NotReady => f.write_str("the system of the virtual machine is not ready"),
            Self::Locked => f.write_str("the virtual machine is locked: only a forced shutdown works"),
            Self::ShuttingDown => f.write_str("the system of the virtual machine shuts down already"),
            Self::NoRestart => f.write_str("the Hyper-V of the server cannot ask a system to restart"),
            Self::PictureTooLarge => {
                f.write_str("the picture is too large for an answer of WinRM: ask for a smaller one")
            }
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
    /// Whether the machine goes on from it: the last one made or applied.
    pub is_current: bool,
    /// Whether Hyper-V made it by itself, when the machine started.
    pub is_automatic: bool,
    /// The end of its `VirtualSystemType`: `Realized` for one that a user made, `Recovery` for that of a backup, `Replica` and
    /// others.
    pub kind: String,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

impl Checkpoint {
    fn read(row: Row, current: Option<&str>) -> Result<Self, RowError> {
        let id = row.text("InstanceID").to_owned();
        let kind = row.text("VirtualSystemType").rsplit(':').next();
        Ok(Self {
            name: row.text("ElementName").to_owned(),
            parent: parent(&row),
            is_current: current == Some(id.as_str()),
            is_automatic: row.get("IsAutomaticSnapshot") == Some(&CimValue::Boolean(true)),
            kind: kind.unwrap_or_default().to_owned(),
            path: path(&row)?,
            id,
            row,
        })
    }

    /// The checkpoints as a tree is shown: each after the one it was made from, with how deep it is.
    pub fn tree(checkpoints: &[Self]) -> Vec<(usize, &Self)> {
        let mut children = BTreeMap::<Option<&str>, Vec<&Self>>::new();
        for checkpoint in checkpoints {
            let parent = checkpoint.parent.as_deref();
            let parent = parent.filter(|id| checkpoints.iter().any(|c| c.id == *id));
            children.entry(parent).or_default().push(checkpoint);
        }
        let mut tree = Vec::with_capacity(checkpoints.len());
        let roots = children.remove(&None).unwrap_or_default();
        let mut left: Vec<_> = roots.into_iter().rev().map(|root| (0, root)).collect();
        while let Some((depth, checkpoint)) = left.pop() {
            tree.push((depth, checkpoint));
            let next = children.remove(&Some(checkpoint.id.as_str())).unwrap_or_default();
            left.extend(next.into_iter().rev().map(|child| (depth + 1, child)));
        }
        tree
    }
}

/// What a machine makes for a user who asks for a checkpoint: its `UserSnapshotType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum CheckpointKind {
    /// Nothing: an error.
    Disabled = 2,
    /// Its disks as a backup would have them, or [`CheckpointKind::Standard`] when its system cannot do it.
    ProductionOrStandard = 3,
    /// Its disks as a backup would have them, without its memory; an error when its system cannot do it.
    Production = 4,
    /// Its disks and its memory as they are.
    Standard = 5,
}

/// The screen of a virtual machine, small.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thumbnail {
    pub width: u16,
    pub height: u16,
    /// The pixels in rows from the top, of 16 bits, least significant octet first: 5 of red, 6 of green and 5 of blue.
    pub pixels: Vec<u8>,
}

impl Thumbnail {
    /// The largest width and height, 4 to 3, whose picture fits in an answer of WinRM of `octets`, such as 512 000 by default.
    /// Each octet of the picture takes 30 there.
    pub fn size_for_envelope(octets: u32) -> (u16, u16) {
        const OTHERS: u32 = 4096;
        const OCTETS_PER_PIXEL: u32 = 60;
        let unit = (octets.saturating_sub(OTHERS) / OCTETS_PER_PIXEL / 12).isqrt();
        // 2442 at most.
        let unit = u16::try_from(unit).unwrap_or(2442);
        (unit * 4, unit * 3)
    }

    /// The pixels as red, green, blue and opacity, of 8 bits each.
    pub fn to_rgba(&self) -> Vec<u8> {
        let (pixels, _) = self.pixels.as_chunks::<2>();
        let wide = |bits: u16, max: u16| u8::try_from(bits * 255 / max).unwrap_or(u8::MAX);
        pixels
            .iter()
            .flat_map(|pixel| {
                let pixel = u16::from_le_bytes(*pixel);
                [
                    wide(pixel >> 11, 31),
                    wide(pixel >> 5 & 63, 63),
                    wide(pixel & 31, 31),
                    255,
                ]
            })
            .collect()
    }
}

/// The virtual machines of a server, over DCOM or WinRM: `client.hyperv()`. The calls wait for the jobs that Hyper-V
/// gives, whose states `on_progress` gets.
#[derive(Debug, Clone, Copy)]
pub struct HyperV<C> {
    jobs: Jobs<C>,
}

impl<C: RowClient> HyperV<C> {
    /// Those of the server of `client`, which is on the namespace `root\virtualization\v2`.
    pub fn new(client: C) -> Self {
        Self {
            jobs: Jobs::new(client),
        }
    }

    /// Waits no longer than `limit` for a job: see [`Jobs::with_limit`].
    #[must_use]
    pub fn with_limit(self, limit: Duration) -> Self {
        Self {
            jobs: self.jobs.with_limit(limit),
        }
    }

    pub async fn machines(&mut self) -> Result<Vec<VirtualMachine>, C::Error> {
        let systems = self.jobs.client.rows("SELECT * FROM Msvm_ComputerSystem").await?;
        // The server itself is one, whose name is no GUID.
        let machines = systems.into_iter().filter(|system| is_guid(system.text("Name")));
        Ok(machines.map(VirtualMachine::read).collect::<Result<_, _>>()?)
    }

    /// The machine whose GUID is `id`, in any case; None when the server does not have it.
    pub async fn machine(&mut self, id: &str) -> Result<Option<VirtualMachine>, C::Error> {
        if !is_guid(id) {
            return fail(protocol("the identifier of a virtual machine is a GUID"));
        }
        let id = id.to_ascii_uppercase();
        let query = format!("SELECT * FROM Msvm_ComputerSystem WHERE Name='{id}'");
        let machines = self.jobs.client.rows(&query).await?;
        Ok(machines.into_iter().next().map(VirtualMachine::read).transpose()?)
    }

    /// What a list of machines shows, for all of them in one call.
    ///
    /// They come in one answer. That of hundreds of machines has more than the 512,000 octets that a client asks for over WinRM and
    /// that a server allows by default (`MaxEnvelopeSizekb`): it takes more in both, or DCOM.
    pub async fn summaries(&mut self) -> Result<Vec<MachineSummary>, C::Error> {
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
    pub async fn addresses(&mut self) -> Result<BTreeMap<String, Vec<IpAddr>>, C::Error> {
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
            for address in items.iter().filter_map(|item| item.as_str()?.parse::<IpAddr>().ok()) {
                addresses.entry(id.to_ascii_uppercase()).or_default().push(address);
            }
        }
        Ok(addresses)
    }

    /// Watches the machines, for [`HyperV::next_changes`]. The server looks at them every two seconds.
    pub async fn watch(&mut self) -> Result<MachineWatch<C::Events>, C::Error> {
        // Without the last condition there is an event for each look at a machine that runs: its uptime changes.
        let query = "SELECT * FROM __InstanceModificationEvent WITHIN 2 WHERE TargetInstance ISA 'Msvm_ComputerSystem' AND \
                     (TargetInstance.EnabledState <> PreviousInstance.EnabledState OR \
                     TargetInstance.ElementName <> PreviousInstance.ElementName)";
        let events = self.jobs.client.subscribe_rows(query).await?;
        Ok(MachineWatch { events })
    }

    /// Waits at most `wait` for machines to change their state or their name, and returns the changes: none is not an error.
    /// Those of new machines and of deleted ones do not come. Over WinRM, one can come twice, and the server ends a
    /// watch that nobody asks for some minutes.
    pub async fn next_changes(
        &mut self,
        watch: &mut MachineWatch<C::Events>,
        wait: Duration,
    ) -> Result<Vec<MachineChange>, C::Error> {
        const SLICE: Duration = Duration::from_secs(20);
        let start = C::now();
        loop {
            let left = wait.saturating_sub(C::now().saturating_sub(start));
            let rows = self.jobs.client.next_rows(&mut watch.events, left.min(SLICE)).await?;
            let changes: Vec<_> = rows.iter().filter_map(MachineChange::read).collect();
            if !changes.is_empty() || C::now().saturating_sub(start) >= wait {
                return Ok(changes);
            }
        }
    }

    pub async fn end_watch(&mut self, watch: MachineWatch<C::Events>) -> Result<(), C::Error> {
        self.jobs.client.unsubscribe_rows(watch.events).await
    }

    /// Changes the state of a machine. It returns when Hyper-V has done it, which is before the system of the machine has
    /// started.
    pub async fn request(
        &mut self,
        machine: &VirtualMachine,
        action: MachineAction,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<(), C::Error> {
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
    /// [`RowError::Machine`] when the machine does not run, or its system cannot be asked.
    pub async fn shut_down(&mut self, machine: &VirtualMachine, is_forced: bool, reason: &str) -> Result<(), C::Error> {
        self.ask_system(machine, "InitiateShutdown", is_forced, reason).await
    }

    /// Asks the system of a machine to restart: as [`HyperV::shut_down`]. The state of the machine does not change.
    ///
    /// # Errors
    ///
    /// [`RowError::Machine`], also for a server whose Hyper-V cannot ask for it.
    pub async fn restart(&mut self, machine: &VirtualMachine, is_forced: bool, reason: &str) -> Result<(), C::Error> {
        let result = self.ask_system(machine, "InitiateReboot", is_forced, reason).await;
        result.map_err(|error| match error {
            error if C::is_no_method(&error) => RowError::Machine(MachineError::NoRestart).into(),
            error => error,
        })
    }

    async fn ask_system(
        &mut self,
        machine: &VirtualMachine,
        method: &'static str,
        is_forced: bool,
        reason: &str,
    ) -> Result<(), C::Error> {
        let state = self.state(machine).await?;
        if state != RUNNING {
            return fail(RowError::Machine(MachineError::NotRunning { state }));
        }
        let query = format!("SELECT * FROM Msvm_ShutdownComponent WHERE SystemName='{}'", machine.id);
        let components = self.jobs.client.rows(&query).await?;
        let component = components
            .first()
            .filter(|component| !has_lost_contact(component))
            .ok_or(RowError::Machine(MachineError::NoIntegrationServices))?;
        let arguments = [
            ("Force", CimValue::Boolean(is_forced)),
            ("Reason", CimValue::String(reason.to_owned())),
        ];
        let output = self.jobs.client.call(&path(component)?, method, &arguments).await?;
        match output.return_value() {
            // The method has no job among its results.
            Some(0 | JOB_STARTED) => Ok(()),
            Some(32780) => fail(RowError::Machine(MachineError::NotReady)),
            Some(32781) => fail(RowError::Machine(MachineError::Locked)),
            Some(32782) => fail(RowError::Machine(MachineError::ShuttingDown)),
            _ => Ok(output.check(method)?),
        }
    }

    /// The `EnabledState` that a machine has now.
    pub async fn state(&mut self, machine: &VirtualMachine) -> Result<u16, C::Error> {
        Ok(state(&self.jobs.client.row(&machine.path).await?))
    }

    /// Asks once a second for the state of a machine until it is `state`, such as [`OFF`] after [`HyperV::shut_down`].
    ///
    /// # Errors
    ///
    /// [`RowError::Timeout`] when it is not after `limit`.
    pub async fn wait_for_state(
        &mut self,
        machine: &VirtualMachine,
        state: u16,
        limit: Duration,
    ) -> Result<(), C::Error> {
        let start = C::now();
        while self.state(machine).await? != state {
            let left = limit.saturating_sub(C::now().saturating_sub(start));
            if left.is_zero() {
                let message = format!("the virtual machine is not in state {state} after {limit:?}");
                return fail(RowError::Timeout(message));
            }
            C::sleep(left.min(Duration::from_secs(1))).await;
        }
        Ok(())
    }

    /// The checkpoints of a machine, in the order of the server.
    pub async fn checkpoints(&mut self, machine: &VirtualMachine) -> Result<Vec<Checkpoint>, C::Error> {
        let query = format!(
            "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{}'",
            machine.id
        );
        let settings = self.jobs.client.rows(&query).await?;
        let own = settings.iter().find(|row| row.text("VirtualSystemType") == REALIZED);
        let current = own.and_then(parent);
        // The others are the settings that the machine has, or will have.
        let checkpoints = settings.into_iter().filter(|settings| {
            let kind = settings.text("VirtualSystemType");
            kind.starts_with("Microsoft:Hyper-V:Snapshot:")
        });
        let checkpoints = checkpoints.map(|row| Checkpoint::read(row, current.as_deref()));
        Ok(checkpoints.collect::<Result<_, _>>()?)
    }

    /// The settings that a machine has.
    async fn settings(&mut self, machine: &VirtualMachine) -> Result<Row, C::Error> {
        let query = format!(
            "SELECT * FROM Msvm_VirtualSystemSettingData WHERE VirtualSystemIdentifier='{}' AND VirtualSystemType='{REALIZED}'",
            machine.id
        );
        let settings = self.jobs.client.rows(&query).await?.into_iter().next();
        Ok(settings.ok_or_else(|| protocol("a virtual machine without settings"))?)
    }

    /// The screen of a machine that runs, in the size asked for; None when it has none.
    ///
    /// # Errors
    ///
    /// [`MachineError::PictureTooLarge`] when it does not fit in an answer of WinRM, which 160 by 120 does not by default:
    /// see [`Thumbnail::size_for_envelope`]. DCOM has no such limit.
    pub async fn thumbnail(
        &mut self,
        machine: &VirtualMachine,
        width: u16,
        height: u16,
    ) -> Result<Option<Thumbnail>, C::Error> {
        const METHOD: &str = "GetVirtualSystemThumbnailImage";
        let settings = path(&self.settings(machine).await?)?;
        let service = self.service(MANAGEMENT).await?;
        let arguments = [
            ("TargetSystem", CimValue::Reference(settings)),
            ("WidthPixels", CimValue::Uint16(width)),
            ("HeightPixels", CimValue::Uint16(height)),
        ];
        let output = self.jobs.client.call(&service, METHOD, &arguments).await;
        let output = output.map_err(|error| match error {
            error if C::is_too_large(&error) => RowError::Machine(MachineError::PictureTooLarge).into(),
            error => error,
        })?;
        output.check(METHOD)?;
        let Some(CimValue::Array(octets)) = output.get("ImageData") else {
            return Ok(None);
        };
        // There can be some more.
        let length = usize::from(width) * usize::from(height) * 2;
        let octets = octets.iter().take(length);
        let pixels: Vec<_> = octets.filter_map(|octet| octet.as_u64()?.try_into().ok()).collect();
        if pixels.len() < length {
            return fail(protocol("a picture of another size"));
        }
        Ok(Some(Thumbnail { width, height, pixels }))
    }

    /// What [`HyperV::create_checkpoint`] makes of a machine; None for a kind that this version does not know.
    pub async fn checkpoint_kind(&mut self, machine: &VirtualMachine) -> Result<Option<CheckpointKind>, C::Error> {
        let kinds = [
            CheckpointKind::Disabled,
            CheckpointKind::ProductionOrStandard,
            CheckpointKind::Production,
            CheckpointKind::Standard,
        ];
        let kind: u16 = self.settings(machine).await?.number("UserSnapshotType");
        Ok(kinds.into_iter().find(|k| *k as u16 == kind))
    }

    /// Changes what [`HyperV::create_checkpoint`] makes of a machine, now and later: it is one of its settings.
    pub async fn set_checkpoint_kind(
        &mut self,
        machine: &VirtualMachine,
        kind: CheckpointKind,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<(), C::Error> {
        let settings = self.settings(machine).await?;
        let changes = [("UserSnapshotType", CimValue::Uint16(kind as u16))];
        self.modify(&settings, &changes, on_progress).await
    }

    /// Makes a checkpoint of the kind that the machine has, [`HyperV::checkpoint_kind`], and returns it. Without `name`,
    /// Hyper-V names it.
    pub async fn create_checkpoint(
        &mut self,
        machine: &VirtualMachine,
        name: Option<&str>,
        mut on_progress: impl FnMut(&JobStatus),
    ) -> Result<Checkpoint, C::Error> {
        let before = self.checkpoints(machine).await?;
        const FULL: u16 = 2;
        let arguments = [
            ("AffectedSystem", CimValue::Reference(machine.path.clone())),
            ("SnapshotSettings", CimValue::String(String::new())),
            ("SnapshotType", CimValue::Uint16(FULL)),
        ];
        let output = self
            .call_service(SNAPSHOTS, "CreateSnapshot", &arguments, &mut on_progress)
            .await?;
        // The output has it when there was no job.
        let id = output.reference("ResultingSnapshot").and_then(|path| only_key(&path));
        // Backups and other users can make some meanwhile.
        let is_new = |checkpoint: &Checkpoint| match &id {
            Some(id) => checkpoint.id == *id,
            None => {
                checkpoint.kind == "Realized"
                    && !checkpoint.is_automatic
                    && before.iter().all(|other| other.id != checkpoint.id)
            }
        };
        let mut after = self.checkpoints(machine).await?.into_iter().filter(is_new);
        let mut checkpoint = after
            .next()
            .ok_or_else(|| protocol("the new checkpoint is not among those of the machine"))?;
        if after.next().is_some() {
            fail(protocol("the machine has several new checkpoints"))?;
        }
        if let Some(name) = name {
            self.rename_checkpoint(&checkpoint, name, on_progress).await?;
            name.clone_into(&mut checkpoint.name);
        }
        Ok(checkpoint)
    }

    /// Takes a machine back to a checkpoint: what it did since is lost. The machine has to be off or saved.
    pub async fn apply_checkpoint(
        &mut self,
        checkpoint: &Checkpoint,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<(), C::Error> {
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
    ) -> Result<(), C::Error> {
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
    ) -> Result<(), C::Error> {
        let changes = [("ElementName", CimValue::String(name.to_owned()))];
        self.modify(&checkpoint.row, &changes, on_progress).await
    }

    /// Changes the settings of a machine or of a checkpoint.
    async fn modify(
        &mut self,
        settings: &Row,
        changes: &[(&str, CimValue)],
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<(), C::Error> {
        let settings = self.jobs.client.text_of(settings, changes).await?;
        let arguments = [("SystemSettings", CimValue::String(settings))];
        self.call_service(MANAGEMENT, "ModifySystemSettings", &arguments, on_progress)
            .await
            .map(drop)
    }

    /// The path of the only instance of `class`.
    async fn service(&mut self, class: &str) -> Result<String, C::Error> {
        let services = self.jobs.client.rows(&format!("SELECT * FROM {class}")).await?;
        let service = services.first();
        Ok(path(
            service.ok_or_else(|| protocol(&format!("the server has no {class}")))?,
        )?)
    }

    async fn call_service(
        &mut self,
        class: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<Row, C::Error> {
        let service = self.service(class).await?;
        self.jobs.run(&service, method, arguments, on_progress).await
    }
}

const SNAPSHOTS: &str = "Msvm_VirtualSystemSnapshotService";
/// The `VirtualSystemType` of the settings that a machine has.
const REALIZED: &str = "Microsoft:Hyper-V:System:Realized";
const MANAGEMENT: &str = "Msvm_VirtualSystemManagementService";

fn path(row: &Row) -> Result<String, RowError> {
    let path = row.path().map(str::to_owned);
    path.ok_or_else(|| protocol("an instance without key"))
}

/// The identifier of the checkpoint that settings come from.
fn parent(settings: &Row) -> Option<String> {
    // A path, as text.
    only_key(settings.text("Parent"))
}

/// The value of the only key of a path.
fn only_key(path: &str) -> Option<String> {
    match PathParts::parse(path)?.keys.as_slice() {
        [(_, value)] => Some(value.clone()),
        _ => None,
    }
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
