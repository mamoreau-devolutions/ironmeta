//! What the console of a virtual machine needs of its host.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ironwmi::Row;
use ironwmi::wmio::CimValue;
use tracing::{debug, warn};

use super::settings::subtype;
use super::{DISABLED, ENABLED, HyperVClient, first_string_in_array, relative_object_path, row_bool, row_path};
use crate::connection::ServerConnectionConfig;
use crate::console::{ConsoleFacts, ConsoleMedia, ConsolePulse, DEFAULT_CONSOLE_PORT, EnhancedSession};
use crate::error::{HvError, Result};
use crate::model::DriveKind;

/// `EnhancedSessionModeState` of a virtual machine that allows enhanced sessions, but whose guest is not ready for one.
const NOT_READY: u16 = 6;
/// `EnhancedSessionTransportType` of a virtual machine whose sessions go through a Hyper-V socket.
pub(super) const HYPERV_SOCKET: u16 = 1;
/// `ReturnValue` of the keyboard of a guest without the integration services when it does not have a character.
const UNKNOWN_CHARACTER: u32 = 32770;
/// `ReturnValue` of the keyboard when the guest has not read yet what was typed before.
const FULL: u32 = 32773;
/// How many characters to type at a time: the keyboard holds 2047.
const TYPED_AT_ONCE: usize = 200;
/// How often to ask a keyboard again that is busy for a moment, as after a key combination.
const BUSY_TRIES: u32 = 3;
const BUSY_PAUSE: Duration = Duration::from_millis(250);
/// How long a guest may take to read what was typed. One without the integration services reads some 50 keys a second.
const FULL_LIMIT: Duration = Duration::from_secs(15);
/// `JobType`s of the move of a virtual machine to another host, without and with its storage.
pub(super) const MOVE_JOBS: [u16; 2] = [305, 306];

/// What the list tells about the sessions of a virtual machine.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct SessionFacts {
    pub enhanced: EnhancedSession,
    pub is_shielded: bool,
}

impl HyperVClient {
    /// By identifier of virtual machine, in upper case.
    pub(super) async fn session_facts(&mut self) -> Result<BTreeMap<String, SessionFacts>> {
        let query = "SELECT Name, EnhancedSessionModeState, Shielded FROM Msvm_SummaryInformation";
        let rows = self.wmi.query(query).await?;
        let facts = rows.iter().map(|row| {
            let facts = SessionFacts {
                enhanced: enhanced_session(row.number("EnhancedSessionModeState")),
                is_shielded: row_bool(row, "Shielded"),
            };
            (row.text("Name").to_ascii_uppercase(), facts)
        });
        Ok(facts.collect())
    }

    /// What tells that something changed, cheaply: a full refresh takes many queries.
    pub async fn console_pulse(&mut self, vm_id: &str) -> Result<ConsolePulse> {
        let id = vm_id.to_ascii_uppercase();
        let query =
            format!("SELECT EnabledState, EnhancedSessionModeState FROM Msvm_SummaryInformation WHERE Name='{id}'");
        let rows = match self.wmi.query(&query).await {
            Ok(rows) => rows,
            // Older hosts do not tell about enhanced sessions.
            Err(_) => {
                let query = format!("SELECT EnabledState FROM Msvm_ComputerSystem WHERE Name='{id}'");
                self.wmi.query(&query).await?
            }
        };
        Ok(rows.first().map_or(ConsolePulse::default(), |row| ConsolePulse {
            state: Some(row.number("EnabledState")),
            enhanced_session: enhanced_session(row.number("EnhancedSessionModeState")),
        }))
    }

    pub async fn console_facts(&mut self, vm_id: &str) -> Result<ConsoleFacts> {
        let settings = self.realized_vssd(vm_id).await?;
        Ok(ConsoleFacts {
            port: self.console_port().await.unwrap_or_else(|err| {
                warn!(%err, "Cannot read the port of the console service");
                DEFAULT_CONSOLE_PORT
            }),
            uses_hyperv_socket: settings.number::<u16>("EnhancedSessionTransportType") == HYPERV_SOCKET,
            is_clustered: self.is_clustered(&vm_id.to_ascii_uppercase()).await,
        })
    }

    async fn console_port(&mut self) -> Result<u16> {
        let query = "SELECT ListenerPort FROM Msvm_TerminalServiceSettingData";
        let rows = self.wmi.query(query).await?;
        let port = rows.first().map_or(0, |row| row.number("ListenerPort"));
        Ok(if port == 0 { DEFAULT_CONSOLE_PORT } else { port })
    }

    /// Whether somebody looks at the console of a virtual machine, whom a new basic session would disconnect.
    pub async fn is_console_in_use(&mut self, vm_id: &str) -> Result<bool> {
        let vm = self.require_vm(vm_id).await?;
        let query = format!(
            "ASSOCIATORS OF {{{}}} WHERE AssocClass=Msvm_SystemTerminalConnection ResultClass=Msvm_TerminalConnection",
            relative_object_path(&vm.path)
        );
        Ok(!self.wmi.query(&query).await?.is_empty())
    }

    /// The drives of a virtual machine for discs, with what is in them.
    pub async fn console_media(&mut self, vm_id: &str) -> Result<ConsoleMedia> {
        let id = vm_id.to_ascii_uppercase();
        let controllers = self.load_storage_controllers(&id).await?;
        let drives = controllers.into_iter().flat_map(|controller| controller.drives);
        let drives = drives.filter(|drive| drive.kind == DriveKind::DvdDrive);
        let devices = self.device_rows("Msvm_ResourceAllocationSettingData", &id).await?;
        let has_floppy = devices
            .iter()
            .any(|row| row.text("ResourceSubType") == subtype::FLOPPY_DRIVE);
        let floppy = if has_floppy {
            let disks = self.device_rows("Msvm_StorageAllocationSettingData", &id).await?;
            let disk = disks.iter().find(|row| row.text("ResourceSubType") == subtype::FLOPPY);
            let file = disk.and_then(|disk| first_string_in_array(disk, "HostResource"));
            Some(file.unwrap_or_default())
        } else {
            None
        };
        Ok(ConsoleMedia {
            dvd_drives: drives.collect(),
            floppy,
            host_dvd_drives: self.host_dvd_drives().await?,
        })
    }

    async fn keyboard(&mut self, vm_id: &str) -> Result<Row> {
        let id = vm_id.to_ascii_uppercase();
        let query = format!("SELECT * FROM Msvm_Keyboard WHERE SystemName='{id}'");
        let keyboard = self.wmi.query(&query).await?.into_iter().next();
        keyboard.ok_or(HvError::NotFound {
            kind: "keyboard of the virtual machine",
            id,
        })
    }

    /// Press Ctrl+Alt+Delete in the guest.
    pub async fn type_ctrl_alt_delete(&mut self, vm_id: &str) -> Result<()> {
        self.call_keyboard(vm_id, "TypeCtrlAltDel", &[]).await
    }

    /// Type a text in the guest, by its keyboard.
    pub async fn type_text(&mut self, vm_id: &str, text: &str) -> Result<()> {
        // A line ends with the Enter key.
        let text = text.replace("\r\n", "\r").replace('\n', "\r");
        if text.is_empty() {
            return Ok(());
        }
        let characters: Vec<char> = text.chars().collect();
        for piece in characters.chunks(TYPED_AT_ONCE) {
            let arguments = [("AsciiText", CimValue::String(piece.iter().collect()))];
            self.call_keyboard(vm_id, "TypeText", &arguments).await?;
        }
        Ok(())
    }

    async fn call_keyboard(&mut self, vm_id: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<()> {
        let keyboard = row_path(&self.keyboard(vm_id).await?)?;
        let start = Instant::now();
        let mut tries = 0;
        let code = loop {
            match self.wmi.invoke(&keyboard, method, arguments).await {
                Ok(output) => {
                    let code = u32::try_from(output.return_value().unwrap_or(0)).unwrap_or(u32::MAX);
                    if code != FULL || start.elapsed() > FULL_LIMIT {
                        break code;
                    }
                }
                Err(err) if tries < BUSY_TRIES => {
                    debug!(%err, "The keyboard of the virtual machine refused");
                    tries += 1;
                }
                Err(err) => return Err(err.into()),
            }
            tokio::time::sleep(BUSY_PAUSE).await;
        };
        let message = match code {
            0 => return Ok(()),
            UNKNOWN_CHARACTER => "The keyboard of the virtual machine does not have one of the characters.".to_owned(),
            FULL => "The operating system of the virtual machine does not read its keyboard.".to_owned(),
            code => format!("The keyboard of the virtual machine answered with the code {code}."),
        };
        Err(HvError::OperationFailed {
            operation: method.to_owned(),
            code,
            message,
        })
    }

    /// The host that a virtual machine, which is not here anymore, moved to.
    pub async fn moved_to(&mut self, vm_id: &str, vm_name: &str) -> Result<Option<String>> {
        let [without_storage, with_storage] = MOVE_JOBS;
        let query =
            format!("SELECT * FROM Msvm_MigrationJob WHERE JobType={without_storage} OR JobType={with_storage}");
        let jobs = self.wmi.query(&query).await?;
        let is_of_vm = |job: &&Row| {
            let name = job.text("VirtualSystemName");
            name.eq_ignore_ascii_case(vm_id) || name == vm_name
        };
        let last = jobs
            .iter()
            .filter(is_of_vm)
            .max_by(|a, b| a.text("StartTime").cmp(b.text("StartTime")));
        Ok(last
            .map(|job| job.text("DestinationHost").to_owned())
            .filter(|host| !host.is_empty()))
    }

    /// Wait until a virtual machine that moved is there, on a connection to its new host.
    pub async fn wait_for_vm(&mut self, vm_id: &str) -> Result<()> {
        const TRIES: u32 = 5;

        for _ in 1..TRIES {
            if self.require_vm(vm_id).await.is_ok() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        self.require_vm(vm_id).await.map(drop)
    }

    /// The configuration to reach the new host of a virtual machine with.
    pub fn config_for(&self, host: &str) -> ServerConnectionConfig {
        self.config.for_host(host)
    }
}

const fn enhanced_session(code: u16) -> EnhancedSession {
    match code {
        ENABLED => EnhancedSession::Ready,
        DISABLED => EnhancedSession::Disabled,
        NOT_READY => EnhancedSession::NotReady,
        _ => EnhancedSession::Unknown,
    }
}
