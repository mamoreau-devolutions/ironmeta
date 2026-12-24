//! What to know first about a server.

use core::time::Duration;

use ironwmi_wmio::{CimValue, Timestamp};

use crate::access::{RowClient, RowError, protocol};
use crate::row::Row;

const LOCAL_MACHINE: CimValue = CimValue::Uint32(0x8000_0002);
const REGISTRY: &str = "StdRegProv";

/// What to know first about a server: [`ServerOverview::read`].
#[derive(Debug, Clone, PartialEq)]
pub struct ServerOverview {
    pub name: String,
    /// The DNS name of its domain, or the name of its workgroup.
    pub domain: String,
    pub is_in_domain: bool,
    /// Such as `Microsoft Windows Server 2025 Standard`.
    pub system: String,
    /// Such as `10.0.26100`.
    pub version: String,
    pub manufacturer: String,
    pub model: String,
    pub processors: u32,
    /// In octets.
    pub memory: u64,
    /// In octets.
    pub free_memory: u64,
    /// `None` when the server does not tell a whole date.
    pub started: Option<Timestamp>,
    pub uptime: Duration,
    /// Why the server has to restart; empty when it does not.
    pub restart_reasons: Vec<RestartReason>,
    /// How many files are replaced or deleted at the next restart. Many programs leave some: they alone are no reason to
    /// restart.
    pub pending_file_changes: usize,
    /// The services that start by themselves and do not run: [`StoppedService::is_problem`] says which ones should.
    pub stopped_services: Vec<StoppedService>,
    pub updates: Vec<InstalledUpdate>,
}

/// Why a server has to restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RestartReason {
    /// A role, a feature or an update was added or removed.
    Components,
    /// Windows Update installed something.
    WindowsUpdate,
    /// The server has another name from the next restart on.
    NewName,
}

/// A service that starts by itself and does not run.
#[derive(Debug, Clone, PartialEq)]
pub struct StoppedService {
    pub name: String,
    pub display_name: String,
    /// Such as `Stopped` or `Start Pending`.
    pub state: String,
    /// Whether it starts some minutes after the server.
    pub is_delayed: bool,
    /// Whether it starts when something happens, and ends afterwards.
    pub is_triggered: bool,
    /// Why it ended: 0 for no error, 1077 when nobody started it since the server did.
    pub exit_code: u32,
}

impl StoppedService {
    /// Whether it should run: neither one that waits for something to happen, nor a delayed one that ended without an error,
    /// as those that have nothing left to do.
    pub fn is_problem(&self) -> bool {
        !self.is_triggered && (!self.is_delayed || self.exit_code != 0)
    }
}

/// An update that is installed: `Win32_QuickFixEngineering`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledUpdate {
    /// Such as `KB5122871`.
    pub id: String,
    /// Such as `Security Update`.
    pub kind: String,
    /// As the server writes it, such as `9/5/2026`; empty when it does not tell.
    pub installed_on: String,
    pub installed_by: String,
}

impl ServerOverview {
    /// Asks the server of `client`, which is on the namespace `root\cimv2`: four queries, five reads of the registry, and one more
    /// for each service that starts by itself and does not run.
    pub async fn read<C: RowClient>(mut client: C) -> Result<Self, C::Error> {
        let system = one(
            &mut client,
            "SELECT Caption, Version, CSName, LastBootUpTime, LocalDateTime, TotalVisibleMemorySize, FreePhysicalMemory \
             FROM Win32_OperatingSystem",
        )
        .await?;
        let computer = one(
            &mut client,
            "SELECT Domain, PartOfDomain, Manufacturer, Model, NumberOfLogicalProcessors FROM Win32_ComputerSystem",
        )
        .await?;
        let services = client
            .rows(
                "SELECT Name, DisplayName, State, DelayedAutoStart, ExitCode, ServiceSpecificExitCode FROM Win32_Service \
                 WHERE StartMode='Auto' AND State<>'Running'",
            )
            .await?;
        let updates = client
            .rows("SELECT HotFixID, Description, InstalledOn, InstalledBy FROM Win32_QuickFixEngineering")
            .await?;

        let mut stopped_services = Vec::new();
        for service in services {
            let name = service.text("Name").to_owned();
            // 1066: the service has a code of its own.
            let exit_code = match service.number("ExitCode") {
                1066 => service.number("ServiceSpecificExitCode"),
                code => code,
            };
            let key = format!("SYSTEM\\CurrentControlSet\\Services\\{name}");
            stopped_services.push(StoppedService {
                display_name: service.text("DisplayName").to_owned(),
                state: service.text("State").to_owned(),
                is_delayed: service.get("DelayedAutoStart") == Some(&CimValue::Boolean(true)),
                is_triggered: is_triggered(&mut client, &key).await?,
                exit_code,
                name,
            });
        }

        let mut restart_reasons = Vec::new();
        let windows = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion";
        let components = format!("{windows}\\Component Based Servicing");
        if has_key(&mut client, &components, "RebootPending").await? {
            restart_reasons.push(RestartReason::Components);
        }
        let update = format!("{windows}\\WindowsUpdate\\Auto Update");
        if has_key(&mut client, &update, "RebootRequired").await? {
            restart_reasons.push(RestartReason::WindowsUpdate);
        }
        let control = "SYSTEM\\CurrentControlSet\\Control";
        let (active, next) = (
            format!("{control}\\ComputerName\\ActiveComputerName"),
            format!("{control}\\ComputerName\\ComputerName"),
        );
        let active = value(&mut client, "GetStringValue", &active, "ComputerName").await?;
        let next = value(&mut client, "GetStringValue", &next, "ComputerName").await?;
        if !next.text("sValue").eq_ignore_ascii_case(active.text("sValue")) {
            restart_reasons.push(RestartReason::NewName);
        }
        let session = format!("{control}\\Session Manager");
        let changes = value(
            &mut client,
            "GetMultiStringValue",
            &session,
            "PendingFileRenameOperations",
        )
        .await?;
        // Pairs: a file and its new name, or none for one to delete.
        let pending_file_changes = strings(&changes, "sValue").count().div_ceil(2);

        let date = |name| {
            let date = system.get(name).and_then(CimValue::as_date_time);
            date.and_then(|date| date.timestamp())
        };
        let started: Option<Timestamp> = date("LastBootUpTime");
        let uptime = started.zip(date("LocalDateTime")).map(|(started, now)| {
            let micros = now.unix_micros().saturating_sub(started.unix_micros());
            Duration::from_micros(micros.try_into().unwrap_or_default())
        });
        Ok(Self {
            name: system.text("CSName").to_owned(),
            domain: computer.text("Domain").to_owned(),
            is_in_domain: computer.get("PartOfDomain") == Some(&CimValue::Boolean(true)),
            system: system.text("Caption").trim().to_owned(),
            version: system.text("Version").to_owned(),
            manufacturer: computer.text("Manufacturer").to_owned(),
            model: computer.text("Model").to_owned(),
            processors: computer.number("NumberOfLogicalProcessors"),
            memory: system.number::<u64>("TotalVisibleMemorySize").saturating_mul(1024),
            free_memory: system.number::<u64>("FreePhysicalMemory").saturating_mul(1024),
            started,
            uptime: uptime.unwrap_or_default(),
            restart_reasons,
            pending_file_changes,
            stopped_services,
            updates: updates.iter().map(InstalledUpdate::read).collect(),
        })
    }
}

impl InstalledUpdate {
    fn read(row: &Row) -> Self {
        Self {
            id: row.text("HotFixID").to_owned(),
            kind: row.text("Description").to_owned(),
            installed_on: row.text("InstalledOn").to_owned(),
            installed_by: row.text("InstalledBy").to_owned(),
        }
    }
}

async fn one<C: RowClient>(client: &mut C, wql: &str) -> Result<Row, C::Error> {
    let row = client.rows(wql).await?.into_iter().next();
    Ok(row.ok_or_else(|| protocol("the server does not describe itself"))?)
}

/// Whether a key of the registry has a key `name`. One that is not there has none.
async fn has_key<C: RowClient>(client: &mut C, key: &str, name: &str) -> Result<bool, C::Error> {
    let arguments = [
        ("hDefKey", LOCAL_MACHINE),
        ("sSubKeyName", CimValue::String(key.to_owned())),
    ];
    let output = registry(client, "EnumKey", &arguments).await?;
    let found = strings(&output, "sNames").any(|key| key.eq_ignore_ascii_case(name));
    Ok(found)
}

/// Not known, and so not, of a service whose key the user may not read.
async fn is_triggered<C: RowClient>(client: &mut C, key: &str) -> Result<bool, C::Error> {
    const ACCESS_DENIED: i64 = 5;
    let arguments = [
        ("hDefKey", LOCAL_MACHINE),
        ("sSubKeyName", CimValue::String(key.to_owned())),
    ];
    let output = client.call(REGISTRY, "EnumKey", &arguments).await?;
    if output.return_value() == Some(ACCESS_DENIED) {
        return Ok(false);
    }
    let output = found(output, "EnumKey")?;
    Ok(strings(&output, "sNames").any(|key| key.eq_ignore_ascii_case("TriggerInfo")))
}

async fn value<C: RowClient>(client: &mut C, method: &str, key: &str, name: &str) -> Result<Row, C::Error> {
    let arguments = [
        ("hDefKey", LOCAL_MACHINE),
        ("sSubKeyName", CimValue::String(key.to_owned())),
        ("sValueName", CimValue::String(name.to_owned())),
    ];
    registry(client, method, &arguments).await
}

async fn registry<C: RowClient>(client: &mut C, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row, C::Error> {
    let output = client.call(REGISTRY, method, arguments).await?;
    Ok(found(output, method)?)
}

fn found(output: Row, method: &str) -> Result<Row, RowError> {
    match output.check(method) {
        // 1: there is no such value; 2: no such key.
        Ok(()) | Err(RowError::Method { code: 1 | 2, .. }) => Ok(output),
        Err(error) => Err(error),
    }
}

fn strings<'a>(row: &'a Row, name: &str) -> impl Iterator<Item = &'a str> {
    let items = match row.get(name) {
        Some(CimValue::Array(items)) => items.as_slice(),
        _ => &[],
    };
    items.iter().filter_map(CimValue::as_str)
}
