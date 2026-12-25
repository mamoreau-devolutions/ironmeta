//! What a server is and has, by the read-only commands `overview`, `shares`, `features`, `disks`, `dfs`, `replication`,
//! `resources` and `machines`.

use core::fmt::{Debug, Write as _};

use ironwmi::wmio::Timestamp;
use ironwmi::{
    DfsNamespaces, DfsTarget, Error, Features, FileResources, HyperV, Replication, RowClient, ServerOverview, Shares,
    Storage,
};

/// The namespace that a command of this module reads; `None` for the other commands.
pub(crate) fn namespace(command: &str) -> Option<&'static str> {
    Some(match command {
        "overview" => "root\\cimv2",
        "shares" => "root\\Microsoft\\Windows\\SMB",
        "features" => "root\\Microsoft\\Windows\\ServerManager",
        "disks" => "root\\Microsoft\\Windows\\Storage",
        "dfs" => "root\\Microsoft\\Windows\\DFSN",
        "replication" => "root\\MicrosoftDFS",
        "resources" => "root\\Microsoft\\Windows\\FSRM",
        "machines" => "root\\virtualization\\v2",
        _ => return None,
    })
}

/// The largest answer to ask for over WinRM, in octets, for a command that gets a whole list in one answer: that of all features
/// of a Windows Server has some 700,000, more than the default. The server has a limit of its own.
pub(crate) fn max_envelope_size(command: &str) -> Option<u32> {
    matches!(command, "features" | "dfs" | "machines").then_some(4 * 1024 * 1024)
}

/// A list of objects of one kind.
pub(crate) struct Section {
    name: &'static str,
    /// What one of them is called before its name, in the text form.
    kind: &'static str,
    items: Vec<Item>,
}

struct Item {
    title: String,
    fields: Vec<(&'static str, Field)>,
}

enum Field {
    None,
    Flag(bool),
    Number(u64),
    Text(String),
    List(Vec<String>),
}

impl From<bool> for Field {
    fn from(flag: bool) -> Self {
        Self::Flag(flag)
    }
}

impl From<u16> for Field {
    fn from(number: u16) -> Self {
        Self::Number(number.into())
    }
}

impl From<u32> for Field {
    fn from(number: u32) -> Self {
        Self::Number(number.into())
    }
}

impl From<u64> for Field {
    fn from(number: u64) -> Self {
        Self::Number(number)
    }
}

impl From<String> for Field {
    fn from(text: String) -> Self {
        Self::Text(text)
    }
}

impl From<Vec<String>> for Field {
    fn from(items: Vec<String>) -> Self {
        Self::List(items)
    }
}

impl From<Timestamp> for Field {
    /// As `2026-12-24T18:30:00Z`.
    fn from(time: Timestamp) -> Self {
        let seconds = time.unix_micros().div_euclid(1_000_000);
        let (days, second) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
        // The date of a day, in years that start in March and eras of 400 years.
        let days = days + 719_468;
        let (era, day) = (days.div_euclid(146_097), days.rem_euclid(146_097));
        let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let day = day - (153 * month + 2) / 5 + 1;
        let month = if month < 10 { month + 3 } else { month - 9 };
        let year = year + era * 400 + i64::from(month <= 2);
        Self::Text(format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
            second / 3600,
            second / 60 % 60,
            second % 60
        ))
    }
}

impl<T: Into<Self>> From<Option<T>> for Field {
    fn from(value: Option<T>) -> Self {
        value.map_or(Self::None, Into::into)
    }
}

/// The name of a variant, as `domainV2`; the number of one without a name.
fn word(value: impl Debug) -> String {
    let name = format!("{value:?}");
    if let Some(number) = name.strip_prefix("Other(").and_then(|n| n.strip_suffix(')')) {
        return number.to_owned();
    }
    let mut chars = name.chars();
    let first = chars.next().map(|c| c.to_ascii_lowercase());
    first.into_iter().chain(chars).collect()
}

fn letter(letter: Option<char>) -> Field {
    letter.map(String::from).into()
}

fn section<T>(
    name: &'static str,
    kind: &'static str,
    items: impl IntoIterator<Item = T>,
    read: impl Fn(T) -> (String, Vec<(&'static str, Field)>),
) -> Section {
    let items = items.into_iter().map(|item| {
        let (title, fields) = read(item);
        Item { title, fields }
    });
    Section {
        name,
        kind,
        items: items.collect(),
    }
}

/// Reads what `command` shows. The client is on its [`namespace`].
pub(crate) async fn read<C: RowClient<Error = Error>>(command: &str, client: C) -> Result<Vec<Section>, Error> {
    Ok(match command {
        "overview" => overview(ServerOverview::read(client).await?),
        "shares" => shares(Shares::new(client)).await?,
        "features" => features(Features::new(client)).await?,
        "disks" => disks(Storage::new(client)).await?,
        "dfs" => dfs(DfsNamespaces::new(client)).await?,
        "replication" => replication(Replication::new(client)).await?,
        "resources" => resources(FileResources::new(client)).await?,
        _ => machines(HyperV::new(client)).await?,
    })
}

fn overview(server: ServerOverview) -> Vec<Section> {
    let services = section("stoppedServices", "service", server.stopped_services, |s| {
        (
            s.name.clone(),
            vec![
                ("name", s.name.into()),
                ("displayName", s.display_name.into()),
                ("state", s.state.into()),
                ("isDelayed", s.is_delayed.into()),
                ("isTriggered", s.is_triggered.into()),
                ("exitCode", s.exit_code.into()),
            ],
        )
    });
    let updates = section("updates", "update", server.updates, |u| {
        (
            u.id.clone(),
            vec![
                ("id", u.id.into()),
                ("kind", u.kind.into()),
                ("installedOn", u.installed_on.into()),
                ("installedBy", u.installed_by.into()),
            ],
        )
    });
    let reasons: Vec<String> = server.restart_reasons.iter().map(word).collect();
    let fields = vec![
        ("name", server.name.clone().into()),
        ("domain", server.domain.into()),
        ("isInDomain", server.is_in_domain.into()),
        ("system", server.system.into()),
        ("version", server.version.into()),
        ("manufacturer", server.manufacturer.into()),
        ("model", server.model.into()),
        ("processors", server.processors.into()),
        ("memory", server.memory.into()),
        ("freeMemory", server.free_memory.into()),
        ("started", server.started.into()),
        ("uptime", server.uptime.as_secs().into()),
        ("restartReasons", reasons.into()),
        (
            "pendingFileChanges",
            u64::try_from(server.pending_file_changes).unwrap_or(u64::MAX).into(),
        ),
    ];
    let server = Section {
        name: "servers",
        kind: "server",
        items: vec![Item {
            title: server.name,
            fields,
        }],
    };
    vec![server, services, updates]
}

async fn shares<C: RowClient>(mut shares: Shares<C>) -> Result<Vec<Section>, C::Error> {
    Ok(vec![section("shares", "share", shares.list().await?, |s| {
        (
            s.name.clone(),
            vec![
                ("name", s.name.into()),
                ("scope", s.scope.into()),
                ("folder", s.folder.into()),
                ("description", s.description.into()),
                ("isSpecial", s.is_special.into()),
                ("isTemporary", s.is_temporary.into()),
                ("isEncrypted", s.is_encrypted.into()),
                ("hidesUnreadable", s.hides_unreadable.into()),
                ("userLimit", s.user_limit.into()),
                ("currentUsers", s.current_users.into()),
            ],
        )
    })])
}

async fn features<C: RowClient>(mut features: Features<C>) -> Result<Vec<Section>, C::Error> {
    Ok(vec![section("features", "feature", features.list().await?, |f| {
        (
            f.name.clone(),
            vec![
                ("name", f.name.into()),
                ("displayName", f.display_name.into()),
                ("kind", word(f.kind).into()),
                ("state", word(f.state).into()),
                ("parent", f.parent.into()),
                ("isConfigurationNeeded", f.is_configuration_needed.into()),
            ],
        )
    })])
}

async fn disks<C: RowClient>(mut storage: Storage<C>) -> Result<Vec<Section>, C::Error> {
    let disks = section("disks", "disk", storage.disks().await?, |d| {
        (
            d.number.to_string(),
            vec![
                ("number", d.number.into()),
                ("name", d.name.into()),
                ("serialNumber", d.serial_number.into()),
                ("size", d.size.into()),
                ("largestFreeExtent", d.largest_free_extent.into()),
                ("partitionStyle", word(d.partition_style).into()),
                ("isOffline", d.is_offline.into()),
                ("isReadOnly", d.is_read_only.into()),
                ("isBoot", d.is_boot.into()),
                ("isSystem", d.is_system.into()),
                ("health", word(d.health).into()),
            ],
        )
    });
    let partitions = section("partitions", "partition", storage.partitions().await?, |p| {
        (
            format!("{} of disk {}", p.number, p.disk_number),
            vec![
                ("disk", p.disk_number.into()),
                ("number", p.number.into()),
                ("driveLetter", letter(p.drive_letter)),
                ("offset", p.offset.into()),
                ("size", p.size.into()),
                ("isBoot", p.is_boot.into()),
                ("isSystem", p.is_system.into()),
                ("isHidden", p.is_hidden.into()),
                ("isReadOnly", p.is_read_only.into()),
                ("volume", p.volume.into()),
            ],
        )
    });
    let volumes = section("volumes", "volume", storage.volumes().await?, |v| {
        (
            v.name.clone(),
            vec![
                ("name", v.name.into()),
                ("driveLetter", letter(v.drive_letter)),
                ("label", v.label.into()),
                ("fileSystem", v.file_system.into()),
                ("size", v.size.into()),
                ("free", v.free.into()),
                ("health", word(v.health).into()),
            ],
        )
    });
    Ok(vec![disks, partitions, volumes])
}

async fn dfs<C: RowClient>(mut dfs: DfsNamespaces<C>) -> Result<Vec<Section>, C::Error> {
    let namespaces = dfs.list().await?;
    let mut targets: Vec<DfsTarget> = Vec::new();
    let mut folders = Vec::new();
    for namespace in &namespaces {
        targets.extend(dfs.targets(namespace).await?);
        for folder in dfs.folders(namespace).await? {
            targets.extend(dfs.folder_targets(&folder).await?);
            folders.push(folder);
        }
    }
    let namespaces = section("namespaces", "namespace", namespaces, |n| {
        (
            n.path.clone(),
            vec![
                ("path", n.path.into()),
                ("kind", word(n.kind).into()),
                ("description", n.description.into()),
                ("isOnline", n.is_online.into()),
                ("hidesUnreadable", n.settings.hides_unreadable.into()),
                ("administrators", n.administrators.into()),
            ],
        )
    });
    let folders = section("folders", "folder", folders, |f| {
        (
            f.path.clone(),
            vec![
                ("path", f.path.into()),
                ("description", f.description.into()),
                ("isOnline", f.is_online.into()),
            ],
        )
    });
    let targets = section("targets", "target", targets, |t| {
        (
            t.path.clone(),
            vec![
                ("path", t.path.into()),
                ("of", t.namespace_path.into()),
                ("isOnline", t.is_online.into()),
                ("priority", word(t.priority).into()),
                ("rank", t.rank.into()),
            ],
        )
    });
    Ok(vec![namespaces, folders, targets])
}

async fn replication<C: RowClient>(mut replication: Replication<C>) -> Result<Vec<Section>, C::Error> {
    let services = section("services", "service", replication.service().await?, |s| {
        (
            "DFSR".to_owned(),
            vec![
                ("state", word(s.state).into()),
                ("started", s.started.into()),
                ("lastPoll", s.last_poll.into()),
                ("error", s.error.into()),
            ],
        )
    });
    let folders = section("folders", "folder", replication.folders().await?, |f| {
        (
            f.name.clone(),
            vec![
                ("name", f.name.into()),
                ("id", f.id.into()),
                ("group", f.group_id.into()),
                ("folder", f.folder.into()),
                ("state", f.state.map(word).into()),
                ("isEnabled", f.is_enabled.into()),
                ("isReadOnly", f.is_read_only.into()),
                ("isPrimary", f.is_primary.into()),
                ("stagingUse", f.staging_use.into()),
                ("stagingLimit", f.staging_limit.into()),
                ("error", f.error.into()),
            ],
        )
    });
    let connections = section("connections", "connection", replication.connections().await?, |c| {
        (
            c.partner.clone(),
            vec![
                ("partner", c.partner.into()),
                ("id", c.id.into()),
                ("group", c.group_id.into()),
                ("isInbound", c.is_inbound.into()),
                ("isEnabled", c.is_enabled.into()),
                ("state", c.state.map(word).into()),
                ("lastSuccess", c.last_success.into()),
                ("error", c.error.into()),
            ],
        )
    });
    Ok(vec![services, folders, connections])
}

async fn resources<C: RowClient>(mut resources: FileResources<C>) -> Result<Vec<Section>, C::Error> {
    let quotas = section("quotas", "quota", resources.quotas().await?, |q| {
        (
            q.path.clone(),
            vec![
                ("path", q.path.into()),
                ("description", q.description.into()),
                ("limit", q.limit.into()),
                ("usage", q.usage.into()),
                ("peakUsage", q.peak_usage.into()),
                ("isSoft", q.is_soft.into()),
                ("isDisabled", q.is_disabled.into()),
                ("template", q.template.into()),
                ("matchesTemplate", q.matches_template.into()),
            ],
        )
    });
    let screens = section("fileScreens", "file screen", resources.file_screens().await?, |s| {
        (
            s.path.clone(),
            vec![
                ("path", s.path.into()),
                ("description", s.description.into()),
                ("groups", s.groups.into()),
                ("isActive", s.is_active.into()),
                ("template", s.template.into()),
                ("matchesTemplate", s.matches_template.into()),
            ],
        )
    });
    let groups = section("fileGroups", "file group", resources.file_groups().await?, |g| {
        (
            g.name.clone(),
            vec![
                ("name", g.name.into()),
                ("description", g.description.into()),
                ("included", g.included.into()),
                ("excluded", g.excluded.into()),
            ],
        )
    });
    let reports = section("reports", "report", resources.reports().await?, |r| {
        (
            r.name.clone(),
            vec![
                ("name", r.name.into()),
                ("folders", r.folders.into()),
                ("state", word(r.state).into()),
                ("lastRun", r.last_run.into()),
                ("lastFolder", r.last_folder.into()),
                ("lastError", r.last_error.into()),
            ],
        )
    });
    Ok(vec![quotas, screens, groups, reports])
}

async fn machines<C: RowClient>(mut hyperv: HyperV<C>) -> Result<Vec<Section>, C::Error> {
    let machines = hyperv.summaries().await?;
    let addresses = hyperv.addresses().await?;
    Ok(vec![section("machines", "machine", machines, |m| {
        let id = m.id.to_ascii_uppercase();
        let addresses = addresses.get(&id).map_or(&[][..], Vec::as_slice);
        let addresses: Vec<String> = addresses.iter().map(ToString::to_string).collect();
        let state = match m.state {
            2 => "running".to_owned(),
            3 => "off".to_owned(),
            other => other.to_string(),
        };
        (
            m.name.clone(),
            vec![
                ("name", m.name.into()),
                ("id", id.into()),
                ("state", state.into()),
                ("processors", m.processors.into()),
                ("processorLoad", m.processor_load.into()),
                ("memoryMegabytes", m.memory.into()),
                ("uptime", m.uptime.as_secs().into()),
                ("system", m.system.into()),
                ("addresses", addresses.into()),
            ],
        )
    })])
}

/// Each object as the other commands show an instance: its name, then its fields.
pub(crate) fn text(sections: &[Section]) -> String {
    let mut text = String::new();
    for section in sections {
        for item in &section.items {
            text += &format!("{} {}\n", section.kind, item.title);
            for (name, field) in &item.fields {
                let value = match field {
                    Field::None => "NULL".to_owned(),
                    Field::Flag(flag) => flag.to_string(),
                    Field::Number(number) => number.to_string(),
                    Field::Text(text) => text.clone(),
                    Field::List(items) => format!("{{{}}}", items.join(", ")),
                };
                text += &format!("  {name} = {value}\n");
            }
        }
    }
    text
}

/// An object with an array for each section, on one line.
pub(crate) fn json(sections: &[Section]) -> String {
    let list = |items: Vec<String>| items.join(",");
    let field = |(name, field): &(&str, Field)| {
        let value = match field {
            Field::None => "null".to_owned(),
            Field::Flag(flag) => flag.to_string(),
            Field::Number(number) => number.to_string(),
            Field::Text(text) => quoted(text),
            Field::List(items) => format!("[{}]", list(items.iter().map(|item| quoted(item)).collect())),
        };
        format!("\"{name}\":{value}")
    };
    let item = |item: &Item| format!("{{{}}}", list(item.fields.iter().map(field).collect()));
    let section = |section: &Section| {
        let items = section.items.iter().map(item).collect();
        format!("\"{}\":[{}]", section.name, list(items))
    };
    format!("{{{}}}\n", list(sections.iter().map(section).collect()))
}

fn quoted(text: &str) -> String {
    let mut quoted = "\"".to_owned();
    for c in text.chars() {
        match c {
            '"' | '\\' => quoted.extend(['\\', c]),
            // Writing to a string does not fail.
            c if c.is_control() => _ = write!(quoted, "\\u{:04x}", u32::from(c)),
            c => quoted.push(c),
        }
    }
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use ironwmi::wmio::CimDateTime;

    use super::*;

    #[test]
    fn dates_words_and_quotes() {
        for (date, expected) in [
            ("20240229235959.999999+000", "2024-02-29T23:59:59Z"),
            ("20260301013000.000000+120", "2026-02-28T23:30:00Z"),
            ("19691231000000.000000+000", "1969-12-31T00:00:00Z"),
        ] {
            let time = CimDateTime::parse(date).and_then(|d| d.timestamp()).expect("a date");
            assert!(
                matches!(Field::from(time), Field::Text(text) if text == expected),
                "{date}"
            );
        }
        assert_eq!(word(ironwmi::DfsKind::DomainV2), "domainV2");
        assert_eq!(word(ironwmi::FeatureKind::Other(9)), "9");
        assert_eq!(quoted("a\"b\\c\né"), "\"a\\\"b\\\\c\\u000aé\"");
    }
}
