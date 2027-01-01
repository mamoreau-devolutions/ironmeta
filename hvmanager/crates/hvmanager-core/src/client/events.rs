//! The events that Hyper-V logs, read with the event log service of the host ([MS-EVEN6]).
//!
//! Hyper-V writes to its own channels (`Microsoft-Windows-Hyper-V-VMMS-Admin`, `...-Worker-Admin`...), which WMI cannot
//! read: `Win32_NTLogEvent` has only the classic logs. When the event log service is not reachable (its firewall rules
//! "Remote Event Log Management" are off), the System log is read over WMI instead.
//!
//! [MS-EVEN6]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-even6/

use std::collections::HashMap;
use std::time::Duration;

use ironmsrpc_even6::{
    EVENT_SERVICE, EventServiceClient, EventSystem, Publisher, XmlElement, event_values, parse_binxml, query_flags,
};
use ironmsrpc_tokio::connector::BindConfig;
use ironmsrpc_tokio::{TcpTransport, sspi_binder};
use tracing::debug;

use super::{CIMV2_NS, HyperVClient, dmtf_utc_days_ago, non_empty};
use crate::connection::ServerConnectionConfig;
use crate::error::{HvError, Result};
use crate::format::format_dmtf_datetime;
use crate::model::{HostEventLogEntry, HostEvents};

/// How far back the events go.
const DAYS: u64 = 7;
/// The language of the messages.
const LOCALE: u32 = 1033;
/// For each call: a blocked port must not hang the dialog.
const TIMEOUT: Duration = Duration::from_secs(20);
/// Records asked for at a time.
const BATCH: u32 = 100;

type Service = EventServiceClient<TcpTransport>;

/// Whether `channel` is one that Hyper-V writes for administrators to read. Its channels end with `-Admin`, where most
/// others have `/Admin`.
fn is_hyperv_channel(channel: &str) -> bool {
    channel.starts_with("Microsoft-Windows-Hyper-V")
        && ["Admin", "Operational"].iter().any(|kind| {
            channel
                .strip_suffix(kind)
                .is_some_and(|name| name.ends_with(['-', '/']))
        })
}

/// The name of a level of an event.
fn level_label(level: u8) -> &'static str {
    match level {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        5 => "Verbose",
        _ => "Information",
    }
}

fn since_query() -> String {
    let milliseconds = DAYS * 24 * 60 * 60 * 1000;
    format!("*[System[TimeCreated[timediff(@SystemTime) <= {milliseconds}]]]")
}

/// An event that is kept, before its message is rendered.
struct Found {
    system: EventSystem,
    event: XmlElement,
}

impl Found {
    fn time(&self) -> &str {
        self.system.time_created.as_deref().unwrap_or_default()
    }
}

async fn timed<T>(future: impl Future<Output = ironmsrpc_tokio::Result<T>>) -> Result<T> {
    match tokio::time::timeout(TIMEOUT, future).await {
        Ok(result) => result.map_err(|e| HvError::EventLog(e.to_string())),
        Err(_) => Err(HvError::EventLog("the service of the host does not answer".to_owned())),
    }
}

impl HyperVClient {
    /// The events of Hyper-V in the last seven days, the newest first: at most `max_count`.
    pub async fn list_hyperv_events(&mut self, max_count: usize) -> Result<HostEvents> {
        let max_count = max_count.max(1);
        match channel_events(self.config.clone(), max_count).await {
            Ok(events) => Ok(HostEvents {
                events,
                classic_reason: None,
            }),
            Err(error) => {
                debug!(%error, "Reading the System log over WMI instead");
                Ok(HostEvents {
                    events: self.classic_events(max_count).await?,
                    classic_reason: Some(error.to_string()),
                })
            }
        }
    }

    /// The events of Hyper-V in the System log, over WMI.
    async fn classic_events(&mut self, max_count: usize) -> Result<Vec<HostEventLogEntry>> {
        let since = dmtf_utc_days_ago(DAYS);
        let query = format!(
            "SELECT RecordNumber, Logfile, SourceName, EventCode, Type, TimeGenerated, Message FROM Win32_NTLogEvent WHERE Logfile='System' AND TimeGenerated >= '{since}' AND (SourceName LIKE '%Hyper-V%' OR SourceName LIKE '%vmms%' OR SourceName LIKE '%vmsmp%' OR SourceName LIKE '%vhdmp%' OR SourceName LIKE '%vmbus%')"
        );
        let rows = self.wmi.query_in(CIMV2_NS, &query).await?;
        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            let raw_time = r.text("TimeGenerated").to_owned();
            entries.push((
                raw_time.clone(),
                HostEventLogEntry {
                    record_number: r.number("RecordNumber"),
                    log_file: r.text("Logfile").to_owned(),
                    source_name: r.text("SourceName").to_owned(),
                    event_code: r.number("EventCode"),
                    event_type: non_empty(r.text("Type"), "Information"),
                    time_generated: format_dmtf_datetime(&raw_time),
                    message: r.text("Message").trim().to_owned(),
                },
            ));
        }
        entries.sort_by(|a, b| b.0.cmp(&a.0));
        entries.truncate(max_count);
        Ok(entries.into_iter().map(|(_, e)| e).collect())
    }
}

async fn event_service(config: &ServerConnectionConfig) -> Result<Service> {
    let credentials = config.to_ironwmi_credentials()?;
    let host = config.host.trim();
    let binder = sspi_binder(
        BindConfig::new(vec![EVENT_SERVICE]),
        &credentials,
        &format!("host/{host}"),
    )
    .map_err(|e| HvError::EventLog(e.to_string()))?;
    timed(EventServiceClient::connect_tcp(host, binder)).await
}

/// The newest events of the channels of Hyper-V, with their messages. It owns `config`: a future that borrows the
/// client would have to be `Sync`.
async fn channel_events(config: ServerConnectionConfig, max_count: usize) -> Result<Vec<HostEventLogEntry>> {
    let service = event_service(&config).await?;
    let channels: Vec<String> = timed(service.channels())
        .await?
        .into_iter()
        .filter(|channel| is_hyperv_channel(channel))
        .collect();
    let filter = since_query();
    let mut found = Vec::new();
    for channel in &channels {
        // A channel that is off or that this user may not read is left out.
        match read_channel(&service, channel, &filter, max_count).await {
            Ok(events) => found.extend(events),
            Err(error) => debug!(%channel, %error, "Channel not read"),
        }
    }
    found.sort_by(|a, b| b.time().cmp(a.time()));
    found.truncate(max_count);

    let mut publishers: HashMap<String, Option<Publisher>> = HashMap::new();
    let mut entries = Vec::with_capacity(found.len());
    for Found { system, event } in found {
        if !publishers.contains_key(&system.provider) {
            let publisher = timed(service.open_publisher(&system.provider, LOCALE)).await.ok();
            publishers.insert(system.provider.clone(), publisher);
        }
        let rendered = match publishers.get(&system.provider).and_then(Option::as_ref) {
            Some(publisher) => timed(service.event_message(publisher, &event)).await.ok(),
            None => None,
        };
        let message = rendered
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
            .unwrap_or_else(|| event_values(&event).join(" "));
        entries.push(HostEventLogEntry {
            record_number: system.record_id.unwrap_or_default(),
            log_file: system.channel.clone(),
            source_name: system.provider.clone(),
            event_code: u32::from(system.event_id),
            event_type: level_label(system.level).to_owned(),
            time_generated: format_dmtf_datetime(system.time_created.as_deref().unwrap_or_default()),
            message,
        });
    }
    for publisher in publishers.into_values().flatten() {
        let _closed = timed(service.close_publisher(publisher)).await;
    }
    Ok(entries)
}

/// The newest events of one channel, at most `max_count`.
async fn read_channel(service: &Service, channel: &str, filter: &str, max_count: usize) -> Result<Vec<Found>> {
    let query = timed(service.query(Some(channel), filter, query_flags::NEWEST_FIRST)).await?;
    let mut found = Vec::new();
    let read = async {
        while found.len() < max_count {
            let records = timed(service.next(&query, BATCH, 5000)).await?;
            if records.is_empty() {
                break;
            }
            for record in records {
                let Ok(event) = parse_binxml(&record.binxml) else {
                    continue;
                };
                if let Some(system) = EventSystem::new(&event) {
                    found.push(Found { system, event });
                }
            }
        }
        Ok::<_, HvError>(())
    }
    .await;
    let _closed = timed(service.close_query(query)).await;
    read?;
    found.truncate(max_count);
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_channels_of_hyperv_for_administrators() {
        assert!(is_hyperv_channel("Microsoft-Windows-Hyper-V-VMMS-Admin"));
        assert!(is_hyperv_channel("Microsoft-Windows-Hyper-V-Worker-Operational"));
        assert!(is_hyperv_channel("Microsoft-Windows-Hyper-V-Guest-Drivers/Admin"));
        assert!(!is_hyperv_channel("Microsoft-Windows-Hyper-V-VMMS-Storage"));
        assert!(!is_hyperv_channel("Microsoft-Windows-Hyper-V-Worker-Analytic"));
        assert!(!is_hyperv_channel("System"));
        assert!(!is_hyperv_channel("Microsoft-Windows-Kernel-Power/Admin"));
    }
}
