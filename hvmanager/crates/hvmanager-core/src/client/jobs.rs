//! Jobs of Hyper-V that are followed to their end, with all that they have to say.

use std::collections::BTreeMap;
use std::time::Duration;

use ironwmi::Row;
use ironwmi::wmio::CimValue;
use tracing::{debug, warn};

use super::{
    HyperVClient, extract_cim_xml_array, extract_cim_xml_prop, non_empty, relative_object_path, row_bool, row_path,
};
use crate::error::{HvError, Result};
use crate::follow::Follower;
use crate::model::VmTask;

/// Return value of a method that goes on as a job.
const JOB_STARTED: u32 = 4096;
/// `JobState` of a job that still runs: new, starting, running, suspended or shutting down.
const UNFINISHED: std::ops::RangeInclusive<u16> = 2..=6;
/// `JobState` of a job that ended well, with or without warnings.
const COMPLETED: u16 = 7;
const COMPLETED_WITH_WARNINGS: u16 = 32768;

/// One message of a job (`Msvm_Error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct JobMessage {
    pub id: u32,
    pub text: String,
    pub arguments: Vec<String>,
    /// WMI path of what it is about; may be empty.
    pub source: String,
}

/// A method call that ended.
#[derive(Debug)]
pub(super) struct FinishedJob {
    pub output: Row,
    pub error: Option<HvError>,
    /// Also there when the job succeeded: a check that finds problems is a success.
    pub messages: Vec<JobMessage>,
}

impl FinishedJob {
    pub(super) fn into_result(self) -> Result<Row> {
        match self.error {
            None => Ok(self.output),
            Some(error) => Err(error),
        }
    }
}

/// The `JobType`s of replication, whose actions of the menu stop them in the right way.
const REPLICATION_JOBS: [u16; 10] = [94, 105, 106, 107, 108, 116, 117, 118, 121, 125];

impl HyperVClient {
    /// Call a method and follow its job. `label` is what `follower` reads, with how far it is.
    pub(super) async fn follow_job(
        &mut self,
        target: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
        label: &str,
        follower: &Follower,
    ) -> Result<FinishedJob> {
        const INTERVAL: Duration = Duration::from_millis(400);

        follower.report(format!("{label}…"));
        let output = self.wmi.invoke(target, method, arguments).await?;
        let code = u32::try_from(output.return_value().unwrap_or(0)).unwrap_or(u32::MAX);
        let failed = |code: u32, message: String| {
            Some(HvError::OperationFailed {
                operation: method.to_owned(),
                code,
                message,
            })
        };
        let job = match (code, output.reference("Job")) {
            (0, _) | (JOB_STARTED, None) => None,
            (JOB_STARTED, Some(job)) => Some(job),
            _ => {
                let error = failed(code, format!("Hyper-V answered with the code {code}."));
                return Ok(FinishedJob {
                    output,
                    error,
                    messages: Vec::new(),
                });
            }
        };
        let Some(job) = job else {
            return Ok(FinishedJob {
                output,
                error: None,
                messages: Vec::new(),
            });
        };

        let mut is_stopping = false;
        let row = loop {
            let row = self.wmi.get(&job).await?;
            let state: u16 = row.number("JobState");
            if !UNFINISHED.contains(&state) {
                break row;
            }
            if follower.is_cancelled() && !is_stopping {
                is_stopping = true;
                follower.report("Cancelling…");
                if let Err(err) = self.cancel_job(&job).await {
                    // It goes on to its end, which is told.
                    warn!(%err, method, "Cannot cancel the operation");
                }
            }
            if !is_stopping {
                let percent: u16 = row.number("PercentComplete");
                follower.report(format!("{label}: {percent}%"));
            }
            tokio::time::sleep(INTERVAL).await;
        };
        let state: u16 = row.number("JobState");
        let messages = self.job_messages(&job).await;
        let error = if matches!(state, COMPLETED | COMPLETED_WITH_WARNINGS) {
            None
        } else if is_stopping {
            Some(HvError::Cancelled)
        } else {
            let text = non_empty(row.text("ErrorDescription"), row.text("ErrorSummaryDescription"));
            failed(row.number("ErrorCode"), text)
        };
        Ok(FinishedJob {
            output,
            error,
            messages,
        })
    }

    /// The operation that runs on each virtual machine, by identifier.
    pub(super) async fn vm_tasks(&mut self) -> Result<BTreeMap<String, VmTask>> {
        let (first, last) = UNFINISHED.into_inner();
        let query = format!("SELECT * FROM Msvm_ConcreteJob WHERE JobState>={first} AND JobState<={last}");
        let mut tasks = BTreeMap::new();
        for job in self.wmi.query(&query).await? {
            let path = row_path(&job)?;
            let query = format!(
                "ASSOCIATORS OF {{{}}} WHERE AssocClass=Msvm_AffectedJobElement ResultClass=Msvm_ComputerSystem",
                relative_object_path(&path)
            );
            // A job that ends meanwhile is not an error.
            let Ok(systems) = self.wmi.query(&query).await else {
                continue;
            };
            for system in systems {
                let task = VmTask {
                    path: path.clone(),
                    name: non_empty(job.text("Caption"), job.text("ElementName")),
                    percent: job.number("PercentComplete"),
                    is_move: super::console::MOVE_JOBS.contains(&job.number("JobType")),
                    is_cancellable: row_bool(&job, "Cancellable") && !REPLICATION_JOBS.contains(&job.number("JobType")),
                };
                tasks.insert(system.text("Name").to_ascii_uppercase(), task);
            }
        }
        Ok(tasks)
    }

    async fn job_messages(&mut self, job: &str) -> Vec<JobMessage> {
        let errors = match self.wmi.invoke(job, "GetErrorEx", &[]).await {
            Ok(output) => super::array_strings(&output, "Errors"),
            Err(err) => {
                // The job has its own description of what failed.
                debug!(%err, "Cannot read the messages of a job");
                return Vec::new();
            }
        };
        errors.iter().filter_map(|xml| job_message(xml)).collect()
    }
}

fn job_message(xml: &str) -> Option<JobMessage> {
    let text = |name: &str| extract_cim_xml_prop(xml, name).unwrap_or_default();
    Some(JobMessage {
        id: text("MessageID").trim().parse().ok()?,
        text: text("Message").trim().to_owned(),
        arguments: extract_cim_xml_array(xml, "MessageArguments"),
        source: text("ErrorSource"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_are_read_with_their_arguments() {
        let xml = r#"<INSTANCE CLASSNAME="Msvm_Error"><PROPERTY NAME="ErrorSource" TYPE="string"><VALUE>Msvm_X.InstanceID=&quot;a&quot;</VALUE></PROPERTY><PROPERTY.ARRAY NAME="MessageArguments" TYPE="string"><VALUE.ARRAY><VALUE>one</VALUE><VALUE></VALUE><VALUE>a &amp; b</VALUE></VALUE.ARRAY></PROPERTY.ARRAY><PROPERTY NAME="MessageID" TYPE="string"><VALUE>33012</VALUE></PROPERTY><PROPERTY NAME="Message" TYPE="string"><VALUE>No switch.</VALUE></PROPERTY></INSTANCE>"#;
        let message = job_message(xml).expect("a message");
        assert_eq!(message.id, 33012);
        assert_eq!(message.text, "No switch.");
        assert_eq!(message.source, r#"Msvm_X.InstanceID="a""#);
        assert_eq!(message.arguments, ["one", "", "a & b"]);
    }
}
