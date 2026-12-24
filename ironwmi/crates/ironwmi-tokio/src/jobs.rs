//! Methods that go on after they return: those of the DMTF's profiles, of Hyper-V and of storage, which give a job.

use std::time::Duration;

use ironwmi_wmio::{CimValue, InstanceType};

use crate::admin::{check, protocol, return_value};
use crate::client::WmiClient;
use crate::error::{Error, Result};

/// `Method Parameters Checked - Job Started`.
pub(crate) const JOB_STARTED: i64 = 4096;

/// What a method that may give a job returned.
#[derive(Debug, Clone, PartialEq)]
pub struct Started {
    /// The output parameters. What the job makes is in them before it exists.
    pub output: InstanceType,
    /// The path of the job; None when the method did everything before it returned.
    pub job: Option<String>,
}

/// The state of a job: `CIM_ConcreteJob`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobStatus {
    /// `JobState`: 4 is running, 7 is completed.
    pub state: u16,
    pub percent_complete: u16,
    /// What it does, in the language of the server.
    pub description: String,
    pub error_code: u16,
    /// Why it failed, in the language of the server.
    pub error_description: String,
}

impl JobStatus {
    fn read(job: &InstanceType) -> Self {
        let number = |name| {
            let value = job.get(name).and_then(CimValue::as_u64);
            value.and_then(|n| u16::try_from(n).ok()).unwrap_or_default()
        };
        let text = |names: [&str; 2]| {
            let mut values = names.iter().filter_map(|name| job.get(name)?.as_str());
            values.find(|text| !text.is_empty()).unwrap_or_default().to_owned()
        };
        Self {
            state: number("JobState"),
            percent_complete: number("PercentComplete"),
            description: text(["JobStatus", "Caption"]),
            error_code: number("ErrorCode"),
            error_description: text(["ErrorDescription", "ErrorSummaryDescription"]),
        }
    }

    /// Whether the job ended, well or not.
    pub fn is_finished(&self) -> bool {
        // Completed, terminated, killed, exception; the vendor's: Hyper-V has "completed with warnings", 32768.
        matches!(self.state, 7..=10 | 32768..)
    }

    pub fn is_successful(&self) -> bool {
        matches!(self.state, 7 | 32768)
    }
}

impl WmiClient {
    /// Calls a method and does not wait for its job, if it gives one: [`WmiClient::wait_for_job`] does.
    pub async fn start_method<'a>(
        &self,
        path: &str,
        method: &str,
        arguments: impl IntoIterator<Item = (&'a str, CimValue)>,
    ) -> Result<Started> {
        let output = self.call_method(path, method, arguments).await?;
        if output.as_ref().and_then(return_value) != Some(JOB_STARTED) {
            return Ok(Started {
                output: check(method, output)?,
                job: None,
            });
        }
        let output = output.ok_or_else(|| protocol("a method without output"))?;
        let job = output.get("Job").and_then(CimValue::as_str);
        let job = relative(job.ok_or_else(|| protocol("a job without path"))?).to_owned();
        Ok(Started { output, job: Some(job) })
    }

    /// Calls a method and waits for its job, if it gives one: see [`WmiClient::wait_for_job`].
    pub async fn call_and_wait<'a>(
        &self,
        path: &str,
        method: &str,
        arguments: impl IntoIterator<Item = (&'a str, CimValue)>,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<InstanceType> {
        let Started { output, job } = self.start_method(path, method, arguments).await?;
        if let Some(job) = job {
            self.wait_for_job(&job, on_progress).await?;
        }
        Ok(output)
    }

    pub async fn job_status(&self, job: &str) -> Result<JobStatus> {
        Ok(JobStatus::read(&self.get_instance(job).await?))
    }

    /// Asks for the state of a job until it ends, at first four times a second and later once a second. `on_progress` gets
    /// each state. There is no time limit: some jobs take hours. The job goes on when the future is dropped, unless
    /// [`WmiClient::cancel_job`] ends it.
    ///
    /// # Errors
    ///
    /// [`Error::Job`] when the job failed or was cancelled.
    pub async fn wait_for_job(&self, job: &str, mut on_progress: impl FnMut(&JobStatus)) -> Result<()> {
        let mut pause = Duration::from_millis(250);
        loop {
            let status = self.job_status(job).await?;
            on_progress(&status);
            if status.is_successful() {
                return Ok(());
            }
            if status.is_finished() {
                return Err(Error::Job(status));
            }
            tokio::time::sleep(pause).await;
            pause = (pause * 5 / 4).min(Duration::from_secs(1));
        }
    }

    /// Asks a job to end. It may refuse, or take some time: [`WmiClient::wait_for_job`] tells.
    pub async fn cancel_job(&self, job: &str) -> Result<()> {
        const TERMINATE: u16 = 4;
        let arguments = [("RequestedState", CimValue::Uint16(TERMINATE))];
        let output = self.call_method(job, "RequestStateChange", arguments).await?;
        if output.as_ref().and_then(return_value) != Some(JOB_STARTED) {
            check("RequestStateChange", output)?;
        }
        Ok(())
    }
}

/// A path without its server and namespace, which are those of the client. The name that a server has for itself may not be
/// the one it was reached by.
fn relative(path: &str) -> &str {
    let unquoted = path.split(['"', '\'']).next().unwrap_or(path);
    match path.split_once(':') {
        Some((_, relative)) if unquoted.contains(':') => relative,
        _ => path,
    }
}
