//! Methods that go on after they return: those of the DMTF's profiles, of Hyper-V and of storage, which give a job.

use std::time::Duration;

use ironwmi_wmio::CimValue;

use crate::access::{RowClient, RowError, fail, protocol};
use crate::row::Row;

/// `Method Parameters Checked - Job Started`.
pub(crate) const JOB_STARTED: i64 = 4096;

/// What a method that may give a job returned.
#[derive(Debug, Clone, PartialEq)]
pub struct Started {
    /// The output parameters. What the job makes is in them before it exists.
    pub output: Row,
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
    /// Of Windows or the class, or an `HRESULT`.
    pub error_code: u32,
    /// Why it failed, in the language of the server.
    pub error_description: String,
}

impl JobStatus {
    fn read(job: &Row) -> Self {
        let text = |names: [&str; 2]| {
            let mut values = names.iter().map(|name| job.text(name));
            values.find(|text| !text.is_empty()).unwrap_or_default().to_owned()
        };
        Self {
            state: job.number("JobState"),
            percent_complete: job.number("PercentComplete"),
            description: text(["JobStatus", "Caption"]),
            error_code: job.number("ErrorCode"),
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

impl core::fmt::Display for JobStatus {
    /// Why it did not succeed.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let reason = Some(self.error_description.as_str()).filter(|reason| !reason.is_empty());
        let reason = reason.unwrap_or("the job did not complete");
        write!(f, "{reason} (state {}, error {})", self.state, self.error_code)
    }
}

/// Methods that may give a job, and their jobs, over DCOM or WinRM: `client.jobs()`.
#[derive(Debug, Clone, Copy)]
pub struct Jobs<C> {
    pub(crate) client: C,
    limit: Option<Duration>,
}

impl<C: RowClient> Jobs<C> {
    /// Those of the namespace of `client`.
    pub fn new(client: C) -> Self {
        Self { client, limit: None }
    }

    /// Waits no longer than `limit` for a job, which then goes on: the error is [`RowError::Timeout`]. By default there is no
    /// limit, since some jobs take hours.
    #[must_use]
    pub fn with_limit(self, limit: Duration) -> Self {
        Self {
            limit: Some(limit),
            ..self
        }
    }

    /// Calls a method and does not wait for its job, if it gives one: [`Jobs::wait`] does. The arguments are as those of
    /// [`RowClient::call`].
    ///
    /// # Errors
    ///
    /// [`RowError::Method`] when the method returned an error.
    pub async fn start(
        &mut self,
        path: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
    ) -> Result<Started, C::Error> {
        let output = self.client.call(path, method, arguments).await?;
        if output.return_value() != Some(JOB_STARTED) {
            output.check(method)?;
            return Ok(Started { output, job: None });
        }
        let job = output.reference("Job").ok_or_else(|| protocol("a job without path"))?;
        Ok(Started { output, job: Some(job) })
    }

    /// Calls a method and waits for its job, if it gives one: see [`Jobs::wait`].
    pub async fn run(
        &mut self,
        path: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<Row, C::Error> {
        let Started { output, job } = self.start(path, method, arguments).await?;
        if let Some(job) = job {
            self.wait(&job, on_progress).await?;
        }
        Ok(output)
    }

    pub async fn status(&mut self, job: &str) -> Result<JobStatus, C::Error> {
        Ok(JobStatus::read(&self.client.row(job).await?))
    }

    /// Asks for the state of a job until it ends, at first four times a second and later once a second. `on_progress` gets
    /// each state. The job goes on when the future is dropped, unless [`Jobs::cancel`] ends it.
    ///
    /// # Errors
    ///
    /// [`RowError::Job`] when the job failed or was cancelled, and [`RowError::Timeout`] after [`Jobs::with_limit`].
    pub async fn wait(&mut self, job: &str, mut on_progress: impl FnMut(&JobStatus)) -> Result<(), C::Error> {
        let start = C::now();
        let mut pause = Duration::from_millis(250);
        loop {
            let status = self.status(job).await?;
            on_progress(&status);
            if status.is_successful() {
                return Ok(());
            }
            if status.is_finished() {
                return fail(RowError::Job(status));
            }
            if let Some(limit) = self.limit {
                let left = limit.saturating_sub(C::now().saturating_sub(start));
                if left.is_zero() {
                    let percent = status.percent_complete;
                    let message = format!("the job {job} goes on after {limit:?}, at {percent} %");
                    return fail(RowError::Timeout(message));
                }
                pause = pause.min(left);
            }
            C::sleep(pause).await;
            pause = (pause * 5 / 4).min(Duration::from_secs(1));
        }
    }

    /// Asks a job to end. It may refuse, or take some time: [`Jobs::wait`] tells.
    pub async fn cancel(&mut self, job: &str) -> Result<(), C::Error> {
        const TERMINATE: u16 = 4;
        let arguments = [("RequestedState", CimValue::Uint16(TERMINATE))];
        let output = self.client.call(job, "RequestStateChange", &arguments).await?;
        if output.return_value() != Some(JOB_STARTED) {
            output.check("RequestStateChange")?;
        }
        Ok(())
    }
}
