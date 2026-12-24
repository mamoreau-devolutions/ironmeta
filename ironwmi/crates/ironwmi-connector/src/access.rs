//! A client of any transport, as jobs and Hyper-V use it.

use core::fmt;
use core::future::Future;
use core::time::Duration;

use ironwmi_wmio::{CimValue, PropertyError};

use crate::hyperv::MachineError;
use crate::jobs::JobStatus;
use crate::row::Row;

/// The objects of a namespace over DCOM or WinRM: what [`crate::Jobs`] and [`crate::HyperV`] work with. The clients of
/// `ironwmi-tokio`, `ironwmi-async` and `ironwmi-web` are one.
pub trait RowClient {
    type Error: From<RowError>;
    /// A subscription to events.
    type Events;

    fn rows(&mut self, wql: &str) -> impl Future<Output = Result<Vec<Row>, Self::Error>>;

    fn row(&mut self, path: &str) -> impl Future<Output = Result<Row, Self::Error>>;

    /// Calls `method` on the object or the class at `path` and gives its output parameters, `ReturnValue` included.
    ///
    /// The arguments get the types that the method declares: any integer does for an integer that holds it, and a string for a
    /// date-time (in the DMTF form) or a reference. [`CimValue::Null`] is an argument without value.
    fn call(
        &mut self,
        path: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
    ) -> impl Future<Output = Result<Row, Self::Error>>;

    /// A new object of `class` with `properties`, typed as the arguments of [`RowClient::call`]: an argument for a method that
    /// takes one. It is not in the namespace.
    fn new_object(
        &mut self,
        class: &str,
        properties: &[(&str, CimValue)],
    ) -> impl Future<Output = Result<CimValue, Self::Error>>;

    /// The text of an object with `changes` to its properties, an `INSTANCE` element of the DMTF's CIM DTD 2.0.
    fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)])
    -> impl Future<Output = Result<String, Self::Error>>;

    /// Creates an object of `class` with `properties`, typed as the arguments of [`RowClient::call`], and gives its path.
    fn create(
        &mut self,
        class: &str,
        properties: &[(&str, CimValue)],
    ) -> impl Future<Output = Result<String, Self::Error>>;

    /// Gives `properties` new values in the object at `path`.
    fn update(&mut self, path: &str, properties: &[(&str, CimValue)]) -> impl Future<Output = Result<(), Self::Error>>;

    /// Deletes the object at `path`, which is not a class.
    fn delete(&mut self, path: &str) -> impl Future<Output = Result<(), Self::Error>>;

    fn subscribe_rows(&mut self, wql: &str) -> impl Future<Output = Result<Self::Events, Self::Error>>;

    /// The events that come within `wait`, less than half a minute: none is not an error.
    fn next_rows(
        &mut self,
        events: &mut Self::Events,
        wait: Duration,
    ) -> impl Future<Output = Result<Vec<Row>, Self::Error>>;

    fn unsubscribe_rows(&mut self, events: Self::Events) -> impl Future<Output = Result<(), Self::Error>>;

    /// The time since some moment, always the same.
    fn now() -> Duration;

    fn sleep(time: Duration) -> impl Future<Output = ()>;

    /// Whether the class does not have the method that was called.
    fn is_no_method(error: &Self::Error) -> bool;

    /// Whether the answer is larger than the transport allows.
    fn is_too_large(error: &Self::Error) -> bool;
}

/// What goes wrong in the use of an answer. The errors of the clients have the same cases.
#[derive(Debug)]
#[non_exhaustive]
pub enum RowError {
    /// The server answered something unexpected.
    Wmi(crate::Error),
    /// A property of an object to send could not be set.
    Property(PropertyError),
    /// A method ran and returned an error: `code` is its `ReturnValue`.
    Method { method: String, code: u32 },
    /// A job that a method started failed, or was cancelled.
    Job(JobStatus),
    /// Something cannot be done with a virtual machine.
    Machine(MachineError),
    /// It took longer than the limit.
    Timeout(String),
}

impl RowError {
    /// The `HRESULT` of the failure.
    pub fn hresult(&self) -> u32 {
        use ironwmi_pdu::hresult;

        match self {
            Self::Wmi(crate::Error::Wbem { status, .. }) => status.0,
            Self::Wmi(_) => hresult::INVALID_DATA,
            Self::Property(_) => hresult::INVALID_ARGUMENT,
            Self::Method { code, .. } => hresult::from_win32(*code),
            Self::Job(job) if job.error_code != 0 => hresult::from_win32(u32::from(job.error_code)),
            // E_FAIL.
            Self::Job(_) => 0x8000_4005,
            Self::Machine(e) => hresult::from_win32(e.code()),
            Self::Timeout(_) => hresult::TIMEOUT,
        }
    }
}

impl fmt::Display for RowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Wmi(e) => write!(f, "WMI: {e}"),
            Self::Property(e) => write!(f, "{e}"),
            Self::Method { method, code } => write!(f, "{method} returned {code}"),
            Self::Job(job) => write!(f, "{job}"),
            Self::Machine(e) => write!(f, "{e}"),
            Self::Timeout(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for RowError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Wmi(e) => Some(e),
            Self::Property(e) => Some(e),
            _ => None,
        }
    }
}

impl From<PropertyError> for RowError {
    fn from(e: PropertyError) -> Self {
        Self::Property(e)
    }
}

pub(crate) fn protocol(message: &str) -> RowError {
    RowError::Wmi(crate::Error::Protocol(message.to_owned()))
}

pub(crate) fn fail<T, E: From<RowError>>(error: RowError) -> Result<T, E> {
    Err(error.into())
}
