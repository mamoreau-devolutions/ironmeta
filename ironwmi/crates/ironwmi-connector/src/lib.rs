#![doc = include_str!("../README.md")]

mod access;
#[doc(hidden)]
pub mod arguments;
mod call_result;
mod error;
mod hyperv;
mod jobs;
mod login;
mod objects;
mod query;
mod refresher;
#[doc(hidden)]
pub mod row;

pub use access::{RowClient, RowError};
pub use call_result::{CallResult, Poll};
pub use error::{Error, Result};
pub use hyperv::{
    Checkpoint, CheckpointKind, HyperV, MachineAction, MachineChange, MachineError, MachineSummary, MachineWatch, OFF,
    RUNNING, Thumbnail, VirtualMachine,
};
pub use jobs::{JobStatus, Jobs, Started};
pub use login::Login;
pub use objects::{ClassEnum, OpenNamespace};
pub use objects::{DeleteClass, DeleteInstance, ExecMethod, GetObject, InstanceEnum, PutClass, PutInstance};
pub use query::{EnumeratorControl, NotificationQuery, Page, Query, QueryEnumeration, SmartEnumeration};
pub use refresher::{Added, RefreshEntry, RefreshMode, RefreshTarget, Refreshed, RefresherState};
pub use row::{Row, RowValue};
