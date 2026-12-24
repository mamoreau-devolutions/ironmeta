#![doc = include_str!("../README.md")]

mod access;
#[doc(hidden)]
pub mod arguments;
mod call_result;
mod dfs;
mod error;
mod features;
mod hyperv;
mod jobs;
mod login;
mod objects;
mod overview;
mod query;
mod refresher;
mod replication;
mod resources;
#[doc(hidden)]
pub mod row;
mod shares;
mod storage;

pub use access::{RowClient, RowError};
pub use call_result::{CallResult, Poll};
pub use dfs::{
    DfsChanges, DfsFolder, DfsKind, DfsNamespace, DfsNamespaces, DfsPriority, DfsSettings, DfsTarget, DfsTargetChanges,
    NewDfsFolder, NewDfsNamespace,
};
pub use error::{Error, Result};
pub use features::{FeatureChange, FeatureKind, FeatureRequest, FeatureState, FeatureStatus, Features, ServerFeature};
pub use hyperv::{
    Checkpoint, CheckpointKind, HyperV, MachineAction, MachineChange, MachineError, MachineSummary, MachineWatch, OFF,
    RUNNING, Thumbnail, VirtualMachine,
};
pub use jobs::{JobStatus, Jobs, Started};
pub use login::Login;
pub use objects::{ClassEnum, OpenNamespace};
pub use objects::{DeleteClass, DeleteInstance, ExecMethod, GetObject, InstanceEnum, PutClass, PutInstance};
pub use overview::{InstalledUpdate, RestartReason, ServerOverview, StoppedService};
pub use query::{EnumeratorControl, NotificationQuery, Page, Query, QueryEnumeration, SmartEnumeration};
pub use refresher::{Added, RefreshEntry, RefreshMode, RefreshTarget, Refreshed, RefresherState};
pub use replication::{
    BacklogFile, ReplicatedFolder, ReplicatedFolderState, Replication, ReplicationConnection,
    ReplicationConnectionState, ReplicationGroup, ReplicationMember, ReplicationService, ReplicationServiceState,
    VersionVector,
};
pub use resources::{
    AutoQuota, ClassificationProperty, ClassificationPropertyKind, ClassificationRule, CommandAccount, Derived,
    EventLevel, FileGroup, FileGroupSettings, FileManagementAction, FileManagementJob, FileResourceSettings,
    FileResourceSettingsChange, FileResources, FileScreen, FileScreenException, FileScreenExceptionSettings,
    FileScreenSettings, FileScreenTemplate, FileScreenTemplateSettings, Notification, NotificationAction, Quota,
    QuotaSettings, QuotaTemplate, QuotaTemplateSettings, QuotaThreshold, ReportFormat, ReportKind, ReportSchedule,
    ReportState, StorageReport, StorageReportSettings,
};
pub use row::{Row, RowValue};
pub use shares::{NewShare, Share, ShareAccess, ShareChanges, ShareOpenFile, ShareRight, ShareSession, Shares};
pub use storage::{
    Disk, FormatOptions, NewLetter, NewPartition, Partition, PartitionStyle, Storage, StorageHealth, Volume,
};
