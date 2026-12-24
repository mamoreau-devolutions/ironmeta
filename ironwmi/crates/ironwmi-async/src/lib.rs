#![doc = include_str!("../README.md")]

mod backup;
mod client;
mod error;
mod hyperv;
mod refresher;

pub use backup::WmiBackupRestore;
pub use client::{EventSubscription, ObjectSink, PendingCall, PendingNamespace, QueryResults, WmiClient};
pub use error::{Error, Result};
pub use hyperv::{Clock, WithClock};
pub use ironmsrpc_async::dcom::{Connect, DcomClient, JmuxConnect, MakeBinder};
pub use ironwmi_connector::{
    AutoQuota, ClassificationProperty, ClassificationPropertyKind, ClassificationRule, CommandAccount, Derived,
    EventLevel, FileGroup, FileGroupSettings, FileManagementAction, FileManagementJob, FileResourceSettings,
    FileResourceSettingsChange, FileResources, FileScreen, FileScreenException, FileScreenExceptionSettings,
    FileScreenSettings, FileScreenTemplate, FileScreenTemplateSettings, Notification, NotificationAction, Quota,
    QuotaSettings, QuotaTemplate, QuotaTemplateSettings, QuotaThreshold, ReportFormat, ReportKind, ReportSchedule,
    ReportState, StorageReport, StorageReportSettings,
};
pub use ironwmi_connector::{
    BacklogFile, ReplicatedFolder, ReplicatedFolderState, Replication, ReplicationConnection,
    ReplicationConnectionState, ReplicationGroup, ReplicationMember, ReplicationService, ReplicationServiceState,
    VersionVector,
};
pub use ironwmi_connector::{
    Checkpoint, CheckpointKind, HyperV, JobStatus, Jobs, MachineAction, MachineError, MachineSummary, OFF, RUNNING,
    RowError, Thumbnail, VirtualMachine,
};
pub use ironwmi_connector::{
    DfsChanges, DfsFolder, DfsKind, DfsNamespace, DfsNamespaces, DfsPriority, DfsSettings, DfsTarget, DfsTargetChanges,
    NewDfsFolder, NewDfsNamespace,
};
pub use ironwmi_connector::{
    Disk, FormatOptions, NewLetter, NewPartition, Partition, PartitionStyle, Storage, StorageHealth, Volume,
};
pub use ironwmi_connector::{
    FeatureChange, FeatureKind, FeatureRequest, FeatureState, FeatureStatus, Features, ServerFeature,
};
pub use ironwmi_connector::{InstalledUpdate, RestartReason, ServerOverview, StoppedService};
pub use ironwmi_connector::{
    NewShare, Share, ShareAccess, ShareChanges, ShareOpenFile, ShareRight, ShareSession, Shares,
};
pub use refresher::Refresher;
pub use {ironmsrpc_async, ironwmi_connector as connector, ironwmi_pdu as pdu, ironwmi_wmio as wmio};
