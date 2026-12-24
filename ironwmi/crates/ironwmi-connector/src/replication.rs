//! The replication of DFS, as one of its servers sees it.

use ironwmi_wmio::{CimValue, Timestamp};

use crate::access::RowClient;
use crate::row::Row;

/// How the service does: `DfsrInfo`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplicationService {
    pub state: ReplicationServiceState,
    pub started: Option<Timestamp>,
    /// When it last read its configuration in the directory.
    pub last_poll: Option<Timestamp>,
    /// 0 for none.
    pub error: u32,
    /// All the properties.
    pub row: Row,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplicationServiceState {
    Starting,
    Running,
    /// Running, but not everything works.
    Degraded,
    Stopping,
    Other(u32),
}

/// Members that replicate folders with each other: `DfsrReplicationGroupConfig`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplicationGroup {
    /// A GUID.
    pub id: String,
    pub name: String,
    pub description: String,
    /// Whether it is that of the `SYSVOL` share of domain controllers.
    pub is_sysvol: bool,
    /// Its place in the directory, with all its members, folders and connections.
    pub distinguished_name: String,
    /// All the properties.
    pub row: Row,
}

/// The server as a member of a group: `DfsrLocalMemberConfig`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplicationMember {
    /// A GUID.
    pub id: String,
    pub group_id: String,
    pub name: String,
    pub dns_name: String,
    pub distinguished_name: String,
    /// All the properties.
    pub row: Row,
}

/// How far a folder is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplicatedFolderState {
    Uninitialized,
    Initialized,
    /// It gets the files of another member for the first time.
    InitialSync,
    AutoRecovery,
    Normal,
    Failed,
    Other(u32),
}

/// A folder of the server that is replicated: `DfsrReplicatedFolderConfig` and `DfsrReplicatedFolderInfo`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplicatedFolder {
    /// A GUID.
    pub id: String,
    pub group_id: String,
    pub name: String,
    /// The folder on the server.
    pub folder: String,
    /// Where files wait to be sent.
    pub staging_folder: String,
    /// In MB.
    pub staging_limit: u32,
    /// In MB.
    pub staging_use: u32,
    /// In MB, of the files that lost a conflict and of those deleted.
    pub conflict_limit: u32,
    /// In MB.
    pub conflict_use: u32,
    /// Names that are not replicated, such as `~*,*.tmp`.
    pub excluded_files: String,
    pub excluded_folders: String,
    pub is_enabled: bool,
    pub is_read_only: bool,
    /// Whether its files win the first replication.
    pub is_primary: bool,
    /// `None` when the service does not know the folder, such as one that is disabled.
    pub state: Option<ReplicatedFolderState>,
    /// 0 for none.
    pub error: u32,
    /// The path of its `DfsrReplicatedFolderInfo`, for other calls; `None` without a state.
    pub path: Option<String>,
    /// All the properties of its configuration.
    pub row: Row,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReplicationConnectionState {
    Connecting,
    Online,
    Offline,
    Failed,
    Other(u32),
}

/// A connection with another member, in one direction: `DfsrConnectionConfig` and `DfsrConnectionInfo`.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplicationConnection {
    /// A GUID.
    pub id: String,
    pub group_id: String,
    pub partner: String,
    pub partner_dns_name: String,
    /// Whether the server gets files by it, instead of giving them.
    pub is_inbound: bool,
    pub is_enabled: bool,
    /// `None` when the service does not know the connection, such as one that is disabled.
    pub state: Option<ReplicationConnectionState>,
    pub last_success: Option<Timestamp>,
    /// 0 for none.
    pub error: u32,
    /// The path of its `DfsrConnectionInfo`, for other calls; `None` without a state.
    pub path: Option<String>,
    /// All the properties of its configuration.
    pub row: Row,
}

/// What a server has of a folder, for [`Replication::backlog`] of another one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionVector(pub String);

/// A file that another member does not have yet: `DfsrIdRecordInfo`.
#[derive(Debug, Clone, PartialEq)]
pub struct BacklogFile {
    pub name: String,
    /// Empty when the service does not know it any more.
    pub path: String,
    pub updated: Option<Timestamp>,
    /// All the properties.
    pub row: Row,
}

/// The replication of DFS, over DCOM or WinRM: `client.replication()`.
///
/// Each server only knows itself: the groups that it is in, its folders, and the connections with its partners. The whole of
/// a group is in the directory ([`ReplicationGroup::distinguished_name`]), and so is its configuration, which WMI cannot change.
#[derive(Debug, Clone, Copy)]
pub struct Replication<C> {
    client: C,
}

impl<C: RowClient> Replication<C> {
    /// That of the server of `client`, which is on the namespace `root\MicrosoftDFS`.
    pub fn new(client: C) -> Self {
        Self { client }
    }

    /// `None` when the service does not run.
    pub async fn service(&mut self) -> Result<Option<ReplicationService>, C::Error> {
        let row = self.client.rows("SELECT * FROM DfsrInfo").await?.into_iter().next();
        Ok(row.map(|row| ReplicationService {
            state: match row.number("State") {
                0 => ReplicationServiceState::Starting,
                1 => ReplicationServiceState::Running,
                2 => ReplicationServiceState::Degraded,
                3 => ReplicationServiceState::Stopping,
                other => ReplicationServiceState::Other(other),
            },
            started: row.date("ServiceStartTime"),
            last_poll: row.date("LastDsPollTime"),
            error: row.number("LastErrorCode"),
            row,
        }))
    }

    /// The groups that the server is in.
    pub async fn groups(&mut self) -> Result<Vec<ReplicationGroup>, C::Error> {
        let rows = self.client.rows("SELECT * FROM DfsrReplicationGroupConfig").await?;
        let read = |row: Row| ReplicationGroup {
            id: row.text("ReplicationGroupGuid").to_owned(),
            name: row.text("ReplicationGroupName").to_owned(),
            description: row.text("Description").to_owned(),
            is_sysvol: row.number::<u32>("ReplicationGroupType") == 1,
            distinguished_name: row.text("ReplicationGroupDn").to_owned(),
            row,
        };
        Ok(rows.into_iter().map(read).collect())
    }

    /// The server itself, once for each group. Its partners are in [`Replication::connections`].
    pub async fn members(&mut self) -> Result<Vec<ReplicationMember>, C::Error> {
        let rows = self.client.rows("SELECT * FROM DfsrLocalMemberConfig").await?;
        let read = |row: Row| ReplicationMember {
            id: row.text("MemberGuid").to_owned(),
            group_id: row.text("ReplicationGroupGuid").to_owned(),
            name: row.text("MemberName").to_owned(),
            dns_name: row.text("MemberDns").to_owned(),
            distinguished_name: row.text("MemberDn").to_owned(),
            row,
        };
        Ok(rows.into_iter().map(read).collect())
    }

    pub async fn folders(&mut self) -> Result<Vec<ReplicatedFolder>, C::Error> {
        let rows = self.client.rows("SELECT * FROM DfsrReplicatedFolderConfig").await?;
        let states = self.client.rows("SELECT * FROM DfsrReplicatedFolderInfo").await?;
        let read = |row: Row| {
            let state = same(&states, &row, "ReplicatedFolderGuid");
            let of_state = |name| state.map(|state| state.number(name)).unwrap_or_default();
            ReplicatedFolder {
                id: row.text("ReplicatedFolderGuid").to_owned(),
                group_id: row.text("ReplicationGroupGuid").to_owned(),
                name: row.text("ReplicatedFolderName").to_owned(),
                folder: row.text("RootPath").to_owned(),
                staging_folder: row.text("StagingPath").to_owned(),
                staging_limit: row.number("StagingSizeInMb"),
                staging_use: of_state("CurrentStageSizeInMb"),
                conflict_limit: row.number("ConflictSizeInMb"),
                conflict_use: of_state("CurrentConflictSizeInMb"),
                excluded_files: row.text("FileFilter").to_owned(),
                excluded_folders: row.text("DirectoryFilter").to_owned(),
                is_enabled: row.flag("Enabled"),
                is_read_only: row.flag("ReadOnly"),
                is_primary: row.flag("IsPrimary"),
                state: state.map(|state| match state.number("State") {
                    0 => ReplicatedFolderState::Uninitialized,
                    1 => ReplicatedFolderState::Initialized,
                    2 => ReplicatedFolderState::InitialSync,
                    3 => ReplicatedFolderState::AutoRecovery,
                    4 => ReplicatedFolderState::Normal,
                    5 => ReplicatedFolderState::Failed,
                    other => ReplicatedFolderState::Other(other),
                }),
                error: of_state("LastErrorCode"),
                path: state.and_then(Row::path).map(str::to_owned),
                row,
            }
        };
        Ok(rows.into_iter().map(read).collect())
    }

    pub async fn connections(&mut self) -> Result<Vec<ReplicationConnection>, C::Error> {
        let rows = self.client.rows("SELECT * FROM DfsrConnectionConfig").await?;
        let states = self.client.rows("SELECT * FROM DfsrConnectionInfo").await?;
        let read = |row: Row| {
            let state = same(&states, &row, "ConnectionGuid");
            ReplicationConnection {
                id: row.text("ConnectionGuid").to_owned(),
                group_id: row.text("ReplicationGroupGuid").to_owned(),
                partner: row.text("PartnerName").to_owned(),
                partner_dns_name: row.text("PartnerDns").to_owned(),
                is_inbound: row.flag("Inbound"),
                is_enabled: row.flag("Enabled"),
                state: state.map(|state| match state.number("State") {
                    0 => ReplicationConnectionState::Connecting,
                    1 => ReplicationConnectionState::Online,
                    2 => ReplicationConnectionState::Offline,
                    3 => ReplicationConnectionState::Failed,
                    other => ReplicationConnectionState::Other(other),
                }),
                last_success: state.and_then(|state| state.date("LastSuccessfulSyncTime")),
                error: state.map(|state| state.number("LastErrorCode")).unwrap_or_default(),
                path: state.and_then(Row::path).map(str::to_owned),
                row,
            }
        };
        Ok(rows.into_iter().map(read).collect())
    }

    /// What this server has of a folder: ask the one that receives.
    pub async fn version_vector(&mut self, folder: &ReplicatedFolder) -> Result<VersionVector, C::Error> {
        let output = self.on_folder(folder, "GetVersionVector", &[]).await?;
        Ok(VersionVector(output.text("VersionVector").to_owned()))
    }

    /// How many files of a folder this server has to send to another one, which gave `received`.
    pub async fn backlog(&mut self, folder: &ReplicatedFolder, received: &VersionVector) -> Result<u32, C::Error> {
        let arguments = [("VersionVector", CimValue::String(received.0.clone()))];
        let output = self
            .on_folder(folder, "GetOutboundBacklogFileCount", &arguments)
            .await?;
        Ok(output.number("BacklogFileCount"))
    }

    /// The first files of [`Replication::backlog`], a hundred at most.
    pub async fn backlog_files(
        &mut self,
        folder: &ReplicatedFolder,
        received: &VersionVector,
    ) -> Result<Vec<BacklogFile>, C::Error> {
        let arguments = [("VersionVector", CimValue::String(received.0.clone()))];
        let output = self
            .on_folder(folder, "GetOutboundBacklogFileIdRecords", &arguments)
            .await?;
        let read = |row: &Row| BacklogFile {
            name: row.text("FileName").to_owned(),
            path: row.text("FullPathName").to_owned(),
            updated: row.date("UpdateTime"),
            row: row.clone(),
        };
        Ok(output.objects("BacklogIdRecords").iter().map(read).collect())
    }

    /// Lets the service read its configuration in the directory now: from the domain controller of that DNS name, or any.
    pub async fn read_configuration(&mut self, controller: Option<&str>) -> Result<(), C::Error> {
        const METHOD: &str = "PollDsNow";
        let controller = CimValue::String(controller.unwrap_or_default().to_owned());
        let output = self
            .client
            .call("DfsrConfig", METHOD, &[("DcDnsName", controller)])
            .await?;
        Ok(output.check(METHOD)?)
    }

    /// Replicates by a connection whatever its schedule, for `minutes`, a week at most.
    pub async fn replicate_now(&mut self, connection: &ReplicationConnection, minutes: u32) -> Result<(), C::Error> {
        self.force(connection, 2, minutes).await
    }

    /// Stops the replication by a connection for `minutes`, a week at most. Then its schedule counts again.
    pub async fn pause(&mut self, connection: &ReplicationConnection, minutes: u32) -> Result<(), C::Error> {
        self.force(connection, 3, minutes).await
    }

    /// Ends what [`Replication::replicate_now`] and [`Replication::pause`] did: the schedule counts.
    pub async fn follow_schedule(&mut self, connection: &ReplicationConnection) -> Result<(), C::Error> {
        self.force(connection, 1, 0).await
    }

    /// Lets the service clean up the folder of the files that lost a conflict and of those deleted: **they are lost**.
    pub async fn delete_conflict_files(&mut self, folder: &ReplicatedFolder) -> Result<(), C::Error> {
        self.on_folder(folder, "CleanupConflictDirectory", &[]).await?;
        Ok(())
    }

    async fn force(&mut self, connection: &ReplicationConnection, mode: u32, minutes: u32) -> Result<(), C::Error> {
        const METHOD: &str = "ForceReplication";
        /// All of it, as in a schedule.
        const FULL_BANDWIDTH: u32 = 15;
        let Some(path) = &connection.path else {
            return crate::access::fail(crate::access::protocol("the service does not know the connection"));
        };
        let arguments = [
            ("Mode", CimValue::Uint32(mode)),
            ("DurationInMin", CimValue::Uint32(minutes)),
            ("Bandwidth", CimValue::Uint32(FULL_BANDWIDTH)),
        ];
        let output = self.client.call(path, METHOD, &arguments).await?;
        Ok(output.check(METHOD)?)
    }

    async fn on_folder(
        &mut self,
        folder: &ReplicatedFolder,
        method: &str,
        arguments: &[(&str, CimValue)],
    ) -> Result<Row, C::Error> {
        let Some(path) = &folder.path else {
            return crate::access::fail(crate::access::protocol("the service does not know the folder"));
        };
        let output = self.client.call(path, method, arguments).await?;
        output.check(method)?;
        Ok(output)
    }
}

/// The object of `states` with the same `key` as `row`.
fn same<'a>(states: &'a [Row], row: &Row, key: &str) -> Option<&'a Row> {
    states
        .iter()
        .find(|state| state.text(key).eq_ignore_ascii_case(row.text(key)))
}
