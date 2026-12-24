//! The SMB shares of a server, who may use them, and who does.

use ironwmi_wmio::CimValue;

use crate::access::{RowClient, RowError, fail, protocol};
use crate::row::Row;

const SHARE_CLASS: &str = "MSFT_SmbShare";

/// A share: `MSFT_SmbShare`.
#[derive(Debug, Clone, PartialEq)]
pub struct Share {
    pub name: String,
    /// The name of the server that has it: `*` for all its names, or one of a cluster.
    pub scope: String,
    /// The folder on the server, empty for what is no folder (`IPC$`).
    pub folder: String,
    pub description: String,
    /// 0 is a folder, 1 a printer, 3 `IPC$`.
    pub share_type: u32,
    /// Whether Windows made it, such as `C$`.
    pub is_special: bool,
    /// Whether it ends when the server restarts.
    pub is_temporary: bool,
    /// Whether clients have to encrypt.
    pub is_encrypted: bool,
    /// Whether users see only what they may read.
    pub hides_unreadable: bool,
    /// The most users at a time, 0 for no limit.
    pub user_limit: u32,
    pub current_users: u32,
    /// Who may use it, in SDDL. [`Shares::access`] gives it with names.
    pub security: String,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

impl Share {
    fn read(row: Row) -> Result<Self, RowError> {
        Ok(Self {
            name: row.text("Name").to_owned(),
            scope: row.text("ScopeName").to_owned(),
            folder: row.text("Path").to_owned(),
            description: row.text("Description").to_owned(),
            share_type: row.number("ShareType"),
            is_special: flag(&row, "Special"),
            is_temporary: flag(&row, "Temporary"),
            is_encrypted: flag(&row, "EncryptData"),
            hides_unreadable: matches!(row.get("FolderEnumerationMode"), Some(mode) if mode.as_u64() == Some(0)),
            user_limit: row.number("ConcurrentUserLimit"),
            current_users: row.number("CurrentUsers"),
            security: row.text("SecurityDescriptor").to_owned(),
            path: path(&row, "a share")?,
            row,
        })
    }
}

/// What an account may do with a share. The permissions of the files apply too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareRight {
    Full,
    Change,
    Read,
    /// Another set of rights, which only [`Share::security`] tells. It cannot be granted.
    Custom,
}

impl ShareRight {
    fn read(code: u32) -> Self {
        match code {
            0 => Self::Full,
            1 => Self::Change,
            2 => Self::Read,
            _ => Self::Custom,
        }
    }

    fn code(self) -> u32 {
        match self {
            Self::Full => 0,
            Self::Change => 1,
            Self::Read => 2,
            Self::Custom => 3,
        }
    }
}

/// An entry of the permissions of a share.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareAccess {
    /// `DOMAIN\name`, or a SID without a name.
    pub account: String,
    pub right: ShareRight,
    /// Whether the entry refuses the right instead of giving it.
    pub is_denied: bool,
}

impl ShareAccess {
    fn read_all(output: &Row) -> Vec<Self> {
        let entries = output.objects("Output").iter();
        entries
            .map(|entry| Self {
                account: entry.text("AccountName").to_owned(),
                right: match entry.get("AccessRight") {
                    None | Some(CimValue::Null) => ShareRight::Custom,
                    Some(_) => ShareRight::read(entry.number("AccessRight")),
                },
                is_denied: entry.number::<u32>("AccessControlType") == 1,
            })
            .collect()
    }
}

/// A share to create, of a folder that is there. Without any account, Windows lets everyone read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewShare {
    pub name: String,
    /// The folder on the server, such as `D:\Data`.
    pub folder: String,
    pub description: String,
    pub full_access: Vec<String>,
    pub change_access: Vec<String>,
    pub read_access: Vec<String>,
    pub no_access: Vec<String>,
    /// The most users at a time, 0 for no limit.
    pub user_limit: u32,
    pub is_encrypted: bool,
    pub hides_unreadable: bool,
    /// Whether it ends when the server restarts.
    pub is_temporary: bool,
}

/// What to change in a share; `None` leaves it as it is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShareChanges {
    pub description: Option<String>,
    pub user_limit: Option<u32>,
    pub is_encrypted: Option<bool>,
    pub hides_unreadable: Option<bool>,
}

/// A client that is connected: `MSFT_SmbSession`.
#[derive(Debug, Clone, PartialEq)]
pub struct ShareSession {
    pub id: u64,
    /// The address or the name of the client.
    pub computer: String,
    pub user: String,
    /// Such as `3.1.1`.
    pub dialect: String,
    pub open_files: u64,
    pub seconds_connected: u32,
    pub seconds_idle: u32,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

impl ShareSession {
    fn read(row: Row) -> Result<Self, RowError> {
        Ok(Self {
            id: row.number("SessionId"),
            computer: row.text("ClientComputerName").to_owned(),
            user: row.text("ClientUserName").to_owned(),
            dialect: row.text("Dialect").to_owned(),
            open_files: row.number("NumOpens"),
            seconds_connected: row.number("SecondsExists"),
            seconds_idle: row.number("SecondsIdle"),
            path: path(&row, "a session")?,
            row,
        })
    }
}

/// A file or a folder that a client has open: `MSFT_SmbOpenFile`.
#[derive(Debug, Clone, PartialEq)]
pub struct ShareOpenFile {
    pub id: u64,
    pub session_id: u64,
    /// On the server.
    pub file: String,
    pub computer: String,
    pub user: String,
    pub locks: u32,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

impl ShareOpenFile {
    fn read(row: Row) -> Result<Self, RowError> {
        Ok(Self {
            id: row.number("FileId"),
            session_id: row.number("SessionId"),
            file: row.text("Path").to_owned(),
            computer: row.text("ClientComputerName").to_owned(),
            user: row.text("ClientUserName").to_owned(),
            locks: row.number("Locks"),
            path: path(&row, "an open file")?,
            row,
        })
    }
}

/// The SMB shares of a server, over DCOM or WinRM: `client.shares()`.
#[derive(Debug, Clone, Copy)]
pub struct Shares<C> {
    client: C,
}

impl<C: RowClient> Shares<C> {
    /// Those of the server of `client`, which is on the namespace `root\Microsoft\Windows\SMB`.
    pub fn new(client: C) -> Self {
        Self { client }
    }

    pub async fn list(&mut self) -> Result<Vec<Share>, C::Error> {
        self.all("SELECT * FROM MSFT_SmbShare", Share::read).await
    }

    /// The shares named `name`, in any case: several when a cluster has it under several names.
    pub async fn named(&mut self, name: &str) -> Result<Vec<Share>, C::Error> {
        let name = name.replace('\\', r"\\").replace('\'', r"\'");
        self.all(&format!("SELECT * FROM MSFT_SmbShare WHERE Name='{name}'"), Share::read)
            .await
    }

    /// Who may use a share.
    pub async fn access(&mut self, share: &Share) -> Result<Vec<ShareAccess>, C::Error> {
        self.permissions(share, "GetAccessControlEntries", &[]).await
    }

    /// Shares a folder, which is there already.
    pub async fn create(&mut self, share: &NewShare) -> Result<Share, C::Error> {
        const METHOD: &str = "CreateShare";
        let mut arguments = vec![
            ("Name", CimValue::String(share.name.clone())),
            ("Path", CimValue::String(share.folder.clone())),
            ("Description", CimValue::String(share.description.clone())),
            ("ConcurrentUserLimit", CimValue::Uint32(share.user_limit)),
            ("EncryptData", CimValue::Boolean(share.is_encrypted)),
            ("FolderEnumerationMode", enumeration_mode(share.hides_unreadable)),
            ("Temporary", CimValue::Boolean(share.is_temporary)),
        ];
        for (name, accounts) in [
            ("FullAccess", &share.full_access),
            ("ChangeAccess", &share.change_access),
            ("ReadAccess", &share.read_access),
            ("NoAccess", &share.no_access),
        ] {
            if !accounts.is_empty() {
                arguments.push((name, strings(accounts)));
            }
        }
        // A cluster can have shares of the same name.
        let before = self.named(&share.name).await?;
        let output = self.client.call(SHARE_CLASS, METHOD, &arguments).await?;
        output.check(METHOD)?;
        let mut shares = self.named(&share.name).await?;
        let is_new = |share: &Share| before.iter().all(|other| other.path != share.path);
        if shares.len() > 1 {
            shares.retain(is_new);
        }
        match <[Share; 1]>::try_from(shares) {
            Ok([created]) => Ok(created),
            Err(_) => fail(protocol("the server does not tell which share it created")),
        }
    }

    /// Changes a share. [`Shares::grant`] and the others are for who may use it.
    pub async fn change(&mut self, share: &Share, changes: &ShareChanges) -> Result<(), C::Error> {
        let mut values = Vec::new();
        if let Some(description) = &changes.description {
            values.push(("Description", CimValue::String(description.clone())));
        }
        if let Some(limit) = changes.user_limit {
            values.push(("ConcurrentUserLimit", CimValue::Uint32(limit)));
        }
        if let Some(is_encrypted) = changes.is_encrypted {
            values.push(("EncryptData", CimValue::Boolean(is_encrypted)));
        }
        if let Some(hides) = changes.hides_unreadable {
            values.push(("FolderEnumerationMode", enumeration_mode(hides)));
        }
        if values.is_empty() {
            return Ok(());
        }
        self.client.update(&share.path, &values).await
    }

    /// Lets accounts (`DOMAIN\name`) use a share, and gives the permissions that it has then.
    pub async fn grant(
        &mut self,
        share: &Share,
        accounts: &[String],
        right: ShareRight,
    ) -> Result<Vec<ShareAccess>, C::Error> {
        if right == ShareRight::Custom {
            return fail(protocol("a custom right cannot be granted"));
        }
        let arguments = [
            ("AccountName", strings(accounts)),
            ("AccessRight", CimValue::Uint32(right.code())),
        ];
        self.permissions(share, "GrantAccess", &arguments).await
    }

    /// Takes away what [`Shares::grant`] gave.
    pub async fn revoke(&mut self, share: &Share, accounts: &[String]) -> Result<Vec<ShareAccess>, C::Error> {
        self.permissions(share, "RevokeAccess", &[("AccountName", strings(accounts))])
            .await
    }

    /// Refuses accounts, whatever else lets them in.
    pub async fn block(&mut self, share: &Share, accounts: &[String]) -> Result<Vec<ShareAccess>, C::Error> {
        self.permissions(share, "BlockAccess", &[("AccountName", strings(accounts))])
            .await
    }

    /// Takes back what [`Shares::block`] did.
    pub async fn unblock(&mut self, share: &Share, accounts: &[String]) -> Result<Vec<ShareAccess>, C::Error> {
        self.permissions(share, "UnblockAccess", &[("AccountName", strings(accounts))])
            .await
    }

    /// Ends a share, also for those who use it. The folder and its files stay.
    pub async fn remove(&mut self, share: &Share) -> Result<(), C::Error> {
        self.client.delete(&share.path).await
    }

    /// Who is connected.
    pub async fn sessions(&mut self) -> Result<Vec<ShareSession>, C::Error> {
        self.all("SELECT * FROM MSFT_SmbSession", ShareSession::read).await
    }

    /// Disconnects a client: it loses what it did not save. Most clients connect again by themselves.
    pub async fn close_session(&mut self, session: &ShareSession) -> Result<(), C::Error> {
        self.close(&session.path).await
    }

    pub async fn open_files(&mut self) -> Result<Vec<ShareOpenFile>, C::Error> {
        self.all("SELECT * FROM MSFT_SmbOpenFile", ShareOpenFile::read).await
    }

    /// Closes a file of a client, which loses what it did not save.
    pub async fn close_file(&mut self, file: &ShareOpenFile) -> Result<(), C::Error> {
        self.close(&file.path).await
    }

    async fn all<T>(&mut self, query: &str, read: fn(Row) -> Result<T, RowError>) -> Result<Vec<T>, C::Error> {
        let rows = self.client.rows(query).await?;
        Ok(rows.into_iter().map(read).collect::<Result<_, _>>()?)
    }

    async fn close(&mut self, path: &str) -> Result<(), C::Error> {
        const METHOD: &str = "ForceClose";
        Ok(self.client.call(path, METHOD, &[]).await?.check(METHOD)?)
    }

    async fn permissions(
        &mut self,
        share: &Share,
        method: &str,
        arguments: &[(&str, CimValue)],
    ) -> Result<Vec<ShareAccess>, C::Error> {
        let output = self.client.call(&share.path, method, arguments).await?;
        output.check(method)?;
        Ok(ShareAccess::read_all(&output))
    }
}

fn enumeration_mode(hides_unreadable: bool) -> CimValue {
    CimValue::Uint32(u32::from(!hides_unreadable))
}

fn strings(values: &[String]) -> CimValue {
    CimValue::Array(values.iter().cloned().map(CimValue::String).collect())
}

fn flag(row: &Row, name: &str) -> bool {
    matches!(row.get(name), Some(CimValue::Boolean(true)))
}

fn path(row: &Row, what: &str) -> Result<String, RowError> {
    let path = row.path().map(str::to_owned);
    path.ok_or_else(|| protocol(&format!("{what} without a path")))
}
