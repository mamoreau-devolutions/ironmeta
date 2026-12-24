use std::fmt;

use irongpo_core::{AttributeChange, Plan, Step, SysvolItem, is_same_security, sysvol_descriptor};
use ironldap_tokio::pdu::ad::LDAP_SERVER_TREE_DELETE_OID;
use ironldap_tokio::pdu::{AddRequest, Change, Control, ModifyOperation, ModifyRequest, PartialAttribute, ResultCode};

use crate::{Client, Error, Result, directory, sysvol};

/// A plan that stopped before its end.
///
/// What is left to do can go on with [`Client::resume`], also later and from another connection. Without the plan,
/// [`Client::problems`] finds what an interruption left.
#[derive(Debug)]
pub struct Interrupted {
    /// How many steps are done. The next one may be done too, when the connection was lost.
    pub done: usize,
    pub error: Box<Error>,
}

impl fmt::Display for Interrupted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "stopped after {} steps: {}", self.done, self.error)
    }
}

impl std::error::Error for Interrupted {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&*self.error)
    }
}

impl Client {
    /// Does what a plan says. When somebody else changed the policy since the plan was made, the first step is refused with
    /// [`Error::Changed`], and nothing has happened.
    pub async fn apply(&self, plan: &Plan) -> std::result::Result<(), Interrupted> {
        self.run(plan, 0, false).await
    }

    /// Goes on with a plan that was interrupted after `done` steps. The step that may have been done is looked at first. Use the
    /// same domain controller. When somebody else changed the settings of the policy since then, this is refused with
    /// [`Error::Changed`]: the rest of the plan would put older files over theirs.
    pub async fn resume(&self, plan: &Plan, done: usize) -> std::result::Result<(), Interrupted> {
        self.check_version(plan, done).await.map_err(|error| Interrupted {
            done,
            error: Box::new(error),
        })?;
        self.run(plan, done, true).await
    }

    /// Whether the policy still has the version that the first steps of a plan gave it.
    async fn check_version(&self, plan: &Plan, done: usize) -> Result<()> {
        const VERSION: &str = "versionNumber";

        let given = plan.steps.iter().take(done).rev().find_map(|step| match step {
            Step::AddObject { dn, attributes } => {
                let version = attributes.iter().find(|(name, _)| name == VERSION);
                version.map(|(_, value)| (dn, value))
            }
            Step::ModifyObject { dn, changes } => {
                let version = changes.iter().find(|change| change.name == VERSION);
                version.and_then(|change| Some((dn, change.to.as_ref()?)))
            }
            _ => None,
        });
        let Some((dn, version)) = given else {
            return Ok(());
        };
        let entry = self.attributes(dn).await?.unwrap_or_default();
        let is_same = |(name, value): &(String, Vec<u8>)| name.eq_ignore_ascii_case(VERSION) && value == version;
        if entry.iter().any(is_same) {
            Ok(())
        } else {
            Err(Error::Changed(dn.clone()))
        }
    }

    async fn run(&self, plan: &Plan, from: usize, mut may_be_done: bool) -> std::result::Result<(), Interrupted> {
        for (done, step) in plan.steps.iter().enumerate().skip(from) {
            let result = match may_be_done {
                true => self.step_unless_done(step).await,
                false => self.step(step).await,
            };
            may_be_done = false;
            result.map_err(|error| Interrupted {
                done,
                error: Box::new(error),
            })?;
        }
        Ok(())
    }

    async fn step_unless_done(&self, step: &Step) -> Result<()> {
        if self.is_done(step).await? {
            return Ok(());
        }
        self.step(step).await
    }

    /// Whether a step in the directory is done. The others can be done twice.
    async fn is_done(&self, step: &Step) -> Result<bool> {
        match step {
            Step::AddObject { dn, attributes } => {
                let has = |entry: &[(String, Vec<u8>)]| {
                    // The directory adds an owner and what comes from above to the permissions.
                    let mut wanted = attributes.iter().filter(|(name, _)| name != "nTSecurityDescriptor");
                    wanted.all(|(name, value)| {
                        entry
                            .iter()
                            .any(|(other, found)| other.eq_ignore_ascii_case(name) && found == value)
                    })
                };
                Ok(self.attributes(dn).await?.is_some_and(|entry| has(&entry)))
            }
            Step::ModifyObject { dn, changes } => {
                let entry = self.attributes(dn).await?.unwrap_or_default();
                Ok(changes.iter().all(|change| {
                    let to = change.to.as_deref().map(String::from_utf8_lossy).unwrap_or_default();
                    AttributeChange::new(&entry, &change.name, &to).is_none()
                }))
            }
            Step::SetSecurity { dn, to, .. } => Ok(is_same_security(&self.directory.security(dn).await?, to)),
            _ => Ok(false),
        }
    }

    /// All attributes of an object, one item for each value.
    pub(crate) async fn attributes(&self, dn: &str) -> Result<Option<Vec<(String, Vec<u8>)>>> {
        let entry = self
            .directory
            .entry(dn, None, &["*", "nTSecurityDescriptor"], true)
            .await?;
        Ok(entry.map(|entry| {
            directory::values(&entry)
                .map(|(name, value)| (name.to_owned(), value.to_vec()))
                .collect()
        }))
    }

    async fn step(&self, step: &Step) -> Result<()> {
        let ldap = &self.directory.client;
        match step {
            Step::AddObject { dn, attributes } => {
                let attributes = attributes
                    .iter()
                    .map(|(name, value)| PartialAttribute::new(name.as_str(), [value.clone()]))
                    .collect();
                let entry = dn.clone();
                ldap.add(AddRequest { entry, attributes }, Vec::new())
                    .await
                    .map(drop)
                    .map_err(|error| changed(error, dn))
            }
            Step::ModifyObject { dn, changes } => {
                let changes = changes.iter().flat_map(|change| {
                    let with = |operation, value: &Option<Vec<u8>>| {
                        let value = value.clone()?;
                        Some(Change::new(
                            operation,
                            PartialAttribute::new(change.name.as_str(), [value]),
                        ))
                    };
                    let old = with(ModifyOperation::Delete, &change.from);
                    old.into_iter().chain(with(ModifyOperation::Add, &change.to))
                });
                let request = ModifyRequest {
                    object: dn.clone(),
                    changes: changes.collect(),
                };
                let result = ldap.modify(request, Vec::new()).await;
                result.map(drop).map_err(|error| changed(error, dn))
            }
            Step::SetSecurity { dn, from, to, .. } => {
                if !is_same_security(&self.directory.security(dn).await?, from) {
                    return Err(Error::Changed(dn.clone()));
                }
                let request = ModifyRequest {
                    object: dn.clone(),
                    changes: vec![Change::new(
                        ModifyOperation::Replace,
                        PartialAttribute::new("nTSecurityDescriptor", [to.clone()]),
                    )],
                };
                Ok(ldap.modify(request, directory::access_list_flag()?).await.map(drop)?)
            }
            Step::DeleteObject { dn } => {
                let tree = Control::new(LDAP_SERVER_TREE_DELETE_OID, true, None);
                match ldap.delete(dn.as_str(), vec![tree]).await {
                    Err(error) if error.result_code() == Some(ResultCode::NO_SUCH_OBJECT) => Ok(()),
                    result => Ok(result.map(drop)?),
                }
            }
            Step::CreateFolder { path } => Ok(self.tree.create_directory_all(path).await?),
            Step::SecureFolder { path, dn } => {
                let policy = self.directory.security(dn).await?;
                let of = |item| sysvol_descriptor(&policy, item);
                let (root, folder, file) = (of(SysvolItem::Root)?, of(SysvolItem::Folder)?, of(SysvolItem::File)?);
                // The server does not pass the list on to what is there already. The folder itself is last: an interruption shows
                // in it.
                for item in sysvol::list(&self.tree, path).await? {
                    let descriptor = if item.is_folder { &folder } else { &file };
                    sysvol::set_security(&self.tree, &item.path, item.is_folder, descriptor.clone()).await?;
                }
                sysvol::set_security(&self.tree, path, true, root).await
            }
            Step::WriteFile { path, data } => sysvol::write_file(&self.tree, path, data).await,
            Step::DeleteFile { path } => sysvol::unless_missing(self.tree.remove_file(path).await),
            Step::DeleteFolder { path } => {
                // What is below a folder comes after it.
                for item in sysvol::list(&self.tree, path).await?.iter().rev() {
                    let done = if item.is_folder {
                        self.tree.remove_directory(&item.path).await
                    } else {
                        self.tree.remove_file(&item.path).await
                    };
                    sysvol::unless_missing(done)?;
                }
                sysvol::unless_missing(self.tree.remove_directory(path).await)
            }
        }
    }
}

/// What the directory answers when an attribute is not what it was.
fn changed(error: ironldap_tokio::Error, dn: &str) -> Error {
    match error.result_code() {
        Some(
            ResultCode::NO_SUCH_ATTRIBUTE
            | ResultCode::ATTRIBUTE_OR_VALUE_EXISTS
            | ResultCode::NO_SUCH_OBJECT
            | ResultCode::ENTRY_ALREADY_EXISTS,
        ) => Error::Changed(dn.to_owned()),
        _ => error.into(),
    }
}
