use ironmsrpc_tokio::{Result, Transport};
use ironmsrpc_tsch::{
    PrincipalLogonType, TASK_ENUM_HIDDEN, TaskCredentials, TaskDefinition, TaskPrincipal, TaskSchedulerClient,
    logon_type, register_flags,
};

use crate::source::changed_meanwhile;
use crate::{Account, Failure, Identities, Identity, IdentitySource, SourceFuture};

const KIND: &str = "task";

/// The scheduled tasks of a machine, hidden ones too. Their passwords need packet privacy.
#[derive(Debug)]
pub struct TaskSource<T: Transport> {
    client: TaskSchedulerClient<T>,
}

/// The account of a task, and how it logs on; `None` for a task of a group.
fn principal(xml: &str) -> Result<Option<(String, Option<PrincipalLogonType>)>> {
    let (definition, _) = TaskDefinition::parse_lenient(xml)?;
    let user = |principal: TaskPrincipal| Some((principal.user_id?, principal.logon_type));
    Ok(definition.principals.into_iter().find_map(user))
}

/// The logon type to register a task with, if the machine keeps its password.
fn stored(logon: Option<PrincipalLogonType>) -> Option<u32> {
    match logon? {
        PrincipalLogonType::Password => Some(logon_type::PASSWORD),
        PrincipalLogonType::InteractiveTokenOrPassword => Some(logon_type::INTERACTIVE_TOKEN_OR_PASSWORD),
        _ => None,
    }
}

impl<T: Transport> TaskSource<T> {
    pub fn new(client: TaskSchedulerClient<T>) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &TaskSchedulerClient<T> {
        &self.client
    }

    async fn list(&self) -> Result<Identities> {
        let mut found = Identities::default();
        let (paths, failures) = self.client.all_paths(r"\", TASK_ENUM_HIDDEN).await?;
        found.failures.extend(failures.into_iter().map(|failure| Failure {
            kind: KIND.to_owned(),
            place: failure.path,
            error: failure.error,
        }));
        for path in paths {
            let xml = self.client.task_xml(&path).await;
            let Some(xml) = found.tolerate(KIND, &path, xml)? else {
                continue;
            };
            match principal(&xml) {
                Ok(Some((account, logon))) => found.identities.push(Identity {
                    kind: KIND.to_owned(),
                    display_name: path.rsplit('\\').next().unwrap_or(&path).to_owned(),
                    place: path,
                    // The password of a managed service account is not the task's.
                    has_password: stored(logon).is_some() && !account.ends_with('$'),
                    account,
                }),
                Ok(None) => {}
                Err(error) => found.failures.push(Failure {
                    kind: KIND.to_owned(),
                    place: path,
                    error,
                }),
            }
        }
        Ok(found)
    }
}

impl<T: Transport> IdentitySource for TaskSource<T> {
    fn kind(&self) -> &str {
        KIND
    }

    fn identities(&self) -> SourceFuture<'_, Identities> {
        Box::pin(self.list())
    }

    /// Registers the task again with its own definition, which starts nothing. The task scheduler checks the password.
    fn set_password<'a>(
        &'a self,
        identity: &'a Identity,
        account: &'a Account,
        password: &'a str,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async {
            let xml = self.client.task_xml(&identity.place).await?;
            let (written, logon) = principal(&xml)?.ok_or_else(changed_meanwhile)?;
            let logon = stored(logon).ok_or_else(changed_meanwhile)?;
            if !written.eq_ignore_ascii_case(&identity.account) {
                return Err(changed_meanwhile());
            }
            let flags = register_flags::UPDATE
                | register_flags::DONT_ADD_PRINCIPAL_ACE
                | register_flags::IGNORE_REGISTRATION_TRIGGERS;
            // The definition may have a SID, which is no name to log on with.
            let user = account.logon_name();
            let credentials = TaskCredentials { user: &user, password };
            self.client
                .register_task_with_credentials(Some(&identity.place), &xml, flags, logon, credentials)
                .await?;
            Ok(())
        })
    }
}
