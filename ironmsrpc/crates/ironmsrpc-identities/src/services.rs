use ironmsrpc_ndr::ContextHandle;
use ironmsrpc_scmr::{
    ScmClient, ServiceConfig, ServiceConfigChange, ServicePassword, access, service_state, service_type,
};
use ironmsrpc_tokio::{Result, Transport};

use crate::source::changed_meanwhile;
use crate::{Account, Identities, Identity, IdentitySource, SourceFuture};

const KIND: &str = "service";

/// The services of a machine. Their passwords need a connection as [`ScmClient::change_config`] does.
#[derive(Debug)]
pub struct ServiceSource<T: Transport> {
    client: ScmClient<T>,
}

/// Whether a service that runs as `account` has a password: not the accounts of the system, those of services, and the
/// managed service accounts, whose names end with `$`.
fn has_password(account: &str) -> bool {
    let account = account.to_lowercase();
    let is_system = matches!(account.as_str(), "localsystem" | r".\localsystem")
        || [r"nt authority\", r"nt service\"]
            .iter()
            .any(|start| account.starts_with(start));
    !is_system && !account.is_empty() && !account.ends_with('$')
}

impl<T: Transport> ServiceSource<T> {
    pub fn new(client: ScmClient<T>) -> Self {
        Self { client }
    }

    pub fn client(&self) -> &ScmClient<T> {
        &self.client
    }

    async fn config(&self, manager: &ContextHandle, name: &str) -> Result<ServiceConfig> {
        let service = self
            .client
            .open_service(manager, name, access::SERVICE_QUERY_CONFIG)
            .await?;
        let config = self.client.query_config(&service).await;
        let closed = self.client.close(&service).await;
        let config = config?;
        closed.and(Ok(config))
    }

    async fn list(&self, manager: &ContextHandle) -> Result<Identities> {
        let mut found = Identities::default();
        let services = self
            .client
            .enum_services(manager, service_type::WIN32, service_state::ALL)
            .await?;
        for service in services {
            let config = self.config(manager, &service.service_name).await;
            if let Some(config) = found.tolerate(KIND, &service.service_name, config)? {
                found.identities.push(Identity {
                    kind: KIND.to_owned(),
                    has_password: has_password(&config.service_start_name),
                    place: service.service_name,
                    display_name: service.display_name,
                    account: config.service_start_name,
                });
            }
        }
        Ok(found)
    }

    async fn change(&self, manager: &ContextHandle, identity: &Identity, password: &str) -> Result<()> {
        let rights = access::SERVICE_QUERY_CONFIG | access::SERVICE_CHANGE_CONFIG;
        let service = self.client.open_service(manager, &identity.place, rights).await?;
        let result = async {
            let config = self.client.query_config(&service).await?;
            if !config.service_start_name.eq_ignore_ascii_case(&identity.account) {
                return Err(changed_meanwhile());
            }
            let change = ServiceConfigChange {
                service_start_name: Some(&config.service_start_name),
                password: Some(ServicePassword(password)),
                ..ServiceConfigChange::default()
            };
            self.client.change_config(&service, &change).await
        };
        let result = result.await;
        let _closed = self.client.close(&service).await;
        result
    }
}

impl<T: Transport> IdentitySource for ServiceSource<T> {
    fn kind(&self) -> &str {
        KIND
    }

    fn identities(&self) -> SourceFuture<'_, Identities> {
        Box::pin(async {
            let rights = access::SC_MANAGER_CONNECT | access::SC_MANAGER_ENUMERATE_SERVICE;
            let manager = self.client.open_sc_manager(rights).await?;
            let found = self.list(&manager).await;
            let _closed = self.client.close(&manager).await;
            found
        })
    }

    /// The service control manager does not check the password: a wrong one fails the next start of the service.
    fn set_password<'a>(
        &'a self,
        identity: &'a Identity,
        _account: &'a Account,
        password: &'a str,
    ) -> SourceFuture<'a, ()> {
        Box::pin(async {
            let manager = self.client.open_sc_manager(access::SC_MANAGER_CONNECT).await?;
            let result = self.change(&manager, identity, password).await;
            let _closed = self.client.close(&manager).await;
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_with_a_password() {
        for account in [
            r"EXAMPLE\backup",
            r".\backup",
            r".\LocalSystemBackup",
            "backup@example.com",
        ] {
            assert!(has_password(account), "{account}");
        }
        for account in [
            "",
            "LocalSystem",
            r".\localsystem",
            r"NT AUTHORITY\LocalService",
            r"NT Service\Backup",
            r"EXAMPLE\managed$",
        ] {
            assert!(!has_password(account), "{account}");
        }
    }
}
