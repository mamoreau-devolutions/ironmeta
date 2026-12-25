//! A client of any transport, as jobs and Hyper-V use it.

use std::future::Future;
use std::sync::LazyLock;
use std::time::Duration;

use ironwmi_connector::{NotificationQuery, RowClient};
use ironwmi_wmio::CimValue;
use tokio::time::Instant;

use crate::admin::is_no_method;
use crate::client::{EventSubscription, WmiClient};
use crate::error::{Error, Result};
#[cfg(feature = "winrm")]
use crate::query::Client;
use crate::row::Row;

/// What the clients of every transport have alike.
macro_rules! common {
    () => {
        type Error = Error;
        type Events = RowEvents;

        fn now() -> Duration {
            static START: LazyLock<Instant> = LazyLock::new(Instant::now);
            START.elapsed()
        }

        fn sleep(time: Duration) -> impl Future<Output = ()> {
            tokio::time::sleep(time)
        }

        fn is_no_method(error: &Error) -> bool {
            is_no_method(error)
        }

        fn is_too_large(error: &Error) -> bool {
            is_too_large(error)
        }
    };
}

#[cfg(feature = "winrm")]
fn is_too_large(error: &Error) -> bool {
    let Error::WsMan(ironwmi_wsman::Error::Fault(fault)) = error else {
        return false;
    };
    let subcode = fault.subcode.as_deref().and_then(|code| code.rsplit(':').next());
    subcode == Some("EncodingLimit")
}

/// DCOM has no limit.
#[cfg(not(feature = "winrm"))]
const fn is_too_large(_: &Error) -> bool {
    false
}

/// A subscription to events, whatever the transport.
#[doc(hidden)]
#[derive(Debug)]
pub enum RowEvents {
    Dcom(EventSubscription),
    #[cfg(feature = "winrm")]
    WinRm(WinRmEvents),
}

impl RowEvents {
    fn over_dcom(&mut self) -> Result<&mut EventSubscription> {
        match self {
            Self::Dcom(events) => Ok(events),
            #[cfg(feature = "winrm")]
            Self::WinRm(_) => Err(other_transport()),
        }
    }
}

/// One of WinRM, whose server ends it after a time and does not renew it: another one takes its place at half of it.
#[cfg(feature = "winrm")]
#[doc(hidden)]
#[derive(Debug)]
pub struct WinRmEvents {
    wql: String,
    lifetime_ms: Option<u32>,
    subscription: crate::WinRmSubscription,
    since: Instant,
}

/// The events of a page at most.
const MAX_EVENTS: u32 = 100;

impl RowClient for &WmiClient {
    common!();

    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        self.query_rows(wql).await
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        self.get_row(path).await
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        self.invoke_row(path, method, arguments).await
    }

    async fn new_object(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<CimValue> {
        WmiClient::new_object(self, class, properties).await
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.row_cim_xml(row, changes).await
    }

    async fn create(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        self.create_row(class, properties).await
    }

    async fn update(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        self.update_row(path, properties).await
    }

    async fn delete(&mut self, path: &str) -> Result<()> {
        self.delete_row(path).await
    }

    async fn subscribe_rows(&mut self, wql: &str) -> Result<RowEvents> {
        let query = NotificationQuery::new(wql);
        Ok(RowEvents::Dcom(self.exec_notification_query(&query).await?))
    }

    async fn next_rows(&mut self, events: &mut RowEvents, wait: Duration) -> Result<Vec<Row>> {
        let events = events.over_dcom()?;
        // The server answers once it has as many events as asked for: one, then the others without waiting.
        let wait = wait.as_millis().try_into().unwrap_or(i32::MAX);
        let mut units = events.next_events(1, wait).await?;
        if !units.is_empty() {
            units.extend(events.next_events(MAX_EVENTS - 1, 0).await.unwrap_or_default());
        }
        let instances = units.into_iter().filter_map(|unit| unit.object.into_instance());
        Ok(instances.map(|event| Row::from_dcom(&event, self.home())).collect())
    }

    async fn unsubscribe_rows(&mut self, events: RowEvents) -> Result<()> {
        match events {
            RowEvents::Dcom(mut events) => events.close().await,
            #[cfg(feature = "winrm")]
            RowEvents::WinRm(_) => Err(other_transport()),
        }
    }
}

#[cfg(feature = "winrm")]
fn other_transport() -> Error {
    crate::admin::protocol("a subscription of another client")
}

#[cfg(feature = "winrm")]
impl WinRmEvents {
    async fn start(client: &mut crate::WinRmClient, wql: String, lifetime_ms: Option<u32>) -> Result<Self> {
        Ok(Self {
            subscription: client.subscribe_expiring(&wql, lifetime_ms).await?,
            since: Instant::now(),
            wql,
            lifetime_ms,
        })
    }

    async fn next(&mut self, client: &mut crate::WinRmClient, wait: Duration) -> Result<Vec<Row>> {
        let mut instances = Vec::new();
        let lifetime = self.subscription.expires_ms().map(Duration::from_millis);
        if lifetime.is_some_and(|lifetime| self.since.elapsed() >= lifetime / 2) {
            let next = Self::start(client, self.wql.clone(), self.lifetime_ms).await?;
            let mut last = std::mem::replace(self, next).subscription;
            // All that came before the new one. If the old one has ended already, events are lost: that is an error.
            loop {
                let page = client.next_events(&mut last, MAX_EVENTS, 1).await?;
                if page.is_empty() {
                    break;
                }
                instances.extend(page);
            }
            if let Err(error) = client.unsubscribe(last).await {
                tracing::debug!(%error, "the end of a subscription that another one follows");
            }
        }
        if instances.is_empty() {
            let wait = lifetime.map_or(wait, |lifetime| wait.min(lifetime / 4));
            let wait = wait.as_millis().try_into().unwrap_or(u32::MAX).max(1);
            instances = client.next_events(&mut self.subscription, MAX_EVENTS, wait).await?;
        }
        let mut rows = Vec::with_capacity(instances.len());
        for instance in &instances {
            rows.push(client.embedded_row(instance).await?);
        }
        Ok(rows)
    }
}

#[cfg(feature = "winrm")]
impl RowClient for &mut crate::WinRmClient {
    common!();

    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        self.query_rows(wql).await
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        self.get_row(path).await
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        self.invoke_row(path, method, arguments).await
    }

    async fn new_object(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<CimValue> {
        crate::WinRmClient::new_object(self, class, properties).await
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.row_cim_xml(row, changes).await
    }

    async fn create(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        self.create_row(class, properties).await
    }

    async fn update(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        self.update_row(path, properties).await
    }

    async fn delete(&mut self, path: &str) -> Result<()> {
        self.delete_row(path).await
    }

    async fn subscribe_rows(&mut self, wql: &str) -> Result<RowEvents> {
        WinRmEvents::start(self, wql.to_owned(), None)
            .await
            .map(RowEvents::WinRm)
    }

    async fn next_rows(&mut self, events: &mut RowEvents, wait: Duration) -> Result<Vec<Row>> {
        match events {
            RowEvents::WinRm(events) => events.next(self, wait).await,
            RowEvents::Dcom(_) => Err(other_transport()),
        }
    }

    async fn unsubscribe_rows(&mut self, events: RowEvents) -> Result<()> {
        match events {
            RowEvents::WinRm(events) => self.unsubscribe(events.subscription).await,
            RowEvents::Dcom(_) => Err(other_transport()),
        }
    }
}

/// A [`crate::WmiQueryClient`] in one of its namespaces.
#[cfg(feature = "winrm")]
#[derive(Debug)]
pub struct InNamespace<'a> {
    pub(crate) client: &'a mut crate::WmiQueryClient,
    pub(crate) namespace: String,
}

#[cfg(feature = "winrm")]
impl RowClient for InNamespace<'_> {
    common!();

    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        self.client.query_in(&self.namespace, wql).await
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        self.client.get(path).await
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        // A class by its name is one of this namespace.
        let path = if path.contains([':', '\\']) {
            path.to_owned()
        } else {
            format!("{}:{path}", self.namespace)
        };
        self.client.invoke(&path, method, arguments).await
    }

    async fn new_object(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<CimValue> {
        match self.client.client(Some(&self.namespace)).await? {
            Client::WinRm(mut client) => client.new_object(class, properties).await,
            Client::Dcom(client) => client.new_object(class, properties).await,
        }
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.client.row_cim_xml(row, changes).await
    }

    async fn create(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        let class = format!("{}:{class}", self.namespace);
        self.client.create(&class, properties).await
    }

    async fn update(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        self.client.update(path, properties).await
    }

    async fn delete(&mut self, path: &str) -> Result<()> {
        self.client.delete(path).await
    }

    async fn subscribe_rows(&mut self, wql: &str) -> Result<RowEvents> {
        match self.client.client(Some(&self.namespace)).await? {
            Client::WinRm(mut client) => (&mut *client).subscribe_rows(wql).await,
            Client::Dcom(client) => (&*client).subscribe_rows(wql).await,
        }
    }

    async fn next_rows(&mut self, events: &mut RowEvents, wait: Duration) -> Result<Vec<Row>> {
        match self.client.client(Some(&self.namespace)).await? {
            Client::WinRm(mut client) => (&mut *client).next_rows(events, wait).await,
            Client::Dcom(client) => (&*client).next_rows(events, wait).await,
        }
    }

    async fn unsubscribe_rows(&mut self, events: RowEvents) -> Result<()> {
        match self.client.client(Some(&self.namespace)).await? {
            Client::WinRm(mut client) => (&mut *client).unsubscribe_rows(events).await,
            Client::Dcom(client) => (&*client).unsubscribe_rows(events).await,
        }
    }
}

#[cfg(all(test, feature = "winrm"))]
mod tests {
    use ironwmi_server::{Repository, ServerConfig, WinRmServer};
    use ironwmi_wsman::{Instance, Value};

    use super::*;
    use crate::{AuthPackage, Credentials, WinRmConnector};

    /// A subscription whose server ends it after four seconds gives the events of six.
    #[tokio::test]
    async fn a_subscription_follows_another() {
        let mut repository = Repository::new();
        repository
            .add_class("root\\a", r#"<CLASS NAME="Other"></CLASS>"#)
            .expect("class");
        let config = ServerConfig::with_user("alice", "s3cret!");
        let server = WinRmServer::start(config, repository).await.expect("server");
        let credentials = Credentials::new("alice", "s3cret!").with_package(AuthPackage::Ntlm);
        let connector = WinRmConnector::http(&server.address().to_string(), credentials);
        let mut client = connector.connect("root\\a").await.expect("connect");

        let wql = "SELECT * FROM Changed".to_owned();
        let mut events = WinRmEvents::start(&mut client, wql, Some(4000))
            .await
            .expect("subscribe");
        let mut found = Vec::new();
        for number in 0..6 {
            let event = Instance::new("Changed", "").with("Number", Value::Text(number.to_string()));
            let repository = server.repository();
            repository.lock().expect("lock").raise_event("root\\a", event);
            let end = Instant::now() + Duration::from_secs(1);
            while let Some(wait) = end.checked_duration_since(Instant::now()) {
                for row in events.next(&mut client, wait).await.expect("events") {
                    found.push(row.text("Number").to_owned());
                }
            }
        }
        found.dedup();
        assert_eq!(found, ["0", "1", "2", "3", "4", "5"]);

        // More than one page of them, just before another one follows.
        let wait = Duration::from_millis(100);
        while events.since.elapsed() > wait * 2 {
            events.next(&mut client, wait).await.expect("events");
        }
        for number in 0..250 {
            let event = Instance::new("Changed", "").with("Number", Value::Text(number.to_string()));
            let repository = server.repository();
            repository.lock().expect("lock").raise_event("root\\a", event);
        }
        tokio::time::sleep(Duration::from_millis(2100)).await;
        found.clear();
        for _ in 0..3 {
            let rows = events.next(&mut client, wait).await.expect("events");
            found.extend(rows.iter().map(|row| row.text("Number").to_owned()));
        }
        let missing: Vec<_> = (0..250).filter(|n| !found.contains(&n.to_string())).collect();
        assert!(missing.is_empty(), "{missing:?}");

        // The server ended it while nobody read: what came since then is lost.
        tokio::time::sleep(Duration::from_millis(4500)).await;
        assert!(events.next(&mut client, wait).await.is_err());
        client.unsubscribe(events.subscription).await.expect("unsubscribe");
    }
}
