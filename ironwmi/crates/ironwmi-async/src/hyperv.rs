//! Jobs, the virtual machines of Hyper-V, and the shares of a server, over DCOM.

use core::future::Future;
use core::marker::PhantomData;
use core::time::Duration;

use ironmsrpc_async::dcom::Connect;
use ironwmi_connector::arguments::{changed, cim_xml, set_all, within};
use ironwmi_connector::row::{Home, object_path};
use ironwmi_connector::{
    DfsNamespaces, Features, FileResources, HyperV, Jobs, NotificationQuery, Poll, PutInstance, Query, Replication,
    Row, RowClient, RowError, ServerOverview, Shares, Storage,
};
use ironwmi_pdu::flags;
use ironwmi_wmio::{CimValue, InstanceType, ObjectBlock, path_class};

use crate::client::{EventSubscription, WmiClient};
use crate::error::{Error, Result};

/// The time, which this crate does not have: a browser and each runtime have their own.
pub trait Clock {
    /// The time since some moment, always the same.
    fn now() -> Duration;

    fn sleep(time: Duration) -> impl Future<Output = ()>;
}

/// A client with a clock, as [`Jobs`] and [`HyperV`] use it. The keys of its paths are no references. [`Row::server_name`] is
/// empty.
#[derive(Debug)]
pub struct WithClock<'a, C: Connect, T> {
    client: &'a WmiClient<C>,
    clock: PhantomData<T>,
}

impl<C: Connect> WmiClient<C> {
    fn with_clock<T: Clock>(&self) -> WithClock<'_, C, T> {
        WithClock {
            client: self,
            clock: PhantomData,
        }
    }

    /// Methods that may give a job, and their jobs.
    pub fn jobs<T: Clock>(&self) -> Jobs<WithClock<'_, C, T>> {
        Jobs::new(self.with_clock())
    }

    /// The virtual machines of the server. The client is on the namespace `root\virtualization\v2`.
    pub fn hyperv<T: Clock>(&self) -> HyperV<WithClock<'_, C, T>> {
        HyperV::new(self.with_clock())
    }

    /// What to know first about the server. The client is on the namespace `root\cimv2`.
    pub async fn overview<T: Clock>(&self) -> Result<ServerOverview> {
        ServerOverview::read(self.with_clock::<T>()).await
    }

    /// The roles and features of the server. The client is on the namespace `root\Microsoft\Windows\ServerManager`.
    pub fn features<T: Clock>(&self) -> Features<WithClock<'_, C, T>> {
        Features::new(self.with_clock())
    }

    /// The SMB shares of the server. The client is on the namespace `root\Microsoft\Windows\SMB`.
    pub fn shares<T: Clock>(&self) -> Shares<WithClock<'_, C, T>> {
        Shares::new(self.with_clock())
    }

    /// The disks of the server, their partitions and volumes. The client is on the namespace `root\Microsoft\Windows\Storage`.
    pub fn storage<T: Clock>(&self) -> Storage<WithClock<'_, C, T>> {
        Storage::new(self.with_clock())
    }

    /// The namespaces of DFS. The client is on the namespace `root\Microsoft\Windows\DFSN`, of a server with the role or its
    /// management tools.
    pub fn dfs_namespaces<T: Clock>(&self) -> DfsNamespaces<WithClock<'_, C, T>> {
        DfsNamespaces::new(self.with_clock())
    }

    /// The replication of DFS on the server. The client is on the namespace `root\MicrosoftDFS`.
    pub fn replication<T: Clock>(&self) -> Replication<WithClock<'_, C, T>> {
        Replication::new(self.with_clock())
    }

    /// The quotas, file screens and storage reports of a file server. The client is on the namespace
    /// `root\Microsoft\Windows\FSRM`.
    pub fn file_resources<T: Clock>(&self) -> FileResources<WithClock<'_, C, T>> {
        FileResources::new(self.with_clock())
    }

    fn home(&self) -> Home<'_> {
        Home {
            server_name: "",
            namespace: self.namespace(),
        }
    }

    async fn input(&self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Option<InstanceType>> {
        let protocol = |message| Error::Wmi(ironwmi_connector::Error::Protocol(message));
        let name = path_class(path).ok_or_else(|| protocol(format!("{path} names no class")))?;
        let class = self.cached_class(name).await?;
        let signature = class.method(method);
        let signature = signature.ok_or_else(|| protocol(format!("{name}{NO_METHOD}{method}")))?;
        match signature.input_parameters() {
            Some(mut input) => {
                set_all(&mut input, arguments, self.namespace())?;
                Ok(Some(input))
            }
            None if arguments.is_empty() => Ok(None),
            None => Err(protocol(format!("{name}.{method} takes no input parameters"))),
        }
    }
}

pub(crate) const NO_METHOD: &str = " has no method ";

/// The events of a page at most.
const MAX_EVENTS: u32 = 100;

impl<C: Connect, T: Clock> RowClient for WithClock<'_, C, T> {
    type Error = Error;
    type Events = EventSubscription<C>;

    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        let mut query = Query::new(wql);
        query.flags |= flags::ENSURE_LOCATABLE;
        let mut results = self.client.exec_query(&query, 64).await?;
        let mut rows = Vec::new();
        while let Some(page) = results.next_page().await? {
            let instances = page.objects.into_iter().filter_map(|unit| unit.object.into_instance());
            rows.extend(instances.map(|instance| Row::located(&instance, self.client.home(), None)));
        }
        Ok(rows)
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        let path = within(path, self.client.namespace())?;
        let instance = self.client.get_instance(path).await?;
        Ok(Row::located(&instance, self.client.home(), Some(path)))
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        let path = within(path, self.client.namespace())?;
        let input = self.client.input(path, method, arguments).await?;
        let output = self.client.exec_method(path, method, input).await?;
        Ok(output.map_or_else(
            || Row::new(self.client.home(), String::new(), Vec::new()),
            |output| Row::from_dcom(&output, self.client.home()),
        ))
    }

    async fn new_object(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<CimValue> {
        let class = within(class, self.client.namespace())?;
        let mut instance = self.client.cached_class(class).await?.spawn_instance();
        set_all(&mut instance, properties, self.client.namespace())?;
        Ok(CimValue::Object(Box::new(ObjectBlock::instance(instance))))
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        let class = self.client.cached_class(row.class_name()).await?.current.class;
        let type_of = |name: &str| class.property(name).map(|p| p.cim_type);
        let properties = changed(row, changes)?;
        Ok(cim_xml(
            row.class_name(),
            type_of,
            &properties,
            self.client.namespace(),
        )?)
    }

    async fn create(&mut self, class: &str, properties: &[(&str, CimValue)]) -> Result<String> {
        let namespace = self.client.namespace();
        let class = within(class, namespace)?;
        let mut instance = self.client.cached_class(class).await?.spawn_instance();
        set_all(&mut instance, properties, namespace)?;
        let types = instance.class.clone();
        let mut request = PutInstance::new(instance);
        request.flags = flags::CREATE_ONLY;
        // The provider may make the keys itself: only the end of the call has the path.
        let call = self.client.put_instance_semisync(&request).await?;
        let path = loop {
            match call.string(ironwmi_pdu::WBEM_INFINITE).await {
                Ok(Poll::Ready(path)) => break Ok(path),
                Ok(Poll::Pending) => {}
                Err(e) => break Err(e),
            }
        };
        // The object is there: that its call cannot be released changes nothing.
        let _ = call.release().await;
        let path = path?;
        let type_of = |key: &str| types.property(key).map(|p| p.cim_type);
        Ok(object_path(&path, namespace, type_of).unwrap_or(path))
    }

    async fn update(&mut self, path: &str, properties: &[(&str, CimValue)]) -> Result<()> {
        let path = within(path, self.client.namespace())?;
        let mut instance = self.client.get_instance(path).await?;
        set_all(&mut instance, properties, self.client.namespace())?;
        let mut request = PutInstance::new(instance);
        request.flags = flags::UPDATE_ONLY;
        self.client.put_instance(&request).await
    }

    async fn delete(&mut self, path: &str) -> Result<()> {
        let path = within(path, self.client.namespace())?;
        self.client.delete_instance(path).await
    }

    async fn subscribe_rows(&mut self, wql: &str) -> Result<EventSubscription<C>> {
        self.client.exec_notification_query(&NotificationQuery::new(wql)).await
    }

    async fn next_rows(&mut self, events: &mut EventSubscription<C>, wait: Duration) -> Result<Vec<Row>> {
        // The server answers once it has as many events as asked for: one, then the others without waiting.
        let wait = wait.as_millis().try_into().unwrap_or(i32::MAX);
        let mut units = events.next_events(1, wait).await?;
        if !units.is_empty() {
            units.extend(events.next_events(MAX_EVENTS - 1, 0).await.unwrap_or_default());
        }
        let instances = units.into_iter().filter_map(|unit| unit.object.into_instance());
        Ok(instances
            .map(|event| Row::from_dcom(&event, self.client.home()))
            .collect())
    }

    async fn unsubscribe_rows(&mut self, mut events: EventSubscription<C>) -> Result<()> {
        events.close().await
    }

    fn now() -> Duration {
        T::now()
    }

    fn sleep(time: Duration) -> impl Future<Output = ()> {
        T::sleep(time)
    }

    fn is_no_method(error: &Error) -> bool {
        matches!(error, Error::Wmi(ironwmi_connector::Error::Protocol(message)) if message.contains(NO_METHOD))
    }

    /// DCOM has no limit.
    fn is_too_large(_: &Error) -> bool {
        false
    }
}

impl From<RowError> for Error {
    fn from(e: RowError) -> Self {
        match e {
            RowError::Wmi(e) => Self::Wmi(e),
            RowError::Property(e) => Self::Property(e),
            e => Self::Row(e),
        }
    }
}
