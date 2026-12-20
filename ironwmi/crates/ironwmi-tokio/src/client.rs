//! A WMI client over DCOM.

use ironmsrpc_tokio::connector::Credentials;
use ironmsrpc_tokio::dcom::{ComObject, DcomClient, orpc_this};
use ironwmi_connector::{Login, Page, Query, QueryEnumeration};
use ironwmi_pdu::{CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN};
use ironwmi_wmio::{EncodingUnit, InstanceType};

use crate::error::Result;

/// A connection to one WMI namespace of a server: the `IWbemServices` object of a login.
#[derive(Debug)]
pub struct WmiClient {
    dcom: DcomClient,
    services: ComObject,
    namespace: String,
}

impl WmiClient {
    /// Connects to `namespace` (such as `root\cimv2`) of `host` as `credentials`, at `PKT_PRIVACY`.
    pub async fn connect(host: &str, credentials: Credentials, namespace: &str) -> Result<Self> {
        Self::connect_with(DcomClient::new(host, credentials), Login::new(namespace)).await
    }

    /// Logs in with `login` through `dcom`: activates `WbemLevel1Login`, calls `NTLMLogin`, and releases the
    /// login object.
    pub async fn connect_with(dcom: DcomClient, login: Login) -> Result<Self> {
        let level1 = dcom.activate(CLSID_WBEM_LEVEL1_LOGIN, IID_IWBEM_LEVEL1_LOGIN).await?;
        let result = async {
            let response = level1.call(Login::OPNUM, &login.request(&orpc_this())?).await?;
            let objref = Login::response(&response)?;
            Ok::<_, crate::Error>(level1.unmarshal(&objref).await?)
        }
        .await;
        if let Err(error) = level1.release().await {
            tracing::debug!(%error, "releasing IWbemLevel1Login");
        }
        Ok(Self {
            dcom,
            services: result?,
            namespace: login.namespace,
        })
    }

    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    pub fn dcom(&self) -> &DcomClient {
        &self.dcom
    }

    /// Starts a WQL query; read the results with [`QueryResults::next_page`].
    pub async fn exec_query(&self, query: &Query, batch_size: u32) -> Result<QueryResults> {
        let response = self.services.call(Query::OPNUM, &query.request(&orpc_this())?).await?;
        let objref = Query::response(&response)?;
        let enumerator = self.services.unmarshal(&objref).await?;
        Ok(QueryResults {
            enumerator: Some(enumerator),
            paging: QueryEnumeration::new(batch_size),
        })
    }

    /// Runs a WQL query and returns all its objects.
    pub async fn query(&self, wql: &str) -> Result<Vec<EncodingUnit>> {
        let mut results = self.exec_query(&Query::new(wql), 64).await?;
        let mut objects = Vec::new();
        while let Some(page) = results.next_page().await? {
            objects.extend(page.objects);
        }
        Ok(objects)
    }

    /// Runs a WQL query and returns its instances.
    pub async fn query_instances(&self, wql: &str) -> Result<Vec<InstanceType>> {
        let objects = self.query(wql).await?;
        Ok(objects
            .into_iter()
            .filter_map(|unit| match unit.object.encoding {
                ironwmi_wmio::Encoding::Instance(instance) => Some(instance),
                ironwmi_wmio::Encoding::Class(_) => None,
            })
            .collect())
    }

    /// Releases `IWbemServices`.
    pub async fn close(self) -> Result<()> {
        Ok(self.services.release().await?)
    }
}

/// The results of a query: an `IEnumWbemClassObject`, released once the last page is read.
#[derive(Debug)]
pub struct QueryResults {
    enumerator: Option<ComObject>,
    paging: QueryEnumeration,
}

impl QueryResults {
    /// The next page of objects; `None` after the last one.
    pub async fn next_page(&mut self) -> Result<Option<Page>> {
        let Some(enumerator) = &self.enumerator else {
            return Ok(None);
        };
        let Some(request) = self.paging.request(&orpc_this())? else {
            return Ok(None);
        };
        let result = async {
            let response = enumerator.call(QueryEnumeration::OPNUM, &request).await?;
            Ok::<_, crate::Error>(self.paging.response(&response)?)
        }
        .await;
        if result.is_err() || self.paging.is_done() {
            self.close().await?;
        }
        result.map(Some)
    }

    /// Releases the enumerator before the end of the results.
    pub async fn close(&mut self) -> Result<()> {
        if let Some(enumerator) = self.enumerator.take() {
            enumerator.release().await?;
        }
        Ok(())
    }
}
