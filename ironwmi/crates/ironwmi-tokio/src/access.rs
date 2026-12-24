//! A client of any transport, as jobs and Hyper-V use it.

use std::future::Future;

use ironwmi_wmio::CimValue;

use crate::client::WmiClient;
use crate::error::Result;
use crate::row::Row;

/// The objects of a namespace over DCOM or WinRM: what [`crate::Jobs`] and [`crate::HyperV`] work with. The clients are
/// one.
pub trait RowClient: private::Sealed + Send {
    #[doc(hidden)]
    fn rows(&mut self, wql: &str) -> impl Future<Output = Result<Vec<Row>>> + Send;
    #[doc(hidden)]
    fn row(&mut self, path: &str) -> impl Future<Output = Result<Row>> + Send;
    #[doc(hidden)]
    fn call(
        &mut self,
        path: &str,
        method: &str,
        arguments: &[(&str, CimValue)],
    ) -> impl Future<Output = Result<Row>> + Send;
    #[doc(hidden)]
    fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> impl Future<Output = Result<String>> + Send;
}

mod private {
    pub trait Sealed {}
    impl Sealed for &crate::WmiClient {}
    #[cfg(feature = "winrm")]
    impl Sealed for &mut crate::WinRmClient {}
    #[cfg(feature = "winrm")]
    impl Sealed for super::InNamespace<'_> {}
}

impl RowClient for &WmiClient {
    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        self.query_rows(wql).await
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        self.get_row(path).await
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        self.invoke_row(path, method, arguments).await
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.row_cim_xml(row, changes).await
    }
}

#[cfg(feature = "winrm")]
impl RowClient for &mut crate::WinRmClient {
    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        self.query_rows(wql).await
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        self.get_row(path).await
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        self.invoke_row(path, method, arguments).await
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.row_cim_xml(row, changes).await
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
    async fn rows(&mut self, wql: &str) -> Result<Vec<Row>> {
        self.client.query_in(&self.namespace, wql).await
    }

    async fn row(&mut self, path: &str) -> Result<Row> {
        self.client.get(path).await
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row> {
        self.client.invoke(path, method, arguments).await
    }

    async fn text_of(&mut self, row: &Row, changes: &[(&str, CimValue)]) -> Result<String> {
        self.client.row_cim_xml(row, changes).await
    }
}
