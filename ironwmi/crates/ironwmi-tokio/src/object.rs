//! The objects of the server, whose calls have a time limit.

use std::io;
use std::time::Duration;

use ironmsrpc_tokio::dcom::ComObject;
use ironmsrpc_tokio::dcom_pdu::ObjRef;
use ironwmi_pdu::Uuid;

use crate::error::{Error, Result};

/// How long releasing an object may take: nobody waits for its result.
const RELEASE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a client waits for the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timeouts {
    /// To connect, authenticate and log in; 30 s by default. Beyond, the error is that of a server that cannot be reached:
    /// [`Error::Io`] with [`io::ErrorKind::TimedOut`].
    pub connect: Option<Duration>,
    /// For the answer of each call, such as a page of results; 60 s by default. A slow query or method needs more. A call that
    /// has the server wait gets that time too. Beyond, the error is [`Error::Timeout`]; the connection still works.
    pub request: Option<Duration>,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Some(Duration::from_secs(30)),
            request: Some(Duration::from_secs(60)),
        }
    }
}

impl Timeouts {
    /// `None` for no limit.
    pub fn new(connect: Option<Duration>, request: Option<Duration>) -> Self {
        Self { connect, request }
    }

    pub(crate) async fn connecting<T>(self, connect: impl Future<Output = Result<T>>) -> Result<T> {
        limited(self.connect, connect).await.unwrap_or_else(|| {
            Err(Error::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                "the connection timed out",
            )))
        })
    }
}

/// `None` when `action` takes more than `limit`.
async fn limited<T>(limit: Option<Duration>, action: impl Future<Output = T>) -> Option<T> {
    match limit {
        Some(limit) => tokio::time::timeout(limit, action).await.ok(),
        None => Some(action.await),
    }
}

/// An object of the server. Its calls, and those of the objects that they return, have a time limit.
#[derive(Debug)]
pub(crate) struct Object {
    inner: ComObject,
    limit: Option<Duration>,
}

impl Object {
    pub(crate) fn new(inner: ComObject, limit: Option<Duration>) -> Self {
        Self { inner, limit }
    }

    pub(crate) fn set_limit(&mut self, limit: Option<Duration>) {
        self.limit = limit;
    }

    /// The time that a call may take.
    pub(crate) fn limit(&self) -> Option<Duration> {
        self.limit
    }

    async fn within<T>(
        &self,
        wait: Option<Duration>,
        call: impl Future<Output = ironmsrpc_tokio::Result<T>>,
    ) -> Result<T> {
        // Without a limit when the server may wait for ever.
        let limit = self.limit.zip(wait).and_then(|(limit, wait)| limit.checked_add(wait));
        limited(limit, call)
            .await
            .ok_or_else(|| Error::Timeout("no response in time".to_owned()))?
            .map_err(Error::Rpc)
    }

    pub(crate) async fn call(&self, opnum: u16, stub: &[u8]) -> Result<Vec<u8>> {
        self.within(Some(Duration::ZERO), self.inner.call(opnum, stub)).await
    }

    /// A call that has the server wait up to `wait` milliseconds; for ever when negative.
    pub(crate) async fn call_waiting(&self, opnum: u16, stub: &[u8], wait: i32) -> Result<Vec<u8>> {
        let wait = u64::try_from(wait).ok().map(Duration::from_millis);
        self.within(wait, self.inner.call(opnum, stub)).await
    }

    pub(crate) async fn query_interface(&self, iid: Uuid) -> Result<Self> {
        let object = self
            .within(Some(Duration::ZERO), self.inner.query_interface(iid))
            .await?;
        Ok(Self::new(object, self.limit))
    }

    pub(crate) async fn unmarshal(&self, objref: &ObjRef) -> Result<Self> {
        let object = self.within(Some(Duration::ZERO), self.inner.unmarshal(objref)).await?;
        Ok(Self::new(object, self.limit))
    }

    pub(crate) async fn release(self) -> Result<()> {
        limited(Some(RELEASE_TIMEOUT), self.inner.release())
            .await
            .ok_or_else(|| Error::Timeout("no response in time to the release of an object".to_owned()))?
            .map_err(Error::Rpc)
    }
}
