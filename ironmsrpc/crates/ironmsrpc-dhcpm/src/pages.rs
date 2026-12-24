//! Enumerations, one page at a time.

use std::collections::HashSet;

use ironmsrpc_tokio::{Error, Result, Transport, check_entries};

use crate::client::DhcpClient;
use crate::message::Enumeration;
use crate::structures::error;

/// The pages of an enumeration. Each [`next`](Self::next) is one call.
///
/// The enumeration is at its end when the server says so, or when a page that is not followed by more has no elements,
/// says that nothing is left or has no handle to go on from: the methods differ in this. A server that wants to go on
/// from where it already was gives an [`Error::Protocol`], not an endless loop.
pub struct Pages<'a, T: Transport, M: Enumeration, I> {
    client: &'a DhcpClient<T>,
    request: M,
    convert: Box<dyn Fn(M::Elements) -> Result<Vec<I>> + Send + Sync + 'a>,
    seen: HashSet<M::Handle>,
    count: usize,
    is_done: bool,
}

impl<T: Transport, M: Enumeration, I> std::fmt::Debug for Pages<'_, T, M, I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pages")
            .field("method", &M::NAME)
            .field("count", &self.count)
            .field("is_done", &self.is_done)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Transport, M: Enumeration, I> Pages<'a, T, M, I> {
    pub(crate) fn new(
        client: &'a DhcpClient<T>,
        request: M,
        convert: impl Fn(M::Elements) -> Result<Vec<I>> + Send + Sync + 'a,
    ) -> Self {
        Self {
            client,
            request,
            convert: Box::new(convert),
            seen: HashSet::from([M::Handle::default()]),
            count: 0,
            is_done: false,
        }
    }

    /// The next elements, or `None` at the end. After an error there are none either.
    pub async fn next(&mut self) -> Result<Option<Vec<I>>> {
        if self.is_done {
            return Ok(None);
        }
        // For every way out but the last one.
        self.is_done = true;
        let page = self.client.send(&self.request).await?;
        let has_more = match page.status {
            error::NO_MORE_ITEMS => return Ok(None),
            error::MORE_DATA => true,
            error::SUCCESS => false,
            status => {
                return Err(Error::Status {
                    operation: M::NAME,
                    status,
                });
            }
        };
        let elements = (self.convert)(page.elements)?;
        self.count += elements.len();
        check_entries(M::NAME, self.count)?;

        let is_end = elements.is_empty() || page.total == 0 || page.resume_handle == M::Handle::default();
        if !has_more && is_end {
            return Ok((!elements.is_empty()).then_some(elements));
        }
        if elements.is_empty() || !self.seen.insert(page.resume_handle.clone()) {
            return Err(Error::Protocol(format!("{} does not advance", M::NAME)));
        }
        self.request.set_resume_handle(page.resume_handle);
        self.is_done = false;
        Ok(Some(elements))
    }

    /// All the elements that are left, at most [`MAX_ENTRIES`](ironmsrpc_tokio::MAX_ENTRIES).
    pub async fn collect(mut self) -> Result<Vec<I>> {
        let mut all = Vec::new();
        while let Some(page) = self.next().await? {
            all.extend(page);
        }
        Ok(all)
    }
}
