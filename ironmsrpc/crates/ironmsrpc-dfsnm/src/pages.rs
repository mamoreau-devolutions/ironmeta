//! Enumerations, one page at a time.

use std::collections::HashSet;

use ironmsrpc_tokio::{Error, Result, Transport, check_entries};

use crate::client::{DfsClient, OTHER_LEVEL, unusable};
use crate::entry::Checked;
use crate::message::{EnumEx, Method as _, Reply as _};
use crate::structures::{Container, error};

/// The pages of an enumeration. Each [`next`](Self::next) is one call.
///
/// The enumeration is at its end when the server says that there are no more items. A server that wants to go on from
/// where it already was gives an [`Error::Protocol`], not an endless loop.
pub struct Pages<'a, T: Transport, I> {
    client: &'a DfsClient<T>,
    request: EnumEx,
    convert: fn(Container) -> Checked<Vec<I>>,
    seen: HashSet<u32>,
    count: usize,
    is_done: bool,
}

impl<T: Transport, I> std::fmt::Debug for Pages<'_, T, I> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pages")
            .field("level", &self.request.level)
            .field("count", &self.count)
            .field("is_done", &self.is_done)
            .finish_non_exhaustive()
    }
}

impl<'a, T: Transport, I> Pages<'a, T, I> {
    pub(crate) fn new(client: &'a DfsClient<T>, request: EnumEx, convert: fn(Container) -> Checked<Vec<I>>) -> Self {
        Self {
            client,
            request,
            convert,
            seen: HashSet::new(),
            count: 0,
            is_done: false,
        }
    }

    /// The next entries, or `None` at the end. After an error there are none either.
    pub async fn next(&mut self) -> Result<Option<Vec<I>>> {
        if self.is_done {
            return Ok(None);
        }
        // For every way out but the last one.
        self.is_done = true;
        let page = self.client.send(&self.request).await?;
        match page.status() {
            error::SUCCESS => {}
            error::NO_MORE_ITEMS => return Ok(None),
            status => {
                return Err(Error::Status {
                    operation: EnumEx::NAME,
                    status,
                });
            }
        }
        let info = page.info.ok_or_else(|| unusable(EnumEx::NAME, "no entries"))?;
        // An entry of a lower level would look like one without targets.
        if info.level != self.request.level || info.container.discriminant() != u64::from(self.request.level) {
            return Err(unusable(EnumEx::NAME, OTHER_LEVEL));
        }
        let entries = (self.convert)(info.container).map_err(|what| unusable(EnumEx::NAME, what))?;
        self.count += entries.len();
        check_entries(EnumEx::NAME, self.count)?;
        // A server without a handle gave all that it has.
        let handle = page.resume_handle.unwrap_or_default();
        if handle != 0 {
            if entries.is_empty() || !self.seen.insert(handle) {
                return Err(unusable(EnumEx::NAME, "a page that does not advance"));
            }
            self.request.resume_handle = Some(handle);
            self.is_done = false;
        }
        Ok(Some(entries))
    }

    /// All the entries that are left, at most [`MAX_ENTRIES`](ironmsrpc_tokio::MAX_ENTRIES).
    pub async fn collect(mut self) -> Result<Vec<I>> {
        let mut all = Vec::new();
        while let Some(page) = self.next().await? {
            all.extend(page);
        }
        Ok(all)
    }
}
