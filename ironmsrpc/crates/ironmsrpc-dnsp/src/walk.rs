//! [`RecordPages`]: the records below a node, page by page.

use std::collections::HashSet;

use ironmsrpc_tokio::{Error, Result, Transport};

use crate::client::DnsClient;
use crate::message::select;
use crate::records::{DnsRecord, record_type};
use crate::structures::error;
use crate::text::DnsText;

/// What a server can name: more than 255 bytes, since the text of a label may have escapes.
const MAX_NAME: usize = 1024;

/// How far an enumeration goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecordScope {
    /// The node alone.
    Node,
    /// The node and its children, as a console shows a folder. A child tells how many children it has.
    #[default]
    Children,
    /// The node and all below it.
    Subtree,
}

/// Which records to list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordQuery {
    /// Relative to the zone, or absolute with a dot at the end. Empty or `@` is the root of the zone.
    pub node: DnsText,
    pub scope: RecordScope,
    /// See [`record_type`].
    pub record_type: u16,
    /// The data to select, see [`select`]. The scope sets [`select::NO_CHILDREN`] and [`select::ONLY_CHILDREN`].
    pub select: u32,
}

impl RecordQuery {
    /// Every record of the zone and the glue of its delegations.
    ///
    /// The cache (`..Cache`) and the root hints (`..RootHints`) need [`select::CACHE_DATA`] and
    /// [`select::ROOT_HINT_DATA`] instead.
    pub fn new(node: impl Into<DnsText>, scope: RecordScope) -> Self {
        Self {
            node: node.into(),
            scope,
            record_type: record_type::ALL,
            select: select::AUTHORITY_DATA | select::GLUE_DATA,
        }
    }

    /// Only the records of a type. In a [`RecordScope::Subtree`] only the nodes that have one are listed.
    #[must_use]
    pub fn with_type(mut self, record_type: u16) -> Self {
        self.record_type = record_type;
        self
    }

    #[must_use]
    pub fn with_select(mut self, select: u32) -> Self {
        self.select = select;
        self
    }
}

/// A node of a zone with its records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneNode {
    /// The name for the calls that change records: relative to the zone, `@` for its root, or absolute when the query
    /// was.
    pub name: DnsText,
    /// See [`record_flags`](crate::record_flags).
    pub flags: u32,
    pub child_count: u32,
    pub records: Vec<DnsRecord>,
}

/// A node whose enumeration has begun.
#[derive(Debug)]
struct Current {
    node: DnsText,
    /// The last child of the page before.
    start: Option<DnsText>,
    /// The names of the children so far, in lower case: a server that comes back to them would never end.
    names: HashSet<Vec<u8>>,
    /// The node itself came with its parent.
    only_children: bool,
}

impl Current {
    fn new(node: DnsText, only_children: bool) -> Self {
        Self {
            node,
            start: None,
            names: HashSet::new(),
            only_children,
        }
    }
}

/// The pages of an enumeration, one call for each: see [`DnsClient::record_pages`].
///
/// A node comes before what is below it. What is below may come before the next page of the siblings of the node.
/// The names of the children of a node are kept until its last page: one that comes again is left out, and a page that
/// ends with one, while more should follow, is an error.
#[derive(Debug)]
pub struct RecordPages<'a, T: Transport> {
    client: &'a DnsClient<T>,
    zone: DnsText,
    query: RecordQuery,
    /// The nodes to visit, the next one last.
    pending: Vec<Current>,
}

impl<'a, T: Transport> RecordPages<'a, T> {
    pub(crate) fn new(client: &'a DnsClient<T>, zone: DnsText, query: RecordQuery) -> Self {
        let node = if query.node.is_zone_root() {
            DnsText::from("@")
        } else {
            query.node.clone()
        };
        Self {
            client,
            zone,
            query,
            pending: vec![Current::new(node, false)],
        }
    }

    fn is_subtree(&self) -> bool {
        self.query.scope == RecordScope::Subtree
    }

    fn select(&self, only_children: bool) -> u32 {
        let data = self.query.select & !(select::NO_CHILDREN | select::ONLY_CHILDREN);
        match self.query.scope {
            RecordScope::Node => data | select::NO_CHILDREN,
            _ if only_children => data | select::ONLY_CHILDREN,
            _ => data,
        }
    }

    /// The next nodes, or `None` after the last ones. A page always has a node.
    ///
    /// After an error the next call goes on with the next node: what was left of the one that failed is lost.
    pub async fn next(&mut self) -> Result<Option<Vec<ZoneNode>>> {
        while let Some(current) = self.pending.pop() {
            let nodes = self.page(current).await?;
            if !nodes.is_empty() {
                return Ok(Some(nodes));
            }
        }
        Ok(None)
    }

    async fn page(&mut self, mut current: Current) -> Result<Vec<ZoneNode>> {
        // A server may leave out the nodes without a record of the type, and with them what is below.
        let record_type = if self.is_subtree() {
            record_type::ALL
        } else {
            self.query.record_type
        };
        let response = self
            .client
            .enum_records(
                &self.zone,
                &current.node,
                current.start.as_ref(),
                record_type,
                self.select(current.only_children),
            )
            .await?;
        let mut nodes = response.nodes;
        let lower = |name: &DnsText| name.as_bytes().to_ascii_lowercase();
        let mut next = None;
        if response.status == error::MORE_DATA {
            let last = nodes.last().map(|node| node.name.clone()).unwrap_or_default();
            // From a name that came before, the same would come again.
            if last.is_zone_root() || current.names.contains(&lower(&last)) {
                return Err(Error::Protocol(format!(
                    "the enumeration of {} in {} does not advance",
                    current.node, self.zone
                )));
            }
            next = Some(last);
        }
        // The specification does not say whether a page starts with the child that it was asked to go on from.
        let is_first = current.start.is_none();
        nodes.retain(|node| {
            if node.name.is_zone_root() {
                is_first
            } else {
                current.names.insert(lower(&node.name))
            }
        });

        let mut below = Vec::new();
        let mut found = Vec::with_capacity(nodes.len());
        for node in nodes {
            let is_child = !node.name.is_zone_root();
            let name = if is_child {
                node.name.below(&current.node)
            } else {
                current.node.clone()
            };
            if self.is_subtree() && is_child && node.child_count > 0 {
                if name.len() > MAX_NAME {
                    return Err(Error::Protocol(format!("the name of a node has {} bytes", name.len())));
                }
                below.push(Current::new(name.clone(), true));
            }
            let mut records = node.records;
            if self.is_subtree() && self.query.record_type != record_type::ALL {
                records.retain(|record| record.record_type == self.query.record_type);
                if records.is_empty() {
                    continue;
                }
            }
            found.push(ZoneNode {
                name,
                flags: node.flags,
                child_count: node.child_count,
                records,
            });
        }
        if next.is_some() {
            current.start = next;
            self.pending.push(current);
        }
        self.pending.extend(below.into_iter().rev());
        Ok(found)
    }
}
