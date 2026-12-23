//! The calls on an `ironmsrpc-tokio` connection.

use std::net::IpAddr;

use ironmsrpc_core::EncodeResult;
use ironmsrpc_ndr::NdrSyntax;
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport};

use crate::message::{
    ComplexOperationRequest, DataResponse, EnumRecordsRequest, EnumRecordsResponse, OPNUM_COMPLEX_OPERATION2,
    OPNUM_ENUM_RECORDS2, OPNUM_OPERATION2, OPNUM_QUERY2, OPNUM_UPDATE_RECORD2, OperationRequest, QueryRequest,
    RequestHeader, StatusResponse, UpdateRecordRequest, operation,
};
use crate::records::DnsRecord;
use crate::structures::{
    DNSSERVER, DnsData, NameAndParam, ServerInfo, TrustAnchor, TrustPoint, Zone, ZoneFilter, ZoneInfo, error,
};
use crate::text::DnsText;
use crate::walk::{RecordPages, RecordQuery, ZoneNode};
use crate::zone::NewZone;

/// A DNS server management client on a connection bound to [`DNSSERVER`].
///
/// A call that the server refuses gives an [`Error::Status`] with one of the codes of [`error`].
#[derive(Debug)]
pub struct DnsClient<T: Transport> {
    rpc: RpcClient<T>,
    server_name: Option<String>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

fn unexpected(operation: &str, data: &DnsData) -> Error {
    Error::Protocol(format!("{operation} returned data of type {}", data.type_id()))
}

fn missing(operation: &str) -> Error {
    Error::Protocol(format!("{operation} returned nothing"))
}

/// The entries of a list, whose pointers a server has no reason to leave null.
fn entries<E>(operation: &str, entries: Vec<Option<E>>) -> Result<Vec<E>> {
    entries
        .into_iter()
        .map(|entry| entry.ok_or_else(|| missing(operation)))
        .collect()
}

/// `@` for the root of a zone, which has no name of its own.
fn node_name(node: DnsText) -> DnsText {
    if node.is_empty() { DnsText::from("@") } else { node }
}

impl<T: Transport> DnsClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc, server_name: None }
    }

    /// Names the server in the calls. It ignores the name.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = Some(name.into());
        self
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    fn header(&self, zone: Option<DnsText>) -> RequestHeader {
        RequestHeader::new(self.server_name.as_deref(), zone)
    }

    async fn call(
        &self,
        opnum: u16,
        request: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&DNSSERVER)?.syntax;
        let stub = request(syntax)?;
        Ok((syntax, self.rpc.call(&DNSSERVER, opnum, None, &stub).await?))
    }

    /// `R_DnssrvOperation2`: an operation (see [`operation`]) on a zone, or on the server without one.
    pub async fn operation(&self, zone: Option<DnsText>, operation: &'static str, data: DnsData) -> Result<()> {
        let request = OperationRequest {
            header: self.header(zone),
            context: 0,
            operation: Some(operation.into()),
            data,
        };
        let (syntax, stub) = self.call(OPNUM_OPERATION2, |s| request.encode(s)).await?;
        check(operation, StatusResponse::decode(syntax, &stub)?.status)
    }

    /// `R_DnssrvQuery2`: a property of a zone, or of the server without one.
    pub async fn query(&self, zone: Option<DnsText>, property: &str) -> Result<DnsData> {
        let request = QueryRequest {
            header: self.header(zone),
            operation: Some(property.into()),
        };
        let (syntax, stub) = self.call(OPNUM_QUERY2, |s| request.encode(s)).await?;
        let response = DataResponse::decode(syntax, &stub)?;
        check("R_DnssrvQuery2", response.status)?;
        Ok(response.data)
    }

    /// `R_DnssrvComplexOperation2`.
    pub async fn complex_operation(
        &self,
        zone: Option<DnsText>,
        operation: &'static str,
        data: DnsData,
    ) -> Result<DnsData> {
        let request = ComplexOperationRequest {
            header: self.header(zone),
            operation: Some(operation.into()),
            data,
        };
        let (syntax, stub) = self.call(OPNUM_COMPLEX_OPERATION2, |s| request.encode(s)).await?;
        let response = DataResponse::decode(syntax, &stub)?;
        check(operation, response.status)?;
        Ok(response.data)
    }

    /// `R_DnssrvEnumRecords2`: one page. The status is [`error::MORE_DATA`] when more follow, from the last child of
    /// this page as `start_child`. [`record_pages`](Self::record_pages) does the paging.
    pub async fn enum_records(
        &self,
        zone: &DnsText,
        node: &DnsText,
        start_child: Option<&DnsText>,
        record_type: u16,
        select: u32,
    ) -> Result<EnumRecordsResponse> {
        let request = EnumRecordsRequest {
            header: self.header(Some(zone.clone())),
            node: Some(node_name(node.clone())),
            start_child: start_child.cloned(),
            record_type,
            select,
            filter_start: None,
            filter_stop: None,
        };
        let (syntax, stub) = self.call(OPNUM_ENUM_RECORDS2, |s| request.encode(s)).await?;
        let response = EnumRecordsResponse::decode(syntax, &stub)?;
        if response.status != error::MORE_DATA {
            check("R_DnssrvEnumRecords2", response.status)?;
        }
        Ok(response)
    }

    async fn update(
        &self,
        zone: impl Into<DnsText>,
        node: impl Into<DnsText>,
        add: Option<&DnsRecord>,
        delete: Option<&DnsRecord>,
    ) -> Result<()> {
        let request = UpdateRecordRequest {
            header: self.header(Some(zone.into())),
            node: node_name(node.into()),
            add: add.cloned(),
            delete: delete.cloned(),
        };
        let (syntax, stub) = self.call(OPNUM_UPDATE_RECORD2, |s| request.encode(s)).await?;
        check("R_DnssrvUpdateRecord2", StatusResponse::decode(syntax, &stub)?.status)
    }

    /// The settings of the server.
    pub async fn server_info(&self) -> Result<ServerInfo> {
        match self.query(None, operation::SERVER_INFO).await? {
            DnsData::ServerInfo(Some(info)) => Ok(*info),
            DnsData::ServerInfo(None) => Err(missing(operation::SERVER_INFO)),
            data => Err(unexpected(operation::SERVER_INFO, &data)),
        }
    }

    /// The settings and the state of a zone.
    pub async fn zone_info(&self, zone: impl Into<DnsText>) -> Result<ZoneInfo> {
        match self.query(Some(zone.into()), operation::ZONE_INFO).await? {
            DnsData::ZoneInfo(Some(info)) => Ok(*info),
            DnsData::ZoneInfo(None) => Err(missing(operation::ZONE_INFO)),
            data => Err(unexpected(operation::ZONE_INFO, &data)),
        }
    }

    /// A property that is a number, of a zone or of the server.
    pub async fn query_dword(&self, zone: Option<DnsText>, property: &str) -> Result<u32> {
        match self.query(zone, property).await? {
            DnsData::Dword(value) => Ok(value),
            data => Err(unexpected(property, &data)),
        }
    }

    /// A property that is a string, of a zone or of the server. `None` when it is not set.
    pub async fn query_text(&self, zone: Option<DnsText>, property: &str) -> Result<Option<DnsText>> {
        match self.query(zone, property).await? {
            DnsData::Text(value) => Ok(value),
            DnsData::WideText(value) => Ok(value.map(|value| DnsText::from(value.0))),
            DnsData::Null(_) => Ok(None),
            data => Err(unexpected(property, &data)),
        }
    }

    /// A property that is a list of addresses, of a zone or of the server.
    pub async fn query_addresses(&self, zone: Option<DnsText>, property: &str) -> Result<Vec<IpAddr>> {
        match self.query(zone, property).await? {
            DnsData::Addresses(array) => Ok(array.map(|array| array.addresses()).unwrap_or_default()),
            DnsData::Ip4Array(array) => Ok(array.map(|array| array.addresses()).unwrap_or_default()),
            DnsData::Null(_) => Ok(Vec::new()),
            data => Err(unexpected(property, &data)),
        }
    }

    /// `EnumZones2`: the zones that match a filter, such as `ZoneFilter::new(zone_filter::CONFIGURED)`.
    pub async fn list_zones(&self, filter: ZoneFilter) -> Result<Vec<Zone>> {
        const NAME: &str = operation::ENUM_ZONES2;
        match self
            .complex_operation(None, NAME, DnsData::ZoneFilter(Some(filter)))
            .await?
        {
            DnsData::ZoneList(Some(list)) => entries(NAME, list.zones),
            DnsData::ZoneList(None) => Err(missing(NAME)),
            data => Err(unexpected(NAME, &data)),
        }
    }

    /// `EnumerateTrustPoints`: every trust point, or the one of `name` and its children.
    pub async fn trust_points(&self, name: Option<DnsText>) -> Result<Vec<TrustPoint>> {
        const NAME: &str = operation::ENUMERATE_TRUST_POINTS;
        match self.complex_operation(None, NAME, DnsData::Text(name)).await? {
            DnsData::TrustPoints(Some(list)) => entries(NAME, list.trust_points),
            DnsData::TrustPoints(None) => Err(missing(NAME)),
            data => Err(unexpected(NAME, &data)),
        }
    }

    /// `EnumerateTrustAnchors`: the keys and digests of the trust point of that name.
    pub async fn trust_anchors(&self, name: impl Into<DnsText>) -> Result<Vec<TrustAnchor>> {
        const NAME: &str = operation::ENUMERATE_TRUST_ANCHORS;
        match self
            .complex_operation(None, NAME, DnsData::Text(Some(name.into())))
            .await?
        {
            DnsData::TrustAnchors(Some(list)) => entries(NAME, list.trust_anchors),
            DnsData::TrustAnchors(None) => Err(missing(NAME)),
            data => Err(unexpected(NAME, &data)),
        }
    }

    /// The nodes and records of a zone, page by page as the server sends them: a zone may be too large to hold.
    pub fn record_pages(&self, zone: impl Into<DnsText>, query: RecordQuery) -> RecordPages<'_, T> {
        RecordPages::new(self, zone.into(), query)
    }

    /// The pages of [`record_pages`](Self::record_pages) together.
    pub async fn records(&self, zone: impl Into<DnsText>, query: RecordQuery) -> Result<Vec<ZoneNode>> {
        let mut pages = self.record_pages(zone, query);
        let mut nodes = Vec::new();
        while let Some(page) = pages.next().await? {
            nodes.extend(page);
        }
        Ok(nodes)
    }

    /// Adds a record to a node, which is made when there is none. A CNAME record takes the place of the one there.
    pub async fn add_record(
        &self,
        zone: impl Into<DnsText>,
        node: impl Into<DnsText>,
        record: &DnsRecord,
    ) -> Result<()> {
        self.update(zone, node, Some(record), None).await
    }

    /// Deletes a record, as it was read. Windows also reports success when there is no such record.
    pub async fn delete_record(
        &self,
        zone: impl Into<DnsText>,
        node: impl Into<DnsText>,
        record: &DnsRecord,
    ) -> Result<()> {
        self.update(zone, node, None, Some(record)).await
    }

    /// Puts `new` in the place of `old`, as it was read, in one call.
    pub async fn replace_record(
        &self,
        zone: impl Into<DnsText>,
        node: impl Into<DnsText>,
        old: &DnsRecord,
        new: &DnsRecord,
    ) -> Result<()> {
        self.update(zone, node, Some(new), Some(old)).await
    }

    /// `DeleteRecordSet`: the records of a type at a node, or all with [`ALL`](crate::record_type::ALL). It succeeds
    /// when there is none.
    pub async fn delete_record_set(
        &self,
        zone: impl Into<DnsText>,
        node: impl Into<DnsText>,
        record_type: u16,
    ) -> Result<()> {
        self.node_operation(
            zone.into(),
            &node.into(),
            operation::DELETE_RECORD_SET,
            record_type.into(),
        )
        .await
    }

    /// `DeleteNode`: a node, and all below it with `subtree`. Without it, the server leaves a node that has children
    /// and still reports success. It also does when there is no such node.
    pub async fn delete_node(&self, zone: impl Into<DnsText>, node: impl Into<DnsText>, subtree: bool) -> Result<()> {
        self.node_operation(zone.into(), &node.into(), operation::DELETE_NODE, subtree.into())
            .await
    }

    async fn node_operation(&self, zone: DnsText, node: &DnsText, operation: &'static str, param: u32) -> Result<()> {
        let data = DnsData::NameAndParam(Some(NameAndParam {
            param,
            name: Some(node.absolute(&zone)),
        }));
        self.operation(Some(zone), operation, data).await
    }

    /// `ZoneCreate`.
    pub async fn create_zone(&self, zone: &NewZone) -> Result<()> {
        let data = DnsData::ZoneCreate(Some(Box::new(zone.to_create_info())));
        self.operation(None, operation::ZONE_CREATE, data).await
    }

    /// Deletes a zone: with `DeleteZoneFromDs` when it is in the directory, for all its servers, or else with
    /// `DeleteZone`, which would leave the copy in the directory.
    pub async fn delete_zone(&self, zone: impl Into<DnsText>) -> Result<()> {
        let zone = zone.into();
        let operation = if self.query_dword(Some(zone.clone()), operation::DS_INTEGRATED).await? != 0 {
            operation::DELETE_ZONE_FROM_DS
        } else {
            operation::DELETE_ZONE
        };
        self.operation(Some(zone), operation, DnsData::default()).await
    }

    /// `PauseZone`: the server stops answering for the zone.
    pub async fn pause_zone(&self, zone: impl Into<DnsText>) -> Result<()> {
        self.operation(Some(zone.into()), operation::PAUSE_ZONE, DnsData::default())
            .await
    }

    pub async fn resume_zone(&self, zone: impl Into<DnsText>) -> Result<()> {
        self.operation(Some(zone.into()), operation::RESUME_ZONE, DnsData::default())
            .await
    }

    /// `ReloadZone`: reads the zone again from its file or the directory.
    pub async fn reload_zone(&self, zone: impl Into<DnsText>) -> Result<()> {
        self.operation(Some(zone.into()), operation::RELOAD_ZONE, DnsData::default())
            .await
    }
}
