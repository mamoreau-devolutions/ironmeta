//! The `IEventService` calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::{EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_tokio::connector::Binder;
use ironmsrpc_tokio::{Error, Result, RpcClient, TcpTransport, Transport, epm};

use crate::event::{EventSystem, event_values};
use crate::stubs::{
    EVENT_SERVICE, EventRecord, MAX_MESSAGE, MAX_RECORDS, MessageRequest, MessageResponse, OPNUM_CANCEL,
    OPNUM_CLEAR_LOG, OPNUM_CLOSE, OPNUM_EXPORT_LOG, OPNUM_GET_CHANNEL_CONFIG, OPNUM_GET_CHANNEL_LIST,
    OPNUM_GET_CLASSIC_LOG_DISPLAY_NAME, OPNUM_GET_LOG_FILE_INFO, OPNUM_GET_PUBLISHER_LIST,
    OPNUM_GET_PUBLISHER_METADATA, OPNUM_GET_PUBLISHER_RESOURCE_METADATA, OPNUM_MESSAGE_RENDER,
    OPNUM_MESSAGE_RENDER_DEFAULT, OPNUM_OPEN_LOG_HANDLE, OPNUM_QUERY_NEXT, OPNUM_QUERY_SEEK,
    OPNUM_REGISTER_CONTROLLABLE_OPERATION, OPNUM_REGISTER_LOG_QUERY, OPNUM_REGISTER_REMOTE_SUBSCRIPTION,
    OPNUM_REMOTE_SUBSCRIPTION_NEXT, RegisterResponse, RpcInfo, channel_config_stub, clear_log_stub, close_response,
    control_response, display_name_response, display_name_stub, error, export_log_stub, handle_stub, info_response,
    list_response, list_stub, log_info_response, log_info_stub, log_property, message_flags, message_render_stub,
    next_response, next_stub, open_log_response, open_log_stub, properties_response, publisher_metadata_response,
    publisher_metadata_stub, publisher_property, publisher_resource_stub, query_seek_stub, register_log_query_stub,
    register_subscription_stub, status_response,
};
use crate::variant::Variant;
use crate::{XmlElement, query_flags};

/// The bytes that a message is first allowed.
const FIRST_MESSAGE: u32 = 8 * 1024;

/// An open query or subscription. Close it with [`EventServiceClient::close_query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogQuery {
    pub handle: ContextHandle,
    /// What [`EventServiceClient::cancel`] takes.
    pub control: ContextHandle,
    pub is_subscription: bool,
    /// The channels that it reads, and those it cannot.
    pub channels: Vec<ChannelInfo>,
}

/// A channel of a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelInfo {
    pub name: String,
    /// A Win32 error, 0 when the channel is read.
    pub status: u32,
}

/// What a log holds. The times are `FILETIME`s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogInformation {
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    pub file_size: u64,
    pub attributes: u32,
    pub record_count: u64,
    /// `None` for an empty log.
    pub oldest_record_number: Option<u64>,
    pub is_full: bool,
}

/// The configuration of a channel. What the server does not tell is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChannelConfig {
    pub enabled: Option<bool>,
    /// 0 for that of applications, 1 for that of the system, 2 for its own.
    pub isolation: Option<u32>,
    /// 0 administrative, 1 operational, 2 analytic, 3 debug.
    pub channel_type: Option<u32>,
    pub owning_publisher: Option<String>,
    pub classic: Option<bool>,
    /// An SDDL string.
    pub access: Option<String>,
    /// Whether a full log keeps its events.
    pub retention: Option<bool>,
    pub auto_backup: Option<bool>,
    /// In bytes.
    pub max_size: Option<u64>,
    pub log_file_path: Option<String>,
    pub level: Option<u32>,
    pub keywords: Option<u64>,
    pub publishers: Vec<String>,
}

/// An open publisher, for its messages. Close it with [`EventServiceClient::close_publisher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publisher {
    pub handle: ContextHandle,
    pub guid: Option<Uuid>,
    pub resource_file_path: Option<String>,
    pub parameter_file_path: Option<String>,
    pub message_file_path: Option<String>,
    /// The channels that it writes to.
    pub channels: Vec<String>,
}

/// The levels, tasks, opcodes or keywords of a publisher.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublisherProperties {
    /// The name, the value, and the number of the message with its localized name; 0xFFFFFFFF without one.
    pub items: Vec<(String, u64, u32)>,
}

/// A client on a connection bound to [`EVENT_SERVICE`].
#[derive(Debug)]
pub struct EventServiceClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == error::SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

/// Like [`check`], for a method that also says in an [`RpcInfo`] what is wrong. All of it is 0 on success.
fn check_info(operation: &'static str, (info, status): (RpcInfo, u32)) -> Result<()> {
    let mut statuses = [status, info.error, info.sub_error].into_iter();
    check(
        operation,
        statuses.find(|s| *s != error::SUCCESS).unwrap_or(error::SUCCESS),
    )
}

/// The property at `index`, taken out of the list.
fn take(properties: &mut [Variant], index: usize) -> Variant {
    properties.get_mut(index).map(core::mem::take).unwrap_or_default()
}

fn string(properties: &mut [Variant], index: usize) -> Option<String> {
    match take(properties, index) {
        Variant::String(s) => Some(s),
        _ => None,
    }
}

fn boolean(properties: &mut [Variant], index: usize) -> Option<bool> {
    match take(properties, index) {
        Variant::Boolean(b) => Some(b),
        _ => None,
    }
}

fn number(properties: &mut [Variant], index: usize) -> Option<u64> {
    match take(properties, index) {
        Variant::UInt32(n) => Some(u64::from(n)),
        Variant::UInt64(n) => Some(n),
        _ => None,
    }
}

fn number32(properties: &mut [Variant], index: usize) -> Option<u32> {
    number(properties, index).and_then(|n| u32::try_from(n).ok())
}

fn strings(properties: &mut [Variant], index: usize) -> Vec<String> {
    match take(properties, index) {
        Variant::StringArray(s) => s,
        _ => Vec::new(),
    }
}

/// The flags of a query, of a channel unless they say otherwise.
fn with_kind(flags: u32) -> u32 {
    if flags & (query_flags::CHANNEL_PATH | query_flags::FILE_PATH) == 0 {
        flags | query_flags::CHANNEL_PATH
    } else {
        flags
    }
}

impl EventServiceClient<TcpTransport> {
    /// Finds the TCP port of the service on `host` and binds to it. Windows wants an authenticated `binder` for
    /// [`EVENT_SERVICE`], and its firewall lets nobody in until the rules "Remote Event Log Management" are enabled.
    pub async fn connect_tcp(host: &str, binder: Binder) -> Result<Self> {
        Ok(Self::new(epm::connect_tcp_mapped(host, EVENT_SERVICE, binder).await?))
    }
}

impl<T: Transport> EventServiceClient<T> {
    pub fn new(rpc: RpcClient<T>) -> Self {
        Self { rpc }
    }

    pub fn rpc(&self) -> &RpcClient<T> {
        &self.rpc
    }

    pub fn into_rpc(self) -> RpcClient<T> {
        self.rpc
    }

    async fn call(
        &self,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax) -> EncodeResult<Vec<u8>>,
    ) -> Result<(NdrSyntax, Vec<u8>)> {
        let syntax = self.rpc.context(&EVENT_SERVICE)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&EVENT_SERVICE, opnum, None, &stub).await?))
    }

    /// `EvtRpcRegisterLogQuery`: the events of the channel `path` (such as `System`) that the XPath `query` selects,
    /// `*` for all of them, or those of a structured query, which names its channels. `flags` are
    /// [`query_flags`]; an exported log is a [`FILE_PATH`](query_flags::FILE_PATH).
    pub async fn query(&self, path: Option<&str>, query: &str, flags: u32) -> Result<LogQuery> {
        let flags = with_kind(flags);
        let (syntax, stub) = self
            .call(OPNUM_REGISTER_LOG_QUERY, |s| {
                register_log_query_stub(s, path, query, flags)
            })
            .await?;
        let response = RegisterResponse::from_stub(syntax, &stub)?;
        Self::opened("EvtRpcRegisterLogQuery", response, false)
    }

    /// `EvtRpcRegisterRemoteSubscription`: like [`query`](Self::query), and the events to come. `flags` are
    /// [`subscribe_flags`](crate::subscribe_flags).
    pub async fn subscribe(
        &self,
        channel: Option<&str>,
        query: &str,
        bookmark: Option<&str>,
        flags: u32,
    ) -> Result<LogQuery> {
        let (syntax, stub) = self
            .call(OPNUM_REGISTER_REMOTE_SUBSCRIPTION, |s| {
                register_subscription_stub(s, channel, query, bookmark, flags)
            })
            .await?;
        let response = RegisterResponse::from_stub(syntax, &stub)?;
        Self::opened("EvtRpcRegisterRemoteSubscription", response, true)
    }

    fn opened(operation: &'static str, response: RegisterResponse, subscription: bool) -> Result<LogQuery> {
        check(operation, response.status)?;
        let channels = response.channels.into_iter().map(|c| ChannelInfo {
            name: c.name.map(|n| n.0).unwrap_or_default(),
            status: c.status,
        });
        Ok(LogQuery {
            handle: response.handle,
            control: response.control,
            is_subscription: subscription,
            channels: channels.collect(),
        })
    }

    /// `EvtRpcQueryNext` or `EvtRpcRemoteSubscriptionNext`: the next events, at most `count` ([`MAX_RECORDS`]).
    ///
    /// None at the end of a query, or when a subscription got none during `timeout` milliseconds. A query that finds
    /// none in that time fails with [`TIMEOUT`](error::TIMEOUT).
    pub async fn next(&self, query: &LogQuery, count: u32, timeout: u32) -> Result<Vec<EventRecord>> {
        let (operation, opnum) = if query.is_subscription {
            ("EvtRpcRemoteSubscriptionNext", OPNUM_REMOTE_SUBSCRIPTION_NEXT)
        } else {
            ("EvtRpcQueryNext", OPNUM_QUERY_NEXT)
        };
        let count = count.min(MAX_RECORDS);
        let (syntax, stub) = self
            .call(opnum, |s| next_stub(s, &query.handle, count, timeout))
            .await?;
        let (records, status) = next_response(syntax, &stub)?;
        match status {
            error::NO_MORE_ITEMS => Ok(Vec::new()),
            error::TIMEOUT if query.is_subscription => Ok(Vec::new()),
            status => check(operation, status).map(|()| records),
        }
    }

    /// `EvtRpcQuerySeek`: goes `position` events away from what [`seek_flags`](crate::seek_flags) say.
    pub async fn seek(&self, query: &LogQuery, position: i64, bookmark: Option<&str>, flags: u32) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_QUERY_SEEK, |s| {
                query_seek_stub(s, &query.handle, position, bookmark, flags)
            })
            .await?;
        let (_, status) = info_response(syntax, &stub)?;
        check("EvtRpcQuerySeek", status)
    }

    /// `EvtRpcCancel`: ends a [`next`](Self::next) that waits on another connection of the same association.
    pub async fn cancel(&self, query: &LogQuery) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CANCEL, |s| handle_stub(s, &query.control)).await?;
        check("EvtRpcCancel", status_response(syntax, &stub)?)
    }

    /// `EvtRpcClearLog`: deletes all the events of a channel. With `backup`, the server first saves them in that file
    /// of its own (`C:\Logs\old.evtx`); it does not clear the channel when it cannot, for example with
    /// [`FILE_EXISTS`](error::FILE_EXISTS).
    ///
    /// Windows writes an event about it to the System log, and for the Security log to that one, which is then not
    /// empty.
    pub async fn clear_log(&self, channel: &str, backup: Option<&str>) -> Result<()> {
        self.controlled("EvtRpcClearLog", OPNUM_CLEAR_LOG, |s, control| {
            clear_log_stub(s, control, channel, backup)
        })
        .await
    }

    /// `EvtRpcExportLog`: saves the events of `path` that `query` selects (`*` for all of them) in the new file
    /// `backup` of the server. `flags` are [`query_flags`], as for [`query`](Self::query) but without an order. The
    /// file has no messages.
    pub async fn export_log(&self, path: Option<&str>, query: &str, backup: &str, flags: u32) -> Result<()> {
        let flags = with_kind(flags);
        self.controlled("EvtRpcExportLog", OPNUM_EXPORT_LOG, |s, control| {
            export_log_stub(s, control, path, query, backup, flags)
        })
        .await
    }

    /// Makes a call that needs a control handle, which is for this call only.
    async fn controlled(
        &self,
        operation: &'static str,
        opnum: u16,
        stub: impl FnOnce(NdrSyntax, &ContextHandle) -> EncodeResult<Vec<u8>>,
    ) -> Result<()> {
        let (syntax, response) = self
            .call(OPNUM_REGISTER_CONTROLLABLE_OPERATION, |_| Ok(Vec::new()))
            .await?;
        let (control, status) = control_response(syntax, &response)?;
        check("EvtRpcRegisterControllableOperation", status)?;
        let result = self.call(opnum, |s| stub(s, &control)).await;
        // The result of the operation matters more than that of closing the handle.
        let _ = self.close(&control).await;
        let (syntax, response) = result?;
        check_info(operation, info_response(syntax, &response)?)
    }

    async fn close(&self, handle: &ContextHandle) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_CLOSE, |s| handle_stub(s, handle)).await?;
        let (_, status) = close_response(syntax, &stub)?;
        check("EvtRpcClose", status)
    }

    /// `EvtRpcClose` of a query or subscription.
    pub async fn close_query(&self, query: LogQuery) -> Result<()> {
        let closed = self.close(&query.handle).await;
        self.close(&query.control).await?;
        closed
    }

    /// `EvtRpcOpenLogHandle` and `EvtRpcGetLogFileInfo`: what the channel `path` holds, or the exported log with
    /// [`FILE_PATH`](query_flags::FILE_PATH).
    pub async fn log_information(&self, path: &str, flags: u32) -> Result<LogInformation> {
        let (syntax, stub) = self
            .call(OPNUM_OPEN_LOG_HANDLE, |s| open_log_stub(s, path, flags))
            .await?;
        let (handle, _, status) = open_log_response(syntax, &stub)?;
        check("EvtRpcOpenLogHandle", status)?;
        let information = self.read_log_information(&handle).await;
        // As for `controlled`.
        let _ = self.close(&handle).await;
        information
    }

    async fn read_log_information(&self, log: &ContextHandle) -> Result<LogInformation> {
        let record_count = self.log_property(log, log_property::RECORD_COUNT).await?;
        let attributes = self.log_property(log, log_property::ATTRIBUTES).await?;
        Ok(LogInformation {
            creation_time: self.log_property(log, log_property::CREATION_TIME).await?,
            last_access_time: self.log_property(log, log_property::LAST_ACCESS_TIME).await?,
            last_write_time: self.log_property(log, log_property::LAST_WRITE_TIME).await?,
            file_size: self.log_property(log, log_property::FILE_SIZE).await?,
            attributes: u32::try_from(attributes).unwrap_or(u32::MAX),
            record_count,
            oldest_record_number: match record_count {
                0 => None,
                _ => Some(self.log_property(log, log_property::OLDEST_RECORD_NUMBER).await?),
            },
            is_full: self.log_property(log, log_property::FULL).await? != 0,
        })
    }

    async fn log_property(&self, log: &ContextHandle, property: u32) -> Result<u64> {
        let (syntax, stub) = self
            .call(OPNUM_GET_LOG_FILE_INFO, |s| log_info_stub(s, log, property))
            .await?;
        let (value, status) = log_info_response(syntax, &stub)?;
        check("EvtRpcGetLogFileInfo", status)?;
        value.ok_or_else(|| Error::Protocol(String::from("EvtRpcGetLogFileInfo returned nothing")))
    }

    async fn list(&self, operation: &'static str, opnum: u16) -> Result<Vec<String>> {
        let (syntax, stub) = self.call(opnum, list_stub).await?;
        let (names, status) = list_response(syntax, &stub)?;
        check(operation, status)?;
        Ok(names)
    }

    /// `EvtRpcGetChannelList`.
    pub async fn channels(&self) -> Result<Vec<String>> {
        self.list("EvtRpcGetChannelList", OPNUM_GET_CHANNEL_LIST).await
    }

    /// `EvtRpcGetPublisherList`.
    pub async fn publishers(&self) -> Result<Vec<String>> {
        self.list("EvtRpcGetPublisherList", OPNUM_GET_PUBLISHER_LIST).await
    }

    /// `EvtRpcGetChannelConfig`.
    pub async fn channel_config(&self, channel: &str) -> Result<ChannelConfig> {
        let (syntax, stub) = self
            .call(OPNUM_GET_CHANNEL_CONFIG, |s| channel_config_stub(s, channel))
            .await?;
        let (mut properties, status) = properties_response(syntax, &stub)?;
        check("EvtRpcGetChannelConfig", status)?;
        let p = &mut properties;
        Ok(ChannelConfig {
            enabled: boolean(p, 0),
            isolation: number32(p, 1),
            channel_type: number32(p, 2),
            owning_publisher: string(p, 3),
            classic: boolean(p, 4),
            access: string(p, 5),
            retention: boolean(p, 6),
            auto_backup: boolean(p, 7),
            max_size: number(p, 8),
            log_file_path: string(p, 9),
            level: number32(p, 10),
            keywords: number(p, 11),
            publishers: strings(p, 19),
        })
    }

    /// `EvtRpcGetClassicLogDisplayName`: the name that a tool shows for a classic log, in the language `locale` (0 for
    /// that of the server).
    pub async fn classic_log_display_name(&self, log: &str, locale: u32) -> Result<String> {
        let (syntax, stub) = self
            .call(OPNUM_GET_CLASSIC_LOG_DISPLAY_NAME, |s| {
                display_name_stub(s, log, locale)
            })
            .await?;
        let (name, status) = display_name_response(syntax, &stub)?;
        check("EvtRpcGetClassicLogDisplayName", status)?;
        name.ok_or_else(|| Error::Protocol(String::from("EvtRpcGetClassicLogDisplayName returned nothing")))
    }

    /// `EvtRpcGetPublisherMetadata`: opens the publisher `name`, with its messages in the language `locale`, such as
    /// 1033 for US English. With 0, Windows gives its properties and refuses to render its messages.
    pub async fn open_publisher(&self, name: &str, locale: u32) -> Result<Publisher> {
        let (syntax, stub) = self
            .call(OPNUM_GET_PUBLISHER_METADATA, |s| {
                publisher_metadata_stub(s, name, locale)
            })
            .await?;
        let (mut properties, handle, status) = publisher_metadata_response(syntax, &stub)?;
        check("EvtRpcGetPublisherMetadata", status)?;
        let p = &mut properties;
        Ok(Publisher {
            handle,
            guid: match take(p, 0) {
                Variant::Guid(guid) => Some(guid),
                _ => None,
            },
            resource_file_path: string(p, 1),
            parameter_file_path: string(p, 2),
            message_file_path: string(p, 3),
            channels: strings(p, 7),
        })
    }

    pub async fn close_publisher(&self, publisher: Publisher) -> Result<()> {
        self.close(&publisher.handle).await
    }

    /// `EvtRpcGetPublisherResourceMetadata`: the `LEVELS`, `TASKS`, `OPCODES` or `KEYWORDS` of
    /// [`publisher_property`] that the publisher defines.
    pub async fn publisher_properties(&self, publisher: &Publisher, property: u32) -> Result<PublisherProperties> {
        // Where the names, values and messages are.
        let (names, values, messages) = match property {
            publisher_property::LEVELS => (13, 14, 15),
            publisher_property::TASKS => (17, 19, 20),
            publisher_property::OPCODES => (22, 23, 24),
            publisher_property::KEYWORDS => (26, 27, 28),
            _ => {
                return Err(Error::Protocol(format!(
                    "publisher property {property:#x} is not a list"
                )));
            }
        };
        let (syntax, stub) = self
            .call(OPNUM_GET_PUBLISHER_RESOURCE_METADATA, |s| {
                publisher_resource_stub(s, &publisher.handle, property)
            })
            .await?;
        let (mut properties, status) = properties_response(syntax, &stub)?;
        check("EvtRpcGetPublisherResourceMetadata", status)?;
        let values = match take(&mut properties, values) {
            Variant::UInt32Array(v) => v.into_iter().map(u64::from).collect(),
            Variant::UInt64Array(v) => v,
            _ => Vec::new(),
        };
        let messages = match take(&mut properties, messages) {
            Variant::UInt32Array(m) => m,
            _ => Vec::new(),
        };
        let names = strings(&mut properties, names);
        if names.len() != values.len() || names.len() != messages.len() {
            return Err(Error::Protocol(format!(
                "{} names, {} values and {} messages of a publisher",
                names.len(),
                values.len(),
                messages.len()
            )));
        }
        let items = names.into_iter().zip(values).zip(messages);
        Ok(PublisherProperties {
            items: items.map(|((name, value), message)| (name, value, message)).collect(),
        })
    }

    /// `EvtRpcMessageRender`, or `EvtRpcMessageRenderDefault` without a publisher, whose messages are then those that
    /// Windows has for the standard levels, tasks, opcodes and keywords.
    pub async fn message(&self, publisher: Option<&Publisher>, request: &MessageRequest<'_>) -> Result<String> {
        let (operation, opnum) = match publisher {
            Some(_) => ("EvtRpcMessageRender", OPNUM_MESSAGE_RENDER),
            None => ("EvtRpcMessageRenderDefault", OPNUM_MESSAGE_RENDER_DEFAULT),
        };
        let handle = publisher.map(|p| &p.handle);
        let mut size = FIRST_MESSAGE;
        let mut retried = false;
        loop {
            let (syntax, stub) = self
                .call(opnum, |s| message_render_stub(s, handle, request, size))
                .await?;
            let response = MessageResponse::from_stub(syntax, &stub)?;
            if response.status == error::INSUFFICIENT_BUFFER && !retried && response.needed <= MAX_MESSAGE {
                retried = true;
                size = response.needed;
                continue;
            }
            check(operation, response.status)?;
            return Ok(response.message);
        }
    }

    /// The message of `event`, as an event viewer shows it, from its `publisher`.
    pub async fn event_message(&self, publisher: &Publisher, event: &XmlElement) -> Result<String> {
        let system = EventSystem::new(event).ok_or_else(|| Error::Protocol(String::from("an event without System")))?;
        let values: Vec<Variant> = event_values(event).into_iter().map(Variant::String).collect();
        let request = MessageRequest {
            event: system.descriptor(),
            message_id: None,
            values: &values,
            flags: message_flags::EVENT,
        };
        self.message(Some(publisher), &request).await
    }
}
