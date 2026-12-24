//! Active Directory Web Services over the same directory: each request becomes one of LDAP.

mod actions;

use std::collections::HashMap;
use std::io;

use ironldap_adws::actions::{
    self as custom, Action, ActionError, CUSTOM_ACTIONS, ChangeOptionalFeature, ChangeOptionalFeatureResponse,
    ChangePassword, ChangePasswordResponse, GetAuthorizationGroups, GetDirectGroups, GetDomain, GetDomainControllers,
    GetDomainResponse, GetForest, GetForestResponse, GetGroupMembers, GetVersion, MoveOperationMasterRole,
    MovedOperationMasterRole, SetPassword, SetPasswordResponse, TranslateNames,
};
use ironldap_adws::operations::{
    AD_DATA_FAULT, ADDRESSING_FAULT, DIRECTORY_ACCESS, ENUMERATION, Object, Page, Service, Syntax, TRANSFER,
};
use ironldap_adws::requests::{
    CreateRequest, EnumerateRequest, GetRequest, PullRequest, PutRequest, Request, Selection, create_response,
    directory_port, empty_response, enumerate_response, get_response, pull_response,
};
use ironldap_adws::session::{Channel, Incoming, Progress, ServerSession, SessionLimits};
use ironldap_adws::soap::{AD, DirectoryError, Fault, Message};
use ironldap_connector::acceptor::Acceptor;
use ironldap_pdu::ad::guid_string;
use ironldap_pdu::controls::{PagedResults, SortKey, SortRequest};
use ironldap_pdu::{
    AddRequest, Change, Control, DelRequest, Filter, LdapMessage, LdapResult, ModifyDnRequest, ModifyOperation,
    ModifyRequest, PartialAttribute, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry, SearchScope,
    find_control,
};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::TcpListener;

use self::actions::Topology;
use super::{Connection, GUID_ATTRIBUTE, Server, accept, invalid_data};
use crate::dn;

/// The most searches of a session at once (`MaxEnumContextsPerSession`).
const MAX_SEARCHES: usize = 5;
/// The most objects of an answer (`MaxPullCount`).
const MAX_COUNT: u32 = 256;
const PORT: u16 = 389;

/// A refusal, with the namespace of its error and the action of its message.
struct Refusal {
    fault: Box<Fault>,
    namespace: &'static str,
    action: &'static str,
}

impl Refusal {
    fn new(namespace: &'static str, action: &'static str, subcode: &str, reason: impl Into<String>) -> Self {
        let fault = Fault {
            code: "Sender".to_owned(),
            subcode: subcode.to_owned(),
            reason: reason.into(),
            detail: None,
        };
        Self {
            fault: Box::new(fault),
            namespace,
            action,
        }
    }

    fn invalid(reason: impl ToString) -> Self {
        Self::new(AD, AD_DATA_FAULT, "InvalidRequest", reason.to_string())
    }
}

/// The namespace of the errors that have no namespace of their own.
const ADDRESSING: &str = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
const TRANSFER_FAULT: &str = "http://schemas.xmlsoap.org/ws/2004/09/transfer/fault";
const DIRECTORY_ACCESS_FAULT: &str = "http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess/fault";
/// WS-Management.
const MANAGEMENT: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
const MANAGEMENT_FAULT: &str = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault";
const ENUMERATION_FAULT: &str = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/fault";

impl From<LdapResult> for Refusal {
    fn from(result: LdapResult) -> Self {
        let (namespace, action, subcode) = match result.result_code {
            ResultCode::NO_SUCH_OBJECT => (ADDRESSING, ADDRESSING_FAULT, "DestinationUnreachable"),
            ResultCode::INSUFFICIENT_ACCESS_RIGHTS => (MANAGEMENT, MANAGEMENT_FAULT, "AccessDenied"),
            ResultCode::ENTRY_ALREADY_EXISTS => (MANAGEMENT, MANAGEMENT_FAULT, "AlreadyExists"),
            ResultCode::ATTRIBUTE_OR_VALUE_EXISTS
            | ResultCode::CONSTRAINT_VIOLATION
            | ResultCode::INVALID_ATTRIBUTE_SYNTAX
            | ResultCode::NO_SUCH_ATTRIBUTE
            | ResultCode::OBJECT_CLASS_VIOLATION => (TRANSFER, TRANSFER_FAULT, "InvalidRepresentation"),
            ResultCode::UNWILLING_TO_PERFORM | ResultCode::REFERRAL | ResultCode::NOT_ALLOWED_ON_NON_LEAF => {
                (DIRECTORY_ACCESS, DIRECTORY_ACCESS_FAULT, "UnwillingToPerform")
            }
            _ => (ADDRESSING, ADDRESSING_FAULT, "EndpointUnavailable"),
        };
        let mut refusal = Self::new(namespace, action, subcode, "The directory refused the operation.");
        refusal.fault.detail = Some(directory_error(result).to_detail());
        refusal
    }
}

fn directory_error(result: LdapResult) -> DirectoryError {
    DirectoryError {
        result_code: Some(result.result_code.0),
        win32_error: result
            .diagnostic_message
            .get(..8)
            .and_then(|code| u32::from_str_radix(code, 16).ok()),
        message: result.result_code.to_string(),
        diagnostic_message: result.diagnostic_message,
        matched_dn: result.matched_dn,
        referrals: result.referral.unwrap_or_default(),
    }
}

/// A search between two requests.
struct Search {
    request: EnumerateRequest,
    base: String,
    /// Where the next page starts.
    cookie: Vec<u8>,
}

struct Session<'a> {
    connection: Connection<'a>,
    service: Service,
    searches: HashMap<String, Search>,
    /// How many searches there were, for their contexts.
    count: u64,
}

impl Server {
    /// Accepts connections of Active Directory Web Services until the listener fails. It has Get, Put,
    /// Create, Delete, Enumerate, Pull and Release, and the custom actions, for the users of the directory with
    /// NTLM or Kerberos.
    pub async fn listen_adws(&self, listener: TcpListener) -> io::Result<()> {
        loop {
            let (stream, peer) = accept(&listener).await?;
            let server = self.clone();
            tokio::spawn(async move {
                if let Err(error) = server.serve_adws(stream).await {
                    tracing::debug!(%peer, %error, "connection ended");
                }
            });
        }
    }

    /// Serves one connection of Active Directory Web Services.
    pub async fn serve_adws<S>(&self, mut stream: S) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut connection = Connection::new(self);
        let limits = SessionLimits {
            message: self.config.max_receive_buffer,
            ..SessionLimits::default()
        };
        let acceptor = connection.new_acceptor(false).map_err(invalid_data)?;
        let mut opening = ServerSession::new(acceptor, limits);
        loop {
            let progress = opening.advance();
            // Before the client knows that it is in.
            if connection.bound.is_none()
                && let Some(client) = opening.client()
            {
                let user = connection.user_of(&client.account, &client.domain, client.package);
                connection.bound = Some(user.map_err(invalid_data)?);
            }
            match progress {
                Ok(Progress::Send(bytes)) => stream.write_all(&bytes).await?,
                Ok(Progress::Receive) => match receive(&mut stream).await? {
                    Some(bytes) => opening.receive(&bytes),
                    None => return Ok(()),
                },
                Ok(Progress::Open) => break,
                Err(error) => {
                    stream
                        .write_all(&ServerSession::refusal(&error).map_err(invalid_data)?)
                        .await?;
                    stream.shutdown().await?;
                    return Err(invalid_data(error));
                }
            }
        }
        let service = Service::of_address(opening.via());
        let mut channel = opening.into_channel().map_err(invalid_data)?;
        let Some(service) = service else {
            let fault = "http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound";
            let bytes = channel.record(&ironldap_adws::framing::Record::Fault(fault));
            stream.write_all(&bytes.map_err(invalid_data)?).await?;
            return stream.shutdown().await;
        };
        // Every message of the session is.
        connection.tls = true;
        let session = Session {
            connection,
            service,
            searches: HashMap::new(),
            count: 0,
        };
        session.run(&mut stream, channel).await
    }
}

async fn receive<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<Vec<u8>>> {
    let mut bytes = Vec::with_capacity(0x4000);
    let len = stream.read_buf(&mut bytes).await?;
    Ok((len > 0).then_some(bytes))
}

impl Session<'_> {
    async fn run<S>(mut self, stream: &mut S, mut channel: Channel<Acceptor>) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        loop {
            match channel.read().map_err(invalid_data)? {
                None => match receive(stream).await? {
                    Some(bytes) => channel.receive(&bytes),
                    None => return Ok(()),
                },
                Some(Incoming::Message(message)) => {
                    let request = Message::from_element(&message).map_err(invalid_data)?;
                    let response = self.answer(&request).unwrap_or_else(|refusal| {
                        let mut message = Message::response(refusal.action, request.message_id.clone());
                        message.body.push(refusal.fault.to_element(refusal.namespace));
                        message
                    });
                    let bytes = channel.message(&response.to_element()).map_err(invalid_data)?;
                    stream.write_all(&bytes).await?;
                }
                Some(Incoming::End) => {
                    let end = channel.record(&ironldap_adws::framing::Record::End);
                    stream.write_all(&end.map_err(invalid_data)?).await?;
                    return stream.shutdown().await;
                }
                Some(other) => return Err(invalid_data(format!("unexpected in a session: {other:?}"))),
            }
        }
    }

    /// Runs a custom action.
    fn act(&mut self, message: &Message) -> Result<Message, Refusal> {
        let answer = self.connection.server.read(|directory| {
            let topology = Topology { directory };
            if self.service == Service::AccountManagement {
                run(message, |request: GetGroupMembers| topology.group_members(&request))
                    .or_else(|| run(message, |request: GetDirectGroups| topology.direct_groups(&request)))
                    .or_else(|| {
                        run(message, |request: GetAuthorizationGroups| {
                            topology.authorization_groups(&request)
                        })
                    })
                    .or_else(|| {
                        run(
                            message,
                            |request: TranslateNames| Ok(topology.translate_names(&request)),
                        )
                    })
            } else {
                run(message, |_: GetDomain| {
                    topology.domain().map(|domain| GetDomainResponse { domain })
                })
                .or_else(|| {
                    run(message, |_: GetForest| {
                        topology.forest().map(|forest| GetForestResponse { forest })
                    })
                })
                .or_else(|| {
                    run(message, |request: GetDomainControllers| {
                        topology.domain_controllers(&request)
                    })
                })
                // It is of the service, not of a directory.
                .or_else(|| {
                    let request = GetVersion::from_message(message).transpose()?;
                    let answer = request.map(|_| GetVersion::respond(message, &actions::version()));
                    Some(answer.map_err(Refusal::invalid))
                })
            }
        });
        answer
            .or_else(|| {
                if self.service == Service::AccountManagement {
                    run(message, |request: SetPassword| self.set_password(request))
                        .or_else(|| run(message, |request: ChangePassword| self.change_password(request)))
                } else {
                    run(message, |request: MoveOperationMasterRole| self.move_role(&request))
                        .or_else(|| run(message, |request: ChangeOptionalFeature| self.change_feature(&request)))
                }
            })
            .unwrap_or_else(|| Err(no_action()))
    }

    fn set_password(&mut self, request: SetPassword) -> Result<SetPasswordResponse, ActionError> {
        self.check_account(&request.partition, &request.account)?;
        self.modify(ModifyRequest::reset_password(request.account, &request.new_password))?;
        Ok(SetPasswordResponse {})
    }

    fn change_password(&mut self, request: ChangePassword) -> Result<ChangePasswordResponse, ActionError> {
        self.check_account(&request.partition, &request.account)?;
        self.modify(ModifyRequest::change_password(
            request.account,
            &request.old_password,
            &request.new_password,
        ))?;
        Ok(ChangePasswordResponse {})
    }

    fn check_account(&self, partition: &str, account: &str) -> Result<(), ActionError> {
        let server = self.connection.server;
        server.read(|directory| Topology { directory }.principal(partition, account).map(|_| ()))
    }

    /// Gives a role to the server. Its holder gives it when the directory knows that one.
    fn move_role(&mut self, request: &MoveOperationMasterRole) -> Result<MovedOperationMasterRole, ActionError> {
        let server = self.connection.server;
        let host = server
            .config
            .netlogon
            .as_ref()
            .map(|netlogon| netlogon.dns_host_name.as_str());
        let host = host.filter(|host| !host.is_empty());
        let (object, settings, has_holder) = server.read(|directory| {
            let topology = Topology { directory };
            let object = topology
                .role_object(request.role)
                .ok_or_else(|| ActionError::Other("The server has no forest.".to_owned()))?;
            Ok::<_, ActionError>((object, topology.settings_of(host)?, topology.has_holder(request.role)))
        })?;
        if !has_holder && !request.seize {
            let refusal = LdapResult::new(
                ResultCode::UNWILLING_TO_PERFORM,
                "the holder of the role cannot be reached",
            );
            return Err(ActionError::Directory(directory_error(refusal)));
        }
        self.modify(ModifyRequest {
            object,
            changes: vec![Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("fSMORoleOwner", [settings]),
            )],
        })?;
        Ok(MovedOperationMasterRole {
            was_seized: !has_holder,
        })
    }

    fn change_feature(
        &mut self,
        request: &ChangeOptionalFeature,
    ) -> Result<ChangeOptionalFeatureResponse, ActionError> {
        let server = self.connection.server;
        let feature = server.read(|directory| Topology { directory }.feature(request))?;
        let operation = if request.enable {
            ModifyOperation::Add
        } else {
            ModifyOperation::Delete
        };
        // The directory does not make the back link by itself. The first change fails when there is nothing to change.
        for (object, attribute, value) in [
            (&request.scope, "msDS-EnabledFeature", &feature),
            (&feature, "msDS-EnabledFeatureBL", &request.scope),
        ] {
            self.modify(ModifyRequest {
                object: object.clone(),
                changes: vec![Change::new(
                    operation,
                    PartialAttribute::new(attribute, [value.as_str()]),
                )],
            })?;
        }
        Ok(ChangeOptionalFeatureResponse {})
    }

    fn modify(&mut self, request: ModifyRequest) -> Result<(), ActionError> {
        self.apply(ProtocolOp::ModifyRequest(request), Vec::new())
            .map_err(|result| ActionError::Directory(directory_error(result)))
    }

    fn answer(&mut self, message: &Message) -> Result<Message, Refusal> {
        if matches!(self.service, Service::AccountManagement | Service::TopologyManagement) {
            return self.act(message);
        }
        let request = Request::read(message).map_err(Refusal::invalid)?;
        let request = request.filter(|request| match request {
            Request::Get(_) | Request::Put(_) | Request::Delete(_) => self.service == Service::Resource,
            Request::Create(_) => self.service == Service::ResourceFactory,
            _ => self.service == Service::Enumeration,
        });
        let request = request.ok_or_else(no_action)?;
        if directory_port(message).map_err(Refusal::invalid)? != PORT {
            return Err(Refusal::new(
                AD,
                AD_DATA_FAULT,
                "InvalidInstance",
                "The server has no such directory.",
            ));
        }
        match request {
            Request::Get(request) => self.get(message, &request),
            Request::Put(request) => self.put(message, request),
            Request::Create(request) => self.create(message, request),
            Request::Delete(request) => {
                let entry = self.dn_of(&request.object)?;
                self.change(ProtocolOp::DelRequest(DelRequest { entry }), request.controls)?;
                Ok(empty_response(message))
            }
            Request::Enumerate(request) => {
                if self.searches.len() >= MAX_SEARCHES {
                    let reason = "Too many enumeration contexts open.";
                    return Err(Refusal::new(
                        AD,
                        AD_DATA_FAULT,
                        "EnumerationContextLimitExceeded",
                        reason,
                    ));
                }
                let base = match &request.base {
                    Some(base) => self.dn_of(base)?,
                    None => {
                        let contexts = self.connection.server.read(|d| d.naming_contexts().first().cloned());
                        contexts.unwrap_or_default()
                    }
                };
                self.count += 1;
                let context = format!("00000000-0000-0000-0000-{:012x}", self.count);
                let response = enumerate_response(message, &context);
                let search = Search {
                    request,
                    base,
                    cookie: Vec::new(),
                };
                self.searches.insert(context, search);
                Ok(response)
            }
            Request::Pull(request) => self.pull(message, request),
            Request::Release(context) => match self.searches.remove(&context) {
                Some(_) => Ok(empty_response(message)),
                None => Err(no_context()),
            },
            _ => Err(Refusal::invalid("the server does not have this request")),
        }
    }

    /// The DN of an object given by its DN or its GUID.
    fn dn_of(&self, object: &str) -> Result<String, Refusal> {
        if object.is_empty() || object.contains('=') {
            return Ok(object.to_owned());
        }
        let found = self.connection.server.read(|directory| {
            let mut entries = directory.subtree("").map(|(_, entry)| entry);
            let is_it = |guid: &Vec<u8>| guid_string(guid).is_some_and(|guid| guid.eq_ignore_ascii_case(object));
            entries
                .find(|entry| entry.values(GUID_ATTRIBUTE).iter().any(is_it))
                .map(|entry| entry.dn.clone())
        });
        found.ok_or_else(|| LdapResult::new(ResultCode::NO_SUCH_OBJECT, "no object has this GUID").into())
    }

    /// Runs a search, with what the objects need besides `selection`.
    fn search(
        &mut self,
        mut search: SearchRequest,
        selection: &Selection,
        controls: Vec<Control>,
    ) -> Result<(Vec<Object>, Vec<Control>), Refusal> {
        let has = |name: &str| selection.names.iter().any(|asked| asked.eq_ignore_ascii_case(name));
        let added: Vec<&str> = [GUID_ATTRIBUTE, "objectClass"]
            .into_iter()
            .filter(|name| !selection.all && !has(name))
            .collect();
        search.attributes.extend(added.iter().map(|name| (*name).to_owned()));
        let message = LdapMessage {
            message_id: 1,
            protocol_op: ProtocolOp::SearchRequest(search),
            controls,
        };
        let mut objects = Vec::new();
        for answer in self.connection.handle(message) {
            match answer.protocol_op {
                ProtocolOp::SearchResultEntry(entry) => objects.push(self.object(entry, selection, &added)),
                ProtocolOp::SearchResultDone(result) => {
                    if result.result_code != ResultCode::SUCCESS {
                        return Err(result.into());
                    }
                    return Ok((objects, answer.controls));
                }
                _ => {}
            }
        }
        Err(Refusal::invalid("the search has no result"))
    }

    fn object(&self, mut entry: SearchResultEntry, selection: &Selection, added: &[&str]) -> Object {
        let first = |entry: &SearchResultEntry, name| entry.attribute(name).and_then(|a| a.values.first().cloned());
        let guid = first(&entry, GUID_ATTRIBUTE).and_then(|guid| guid_string(&guid));
        let class = entry.attribute("objectClass").and_then(|classes| classes.values.last());
        let class = class.map_or_else(|| "top".to_owned(), |class| String::from_utf8_lossy(class).into_owned());
        let is_added = |attribute: &PartialAttribute| added.iter().any(|n| attribute.attr_type.eq_ignore_ascii_case(n));
        entry.attributes.retain(|attribute| !is_added(attribute));
        let has = |name| selection.synthetic.iter().any(|asked| asked == name);
        let rdn = dn::rdns(&entry.object_name).first().map(|rdn| (*rdn).to_owned());
        let key = dn::normalize(&entry.object_name).unwrap_or_default();
        let parent = has("container-hierarchy-parent").then(|| {
            self.connection.server.read(|directory| {
                let parent = directory.entry_by_key(dn::parent(&key)?)?;
                guid_string(parent.values(GUID_ATTRIBUTE).first()?)
            })
        });
        if !has("distinguishedName") {
            entry.object_name = String::new();
        }
        Object {
            class,
            guid: guid.filter(|_| has("objectReferenceProperty")),
            parent: parent.flatten(),
            rdn: rdn.filter(|_| has("relativeDistinguishedName")),
            entry,
            controls: Vec::new(),
        }
    }

    fn get(&mut self, message: &Message, request: &GetRequest) -> Result<Message, Refusal> {
        let whole = Selection {
            all: true,
            names: Vec::new(),
            synthetic: [
                "objectReferenceProperty",
                "container-hierarchy-parent",
                "distinguishedName",
                "relativeDistinguishedName",
            ]
            .map(str::to_owned)
            .to_vec(),
        };
        let selection = request.selection.as_ref().unwrap_or(&whole);
        let base = self.dn_of(&request.object)?;
        let mut search = SearchRequest::new(base, SearchScope::BaseObject, Filter::present("objectClass"));
        search.attributes = selection.to_attributes();
        let (mut objects, controls) = self.search(search, selection, request.controls.clone())?;
        let mut object = objects
            .pop()
            .ok_or_else(|| LdapResult::new(ResultCode::NO_SUCH_OBJECT, "the object cannot be read"))?;
        object.controls = controls;
        get_response(
            message,
            request.selection.as_ref(),
            &object,
            syntax_of(core::slice::from_ref(&object)),
        )
        .map_err(Refusal::invalid)
    }

    /// Runs an operation that changes the directory.
    fn change(&mut self, protocol_op: ProtocolOp, controls: Vec<Control>) -> Result<(), Refusal> {
        Ok(self.apply(protocol_op, controls)?)
    }

    fn apply(&mut self, protocol_op: ProtocolOp, controls: Vec<Control>) -> Result<(), LdapResult> {
        let message = LdapMessage {
            message_id: 1,
            protocol_op,
            controls,
        };
        let result = self
            .connection
            .handle(message)
            .into_iter()
            .find_map(|answer| match answer.protocol_op {
                ProtocolOp::AddResponse(result)
                | ProtocolOp::DelResponse(result)
                | ProtocolOp::ModifyResponse(result)
                | ProtocolOp::ModifyDnResponse(result) => Some(result),
                _ => None,
            });
        match result {
            Some(result) if result.result_code == ResultCode::SUCCESS => Ok(()),
            Some(result) => Err(result),
            None => Err(LdapResult::new(ResultCode::OTHER, "the operation has no result")),
        }
    }

    fn put(&mut self, message: &Message, request: PutRequest) -> Result<Message, Refusal> {
        let object = self.dn_of(&request.object)?;
        let operation = match request.name {
            // Two operations of LDAP, of which the second one can fail.
            Some(_) if !request.changes.is_empty() => {
                return Err(Refusal::invalid("a name and attributes cannot change together"));
            }
            Some(name) => ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                entry: object,
                new_rdn: name.rdn,
                delete_old_rdn: true,
                new_superior: name.parent.map(|parent| self.dn_of(&parent)).transpose()?,
            }),
            None => ProtocolOp::ModifyRequest(ModifyRequest {
                object,
                changes: request.changes,
            }),
        };
        self.change(operation, request.controls)?;
        Ok(empty_response(message))
    }

    fn create(&mut self, message: &Message, request: CreateRequest) -> Result<Message, Refusal> {
        // One name, which cannot bring a part of the parent with it.
        if dn::rdns(&request.rdn).len() != 1 {
            return Err(Refusal::invalid("the relative name of the object is not valid"));
        }
        let entry = format!("{},{}", request.rdn, self.dn_of(&request.parent)?);
        let operation = AddRequest {
            entry: entry.clone(),
            attributes: request.attributes,
        };
        self.change(ProtocolOp::AddRequest(operation), request.controls)?;
        let guid = self.connection.server.read(|directory| {
            let created = directory.entry_by_key(&dn::normalize(&entry)?)?;
            guid_string(created.values(GUID_ATTRIBUTE).first()?)
        });
        // The directory makes no GUID: an object that was given none has its DN as reference.
        Ok(create_response(message, PORT, guid.as_deref().unwrap_or(&entry)))
    }

    fn pull(&mut self, message: &Message, request: PullRequest) -> Result<Message, Refusal> {
        // A search that fails is over.
        let mut search = self.searches.remove(&request.context).ok_or_else(no_context)?;
        let mut controls = request.controls;
        let page = PagedResults {
            size: request.count.min(MAX_COUNT),
            cookie: core::mem::take(&mut search.cookie),
        };
        controls.push(Control::from_value(&page, true).map_err(Refusal::invalid)?);
        if let Some((attribute, ascending)) = &search.request.sort {
            let mut key = SortKey::new(attribute.as_str());
            key.reverse_order = !ascending;
            let sort = SortRequest { keys: vec![key] };
            controls.push(Control::from_value(&sort, true).map_err(Refusal::invalid)?);
        }
        let ldap = search.request.to_search(&search.base);
        let (objects, mut controls) = self.search(ldap, &search.request.selection, controls)?;
        let next = find_control::<PagedResults>(&controls).map_err(Refusal::invalid)?;
        search.cookie = next.map(|page| page.cookie).unwrap_or_default();
        controls.retain(|control| control.control_type != ironldap_pdu::controls::PAGED_RESULTS_OID);
        let is_last = search.cookie.is_empty();
        let page = Page {
            context: (!is_last).then(|| request.context.clone()),
            is_last,
            controls,
            objects,
        };
        if !is_last {
            self.searches.insert(request.context, search);
        }
        pull_response(message, &page, syntax_of(&page.objects)).map_err(Refusal::invalid)
    }
}

/// Answers `message` when it is an `A`.
fn run<A: Action>(
    message: &Message,
    action: impl FnOnce(A) -> Result<A::Response, ActionError>,
) -> Option<Result<Message, Refusal>> {
    let request = A::from_message(message).transpose()?;
    let response = request
        .and_then(|request| custom::directory_port(message).map(|port| (request, port)))
        .map_err(|error| ActionError::Other(error.to_string()))
        .and_then(|(request, port)| {
            if port != PORT {
                return Err(ActionError::Argument {
                    name: "Server".to_owned(),
                    message: "The server has no such directory.".to_owned(),
                });
            }
            action(request)
        });
    Some(match response {
        Ok(response) => Ok(A::respond(message, &response)),
        Err(error) => Err(Refusal {
            fault: Box::new(A::fault(&error)),
            namespace: CUSTOM_ACTIONS,
            action: AD_DATA_FAULT,
        }),
    })
}

fn no_action() -> Refusal {
    Refusal::new(
        ADDRESSING,
        ADDRESSING_FAULT,
        "ActionNotSupported",
        "The service does not have this action.",
    )
}

fn no_context() -> Refusal {
    let reason = "Invalid enumeration context specified in the request.";
    Refusal::new(ENUMERATION, ENUMERATION_FAULT, "InvalidEnumerationContext", reason)
}

/// The types of the attributes of `objects`. The directory has no schema: it is by the name, or by the values.
fn syntax_of(objects: &[Object]) -> impl Fn(&str) -> Syntax {
    let attributes = objects.iter().flat_map(|object| &object.entry.attributes);
    let binary: Vec<String> = attributes
        .filter(|attribute| {
            attribute
                .values
                .iter()
                .any(|value| core::str::from_utf8(value).is_err())
        })
        .map(|attribute| attribute.attr_type.to_ascii_lowercase())
        .collect();
    move |name| {
        let name = name.to_ascii_lowercase();
        let known = match name.as_str() {
            "objectsid" | "sidhistory" => Some("SidString"),
            "ntsecuritydescriptor" => Some("ObjectSecurityDescriptor"),
            "objectguid" => Some("OctetString"),
            _ => None,
        };
        let is_binary = known.is_some() || binary.iter().any(|other| other.split(';').next() == Some(&name));
        Syntax {
            name: known.unwrap_or(if is_binary { "OctetString" } else { "UnicodeString" }),
            is_binary,
        }
    }
}
