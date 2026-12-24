//! The `drsuapi` calls on an `ironmsrpc-tokio` connection.

use ironmsrpc_core::{EncodeResult, Uuid};
use ironmsrpc_ndr::{ContextHandle, NdrSyntax};
use ironmsrpc_tokio::{Error, Result, RpcClient, Transport, check_entries};

use crate::replication::{
    AttributeChange, NO_MORE_ENTRIES, OPNUM_GET_REPL_INFO, OPNUM_REPLICA_SYNC, REPL_INFO_LINKED_ATTRIBUTES,
    ReplInfoReply, ReplInfoRequestV2, ReplicationCursor, ReplicationFailure, ReplicationPartner, ReplicationQueue,
    ValueChange, get_repl_info_response, get_repl_info_stub, repl_info, replica_sync_response, replica_sync_stub,
};
use crate::stubs::{
    CrackedName, DRSUAPI, DomainController, DrsExtensions, NTDSAPI_CLIENT_GUID, OPNUM_BIND, OPNUM_CRACK_NAMES,
    OPNUM_DOMAIN_CONTROLLER_INFO, OPNUM_UNBIND, bind_response, bind_stub, crack_names_response, crack_names_stub,
    domain_controller_info_response, domain_controller_info_stub, ext, unbind_response, unbind_stub,
};

/// The capabilities this client announces.
const CLIENT_FLAGS: u32 =
    ext::BASE | ext::DCINFO_V1 | ext::DCINFO_V2 | ext::DCINFO_VFFFFFFFF | ext::GET_REPL_INFO | ext::STRONG_ENCRYPTION;

/// A DRS handle from [`DrsClient::bind`], with the server's capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrsBinding {
    pub handle: ContextHandle,
    pub server_extensions: DrsExtensions,
}

/// A `drsuapi` client on a connection bound to [`DRSUAPI`] (TCP, with an authenticated binding).
#[derive(Debug)]
pub struct DrsClient<T: Transport> {
    rpc: RpcClient<T>,
}

fn check(operation: &'static str, status: u32) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(Error::Status { operation, status })
    }
}

impl<T: Transport> DrsClient<T> {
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
        let syntax = self.rpc.context(&DRSUAPI)?.syntax;
        let stub = stub(syntax)?;
        Ok((syntax, self.rpc.call(&DRSUAPI, opnum, None, &stub).await?))
    }

    /// `IDL_DRSBind` as a client that is not a DC.
    pub async fn bind(&self) -> Result<DrsBinding> {
        let extensions = DrsExtensions::client(CLIENT_FLAGS);
        let (syntax, stub) = self
            .call(OPNUM_BIND, |s| bind_stub(s, &NTDSAPI_CLIENT_GUID, &extensions))
            .await?;
        let (server_extensions, handle, status) = bind_response(syntax, &stub)?;
        check("IDL_DRSBind", status)?;
        Ok(DrsBinding {
            handle,
            server_extensions: server_extensions.unwrap_or_default(),
        })
    }

    /// `IDL_DRSUnbind`.
    pub async fn unbind(&self, binding: &DrsBinding) -> Result<()> {
        let (syntax, stub) = self.call(OPNUM_UNBIND, |s| unbind_stub(s, &binding.handle)).await?;
        let (_, status) = unbind_response(syntax, &stub)?;
        check("IDL_DRSUnbind", status)
    }

    /// `IDL_DRSCrackNames`: translates `names` from the [`name_format`](crate::name_format) `offered` to
    /// `desired`. Each name has its own [`name_error`](crate::name_error) status.
    pub async fn crack_names(
        &self,
        binding: &DrsBinding,
        offered: u32,
        desired: u32,
        names: &[&str],
    ) -> Result<Vec<CrackedName>> {
        if names.is_empty() {
            // The protocol has no request without a name.
            return Ok(Vec::new());
        }
        let (syntax, stub) = self
            .call(OPNUM_CRACK_NAMES, |s| {
                crack_names_stub(s, &binding.handle, 0, offered, desired, names)
            })
            .await?;
        let (found, status) = crack_names_response(syntax, &stub)?;
        check("IDL_DRSCrackNames", status)?;
        if found.len() != names.len() {
            return Err(Error::Protocol(format!(
                "IDL_DRSCrackNames returned {} names for {}",
                found.len(),
                names.len()
            )));
        }
        Ok(found)
    }

    /// `IDL_DRSDomainControllerInfo`: the domain controllers of `domain` (its DNS or NetBIOS name).
    pub async fn domain_controllers(&self, binding: &DrsBinding, domain: &str) -> Result<Vec<DomainController>> {
        let (syntax, stub) = self
            .call(OPNUM_DOMAIN_CONTROLLER_INFO, |s| {
                domain_controller_info_stub(s, &binding.handle, domain)
            })
            .await?;
        let (dcs, status) = domain_controller_info_response(syntax, &stub)?;
        check("IDL_DRSDomainControllerInfo", status)?;
        Ok(dcs)
    }

    async fn repl_info(&self, binding: &DrsBinding, request: &ReplInfoRequestV2) -> Result<ReplInfoReply> {
        let (syntax, stub) = self
            .call(OPNUM_GET_REPL_INFO, |s| get_repl_info_stub(s, &binding.handle, request))
            .await?;
        let (reply, status) = get_repl_info_response(syntax, &stub)?;
        check(GET_REPL_INFO, status)?;
        Ok(reply)
    }

    async fn neighbors(
        &self,
        binding: &DrsBinding,
        info_type: u32,
        naming_context: Option<&str>,
    ) -> Result<Vec<ReplicationPartner>> {
        let request = ReplInfoRequestV2 {
            info_type,
            object: naming_context.map(Into::into),
            ..ReplInfoRequestV2::default()
        };
        let partners = match (info_type, self.repl_info(binding, &request).await?) {
            (repl_info::NEIGHBORS, ReplInfoReply::Neighbors(partners))
            | (repl_info::REPS_TO, ReplInfoReply::RepsTo(partners)) => partners,
            _ => return Err(another_answer()),
        };
        Ok(partners.unwrap_or_default().items.into_iter().map(Into::into).collect())
    }

    /// The partners that the server replicates from, with the result of the last attempt: one for each partner and
    /// naming context, or for `naming_context` only (`DC=contoso,DC=com`).
    ///
    /// This and what follows needs the right "Monitor Active Directory Replication" or "Manage Replication Topology",
    /// which administrators have.
    pub async fn replication_partners(
        &self,
        binding: &DrsBinding,
        naming_context: Option<&str>,
    ) -> Result<Vec<ReplicationPartner>> {
        self.neighbors(binding, repl_info::NEIGHBORS, naming_context).await
    }

    /// The partners that the server notifies of its changes, which then replicate from it.
    pub async fn notified_partners(
        &self,
        binding: &DrsBinding,
        naming_context: Option<&str>,
    ) -> Result<Vec<ReplicationPartner>> {
        self.neighbors(binding, repl_info::REPS_TO, naming_context).await
    }

    /// The domain controllers that the server could not connect to or replicate from. The server looks at them from time
    /// to time only, so one that works again may still be here.
    pub async fn replication_failures(&self, binding: &DrsBinding) -> Result<Vec<ReplicationFailure>> {
        let mut all = Vec::new();
        for info_type in [repl_info::CONNECT_FAILURES, repl_info::LINK_FAILURES] {
            let request = ReplInfoRequestV2 {
                info_type,
                ..ReplInfoRequestV2::default()
            };
            let (failures, is_connection) = match self.repl_info(binding, &request).await? {
                ReplInfoReply::ConnectFailures(failures) => (failures, true),
                ReplInfoReply::LinkFailures(failures) => (failures, false),
                _ => return Err(another_answer()),
            };
            let failures = failures.unwrap_or_default().items.into_iter();
            all.extend(failures.map(|failure| ReplicationFailure::new(failure, is_connection)));
        }
        Ok(all)
    }

    /// What the server is about to replicate. The first operation is the one that runs.
    pub async fn replication_queue(&self, binding: &DrsBinding) -> Result<ReplicationQueue> {
        let request = ReplInfoRequestV2 {
            info_type: repl_info::PENDING_OPERATIONS,
            ..ReplInfoRequestV2::default()
        };
        let ReplInfoReply::PendingOperations(queue) = self.repl_info(binding, &request).await? else {
            return Err(another_answer());
        };
        let queue = queue.unwrap_or_default();
        Ok(ReplicationQueue {
            current_started: queue.current_started.to_system_time(),
            operations: queue.items.into_iter().map(Into::into).collect(),
        })
    }

    /// How far the server is up to date with the changes of each domain controller in `naming_context`.
    pub async fn replication_cursors(
        &self,
        binding: &DrsBinding,
        naming_context: &str,
    ) -> Result<Vec<ReplicationCursor>> {
        let mut request = ReplInfoRequestV2 {
            info_type: repl_info::CURSORS_3_FOR_NC,
            object: Some(naming_context.into()),
            ..ReplInfoRequestV2::default()
        };
        let mut all = Vec::new();
        loop {
            let ReplInfoReply::Cursors(page) = self.repl_info(binding, &request).await? else {
                return Err(another_answer());
            };
            let page = page.unwrap_or_default();
            let is_last = page.items.is_empty() || is_last(request.context, page.context);
            all.extend(page.items.into_iter().map(Into::into));
            check_entries(GET_REPL_INFO, all.len())?;
            if is_last {
                return Ok(all);
            }
            request.context = page.context;
        }
    }

    /// When and where each attribute of an object changed last. `object` is its distinguished name.
    pub async fn attribute_changes(&self, binding: &DrsBinding, object: &str) -> Result<Vec<AttributeChange>> {
        let request = ReplInfoRequestV2 {
            info_type: repl_info::METADATA_2_FOR_OBJECT,
            object: Some(object.into()),
            flags: REPL_INFO_LINKED_ATTRIBUTES,
            ..ReplInfoRequestV2::default()
        };
        let ReplInfoReply::AttributeStamps(stamps) = self.repl_info(binding, &request).await? else {
            return Err(another_answer());
        };
        Ok(stamps.unwrap_or_default().items.into_iter().map(Into::into).collect())
    }

    /// When and where each value of a linked attribute of an object, such as `member`, was added or removed last. Without
    /// an `attribute`, those of all of them. Values that were removed are here for as long as the server keeps them.
    pub async fn value_changes(
        &self,
        binding: &DrsBinding,
        object: &str,
        attribute: Option<&str>,
    ) -> Result<Vec<ValueChange>> {
        let mut request = ReplInfoRequestV2 {
            info_type: repl_info::METADATA_2_FOR_ATTRIBUTE_VALUE,
            object: Some(object.into()),
            attribute: attribute.map(Into::into),
            ..ReplInfoRequestV2::default()
        };
        let mut all = Vec::new();
        loop {
            let ReplInfoReply::ValueStamps(page) = self.repl_info(binding, &request).await? else {
                return Err(another_answer());
            };
            let page = page.unwrap_or_default();
            let is_last = page.items.is_empty() || is_last(request.context, page.context);
            all.extend(page.items.into_iter().map(Into::into));
            check_entries(GET_REPL_INFO, all.len())?;
            if is_last {
                return Ok(all);
            }
            request.context = page.context;
        }
    }

    /// `IDL_DRSReplicaSync`: makes the server replicate `naming_context` from the partner whose DSA GUID is `source`
    /// ([`ReplicationPartner::dsa_guid`]) now. It returns when that is done, or at once with
    /// [`drs_option::ASYNC`](crate::drs_option::ASYNC) in `options`, which may be 0.
    ///
    /// This changes what the server has, and takes time and bandwidth in a large domain. It needs the right "Replication
    /// Synchronization" on the naming context.
    pub async fn replicate(
        &self,
        binding: &DrsBinding,
        naming_context: &str,
        source: Uuid,
        options: u32,
    ) -> Result<()> {
        let (syntax, stub) = self
            .call(OPNUM_REPLICA_SYNC, |s| {
                replica_sync_stub(s, &binding.handle, naming_context, source, options)
            })
            .await?;
        check("IDL_DRSReplicaSync", replica_sync_response(syntax, &stub)?)
    }
}

const GET_REPL_INFO: &str = "IDL_DRSGetReplInfo";

fn another_answer() -> Error {
    Error::Protocol(String::from("IDL_DRSGetReplInfo returned information of another type"))
}

/// Also when the server does not go on: it would send the same page for ever.
fn is_last(context: u32, next: u32) -> bool {
    next == NO_MORE_ENTRIES || next <= context
}
