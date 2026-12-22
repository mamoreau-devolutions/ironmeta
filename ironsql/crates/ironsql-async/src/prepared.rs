//! Prepared statements (`sp_prepexec`, `sp_execute`, `sp_unprepare`).

use std::sync::atomic::{AtomicU64, Ordering};

use ironsql_core::encode_vec;
use ironsql_pdu::packet::PacketType;
use ironsql_pdu::params::{ToSql, statement_params};
use ironsql_pdu::rpc::{ParamValue, ProcId, RpcCall, RpcParam, RpcProc, RpcRequest};
use ironsql_pdu::types::{DataType, SqlValue, TypeInfo, TypeLength};

use crate::Result;
use crate::client::{Client, QueryStream, Results};

/// Name of the handle parameter of `sp_prepexec`.
pub(crate) const HANDLE_PARAM: &str = "@handle";

/// A statement that is prepared on the server the first time it runs on a connection.
///
/// Parameters are referenced as `@P1`, `@P2`, ... Creating a statement does not contact the server; the first
/// execution on a connection prepares and runs it in one round trip (`sp_prepexec`), later executions only send
/// the handle and the parameters (`sp_execute`). When the parameter types change, it is prepared again. With
/// Always Encrypted, statements run with `sp_executesql` instead, which encrypts their parameters.
#[derive(Debug, Clone)]
pub struct Statement {
    id: u64,
    sql: String,
}

impl Statement {
    /// A statement to run on any connection; [`Client::prepare`] does the same.
    pub fn new(sql: impl Into<String>) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            sql: sql.into(),
        }
    }

    pub fn sql(&self) -> &str {
        &self.sql
    }
}

impl Client {
    /// Creates a statement to run with [`Client::query_prepared`] or [`Client::query_prepared_stream`].
    pub fn prepare(&self, sql: impl Into<String>) -> Statement {
        Statement::new(sql)
    }

    /// `true` when `statement` holds a prepared plan on this connection. The handle comes at the end of the
    /// response that prepared it: a stream still open (or dropped) has not read it yet.
    pub fn is_prepared(&self, statement: &Statement) -> bool {
        self.prepared.contains_key(&statement.id)
    }

    /// Runs a prepared statement, preparing it on this connection first if needed, and reads its whole response.
    pub async fn query_prepared(&mut self, statement: &Statement, params: &[&dyn ToSql]) -> Result<Results> {
        self.query_prepared_stream(statement, params)
            .await?
            .into_results()
            .await
    }

    /// Like [`Client::query_prepared`], but the response is read as it arrives.
    pub async fn query_prepared_stream(
        &mut self,
        statement: &Statement,
        params: &[&dyn ToSql],
    ) -> Result<QueryStream<'_>> {
        if self.config().column_encryption.is_some() && self.connection_info().column_encryption_version() > 0 {
            return self.query_stream(&statement.sql, params).await;
        }
        // The handle of the previous run comes after its rows: read it before deciding to prepare again.
        self.prepare_request().await?;
        let (declarations, values) = statement_params(params);
        let mut calls = Vec::with_capacity(2);
        match self.prepared.get(&statement.id).cloned() {
            Some((handle, prepared)) if prepared == declarations => {
                let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecute));
                call.params.push(RpcParam::new("", handle));
                call.params.extend(values);
                calls.push(call);
            }
            stale => {
                if let Some((handle, _)) = stale {
                    // The parameter types changed: drop the old plan in the same request.
                    calls.push(unprepare_call(handle));
                    self.prepared.remove(&statement.id);
                }
                let mut call = RpcCall::new(RpcProc::Id(ProcId::SpPrepExec));
                call.params.push(RpcParam::output(
                    HANDLE_PARAM,
                    ParamValue::Typed {
                        type_info: TypeInfo::new(DataType::IntN, TypeLength::Byte(4)),
                        value: SqlValue::Null,
                    },
                ));
                call.params.push(RpcParam::new("", declarations.clone()));
                call.params.push(RpcParam::new("", statement.sql.clone()));
                call.params.extend(values);
                calls.push(call);
                self.next_prepare = Some((statement.id, declarations));
            }
        }
        let payload = encode_vec(&RpcRequest {
            headers: self.request_headers(),
            calls,
        });
        let payload = match payload {
            Ok(payload) => payload,
            Err(error) => {
                self.next_prepare = None;
                return Err(error.into());
            }
        };
        self.start(PacketType::Rpc, &payload).await
    }

    /// Releases the statement's plan on this connection, if it was prepared here.
    pub async fn unprepare(&mut self, statement: &Statement) -> Result<()> {
        // Before looking for the handle: a new connection, or a reset, leaves nothing to release.
        self.prepare_request().await?;
        let Some((handle, _)) = self.prepared.remove(&statement.id) else {
            return Ok(());
        };
        self.rpc(unprepare_call(handle)).await.map(|_| ())
    }
}

fn unprepare_call(handle: i32) -> RpcCall<'static> {
    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpUnprepare));
    call.params.push(RpcParam::new("", handle));
    call
}
