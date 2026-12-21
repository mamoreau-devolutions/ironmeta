//! What a request would run, for proxy policies: the SQL text of batches and of the system procedures that take
//! text (`sp_executesql`, `sp_prepare`, `sp_cursoropen`, ...), the stored procedures called by name, and the
//! prepared statements run by handle.
//!
//! [`statements`] lists them for one decoded request; [`StatementFilter`] is a [`MessageFilter`] that hands each
//! one to a policy and denies the request when the policy denies any of its statements.
//!
//! The system procedures are recognized by id and by name (`sp_executesql`, `sys.sp_executesql`,
//! `[master].[sys].[sp_executesql]`, in any case), so calling one by name does not hide its text. What the text
//! itself runs (`EXEC`, dynamic SQL inside it) is the policy's to judge.

use ironsql_pdu::packet::PacketType;
use ironsql_pdu::rpc::{ProcId, RpcCall, RpcProc};
use ironsql_pdu::token::ServerMessage;
use ironsql_pdu::types::SqlValue;

use crate::relay::{Content, Direction, Message, MessageFilter, Verdict};

/// How a statement reached the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// An SQL batch.
    Batch,
    /// An RPC to this system procedure.
    Procedure(ProcId),
}

/// One thing a request would run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement<'a> {
    /// SQL text that runs now: a batch, `sp_executesql`, `sp_prepexec`, `sp_cursoropen`, `sp_cursorprepexec`.
    Sql { text: &'a str, via: Via },
    /// SQL text prepared to run later by handle (`sp_prepare`, `sp_cursorprepare`). Denying it here keeps the
    /// handle from existing, so [`Statement::ExecutePrepared`] only runs text the policy allowed.
    Prepare { text: &'a str, via: Via },
    /// A prepared statement run by its handle (`sp_execute`, `sp_cursorexecute`); `None` when the handle is not
    /// an integer.
    ExecutePrepared { handle: Option<i32>, via: Via },
    /// A stored procedure called by name: directly, or through `sp_prepexecrpc`. `name` is as sent (it may be
    /// qualified or bracketed); [`procedure_name`] gives its last part.
    Procedure { name: &'a str },
    /// A system procedure that runs no statement of its own: fetching from or closing a cursor, setting its
    /// options, releasing a handle (`sp_cursorfetch`, `sp_unprepare`, ...).
    Housekeeping(ProcId),
    /// A request whose statement text could not be found (a missing or non-text parameter, or a request that
    /// did not decode). A policy should deny it: [`StatementFilter`] passes it on for the policy to judge.
    Unreadable { via: Option<Via> },
}

/// The statements `content` would run, in order; empty for what is not a request that runs statements (PRELOGIN,
/// login, attention, transaction manager requests, responses...).
pub fn statements<'a>(content: &'a Content) -> Vec<Statement<'a>> {
    match content {
        Content::SqlBatch(batch) => vec![Statement::Sql {
            text: &batch.sql,
            via: Via::Batch,
        }],
        Content::Rpc(request) => request.calls.iter().map(call_statement).collect(),
        _ => Vec::new(),
    }
}

/// The last part of a procedure name, without brackets or quotes, in lower case: `sp_executesql` for
/// `[master].[sys].[SP_EXECUTESQL]`. A number suffix (`proc;1`) is dropped.
pub fn procedure_name(name: &str) -> String {
    let last = last_part(name.trim());
    let last = last.split(';').next().unwrap_or(last);
    let unquoted = last
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .or_else(|| last.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(last);
    unquoted.replace("]]", "]").to_lowercase()
}

/// The text after the last `.` that is not inside brackets or quotes.
fn last_part(name: &str) -> &str {
    let mut start = 0;
    let mut bracket = false;
    let mut quote = false;
    for (index, c) in name.char_indices() {
        match c {
            '[' if !quote => bracket = true,
            ']' if !quote => bracket = false,
            '"' if !bracket => quote = !quote,
            '.' if !bracket && !quote => start = index + 1,
            _ => {}
        }
    }
    name.get(start..).unwrap_or(name).trim()
}

fn system_procedure(name: &str) -> Option<ProcId> {
    let name = procedure_name(name);
    (1..=15).filter_map(ProcId::from_u16).find(|id| id.name() == name)
}

fn call_statement<'a>(call: &'a RpcCall<'_>) -> Statement<'a> {
    let id = match &call.proc {
        RpcProc::Id(id) => *id,
        RpcProc::Name(name) => match system_procedure(name) {
            Some(id) => id,
            None => return Statement::Procedure { name: name.as_ref() },
        },
    };
    let via = Via::Procedure(id);
    // Positions of the statement text (MS-TDS 2.2.6.6; the procedures' documented parameters), and the names a
    // client may give instead.
    let text = |position: usize, name: &str| text_param(call, position, name);
    let unreadable = Statement::Unreadable { via: Some(via) };
    match id {
        ProcId::SpExecuteSql => text(0, "@stmt").map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpPrepExec => text(2, "@stmt").map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpCursorOpen => text(1, "@stmt").map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpCursorPrepExec => text(3, "@stmt").map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpPrepare | ProcId::SpCursorPrepare => {
            text(2, "@stmt").map_or(unreadable, |text| Statement::Prepare { text, via })
        }
        ProcId::SpExecute | ProcId::SpCursorExecute => Statement::ExecutePrepared {
            handle: call.params.first().and_then(|p| match p.value.value() {
                Some(SqlValue::Int(handle)) => Some(*handle),
                _ => None,
            }),
            via,
        },
        ProcId::SpPrepExecRpc => text(1, "@rpccall").map_or(unreadable, |name| Statement::Procedure { name }),
        ProcId::SpCursor
        | ProcId::SpCursorUnprepare
        | ProcId::SpCursorFetch
        | ProcId::SpCursorOption
        | ProcId::SpCursorClose
        | ProcId::SpUnprepare => Statement::Housekeeping(id),
    }
}

/// The text of the parameter called `name`, or else of the unnamed one at `position`.
fn text_param<'a>(call: &'a RpcCall<'_>, position: usize, name: &str) -> Option<&'a str> {
    let param = call
        .params
        .iter()
        .find(|p| p.name.eq_ignore_ascii_case(name))
        .or_else(|| call.params.get(position).filter(|p| p.name.is_empty()))?;
    match param.value.value() {
        Some(SqlValue::String(text)) => Some(text),
        _ => None,
    }
}

/// A policy's answer for one statement.
#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    Allow,
    /// Deny the whole request with this error; nothing of it reaches the server.
    Deny(ServerMessage),
}

/// A [`MessageFilter`] that runs a policy over each statement of each request, and denies the request at the first
/// statement the policy denies. Everything else (login, responses, attentions, SSPI...) is forwarded.
///
/// A batch or RPC request that did not decode reaches the policy as one [`Statement::Unreadable`], so a policy
/// that denies what it cannot read fails closed.
pub struct StatementFilter<P> {
    policy: P,
}

impl<P: FnMut(&Statement<'_>) -> Decision> StatementFilter<P> {
    pub fn new(policy: P) -> Self {
        Self { policy }
    }

    /// The policy back, with whatever it recorded.
    pub fn into_policy(self) -> P {
        self.policy
    }
}

impl<P> core::fmt::Debug for StatementFilter<P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StatementFilter").finish_non_exhaustive()
    }
}

impl<P: FnMut(&Statement<'_>) -> Decision> MessageFilter for StatementFilter<P> {
    fn filter(&mut self, direction: Direction, message: &Message, content: &Content) -> Verdict {
        if direction != Direction::ClientToServer {
            return Verdict::Forward;
        }
        let list = match (message.ty, content) {
            (PacketType::SqlBatch, Content::Other) => vec![Statement::Unreadable { via: Some(Via::Batch) }],
            (PacketType::Rpc, Content::Other) => vec![Statement::Unreadable { via: None }],
            _ => statements(content),
        };
        for statement in &list {
            if let Decision::Deny(error) = (self.policy)(statement) {
                return Verdict::Deny(error);
            }
        }
        Verdict::Forward
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use ironsql_pdu::rpc::{RpcParam, RpcRequest};
    use ironsql_pdu::sql_batch::SqlBatch;

    use super::*;

    fn rpc(calls: Vec<RpcCall<'static>>) -> Content {
        Content::Rpc(RpcRequest {
            headers: Default::default(),
            calls,
        })
    }

    fn call(proc: RpcProc<'static>, params: Vec<RpcParam>) -> RpcCall<'static> {
        let mut call = RpcCall::new(proc);
        call.params = params;
        call
    }

    fn positional(value: impl Into<SqlValue>) -> RpcParam {
        RpcParam::new("", value)
    }

    #[test]
    fn names() {
        assert_eq!(procedure_name("[master].[sys].[SP_EXECUTESQL]"), "sp_executesql");
        assert_eq!(procedure_name("sys.sp_prepare"), "sp_prepare");
        assert_eq!(procedure_name("\"dbo\".\"a.b\""), "a.b");
        assert_eq!(procedure_name("[a]]b]"), "a]b");
        assert_eq!(procedure_name("dbo.proc;1"), "proc");
        assert_eq!(system_procedure("Master..Sp_ExecuteSql"), Some(ProcId::SpExecuteSql));
        assert_eq!(system_procedure("dbo.my_proc"), None);
    }

    #[test]
    fn batches_and_rpcs() {
        let batch = Content::SqlBatch(SqlBatch {
            headers: Default::default(),
            sql: Cow::Borrowed("SELECT 1"),
        });
        assert_eq!(
            statements(&batch),
            [Statement::Sql {
                text: "SELECT 1",
                via: Via::Batch
            }]
        );

        let request = rpc(vec![
            call(
                RpcProc::Id(ProcId::SpExecuteSql),
                vec![
                    positional("SELECT @P1"),
                    positional("@P1 int"),
                    RpcParam::new("@P1", 1i32),
                ],
            ),
            // By name, with named parameters.
            call(
                RpcProc::Name(Cow::Borrowed("sys.SP_PREPARE")),
                vec![
                    RpcParam::new("@handle", SqlValue::Null),
                    RpcParam::new("@params", ""),
                    RpcParam::new("@stmt", "DELETE FROM t"),
                ],
            ),
            call(RpcProc::Id(ProcId::SpExecute), vec![positional(7i32)]),
            call(
                RpcProc::Id(ProcId::SpCursorPrepExec),
                vec![
                    positional(SqlValue::Null),
                    positional(SqlValue::Null),
                    positional(""),
                    positional("SELECT 2"),
                ],
            ),
            call(
                RpcProc::Id(ProcId::SpPrepExecRpc),
                vec![positional(SqlValue::Null), positional("dbo.p")],
            ),
            call(RpcProc::Name(Cow::Borrowed("[dbo].[p]")), Vec::new()),
            call(RpcProc::Id(ProcId::SpUnprepare), vec![positional(7i32)]),
            call(RpcProc::Id(ProcId::SpExecuteSql), vec![positional(5i32)]),
        ]);
        let via = Via::Procedure;
        assert_eq!(
            statements(&request),
            [
                Statement::Sql {
                    text: "SELECT @P1",
                    via: via(ProcId::SpExecuteSql)
                },
                Statement::Prepare {
                    text: "DELETE FROM t",
                    via: via(ProcId::SpPrepare)
                },
                Statement::ExecutePrepared {
                    handle: Some(7),
                    via: via(ProcId::SpExecute)
                },
                Statement::Sql {
                    text: "SELECT 2",
                    via: via(ProcId::SpCursorPrepExec)
                },
                Statement::Procedure { name: "dbo.p" },
                Statement::Procedure { name: "[dbo].[p]" },
                Statement::Housekeeping(ProcId::SpUnprepare),
                Statement::Unreadable {
                    via: Some(via(ProcId::SpExecuteSql))
                },
            ]
        );
    }

    #[test]
    fn filter_denies_the_request_and_fails_closed() {
        let error = ServerMessage {
            number: 50000,
            state: 1,
            class: 16,
            message: "denied".to_owned(),
            server: String::new(),
            procedure: String::new(),
            line: 1,
        };
        let mut seen = Vec::new();
        let mut filter = StatementFilter::new(|statement: &Statement<'_>| {
            seen.push(format!("{statement:?}"));
            match statement {
                Statement::Sql { text, .. } if text.contains("DROP") => Decision::Deny(error.clone()),
                Statement::Unreadable { .. } => Decision::Deny(error.clone()),
                _ => Decision::Allow,
            }
        });
        let message = Message::new(PacketType::Rpc, Vec::new());
        let allowed = rpc(vec![call(
            RpcProc::Name(Cow::Borrowed("sp_executesql")),
            vec![positional("SELECT 1")],
        )]);
        assert_eq!(
            filter.filter(Direction::ClientToServer, &message, &allowed),
            Verdict::Forward
        );
        let denied = rpc(vec![call(
            RpcProc::Name(Cow::Borrowed("master.sys.sp_executesql")),
            vec![positional("DROP TABLE t")],
        )]);
        assert!(matches!(
            filter.filter(Direction::ClientToServer, &message, &denied),
            Verdict::Deny(_)
        ));
        assert!(matches!(
            filter.filter(Direction::ClientToServer, &message, &Content::Other),
            Verdict::Deny(_)
        ));
        // Responses are not requests.
        assert_eq!(
            filter.filter(Direction::ServerToClient, &message, &Content::Response),
            Verdict::Forward
        );
        let _ = filter.into_policy();
        assert_eq!(seen.len(), 3);
    }
}
