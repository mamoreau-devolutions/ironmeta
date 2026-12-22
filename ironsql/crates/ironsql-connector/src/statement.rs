//! What a request would run, for proxy policies: the SQL text of batches and of the system procedures that take
//! text (`sp_executesql`, `sp_prepare`, `sp_cursoropen`, ...), the stored procedures called by name, and the
//! prepared statements run by handle.
//!
//! [`statements`] lists them for one decoded request; [`StatementFilter`] is a [`MessageFilter`] that hands each
//! one to a policy and denies the request when the policy denies any of its statements.
//!
//! The system procedures are recognized by id and by name (`sp_executesql`, `sys.sp_executesql`,
//! `[master].[sys].[sp_executesql]`, in any case or width), so calling one by name does not hide its text. A name
//! that may be one of them under the server's collation is [`Statement::Unreadable`]. Their text is found by
//! position, as SQL Server does: it ignores the names given to their parameters. What the text itself runs
//! (`EXEC`, dynamic SQL inside it) is the policy's to judge.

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
    /// A request whose statement text could not be found (a missing or non-text parameter, a procedure name that the
    /// server's collation may take for a system procedure's, a request that did not decode), or that has only pieces of
    /// one (`sp_cursor`, which changes rows). A policy should deny it: [`StatementFilter`] passes it on for the policy to
    /// judge.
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
/// `[master].[sys].[SP_EXECUTESQL]`. A number suffix (`proc;1`) is dropped, and so are trailing blanks, even inside
/// brackets: SQL Server ignores them when it compares names.
pub fn procedure_name(name: &str) -> String {
    let mut chars = name.chars().peekable();
    loop {
        while chars.next_if(|c| c.is_whitespace()).is_some() {}
        let mut part = String::new();
        let close = match chars.peek() {
            Some('[') => Some(']'),
            Some('"') => Some('"'),
            _ => None,
        };
        if let Some(close) = close {
            chars.next();
            while let Some(c) = chars.next() {
                // A doubled closing delimiter stands for itself.
                if c == close && chars.next_if_eq(&close).is_none() {
                    break;
                }
                part.push(c);
            }
        }
        // The rest of an unquoted part; nothing is expected after a quoted one.
        while let Some(c) = chars.next_if(|&c| c != '.' && c != ';') {
            if close.is_none() {
                part.push(c);
            }
        }
        if chars.next() != Some('.') {
            return part.trim_end().to_lowercase();
        }
    }
}

/// What a procedure name is to the policy.
enum Name {
    System(ProcId),
    /// It has characters that some collations ignore, or take for others, and may be this procedure's.
    MaybeSystem(ProcId),
    Other,
}

/// Recognizes a system procedure by name, as SQL Server's collations compare names: case and width do not count
/// (`\u{FF53}p_executesql` is `sp_executesql`). Whether other characters count depends on the server's collation
/// (`sp_execute\u{200D}sql` runs with SQL_Latin1_General_CP1_CI_AS, `sp_ex\u{E9}cutesql` with an accent-insensitive
/// one), which the filter does not know.
fn system_procedure(name: &str) -> Name {
    let name: Vec<char> = procedure_name(name)
        .chars()
        .map(|c| match c {
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(u32::from(c) - 0xFEE0).unwrap_or(c).to_ascii_lowercase(),
            '\u{3000}' => ' ',
            _ => c,
        })
        .collect();
    let end = name.iter().rposition(|&c| c != ' ').map_or(0, |last| last + 1);
    let name = name.get(..end).unwrap_or(&name);
    let mut ids = (1..=15).filter_map(ProcId::from_u16);
    if let Some(id) = ids.clone().find(|id| id.name().chars().eq(name.iter().copied())) {
        return Name::System(id);
    }
    if name.iter().all(char::is_ascii) {
        return Name::Other;
    }
    ids.find(|id| may_match(name, id.name().as_bytes()))
        .map_or(Name::Other, Name::MaybeSystem)
}

/// `true` when `name` may equal the ASCII name `target` under some collation: a character out of ASCII may have no
/// weight, or that of an ASCII character, except for ideographs, kana and hangul.
fn may_match(name: &[char], target: &[u8]) -> bool {
    // The lengths of `target`'s prefixes that what was read of `name` may equal.
    let mut reached = vec![false; target.len() + 1];
    reached[0] = true;
    for &c in name {
        let ideograph = matches!(c, '\u{3041}'..='\u{3096}' | '\u{30A1}'..='\u{30FA}' | '\u{4E00}'..='\u{9FA5}' | '\u{AC00}'..='\u{D7A3}');
        if ideograph {
            return false;
        }
        for len in (0..reached.len()).rev() {
            let previous = len.checked_sub(1).is_some_and(|previous| reached[previous]);
            reached[len] = if c.is_ascii() {
                previous && len.checked_sub(1).and_then(|i| target.get(i)).copied().map(char::from) == Some(c)
            } else {
                reached[len] || previous
            };
        }
    }
    reached[target.len()]
}

fn call_statement<'a>(call: &'a RpcCall<'_>) -> Statement<'a> {
    let id = match &call.proc {
        RpcProc::Id(id) => *id,
        RpcProc::Name(name) => match system_procedure(name) {
            Name::System(id) => id,
            Name::MaybeSystem(id) => {
                return Statement::Unreadable {
                    via: Some(Via::Procedure(id)),
                };
            }
            Name::Other => return Statement::Procedure { name: name.as_ref() },
        },
    };
    let via = Via::Procedure(id);
    // Positions of the statement text (MS-TDS 2.2.6.6; the procedures' documented parameters). SQL Server goes by
    // position whatever the names given: with `sp_executesql`, a parameter named `@stmt` is one of the statement's own.
    let text = |position: usize| match call.params.get(position)?.value.value() {
        Some(SqlValue::String(text)) => Some(text.as_str()),
        _ => None,
    };
    let unreadable = Statement::Unreadable { via: Some(via) };
    match id {
        ProcId::SpExecuteSql => text(0).map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpPrepExec => text(2).map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpCursorOpen => text(1).map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpCursorPrepExec => text(3).map_or(unreadable, |text| Statement::Sql { text, via }),
        ProcId::SpPrepare | ProcId::SpCursorPrepare => {
            text(2).map_or(unreadable, |text| Statement::Prepare { text, via })
        }
        ProcId::SpExecute | ProcId::SpCursorExecute => Statement::ExecutePrepared {
            handle: call.params.first().and_then(|p| match p.value.value() {
                Some(SqlValue::Int(handle)) => Some(*handle),
                _ => None,
            }),
            via,
        },
        // The text for a system procedure would be in the parameters of that one.
        ProcId::SpPrepExecRpc => match text(1) {
            Some(name) if matches!(system_procedure(name), Name::Other) => Statement::Procedure { name },
            _ => unreadable,
        },
        // It changes rows, with pieces of statements.
        ProcId::SpCursor => unreadable,
        ProcId::SpCursorUnprepare
        | ProcId::SpCursorFetch
        | ProcId::SpCursorOption
        | ProcId::SpCursorClose
        | ProcId::SpUnprepare => Statement::Housekeeping(id),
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
        assert_eq!(procedure_name("[a]].b]"), "a].b");
        assert_eq!(procedure_name("[proc;1];2"), "proc;1");
        assert!(matches!(
            system_procedure("Master..Sp_ExecuteSql"),
            Name::System(ProcId::SpExecuteSql)
        ));
        assert!(matches!(system_procedure("dbo.my_proc"), Name::Other));
    }

    /// Names SQL Server runs `sp_executesql` for (checked on SQL Server 2022): none may pass for a procedure of the
    /// user's.
    #[test]
    fn disguised_system_procedures() {
        let statement = |name: &'static str| {
            let request = rpc(vec![call(
                RpcProc::Name(Cow::Borrowed(name)),
                vec![positional("DROP TABLE t")],
            )]);
            format!("{:?}", statements(&request))
        };
        for name in [
            "[sp_executesql ]",
            "[sys].[sp_executesql  ]",
            "[sp_executesql];1",
            "...sp_executesql",
            "\u{FF33}p_executesql",
        ] {
            assert!(statement(name).starts_with("[Sql { text: \"DROP TABLE t\""), "{name}");
        }
        for name in ["sp_execute\u{200D}sql", "sp_e\u{FDD0}xecutesql", "[sp_\u{E9}xecutesql]"] {
            assert!(statement(name).starts_with("[Unreadable"), "{name}");
        }
        for name in [
            "dbo.sp_ex\u{E9}cution",
            "\u{53D6}\u{5F97}_\u{30C6}\u{30B9}",
            "caf\u{E9}",
        ] {
            assert!(statement(name).starts_with("[Procedure"), "{name}");
        }
    }

    /// SQL Server takes the statement by position, whatever the parameters are called.
    #[test]
    fn statement_text_goes_by_position() {
        let request = rpc(vec![
            // `@stmt` is a parameter of the statement.
            call(
                RpcProc::Id(ProcId::SpExecuteSql),
                vec![
                    positional("DROP TABLE t"),
                    positional("@stmt nvarchar(20)"),
                    RpcParam::new("@stmt", "SELECT 1"),
                ],
            ),
            call(
                RpcProc::Id(ProcId::SpExecuteSql),
                vec![RpcParam::new("@statement", "DROP TABLE t")],
            ),
            call(
                RpcProc::Id(ProcId::SpPrepExec),
                vec![
                    positional(SqlValue::Null),
                    positional("@stmt nvarchar(20)"),
                    positional("DROP TABLE t"),
                    RpcParam::new("@stmt", "SELECT 1"),
                ],
            ),
        ]);
        let found = statements(&request);
        assert_eq!(found.len(), 3);
        for statement in found {
            assert!(
                matches!(
                    statement,
                    Statement::Sql {
                        text: "DROP TABLE t",
                        ..
                    }
                ),
                "{statement:?}"
            );
        }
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

    /// What may change data says so, or says that it cannot be read.
    #[test]
    fn nothing_runs_as_housekeeping() {
        let prepexecrpc = |name: &'static str| {
            call(
                RpcProc::Id(ProcId::SpPrepExecRpc),
                vec![positional(SqlValue::Null), positional(name), positional("DROP TABLE t")],
            )
        };
        let request = rpc(vec![
            call(
                RpcProc::Id(ProcId::SpCursor),
                vec![
                    positional(1i32),
                    positional(1i32),
                    positional(1i32),
                    positional("t"),
                    positional("SET c = 1"),
                ],
            ),
            prepexecrpc("sp_executesql"),
            prepexecrpc("sys.sp_execute\u{200D}sql"),
        ]);
        let unreadable = |id| Statement::Unreadable {
            via: Some(Via::Procedure(id)),
        };
        assert_eq!(
            statements(&request),
            [
                unreadable(ProcId::SpCursor),
                unreadable(ProcId::SpPrepExecRpc),
                unreadable(ProcId::SpPrepExecRpc),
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
