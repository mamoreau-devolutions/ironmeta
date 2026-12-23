//! The srvsvc client against a srvsvc implemented on the test server of ironmsrpc-server: the request stubs as
//! the server decodes them, the responses as the client decodes them, paging through resume handles, share
//! administration, and NTLM with packet privacy in NDR20 and NDR64.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ironmsrpc_connector::{AuthPackage, BindConfig, Credentials};
use ironmsrpc_ndr::{DecodeError, NdrDecoder, NdrEncoder, NdrSyntax, WideString};
use ironmsrpc_pdu::{AuthLevel, SyntaxId, status};
use ironmsrpc_server::{CallInfo, ConnectionConfig, Server, Service, Services, SspiAuthenticator, User};
use ironmsrpc_srvs::{
    NewShare, OPNUM_FILE_CLOSE, OPNUM_REMOTE_TOD, OPNUM_SERVER_GET_INFO, OPNUM_SESSION_DEL, OPNUM_SESSION_ENUM,
    OPNUM_SHARE_ADD, OPNUM_SHARE_DEL, OPNUM_SHARE_ENUM, OPNUM_SHARE_GET_INFO, OPNUM_SHARE_SET_INFO, SRVSVC,
    ServerInfo101, ServerInfoUnion, SessionEnumStruct, SessionEnumUnion, SessionInfo10, SessionInfo10Container,
    ShareEnumStruct, ShareEnumUnion, ShareInfo1, ShareInfo1Container, ShareInfo2, ShareInfo2Container, ShareInfo502,
    ShareInfo502Container, ShareInfoUnion, ShareInfoUpdate, SrvsClient, TimeOfDay, UNLIMITED_USES, error, share_type,
};
use ironmsrpc_tokio::{Error, RpcClient, sspi_binder};

/// Entries per page of the enumerations.
const PAGE: usize = 2;

fn wide(s: &str) -> Option<WideString> {
    Some(WideString(s.to_owned()))
}

fn text(s: Option<WideString>) -> String {
    s.map(|s| s.0).unwrap_or_default()
}

struct Srvsvc {
    shares: Mutex<Vec<ShareInfo502>>,
    enum_calls: AtomicUsize,
    /// `NetrShareEnum` gives its first page again and again.
    stuck: AtomicBool,
    /// `NetrShareEnum` is refused.
    is_closed: AtomicBool,
}

impl Srvsvc {
    fn new() -> Self {
        let share = |name: &str, share_type: u32, remark: &str, path: &str| ShareInfo502 {
            netname: wide(name),
            share_type,
            remark: wide(remark),
            permissions: 0,
            max_uses: u32::MAX,
            current_uses: 1,
            path: wide(path),
            passwd: None,
            security_descriptor_length: 0,
            security_descriptor: None,
        };
        Self {
            shares: Mutex::new(vec![
                share(
                    "ADMIN$",
                    share_type::DISKTREE | share_type::SPECIAL,
                    "Remote Admin",
                    "C:\\Windows",
                ),
                share(
                    "C$",
                    share_type::DISKTREE | share_type::SPECIAL,
                    "Default share",
                    "C:\\",
                ),
                share("IPC$", share_type::IPC | share_type::SPECIAL, "Remote IPC", ""),
                share("data", share_type::DISKTREE, "Team data", "D:\\data"),
                share("print", share_type::PRINTQ, "Printer", ""),
            ]),
            enum_calls: AtomicUsize::new(0),
            stuck: AtomicBool::new(false),
            is_closed: AtomicBool::new(false),
        }
    }

    /// The page from `resume`, and the next resume handle when more follow.
    fn page<T: Clone>(entries: &[T], resume: Option<u32>) -> (Vec<T>, Option<u32>, u32) {
        let start = resume.unwrap_or(0) as usize;
        let page: Vec<T> = entries.iter().skip(start).take(PAGE).cloned().collect();
        let next = start + page.len();
        if next < entries.len() {
            (page, Some(u32::try_from(next).unwrap()), error::MORE_DATA)
        } else {
            (page, Some(0), error::SUCCESS)
        }
    }

    fn share_enum(&self, syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        self.enum_calls.fetch_add(1, Ordering::SeqCst);
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let request: ShareEnumStruct = d.read_value()?;
        let _max_length: u32 = d.read_value()?;
        let mut resume: Option<u32> = d.read_value()?;
        if self.is_closed.load(Ordering::SeqCst) {
            // The structure goes back as it came.
            let mut e = NdrEncoder::new(syntax);
            e.write_value(&request).unwrap();
            e.write_value(&0u32).unwrap();
            e.write_value(&resume).unwrap();
            e.write_value(&error::ACCESS_DENIED).unwrap();
            return Ok(e.into_inner());
        }
        let stuck = self.stuck.load(Ordering::SeqCst);
        if stuck {
            resume = Some(0);
        }
        let shares = self.shares.lock().unwrap().clone();
        let total = u32::try_from(shares.len()).unwrap();
        let (page, mut next, result) = Self::page(&shares, resume);
        if stuck {
            next = Some(0);
        }
        let count = u32::try_from(page.len()).unwrap();
        let share_info = match request.share_info {
            ShareEnumUnion::Level2(_) => ShareEnumUnion::Level2(Some(ShareInfo2Container {
                entries_read: count,
                buffer: Some(page.into_iter().map(level2).collect()),
            })),
            ShareEnumUnion::Level502(_) => ShareEnumUnion::Level502(Some(ShareInfo502Container {
                entries_read: count,
                buffer: Some(page),
            })),
            ShareEnumUnion::Level1(_) => ShareEnumUnion::Level1(Some(ShareInfo1Container {
                entries_read: count,
                buffer: Some(page.into_iter().map(level1).collect()),
            })),
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&ShareEnumStruct {
            level: request.level,
            share_info,
        })
        .unwrap();
        e.write_value(&total).unwrap();
        e.write_value(&next).unwrap();
        e.write_value(&result).unwrap();
        Ok(e.into_inner())
    }

    fn find(&self, name: &str) -> Option<ShareInfo502> {
        let shares = self.shares.lock().unwrap();
        shares
            .iter()
            .find(|s| text(s.netname.clone()).eq_ignore_ascii_case(name))
            .cloned()
    }

    fn share_get_info(&self, syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let name: WideString = d.read_value()?;
        let level: u32 = d.read_value()?;
        let mut e = NdrEncoder::new(syntax);
        match (self.find(&name.0), level) {
            (Some(share), 2) => e.write_value(&ShareInfoUnion::Level2(Some(level2(share)))).unwrap(),
            (Some(share), 502) => e.write_value(&ShareInfoUnion::Level502(Some(share))).unwrap(),
            (Some(share), 1) => e.write_value(&ShareInfoUnion::Level1(Some(level1(share)))).unwrap(),
            (Some(_), _) => {
                e.write_value(&ShareInfoUnion::Level1(None)).unwrap();
                e.write_value(&error::INVALID_LEVEL).unwrap();
                return Ok(e.into_inner());
            }
            (None, _) => {
                e.write_value(&ShareInfoUnion::Level1(None)).unwrap();
                e.write_value(&error::NET_NAME_NOT_FOUND).unwrap();
                return Ok(e.into_inner());
            }
        }
        e.write_value(&error::SUCCESS).unwrap();
        Ok(e.into_inner())
    }

    fn share_add(&self, syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let _level: u32 = d.read_value()?;
        let info: ShareInfoUnion = d.read_value()?;
        let _parm_err: Option<u32> = d.read_value()?;
        let share = match info {
            ShareInfoUnion::Level2(Some(share)) => ShareInfo502 {
                netname: share.netname,
                share_type: share.share_type,
                remark: share.remark,
                permissions: share.permissions,
                max_uses: share.max_uses,
                current_uses: share.current_uses,
                path: share.path,
                ..ShareInfo502::default()
            },
            ShareInfoUnion::Level502(Some(share)) => share,
            _ => return Ok(parm_err_response(syntax, error::INVALID_LEVEL)),
        };
        assert_eq!(share.share_type, share_type::DISKTREE);
        assert_descriptor(share.security_descriptor_length, share.security_descriptor.as_deref());
        let result = if self.find(&text(share.netname.clone())).is_some() {
            error::DUPLICATE_SHARE
        } else {
            self.shares.lock().unwrap().push(share);
            error::SUCCESS
        };
        Ok(parm_err_response(syntax, result))
    }

    fn share_set_info(&self, syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let name: WideString = d.read_value()?;
        let _level: u32 = d.read_value()?;
        let update: ShareInfoUpdate = d.read_value()?;
        let _parm_err: Option<u32> = d.read_value()?;
        let mut shares = self.shares.lock().unwrap();
        let result = match shares
            .iter_mut()
            .find(|s| text(s.netname.clone()).eq_ignore_ascii_case(&name.0))
        {
            Some(share) => {
                match update {
                    ShareInfoUpdate::Remark(info) => share.remark = info.and_then(|i| i.remark),
                    ShareInfoUpdate::MaxUses(info) => share.max_uses = info.unwrap().max_uses,
                    ShareInfoUpdate::Security(info) => {
                        let info = info.unwrap();
                        assert_descriptor(info.security_descriptor_length, info.security_descriptor.as_deref());
                        share.security_descriptor_length = info.security_descriptor_length;
                        share.security_descriptor = info.security_descriptor;
                    }
                }
                error::SUCCESS
            }
            None => error::NET_NAME_NOT_FOUND,
        };
        Ok(parm_err_response(syntax, result))
    }

    fn share_del(&self, syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let name: WideString = d.read_value()?;
        let _reserved: u32 = d.read_value()?;
        let mut shares = self.shares.lock().unwrap();
        let before = shares.len();
        shares.retain(|s| !text(s.netname.clone()).eq_ignore_ascii_case(&name.0));
        let result = if shares.len() < before {
            error::SUCCESS
        } else {
            error::NET_NAME_NOT_FOUND
        };
        Ok(ironmsrpc_ndr::encode(syntax, &result).unwrap())
    }

    fn session_enum(call: &CallInfo<'_>, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(call.syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let client: Option<WideString> = d.read_value()?;
        let user: Option<WideString> = d.read_value()?;
        let request: SessionEnumStruct = d.read_value()?;
        let _max_length: u32 = d.read_value()?;
        let resume: Option<u32> = d.read_value()?;
        let mut e = NdrEncoder::new(call.syntax);
        if request.level != 10 {
            e.write_value(&SessionEnumStruct {
                level: request.level,
                session_info: SessionEnumUnion::Level10(None),
            })
            .unwrap();
            e.write_value(&0u32).unwrap();
            e.write_value(&None::<u32>).unwrap();
            e.write_value(&error::INVALID_LEVEL).unwrap();
            return Ok(e.into_inner());
        }
        // Three sessions, the caller's first (its name as the authenticated client).
        let caller = call
            .client
            .unwrap_or_default()
            .rsplit('\\')
            .next()
            .unwrap_or_default()
            .to_owned();
        let sessions: Vec<SessionInfo10> = [
            ("\\\\10.0.0.5", caller.as_str()),
            ("\\\\10.0.0.6", "bob"),
            ("\\\\10.0.0.7", "carol"),
        ]
        .iter()
        .enumerate()
        .map(|(i, (cname, username))| SessionInfo10 {
            cname: wide(cname),
            username: wide(username),
            time: 60 * u32::try_from(i + 1).unwrap(),
            idle_time: 5,
        })
        .filter(|s| client.as_ref().is_none_or(|c| s.cname == Some(c.clone())))
        .filter(|s| user.as_ref().is_none_or(|u| s.username == Some(u.clone())))
        .collect();
        let total = u32::try_from(sessions.len()).unwrap();
        let (page, next, result) = Self::page(&sessions, resume);
        e.write_value(&SessionEnumStruct {
            level: 10,
            session_info: SessionEnumUnion::Level10(Some(SessionInfo10Container {
                entries_read: u32::try_from(page.len()).unwrap(),
                buffer: Some(page),
            })),
        })
        .unwrap();
        e.write_value(&total).unwrap();
        e.write_value(&next).unwrap();
        e.write_value(&result).unwrap();
        Ok(e.into_inner())
    }

    fn server_get_info(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let level: u32 = d.read_value()?;
        let mut e = NdrEncoder::new(syntax);
        if level == 101 {
            let info = ServerInfo101 {
                platform_id: 500,
                name: wide("TESTSERVER"),
                version_major: 10,
                version_minor: 0,
                server_type: 0x0000_9003,
                comment: wide("ironmsrpc test server"),
            };
            e.write_value(&ServerInfoUnion::Level101(Some(info))).unwrap();
            e.write_value(&error::SUCCESS).unwrap();
        } else {
            e.write_value(&ServerInfoUnion::Level101(None)).unwrap();
            e.write_value(&error::INVALID_LEVEL).unwrap();
        }
        Ok(e.into_inner())
    }

    fn remote_tod(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let tod = TimeOfDay {
            elapsed: 1_798_000_000,
            msecs: 0,
            hours: 12,
            mins: 30,
            secs: 15,
            hunds: 0,
            timezone: 300,
            tinterval: 310,
            day: 21,
            month: 12,
            year: 2026,
            weekday: 1,
        };
        let mut e = NdrEncoder::new(syntax);
        e.write_value(&Some(tod)).unwrap();
        e.write_value(&error::SUCCESS).unwrap();
        Ok(e.into_inner())
    }
}

fn level1(s: ShareInfo502) -> ShareInfo1 {
    ShareInfo1 {
        netname: s.netname,
        share_type: s.share_type,
        remark: s.remark,
    }
}

fn level2(s: ShareInfo502) -> ShareInfo2 {
    ShareInfo2 {
        netname: s.netname,
        share_type: s.share_type,
        remark: s.remark,
        permissions: s.permissions,
        max_uses: s.max_uses,
        current_uses: s.current_uses,
        path: s.path,
        passwd: s.passwd,
    }
}

fn assert_descriptor(length: u32, descriptor: Option<&[u8]>) {
    assert_eq!(length as usize, descriptor.unwrap_or_default().len());
}

/// The response of `NetrShareAdd` and `NetrShareSetInfo`: `ParmErr`, then the Win32 error.
fn parm_err_response(syntax: NdrSyntax, result: u32) -> Vec<u8> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&(result != error::SUCCESS).then_some(0u32)).unwrap();
    e.write_value(&result).unwrap();
    e.into_inner()
}

impl Srvsvc {
    /// Only the file 7 is open.
    fn file_close(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let id: u32 = d.read_value()?;
        Ok(status_only(syntax, if id == 7 { 0 } else { error::FILE_ID_NOT_FOUND }))
    }

    /// Only bob's session, from `\\10.0.0.6`, is found.
    fn session_del(syntax: NdrSyntax, stub: &[u8]) -> Result<Vec<u8>, DecodeError> {
        let mut d = NdrDecoder::new(syntax, stub);
        let _server: Option<WideString> = d.read_value()?;
        let client: Option<WideString> = d.read_value()?;
        let user: Option<WideString> = d.read_value()?;
        let found = client.is_none_or(|c| c.0 == r"\\10.0.0.6") && user.is_none_or(|u| u.0 == "bob");
        Ok(status_only(
            syntax,
            if found { 0 } else { error::CLIENT_NAME_NOT_FOUND },
        ))
    }
}

fn status_only(syntax: NdrSyntax, status: u32) -> Vec<u8> {
    let mut e = NdrEncoder::new(syntax);
    e.write_value(&status).unwrap();
    e.into_inner()
}

impl Service for Srvsvc {
    fn interface(&self) -> SyntaxId {
        SRVSVC
    }

    fn call(&self, call: &CallInfo<'_>, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, u32> {
        let syntax = call.syntax;
        let result = match opnum {
            OPNUM_SHARE_ENUM => self.share_enum(syntax, stub),
            OPNUM_SHARE_GET_INFO => self.share_get_info(syntax, stub),
            OPNUM_SHARE_ADD => self.share_add(syntax, stub),
            OPNUM_SHARE_SET_INFO => self.share_set_info(syntax, stub),
            OPNUM_SHARE_DEL => self.share_del(syntax, stub),
            OPNUM_SESSION_ENUM => Self::session_enum(call, stub),
            OPNUM_FILE_CLOSE => Self::file_close(syntax, stub),
            OPNUM_SESSION_DEL => Self::session_del(syntax, stub),
            OPNUM_SERVER_GET_INFO => Self::server_get_info(syntax, stub),
            OPNUM_REMOTE_TOD => Self::remote_tod(syntax, stub),
            _ => return Err(status::NCA_S_OP_RNG_ERROR),
        };
        result.map_err(|_| status::RPC_X_BAD_STUB_DATA)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn srvsvc_against_the_test_server() {
    let srvsvc = Arc::new(Srvsvc::new());
    let authenticator = SspiAuthenticator::new("TESTSERVER", vec![User::new("alice", "EXAMPLE", "Passw0rd!")]);
    let config = ConnectionConfig::new(Vec::new()).with_authenticator(Arc::new(authenticator));
    let services = Services::new(vec![Arc::clone(&srvsvc) as Arc<dyn Service>]);
    let server = Server::new(services, config);

    for ndr64 in [false, true] {
        let mut credentials = Credentials::new("EXAMPLE\\alice", "Passw0rd!");
        credentials.package = AuthPackage::Ntlm;
        let config = BindConfig::new(vec![SRVSVC])
            .with_ndr64(ndr64)
            .with_auth_level(AuthLevel::PKT_PRIVACY);
        let binder = sspi_binder(config, &credentials, "host/testserver").unwrap();
        let rpc = RpcClient::bind(server.connect_in_memory(), binder).await.unwrap();
        assert_eq!(
            rpc.context(&SRVSVC).unwrap().syntax,
            if ndr64 { NdrSyntax::Ndr64 } else { NdrSyntax::Ndr20 }
        );
        let client = SrvsClient::new(rpc);

        // Five shares, two per page: three calls, at both levels.
        let before = srvsvc.enum_calls.load(Ordering::SeqCst);
        let shares = client.enum_shares(1).await.unwrap();
        assert_eq!(srvsvc.enum_calls.load(Ordering::SeqCst) - before, 3);
        let names: Vec<&str> = shares.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["ADMIN$", "C$", "IPC$", "data", "print"]);
        assert!(shares[0].is_special() && !shares[3].is_special());
        assert_eq!(shares[3].path, None, "level 1 has no path");
        let shares = client.enum_shares(2).await.unwrap();
        assert_eq!(shares[3].path.as_deref(), Some("D:\\data"));
        assert_eq!(shares[3].current_uses, Some(1));

        // A server that never moves on: the client asked for ever, and kept every page.
        srvsvc.stuck.store(true, Ordering::SeqCst);
        let stuck = tokio::time::timeout(std::time::Duration::from_secs(10), client.enum_shares(1)).await;
        srvsvc.stuck.store(false, Ordering::SeqCst);
        match stuck.expect("the enumeration ends") {
            Err(Error::Status { status, .. }) => assert_eq!(status, error::MORE_DATA),
            other => panic!("an enumeration that repeats its page: {other:?}"),
        }

        let data = client.share_info("DATA", 2).await.unwrap();
        assert_eq!((data.name.as_str(), data.remark.as_str()), ("data", "Team data"));
        match client.share_info("missing", 1).await {
            Err(Error::Status { status, .. }) => assert_eq!(status, error::NET_NAME_NOT_FOUND),
            other => panic!("share_info of a missing share: {other:?}"),
        }

        // Administration: add, set the remark, delete; a duplicate is refused.
        client.add_share("scratch", "D:\\scratch", "Temporary").await.unwrap();
        match client.add_share("scratch", "D:\\other", "").await {
            Err(Error::Status { status, .. }) => assert_eq!(status, error::DUPLICATE_SHARE),
            other => panic!("duplicate share: {other:?}"),
        }
        client.set_share_remark("scratch", "Renamed").await.unwrap();
        assert_eq!(client.share_info("scratch", 1).await.unwrap().remark, "Renamed");
        client.delete_share("scratch").await.unwrap();
        match client.delete_share("scratch").await {
            Err(Error::Status { status, .. }) => assert_eq!(status, error::NET_NAME_NOT_FOUND),
            other => panic!("deleting a missing share: {other:?}"),
        }

        // With a limit and a security descriptor of an odd length, both changed after.
        let descriptor = [vec![1, 0, 4, 0x80], vec![7; 17]].concat();
        let share = NewShare {
            name: "team",
            path: "D:\\team",
            remark: "Team",
            max_uses: Some(5),
            security_descriptor: Some(&descriptor),
        };
        client.add_share_with(&share).await.unwrap();
        let team = client.share_info("team", 502).await.unwrap();
        assert_eq!((team.path.as_deref(), team.max_uses), (Some("D:\\team"), Some(5)));
        assert_eq!(team.security_descriptor.as_deref(), Some(&descriptor[..]));
        assert_eq!(client.share_info("team", 2).await.unwrap().security_descriptor, None);
        client.set_share_max_uses("team", None).await.unwrap();
        client.set_share_security("team", &descriptor[..20]).await.unwrap();
        // The others have no descriptor.
        let shares = client.disk_shares(502).await.unwrap();
        let names: Vec<&str> = shares.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["ADMIN$", "C$", "data", "team"]);
        assert!(shares[1].is_special() && !shares[2].is_special());
        assert_eq!(shares[2].security_descriptor, None);
        assert_eq!(shares[3].security_descriptor.as_deref(), Some(&descriptor[..20]));
        assert_eq!(shares[3].max_uses, Some(UNLIMITED_USES));
        // An empty descriptor could be taken for one that allows everybody.
        let open = client.set_share_security("team", &[]).await;
        assert!(matches!(open, Err(Error::Protocol(_))), "{open:?}");
        let share = NewShare {
            security_descriptor: Some(&[]),
            ..share
        };
        let open = client.add_share_with(&share).await;
        assert!(matches!(open, Err(Error::Protocol(_))), "{open:?}");
        client.delete_share("team").await.unwrap();
        for result in [
            client.set_share_max_uses("team", Some(1)).await,
            client.set_share_security("team", &descriptor).await,
        ] {
            assert!(
                matches!(result, Err(Error::Status { status, .. }) if status == error::NET_NAME_NOT_FOUND),
                "{result:?}"
            );
        }

        // A refused list says so, at each level.
        srvsvc.is_closed.store(true, Ordering::SeqCst);
        for level in [1, 2, 502] {
            for refused in [client.enum_shares(level).await, client.disk_shares(level).await] {
                assert!(
                    matches!(refused, Err(Error::Status { status, .. }) if status == error::ACCESS_DENIED),
                    "{refused:?}"
                );
            }
        }
        srvsvc.is_closed.store(false, Ordering::SeqCst);

        // Sessions: paged, filtered by user, the caller's name as the server authenticated it.
        let sessions = client.enum_sessions(None, None, 10).await.unwrap();
        let users: Vec<&str> = sessions.iter().map(|s| s.user.as_str()).collect();
        assert_eq!(users, ["alice", "bob", "carol"]);
        let bob = client.enum_sessions(None, Some("bob"), 10).await.unwrap();
        assert_eq!(bob.len(), 1);
        assert_eq!(bob[0].client, "\\\\10.0.0.6");
        match client.enum_sessions(None, None, 1).await {
            Err(Error::Status { status, .. }) => assert_eq!(status, error::INVALID_LEVEL),
            other => panic!("an unsupported level: {other:?}"),
        }

        let status_of = |result: Result<(), Error>| match result {
            Ok(()) => 0,
            Err(Error::Status { status, .. }) => status,
            Err(other) => panic!("{other:?}"),
        };
        client.close_file(7).await.unwrap();
        assert_eq!(status_of(client.close_file(8).await), error::FILE_ID_NOT_FOUND);
        client.close_sessions(Some("10.0.0.6"), None).await.unwrap();
        client.close_sessions(Some(r"\\10.0.0.6"), Some("bob")).await.unwrap();
        assert_eq!(
            status_of(client.close_sessions(None, Some("dave")).await),
            error::CLIENT_NAME_NOT_FOUND
        );
        let everyone = client.close_sessions(None, Some("")).await;
        assert!(matches!(everyone, Err(Error::Protocol(_))), "{everyone:?}");

        let info = client.server_info().await.unwrap();
        assert_eq!(info.name, wide("TESTSERVER"));
        assert_eq!((info.version_major, info.platform_id), (10, 500));
        let tod = client.time_of_day().await.unwrap();
        assert_eq!((tod.year, tod.month, tod.day, tod.timezone), (2026, 12, 21, 300));
    }
}
