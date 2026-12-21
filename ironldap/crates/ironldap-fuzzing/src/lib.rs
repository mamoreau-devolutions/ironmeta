#![doc = include_str!("../README.md")]
#![expect(clippy::panic, reason = "fuzzing oracles report broken invariants by panicking")]

use core::fmt::Debug;
use std::time::Duration;

use ironldap_pdu::ad::{
    Asq, AsqResponse, CrossDomainMoveTarget, DirSyncExRequest, DirSyncRequest, DirSyncResponse, DnInput, DomainScope,
    ExpectedEntryCount, ExtendedDn, GetStats, GetStatsResponse, PolicyHints, PolicyHintsDeprecated, Quota, SdFlags,
    SearchHints, SearchOptions, SetCorrelationId, SetOwner, TreeDeleteEx, UpdateStatsResponse, VerifyName,
};
use ironldap_pdu::controls::{
    Assertion, PagedResults, ProxiedAuthorization, SortRequest, SortResponse, VlvRequest, VlvResponse,
};
use ironldap_pdu::{
    ControlValue, Filter, LdapMessage, LdapUrl, ProtocolOp, SearchRequest, SearchScope, ValueRange, decode_exact,
    encode_vec, message_len,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Decodes an LDAP message; a decoded message must encode, and decode again to itself.
pub fn message(data: &[u8]) {
    let _ = message_len(data);
    let Ok(message) = decode_exact::<LdapMessage>(data) else {
        return;
    };
    round_trip(&message);
    // The values of extended requests a server decodes: they must not panic.
    // A batch response holds messages of its own, which must round-trip too.
    if let ProtocolOp::ExtendedResponse(response) = &message.protocol_op
        && let Ok(batch) = ironldap_pdu::extended::BatchResponse::decode(response)
    {
        let _ = batch.failure();
        batch.messages.iter().for_each(round_trip);
    }
    if let ProtocolOp::ExtendedRequest(request) = &message.protocol_op {
        let _ = ironldap_pdu::extended::decode_cancel_request(request);
        let _ = ironldap_pdu::extended::decode_batch_request(request);
        if let Ok((name, ttl)) = ironldap_pdu::extended::decode_ttl_refresh_request(request) {
            let again = ironldap_pdu::ExtendedRequest::ttl_refresh(&name, ttl);
            assert_eq!(
                ironldap_pdu::extended::decode_ttl_refresh_request(&again).ok(),
                Some((name, ttl))
            );
        }
    }
}

fn round_trip(message: &LdapMessage) {
    let bytes = match encode_vec(message) {
        Ok(bytes) => bytes,
        // Some decoded values cannot be encoded again (a message ID above `maxInt`, say).
        Err(_) => return,
    };
    let again: LdapMessage =
        decode_exact(&bytes).unwrap_or_else(|e| panic!("a re-encoded message does not decode: {e}\n{message:?}"));
    assert_eq!(&again, message, "the message changed in a round trip");
}

fn control<T: ControlValue + PartialEq + Debug>(value: Option<&[u8]>) {
    let Ok(decoded) = T::decode_value(value) else {
        return;
    };
    let Ok(encoded) = decoded.encode_value() else {
        return;
    };
    let again = T::decode_value(encoded.as_deref())
        .unwrap_or_else(|e| panic!("a re-encoded {} value does not decode: {e}", T::OID));
    assert_eq!(again, decoded, "the {} value changed in a round trip", T::OID);
}

/// Decodes a control value: the first byte picks the control (and whether the value is absent), the rest is
/// the value.
pub fn controls(data: &[u8]) {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    // The same bytes as a security descriptor that a search under SD flags filters: it must not panic, and a
    // filtered descriptor filters to itself.
    let flags = ironldap_pdu::ad::SecurityInformation::from_bits_truncate(u32::from(selector));
    if let Some(filtered) = ironldap_pdu::ad::filter_security_descriptor(rest, flags) {
        assert_eq!(
            ironldap_pdu::ad::filter_security_descriptor(&filtered, flags).as_ref(),
            Some(&filtered)
        );
    }
    // And as a security descriptor written in SDDL: it must not panic.
    let _ = ironldap_pdu::sddl::security_descriptor(rest);
    let _ = ironldap_pdu::sddl::sid(rest);
    let value = (selector & 0x80 == 0).then_some(rest);
    let decoders: [fn(Option<&[u8]>); 30] = [
        control::<PagedResults>,
        control::<SortRequest>,
        control::<SortResponse>,
        control::<VlvRequest>,
        control::<VlvResponse>,
        control::<ProxiedAuthorization>,
        control::<Assertion>,
        control::<DomainScope>,
        control::<SdFlags>,
        control::<SearchOptions>,
        control::<DirSyncRequest>,
        control::<DirSyncExRequest>,
        control::<DirSyncResponse>,
        control::<ExtendedDn>,
        control::<GetStats>,
        control::<GetStatsResponse>,
        control::<VerifyName>,
        control::<Asq>,
        control::<AsqResponse>,
        control::<Quota>,
        control::<DnInput>,
        control::<PolicyHints>,
        control::<PolicyHintsDeprecated>,
        control::<UpdateStatsResponse>,
        control::<TreeDeleteEx>,
        control::<SearchHints>,
        control::<ExpectedEntryCount>,
        control::<SetOwner>,
        control::<SetCorrelationId>,
        control::<CrossDomainMoveTarget>,
    ];
    decoders[usize::from(selector & 0x7f) % decoders.len()](value);
}

/// Parses text: a filter (which must print and parse back to itself, and survive a BER round trip), an LDAP
/// URL, and a ranged attribute description.
pub fn text(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let _ = LdapUrl::parse(&text);
    let _ = ValueRange::parse_description(&text);
    let Ok(filter) = Filter::parse(&text) else {
        return;
    };
    let printed = filter.to_string();
    let parsed = Filter::parse(&printed).unwrap_or_else(|e| panic!("`{printed}` does not parse: {e}"));
    assert_eq!(parsed, filter, "`{text}` printed as `{printed}`");
    let search = SearchRequest::new("", SearchScope::BaseObject, filter);
    round_trip(&LdapMessage::new(1, ProtocolOp::SearchRequest(search)));
}

/// Runs a proxy [`Policy`](ironldap_connector::Policy) with every kind of rule on a message: the first byte picks
/// the direction, the rest is the message. The policy must not panic; a message it rewrites must keep its
/// message ID, encode, and pass the policy unchanged when checked again.
pub fn policy(data: &[u8]) {
    use ironldap_connector::{Direction, Operation, Policy, Verdict};

    let Some((&direction, data)) = data.split_first() else {
        return;
    };
    let Ok(message) = decode_exact::<LdapMessage>(data) else {
        return;
    };
    let policy = Policy {
        read_only: false,
        denied_operations: vec![Operation::Compare],
        subtrees: vec![String::from("OU=Sales,DC=example,DC=com")],
        hidden_attributes: vec![String::from("member"), String::from("telephoneNumber")],
        denied_controls: vec![String::from("1.2.840.113556.1.4.417")],
    };
    let direction = if direction % 2 == 0 {
        Direction::ClientToServer
    } else {
        Direction::ServerToClient
    };
    if let Verdict::Rewrite(rewritten) = policy.check(direction, &message) {
        assert_eq!(
            rewritten.message_id, message.message_id,
            "a rewrite changed the message ID"
        );
        let bytes = encode_vec(&rewritten).unwrap_or_else(|e| panic!("a rewritten message does not encode: {e}"));
        let again: LdapMessage =
            decode_exact(&bytes).unwrap_or_else(|e| panic!("a rewritten message does not decode: {e}"));
        assert_eq!(
            policy.check(direction, &again),
            Verdict::Forward,
            "a rewritten message does not pass the policy: {again:?}"
        );
    }
}

/// Feeds bytes to the test server as a client would: it must neither panic nor hang.
pub fn server(data: &[u8]) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread().enable_time().build() else {
        return;
    };
    runtime.block_on(async {
        let directory = ironldap_server::Directory::new()
            .with_naming_context("DC=example,DC=com", [("objectClass", vec!["domain"])])
            .with_entry(
                "CN=Admin,DC=example,DC=com",
                [
                    ("objectClass", vec!["user"]),
                    ("sAMAccountName", vec!["admin"]),
                    ("userPassword", vec!["secret"]),
                    ("member", vec!["CN=a", "CN=b", "CN=c"]),
                ],
            )
            // A referral object (RFC 3296) and an entry below it, which only ManageDsaIT shows.
            .with_entry(
                "OU=Remote,DC=example,DC=com",
                [
                    ("objectClass", vec!["referral"]),
                    ("ref", vec!["ldap://remote.example.com/OU=Remote,DC=example,DC=com"]),
                ],
            )
            .with_entry("CN=Far,OU=Remote,DC=example,DC=com", [("objectClass", vec!["user"])]);
        // Kerberos next to NTLM, so that SPNEGO tokens also reach the Kerberos acceptor (any key will do: no
        // ticket decrypts, but every token is parsed).
        let config = ironldap_server::ServerConfig {
            max_value_range: 2,
            kerberos: Some(ironldap_server::KerberosService::new(
                "ldap/dc.example.com",
                vec![0x11; 32],
            )),
            ..ironldap_server::ServerConfig::default()
        };
        let server = ironldap_server::Server::new(directory, config);
        let (mut client, server_side) = tokio::io::duplex(64 * 1024);
        let serve = server.serve(server_side);
        let talk = async {
            let _ = client.write_all(data).await;
            let _ = client.shutdown().await;
            let mut sink = Vec::new();
            let _ = client.read_to_end(&mut sink).await;
        };
        let done = tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(serve, talk) }).await;
        assert!(done.is_ok(), "the server hangs on {} bytes", data.len());
    });
}
