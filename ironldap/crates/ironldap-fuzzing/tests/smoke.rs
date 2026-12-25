//! Runs the fuzzing oracles on the stable toolchain: generated seeds, then mutations of them. Set
//! `IRONLDAP_FUZZ_ITERATIONS` to run longer and `IRONLDAP_FUZZ_SEED` to explore other mutations.

#![expect(clippy::unwrap_used, reason = "tests")]

use std::panic::{AssertUnwindSafe, catch_unwind};

use ironldap_pdu::ad::{
    Asq, ExpectedEntryCount, ExtendedDn, ExtendedDnFormat, Notification, SearchOptions, SearchOptionsFlags,
    ShowDeleted, TreeDelete,
};
use ironldap_pdu::controls::{ManageDsaIt, PagedResults, SortKey, SortRequest};
use ironldap_pdu::{
    AbandonRequest, AddRequest, AttributeValueAssertion, BindRequest, BindResponse, Change, CompareRequest, Control,
    ExtendedRequest, Filter, LdapMessage, LdapResult, ModifyDnRequest, ModifyOperation, ModifyRequest,
    PartialAttribute, ProtocolOp, ResultCode, SearchRequest, SearchResultEntry, SearchScope, encode_vec,
};

const DEFAULT_ITERATIONS: usize = 3_000;

/// A small deterministic generator (xorshift64*), so failures reproduce.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }
}

/// Bytes that commonly break BER lengths and tags.
const INTERESTING: [u8; 8] = [0x00, 0x01, 0x7f, 0x80, 0x81, 0x84, 0xff, 0x30];

fn mutate(rng: &mut Rng, seeds: &[Vec<u8>], data: &mut Vec<u8>) {
    for _ in 0..=rng.below(4) {
        match rng.below(7) {
            0 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] ^= 1 << rng.below(8);
            }
            1 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = rng.byte();
            }
            2 if !data.is_empty() => {
                let i = rng.below(data.len());
                data[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            3 if !data.is_empty() => {
                let start = rng.below(data.len());
                let len = rng.below(data.len() - start + 1);
                data.drain(start..start + len);
            }
            4 => {
                let i = rng.below(data.len() + 1);
                data.insert(i, rng.byte());
            }
            5 => {
                // Splice a piece of another seed.
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let start = rng.below(other.len());
                    let len = rng.below(other.len() - start + 1);
                    let at = rng.below(data.len() + 1);
                    data.splice(at..at, other[start..start + len].iter().copied());
                }
            }
            _ => data.truncate(rng.below(data.len() + 1)),
        }
    }
}

fn run(name: &str, seeds: &[Vec<u8>], iterations: usize, oracle: fn(&[u8])) {
    let seed = std::env::var("IRONLDAP_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x1d4f_00d5_eed5_u64);
    let mut rng = Rng(seed);
    for input in seeds {
        oracle(input);
    }
    for _ in 0..iterations {
        let mut data = seeds[rng.below(seeds.len())].clone();
        mutate(&mut rng, seeds, &mut data);
        if catch_unwind(AssertUnwindSafe(|| oracle(&data))).is_err() {
            panic!("{name} failed on {data:02x?}");
        }
    }
}

fn iterations() -> usize {
    std::env::var("IRONLDAP_FUZZ_ITERATIONS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_ITERATIONS)
}

fn messages() -> Vec<LdapMessage> {
    let filter = Filter::parse("(&(objectClass=user)(|(cn=a*b*c)(!(mail=*)))(uac:1.2.840.113556.1.4.803:=2))").unwrap();
    let search = SearchRequest::new("DC=example,DC=com", SearchScope::WholeSubtree, filter)
        .with_attributes(["cn", "member;range=0-*"]);
    let paged = Control::from_value(&PagedResults::first_page(10), true).unwrap();
    let sort = Control::from_value(
        &SortRequest {
            keys: vec![SortKey::new("cn")],
        },
        false,
    )
    .unwrap();
    vec![
        LdapMessage::new(
            1,
            ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "secret")),
        ),
        LdapMessage::new(
            2,
            ProtocolOp::BindRequest(BindRequest::sasl("GSS-SPNEGO", Some(b"NTLMSSP\0\x01".to_vec()))),
        ),
        LdapMessage::new(
            3,
            ProtocolOp::BindResponse(BindResponse {
                result: LdapResult::new(ResultCode::SASL_BIND_IN_PROGRESS, ""),
                server_sasl_creds: Some(vec![0xa1, 0x05, 0x30, 0x03, 0x0a, 0x01, 0x01]),
            }),
        ),
        LdapMessage::new(4, ProtocolOp::SearchRequest(search)).with_controls([paged, sort]),
        LdapMessage::new(
            4,
            ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: String::from("CN=Admin,DC=example,DC=com"),
                attributes: vec![PartialAttribute::new("member;range=0-1", ["CN=a", "CN=b"])],
            }),
        ),
        LdapMessage::new(4, ProtocolOp::SearchResultDone(LdapResult::success())),
        LdapMessage::new(
            5,
            ProtocolOp::AddRequest(AddRequest {
                entry: String::from("CN=Bob,DC=example,DC=com"),
                attributes: vec![PartialAttribute::new("objectClass", ["user"])],
            }),
        ),
        LdapMessage::new(
            6,
            ProtocolOp::ModifyRequest(ModifyRequest {
                object: String::from("CN=Admin,DC=example,DC=com"),
                changes: vec![
                    Change::new(ModifyOperation::Add, PartialAttribute::new("mail", ["a@example.com"])),
                    Change::new(ModifyOperation::Increment, PartialAttribute::new("logonCount", ["1"])),
                ],
            }),
        ),
        LdapMessage::new(
            7,
            ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                entry: String::from("CN=Bob,DC=example,DC=com"),
                new_rdn: String::from("CN=Robert"),
                delete_old_rdn: true,
                new_superior: Some(String::from("DC=example,DC=com")),
            }),
        ),
        LdapMessage::new(
            8,
            ProtocolOp::CompareRequest(CompareRequest {
                entry: String::from("CN=Admin,DC=example,DC=com"),
                ava: AttributeValueAssertion::new("cn", "Admin"),
            }),
        ),
        LdapMessage::new(9, ProtocolOp::ExtendedRequest(ExtendedRequest::who_am_i())),
        LdapMessage::new(
            10,
            ProtocolOp::DelRequest(ironldap_pdu::DelRequest {
                entry: String::from("CN=Robert,DC=example,DC=com"),
            }),
        ),
        LdapMessage::new(11, ProtocolOp::UnbindRequest),
    ]
}

/// A DER element: tag, short or long length, contents.
fn der(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match u8::try_from(contents.len()) {
        Ok(len) if len < 0x80 => out.push(len),
        _ => {
            let len = u16::try_from(contents.len()).unwrap();
            out.push(0x82);
            out.extend(len.to_be_bytes());
        }
    }
    out.extend_from_slice(contents);
    out
}

/// The two tokens of a SPNEGO exchange that offers Kerberos: a `NegTokenInit` with a Kerberos `AP-REQ` as its
/// optimistic mechanism token (krb5 OID, token ID 01 00, then the `AP-REQ`, whose ticket and authenticator hold
/// random ciphertext), then a `NegTokenResp` with the same token. sspi-rs's acceptor answers the first with
/// accept-incomplete and parses the second as another `NegTokenInit`; mutations of both explore its SPNEGO and
/// Kerberos token parsing.
fn kerberos_spnego() -> [Vec<u8>; 2] {
    const SPNEGO: [u8; 8] = [0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
    const KRB5: [u8; 11] = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
    let integer = |value: u8| [0x02, 0x01, value];
    // EncryptedData: AES256-CTS-HMAC-SHA1-96 (18), key version 2, ciphertext.
    let encrypted = der(
        0x30,
        &[
            der(0xa0, &integer(18)),
            der(0xa1, &integer(2)),
            der(0xa2, &der(0x04, &[0x55; 48])),
        ]
        .concat(),
    );
    let sname = der(
        0x30,
        &[
            der(0xa0, &integer(2)),
            der(
                0xa1,
                &der(0x30, &[der(0x1b, b"ldap"), der(0x1b, b"dc.example.com")].concat()),
            ),
        ]
        .concat(),
    );
    let ticket = der(
        0x61,
        &der(
            0x30,
            &[
                der(0xa0, &integer(5)),
                der(0xa1, &der(0x1b, b"EXAMPLE.COM")),
                der(0xa2, &sname),
                der(0xa3, &encrypted),
            ]
            .concat(),
        ),
    );
    let ap_req = der(
        0x6e,
        &der(
            0x30,
            &[
                der(0xa0, &integer(5)),
                der(0xa1, &integer(14)),
                der(0xa2, &[0x03, 0x05, 0x00, 0x20, 0x00, 0x00, 0x00]),
                der(0xa3, &ticket),
                der(0xa4, &encrypted),
            ]
            .concat(),
        ),
    );
    let mech_token = der(0x60, &[KRB5.as_slice(), &[0x01, 0x00], &ap_req].concat());
    // The acceptor answers the init with accept-incomplete; the `AP-REQ` then goes in a `NegTokenResp`.
    let response = der(0xa1, &der(0x30, &der(0xa2, &der(0x04, &mech_token))));
    let init = der(
        0x30,
        &[der(0xa0, &der(0x30, &KRB5)), der(0xa2, &der(0x04, &mech_token))].concat(),
    );
    let init = der(0x60, &[SPNEGO.as_slice(), &der(0xa0, &init)].concat());
    [init, response]
}

fn message_seeds() -> Vec<Vec<u8>> {
    let [init, response] = kerberos_spnego();
    let bind = |id, token| {
        LdapMessage::new(
            id,
            ProtocolOp::BindRequest(BindRequest::sasl("GSS-SPNEGO", Some(token))),
        )
    };
    let mut seeds: Vec<Vec<u8>> = messages().iter().map(|m| encode_vec(m).unwrap()).collect();
    // A simple bind, then searches and an update that meet the server's referral object, with and without
    // ManageDsaIT, as one seed.
    let search = |id, base: &str, controls: Vec<Control>| {
        let request = SearchRequest::new(base, SearchScope::WholeSubtree, Filter::default());
        LdapMessage::new(id, ProtocolOp::SearchRequest(request)).with_controls(controls)
    };
    let manage = Control::from_value(&ManageDsaIt, true).unwrap();
    let modify = ModifyRequest {
        object: String::from("CN=Far,OU=Remote,DC=example,DC=com"),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["x"]),
        )],
    };
    seeds.push(
        [
            LdapMessage::new(
                20,
                ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "secret")),
            ),
            search(21, "DC=example,DC=com", Vec::new()),
            search(22, "CN=Far,OU=Remote,DC=example,DC=com", Vec::new()),
            search(23, "OU=Remote,DC=example,DC=com", vec![manage]),
            LdapMessage::new(24, ProtocolOp::ModifyRequest(modify)),
        ]
        .iter()
        .map(|m| encode_vec(m).unwrap())
        .collect::<Vec<_>>()
        .concat(),
    );
    // Active Directory controls the test server implements: an attribute scoped query, extended DNs, a tree
    // delete, then a search for the deleted objects and a restore, as one seed.
    let control = |value: Result<Control, _>| value.unwrap();
    let asq = control(Control::from_value(
        &Asq {
            source_attribute: String::from("member"),
        },
        true,
    ));
    let extended = control(Control::from_value(
        &ExtendedDn {
            format: Some(ExtendedDnFormat::String),
        },
        false,
    ));
    let show_deleted = control(Control::from_value(&ShowDeleted, true));
    let restore = ModifyRequest {
        object: String::from(
            "CN=Admin\\0ADEL:00000000-0000-0000-0000-000000000003,CN=Deleted Objects,DC=example,DC=com",
        ),
        changes: vec![
            Change::new(
                ModifyOperation::Delete,
                PartialAttribute::new("isDeleted", Vec::<Vec<u8>>::new()),
            ),
            Change::new(
                ModifyOperation::Replace,
                PartialAttribute::new("distinguishedName", ["CN=Admin,DC=example,DC=com"]),
            ),
        ],
    };
    seeds.push(
        [
            LdapMessage::new(
                30,
                ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "secret")),
            ),
            LdapMessage::new(
                31,
                ProtocolOp::SearchRequest(SearchRequest::new(
                    "CN=Admin,DC=example,DC=com",
                    SearchScope::BaseObject,
                    Filter::default(),
                )),
            )
            .with_controls([asq, extended]),
            LdapMessage::new(
                32,
                ProtocolOp::DelRequest(ironldap_pdu::DelRequest {
                    entry: String::from("DC=example,DC=com"),
                }),
            )
            .with_controls([control(Control::from_value(&TreeDelete, true))]),
            search(33, "DC=example,DC=com", vec![show_deleted.clone()]),
            LdapMessage::new(34, ProtocolOp::ModifyRequest(restore)).with_controls([show_deleted]),
        ]
        .iter()
        .map(|m| encode_vec(m).unwrap())
        .collect::<Vec<_>>()
        .concat(),
    );
    // A change notification search, a change it reports, its abandon, a phantom root search with domain scope,
    // and a search with an expected entry count, as one seed.
    let describe = ModifyRequest {
        object: String::from("CN=Admin,DC=example,DC=com"),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["changed"]),
        )],
    };
    let options = SearchOptions {
        flags: SearchOptionsFlags::DOMAIN_SCOPE | SearchOptionsFlags::PHANTOM_ROOT,
    };
    seeds.push(
        [
            LdapMessage::new(
                40,
                ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "secret")),
            ),
            search(
                41,
                "DC=example,DC=com",
                vec![control(Control::from_value(&Notification, true))],
            ),
            LdapMessage::new(42, ProtocolOp::ModifyRequest(describe)),
            LdapMessage::new(43, ProtocolOp::AbandonRequest(AbandonRequest { message_id: 41 })),
            search(44, "", vec![control(Control::from_value(&options, true))]),
            search(
                45,
                "DC=example,DC=com",
                vec![control(Control::from_value(
                    &ExpectedEntryCount { min: 2, max: 3 },
                    true,
                ))],
            ),
        ]
        .iter()
        .map(|m| encode_vec(m).unwrap())
        .collect::<Vec<_>>()
        .concat(),
    );
    // Fast bind mode: the extended operation, simple binds (right and wrong), a SASL bind it refuses, and a
    // search on the still anonymous connection, as one seed.
    seeds.push(
        [
            LdapMessage::new(50, ProtocolOp::ExtendedRequest(ExtendedRequest::fast_bind())),
            LdapMessage::new(
                51,
                ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "secret")),
            ),
            LdapMessage::new(
                52,
                ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "wrong")),
            ),
            bind(53, init.clone()),
            search(54, "DC=example,DC=com", Vec::new()),
        ]
        .iter()
        .map(|m| encode_vec(m).unwrap())
        .collect::<Vec<_>>()
        .concat(),
    );
    // A dynamic object, a search for its entryTTL and TTL refreshes of it and of a static entry, as one seed.
    let dynamic = AddRequest {
        entry: String::from("CN=Dynamic,DC=example,DC=com"),
        attributes: vec![
            PartialAttribute::new("objectClass", ["contact", "dynamicObject"]),
            PartialAttribute::new("entryTTL", ["1000"]),
        ],
    };
    seeds.push(
        [
            LdapMessage::new(
                60,
                ProtocolOp::BindRequest(BindRequest::simple("CN=Admin,DC=example,DC=com", "secret")),
            ),
            LdapMessage::new(61, ProtocolOp::AddRequest(dynamic)),
            LdapMessage::new(
                62,
                ProtocolOp::SearchRequest(
                    SearchRequest::new(
                        "CN=Dynamic,DC=example,DC=com",
                        SearchScope::BaseObject,
                        Filter::default(),
                    )
                    .with_attributes(["entryTTL"]),
                ),
            ),
            LdapMessage::new(
                63,
                ProtocolOp::ExtendedRequest(ExtendedRequest::ttl_refresh("CN=Dynamic,DC=example,DC=com", 10)),
            ),
            LdapMessage::new(
                64,
                ProtocolOp::ExtendedRequest(ExtendedRequest::ttl_refresh("CN=Admin,DC=example,DC=com", 1000)),
            ),
        ]
        .iter()
        .map(|m| encode_vec(m).unwrap())
        .collect::<Vec<_>>()
        .concat(),
    );
    // A Kerberos bind in two messages, as one seed so that the server sees both.
    seeds.push(
        [
            encode_vec(&bind(12, init)).unwrap(),
            encode_vec(&bind(13, response)).unwrap(),
        ]
        .concat(),
    );
    seeds
}

#[test]
fn message() {
    run("message", &message_seeds(), iterations(), ironldap_fuzzing::message);
}

#[test]
fn controls() {
    let paged = PagedResults::first_page(10);
    let mut seeds = Vec::new();
    for (selector, value) in [
        (0u8, ironldap_pdu::ControlValue::encode_value(&paged).unwrap()),
        (
            1,
            ironldap_pdu::ControlValue::encode_value(&SortRequest {
                keys: vec![SortKey::new("cn")],
            })
            .unwrap(),
        ),
    ] {
        let mut seed = vec![selector];
        seed.extend(value.unwrap_or_default());
        seeds.push(seed);
    }
    for selector in 2..30u8 {
        seeds.push(vec![selector, 0x30, 0x03, 0x02, 0x01, 0x05]);
        seeds.push(vec![selector | 0x80]);
    }
    run("controls", &seeds, iterations(), ironldap_fuzzing::controls);
}

#[test]
fn text() {
    let seeds: Vec<Vec<u8>> = [
        "(&(objectClass=user)(|(cn=a*b*c)(!(mail=*))))",
        "(uac:1.2.840.113556.1.4.803:=2)",
        "(cn:dn:2.5.13.5:=John \\28x\\29)",
        "(memberOf>=CN=a)",
        "ldaps://dc.example.com:636/DC=example,DC=com?cn,mail?sub?(cn=*)?!x-ext=1",
        "ldap:///??base",
        "member;range=0-1499",
        "member;binary;range=10-*",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect();
    run("text", &seeds, iterations(), ironldap_fuzzing::text);
}

/// Messages a proxy policy treats specially: batches of requests and their responses, results naming DNs,
/// references, entries with hidden attributes.
fn policy_messages() -> Vec<(u8, LdapMessage)> {
    use ironldap_pdu::extended::{BatchResponse, LDAP_SERVER_BATCH_REQUEST_OID};
    use ironldap_pdu::{DelRequest, ExtendedResponse, SearchResultReference};

    let sales = "CN=Bob,OU=Sales,DC=example,DC=com";
    let add = |id, dn: &str, attribute: &str| {
        let add = AddRequest {
            entry: dn.to_owned(),
            attributes: vec![PartialAttribute::new(attribute, ["x"])],
        };
        LdapMessage::new(id, ProtocolOp::AddRequest(add))
    };
    let tree = Control::from_value(&TreeDelete, false).unwrap();
    let delete = LdapMessage::new(
        3,
        ProtocolOp::DelRequest(DelRequest {
            entry: sales.to_owned(),
        }),
    )
    .with_controls([tree]);
    let batch = |messages: &[LdapMessage]| {
        LdapMessage::new(
            9,
            ProtocolOp::ExtendedRequest(ExtendedRequest::batch(messages).unwrap()),
        )
    };
    let entry = |dn: &str| {
        LdapMessage::new(
            2,
            ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: dn.to_owned(),
                attributes: vec![
                    PartialAttribute::new("cn", ["Bob"]),
                    PartialAttribute::new("memberOf", ["CN=Group,DC=example,DC=com"]),
                    PartialAttribute::new("2.5.4.20", ["555"]),
                ],
            }),
        )
    };
    let batch_response = LdapMessage::new(
        9,
        ProtocolOp::ExtendedResponse(ExtendedResponse {
            result: LdapResult::success(),
            response_name: Some(LDAP_SERVER_BATCH_REQUEST_OID.to_owned()),
            response_value: Some(
                BatchResponse {
                    messages: vec![
                        entry(sales),
                        entry("CN=Admin,DC=example,DC=com"),
                        LdapMessage::new(2, ProtocolOp::SearchResultDone(LdapResult::success())),
                    ],
                }
                .encode_value()
                .unwrap(),
            ),
        }),
    );
    let missing = LdapResult {
        matched_dn: String::from("DC=example,DC=com"),
        referral: Some(vec![
            String::from("ldap://a/OU=Sales,DC=example,DC=com"),
            String::from("ldap://b/DC=other,DC=com"),
        ]),
        ..LdapResult::new(
            ResultCode::NO_SUCH_OBJECT,
            "problem 2001 (NO_OBJECT), best match of:\n\t'DC=example,DC=com'\n",
        )
    };
    let reference = SearchResultReference {
        uris: vec![
            String::from("ldap://a/OU=West,OU=Sales,DC=example,DC=com"),
            String::from("ldap://b/CN=Configuration,DC=example,DC=com"),
        ],
    };
    vec![
        (
            0,
            batch(&[add(1, sales, "cn"), add(2, "CN=Out,DC=example,DC=com", "cn")]),
        ),
        (0, batch(&[add(1, sales, "2.5.4.20"), delete])),
        (0, add(1, sales, "cn")),
        (1, batch_response),
        (1, entry(sales)),
        (1, LdapMessage::new(4, ProtocolOp::DelResponse(missing))),
        (1, LdapMessage::new(2, ProtocolOp::SearchResultReference(reference))),
    ]
}

#[test]
fn policy() {
    let mut seeds: Vec<Vec<u8>> = policy_messages()
        .iter()
        .map(|(direction, m)| [vec![*direction], encode_vec(m).unwrap()].concat())
        .collect();
    for (i, message) in message_seeds().into_iter().enumerate() {
        seeds.push([vec![u8::try_from(i % 2).unwrap()], message].concat());
    }
    run("policy", &seeds, iterations(), ironldap_fuzzing::policy);
}

/// Generates requests and responses from the values a policy decides on (DNs in and out of its subtrees, hidden
/// and linked attributes, OIDs, controls naming attributes, nested batches, referrals), since byte mutations
/// rarely keep a message decodable.
struct PolicyGenerator(Rng);

impl PolicyGenerator {
    const DNS: &'static [&'static str] = &[
        "",
        "OU=Sales,DC=example,DC=com",
        "cn=bob, ou=sales,dc=Example,dc=com",
        "DC=example,DC=com",
        "CN=Out,DC=other,DC=com",
        "<GUID=1>;CN=Bob,OU=Sales,DC=example,DC=com",
        "<SID=S-1-5>",
        "not a dn",
    ];
    const ATTRIBUTES: &'static [&'static str] = &[
        "cn",
        "member",
        "memberOf;range=0-*",
        "2.5.4.20",
        "OID.2.5.4.31",
        "anr",
        "TokenGroups",
        "telephonenumber",
        "description",
        "",
    ];
    const URLS: &'static [&'static str] = &[
        "ldap://a/OU=Sales,DC=example,DC=com",
        "ldap://b/CN=Out,DC=other,DC=com??base",
        "ldap:///OU=West,OU=Sales,DC=example,DC=com",
        "garbage",
    ];

    fn pick(&mut self, pool: &[&str]) -> String {
        pool[self.0.below(pool.len())].to_owned()
    }

    fn filter(&mut self, depth: usize) -> Filter {
        let attribute = self.pick(Self::ATTRIBUTES);
        match self.0.below(if depth > 2 { 3 } else { 5 }) {
            0 => Filter::eq(attribute, "x"),
            1 => Filter::present(attribute),
            2 => Filter::parse(&format!("({attribute}:1.2.840.113556.1.4.1941:=x)"))
                .unwrap_or_else(|_| Filter::parse("(:caseIgnoreMatch:=x)").unwrap()),
            3 => Filter::And((0..self.0.below(3)).map(|_| self.filter(depth + 1)).collect()),
            _ => Filter::Not(Box::new(self.filter(depth + 1))),
        }
    }

    fn controls(&mut self) -> Vec<Control> {
        let mut controls = Vec::new();
        for _ in 0..self.0.below(3) {
            let critical = self.0.below(2) == 0;
            let control = match self.0.below(4) {
                0 => Control::from_value(
                    &SortRequest {
                        keys: vec![SortKey::new(self.pick(Self::ATTRIBUTES))],
                    },
                    critical,
                ),
                1 => Control::from_value(
                    &Asq {
                        source_attribute: self.pick(Self::ATTRIBUTES),
                    },
                    critical,
                ),
                2 => Control::from_value(&TreeDelete, critical),
                _ => Ok(Control::new("1.2.840.113556.1.4.473", critical, Some(vec![0x04]))),
            };
            controls.push(control.unwrap());
        }
        controls
    }

    fn request(&mut self, id: u32, depth: usize) -> LdapMessage {
        let dn = self.pick(Self::DNS);
        let attribute = self.pick(Self::ATTRIBUTES);
        let op = match self.0.below(if depth > 1 { 7 } else { 9 }) {
            0 => ProtocolOp::SearchRequest(
                SearchRequest::new(dn, SearchScope::WholeSubtree, self.filter(0)).with_attributes([attribute]),
            ),
            1 => ProtocolOp::AddRequest(AddRequest {
                entry: dn,
                attributes: vec![PartialAttribute::new(attribute, ["x"])],
            }),
            2 => ProtocolOp::ModifyRequest(ModifyRequest {
                object: dn,
                changes: vec![Change::new(
                    ModifyOperation::Replace,
                    PartialAttribute::new(attribute, ["x"]),
                )],
            }),
            3 => ProtocolOp::DelRequest(ironldap_pdu::DelRequest { entry: dn }),
            4 => ProtocolOp::ModifyDnRequest(ModifyDnRequest {
                entry: dn,
                new_rdn: String::from("CN=New"),
                delete_old_rdn: true,
                new_superior: (self.0.below(2) == 0).then(|| self.pick(Self::DNS)),
            }),
            5 => ProtocolOp::CompareRequest(CompareRequest {
                entry: dn,
                ava: AttributeValueAssertion::new(attribute, "x"),
            }),
            6 => ProtocolOp::ExtendedRequest(ExtendedRequest::ttl_refresh(&dn, 900)),
            _ => {
                let inner: Vec<LdapMessage> = (1..=u32::try_from(self.0.below(4)).unwrap())
                    .map(|id| self.request(id, depth + 1))
                    .collect();
                ProtocolOp::ExtendedRequest(ExtendedRequest::batch(&inner).unwrap())
            }
        };
        LdapMessage::new(id, op).with_controls(self.controls())
    }

    fn result(&mut self) -> LdapResult {
        LdapResult {
            matched_dn: self.pick(Self::DNS),
            referral: (self.0.below(2) == 0).then(|| (0..=self.0.below(3)).map(|_| self.pick(Self::URLS)).collect()),
            ..LdapResult::new(
                ResultCode::NO_SUCH_OBJECT,
                format!("problem 2001, best match of:\n\t'{}'\n", self.pick(Self::DNS)),
            )
        }
    }

    fn response(&mut self, id: u32, depth: usize) -> LdapMessage {
        use ironldap_pdu::extended::{BatchResponse, LDAP_SERVER_BATCH_REQUEST_OID};
        use ironldap_pdu::{ExtendedResponse, SearchResultReference};

        let op = match self.0.below(if depth > 1 { 4 } else { 5 }) {
            0 => ProtocolOp::SearchResultEntry(SearchResultEntry {
                object_name: self.pick(Self::DNS),
                attributes: (0..self.0.below(4))
                    .map(|_| PartialAttribute::new(self.pick(Self::ATTRIBUTES), ["v"]))
                    .collect(),
            }),
            1 => ProtocolOp::SearchResultReference(SearchResultReference {
                uris: (0..=self.0.below(3)).map(|_| self.pick(Self::URLS)).collect(),
            }),
            2 => ProtocolOp::SearchResultDone(self.result()),
            3 => ProtocolOp::DelResponse(self.result()),
            _ => {
                let messages = (0..self.0.below(4))
                    .map(|i| self.response(i.try_into().unwrap(), depth + 1))
                    .collect();
                ProtocolOp::ExtendedResponse(ExtendedResponse {
                    result: LdapResult::success(),
                    response_name: Some(LDAP_SERVER_BATCH_REQUEST_OID.to_owned()),
                    response_value: Some(BatchResponse { messages }.encode_value().unwrap()),
                })
            }
        };
        LdapMessage::new(id, op)
    }
}

#[test]
fn policy_generated() {
    let mut generator = PolicyGenerator(Rng(std::env::var("IRONLDAP_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x9e37_79b9_7f4a_7c15)));
    for _ in 0..iterations() {
        let (direction, message) = if generator.0.below(2) == 0 {
            (0u8, generator.request(7, 0))
        } else {
            (1u8, generator.response(7, 0))
        };
        let input = [vec![direction], encode_vec(&message).unwrap()].concat();
        if catch_unwind(AssertUnwindSafe(|| ironldap_fuzzing::policy(&input))).is_err() {
            panic!("policy failed on {message:?}");
        }
    }
}

#[test]
fn server() {
    // Conversations: whole messages back to back.
    let messages = message_seeds();
    let mut seeds = messages.clone();
    seeds.push(messages.concat());
    // Fewer iterations: each runs a server.
    run("server", &seeds, iterations() / 10, ironldap_fuzzing::server);
}

/// A server's answers to the client oracle's requests (message IDs 1 to 4), in several orders, with a notice of
/// disconnection, a notification search that exceeds the unread limit, and messages for no request.
#[test]
fn client() {
    use ironldap_pdu::extended::{ExtendedResponse, NOTICE_OF_DISCONNECTION_OID};
    use ironldap_pdu::{SearchResultReference, encode_vec};

    let entry = |id, dn: &str, size: usize| {
        let entry = SearchResultEntry {
            object_name: dn.to_owned(),
            attributes: vec![PartialAttribute::new("cn", ["x".repeat(size)])],
        };
        encode_vec(&LdapMessage::new(id, ProtocolOp::SearchResultEntry(entry))).unwrap()
    };
    let done = |id| {
        encode_vec(&LdapMessage::new(
            id,
            ProtocolOp::SearchResultDone(LdapResult::success()),
        ))
        .unwrap()
    };
    let reference = |id| {
        let reference = SearchResultReference {
            uris: vec![String::from("ldap://other.example.com/DC=example,DC=com")],
        };
        encode_vec(&LdapMessage::new(id, ProtocolOp::SearchResultReference(reference))).unwrap()
    };
    let who = encode_vec(&LdapMessage::new(
        2,
        ProtocolOp::ExtendedResponse(ExtendedResponse {
            result: LdapResult::success(),
            response_name: None,
            response_value: Some(b"u:EXAMPLE\\admin".to_vec()),
        }),
    ))
    .unwrap();
    let modified = encode_vec(&LdapMessage::new(4, ProtocolOp::ModifyResponse(LdapResult::success()))).unwrap();
    let notice = encode_vec(&LdapMessage::new(
        0,
        ProtocolOp::ExtendedResponse(ExtendedResponse {
            result: LdapResult::new(ResultCode::UNAVAILABLE, "shutting down"),
            response_name: Some(NOTICE_OF_DISCONNECTION_OID.to_owned()),
            response_value: None,
        }),
    ))
    .unwrap();
    let in_order = [
        entry(1, "CN=a", 8),
        reference(1),
        done(1),
        who.clone(),
        entry(3, "CN=b", 8),
        done(3),
        modified.clone(),
    ]
    .concat();
    let interleaved = [
        entry(3, "CN=b", 8),
        modified.clone(),
        entry(1, "CN=a", 8),
        entry(9, "CN=nobody", 8),
        who.clone(),
        entry(3, "CN=c", 8),
        done(1),
        done(3),
    ]
    .concat();
    // The notification search receives more than the oracle's 512 unread bytes while the others are read.
    let overflow = [
        entry(3, "CN=big", 300),
        entry(3, "CN=big", 300),
        entry(3, "CN=big", 300),
        entry(3, "CN=big", 300),
        entry(1, "CN=a", 8),
        done(1),
        who,
        modified,
    ]
    .concat();
    let disconnected = [entry(1, "CN=a", 8), notice, done(1)].concat();
    let seeds = vec![in_order, interleaved, overflow, disconnected];
    run("client", &seeds, iterations() / 10, ironldap_fuzzing::client);
}

#[test]
fn adws() {
    use ironldap_adws::binary::{SentStrings, encode_message};
    use ironldap_adws::framing::preamble;
    use ironldap_adws::negotiate::{Handshake, write_data};
    use ironldap_adws::xml::{DateTime, DateTimeKind, Element, Text};

    let document = Element::new("s", "http://www.w3.org/2003/05/soap-envelope", "Envelope")
        .with_child(Element::new("a", "http://www.w3.org/2005/08/addressing", "Action").with_text("urn:action"))
        .with_child(
            Element::new("", "urn:example", "Values")
                .with_attribute("x", "urn:x", "type", "x:string")
                .with_text(Text::List(vec![Text::Int(300), Text::Bool(true)]))
                .with_text(vec![1; 40])
                .with_text(Text::DateTime(DateTime::from_ticks(1, DateTimeKind::Utc).unwrap())),
        );
    let mut strings = SentStrings::default();
    let [first, second] = [(); 2].map(|()| encode_message(&document, &mut strings).unwrap());
    // The first byte is where the second message starts.
    let session = [&[u8::try_from(first.len() + 1).unwrap()], first.as_slice(), &second].concat();
    let mut frames = Vec::new();
    Handshake::InProgress(&[1; 20]).write(&mut frames).unwrap();
    let mut data = Vec::new();
    write_data(&mut data, &[1; 20]).unwrap();
    let seeds = vec![session, preamble("net.tcp://server/").unwrap(), frames, data];
    run("adws", &seeds, iterations(), ironldap_fuzzing::adws);
}

#[test]
fn adws_proxy() {
    use ironldap_adws::actions::{Action, GetGroupMembers, GetVersion, SetPassword};
    use ironldap_adws::binary::{SentStrings, encode_message};
    use ironldap_adws::operations;
    use ironldap_adws::soap::{AD, Message};
    use ironldap_adws::xml::Element;

    const TO: &str = "net.tcp://proxy:9389/x";
    const SALES: &str = "OU=Sales,DC=example,DC=com";
    let filter = Filter::parse("(&(cn=a)(objectClass=*))").unwrap();
    let search = SearchRequest::new(SALES, SearchScope::WholeSubtree, filter);
    let controls = [Control::new("1.2.4", false, None)];
    let group = AddRequest {
        entry: format!("CN=a,{SALES}"),
        attributes: vec![PartialAttribute::new("objectClass", ["group"])],
    };
    let change = ModifyRequest {
        object: SALES.to_owned(),
        changes: vec![Change::new(
            ModifyOperation::Replace,
            PartialAttribute::new("description", ["one"]),
        )],
    };
    let members = GetGroupMembers {
        group: SALES.to_owned(),
        ..GetGroupMembers::default()
    };
    let password = SetPassword {
        account: SALES.to_owned(),
        ..SetPassword::default()
    };
    // An answer with two objects, of which one is elsewhere.
    let data = "http://schemas.microsoft.com/2008/1/ActiveDirectory/Data";
    let value = |text: &str| Element::new("ad", AD, "value").with_text(text);
    let object = |dn: &str| {
        Element::new("addata", data, "group")
            .with_child(Element::new("ad", AD, "distinguishedName").with_child(value(dn)))
            .with_child(Element::new("addata", data, "member").with_child(value(dn)))
            .with_child(
                Element::new("addata", data, "seeAlso")
                    .with_child(value(dn))
                    .with_child(value("CN=b")),
            )
    };
    let enumeration = "http://schemas.xmlsoap.org/ws/2004/09/enumeration";
    let mut page = Message::response("urn:page", Some("1".to_owned()));
    page.body.push(
        Element::new("e", enumeration, "PullResponse").with_child(
            Element::new("e", enumeration, "Items")
                .with_child(object(SALES))
                .with_child(object("DC=example,DC=com")),
        ),
    );

    let messages = [
        (
            0,
            operations::get(TO, "1", 389, SALES, &["cn".to_owned()], &controls).unwrap(),
        ),
        (0, operations::get(TO, "1", 389, SALES, &[], &[]).unwrap()),
        (0, operations::modify(TO, "1", 389, &change, &[]).unwrap()),
        (0, operations::delete(TO, "1", 389, SALES, &controls)),
        (1, operations::create(TO, "1", 389, &group, &[]).unwrap()),
        (
            2,
            operations::enumerate(TO, "1", 389, &search, Some(("cn", true))).unwrap(),
        ),
        (2, operations::pull(TO, "1", 389, "a", 10, &controls).unwrap()),
        (2, operations::release(TO, "1", 389, "a")),
        (3, members.to_message(TO, "1", 389)),
        (3, password.to_message(TO, "1", 389)),
        (4, GetVersion::default().to_message(TO, "1", 389)),
        (0, page),
    ];
    let mut rng = Rng(0x1d4f_00d5_eed5);
    let documents = messages.map(|(service, message)| (service, message.to_element()));
    let mut seeds = Vec::new();
    for round in 0..iterations() {
        let (service, mut document) = documents[round % documents.len()].clone();
        for _ in 0..(round / documents.len()).min(1 + rng.below(3)) {
            edit(&mut rng, &mut document);
        }
        let Ok(bytes) = encode_message(&document, &mut SentStrings::default()) else {
            continue;
        };
        let read_only = if rng.below(2) == 0 { 0x80 } else { 0 };
        seeds.push([&[service | read_only], bytes.as_slice()].concat());
    }
    run("adws_proxy", &seeds, iterations(), ironldap_fuzzing::adws_proxy);
}

/// Changes one element of a document: its text, or its children.
fn edit(rng: &mut Rng, document: &mut ironldap_adws::xml::Element) {
    use ironldap_adws::xml::Node;

    const TEXTS: [&str; 14] = [
        "",
        "OU=Sales,DC=example,DC=com",
        "ou=sales, dc=example, dc=com",
        "DC=example,DC=com",
        "CN=a,<GUID=03020100050407060809>;OU=Sales,DC=example,DC=com",
        "member",
        "addata:member",
        "ad:member",
        "addata:MEMBER",
        "addata:cn",
        "(member=*)",
        "(!(memberOf=a))",
        "1.2.3",
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
    ];
    let mut element = document;
    // Goes down to one of the elements.
    while rng.below(6) != 0 {
        let children: Vec<_> = (0..element.children.len())
            .filter(|at| matches!(element.children[*at], Node::Element(_)))
            .collect();
        if children.is_empty() {
            break;
        }
        let at = children[rng.below(children.len())];
        let Node::Element(child) = &mut element.children[at] else {
            unreachable!()
        };
        element = child;
    }
    let count = element.children.len();
    match rng.below(5) {
        0 if count > 0 => {
            let copy = element.children[rng.below(count)].clone();
            element.children.insert(rng.below(count + 1), copy);
        }
        1 if count > 0 => {
            element.children.remove(rng.below(count));
        }
        2 if count > 0 => {
            let last = element.children.len() - 1;
            element.children.swap(rng.below(count), last);
        }
        _ => {
            element.children.clear();
            *element = element.clone().with_text(TEXTS[rng.below(TEXTS.len())]);
        }
    }
}
