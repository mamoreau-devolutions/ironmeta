//! The bytes are worked out from the IDL of [MS-ICPR] 6 and [MS-WCCE] 6.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::collections::HashMap;
use std::fmt::Debug;
use std::time::Duration;

use ironmsrpc_core::DecodeResult;
use ironmsrpc_ndr::{NdrSyntax, RpcSid};
use picky::key::{EcCurve, PrivateKey};
use picky::x509::csr::Csr;
use picky::x509::name::DirectoryName;

use crate::{
    AnswerError, CLSID_CERT_REQUEST, CaInfo, CaType, CertTransBlob, CertificateRequest, CertificateTemplate,
    EnrollmentPermissions, EnterpriseCa, ICERT_PASSAGE, IID_CERT_REQUEST, IID_CERT_REQUEST2, Outcome, PropertyInfo,
    PropertyType, RequestAnswer, RequestBuilder, RequestCall, RequestError, RequestFormat, RequestSummary, disposition,
    property, read_number, read_templates, status, templates_dn,
};

fn check_hostile<T: Debug>(decode: fn(NdrSyntax, &[u8]) -> DecodeResult<T>, syntax: NdrSyntax, stub: &[u8]) {
    for i in 0..stub.len() {
        assert!(decode(syntax, &stub[..i]).is_err(), "{i} bytes");
        for value in [0, 1, 0x7F, 0x80, 0xFF] {
            let mut changed = stub.to_vec();
            changed[i] = value;
            let _ = decode(syntax, &changed);
        }
    }
}

fn key() -> PrivateKey {
    PrivateKey::generate_ec(EcCurve::NistP256).unwrap()
}

#[test]
fn interfaces() {
    assert_eq!(ICERT_PASSAGE.uuid.to_string(), "91ae6020-9e3c-11cf-8d7c-00aa00c091be");
    assert_eq!(CLSID_CERT_REQUEST.to_string(), "d99e6e74-fc88-11d0-b498-00a0c90312f3");
    assert_eq!(IID_CERT_REQUEST.to_string(), "d99e6e70-fc88-11d0-b498-00a0c90312f3");
    assert_eq!(IID_CERT_REQUEST2.to_string(), "5422fd3a-d4b8-4cef-a12e-e87d4ca22e90");
    let mut all = [crate::CERT_REQUEST2_READS, crate::CERT_REQUEST2_ACTIONS].concat();
    all.sort_unstable();
    assert_eq!(all, [3, 4, 5, 6, 7, 8, 9]);
}

#[test]
fn request_stubs() {
    let call = RequestCall {
        flags: 0x100,
        authority: Some(String::from("CA")),
        request_id: 0,
        serial_number: None,
        attributes: Some(String::from("a:b")),
        request: vec![0x30, 0].into(),
    };
    #[rustfmt::skip]
    let ndr20: &[u8] = &[
        0, 1, 0, 0,
        // The name: a referent, the counts, the text.
        0, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, b'C', 0, b'A', 0, 0, 0, 0, 0,
        0, 0, 0, 0,
        // The attributes: a size, a referent, the count, the text with its terminator.
        8, 0, 0, 0, 4, 0, 2, 0, 8, 0, 0, 0, b'a', 0, b':', 0, b'b', 0, 0, 0,
        2, 0, 0, 0, 8, 0, 2, 0, 2, 0, 0, 0, 0x30, 0,
    ];
    assert_eq!(call.encode(NdrSyntax::Ndr20).unwrap(), ndr20);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let stub = call.encode(syntax).unwrap();
        assert_eq!(RequestCall::decode(syntax, &stub).unwrap(), call);
        check_hostile(RequestCall::decode, syntax, &stub);
    }
    // Attributes that end before their size does, and a size that is not that of the buffer.
    for (at, value) in [(44, 0), (32, 7)] {
        let mut stub = ndr20.to_vec();
        stub[at] = value;
        assert!(RequestCall::decode(NdrSyntax::Ndr20, &stub).is_err(), "{at}");
    }

    // The state of a request: no attributes and no request.
    let state = RequestCall {
        request_id: 7,
        ..RequestCall::default()
    };
    let stub = state.encode(NdrSyntax::Ndr20).unwrap();
    assert_eq!(
        stub,
        [
            0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    assert_eq!(RequestCall::decode(NdrSyntax::Ndr20, &stub).unwrap(), state);

    // Neither the attributes nor the request go to logs.
    let text = format!("{call:?}");
    assert!(text.contains("2 bytes") && !text.contains("a:b"), "{text}");
}

#[test]
fn answer_stubs() {
    let answer = RequestAnswer {
        request_id: 9,
        disposition: disposition::UNDER_SUBMISSION,
        chain: CertTransBlob::default(),
        certificate: vec![1, 2, 3].into(),
        message: CertTransBlob::from_text("x"),
        status: 0,
    };
    #[rustfmt::skip]
    let ndr64: &[u8] = &[
        9, 0, 0, 0, 5, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 0, 0, 0, 0, 0,
        4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, b'x', 0, 0, 0,
        0, 0, 0, 0,
    ];
    let encoded = answer.encode(NdrSyntax::Ndr64).unwrap();
    // The value of a referent identifier means nothing.
    assert_eq!(encoded.len(), ndr64.len());
    assert_eq!(RequestAnswer::decode(NdrSyntax::Ndr64, ndr64).unwrap(), answer);
    for syntax in [NdrSyntax::Ndr20, NdrSyntax::Ndr64] {
        let stub = answer.encode(syntax).unwrap();
        assert_eq!(RequestAnswer::decode(syntax, &stub).unwrap(), answer);
        check_hostile(RequestAnswer::decode, syntax, &stub);
    }
}

#[test]
fn builds_requests() {
    let subject = DirectoryName::new_common_name("web01");
    let keys = [EcCurve::NistP256, EcCurve::NistP384, EcCurve::NistP521].map(|c| PrivateKey::generate_ec(c).unwrap());
    let rsa = PrivateKey::generate_rsa(2048).unwrap();
    for key in keys.iter().chain([&rsa]) {
        let request = RequestBuilder::new("WebServer")
            .unwrap()
            .subject(subject.clone())
            .dns_name("web01.example.com")
            .unwrap()
            .ip_address([192, 0, 2, 1].into())
            .user_principal_name("web@example.com")
            .unwrap()
            .attribute("rmd", "web01.example.com")
            .unwrap()
            .sign(key)
            .unwrap();
        let read = Csr::from_der(request.der()).unwrap();
        assert!(crate::server::is_signed(request.der()));
        assert_eq!(read.subject_name(), subject);
        assert_eq!(*read.public_key(), key.to_public_key().unwrap());
        assert_eq!(
            request.attributes_text(),
            "CertificateTemplate:WebServer\nrmd:web01.example.com"
        );
        // The alternative names: two IA5 strings, an address, and the name of a user as UTF-8.
        for name in [
            &b"\x82\x11web01.example.com"[..],
            b"\x87\x04\xC0\x00\x02\x01",
            b"\xA0\x11\x0C\x0Fweb@example.com",
        ] {
            assert!(request.der().windows(name.len()).any(|bytes| bytes == name));
        }
        let summary = RequestSummary::read(request.der(), &request.attributes_text()).unwrap();
        assert_eq!(summary.templates, ["WebServer"]);
        assert_eq!((summary.format, summary.on_behalf_of), (RequestFormat::Pkcs10, None));
        assert_eq!(summary.attributes, ["CertificateTemplate", "rmd"]);
    }
    let ed = PrivateKey::generate_ed(picky::key::EdAlgorithm::Ed25519, false).unwrap();
    let refused = RequestBuilder::new("User").unwrap().sign(&ed);
    assert!(matches!(refused, Err(RequestError::Key(_))), "{refused:?}");
}

/// A value must not become another attribute.
#[test]
fn refuses_what_a_ca_would_read_otherwise() {
    for template in ["", " ", "User\nSAN:upn=admin@example.com", "User\0", "User\r", " User"] {
        assert!(RequestBuilder::new(template).is_err(), "{template:?}");
    }
    let builder = || RequestBuilder::new("User").unwrap();
    for (name, value) in [
        ("a:b", "c"),
        ("a b", "c"),
        ("", "c"),
        ("certificatetemplate", "Other"),
        // The CA removes these signs from a name.
        ("Certificate-Template", "Other"),
        ("requestername", r"EXAMPLE\alice"),
    ] {
        assert!(builder().attribute(name, value).is_err(), "{name:?}");
    }
    assert!(builder().dns_name("a b").is_err());
    assert!(builder().user_principal_name("").is_err());
    assert!(builder().extension(vec![0x30, 0]).is_err());
    // An extension for the alternative names, which would be there twice.
    assert!(
        builder()
            .extension(vec![0x30, 7, 6, 3, 0x55, 0x1D, 0x11, 4, 0])
            .is_err()
    );
    assert!(builder().extension(vec![0x30, 7, 6, 3, 0x55, 0x1D, 0x25, 4, 0]).is_ok());

    let secret = builder().attribute("challenge", "Passw0rd!").unwrap();
    assert!(!format!("{secret:?}").contains("Passw0rd!"));
    let request = secret.sign(&key()).unwrap();
    assert!(!format!("{request:?}").contains("Passw0rd!"));
    assert!(CertificateRequest::from_pkcs10(vec![0x30, 0]).is_err());
}

#[test]
fn summaries_see_every_template() {
    // The extensions with a name, as a BMPString, and with an identifier.
    let name = vec![
        0x30, 0x15, 6, 9, 0x2B, 6, 1, 4, 1, 0x82, 0x37, 20, 2, 4, 8, 0x1E, 6, 0, b'S', 0, b'u', 0, b'b',
    ];
    let id = vec![
        0x30, 0x16, 6, 9, 0x2B, 6, 1, 4, 1, 0x82, 0x37, 21, 7, 4, 9, 0x30, 7, 6, 2, 0x2A, 3, 2, 1, 5,
    ];
    let request = RequestBuilder::new("User").unwrap();
    let request = request.extension(name).unwrap().extension(id).unwrap();
    let request = request.sign(&key()).unwrap();
    let read = |attributes: &str| RequestSummary::read(request.der(), attributes);
    let summary = read("Certificate-Template : Other \nnothing\nsan:dns=x").unwrap();
    assert_eq!(summary.templates, ["Other", "Sub", "1.2.3"]);
    assert_eq!(summary.attributes, ["CertificateTemplate", "san"]);

    // Cut short or changed, it is something else or malformed.
    for i in 0..request.der().len() {
        assert_eq!(RequestSummary::read(&request.der()[..i], ""), None);
        for value in [0, 0x30, 0x7F, 0x80, 0x84, 0xFF] {
            let mut changed = request.der().to_vec();
            changed[i] = value;
            let _ = RequestSummary::read(&changed, "");
        }
    }
}

#[test]
fn hostile_answers() {
    let issued = |certificate: &[u8], chain: &[u8]| RequestAnswer {
        request_id: 1,
        disposition: disposition::ISSUED,
        certificate: certificate.to_vec().into(),
        chain: chain.to_vec().into(),
        ..RequestAnswer::default()
    };
    // No certificate, something else, or a chain that is none.
    let ca = crate::server::CertificationAuthority::new("Example CA").unwrap();
    for (certificate, chain) in [(&[][..], &[][..]), (b"0\0", &[]), (ca.certificate(), b"0\0")] {
        let outcome = Outcome::read(issued(certificate, chain), false);
        assert!(matches!(outcome, Err(AnswerError::Protocol(_))), "{outcome:?}");
    }
    assert!(Outcome::read(issued(ca.certificate(), &[]), false).is_ok());

    let answer = |request_id, disposition, status| RequestAnswer {
        request_id,
        disposition,
        status,
        ..RequestAnswer::default()
    };
    // No answer at all, and a pending request that could not be asked for.
    for answer in [answer(1, 0, 0), answer(0, disposition::UNDER_SUBMISSION, 0)] {
        assert!(matches!(Outcome::read(answer, false), Err(AnswerError::Protocol(_))));
    }
    let denied = |outcome| match outcome {
        Ok(Outcome::Denied { status, .. }) => status,
        other => panic!("{other:?}"),
    };
    let template = status::UNSUPPORTED_CERT_TYPE;
    assert_eq!(denied(Outcome::read(answer(1, disposition::DENIED, 0), false)), None);
    // The reason comes as the disposition or as the result.
    assert_eq!(denied(Outcome::read(answer(1, template, 0), false)), Some(template));
    assert_eq!(denied(Outcome::read(answer(1, 0, template), false)), Some(template));
    for missing in [
        answer(1, 0, status::PROPERTY_EMPTY),
        answer(1, status::PROPERTY_EMPTY, 0),
    ] {
        let missing = Outcome::read(missing, true);
        assert_eq!(missing, Err(AnswerError::Status(status::PROPERTY_EMPTY)));
    }
    assert_eq!(status::name(template), Some("CERTSRV_E_UNSUPPORTED_CERT_TYPE"));
}

#[test]
fn properties() {
    let mut table = Vec::new();
    table.extend([0x1D, 0, 0, 0, 4, 0, 0, 0, 24, 0, 0, 0]);
    table.extend([0x0C, 0, 0, 0, 3, 0, 1, 0, 28, 0, 0, 0]);
    table.extend([b'T', 0, 0, 0, b'C', 0, 0, 0]);
    let infos = PropertyInfo::read_all(2, &table.clone().into()).unwrap();
    assert_eq!(infos[0].display_name, "T");
    assert_eq!(
        (infos[1].id, infos[1].property_type, infos[1].indexed),
        (12, PropertyType::Binary, true)
    );
    // More entries than there are, and a name outside.
    assert!(PropertyInfo::read_all(3, &table.clone().into()).is_err());
    assert!(PropertyInfo::read_all(u32::MAX, &table.clone().into()).is_err());
    table[8] = 0xFF;
    assert!(PropertyInfo::read_all(2, &table.into()).is_err());

    let info: Vec<u8> = [40, 1, 2, 1, 0, 44, 1, 0, 0, 1]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let read = CaInfo::read(&info.clone().into()).unwrap();
    assert_eq!(
        (read.ca_type, read.signing_certificates),
        (CaType::EnterpriseSubordinate, 2)
    );
    assert!(read.role_separation && read.max_property_id == 44);
    assert!(CaInfo::read(&info[..20].to_vec().into()).is_err());

    // A Windows CA sends CAINFO for the numbers in it, and a byte for a state.
    let number = |id, bytes: &[u8]| read_number(id, &bytes.to_vec().into());
    assert_eq!(number(property::SIGNING_CERTIFICATE_COUNT, &info), Ok(2));
    assert_eq!(number(property::SIGNING_CERTIFICATE_COUNT, &[3, 0, 0, 0]), Ok(3));
    assert_eq!(number(property::CRL_STATE, &[3]), Ok(3));
    assert!(number(property::CRL_STATE, &info).is_err());
    assert!(number(property::MAX_PROPERTY_ID, &info[..20]).is_err());
    assert!(number(property::CRL_STATE, &[1, 0]).is_err());
    let templates = read_templates("User\n1.2.3\nOld\n\n");
    assert_eq!(
        templates,
        [
            (String::from("User"), Some(String::from("1.2.3"))),
            (String::from("Old"), None)
        ]
    );
}

/// A type, flags, a mask, an object type and a SID.
type Ace<'a> = (u8, u8, u32, Option<[u8; 16]>, &'a [u8]);

/// A security descriptor with these entries.
fn descriptor(aces: &[Ace<'_>]) -> Vec<u8> {
    let mut entries = Vec::new();
    for (kind, flags, mask, object, sid) in aces {
        let mut body = mask.to_le_bytes().to_vec();
        if *kind >= 5 {
            body.extend(u32::from(object.is_some()).to_le_bytes());
            body.extend(object.iter().flatten());
        }
        body.extend_from_slice(sid);
        entries.extend([*kind, *flags]);
        entries.extend(u16::try_from(body.len() + 4).unwrap().to_le_bytes());
        entries.extend(body);
    }
    let mut out = vec![1, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0, 4, 0];
    out.extend(u16::try_from(entries.len() + 8).unwrap().to_le_bytes());
    out.extend(u16::try_from(aces.len()).unwrap().to_le_bytes());
    out.extend([0, 0]);
    out.extend(entries);
    out
}

#[test]
fn who_may_enroll() {
    const USERS: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0];
    const ADMINS: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 9, 0, 0, 0];
    const GUESTS: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    let sid = |bytes| RpcSid::from_bytes(bytes).unwrap();
    let enroll = [
        0x68, 0xC9, 0x10, 0x0E, 0xFB, 0x78, 0xD2, 0x11, 0x90, 0xD4, 0, 0xC0, 0x4F, 0x79, 0xDC, 0x55,
    ];
    let bytes = descriptor(&[
        (6, 0, 0x100, Some(enroll), GUESTS),
        (5, 0, 0x100, Some(enroll), USERS),
        // All extended rights, reading, an inherited entry for what is below, another right.
        (0, 0, 0x000F_01FF, None, ADMINS),
        (0, 0, 0x0002_0094, None, GUESTS),
        (0, 8, 0x100, None, GUESTS),
        (5, 0, 0x100, Some([7; 16]), GUESTS),
    ]);
    let permissions = EnrollmentPermissions::from_security_descriptor(&bytes).unwrap();
    assert_eq!(permissions.entries.as_ref().unwrap().len(), 3);
    assert!(permissions.may_enroll(&[sid(USERS)]));
    assert!(!permissions.may_auto_enroll(&[sid(USERS)]));
    assert!(permissions.may_auto_enroll(&[sid(ADMINS)]));
    // The refusal comes first.
    assert!(!permissions.may_enroll(&[sid(USERS), sid(GUESTS)]));
    assert!(!permissions.may_enroll(&[]));

    for i in 0..bytes.len() {
        assert_eq!(
            EnrollmentPermissions::from_security_descriptor(&bytes[..i]),
            None,
            "{i}"
        );
    }
    // Without a DACL everyone may; when the search left it out, nobody knows.
    let mut none = bytes;
    none[16] = 0;
    let everyone = EnrollmentPermissions::from_security_descriptor(&none).unwrap();
    assert!(everyone.may_enroll(&[]));
    none[2] = 0;
    assert_eq!(EnrollmentPermissions::from_security_descriptor(&none), None);
}

#[test]
fn directory_entries() {
    let values = |pairs: &[(&'static str, &[&[u8]])]| -> HashMap<&'static str, Vec<Vec<u8>>> {
        let values = pairs
            .iter()
            .map(|(name, values)| (*name, values.iter().map(|v| v.to_vec()).collect()));
        values.collect()
    };
    let entry = values(&[
        ("cn", &[b"Smartcard"]),
        ("displayName", &[b"Smart card"]),
        ("flags", &[b"131616"]),
        ("msPKI-Certificate-Name-Flag", &[b"-2113929215"]),
        ("msPKI-Enrollment-Flag", &[b"2"]),
        ("msPKI-Minimal-Key-Size", &[b"2048"]),
        ("msPKI-Cert-Template-OID", &[b"1.2.3"]),
        (
            "pKIExtendedKeyUsage",
            &[b"1.3.6.1.5.5.7.3.2", b"1.3.6.1.4.1.311.20.2.2"],
        ),
        // A year.
        (
            "pKIExpirationPeriod",
            &[&[0x00, 0x40, 0x39, 0x87, 0x2E, 0xE1, 0xFE, 0xFF]],
        ),
    ]);
    let template = CertificateTemplate::from_entry(|name| entry.get(name).cloned().unwrap_or_default()).unwrap();
    assert_eq!((template.name.as_str(), template.schema_version), ("Smartcard", 1));
    assert_eq!(template.name_flags, 0x8200_0001);
    assert!(template.subject_in_request() && template.needs_approval() && !template.is_for_computers());
    assert_eq!(template.validity, Some(Duration::from_secs(365 * 86400)));
    assert_eq!((template.extended_key_usages.len(), template.permissions), (2, None));

    let entry = values(&[
        ("cn", &[b"Example CA"]),
        ("dNSHostName", &[b"ca.example.com"]),
        ("certificateTemplates", &[b"User", b"Smartcard"]),
    ]);
    let ca = EnterpriseCa::from_entry(|name| entry.get(name).cloned().unwrap_or_default()).unwrap();
    assert_eq!((ca.name.as_str(), ca.templates.len()), ("Example CA", 2));
    assert_eq!(EnterpriseCa::from_entry(|_| Vec::new()), None);
    assert!(templates_dn("CN=Configuration,DC=example,DC=com").starts_with("CN=Certificate Templates,CN=Public"));
}
