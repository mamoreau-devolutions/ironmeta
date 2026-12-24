//! The examples of the RFCs, both ends against each other, and packets that nobody should send.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(unused_crate_dependencies, reason = "tests")]

use ironradius_core::{
    Attribute, AttributeKind, Code, Credential, Error, MessageAuthenticator, Method, Packet, Protected, Received,
    Request, Response, Secret, VENDOR_MICROSOFT, eap_message, method, mschap, packet_len, verify_chap,
};

const OPTIONAL: MessageAuthenticator = MessageAuthenticator::Optional;
const REQUIRED: MessageAuthenticator = MessageAuthenticator::Required;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .chars()
        .filter_map(|c| c.to_digit(16))
        .map(|d| u8::try_from(d).unwrap())
        .collect();
    digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect()
}

fn secret() -> Secret {
    "xyzzy5461".into()
}

fn login(password: &str) -> Request {
    let mut request = Request::new(Code::ACCESS_REQUEST);
    request
        .attributes
        .push(Attribute::new(AttributeKind::USER_NAME, "nemo").unwrap());
    request.password = Some(password.into());
    request
}

/// RFC 2865, sections 7.1 and 7.2.
#[test]
fn examples_of_rfc_2865() {
    let bytes = hex(
        "01 00 00 38 0f 40 3f 94 73 97 80 57 bd 83 d5 cb 98 f4 22 7a 01 06 6e 65 6d 6f 02 12 0d be 70 8d 93 d4 13 ce \
         31 96 e4 3f 78 2a 0a ee 04 06 c0 a8 01 10 05 06 00 00 00 03",
    );
    assert_eq!(Packet::decode(&bytes).unwrap().encode().unwrap(), bytes);
    assert_eq!(
        Received::open(&bytes, &secret(), REQUIRED).unwrap_err(),
        Error::MissingMessageAuthenticator
    );
    let received = Received::open(&bytes, &secret(), OPTIONAL).unwrap();
    assert_eq!(received.request().password, Some("arctangent".into()));
    assert_eq!(method(received.request()), Method::Password);
    let mut response = Response::new(Code::ACCESS_ACCEPT);
    response.attributes = vec![
        Attribute::u32(AttributeKind::SERVICE_TYPE, 1),
        Attribute::u32(AttributeKind(15), 0),
        Attribute::new(AttributeKind(14), [192, 168, 1, 3]).unwrap(),
    ];
    assert_eq!(
        received
            .seal_without_message_authenticator(&response, &secret())
            .unwrap(),
        hex(
            "02 00 00 26 86 fe 22 0e 76 24 ba 2a 10 05 f6 bf 9b 55 e0 b2 06 06 00 00 00 01 0f 06 00 00 00 00 0e 06 c0 \
             a8 01 03"
        )
    );

    let bytes = hex(
        "01 01 00 47 2a ee 86 f0 8d 0d 55 96 9c a5 97 8e 0d 33 67 a2 01 08 66 6c 6f 70 73 79 03 13 16 e9 75 57 c3 16 18 \
         58 95 f2 93 ff 63 44 07 72 75 04 06 c0 a8 01 10 05 06 00 00 00 14 06 06 00 00 00 02 07 06 00 00 00 01",
    );
    let received = Received::open(&bytes, &secret(), OPTIONAL).unwrap();
    assert_eq!(
        verify_chap(&received.request().attributes, &"arctangent".into()),
        Some(true)
    );
    assert_eq!(
        verify_chap(&received.request().attributes, &"another".into()),
        Some(false)
    );
    assert_eq!(method(received.request()), Method::Chap);
}

/// RFC 5997, section 6.1.
#[test]
fn example_of_rfc_5997() {
    let bytes = hex(
        "0c da 00 26 8a 54 f4 68 6f b3 94 c5 28 66 e3 02 18 5d 06 23 50 12 5a 66 5e 2e 1e 84 11 f3 e2 43 82 20 97 c8 4f a3",
    );
    let received = Received::open(&bytes, &secret(), REQUIRED).unwrap();
    assert_eq!(received.request().code, Code::STATUS_SERVER);
    let answer = received
        .seal_without_message_authenticator(&Response::new(Code::ACCESS_ACCEPT), &secret())
        .unwrap();
    assert_eq!(
        answer,
        hex("02 da 00 14 ef 0d 55 2a 4b f2 d6 93 ec 2b 6f e8 b5 41 1d 66")
    );
    // It always needs a Message-Authenticator.
    let bare = Packet {
        attributes: Vec::new(),
        ..Packet::decode(&bytes).unwrap()
    };
    assert_eq!(
        Received::open(&bare.encode().unwrap(), &secret(), OPTIONAL).unwrap_err(),
        Error::MissingMessageAuthenticator
    );
}

#[test]
fn passwords() {
    let longest = "x".repeat(128);
    for password in [
        "",
        "short",
        "sixteen letters!",
        "seventeen letters",
        "pässword",
        &longest,
    ] {
        let sealed = login(password).seal(1, &secret()).unwrap();
        let packet = Packet::decode(sealed.bytes()).unwrap();
        assert_eq!(packet.attributes[0].kind(), AttributeKind::MESSAGE_AUTHENTICATOR);
        let received = Received::open(sealed.bytes(), &secret(), REQUIRED).unwrap();
        assert_eq!(*received.request(), login(password));
    }
    assert!(login(&"x".repeat(129)).seal(1, &secret()).is_err());
    assert!(login("ends with\0").seal(1, &secret()).is_err());
    assert_eq!(login("x").seal(1, &"".into()).unwrap_err(), Error::EmptySecret);
    assert!(!format!("{:?}", login("hush")).contains("hush"));
}

#[test]
fn answers() {
    let sealed = login("arctangent").seal(9, &secret()).unwrap();
    let mut packet = Packet::decode(sealed.bytes()).unwrap();
    let received = Received::open(sealed.bytes(), &secret(), REQUIRED).unwrap();
    let mut response = Response::new(Code::ACCESS_ACCEPT);
    response.attributes = vec![
        Attribute::new(AttributeKind::REPLY_MESSAGE, "Hello ").unwrap(),
        Attribute::new(AttributeKind::REPLY_MESSAGE, "you").unwrap(),
        Attribute::vendor(VENDOR_MICROSOFT, 7, &[0, 0, 0, 1]).unwrap(),
    ];
    response.protected = vec![
        Protected::MppeSendKey(Secret::new([1; 32])),
        Protected::MppeRecvKey(Secret::new([2; 32])),
        Protected::TunnelPassword {
            tag: 1,
            value: "tunnel".into(),
        },
    ];
    let answer = received.seal(&response, &secret()).unwrap();
    let opened = sealed.open(&answer, &secret(), REQUIRED).unwrap();
    assert_eq!(opened, response);
    assert_eq!(opened.reply_message().unwrap(), "Hello you");

    // Every changed bit is seen, and every length.
    for at in 0..answer.len() {
        for bit in 0..8 {
            let mut changed = answer.clone();
            changed[at] ^= 1 << bit;
            assert!(
                sealed.open(&changed, &secret(), OPTIONAL).is_err(),
                "byte {at}, bit {bit}"
            );
        }
        assert!(sealed.open(&answer[..at], &secret(), OPTIONAL).is_err());
    }
    assert_eq!(
        sealed.open(&answer, &"another".into(), REQUIRED).unwrap_err(),
        Error::WrongAuthenticator
    );
    // To another request with the same number.
    let other = login("arctangent").seal(9, &secret()).unwrap();
    assert_eq!(
        other.open(&answer, &secret(), REQUIRED).unwrap_err(),
        Error::WrongAuthenticator
    );

    let old = received
        .seal_without_message_authenticator(&response, &secret())
        .unwrap();
    assert_eq!(
        sealed.open(&old, &secret(), REQUIRED).unwrap_err(),
        Error::MissingMessageAuthenticator
    );
    assert_eq!(sealed.open(&old, &secret(), OPTIONAL).unwrap(), response);

    // A Proxy-State goes back to who sent it, and is refused by who did not.
    packet.attributes.remove(0);
    packet
        .attributes
        .push(Attribute::new(AttributeKind::PROXY_STATE, "from a proxy").unwrap());
    let bytes = packet.encode().unwrap();
    assert_eq!(
        Received::open(&bytes, &secret(), OPTIONAL).unwrap_err(),
        Error::MissingMessageAuthenticator
    );
    response.attributes = vec![Attribute::new(AttributeKind::PROXY_STATE, "forged").unwrap()];
    let answer = received.seal(&response, &secret()).unwrap();
    assert_eq!(
        sealed.open(&answer, &secret(), OPTIONAL).unwrap_err(),
        Error::UnexpectedProxyState
    );
    let answer = received
        .seal(&Response::new(Code::ACCOUNTING_RESPONSE), &secret())
        .unwrap();
    assert!(matches!(
        sealed.open(&answer, &secret(), OPTIONAL),
        Err(Error::UnexpectedCode { .. })
    ));
}

#[test]
fn accounting() {
    let mut request = Request::new(Code::ACCOUNTING_REQUEST);
    request.attributes = vec![
        Attribute::u32(AttributeKind::ACCT_STATUS_TYPE, 1),
        Attribute::new(AttributeKind::ACCT_SESSION_ID, "1").unwrap(),
    ];
    let sealed = request.seal(3, &secret()).unwrap();
    let received = Received::open(sealed.bytes(), &secret(), REQUIRED).unwrap();
    assert_eq!(*received.request(), request);
    let answer = received
        .seal(&Response::new(Code::ACCOUNTING_RESPONSE), &secret())
        .unwrap();
    assert_eq!(answer.len(), 20);
    sealed.open(&answer, &secret(), REQUIRED).unwrap();
    let mut changed = sealed.bytes().to_vec();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(
        Received::open(&changed, &secret(), REQUIRED).unwrap_err(),
        Error::WrongAuthenticator
    );
}

#[test]
fn credentials() {
    let password = Secret::from("clientPass");
    for (credential, expected) in [
        (Credential::Password(password.clone()), Method::Password),
        (Credential::Chap(password.clone()), Method::Chap),
        (Credential::MsChap2(password.clone()), Method::MsChap),
        (Credential::Eap(vec![7; 600]), Method::Eap),
        (Credential::None, Method::None),
    ] {
        let prepared = credential.prepare("User").unwrap();
        let mut request = Request::new(Code::ACCESS_REQUEST);
        request.password = prepared.password;
        request.attributes = prepared.attributes;
        let sealed = request.seal(0, &secret()).unwrap();
        let received = Received::open(sealed.bytes(), &secret(), REQUIRED).unwrap();
        assert_eq!(method(received.request()), expected);
        let mut accept = Response::new(Code::ACCESS_ACCEPT);
        assert_eq!(prepared.check.check(&accept).is_err(), expected == Method::MsChap);
        if expected == Method::MsChap {
            let success = mschap::verify(&received.request().attributes, "User", &password).unwrap();
            accept.attributes.push(success.unwrap().unwrap());
            prepared.check.check(&accept).unwrap();
        }
        if expected == Method::Eap {
            assert_eq!(eap_message(&received.request().attributes).unwrap(), [7; 600]);
        }
    }
}

#[test]
fn hostile_packets() {
    assert_eq!(packet_len(&[1, 2, 0]).unwrap(), None);
    assert_eq!(packet_len(&[1, 2, 0, 20]).unwrap(), Some(20));
    for len in [0u16, 19, 4097, 0xffff] {
        let len = len.to_be_bytes();
        assert!(packet_len(&[1, 2, len[0], len[1]]).is_err());
    }
    let packet = |attributes: &[u8]| {
        let mut bytes = vec![1, 0, 0, u8::try_from(20 + attributes.len()).unwrap()];
        bytes.extend([0; 16]);
        bytes.extend(attributes);
        bytes
    };
    for attributes in [&[1u8][..], &[1, 0], &[1, 1], &[1, 3], &[1, 255, 0], &[1, 3, 0, 1]] {
        assert!(Packet::decode(&packet(attributes)).is_err(), "{attributes:?}");
    }
    assert_eq!(Packet::decode(&packet(&[1, 2])).unwrap().attributes.len(), 1);
    // Padding.
    let mut padded = packet(&[1, 3, 0]);
    padded.extend([0xff; 9]);
    Packet::decode(&padded).unwrap();

    // Values of a wrong length behind right checksums.
    for (kind, value) in [
        (AttributeKind::USER_PASSWORD, vec![0; 15]),
        (AttributeKind::USER_PASSWORD, vec![]),
        (AttributeKind::USER_PASSWORD, vec![0; 144]),
        (AttributeKind::MESSAGE_AUTHENTICATOR, vec![0; 16]),
    ] {
        let mut request = Request::new(Code::ACCESS_REQUEST);
        request.attributes.push(Attribute::new(kind, value).unwrap());
        let sealed = request.seal(0, &secret()).unwrap();
        assert!(matches!(
            Received::open(sealed.bytes(), &secret(), REQUIRED),
            Err(Error::Malformed { .. })
        ));
    }
    let sealed = login("x").seal(0, &secret()).unwrap();
    let received = Received::open(sealed.bytes(), &secret(), REQUIRED).unwrap();
    for value in [
        Attribute::new(AttributeKind::TUNNEL_PASSWORD, []).unwrap(),
        Attribute::new(AttributeKind::TUNNEL_PASSWORD, [1]).unwrap(),
        Attribute::new(AttributeKind::TUNNEL_PASSWORD, [1, 0x80, 0]).unwrap(),
        Attribute::new(AttributeKind::TUNNEL_PASSWORD, [1; 20]).unwrap(),
        Attribute::vendor(VENDOR_MICROSOFT, mschap::MPPE_RECV_KEY, &[0; 3]).unwrap(),
    ] {
        let mut response = Response::new(Code::ACCESS_ACCEPT);
        response.attributes.push(value);
        let answer = received.seal(&response, &secret()).unwrap();
        assert!(sealed.open(&answer, &secret(), REQUIRED).is_err());
    }
    // Vendors with a form of their own stay as they are.
    for value in [
        &[0u8, 0][..],
        &[0, 0, 1, 55],
        &[0, 0, 1, 55, 1, 1],
        &[0, 0, 1, 55, 1, 9, 0],
    ] {
        let attribute = Attribute::new(AttributeKind::VENDOR_SPECIFIC, value).unwrap();
        assert_eq!(attribute.vendor_attributes(), None);
    }

    // Too much for one packet.
    let mut request = login("x");
    let long = Attribute::new(AttributeKind::REPLY_MESSAGE, [0; 253]).unwrap();
    request.attributes.extend(core::iter::repeat_n(long, 16));
    assert!(matches!(request.seal(0, &secret()), Err(Error::TooLong { .. })));
    assert!(Attribute::new(AttributeKind::USER_NAME, [0; 254]).is_err());
    assert!(Attribute::vendor(VENDOR_MICROSOFT, 1, &[0; 248]).is_err());
}
