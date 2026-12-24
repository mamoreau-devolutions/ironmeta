use crate::{Invitation, InvitationError, KeyHashAlgorithm, ShadowEndpoint};

/// The example of [MS-RAI] 2.2.2, without the line break that its page has in `ID`.
const EXAMPLE: &str = r#"<E>
<A KH="YiKwWUY8Ioq5NB3wAQHSbs5kwrM=" KH2="sha256:wKSAkAV3sBfa9WpuRFJcP9q1twJc6wOBuoJ9tsyXwpk=" ID="8rYm30RBW8/4dAWoUsWbFCF5jno/7jr5tNpHQc2goLbw4uuBBJvLsU02YYLlBMg5"/>
<C>
<T ID="1" SID="1440550163">
<L P="49749" N="2001:4898:1a:5:79e2:3356:9b22:3470"/>
<L P="49751" N="172.31.250.64"/>
</T>
</C>
</E>"#;
const A: &str = r#"<A KH="YiKwWUY8Ioq5NB3wAQHSbs5kwrM=" ID="i"/>"#;
const L: &str = r#"<L P="1" N="h"/>"#;

fn with(authentication: &str, listeners: &str) -> String {
    format!("<E>{authentication}<C><T>{listeners}</T></C></E>")
}

fn error(text: &str) -> InvitationError {
    Invitation::parse(text).expect_err(text)
}

#[test]
fn example_of_the_specification() {
    let invitation = Invitation::parse(EXAMPLE).unwrap();
    assert_eq!(invitation.text(), EXAMPLE);
    assert_eq!(
        invitation.authentication(),
        "8rYm30RBW8/4dAWoUsWbFCF5jno/7jr5tNpHQc2goLbw4uuBBJvLsU02YYLlBMg5"
    );
    assert_eq!(invitation.key_hash().algorithm, KeyHashAlgorithm::Sha256);
    assert_eq!(
        invitation.key_hash().digest.first_chunk(),
        Some(&[0xC0, 0xA4, 0x80, 0x90])
    );
    assert_eq!(invitation.session(), Some("1440550163"));
    let listeners: Vec<_> = invitation
        .listeners()
        .iter()
        .map(|l| (l.host.as_str(), l.endpoint.clone()))
        .collect();
    assert_eq!(
        listeners,
        [
            ("2001:4898:1a:5:79e2:3356:9b22:3470", ShadowEndpoint::Port(49749)),
            ("172.31.250.64", ShadowEndpoint::Port(49751)),
        ]
    );
    let shown = format!("{invitation:?}");
    assert!(!shown.contains("8rYm30") && !shown.contains("<E>"), "{shown}");
}

#[test]
fn other_forms() {
    let text = with(A, L);
    let invitation = Invitation::parse(&text).unwrap();
    assert_eq!(invitation.key_hash().algorithm, KeyHashAlgorithm::Sha1);
    assert_eq!(invitation.session(), None);

    // A declaration, single quotes, references, what is unknown, and a WebSocket.
    let text = "\u{FEFF}<?xml version=\"1.0\"?> <E V='2'><X><A/></X><A ID='a&amp;&#x62;&#99;\r\nd' \
                KH='YiKwWUY8Ioq5NB3wAQHSbs5kwrM=' ></A ><C><T SID='7'><L N='pc' P='0' U='wss://pc/x?a=1'/></T></C></E>\n";
    let invitation = Invitation::parse(text).unwrap();
    assert_eq!(invitation.authentication(), "a&bc d");
    assert_eq!(
        invitation.listeners().first().map(|l| &l.endpoint),
        Some(&ShadowEndpoint::Uri("wss://pc/x?a=1".into()))
    );
}

#[test]
fn invalid_values() {
    use InvitationError::{Invalid, Missing, TooLong, TooMany};
    let a = |attributes: &str| with(&format!("<A {attributes}/>"), L);
    let l = |attributes: &str| with(A, &format!("<L {attributes}/>"));
    let kh = r#"KH="YiKwWUY8Ioq5NB3wAQHSbs5kwrM=""#;
    for (text, expected) in [
        (String::new(), Missing("E")),
        ("<X/>".into(), Missing("E")),
        ("<E/>".into(), Missing("A")),
        (with("", L), Missing("A")),
        (with(A, ""), Missing("L")),
        (with(&format!("{A}{A}"), L), Invalid("A")),
        (a(kh), Missing("ID")),
        (a(&format!(r#"{kh} ID="""#)), Missing("ID")),
        (a(r#"ID="i""#), Missing("KH")),
        (a(r#"ID="i" KH="YiKw""#), Invalid("KH")),
        (a(r#"ID="i" KH="YiKwWUY8Ioq5NB3wAQHSbs5kwrM""#), Invalid("KH")),
        // The last digit has bits that no byte takes.
        (a(r#"ID="i" KH="YiKwWUY8Ioq5NB3wAQHSbs5kwrN=""#), Invalid("KH")),
        (a(r#"ID="i" KH="YiKwWUY8Ioq5NB3wAQHSbs5k=rM=""#), Invalid("KH")),
        // No way back to KH.
        (a(&format!(r#"ID="i" {kh} KH2="""#)), Invalid("KH2")),
        (a(&format!(r#"ID="i" {kh} KH2="md5:YiKw""#)), Invalid("KH2")),
        (a(&format!(r#"ID="i" {kh} KH2="sha256:YiKw""#)), Invalid("KH2")),
        (l(r#"P="1""#), Missing("N")),
        (l(r#"N="h""#), Missing("P")),
        (l(r#"N="h" P="0""#), Invalid("P")),
        (l(r#"N="h" P="65536""#), Invalid("P")),
        (l(r#"N="h" P="+1""#), Invalid("P")),
        (l(r#"N="h" P="000001""#), Invalid("P")),
        (l(r#"N="h h" P="1""#), Invalid("N")),
        (l(r#"N="user@h" P="1""#), Invalid("N")),
        (l(r#"N="h/x" P="1""#), Invalid("N")),
        (l(&format!(r#"N="{}" P="1""#, "h".repeat(256))), Invalid("N")),
        (l(r#"N="h" U="""#), Invalid("U")),
        (l(r#"N="h" U="wss://h /""#), Invalid("U")),
        (with(A, &L.repeat(65)), TooMany),
        (format!("<E>{}", "<X>".repeat(8)), TooMany),
        (with(A, &" ".repeat(8192)), TooLong),
    ] {
        assert_eq!(error(&text), expected, "{text}");
    }
    assert!(Invitation::parse(&with(A, &L.repeat(64))).is_ok());
}

#[test]
fn malformed_documents() {
    for text in [
        "x",
        "<E",
        "<E>",
        "</E>",
        "<E></X>",
        "<E></E></E>",
        "<E/><E/>",
        "<E>x</E>",
        "< E/>",
        "<E / >",
        "<1/>",
        "<a:E/>",
        "<E a/>",
        "<E a=1/>",
        "<E a='1/>",
        "<E a='1'b='2'/>",
        "<E a='1' a='2'/>",
        "<E a='<'/>",
        "<E a='&'/>",
        "<E a='&x;'/>",
        "<E a='&#0;'/>",
        "<E a='&#x;'/>",
        "<E a='&#+65;'/>",
        "<E a='&#xD800;'/>",
        "<E a='&#x110000;'/>",
        "<E a='\u{1}'/>",
        "<!DOCTYPE E [<!ENTITY x 'y'>]><E/>",
        "<E><!-- x --></E>",
        "<E><![CDATA[x]]></E>",
        "<E><?x y?></E>",
        "\u{A0}<E/>",
    ] {
        assert_eq!(error(text), InvitationError::Malformed, "{text}");
    }
}

/// Nothing that a server sends stops the client: each text cut short, or with another character somewhere.
#[test]
fn hostile_texts() {
    for (at, _) in EXAMPLE.char_indices() {
        let (start, end) = EXAMPLE.split_at(at);
        error(start);
        for other in ["", "<", ">", "\"", "&", ";", "=", "\0", "\u{10FFFF}"] {
            let _ = Invitation::parse(&format!("{start}{other}{end}"));
            let _ = Invitation::parse(&format!("{start}{other}{}", end.get(1..).unwrap_or_default()));
        }
    }
}
