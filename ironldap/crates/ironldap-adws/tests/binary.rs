//! The binary XML format: the examples of the specifications, and documents that are not valid.

use ironldap_adws::binary::{
    Limits, MAX_DEPTH, ReceivedStrings, SentStrings, decode_document, decode_message, encode_document, encode_message,
};
use ironldap_adws::xml::{DateTime, DateTimeKind, Decimal, Element, Text};

const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
const ADDRESSING: &str = "http://www.w3.org/2005/08/addressing";

fn hex(text: &str) -> Vec<u8> {
    text.split_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).expect("hexadecimal"))
        .collect()
}

/// A string table with `str1`, `str3`, up to `str21`: the examples have some odd identifiers.
fn table() -> Vec<u8> {
    let strings: Vec<u8> = (1..=21u8)
        .step_by(2)
        .flat_map(|id| {
            let string = format!("str{id}");
            let mut bytes = vec![u8::try_from(string.len()).expect("a short string")];
            bytes.extend(string.into_bytes());
            bytes
        })
        .collect();
    let mut table = vec![u8::try_from(strings.len()).expect("a short table")];
    table.extend(strings);
    table
}

/// The examples of \[MC-NBFX\] 3, where `strN` is a string that the document refers to. A comment and the arrays are
/// put inside an element, because they are no document of their own. The attribute of the example of a qualified name is
/// `str0`, because `str880` is a URI.
const EXAMPLES: &[(&str, &str)] = &[
    ("40 03 64 6F 63 01", r#"<doc></doc>"#),
    ("40 01 72 02 07 63 6F 6D 6D 65 6E 74 01", r#"<r></r>"#),
    (
        "40 01 72 03 40 03 61 72 72 01 8B 03 33 33 88 88 DD DD 01",
        r#"<r><arr>13107</arr><arr>-30584</arr><arr>-8739</arr></r>"#,
    ),
    ("40 03 64 6F 63 04 04 61 74 74 72 84 01", r#"<doc attr="false"></doc>"#),
    (
        "40 03 64 6F 63 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 05 03 70 72 65 04 61 74 74 72 84 01",
        r#"<doc xmlns:pre="http://abc" pre:attr="false"></doc>"#,
    ),
    ("40 03 64 6F 63 06 08 86 01", r#"<doc str8="true"></doc>"#),
    (
        "40 03 64 6F 63 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 07 03 70 72 65 00 86 01",
        r#"<doc xmlns:pre="http://abc" pre:str0="true"></doc>"#,
    ),
    (
        "40 03 64 6F 63 08 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<doc xmlns="http://abc"></doc>"#,
    ),
    (
        "40 03 64 6F 63 09 01 70 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<doc xmlns:p="http://abc"></doc>"#,
    ),
    ("40 03 64 6F 63 0A 04 01", r#"<doc xmlns="str4"></doc>"#),
    ("40 03 64 6F 63 0B 01 70 04 01", r#"<doc xmlns:p="str4"></doc>"#),
    (
        "40 03 64 6F 63 09 01 66 0A 68 74 74 70 3A 2F 2F 61 62 63 11 0B 98 05 68 65 6C 6C 6F 01",
        r#"<doc xmlns:f="http://abc" f:str11="hello"></doc>"#,
    ),
    (
        "40 03 64 6F 63 09 01 78 0A 68 74 74 70 3A 2F 2F 61 62 63 23 15 98 05 77 6F 72 6C 64 01",
        r#"<doc xmlns:x="http://abc" x:str21="world"></doc>"#,
    ),
    (
        "40 03 64 6F 63 09 01 6B 0A 68 74 74 70 3A 2F 2F 61 62 63 30 04 61 74 74 72 86 01",
        r#"<doc xmlns:k="http://abc" k:attr="true"></doc>"#,
    ),
    (
        "40 03 64 6F 63 09 01 7A 0A 68 74 74 70 3A 2F 2F 61 62 63 3F 03 61 62 63 98 03 78 79 7A 01",
        r#"<doc xmlns:z="http://abc" z:abc="xyz"></doc>"#,
    ),
    ("40 03 64 6F 63 01", r#"<doc></doc>"#),
    (
        "41 03 70 72 65 03 64 6F 63 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<pre:doc xmlns:pre="http://abc"></pre:doc>"#,
    ),
    ("42 0E 01", r#"<str14></str14>"#),
    (
        "43 03 70 72 65 0E 09 03 70 72 65 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<pre:str14 xmlns:pre="http://abc"></pre:str14>"#,
    ),
    (
        "44 0A 09 01 61 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<a:str10 xmlns:a="http://abc"></a:str10>"#,
    ),
    (
        "56 26 09 01 73 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<s:str38 xmlns:s="http://abc"></s:str38>"#,
    ),
    (
        "5E 05 68 65 6C 6C 6F 09 01 61 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<a:hello xmlns:a="http://abc"></a:hello>"#,
    ),
    (
        "70 09 4D 79 4D 65 73 73 61 67 65 09 01 73 0A 68 74 74 70 3A 2F 2F 61 62 63 01",
        r#"<s:MyMessage xmlns:s="http://abc"></s:MyMessage>"#,
    ),
    ("40 03 64 6F 63 06 A0 03 80 01", r#"<doc str416="0"></doc>"#),
    ("40 03 61 62 63 81", r#"<abc>0</abc>"#),
    ("40 03 64 6F 63 06 00 82 01", r#"<doc str0="1"></doc>"#),
    ("40 03 61 62 63 83", r#"<abc>1</abc>"#),
    ("40 03 64 6F 63 06 00 84 01", r#"<doc str0="false"></doc>"#),
    ("40 03 61 62 63 85", r#"<abc>false</abc>"#),
    ("40 03 64 6F 63 06 00 86 01", r#"<doc str0="true"></doc>"#),
    ("40 03 61 62 63 87", r#"<abc>true</abc>"#),
    ("40 03 64 6F 63 06 EC 01 88 DE 01", r#"<doc str236="-34"></doc>"#),
    ("42 9A 01 89 7F", r#"<str154>127</str154>"#),
    ("40 03 64 6F 63 06 EC 01 8A 00 80 01", r#"<doc str236="-32768"></doc>"#),
    ("42 9A 01 8B FF 7F", r#"<str154>32767</str154>"#),
    (
        "40 03 64 6F 63 06 EC 01 8C 15 CD 5B 07 01",
        r#"<doc str236="123456789"></doc>"#,
    ),
    ("42 9A 01 8D FF FF FF 7F", r#"<str154>2147483647</str154>"#),
    (
        "40 03 64 6F 63 06 EC 01 8E 00 00 00 80 00 00 00 00 01",
        r#"<doc str236="2147483648"></doc>"#,
    ),
    (
        "42 9A 01 8F 00 00 00 00 00 01 00 00",
        r#"<str154>1099511627776</str154>"#,
    ),
    ("40 03 64 6F 63 04 01 61 90 CD CC 8C 3F 01", r#"<doc a="1.1"></doc>"#),
    ("40 05 50 72 69 63 65 91 CD CC 01 42", r#"<Price>32.45</Price>"#),
    (
        "40 03 64 6F 63 04 01 61 92 74 57 14 8B 0A BF 05 40 01",
        r#"<doc a="2.71828182845905"></doc>"#,
    ),
    ("40 02 50 49 93 11 2D 44 54 FB 21 09 40", r#"<PI>3.14159265358979</PI>"#),
    (
        "40 03 64 6F 63 04 03 69 6E 74 94 00 00 06 00 00 00 00 00 80 2D 4E 00 00 00 00 00 01",
        r#"<doc int="5.123456"></doc>"#,
    ),
    (
        "40 08 4D 61 78 56 61 6C 75 65 95 00 00 00 00 FF FF FF FF FF FF FF FF FF FF FF FF",
        r#"<MaxValue>79228162514264337593543950335</MaxValue>"#,
    ),
    (
        "40 03 64 6F 63 06 6E 96 FF 3F 37 F4 75 28 CA 2B 01",
        r#"<doc str110="9999-12-31T23:59:59.9999999"></doc>"#,
    ),
    (
        "42 6C 97 00 40 8E F9 5B 47 C8 08",
        r#"<str108>2006-05-17T00:00:00</str108>"#,
    ),
    ("40 03 64 6F 63 98 05 68 65 6C 6C 6F 01", r#"<doc>hello</doc>"#),
    ("40 01 61 99 05 68 65 6C 6C 6F", r#"<a>hello</a>"#),
    ("40 03 64 6F 63 9A 05 00 68 65 6C 6C 6F 01", r#"<doc>hello</doc>"#),
    ("40 01 61 9B 05 00 68 65 6C 6C 6F", r#"<a>hello</a>"#),
    ("40 03 64 6F 63 9C 05 00 00 00 68 65 6C 6C 6F 01", r#"<doc>hello</doc>"#),
    ("40 01 61 9D 05 00 00 00 68 65 6C 6C 6F", r#"<a>hello</a>"#),
    (
        "40 03 64 6F 63 9E 08 00 01 02 03 04 05 06 07 01",
        r#"<doc>AAECAwQFBgc=</doc>"#,
    ),
    (
        "40 06 42 61 73 65 36 34 9F 08 00 01 02 03 04 05 06 07",
        r#"<Base64>AAECAwQFBgc=</Base64>"#,
    ),
    (
        "40 03 64 6F 63 A0 08 00 00 01 02 03 04 05 06 07 01",
        r#"<doc>AAECAwQFBgc=</doc>"#,
    ),
    (
        "40 06 42 61 73 65 36 34 A1 08 00 00 01 02 03 04 05 06 07",
        r#"<Base64>AAECAwQFBgc=</Base64>"#,
    ),
    (
        "40 03 64 6F 63 A2 08 00 00 00 00 01 02 03 04 05 06 07 01",
        r#"<doc>AAECAwQFBgc=</doc>"#,
    ),
    (
        "40 06 42 61 73 65 36 34 A3 08 00 00 00 00 01 02 03 04 05 06 07",
        r#"<Base64>AAECAwQFBgc=</Base64>"#,
    ),
    (
        "40 03 64 6F 63 04 01 61 A4 88 7B 98 05 68 65 6C 6C 6F 86 A6 01",
        r#"<doc a="123 hello true"></doc>"#,
    ),
    (
        "40 03 64 6F 63 04 01 61 A4 88 7B 98 05 68 65 6C 6C 6F 86 A6 01",
        r#"<doc a="123 hello true"></doc>"#,
    ),
    ("40 03 64 6F 63 04 01 61 A8 01", r#"<doc a=""></doc>"#),
    ("40 03 64 6F 63 A9", r#"<doc></doc>"#),
    ("40 03 64 6F 63 04 02 6E 73 AA 38 01", r#"<doc ns="str56"></doc>"#),
    ("40 04 54 79 70 65 AB C4 01", r#"<Type>str196</Type>"#),
    (
        "40 03 64 6F 63 AC 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF 01",
        r#"<doc>urn:uuid:33221100-5544-7766-8899-aabbccddeeff</doc>"#,
    ),
    (
        "42 1A AD 00 11 22 33 44 55 66 77 88 99 AA BB CC DD EE FF",
        r#"<str26>urn:uuid:33221100-5544-7766-8899-aabbccddeeff</str26>"#,
    ),
    ("40 03 64 6F 63 AE 00 C4 F5 32 FF FF FF FF 01", r#"<doc>-PT5M44S</doc>"#),
    ("42 94 07 AF 00 B0 8E F0 1B 00 00 00", r#"<str916>PT3H20M</str916>"#),
    (
        "40 03 64 6F 63 B0 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F 01",
        r#"<doc>03020100-0504-0706-0809-0a0b0c0d0e0f</doc>"#,
    ),
    (
        "40 02 49 44 B1 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F",
        r#"<ID>03020100-0504-0706-0809-0a0b0c0d0e0f</ID>"#,
    ),
    (
        "40 03 64 6F 63 B2 FF FF FF FF FF FF FF FF 01",
        r#"<doc>18446744073709551615</doc>"#,
    ),
    (
        "42 9A 01 B3 FE FF FF FF FF FF FF FF",
        r#"<str154>18446744073709551614</str154>"#,
    ),
    ("40 03 64 6F 63 B4 01 01", r#"<doc>true</doc>"#),
    (
        "40 01 72 03 40 03 61 72 72 01 B5 05 01 00 01 00 01 01",
        r#"<r><arr>true</arr><arr>false</arr><arr>true</arr><arr>false</arr><arr>true</arr></r>"#,
    ),
    (
        "40 03 64 6F 63 04 01 75 B6 06 75 00 6E 00 69 00 01",
        r#"<doc u="uni"></doc>"#,
    ),
    ("40 01 55 B7 06 75 00 6E 00 69 00", r#"<U>uni</U>"#),
    (
        "40 03 64 6F 63 04 03 75 31 36 B8 08 00 75 00 6E 00 69 00 32 00 01",
        r#"<doc u16="uni2"></doc>"#,
    ),
    ("40 03 55 31 36 B9 08 00 75 00 6E 00 69 00 32 00", r#"<U16>uni2</U16>"#),
    (
        "40 03 64 6F 63 04 03 75 33 32 BA 04 00 00 00 33 00 32 00 01",
        r#"<doc u32="32"></doc>"#,
    ),
    ("40 03 55 33 32 BB 04 00 00 00 33 00 32 00", r#"<U32>32</U32>"#),
    ("40 03 64 6F 63 06 00 BC 08 8E 07 01", r#"<doc str0="i:str910"></doc>"#),
    ("40 04 54 79 70 65 BD 12 90 07", r#"<Type>s:str912</Type>"#),
];

/// The strings of \[MC-NBFS\] that the examples refer to.
const EXAMPLE_STRINGS: &[(&str, &str)] = &[
    ("str916", "dateTime"),
    ("str912", "double"),
    ("str910", "float"),
    ("str416", "RequestType"),
    ("str236", "Offset"),
    ("str196", "X509v3Certificate"),
    ("str154", "Value"),
    ("str110", "Expires"),
    ("str108", "Created"),
    ("str56", "http://schemas.microsoft.com/ws/2006/05/rm"),
    ("str38", "DigestMethod"),
    ("str26", "MessageID"),
    ("str14", "Body"),
    ("str10", "Action"),
    ("str8", "Header"),
    ("str4", "http://www.w3.org/2003/05/soap-envelope"),
    ("str0", "mustUnderstand"),
];

#[test]
fn reads_the_examples_of_the_format() {
    for (bytes, expected) in EXAMPLES {
        let mut message = table();
        message.extend(hex(bytes));
        let element = decode_message(&message, &mut ReceivedStrings::default(), &Limits::default())
            .unwrap_or_else(|error| panic!("{bytes}: {error}"));
        let expected = EXAMPLE_STRINGS
            .iter()
            .fold((*expected).to_owned(), |text, (id, string)| text.replace(id, string));
        assert_eq!(element.to_xml(), expected, "{bytes}");

        // What is written reads as the same document, with and without a session.
        let again = decode_document(&encode_document(&element).expect("encode"), &Limits::default()).expect("decode");
        assert_eq!(again.to_xml(), expected, "{bytes}");
        let bytes = encode_message(&element, &mut SentStrings::default()).expect("encode");
        let again = decode_message(&bytes, &mut ReceivedStrings::default(), &Limits::default()).expect("decode");
        assert_eq!(again.to_xml(), expected);
    }
}

fn envelope(action: &str, body: Element) -> Element {
    Element::new("s", SOAP, "Envelope")
        .with_declaration("a", ADDRESSING)
        .with_child(
            Element::new("s", SOAP, "Header").with_child(
                Element::new("a", ADDRESSING, "Action")
                    .with_attribute("s", SOAP, "mustUnderstand", 1_i64)
                    .with_text(action),
            ),
        )
        .with_child(Element::new("s", SOAP, "Body").with_child(body))
}

/// The example of \[MC-NBFS\] 3.
#[test]
fn writes_the_example_of_soap() {
    let document = envelope("action", Element::new("", "", "Inventory").with_text(0_i64));
    let bytes = hex(
        "56 02 0B 01 61 06 0B 01 73 04 56 08 44 0A 1E 00 82 99 06 61 63 74 69 6F 6E 01 56 0E 40 09 49 6E 76 65 6E 74 6F \
         72 79 81 01 01",
    );
    assert_eq!(encode_document(&document).expect("encode"), bytes);
    let read = decode_document(&bytes, &Limits::default()).expect("decode");
    assert_eq!(read.to_xml(), encoded_and_read(&document).to_xml());
    let header = read.child(SOAP, "Header").expect("header");
    let action = header.child(ADDRESSING, "Action").expect("action");
    assert_eq!(action.text(), "action");
    assert_eq!(action.attribute(SOAP, "mustUnderstand"), Some(&Text::Int(1)));
    assert!(header.child("", "Action").is_none());
}

fn encoded_and_read(element: &Element) -> Element {
    decode_document(&encode_document(element).expect("encode"), &Limits::default()).expect("decode")
}

/// The two messages of \[MC-NMF\] 4.1. The second refers to the strings of the first.
#[test]
fn reads_the_messages_of_a_session() {
    let first = hex(
        "74 2A 68 74 74 70 3A 2F 2F 74 65 6D 70 75 72 69 2E 6F 72 67 2F 49 4F 6E 65 57 61 79 43 6F 6E 74 72 61 63 74 2F \
         45 78 65 63 75 74 65 21 6E 65 74 2E 74 63 70 3A 2F 2F 53 61 6D 70 6C 65 53 65 72 76 65 72 2F 53 61 6D 70 6C 65 \
         41 70 70 2F 07 45 78 65 63 75 74 65 13 68 74 74 70 3A 2F 2F 74 65 6D 70 75 72 69 2E 6F 72 67 2F 0A 73 65 6E 64 \
         53 74 72 69 6E 67 56 02 0B 01 73 04 0B 01 61 06 56 08 44 0A 1E 00 82 AB 01 44 0C 1E 00 82 AB 03 01 56 0E 42 05 \
         0A 07 42 09 99 0D 54 65 73 74 20 6D 65 73 73 61 67 65 31 01 01 01",
    );
    let second = hex(
        "00 56 02 0B 01 73 04 0B 01 61 06 56 08 44 0A 1E 00 82 AB 01 44 0C 1E 00 82 AB 03 01 56 0E 42 05 0A 07 42 09 99 \
         0D 54 65 73 74 20 6D 65 73 73 61 67 65 32 01 01 01",
    );
    assert_eq!((first.len(), second.len()), (170, 54));
    let mut strings = ReceivedStrings::default();
    for (message, text) in [(&first, "Test message1"), (&second, "Test message2")] {
        let envelope = decode_message(message, &mut strings, &Limits::default()).expect("decode");
        let header = envelope.child(SOAP, "Header").expect("header");
        let value = |name| header.child(ADDRESSING, name).expect("a header").text();
        assert_eq!(value("Action"), "http://tempuri.org/IOneWayContract/Execute");
        assert_eq!(value("To"), "net.tcp://SampleServer/SampleApp/");
        let execute = envelope
            .child(SOAP, "Body")
            .and_then(|body| body.child("http://tempuri.org/", "Execute"))
            .expect("body");
        let sent = execute.child("http://tempuri.org/", "sendString").expect("sendString");
        assert_eq!(sent.text(), text);
    }
    let error = decode_message(&second, &mut ReceivedStrings::default(), &Limits::default()).expect_err("no strings");
    assert!(error.to_string().contains("identifier 1"), "{error}");
}

#[test]
fn a_session_sends_each_name_once() {
    let body = || Element::new("ad", "http://example.com/a/namespace", "ObjectReference").with_text("CN=reader");
    let document = envelope("http://example.com/action", body());
    let (mut sent, mut received) = (SentStrings::default(), ReceivedStrings::default());
    let mut sizes = Vec::new();
    for _ in 0..3 {
        let message = encode_message(&document, &mut sent).expect("encode");
        let read = decode_message(&message, &mut received, &Limits::default()).expect("decode");
        assert_eq!(read.to_xml(), encoded_and_read(&document).to_xml());
        sizes.push(message.len());
    }
    assert!(sizes[1] + 40 < sizes[0], "{sizes:?}");
    assert_eq!(sizes[1], sizes[2]);

    // Without room in the table, the names are in the document.
    let message = encode_message(&document, &mut SentStrings::new(0)).expect("encode");
    assert_eq!(message.first(), Some(&0));
    assert_eq!(
        message.get(1..),
        Some(encode_document(&document).expect("encode").as_slice())
    );

    // A message that is refused leaves the strings as they were: the next one still reads.
    let wrong = envelope(
        "action",
        Element::new("", "", "NewName").with_child(Element::new("", "", "not a name")),
    );
    encode_message(&wrong, &mut sent).expect_err("a name with spaces");
    let right = envelope("action", Element::new("", "", "NewName"));
    let message = encode_message(&right, &mut sent).expect("encode");
    let read = decode_message(&message, &mut received, &Limits::default()).expect("decode");
    assert!(
        read.child(SOAP, "Body")
            .and_then(|body| body.child("", "NewName"))
            .is_some()
    );
}

#[test]
fn declares_the_namespaces_that_are_missing() {
    let document = Element::new("", "urn:a", "outer")
        .with_child(Element::new("", "urn:a", "same").with_attribute("", "", "plain", "v"))
        .with_child(
            Element::new("", "", "none")
                .with_attribute("x", "urn:x", "type", "x:string")
                .with_attribute("xml", "http://www.w3.org/XML/1998/namespace", "lang", "en"),
        )
        .with_child(Element::new("long", "urn:b", "other").with_child(Element::new("long", "urn:c", "inner")));
    assert_eq!(
        encoded_and_read(&document).to_xml(),
        concat!(
            r#"<outer xmlns="urn:a"><same plain="v"></same><none xmlns="" xmlns:x="urn:x" x:type="x:string" xml:lang="en"></none>"#,
            r#"<long:other xmlns:long="urn:b"><long:inner xmlns:long="urn:c"></long:inner></long:other></outer>"#
        )
    );
    for wrong in [
        Element::new("p", "urn:a", "e").with_attribute("p", "urn:b", "a", "v"),
        Element::new("", "", "e").with_attribute("", "urn:b", "a", "v"),
        Element::new("", "", "e").with_attribute("p", "", "a", "v"),
        Element::new("p", "", "e"),
        Element::new("", "", "e")
            .with_declaration("p", "urn:a")
            .with_declaration("p", "urn:b"),
        Element::new("", "", ""),
        Element::new("", "", "a><b"),
        Element::new("a b", "urn:a", "e"),
        Element::new("", "", "e").with_text(Text::List(vec![Text::List(vec![])])),
    ] {
        encode_document(&wrong).expect_err("not a document");
    }
}

#[test]
fn keeps_values() {
    let long = "é".repeat(40_000);
    let bytes: Vec<u8> = (0..=255).cycle().take(300).collect();
    let values = [
        Text::from(long),
        Text::from("a".repeat(256)),
        Text::from(""),
        Text::Bytes(bytes.clone()),
        Text::Bytes(vec![7; 70_000]),
        Text::Int(-129),
        Text::Int(i64::MIN),
        Text::Int(i64::from(i32::MAX) + 1),
        Text::UInt64(u64::MAX),
        Text::Double(-0.0),
        Text::Double(f64::NEG_INFINITY),
        Text::Float(f32::INFINITY),
        Text::Decimal(Decimal::new(true, 1 << 95, 28).expect("in range")),
        Text::DateTime(DateTime::from_ticks(1, DateTimeKind::Utc).expect("in range")),
        Text::TimeSpan(i64::MIN),
        Text::List(vec![Text::Int(5), Text::from("x")]),
    ];
    for value in &values {
        let document = Element::new("", "", "e").with_text(value.clone());
        assert_eq!(encoded_and_read(&document), document);
    }

    // Several records make one value.
    let parts = bytes.chunks(77).fold(Element::new("", "", "e"), |element, part| {
        element.with_text(part.to_vec())
    });
    assert_eq!(encoded_and_read(&parts).bytes().expect("bytes"), bytes);
    let base64 = Element::new("", "", "e").with_text("AAEC\n").with_text(" AwQ=");
    assert_eq!(base64.bytes().expect("bytes"), [0, 1, 2, 3, 4]);
    Element::new("", "", "e")
        .with_text("no!")
        .bytes()
        .expect_err("not base64");
    assert_eq!(Element::new("", "", "e").bytes().expect("bytes"), []);

    // Debug shows no content.
    let secret = Element::new("", "", "Password")
        .with_text("hunter2")
        .with_text(b"hunter2".to_vec());
    let debug = format!("{secret:?}");
    assert!(!debug.contains("hunter2") && !debug.contains("104"), "{debug}");
}

#[test]
fn gives_the_text_of_values() {
    let date = |ticks| {
        DateTime::from_ticks(ticks, DateTimeKind::Utc)
            .expect("in range")
            .to_string()
    };
    assert_eq!(date(0), "0001-01-01T00:00:00Z");
    // 2000-02-29 and 2100-03-01, on both sides of a leap day that is there and one that is not.
    assert_eq!(date(730_178 * 864_000_000_000), "2000-02-29T00:00:00Z");
    assert_eq!(date(766_703 * 864_000_000_000 - 1), "2100-02-28T23:59:59.9999999Z");
    assert_eq!(date(766_703 * 864_000_000_000), "2100-03-01T00:00:00Z");
    assert_eq!(date(864_000_000_000 - 5_000_000), "0001-01-01T23:59:59.5Z");
    assert!(DateTime::from_ticks(3_155_378_976_000_000_000, DateTimeKind::Utc).is_none());
    for (ticks, text) in [
        (0, "PT0S"),
        (1, "PT0.0000001S"),
        (864_000_000_000, "P1D"),
        (-864_000_000_000 - 600_000_000, "-P1DT1M"),
        (15_000_000, "PT1.5S"),
        (i64::MAX, "P10675199DT2H48M5.4775807S"),
    ] {
        assert_eq!(Text::TimeSpan(ticks).to_text(), text);
    }
    assert_eq!(Decimal::new(true, 1200, 3).expect("in range").to_string(), "-1.2");
    assert_eq!(Decimal::new(false, 5, 2).expect("in range").to_string(), "0.05");
    assert!(Decimal::new(false, 1 << 96, 0).is_none() && Decimal::new(false, 1, 29).is_none());
    assert_eq!(Text::Double(f64::NAN).to_text(), "NaN");
    let escaped = Element::new("", "", "e")
        .with_attribute("", "", "a", "\"\n<")
        .with_text("\"&<>'\0");
    assert_eq!(escaped.to_xml(), r#"<e a="&quot;&#10;&lt;">"&amp;&lt;&gt;'&#0;</e>"#);
}

fn refuses(bytes: &[u8], limits: &Limits, reason: &str) {
    let error = decode_document(bytes, limits).expect_err(reason);
    assert!(error.to_string().contains(reason), "{error} is not about {reason:?}");
    assert!(!error.is_incomplete(), "{error}");
}

#[test]
fn refuses_documents_that_are_not_valid() {
    for (bytes, reason) in [
        ("01", "0x01"),
        ("00", "0x00"),
        ("78", "0x78"),
        ("40 01 61 BE", "0xBE"),
        ("40 01 61 A6 01", "0xA6"),
        ("80", "not inside an element"),
        ("03 40 01 61 01 8B 01 00 00", "not inside an element"),
        ("40 01 61 01 01", "data after it"),
        ("40 00 01", "not a name"),
        ("40 03 61 3E 3C 01", "not a name"),
        ("40 01 FF 01", "not UTF-8"),
        ("42 01 01", "identifier 1"),
        ("42 CE 07 01", "identifier 974"),
        ("41 01 70 01 61 01", "no namespace"),
        ("40 01 61 05 01 70 01 61 80 01", "no namespace"),
        ("40 01 61 09 01 70 00 01", "empty one"),
        ("40 01 61 09 01 70 01 61 09 01 70 01 62 01", "declared twice"),
        ("40 01 61 04 01 62 81 01", "0x81"),
        ("40 01 61 04 01 62 40 01", "0x40"),
        ("40 01 61 98 01 FF 01", "not UTF-8"),
        ("40 01 61 9C FF FF FF FF 01", "negative"),
        ("40 01 61 B6 02 00 D8 01", "not UTF-16"),
        ("40 01 61 B6 01 41 01", "half"),
        ("40 01 61 B4 02 01", "neither 0 nor 1"),
        ("40 01 61 BC 1A 00 01", "not a letter"),
        ("40 01 61 96 FF FF FF FF FF FF FF 3F 01", "out of range"),
        ("40 01 61 96 00 00 00 00 00 00 00 C0 01", "out of range"),
        (
            "40 01 61 94 00 00 1D 00 00 00 00 00 00 00 00 00 00 00 00 00 01",
            "out of range",
        ),
        ("40 01 61 A4 A4 A6 A6 01", "0xA4"),
        ("40 01 61 A4 81 A6 01", "0x81"),
        ("40 01 61 03 40 01 62 01 8B 00 01", "empty"),
        ("40 01 61 03 40 01 62 01 99 01 01 61 01", "0x99"),
        ("40 01 61 03 80", "0x80"),
        ("40 01 61 03 40 01 62 80", "does not end"),
        ("40 80 80 80 80 08", "31 bits"),
        ("40 80 80 80 80 80 00", "five bytes"),
    ] {
        refuses(&hex(bytes), &Limits::default(), reason);
    }
    // Every start of a document is refused too, and none of them asks for more bytes.
    for (bytes, _) in EXAMPLES {
        let mut message = table();
        message.extend(hex(bytes));
        for end in 0..message.len() {
            let error = decode_message(&message[..end], &mut ReceivedStrings::default(), &Limits::default())
                .expect_err("a part of a document");
            assert!(!error.is_incomplete(), "{error}");
        }
    }
}

#[test]
fn bounds_what_a_document_costs() {
    let limits = Limits::default();
    let deep = |depth: usize| {
        let mut bytes = hex("40 01 61").repeat(depth);
        bytes.extend(vec![1; depth]);
        bytes
    };
    let element = decode_document(&deep(MAX_DEPTH), &limits).expect("the deepest document");
    encode_document(&element).expect("the deepest document");
    refuses(&deep(MAX_DEPTH + 1), &limits, "too deep");
    refuses(&deep(1 << 20), &limits, "too deep");
    let deeper = Element::new("", "", "a").with_child(element);
    encode_document(&deeper).expect_err("too deep");

    // Two bytes for each element, value or item of an array.
    let few = Limits { nodes: 100, ..limits };
    let many = |start: &str, part: &str| [hex(start), hex(part).repeat(200), vec![1]].concat();
    refuses(&many("40 01 61", "42 00 01"), &few, "too many nodes");
    refuses(&many("40 01 61", "80"), &few, "too many nodes");
    refuses(&many("40 01 61 A4", "80"), &few, "too many nodes");
    refuses(&many("40 01 61", "06 00 80"), &few, "too many nodes");
    refuses(&many("40 01 61 03 40 01 62 01 B5 C8 01", "01"), &few, "too many nodes");
    // The attributes of the element of an array count each time.
    refuses(
        &many("40 01 61 03 40 01 62 06 00 80 06 02 80 01 B5 28", "01"),
        &few,
        "too many nodes",
    );

    let mut namespaces = hex("40 01 61");
    for index in 0..300 {
        namespaces.extend([0x09, 4]);
        namespaces.extend(format!("p{index:03}").into_bytes());
        namespaces.extend([1, b'u']);
    }
    refuses(&namespaces, &limits, "too many are in scope");

    // References to a long string.
    let little = Limits {
        referenced_text: 1000,
        ..limits
    };
    refuses(&many("40 01 61", "AA 04"), &little, "expand to too much");

    // The strings of a session, over several messages.
    let mut strings = ReceivedStrings::new(1000);
    let message = [hex("0C 0B"), vec![b'a'; 11], hex("40 01 61 01")].concat();
    let accepted = (0..100)
        .take_while(|_| decode_message(&message, &mut strings, &limits).is_ok())
        .count();
    assert!((10..30).contains(&accepted), "{accepted}");
    // Empty strings cost too.
    let empty = [hex("80 08"), vec![0; 1024], hex("40 01 61 01")].concat();
    decode_message(&empty, &mut ReceivedStrings::new(1000), &limits).expect_err("too many strings");
}

/// Bytes that change at random: no panic, and what reads is written and read again as the same document.
#[test]
fn survives_random_changes() {
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    let mut random = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(bound).expect("a small bound")).expect("a small number")
    };
    let mut read = 0;
    for _ in 0..400 {
        for (bytes, _) in EXAMPLES {
            let mut message = table();
            let start = message.len();
            message.extend(hex(bytes));
            for _ in 0..=random(3) {
                let at = start + random(message.len() - start);
                message[at] = u8::try_from(random(256)).expect("a byte");
            }
            let Ok(element) = decode_message(&message, &mut ReceivedStrings::default(), &Limits::default()) else {
                continue;
            };
            read += 1;
            let again = encode_message(&element, &mut SentStrings::default()).expect("encode");
            let again = decode_message(&again, &mut ReceivedStrings::default(), &Limits::default()).expect("decode");
            assert_eq!(again.to_xml(), element.to_xml());
        }
    }
    assert!(read > 1000, "{read}");
}
