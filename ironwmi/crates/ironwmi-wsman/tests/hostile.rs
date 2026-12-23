//! Responses that are small but would take a client much time or memory, or that it would misread.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use ironwmi_wsman::{Value, response, schema};

fn envelope(body: &str) -> String {
    format!(
        r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><s:Body>{body}</s:Body></s:Envelope>"#
    )
}

/// The content of an endpoint reference whose key is a reference, and so on, `depth` references in all.
fn nested(depth: usize, key: &str) -> String {
    let mut reference = String::new();
    for i in 0..depth {
        let selector = if i == 0 {
            key.to_owned()
        } else {
            format!("<a:EndpointReference>{reference}</a:EndpointReference>")
        };
        reference = format!(
            r#"<a:ReferenceParameters><w:ResourceURI>x/A</w:ResourceURI><w:SelectorSet><w:Selector Name="K">{selector}</w:Selector></w:SelectorSet></a:ReferenceParameters>"#
        );
    }
    envelope(&format!("<p:A><p:R>{reference}</p:R></p:A>"))
}

/// Each level of a path within a path doubles the escapes of the one below.
#[test]
fn nested_references_are_bounded() {
    let instance = response::instance(&nested(3, "\"")).unwrap();
    let Some(Value::Reference(reference)) = instance.get("R") else {
        panic!("{instance:?}")
    };
    assert_eq!(reference.to_path(), r#"A.K="A.K=\"A.K=\\\"\\\\\\\"\\\"\"""#);
    assert!(response::instance(&nested(5, "\"")).is_ok());
    assert!(response::instance(&nested(6, "\"")).is_err());
    let document = nested(20, "\"");
    assert!(document.len() < 6000);
    assert!(response::instance(&document).is_err());
    // A long key, that few levels make much longer.
    assert!(response::instance(&nested(2, &"\"".repeat(500_000))).is_ok());
    assert!(response::instance(&nested(3, &"\"".repeat(500_000))).is_err());
}

/// The time to read an instance does not grow with the square of its properties.
#[test]
fn instances_with_many_properties() {
    let count = 40_000;
    let mut instance = String::from("<p:A>");
    let mut class = String::from(r#"<CLASS NAME="A">"#);
    for i in 0..count {
        let _ = write!(instance, "<p:P{i:06}>1</p:P{i:06}>");
        let _ = write!(class, r#"<PROPERTY NAME="p{i:06}" TYPE="uint8"/>"#);
    }
    let start = Instant::now();
    let instance = response::instance(&envelope(&format!("{instance}</p:A>"))).unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "read in {:?}",
        start.elapsed()
    );
    let class = schema::decode_class(&envelope(&format!("{class}</CLASS>"))).unwrap();
    let start = Instant::now();
    let typed = class.type_instance(&instance);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "typed in {:?}",
        start.elapsed()
    );
    assert_eq!(typed.len(), count);
    assert!(typed.iter().all(|(_, value)| value.is_some()));
}

/// `MSFT_TaskRepetitionPattern`, in the triggers of scheduled tasks, has an `Interval`.
#[test]
fn embedded_instances_with_properties_named_like_dates() {
    let instance = response::instance(&envelope(
        r#"<p:A><p:Repetition xsi:type="p1:MSFT_TaskRepetitionPattern_Type"><p1:Duration>P1D</p1:Duration><p1:Interval>PT5M</p1:Interval></p:Repetition><p:Other xsi:type="p1:B_Type"><p1:Datetime>1</p1:Datetime></p:Other><p:T><cim:Interval>PT1S</cim:Interval></p:T><p:U xsi:type="cim:cimDateTime"><cim:Datetime>2026-12-20T08:45:29Z</cim:Datetime></p:U></p:A>"#,
    ))
    .unwrap();
    let Some(Value::Instance(repetition)) = instance.get("Repetition") else {
        panic!("{instance:?}")
    };
    assert_eq!(repetition.class_name.as_deref(), Some("MSFT_TaskRepetitionPattern"));
    assert_eq!(
        (repetition.text("Duration"), repetition.text("Interval")),
        (Some("P1D"), Some("PT5M"))
    );
    assert!(matches!(instance.get("Other"), Some(Value::Instance(other)) if other.text("Datetime") == Some("1")));
    // The dates and intervals themselves, with or without a type.
    assert_eq!(instance.get("T"), Some(&Value::Interval("PT1S".into())));
    assert_eq!(instance.get("U"), Some(&Value::DateTime("2026-12-20T08:45:29Z".into())));
}
