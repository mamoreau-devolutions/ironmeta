//! The requests of the examples of \[MS-WSDS\] 4 and \[MS-WSTIM\] 4.2, and the answers to them.

use ironldap_adws::AdwsError;
use ironldap_adws::operations::{
    ACTION_GET, DATA, DIRECTORY_ACCESS, ENUMERATION, Object, Page, Service, Syntax, enumerate, get, pull, read_context,
    read_object, read_page, release,
};
use ironldap_adws::requests::{
    EnumerateRequest, GetRequest, PullRequest, Request, Selection, directory_port, enumerate_response, get_response,
    pull_response,
};
use ironldap_adws::soap::{AD, ADDRESSING, DirectoryError, Fault, Message, SOAP};
use ironldap_adws::xml::{Element, Node};
use ironldap_pdu::{Control, Filter, PartialAttribute, SearchRequest, SearchResultEntry, SearchScope};

const ID: &str = "urn:uuid:e36457ff-d0f1-4c85-abe6-6cdf4bd511e9";
const GUID: &str = "51419d0c-cadd-4b70-9c8d-8a73fdd2d32a";

fn to(service: Service) -> String {
    service.address("server01.fabrikam.com", 9389)
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The text of the elements at `path`.
fn texts(element: &Element, path: &[(&str, &str)]) -> Vec<String> {
    let Some(((namespace, name), rest)) = path.split_first() else {
        return vec![element.text().into_owned()];
    };
    let children = element.elements().filter(|child| child.is(namespace, name));
    children.flat_map(|child| texts(child, rest)).collect()
}

fn answer(body: Element) -> Message {
    let mut message = Message::response("answer", Some(ID.to_owned()));
    message.body.push(body);
    let read = Message::from_element(&message.to_element()).expect("a message");
    assert_eq!(read, message);
    read
}

fn syntax(name: &str) -> Syntax {
    if name == "objectSid" {
        Syntax {
            name: "SidString",
            is_binary: true,
        }
    } else {
        Syntax {
            name: "UnicodeString",
            is_binary: false,
        }
    }
}

fn user(name: &str) -> Object {
    let attribute = |name: &str, values: &[&[u8]]| PartialAttribute {
        attr_type: name.to_owned(),
        values: values.iter().map(|value| value.to_vec()).collect(),
    };
    Object {
        class: "user".to_owned(),
        guid: Some(GUID.to_owned()),
        parent: Some("41816238-95ca-48d9-9a99-3bd9ae9e0e42".to_owned()),
        rdn: Some(format!("CN={name}")),
        entry: SearchResultEntry {
            object_name: format!("CN={name},DC=fabrikam,DC=com"),
            attributes: vec![
                attribute("givenName", &[name.as_bytes()]),
                attribute("otherTelephone;range=0-1", &[b"(425) 555-0100", b"(206) 555-0100"]),
                attribute("objectSid", &[&[1, 0, 255]]),
            ],
        },
        controls: Vec::new(),
    }
}

#[test]
fn asks_for_a_search() {
    let mut search = SearchRequest::new(
        "cc36a2a7-79a2-4d96-b1c2-31c30493b801",
        SearchScope::WholeSubtree,
        Filter::parse("(objectclass=user)").expect("a filter"),
    );
    search.attributes = names(&["givenName", "member;range=0-*"]);
    let message = enumerate(&to(Service::Enumeration), ID, 389, &search, Some(("givenName", true))).expect("a request");
    let envelope = message.to_element();
    let header = |namespace, name| texts(&envelope, &[(SOAP, "Header"), (namespace, name)]);
    assert_eq!(header(ADDRESSING, "Action"), [format!("{ENUMERATION}/Enumerate")]);
    assert_eq!(header(ADDRESSING, "MessageID"), [ID]);
    assert_eq!(header(AD, "instance"), ["ldap:389"]);
    assert_eq!(
        header(ADDRESSING, "To"),
        ["net.tcp://server01.fabrikam.com:9389/ActiveDirectoryWebServices/Windows/Enumeration"]
    );

    let request = message.result(ENUMERATION, "Enumerate").expect("the request");
    let query = request.child(ENUMERATION, "Filter").expect("a filter");
    let query: Vec<_> = query
        .elements()
        .flat_map(Element::elements)
        .map(|part| part.text())
        .collect();
    assert_eq!(
        query,
        ["(objectclass=user)", "cc36a2a7-79a2-4d96-b1c2-31c30493b801", "subtree"]
    );
    assert_eq!(
        texts(request, &[(AD, "Selection"), (AD, "SelectionProperty")]),
        [
            "ad:objectReferenceProperty",
            "ad:distinguishedName",
            "addata:givenName",
            "addata:member"
        ]
    );
    assert_eq!(
        texts(request, &[(AD, "Sorting"), (AD, "SortingProperty")]),
        ["addata:givenName"]
    );
    let xml = envelope.to_xml();
    assert!(xml.contains("RangeLow=\"0\" RangeHigh=\"*\""), "{xml}");
    assert!(xml.contains("Ascending=\"true\""), "{xml}");

    for refused in ["", "cn;lang-fr", "cn or something", "member;range=a-b"] {
        search.attributes = names(&[refused]);
        enumerate("to", ID, 389, &search, None).expect_err(refused);
    }
    search.attributes = Vec::new();
    search.scope = SearchScope::SubordinateSubtree;
    enumerate("to", ID, 389, &search, None).expect_err("not a scope of the web services");
}

#[test]
fn reads_the_results_of_a_search() {
    const CONTEXT: &str = "cda3e08b-cec1-42bb-8245-7cb6235a24b8";
    let wsen = |name: &'static str| Element::new("wsen", ENUMERATION, name);
    let context = || wsen("EnumerationContext").with_text(CONTEXT);
    let started = answer(wsen("EnumerateResponse").with_child(context()));
    assert_eq!(read_context(&started).expect("a context"), CONTEXT);
    read_context(&answer(wsen("EnumerateResponse"))).expect_err("no context");

    let deleted = Control::new("1.2.840.113556.1.4.417", true, None);
    let sorted = Control::new("1.2.840.113556.1.4.473", false, Some(vec![1, 2]));
    let request = pull("to", ID, 3268, CONTEXT, 50, &[deleted, sorted.clone()]).expect("a request");
    let request = request.result(ENUMERATION, "Pull").expect("the request");
    assert_eq!(texts(request, &[(ENUMERATION, "MaxElements")]), ["50"]);
    let xml = request.to_xml();
    assert!(
        xml.contains("type=\"1.2.840.113556.1.4.417\" criticality=\"true\""),
        "{xml}"
    );
    pull("to", ID, 389, CONTEXT, 0, &[]).expect_err("nothing asked for");

    let objects = vec![user("John"), user("Robert")];
    let items = objects.iter().fold(wsen("Items"), |items, object| {
        items.with_child(object.to_element(syntax).expect("an object"))
    });
    let controls = request.child(AD, "controls").expect("controls").clone();
    let page = wsen("PullResponse")
        .with_child(context())
        .with_child(items)
        .with_child(controls);
    let page = read_page(&answer(page)).expect("a page");
    assert_eq!(page.objects, objects);
    assert_eq!(page.context.as_deref(), Some(CONTEXT));
    assert!(!page.is_last);
    assert_eq!(page.controls[1], sorted);

    let last = wsen("PullResponse").with_child(wsen("EndOfSequence"));
    let last = read_page(&answer(last)).expect("a page");
    assert_eq!(
        last,
        Page {
            is_last: true,
            ..Page::default()
        }
    );
    let end = release("to", ID, 389, CONTEXT);
    assert_eq!(texts(&end.body[0], &[(ENUMERATION, "EnumerationContext")]), [CONTEXT]);
}

#[test]
fn reads_an_object() {
    let whole = get(&to(Service::Resource), ID, 389, "", &[], &[]).expect("a request");
    assert_eq!(whole.action, ACTION_GET);
    let reference = whole.header("objectReferenceProperty").expect("a reference");
    assert_eq!(reference.text(), "11111111-1111-1111-1111-111111111111");
    assert!(whole.body.is_empty());
    let object = user("John");
    let element = object.to_element(syntax).expect("an object");
    assert_eq!(read_object(&answer(element)).expect("an object"), object);

    let some = get("to", ID, 389, GUID, &names(&["description", "otherTelephone"]), &[]).expect("a request");
    assert!(
        some.headers
            .iter()
            .any(|header| header.is(DIRECTORY_ACCESS, "IdentityManagementOperation"))
    );
    let request = some
        .result(DIRECTORY_ACCESS, "BaseObjectSearchRequest")
        .expect("the request");
    assert_eq!(
        texts(request, &[(DIRECTORY_ACCESS, "AttributeType")])[2..],
        ["addata:description", "addata:otherTelephone"]
    );
    let da = |name: &'static str| Element::new("da", DIRECTORY_ACCESS, name);
    // An attribute without values is an empty element.
    let attributes = object.attribute_elements(syntax).expect("attributes").into_iter();
    let response = attributes.fold(
        da("BaseObjectSearchResponse").with_child(da("PartialAttribute")),
        |response, attribute| response.with_child(da("PartialAttribute").with_child(attribute)),
    );
    let read = read_object(&answer(response)).expect("an object");
    assert_eq!(read.entry, object.entry);
    assert_eq!((read.guid, read.class), (object.guid, String::new()));

    let range = Element::new("addata", DATA, "user").with_child(
        Element::new("addata", DATA, "member")
            .with_attribute("", "", "RangeLow", "x")
            .with_attribute("", "", "RangeHigh", "*"),
    );
    read_object(&answer(range)).expect_err("not a range");
}

#[test]
fn reads_a_fault() {
    let ad = |name: &'static str| Element::new("ad", AD, name);
    let detail = Element::new("s", SOAP, "Detail").with_child(
        ad("EnumerateFault")
            .with_child(ad("ShortError").with_text("InvalidPropertyValueDetail"))
            .with_child(ad("InvalidProperty").with_text("addata:Invalid_Entry")),
    );
    let mut fault = Fault {
        code: "Sender".to_owned(),
        subcode: "InvalidPropertyFault".to_owned(),
        reason: "Sorting or Selection Property is invalid.".to_owned(),
        detail: Some(detail),
    };
    let error = read_context(&answer(fault.to_element(AD))).expect_err("a fault");
    assert_eq!(error.fault(), Some(&fault));
    assert_eq!(
        error.to_string(),
        "InvalidPropertyFault: Sorting or Selection Property is invalid. [InvalidPropertyValueDetail] \
         [addata:Invalid_Entry]"
    );
    assert_eq!(fault.directory_error(), None);

    let error = [
        ("Message", "No such object."),
        ("ErrorCode", "32"),
        ("ExtendedErrorMessage", "0000208D: NameErr"),
        ("MatchedDN", "DC=fabrikam,DC=com"),
        ("Referral", "ldap://a"),
        ("Referral", "ldap://b"),
        ("Win32ErrorCode", "8333"),
    ];
    let error = error.into_iter().fold(ad("DirectoryError"), |parent, (name, value)| {
        parent.with_child(ad(name).with_text(value))
    });
    fault.detail = Some(Element::new("s", SOAP, "Detail").with_child(ad("FaultDetail").with_child(error)));
    let Err(AdwsError::Fault(read)) = read_object(&answer(fault.to_element(AD))) else {
        panic!("no fault");
    };
    assert_eq!(
        read.directory_error(),
        Some(DirectoryError {
            result_code: Some(32),
            win32_error: Some(8333),
            message: "No such object.".to_owned(),
            diagnostic_message: "0000208D: NameErr".to_owned(),
            matched_dn: "DC=fabrikam,DC=com".to_owned(),
            referrals: vec!["ldap://a".to_owned(), "ldap://b".to_owned()],
        })
    );
    Message::from_element(&Element::new("s", SOAP, "Body")).expect_err("not an envelope");
}

#[test]
fn addresses_of_ipv6_have_brackets() {
    assert_eq!(
        Service::Resource.address("fd00::1", 9389),
        "net.tcp://[fd00::1]:9389/ActiveDirectoryWebServices/Windows/Resource"
    );
}

/// What a server reads of the requests of this crate, and what a client reads of the answers.
#[test]
fn a_server_reads_the_requests() {
    let read = |message: &Message| {
        assert_eq!(directory_port(message).expect("a port"), 389);
        Request::read(message).expect("a request").expect("a known request")
    };
    let synthetic = names(&["objectReferenceProperty", "distinguishedName"]);
    let deleted = vec![Control::new("1.2.840.113556.1.4.417", true, None)];

    let mut search = SearchRequest::new("DC=a", SearchScope::SingleLevel, Filter::present("cn"));
    search.attributes = names(&["member;range=5-9", "cn"]);
    let message = enumerate("to", ID, 389, &search, Some(("cn", false))).expect("a request");
    let Request::Enumerate(request) = read(&message) else {
        panic!("another request");
    };
    let expected = EnumerateRequest {
        base: Some("DC=a".to_owned()),
        scope: SearchScope::SingleLevel,
        filter: Filter::present("cn"),
        selection: Selection {
            all: false,
            names: search.attributes.clone(),
            synthetic: synthetic.clone(),
        },
        sort: Some(("cn".to_owned(), false)),
    };
    assert_eq!(request, expected);
    assert_eq!(request.to_search("DC=a").attributes, search.attributes);
    assert_eq!(
        read_context(&enumerate_response(&message, "context")).expect("a context"),
        "context"
    );

    let message = pull("to", ID, 389, "context", 7, &deleted).expect("a request");
    let expected = PullRequest {
        context: "context".to_owned(),
        count: 7,
        controls: deleted.clone(),
    };
    assert_eq!(read(&message), Request::Pull(expected));
    let page = Page {
        objects: vec![user("John")],
        context: Some("next".to_owned()),
        is_last: false,
        controls: deleted.clone(),
    };
    let response = pull_response(&message, &page, syntax).expect("a response");
    assert_eq!(response.action, format!("{ENUMERATION}/PullResponse"));
    assert_eq!(response.relates_to.as_deref(), Some(ID));
    assert_eq!(read_page(&response).expect("a page"), page);
    assert_eq!(
        read(&release("to", ID, 389, "context")),
        Request::Release("context".to_owned())
    );

    let mut object = user("John");
    object.controls = deleted.clone();
    for attributes in [names(&[]), names(&["cn"])] {
        let message = get("to", ID, 389, "", &attributes, &deleted).expect("a request");
        let Request::Get(request) = read(&message) else {
            panic!("another request");
        };
        let selection = (!attributes.is_empty()).then(|| Selection {
            all: false,
            names: attributes,
            synthetic: synthetic.clone(),
        });
        let expected = GetRequest {
            object: String::new(),
            selection,
            controls: deleted.clone(),
        };
        assert_eq!(request, expected);
        let response = get_response(&message, request.selection.as_ref(), &object, syntax).expect("a response");
        let mut found = read_object(&response).expect("an object");
        found.class.clone_from(&object.class);
        assert_eq!(found, object);
    }
}

#[test]
fn a_server_refuses_requests_that_are_not_valid() {
    let filter = Filter::present("cn");
    let search = SearchRequest::new("DC=a", SearchScope::WholeSubtree, filter);
    let good = enumerate("to", ID, 389, &search, None).expect("a request").to_element();
    let read = |xml: &str, changed: &str| {
        fn change(element: &mut Element, from: &str, to: &str) -> bool {
            if element.text() == from {
                *element =
                    Element::new(element.prefix.clone(), element.namespace.clone(), element.name.clone()).with_text(to);
                return true;
            }
            element.children.iter_mut().any(|child| match child {
                Node::Element(child) => change(child, from, to),
                Node::Text(_) => false,
            })
        }
        let mut element = good.clone();
        assert!(change(&mut element, xml, changed), "{xml}");
        Request::read(&Message::from_element(&element).expect("a message"))
    };
    read("subtree", "base").expect("another scope");
    read("subtree", "everything").expect_err("not a scope");
    read("(cn=*)", "(cn=*").expect_err("not a filter");
    read("ad:all", "ad:other").expect_err("not an attribute of the web services");
    read("ad:all", "other:cn").expect_err("a prefix that is not known");
    read("ad:all", "addata:cn)(a=b").expect_err("not a name");
    let mut other = Message::request("http://example.com/Other", "to", ID);
    assert_eq!(Request::read(&other).expect("a message"), None);
    directory_port(&other).expect_err("no directory");
    other.action = ACTION_GET.to_owned();
    Request::read(&other).expect_err("no object");
}
