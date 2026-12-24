//! The requests for a feed and its files, answered by a script.
#![allow(clippy::unwrap_used, reason = "tests")]
#![allow(unused_crate_dependencies, reason = "tests")]

use ironrdweb_core::*;

const FEED: &str = "https://rds.example.com/RDWeb/Feed/webfeed.aspx";
const LOGIN: &str = "/RDWeb/FeedLogin/WebFeedLogin.aspx?ReturnUrl=x";

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn answer(status: u16, headers: &[(&str, &str)], body: &str) -> Response {
    Response {
        status,
        headers: headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect(),
        body: body.as_bytes().to_vec(),
    }
}

fn redirect(to: &str) -> Response {
    answer(302, &[("Content-Type", "text/html"), ("location", to)], "")
}

fn cookie(value: &str) -> Response {
    answer(
        200,
        &[("content-type", "Application/X-Msts-Webfeed-Login; charset=utf-8")],
        value,
    )
}

fn session(options: Options) -> Session {
    Session::new(url(FEED), options).unwrap()
}

/// Gives the answers one after the other; what was asked, and the end.
fn run(session: &mut Session, mut exchange: Exchange, answers: Vec<Response>) -> (Vec<Request>, Result<Vec<u8>>) {
    let mut requests = Vec::new();
    for answer in answers {
        requests.push(exchange.request(session));
        match exchange.answer(session, answer) {
            Ok(None) => {}
            Ok(Some(body)) => return (requests, Ok(body)),
            Err(error) => return (requests, Err(error)),
        }
    }
    panic!("it asks for more: {:?}", exchange.request(session));
}

fn get_feed(answers: Vec<Response>) -> (Vec<Request>, Result<Vec<u8>>) {
    let mut session = session(Options::default());
    let exchange = session.feed();
    run(&mut session, exchange, answers)
}

#[test]
fn logs_in_once() {
    let mut session = session(Options::default());
    let answers = vec![
        redirect(LOGIN),
        cookie("0123ABCD\r\n"),
        answer(200, &[("Set-Cookie", "affinity=a=1; path=/; HttpOnly")], "feed"),
    ];
    let exchange = session.feed();
    let (requests, body) = run(&mut session, exchange, answers);
    assert_eq!(body.unwrap(), b"feed");
    let urls: Vec<_> = requests.iter().map(|r| r.url.as_str()).collect();
    assert_eq!(urls, [FEED, &format!("https://rds.example.com{LOGIN}"), FEED]);
    let accept = "application/x-msts-radc+xml; radc_schema_version=2.0";
    assert!(
        requests
            .iter()
            .all(|r| r.accept.as_deref() == Some(accept) && r.allow_credentials)
    );
    let cookies: Vec<_> = requests.iter().map(|r| r.cookie.as_ref().map(Secret::as_str)).collect();
    assert_eq!(cookies, [None, None, Some(".ASPXAUTH=0123ABCD")]);
    assert_eq!(session.login_cookie().unwrap().as_str(), "0123ABCD");
    assert!(!format!("{session:?} {requests:?} {:?}", cookie("0123ABCD")).contains("0123ABCD"));

    // The files take the cookies along.
    let exchange = session.file(&url(FEED), "../Pages/rdp/a.rdp", File::Rdp).unwrap();
    let (requests, _) = run(&mut session, exchange, vec![answer(200, &[], "x")]);
    assert_eq!(requests[0].url.path(), "/RDWeb/Pages/rdp/a.rdp");
    assert_eq!(
        requests[0].cookie.as_ref().unwrap().as_str(),
        ".ASPXAUTH=0123ABCD; affinity=a=1"
    );
    assert_eq!(
        (requests[0].accept.as_deref(), requests[0].max_len),
        (None, MAX_RDP_LEN)
    );

    // When the cookie is too old, a new one takes its place.
    let exchange = session.feed();
    let (_, body) = run(
        &mut session,
        exchange,
        vec![redirect(LOGIN), cookie("NEW"), answer(200, &[], "feed")],
    );
    assert!(body.is_ok() && session.login_cookie().unwrap().as_str() == "NEW");
    // One that the server takes back.
    let exchange = session.feed();
    let _ = run(
        &mut session,
        exchange,
        vec![answer(200, &[("Set-Cookie", ".ASPXAUTH=; expires=x")], "")],
    );
    assert!(session.login_cookie().is_none());
}

#[test]
fn endings() {
    let end = |answers| get_feed(answers).1.unwrap_err();
    assert_eq!(
        end(vec![redirect(LOGIN), cookie("a"), redirect(LOGIN), cookie("b")]),
        Error::LoginLoop
    );
    assert_eq!(end(vec![redirect(FEED); 11]), Error::TooManyRedirects);
    assert_eq!(end(vec![answer(401, &[], "")]), Error::Unauthorized);
    assert_eq!(end(vec![answer(404, &[], "")]), Error::NotFound { url: url(FEED) });
    assert!(matches!(
        end(vec![answer(500, &[], "")]),
        Error::Status { status: 500, .. }
    ));
    let page = answer(200, &[("Content-Type", "text/html; charset=utf-8")], "<html>");
    assert!(matches!(end(vec![redirect("/login"), page]), Error::WebPage { url } if url.path() == "/login"));
    assert!(matches!(end(vec![answer(302, &[], "")]), Error::Malformed { .. }));
    for wrong in ["", " \r\n", "a; b=c", "a\r\nX: y", "é", &"a".repeat(20_000)] {
        assert!(matches!(end(vec![cookie(wrong)]), Error::Malformed { .. }), "{wrong}");
    }
    let large = "a".repeat(MAX_RDP_LEN + 1);
    let mut session = session(Options::default());
    let exchange = session.file(&url(FEED), "a.rdp", File::Rdp).unwrap();
    let (_, body) = run(&mut session, exchange, vec![answer(200, &[], &large)]);
    assert!(matches!(body, Err(Error::TooLarge { .. })));
    // The query can have a token.
    assert!(
        !Error::NotFound {
            url: url("https://a.example/b?token")
        }
        .to_string()
        .contains("token")
    );
}

/// The cookies and the credentials stay with the host of the feed.
#[test]
fn other_hosts() {
    let others = [
        "https://other.example.net/x",
        "//other.example.net/x",
        "\\\\other.example.net\\x",
        "http://rds.example.com/x",
        "https://rds.example.com:8443/x",
        "https://rds.example.com.evil.example/x",
    ];
    for other in others {
        let (requests, end) = get_feed(vec![redirect(other)]);
        assert!(matches!(end, Err(Error::OtherHost { .. })), "{other}");
        assert_eq!(requests.len(), 1);
        let refused = session(Options::default()).file(&url(FEED), other, File::Icon);
        assert!(matches!(refused, Err(Error::OtherHost { .. })), "{other}");
    }
    for wrong in [
        "file:///c:/x",
        "javascript:x",
        "data:,x",
        "https://a:b@rds.example.com/",
        "https://[/",
    ] {
        assert!(
            matches!(get_feed(vec![redirect(wrong)]).1, Err(Error::InvalidUrl { .. })),
            "{wrong}"
        );
        assert!(
            session(Options::default()).file(&url(FEED), wrong, File::Rdp).is_err(),
            "{wrong}"
        );
    }

    let mut session = session(Options {
        other_hosts: OtherHosts::WithoutCredentials,
        ..Options::default()
    });
    session.set_cookie("a", "secret".into()).unwrap();
    let exchange = session.file(&url(FEED), "/icon", File::Icon).unwrap();
    let answers = vec![
        redirect("https://cdn.example.net/icon"),
        answer(
            302,
            &[("Location", "https://rds.example.com/2"), ("Set-Cookie", "a=stolen")],
            "",
        ),
        answer(200, &[], "icon"),
    ];
    let (requests, body) = run(&mut session, exchange, answers);
    assert_eq!(body.unwrap(), b"icon");
    let allowed: Vec<_> = requests
        .iter()
        .map(|r| (r.allow_credentials, r.cookie.is_some()))
        .collect();
    assert_eq!(allowed, [(true, true), (false, false), (true, true)]);
    assert_eq!(requests[2].cookie.as_ref().unwrap().as_str(), "a=secret");
    // A login there gives nothing, a feed there is refused, and HTTP too.
    let exchange = session
        .file(&url(FEED), "https://cdn.example.net/icon", File::Icon)
        .unwrap();
    assert!(matches!(
        run(&mut session, exchange, vec![cookie("x")]).1,
        Err(Error::OtherHost { .. })
    ));
    let exchange = session.feed();
    let away = vec![redirect("https://cdn.example.net/feed")];
    assert!(matches!(
        run(&mut session, exchange, away).1,
        Err(Error::OtherHost { .. })
    ));
    let plain = session.file(&url(FEED), "http://cdn.example.net/icon", File::Icon);
    assert!(matches!(plain, Err(Error::NotEncrypted { .. })));
}

#[test]
fn sessions() {
    let plain = url("http://rds.example.com/feed");
    assert!(matches!(
        Session::new(plain.clone(), Options::default()),
        Err(Error::NotEncrypted { .. })
    ));
    let options = Options {
        allow_http: true,
        version: SchemaVersion::V1_1,
        ..Options::default()
    };
    let mut session = Session::new(plain, options).unwrap();
    assert!(session.feed().request(&session).accept.unwrap().ends_with("=1.1"));
    assert!(session.set_cookie("a b", "c".into()).is_err() && session.set_cookie("a", "c\r\n".into()).is_err());
    for index in 0..60 {
        session.set_cookie(&format!("n{index}"), "v".into()).unwrap();
    }
    let cookies = session.feed().request(&session).cookie.unwrap();
    assert_eq!(cookies.as_str().split("; ").count(), 50);
    assert!(cookies.as_str().starts_with("n10=v; ") && cookies.as_str().ends_with("n59=v"));
}
