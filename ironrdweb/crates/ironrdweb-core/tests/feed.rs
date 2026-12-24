//! Feeds, `.rdp` files, and how both are rewritten.
#![allow(clippy::unwrap_used, clippy::string_slice, reason = "tests")]
#![allow(unused_crate_dependencies, reason = "tests")]

use std::time::{Duration, SystemTime};

use ironrdweb_core::*;

const FEED: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<ResourceCollection PubDate="2024-05-06T07:08:09.1234567Z" SchemaVersion="2.1" xmlns="http://schemas.microsoft.com/ts/2007/05/tswf">
  <Publisher LastUpdated="2024-05-06T07:08:09Z" Name="Example &amp; Co" ID="rds.example.com" Description="" SupportsReconnect="true" DisplayFolder="/">
    <SubFolders><Folder Name="/Office" /></SubFolders>
    <Resources>
      <Resource ID="1" Alias="notes" Title="Notes" LastUpdated="2024-05-06T07:08:09Z" Type="RemoteApp" ExecutableName="notes.exe" ShowByDefault="false">
        <Icons>
          <IconRaw FileType="Ico" FileURL="../img/notes.ico?hash=a%2Bb" />
          <Icon32 Dimensions="32x32" FileType="Png" FileURL="https://rds.example.com/RDWeb/img/notes_32.png" />
          <Icon64 FileType="Png" FileURL="/RDWeb/img/notes_64.png" />
          <Icon Dimensions="128x128" FileType="Png" FileURL="/RDWeb/img/notes_128.png" />
        </Icons>
        <FileExtensions>
          <FileExtension Name=".txt" PrimaryHandler="True">
            <FileAssociationIcons><IconRaw FileType="Ico" FileURL="/RDWeb/img/txt.ico" /></FileAssociationIcons>
          </FileExtension>
        </FileExtensions>
        <Folders><Folder Name="/Office" /></Folders>
        <HostingTerminalServers>
          <HostingTerminalServer>
            <ResourceFile FileExtension=".rdp" URL="/RDWeb/Pages/rdp/notes.rdp" />
            <TerminalServerRef Ref="farm" />
          </HostingTerminalServer>
        </HostingTerminalServers>
        <x:Hint xmlns:x="urn:other"><Icons><IconRaw FileURL="/not/ours.ico" /></Icons></x:Hint>
      </Resource>
      <Resource ID="2" Title="Desktop" Type="Desktop">
        <HostingTerminalServers>
          <HostingTerminalServer>
            <ResourceFile URL="https://other.example.net/desktop.rdp" />
            <TerminalServerRef Ref="farm" />
          </HostingTerminalServer>
          <HostingTerminalServer>
            <ResourceFile FileExtension=".exe" URL="/RDWeb/setup.exe" />
            <TerminalServerRef Ref="farm" />
          </HostingTerminalServer>
        </HostingTerminalServers>
      </Resource>
    </Resources>
    <TerminalServers><TerminalServer ID="farm" Name="rds.example.com" LastUpdated="0001-01-01" /></TerminalServers>
  </Publisher>
</ResourceCollection>"#;

const RDP: &str = "full address:s:rds.example.com\r\nServer Port:i:3390\r\nremoteapplicationmode:i:1\r\n\
    remoteapplicationprogram:s:||notes\r\nremoteapplicationname:s:Notes: new\r\ngatewayhostname:s:\r\n\
    loadbalanceinfo:s:tsv://MS Terminal Services Plugin.1.Office\r\nsome future thing:x:1:2\r\naudiomode:i:loud\r\n\
    redirectclipboard:i:1\r\nredirectclipboard:i:0\r\nGatewayAccessToken:s:old token\r\n\
    signscope:s:Full Address, Server Port\r\nsignature:s:AQABAAEAAAA=\r\n";

fn url(text: &str) -> Url {
    Url::parse(text).unwrap()
}

fn document() -> Url {
    url("https://rds.example.com/RDWeb/Feed/webfeed.aspx")
}

fn feed(content: &str) -> Result<Feed> {
    Feed::parse(content.as_bytes())
}

/// A feed with `content` in its root.
fn with(content: &str) -> Result<Feed> {
    feed(&format!(
        "<ResourceCollection SchemaVersion='2.0' xmlns='{NAMESPACE}'>{content}</ResourceCollection>"
    ))
}

#[test]
fn reads_a_feed() {
    let feed = feed(FEED).unwrap();
    let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_714_979_289);
    assert_eq!(feed.version, SchemaVersion::V2_1);
    assert_eq!(feed.published, Some(time + Duration::from_nanos(123_456_700)));
    let [publisher] = feed.publishers.as_slice() else {
        panic!("one publisher");
    };
    assert_eq!(
        (publisher.name.as_str(), publisher.id.as_str()),
        ("Example & Co", "rds.example.com")
    );
    assert_eq!(
        (publisher.supports_reconnect, publisher.display_folder.as_deref()),
        (Some(true), Some("/"))
    );
    assert_eq!(publisher.sub_folders, ["/Office"]);
    let server = TerminalServer {
        id: "farm".into(),
        name: "rds.example.com".into(),
        last_updated: None,
    };
    assert_eq!(publisher.terminal_servers, [server]);

    let [notes, desktop] = publisher.resources.as_slice() else {
        panic!("two resources");
    };
    assert_eq!(
        (notes.id.as_str(), notes.name(), notes.executable.as_str()),
        ("1", "Notes", "notes.exe")
    );
    assert_eq!((&notes.kind, notes.show_by_default), (&ResourceKind::RemoteApp, false));
    assert_eq!(
        (notes.folders.as_slice(), notes.last_updated),
        (&["/Office".to_owned()][..], Some(time))
    );
    assert_eq!(notes.icons.len(), 4);
    assert_eq!(notes.icons[2].dimensions, None);
    for (pixels, size) in [(16, 32), (32, 32), (33, 64), (100, 128), (512, 128)] {
        assert!(
            notes.icon(pixels).unwrap().url.contains(&format!("_{size}.")),
            "{pixels}"
        );
    }
    let [text] = notes.file_extensions.as_slice() else {
        panic!("one file type");
    };
    assert_eq!(
        (text.name.as_str(), text.primary_handler, text.icons.len()),
        (".txt", Some(true), 1)
    );
    assert_eq!(notes.rdp_file(), Some(&ResourceFile::rdp("/RDWeb/Pages/rdp/notes.rdp")));

    assert_eq!((&desktop.kind, desktop.show_by_default), (&ResourceKind::Desktop, true));
    assert!(desktop.hosts[0].file.as_ref().unwrap().is_rdp() && !desktop.hosts[1].file.as_ref().unwrap().is_rdp());
    assert_eq!(desktop.icon(32), None);
}

#[test]
fn writes_what_it_reads() {
    let feed = feed(FEED).unwrap();
    let again = Feed::parse(feed.to_xml().as_bytes()).unwrap();
    // The size of an `Icon64` is written.
    let mut expected = feed.clone();
    expected.publishers[0].resources[0].icons[2].dimensions = Some((64, 64));
    assert_eq!(again, expected);

    // Version 1.1 has less.
    let mut old = feed;
    old.version = SchemaVersion::V1_1;
    let xml = old.to_xml();
    for name in ["Folder", "PrimaryHandler", "ShowByDefault", "SupportsReconnect"] {
        assert!(!xml.contains(name), "{name}");
    }
    assert_eq!(Feed::parse(xml.as_bytes()).unwrap().resources().count(), 2);

    // Whatever a name has in it.
    let title = "\"<a>\" & 'b'\r\n\té\u{1F600}";
    old.publishers[0].resources[0].title = title.to_owned();
    let again = Feed::parse(old.to_xml().as_bytes()).unwrap();
    assert_eq!(again.publishers[0].resources[0].title, title);
}

#[test]
fn versions_and_encodings() {
    let version = |text: &str| {
        feed(&format!(
            "<ResourceCollection SchemaVersion='{text}' xmlns='{NAMESPACE}'/>"
        ))
        .map(|f| f.version.to_string())
    };
    for known in ["1.0", "1.1", "2.0", "2.7"] {
        assert_eq!(version(known).unwrap(), known);
    }
    for unknown in ["", "3.0", "0.9", "x", "1.", "1.1.1"] {
        assert!(version(unknown).is_err(), "{unknown}");
    }
    let units = |bytes: fn(u16) -> [u8; 2]| {
        "\u{FEFF}"
            .encode_utf16()
            .chain(FEED.encode_utf16())
            .flat_map(bytes)
            .collect()
    };
    let files: [Vec<u8>; 3] = [
        units(u16::to_le_bytes),
        units(u16::to_be_bytes),
        [&[0xEF, 0xBB, 0xBF], FEED.as_bytes()].concat(),
    ];
    for file in files {
        assert_eq!(Feed::parse(&file).unwrap(), feed(FEED).unwrap());
    }
    assert!(Feed::parse(&[0xFF, 0xFE, 0x3C]).is_err());
    assert!(Feed::parse(b"\xE9").is_err());
}

#[test]
fn hostile_xml_is_refused() {
    let dtd = |inside: &str| {
        format!(
            "<!DOCTYPE ResourceCollection {inside}>{}",
            &FEED[FEED.find("<Res").unwrap()..]
        )
    };
    for content in [
        dtd("[<!ENTITY a \"b\">]"),
        dtd("SYSTEM \"https://attacker.example/x.dtd\""),
        dtd(""),
        FEED.replace("Title=\"Notes\"", "Title=\"&xxe;\""),
        FEED.replace("<Folders>", "<Folders>&xxe;"),
        FEED.replace(NAMESPACE, "urn:other"),
        FEED.replace("ResourceCollection", "Collection"),
        FEED.replace("</ResourceCollection>", ""),
        FEED.replace("</Publisher>", "</Resources>"),
        format!("{FEED}{}", &FEED[FEED.find("<Res").unwrap()..]),
        String::new(),
        "<html></html>".to_owned(),
    ] {
        assert!(feed(&content).is_err(), "{content}");
    }
    assert!(with(&"<Publisher>".repeat(100_000)).is_err());
    let deep = |levels: usize| with(&format!("{}{}", "<a xmlns=''>".repeat(levels), "</a>".repeat(levels)));
    assert!(deep(31).is_ok() && deep(32).is_err());
    let attributes = |count: usize| {
        with(&format!(
            "<Publisher{}/>",
            (0..count).map(|i| format!(" a{i}=''")).collect::<String>()
        ))
    };
    assert!(attributes(64).is_ok() && attributes(65).is_err());
    assert!(with(&"<a/>".repeat(600_000)).is_err());
    assert!(matches!(
        Feed::parse(&vec![b' '; MAX_FEED_LEN + 1]),
        Err(Error::TooLarge { .. })
    ));
    // A resource needs an ID; what else is missing or wrong is left out.
    assert!(with("<Publisher><Resources><Resource/></Resources></Publisher>").is_err());
    let odd = "<Publisher LastUpdated='soon'><Resources><Resource ID='1' ShowByDefault='perhaps'>\
        <Icons><IconRaw/><IconHuge/><Icon32 Dimensions='-1x99999999999'/></Icons></Resource></Resources></Publisher>";
    let odd = with(odd).unwrap();
    let resource = odd.resources().next().unwrap();
    assert!(resource.show_by_default && resource.icons.len() == 2 && resource.icons[1].dimensions.is_none());
}

/// Any part of a feed, and any feed with a byte changed, gives a value or an error.
#[test]
fn damaged_files_do_not_panic() {
    for (index, byte) in FEED.bytes().enumerate() {
        let _ = Feed::parse(&FEED.as_bytes()[..index]);
        for change in [0x01, 0x10, 0x80] {
            let mut damaged = FEED.as_bytes().to_vec();
            damaged[index] = byte ^ change;
            let _ = Feed::parse(&damaged);
        }
    }
    for (index, byte) in RDP.bytes().enumerate() {
        for change in [0x01, 0x10, 0x20, 0x80] {
            let mut damaged = RDP.as_bytes().to_vec();
            damaged[index] = byte ^ change;
            let _ = RdpFile::parse(&damaged).map(|file| file.settings());
        }
    }
}

#[test]
fn reads_an_rdp_file() {
    let file = RdpFile::parse(RDP.as_bytes()).unwrap();
    assert_eq!(file.to_bytes(), RDP.as_bytes());
    let settings = file.settings();
    assert_eq!(
        (settings.host.as_deref(), settings.port),
        (Some("rds.example.com"), Some(3390))
    );
    let app = settings.remote_app.unwrap();
    assert_eq!(
        (app.program.as_str(), app.name.as_deref()),
        ("||notes", Some("Notes: new"))
    );
    assert_eq!(settings.gateway, Gateway::default());
    // The last one counts, and what is no number is no value.
    assert_eq!(
        (settings.redirection.clipboard, settings.redirection.audio_mode),
        (Some(false), None)
    );
    assert!(file.lines().contains(&Line::Other("some future thing:x:1:2".into())));
    assert!(file.lines().contains(&Line::Other("audiomode:i:loud".into())));

    assert!(file.is_signed());
    assert_eq!(file.signature().unwrap().scope, ["Full Address", "Server Port"]);
    assert_eq!(file.gateway_access_token().unwrap().as_str(), "old token");
    let shown = format!("{file:?} {:?} {:?}", file.signature(), file.gateway_access_token());
    assert!(!shown.contains("old token") && !shown.contains("AQAB"), "{shown}");

    for (address, host, port) in [
        ("a.example:1", Some("a.example"), Some(1)),
        ("[::1]:3389", Some("::1"), Some(3389)),
        ("[::1]", Some("::1"), None),
        ("fe80::1", Some("fe80::1"), None),
        ("a.example:99999", Some("a.example"), None),
        (":1", None, Some(1)),
    ] {
        let mut file = RdpFile::new();
        file.set("full address", address).unwrap();
        let settings = file.settings();
        assert_eq!((settings.host.as_deref(), settings.port), (host, port), "{address}");
    }
}

#[test]
fn changes_an_rdp_file() {
    let mut file = RdpFile::parse(RDP.as_bytes()).unwrap();
    file.set("redirectclipboard", true).unwrap();
    file.set("AudioMode", 2).unwrap();
    file.set("new", "a:b").unwrap();
    assert!(file.remove("Server port") && !file.remove("server port"));
    let text = file.to_string();
    assert_eq!(text.matches("redirectclipboard").count(), 1);
    assert!(text.contains("\r\naudiomode:i:2\r\n") && text.ends_with("\r\nnew:s:a:b\r\n"));
    // A value cannot bring a setting of its own.
    for value in ["a\r\nfull address:s:evil", "a\nb", "a\0"] {
        assert!(file.set("new", value).is_err());
    }
    assert!(file.set("a:s:b\r\nc", 1).is_err() && file.set("a:b", 1).is_err() && file.set(" ", 1).is_err());
    assert_eq!(file.to_string(), text);

    for encoding in [Encoding::Utf8, Encoding::Utf8WithMark, Encoding::Utf16] {
        file.set("title", "é\u{1F600}").unwrap();
        file.set_encoding(encoding);
        assert_eq!(RdpFile::parse(&file.to_bytes()).unwrap(), file);
    }
    assert!(RdpFile::parse(b"a:s:b\0c").is_err());
    assert!(RdpFile::parse(&b"a\n".repeat(10_001)).is_err());
    assert!(RdpFile::parse(&vec![b'a'; MAX_RDP_LEN + 1]).is_err());
}

#[test]
fn an_rdp_file_through_a_gateway() {
    let mut file = RdpFile::parse(RDP.as_bytes()).unwrap();
    GatewayRewrite::new("gw.example.com:8443").apply(&mut file).unwrap();
    let gateway = file.settings().gateway;
    assert_eq!(
        (gateway.host.as_deref(), gateway.usage),
        (Some("gw.example.com:8443"), Some(1))
    );
    assert_eq!(gateway.credentials_source, Some(4));
    // The token was for another gateway, and the signature for another file.
    assert!(file.gateway_access_token().is_none() && !file.is_signed() && file.get("signscope").is_none());

    let mut rewrite = GatewayRewrite::new("gw.example.com");
    rewrite.credentials = GatewayCredentials::Token;
    rewrite.access_token = Some("new token".into());
    rewrite.apply(&mut file).unwrap();
    assert_eq!(file.gateway_access_token().unwrap().as_str(), "new token");
    assert!(!format!("{rewrite:?}").contains("new token"));
    rewrite.access_token = Some("a\r\nfull address:s:evil".into());
    assert!(rewrite.apply(&mut file).is_err());
    assert!(GatewayRewrite::new(" ").apply(&mut file).is_err());
}

#[test]
fn a_feed_through_a_proxy() {
    let mut feed = feed(FEED).unwrap();
    let rewriter = FeedRewriter::new(url("https://gw.example.com/feeds/1?x#y")).unwrap();
    let (links, removed) = rewriter.rewrite(&mut feed, &document(), |_| true).unwrap();
    let [notes, desktop] = feed.publishers[0].resources.as_slice() else {
        panic!("two resources");
    };
    assert_eq!(
        notes.rdp_file().unwrap().url,
        "https://gw.example.com/feeds/1/RDWeb/Pages/rdp/notes.rdp"
    );
    assert_eq!(
        notes.icons[0].url,
        "https://gw.example.com/feeds/1/RDWeb/img/notes.ico?hash=a%2Bb"
    );
    assert_eq!(links.len(), 6);
    let icon = links.get("/feeds/1/RDWeb/img/notes.ico?hash=a%2Bb").unwrap();
    assert_eq!(
        icon.url.as_str(),
        "https://rds.example.com/RDWeb/img/notes.ico?hash=a%2Bb"
    );
    assert_eq!(icon.kind, LinkKind::Icon);
    let rdp = links.get("/feeds/1/RDWeb/Pages/rdp/notes.rdp").unwrap();
    assert_eq!(
        (rdp.url.path(), rdp.kind),
        ("/RDWeb/Pages/rdp/notes.rdp", LinkKind::Rdp)
    );
    // Nothing but what the feed names.
    for other in [
        "/feeds/1/RDWeb/setup.exe",
        "/feeds/1/RDWeb/img/notes.ico",
        "/RDWeb/Pages/rdp/notes.rdp",
    ] {
        assert!(links.get(other).is_none(), "{other}");
    }

    // Another host, and a program.
    assert!(desktop.hosts.iter().all(|host| host.file.is_none()));
    assert!(matches!(
        removed.as_slice(),
        [
            RemovedLink {
                reason: Error::OtherHost { .. },
                ..
            },
            RemovedLink {
                reason: Error::UnsafeFile { .. },
                ..
            },
        ]
    ));

    // Resources that the client is not to see, their links included.
    let mut feed = Feed::parse(FEED.as_bytes()).unwrap();
    let (links, removed) = rewriter
        .rewrite(&mut feed, &document(), |resource| {
            resource.kind == ResourceKind::Desktop
        })
        .unwrap();
    assert_eq!((feed.resources().count(), links.len(), removed.len()), (1, 0, 2));
    assert!(links.is_empty());
}

#[test]
fn finds_a_feed() {
    assert_eq!(txt_name(" alice@example.com ").unwrap(), "_msradc.example.com");
    assert_eq!(email_domain("\"a@b\"@example.com").unwrap(), "example.com");
    for wrong in [
        "",
        "example.com",
        "@example.com",
        "alice@",
        "alice@a..b",
        "alice@a b",
        "alice@example.com.",
    ] {
        assert!(txt_name(wrong).is_err(), "{wrong}");
    }
    assert_eq!(feed_url("rds.example.com").unwrap(), document());
    assert_eq!(feed_url("rds.example.com:8443").unwrap().port(), Some(8443));
    for wrong in ["", "a/b", "a@b", "a?b", "a b", "http://a"] {
        assert!(feed_url(wrong).is_err(), "{wrong}");
    }
    assert_eq!(
        url_from_txt(" \"https://rds.example.com/RDWeb/Feed/webfeed.aspx\" ").unwrap(),
        document()
    );
    assert!(matches!(
        url_from_txt("http://rds.example.com/"),
        Err(Error::NotEncrypted { .. })
    ));
    for wrong in [
        "",
        "rds.example.com",
        "file:///c:/x",
        "https://a:b@example.com/",
        "https://",
    ] {
        assert!(url_from_txt(wrong).is_err(), "{wrong}");
    }
}
