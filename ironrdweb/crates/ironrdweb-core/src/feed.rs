use core::fmt;
use std::time::{Duration, SystemTime};

use crate::xml::{self, Element, Writer};
use crate::{Error, Result, text, time};

/// The XML namespace of a feed.
pub const NAMESPACE: &str = "http://schemas.microsoft.com/ts/2007/05/tswf";

/// The longest feed that is read. One resource takes some 2 KiB.
pub const MAX_FEED_LEN: usize = 16 * 1024 * 1024;

/// The longest time after which a client gets its feed again ([MS-TSWP] section 2.2.4). The protocol has no pages and no hint of
/// the server when to come back.
///
/// [MS-TSWP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tswp/
pub const REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 60 * 60);

/// The version of the XML schema: 1.1, 2.0 and 2.1 are known. Any other 1.x or 2.x is read as those.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion {
    pub major: u16,
    pub minor: u16,
}

impl SchemaVersion {
    pub const V1_1: Self = Self { major: 1, minor: 1 };
    /// Folders, file types and reconnection.
    pub const V2_0: Self = Self { major: 2, minor: 0 };
    /// [`Resource::show_by_default`].
    pub const V2_1: Self = Self { major: 2, minor: 1 };

    fn parse(text: &str) -> Option<Self> {
        let (major, minor) = text.trim().split_once('.').unwrap_or_else(|| (text.trim(), "0"));
        Some(Self {
            major: major.parse().ok()?,
            minor: minor.parse().ok()?,
        })
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// What a server publishes for one user (`ResourceCollection`).
///
/// The URLs in it are as the server wrote them, relative or not: [`Session::file`](crate::Session::file) resolves them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feed {
    pub version: SchemaVersion,
    pub published: Option<SystemTime>,
    /// One, says the specification; the schema allows more.
    pub publishers: Vec<Publisher>,
}

/// A workspace, as clients show it (`Publisher`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Publisher {
    /// A GUID or the name of the server: it stays the same.
    pub id: String,
    pub name: String,
    pub description: String,
    pub last_updated: Option<SystemTime>,
    /// The server can be asked for the sessions to connect again ([MS-RDWR]).
    ///
    /// [MS-RDWR]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdwr/
    pub supports_reconnect: Option<bool>,
    /// Only the resources of this folder are in the feed.
    pub display_folder: Option<String>,
    /// The folders in [`display_folder`](Self::display_folder).
    pub sub_folders: Vec<String>,
    pub resources: Vec<Resource>,
    pub terminal_servers: Vec<TerminalServer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResourceKind {
    RemoteApp,
    Desktop,
    Other(String),
}

impl ResourceKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::RemoteApp => "RemoteApp",
            Self::Desktop => "Desktop",
            Self::Other(name) => name,
        }
    }
}

/// A program or a desktop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// Unique in its publisher, and the same in the next feed.
    pub id: String,
    /// The name that the server knows it by.
    pub alias: String,
    /// The name for the user.
    pub title: String,
    pub kind: ResourceKind,
    pub last_updated: Option<SystemTime>,
    pub executable: String,
    /// `false` for what a client offers in a list, and does not install by itself.
    pub show_by_default: bool,
    pub icons: Vec<Icon>,
    pub file_extensions: Vec<FileExtension>,
    /// Such as `/Office`. Empty for the root, `/`.
    pub folders: Vec<String>,
    pub hosts: Vec<Host>,
}

impl Default for Resource {
    fn default() -> Self {
        Self {
            id: String::new(),
            alias: String::new(),
            title: String::new(),
            kind: ResourceKind::RemoteApp,
            last_updated: None,
            executable: String::new(),
            show_by_default: true,
            icons: Vec::new(),
            file_extensions: Vec::new(),
            folders: Vec::new(),
            hosts: Vec::new(),
        }
    }
}

impl Resource {
    /// The title, or what else there is.
    pub fn name(&self) -> &str {
        [&self.title, &self.alias, &self.id]
            .into_iter()
            .find(|name| !name.is_empty())
            .map_or("", String::as_str)
    }

    /// The first `.rdp` file.
    pub fn rdp_file(&self) -> Option<&ResourceFile> {
        self.hosts
            .iter()
            .filter_map(|host| host.file.as_ref())
            .find(|file| file.is_rdp() && !file.url.is_empty())
    }

    /// The icon that is best shown with `pixels` a side: the smallest one that is large enough, else the largest one, else the
    /// raw one, which has several sizes in it.
    pub fn icon(&self, pixels: u32) -> Option<&Icon> {
        best_icon(&self.icons, pixels)
    }
}

fn best_icon(icons: &[Icon], pixels: u32) -> Option<&Icon> {
    let sized = || icons.iter().filter_map(|icon| Some((icon.pixels()?, icon)));
    let enough = sized()
        .filter(|(size, _)| *size >= pixels)
        .min_by_key(|(size, _)| *size);
    enough
        .or_else(|| sized().max_by_key(|(size, _)| *size))
        .map(|(_, icon)| icon)
        .or_else(|| icons.first())
}

/// The element that an icon has in the feed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconSize {
    /// `IconRaw`: a file that can have several sizes.
    Raw,
    /// `Icon16` to `Icon256`: a square of so many pixels.
    Pixels(u32),
    /// `Icon`: see [`Icon::dimensions`].
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    pub size: IconSize,
    /// Width and height.
    pub dimensions: Option<(u32, u32)>,
    /// `Ico` or `Png`.
    pub file_type: String,
    pub url: String,
}

impl Icon {
    pub fn new(size: IconSize, file_type: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            size,
            dimensions: match size {
                IconSize::Pixels(pixels) => Some((pixels, pixels)),
                _ => None,
            },
            file_type: file_type.into(),
            url: url.into(),
        }
    }

    /// The side of the square.
    fn pixels(&self) -> Option<u32> {
        match self.size {
            IconSize::Raw => None,
            IconSize::Pixels(pixels) => Some(pixels),
            IconSize::Other => self.dimensions.map(|(width, height)| width.min(height)),
        }
    }
}

/// A file type that the program opens.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileExtension {
    /// With its dot: `.txt`.
    pub name: String,
    pub primary_handler: Option<bool>,
    pub icons: Vec<Icon>,
}

/// A server that has the resource, and the file that starts it there (`HostingTerminalServer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Host {
    /// The [`TerminalServer::id`].
    pub terminal_server: String,
    pub file: Option<ResourceFile>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceFile {
    /// `.rdp`; anything else is not downloaded.
    pub extension: String,
    pub url: String,
}

impl ResourceFile {
    pub fn rdp(url: impl Into<String>) -> Self {
        Self {
            extension: ".rdp".to_owned(),
            url: url.into(),
        }
    }

    pub fn is_rdp(&self) -> bool {
        self.extension.eq_ignore_ascii_case(".rdp")
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TerminalServer {
    pub id: String,
    pub name: String,
    pub last_updated: Option<SystemTime>,
}

fn read_time(element: &Element, name: &str) -> Option<SystemTime> {
    time::parse(element.attribute(name)?)
}

fn read_icon(element: &Element) -> Option<Icon> {
    let size = match element.name.strip_prefix("Icon")? {
        "" => IconSize::Other,
        "Raw" => IconSize::Raw,
        pixels => IconSize::Pixels(pixels.parse().ok()?),
    };
    let dimensions = element.attribute("Dimensions").and_then(|d| {
        let (width, height) = d.trim().split_once(['x', 'X'])?;
        Some((width.trim().parse().ok()?, height.trim().parse().ok()?))
    });
    Some(Icon {
        size,
        dimensions,
        file_type: element.text("FileType"),
        url: element.text("FileURL"),
    })
}

fn read_icons(element: &Element, list: &str) -> Vec<Icon> {
    element
        .named(list)
        .flat_map(|l| l.children().iter().filter_map(read_icon))
        .collect()
}

fn read_folders(element: &Element, list: &str) -> Vec<String> {
    element
        .list(list, "Folder")
        .filter_map(|f| f.attribute("Name").map(str::to_owned))
        .collect()
}

fn read_resource(element: &Element) -> Result<Resource> {
    let id = element
        .attribute("ID")
        .ok_or_else(|| Error::malformed("feed", "a resource without an ID"))?;
    Ok(Resource {
        id: id.to_owned(),
        alias: element.text("Alias"),
        title: element.text("Title"),
        kind: match element.attribute("Type").unwrap_or_default() {
            "RemoteApp" => ResourceKind::RemoteApp,
            "Desktop" => ResourceKind::Desktop,
            other => ResourceKind::Other(other.to_owned()),
        },
        last_updated: read_time(element, "LastUpdated"),
        executable: element.text("ExecutableName"),
        show_by_default: element.flag("ShowByDefault").unwrap_or(true),
        icons: read_icons(element, "Icons"),
        file_extensions: element
            .list("FileExtensions", "FileExtension")
            .map(|e| FileExtension {
                name: e.text("Name"),
                primary_handler: e.flag("PrimaryHandler"),
                icons: read_icons(e, "FileAssociationIcons"),
            })
            .collect(),
        folders: read_folders(element, "Folders"),
        hosts: element
            .list("HostingTerminalServers", "HostingTerminalServer")
            .map(|host| Host {
                terminal_server: host
                    .named("TerminalServerRef")
                    .next()
                    .map(|r| r.text("Ref"))
                    .unwrap_or_default(),
                file: host.named("ResourceFile").next().map(|file| ResourceFile {
                    extension: file.attribute("FileExtension").unwrap_or(".rdp").to_owned(),
                    url: file.text("URL"),
                }),
            })
            .collect(),
    })
}

impl Feed {
    pub fn new(version: SchemaVersion, publishers: Vec<Publisher>) -> Self {
        Self {
            version,
            published: None,
            publishers,
        }
    }

    /// Reads the XML. What the schema does not have is left out.
    pub fn parse(document: &[u8]) -> Result<Self> {
        if document.len() > MAX_FEED_LEN {
            return Err(Error::TooLarge {
                what: "the feed",
                max: MAX_FEED_LEN,
            });
        }
        let (_, document) = text::decode("feed", document)?;
        let root = xml::parse(&document, NAMESPACE)?;
        if root.name != "ResourceCollection" {
            return Err(Error::malformed("feed", format!("it starts with {}", root.name)));
        }
        let version = root.attribute("SchemaVersion").unwrap_or_default();
        let version = SchemaVersion::parse(version)
            .filter(|v| matches!(v.major, 1 | 2))
            .ok_or_else(|| Error::malformed("feed", format!("the schema version {version:?} is not known")))?;
        let publishers = root.named("Publisher").map(|p| {
            // The specification has these two at the root, its schema and its examples here.
            Ok(Publisher {
                id: p.text("ID"),
                name: p.text("Name"),
                description: p.text("Description"),
                last_updated: read_time(p, "LastUpdated"),
                supports_reconnect: p.flag("SupportsReconnect").or_else(|| root.flag("SupportsReconnect")),
                display_folder: p
                    .attribute("DisplayFolder")
                    .or_else(|| root.attribute("DisplayFolder"))
                    .map(str::to_owned),
                sub_folders: read_folders(p, "SubFolders"),
                resources: p
                    .list("Resources", "Resource")
                    .map(read_resource)
                    .collect::<Result<_>>()?,
                terminal_servers: p
                    .list("TerminalServers", "TerminalServer")
                    .map(|server| TerminalServer {
                        id: server.text("ID"),
                        name: server.text("Name"),
                        last_updated: read_time(server, "LastUpdated"),
                    })
                    .collect(),
            })
        });
        Ok(Self {
            version,
            published: read_time(&root, "PubDate"),
            publishers: publishers.collect::<Result<_>>()?,
        })
    }

    pub fn resources(&self) -> impl Iterator<Item = &Resource> {
        self.publishers.iter().flat_map(|p| &p.resources)
    }

    /// The XML, with what [`version`](Self::version) has.
    pub fn to_xml(&self) -> String {
        let mut w = Writer::new();
        w.start("ResourceCollection");
        write_time(&mut w, "PubDate", self.published);
        w.attribute("SchemaVersion", &self.version.to_string());
        w.attribute("xmlns", NAMESPACE);
        for publisher in &self.publishers {
            self.write_publisher(&mut w, publisher);
        }
        w.end();
        w.into_string()
    }

    fn write_publisher(&self, w: &mut Writer, publisher: &Publisher) {
        let has_folders = self.version >= SchemaVersion::V2_0;
        w.start("Publisher");
        write_time(w, "LastUpdated", publisher.last_updated);
        w.attribute("Name", &publisher.name);
        w.attribute("ID", &publisher.id);
        w.attribute("Description", &publisher.description);
        if has_folders {
            w.flag("SupportsReconnect", publisher.supports_reconnect);
            if let Some(folder) = &publisher.display_folder {
                w.attribute("DisplayFolder", folder);
                write_folders(w, "SubFolders", &publisher.sub_folders);
            }
        }
        w.start("Resources");
        for resource in &publisher.resources {
            self.write_resource(w, resource);
        }
        w.end();
        w.start("TerminalServers");
        for server in &publisher.terminal_servers {
            w.start("TerminalServer")
                .attribute("ID", &server.id)
                .attribute("Name", &server.name);
            write_time(w, "LastUpdated", server.last_updated);
            w.end();
        }
        w.end().end();
    }

    fn write_resource(&self, w: &mut Writer, resource: &Resource) {
        let has_folders = self.version >= SchemaVersion::V2_0;
        w.start("Resource")
            .attribute("ID", &resource.id)
            .attribute("Alias", &resource.alias)
            .attribute("Title", &resource.title);
        write_time(w, "LastUpdated", resource.last_updated);
        w.text("Type", resource.kind.as_str())
            .text("ExecutableName", &resource.executable);
        if self.version >= SchemaVersion::V2_1 {
            w.flag("ShowByDefault", Some(resource.show_by_default));
        }
        write_icons(w, "Icons", &resource.icons);
        w.start("FileExtensions");
        for extension in &resource.file_extensions {
            w.start("FileExtension").attribute("Name", &extension.name);
            if has_folders {
                w.flag("PrimaryHandler", extension.primary_handler);
                write_icons(w, "FileAssociationIcons", &extension.icons);
            }
            w.end();
        }
        w.end();
        if has_folders {
            write_folders(w, "Folders", &resource.folders);
        }
        w.start("HostingTerminalServers");
        for host in &resource.hosts {
            w.start("HostingTerminalServer");
            if let Some(file) = &host.file {
                w.start("ResourceFile")
                    .attribute("FileExtension", &file.extension)
                    .text("URL", &file.url)
                    .end();
            }
            w.start("TerminalServerRef")
                .attribute("Ref", &host.terminal_server)
                .end()
                .end();
        }
        w.end().end();
    }
}

fn write_time(w: &mut Writer, name: &str, value: Option<SystemTime>) {
    if let Some(value) = value {
        w.attribute(name, &time::format(value));
    }
}

fn write_folders(w: &mut Writer, list: &'static str, folders: &[String]) {
    w.start(list);
    for folder in folders {
        w.start("Folder").attribute("Name", folder).end();
    }
    w.end();
}

/// In the order of the schema: raw, by size, others.
fn write_icons(w: &mut Writer, list: &'static str, icons: &[Icon]) {
    if icons.is_empty() {
        return;
    }
    w.start(list);
    let names = [
        ("IconRaw", IconSize::Raw),
        ("Icon16", IconSize::Pixels(16)),
        ("Icon32", IconSize::Pixels(32)),
        ("Icon48", IconSize::Pixels(48)),
        ("Icon64", IconSize::Pixels(64)),
        ("Icon100", IconSize::Pixels(100)),
        ("Icon256", IconSize::Pixels(256)),
    ];
    let is_named = |icon: &Icon| names.iter().any(|(_, size)| *size == icon.size);
    let named = names
        .iter()
        .flat_map(|(name, size)| icons.iter().filter(|i| i.size == *size).map(|i| (*name, i)));
    let others = icons.iter().filter(|i| !is_named(i)).map(|i| ("Icon", i));
    for (name, icon) in named.chain(others) {
        w.start(name);
        if let Some((width, height)) = icon.dimensions.or_else(|| icon.pixels().map(|p| (p, p))) {
            w.attribute("Dimensions", &format!("{width}x{height}"));
        }
        w.text("FileType", &icon.file_type).text("FileURL", &icon.url).end();
    }
    w.end();
}
