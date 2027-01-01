//! The gallery of Quick Create: reading its lists, and making a virtual machine of one of its images.
//!
//! This computer downloads the images, so the gallery is only for its own virtual machines.

use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use ironwmi::wmio::CimValue;
use reqwest::{Client, Url};
use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;
use tokio::task::{JoinSet, spawn_blocking};
use tracing::warn;
use zip::ZipArchive;

use super::{CIMV2_NS, HyperVClient, array_strings};
use crate::error::{HvError, Result};
use crate::follow::Follower;
use crate::model::{
    Gallery, GalleryFile, GalleryImage, QuickCreateSpec, SecureBootSetup, parse_gallery, parse_version,
};

/// The list of Microsoft.
const DEFAULT_LOCATION: &str = "https://go.microsoft.com/fwlink/?linkid=851584";
const REGISTRY: &str = r"\\.\root\default:StdRegProv";
const LOCAL_MACHINE: u32 = 0x8000_0002;
const REGISTRY_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization";
const MAX_LIST_BYTES: usize = 16 * 1024 * 1024;
const PIECE: usize = 1024 * 1024;

impl HyperVClient {
    /// The images that the gallery has for this computer.
    pub async fn gallery(&mut self) -> Result<Gallery> {
        let locations = self.gallery_locations().await;
        self.gallery_from(&locations).await
    }

    /// As [`Self::gallery`], from other lists: `https`, `http` and `file` addresses.
    pub async fn gallery_from(&mut self, locations: &[String]) -> Result<Gallery> {
        self.check_is_local()?;
        let rows = self
            .wmi
            .query_in(CIMV2_NS, "SELECT Version, OSArchitecture FROM Win32_OperatingSystem")
            .await?;
        let system = rows.first();
        let version = system.and_then(|row| parse_version(row.text("Version")));
        let version = version.unwrap_or_default();
        let mut gallery = Gallery {
            free_bytes: self.free_bytes_for_disks().await?,
            ..Gallery::default()
        };
        if system.is_some_and(|row| row.text("OSArchitecture").to_ascii_uppercase().contains("ARM")) {
            gallery
                .problems
                .push("The images of the gallery are not for ARM processors.".to_owned());
            return Ok(gallery);
        }

        let web = web_client()?;
        let mut checks = JoinSet::new();
        for location in locations {
            let list = match read_list(&web, location).await {
                Ok(bytes) => parse_gallery(&bytes),
                Err(err) => Err(err),
            };
            match list {
                Ok((images, problems)) => {
                    gallery.problems.extend(problems);
                    for image in images.into_iter().filter(|image| image.suits(&version)) {
                        let (order, web) = (checks.len(), web.clone());
                        checks.spawn(async move { (order, image.name.clone(), look_up(&web, image).await) });
                    }
                }
                Err(err) => gallery.problems.push(format!("Cannot read {location}: {err}")),
            }
        }
        let mut images = Vec::new();
        for (order, name, image) in checks.join_all().await {
            match image {
                Ok(image) => images.push((order, image)),
                Err(err) => gallery.problems.push(format!("{name} is not available: {err}")),
            }
        }
        images.sort_by_key(|(order, _)| *order);
        gallery.images = images.into_iter().map(|(_, image)| image).collect();
        Ok(gallery)
    }

    /// Download an image of the gallery, unless it was before, and make a virtual machine of it. `spec` has all but
    /// the source, the generation and Secure Boot, which the image decides.
    pub async fn create_from_gallery(
        &mut self,
        image: &GalleryImage,
        spec: &QuickCreateSpec,
        follower: &Follower,
    ) -> Result<String> {
        self.check_is_local()?;
        let download = download(&web_client()?, &image.disk, &image.name, follower).await?;
        let extracted = match &image.archive_entry {
            Some(entry) => Some(extract(download.clone(), entry.clone(), follower.clone()).await?),
            None => None,
        };
        // The host closes a connection that waits for as long as a download takes.
        *self = Self::connect(self.config.clone()).await?;
        follower.report("Creating the virtual machine…");
        let source = extracted.as_ref().map_or(download.as_path(), |file| file.0.as_path());
        self.quick_create_vm(&QuickCreateSpec {
            source: source.display().to_string(),
            generation: 2,
            secure_boot: if image.has_secure_boot {
                SecureBootSetup::Default
            } else {
                SecureBootSetup::Off
            },
            uses_hyperv_socket: image.uses_hyperv_socket,
            boot_source: image.boot_source.clone(),
            ..spec.clone()
        })
        .await
    }

    fn check_is_local(&self) -> Result<()> {
        if self.config.is_local() {
            return Ok(());
        }
        Err(HvError::InvalidInput(
            "The gallery is only for this computer, which downloads the images itself.".to_owned(),
        ))
    }

    /// The addresses of the lists: an administrator can replace that of Microsoft.
    async fn gallery_locations(&mut self) -> Vec<String> {
        let arguments = [
            ("hDefKey", CimValue::Uint32(LOCAL_MACHINE)),
            ("sSubKeyName", CimValue::String(REGISTRY_KEY.to_owned())),
            ("sValueName", CimValue::String("GalleryLocations".to_owned())),
        ];
        let locations = match self.wmi.invoke(REGISTRY, "GetMultiStringValue", &arguments).await {
            Ok(output) => array_strings(&output, "sValue"),
            Err(err) => {
                warn!(%err, "Cannot read where the gallery is");
                Vec::new()
            }
        };
        if locations.is_empty() {
            vec![DEFAULT_LOCATION.to_owned()]
        } else {
            locations
        }
    }

    /// What is free on the drive where the host keeps its virtual hard disks.
    async fn free_bytes_for_disks(&mut self) -> Result<Option<u64>> {
        let folder = self.host_settings().await?.default_vhd_path;
        let drives = self.list_drives().await?;
        let drive = drives.iter().find(|drive| {
            let start = folder.get(..drive.name.len());
            start.is_some_and(|start| start.eq_ignore_ascii_case(&drive.name))
        });
        Ok(drive.map(|drive| drive.free_bytes))
    }
}

/// A file that is deleted at the end.
struct Extracted(PathBuf);

impl Drop for Extracted {
    fn drop(&mut self) {
        if let Err(err) = fs::remove_file(&self.0)
            && err.kind() != io::ErrorKind::NotFound
        {
            warn!(%err, file = %self.0.display(), "Cannot delete a temporary file");
        }
    }
}

fn web_client() -> Result<Client> {
    Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .read_timeout(Duration::from_secs(60))
        .build()
        .map_err(web_error)
}

fn web_error(err: reqwest::Error) -> HvError {
    // The message itself does not tell why.
    let mut text = err.to_string();
    let mut source = std::error::Error::source(&err);
    while let Some(err) = source {
        text = format!("{text}: {err}");
        source = err.source();
    }
    io::Error::other(text).into()
}

/// An address: a file of this computer or of its network, or something on the web.
enum Place {
    File(PathBuf),
    Web(Url),
}

fn place(uri: &str) -> Result<Place> {
    let wrong = || HvError::InvalidInput(format!("'{uri}' is not an address."));
    let url = Url::parse(uri).map_err(|_| wrong())?;
    match url.scheme() {
        "file" => url.to_file_path().map(Place::File).map_err(|()| wrong()),
        "http" | "https" => Ok(Place::Web(url)),
        _ => Err(wrong()),
    }
}

async fn read_list(web: &Client, location: &str) -> Result<Vec<u8>> {
    match place(location)? {
        Place::File(path) => Ok(tokio::fs::read(path).await?),
        Place::Web(url) => {
            let response = web.get(url).send().await.and_then(reqwest::Response::error_for_status);
            let mut response = response.map_err(web_error)?;
            let mut list = Vec::new();
            while let Some(piece) = response.chunk().await.map_err(web_error)? {
                list.extend_from_slice(&piece);
                if list.len() > MAX_LIST_BYTES {
                    return Err(HvError::InvalidInput("It is too long for a list.".to_owned()));
                }
            }
            Ok(list)
        }
    }
}

/// Learn the size of the disk, and get the picture. An image without its picture is as good.
async fn look_up(web: &Client, mut image: GalleryImage) -> Result<GalleryImage> {
    image.disk.size_bytes = match place(&image.disk.uri)? {
        Place::File(path) => tokio::fs::metadata(path).await?.len(),
        Place::Web(url) => {
            let response = web.head(url).send().await.and_then(reqwest::Response::error_for_status);
            let response = response.map_err(web_error)?;
            // `content_length` is that of the body, which this answer does not have.
            let length = response.headers().get(reqwest::header::CONTENT_LENGTH);
            length
                .and_then(|length| length.to_str().ok()?.parse().ok())
                .unwrap_or(0)
        }
    };
    if let Some(picture) = &image.picture
        && let Err(err) = download(web, picture, "the picture", &Follower::default()).await
    {
        warn!(%err, image = image.name, "Cannot get the picture of an image");
        image.picture = None;
    }
    Ok(image)
}

impl GalleryFile {
    /// Where a download is kept: under its hash, so that it serves again.
    pub fn local_path(&self) -> PathBuf {
        let address = self.uri.split(['?', '#']).next().unwrap_or_default();
        let extension = address.rsplit_once('.').map(|(_, extension)| extension);
        let extension = extension
            .filter(|extension| extension.len() <= 4 && extension.bytes().all(|byte| byte.is_ascii_alphanumeric()))
            .unwrap_or("bin");
        let name = format!("hvmanager-gallery-{}.{}", self.sha256, extension.to_ascii_lowercase());
        std::env::temp_dir().join(name)
    }
}

static NEXT_DOWNLOAD: AtomicU32 = AtomicU32::new(0);

/// Get a file, unless it is already here, and check that it is what the list tells.
async fn download(web: &Client, file: &GalleryFile, label: &str, follower: &Follower) -> Result<PathBuf> {
    let path = file.local_path();
    if path.is_file() {
        match verify(path.clone(), file.clone(), follower.clone()).await {
            Err(HvError::InvalidInput(_)) => tokio::fs::remove_file(&path).await?,
            result => return result.map(|()| path),
        }
    }
    // The name is free until the file is complete. Images can share a picture, which two then get at once.
    let number = NEXT_DOWNLOAD.fetch_add(1, Ordering::Relaxed);
    let partial = Extracted(path.with_extension(format!("{}-{number}.part", std::process::id())));
    fetch(web, file, &partial.0, label, follower).await?;
    verify(partial.0.clone(), file.clone(), follower.clone()).await?;
    tokio::fs::rename(&partial.0, &path).await?;
    Ok(path)
}

async fn fetch(web: &Client, file: &GalleryFile, path: &Path, label: &str, follower: &Follower) -> Result<()> {
    let url = match place(&file.uri)? {
        Place::File(source) => {
            let (path, follower, label) = (path.to_owned(), follower.clone(), format!("Copying {label}"));
            return blocking(move || {
                let length = fs::metadata(&source)?.len();
                let mut output = File::create(path)?;
                copy(File::open(source)?, length, &label, &follower, |piece| {
                    output.write_all(piece)
                })
            })
            .await;
        }
        Place::Web(url) => url,
    };
    follower.report(format!("Downloading {label}…"));
    let response = web.get(url).send().await.and_then(reqwest::Response::error_for_status);
    let mut response = response.map_err(web_error)?;
    let mut progress = Progress::new(
        format!("Downloading {label}"),
        response.content_length().unwrap_or(file.size_bytes),
    );
    let mut output = BufWriter::with_capacity(PIECE, File::create(path)?);
    while let Some(piece) = response.chunk().await.map_err(web_error)? {
        progress.advance(piece.len(), follower)?;
        output.write_all(&piece)?;
    }
    output.flush()?;
    Ok(())
}

/// Check the hash of a file. A wrong one is an [`HvError::InvalidInput`].
async fn verify(path: PathBuf, file: GalleryFile, follower: Follower) -> Result<()> {
    blocking(move || {
        if hash_of(&path, &follower)? == file.sha256 {
            return Ok(());
        }
        Err(HvError::InvalidInput(format!(
            "What was downloaded from {} is not what the gallery describes: its hash is another.",
            file.uri
        )))
    })
    .await
}

fn hash_of(path: &Path, follower: &Follower) -> Result<String> {
    // That of TLS: nothing else here needs hashes.
    let sha256 = TLS13_AES_128_GCM_SHA256.tls13().map(|suite| suite.common.hash_provider);
    let mut context = sha256.ok_or_else(|| HvError::Tls("no SHA-256".to_owned()))?.start();
    let length = fs::metadata(path)?.len();
    copy(File::open(path)?, length, "Checking the download", follower, |piece| {
        context.update(piece);
        Ok(())
    })?;
    let hash = context.finish();
    Ok(hash.as_ref().iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Write the disk of an archive next to it.
async fn extract(archive: PathBuf, entry: String, follower: Follower) -> Result<Extracted> {
    blocking(move || {
        let mut zip = ZipArchive::new(BufReader::new(File::open(&archive)?)).map_err(io::Error::from)?;
        let wanted = entry.replace('\\', "/");
        let name = zip.file_names().find(|name| name.eq_ignore_ascii_case(&wanted));
        let Some(name) = name.map(str::to_owned) else {
            return Err(HvError::NotFound {
                kind: "File in the archive",
                id: entry,
            });
        };
        let extension = match name.rsplit_once('.') {
            Some((_, extension)) if extension.eq_ignore_ascii_case("vhd") => "vhd",
            Some((_, extension)) if extension.eq_ignore_ascii_case("iso") => "iso",
            _ => "vhdx",
        };
        let extracted = Extracted(archive.with_extension(extension));
        let source = zip.by_name(&name).map_err(io::Error::from)?;
        let length = source.size();
        let mut output = BufWriter::new(File::create(&extracted.0)?);
        copy(source, length, "Extracting the virtual hard disk", &follower, |piece| {
            output.write_all(piece)
        })?;
        output.flush()?;
        Ok(extracted)
    })
    .await
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    spawn_blocking(work).await.map_err(io::Error::other)?
}

/// Read all, in pieces, until the user cancels.
fn copy(
    mut source: impl Read,
    length: u64,
    label: &str,
    follower: &Follower,
    mut write: impl FnMut(&[u8]) -> io::Result<()>,
) -> Result<()> {
    let mut progress = Progress::new(label.to_owned(), length);
    let mut piece = vec![0; PIECE];
    loop {
        let read = source.read(&mut piece)?;
        progress.advance(read, follower)?;
        if read == 0 {
            return Ok(());
        }
        write(&piece[..read])?;
    }
}

/// Tells each percent once.
struct Progress {
    label: String,
    total: u64,
    done: u64,
    shown: Option<u64>,
}

impl Progress {
    const fn new(label: String, total: u64) -> Self {
        Self {
            label,
            total,
            done: 0,
            shown: None,
        }
    }

    fn advance(&mut self, bytes: usize, follower: &Follower) -> Result<()> {
        if follower.is_cancelled() {
            return Err(HvError::Cancelled);
        }
        self.done += u64::try_from(bytes).unwrap_or(0);
        let percent = (self.done.saturating_mul(100) / self.total.max(1)).min(100);
        if self.total > 0 && self.shown != Some(percent) {
            self.shown = Some(percent);
            follower.report(format!("{} ({percent}%)", self.label));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    /// The hash of "disk", in an archive or not.
    fn file_of(path: &Path) -> GalleryFile {
        GalleryFile {
            uri: Url::from_file_path(path).expect("address").to_string(),
            sha256: hash_of(path, &Follower::default()).expect("hash"),
            size_bytes: 0,
        }
    }

    #[test]
    fn hashes_are_sha_256() {
        let folder = tempfile::tempdir().expect("folder");
        let path = folder.path().join("abc");
        fs::write(&path, "abc").expect("file");
        let hash = hash_of(&path, &Follower::default()).expect("hash");
        assert_eq!(hash, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn a_download_keeps_a_plain_extension() {
        let path = |uri: &str| {
            let file = GalleryFile {
                uri: uri.to_owned(),
                sha256: "ab".to_owned(),
                size_bytes: 0,
            };
            let path = file.local_path();
            path.file_name().expect("name").to_string_lossy().into_owned()
        };
        assert_eq!(path("https://a.b/c/Disk.ZIP?x=1.y"), "hvmanager-gallery-ab.zip");
        assert_eq!(path("https://a.b/c"), "hvmanager-gallery-ab.bin");
    }

    #[tokio::test]
    async fn an_archive_is_copied_checked_and_extracted() {
        let folder = tempfile::tempdir().expect("folder");
        let archive = folder.path().join("disk.zip");
        let mut writer = ZipWriter::new(File::create(&archive).expect("file"));
        let options = SimpleFileOptions::default();
        writer.start_file("Images/Disk.vhdx", options).expect("entry");
        writer.write_all(b"disk").expect("write");
        writer.finish().expect("finish");

        let web = web_client().expect("client");
        let follower = Follower::default();
        let file = file_of(&archive);
        let path = download(&web, &file, "it", &follower).await.expect("download");
        let extracted = extract(path.clone(), r"images\disk.VHDX".to_owned(), follower.clone()).await;
        let extracted = extracted.expect("extract");
        assert_eq!(fs::read(&extracted.0).expect("read"), b"disk");
        let kept = extracted.0.clone();
        drop(extracted);
        assert!(!kept.exists());
        assert!(
            extract(path.clone(), "other.vhdx".to_owned(), follower.clone())
                .await
                .is_err()
        );

        // Two images can have the same picture.
        fs::remove_file(&path).expect("remove");
        let (first, second) = tokio::join!(
            download(&web, &file, "it", &follower),
            download(&web, &file, "it", &follower)
        );
        assert!(first.is_ok() && second.is_ok());

        // A download that was changed since is not used.
        fs::write(&path, "changed").expect("write");
        download(&web, &file, "it", &follower).await.expect("again");
        assert_eq!(fs::read(&path).expect("read"), fs::read(&archive).expect("read"));
        fs::remove_file(path).expect("remove");
    }

    #[tokio::test]
    async fn a_file_with_another_hash_is_refused() {
        let folder = tempfile::tempdir().expect("folder");
        let source = folder.path().join("disk.vhdx");
        fs::write(&source, "disk").expect("file");
        let file = GalleryFile {
            sha256: "0".repeat(64),
            ..file_of(&source)
        };
        let web = web_client().expect("client");
        let result = download(&web, &file, "it", &Follower::default()).await;
        assert!(matches!(result, Err(HvError::InvalidInput(_))));
        assert!(!file.local_path().exists());
    }
}
