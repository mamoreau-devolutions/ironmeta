//! The disks of a server, their partitions and volumes: `root\Microsoft\Windows\Storage`.

use ironwmi_wmio::CimValue;

use crate::access::{RowClient, RowError, fail, protocol};
use crate::jobs::{JobStatus, Jobs};
use crate::row::{Row, instance_path};

/// A disk, as Windows sees it: `MSFT_Disk`.
#[derive(Debug, Clone, PartialEq)]
pub struct Disk {
    pub number: u32,
    /// Such as `Virtual HD`.
    pub name: String,
    pub serial_number: String,
    /// In octets.
    pub size: u64,
    /// The most that a new partition can have, in octets.
    pub largest_free_extent: u64,
    pub partition_style: PartitionStyle,
    pub partition_count: u32,
    /// `BusType`: 3 is ATA, 7 USB, 9 iSCSI, 10 SAS, 11 SATA, 16 Storage Spaces, 17 NVMe.
    pub bus: u16,
    pub is_offline: bool,
    pub is_read_only: bool,
    /// Whether it has the Windows that runs.
    pub is_boot: bool,
    /// Whether the server starts from it.
    pub is_system: bool,
    pub health: StorageHealth,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PartitionStyle {
    /// The disk is not initialized.
    None,
    Mbr,
    Gpt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StorageHealth {
    Healthy,
    Warning,
    Unhealthy,
    Unknown,
}

/// A partition: `MSFT_Partition`.
#[derive(Debug, Clone, PartialEq)]
pub struct Partition {
    pub disk_number: u32,
    pub number: u32,
    pub drive_letter: Option<char>,
    /// Where it starts on the disk, in octets.
    pub offset: u64,
    /// In octets.
    pub size: u64,
    /// Its purpose on a GPT disk, a GUID in braces; empty on an MBR disk.
    pub gpt_type: String,
    /// Its purpose on an MBR disk.
    pub mbr_type: u16,
    /// Whether it has the Windows that runs.
    pub is_boot: bool,
    /// Whether the server starts from it.
    pub is_system: bool,
    pub is_hidden: bool,
    pub is_read_only: bool,
    /// The [`Volume::name`] of its volume; `None` for none.
    pub volume: Option<String>,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

/// A volume, formatted or not: `MSFT_Volume`.
#[derive(Debug, Clone, PartialEq)]
pub struct Volume {
    /// Such as `\\?\Volume{d9a66320-0000-0000-0000-b00f00000000}\`.
    pub name: String,
    pub drive_letter: Option<char>,
    pub label: String,
    /// Such as `NTFS`; empty when it is not formatted, or its drive is empty.
    pub file_system: String,
    /// In octets.
    pub size: u64,
    /// In octets.
    pub free: u64,
    pub allocation_unit: u32,
    /// `DriveType`: 2 is removable, 3 a disk, 5 a CD or DVD.
    pub drive_type: u32,
    pub health: StorageHealth,
    /// All the properties.
    pub row: Row,
    /// Its path, for other calls.
    pub path: String,
}

/// A partition to create, in the free space of a disk.
#[derive(Debug, Clone, Default)]
pub struct NewPartition {
    /// In octets; `None` for the largest free extent.
    pub size: Option<u64>,
    pub letter: NewLetter,
}

/// The letter of a new partition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NewLetter {
    #[default]
    None,
    /// The next that is free.
    Next,
    Letter(char),
}

/// How to format a volume.
#[derive(Debug, Clone)]
pub struct FormatOptions {
    /// `NTFS`, `ReFS`, `FAT32` or `exFAT`.
    pub file_system: String,
    pub label: String,
    /// In octets; `None` for what suits the size of the volume.
    pub allocation_unit: Option<u32>,
    /// Whether to write over the whole volume, which can take hours. Otherwise, what it had can be recovered.
    pub is_full: bool,
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            file_system: "NTFS".to_owned(),
            label: String::new(),
            allocation_unit: None,
            is_full: false,
        }
    }
}

impl Disk {
    fn read(row: Row) -> Result<Self, RowError> {
        Ok(Self {
            number: row.number("Number"),
            name: row.text("FriendlyName").to_owned(),
            serial_number: row.text("SerialNumber").trim().to_owned(),
            size: row.number("Size"),
            largest_free_extent: row.number("LargestFreeExtent"),
            partition_style: match row.number::<u16>("PartitionStyle") {
                1 => PartitionStyle::Mbr,
                2 => PartitionStyle::Gpt,
                _ => PartitionStyle::None,
            },
            partition_count: row.number("NumberOfPartitions"),
            bus: row.number("BusType"),
            is_offline: flag(&row, "IsOffline"),
            is_read_only: flag(&row, "IsReadOnly"),
            is_boot: flag(&row, "IsBoot"),
            is_system: flag(&row, "IsSystem"),
            health: health(&row),
            path: path(&row, "MSFT_Disk")?,
            row,
        })
    }
}

impl Partition {
    fn read(row: Row) -> Result<Self, RowError> {
        let paths = match row.get("AccessPaths") {
            Some(CimValue::Array(paths)) => paths.as_slice(),
            _ => &[],
        };
        let volume = paths.iter().filter_map(CimValue::as_str);
        Ok(Self {
            disk_number: row.number("DiskNumber"),
            number: row.number("PartitionNumber"),
            drive_letter: letter(&row),
            offset: row.number("Offset"),
            size: row.number("Size"),
            gpt_type: row.text("GptType").to_owned(),
            mbr_type: row.number("MbrType"),
            is_boot: flag(&row, "IsBoot"),
            is_system: flag(&row, "IsSystem"),
            is_hidden: flag(&row, "IsHidden"),
            is_read_only: flag(&row, "IsReadOnly"),
            volume: volume
                .filter(|path| path.starts_with(r"\\?\Volume{"))
                .map(str::to_owned)
                .next(),
            path: path(&row, "MSFT_Partition")?,
            row,
        })
    }
}

impl Volume {
    fn read(row: Row) -> Result<Self, RowError> {
        Ok(Self {
            name: row.text("Path").to_owned(),
            drive_letter: letter(&row),
            label: row.text("FileSystemLabel").to_owned(),
            file_system: row.text("FileSystem").to_owned(),
            size: row.number("Size"),
            free: row.number("SizeRemaining"),
            allocation_unit: row.number("AllocationUnitSize"),
            drive_type: row.number("DriveType"),
            health: health(&row),
            path: path(&row, "MSFT_Volume")?,
            row,
        })
    }
}

/// The disks of a server, their partitions and volumes, over DCOM or WinRM: `client.storage()`.
///
/// Nothing here deletes a partition or clears a disk. [`Storage::format_and_erase_volume`] is the only call that destroys data.
/// Those that change something give [`RowError::Job`] with the reason of the server, or [`RowError::Method`] with the code.
#[derive(Debug, Clone, Copy)]
pub struct Storage<C> {
    jobs: Jobs<C>,
}

impl<C: RowClient> Storage<C> {
    /// That of the server of `client`, which is on the namespace `root\Microsoft\Windows\Storage`.
    pub fn new(client: C) -> Self {
        Self {
            jobs: Jobs::new(client),
        }
    }

    pub async fn disks(&mut self) -> Result<Vec<Disk>, C::Error> {
        let rows = self.jobs.client.rows("SELECT * FROM MSFT_Disk").await?;
        let mut disks = read(rows, Disk::read)?;
        disks.sort_by_key(|disk| disk.number);
        Ok(disks)
    }

    /// The partitions of all disks, by disk and place.
    pub async fn partitions(&mut self) -> Result<Vec<Partition>, C::Error> {
        let rows = self.jobs.client.rows("SELECT * FROM MSFT_Partition").await?;
        let mut partitions = read(rows, Partition::read)?;
        partitions.sort_by_key(|partition| (partition.disk_number, partition.offset));
        Ok(partitions)
    }

    /// The volumes, those of CD and other removable drives too.
    pub async fn volumes(&mut self) -> Result<Vec<Volume>, C::Error> {
        let rows = self.jobs.client.rows("SELECT * FROM MSFT_Volume").await?;
        Ok(read(rows, Volume::read)?)
    }

    /// Lets the server use a disk. The data stays.
    pub async fn bring_online(&mut self, disk: &Disk) -> Result<(), C::Error> {
        self.call(&disk.path, "Online", &[]).await?;
        Ok(())
    }

    /// Takes a disk away from the server: its volumes are gone until [`Storage::bring_online`], and programs that use them fail.
    /// The data stays.
    pub async fn take_offline(&mut self, disk: &Disk) -> Result<(), C::Error> {
        self.call(&disk.path, "Offline", &[]).await?;
        Ok(())
    }

    /// Whether the server refuses to write on a disk.
    pub async fn set_read_only(&mut self, disk: &Disk, is_read_only: bool) -> Result<(), C::Error> {
        let arguments = [("IsReadOnly", CimValue::Boolean(is_read_only))];
        self.call(&disk.path, "SetAttributes", &arguments).await?;
        Ok(())
    }

    /// Writes an empty partition table on a disk that has none, [`PartitionStyle::None`]. A disk that has one is refused, by the
    /// server too. A disk that another system wrote without a partition table looks as if it had nothing.
    pub async fn initialize_empty_disk(&mut self, disk: &Disk, style: PartitionStyle) -> Result<(), C::Error> {
        let code = match style {
            PartitionStyle::Mbr => 1,
            PartitionStyle::Gpt => 2,
            PartitionStyle::None => return fail(protocol("a disk is initialized as MBR or GPT")),
        };
        if disk.partition_style != PartitionStyle::None {
            return fail(protocol("the disk is initialized already"));
        }
        let arguments = [("PartitionStyle", CimValue::Uint16(code))];
        self.call(&disk.path, "Initialize", &arguments).await?;
        Ok(())
    }

    /// Creates a partition in the free space of a disk. What the others have stays. Its volume is not formatted.
    pub async fn create_partition(&mut self, disk: &Disk, new: &NewPartition) -> Result<Partition, C::Error> {
        let mut arguments = vec![match new.size {
            Some(size) => ("Size", CimValue::Uint64(size)),
            None => ("UseMaximumSize", CimValue::Boolean(true)),
        }];
        match new.letter {
            NewLetter::None => {}
            NewLetter::Next => arguments.push(("AssignDriveLetter", CimValue::Boolean(true))),
            NewLetter::Letter(letter) => {
                let Some(letter) = Some(letter.to_ascii_uppercase()).filter(char::is_ascii_uppercase) else {
                    return fail(protocol("the letter of a drive is one of A to Z"));
                };
                arguments.push(("DriveLetter", CimValue::Char16(letter as u16)));
            }
        }
        let output = self.call(&disk.path, "CreatePartition", &arguments).await?;
        let row = output
            .object("CreatedPartition")
            .ok_or_else(|| protocol("the new partition is not in the answer"))?;
        Ok(Partition::read(row.clone())?)
    }

    /// The sizes that [`Storage::resize_partition`] can give to a partition: the least that holds its files, and the most that
    /// the free space after it allows.
    pub async fn supported_sizes(&mut self, partition: &Partition) -> Result<(u64, u64), C::Error> {
        let output = self.call(&partition.path, "GetSupportedSize", &[]).await?;
        Ok((output.number("SizeMin"), output.number("SizeMax")))
    }

    /// Changes the size of a partition and of its file system. The files stay: the server refuses a size that does not hold
    /// them.
    pub async fn resize_partition(&mut self, partition: &Partition, size: u64) -> Result<(), C::Error> {
        let arguments = [("Size", CimValue::Uint64(size))];
        self.call(&partition.path, "Resize", &arguments).await?;
        Ok(())
    }

    /// Formats a volume: **all its files are lost**. The server refuses that of the Windows that runs. `on_progress` gets each
    /// state of a full format.
    pub async fn format_and_erase_volume(
        &mut self,
        volume: &Volume,
        options: &FormatOptions,
        on_progress: impl FnMut(&JobStatus),
    ) -> Result<(), C::Error> {
        let mut arguments = vec![
            ("FileSystem", CimValue::String(options.file_system.clone())),
            ("FileSystemLabel", CimValue::String(options.label.clone())),
            ("Full", CimValue::Boolean(options.is_full)),
            // Longer than an answer may take.
            ("RunAsJob", CimValue::Boolean(options.is_full)),
        ];
        if let Some(octets) = options.allocation_unit {
            arguments.push(("AllocationUnitSize", CimValue::Uint32(octets)));
        }
        let output = self.call(&volume.path, "Format", &arguments).await?;
        if output.return_value() == Some(JOB_STARTED) {
            let job = output.reference("CreatedStorageJob");
            let job = job.ok_or_else(|| protocol("a job without path"))?;
            self.jobs.wait(&job, on_progress).await?;
        }
        Ok(())
    }

    async fn call(&mut self, path: &str, method: &str, arguments: &[(&str, CimValue)]) -> Result<Row, C::Error> {
        let output = self.jobs.client.call(path, method, arguments).await?;
        if output.return_value() == Some(JOB_STARTED) {
            return Ok(output);
        }
        let Err(error) = output.check(method) else {
            return Ok(output);
        };
        let reason = output.object("ExtendedStatus").map(|status| status.text("Message"));
        match (error, reason.filter(|reason| !reason.is_empty())) {
            (RowError::Method { code, .. }, Some(reason)) => fail(RowError::Job(JobStatus {
                // Exception.
                state: 10,
                percent_complete: 0,
                description: method.to_owned(),
                error_code: code.try_into().unwrap_or_default(),
                error_description: reason.to_owned(),
            })),
            (error, _) => fail(error),
        }
    }
}

const JOB_STARTED: i64 = 4096;

fn read<T>(rows: Vec<Row>, one: impl Fn(Row) -> Result<T, RowError>) -> Result<Vec<T>, RowError> {
    rows.into_iter().map(one).collect()
}

/// The path of an object, which one in the answer of a method does not have.
fn path(row: &Row, class: &str) -> Result<String, RowError> {
    if let Some(path) = row.path() {
        return Ok(path.to_owned());
    }
    let id = row.text("ObjectId");
    if id.is_empty() {
        return Err(protocol(&format!("a {class} without ObjectId")));
    }
    let path = instance_path(class, &[("ObjectId".to_owned(), id.to_owned())]);
    Ok(format!("{}:{path}", row.namespace()))
}

fn flag(row: &Row, name: &str) -> bool {
    row.get(name) == Some(&CimValue::Boolean(true))
}

fn letter(row: &Row) -> Option<char> {
    let letter = match row.get("DriveLetter")? {
        CimValue::Char16(letter) => char::from_u32(u32::from(*letter)),
        _ => None,
    };
    letter.filter(char::is_ascii_alphabetic)
}

fn health(row: &Row) -> StorageHealth {
    match row.get("HealthStatus").and_then(CimValue::as_u64) {
        Some(0) => StorageHealth::Healthy,
        Some(1) => StorageHealth::Warning,
        Some(2) => StorageHealth::Unhealthy,
        _ => StorageHealth::Unknown,
    }
}
