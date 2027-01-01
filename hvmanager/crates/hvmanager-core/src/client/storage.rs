//! Virtual hard disk and floppy disk files of the host, with `Msvm_ImageManagementService`.

use ironwmi::wmio::CimValue;

use super::{
    CIMV2_NS, HyperVClient, IMAGE_MANAGEMENT_SERVICE, check_return, extract_cim_xml_prop, extract_cim_xml_u64,
};
use crate::error::{HvError, Result};
use crate::model::{
    EditVhdOperation, NewVhdContent, NewVhdSpec, PhysicalDisk, VhdFormat, VhdType, VirtualHardDiskInfo,
};

const DISK_SETTINGS: &str = "Msvm_VirtualHardDiskSettingData";

fn text(value: &str) -> CimValue {
    CimValue::String(value.trim().to_owned())
}

fn required(path: &str, message: &str) -> Result<()> {
    if path.trim().is_empty() {
        return Err(HvError::InvalidInput(message.to_owned()));
    }
    Ok(())
}

impl HyperVClient {
    /// Create a blank 1.44 MB Virtual Floppy Disk (`.vfd`) on the Hyper-V host.
    pub async fn create_virtual_floppy_disk(&mut self, path: &str) -> Result<()> {
        required(path, "Enter the path of the floppy disk.")?;
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        self.run_job(&service, "CreateVirtualFloppyDisk", &[("Path", text(path))])
            .await?;
        Ok(())
    }

    /// The disks of the host, to copy one. Only an administrator sees them.
    pub async fn list_physical_disks(&mut self) -> Result<Vec<PhysicalDisk>> {
        let rows = self
            .wmi
            .query_in(CIMV2_NS, "SELECT DeviceID, Model, Size FROM Win32_DiskDrive")
            .await?;
        let mut disks: Vec<PhysicalDisk> = rows
            .iter()
            .map(|row| PhysicalDisk {
                path: row.text("DeviceID").to_owned(),
                name: row.text("Model").to_owned(),
                size_bytes: row.number("Size"),
            })
            .collect();
        disks.sort_by(|a, b| (a.path.len(), &a.path).cmp(&(b.path.len(), &b.path)));
        Ok(disks)
    }

    /// Inspect a virtual hard disk file on the Hyper-V host.
    pub async fn inspect_vhd(&mut self, path: &str) -> Result<VirtualHardDiskInfo> {
        required(path, "Enter the path of the virtual hard disk.")?;
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        let arguments = [("Path", text(path))];
        let output = self
            .wmi
            .invoke(&service, "GetVirtualHardDiskSettingData", &arguments)
            .await?;
        check_return(&output, "GetVirtualHardDiskSettingData")?;
        let settings = output.text("SettingData").to_owned();
        let output = self.wmi.invoke(&service, "GetVirtualHardDiskState", &arguments).await?;
        // A disk whose parent is missing has no state.
        let state = if output.return_value() == Some(0) {
            output.text("State").to_owned()
        } else {
            String::new()
        };

        let small = |xml: &str, name: &str| extract_cim_xml_u64(xml, name).and_then(|value| u32::try_from(value).ok());
        let code = |name: &str| extract_cim_xml_u64(&settings, name).and_then(|value| u16::try_from(value).ok());
        let mut info = VirtualHardDiskInfo {
            path: extract_cim_xml_prop(&settings, "Path").unwrap_or_else(|| path.trim().to_owned()),
            format: code("Format").map(VhdFormat::from_cim).unwrap_or_default(),
            disk_type: code("Type").map(VhdType::from_cim).unwrap_or_default(),
            max_internal_size_bytes: extract_cim_xml_u64(&settings, "MaxInternalSize").unwrap_or(0),
            file_size_bytes: extract_cim_xml_u64(&state, "FileSize").unwrap_or(0),
            min_internal_size_bytes: extract_cim_xml_u64(&state, "MinInternalSize"),
            parent_path: extract_cim_xml_prop(&settings, "ParentPath").unwrap_or_default(),
            block_size_bytes: small(&settings, "BlockSize").unwrap_or(0),
            logical_sector_size: small(&settings, "LogicalSectorSize").unwrap_or(0),
            physical_sector_size: small(&settings, "PhysicalSectorSize").unwrap_or(0),
            fragmentation_percent: small(&state, "FragmentationPercentage"),
            in_use: extract_cim_xml_prop(&state, "InUse").is_some_and(|value| value.eq_ignore_ascii_case("true")),
            chain_problem: None,
        };
        if info.disk_type == VhdType::Differencing && !info.in_use {
            let validated = self.run_job(&service, "ValidateVirtualHardDisk", &arguments).await;
            info.chain_problem = validated.err().map(|error| error.to_string());
        }
        Ok(info)
    }

    /// Create a virtual hard disk on the Hyper-V host.
    pub async fn create_vhd(&mut self, spec: &NewVhdSpec) -> Result<()> {
        required(&spec.path, "Enter the path of the virtual hard disk.")?;
        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        let mut properties = vec![
            ("Path", text(&spec.path)),
            ("Format", CimValue::Uint16(spec.format as u16)),
        ];
        match &spec.content {
            NewVhdContent::Blank { size_bytes } => properties.extend([
                ("Type", CimValue::Uint16(spec.disk_type as u16)),
                ("MaxInternalSize", CimValue::Uint64(*size_bytes)),
            ]),
            NewVhdContent::Differences { parent_path } => {
                required(parent_path, "Enter the path of the parent disk.")?;
                properties.extend([
                    ("Type", CimValue::Uint16(VhdType::Differencing as u16)),
                    ("ParentPath", text(parent_path)),
                ]);
            }
            NewVhdContent::Copy { source_path } => {
                required(source_path, "Choose the disk to copy.")?;
                return self
                    .convert_vhd(&service, source_path, &spec.path, (spec.format, spec.disk_type), "")
                    .await;
            }
        }
        let xml = self.wmi.cim_xml(DISK_SETTINGS, &properties).await?;
        let arguments = [("VirtualDiskSettingData", CimValue::String(xml))];
        self.run_job(&service, "CreateVirtualHardDisk", &arguments).await?;
        Ok(())
    }

    async fn convert_vhd(
        &mut self,
        service: &str,
        source: &str,
        destination: &str,
        (format, disk_type): (VhdFormat, VhdType),
        parent: &str,
    ) -> Result<()> {
        required(destination, "Enter the path of the new disk.")?;
        let mut properties = vec![
            ("Path", text(destination)),
            ("Format", CimValue::Uint16(format as u16)),
            ("Type", CimValue::Uint16(disk_type as u16)),
        ];
        if disk_type == VhdType::Differencing {
            required(parent, "Enter the path of the parent disk.")?;
            properties.push(("ParentPath", text(parent)));
        }
        let xml = self.wmi.cim_xml(DISK_SETTINGS, &properties).await?;
        let arguments = [
            ("SourcePath", text(source)),
            ("VirtualDiskSettingData", CimValue::String(xml)),
        ];
        self.run_job(service, "ConvertVirtualHardDisk", &arguments).await?;
        Ok(())
    }

    /// Run an operation of the Edit Virtual Hard Disk Wizard.
    pub async fn edit_vhd(&mut self, operation: &EditVhdOperation) -> Result<()> {
        /// `Mode` of `CompactVirtualHardDisk`: read the whole disk for zeros, or only drop what the disk knows to be free.
        const FULL: u16 = 0;
        const QUICK: u16 = 1;

        let service = self.singleton_service(IMAGE_MANAGEMENT_SERVICE).await?;
        let (method, arguments) = match operation {
            EditVhdOperation::Compact { path, format } => (
                "CompactVirtualHardDisk",
                vec![
                    ("Path", text(path)),
                    (
                        "Mode",
                        CimValue::Uint16(if *format == VhdFormat::Vhd { FULL } else { QUICK }),
                    ),
                ],
            ),
            EditVhdOperation::Resize { path, new_size_bytes } => (
                "ResizeVirtualHardDisk",
                vec![
                    ("Path", text(path)),
                    ("MaxInternalSize", CimValue::Uint64(*new_size_bytes)),
                ],
            ),
            EditVhdOperation::Convert {
                source_path,
                destination_path,
                format,
                disk_type,
                parent_path,
            } => {
                let kind = (*format, *disk_type);
                return self
                    .convert_vhd(&service, source_path, destination_path, kind, parent_path)
                    .await;
            }
            EditVhdOperation::MergeToParent { path, parent_path } => (
                "MergeVirtualHardDisk",
                vec![("SourcePath", text(path)), ("DestinationPath", text(parent_path))],
            ),
            EditVhdOperation::Reconnect {
                path,
                parent_path,
                ignores_mismatch,
            } => {
                required(parent_path, "Enter the path of the parent disk.")?;
                (
                    "SetParentVirtualHardDisk",
                    vec![
                        ("ChildPath", text(path)),
                        ("ParentPath", text(parent_path)),
                        ("IgnoreIDMismatch", CimValue::Boolean(*ignores_mismatch)),
                    ],
                )
            }
        };
        self.run_job(&service, method, &arguments).await?;
        Ok(())
    }
}
