//! Plug and Play devices of this computer that an enhanced session can use ([MS-RDPEPNP]): media players and phones
//! (MTP), and cameras (PTP).
//!
//! The guest opens the device as a file and sends it reads, writes and I/O controls, which run here on the interface of
//! the device. Only Windows has such devices.
//!
//! [MS-RDPEPNP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpepnp/

/// A Plug and Play device of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDevice {
    /// The instance ID of the device.
    pub id: String,
    pub name: String,
}

/// The devices that a session can have. It can take a while.
pub fn pnp_devices() -> std::io::Result<Vec<PnpDevice>> {
    #[cfg(windows)]
    {
        Ok(windows_pnp::devices()?
            .into_iter()
            .map(|device| PnpDevice {
                id: device.instance_id,
                name: device.name,
            })
            .collect())
    }
    #[cfg(not(windows))]
    {
        Ok(Vec::new())
    }
}

/// The redirection of the devices with the instance IDs `ids`: `None` when none of them is there.
#[cfg(windows)]
pub(crate) fn config(ids: &[String]) -> Option<ironrdp_client::pnp::PnpConfig> {
    windows_pnp::config(ids)
}

#[cfg(not(windows))]
pub(crate) fn config(_: &[String]) -> Option<ironrdp_client::pnp::PnpConfig> {
    None
}

#[cfg(windows)]
mod windows_pnp {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::{Arc, Mutex, PoisonError};

    use ironrdp_client::pnp::PnpConfig;
    use ironrdp_rdpepnp::client::{
        CustomEventSender, IoControlCompletion, PnpBackend, PnpFile, ReadCompletion, WriteCompletion,
    };
    use ironrdp_rdpepnp::pdu::info::{CUSTOM_FLAG_REDIRECTABLE, DeviceDescription};
    use ironrdp_rdpepnp::pdu::io::{CreateFileRequest, IoControlRequest, ReadRequest, RequestId, WriteRequest};
    use ironrdp_rdpepnp::pdu::{Guid, HResult};
    use tracing::{debug, warn};
    use windows::Win32::Devices::DeviceAndDriverInstallation::{
        DIGCF_DEVICEINTERFACE, DIGCF_PRESENT, HDEVINFO, SETUP_DI_REGISTRY_PROPERTY, SP_DEVICE_INTERFACE_DATA,
        SP_DEVICE_INTERFACE_DETAIL_DATA_W, SP_DEVINFO_DATA, SPDRP_COMPATIBLEIDS, SPDRP_DEVICEDESC, SPDRP_FRIENDLYNAME,
        SPDRP_HARDWAREID, SetupDiDestroyDeviceInfoList, SetupDiEnumDeviceInterfaces, SetupDiGetClassDevsW,
        SetupDiGetDeviceInstanceIdW, SetupDiGetDeviceInterfaceDetailW, SetupDiGetDeviceRegistryPropertyW,
    };
    use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_CREATION_DISPOSITION, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
        ReadFile, WriteFile,
    };
    use windows::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Threading::CreateEventW;
    use windows::core::{GUID, PCWSTR};

    /// The interfaces of MTP and PTP devices: that of Windows Portable Devices, and that of still image devices.
    const INTERFACES: [GUID; 2] = [
        GUID::from_u128(0x6ac2_7878_a6fa_4155_ba85_f98f_491d_4f33),
        GUID::from_u128(0x6bdd_1fc6_810f_11d0_bec7_0800_2be2_092f),
    ];
    /// What a read may ask for: the guest must not make this computer allocate without bound.
    const MAX_TRANSFER: u32 = 16 * 1024 * 1024;

    pub(super) struct LocalDevice {
        pub(super) instance_id: String,
        pub(super) name: String,
        /// That of its first interface, which the guest opens.
        path: Vec<u16>,
        interfaces: Vec<GUID>,
        hardware_ids: Vec<String>,
        compatible_ids: Vec<String>,
    }

    /// A list of devices of SetupAPI, destroyed at the end.
    struct DeviceSet(HDEVINFO);

    impl Drop for DeviceSet {
        fn drop(&mut self) {
            // SAFETY: the set came from `SetupDiGetClassDevsW` and is destroyed once.
            let _destroyed = unsafe { SetupDiDestroyDeviceInfoList(self.0) };
        }
    }

    fn wide_string(buffer: &[u16]) -> String {
        let end = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }

    /// The strings of a `REG_MULTI_SZ` or `REG_SZ` value.
    fn strings_of(bytes: &[u8]) -> Vec<String> {
        let (pairs, _) = bytes.as_chunks::<2>();
        let wide: Vec<u16> = pairs.iter().copied().map(u16::from_le_bytes).collect();
        wide.split(|c| *c == 0)
            .map(String::from_utf16_lossy)
            .filter(|text| !text.is_empty())
            .collect()
    }

    fn property(set: &DeviceSet, info: &SP_DEVINFO_DATA, property: SETUP_DI_REGISTRY_PROPERTY) -> Vec<String> {
        let mut size = 0u32;
        // SAFETY: a query of the size only; `info` belongs to `set`.
        let _size =
            unsafe { SetupDiGetDeviceRegistryPropertyW(set.0, info, property, None, None, Some(&raw mut size)) };
        if size == 0 {
            return Vec::new();
        }
        let mut buffer = vec![0u8; size as usize];
        // SAFETY: `buffer` has the size that the call asked for.
        let read = unsafe {
            SetupDiGetDeviceRegistryPropertyW(set.0, info, property, None, Some(&mut buffer), Some(&raw mut size))
        };
        if read.is_err() {
            return Vec::new();
        }
        strings_of(&buffer)
    }

    fn instance_id(set: &DeviceSet, info: &SP_DEVINFO_DATA) -> Option<String> {
        let mut buffer = [0u16; 512];
        // SAFETY: `info` belongs to `set`, and the buffer has its length.
        let read = unsafe { SetupDiGetDeviceInstanceIdW(set.0, info, Some(&mut buffer), None) };
        read.ok().map(|()| wide_string(&buffer))
    }

    /// The path of an interface, and the device that it belongs to.
    fn interface_detail(set: &DeviceSet, interface: &SP_DEVICE_INTERFACE_DATA) -> Option<(Vec<u16>, SP_DEVINFO_DATA)> {
        let mut size = 0u32;
        // SAFETY: a query of the size only.
        let _size = unsafe { SetupDiGetDeviceInterfaceDetailW(set.0, interface, None, 0, Some(&raw mut size), None) };
        let header = size_of::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        if (size as usize) < header {
            return None;
        }
        // Of `u64`, for the alignment of the structure.
        let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
        let detail = buffer.as_mut_ptr().cast::<SP_DEVICE_INTERFACE_DETAIL_DATA_W>();
        // SAFETY: the buffer is large and aligned enough for the structure, which the call fills.
        unsafe { (*detail).cbSize = u32::try_from(header).ok()? };
        let mut info = SP_DEVINFO_DATA {
            cbSize: u32::try_from(size_of::<SP_DEVINFO_DATA>()).ok()?,
            ..SP_DEVINFO_DATA::default()
        };
        // SAFETY: `detail` has `size` bytes.
        let read = unsafe {
            SetupDiGetDeviceInterfaceDetailW(set.0, interface, Some(detail), size, None, Some(&raw mut info))
        };
        read.ok()?;
        let offset = std::mem::offset_of!(SP_DEVICE_INTERFACE_DETAIL_DATA_W, DevicePath);
        let count = (size as usize).saturating_sub(offset) / 2;
        // SAFETY: `DevicePath` is inside the buffer.
        let start = unsafe { detail.cast::<u8>().add(offset) }.cast::<u16>();
        // SAFETY: the path goes from `DevicePath` to the end of the buffer, which has `size` bytes.
        let path = unsafe { std::slice::from_raw_parts(start, count) };
        let end = path.iter().position(|c| *c == 0).unwrap_or(path.len());
        let mut path = path[..end].to_vec();
        path.push(0);
        Some((path, info))
    }

    /// The present devices that have one of [`INTERFACES`], each once.
    pub(super) fn devices() -> std::io::Result<Vec<LocalDevice>> {
        let mut devices: Vec<LocalDevice> = Vec::new();
        for guid in &INTERFACES {
            // SAFETY: the interface class is a valid GUID; the set is destroyed by `DeviceSet`.
            let set = unsafe {
                SetupDiGetClassDevsW(Some(guid), PCWSTR::null(), None, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE)
            };
            let set = DeviceSet(set.map_err(std::io::Error::other)?);
            for index in 0.. {
                let mut interface = SP_DEVICE_INTERFACE_DATA {
                    cbSize: u32::try_from(size_of::<SP_DEVICE_INTERFACE_DATA>()).map_err(std::io::Error::other)?,
                    ..SP_DEVICE_INTERFACE_DATA::default()
                };
                // SAFETY: `interface` has its size set; the end of the list is an error.
                let found = unsafe { SetupDiEnumDeviceInterfaces(set.0, None, guid, index, &raw mut interface) };
                if found.is_err() {
                    break;
                }
                let Some((path, info)) = interface_detail(&set, &interface) else {
                    continue;
                };
                let Some(instance_id) = instance_id(&set, &info) else {
                    continue;
                };
                if let Some(known) = devices.iter_mut().find(|device| device.instance_id == instance_id) {
                    if !known.interfaces.contains(guid) {
                        known.interfaces.push(*guid);
                    }
                    continue;
                }
                let name = property(&set, &info, SPDRP_FRIENDLYNAME)
                    .into_iter()
                    .chain(property(&set, &info, SPDRP_DEVICEDESC))
                    .next()
                    .unwrap_or_else(|| instance_id.clone());
                devices.push(LocalDevice {
                    name,
                    path,
                    interfaces: vec![*guid],
                    hardware_ids: property(&set, &info, SPDRP_HARDWAREID),
                    compatible_ids: property(&set, &info, SPDRP_COMPATIBLEIDS),
                    instance_id,
                });
            }
        }
        Ok(devices)
    }

    fn to_guid(guid: &GUID) -> Guid {
        Guid::new(guid.data1, guid.data2, guid.data3, guid.data4)
    }

    pub(super) fn config(ids: &[String]) -> Option<PnpConfig> {
        if ids.is_empty() {
            return None;
        }
        let devices = match devices() {
            Ok(devices) => devices,
            Err(err) => {
                warn!(%err, "The session goes without Plug and Play devices");
                return None;
            }
        };
        let mut descriptions = Vec::new();
        let mut paths = HashMap::new();
        let chosen = devices.into_iter().filter(|device| ids.contains(&device.instance_id));
        for (client_device_id, device) in (1u32..).zip(chosen) {
            descriptions.push(DeviceDescription {
                client_device_id,
                interface_guids: device.interfaces.iter().map(to_guid).collect(),
                hardware_ids: device.hardware_ids,
                compatibility_ids: device.compatible_ids,
                description: device.name,
                custom_flag: CUSTOM_FLAG_REDIRECTABLE,
                container_id: None,
                device_caps: None,
            });
            paths.insert(client_device_id, device.path);
        }
        if descriptions.is_empty() {
            return None;
        }
        let paths = Arc::new(paths);
        Some(PnpConfig {
            devices: descriptions,
            backend: Arc::new(move || {
                Box::new(Backend {
                    paths: Arc::clone(&paths),
                })
            }),
        })
    }

    fn hresult(error: &windows::core::Error) -> HResult {
        HResult(error.code().0.cast_unsigned())
    }

    struct Backend {
        paths: Arc<HashMap<u32, Vec<u16>>>,
    }

    impl PnpBackend for Backend {
        fn create_file(
            &mut self,
            request: &CreateFileRequest,
            _events: CustomEventSender,
        ) -> Result<Box<dyn PnpFile>, HResult> {
            let Some(path) = self.paths.get(&request.device_id) else {
                return Err(HResult::from_win32(ERROR_FILE_NOT_FOUND.0));
            };
            // SAFETY: `path` ends with a zero; the handle is closed by `Handle`.
            let handle = unsafe {
                CreateFileW(
                    PCWSTR(path.as_ptr()),
                    request.desired_access,
                    FILE_SHARE_MODE(request.share_mode),
                    None,
                    FILE_CREATION_DISPOSITION(request.creation_disposition),
                    FILE_FLAGS_AND_ATTRIBUTES(request.flags_and_attributes) | FILE_FLAG_OVERLAPPED,
                    None,
                )
            };
            let handle = handle.map_err(|err| {
                debug!(%err, device = request.device_id, "The device does not open");
                hresult(&err)
            })?;
            Ok(Box::new(File {
                handle: Arc::new(Handle(handle)),
                pending: Arc::new(Mutex::new(HashMap::new())),
            }))
        }
    }

    struct Handle(HANDLE);

    // SAFETY: a file handle can be used and closed from any thread.
    unsafe impl Send for Handle {}
    // SAFETY: the calls on the handle are made for the whole I/O of one request at a time, each with its own OVERLAPPED.
    unsafe impl Sync for Handle {}

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: the handle came from `CreateFileW` and is closed once, after the last request.
            let _closed = unsafe { CloseHandle(self.0) };
        }
    }

    /// An OVERLAPPED whose address stays the same while the system uses it.
    struct Pending(Box<OVERLAPPED>);

    /// The addresses of the OVERLAPPEDs of the requests that wait, to cancel them.
    type Waiting = Arc<Mutex<HashMap<RequestId, usize>>>;

    struct File {
        handle: Arc<Handle>,
        pending: Waiting,
    }

    impl File {
        /// Run `start` on a thread of its own, and wait there for its end. `start` begins an overlapped operation.
        fn run(
            &self,
            request_id: RequestId,
            start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> windows::core::Result<()> + Send + 'static,
            done: impl FnOnce(Result<u32, HResult>) + Send + 'static,
        ) {
            let handle = Arc::clone(&self.handle);
            let pending = Arc::clone(&self.pending);
            let spawned = std::thread::Builder::new()
                .name("hvmanager-pnp".to_owned())
                .spawn(move || done(overlapped(&handle, &pending, request_id, start)));
            if let Err(err) = spawned {
                warn!(%err, "No thread for the I/O of a device");
            }
        }
    }

    fn overlapped(
        handle: &Handle,
        waiting: &Waiting,
        request_id: RequestId,
        start: impl FnOnce(HANDLE, *mut OVERLAPPED) -> windows::core::Result<()>,
    ) -> Result<u32, HResult> {
        // SAFETY: an unnamed manual-reset event, closed below.
        let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }.map_err(|err| hresult(&err))?;
        let event = Handle(event);
        let mut pending = Pending(Box::new(OVERLAPPED {
            hEvent: event.0,
            ..OVERLAPPED::default()
        }));
        let address: *mut OVERLAPPED = &raw mut *pending.0;
        if let Err(err) = start(handle.0, address)
            && err.code() != ERROR_IO_PENDING.to_hresult()
        {
            return Err(hresult(&err));
        }
        waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(request_id, address as usize);
        let mut transferred = 0u32;
        // SAFETY: the OVERLAPPED lives until the operation ends, which this waits for.
        let result = unsafe { GetOverlappedResult(handle.0, address, &raw mut transferred, true) };
        // Under the lock: a cancel does not use the address after this.
        waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&request_id);
        drop(pending);
        result.map(|()| transferred).map_err(|err| hresult(&err))
    }

    impl PnpFile for File {
        fn read(&mut self, request: ReadRequest, completion: ReadCompletion) {
            let size = request.bytes_to_read.min(MAX_TRANSFER);
            let buffer = Arc::new(Mutex::new(vec![0u8; size as usize]));
            let reading = Arc::clone(&buffer);
            self.run(
                request.request_id,
                move |handle, overlapped| {
                    set_offset(overlapped, request.offset);
                    let mut buffer = reading.lock().unwrap_or_else(PoisonError::into_inner);
                    // SAFETY: the buffer outlives the operation: the thread waits for its end before dropping it.
                    unsafe { ReadFile(handle, Some(buffer.as_mut_slice()), None, Some(overlapped)) }
                },
                move |result| match result {
                    Ok(read) => {
                        let mut data = std::mem::take(&mut *buffer.lock().unwrap_or_else(PoisonError::into_inner));
                        data.truncate(read as usize);
                        completion.complete(HResult::S_OK, data);
                    }
                    Err(error) => completion.complete(error, Vec::new()),
                },
            );
        }

        fn write(&mut self, request: WriteRequest, completion: WriteCompletion) {
            let data = Arc::new(request.data);
            let writing = Arc::clone(&data);
            self.run(
                request.request_id,
                move |handle, overlapped| {
                    set_offset(overlapped, request.offset);
                    // SAFETY: `data` outlives the operation: the completion holds it until the end.
                    unsafe { WriteFile(handle, Some(writing.as_slice()), None, Some(overlapped)) }
                },
                move |result| {
                    drop(data);
                    match result {
                        Ok(written) => completion.complete(HResult::S_OK, written),
                        Err(error) => completion.complete(error, 0),
                    }
                },
            );
        }

        fn io_control(&mut self, request: IoControlRequest, completion: IoControlCompletion) {
            let mut output = request.output;
            output.resize(request.output_size.min(MAX_TRANSFER) as usize, 0);
            let output = Arc::new(Mutex::new(output));
            let input = Arc::new(request.input);
            let sending = Arc::clone(&input);
            let io_code = request.io_code;
            let writing = Arc::clone(&output);
            self.run(
                request.request_id,
                move |handle, overlapped| {
                    let mut output = writing.lock().unwrap_or_else(PoisonError::into_inner);
                    let input_size = u32::try_from(sending.len()).unwrap_or(u32::MAX);
                    let output_size = u32::try_from(output.len()).unwrap_or(u32::MAX);
                    let input_pointer = (!sending.is_empty()).then(|| sending.as_ptr().cast::<c_void>());
                    let output_pointer = (!output.is_empty()).then(|| output.as_mut_ptr().cast::<c_void>());
                    // SAFETY: both buffers outlive the operation, with the sizes given.
                    unsafe {
                        DeviceIoControl(
                            handle,
                            io_code,
                            input_pointer,
                            input_size,
                            output_pointer,
                            output_size,
                            None,
                            Some(overlapped),
                        )
                    }
                },
                move |result| {
                    // The input lives until the end of the operation.
                    drop(input);
                    match result {
                        Ok(size) => {
                            let mut data = std::mem::take(&mut *output.lock().unwrap_or_else(PoisonError::into_inner));
                            data.truncate(size as usize);
                            completion.complete(HResult::S_OK, data);
                        }
                        Err(error) => completion.complete(error, Vec::new()),
                    }
                },
            );
        }

        fn cancel(&mut self, request_id: RequestId) {
            let waiting = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(address) = waiting.get(&request_id) {
                // SAFETY: the OVERLAPPED is alive while it is in the map, which is locked.
                let _cancelled = unsafe { CancelIoEx(self.handle.0, Some(*address as *const OVERLAPPED)) };
            }
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            // The threads of the requests that wait end, and the last one closes the handle.
            // SAFETY: the handle is open until the last reference goes.
            let _cancelled = unsafe { CancelIoEx(self.handle.0, None) };
        }
    }

    fn set_offset(overlapped: *mut OVERLAPPED, offset: u64) {
        let (low, high) = (offset as u32, (offset >> 32) as u32);
        // SAFETY: the OVERLAPPED is alive and not yet given to the system.
        let overlapped = unsafe { &mut *overlapped };
        // SAFETY: the offsets are the member of the union that file I/O uses.
        let fields = unsafe { &mut overlapped.Anonymous.Anonymous };
        fields.Offset = low;
        fields.OffsetHigh = high;
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn multi_strings_are_split() {
            let text: Vec<u8> = "USB\\VID_1\0USB\\CLASS_06\0\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            assert_eq!(strings_of(&text), ["USB\\VID_1", "USB\\CLASS_06"]);
        }

        #[test]
        fn the_devices_of_this_computer_are_listed() {
            let devices = devices().expect("SetupAPI lists the devices");
            assert!(devices.iter().all(|device| device.path.last() == Some(&0)));
        }
    }
}
