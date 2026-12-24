//! PuTTY's agent, Pageant, and the agents that take its place. It has a named pipe since PuTTY 0.75. All versions, and most of
//! the others, have a window: a request goes into shared memory, whose name is sent to that window with `WM_COPYDATA`, and the
//! answer comes back in the same memory.
#![expect(unsafe_code, reason = "window messages, shared memory and the owners of both")]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, DuplexStream};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_PIPE_BUSY, HANDLE, INVALID_HANDLE_VALUE, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    EqualSid, GetTokenInformation, InitializeSecurityDescriptor, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, SetSecurityDescriptorOwner, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::DataExchange::COPYDATASTRUCT;
use windows_sys::Win32::System::Memory::{
    CreateFileMappingA, FILE_MAP_WRITE, MEMORY_MAPPED_VIEW_ADDRESS, MapViewOfFile, PAGE_READWRITE, UnmapViewOfFile,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId, OpenProcessToken};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, SendMessageW, WM_COPYDATA};

/// What the pipes of Pageant start with; the name of the user and a hash follow.
const PIPE_PREFIX: &str = "pageant.";
/// The class and the title of its window.
const WINDOW: &str = "Pageant";
/// Marks the messages of its protocol.
const COPYDATA_ID: usize = 0x804e_50ba;
/// The size of the memory: the longest message, with its length.
const MAX_LEN: usize = 256 * 1024;
const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

/// A stream to the agent, by its pipe or its window.
pub(crate) enum PageantStream {
    Pipe(NamedPipeClient),
    Window(DuplexStream),
}

pub(crate) async fn connect() -> io::Result<PageantStream> {
    if let Some(pipe) = connect_pipe(PIPE_PREFIX).await? {
        return Ok(PageantStream::Pipe(pipe));
    }
    connect_window(WINDOW).map(PageantStream::Window)
}

/// The first pipe of this name that belongs to the user: anyone can make one. Pageant sets that owner itself, also where
/// Windows would take the group of the administrators.
async fn connect_pipe(prefix: &str) -> io::Result<Option<NamedPipeClient>> {
    let user = User::current()?;
    for entry in std::fs::read_dir(r"\\.\pipe\")?.flatten() {
        let is_pageant = entry.file_name().to_str().is_some_and(|name| name.starts_with(prefix));
        // The client lets the other end know who the user is, not act as them.
        if is_pageant
            && let Ok(pipe) = open_pipe(&entry.path()).await
            && user.owns(pipe.as_raw_handle())
        {
            return Ok(Some(pipe));
        }
    }
    Ok(None)
}

/// Waits a second at most while the pipe is busy with others.
async fn open_pipe(path: &Path) -> io::Result<NamedPipeClient> {
    let start = Instant::now();
    loop {
        match ClientOptions::new().open(path) {
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed())
                    && start.elapsed() < Duration::from_secs(1) =>
            {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            result => return result,
        }
    }
}

/// Each message written to the stream goes to the window, and the answer can be read from it.
fn connect_window(name: &str) -> io::Result<DuplexStream> {
    find_window(name)?;
    let name = name.to_owned();
    let (stream, mut other) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        loop {
            let len = other.read_u32().await?;
            let end = usize::try_from(len).map_or(usize::MAX, |len| len.saturating_add(4));
            if end > MAX_LEN {
                // The end of the stream tells the other side.
                return Err(io::Error::from(io::ErrorKind::InvalidData));
            }
            let mut message = vec![0; end];
            message[..4].copy_from_slice(&len.to_be_bytes());
            other.read_exact(&mut message[4..]).await?;
            // The agent may ask the user first.
            let name = name.clone();
            let answer = tokio::task::spawn_blocking(move || exchange(&name, &message)).await??;
            other.write_all(&answer).await?;
        }
        #[expect(unreachable_code, reason = "gives the type")]
        io::Result::Ok(())
    });
    Ok(stream)
}

/// The handle as a number, to stay on any thread.
fn find_window(name: &str) -> io::Result<usize> {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: both are the same string, which ends with a zero and outlives the call.
    let window = unsafe { FindWindowW(wide.as_ptr(), wide.as_ptr()) };
    if window.is_null() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "Pageant is not running"));
    }
    Ok(window.expose_provenance())
}

/// Sends one message, with its length in front, and gives the answer in the same form.
fn exchange(window: &str, message: &[u8]) -> io::Result<Vec<u8>> {
    let window = find_window(window)?;
    // SAFETY: it only reads the number of this thread.
    let name = format!("PageantRequest{:08x}\0", unsafe { GetCurrentThreadId() });
    let user = User::current()?;
    let memory = SharedMemory::create(&name, &user)?;
    memory.write(message);
    let data = COPYDATASTRUCT {
        dwData: COPYDATA_ID,
        cbData: u32::try_from(name.len()).map_err(io::Error::other)?,
        lpData: name.as_ptr().cast_mut().cast(),
    };
    // SAFETY: the window may be gone by now, which the call tells. It copies the structure and the name, both valid during it,
    // and does not write to them.
    let result = unsafe {
        SendMessageW(
            std::ptr::with_exposed_provenance_mut(window),
            WM_COPYDATA,
            0,
            (&raw const data).expose_provenance().cast_signed(),
        )
    };
    if result == 0 {
        return Err(io::Error::other("Pageant does not take the request"));
    }
    memory
        .read()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Pageant's answer has a wrong length"))
}

/// The user of this process, for whom the agent looks at the owner of the memory.
struct User {
    /// A `TOKEN_USER` with the identifier it points to, aligned for it.
    token_user: Vec<u64>,
}

impl User {
    fn current() -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: it gives a constant, which needs no release.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: `token` is written.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the call above gave this handle, which nothing else closes.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        // More than the structure and the longest identifier.
        let mut token_user = vec![0u64; 32];
        let mut len = 0;
        // SAFETY: the buffer is as long as the call is told.
        let read = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                token_user.as_mut_ptr().cast(),
                256,
                &mut len,
            )
        };
        if read == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { token_user })
    }

    fn sid(&self) -> PSID {
        // SAFETY: `current` filled the buffer, which is aligned for it, with this structure.
        unsafe { (*self.token_user.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    /// Makes something that belongs to the user. Without this, what an administrator makes belongs to a group, which the
    /// agent refuses.
    fn with_attributes<T>(&self, make: impl FnOnce(&SECURITY_ATTRIBUTES) -> T) -> io::Result<T> {
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let descriptor_ptr = (&raw mut descriptor).cast();
        // SAFETY: the descriptor is written.
        if unsafe { InitializeSecurityDescriptor(descriptor_ptr, SECURITY_DESCRIPTOR_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the descriptor points to the identifier from here on, which outlives it.
        if unsafe { SetSecurityDescriptorOwner(descriptor_ptr, self.sid(), 0) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(make(&SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).map_err(io::Error::other)?,
            lpSecurityDescriptor: descriptor_ptr,
            bInheritHandle: 0,
        }))
    }

    fn owns(&self, handle: HANDLE) -> bool {
        let mut owner: PSID = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: the pointers are written, or null where nothing is wanted.
        let result = unsafe {
            GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        // SAFETY: on success, `owner` points into `descriptor`, and both identifiers are valid.
        let is_owner = result == 0 && !owner.is_null() && unsafe { EqualSid(owner, self.sid()) } != 0;
        // SAFETY: the call allocated it for this, or left it null, which is allowed.
        unsafe { LocalFree(descriptor) };
        is_owner
    }
}

/// `MAX_LEN` bytes that another process can open by name.
struct SharedMemory {
    view: *mut c_void,
    _handle: OwnedHandle,
}

impl SharedMemory {
    /// `name` ends with a zero.
    fn create(name: &str, owner: &User) -> io::Result<Self> {
        debug_assert!(name.ends_with('\0'));
        let len = u32::try_from(MAX_LEN).map_err(io::Error::other)?;
        let (handle, error) = owner.with_attributes(|attributes| {
            // SAFETY: the attributes and the name, which ends with a zero, are valid during the call.
            let handle =
                unsafe { CreateFileMappingA(INVALID_HANDLE_VALUE, attributes, PAGE_READWRITE, 0, len, name.as_ptr()) };
            (handle, io::Error::last_os_error())
        })?;
        if handle.is_null() {
            return Err(error);
        }
        // SAFETY: the call above gave this handle, which nothing else closes.
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS.cast_signed()) {
            // Not ours: someone would read the request, or give the answer.
            return Err(error);
        }
        // SAFETY: it maps all of the memory, somewhere new.
        let view = unsafe { MapViewOfFile(handle.as_raw_handle(), FILE_MAP_WRITE, 0, 0, MAX_LEN) }.Value;
        if view.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { view, _handle: handle })
    }

    fn write(&self, message: &[u8]) {
        let len = message.len().min(MAX_LEN);
        // SAFETY: the view has `MAX_LEN` bytes, no reference to it exists, and nobody else knows its name yet.
        unsafe { std::ptr::copy_nonoverlapping(message.as_ptr(), self.view.cast(), len) };
    }

    /// A message with its length; `None` when it is empty or would not fit.
    fn read(&self) -> Option<Vec<u8>> {
        // SAFETY: the view has more bytes than that. It is copied once: another process could change it.
        let header = unsafe { self.view.cast::<[u8; 4]>().read_volatile() };
        let len = usize::try_from(u32::from_be_bytes(header)).ok()?;
        if len == 0 || len > MAX_LEN - 4 {
            return None;
        }
        let mut message = vec![0; len + 4];
        // SAFETY: the view has `MAX_LEN` bytes, and `message` as many as are copied.
        unsafe { std::ptr::copy_nonoverlapping(self.view.cast::<u8>(), message.as_mut_ptr(), len + 4) };
        message[..4].copy_from_slice(&header);
        Some(message)
    }
}

impl Drop for SharedMemory {
    fn drop(&mut self) {
        // SAFETY: `create` mapped it, and no reference to it is left.
        unsafe { UnmapViewOfFile(MEMORY_MAPPED_VIEW_ADDRESS { Value: self.view }) };
    }
}

#[cfg(test)]
mod tests {
    use std::ptr::null;
    use std::sync::mpsc;

    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::Memory::OpenFileMappingA;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, HWND_MESSAGE, MSG,
        PostQuitMessage, RegisterClassW, WM_CLOSE, WNDCLASSW,
    };

    use super::*;

    #[expect(clippy::multiple_unsafe_ops_per_block, reason = "one after the other, on one window")]
    /// As Pageant does it: checks the owner of the memory, and answers there. The answer is the request, turned around.
    unsafe extern "system" fn window_procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        match message {
            WM_COPYDATA => {
                // SAFETY: the system passes this structure with this message, and the name in it ends with a zero.
                let (id, name, len) = unsafe {
                    let data = &*std::ptr::with_exposed_provenance::<COPYDATASTRUCT>(l.cast_unsigned());
                    (data.dwData, data.lpData.cast::<u8>(), data.cbData)
                };
                assert_eq!((id, len), (COPYDATA_ID, 23));
                // SAFETY: the name is valid during the message.
                let handle = unsafe { OpenFileMappingA(FILE_MAP_WRITE | 0x2_0000, 0, name) };
                assert!(!handle.is_null());
                // SAFETY: the call above gave the handle.
                let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
                assert!(User::current().unwrap().owns(handle.as_raw_handle()));
                // SAFETY: it maps all of the memory.
                let view = unsafe { MapViewOfFile(handle.as_raw_handle(), FILE_MAP_WRITE, 0, 0, 0) }.Value;
                let memory = SharedMemory { view, _handle: handle };
                let mut message = memory.read().unwrap();
                message[4..].reverse();
                if message.ends_with(b"refuse") {
                    return 0;
                }
                if message.ends_with(b"overflow") {
                    message[..4].fill(0xff);
                }
                memory.write(&message);
                1
            }
            WM_CLOSE => {
                // SAFETY: the window belongs to this thread.
                unsafe {
                    DestroyWindow(window);
                    PostQuitMessage(0);
                }
                0
            }
            // SAFETY: the arguments are those of the system.
            _ => unsafe { DefWindowProcW(window, message, w, l) },
        }
    }

    fn message(contents: &[u8]) -> Vec<u8> {
        [&u32::try_from(contents.len()).unwrap().to_be_bytes(), contents].concat()
    }

    #[tokio::test]
    #[expect(clippy::multiple_unsafe_ops_per_block, reason = "one after the other, on one window")]
    async fn a_window() {
        // Not the name of the real one, which may run here.
        let name = format!("ironssh-test-{}", std::process::id());
        assert!(connect_window(&name).is_err());
        let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
        let (tell, ready) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let class = WNDCLASSW {
                lpfnWndProc: Some(window_procedure),
                lpszClassName: wide.as_ptr(),
                ..Default::default()
            };
            // SAFETY: the strings end with a zero and outlive the window, and the messages are those of this thread.
            unsafe {
                assert_ne!(RegisterClassW(&class), 0);
                let window = CreateWindowExW(
                    0,
                    wide.as_ptr(),
                    wide.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null(),
                );
                assert!(!window.is_null() && window != HWND_MESSAGE);
                tell.send(window.expose_provenance()).unwrap();
                let mut message = MSG::default();
                while GetMessageW(&mut message, null_mut(), 0, 0) > 0 {
                    DispatchMessageW(&message);
                }
            }
        });
        let window = ready.recv().unwrap();

        let mut stream = connect_window(&name).unwrap();
        for contents in [&b"abc"[..], &[7; 200_000], b"x"] {
            let request = message(contents);
            let (mut reader, mut writer) = tokio::io::split(&mut stream);
            let mut answer = vec![0; request.len()];
            let (sent, received) = tokio::join!(writer.write_all(&request), reader.read_exact(&mut answer));
            sent.unwrap();
            received.unwrap();
            let turned: Vec<u8> = contents.iter().rev().copied().collect();
            assert!(answer == message(&turned));
        }
        // It refuses, or gives a wrong length: the stream ends.
        for contents in [&b"esufer"[..], b"wolfrevo", &[0; MAX_LEN]] {
            let mut stream = connect_window(&name).unwrap();
            let _ = stream.write_all(&message(contents)).await;
            assert_eq!(stream.read(&mut [0; 8]).await.unwrap(), 0);
        }

        // SAFETY: the window of the thread above, which ends with it.
        unsafe { SendMessageW(std::ptr::with_exposed_provenance_mut(window), WM_CLOSE, 0, 0) };
        thread.join().unwrap();
    }

    #[tokio::test]
    async fn a_pipe() {
        let prefix = format!("ironssh-test-{}.", std::process::id());
        assert!(connect_pipe(&prefix).await.unwrap().is_none());
        let path = format!(r"\\.\pipe\{prefix}user.0123");
        // The owner that Pageant sets too.
        let mut server = User::current()
            .unwrap()
            .with_attributes(|attributes| {
                // SAFETY: the attributes are valid during the call, which does not write to them.
                unsafe {
                    ServerOptions::new()
                        .max_instances(1)
                        .create_with_security_attributes_raw(&path, (&raw const *attributes).cast_mut().cast())
                }
            })
            .unwrap()
            .unwrap();

        // Another client has the pipe for a while.
        let other = connect_pipe(&prefix).await.unwrap().unwrap();
        server.connect().await.unwrap();
        let (client, ()) = tokio::join!(connect_pipe(&prefix), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(other);
            server.disconnect().unwrap();
            server.connect().await.unwrap();
        });
        let mut client = client.unwrap().unwrap();
        client.write_all(b"request").await.unwrap();
        let mut request = [0; 7];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"request");
    }
}
