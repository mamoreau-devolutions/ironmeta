//! A session with the console of a virtual machine.

use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use hvmanager_core::{ServerConnectionConfig, SessionOptions};
use ironrdp_client::config::{Config, ConfigBuilder, Destination, VmConnectMode};
use ironrdp_client::output_channel::{OutputEventReceiver, output_channel};
use ironrdp_client::rdp::{AutoReconnectDecision, DesktopUpdate, RdpClient, RdpInputSender, RdpOutputEvent};
use ironrdp_connector::credssp::KerberosConfig;
use ironrdp_pdu::gcc::{ClientMonitorData, Monitor, MonitorFlags};
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::server_error_info::{ErrorInfo, ProtocolIndependentCode};
use ironrdp_pdu::rdp::server_notifications::InputMode;
use ironrdp_session::GracefulDisconnectReason;
use tokio::sync::mpsc;
use tracing::{debug, warn};

use crate::input::{self, Input};
use crate::redirection::{self, Guard};

/// How many events wait for the user interface before the session waits for it.
const EVENTS: usize = 64;
/// The host, or the guest, may have to wake up.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a session with the guest comes back by itself after the network failed.
const RECONNECTIONS: u32 = 5;

/// A monitor of this computer, relative to the top left corner of the primary one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorArea {
    pub left: i32,
    pub top: i32,
    pub width: u16,
    pub height: u16,
    pub is_primary: bool,
}

/// The desktop to ask the guest for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Desktop {
    pub width: u16,
    pub height: u16,
    /// In percent.
    pub scale: u32,
    /// The monitors that the desktop covers, if it covers more than one.
    pub monitors: Vec<MonitorArea>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// The screen of the virtual machine, from its start on. Its size is that of the guest.
    Basic,
    /// A session of Remote Desktop in the guest.
    Enhanced(SessionOptions, Desktop),
}

impl Mode {
    pub const fn is_enhanced(&self) -> bool {
        matches!(self, Self::Enhanced(..))
    }
}

#[derive(Debug, Clone)]
pub struct SessionRequest {
    pub server: ServerConnectionConfig,
    /// Of the console service of the host.
    pub port: u16,
    pub vm_id: String,
    pub mode: Mode,
    /// The native window, which the dialogs of Windows for passkeys belong to.
    pub window: Option<isize>,
    /// The keyboard layout of Windows.
    pub keyboard_layout: Option<u32>,
}

/// Pixels that changed, in rows without a gap, as blue, green, red and alpha.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub desktop: (u16, u16),
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub pixels: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointerShape {
    Default,
    Hidden,
    /// As red, green, blue and alpha.
    Bitmap {
        width: u16,
        height: u16,
        hotspot: (u16, u16),
        pixels: Vec<u8>,
    },
}

/// Why the other side closed a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Close {
    /// This side did.
    Here,
    /// Somebody else connected to the same virtual machine.
    TakenOver,
    /// The user of the guest disconnected.
    Disconnected,
    /// The user of the guest logged off.
    LoggedOff,
    /// The guest shuts down or restarts.
    GuestStops,
    Other(String),
}

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// It never started.
    NotConnected(String),
    Closed(Close),
    /// The network failed, or the host did.
    Lost(String),
}

#[derive(Debug)]
pub enum SessionEvent {
    /// What proved the identity of the server.
    Authenticated {
        certificate: bool,
        kerberos: bool,
    },
    Connected,
    /// The guest takes the movements of a mouse without position.
    RelativeMouse(bool),
    Resized(u16, u16),
    LoggedOn,
    Frame(Frame),
    Pointer(PointerShape),
    /// The guest moved the pointer.
    PointerMoved(u16, u16),
    /// The guest cannot change the size of its desktop during a session.
    FixedSize,
    /// The network failed, and the session tries to come back.
    Reconnecting(u32),
    Ended(End),
}

/// A session, until it is dropped.
pub struct Session {
    pub input: Input,
    session: RdpInputSender,
    /// Dropped with the session.
    _guard: Guard,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.session.request_close();
    }
}

impl Session {
    /// Connect, on the thread of the user interface. The rest runs on a thread of its own, and reports by events.
    /// The last one is [`SessionEvent::Ended`].
    pub fn open(request: &SessionRequest) -> Result<(Self, mpsc::Receiver<SessionEvent>), String> {
        let config = configure(request).map_err(|err| format!("{err:#}"))?;
        let (output_sender, output) = output_channel(EVENTS);
        let last_error = Arc::new(Mutex::new(None));
        let client = RdpClient::new(config, output_sender)
            .with_desktop_updates()
            .with_server_error_info_handler({
                let last_error = Arc::clone(&last_error);
                Box::new(move |info| *last_error.lock().unwrap_or_else(PoisonError::into_inner) = Some(info))
            });
        let (client, guard) = match &request.mode {
            Mode::Basic => (client, Guard::default()),
            Mode::Enhanced(options, _) => redirection::attach(client.with_auto_reconnect(RECONNECTIONS), options),
        };
        let session = client.input_sender();
        let (input, input_events) = Input::new();
        let (events_sender, events) = mpsc::channel(EVENTS);

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("Cannot start the session: {err}"))?;
        let input_session = session.clone();
        std::thread::Builder::new()
            .name("console".to_owned())
            .spawn(move || {
                runtime.block_on(async move {
                    let forward_input = tokio::spawn(input::forward(input_events, input_session));
                    tokio::join!(client.run(), forward_events(output, events_sender, &last_error));
                    forward_input.abort();
                });
                debug!("The session is over");
            })
            .map_err(|err| format!("Cannot start the session: {err}"))?;
        let session = Self {
            input,
            session,
            _guard: guard,
        };
        Ok((session, events))
    }
}

/// The user of `DOMAIN\user`, and its domain.
fn split_user(name: &str) -> (Option<&str>, &str) {
    match name.split_once('\\') {
        Some((domain, user)) => (Some(domain), user),
        None => (None, name),
    }
}

fn configure(request: &SessionRequest) -> anyhow::Result<Config> {
    let server = &request.server;
    let host = server.host.trim();
    let host = if host == "." { "localhost" } else { host };
    let (mode, options) = match &request.mode {
        Mode::Basic => (VmConnectMode::Basic, None),
        Mode::Enhanced(options, _) => (VmConnectMode::Enhanced, Some(options)),
    };
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "hvmanager".to_owned());
    let platform = if cfg!(windows) {
        MajorPlatformType::WINDOWS
    } else if cfg!(target_os = "macos") {
        MajorPlatformType::MACINTOSH
    } else {
        MajorPlatformType::UNIX
    };
    let mut builder = ConfigBuilder::new()
        .with_destination(Destination::from_parts(host, request.port))
        .with_vmconnect_mode(request.vm_id.clone(), mode)
        .with_client_name(name.clone())
        .with_client_build(0)
        .with_client_dir("hvmanager")
        .with_platform(platform)
        .with_connection_timeout(CONNECTION_TIMEOUT)
        .with_relative_mouse_input(true);

    if server.use_current_user {
        #[cfg(windows)]
        {
            builder = builder.with_vmconnect_current_user(true);
        }
        #[cfg(not(windows))]
        anyhow::bail!("Only Windows can connect as the current user. Connect to the server with a user name.");
    } else {
        let (domain, user) = split_user(server.username.trim());
        builder = builder.with_username(user).with_password(server.password.clone());
        if let Some(domain) = domain {
            builder = builder.with_domain(domain);
        }
        if let Some(kdc) = server.kdc_url.as_deref().filter(|url| !url.trim().is_empty()) {
            builder =
                builder.with_kerberos_config(KerberosConfig::new_with_kdc_url(Some(kdc.trim().to_owned()), name)?);
        }
    }
    if let Some(layout) = request.keyboard_layout {
        builder = builder.with_keyboard_layout(layout);
    }
    #[cfg(windows)]
    if let Some(window) = request.window {
        builder = builder.with_webauthn_parent_hwnd(window);
    }
    if let Mode::Enhanced(_, desktop) = &request.mode {
        builder = with_desktop(builder, desktop);
    }
    redirection::configure(builder, options).build()
}

fn with_desktop(builder: ConfigBuilder, desktop: &Desktop) -> ConfigBuilder {
    // An odd width is not allowed.
    let builder = builder
        .with_desktop_width(desktop.width & !1)
        .with_desktop_height(desktop.height)
        .with_desktop_scale_factor(desktop.scale.clamp(100, 500));
    if desktop.monitors.len() < 2 {
        return builder;
    }
    let monitors = desktop.monitors.iter().map(|monitor| Monitor {
        left: monitor.left,
        top: monitor.top,
        right: monitor.left + i32::from(monitor.width) - 1,
        bottom: monitor.top + i32::from(monitor.height) - 1,
        flags: if monitor.is_primary {
            MonitorFlags::PRIMARY
        } else {
            MonitorFlags::empty()
        },
    });
    builder.with_monitor_layout(ClientMonitorData {
        monitors: monitors.collect(),
    })
}

type LastError = Arc<Mutex<Option<ErrorInfo>>>;

async fn forward_events(mut output: OutputEventReceiver, events: mpsc::Sender<SessionEvent>, last_error: &LastError) {
    while let Some(event) = output.recv().await {
        let Some(event) = translate(event, last_error) else {
            continue;
        };
        let is_last = matches!(event, SessionEvent::Ended(_));
        // An error means that the window is gone. The session ends by itself then.
        if events.send(event).await.is_err() || is_last {
            return;
        }
    }
    // The client stopped without a word.
    let end = End::Lost("The session ended unexpectedly.".to_owned());
    let _ = events.send(SessionEvent::Ended(end)).await;
}

fn translate(event: RdpOutputEvent, last_error: &LastError) -> Option<SessionEvent> {
    let last_error = || last_error.lock().unwrap_or_else(PoisonError::into_inner).take();
    Some(match event {
        RdpOutputEvent::Authentication { certificate, kerberos } => {
            SessionEvent::Authenticated { certificate, kerberos }
        }
        RdpOutputEvent::Connected | RdpOutputEvent::AutoReconnected => SessionEvent::Connected,
        RdpOutputEvent::InputModeChange(mode) => SessionEvent::RelativeMouse(mode.contains(InputMode::RELATIVE_MOUSE)),
        RdpOutputEvent::DesktopSize(size) => SessionEvent::Resized(size.width, size.height),
        RdpOutputEvent::LoginComplete => SessionEvent::LoggedOn,
        RdpOutputEvent::DesktopUpdate(update) => SessionEvent::Frame(frame_of_update(update)),
        RdpOutputEvent::Image { buffer, width, height } => SessionEvent::Frame(whole_frame(&buffer, width, height)),
        RdpOutputEvent::PointerDefault => SessionEvent::Pointer(PointerShape::Default),
        RdpOutputEvent::PointerHidden => SessionEvent::Pointer(PointerShape::Hidden),
        RdpOutputEvent::PointerPosition { x, y } => SessionEvent::PointerMoved(x, y),
        RdpOutputEvent::PointerBitmap(pointer) => SessionEvent::Pointer(PointerShape::Bitmap {
            width: pointer.width,
            height: pointer.height,
            hotspot: (pointer.hotspot_x, pointer.hotspot_y),
            pixels: pointer.bitmap_data.clone(),
        }),
        RdpOutputEvent::DisplayResizeFallback(reason) => {
            debug!(?reason, "The desktop keeps its size");
            SessionEvent::FixedSize
        }
        RdpOutputEvent::AutoReconnecting { attempt, response, .. } => {
            // An error means that the session does not wait for the answer anymore.
            let _ = response.send(AutoReconnectDecision::Continue);
            SessionEvent::Reconnecting(attempt)
        }
        RdpOutputEvent::LogonError(info) => {
            warn!(?info, "The guest reports a problem of the logon");
            return None;
        }
        RdpOutputEvent::ConnectionFailure(err) => {
            let message = last_error().map_or_else(|| err.report().to_string(), ErrorInfo::description);
            SessionEvent::Ended(End::NotConnected(message))
        }
        RdpOutputEvent::Terminated(Ok(reason)) => SessionEvent::Ended(End::Closed(close_of(&reason, last_error()))),
        RdpOutputEvent::Terminated(Err(err)) => SessionEvent::Ended(match last_error() {
            Some(info) => End::Closed(close_of_info(info)),
            None => End::Lost(err.report().to_string()),
        }),
        _ => return None,
    })
}

fn close_of(reason: &GracefulDisconnectReason, info: Option<ErrorInfo>) -> Close {
    match (reason, info) {
        (GracefulDisconnectReason::UserInitiated, _) => Close::Here,
        (_, Some(info)) => close_of_info(info),
        (reason, None) => Close::Other(reason.description()),
    }
}

fn close_of_info(info: ErrorInfo) -> Close {
    use ProtocolIndependentCode as Code;

    let ErrorInfo::ProtocolIndependentCode(code) = info else {
        return Close::Other(info.description());
    };
    match code {
        Code::DisconnectedByOtherconnection => Close::TakenOver,
        Code::RpcInitiatedDisconnect | Code::RpcInitiatedDisconnectByuser => Close::Disconnected,
        Code::RpcInitiatedLogoff | Code::LogoffByUser => Close::LoggedOff,
        Code::ServerShutdown | Code::ServerReboot => Close::GuestStops,
        code => Close::Other(code.description().to_owned()),
    }
}

/// The client has pixels as `0x00RRGGBB`.
fn opaque(pixels: &[u32]) -> Vec<u8> {
    pixels
        .iter()
        .flat_map(|pixel| (pixel | 0xFF00_0000).to_le_bytes())
        .collect()
}

fn whole_frame(pixels: &[u32], width: NonZeroU16, height: NonZeroU16) -> Frame {
    Frame {
        desktop: (width.get(), height.get()),
        x: 0,
        y: 0,
        width: width.get(),
        height: height.get(),
        pixels: opaque(pixels),
    }
}

fn frame_of_update(update: DesktopUpdate) -> Frame {
    let (pixels, width, height, region) = update.into_parts();
    Frame {
        desktop: (width.get(), height.get()),
        x: region.left,
        y: region.top,
        width: region.right - region.left + 1,
        height: region.bottom - region.top + 1,
        pixels: opaque(&pixels),
    }
}

#[cfg(test)]
mod tests {
    use hvmanager_core::DEFAULT_CONSOLE_PORT;

    use super::*;

    fn request(mode: Mode) -> SessionRequest {
        SessionRequest {
            server: ServerConnectionConfig::remote("host.example.com", "LAB\\admin", "secret"),
            port: DEFAULT_CONSOLE_PORT,
            vm_id: "8d4b1f4e-0000-4000-8000-000000000001".to_owned(),
            mode,
            window: None,
            keyboard_layout: None,
        }
    }

    fn desktop() -> Desktop {
        Desktop {
            width: 1367,
            height: 768,
            scale: 150,
            monitors: Vec::new(),
        }
    }

    #[test]
    fn a_domain_is_apart_from_the_user() {
        assert_eq!(split_user("LAB\\admin"), (Some("LAB"), "admin"));
        assert_eq!(split_user("admin@lab.example.com"), (None, "admin@lab.example.com"));
    }

    #[test]
    fn both_modes_can_be_asked_for() {
        let config = configure(&request(Mode::Basic)).expect("basic");
        assert_eq!(config.vmconnect_mode(), Some(VmConnectMode::Basic));
        let config = configure(&request(Mode::Enhanced(SessionOptions::default(), desktop()))).expect("enhanced");
        assert_eq!(config.vmconnect_mode(), Some(VmConnectMode::Enhanced));
        let size = config.connector().desktop_size;
        assert_eq!((size.width, size.height), (1366, 768));
    }

    #[test]
    fn a_desktop_can_cover_several_monitors() {
        let monitor = |left, is_primary| MonitorArea {
            left,
            top: 0,
            width: 1920,
            height: 1080,
            is_primary,
        };
        let desktop = Desktop {
            width: 3840,
            height: 1080,
            scale: 100,
            monitors: vec![monitor(0, true), monitor(1920, false)],
        };
        let config = configure(&request(Mode::Enhanced(SessionOptions::default(), desktop))).expect("config");
        let layout = config.connector().monitor_layout.clone().expect("layout");
        assert_eq!(layout.monitors.len(), 2);
        assert_eq!(layout.monitors[1].right, 3839);
    }

    #[test]
    fn the_reason_of_the_server_tells_who_closed_the_session() {
        let code = |code| Some(ErrorInfo::ProtocolIndependentCode(code));
        let server = GracefulDisconnectReason::ServerInitiated;
        let taken = code(ProtocolIndependentCode::DisconnectedByOtherconnection);
        assert_eq!(close_of(&server, taken), Close::TakenOver);
        assert_eq!(close_of(&GracefulDisconnectReason::UserInitiated, taken), Close::Here);
        let logoff = code(ProtocolIndependentCode::LogoffByUser);
        assert_eq!(close_of(&server, logoff), Close::LoggedOff);
        assert!(matches!(close_of(&server, None), Close::Other(_)));
    }

    #[test]
    fn pixels_become_opaque() {
        assert_eq!(opaque(&[0x0011_2233]), [0x33, 0x22, 0x11, 0xFF]);
    }

    /// Connects to a real virtual machine: `HVMANAGER_LIVE_VM_ID`, on `HVMANAGER_LIVE_HOST` as the user of
    /// `RDP_USERNAME`, or on this computer as the current user. `HVMANAGER_LIVE_MODE=enhanced` chooses the mode.
    #[test]
    fn live_console() {
        let Ok(vm_id) = std::env::var("HVMANAGER_LIVE_VM_ID") else {
            return;
        };
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .try_init();
        let server = match std::env::var("HVMANAGER_LIVE_HOST") {
            Ok(host) => ServerConnectionConfig::remote(
                host,
                std::env::var("RDP_USERNAME").expect("RDP_USERNAME"),
                std::env::var("RDP_PASSWORD").expect("RDP_PASSWORD"),
            ),
            Err(_) => ServerConnectionConfig::local(),
        };
        let is_enhanced = std::env::var("HVMANAGER_LIVE_MODE").is_ok_and(|mode| mode == "enhanced");
        let mode = if is_enhanced {
            Mode::Enhanced(SessionOptions::default(), desktop())
        } else {
            Mode::Basic
        };
        let request = SessionRequest {
            server,
            port: DEFAULT_CONSOLE_PORT,
            vm_id,
            mode,
            window: None,
            keyboard_layout: None,
        };
        let (mut session, mut events) = Session::open(&request).expect("session");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let (mut frames, mut was_connected, mut was_resized) = (0_u32, false, false);
        runtime.block_on(async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(25);
            while let Ok(Some(event)) = tokio::time::timeout_at(deadline, events.recv()).await {
                match event {
                    SessionEvent::Frame(frame) => {
                        frames += 1;
                        if frames == 1 {
                            eprintln!("first frame: {:?} {}x{}", frame.desktop, frame.width, frame.height);
                            session.input.move_to(10, 10);
                            // A basic session has the size that the guest chose.
                            if is_enhanced {
                                session.input.resize(1440, 900, 100);
                            }
                        }
                        was_resized |= frame.desktop == (1440, 900);
                        if frames > 3 && (was_resized || !is_enhanced) {
                            break;
                        }
                    }
                    SessionEvent::Connected => was_connected = true,
                    SessionEvent::Ended(end) => panic!("ended: {end:?}"),
                    event => eprintln!("{event:?}"),
                }
            }
        });
        assert!(was_connected && frames > 0);
        assert_eq!(was_resized, is_enhanced);
    }
}
