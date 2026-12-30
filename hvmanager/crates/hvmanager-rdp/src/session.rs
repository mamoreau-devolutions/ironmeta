//! Async VMConnect RDP session driver using `ironrdp-vmconnect`, `ironrdp-tls`, `ironrdp-session`, and `ironrdp-tokio`.

use std::net::SocketAddr;

use hvmanager_core::ServerConnectionConfig;
use ironrdp_connector::connection_activation::{ConnectionActivationSequence, ConnectionActivationState};
use ironrdp_connector::{
    BitmapConfig, ClientConnector, Config as ConnectorConfig, ConnectionOutcome, Credentials, DesktopSize, ServerName,
    State as _,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use ironrdp_tokio::{FramedWrite as _, TokioFramed, single_sequence_step_read};
pub use ironrdp_vmconnect::Mode as SessionMode;
use thiserror::Error;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::keymap::scancodes;

/// Errors returned by the VMConnect RDP session engine.
#[derive(Debug, Error)]
pub enum RdpError {
    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("RDP connection error: {0}")]
    Connector(#[from] ironrdp_connector::ConnectorError),
    #[error("RDP session error: {0}")]
    Session(#[from] ironrdp_session::SessionError),
    #[error("VMConnect handshake timed out")]
    Timeout,
    #[error("{0}")]
    Other(String),
}

/// Parameters for opening a VMConnect console session to a Hyper-V virtual machine.
#[derive(Debug, Clone)]
pub struct VmConnectRequest {
    /// Hyper-V host connection settings (host, auth, credentials).
    pub server: ServerConnectionConfig,
    /// VMConnect TCP port (defaults to [`ironrdp_vmconnect::PORT`] == 2179).
    pub port: u16,
    /// Target VM GUID (`Msvm_ComputerSystem.Name`).
    pub vm_id: String,
    /// Display name of the VM for window titles and logs.
    pub vm_name: String,
    /// Enhanced Session Mode or Basic Session Mode.
    pub mode: SessionMode,
    /// Requested initial desktop width in pixels.
    pub width: u16,
    /// Requested initial desktop height in pixels.
    pub height: u16,
}

impl VmConnectRequest {
    pub fn new(server: ServerConnectionConfig, vm_id: impl Into<String>, vm_name: impl Into<String>) -> Self {
        Self {
            server,
            port: ironrdp_vmconnect::PORT,
            vm_id: vm_id.into(),
            vm_name: vm_name.into(),
            mode: SessionMode::Enhanced,
            width: 1280,
            height: 800,
        }
    }
}

/// Input commands sent from the Rustolonia `PixelSurface` to the active VMConnect session.
#[derive(Debug, Clone)]
pub enum ConsoleInput {
    MouseMove { x: u16, y: u16 },
    MouseButton { button: MouseButton, pressed: bool },
    MouseWheel { vertical: bool, delta: i16 },
    Key { scancode: Scancode, pressed: bool },
    UnicodeChar { ch: char, pressed: bool },
    SendCtrlAltDel,
    TypeText(String),
    Disconnect,
}

/// Events emitted by the VMConnect session back to the UI thread.
#[derive(Debug, Clone)]
pub enum ConsoleEvent {
    Connecting(String),
    Connected {
        width: u16,
        height: u16,
        mode: SessionMode,
    },
    /// Updated RGBA8 framebuffer snapshot (width * height * 4 bytes).
    Frame {
        width: u16,
        height: u16,
        rgba: Vec<u8>,
    },
    Disconnected(String),
    Error(String),
}

/// Spawn a VMConnect session on a dedicated OS thread with its own Tokio current-thread runtime.
pub fn spawn_vmconnect_session(
    request: VmConnectRequest,
    input_rx: mpsc::UnboundedReceiver<ConsoleInput>,
    event_tx: mpsc::UnboundedSender<ConsoleEvent>,
) {
    let _ = std::thread::Builder::new()
        .name(format!("vmconnect-{}", request.vm_name))
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
                let _ = event_tx.send(ConsoleEvent::Error("Failed to create VMConnect runtime".to_owned()));
                return;
            };
            rt.block_on(run_vmconnect_session(request, input_rx, event_tx));
        });
}

/// Spawn and run a complete IronRDP VMConnect session until disconnect or error.
pub async fn run_vmconnect_session(
    request: VmConnectRequest,
    mut input_rx: mpsc::UnboundedReceiver<ConsoleInput>,
    event_tx: mpsc::UnboundedSender<ConsoleEvent>,
) {
    let host = request.server.host.clone();
    let _ = event_tx.send(ConsoleEvent::Connecting(format!(
        "Connecting to {} on {}:{} ({})...",
        request.vm_name,
        host,
        request.port,
        match request.mode {
            SessionMode::Enhanced => "Enhanced Session",
            SessionMode::Basic => "Basic Session",
            _ => "VMConnect",
        }
    )));

    match drive_session(request, &mut input_rx, &event_tx).await {
        Ok(reason) => {
            let _ = event_tx.send(ConsoleEvent::Disconnected(reason));
        }
        Err(err) => {
            warn!(%err, "VMConnect session ended with error");
            let _ = event_tx.send(ConsoleEvent::Error(err.to_string()));
        }
    }
}

async fn drive_session(
    request: VmConnectRequest,
    input_rx: &mut mpsc::UnboundedReceiver<ConsoleInput>,
    event_tx: &mpsc::UnboundedSender<ConsoleEvent>,
) -> Result<String, RdpError> {
    let host = request.server.host.trim();
    let addr_str = format!("{host}:{}", request.port);
    let tcp = TcpStream::connect(&addr_str).await?;
    let peer_addr: SocketAddr = tcp.peer_addr()?;
    let _ = tcp.set_nodelay(true);

    // 1. Send Hyper-V Preconnection Blob (PCB V2) before TLS within MS-RDPEPS 10s deadline.
    let mut pre_tls = TokioFramed::new(tcp);
    let pcb_sent = tokio::time::timeout(
        ironrdp_vmconnect::PCB_TRANSMIT_DEADLINE,
        ironrdp_vmconnect::send_preconnection_blob(&mut pre_tls, &request.vm_id, request.mode),
    )
    .await
    .map_err(|_| RdpError::Timeout)??;
    let (tcp, _) = pre_tls.into_inner();

    // 2. Upgrade to TLS and extract server certificate public key for CredSSP binding.
    let (tls_stream, cert) = ironrdp_tls::upgrade(tcp, host).await?;
    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| RdpError::Other("Hyper-V server TLS certificate has no public key".to_owned()))?
        .to_vec();

    // 3. Configure IronRDP ClientConnector for VMConnect.
    let connector_config = build_connector_config(&request);
    let reactivation_config = connector_config.clone();
    let mut connector = ClientConnector::new(connector_config, peer_addr);
    let mut framed = TokioFramed::new(tls_stream);
    let server_name = ServerName::new(host);
    let mut network_client = ReqwestNetworkClient::new();

    // 4. Perform pre-X.224 CredSSP + post-CredSSP X.224 HYBRID negotiation.
    let upgraded = if request.server.use_current_user {
        #[cfg(windows)]
        {
            ironrdp_vmconnect::connect_front_with_current_user(
                pcb_sent,
                &mut framed,
                &mut connector,
                server_name.clone(),
                &server_public_key,
            )
            .await?
        }
        #[cfg(not(windows))]
        {
            return Err(RdpError::Other(
                "Current-user VMConnect authentication requires Windows; provide host credentials instead.".to_owned(),
            ));
        }
    } else {
        ironrdp_vmconnect::connect_front(
            pcb_sent,
            &mut framed,
            &mut connector,
            &mut network_client,
            server_name.clone(),
            &server_public_key,
            None,
        )
        .await?
    };

    // 5. Finalize the RDP connection sequence (MCS, Licensing, Capabilities, Activation).
    let outcome = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut network_client,
        server_name,
        server_public_key,
        None,
    )
    .await?;

    let conn_result = match outcome {
        ConnectionOutcome::Connected(res) => res,
        ConnectionOutcome::Redirected(_) => {
            return Err(RdpError::Other(
                "Unexpected RDP server redirection during VMConnect session.".to_owned(),
            ));
        }
    };

    let width = conn_result.desktop_size.width;
    let height = conn_result.desktop_size.height;
    info!(vm = %request.vm_name, width, height, "VMConnect RDP session established");

    let _ = event_tx.send(ConsoleEvent::Connected {
        width,
        height,
        mode: request.mode,
    });

    let mut image = DecodedImage::new(PixelFormat::RgbA32, width, height);
    let mut active_stage = ActiveStageBuilder {
        static_channels: conn_result.static_channels,
        user_channel_id: conn_result.user_channel_id,
        io_channel_id: conn_result.io_channel_id,
        message_channel_id: None,
        share_id: conn_result.share_id,
        compression_type: conn_result.compression_type,
        enable_server_pointer: conn_result.enable_server_pointer,
        pointer_software_rendering: conn_result.pointer_software_rendering,
    }
    .build();

    let mut input_db = Database::new();

    // 6. Active session loop: multiplex RDP PDUs and local keyboard/mouse input.
    loop {
        tokio::select! {
            pdu_res = framed.read_pdu() => {
                let (action, payload) = pdu_res?;
                let outputs = active_stage.process(&mut image, action, &payload, None)?;
                let mut frame_dirty = false;

                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(frame) => {
                            framed.write_all(&frame).await?;
                        }
                        ActiveStageOutput::GraphicsUpdate(_) => {
                            frame_dirty = true;
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            return Ok(format!("Session closed: {reason:?}"));
                        }
                        ActiveStageOutput::DeactivateAll => {
                            debug!("Received DeactivateAll — running reactivation sequence");
                            let mut reactivation = ConnectionActivationSequence::new(
                                reactivation_config.clone(),
                                conn_result.io_channel_id,
                                conn_result.user_channel_id,
                            );
                            let mut buf = ironrdp_core::WriteBuf::new();
                            while !reactivation.connection_activation_state().is_terminal() {
                                buf.clear();
                                single_sequence_step_read(&mut framed, &mut reactivation, &mut buf).await?;
                                if !buf.filled().is_empty() {
                                    framed.write_all(buf.filled()).await?;
                                }
                            }
                            if let ConnectionActivationState::Finalized { desktop_size, .. } =
                                reactivation.connection_activation_state()
                            {
                                image = DecodedImage::new(
                                    PixelFormat::RgbA32,
                                    desktop_size.width,
                                    desktop_size.height,
                                );
                                let _ = event_tx.send(ConsoleEvent::Connected {
                                    width: desktop_size.width,
                                    height: desktop_size.height,
                                    mode: request.mode,
                                });
                            }
                        }
                        _ => {}
                    }
                }

                if frame_dirty {
                    let _ = event_tx.send(ConsoleEvent::Frame {
                        width: image.width(),
                        height: image.height(),
                        rgba: image.data().to_vec(),
                    });
                }
            }
            maybe_input = input_rx.recv() => {
                let Some(input) = maybe_input else {
                    if let Ok(outputs) = active_stage.graceful_shutdown() {
                        let _ = write_outputs(outputs, &mut framed).await;
                    }
                    return Ok("Disconnected".to_owned());
                };
                match input {
                    ConsoleInput::Disconnect => {
                        if let Ok(outputs) = active_stage.graceful_shutdown() {
                            let _ = write_outputs(outputs, &mut framed).await;
                        }
                        return Ok("Disconnected by user".to_owned());
                    }
                    ConsoleInput::SendCtrlAltDel => {
                        let ops = [
                            Operation::KeyPressed(scancodes::LEFT_CTRL),
                            Operation::KeyPressed(scancodes::LEFT_ALT),
                            Operation::KeyPressed(scancodes::DELETE),
                            Operation::KeyReleased(scancodes::DELETE),
                            Operation::KeyReleased(scancodes::LEFT_ALT),
                            Operation::KeyReleased(scancodes::LEFT_CTRL),
                        ];
                        send_input_events(&mut active_stage, &mut image, &mut framed, input_db.apply(ops)).await?;
                    }
                    ConsoleInput::TypeText(text) => {
                        let mut ops = Vec::with_capacity(text.len() * 2);
                        for ch in text.chars() {
                            if ch == '\n' {
                                ops.push(Operation::KeyPressed(scancodes::ENTER));
                                ops.push(Operation::KeyReleased(scancodes::ENTER));
                            } else if ch != '\r' {
                                ops.push(Operation::UnicodeKeyPressed(ch));
                                ops.push(Operation::UnicodeKeyReleased(ch));
                            }
                        }
                        send_input_events(&mut active_stage, &mut image, &mut framed, input_db.apply(ops)).await?;
                    }
                    ConsoleInput::MouseMove { x, y } => {
                        let events = input_db.apply([Operation::MouseMove(MousePosition { x, y })]);
                        send_input_events(&mut active_stage, &mut image, &mut framed, events).await?;
                    }
                    ConsoleInput::MouseButton { button, pressed } => {
                        let op = if pressed {
                            Operation::MouseButtonPressed(button)
                        } else {
                            Operation::MouseButtonReleased(button)
                        };
                        let events = input_db.apply([op]);
                        send_input_events(&mut active_stage, &mut image, &mut framed, events).await?;
                    }
                    ConsoleInput::MouseWheel { vertical, delta } => {
                        let events = input_db.apply([Operation::WheelRotations(WheelRotations {
                            is_vertical: vertical,
                            rotation_units: delta,
                        })]);
                        send_input_events(&mut active_stage, &mut image, &mut framed, events).await?;
                    }
                    ConsoleInput::Key { scancode, pressed } => {
                        let op = if pressed {
                            Operation::KeyPressed(scancode)
                        } else {
                            Operation::KeyReleased(scancode)
                        };
                        let events = input_db.apply([op]);
                        send_input_events(&mut active_stage, &mut image, &mut framed, events).await?;
                    }
                    ConsoleInput::UnicodeChar { ch, pressed } => {
                        let op = if pressed {
                            Operation::UnicodeKeyPressed(ch)
                        } else {
                            Operation::UnicodeKeyReleased(ch)
                        };
                        let events = input_db.apply([op]);
                        send_input_events(&mut active_stage, &mut image, &mut framed, events).await?;
                    }
                }
            }
        }
    }
}

async fn send_input_events<S>(
    active_stage: &mut ActiveStage,
    image: &mut DecodedImage,
    framed: &mut TokioFramed<S>,
    events: impl IntoIterator<Item = FastPathInputEvent>,
) -> Result<(), RdpError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    let batch: Vec<FastPathInputEvent> = events.into_iter().collect();
    if batch.is_empty() {
        return Ok(());
    }
    let outputs = active_stage.process_fastpath_input(image, &batch)?;
    write_outputs(outputs, framed).await
}

async fn write_outputs<S>(outputs: Vec<ActiveStageOutput>, framed: &mut TokioFramed<S>) -> Result<(), RdpError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    for out in outputs {
        if let ActiveStageOutput::ResponseFrame(frame) = out {
            framed.write_all(&frame).await?;
        }
    }
    Ok(())
}

fn build_connector_config(request: &VmConnectRequest) -> ConnectorConfig {
    let (domain, username) = split_domain_user(&request.server.username);
    let client_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "hvmanager".to_owned());

    #[expect(
        deprecated,
        reason = "struct literal initializes all public fields of ironrdp_connector::Config"
    )]
    ConnectorConfig {
        desktop_size: DesktopSize {
            width: request.width,
            height: request.height,
        },
        monitor_layout: None,
        desktop_scale_factor: 100,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username,
            password: request.server.password.clone(),
        },
        domain,
        client_build: 0,
        client_name,
        keyboard_type: gcc::KeyboardType(4),
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409,
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs: BitmapCodecs(Vec::new()),
            drawing_orders: false,
        }),
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: current_platform(),
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: None,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: gcc::RdpVersion::V5_PLUS,
    }
}

fn split_domain_user(raw: &str) -> (Option<String>, String) {
    if let Some((domain, user)) = raw.split_once('\\') {
        (Some(domain.to_owned()), user.to_owned())
    } else {
        (None, raw.to_owned())
    }
}

const fn current_platform() -> MajorPlatformType {
    #[cfg(target_os = "windows")]
    {
        MajorPlatformType::WINDOWS
    }
    #[cfg(target_os = "macos")]
    {
        MajorPlatformType::MACINTOSH
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        MajorPlatformType::UNIX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_domain_and_username() {
        assert_eq!(
            split_domain_user("LAB\\administrator"),
            (Some("LAB".to_owned()), "administrator".to_owned())
        );
        assert_eq!(split_domain_user("user@lab.local"), (None, "user@lab.local".to_owned()));
    }
}
