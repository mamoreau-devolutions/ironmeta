//! Async VMConnect RDP session driver using `ironrdp-vmconnect`, `ironrdp-tls`, `ironrdp-session`,
//! `ironrdp-dvc`, `ironrdp-displaycontrol`, `ironrdp-egfx`, and `ironrdp-tokio`.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::{Duration, Instant};

use hvmanager_core::ServerConnectionConfig;
use ironrdp_async::NetworkClient;
use ironrdp_connector::connection_activation::{ConnectionActivationSequence, ConnectionActivationState};
use ironrdp_connector::sspi::generator::NetworkRequest;
use ironrdp_connector::{
    BitmapConfig, ClientConnector, Config as ConnectorConfig, ConnectionOutcome, ConnectorResult, Credentials,
    DesktopSize, ServerName, State as _,
};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_displaycontrol::pdu::MonitorLayoutEntry;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_echo::client::EchoClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc;
use ironrdp_pdu::geometry::InclusiveRectangle;
use ironrdp_pdu::input::fast_path::FastPathInputEvent;
use ironrdp_pdu::rdp::capability_sets::{
    BitmapCodecs, MajorPlatformType, RailSupportLevel, client_codecs_capabilities,
};
use ironrdp_pdu::rdp::client_info::{CompressionType, PerformanceFlags, TimezoneInfo};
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
    /// Requested DPI scale factor percentage (100..=500).
    pub scale_factor: u32,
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
            scale_factor: 100,
        }
    }
}

/// Input commands sent from the Rustolonia `PixelSurface` to the active VMConnect session.
#[derive(Debug, Clone)]
pub enum ConsoleInput {
    MouseMove {
        x: u16,
        y: u16,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    MouseWheel {
        vertical: bool,
        delta: i16,
    },
    Key {
        scancode: Scancode,
        pressed: bool,
    },
    UnicodeChar {
        ch: char,
        pressed: bool,
    },
    /// Dynamically resize the guest desktop via `Microsoft::Windows::RDS::DisplayControl` (MS-RDPEDISP).
    Resize {
        width: u32,
        height: u32,
        scale_factor: Option<u32>,
    },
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
    /// The remote desktop dimensions changed (via Display Control EGFX reset or reactivation).
    DesktopResized {
        width: u16,
        height: u16,
    },
    /// Indicates whether the server opened MS-RDPEDISP dynamic display control.
    DisplayControlReady(bool),
    /// Dirty BGRA8 rectangle update (`width * height * 4` tightly packed bytes).
    FrameRegion {
        desktop_width: u16,
        desktop_height: u16,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
        bgra: Vec<u8>,
    },
    Disconnected(String),
    Error(String),
}

struct EgfxHandler;
impl GraphicsPipelineHandler for EgfxHandler {}

struct NoopNetworkClient;

impl NetworkClient for NoopNetworkClient {
    async fn send(&mut self, _network_request: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!(
            "external HTTP network requests are unavailable for current-user Windows CredSSP"
        ))
    }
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

const DISPLAY_CONTROL_GRACE: Duration = Duration::from_millis(1200);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);

enum SessionOutcome {
    Closed(String),
    ReconnectResize { width: u16, height: u16, scale_factor: u32 },
}

/// Spawn and run a complete IronRDP VMConnect session until disconnect or error.
pub async fn run_vmconnect_session(
    mut request: VmConnectRequest,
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

    let mut tried_basic_fallback = false;
    loop {
        let mut connected_once = false;
        match drive_session(&request, &mut input_rx, &event_tx, &mut connected_once).await {
            Ok(SessionOutcome::Closed(reason)) => {
                let _ = event_tx.send(ConsoleEvent::Disconnected(reason));
                return;
            }
            Ok(SessionOutcome::ReconnectResize {
                width,
                height,
                scale_factor,
            }) => {
                info!(
                    vm = %request.vm_name,
                    width,
                    height,
                    scale_factor,
                    "Display Control unavailable; fast-reconnecting VMConnect at new resolution"
                );
                request.width = width;
                request.height = height;
                request.scale_factor = scale_factor;
            }
            Err(err) => {
                if !connected_once && request.mode == SessionMode::Enhanced && !tried_basic_fallback {
                    tried_basic_fallback = true;
                    warn!(
                        %err,
                        vm = %request.vm_name,
                        "Enhanced Session handshake failed; falling back to Basic Session"
                    );
                    request.mode = SessionMode::Basic;
                    let _ = event_tx.send(ConsoleEvent::Connecting(format!(
                        "Enhanced Session unavailable for {} — connecting in Basic Session...",
                        request.vm_name
                    )));
                    continue;
                }
                warn!(%err, "VMConnect session ended with error");
                let _ = event_tx.send(ConsoleEvent::Error(err.to_string()));
                return;
            }
        }
    }
}

async fn connect_tcp_fast(host: &str, port: u16) -> std::io::Result<TcpStream> {
    if host.eq_ignore_ascii_case("localhost") || host == "." {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        if let Ok(stream) = TcpStream::connect(v4).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    let tcp = TcpStream::connect((host, port)).await?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host == "." || host == "127.0.0.1" || host == "::1"
}

async fn drive_session(
    request: &VmConnectRequest,
    input_rx: &mut mpsc::UnboundedReceiver<ConsoleInput>,
    event_tx: &mpsc::UnboundedSender<ConsoleEvent>,
    connected_once: &mut bool,
) -> Result<SessionOutcome, RdpError> {
    let t0 = Instant::now();
    let host = request.server.host.trim();
    let tcp = connect_tcp_fast(host, request.port).await?;
    let t_tcp = t0.elapsed();
    let peer_addr: SocketAddr = tcp.peer_addr()?;

    // 1. Send Hyper-V Preconnection Blob (PCB V2) before TLS within MS-RDPEPS 10s deadline.
    let mut pre_tls = TokioFramed::new(tcp);
    let pcb_sent = tokio::time::timeout(
        ironrdp_vmconnect::PCB_TRANSMIT_DEADLINE,
        ironrdp_vmconnect::send_preconnection_blob(&mut pre_tls, &request.vm_id, request.mode),
    )
    .await
    .map_err(|_| RdpError::Timeout)??;
    let t_pcb = t0.elapsed();
    let (tcp, _) = pre_tls.into_inner();

    // 2. Upgrade to TLS and extract server certificate public key for CredSSP binding.
    let (tls_stream, cert) = ironrdp_tls::upgrade(tcp, host).await?;
    let t_tls = t0.elapsed();
    let server_public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| RdpError::Other("Hyper-V server TLS certificate has no public key".to_owned()))?
        .to_vec();

    // 3. Configure IronRDP ClientConnector + Dynamic Virtual Channels (Display Control, Echo, EGFX, local FBR).
    #[cfg(windows)]
    let fbr_instance_id = if is_loopback_host(host) && request.mode == SessionMode::Basic {
        ironrdp_vmconnect::local_instance_id().ok()
    } else {
        None
    };
    #[cfg(not(windows))]
    let fbr_instance_id: Option<String> = None;

    let connector_config = build_connector_config(request, fbr_instance_id.as_deref());
    let reactivation_config = connector_config.clone();

    let mut drdynvc = DrdynvcClient::new()
        .with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())))
        .with_dynamic_channel(EchoClient::new())
        .with_dynamic_channel(GraphicsPipelineClient::new(Box::new(EgfxHandler), None));

    #[cfg(windows)]
    if fbr_instance_id.is_some() {
        let fbr_tx = event_tx.clone();
        drdynvc = drdynvc.with_dynamic_channel(ironrdp_vmconnect::FrameBufferClient::new(move |pixels_0rgb, w, h| {
            let mut bgra = Vec::with_capacity(pixels_0rgb.len() * 4);
            for px in pixels_0rgb {
                bgra.extend_from_slice(&(px | 0xFF00_0000).to_le_bytes());
            }
            let _ = fbr_tx.send(ConsoleEvent::FrameRegion {
                desktop_width: w,
                desktop_height: h,
                x: 0,
                y: 0,
                width: w,
                height: h,
                bgra,
            });
        }));
    }

    let mut connector = ClientConnector::new(connector_config, peer_addr).with_static_channel(drdynvc);
    let mut framed = TokioFramed::new(tls_stream);
    let server_name = ServerName::new(host);
    let t_setup = t0.elapsed();

    // 4 & 5. Perform pre-X.224 CredSSP + post-CredSSP X.224 HYBRID negotiation + finalize connection.
    let (outcome, t_credssp) = if request.server.use_current_user {
        #[cfg(windows)]
        {
            let upgraded = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                ironrdp_vmconnect::connect_front_with_current_user(
                    pcb_sent,
                    &mut framed,
                    &mut connector,
                    server_name.clone(),
                    &server_public_key,
                ),
            )
            .await
            .map_err(|_| RdpError::Timeout)??;
            let t_cred = t0.elapsed();
            let mut noop_net = NoopNetworkClient;
            let outcome = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                ironrdp_async::connect_finalize(
                    upgraded,
                    connector,
                    &mut framed,
                    &mut noop_net,
                    server_name,
                    server_public_key,
                    None,
                ),
            )
            .await
            .map_err(|_| RdpError::Timeout)??;
            (outcome, t_cred)
        }
        #[cfg(not(windows))]
        {
            return Err(RdpError::Other(
                "Current-user VMConnect authentication requires Windows; provide host credentials instead.".to_owned(),
            ));
        }
    } else {
        let mut network_client = ReqwestNetworkClient::new();
        let upgraded = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            ironrdp_vmconnect::connect_front(
                pcb_sent,
                &mut framed,
                &mut connector,
                &mut network_client,
                server_name.clone(),
                &server_public_key,
                None,
            ),
        )
        .await
        .map_err(|_| RdpError::Timeout)??;
        let t_cred = t0.elapsed();
        let outcome = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            ironrdp_tokio::connect_finalize(
                upgraded,
                connector,
                &mut framed,
                &mut network_client,
                server_name,
                server_public_key,
                None,
            ),
        )
        .await
        .map_err(|_| RdpError::Timeout)??;
        (outcome, t_cred)
    };
    let t_finalize = t0.elapsed();

    let conn_result = match outcome {
        ConnectionOutcome::Connected(res) => res,
        ConnectionOutcome::Redirected(_) => {
            return Err(RdpError::Other(
                "Unexpected RDP server redirection during VMConnect session.".to_owned(),
            ));
        }
    };

    *connected_once = true;

    let width = conn_result.desktop_size.width;
    let height = conn_result.desktop_size.height;
    info!(
        vm = %request.vm_name,
        width,
        height,
        fbr = fbr_instance_id.is_some(),
        tcp_ms = t_tcp.as_millis(),
        pcb_ms = (t_pcb - t_tcp).as_millis(),
        tls_ms = (t_tls - t_pcb).as_millis(),
        setup_ms = (t_setup - t_tls).as_millis(),
        credssp_ms = (t_credssp - t_setup).as_millis(),
        finalize_ms = (t_finalize - t_credssp).as_millis(),
        total_ms = t_finalize.as_millis(),
        "VMConnect RDP session established"
    );

    let _ = event_tx.send(ConsoleEvent::Connected {
        width,
        height,
        mode: request.mode,
    });

    let mut image = DecodedImage::new(PixelFormat::BgrA32, width, height);
    let mut active_stage = ActiveStageBuilder {
        static_channels: conn_result.static_channels,
        user_channel_id: conn_result.user_channel_id,
        io_channel_id: conn_result.io_channel_id,
        message_channel_id: conn_result.message_channel_id,
        share_id: conn_result.share_id,
        compression_type: conn_result.compression_type,
        enable_server_pointer: conn_result.enable_server_pointer,
        pointer_software_rendering: conn_result.pointer_software_rendering,
    }
    .build();

    let mut input_db = Database::new();
    let mut needs_full_frame = true;
    let mut dc_ready_notified = false;
    let mut pending_resize: Option<(u32, u32, Option<u32>)> = None;
    let dc_grace_deadline = tokio::time::Instant::now() + DISPLAY_CONTROL_GRACE;

    // 6. Active session loop: multiplex RDP PDUs and coalesced local keyboard/mouse/resize input.
    loop {
        let fallback_sleep = async {
            if request.mode == SessionMode::Enhanced
                && pending_resize.is_some()
                && active_stage.display_control_ready() != Some(true)
            {
                tokio::time::sleep_until(dc_grace_deadline).await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        tokio::select! {
            _ = fallback_sleep => {
                if let Some((rw, rh, scale)) = pending_resize.take() {
                    let target_w = u16::try_from(rw).unwrap_or(image.width());
                    let target_h = u16::try_from(rh).unwrap_or(image.height());
                    if target_w != image.width() || target_h != image.height() {
                        if let Ok(outputs) = active_stage.graceful_shutdown() {
                            let _ = write_outputs(outputs, &mut framed).await;
                        }
                        return Ok(SessionOutcome::ReconnectResize {
                            width: target_w,
                            height: target_h,
                            scale_factor: scale.unwrap_or(request.scale_factor),
                        });
                    }
                }
            }
            pdu_res = framed.read_pdu() => {
                let (action, payload) = pdu_res?;
                let outputs = active_stage.process(&mut image, action, &payload, None)?;
                let mut dirty_bounds: Option<InclusiveRectangle> = None;

                if let Some((new_w, new_h)) = active_stage.take_graphics_output_reset() {
                    debug!(width = new_w, height = new_h, "EGFX graphics output reset completed");
                    needs_full_frame = true;
                    let _ = event_tx.send(ConsoleEvent::DesktopResized {
                        width: new_w,
                        height: new_h,
                    });
                }

                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(frame) => {
                            framed.write_all(&frame).await?;
                        }
                        ActiveStageOutput::GraphicsUpdate(rect) => {
                            dirty_bounds = Some(match dirty_bounds {
                                Some(acc) => union_rect(acc, rect),
                                None => rect,
                            });
                        }
                        ActiveStageOutput::Terminate(reason) => {
                            return Ok(SessionOutcome::Closed(format!("Session closed: {reason:?}")));
                        }
                        ActiveStageOutput::DeactivateAll => {
                            debug!("Received DeactivateAll — running deactivation-reactivation sequence");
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
                            if let ConnectionActivationState::Finalized {
                                desktop_size,
                                share_id,
                                enable_server_pointer,
                                pointer_software_rendering,
                                static_channel_chunk_size,
                                ..
                            } = reactivation.connection_activation_state()
                            {
                                if !active_stage.reactivate(
                                    reactivation.io_channel_id(),
                                    reactivation.user_channel_id(),
                                    share_id,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                    static_channel_chunk_size,
                                ) {
                                    return Err(RdpError::Other(
                                        "Invalid static channel chunk size during reactivation".to_owned(),
                                    ));
                                }
                                image = DecodedImage::new(
                                    PixelFormat::BgrA32,
                                    desktop_size.width,
                                    desktop_size.height,
                                );
                                needs_full_frame = true;
                                dirty_bounds = None;
                                info!(
                                    width = desktop_size.width,
                                    height = desktop_size.height,
                                    "VMConnect reactivation completed"
                                );
                                let _ = event_tx.send(ConsoleEvent::DesktopResized {
                                    width: desktop_size.width,
                                    height: desktop_size.height,
                                });
                            }
                        }
                        _ => {}
                    }
                }

                // Notify UI once Display Control channel receives server capabilities, and flush any queued resize.
                let dc_ready = active_stage.display_control_ready() == Some(true);
                if dc_ready != dc_ready_notified {
                    dc_ready_notified = dc_ready;
                    debug!(ready = dc_ready, "Display Control readiness changed");
                    let _ = event_tx.send(ConsoleEvent::DisplayControlReady(dc_ready));
                }
                if dc_ready
                    && let Some((rw, rh, scale)) = pending_resize.take()
                {
                    send_display_resize(&mut active_stage, &mut framed, &image, rw, rh, scale).await?;
                }

                if let Some(rect) = dirty_bounds {
                    let emit_rect = if needs_full_frame {
                        needs_full_frame = false;
                        InclusiveRectangle {
                            left: 0,
                            top: 0,
                            right: image.width().saturating_sub(1),
                            bottom: image.height().saturating_sub(1),
                        }
                    } else {
                        rect
                    };
                    if let Some((x, y, w, h, bgra)) = extract_dirty_region(&image, emit_rect) {
                        let _ = event_tx.send(ConsoleEvent::FrameRegion {
                            desktop_width: image.width(),
                            desktop_height: image.height(),
                            x,
                            y,
                            width: w,
                            height: h,
                            bgra,
                        });
                    }
                }
            }
            maybe_input = input_rx.recv() => {
                let Some(first_input) = maybe_input else {
                    if let Ok(outputs) = active_stage.graceful_shutdown() {
                        let _ = write_outputs(outputs, &mut framed).await;
                    }
                    return Ok(SessionOutcome::Closed("Disconnected".to_owned()));
                };

                // Drain and coalesce queued inputs (collapse consecutive MouseMove & Resize bursts).
                let mut burst = vec![first_input];
                while let Ok(next) = input_rx.try_recv() {
                    burst.push(next);
                }

                let mut fastpath_batch: Vec<FastPathInputEvent> = Vec::new();
                let mut latest_resize: Option<(u32, u32, Option<u32>)> = None;
                let mut pending_move: Option<(u16, u16)> = None;

                let flush_move = |pending_move: &mut Option<(u16, u16)>,
                                  input_db: &mut Database,
                                  fastpath_batch: &mut Vec<FastPathInputEvent>| {
                    if let Some((x, y)) = pending_move.take() {
                        fastpath_batch.extend(input_db.apply([Operation::MouseMove(MousePosition { x, y })]));
                    }
                };

                for input in burst {
                    match input {
                        ConsoleInput::Disconnect => {
                            if let Ok(outputs) = active_stage.graceful_shutdown() {
                                let _ = write_outputs(outputs, &mut framed).await;
                            }
                            return Ok(SessionOutcome::Closed("Disconnected by user".to_owned()));
                        }
                        ConsoleInput::MouseMove { x, y } => {
                            pending_move = Some((x, y));
                        }
                        ConsoleInput::Resize {
                            width,
                            height,
                            scale_factor,
                        } => {
                            latest_resize = Some((width, height, scale_factor));
                        }
                        ConsoleInput::SendCtrlAltDel => {
                            flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);
                            let ops = [
                                Operation::KeyPressed(scancodes::LEFT_CTRL),
                                Operation::KeyPressed(scancodes::LEFT_ALT),
                                Operation::KeyPressed(scancodes::DELETE),
                                Operation::KeyReleased(scancodes::DELETE),
                                Operation::KeyReleased(scancodes::LEFT_ALT),
                                Operation::KeyReleased(scancodes::LEFT_CTRL),
                            ];
                            fastpath_batch.extend(input_db.apply(ops));
                        }
                        ConsoleInput::TypeText(text) => {
                            flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);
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
                            fastpath_batch.extend(input_db.apply(ops));
                        }
                        ConsoleInput::MouseButton { button, pressed } => {
                            flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);
                            let op = if pressed {
                                Operation::MouseButtonPressed(button)
                            } else {
                                Operation::MouseButtonReleased(button)
                            };
                            fastpath_batch.extend(input_db.apply([op]));
                        }
                        ConsoleInput::MouseWheel { vertical, delta } => {
                            flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);
                            fastpath_batch.extend(input_db.apply([Operation::WheelRotations(WheelRotations {
                                is_vertical: vertical,
                                rotation_units: delta,
                            })]));
                        }
                        ConsoleInput::Key { scancode, pressed } => {
                            flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);
                            let op = if pressed {
                                Operation::KeyPressed(scancode)
                            } else {
                                Operation::KeyReleased(scancode)
                            };
                            fastpath_batch.extend(input_db.apply([op]));
                        }
                        ConsoleInput::UnicodeChar { ch, pressed } => {
                            flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);
                            let op = if pressed {
                                Operation::UnicodeKeyPressed(ch)
                            } else {
                                Operation::UnicodeKeyReleased(ch)
                            };
                            fastpath_batch.extend(input_db.apply([op]));
                        }
                    }
                }
                flush_move(&mut pending_move, &mut input_db, &mut fastpath_batch);

                if !fastpath_batch.is_empty() {
                    send_input_events(&mut active_stage, &mut image, &mut framed, fastpath_batch).await?;
                }

                if let Some((rw, rh, scale)) = latest_resize {
                    let (adj_w, adj_h) = MonitorLayoutEntry::adjust_display_size(rw, rh);
                    let clamped_scale = scale.filter(|&s| (100..=500).contains(&s));
                    if active_stage.display_control_ready() == Some(true) {
                        send_display_resize(&mut active_stage, &mut framed, &image, adj_w, adj_h, clamped_scale)
                            .await?;
                    } else if request.mode == SessionMode::Enhanced {
                        if tokio::time::Instant::now() >= dc_grace_deadline {
                            let target_w = u16::try_from(adj_w).unwrap_or(image.width());
                            let target_h = u16::try_from(adj_h).unwrap_or(image.height());
                            if target_w != image.width() || target_h != image.height() {
                                if let Ok(outputs) = active_stage.graceful_shutdown() {
                                    let _ = write_outputs(outputs, &mut framed).await;
                                }
                                return Ok(SessionOutcome::ReconnectResize {
                                    width: target_w,
                                    height: target_h,
                                    scale_factor: clamped_scale.unwrap_or(request.scale_factor),
                                });
                            }
                        } else {
                            pending_resize = Some((adj_w, adj_h, clamped_scale));
                        }
                    }
                }
            }
        }
    }
}

async fn send_display_resize<S>(
    active_stage: &mut ActiveStage,
    framed: &mut TokioFramed<S>,
    image: &DecodedImage,
    width: u32,
    height: u32,
    scale_factor: Option<u32>,
) -> Result<(), RdpError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Sync + Unpin,
{
    let (adj_w, adj_h) = MonitorLayoutEntry::adjust_display_size(width, height);
    if u32::from(image.width()) == adj_w && u32::from(image.height()) == adj_h && scale_factor.is_none() {
        return Ok(());
    }
    if let Some(res) = active_stage.encode_resize(adj_w, adj_h, scale_factor, None) {
        let frame = res?;
        debug!(
            width = adj_w,
            height = adj_h,
            ?scale_factor,
            "Sent Display Control resize PDU"
        );
        framed.write_all(&frame).await?;
    }
    Ok(())
}

fn union_rect(a: InclusiveRectangle, b: InclusiveRectangle) -> InclusiveRectangle {
    InclusiveRectangle {
        left: a.left.min(b.left),
        top: a.top.min(b.top),
        right: a.right.max(b.right),
        bottom: a.bottom.max(b.bottom),
    }
}

fn extract_dirty_region(image: &DecodedImage, rect: InclusiveRectangle) -> Option<(u16, u16, u16, u16, Vec<u8>)> {
    let img_w = image.width();
    let img_h = image.height();
    if img_w == 0 || img_h == 0 {
        return None;
    }
    let left = rect.left.min(img_w - 1);
    let top = rect.top.min(img_h - 1);
    let right = rect.right.min(img_w - 1);
    let bottom = rect.bottom.min(img_h - 1);
    if left > right || top > bottom {
        return None;
    }
    let w = right - left + 1;
    let h = bottom - top + 1;
    let data = image.data();

    if left == 0 && top == 0 && w == img_w && h == img_h {
        return Some((0, 0, img_w, img_h, data.to_vec()));
    }

    let bpp = 4usize;
    let src_stride = usize::from(img_w) * bpp;
    let row_bytes = usize::from(w) * bpp;
    let mut out = Vec::with_capacity(row_bytes * usize::from(h));
    let x_off = usize::from(left) * bpp;
    for row in usize::from(top)..=usize::from(bottom) {
        let start = row * src_stride + x_off;
        let end = start + row_bytes;
        if let Some(slice) = data.get(start..end) {
            out.extend_from_slice(slice);
        }
    }
    Some((left, top, w, h, out))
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

fn build_connector_config(request: &VmConnectRequest, fbr_instance_id: Option<&str>) -> ConnectorConfig {
    let (domain, username) = split_domain_user(&request.server.username);
    let client_name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "hvmanager".to_owned());

    let (adj_w, adj_h) = MonitorLayoutEntry::adjust_display_size(u32::from(request.width), u32::from(request.height));
    let desktop_width = u16::try_from(adj_w).unwrap_or(1280);
    let desktop_height = u16::try_from(adj_h).unwrap_or(800);
    let scale = request.scale_factor.clamp(100, 500);
    let codecs = client_codecs_capabilities(&["remotefx", "nscodec"]).unwrap_or_else(|_| BitmapCodecs(Vec::new()));

    #[expect(
        deprecated,
        reason = "struct literal initializes all public fields of ironrdp_connector::Config"
    )]
    ConnectorConfig {
        desktop_size: DesktopSize {
            width: desktop_width,
            height: desktop_height,
        },
        monitor_layout: None,
        desktop_scale_factor: scale,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: Some(scale),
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
        keyboard_type: gcc::KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0x0409,
        connection_type: gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: true,
            color_depth: 32,
            codecs,
            drawing_orders: false,
        }),
        dig_product_id: fbr_instance_id.unwrap_or_default().to_owned(),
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
        performance_flags: PerformanceFlags::ENABLE_FONT_SMOOTHING | PerformanceFlags::ENABLE_DESKTOP_COMPOSITION,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: Some(CompressionType::K64),
        enable_server_pointer: true,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: true,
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

    #[test]
    fn extracts_dirty_subrect_accurately() {
        let mut img = DecodedImage::new(PixelFormat::BgrA32, 4, 4);
        assert_eq!(img.data().len(), 64);
        let full = extract_dirty_region(
            &img,
            InclusiveRectangle {
                left: 0,
                top: 0,
                right: 3,
                bottom: 3,
            },
        );
        assert_eq!(
            full.map(|(x, y, w, h, buf)| (x, y, w, h, buf.len())),
            Some((0, 0, 4, 4, 64))
        );

        let sub = extract_dirty_region(
            &img,
            InclusiveRectangle {
                left: 1,
                top: 2,
                right: 2,
                bottom: 3,
            },
        );
        assert_eq!(
            sub.map(|(x, y, w, h, buf)| (x, y, w, h, buf.len())),
            Some((1, 2, 2, 2, 16))
        );
        let _ = &mut img;
    }

    #[tokio::test]
    #[ignore = "requires live local Hyper-V VM (set HVMANAGER_LIVE_VM_ID)"]
    async fn live_vmconnect_timing_and_resize_probe() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .try_init();
        let vm_id = std::env::var("HVMANAGER_LIVE_VM_ID").expect("HVMANAGER_LIVE_VM_ID required");
        let host = std::env::var("HVMANAGER_LIVE_HOST").unwrap_or_else(|_| "localhost".to_owned());
        let mode = match std::env::var("HVMANAGER_LIVE_MODE").as_deref() {
            Ok("basic") => SessionMode::Basic,
            _ => SessionMode::Enhanced,
        };
        let mut server = ServerConnectionConfig::local();
        server.host = host;
        let mut req = VmConnectRequest::new(server, vm_id, "bench-vm");
        req.mode = mode;
        let (in_tx, in_rx) = mpsc::unbounded_channel();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let t0 = Instant::now();
        spawn_vmconnect_session(req, in_rx, ev_tx);
        let mut first_frame = false;
        let mut resize_sent = false;
        let mut resized = false;
        let deadline = tokio::time::sleep(Duration::from_secs(12));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                _ = &mut deadline => {
                    eprintln!("[probe] TIMEOUT after {:?}", t0.elapsed());
                    let _ = in_tx.send(ConsoleInput::Disconnect);
                    break;
                }
                ev = ev_rx.recv() => {
                    match ev {
                        Some(ConsoleEvent::Connected { width, height, mode }) => {
                            eprintln!("[probe] Connected {width}x{height} ({mode:?}) at {:?}", t0.elapsed());
                            if width == 1440 && height == 900 {
                                resized = true;
                            }
                        }
                        Some(ConsoleEvent::DisplayControlReady(ready)) => {
                            eprintln!("[probe] DisplayControlReady({ready}) at {:?}", t0.elapsed());
                        }
                        Some(ConsoleEvent::DesktopResized { width, height }) => {
                            eprintln!("[probe] DesktopResized -> {width}x{height} at {:?}", t0.elapsed());
                            if width == 1440 && height == 900 {
                                resized = true;
                            }
                        }
                        Some(ConsoleEvent::FrameRegion { desktop_width, desktop_height, x, y, width, height, bgra }) => {
                            if !first_frame {
                                first_frame = true;
                                eprintln!(
                                    "[probe] First FrameRegion desktop={desktop_width}x{desktop_height} rect=({x},{y},{width}x{height}) bytes={} at {:?}",
                                    bgra.len(),
                                    t0.elapsed()
                                );
                                if mode == SessionMode::Basic {
                                    let _ = in_tx.send(ConsoleInput::Disconnect);
                                    break;
                                }
                                if !resize_sent {
                                    resize_sent = true;
                                    eprintln!("[probe] Sending Resize -> 1440x900 at {:?}", t0.elapsed());
                                    let _ = in_tx.send(ConsoleInput::Resize {
                                        width: 1440,
                                        height: 900,
                                        scale_factor: Some(100),
                                    });
                                }
                            }
                            if resized && desktop_width == 1440 && desktop_height == 900 {
                                eprintln!(
                                    "[probe] Resized FrameRegion desktop={desktop_width}x{desktop_height} rect=({x},{y},{width}x{height}) bytes={} at {:?}",
                                    bgra.len(),
                                    t0.elapsed()
                                );
                                let _ = in_tx.send(ConsoleInput::Disconnect);
                                break;
                            }
                        }
                        Some(ConsoleEvent::Error(e)) => {
                            eprintln!("[probe] ERROR at {:?}: {e}", t0.elapsed());
                            break;
                        }
                        Some(ConsoleEvent::Disconnected(r)) => {
                            eprintln!("[probe] Disconnected at {:?}: {r}", t0.elapsed());
                            break;
                        }
                        Some(ConsoleEvent::Connecting(m)) => {
                            eprintln!("[probe] {m} at {:?}", t0.elapsed());
                        }
                        None => break,
                    }
                }
            }
        }
        assert!(first_frame, "should receive at least one rendered frame");
        if mode == SessionMode::Enhanced {
            assert!(
                resized,
                "should dynamically resize desktop to 1440x900 via Display Control"
            );
        }
    }
}
