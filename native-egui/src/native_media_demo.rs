//! Explicit opt-in local media demonstration.
//!
//! Uses two genuinely connected str0m peers, signed X25519/Ed25519 key
//! exchange, AES-GCM per frame, and OpenH264 encode/decode. The network model
//! is in-process loopback only; synthetic mode accesses no devices. On Linux,
//! an explicit button can ask xdg-desktop-portal for a user-selected monitor
//! or window. No capture occurs until that portal grants it. No microphone,
//! persistent identity or Discord account is accessed. The outer NALU is private to
//! this application and cannot be decoded by the official Discord client.

use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use discord_native_media::codec::VideoCodec;
use discord_native_media::contract::{I420Frame, MediaKey, TrackKind, VideoFormat};
use discord_native_media::crypto::{NativeIdentity, SessionScope, answer, initiate};
use discord_native_media::receiver::{ReceiveConfig, Receiver, Scope};
use discord_native_media::signalling::ControlNonceRegistry;
use discord_native_media::socket_host::{SocketPeer, negotiate_loopback_authenticated};
use discord_native_media::synthetic::{SyntheticVideo, read_rgba_marker};
use discord_native_media::transport::{DriverEvent, InboundCodec};

use super::native_media_ui::{NativeDecodedRgba, NativeVideoMailbox, NativeVideoTexture};
#[cfg(target_os = "linux")]
use super::native_capture::{
    gst_pipewire::{CaptureStop, PipeWireFrames},
    portal::{self, CaptureCancel, Cursor, Source},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DemoInput {
    Synthetic,
    #[cfg(target_os = "linux")]
    Monitor,
    #[cfg(target_os = "linux")]
    Window,
}

enum VideoInput {
    Synthetic(SyntheticVideo),
    #[cfg(target_os = "linux")]
    Portal(PipeWireFrames),
}

impl VideoInput {
    fn next_frame(&mut self) -> Result<I420Frame, String> {
        match self {
            Self::Synthetic(source) => source.next_frame().map_err(|e| format!("Synthetic frame: {e:?}")),
            #[cfg(target_os = "linux")]
            Self::Portal(source) => source.next_frame().map_err(|e| format!("PipeWire frame: {e}")),
        }
    }

    fn stop(&mut self) {
        match self {
            Self::Synthetic(source) => source.stop(),
            #[cfg(target_os = "linux")]
            Self::Portal(source) => source.stop(),
        }
    }
}

const DEMO_FORMAT: VideoFormat = VideoFormat {
    width: 640,
    height: 360,
};
const TARGET_FPS: u32 = 30;
const TARGET_FRAME_TIME: Duration = Duration::from_micros(1_000_000 / TARGET_FPS as u64);

#[derive(Default)]
struct DemoCounters {
    received: AtomicU64,
    authenticated: AtomicU64,
    decoded: AtomicU64,
    auth_failed: AtomicU64,
}

#[derive(Clone, Copy, Default)]
struct CounterSnapshot {
    received: u64,
    authenticated: u64,
    decoded: u64,
    auth_failed: u64,
}

impl DemoCounters {
    fn snapshot(&self) -> CounterSnapshot {
        CounterSnapshot {
            received: self.received.load(Ordering::Relaxed),
            authenticated: self.authenticated.load(Ordering::Relaxed),
            decoded: self.decoded.load(Ordering::Relaxed),
            auth_failed: self.auth_failed.load(Ordering::Relaxed),
        }
    }
}

struct DemoWorker {
    stop: Arc<AtomicBool>,
    thread: JoinHandle<()>,
    counters: Arc<DemoCounters>,
    state: Arc<Mutex<String>>,
    #[cfg(target_os = "linux")]
    capture_cancel: CaptureCancel,
    #[cfg(target_os = "linux")]
    capture_stop: Arc<Mutex<Option<CaptureStop>>>,
}

impl DemoWorker {
    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        #[cfg(target_os = "linux")]
        {
            self.capture_cancel.stop();
            if let Ok(stop) = self.capture_stop.lock() {
                if let Some(stop) = stop.as_ref() {
                    stop.stop();
                }
            }
        }
        self.thread.thread().unpark();
    }

    fn status(&self) -> String {
        self.state.lock().map_or_else(
            |_| "Falha ao consultar o estado".to_owned(),
            |state| state.clone(),
        )
    }
}

pub(super) struct NativeMediaDemo {
    mailbox: NativeVideoMailbox,
    texture: NativeVideoTexture,
    worker: Option<DemoWorker>,
    next_session: u64,
    final_status: String,
    last_counters: CounterSnapshot,
}

impl NativeMediaDemo {
    fn new(ctx: &egui::Context) -> Self {
        super::style(ctx);
        Self {
            mailbox: NativeVideoMailbox::new(ctx.clone()),
            texture: NativeVideoTexture::default(),
            worker: None,
            next_session: 0,
            final_status: "Pronto para iniciar uma demonstração local".to_owned(),
            last_counters: CounterSnapshot::default(),
        }
    }

    fn start(&mut self, input: DemoInput) {
        if self.worker.is_some() {
            return;
        }
        self.next_session = self.next_session.saturating_add(1);
        let session = self.next_session;
        self.texture.clear();
        self.mailbox.reset_session(Some(session));
        let mailbox = self.mailbox.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(DemoCounters::default());
        let state = Arc::new(Mutex::new("Negociando ICE, DTLS e chaves E2EE…".to_owned()));
        let flag = stop.clone();
        let counts = counters.clone();
        let shared = state.clone();
        let wake = mailbox.clone();
        #[cfg(target_os = "linux")]
        let capture_cancel = CaptureCancel::new();
        #[cfg(target_os = "linux")]
        let capture_stop: Arc<Mutex<Option<CaptureStop>>> = Arc::new(Mutex::new(None));
        #[cfg(target_os = "linux")]
        let control_cancel = capture_cancel.clone();
        #[cfg(target_os = "linux")]
        let control_stop = capture_stop.clone();
        match thread::Builder::new()
            .name("native-media-local-demo".to_owned())
            .spawn(move || {
                let result = run_local_peer_pair(
                    &mailbox, &flag, &counts, &shared, session, input,
                    #[cfg(target_os = "linux")]
                    &control_cancel,
                    #[cfg(target_os = "linux")]
                    &control_stop,
                );
                if let Ok(mut guard) = shared.lock() {
                    *guard = match result {
                        Ok(()) => "Sessão encerrada; chaves e filas descartadas".to_owned(),
                        Err(error) if error.starts_with("Seleção de tela cancelada") => error,
                        Err(error) => format!("A transmissão local falhou: {error}"),
                    };
                }
                wake.wake_ui();
            })
        {
            Ok(thread) => {
                self.worker = Some(DemoWorker {
                    stop,
                    thread,
                    counters,
                    state,
                    #[cfg(target_os = "linux")]
                    capture_cancel,
                    #[cfg(target_os = "linux")]
                    capture_stop,
                });
            }
            Err(_) => {
                self.mailbox.reset_session(None);
                self.final_status = "Não foi possível iniciar o worker de mídia".to_owned();
            }
        }
    }

    fn stop(&mut self) {
        if let Some(worker) = &self.worker {
            worker.stop();
            self.final_status = "Encerrando transmissão e descartando quadros…".to_owned();
        }
        // Pixels must disappear immediately, before any worker teardown.
        self.mailbox.reset_session(None);
        self.texture.clear();
    }

    fn reap(&mut self) {
        let done = self.worker.as_ref().is_some_and(|worker| worker.thread.is_finished());
        if done {
            if let Some(worker) = self.worker.take() {
                self.last_counters = worker.counters.snapshot();
                self.final_status = worker.status();
                if worker.thread.join().is_err() {
                    self.final_status = "Worker de mídia encerrado inesperadamente".to_owned();
                }
                self.mailbox.reset_session(None);
                self.texture.clear();
            }
        }
    }
}

impl Drop for NativeMediaDemo {
    fn drop(&mut self) {
        self.mailbox.reset_session(None);
        if let Some(worker) = self.worker.take() {
            worker.stop();
            // Cancel the portal request, then terminate any PipeWire reader.
            // The worker can now be joined without waiting on a human picker.
            let _ = worker.thread.join();
        }
    }
}

impl eframe::App for NativeMediaDemo {
    fn logic(&mut self, _ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.reap();
    }

    fn ui(&mut self, root: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(root, |ui| {
            egui::ScrollArea::vertical().id_salt("native-media-lab-scroll").show(ui, |ui| {
            ui.vertical(|ui| {
                ui.add_space(12.0);
                ui.heading("Transmissão Native · laboratório local");
                ui.label(
                    "Dois clientes Native locais: H.264 real, E2EE, SDP assinado e WebRTC ICE/DTLS/SRTP em loopback.",
                );
                ui.label(
                    egui::RichText::new(
                        "O modo sintético não acessa dispositivos. Captura real somente após sua escolha no portal. Nada é enviado ao Discord nem a outra máquina.",
                    )
                    .color(egui::Color32::from_rgb(172, 177, 187)),
                );
                ui.separator();
                ui.horizontal_wrapped(|ui| {
                    if ui.add_enabled(
                        self.worker.is_none(),
                        egui::Button::new("Iniciar vídeo sintético"),
                    ).clicked() {
                        self.start(DemoInput::Synthetic);
                    }
                    #[cfg(target_os = "linux")]
                    if ui.add_enabled(
                        self.worker.is_none(),
                        egui::Button::new("Compartilhar monitor…"),
                    ).clicked() {
                        self.start(DemoInput::Monitor);
                    }
                    #[cfg(target_os = "linux")]
                    if ui.add_enabled(
                        self.worker.is_none(),
                        egui::Button::new("Compartilhar janela…"),
                    ).clicked() {
                        self.start(DemoInput::Window);
                    }
                    if ui.add_enabled(
                        self.worker.is_some(),
                        egui::Button::new("Parar transmissão"),
                    ).clicked() {
                        self.stop();
                    }
                    let active = self.worker.as_ref().map_or(false, |w| !w.stop.load(Ordering::Acquire));
                    ui.label(if active { "● Sessão Native em execução" } else { "○ Sem transmissão ativa" });
                });
                let counters = self.worker.as_ref()
                    .map_or(self.last_counters, |worker| worker.counters.snapshot());
                let status = self.worker.as_ref().map_or_else(
                    || self.final_status.clone(),
                    DemoWorker::status,
                );
                ui.label(status);
                ui.horizontal_wrapped(|ui| {
                    ui.monospace(format!("Recebidos: {}", counters.received));
                    ui.monospace(format!("Autenticados: {}", counters.authenticated));
                    ui.monospace(format!("Decodificados: {}", counters.decoded));
                    ui.monospace(format!("AEAD recusados: {}", counters.auth_failed));
                });
                ui.add_space(6.0);
                egui::Frame::NONE
                    .fill(egui::Color32::from_rgb(16, 18, 21))
                    .corner_radius(egui::CornerRadius::same(8))
                    .inner_margin(egui::Margin::same(12))
                    .show(ui, |ui| {
                        if !self.texture.show(ui, &self.mailbox) {
                            ui.set_min_size(egui::vec2(640.0, 360.0));
                            ui.centered_and_justified(|ui| {
                                ui.label("Aguardando o primeiro quadro autenticado");
                            });
                        }
                    });
                ui.add_space(6.0);
                let gfx = self.texture.counters();
                ui.small(format!(
                    "Texturas atualizadas: {} · desenhos enviados à GPU: {} · scanout físico não verificado · quadros substituídos na UI: {}",
                    gfx.uploaded_to_gpu_submitted,
                    gfx.draw_submitted,
                    self.mailbox.dropped_superseded(),
                ));
            });
            });
        });
    }
}

fn run_local_peer_pair(
    mailbox: &NativeVideoMailbox,
    stopped: &AtomicBool,
    counters: &DemoCounters,
    state: &Arc<Mutex<String>>,
    session: u64,
    input: DemoInput,
    #[cfg(target_os = "linux")] capture_cancel: &CaptureCancel,
    #[cfg(target_os = "linux")] capture_stop: &Arc<Mutex<Option<CaptureStop>>>,
) -> Result<(), String> {
    let err = |label: &str, error: &dyn std::fmt::Debug| format!("{label}: {error:?}");
    discord_native_media::transport::install_process_crypto_provider();

    let sender = NativeIdentity::new_ephemeral().map_err(|e| err("Ed25519", &e))?;
    let viewer = NativeIdentity::new_ephemeral().map_err(|e| err("Ed25519 viewer", &e))?;
    let scope = SessionScope {
        room: [0x45; 16],
        call: [0x46; 16],
        generation: session,
        epoch: 1,
        initiator: sender.binding().peer,
        responder: viewer.binding().peer,
    };
    let (offer, pending) =
        initiate(&sender, viewer.binding(), scope).map_err(|e| err("Signed offer", &e))?;
    let (answer_msg, mut receive_crypto) =
        answer(&viewer, sender.binding(), scope, &offer)
            .map_err(|e| err("Signed answer", &e))?;
    let mut transmit_crypto = pending.finish(&answer_msg)
        .map_err(|e| err("X25519 exchange", &e))?;

    let mut sender_peer = SocketPeer::bind_ephemeral(scope.initiator, true)
        .map_err(|e| err("Sender UDP", &e))?;
    let mut viewer_peer = SocketPeer::bind_ephemeral(scope.responder, false)
        .map_err(|e| err("Viewer UDP", &e))?;
    let now_ms: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| err("System clock", &e))?
        .as_millis().try_into()
        .map_err(|_| "Tempo do sistema fora do intervalo permitido".to_owned())?;
    let mut control_replay = ControlNonceRegistry::default();
    negotiate_loopback_authenticated(
        &mut sender_peer, &mut viewer_peer,
        &[TrackKind::ScreenVideo], &sender, &viewer, scope,
        &offer, &answer_msg, now_ms, &mut control_replay,
    ).map_err(|e| err("Signed SDP/DTLS fingerprint", &e))?;
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline
        && !stopped.load(Ordering::Acquire)
        && !(sender_peer.driver().is_connected() && viewer_peer.driver().is_connected())
    {
        let now = Instant::now();
        sender_peer.tick(now).map_err(|e| err("Sender UDP handshake", &e))?;
        viewer_peer.tick(now).map_err(|e| err("Viewer UDP handshake", &e))?;
        thread::park_timeout(Duration::from_millis(1));
    }
    if stopped.load(Ordering::Acquire) {
        sender_peer.stop();
        viewer_peer.stop();
        transmit_crypto.stop();
        receive_crypto.stop();
        return Ok(());
    }
    if !(sender_peer.driver().is_connected() && viewer_peer.driver().is_connected()) {
        return Err("ICE/DTLS/SRTP não foi estabelecido".to_owned());
    }
    if let Ok(mut current) = state.lock() {
        *current = "ICE, DTLS, SRTP e E2EE autenticados; recebendo vídeo via UDP real…".to_owned();
    }
    mailbox.wake_ui();
    if stopped.load(Ordering::Acquire) {
        sender_peer.stop();
        viewer_peer.stop();
        transmit_crypto.stop();
        receive_crypto.stop();
        return Ok(());
    }

    let key = MediaKey {
        room: scope.room, call: scope.call,
        generation: scope.generation, sender: scope.initiator,
        epoch: scope.epoch, track: TrackKind::ScreenVideo,
    };
    let mut source = match input {
        DemoInput::Synthetic => VideoInput::Synthetic(
            SyntheticVideo::new(key, DEMO_FORMAT, TARGET_FPS)
                .map_err(|e| err("Synthetic I420", &e))?,
        ),
        #[cfg(target_os = "linux")]
        DemoInput::Monitor | DemoInput::Window => {
            if let Ok(mut current) = state.lock() {
                *current = "Aguardando sua escolha no portal do sistema…".to_owned();
            }
            mailbox.wake_ui();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all().build().map_err(|e| err("Portal runtime", &e))?;
            let portal_source = if input == DemoInput::Monitor {
                Source::Monitor
            } else {
                Source::Window
            };
            let authorised = runtime.block_on(portal::open_cancelable(
                portal_source, Cursor::Embedded, capture_cancel.receiver(),
            ));
            let grant = match authorised {
                Ok(grant) if !stopped.load(Ordering::Acquire) => grant,
                Ok(mut grant) => {
                    grant.stop();
                    return Ok(());
                }
                Err(portal::PortalError::Cancelled) if stopped.load(Ordering::Acquire) => {
                    return Ok(());
                }
                Err(portal::PortalError::Cancelled) => {
                    return Err("Seleção de tela cancelada. Nada foi capturado.".into());
                }
                Err(error) => return Err(format!("ScreenCast portal: {error:?}")),
            };
            let (frames, stopper) = PipeWireFrames::start(grant, key)
                .map_err(|e| format!("PipeWire/GStreamer: {e}"))?;
            if let Ok(mut slot) = capture_stop.lock() {
                *slot = Some(stopper);
            }
            if stopped.load(Ordering::Acquire) {
                if let Ok(stop) = capture_stop.lock() {
                    if let Some(stop) = stop.as_ref() { stop.stop(); }
                }
                return Ok(());
            }
            if let Ok(mut current) = state.lock() {
                *current = "Captura autorizada; compartilhando somente nesta sessão local…".to_owned();
            }
            mailbox.wake_ui();
            VideoInput::Portal(frames)
        }
    };
    let mut encoder = VideoCodec::new(4_000_000, TARGET_FPS)
        .map_err(|e| err("OpenH264 encoder", &e))?;
    let mut decoder = VideoCodec::new(4_000_000, TARGET_FPS)
        .map_err(|e| err("OpenH264 decoder", &e))?;
    decoder.expect_format(DEMO_FORMAT).map_err(|e| err("Pinned dimensions", &e))?;
    let mut receiver = Receiver::new(
        Scope::new(scope.room, scope.call, scope.generation)
            .map_err(|e| err("Scope", &e))?,
        ReceiveConfig::default(),
    ).map_err(|e| err("Receiver", &e))?;
    receiver.admit_participant(scope.initiator).map_err(|e| err("Member", &e))?;
    receiver.set_epoch(scope.initiator, TrackKind::ScreenVideo, scope.epoch)
        .map_err(|e| err("Epoch", &e))?;

    let mut frame_index = 0u64;
    while !stopped.load(Ordering::Acquire) {
        let start = Instant::now();
        let raw = match source.next_frame() {
            Ok(frame) => frame,
            Err(_) if stopped.load(Ordering::Acquire) => break,
            Err(error) => return Err(error),
        };
        let encoded = encoder.encode(&raw).map_err(|e| err("Encode", &e))?;
        let carrier = transmit_crypto.seal_for_rtp(&encoded)
            .map_err(|e| err("E2EE seal", &e))?;
        sender_peer.driver_mut().write_video(&carrier).map_err(|e| err("SRTP send", &e))?;
        let transfer_deadline = Instant::now() + Duration::from_millis(26);
        let mut packets = Vec::new();
        while !stopped.load(Ordering::Acquire) && Instant::now() < transfer_deadline {
            let now = Instant::now();
            sender_peer.tick(now).map_err(|e| err("Sender UDP pump", &e))?;
            viewer_peer.tick(now).map_err(|e| err("Viewer UDP pump", &e))?;
            packets.extend(viewer_peer.driver_mut().take_inbound(8));
            for event in sender_peer.driver_mut().take_events(32) {
                if matches!(event, DriverEvent::KeyframeRequest { .. }) {
                    encoder.request_keyframe().map_err(|e| err("RTCP PLI keyframe", &e))?;
                }
            }
            if !packets.is_empty() { break; }
            thread::park_timeout(Duration::from_millis(1));
        }
        for media in packets {
            if media.codec != InboundCodec::H264
                || media.track != Some(TrackKind::ScreenVideo)
            {
                continue;
            }
            counters.received.fetch_add(1, Ordering::Relaxed);
            let verified = match receive_crypto.open_from_rtp(&media.data) {
                Ok(verified) => verified,
                Err(_) => {
                    counters.auth_failed.fetch_add(1, Ordering::Relaxed);
                    decoder.mark_transport_discontinuity()
                        .map_err(|e| err("Resync", &e))?;
                    encoder.request_keyframe().map_err(|e| err("PLI IDR", &e))?;
                    continue;
                }
            };
            counters.authenticated.fetch_add(1, Ordering::Relaxed);
            let now_us = 1_000_000u64.saturating_add(verified.frame().stamp.pts_us);
            let ingest = receiver.submit(&verified, now_us)
                .map_err(|e| err("Auth receiver", &e))?;
            if ingest.effects.request_keyframe {
                viewer_peer.driver_mut().request_keyframe(TrackKind::ScreenVideo)
                    .map_err(|e| err("PLI", &e))?;
                decoder.mark_transport_discontinuity()
                    .map_err(|e| err("Resync", &e))?;
            }
            // Consume due authenticated frames from Receiver instead of
            // leaving an eight-frame pending queue permanently full.
            // This is also where reordering and late-drop policies take effect.
            for _ in 0..4 {
                let Some(due) = receiver.take_due_authenticated(now_us)
                    .map_err(|e| err("Playout", &e))?
                else {
                    break;
                };
                if let Some(decoded) = decoder.decode_authenticated(&due)
                    .map_err(|e| err("Decode", &e))?
                {
                    if input == DemoInput::Synthetic {
                        let watermark = read_rgba_marker(&decoded)
                            .map_err(|e| err("Frame sequence marker", &e))?;
                        if watermark != (decoded.stamp.sequence, decoded.stamp.pts_us) {
                            return Err("Marcador do quadro recebido não coincide".into());
                        }
                    }
                    receiver.accept_decoded(&decoded, now_us)
                        .map_err(|e| err("Decoded slot", &e))?;
                    counters.decoded.fetch_add(1, Ordering::Relaxed);
                    let _ = mailbox.publish(NativeDecodedRgba {
                        session, sequence: decoded.stamp.sequence,
                        width: decoded.format.width, height: decoded.format.height,
                        rgba: decoded.rgba,
                    });
                }
            }
        }
        frame_index = frame_index.saturating_add(1);
        if frame_index == 1 {
            // First authenticated picture has already requested repaint.
            // No arbitrary timer polls are needed from the UI thread.
            mailbox.wake_ui();
        }
        let left = TARGET_FRAME_TIME.saturating_sub(start.elapsed());
        if !left.is_zero() && !stopped.load(Ordering::Acquire) {
            thread::park_timeout(left);
        }
    }
    receiver.stop(1_000_000 + frame_index.saturating_mul(50_000))
        .map_err(|e| err("Receiver stop", &e))?;
    sender_peer.stop();
    viewer_peer.stop();
    transmit_crypto.stop();
    receive_crypto.stop();
    encoder.stop().map_err(|e| err("Encoder stop", &e))?;
    decoder.stop().map_err(|e| err("Decoder stop", &e))?;
    source.stop();
    Ok(())
}

/// Opens only the independent, manually requested Native laboratory window.
/// The normal Discord app never runs this worker on startup.
pub(super) fn run() -> eframe::Result {
    eframe::run_native(
        "Discord Native — transmissão local experimental",
        eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_app_id("discord-native-media-local-lab")
                .with_inner_size([900.0, 690.0])
                .with_min_inner_size([780.0, 440.0]),
            renderer: eframe::Renderer::Glow,
            multisampling: 0,
            depth_buffer: 0,
            stencil_buffer: 0,
            ..Default::default()
        },
        Box::new(|cc| Ok(Box::new(NativeMediaDemo::new(&cc.egui_ctx)))),
    )
}
