#[cfg(test)]
fn run_test_ui(ctx: &egui::Context, input: egui::RawInput, mut draw: impl FnMut(&mut egui::Ui)) -> egui::FullOutput {
    let mut out = ctx.run_ui(input, |ui| draw(ui));
    // Headless harness: no GPU renderer consumes the atlas delta.
    out.textures_delta.clear();
    out
}
mod login_ui;
mod login_flow;
mod credential_ui;
mod chat_ui;
mod message_search;
mod modal_ui;
mod account_ui;
mod ui_feedback;
mod icon_ui;
mod avatar_cache;
mod render_quality;
mod file_picker;
mod composer_drafts;
mod local_preferences;
mod forward_review;
mod voice_clock;
mod native_media_ui;
mod native_media_demo;
mod native_media_role;
mod native_oauth_browser;
#[cfg(target_os = "linux")]
use discord_native_egui::native_capture;

use discord_native_egui::{
    model::Message,
    state::{AppState, MESSAGE_LIMIT, COMPOSER_LIMIT},
};
use egui::{Color32, FontId, RichText, Sense, Vec2};
use std::{
    path::PathBuf,
    sync::mpsc,
    time::{Duration, Instant},
};

const RAIL: Color32 = Color32::from_rgb(30, 31, 34);
const CHANNELS: Color32 = Color32::from_rgb(43, 45, 49);
const CHAT: Color32 = Color32::from_rgb(49, 51, 56);
const INPUT: Color32 = Color32::from_rgb(56, 58, 64);
const TEXT: Color32 = Color32::from_rgb(242, 243, 245);
const MUTED: Color32 = Color32::from_rgb(181, 186, 193);
const ACCENT: Color32 = Color32::from_rgb(88, 101, 242);
const GREEN: Color32 = Color32::from_rgb(64, 192, 138);
/// A frozen GPU texture is never evidence that the remote sender is still
/// transmitting. This is a bounded UI watchdog, not a relay membership proof.
const NATIVE_VIDEO_STALE_AFTER: Duration = Duration::from_secs(7);

fastframe_icons::icons! {
    enum Icon {
        prefix: "native-discord-", directory: "../assets/icons/",
        Search => lucide "search", Settings => lucide "settings",
        Mic => lucide "mic", Users => lucide "users", Pin => lucide "pin",
        Plus => lucide "plus", Chevron => lucide "chevron-down",
        Lock => lucide "lock", Exit => lucide "log-out", Muted => lucide "volume-x",
    }
}

#[derive(Default)]
struct Options {
    demo: bool,
    native_media_demo: bool,
    live: bool,
    test_audio_devices: bool,
    protocol_load: bool,
    benchmark: bool,
    public_bootstrap: bool,
    preview_login: Option<String>,
    preview_chat: Option<String>,
    preview_size: Option<[f32; 2]>,
    /// Deterministic, profile-free zoom fixture for offline visual previews.
    preview_zoom: Option<u16>,
    benchmark_size: Option<[f32; 2]>,
    /// Offline screenshot timestamp for the synthetic entry-motion fixture.
    preview_entry_ms: Option<u16>,
    screenshot: Option<PathBuf>,
    tray: bool,
    local_server: Option<String>,
    local_voice: Option<String>,
}
impl Options {
    fn allow_local_preferences(&self) -> bool {
        self.live
            && !self.demo
            && !self.native_media_demo
            && !self.benchmark
            && self.screenshot.is_none()
            && self.preview_login.is_none()
            && self.preview_chat.is_none()
            && self.local_server.is_none()
            && self.local_voice.is_none()
            && !self.test_audio_devices
    }
    fn parse() -> Result<Self, String> {
        Self::from_args(std::env::args().skip(1))
    }
    fn from_args(args: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut out = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--native-media-demo" => out.native_media_demo = true,
                "--protocol-load" => out.protocol_load = true,
                "--live" => out.live = true,
                "--preview-chat" => {
                    let state = args.next().ok_or("PREVIEW_STATE_REQUIRED")?;
                    if !["native-video", "native-video-fullscreen", "guild", "dm", "empty", "search", "search-long", "loading", "message", "error", "friends", "friends-quiet", "server-reference", "server-menu", "entry-motion", "dm-reference", "voice", "voice-stage", "voice-error", "voice-dave-wait", "voice-dave-recovery", "pins", "audio-settings", "audio-processing", "audio-devices", "audio-error", "audio-icons", "account-settings", "appearance-settings", "accessibility-settings", "notifications-settings", "profile", "composer-menu", "composer-emoji", "composer-multiline", "image-preview", "shortcuts", "reply", "edit-message", "delete-message", "reactions", "message-actions", "permissions", "permissions-readonly", "permissions-unknown", "members", "member-profile", "members-compact", "members-empty", "channel-create", "channel-edit", "channel-topic", "channel-voice-settings", "channel-settings-error", "channel-admin-error", "channel-category", "invite", "invite-preview", "invite-preview-error", "attachment-review", "attachment-reply-review", "attachment-reply-error", "forward-review", "forward-error", "forward-message"].contains(&state.as_str()) {
                        return Err("INVALID_PREVIEW_STATE".into());
                    }
                    out.preview_chat = Some(state);
                }
                "--preview-login" => {
                    let state = args.next().ok_or("PREVIEW_STATE_REQUIRED")?;
                    if !["idle", "qr", "captcha", "error", "accounts", "account-busy", "account-error", "email", "email-busy", "email-error", "mfa", "mfa-error"].contains(&state.as_str()) {
                        return Err("INVALID_PREVIEW_STATE".into());
                    }
                    out.preview_login = Some(state);
                }
                "--preview-size" => {
                    let value = args.next().ok_or("PREVIEW_SIZE_REQUIRED")?;
                    let (w, h) = value.split_once('x').ok_or("INVALID_PREVIEW_SIZE")?;
                    let (w, h) = (
                        w.parse::<u16>().map_err(|_| "INVALID_PREVIEW_SIZE")?,
                        h.parse::<u16>().map_err(|_| "INVALID_PREVIEW_SIZE")?,
                    );
                    if !(360..=2560).contains(&w) || !(400..=1440).contains(&h) {
                        return Err("INVALID_PREVIEW_SIZE".into());
                    }
                    out.preview_size = Some([w as f32, h as f32]);
                }
                "--preview-zoom" => {
                    let value = args.next().ok_or("PREVIEW_ZOOM_REQUIRED")?
                        .parse::<u16>().map_err(|_| "INVALID_PREVIEW_ZOOM")?;
                    if !local_preferences::UI_ZOOM_OPTIONS.contains(&value) {
                        return Err("INVALID_PREVIEW_ZOOM".into());
                    }
                    out.preview_zoom = Some(value);
                }
                "--benchmark-size" => {
                    let size = args.next().ok_or("BENCHMARK_SIZE_REQUIRED")?;
                    let (w, h) = size.split_once('x').ok_or("INVALID_BENCHMARK_SIZE")?;
                    let (w, h) = (
                        w.parse::<u16>().map_err(|_| "INVALID_BENCHMARK_SIZE")?,
                        h.parse::<u16>().map_err(|_| "INVALID_BENCHMARK_SIZE")?,
                    );
                    if !(780..=2560).contains(&w) || !(400..=1440).contains(&h) {
                        return Err("INVALID_BENCHMARK_SIZE".into());
                    }
                    out.benchmark_size = Some([w as f32, h as f32]);
                }
                "--test-audio-devices" => out.test_audio_devices = true,
                "--demo" => out.demo = true,
                "--benchmark" => out.benchmark = true,
                "--public-bootstrap" => {
                    return Err("PUBLIC_BOOTSTRAP_REMOVED_AUTOMATION_IS_OFFLINE".into());
                }
                "--tray" => out.tray = true,
                "--screenshot" => {
                    out.screenshot = Some(args.next().ok_or("SCREENSHOT_PATH_REQUIRED")?.into())
                }
                "--preview-entry-ms" => {
                    let ms=args.next().ok_or("PREVIEW_ENTRY_TIME_REQUIRED")?.parse::<u16>()
                        .map_err(|_|"INVALID_PREVIEW_ENTRY_TIME")?;
                    if !(60..=1400).contains(&ms){return Err("INVALID_PREVIEW_ENTRY_TIME".into());}
                    out.preview_entry_ms=Some(ms);
                }
                "--local-server" => {
                    out.local_server = Some(args.next().ok_or("LOCAL_SERVER_REQUIRED")?)
                }
                "--local-voice" => {
                    out.local_voice = Some(args.next().ok_or("LOCAL_VOICE_REQUIRED")?)
                }
                "--help" => {
                    println!("--native-media-demo: laboratório E2EE/WebRTC local acionado manualmente, sem conta Discord nem acesso ao monitor ou microfone");
                    println!(
                        "Discord Native Research\n--demo: deterministic offline server/channel/chat UI\n--protocol-load: with --demo, retain synthetic READY, Opus and local MLS workload\n--benchmark: 30 second own-process probe\n--preview-login idle|qr|captcha|error|accounts|account-busy|account-error: offline visual preview, no account connection\n--preview-chat guild|dm|empty|search|loading|message|error: offline native chat preview\n--preview-size WIDTHxHEIGHT: only with preview mode\n--live: user-launched login; saved account Entrar or one initial QR request\n--test-audio-devices: explicit local microphone/speaker diagnostic\n--local-server http://127.0.0.1:PORT: local protocol research session\n--screenshot PATH: capture this native window, then close\n--tray: enable a native tray when available"
                    );
                    std::process::exit(0);
                }
                _ => return Err("UNKNOWN_ARGUMENT".into()),
            }
        }
        if (out.preview_login.is_some() || out.preview_chat.is_some())
            && (out.live
                || out.demo
                || out.test_audio_devices
                || out.local_server.is_some()
                || out.local_voice.is_some()
                || out.benchmark)
        {
            return Err("PREVIEW_IS_OFFLINE_ONLY".into());
        }
        if out.preview_login.is_some() && out.preview_chat.is_some() {
            return Err("SELECT_ONE_PREVIEW_SURFACE".into());
        }
        if out.preview_entry_ms.is_some() &&
            (out.preview_chat.as_deref()!=Some("entry-motion")||out.screenshot.is_none()) {
            return Err("ENTRY_FRAME_REQUIRES_OFFLINE_SCREENSHOT".into());
        }
        if out.native_media_demo
            && (out.live || out.demo || out.test_audio_devices || out.protocol_load
                || out.benchmark || out.tray || out.preview_chat.is_some()
                || out.preview_login.is_some() || out.preview_size.is_some()
                || out.screenshot.is_some() || out.local_server.is_some()
                || out.local_voice.is_some())
        {
            return Err("NATIVE_MEDIA_DEMO_MUST_BE_EXPLICIT_AND_ISOLATED".into());
        }
        if out.preview_size.is_some() && out.preview_login.is_none() && out.preview_chat.is_none() {
            return Err("PREVIEW_SIZE_REQUIRES_PREVIEW".into());
        }
        if out.preview_zoom.is_some()
            && (out.preview_login.is_none() && out.preview_chat.is_none()
                || out.live || out.demo || out.benchmark || out.native_media_demo)
        {
            return Err("PREVIEW_ZOOM_REQUIRES_OFFLINE_PREVIEW".into());
        }
        if out.benchmark_size.is_some() && (!out.benchmark || out.preview_size.is_some()) {
            return Err("BENCHMARK_SIZE_REQUIRES_BENCHMARK".into());
        }
        if out.preview_chat.is_some() && out.preview_size.is_some_and(|s|s[0]<780.||s[1]<400.) {
            return Err("CHAT_PREVIEW_REQUIRES_DESKTOP_SIZE".into());
        }
        if out.protocol_load && !out.demo {
            return Err("PROTOCOL_LOAD_REQUIRES_OFFLINE_DEMO".into());
        }
        let automated = out.benchmark
            || out.screenshot.is_some()
            || std::env::var_os("REA_PROCESS_RUN_ID").is_some()
            || std::env::var_os("CI").is_some();
        if (out.live || out.test_audio_devices)
            && (automated || out.demo || out.local_server.is_some() || out.local_voice.is_some())
        {
            return Err("MANUAL_MODE_INCOMPATIBLE_WITH_AUTOMATION_OR_LOCAL_FIXTURES".into());
        }
        if out.live && out.test_audio_devices {
            return Err("SELECT_ONE_MANUAL_MODE".into());
        }
        if out.demo
            && (out.public_bootstrap || out.local_server.is_some() || out.local_voice.is_some())
        {
            return Err("DEMO_MUST_BE_OFFLINE".into());
        }
        if out.benchmark && (out.screenshot.is_some() || out.tray) {
            return Err("BENCHMARK_REQUIRES_UNCAPTURED_VISIBLE_WINDOW".into());
        }
        Ok(out)
    }
}

enum Bootstrap {
    Offline,
    Pending,
    Available,
    Failed,
}
struct PendingMessageAction {
    ticket:discord_native_egui::worker::RestTicket,
    revision:u64,
    reaction_revision:u64,
    action:discord_native_egui::message_actions::MessageAction,
    draft_generation:Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum PinsIntent { Fetch, Change{message:String,pinned:bool} }
struct PendingPins {ticket:discord_native_egui::worker::RestTicket,generation:u64,intent:PinsIntent}
impl PendingPins {
    fn matches(&self,ticket:&discord_native_egui::worker::RestTicket,generation:u64,intent:&PinsIntent)->bool{
        self.ticket==*ticket&&self.generation==generation&&self.intent==*intent
    }
}
fn invalidate_social_requests(dm:&mut Option<discord_native_egui::worker::DmTicket>,pins:&mut Option<PendingPins>,
    action:&mut Option<PendingMessageAction>,state:&mut AppState,controls:&mut chat_ui::Controls){
    if action.take().is_some(){controls.message_error=Some("A conexão mudou. Confira a conversa antes de repetir a ação.");}
    *dm=None;*pins=None;controls.opening_dm=false;state.pins.loading=false;
}
struct HistoryPageRequest{account:String,epoch:u64,request:u64,channel:String,before:String,window_front:String}
/// Tracks the oldest server page seen even if every row from it was deleted
/// locally. The viewport's first retained message is a separate boundary.
struct HistoryCursor{account:String,epoch:u64,channel:String,window_front:String,before:String}
#[derive(Clone)]
struct AttachmentReview {account:String,epoch:u64,channel:String,paths:Vec<PathBuf>,sizes:Vec<u64>,caption:String,reply:Option<discord_native_egui::message_actions::ReplyAttachmentTarget>,reply_preview:Option<String>,error:Option<&'static str>}
/// Checked on the picker thread; worker checks size again when reading.
fn inspect_upload_paths(paths:&[PathBuf])->Result<Vec<u64>,&'static str>{
    if paths.is_empty()||paths.len()>discord_native_egui::rest::MAX_UPLOAD_FILES {
        return Err("Selecione até quatro arquivos locais.");
    }
    let mut sizes=Vec::with_capacity(paths.len());
    let mut total=0_u64;
    for path in paths {
        let name=path.file_name().and_then(|s|s.to_str()).ok_or("Nome de arquivo inválido.")?;
        if name.is_empty()||name.len()>255||name.chars().any(|c|c.is_control()||c=='/'||c=='\\'){
            return Err("Nome de arquivo inválido.");
        }
        let meta=std::fs::metadata(path).map_err(|_|"Não foi possível verificar o arquivo selecionado.")?;
        if !meta.is_file()||meta.len()>discord_native_egui::rest::MAX_UPLOAD_BYTES as u64 {
            return Err("Cada anexo precisa ser regular e ter no máximo 8 MiB.");
        }
        total=total.checked_add(meta.len()).ok_or("O total de anexos excede 16 MiB.")?;
        if total>discord_native_egui::rest::MAX_UPLOAD_TOTAL_BYTES as u64 {
            return Err("O total de anexos excede 16 MiB.");
        }
        sizes.push(meta.len());
    }
    Ok(sizes)
}
/// A local review only. Transport is emitted by NativeApp after revalidation.
fn attachment_review_ui(ctx:&egui::Context,review:&mut AttachmentReview,demo:bool)->Option<bool> {
    let screen=ctx.content_rect();
    let width=450_f32.min((screen.width()-48.).max(220.));
    let id=egui::Id::new("explicit-attachment-review");
    let mut choice=None;
    let modal=egui::Modal::new(id)
        .area(egui::Modal::default_area(id).default_size(Vec2::new(width,(screen.height()-40.).min(430.))))
        .frame(modal_ui::dialog_frame(false))
        .show(ctx,|ui|{
            ui.set_width(width);
            modal_ui::dialog_controls(ui);
            ui.heading(if review.reply.is_some(){"Responder com arquivo"}else{"Enviar arquivo com legenda"});
            ui.add_space(8.);
            egui::ScrollArea::vertical().id_salt("attachment-review-fields")
                .max_height((screen.height()-235.).max(70.)).auto_shrink([false,true]).show(ui,|ui|{
                    ui.label(format!("{} arquivo(s), {:.1} MiB no total · limite 16 MiB",
                        review.paths.len(),review.sizes.iter().sum::<u64>() as f64/1_048_576.));
                    let mut remove=None;
                    for (index,path) in review.paths.iter().enumerate(){
                        ui.horizontal_wrapped(|ui|{
                            ui.add(egui::Label::new(path.file_name().and_then(|s|s.to_str()).unwrap_or("Arquivo selecionado")).wrap());
                            ui.label(format!("({:.1} KiB)",review.sizes.get(index).copied().unwrap_or(0) as f64/1024.));
                            if ui.button("Remover").clicked(){remove=Some(index);}
                        });
                    }
                    if let Some(index)=remove {review.paths.remove(index);review.sizes.remove(index);}
                    if review.paths.is_empty(){ui.label("Nenhum arquivo selecionado. Cancele para fechar.");}
                    if review.reply.is_some() {
                        ui.add(egui::Label::new(format!("Em resposta a {}",review.reply_preview.as_deref().unwrap_or("mensagem selecionada"))).wrap());
                    }
                    ui.label("Legenda opcional");
                    let edit=ui.add(egui::TextEdit::multiline(&mut review.caption)
                        .id_salt("attachment-caption").char_limit(COMPOSER_LIMIT)
                        .hint_text("Adicione uma legenda ao arquivo").desired_rows(3).desired_width(f32::INFINITY));
                    edit.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::TextEdit,true,"Legenda opcional do arquivo"));
                });
            ui.add_space(8.);
            if demo {ui.small("Prévia offline. Nenhum arquivo será lido ou enviado.");}
            else {ui.small("Uma única mensagem multipart, sem menções automáticas ou reenvio automático.");}
            if let Some(error)=review.error{ui.colored_label(modal_ui::ERROR,error);}
            ui.add_space(8.);
            ui.horizontal(|ui|{
                if modal_ui::action(ui,"Cancelar",true,modal_ui::ActionKind::Secondary,105.).clicked(){choice=Some(false);}
                let valid=!demo&&!review.paths.is_empty()&&review.paths.len()==review.sizes.len()&&review.error.is_none()&&review.caption.len()<=discord_native_egui::protocol::MAX_CONTENT_BYTES
                    &&review.caption.chars().count()<=COMPOSER_LIMIT&&!review.caption.contains('\0');
                if modal_ui::action(ui,if review.reply.is_some(){"Enviar resposta"}else{"Enviar arquivo"},valid,modal_ui::ActionKind::Primary,125.).clicked(){choice=Some(true);}
            });
        });
    if choice.is_none()&&modal.should_close(){choice=Some(false);}
    choice
}
struct CaptionTicket {account:String,epoch:u64,channel:String,request:u64,review:AttachmentReview,draft_generation:Option<u64>}
struct PendingSend {ticket:discord_native_egui::worker::RestTicket,content:String,draft_generation:u64}
struct PendingForward {ticket:discord_native_egui::worker::RestTicket,review:forward_review::Review}
fn forward_shape(message:&Message)->forward_review::Shape{
    forward_review::Shape{kind:message.interaction.forward_kind,
        bound_entity:message.interaction.forward_kind.map(|_|message.interaction.poll||message.interaction.call||message.interaction.activity),
        has_attachments:message.interaction.forward_kind.map(|_|!message.attachments.is_empty())}
}
fn forward_destination(state:&AppState,channel:&str,demo:bool)->Option<forward_review::Destination>{
    let label=if let Some(c)=state.private_channels.iter().find(|c|c.id==channel&&matches!(c.kind,1|3)){
        chat_ui::channel_name(c)
    }else{
        let guild=state.guilds.iter().find(|g|!g.unavailable&&g.channels.iter().any(|c|c.id==channel&&matches!(c.kind,0|5)))?;
        let c=guild.channels.iter().find(|c|c.id==channel)?;
        format!("{} / {}",guild.name,chat_ui::channel_name(c))
    };
    let access=state.channel_permissions(channel).actions;
    let allowed=discord_native_egui::permissions::Decision::Allowed;
    Some(forward_review::Destination{channel:channel.into(),label:label.chars().filter(|c|!c.is_control()).take(120).collect(),
        view:if demo{allowed}else{access.view},send:if demo{allowed}else{access.send},attach:if demo{allowed}else{access.attach}})
}
fn forward_destinations(state:&AppState,query:&str,demo:bool)->Vec<forward_review::Destination>{
    let query=query.to_lowercase();let mut seen=std::collections::BTreeSet::new();let mut items=Vec::new();
    for id in state.private_channels.iter().map(|c|c.id.as_str())
        .chain(state.guilds.iter().filter(|g|!g.unavailable).flat_map(|g|g.channels.iter().map(|c|c.id.as_str()))){
        if !seen.insert(id){continue;}
        if let Some(item)=forward_destination(state,id,demo).filter(|d|d.view.is_allowed()&&d.label.to_lowercase().contains(&query)){
            items.push(item);if items.len()==forward_review::DESTINATION_LIMIT{break;}
        }
    }
    items
}

struct NativeApp {
    options: Options,
    state: AppState,
    demo: bool,
    composer: String,
    composer_drafts: composer_drafts::Drafts,
    pending_send: Option<PendingSend>,
    forward_review:Option<forward_review::Review>,
    forward_pending:Option<PendingForward>,
    next_rest_request:u64,
    upload_ticket:Option<discord_native_egui::worker::RestTicket>,
    pending_message_action:Option<PendingMessageAction>,
    pending_dm:Option<discord_native_egui::worker::DmTicket>,
    pending_pins:Option<PendingPins>,
    upload_pending_channel: Option<String>,
    attachment_review:Option<AttachmentReview>,
    caption_ticket:Option<CaptionTicket>,
    next_caption_request:u64,
    history_loading: bool,
    history_ticket:Option<discord_native_egui::worker::RestTicket>,
    deferred_fetch_channel:Option<String>,
    history_scope:Option<(String,u64)>,
    next_share_request:u64,
    /// A frame is accepted only for this exact signed announcement and UI
    /// request. Never infer it from a button click or channel presence.
    native_video_session:Option<discord_native_egui::native_media_runtime::MediaSessionKey>,
    native_video_mailbox:native_media_ui::NativeVideoMailbox,
    native_video_texture:native_media_ui::NativeVideoTexture,
    /// The viewer can expand a verified video locally without changing
    /// its authenticated stream, request, or relay lease.
    native_video_fullscreen:bool,
    native_last_video_at:Option<Instant>,
    // Rate-limits non-sensitive first-frame rejection diagnostics per UI.
    native_video_last_reject_report_at:Option<Instant>,
    /// Browser consent URL for a separately authenticated Native identity
    /// flow; correlation prevents showing it for an old account/voice channel.
    native_identity_flow:Option<(String,u64,u64,String,String)>,
    /// Explicit UI share/watch intent; a delayed OAuth result cannot reopen
    /// consent after StopShare, leave or a replaced account/voice session.
    native_identity_intent:Option<(String,u64,u64,String)>,
    history_request:Option<HistoryPageRequest>,
    history_cursor:Option<HistoryCursor>,
    next_history_request:u64,
    history_error:Option<&'static str>,
    qr: Option<qrcode::QrCode>,
    auth_pending: bool,
    login_cancel_pending: bool,
    login_cancel_memory_closed: bool,
    captcha_available: bool,
    last_qr_present: bool,
    startup_qr: login_flow::StartupQr,
    email_login:bool,
    credentials:credential_ui::Form,
    saved_account:Option<discord_native_egui::saved_account::SavedAccount>,
    saved_avatar:Option<egui::TextureHandle>,
    choose_saved:bool,
    saved_slot_available:bool,
    dm_view: bool,
    chat_controls: chat_ui::Controls,
    local_preferences: local_preferences::Runtime,
    avatar_cache:avatar_cache::AvatarCache,
    file_picker: Option<mpsc::Receiver<(String, u64, String, Result<Option<(Vec<PathBuf>,Vec<u64>)>, &'static str>, Option<discord_native_egui::message_actions::ReplyAttachmentTarget>, Option<String>)>>,
    diagnostic: Option<discord_native_egui::audio_diagnostic::Diagnostic>,
    protocol_load: Option<discord_native_egui::protocol_load::ProtocolLoad>,
    login: String,
    password: String,
    status: String,
    show_settings: bool,
    settings_tab: modal_ui::SettingsTab,
    worker: Option<discord_native_egui::worker::Worker>,
    audio_running: bool,
    capture_audio: bool,
    audio_control:std::sync::Arc<discord_native_egui::audio_control::Control>,
    mic_test:Option<discord_native_egui::audio_control::MicTest>,
    device_scan:Option<mpsc::Receiver<Result<discord_native_egui::audio_control::DeviceCatalog,discord_native_egui::audio_control::AudioError>>>,
    audio_save_at:Option<Instant>,
    audio_sync_pending:bool,
    voice_join_pending:bool,
    voice_clock:voice_clock::VoiceClock,
    voice_phase: discord_native_egui::voice::AudioSessionPhase,
    voice_activity: discord_native_egui::voice_activity::SpeechActivity,
    voice_failure: Option<discord_native_egui::voice_session::VoiceFailure>,
    frame_count: u64,
    ready: Option<Instant>,
    visual_ready: Option<Instant>,
    startup_reclaim_at: Option<Instant>,
    done: bool,
    screenshot_requested: bool,
    bootstrap: Bootstrap,
    bootstrap_rx: Option<mpsc::Receiver<bool>>,
    tray: Option<fastframe_tray::Tray>,
    hidden: bool,
    quit: bool,
}

fn style(ctx: &egui::Context) {
    let mut style = (*ctx.global_style()).clone();
    style.visuals = egui::Visuals::dark();
    style.visuals.override_text_color = Some(TEXT);
    style.visuals.panel_fill = CHAT;
    style.visuals.window_fill = CHANNELS;
    style.visuals.extreme_bg_color = RAIL;
    style.visuals.faint_bg_color = INPUT;
    style.visuals.selection.bg_fill = ACCENT;
    style.visuals.hyperlink_color = Color32::from_rgb(100, 180, 255);
    style.visuals.widgets.inactive.bg_fill = INPUT;
    style.visuals.widgets.inactive.weak_bg_fill = INPUT;
    style.visuals.widgets.hovered.bg_fill = Color32::from_rgb(65, 67, 74);
    style.visuals.widgets.active.bg_fill = ACCENT;
    style.spacing.item_spacing = Vec2::new(8., 8.);
    style.spacing.button_padding = Vec2::new(10., 7.);
    style
        .text_styles
        .insert(egui::TextStyle::Body, FontId::proportional(15.));
    style
        .text_styles
        .insert(egui::TextStyle::Button, FontId::proportional(15.));
    style
        .text_styles
        .insert(egui::TextStyle::Heading, FontId::proportional(23.));
    let rendering = fastframe_text::TextRendering {
        coverage: fastframe_text::Coverage::ThemeDefault,
        ..fastframe_text::TextRendering::platform_default()
    };
    rendering.apply_to_visuals(&mut style.visuals);
    let mut fonts = egui::FontDefinitions::default();
    login_ui::install_fonts(&mut fonts);
    render_quality::install_fallbacks(&mut fonts);
    rendering.apply_to(&mut fonts);
    ctx.set_fonts(fonts);
    ctx.set_theme(egui::ThemePreference::Dark);
    ctx.set_style_of(egui::Theme::Dark, style);
    ctx.options_mut(|options| options.reduce_texture_memory = true);
    egui_extras::install_image_loaders(ctx);
    fastframe_icons::install::<Icon>(ctx);
    fastframe_emoji::EmojiSetup::default()
        .system(false)
        .bundled(include_bytes!("../assets/fonts/NotoColorEmoji.ttf"))
        .install();
    std::thread::Builder::new()
        .name("emoji-font".into())
        .spawn(fastframe_emoji::warm_up)
        .expect("warm emoji font");
    ctx.add_plugin(fastframe_emoji::EmojiPlugin::default());
}

fn tray_icon(size: usize) -> Vec<u8> {
    let mut pixels = vec![0; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let i = (y * size + x) * 4;
            let inner = x > size / 5 && x < size * 4 / 5 && y > size / 3 && y < size * 2 / 3;
            pixels[i..i + 4].copy_from_slice(if inner {
                &[242, 243, 245, 255]
            } else {
                &[88, 101, 242, 255]
            });
        }
    }
    pixels
}

fn demo_direct_conversation(state:&mut AppState) {
    let friend=state.private_channels.iter().find(|c|c.id==state.selected_channel).and_then(|c|c.recipients.first()).cloned().unwrap_or_default();
    let me=state.user.clone();state.messages.clear();state.members=vec![friend.clone(),me.clone()];state.total_history=6;
    for (i,content) in ["Oi! Você conseguiu entrar?", "Sim! Agora vamos revisar a interface.", "Gostei da fonte e da organização das conversas.", "Estou conferindo os tamanhos da janela também.", "Combinado. Depois vemos os outros detalhes.", "Perfeito. Esta conversa é apenas uma demonstração offline."].iter().enumerate() {
        state.push_message(Message{interaction:Default::default(),pinned:false,id:format!("demo-dm-{i}"),channel_id:state.selected_channel.clone(),author:if i%2==0{friend.clone()}else{me.clone()},content:(*content).into(),timestamp:format!("2026-10-15T00:{:02}:00Z",12+i),attachments:vec![],embeds:vec![]});
    }
}

fn reference_fixture(state:&mut AppState,dm:bool) {
    use discord_native_egui::{model::{Channel,User,Attachment},message_visual::{Embed,EmbedField}};
    state.user.username="Alex".into();state.user.id=(1u64<<22).to_string();
    if let Some(friend)=state.private_channels.first_mut().and_then(|c|c.recipients.first_mut()){friend.id=(2u64<<22).to_string();}
    let base=state.guilds[0].clone();
    for (i,name) in ["Estúdio","Aurora","Café","Jogos","Música","Projetos","Ideias","Equipe","Clube","Design","Amigos","Oficina","Fotografia","Leitura","Núcleo","Lab"].into_iter().enumerate(){let mut g=base.clone();g.id=format!("{}",100+i);g.name=name.into();g.channels.clear();state.guilds.push(g);}
    state.guilds[0].name="Estúdio".into();
    // Synthetic preview opt-in: one banner-bearing server, others without.
    state.guilds[0].banner=Some("0123456789abcdef0123456789abcdef".into());
    state.guilds[0].channels=vec![Channel{id:"900".into(),kind:4,name:"── BOAS-VINDAS ──".into(),..Default::default()},Channel{id:"100".into(),guild_id:Some("10".into()),name:"💬｜bate-papo".into(),parent_id:Some("900".into()),kind:0,..Default::default()},Channel{id:"101".into(),guild_id:Some("10".into()),name:"📌｜projetos".into(),parent_id:Some("900".into()),kind:0,position:1,..Default::default()},Channel{id:"102".into(),guild_id:Some("10".into()),name:"avisos".into(),parent_id:Some("900".into()),kind:0,position:2,..Default::default()},Channel{id:"901".into(),kind:4,name:"Conversa e jogos".into(),position:3,..Default::default()},Channel{id:"103".into(),guild_id:Some("10".into()),name:"Sala de conversa".into(),parent_id:Some("901".into()),kind:2,..Default::default()},Channel{id:"104".into(),guild_id:Some("10".into()),name:"Pausa".into(),parent_id:Some("901".into()),kind:2,position:1,..Default::default()},Channel{id:"105".into(),guild_id:Some("10".into()),name:"Jogos".into(),parent_id:Some("901".into()),kind:2,position:2,..Default::default()}];
    for (i,name)in["Aurora","Estúdio","Nexus","Café virtual","Bia","Jardim","Ritmo","Equipe","Ateliê","Caderno","Theo","Lia"].into_iter().enumerate(){state.private_channels.push(Channel{id:format!("{}",500+i),kind:1,recipients:vec![User{id:format!("{}",((i+3)as u64)<<22),username:name.into(),..Default::default()}],..Default::default()});}
    state.messages.clear();state.selected_channel=if dm{"400"}else{"100"}.into();
    let author=if dm{state.user.clone()}else{User{id:"99".into(),username:"Ritmo".into(),bot:true,..Default::default()}};
    if dm{
        let files=["guia-do-projeto.pdf","ideias-e-referencias.pdf","anotacoes.pdf"].into_iter().enumerate().map(|(i,name)|Attachment{id:format!("{}",i+1),filename:name.into(),size:98765+i as u64*345,url:"demo://document".into()}).collect();
        state.push_message(Message{interaction:Default::default(),pinned:false,id:"ref-file".into(),channel_id:"400".into(),author:author.clone(),content:String::new(),timestamp:"2026-10-13T12:35:00Z".into(),attachments:files,embeds:vec![]});
        state.push_message(Message{interaction:Default::default(),pinned:false,id:"ref-images".into(),channel_id:"400".into(),author,timestamp:"2026-10-15T13:11:00Z".into(),attachments:(1..=4).map(|i|Attachment{id:format!("{}",10+i),filename:format!("quadro-{i}.png"),size:321000,url:format!("demo://image/{i}")}).collect(),..Default::default()});
    }else{
        for i in 0..5{let embed=if i==0{Embed{title:Some("Playlist adicionada".into()),fields:vec![EmbedField{name:"Playlist".into(),value:"Mix de demonstração — novas ideias".into(),inline:false},EmbedField{name:"Duração".into(),value:"02:42:06".into(),inline:true},EmbedField{name:"Faixas".into(),value:"25".into(),inline:true}],..Default::default()}}else{Embed{description:Some(format!("Reproduzindo **Música de exemplo {}** — atividade fictícia",i)),color:Some(if i==4{0xe64655}else{0x38383f}),..Default::default()}};
            state.push_message(Message{interaction:Default::default(),pinned:false,id:format!("ref-embed-{i}"),channel_id:"100".into(),author:author.clone(),content:if i==1{"Uma playlist de demonstração para conferir a apresentação das mensagens.".into()}else{String::new()},timestamp:format!("2026-10-13T20:{:02}:00Z",28+i*7),embeds:vec![embed],attachments:vec![]});
        }
        state.push_message(Message{interaction:Default::default(),pinned:false,id:"ref-final".into(),channel_id:"100".into(),author:User{id:"2".into(),username:"Marina".into(),..Default::default()},content:"Vamos conversar por aqui.".into(),timestamp:"2026-10-15T15:42:00Z".into(),..Default::default()});
    }
    state.social.remove_relationship("2");
    if let Some(peer)=state.private_channels.first().and_then(|c|c.recipients.first()).cloned(){
        state.social.upsert_relationship(discord_native_egui::social::Relationship{id:peer.id.clone(),kind:1,user:Some(peer.clone()),nickname:None});
        state.social.upsert_presence(discord_native_egui::social::Presence{user_id:Some(peer.id),status:discord_native_egui::social::Status::Online,..Default::default()});
    }
    state.total_history=state.messages.len();
}

fn message_actions_fixture(state:&mut AppState,controls:&mut chat_ui::Controls,mode:&str) {
    use discord_native_egui::message_actions::{Emoji,MessageMeta,MessageReference,Reaction,ReplyPreview};
    state.select_channel("100".into());
    state.user.id="1".into();state.user.username="Alex".into();
    let peer=discord_native_egui::model::User{id:"2".into(),username:"Marina".into(),..Default::default()};
    let original=Message{id:"200".into(),channel_id:"100".into(),author:peer.clone(),content:"Podemos reunir as ideias por aqui? Assim fica mais fácil acompanhar as novidades.".into(),timestamp:"2026-10-16T12:30:00Z".into(),..Default::default()};
    state.push_message(original.clone());
    state.push_message(Message{id:"201".into(),channel_id:"100".into(),author:state.user.clone(),content:"Combinado! Vou compartilhar o próximo passo com o grupo. 👋".into(),timestamp:"2026-10-16T12:32:00Z".into(),interaction:MessageMeta{
        edited_timestamp:Some("2026-10-16T12:33:00Z".into()),message_reference:Some(MessageReference{message_id:Some("200".into()),channel_id:Some("100".into()),..Default::default()}),
        referenced_message:Some(Some(ReplyPreview{id:original.id,author:peer,content:original.content})),
        reactions:vec![Reaction{emoji:Emoji::unicode("👍"),count:3,me:true},Reaction{emoji:Emoji::unicode("❤️"),count:2,me:false}],..Default::default()
    },..Default::default()});
    state.total_history=state.messages.len();
    let target=("100".into(),"201".into());
    match mode {
        "reply"=>controls.reply_to=Some(("100".into(),"200".into())),
        "edit-message"=>controls.edit_message=Some(chat_ui::EditDraft{channel:target.0,message:target.1,content:"Combinado! Vou compartilhar o próximo passo com o grupo. 👋".into()}),
        "delete-message"=>controls.delete_message=Some(target),
        "reactions"=>{controls.reaction_picker=Some(target);controls.reaction_anchor=Some(egui::Rect::from_min_size(egui::pos2(710.,420.),Vec2::splat(28.)));},
        "message-actions"=>controls.message_menu=Some(chat_ui::MessageMenu{channel:target.0,message:target.1,anchor:egui::Rect::from_min_size(egui::pos2(970.,405.),Vec2::splat(28.))}),
        _=>{},
    }
}

fn forward_preview_fixture(state:&mut AppState,mode:&str)->Option<forward_review::Review>{
        let mut forward_review=None;
        if matches!(Some(mode),Some("forward-review"|"forward-error"|"forward-message")){
            state.user.id="1".into();state.user.username="Alex".into();
            let mut source:Message=serde_json::from_value(serde_json::json!({"id":"990000","channel_id":state.selected_channel,
                "type":0,"author":{"id":"2","username":"Marina"},"content":"Podemos compartilhar o planejamento com a equipe?",
                "timestamp":"2026-10-18T00:00:00Z"})).expect("synthetic source");
            source.channel_id=state.selected_channel.clone();
            assert!(state.push_message(source));
            if Some(mode)==Some("forward-message"){
                let message:Message=serde_json::from_value(serde_json::json!({"id":"990001","channel_id":state.selected_channel,
                    "type":0,"author":{"id":"1","username":"Alex"},"content":"","timestamp":"2026-10-18T00:01:00Z",
                    "message_reference":{"type":1,"channel_id":state.selected_channel,"message_id":"990000"},
                    "message_snapshots":[{"message":{"type":0,"content":"**Planejamento da equipe**\nRevisar a proposta e compartilhar os próximos passos. Este conteúdo é uma demonstração local.",
                        "timestamp":"2026-10-18T00:00:00Z"}}]})).expect("synthetic forward");
                assert!(state.push_message(message));
            }else{
                let source=state.messages.iter().find(|m|m.id=="990000").unwrap();
                let target=discord_native_egui::message_actions::ForwardTarget{channel:source.channel_id.clone(),message:source.id.clone()};
                let allowed=discord_native_egui::permissions::Decision::Allowed;
                let scope=forward_review::Scope{account:state.user.id.clone(),epoch:1};
                let observation=forward_review::Observation{target:&target,revision:source.interaction.revision,shape:forward_shape(source),view:allowed,read_history:allowed};
                let mut review=forward_review::Review::new(scope.clone(),&observation,"Marina: Podemos compartilhar o planejamento com a equipe?").unwrap();
                let items=forward_destinations(&state,"",true);
                let destination=items.iter().find(|d|d.channel!=target.channel).or(items.first()).map(|d|d.channel.clone());
                review.destinations(items,true).unwrap();
                if let Some(id)=destination{
                    review.select(&id).unwrap();
                    if Some(mode)==Some("forward-error"){
                        let destination=forward_destination(&state,&id,true).unwrap();
                        let dispatch=review.confirm(&scope,&observation,Some(&destination),1).unwrap();
                        review.finish(&dispatch.ticket,&scope,Err(()));
                    }
                }
                forward_review=Some(review);
            }
            state.total_history=state.messages.len();
        }
        forward_review
}

impl NativeApp {
    fn new(cc: &eframe::CreationContext<'_>, options: Options) -> Self {
        style(&cc.egui_ctx);
        let demo = options.demo || options.preview_chat.is_some();
        let mut bootstrap_rx = None;
        let bootstrap = if options.public_bootstrap {
            let (tx, rx) = mpsc::sync_channel(1);
            bootstrap_rx = Some(rx);
            let ctx = cc.egui_ctx.clone();
            std::thread::Builder::new()
                .name("public-discovery".into())
                .spawn(move || {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build();
                    let result = runtime
                        .map(|rt| {
                            rt.block_on(async {
                                let Ok(client) = reqwest::Client::builder()
                                    .timeout(Duration::from_secs(8))
                                    .redirect(reqwest::redirect::Policy::none())
                                    .build()
                                else {
                                    return false;
                                };
                                let Ok(mut response) = client
                                    .get("https://discord.com/api/v10/gateway")
                                    .send()
                                    .await
                                else {
                                    return false;
                                };
                                if !response.status().is_success() {
                                    return false;
                                }
                                let mut bytes = Vec::new();
                                while let Ok(Some(chunk)) = response.chunk().await {
                                    if bytes.len() + chunk.len() > 4096 {
                                        return false;
                                    }
                                    bytes.extend_from_slice(&chunk);
                                }
                                let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes)
                                else {
                                    return false;
                                };
                                value
                                    .get("url")
                                    .and_then(|v| v.as_str())
                                    .is_some_and(|u| u == "wss://gateway.discord.gg")
                            })
                        })
                        .unwrap_or(false);
                    let _ = tx.send(result);
                    ctx.request_repaint();
                })
                .expect("create discovery worker");
            Bootstrap::Pending
        } else {
            Bootstrap::Offline
        };
        let tray = if options.tray {
            let ctx = cc.egui_ctx.clone();
            fastframe_tray::Tray::spawn(
                fastframe_tray::Config {
                    id: "discord-native-research",
                    title: "DiscoFast".into(),
                    icon: tray_icon,
                    template_icon: None,
                    themed_icon: false,
                    menu_on_click: false,
                    menu: vec![
                        fastframe_tray::MenuItem::action("show", "Mostrar / ocultar"),
                        fastframe_tray::MenuItem::Separator,
                        fastframe_tray::MenuItem::action("quit", "Sair"),
                    ],
                },
                move || ctx.request_repaint(),
            )
        } else {
            None
        };
        let diagnostic = if options.test_audio_devices {
            let ctx = cc.egui_ctx.clone();
            discord_native_egui::audio_diagnostic::Diagnostic::start(move || ctx.request_repaint())
                .ok()
        } else {
            None
        };
        let mut state = if demo {
            AppState::demo()
        } else {
            AppState::default()
        };
        let protocol_load = if options.protocol_load {
            if discord_native_egui::protocol_load::apply_metadata(&mut state).is_err() {
                eprintln!("OFFLINE_PROTOCOL_SCHEMA_FAILED");
                std::process::exit(2);
            }
            if discord_native_egui::social::load_offline_fixture(&mut state).is_err(){
                eprintln!("OFFLINE_SOCIAL_LOAD_FAILED");std::process::exit(2);
            }
            match discord_native_egui::protocol_load::ProtocolLoad::new() {
                Ok(load) => Some(load),
                Err(_) => {
                    eprintln!("OFFLINE_PROTOCOL_LOAD_FAILED");
                    std::process::exit(2);
                }
            }
        } else {
            None
        };
        if let Some(mode @ ("permissions"|"permissions-readonly"|"permissions-unknown"))=options.preview_chat.as_deref(){
            let fixture=serde_json::json!({"id":"10","name":"Permissões · demonstração","owner_id":"99","roles":[{"id":"10","permissions":"1166336"},{"id":"20","permissions":"1024"}],"members":[{"user":{"id":"1","username":"Isaque (demo)"},"roles":["20"],"communication_disabled_until":null}],"channels":[
                {"id":"100","type":0,"name":"equipe-privada","permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"1024"},{"id":"20","type":0,"allow":"1024","deny":"0"}]},
                {"id":"101","type":0,"name":"somente-leitura","permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"2048"}]},
                {"id":"102","type":0,"name":"aguardando-permissões"},
                {"id":"103","type":2,"name":"Conversa de voz","permission_overwrites":[]}
            ]});
            let guild=serde_json::from_value(fixture).expect("synthetic permission fixture");
            state.apply_gateway(discord_native_egui::protocol::GatewayEvent::GuildCreate(guild));
            state.select_channel(match mode{"permissions-readonly"=>"101","permissions-unknown"=>"102",_=>"100"}.into());
            state.load_demo_page(10_000-MESSAGE_LIMIT);
        }
        // Start with the channel canvas fully visible, as in the server
        // reference. The Members header action opens the actual member rail.
        let mut chat_controls = chat_ui::Controls { show_members: false, show_profile:true,friends_view:true, ..Default::default() };
        if matches!(options.preview_chat.as_deref(),Some("members"|"member-profile"|"members-compact"|"members-empty")) {
            chat_controls.show_members=true;
            member_directory_fixture(&mut state);
            if options.preview_chat.as_deref()==Some("members-empty"){state.directory=Default::default();}
            if options.preview_chat.as_deref()==Some("members-compact"){chat_controls.members_open=true;}
            if options.preview_chat.as_deref()==Some("member-profile"){chat_controls.guild_profile=Some(("10".into(),"2".into()));chat_controls.profile_open=true;}
        }
        if matches!(options.preview_chat.as_deref(),Some("channel-create"|"channel-edit"|"channel-topic"|"channel-voice-settings"|"channel-settings-error"|"channel-admin-error"|"channel-category")) {
            member_directory_fixture(&mut state);
            if let Some(guild)=state.guilds.first_mut(){guild.access.owner_id=state.user.id.parse().ok();}
            for data in [r#"{"id":"101","guild_id":"10","type":4,"name":"Projetos","permission_overwrites":[]}"#,r#"{"id":"102","guild_id":"10","type":2,"name":"Encontro","parent_id":"101","permission_overwrites":[]}"#] {
                state.apply_gateway(discord_native_egui::protocol::GatewayEvent::ChannelUpsert(serde_json::from_str(data).expect("synthetic admin channel")));
            }
            if let Some(guild)=state.guilds.first_mut(){for c in &mut guild.channels {
                if c.kind==0{c.topic=Some("Planejamento e ideias da comunidade.".into());c.rate_limit_per_user=Some(0);}
                if c.kind==2{c.bitrate=Some(64000);c.user_limit=Some(0);c.rate_limit_per_user=Some(0);}
            }}
            let guild=state.guilds.first().unwrap();
            let voice=options.preview_chat.as_deref()==Some("channel-voice-settings");
            let channel=guild.channels.iter().find(|c|c.kind==if voice{2}else{0}).unwrap();
            let editing=matches!(options.preview_chat.as_deref(),Some("channel-edit"|"channel-topic"|"channel-voice-settings"|"channel-settings-error"));
            chat_controls.channel_admin=Some(chat_ui::ChannelAdminDraft{account:state.user.id.clone(),guild:guild.id.clone(),channel:editing.then(||channel.id.clone()),kind:if voice{2}else if options.preview_chat.as_deref()==Some("channel-category"){4}else{0},name:if editing{channel.name.clone()}else{"novo-canal".into()},original:if editing{channel.name.clone()}else{String::new()},parent:None,confirmed:false,pending:None,error:(options.preview_chat.as_deref()==Some("channel-admin-error")).then_some("Não foi possível confirmar a alteração. Confira a lista de canais antes de tentar novamente."),accepted:false,setting:Default::default()});
            if let Some(draft)=chat_controls.channel_admin.as_mut(){
                use discord_native_egui::channel_settings::Setting;
                draft.setting.chosen=match options.preview_chat.as_deref(){
                    Some("channel-topic")=>Some(Setting::Topic(Some("Planejamento e ideias da comunidade.".into()))),
                    Some("channel-voice-settings")=>Some(Setting::UserLimit(12)),
                    Some("channel-settings-error")=>Some(Setting::Slowmode(30)),_=>None,
                };
                if options.preview_chat.as_deref()==Some("channel-settings-error"){
                    draft.error=Some("Não foi possível confirmar. Confira o canal antes de tentar novamente.");
                }
            }
        }
        if matches!(options.preview_chat.as_deref(),Some("invite"|"invite-preview"|"invite-preview-error")) {
            let mut dialog=chat_ui::InviteDialog::new();dialog.change_input("https://discord.gg/exemplo-local");
            if options.preview_chat.as_deref()!=Some("invite") {
                let request=dialog.preview_fixture_request();
                let result=if options.preview_chat.as_deref()==Some("invite-preview-error") {
                    Err(discord_native_egui::invite_model::PreviewError::InvalidOrExpired)
                }else{Ok(discord_native_egui::invite_model::Preview{
                    code:discord_native_egui::invite_model::parse_invite("exemplo-local").expect("synthetic code"),
                    guild_id:99,guild_name:"Comunidade de demonstração".into(),approximate_members:Some(128),guild_invite:true,
                })};
                if let Some(request)=request{dialog.receive_preview(request,result);}
            }
            chat_controls.invite_dialog=Some(dialog);
        }
        let dm_view = matches!(options.preview_chat.as_deref(),Some("dm"|"dm-reference"|"friends"|"friends-quiet"|"profile"|"image-preview"));
        if dm_view {
            state.select_channel("400".into());
            demo_direct_conversation(&mut state);
            chat_controls.friends_view=matches!(options.preview_chat.as_deref(),Some("friends"|"friends-quiet"));
        }
        if matches!(options.preview_chat.as_deref(),Some("friends"|"friends-quiet"|"server-reference"|"entry-motion"|"dm-reference"|"image-preview"|"voice"|"voice-stage"|"voice-error"|"voice-dave-wait"|"voice-dave-recovery")) {
            reference_fixture(&mut state,matches!(options.preview_chat.as_deref(),Some("dm-reference"|"image-preview")));
            chat_controls.reference_fixture=true;
            chat_controls.entry_motion_preview=options.preview_chat.as_deref()==Some("entry-motion");
            if options.preview_chat.as_deref()==Some("friends-quiet") {
                state.social.relationships_received=true;
                state.social.relationships.clear();
            }
            chat_controls.preview_voice=matches!(options.preview_chat.as_deref(),Some("voice"|"voice-stage"|"dm-reference"|"voice-dave-wait"|"voice-dave-recovery"));
            if chat_controls.preview_voice {
                if let Some(channel) = state.guilds.first().and_then(|g| g.channels.iter().find(|c| c.kind == 2)) {
                    state.voice = Some(discord_native_egui::model::VoiceState {
                        user_id: state.user.id.clone(), channel_id: Some(channel.id.clone()),
                        guild_id: channel.guild_id.clone(), ..Default::default()
                    });
                    if options.preview_chat.as_deref()==Some("voice-stage") {
                        chat_controls.voice_stage_channel = Some(channel.id.clone());
                        chat_controls.audio_preview.settings.muted = true;
                        if let Some(own) = state.voice.as_mut() {
                            own.self_mute = Some(true);
                        }
                    }
                }
            }
        }
        if options.preview_chat.as_deref()==Some("server-menu") {
            chat_controls.reference_fixture=true;
            chat_controls.guild_menu=Some(egui::Rect::from_min_size(
                egui::pos2(80.,40.5),egui::Vec2::new(287.,32.)));
        }
        if matches!(options.preview_chat.as_deref(),Some("voice"|"voice-stage"|"voice-dave-wait"|"voice-dave-recovery")) {
            if let Some(own)=state.voice.clone(){
                state.apply_gateway(discord_native_egui::protocol::GatewayEvent::VoiceStateUpdate(own.clone()));
                state.apply_gateway(discord_native_egui::protocol::GatewayEvent::VoiceStateUpdate(discord_native_egui::model::VoiceState{
                    user_id:"2".into(),member:Some(discord_native_egui::model::VoiceMember{user:Some(discord_native_egui::model::User{id:"2".into(),username:"Marina".into(),..Default::default()}),..Default::default()}),
                    guild_id:own.guild_id.clone(),channel_id:own.channel_id.clone(),self_mute:Some(true),self_deaf:Some(false),..Default::default()
                }));
                if options.preview_chat.as_deref()==Some("voice") {
                    state.apply_gateway(discord_native_egui::protocol::GatewayEvent::VoiceStateUpdate(discord_native_egui::model::VoiceState{
                        user_id:"3".into(),member:Some(discord_native_egui::model::VoiceMember{user:Some(discord_native_egui::model::User{id:"3".into(),username:"Participante de demonstração com nome longo".into(),..Default::default()}),..Default::default()}),
                        guild_id:own.guild_id,channel_id:own.channel_id,self_mute:Some(true),self_deaf:Some(true),..Default::default()
                    }));
                }
            }
        }
        if matches!(options.preview_chat.as_deref(), Some("empty" | "loading")) {
            state.messages.clear(); state.members.clear();
        }
        if options.preview_chat.as_deref() == Some("search") { chat_controls.message_search = "projetos".into(); }
        if options.preview_chat.as_deref()==Some("search-long") {
            // Offline visual fixture only: the long query and author remain
            // inside the received 512-message window; no roster is implied.
            let query="Proposta sintética para revisão de projetos e documentação com caracteres UTF-8: café 🌿";
            chat_controls.message_search=query.into();
            if let Some(message)=state.messages.front_mut() {
                message.author.username="Remetente recebido com nome propositalmente longo para testar corte no painel da conversa".into();
                message.content=format!("{query}. Conferir navegação entre resultados locais sem perder o contexto.");
            }
        }
        if options.preview_chat.as_deref()==Some("pins") {
            chat_controls.pins_open=true;
            let channel=state.selected_channel.clone();let generation=state.pins.start(channel.clone());
            let items=state.messages.iter().take(3).map(|m|{let mut message=m.clone();message.pinned=true;discord_native_egui::social::PinItem{pinned_at:message.timestamp.clone(),message}}).collect();
            state.pins.finish(&channel,generation,Ok(discord_native_egui::social::PinPage{items,has_more:true}));
        }
        if options.preview_chat.as_deref()==Some("profile"){chat_controls.profile_open=true;}
        if options.preview_chat.as_deref()==Some("shortcuts"){chat_controls.shortcuts_open=true;}
        if options.preview_chat.as_deref()==Some("image-preview"){chat_controls.image_preview=Some(("400".into(),"ref-images".into(),"11".into()));}
        if options.preview_chat.as_deref()==Some("composer-menu"){
            chat_controls.quick_menu=Some(modal_ui::OpenMenu{kind:modal_ui::Menu::Composer,anchor:egui::Rect::from_min_size(egui::pos2(350.,720.),Vec2::splat(32.)),sub:0});
        }
        if options.preview_chat.as_deref()==Some("message") {
            if let Some(msg)=state.messages.back_mut(){msg.content="Esta é uma mensagem sintética longa para conferir a leitura completa com teclado e seleção de texto.\n\nO histórico permanece limitado e virtualizado. Esta janela permite ler todos os parágrafos sem depender de passar o mouse por cima da mensagem.\n\nNenhuma conta ou mensagem real foi usada nesta prévia.".into();chat_controls.open_message=Some(msg.id.clone());}
        }
        if let Some(mode @ ("reply"|"edit-message"|"delete-message"|"reactions"|"message-actions"))=options.preview_chat.as_deref(){message_actions_fixture(&mut state,&mut chat_controls,mode);}
        let preview_voice_phase = match options.preview_chat.as_deref() {
            Some("voice-dave-wait" | "voice-dave-recovery") => {
                use discord_native_egui::voice::{AudioSessionPhase, DaveProgress, DaveWait};
                let recovery = options.preview_chat.as_deref() == Some("voice-dave-recovery");
                AudioSessionPhase::AwaitingKeys {
                    stage: if recovery { DaveWait::WelcomeRecovery } else { DaveWait::Group },
                    devices_open: false,
                    progress: DaveProgress {
                        key_packages_sent: if recovery { 2 } else { 1 },
                        external_senders_received: 1,
                        welcomes_received: u16::from(recovery), recoveries: u16::from(recovery),
                        last_rejected_opcode: recovery.then_some(30),
                        last_recovery_code: recovery.then_some("dave_native_operation"),
                        ..Default::default()
                    },
                }
            }
            _ => discord_native_egui::voice::AudioSessionPhase::Idle,
        };
        let initial_status=if options.preview_chat.as_deref()==Some("error"){ "Não foi possível enviar a mensagem de demonstração. O rascunho foi preservado. Confira a conexão e tente novamente quando estiver disponível; nenhuma tentativa automática foi feita." }else{""}.to_string();
        let initial_status = if let discord_native_egui::voice::AudioSessionPhase::AwaitingKeys { stage, progress, .. } = preview_voice_phase {
            format!("{}\n{}", stage.message(), progress.ui_message())
        } else { initial_status };
        let preview_loading = options.preview_chat.as_deref() == Some("loading");
        let preview_voice_failure = (options.preview_chat.as_deref() == Some("voice-error"))
            .then(|| discord_native_egui::voice_session::SessionError::Upgrade(403).diagnostic());
        let preview_speech = options.preview_chat.as_deref() == Some("voice");
        chat_controls.preview_speech = preview_speech;
        let voice_activity = if preview_speech {
            state.voice.as_ref().and_then(|v| v.channel_id.as_ref()).and_then(|id| id.parse().ok())
                .map(|channel| discord_native_egui::voice_activity::SpeechActivity::offline_preview(channel, &[state.user.id.parse().unwrap_or(0), 2]))
                .unwrap_or_default()
        } else { Default::default() };
        let chooser_preview=matches!(options.preview_login.as_deref(),Some("accounts"|"account-busy"|"account-error"));
        let saved_account=if chooser_preview{
            discord_native_egui::saved_account::SavedAccount::from_user(&discord_native_egui::model::User{id:"200".into(),username:"Conta de exemplo".into(),..Default::default()}).ok()
        }else{discord_native_egui::saved_account::load_display(options.live&&!options.benchmark&&options.screenshot.is_none()&&options.preview_login.is_none()&&options.preview_chat.is_none())};
        let saved_avatar=saved_account.as_ref().and_then(|profile|profile.avatar()).map(|rgba|cc.egui_ctx.load_texture("saved-account-avatar",egui::ColorImage::from_rgba_unmultiplied([40,40],&rgba),egui::TextureOptions::LINEAR));
        let saved_slot_available=options.live||chooser_preview;
        let choose_saved=saved_account.is_some();
        let audio_settings=discord_native_egui::audio_control::load_preferences(options.live&&!options.benchmark&&options.screenshot.is_none()&&options.preview_login.is_none()&&options.preview_chat.is_none());
        let capture_audio=if options.live{!audio_settings.muted&&!audio_settings.deafened}else{preview_speech};
        chat_controls.audio_preview.settings=audio_settings.clone();
        let audio_control=std::sync::Arc::new(discord_native_egui::audio_control::Control::new(audio_settings));
        let preview_audio=matches!(options.preview_chat.as_deref(),Some("audio-settings"|"audio-processing"|"audio-error"));
        if options.preview_chat.as_deref()==Some("audio-error"){chat_controls.audio_preview.error=Some("Não foi possível carregar a lista de dispositivos. Abra o seletor para tentar novamente.");}
        // Display-only fixtures. No stream, scan, worker or telemetry is fabricated.
        if preview_audio || options.preview_chat.as_deref()==Some("audio-devices"){
            use discord_native_egui::audio_control::DeviceInfo;
            chat_controls.audio_preview.devices.inputs=vec![
                DeviceInfo{id:"alsa:plughw:CARD=Studio,DEV=0".into(),name:"Microfone USB".into()},
                DeviceInfo{id:"alsa:hw:CARD=Studio,DEV=0".into(),name:"Microfone USB".into()},
                DeviceInfo{id:"alsa:front:CARD=Studio,DEV=0".into(),name:"Microfone USB".into()},
                DeviceInfo{id:"alsa:sysdefault:CARD=Studio".into(),name:"Microfone USB".into()},
                DeviceInfo{id:"alsa:pulse".into(),name:"PulseAudio Sound Server".into()},
                DeviceInfo{id:"alsa:plughw:CARD=Headset,DEV=0".into(),name:"Headset USB".into()},
            ];
            chat_controls.audio_preview.settings.input_device=Some("alsa:plughw:CARD=Studio,DEV=0".into());
            chat_controls.audio_preview.settings.set_profile(discord_native_egui::audio_control::InputProfile::Isolation);
        }
        if options.preview_chat.as_deref()==Some("audio-devices"){
            chat_controls.quick_menu=Some(modal_ui::OpenMenu{kind:modal_ui::Menu::Input,anchor:egui::Rect::from_min_size(egui::pos2(172.,options.preview_size.map_or(720.,|size|size[1]-40.)),Vec2::new(48.,30.)),sub:1});
        }
        let preview_account=options.preview_chat.as_deref()==Some("account-settings");
        let preview_settings=preview_account||matches!(options.preview_chat.as_deref(),
            Some("appearance-settings"|"accessibility-settings"|"notifications-settings"));
        let preview_settings_tab=match options.preview_chat.as_deref() {
            Some("account-settings")=>modal_ui::SettingsTab::Account,
            Some("appearance-settings")=>modal_ui::SettingsTab::Appearance,
            Some("accessibility-settings")=>modal_ui::SettingsTab::Accessibility,
            Some("notifications-settings")=>modal_ui::SettingsTab::Notifications,
            _=>modal_ui::SettingsTab::Voice,
        };
        let mut local_preferences=local_preferences::Runtime::new(local_preferences::Access::for_process(
            options.allow_local_preferences()
        ));
        if let Some(zoom)=options.preview_zoom {
            // Preview is always Access::Isolated: update the displayed setting
            // and the actual zoom together, without profile writes.
            local_preferences.set_ui_zoom_percent(zoom);
        }
        chat_controls.reduce_motion=local_preferences.preferences.reduce_motion;
        cc.egui_ctx.set_zoom_factor(local_preferences.preferences.ui_zoom_percent as f32 / 100.);
        if options.preview_chat.as_deref()==Some("composer-emoji") {
            let size=options.preview_size.unwrap_or([1100.,760.]);
            chat_controls.composer_emoji=Some(egui::Rect::from_min_size(egui::pos2(size[0]-92.,size[1]-50.),Vec2::splat(30.)));
            chat_controls.composer_scope=Some((state.user.id.clone(),state.selected_channel.clone()));
        }
        let composer=if options.preview_chat.as_deref()==Some("composer-multiline") {"Primeira linha de demonstração.\nSegunda linha com emoji 🦀 e texto maior para conferir a quebra automática sem perder o rascunho.\nShift+Enter quebra a linha; Enter envia quando solicitado.".into()}else{String::new()};
        let composer_drafts=composer_drafts::Drafts::new(state.user.id.clone(),state.selected_channel.clone());
        // Synthetic demo records are full local fixtures, not observed wire data.
        if demo{for message in &mut state.messages{message.interaction.forward_kind=Some(0);}}
        let forward_review=options.preview_chat.as_deref().and_then(|mode|forward_preview_fixture(&mut state,mode));
        let attachment_review=matches!(options.preview_chat.as_deref(),Some("attachment-review"|"attachment-reply-review"|"attachment-reply-error")).then(||AttachmentReview{
            account:state.user.id.clone(),epoch:1,channel:state.selected_channel.clone(),
            paths:vec![PathBuf::from("imagem-de-demonstracao.png")],sizes:vec![200*1024],
            caption:"Legenda de demonstração, enviada com o arquivo em uma única mensagem.".into(),
            reply:(options.preview_chat.as_deref()!=Some("attachment-review")).then(||discord_native_egui::message_actions::ReplyAttachmentTarget{channel:state.selected_channel.clone(),message:"200".into()}),
            reply_preview:Some("Marina: Podemos compartilhar o arquivo atualizado nesta conversa?".into()),
            error:(options.preview_chat.as_deref()==Some("attachment-reply-error")).then_some("Envio não confirmado. Confira a conversa antes de tentar novamente."),
        });
        Self {
            saved_account,saved_avatar,choose_saved,saved_slot_available,
            qr: None,
            auth_pending: false,
            login_cancel_pending: false,
            login_cancel_memory_closed: false,
            captcha_available: false,
            last_qr_present: false,
            startup_qr:Default::default(),
            email_login:false,credentials:Default::default(),
            dm_view,
            chat_controls,
            local_preferences,
            avatar_cache:Default::default(),
            file_picker: None,
            diagnostic,
            protocol_load,
            options,
            state,
            demo,
            composer,
            composer_drafts,
            pending_send: None,forward_review,forward_pending:None,
            next_rest_request:0,
            upload_ticket:None,
            pending_message_action:None,
            pending_dm:None,pending_pins:None,
            upload_pending_channel: None,
            attachment_review,caption_ticket:None,next_caption_request:0,
            history_loading: preview_loading,
            history_ticket:None,deferred_fetch_channel:None,
            history_scope:None,history_request:None,history_cursor:None,next_history_request:0,history_error:None,
            next_share_request:0,
            native_video_session:None,
            native_video_mailbox:native_media_ui::NativeVideoMailbox::new(cc.egui_ctx.clone()),
            native_video_texture:native_media_ui::NativeVideoTexture::default(),
            native_video_fullscreen:false,
            native_last_video_at:None,
            native_video_last_reject_report_at:None,
            native_identity_flow:None,
            native_identity_intent:None,
            login: String::new(),
            password: String::new(),
            status: initial_status,
            show_settings: preview_audio || preview_settings,
            settings_tab: preview_settings_tab,
            worker: None,
            audio_running: false,
            capture_audio,
            audio_control,mic_test:None,device_scan:None,audio_save_at:None,audio_sync_pending:false,voice_join_pending:false,voice_clock:Default::default(),
            voice_phase: preview_voice_phase,
            voice_activity,
            voice_failure: preview_voice_failure,
            frame_count: 0,
            ready: None,
            visual_ready: None,
            startup_reclaim_at: Some(Instant::now() + Duration::from_secs(2)),
            done: false,
            screenshot_requested: false,
            bootstrap,
            bootstrap_rx,
            tray,
            hidden: false,
            quit: false,
        }
    }
    fn submit(
        &mut self,
        ctx: &egui::Context,
        command: discord_native_egui::worker::Command,
    ) -> bool {
        if !discord_native_egui::presentation::command_allowed(
            self.demo || self.options.preview_login.is_some(),
            self.options.live
                || self.options.local_server.is_some()
                || self.options.local_voice.is_some(),
            &command,
        ) {
            self.status="Este modo não permite comandos de rede ou dispositivos. Use um teste local explícito.".into();
            return false;
        }
        let access=discord_native_egui::access::command_decision(&self.state,&command);
        if !access.is_allowed(){
            self.status=if access==discord_native_egui::permissions::Decision::Denied {"Você não tem permissão para esta ação neste canal."} else {"As permissões deste canal ainda não foram recebidas. Aguarde a atualização do servidor."}.into();
            return false;
        }
        if self.worker.is_none() {
            let wake = ctx.clone();
            self.worker = Some(discord_native_egui::worker::Worker::with_audio_control(self.audio_control.clone(),move || {
                wake.request_repaint()
            }));
        }
        if !self.worker.as_ref().unwrap().submit(command) {
            self.status = "Fila de trabalho cheia; tente novamente.".into();
            return false;
        }
        true
    }
    fn restore_composer_draft(&mut self, draft:composer_drafts::Draft) {
        self.composer=draft.text;
        self.chat_controls.reply_to=draft.reply;
        self.chat_controls.edit_message=draft.edit;
        self.chat_controls.edit_focus=self.chat_controls.edit_message.as_ref().map(|d|(d.channel.clone(),d.message.clone()));
    }
    fn sync_composer_scope(&mut self) {
        let changed=self.composer_drafts.account(&self.state.user.id);
        if changed||!self.composer_drafts.matches(&self.state.user.id,&self.state.selected_channel) {
            let draft=self.composer_drafts.select(&self.state.selected_channel);
            self.restore_composer_draft(draft);
        }
    }
    fn save_composer_draft(&mut self)->bool {
        self.sync_composer_scope();
        let draft=composer_drafts::Draft{text:self.composer.clone(),reply:self.chat_controls.reply_to.clone(),edit:self.chat_controls.edit_message.clone()};
        if let Err(reason)=self.composer_drafts.save(draft) {
            self.restore_composer_draft(self.composer_drafts.current());
            self.status=reason.into();false
        }else{true}
    }
    fn reset_composer(&mut self) {
        self.voice_clock.clear();
        self.revoke_native_video();
        self.chat_controls.channel_admin=None;self.chat_controls.invite_dialog=None;
        self.composer.clear();self.composer_drafts.reset();
        self.chat_controls.reply_to=None;self.chat_controls.edit_message=None;
        self.chat_controls.composer_cursor=None;self.chat_controls.composer_emoji=None;
        self.pending_send=None;self.pending_message_action=None;
        self.pending_dm=None;self.pending_pins=None;self.chat_controls.opening_dm=false;
        self.upload_ticket=None;
        self.upload_pending_channel=None;self.file_picker=None;self.history_loading=false;
        self.history_ticket=None;self.deferred_fetch_channel=None;
        self.attachment_review=None;self.caption_ticket=None;
        self.history_scope=None;self.forward_review=None;self.forward_pending=None;self.chat_controls.forward_message=None;self.history_request=None;self.history_cursor=None;self.history_error=None;
        self.chat_controls.history_ready=false;self.chat_controls.history_busy=false;self.chat_controls.history_end=false;
    }
    fn set_native_video_fullscreen(&mut self, fullscreen:bool) {
        if self.native_video_fullscreen!=fullscreen {
            self.native_video_fullscreen=fullscreen;
            self.native_video_mailbox.set_presentation_fullscreen(fullscreen);
        }
    }
    /// An old codec worker cannot resurrect pixels from a previous call.
    fn revoke_native_video(&mut self) {
        self.set_native_video_fullscreen(false);
        self.native_video_session=None;
        self.native_last_video_at=None;
        self.native_video_last_reject_report_at=None;
        self.native_video_mailbox.reset_session(None);
        self.native_video_texture.clear();
    }
    fn finish_message_action(&mut self, channel:&str, action:&discord_native_egui::message_actions::MessageAction) {
        self.composer_drafts.confirm(channel,action);
        if self.composer_drafts.channel()!=channel{return;}
        use discord_native_egui::message_actions::MessageAction as A;
        match action {
            A::Reply{message,content}=>{
                // An HTTP receipt belongs to the submitted draft. A user may
                // have rewritten it or chosen a different reply target while
                // the request was pending; never clear that newer intent.
                if self.composer==*content && self.chat_controls.reply_to.as_ref()
                    .is_some_and(|(c,id)|c==channel&&id==message) {
                    self.composer.clear();
                    self.chat_controls.reply_to=None;
                    self.chat_controls.resume_composer=true;
                }
            }
            A::Edit{message,content}=>{
                if self.chat_controls.edit_message.as_ref().is_some_and(|draft|
                    draft.channel==channel && &draft.message==message && &draft.content==content) {
                    self.chat_controls.edit_message=None;
                }
            }
            A::Delete{message}=>{
                if self.chat_controls.delete_message.as_ref().is_some_and(|(_,id)|id==message){self.chat_controls.delete_message=None;}
                if self.chat_controls.reply_to.as_ref().is_some_and(|(_,id)|id==message){self.chat_controls.reply_to=None;}
            }
            A::React{..}=>self.chat_controls.reaction_picker=None,
        }
        self.chat_controls.message_error=None;
        self.status.clear();
    }
    fn start_message_action(&mut self, ctx:&egui::Context, action:discord_native_egui::message_actions::MessageAction) {
        use discord_native_egui::message_actions::{MessageAction as A,MessageMeta,MessageReference,ReplyPreview};
        if (self.pending_send.is_some()||self.forward_pending.is_some())||self.pending_message_action.is_some()||self.upload_pending_channel.is_some()||self.chat_controls.opening_dm{return;}
        let channel=self.state.selected_channel.clone();
        let target=self.state.messages.iter().chain(self.state.pins.page.items.iter().map(|p|&p.message)).find(|m|m.id==action.message_id()&&m.channel_id==channel).cloned();
        let Some(target)=target else{self.chat_controls.message_error=Some("Esta mensagem não está mais disponível nesta conversa.");return;};
        if matches!(action,A::Edit{..}|A::Delete{..})&&target.author.id!=self.state.user.id {
            self.chat_controls.message_error=Some("Você só pode editar ou excluir suas próprias mensagens.");return;
        }
        if let A::Reply{content,..}|A::Edit{content,..}=&action {
            if content.trim().is_empty()||content.chars().count()>COMPOSER_LIMIT||content.len()>discord_native_egui::protocol::MAX_CONTENT_BYTES{
                self.chat_controls.message_error=Some("Escreva uma mensagem com até 2.000 caracteres.");return;
            }
        }
        if let A::React{emoji,..}=&action {
            if emoji.route_token().is_none(){self.chat_controls.message_error=Some("Este emoji não está disponível para reagir.");return;}
        }
        self.chat_controls.message_error=None;
        let draft_generation=if matches!(action,A::Reply{..}|A::Edit{..}) {
            if !self.save_composer_draft(){return;}
            self.composer_drafts.generation(&channel)
        }else{None};
        if self.demo {
            match &action {
                A::Reply{message,content}=>{
                    self.state.push_message(Message{ id:format!("local-reply-{}",self.frame_count),channel_id:channel.clone(),author:self.state.user.clone(),content:content.clone(),timestamp:"2026-10-16T15:00:00Z".into(),interaction:MessageMeta{
                        message_reference:Some(MessageReference{message_id:Some(message.clone()),channel_id:Some(target.channel_id.clone()),..Default::default()}),
                        referenced_message:Some(Some(ReplyPreview{id:target.id,author:target.author,content:target.content.chars().take(300).collect()})),..Default::default()
                    },..Default::default()});
                }
                A::Edit{content,..}=>{
                    let mut edited=target;edited.content=content.clone();edited.interaction.edited_timestamp=Some("2026-10-16T15:01:00Z".into());self.state.push_message(edited);
                }
                A::Delete{message}=>self.state.apply_gateway(discord_native_egui::protocol::GatewayEvent::MessageDelete(discord_native_egui::protocol::MessageDeleted{id:message.clone(),channel_id:channel.clone()})),
                A::React{message,emoji,add}=>self.state.confirm_own_reaction(&channel,message,emoji,*add),
            }
            self.finish_message_action(&channel,&action);
        }else if self.state.locally_authenticated {
            let Some(ticket)=self.next_rest_ticket(channel.clone())else{
                self.chat_controls.message_error=Some("Aguarde a conexão antes de alterar esta mensagem.");return;
            };
            let pending=PendingMessageAction{ticket:ticket.clone(),revision:target.interaction.revision,reaction_revision:target.interaction.reaction_revision,action:action.clone(),draft_generation};
            if self.submit(ctx,discord_native_egui::worker::Command::MessageActionTracked{ticket,author:target.author.id,action}) {
                self.pending_message_action=Some(pending);
            }else{self.chat_controls.message_error=Some("Não foi possível enviar o pedido. Tente novamente.");}
        }else{self.chat_controls.message_error=Some("Entre na sua conta para continuar.");}
    }
    fn forward_scope(&self)->Option<forward_review::Scope>{
        if self.demo{return Some(forward_review::Scope{account:self.state.user.id.clone(),epoch:1});}
        self.history_scope.as_ref().filter(|(account,epoch)|account==&self.state.user.id&&*epoch!=0
            &&self.state.locally_authenticated&&!self.state.permissions_suspended)
            .map(|(account,epoch)|forward_review::Scope{account:account.clone(),epoch:*epoch})
    }
    fn start_forward(&mut self,message:String){
        if (self.pending_send.is_some()||self.forward_pending.is_some())||self.pending_message_action.is_some()||self.chat_controls.opening_dm
            ||self.upload_pending_channel.is_some()||self.attachment_review.is_some()||self.file_picker.is_some(){
            self.status="Conclua a operação pendente antes de encaminhar.".into();return;
        }
        let Some(scope)=self.forward_scope()else{self.status="Aguarde a confirmação da conexão para encaminhar.".into();return;};
        let target=discord_native_egui::message_actions::ForwardTarget{channel:self.state.selected_channel.clone(),message};
        let source=self.state.messages.iter().chain(self.state.pins.page.items.iter().map(|p|&p.message))
            .find(|m|m.channel_id==target.channel&&m.id==target.message);
        let Some(source)=source else{self.status="A mensagem não está mais disponível nesta conversa.".into();return;};
        let access=self.state.channel_permissions(&target.channel).actions;
        let allowed=discord_native_egui::permissions::Decision::Allowed;
        let observation=forward_review::Observation{target:&target,revision:source.interaction.revision,shape:forward_shape(source),
            view:if self.demo{allowed}else{access.view},read_history:if self.demo{allowed}else{access.read_pins}};
        let summary=format!("{}: {}",source.author.global_name.as_deref().unwrap_or(&source.author.username),
            discord_native_egui::rich_content::mask_spoilers(&source.content));
        match forward_review::Review::new(scope,&observation,&summary){
            Ok(review)=>{self.forward_review=Some(review);self.chat_controls.open_message=None;self.chat_controls.message_menu=None;self.status.clear();},
            Err(problem)=>self.status=problem.message().into(),
        }
    }
    fn show_forward_review(&mut self,ctx:&egui::Context){
        let Some(scope)=self.forward_scope()else{self.forward_review=None;self.forward_pending=None;return;};
        if self.forward_pending.as_ref().is_some_and(|p|p.ticket.account!=scope.account||p.ticket.epoch!=scope.epoch){self.forward_pending=None;}
        let Some(mut review)=self.forward_review.take()else{return;};
        let target=review.target().clone();
        let source=self.state.messages.iter().chain(self.state.pins.page.items.iter().map(|p|&p.message))
            .find(|m|m.channel_id==target.channel&&m.id==target.message);
        let access=self.state.channel_permissions(&target.channel).actions;
        if !self.demo&&(!access.view.is_allowed()||!access.read_pins.is_allowed()||source.is_none()){
            self.status="A origem não está disponível. Confira o destino antes de repetir o encaminhamento.".into();return;
        }
        let unknown=discord_native_egui::permissions::Decision::Unknown;
        let allowed=discord_native_egui::permissions::Decision::Allowed;
        let observation=forward_review::Observation{target:&target,revision:source.map_or(u64::MAX,|m|m.interaction.revision),
            shape:source.map(forward_shape).unwrap_or(forward_review::Shape{kind:None,bound_entity:None,has_attachments:None}),
            view:if self.demo{allowed}else if source.is_some(){access.view}else{unknown},
            read_history:if self.demo{allowed}else{access.read_pins}};
        let _=review.destinations(forward_destinations(&self.state,review.query(),self.demo),true);
        let request=self.next_rest_request.checked_add(1).unwrap_or(0);
        let decision=review.show(ctx,&scope,&observation,request,self.demo,|id|forward_destination(&self.state,id,self.demo));
        match decision{
            Some(forward_review::Action::Cancel)=>{self.chat_controls.resume_composer=true;},
            Some(forward_review::Action::Send(dispatch))=>{
                let ticket=dispatch.ticket.clone();
                // The received source must still match exactly at dispatch;
                // the REST worker repeats the comparison against a fresh GET.
                let expected=source.and_then(discord_native_egui::rest::ForwardExpectation::from_received);
                let Some(expected)=expected else {
                    review.not_queued(&ticket);
                    self.forward_review=Some(review);
                    self.status="A origem mudou. Revise a mensagem novamente.".into();
                    return;
                };
                let command=discord_native_egui::worker::Command::ForwardTrackedReviewed{
                    ticket:ticket.clone(),target:dispatch.target,revision:dispatch.revision,expected};
                if self.submit(ctx,command){
                    self.next_rest_request=request;
                    self.forward_pending=Some(PendingForward{ticket,review});
                    self.status="Encaminhando mensagem…".into();
                }else{review.not_queued(&ticket);self.forward_review=Some(review);}
            },
            None=>self.forward_review=Some(review),
        }
    }

    fn open_file_picker(&mut self, ctx: &egui::Context) {
        if self.file_picker.is_some() || self.attachment_review.is_some() || self.forward_review.is_some() {
            self.status = "O seletor de arquivos já está aberto.".into();
            return;
        }
        if self.demo || !self.state.locally_authenticated || self.state.selected_channel.is_empty() {
            self.status = "Entre em uma conversa autenticada para enviar um arquivo.".into();
            return;
        }
        if (self.pending_send.is_some()||self.forward_pending.is_some()) || self.pending_message_action.is_some() || self.upload_pending_channel.is_some() || self.chat_controls.opening_dm {
            self.status = "Aguarde a operação pendente antes de escolher um arquivo.".into();
            return;
        }
        let access=self.state.channel_permissions(&self.state.selected_channel).actions;
        if !access.attach.is_allowed()||!access.send.is_allowed(){
            self.status="O envio de arquivos não está permitido com os dados atuais deste canal.".into();return;
        }
        if self.history_scope.as_ref().is_none_or(|(account,epoch)|account!=&self.state.user.id||*epoch==0){
            self.status="Aguarde a confirmação da sessão antes de selecionar um anexo.".into();return;
        }
        let (account,epoch)=self.history_scope.clone().expect("session checked above");
        if self.chat_controls.edit_message.is_some(){
            self.status="Conclua ou cancele a edição antes de anexar um arquivo.".into();return;
        }
        let reply=self.chat_controls.reply_to.as_ref().map(|(channel,message)|
            discord_native_egui::message_actions::ReplyAttachmentTarget{channel:channel.clone(),message:message.clone()});
        if reply.as_ref().is_some_and(|target|!self.reply_attachment_available(target)){
            self.status="A mensagem da resposta não está disponível. Confira a conversa antes de anexar.".into();return;
        }
        let reply_preview=reply.as_ref().and_then(|target|self.state.messages.iter()
            .chain(self.state.pins.page.items.iter().map(|pin|&pin.message))
            .find(|message|message.channel_id==target.channel&&message.id==target.message)
            .map(|message|format!("{}: {}",message.author.global_name.as_deref().unwrap_or(&message.author.username),
                discord_native_egui::rich_content::mask_spoilers(&message.content).chars().take(200).collect::<String>())));
        let (send, receive) = mpsc::sync_channel(1);
        let wake = ctx.clone();
        let channel = self.state.selected_channel.clone();
        let spawned = std::thread::Builder::new()
            .name("system-file-picker".into())
            .spawn(move || {
                let result = file_picker::choose_files().and_then(|files|{
                    files.map(|paths|inspect_upload_paths(&paths).map(|sizes|(paths,sizes))).transpose()
                });
                let _ = send.send((account, epoch, channel, result, reply, reply_preview));
                wake.request_repaint();
            });
        if spawned.is_ok() {
            self.file_picker = Some(receive);
            self.status = "Escolha até 4 arquivos na janela do sistema (16 MiB no total).".into();
        } else {
            self.status = "Não foi possível iniciar o seletor de arquivos do sistema.".into();
        }
    }
    fn poll_file_picker(&mut self, _ctx: &egui::Context) {
        let event = self.file_picker.as_ref().map(mpsc::Receiver::try_recv);
        match event {
            Some(Ok((account, epoch, channel, result, reply, reply_preview))) => {
                self.file_picker = None;
                match result {
                    Ok(None) => {
                        // A different operation may have posted a newer status
                        // while the system chooser was open.
                        if self.status.starts_with("Escolha um arquivo na janela do sistema") {
                            self.status.clear();
                        }
                    }, // Cancel is not an upload.
                    Err(message) => self.status = message.into(),
                    Ok(Some((paths,sizes))) => {
                        // The chooser can stay open while the user navigates or logs out.
                        // Never send to a different channel/session than the one clicked.
                        if self.history_scope.as_ref()!=Some(&(account.clone(),epoch)) || account!=self.state.user.id
                            || !file_picker::can_upload_selection(
                            &channel,
                            &self.state.selected_channel,
                            self.state.locally_authenticated,
                            self.demo,
                            (self.pending_send.is_some()||self.forward_pending.is_some()) || self.pending_message_action.is_some() || self.upload_pending_channel.is_some() || self.chat_controls.opening_dm,
                            !(self.dm_view&&self.chat_controls.friends_view),
                        ) {
                            self.status = "A conversa mudou ou está ocupada; arquivo não enviado.".into();
                            return;
                        }
                        let unchanged_reply=self.chat_controls.reply_to.as_ref().map(|(c,m)| (c.as_str(),m.as_str()))
                            == reply.as_ref().map(|target|(target.channel.as_str(),target.message.as_str()));
                        if !unchanged_reply||self.chat_controls.edit_message.is_some(){
                            self.status="A resposta ou edição mudou durante a seleção. Nenhum arquivo será enviado.".into();
                            return;
                        }
                        if epoch!=0 {
                            let caption=self.composer.clone();
                            self.attachment_review=Some(AttachmentReview{account,epoch,channel,paths,sizes,caption,reply,reply_preview,error:None});
                            self.status.clear();
                        }else{self.status="Sessão alterada enquanto escolhia o arquivo. Nada foi enviado.".into();}
                    }
                }
            }
            Some(Err(mpsc::TryRecvError::Disconnected)) => {
                self.file_picker = None;
                self.status = "O seletor de arquivos foi encerrado inesperadamente.".into();
            }
            _ => {}
        }
    }
    fn reply_attachment_available(&self,target:&discord_native_egui::message_actions::ReplyAttachmentTarget)->bool{
        target.valid_for(&self.state.selected_channel)
            &&self.state.channel_permissions(&target.channel).actions.read_pins.is_allowed()
            &&self.state.messages.iter().chain(self.state.pins.page.items.iter().map(|pin|&pin.message))
                .any(|message|message.channel_id==target.channel&&message.id==target.message)
    }
    fn show_attachment_review(&mut self,ctx:&egui::Context){
        if self.attachment_review.is_none(){return;}
        let choice=attachment_review_ui(ctx,self.attachment_review.as_mut().unwrap(),self.demo);
        let Some(accepted)=choice else {return;};
        let Some(review)=self.attachment_review.take() else{return;};
        if !accepted{return;}
        if review.error.is_some(){self.attachment_review=Some(review);return;}
        let current=self.history_scope.as_ref().is_some_and(|(account,epoch)|*account==review.account&&*epoch==review.epoch);
        let access=self.state.channel_permissions(&review.channel).actions;
        if !current||!self.state.locally_authenticated||review.channel!=self.state.selected_channel||!access.view.is_allowed()||!access.attach.is_allowed()||!access.send.is_allowed()||review.reply.as_ref().is_some_and(|target|!self.reply_attachment_available(target))||(self.pending_send.is_some()||self.forward_pending.is_some())||self.pending_message_action.is_some()||self.upload_pending_channel.is_some() {
            let mut review=review;review.error=Some("A conversa ou as permissões mudaram. Feche a revisão e confira a conversa; nada foi enviado.");self.attachment_review=Some(review);
            self.status="Conta, canal, conexão ou permissões mudaram. Arquivo não enviado.".into();return;
        }
        let Some(request)=self.next_caption_request.checked_add(1)else{self.status="Reabra a conversa para enviar outro arquivo.".into();return;};
        let (account,epoch,channel)=(review.account.clone(),review.epoch,review.channel.clone());
        let command=if let Some(target)=review.reply.clone(){
            if review.paths.len()==1 {
                discord_native_egui::worker::Command::UploadReplyCaption{account:account.clone(),epoch,request,channel:channel.clone(),path:review.paths[0].clone(),content:review.caption.clone(),target}
            }else{
                discord_native_egui::worker::Command::UploadManyCaption{account:account.clone(),epoch,request,channel:channel.clone(),paths:review.paths.clone(),content:review.caption.clone(),reply:Some(target)}
            }
        }else if review.paths.len()==1 {
            discord_native_egui::worker::Command::UploadCaption{account:account.clone(),epoch,request,channel:channel.clone(),path:review.paths[0].clone(),content:review.caption.clone()}
        }else{
            discord_native_egui::worker::Command::UploadManyCaption{account:account.clone(),epoch,request,channel:channel.clone(),paths:review.paths.clone(),content:review.caption.clone(),reply:None}
        };
        if !self.save_composer_draft(){self.attachment_review=Some(review);return;}
        let draft_generation=self.composer_drafts.generation(&channel);
        if self.submit(ctx,command){
            self.next_caption_request=request;
            self.upload_pending_channel=Some(channel.clone());
            self.caption_ticket=Some(CaptionTicket{account,epoch,channel,request,review:review.clone(),draft_generation});
            self.status="Enviando arquivo e legenda…".into();
        }else{
            self.attachment_review=Some(review);
            self.status="Não foi possível solicitar o envio. Nenhuma tentativa automática será feita.".into();
        }
    }
    fn voice_busy(&self)->bool{
        self.voice_join_pending||matches!(self.voice_phase,discord_native_egui::voice::AudioSessionPhase::Negotiating|discord_native_egui::voice::AudioSessionPhase::AwaitingKeys{..}|discord_native_egui::voice::AudioSessionPhase::Active)
    }
    fn audio_action(&mut self,ctx:&egui::Context,action:modal_ui::AudioAction){
        use modal_ui::AudioAction;
        let Ok(permit)=self.manual_permit()else{return;};
        match action{
            AudioAction::RefreshDevices=>{
                if self.device_scan.is_some(){return;}
                let(tx,rx)=mpsc::sync_channel(1);let wake=ctx.clone();
                if std::thread::Builder::new().name("audio-device-list".into()).spawn(move||{
                    let result=discord_native_egui::audio_control::enumerate_devices();let _=tx.send(result);wake.request_repaint();
                }).is_ok(){self.device_scan=Some(rx);self.chat_controls.audio_preview.loading_devices=true;}
                else{self.chat_controls.audio_preview.error=Some("Não foi possível listar dispositivos.");}
            }
            AudioAction::StartMicTest=>{
                self.sync_audio(ctx);
                if self.voice_busy()||self.mic_test.is_some(){return;}
                let wake=ctx.clone();
                match discord_native_egui::audio_control::MicTest::start(permit,self.audio_control.clone(),move||wake.request_repaint()){
                    Ok(test)=>{self.mic_test=Some(test);self.chat_controls.audio_preview.error=None;},
                    Err(error)=>self.chat_controls.audio_preview.error=Some(error.message()),
                }
            }
            AudioAction::StopMicTest=>if let Some(test)=&self.mic_test{test.request_stop();},
        }
    }
    fn sync_audio(&mut self,ctx:&egui::Context){
        if self.manual_permit().is_err(){return;}
        let settings=&self.chat_controls.audio_preview.settings;
        let old=self.audio_control.settings();
        if *settings!=old{
            let flags=settings.muted!=old.muted||settings.deafened!=old.deafened;
            match self.audio_control.update(settings){
                Ok(())=>{
                    self.capture_audio=!settings.muted&&!settings.deafened;
                    self.audio_save_at=Some(Instant::now()+Duration::from_millis(750));
                    if flags&&self.voice_busy(){self.audio_sync_pending=true;}
                }
                Err(error)=>self.chat_controls.audio_preview.error=Some(error.message()),
            }
        }
        if self.audio_sync_pending&&self.worker.is_some(){
            if self.submit(ctx,discord_native_egui::worker::Command::SyncAudioState){self.audio_sync_pending=false;}
        }
        if let Some(at)=self.audio_save_at{
            if Instant::now()>=at{
                self.audio_save_at=None;
                if let Err(error)=discord_native_egui::audio_control::save_preferences(true,&self.audio_control.settings()){
                    self.chat_controls.audio_preview.error=Some(error.message());
                }
            }else{ctx.request_repaint_after(at.saturating_duration_since(Instant::now()));}
        }
    }
    fn poll_audio(&mut self,ctx:&egui::Context){
        if let Some(scan)=&self.device_scan{
            match scan.try_recv(){
                Ok(result)=>{self.device_scan=None;self.chat_controls.audio_preview.loading_devices=false;
                    match result{Ok(catalog)=>{self.chat_controls.audio_preview.devices=catalog;self.chat_controls.audio_preview.error=None;},Err(error)=>self.chat_controls.audio_preview.error=Some(error.message())}
                },
                Err(mpsc::TryRecvError::Disconnected)=>{self.device_scan=None;self.chat_controls.audio_preview.loading_devices=false;self.chat_controls.audio_preview.error=Some("Não foi possível listar dispositivos.");},
                Err(mpsc::TryRecvError::Empty)=>{},
            }
        }
        let busy=self.voice_busy();
        if let Some(test)=&mut self.mic_test{
            if busy{test.request_stop();}
            if test.try_join(){self.mic_test=None;}
        }
        let telemetry=self.audio_control.telemetry();
        let ui=&mut self.chat_controls.audio_preview;
        let enabled=self.options.live&&!self.demo&&self.options.preview_login.is_none()&&self.options.preview_chat.is_none()&&!self.options.benchmark&&self.options.screenshot.is_none();
        if !ui.enabled && enabled{ui.settings=self.audio_control.settings();}
        // Synthetic controls can change fixture values only: audio_action and
        // sync_audio still require manual_permit, which rejects preview modes.
        ui.enabled=enabled || matches!(self.options.preview_chat.as_deref(),Some("audio-settings"|"audio-processing"|"audio-error"|"audio-devices"));
        ui.telemetry=telemetry;
        ui.voice_active=self.voice_join_pending||matches!(self.voice_phase,discord_native_egui::voice::AudioSessionPhase::Negotiating|discord_native_egui::voice::AudioSessionPhase::AwaitingKeys{..}|discord_native_egui::voice::AudioSessionPhase::Active);
        if (self.show_settings||self.mic_test.is_some())&&(telemetry.input_open||telemetry.test_running){ctx.request_repaint_after(Duration::from_millis(50));}
    }
    fn choose_channel(&mut self, ctx: &egui::Context, id: String) {
        if (self.pending_send.is_some()||self.forward_pending.is_some()) || self.pending_message_action.is_some() || self.upload_pending_channel.is_some() || self.chat_controls.opening_dm {
            self.status = "Aguarde a operação pendente antes de trocar de canal.".into();
            return;
        }
        if id==self.state.selected_channel&&!id.is_empty()&&(!self.state.messages.is_empty()||self.history_loading){
            self.dm_view=self.state.private_channels.iter().any(|c|c.id==id);
            self.chat_controls.friends_view=false;
            self.request_member_list(ctx,discord_native_egui::member_list::FIRST_PAGE);
            return;
        }
        if !self.save_composer_draft(){return;}
        self.avatar_cache.leave_channel();
        self.chat_controls.image_preview=None;
        self.chat_controls.message_search.clear();
        self.chat_controls.message_search_author.clear();
        self.chat_controls.message_search_attachment=false;
        self.chat_controls.message_search_open=false;
        self.chat_controls.search_results.clear();
        self.chat_controls.open_message=None;
        self.chat_controls.reply_to=None;
        self.chat_controls.edit_message=None;
        self.chat_controls.delete_message=None;
        self.chat_controls.reaction_picker=None;
        self.chat_controls.message_error=None;
        self.chat_controls.pins_open=false;
        self.dm_view=self.state.private_channels.iter().any(|c|c.id==id);
        self.chat_controls.friends_view=false;
        self.state.select_channel(id);
        self.chat_controls.members_visible=64;
        self.chat_controls.members_load_requested=false;
        self.history_ticket=None;self.deferred_fetch_channel=None;
        self.history_request=None;self.history_cursor=None;self.history_error=None;
        self.chat_controls.history_busy=false;self.chat_controls.history_end=false;
        let draft=self.composer_drafts.select(&self.state.selected_channel);
        self.restore_composer_draft(draft);
        if self.state.selected_channel.is_empty() {
            self.history_loading=false;
            self.status="Este servidor não possui canais de texto acessíveis recebidos.".into();
            return;
        }
        if self.demo {
            if self.state.private_channels.iter().any(|c|c.id==self.state.selected_channel) {
                demo_direct_conversation(&mut self.state);
            } else {
                self.state.members = AppState::demo().members;
                self.state.load_demo_page(10_000 - MESSAGE_LIMIT);
            }
        } else {
            self.start_recent_history(ctx);
        }
    }
    fn next_rest_identity(&mut self)->Option<(String,u64,u64)>{
        let (account,epoch)=self.history_scope.as_ref().filter(|(account,epoch)|
            account==&self.state.user.id&&*epoch!=0&&self.state.locally_authenticated
                &&!self.state.permissions_suspended)?.clone();
        let request=self.next_rest_request.checked_add(1)?;
        self.next_rest_request=request;
        Some((account,epoch,request))
    }
    fn next_rest_ticket(&mut self,channel:String)->Option<discord_native_egui::worker::RestTicket>{
        let (account,epoch,request)=self.next_rest_identity()?;
        Some(discord_native_egui::worker::RestTicket{account,epoch,request,channel})
    }
    fn matches_live_rest_ticket(&self,ticket:&discord_native_egui::worker::RestTicket)->bool{
        ticket.matches(&self.state.user.id,ticket.epoch,ticket.request,&self.state.selected_channel)
            &&self.state.locally_authenticated&&!self.state.permissions_suspended
            &&self.history_scope.as_ref()==Some(&(ticket.account.clone(),ticket.epoch))
    }
    fn request_member_list(&mut self,ctx:&egui::Context,limit:u16){
        if self.demo||self.state.permissions_suspended{return;}
        let Some((account,epoch))=self.history_scope.clone().filter(|(a,_)|a==&self.state.user.id)else{return;};
        let channel=&self.state.selected_channel;
        if !channel.is_empty()&&!self.state.channel_permissions(channel).actions.view.is_allowed(){return;}
        let target=self.state.guilds.iter().find(|g|!self.dm_view&&!g.unavailable&&g.channels.iter().any(|c|&c.id==channel))
            .map(|g|discord_native_egui::member_list::Subscription{guild:g.id.clone(),channel:channel.clone(),limit});
        self.submit(ctx,discord_native_egui::worker::Command::MemberList{account,epoch,target});
    }
    fn start_recent_history(&mut self,ctx:&egui::Context){
        let channel=self.state.selected_channel.clone();
        self.history_ticket=None;
        if let Some(ticket)=self.next_rest_ticket(channel.clone()){
            self.request_member_list(ctx,(self.chat_controls.members_visible.max(100).min(500)) as u16);
            if self.submit(ctx,discord_native_egui::worker::Command::FetchTracked{ticket:ticket.clone()}){
                self.history_ticket=Some(ticket);
                self.history_loading=true;
                self.status="Carregando histórico…".into();
            }else{self.history_loading=false;}
        }else{
            // READY/RESUMED and HistoryGetScope arrive separately. Defer the
            // initial fetch instead of submitting a command without a session.
            self.deferred_fetch_channel=Some(channel);
            self.history_loading=self.submit(ctx,discord_native_egui::worker::Command::HistoryGetScope);
            if self.history_loading {self.status="Aguardando confirmação da sessão…".into();}
            else{self.deferred_fetch_channel=None;}
        }
    }
    fn marker(&self, ctx: &egui::Context) -> serde_json::Value {
        let size = ctx.content_rect().size();
        let mut marker = serde_json::json!({"mode":if self.protocol_load.is_some(){"protocol-load"}else if self.demo{"demo"}else{"login"},"width":size.x.round() as u32,"height":size.y.round() as u32,"dpr":ctx.pixels_per_point(),"rendered":self.frame_count>=3,
            "network":match self.bootstrap {Bootstrap::Offline=>"offline",Bootstrap::Available=>"public-bootstrap",Bootstrap::Pending=>"pending",Bootstrap::Failed=>"failed"},
            "messages":self.state.total_history,"retained_messages":self.state.messages.len(),"retained_content_bytes":self.state.retained_content_bytes(),"repaint_count":self.frame_count,"voice_device_active":self.audio_running});
        if let Some(load) = self.protocol_load.as_ref() {
            marker["protocol_load"] = serde_json::json!({"schema_version":2,"guilds":self.state.guilds.len(),"channels":self.state.guilds.iter().map(|g|g.channels.len()).sum::<usize>(),"dms":self.state.private_channels.len(),"dave_native":load.dave_backend.native_linked,"dave_mls_loaded":load.dave_backend.mls_state_loaded,"opus_samples":load.opus_warmup.decoded_samples,"relationships":self.state.social.relationships.len(),"presences":self.state.social.presences.len(),"pins":self.state.pins.page.items.len()});
        }
        marker
    }
    fn manual_permit(
        &self,
    ) -> Result<
        discord_native_egui::net_policy::ManualLivePermit,
        discord_native_egui::net_policy::PolicyError,
    > {
        discord_native_egui::net_policy::ManualLivePermit::from_ui_action(
            self.options.live,
            self.automated_login(),
        )
    }
    fn automated_login(&self)->bool {
        self.demo || self.options.preview_login.is_some() || self.options.preview_chat.is_some()
            || self.options.benchmark || self.options.screenshot.is_some()
            || self.options.test_audio_devices || self.options.local_server.is_some()
            || self.options.local_voice.is_some()
    }
    fn start_qr(&mut self,ctx:&egui::Context,permit:discord_native_egui::net_policy::ManualLivePermit){
        self.choose_saved=false;
        self.email_login=false;self.credentials.clear();
        self.qr=None;
        self.last_qr_present=false;
        self.captcha_available=false;
        self.auth_pending=self.submit(ctx,discord_native_egui::worker::Command::LiveStart{permit,persist:true});
        if self.auth_pending{self.status="Preparando seu código…".into();}
    }
    fn live_login(&mut self, ui: &mut egui::Ui) {
        let automated=self.automated_login();
        if self.startup_qr.take(self.options.live,automated,self.choose_saved){
            if let Ok(permit)=discord_native_egui::net_policy::ManualLivePermit::from_interactive_start(self.options.live,automated){
                self.start_qr(ui.ctx(),permit);
            }
        }
        let preview = self.options.preview_login.as_deref();
        let fixture = if preview == Some("qr") {
            qrcode::QrCode::new("PREVIA-VISUAL-OFFLINE-SEM-AUTENTICACAO").ok()
        } else {
            None
        };
        let preview_status = match preview {
            Some("captcha") => {
                "Verificação pendente (fase: captcha_waiting). Resolva o desafio na janela temporária."
            }
            Some("error") => {
                "O Discord não aceitou a resposta do CAPTCHA (fase: captcha_submit; erro: captcha_rejected_http_400_invalid_response). Gere um novo QR para tentar novamente."
            }
            Some("qr") => "Escaneie o QR e confirme o login no aplicativo oficial.",
            Some("account-busy")=>"Conectando à sessão salva…",
            Some("account-error")=>"Não foi possível entrar. Tente novamente ou adicione uma conta para entrar por QR.",
            Some("email-error")=>"E-mail ou senha não conferem. Verifique e tente novamente.",
            Some("mfa-error")=>"Código inválido. Confira e tente novamente.",
            _ => "",
        };
        let reveal_qr = self.qr.is_some() && !self.last_qr_present && self.options.live;
        self.last_qr_present = self.qr.is_some();
        // Offline bundled fallback only. This never fetches the avatar before
        // the explicit Entrar action; a remembered thumbnail takes precedence.
        let fallback_user=self.saved_account.as_ref().map(|p|p.user.clone()).unwrap_or_default();
        let fallback_avatar=if self.saved_avatar.is_none()&&(self.choose_saved||matches!(preview,Some("accounts"|"account-busy"|"account-error"))){
            self.avatar_cache.user(ui.ctx(),&fallback_user,false)
        }else{None};
        let credential_preview=matches!(preview,Some("email"|"email-busy"|"email-error"|"mfa"|"mfa-error"));
        if matches!(preview,Some("mfa"|"mfa-error")){self.credentials.mfa=Some(credential_ui::Methods{totp:true,backup:true});}
        let login_status=ui_feedback::status(&self.status);
        ui.ctx().data_mut(|d|d.insert_temp(egui::Id::new("discofast-reduce-motion"),
            self.chat_controls.reduce_motion));
        let output = login_ui::draw(
            ui,
            &mut login_ui::View {
                live: self.options.live && preview.is_none(),
                preview: preview.is_some(),
                busy: if preview.is_some() {
                    matches!(preview, Some("idle" | "qr" | "captcha" | "account-busy" | "email-busy"))
                } else {
                    self.auth_pending
                },
                reveal_qr,
                captcha: if preview.is_some() {
                    preview == Some("captcha")
                } else {
                    self.captcha_available
                },
                qr: if preview.is_some() {
                    fixture.as_ref()
                } else {
                    self.qr.as_ref()
                },
                status: if preview.is_some() {
                    preview_status
                } else {
                    login_status.as_deref().unwrap_or("")
                },
                chooser:if preview.is_some(){matches!(preview,Some("accounts"|"account-busy"|"account-error"))}else{self.choose_saved&&self.saved_slot_available&&!self.captcha_available},
                can_choose:self.saved_slot_available || preview.is_some(),
                saved:self.saved_account.as_ref(),avatar:self.saved_avatar.as_ref().or(fallback_avatar.as_ref()),
                credentials:(self.email_login||credential_preview).then_some(&mut self.credentials),
            },
        );
        if self.options.screenshot.is_some() {
            ui.ctx().data_mut(|d|d.insert_temp(egui::Id::new("login-layout"),serde_json::json!({
                "card":{"x":output.card.min.x,"y":output.card.min.y,"width":output.card.width(),"height":output.card.height()},
                "qr":{"x":output.qr.min.x,"y":output.qr.min.y,"width":output.qr.width(),"height":output.qr.height()},
                "stacked":output.stacked,"mode":"offline","preview_state":preview.unwrap_or("idle"),"real_login":false
            })));
        }
        match output.action {
            Some(login_ui::Action::ChooseAccount)=>{
                if self.submit(ui.ctx(),discord_native_egui::worker::Command::LoginCancel){
                    self.email_login=false;self.credentials.clear();
                    self.choose_saved=true;self.qr=None;self.auth_pending=false;self.captcha_available=false;self.status.clear();
                }
            }
            Some(login_ui::Action::AddAccount|login_ui::Action::Generate|login_ui::Action::BackQr) => {
                if let Ok(permit) = self.manual_permit() {
                    self.start_qr(ui.ctx(),permit);
                }
            }
            Some(login_ui::Action::Email)=>{
                if self.submit(ui.ctx(),discord_native_egui::worker::Command::LoginCancel){
                    self.email_login=true;self.choose_saved=false;self.credentials.clear();self.qr=None;self.auth_pending=false;self.captcha_available=false;self.status.clear();
                }
            }
            Some(login_ui::Action::PasswordSubmit)=>{
                if !self.auth_pending {
                    if let Ok(permit)=self.manual_permit(){
                        let login=zeroize::Zeroizing::new(self.credentials.login.trim().to_owned());
                        let password=std::mem::take(&mut self.credentials.password);
                        self.qr=None;self.captcha_available=false;
                        self.auth_pending=self.submit(ui.ctx(),discord_native_egui::worker::Command::LivePassword{permit,login,password});
                        if self.auth_pending{self.status="Entrando…".into();}
                    }
                }
            }
            Some(login_ui::Action::MfaSubmit)=>{
                if !self.auth_pending&&self.credentials.mfa.is_some()&&self.manual_permit().is_ok(){
                    let code=std::mem::take(&mut self.credentials.code);let backup=self.credentials.backup;
                    self.auth_pending=self.submit(ui.ctx(),discord_native_egui::worker::Command::SubmitMfa{code,backup});
                    if self.auth_pending{self.status="Verificando código…".into();}
                }
            }
            Some(login_ui::Action::Restore) => {
                if let Ok(permit) = self.manual_permit() {
                    self.qr=None;self.captcha_available=false;self.email_login=false;self.credentials.clear();
                    self.choose_saved=true;
                    self.auth_pending = self.submit(
                        ui.ctx(),
                        discord_native_egui::worker::Command::LiveRestore { permit },
                    );
                    if self.auth_pending{self.status="Conectando à sessão salva…".into();}
                }
            }
            Some(login_ui::Action::Forget) => {
                if let Ok(permit)=self.manual_permit(){
                    self.auth_pending=self.submit(ui.ctx(),discord_native_egui::worker::Command::ForgetSaved{permit});
                    if self.auth_pending{self.status="Removendo conta deste dispositivo…".into();}
                }
            }
            Some(login_ui::Action::Captcha) => {
                self.captcha_available = false;
                self.submit(ui.ctx(), discord_native_egui::worker::Command::CaptchaOpen);
            }
            Some(login_ui::Action::Cancel) => {
                // The worker owns the authentication task and its shutdown.
                // A full queue must not masquerade as a completed cancellation.
                if !self.login_cancel_pending
                    && self.submit(ui.ctx(), discord_native_egui::worker::Command::LoginCancel)
                {
                    self.login_cancel_pending = true;
                    self.login_cancel_memory_closed = false;
                    self.auth_pending = true;
                    self.status = "Cancelando entrada…".into();
                }
            }
            Some(login_ui::Action::Demo) => {
                self.reset_composer();
                self.worker = None;
                self.options.local_server = None;
                self.options.local_voice = None;
                self.demo = true;
                self.state = AppState::demo();
            }
            None => {}
        }
    }
    fn diagnostic_screen(&mut self, ui: &mut egui::Ui) {
        ui.heading("Diagnóstico de áudio nativo");
        ui.label("Microfone e saída padrão · os níveis são medidos sem gravar áudio.");
        if let Some(diagnostic) = self.diagnostic.as_mut() {
            let snapshot = diagnostic.snapshot();
            ui.label(format!("Estado: {:?}", snapshot.phase));
            for (label, device) in [
                ("Entrada", snapshot.input.as_ref()),
                ("Saída", snapshot.output.as_ref()),
            ] {
                if let Some(device) = device {
                    ui.label(format!(
                        "{label}: {} · {} Hz · {} canais",
                        device.display_name, device.sample_rate, device.channels
                    ));
                }
            }
            ui.add(
                egui::ProgressBar::new(snapshot.level.rms.clamp(0., 1.)).text("Nível do microfone"),
            );
            ui.label(format!("Pico: {:.3}", snapshot.level.peak));
            if ui
                .add_enabled(
                    snapshot.phase == discord_native_egui::audio_diagnostic::Phase::Running,
                    egui::Button::new("Ouvir tom baixo por 2 segundos"),
                )
                .clicked()
            {
                if diagnostic.start_test_tone(0.02).is_err() {
                    self.status = "Tom indisponível.".into();
                }
            }
            if ui.button("Parar e liberar dispositivos").clicked() {
                diagnostic.request_stop();
            }
            if diagnostic.try_join().is_err() {
                self.status = "Dispositivos não encerraram normalmente.".into();
            }
            if snapshot.error.is_some() {
                ui.label("Não foi possível validar os dispositivos padrão.");
            }
        } else {
            ui.label("Não foi possível iniciar o diagnóstico.");
        }
        if !self.status.is_empty() {
            ui.label(&self.status);
        }
    }
    fn login_screen(&mut self, ui: &mut egui::Ui) {
        let rect = ui.max_rect();
        ui.painter().rect_filled(rect, 0, RAIL);
        let width = 780f32.min(rect.width() - 48.);
        let height = 450.;
        let card = egui::Rect::from_center_size(rect.center(), Vec2::new(width, height));
        ui.scope_builder(egui::UiBuilder::new().max_rect(card),|ui|{
            egui::Frame::new().fill(CHAT).inner_margin(28).corner_radius(8).show(ui,|ui|{
                ui.set_min_size(Vec2::new(width-56.,height-56.));
                ui.horizontal_top(|ui|{
                    ui.vertical(|ui|{
                        ui.set_width(420f32.min(width-300.));
                        ui.add_space(8.); ui.vertical_centered(|ui|{ui.heading("Boas-vindas de volta!");ui.label(RichText::new("Uma interface familiar, agora nativa.").color(MUTED));});
                        ui.add_space(24.); let enabled=self.options.local_server.is_some();
                        ui.label(RichText::new(if enabled{"LOGIN DE TESTE LOCAL"}else{"E-MAIL OU NÚMERO DE TELEFONE"}).size(11.).strong().color(MUTED));
                        ui.add_enabled(enabled,egui::TextEdit::singleline(&mut self.login).char_limit(128).desired_width(f32::INFINITY).min_size(Vec2::new(0.,32.)).hint_text(if enabled{"demo@example.invalid"}else{"Use --live para login por QR"}));
                        ui.add_space(12.);ui.label(RichText::new("SENHA").size(11.).strong().color(MUTED));
                        ui.add_enabled(enabled,egui::TextEdit::singleline(&mut self.password).password(true).char_limit(128).desired_width(f32::INFINITY).min_size(Vec2::new(0.,32.)));
                        ui.add_space(18.);
                        if ui.add_enabled(enabled,egui::Button::new("Entrar no servidor local").fill(ACCENT).min_size(Vec2::new(ui.available_width(),40.))).clicked(){let base=self.options.local_server.clone().unwrap();let login=std::mem::take(&mut self.login);let password=std::mem::take(&mut self.password);self.submit(&ui.ctx().clone(),discord_native_egui::worker::Command::Login{base,login,password});self.status="Conectando ao servidor de teste local…".into();}
                        ui.add_space(12.);
                        if ui.button("Explorar demonstração sem conta").clicked(){self.reset_composer();self.worker=None;self.options.local_server=None;self.options.local_voice=None;self.demo=true;self.state=AppState::demo();}
                        ui.add_space(12.);if !self.status.is_empty(){ui.label(RichText::new(&self.status).color(MUTED).size(12.));}
                    });
                    ui.add_space(18.);ui.vertical_centered(|ui|{
                        ui.set_width(230.);ui.add_space(54.);ui.add(Icon::Lock.image(MUTED,64.));ui.add_space(22.);
                        ui.label(RichText::new("Protótipo independente").size(17.).strong());ui.add_space(8.);
                        ui.add(egui::Label::new(RichText::new("Use --live para login manual por QR. O modo demo usa somente dados locais; compatibilidade externa ainda em validação.").color(MUTED)).wrap());
                        ui.add_space(18.);ui.label(RichText::new(match self.bootstrap {Bootstrap::Available=>"Serviço público encontrado",Bootstrap::Pending=>"Consultando serviço público…",Bootstrap::Failed=>"Serviço público indisponível",Bootstrap::Offline=>"Sem conexão de rede"}).size(12.).color(if matches!(self.bootstrap,Bootstrap::Available){GREEN}else{MUTED}));
                    });
                });
            });
        });
    }
    fn draw_native_video_surface(&mut self, ui:&mut egui::Ui,
        stop_requested:&mut bool, toggle_fullscreen:&mut bool, fullscreen:bool) {
        ui.horizontal_wrapped(|ui|{
            ui.strong(if matches!(self.options.preview_chat.as_deref(),Some("native-video"|"native-video-fullscreen")) {"Prévia offline da transmissão"} else {"Transmissão de tela"});
            if ui.button(if fullscreen {"Sair da tela cheia (Esc)"} else {"Tela cheia (F11)"})
                .clicked() {*toggle_fullscreen=true;}
            if ui.button("Parar de assistir").clicked() {*stop_requested=true;}
        });
        ui.add_space(8.);
        let width=ui.available_width().max(1.);
        let desired_height=ui.available_height().max(1.);
        // Reserve space even before the first authenticated frame. Without
        // this allocation, egui shrinks the window to a single line, hiding
        // the waiting state and rendering video over the underlying chat.
        let (bounds,_)=ui.allocate_exact_size(
            egui::vec2(width,desired_height),egui::Sense::hover());
        ui.painter().rect_filled(bounds,egui::CornerRadius::same(7),
            egui::Color32::from_rgb(13,14,18));
        if self.native_video_texture.show_within(ui,&self.native_video_mailbox,bounds)
            != native_media_ui::SurfaceState::Frame {
            ui.painter().text(bounds.center(),egui::Align2::CENTER_CENTER,
                if matches!(self.options.preview_chat.as_deref(),Some("native-video"|"native-video-fullscreen")) {"Prévia de layout • sem captura ou conexão"} else if self.native_identity_flow.is_some() {"Autorize a identidade Native para assistir…"} else {"Aguardando um quadro autenticado…"},
                egui::FontId::proportional(14.),MUTED);
        }
    }
    fn chat_screen(&mut self, ui: &mut egui::Ui) {
        self.sync_composer_scope();
        self.chat_controls.search_epoch=if self.demo {Some(1)} else {
            self.history_scope.as_ref().filter(|(account,epoch)|
                account==&self.state.user.id && *epoch!=0).map(|(_,epoch)|*epoch)
        };
        self.chat_controls.voice_elapsed=if self.options.preview_chat.as_deref()==Some("voice") {Some(Duration::from_secs(187))}else{self.state.voice.as_ref().and_then(|v|{
            self.voice_clock.elapsed(v.guild_id.as_deref()?,v.channel_id.as_deref()?,Instant::now())
        })};
        if self.chat_controls.voice_elapsed.is_some()&&!self.hidden&&ui.input(|i|i.focused)&&!self.options.benchmark {
            ui.ctx().request_repaint_after(Duration::from_secs(1));
        }
        // The visible self portrait has priority over decorative/sidebar images.
        let _=self.avatar_cache.user(ui.ctx(),&self.state.user,self.options.live&&!self.demo&&self.state.locally_authenticated);
        if self.chat_controls.members_load_requested {
            self.chat_controls.members_load_requested=false;
            self.request_member_list(ui.ctx(),(self.chat_controls.members_visible as u16).min(discord_native_egui::member_list::MAX_PAGE));
        }
        let video_preview=matches!(self.options.preview_chat.as_deref(),Some("native-video"|"native-video-fullscreen"));
        let presentation_fullscreen=self.native_video_fullscreen || self.options.preview_chat.as_deref()==Some("native-video-fullscreen");
        let watch_active=matches!(self.state.screen_share.watch,
            discord_native_egui::state::WatchPhase::Watching |
            discord_native_egui::state::WatchPhase::Joining);
        if watch_active && self.native_identity_flow.is_none() {
            let f11=ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::F11));
            let escape=self.native_video_fullscreen && ui.input_mut(|i|
                i.consume_key(egui::Modifiers::NONE,egui::Key::Escape));
            if escape {self.set_native_video_fullscreen(false);}
            else if f11 {self.set_native_video_fullscreen(!self.native_video_fullscreen);}
        }
        self.chat_controls.native_video_active=(watch_active||video_preview)&&!presentation_fullscreen;
        let visible_status=ui_feedback::status(&self.status);
        let output = chat_ui::draw(ui, &mut chat_ui::View {
            state: &self.state, dm: self.dm_view, demo: self.demo,
            live: self.options.live, pending: self.forward_review.is_some() || self.attachment_review.is_some() || (self.pending_send.is_some()||self.forward_pending.is_some()) || self.pending_message_action.is_some() || self.upload_pending_channel.is_some(),
            parent_modal_open: presentation_fullscreen || self.show_settings || self.forward_review.is_some() || self.attachment_review.is_some() || self.native_identity_flow.is_some(),
            loading: self.history_loading, history_error: self.history_error,
            voice_phase: self.voice_phase, voice_failure: self.voice_failure,
            speech: self.voice_activity,
            composer: &mut self.composer, status: visible_status.as_deref().unwrap_or(""),
            controls: &mut self.chat_controls,
            images:&mut self.avatar_cache,capture_audio:self.capture_audio,
        });
        // Real application surface, displayed only after authenticated media
        // has promoted this call to Watching. A Watch intent alone cannot show
        // a live badge or a stale texture.
        if watch_active || video_preview {
            let mut stop_requested = false;
            // Presentation changes never restart the actor or consume tickets.
            let mut toggle_fullscreen=false;
            if presentation_fullscreen {
                let available=ui.ctx().content_rect();
                egui::Area::new(egui::Id::new("native-media-fullscreen"))
                    .order(egui::Order::Foreground)
                    .fixed_pos(available.min)
                    .show(ui.ctx(),|surface|{
                        egui::Frame::new()
                            .fill(egui::Color32::from_rgb(13,14,18))
                            .inner_margin(egui::Margin::same(18))
                            .show(surface,|video_ui|{
                                video_ui.set_min_size(available.size()-egui::vec2(36.,36.));
                                video_ui.set_max_size((available.size()-egui::vec2(36.,36.)).max(egui::Vec2::splat(1.)));
                                self.draw_native_video_surface(video_ui,
                                    &mut stop_requested,&mut toggle_fullscreen,true);
                            });
                    });
            } else if let Some(bounds)=output.native_video {
                let mut video_ui=ui.new_child(egui::UiBuilder::new()
                    .id_salt("native-media-watch").max_rect(bounds.shrink(8.))
                    .layout(egui::Layout::top_down(egui::Align::Min)));
                video_ui.set_clip_rect(bounds);
                self.draw_native_video_surface(&mut video_ui,
                    &mut stop_requested,&mut toggle_fullscreen,false);
            }
            if toggle_fullscreen {self.set_native_video_fullscreen(!self.native_video_fullscreen);}
            if stop_requested {
                let queued = self.history_scope.clone().is_some_and(|(account,epoch)|
                    self.submit(ui.ctx(),discord_native_egui::worker::Command::StopNativeMedia {
                        account,epoch,request:self.chat_controls.watch_request,
                        channel:self.state.screen_share.channel.clone(),
                    }));
                // UI teardown is synchronous, even when the worker queue is
                // full. An old queued frame must never remain visible because
                // a best-effort Stop command could not be sent yet.
                self.revoke_native_video();
                self.state.screen_share.watch =
                    discord_native_egui::state::WatchPhase::Unavailable;
                self.chat_controls.watch_request =
                    self.chat_controls.watch_request.wrapping_add(1).max(1);
                if !queued {
                    self.status="Exibição encerrada localmente, mas a parada remota não foi confirmada.".into();
                }
            }
        }
        if !self.save_composer_draft(){return;}
        if self.options.live&&!self.demo&&self.state.locally_authenticated{
            if let Some((id,hash,rgba))=self.avatar_cache.take_saved_account_avatar(){
                self.submit(ui.ctx(),discord_native_egui::worker::Command::SaveAccountAvatar{id,hash,rgba});
            }
        }
        if self.options.preview_chat.is_some() && self.options.screenshot.is_some() {
            let rect = |r:egui::Rect| serde_json::json!({"x":r.min.x,"y":r.min.y,"width":r.width(),"height":r.height()});
            ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new("chat-layout"), serde_json::json!({
                "rail":rect(output.rail),"sidebar":rect(output.sidebar),
                "timeline":rect(output.timeline),"composer":rect(output.composer),"native_video":output.native_video.map(rect),
                "mode":"offline","real_account":false,"preview_state":self.options.preview_chat,
            })));
        }
        use chat_ui::Action;
        match output.action {
            Some(Action::Home) => {
                if (self.pending_send.is_none()&&self.forward_pending.is_none()) && self.pending_message_action.is_none() && self.upload_pending_channel.is_none() && !self.chat_controls.opening_dm {
                    self.chat_controls.voice_stage_channel=None;
                    self.dm_view = true;
                    self.chat_controls.friends_view=true;
                    self.state.member_list.clear();
                    self.request_member_list(ui.ctx(),discord_native_egui::member_list::FIRST_PAGE);
                    self.chat_controls.message_search.clear();self.chat_controls.open_message=None;
                    self.chat_controls.channel_search.clear();
                    self.chat_controls.composer_emoji=None;
                } else { self.status = "Aguarde o envio pendente antes de trocar de conversa.".into(); }
            }
            Some(Action::InvitePreview{request,code})=>{
                let current=self.chat_controls.invite_dialog.as_ref().is_some_and(|d|d.awaiting_preview(request));
                let scope=self.history_scope.clone().filter(|(account,_)|account==&self.state.user.id
                    &&self.state.locally_authenticated&&!self.state.permissions_suspended);
                let submitted=if current {
                    if let Some((account,epoch))=scope {
                        self.submit(ui.ctx(),discord_native_egui::worker::Command::InvitePreview{account,epoch,request,code})
                    }else{false}
                }else{false};
                if !submitted {
                    if let Some(dialog)=self.chat_controls.invite_dialog.as_mut(){
                        dialog.receive_preview(request,Err(discord_native_egui::invite_model::PreviewError::NotPermitted));
                    }
                }
            }
            Some(Action::Guild(i)) => {
                if (self.pending_send.is_none()&&self.forward_pending.is_none()) && self.pending_message_action.is_none() && self.upload_pending_channel.is_none() && !self.chat_controls.opening_dm {
                    self.chat_controls.voice_stage_channel=None;
                    if let Some(guild)=self.state.guilds.get(i) {
                        // The first text channel can be denied. Select a known
                        // accessible text channel; a voice-only/unavailable guild
                        // still opens its sidebar without issuing Fetch("").
                        let same_guild=!self.dm_view&&self.state.selected_guild==i;
                        let unavailable=guild.unavailable;
                        let target=guild_landing_channel(&self.state,i,same_guild);
                        let expected=target.clone().unwrap_or_default();
                        self.choose_channel(ui.ctx(),expected.clone());
                        if self.state.selected_channel==expected {
                            self.state.selected_guild=i;
                            self.dm_view=false;
                            self.chat_controls.channel_search.clear();
                            self.chat_controls.members_open=false;
                            self.chat_controls.guild_profile=None;
                            if unavailable {self.status="O servidor está temporariamente indisponível.".into();}
                        }
                    }
                } else { self.status = "Aguarde o envio pendente antes de trocar de servidor.".into(); }
            }
            Some(Action::Channel(id)) => {
                self.chat_controls.voice_stage_channel=None;
                self.choose_channel(ui.ctx(), id);
            }
            Some(Action::Voice(guild, channel)) => {
                // Complete local monitor cleanup before any new voice owner.
                self.mic_test.take();
                self.sync_audio(ui.ctx());
                self.voice_failure = None;
                self.status.clear();
                if self.options.live && !self.demo {
                    let requested=(guild.clone(),channel.clone());
                    self.voice_join_pending=self.submit(ui.ctx(), discord_native_egui::worker::Command::VoiceJoin {
                        guild, channel, capture:self.capture_audio, output:true,
                    });
                    if self.voice_join_pending {self.voice_clock.request(&requested.0,&requested.1);}
                } else if self.demo {
                    self.state.voice = Some(discord_native_egui::model::VoiceState {
                        user_id:self.state.user.id.clone(), channel_id:Some(channel),guild_id:Some(guild),..Default::default()
                    });
                    self.status = "Voz em demonstração: nenhum dispositivo foi aberto.".into();
                }
            }
            Some(Action::Forward(message))=>self.start_forward(message),
            Some(Action::Send) => {
                let content = self.composer.clone();
                if let Some((channel,message))=self.chat_controls.reply_to.clone().filter(|(channel,_)|channel==&self.state.selected_channel) {
                    let _=channel;
                    self.start_message_action(ui.ctx(),discord_native_egui::message_actions::MessageAction::Reply{message,content});
                }else if self.demo {
                    if self.state.push_message(Message {
                        interaction:Default::default(),
                        id:format!("local-{}",self.frame_count),channel_id:self.state.selected_channel.clone(),
                        author:self.state.user.clone(),content,timestamp:"2026-10-15T00:00:00Z".into(),attachments:vec![],embeds:vec![],pinned:false,
                    }) { self.composer.clear();self.status.clear(); }
                    else { self.status = "Mensagem excede os limites da demonstração.".into(); }
                } else {
                    let channel=self.state.selected_channel.clone();
                    if (self.pending_send.is_some()||self.forward_pending.is_some())||self.pending_message_action.is_some()
                        ||self.upload_pending_channel.is_some(){
                        self.status="Aguarde a operação atual antes de enviar outra mensagem.".into();
                    }else if let Some(ticket)=self.next_rest_ticket(channel){
                        if !self.save_composer_draft(){return;}
                        let draft_generation=self.composer_drafts.generation(&ticket.channel).unwrap_or(0);
                        if self.submit(ui.ctx(),discord_native_egui::worker::Command::SendTracked{ticket:ticket.clone(),content:content.clone()}){
                            self.pending_send=Some(PendingSend{ticket,content,draft_generation});
                            self.status="Enviando…".into();
                        }
                    }else{self.status="Aguarde a confirmação da sessão antes de enviar.".into();}
                }
            }
            Some(Action::ChannelAdmin(operation))=>{
                let scope=self.history_scope.as_ref().filter(|(account,epoch)|
                    account==&self.state.user.id&&*epoch!=0&&self.state.locally_authenticated&&!self.state.permissions_suspended).cloned();
                let valid=self.chat_controls.channel_admin.as_ref().is_some_and(|d|d.account==self.state.user.id
                    &&d.confirmed&&d.pending.is_none()&&!d.accepted&&d.operation()==operation)
                    &&operation.decision(&self.state).is_allowed()&&!self.demo;
                if valid && let Some((account,epoch))=scope {
                    if let Some(request)=self.chat_controls.admin_request.checked_add(1) {
                        self.chat_controls.admin_request=request;
                        let submitted=self.submit(ui.ctx(),discord_native_egui::worker::Command::ChannelAdmin{account,epoch,request,operation});
                        if let Some(draft)=&mut self.chat_controls.channel_admin {
                            if submitted{draft.pending=Some(request);}else{draft.error=Some("Não foi possível enviar. Confira a conexão e as permissões antes de tentar novamente.");}
                        }
                    }
                }else if let Some(draft)=&mut self.chat_controls.channel_admin{
                    draft.confirmed=false;
                    draft.error=Some("Sessão ou permissão indisponível. Reabra a edição após conectar.");
                }
            }
            Some(Action::ChannelSetting(edit))=>{
                let scope=self.history_scope.as_ref().filter(|(account,epoch)|
                    account==&self.state.user.id&&*epoch!=0&&self.state.locally_authenticated&&!self.state.permissions_suspended).cloned();
                let valid=self.chat_controls.channel_admin.as_ref().is_some_and(|d|
                    d.account==self.state.user.id&&d.pending.is_none()&&!d.accepted
                    &&d.setting.confirmed&&d.setting_operation().as_ref()==Some(&edit))
                    &&edit.decision(&self.state).is_allowed()&&!self.demo;
                if valid && let Some((account,epoch))=scope {
                    if let Some(request)=self.chat_controls.admin_request.checked_add(1){
                        self.chat_controls.admin_request=request;
                        let submitted=self.submit(ui.ctx(),discord_native_egui::worker::Command::ChannelSetting{
                            account,epoch,request,edit});
                        if let Some(draft)=&mut self.chat_controls.channel_admin{
                            if submitted{draft.pending=Some(request);draft.setting.epoch=Some(epoch);}
                            else{draft.error=Some("Não foi possível enviar. Revise a conexão antes de tentar novamente.");}
                        }
                    }
                }else if let Some(draft)=&mut self.chat_controls.channel_admin{
                    draft.setting.confirmed=false;
                    draft.error=Some("Sessão ou permissão indisponível. Reabra a edição após conectar.");
                }
            }
            Some(Action::Message(action))=>self.start_message_action(ui.ctx(),action),
            Some(Action::OpenDm(recipient))=>{
                if (self.pending_send.is_some()||self.forward_pending.is_some())||self.pending_message_action.is_some()||self.upload_pending_channel.is_some()||self.chat_controls.opening_dm{self.status="Aguarde a operação pendente antes de abrir uma DM.".into();}
                else if let Some(id)=self.state.private_channels.iter().find(|c|c.kind==1&&(c.recipients.iter().any(|u|u.id==recipient)||c.recipient_ids.contains(&recipient))).map(|c|c.id.clone()){
                    self.choose_channel(ui.ctx(),id);
                }else if self.demo{self.status="Esta conversa não faz parte da demonstração local.".into();}
                else if self.state.social.relationships.get(&recipient).is_some_and(|r|r.kind==2){self.status="Desbloqueie esta pessoa pelo cliente oficial para abrir uma DM.".into();}
                else {
                    if let Some((account,epoch,request))=self.next_rest_identity(){
                        let ticket=discord_native_egui::worker::DmTicket{account,epoch,request,recipient};
                        if self.submit(ui.ctx(),discord_native_egui::worker::Command::OpenDmTracked{ticket:ticket.clone()}){
                            self.pending_dm=Some(ticket);self.chat_controls.opening_dm=true;
                            self.status="Abrindo conversa…".into();
                        }
                    }else{self.status="Aguarde a conexão antes de abrir a conversa.".into();}
                }
            }
            Some(Action::Pins(before))=>{
                self.chat_controls.pins_open=true;
                if self.state.selected_channel.is_empty()||self.state.pins.loading{return;}
                let channel=self.state.selected_channel.clone();
                let generation=self.state.pins.start(channel.clone());
                if self.demo {
                    let page=discord_native_egui::social::PinPage{items:self.state.messages.iter().filter(|m|m.pinned).take(50).map(|message|discord_native_egui::social::PinItem{pinned_at:message.timestamp.clone(),message:message.clone()}).collect(),has_more:false};
                    self.state.pins.finish(&channel,generation,Ok(page));
                }else{
                    let submitted=if let Some(ticket)=self.next_rest_ticket(channel.clone()){
                        if self.submit(ui.ctx(),discord_native_egui::worker::Command::FetchPinsTracked{ticket:ticket.clone(),before,generation}){
                            self.pending_pins=Some(PendingPins{ticket,generation,intent:PinsIntent::Fetch});true
                        }else{false}
                    }else{false};
                    if !submitted{self.state.pins.finish(&channel,generation,Err("Não foi possível solicitar os fixados. Tente novamente."));}
                }
            }
            Some(Action::SetPin(message,pinned))=>{
                let channel=self.state.selected_channel.clone();
                let known=self.state.messages.iter().any(|m|m.id==message&&m.channel_id==channel)||self.state.pins.page.items.iter().any(|p|p.message.id==message&&p.message.channel_id==channel);
                if !known||self.state.pins.loading{return;}
                if self.demo {
                    for m in &mut self.state.messages{if m.id==message{m.pinned=pinned;}}
                    self.state.pins.mark_stale();
                    self.status="Fixação alterada somente na demonstração local.".into();
                }else{
                    let generation=self.state.pins.start(channel.clone());
                    let submitted=if let Some(ticket)=self.next_rest_ticket(channel.clone()){
                        let intent=PinsIntent::Change{message:message.clone(),pinned};
                        if self.submit(ui.ctx(),discord_native_egui::worker::Command::SetPinTracked{ticket:ticket.clone(),message,pinned,generation}){
                            self.pending_pins=Some(PendingPins{ticket,generation,intent});true
                        }else{false}
                    }else{false};
                    if !submitted{self.state.pins.finish(&channel,generation,Err("Não foi possível alterar a fixação. Tente novamente."));}
                }
            }
            Some(Action::Audio(action))=>self.audio_action(ui.ctx(),action),
            Some(Action::Settings) => { self.settings_tab=modal_ui::SettingsTab::Account; self.show_settings = !self.show_settings; self.chat_controls.pins_open=false; self.chat_controls.quick_menu=None; },
            Some(Action::VoiceSettings) => { self.settings_tab=modal_ui::SettingsTab::Voice; self.show_settings=true; self.chat_controls.pins_open=false; self.chat_controls.quick_menu=None; },
            Some(Action::Attach) => { self.open_file_picker(ui.ctx()); self.chat_controls.quick_menu=None; }
            Some(Action::LeaveVoice) => { self.chat_controls.voice_stage_channel=None; self.revoke_native_video();self.native_identity_intent=None;self.native_identity_flow=None;self.voice_clock.clear();self.voice_join_pending=false; self.voice_failure=None; self.status.clear(); self.state.screen_share.reset_transport(); self.chat_controls.watch_request=self.chat_controls.watch_request.wrapping_add(1).max(1); self.next_share_request=self.next_share_request.wrapping_add(1).max(1); if self.demo {self.chat_controls.preview_voice=false;}else{self.submit(ui.ctx(),discord_native_egui::worker::Command::VoiceStop);} }
            Some(Action::ShareScreen(channel)) => {
                self.status.clear();
                let scope=self.history_scope.as_ref().filter(|(account,epoch)|
                    account==&self.state.user.id&&*epoch!=0
                        &&self.state.locally_authenticated&&!self.state.permissions_suspended).cloned();
                if self.demo || !self.options.live {
                    self.status="Transmissão disponível apenas após entrar numa sessão real.".into();
                } else if !self.state.voice.as_ref().is_some_and(|v|v.channel_id.as_deref()==Some(channel.as_str())) {
                    self.status="Entre neste canal de voz antes de transmitir.".into();
                } else if let Some((account,epoch))=scope {
                    self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                    let request=self.next_share_request;
                    if self.submit(ui.ctx(),discord_native_egui::worker::Command::ShareRequest {
                        account:account.clone(),epoch,request,channel:channel.clone(),
                    }) {
                        // Worker owns a *single* media role; submitting Share
                        // supersedes any previous Watch and stops its actor.
                        // Retire the watch UI/frame request in the same tick.
                        self.revoke_native_video();
                        native_media_role::entered_share(&mut self.state.screen_share,
                            &mut self.chat_controls.watch_request);
                        self.native_identity_flow=None;
                        self.native_identity_intent=None;
                        self.chat_controls.share.request=request;
                        self.chat_controls.share.phase=chat_ui::SharePhase::AwaitingConsent;
                        self.chat_controls.share.error=None;
                        self.state.screen_share.channel=channel.clone();
                        self.state.screen_share.broadcast=discord_native_egui::state::BroadcastPhase::Requested;
                        if self.submit(ui.ctx(),discord_native_egui::worker::Command::BeginNativeIdentity {
                            account:account.clone(),epoch,request,channel:channel.clone(),
                        }) {
                            self.native_identity_intent=Some((account,epoch,request,channel.clone()));
                        }
                    }
                } else {
                    self.status="Aguarde a autenticação da conta antes de transmitir.".into();
                }
            }
            Some(Action::StopShare(channel)) => {
                if self.state.screen_share.channel==channel {
                    let queued = self.history_scope.clone().is_some_and(|(account,epoch)|
                        self.submit(ui.ctx(),discord_native_egui::worker::Command::StopNativeMedia {
                            account,epoch,request:self.chat_controls.share.request,
                            channel:channel.clone(),
                        }));
                    self.revoke_native_video();
                    self.native_identity_flow=None;
                    self.native_identity_intent=None;
                    self.state.screen_share.reset_transport();
                    self.chat_controls.share.phase=chat_ui::SharePhase::Idle;
                    self.chat_controls.share.error=None;
                    self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                    self.status=if queued {
                        "Parada da transmissão solicitada.".into()
                    } else {
                        "Exibição encerrada localmente; a parada remota não foi confirmada.".into()
                    };
                }
            }
            Some(Action::Watch(channel)) => {
                self.status.clear();
                // Same identity gate as Action::Voice / RestTicket: an
                // authenticated, non-suspended scope. Demo never submits.
                let scope=self.history_scope.as_ref().filter(|(account,epoch)|
                    account==&self.state.user.id&&*epoch!=0
                        &&self.state.locally_authenticated&&!self.state.permissions_suspended).cloned();
                if self.demo {
                    self.status="Transmissão indisponível neste modo de demonstração.".into();
                } else if !self.state.voice.as_ref().is_some_and(|voice| voice.channel_id.as_deref()==Some(channel.as_str())) {
                    self.status="Entre neste canal de voz antes de assistir.".into();
                } else if let Some((account,epoch))=scope {
                    if let Some(request)=self.chat_controls.watch_request.checked_add(1) {
                        self.chat_controls.watch_request=request;
                        if self.submit(ui.ctx(),discord_native_egui::worker::Command::WatchRequest{
                            account:account.clone(),epoch,request,channel:channel.clone(),
                        }) {
                            // Switching to Watch stops the old sender actor
                            // in Core; never keep its Requested/Live badges
                            // or admit a delayed publisher result afterward.
                            self.revoke_native_video();
                            native_media_role::entered_watch(&mut self.state.screen_share,
                                &mut self.chat_controls.share,&mut self.next_share_request);
                            self.native_identity_flow=None;
                            self.native_identity_intent=None;
                            self.state.screen_share.channel=channel.clone();
                            self.state.screen_share.watch=discord_native_egui::state::WatchPhase::Joining;
                            if self.submit(ui.ctx(),discord_native_egui::worker::Command::BeginNativeIdentity {
                                account:account.clone(),epoch,request,channel:channel.clone(),
                            }) {
                                self.native_identity_intent=Some((account,epoch,request,channel));
                            }
                        }
                    }
                } else {
                    self.status="Aguarde a conexão antes de assistir.".into();
                }
            }
            Some(Action::History) if self.demo => {
                let start=self.state.messages.front().and_then(|m|m.id.parse::<usize>().ok()).unwrap_or(1000).saturating_sub(1000+MESSAGE_LIMIT);
                self.state.load_demo_page(start);
            }
            Some(Action::RecentHistory) if !self.demo&&self.state.locally_authenticated=>{
                let channel=self.state.selected_channel.clone();
                if self.history_request.is_none()&&self.state.channel_permissions(&channel).actions.read_pins.is_allowed() {
                    if let Some((account,epoch))=self.history_scope.clone() {
                        if let Some(request)=self.next_history_request.checked_add(1) {
                            if self.submit(ui.ctx(),discord_native_egui::worker::Command::HistoryPage{
                                account:account.clone(),epoch,request,channel:channel.clone(),before:String::new(),limit:50,
                            }) {
                                self.next_history_request=request;
                                self.history_request=Some(HistoryPageRequest{account,epoch,request,channel,before:String::new(),window_front:String::new()});
                                self.chat_controls.history_busy=true;self.history_error=None;
                                self.status="Carregando mensagens recentes…".into();
                            }
                        }
                    }
                }
            }
            Some(Action::History) if !self.demo&&(self.options.live||self.options.local_server.is_some())&&self.state.locally_authenticated=>{
                use discord_native_egui::worker::Command;
                let channel=self.state.selected_channel.clone();
                if !self.state.channel_permissions(&channel).actions.read_pins.is_allowed()
                    ||self.history_loading||self.history_request.is_some()||self.chat_controls.history_end{
                    self.status="Acesso de leitura ou operação pendente impede buscar mais mensagens.".into();
                }else if let (Some((account,epoch)),Some(window_front))=(self.history_scope.clone(),
                    self.state.messages.front().map(|m|m.id.clone())){
                    let before=self.history_cursor.as_ref().filter(|cursor|
                        cursor.account==account&&cursor.epoch==epoch&&cursor.channel==channel
                            &&cursor.window_front==window_front)
                        .map(|cursor|cursor.before.clone()).unwrap_or_else(||window_front.clone());
                    if account!=self.state.user.id||before.parse::<u64>().ok().is_none_or(|id|id==0){
                        self.status="Histórico indisponível nesta sessão.".into();
                    }else if let Some(request)=self.next_history_request.checked_add(1){
                        self.next_history_request=request;
                        if self.submit(ui.ctx(),Command::HistoryPage{account:account.clone(),epoch,request,
                            channel:channel.clone(),before:before.clone(),limit:50}){
                            self.history_request=Some(HistoryPageRequest{account,epoch,request,channel,before,window_front});
                            self.chat_controls.history_busy=true;self.history_error=None;
                            self.status="Carregando mensagens anteriores…".into();
                        }
                    }
                }
            }
            _ => {}
        }
        self.show_attachment_review(ui.ctx());
        self.show_forward_review(ui.ctx());
        let _=self.save_composer_draft();
    }
    fn screenshot_events(&mut self, ctx: &egui::Context) {
        if let Some(path) = self.options.screenshot.as_ref() {
            let image = ctx.input(|i| {
                i.events.iter().find_map(|event| {
                    if let egui::Event::Screenshot { image, .. } = event {
                        Some(image.clone())
                    } else {
                        None
                    }
                })
            });
            if let Some(image) = image {
                let result = (|| -> Result<(), Box<dyn std::error::Error>> {
                    let file = std::fs::File::create(path)?;
                    let mut encoder = png::Encoder::new(
                        std::io::BufWriter::new(file),
                        image.size[0] as u32,
                        image.size[1] as u32,
                    );
                    encoder.set_color(png::ColorType::Rgba);
                    encoder.set_depth(png::BitDepth::Eight);
                    let mut writer = encoder.write_header()?;
                    let pixels: Vec<u8> = image.pixels.iter().flat_map(|p| p.to_array()).collect();
                    writer.write_image_data(&pixels)?;
                    if self.options.preview_login.is_some() || self.options.preview_chat.is_some() {
                        let layout_id = if self.options.preview_chat.is_some() { "chat-layout" } else { "login-layout" };
                        if let Some(mut layout) = ctx.data(|d| {
                            d.get_temp::<serde_json::Value>(egui::Id::new(layout_id))
                        }) {
                            layout["viewport"] = serde_json::json!({"width":image.size[0],"height":image.size[1],"pixels_per_point":ctx.pixels_per_point()});
                            std::fs::write(
                                path.with_extension("json"),
                                serde_json::to_vec_pretty(&layout)?,
                            )?;
                        }
                    }
                    Ok(())
                })();
                if result.is_err() {
                    eprintln!("SCREENSHOT_FAILED");
                }
                self.quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
}

fn avatar(ui: &mut egui::Ui, name: &str, size: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let color = match name {
        "Marina" => Color32::from_rgb(87, 151, 116),
        "Lucas" => Color32::from_rgb(134, 108, 185),
        "Sofia" => Color32::from_rgb(167, 108, 86),
        _ => ACCENT,
    };
    ui.painter().circle_filled(rect.center(), size / 2., color);
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        name.chars().next().unwrap_or('U'),
        FontId::proportional(size * 0.48),
        TEXT,
    );
}

/// A queued authentication callback cannot complete a cancellation. The worker
/// acknowledges its shutdown through AuthCleared after closing the session.
fn stale_during_login_cancel(event: &discord_native_egui::worker::Event) -> bool {
    use discord_native_egui::worker::Event;
    matches!(event,
        Event::QrFingerprint(_) | Event::AuthScanned(_) | Event::CaptchaReady
            | Event::SessionProgress(_) | Event::QrClosed | Event::AuthFailed(_)
            | Event::MfaReady { .. } | Event::Gateway(_))
}

impl eframe::App for NativeApp {
    fn on_exit(&mut self,_gl:Option<&eframe::glow::Context>){
        self.revoke_native_video();
        self.mic_test.take();
        if self.audio_save_at.take().is_some()&&self.manual_permit().is_ok(){
            let _=discord_native_egui::audio_control::save_preferences(true,&self.audio_control.settings());
        }
    }
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(rx) = self.bootstrap_rx.as_ref() {
            if let Ok(available) = rx.try_recv() {
                self.bootstrap = if available {
                    Bootstrap::Available
                } else {
                    Bootstrap::Failed
                };
                self.bootstrap_rx = None;
            }
        }
        if let Some(tray) = self.tray.as_ref() {
            for event in tray.events() {
                match event {
                    fastframe_tray::Event::Menu("quit") => {
                        self.quit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    fastframe_tray::Event::Toggle | fastframe_tray::Event::Menu("show") => {
                        self.hidden = !self.hidden;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(!self.hidden));
                        if !self.hidden {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        }
                    }
                    fastframe_tray::Event::Show => {
                        self.hidden = false;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    _ => {}
                }
            }
        }
        if ctx.input(|i| i.viewport().close_requested())
            && !self.quit
            && self
                .tray
                .as_ref()
                .is_some_and(fastframe_tray::Tray::is_shown)
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.hidden = true;
        }
        // Tray visibility affects anonymous image work only. Voice, signalling
        // and the authenticated worker must continue independently.
        self.avatar_cache.set_window_hidden(self.hidden);
        let mut events = Vec::new();
        if let Some(worker) = self.worker.as_mut() {
            for _ in 0..32 {
                match worker.events.try_recv() {
                    Ok(event) => events.push(event),
                    Err(_) => break,
                }
            }
        }
        for event in events {
            use discord_native_egui::worker::Event;
            // Events queued before LoginCancel must not resurrect a QR, retry
            // prompt, or progress label while the worker is shutting down.
            if self.login_cancel_pending && stale_during_login_cancel(&event) {
                continue;
            }
            match event {
                Event::NativeVideo { session, video_key, frame, pending } => {
                    // Release the one-frame event permit even when the UI has
                    // retired the call and must discard this old frame.
                    pending.store(false,std::sync::atomic::Ordering::Release);
                    // An E2EE-verified pixel is necessary but not sufficient:
                    // the UI must also be waiting for this exact local
                    // request and authenticated account/voice epoch. First
                    // accepted pixels bind the entire session; a signed
                    // stream refresh or stale worker cannot replace it.
                    let valid = native_media_ui::verified_video_matches_ui(
                        &session, video_key, frame.frame().key,
                        native_media_ui::NativeVideoUiScope {
                            account: &self.state.user.id,
                            history_scope: self.history_scope.as_ref()
                                .map(|(account, epoch)| (account.as_str(), *epoch)),
                            watch_request: self.chat_controls.watch_request,
                            channel: &self.state.screen_share.channel,
                            voice_channel: self.state.voice.as_ref()
                                .and_then(|voice| voice.channel_id.as_deref()),
                            eligible: !self.demo && self.options.live
                                && self.state.locally_authenticated
                                && !self.state.permissions_suspended
                                && matches!(self.state.screen_share.watch,
                                    discord_native_egui::state::WatchPhase::Joining |
                                    discord_native_egui::state::WatchPhase::Watching),
                            bound_session: self.native_video_session.as_ref(),
                        },
                    );
                    if valid {
                        let ui_generation=session.request.request_id;
                        let first_ui_frame=self.native_last_video_at.is_none();
                        if self.native_video_session.is_none() {
                            self.native_video_mailbox.reset_session(Some(ui_generation));
                            self.native_video_session=Some(session);
                        }
                        if self.native_video_mailbox.publish_verified(ui_generation,frame) {
                            if first_ui_frame {
                                discord_native_egui::worker::native_media_checkpoint(
                                    discord_native_egui::worker::NativeMediaCheckpoint::FirstVerifiedFrameUiAccepted);
                            }
                            self.native_last_video_at=Some(Instant::now());
                            ctx.request_repaint_after(NATIVE_VIDEO_STALE_AFTER);
                            self.state.screen_share.watch=
                                discord_native_egui::state::WatchPhase::Watching;
                        } else if self.native_video_last_reject_report_at.is_none_or(|last|
                            last.elapsed()>=Duration::from_secs(10)) {
                            discord_native_egui::worker::native_media_checkpoint(
                                discord_native_egui::worker::NativeMediaCheckpoint::FirstVerifiedFrameUiRejected);
                            self.native_video_last_reject_report_at=Some(Instant::now());
                        }
                    } else if self.native_video_last_reject_report_at.is_none_or(|last|
                        last.elapsed()>=Duration::from_secs(10)) {
                        discord_native_egui::worker::native_media_checkpoint(
                            discord_native_egui::worker::NativeMediaCheckpoint::FirstVerifiedFrameUiRejected);
                        self.native_video_last_reject_report_at=Some(Instant::now());
                    }
                }
                Event::NativeShareLive { account, epoch, request, channel } => {
                    let matches=self.history_scope.as_ref().is_some_and(|(id,current)|
                        id==&account && *current==epoch)
                        && self.state.user.id==account
                        && self.next_share_request==request
                        && self.state.screen_share.channel==channel
                        && self.state.voice.as_ref().is_some_and(|voice|
                            voice.channel_id.as_deref()==Some(channel.as_str()))
                        && self.state.locally_authenticated
                        && !self.state.permissions_suspended
                        && matches!(self.state.screen_share.broadcast,
                            discord_native_egui::state::BroadcastPhase::Requested);
                    if matches {
                        discord_native_egui::worker::native_media_checkpoint(
                            discord_native_egui::worker::NativeMediaCheckpoint::FirstSenderFrameSent);
                        self.state.screen_share.broadcast=
                            discord_native_egui::state::BroadcastPhase::Live;
                        self.chat_controls.share.phase=chat_ui::SharePhase::Capturing;
                        self.chat_controls.share.error=None;
                    }
                }
                Event::AudioSettingsFailed(message)=>{self.chat_controls.audio_preview.error=Some(message);}
                Event::MfaReady{methods,rejected}=>{
                    self.email_login=true;self.choose_saved=false;self.qr=None;self.captcha_available=false;self.auth_pending=false;
                    self.credentials.challenge(credential_ui::Methods{totp:methods.totp,backup:methods.backup},rejected);
                    self.status=if rejected{"Código inválido. Confira e tente novamente.".into()}else{String::new()};
                }
                Event::SavedAccount(profile)=>{
                    self.saved_avatar=profile.as_ref().and_then(|p|p.avatar()).map(|rgba|ctx.load_texture("saved-account-avatar",egui::ColorImage::from_rgba_unmultiplied([40,40],&rgba),egui::TextureOptions::LINEAR));
                    if let Some(profile)=&profile{self.avatar_cache.watch_saved_account(profile);self.saved_slot_available=true;}
                    else{self.saved_slot_available=false;self.choose_saved=false;}
                    self.saved_account=profile;
                }
                Event::QrFingerprint(fingerprint) => {
                    self.qr =
                        qrcode::QrCode::new(format!("https://discord.com/ra/{fingerprint}")).ok();
                    self.status = "Escaneie o QR e confirme o login no aplicativo oficial.".into();
                }
                Event::AuthScanned(user) => {
                    self.status = format!("Confirme a sessão de {} no celular.", user.username);
                }
                Event::CaptchaReady => {
                    self.qr = None;
                    self.captcha_available = true;
                    self.auth_pending = true;
                    self.status="Verificação pendente (fase: captcha_waiting). Clique em Resolver CAPTCHA oficial e conclua o desafio na janela temporária.".into();
                }
                Event::AuthFailed(failure) => {
                    self.captcha_available = false;
                    self.qr = None;
                    self.auth_pending = false;
                    self.credentials.clear_secrets();
                    self.status = if self.email_login{failure.ui_message().replace("Login por QR","Entrada")}else{failure.ui_message()};
                }
                Event::SessionProgress(phase) => {
                    if !self.state.locally_authenticated {
                        if matches!(
                            phase,
                            discord_native_egui::remote_auth::AuthPhase::PendingLoginReceived
                                | discord_native_egui::remote_auth::AuthPhase::TicketExchangeHttp
                                | discord_native_egui::remote_auth::AuthPhase::TokenDecrypt
                        ) {
                            self.qr = None;
                        }
                        self.auth_pending = true;
                        self.status = format!("Conectando sessão (fase: {}).", phase.code());
                    }
                }
                Event::QrClosed => {
                    self.captcha_available = false;
                    self.qr = None;
                    self.auth_pending = true;
                }
                Event::AuthCleared => {
                    // An AuthCleared queued by earlier authentication work is
                    // not the acknowledgement for this LoginCancel. The worker
                    // emits MemoryClosed before its final AuthCleared.
                    if self.login_cancel_pending && !self.login_cancel_memory_closed {
                        continue;
                    }
                    let canceled_by_user=self.login_cancel_pending;
                    self.login_cancel_pending=false;
                    self.login_cancel_memory_closed=false;                    self.revoke_native_video();
                    self.credentials.clear_secrets();
                    self.captcha_available = false;
                    self.qr = None;
                    self.auth_pending = false;
                    if canceled_by_user { self.status="Entrada cancelada.".into(); }
                }
                Event::MemoryClosed => {
                    if self.login_cancel_pending {
                        self.login_cancel_memory_closed=true;
                    }
                    self.reset_composer();
                    self.pending_message_action=None;
                    self.voice_join_pending=false;                    self.mic_test.take();
                    self.captcha_available = false;
                    self.qr = None;
                    // LoginCancel emits MemoryClosed before AuthCleared. Keep
                    // the form locked during that gap so a new attempt cannot
                    // race the worker's final cancellation acknowledgement.
                    self.auth_pending = self.login_cancel_pending;
                    self.state = AppState::default();
                    self.avatar_cache.clear();
                    self.chat_controls = chat_ui::Controls { show_members:false,show_profile:true,friends_view:true,..Default::default() };
                    self.composer.clear();
                    self.pending_send = None;
                    self.upload_pending_channel = None;
                    self.history_loading = false;
                    self.history_ticket=None;self.deferred_fetch_channel=None;self.upload_ticket=None;
                    self.history_scope=None;self.forward_review=None;self.forward_pending=None;self.chat_controls.forward_message=None;self.history_request=None;self.history_cursor=None;self.history_error=None;
                    self.chat_controls.history_ready=false;self.chat_controls.history_busy=false;self.chat_controls.history_end=false;
                    self.file_picker = None;
                    self.audio_running = false;
                }
                Event::LoggedOut => {
                    self.login_cancel_pending=false;
                    self.login_cancel_memory_closed=false;
                    self.reset_composer();
                    self.pending_message_action=None;
                    self.mic_test.take();
                    self.email_login=false;self.credentials.clear();
                    self.saved_account=None;self.saved_avatar=None;self.saved_slot_available=false;self.choose_saved=false;
                    self.qr = None;
                    self.auth_pending = false;
                    self.demo = false;
                    self.state = AppState::default();
                    self.avatar_cache.clear();
                    self.chat_controls = chat_ui::Controls { show_members:false,show_profile:true,friends_view:true,..Default::default() };
                    self.worker = None;
                    self.history_ticket=None;self.deferred_fetch_channel=None;self.upload_ticket=None;
                    self.history_scope=None;self.forward_review=None;self.forward_pending=None;self.chat_controls.forward_message=None;self.history_request=None;self.history_cursor=None;self.history_error=None;
                    self.chat_controls.history_ready=false;self.chat_controls.history_busy=false;self.chat_controls.history_end=false;
                    self.upload_pending_channel = None;
                    self.file_picker = None;
                    self.audio_running = false;
                    self.voice_phase = discord_native_egui::voice::AudioSessionPhase::Idle;
                    self.voice_failure = None;
                    self.status = "Sessão encerrada e credencial do cliente removida.".into();
                }
                Event::Gateway(event) => {
                    if matches!(&event,discord_native_egui::protocol::GatewayEvent::Ready(_)|discord_native_egui::protocol::GatewayEvent::Reconnecting){
                        self.revoke_native_video();
                        self.state.screen_share.reset_transport();
                        self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                        self.chat_controls.watch_request=self.chat_controls.watch_request.wrapping_add(1).max(1);
                        self.chat_controls.share=Default::default();
                        self.chat_controls.channel_admin=None;
                        self.chat_controls.invite_dialog=None;
                        self.attachment_review=None;self.caption_ticket=None;self.file_picker=None;self.upload_pending_channel=None;
                        self.history_scope=None;self.forward_review=None;self.forward_pending=None;self.chat_controls.forward_message=None;self.history_request=None;self.history_cursor=None;self.history_error=None;
                        // The worker aborted in-flight REST work on this
                        // transition. Preserve the draft for explicit retry.
                        self.pending_send=None;self.upload_ticket=None;
                        invalidate_social_requests(&mut self.pending_dm,&mut self.pending_pins,
                            &mut self.pending_message_action,&mut self.state,&mut self.chat_controls);
                        self.history_ticket=None;self.deferred_fetch_channel=None;self.history_loading=false;
                        self.chat_controls.history_ready=false;self.chat_controls.history_busy=false;self.chat_controls.history_end=false;
                    }
                    match &event {
                        discord_native_egui::protocol::GatewayEvent::Reconnecting=>self.voice_clock.clear(),
                        discord_native_egui::protocol::GatewayEvent::VoiceStateUpdate(v) if v.user_id==self.state.user.id=>{
                            self.voice_clock.observe(v.guild_id.as_deref(),v.channel_id.as_deref(),Instant::now());
                        },
                        _=>{},
                    }
                    if matches!(&event,discord_native_egui::protocol::GatewayEvent::Ready(ready) if ready.user.id!=self.state.user.id) {
                        self.reset_composer();
                        self.pending_message_action=None;
                        self.chat_controls.reply_to=None;self.chat_controls.edit_message=None;self.chat_controls.delete_message=None;self.chat_controls.reaction_picker=None;self.chat_controls.message_error=None;
                    }
                    let previous=matches!(&event,discord_native_egui::protocol::GatewayEvent::Ready(_)).then(||(
                        self.state.user.id.clone(),self.state.locally_authenticated,self.state.selected_channel.clone(),
                        self.state.guilds.get(self.state.selected_guild).map(|g|g.id.clone())
                    ));
                    if matches!(event, discord_native_egui::protocol::GatewayEvent::Ready(_)) {
                        self.qr = None;
                        self.auth_pending = false;
                        self.status = "Sessão conectada (fase: ui_session_transition).".into();
                    }
                    let ready =
                        matches!(event, discord_native_egui::protocol::GatewayEvent::Ready(_));
                    let resumed=matches!(event,discord_native_egui::protocol::GatewayEvent::Resumed);
                    self.state.apply_gateway(event);
                    if (ready||resumed)&&!self.demo&&(self.options.live||self.options.local_server.is_some()) {
                        let _=self.submit(ctx,discord_native_egui::worker::Command::HistoryGetScope);
                    }
                    if ready && self.options.live {
                        self.email_login=false;self.credentials.clear();
                        let keep=previous.as_ref().is_some_and(|(user,authenticated,channel,_)|ui_feedback::keep_navigation(user,*authenticated,channel,&self.state));
                        if keep{
                            if let Some(index)=previous.as_ref().and_then(|(_,_,_,guild)|guild.as_ref()).and_then(|id|self.state.guilds.iter().position(|g|&g.id==id)){self.state.selected_guild=index;}
                        }else{self.dm_view=true;self.chat_controls.friends_view=true;}
                        self.status.clear();
                    } else if ready && !self.state.selected_channel.is_empty() {
                        self.choose_channel(ctx, self.state.selected_channel.clone());
                    }
                }
                Event::ChannelAdmin{account,epoch,request,operation,result}=>{
                    if self.history_scope.as_ref()!=Some(&(account.clone(),epoch))
                        ||account!=self.state.user.id{continue;}
                    if let Some(draft)=&mut self.chat_controls.channel_admin {draft.complete(&self.state.user.id,request,&operation,result);}
                }
                Event::ChannelSetting{account,epoch,request,edit,result}=>{
                    if self.history_scope.as_ref()!=Some(&(account.clone(),epoch))
                        ||account!=self.state.user.id{continue;}
                    if let Some(draft)=&mut self.chat_controls.channel_admin{
                        draft.complete_setting(&account,epoch,request,&edit,result);
                    }
                }
                // The native UI issues only tracked social commands. An old
                // untagged completion must not settle a current request.
                Event::DmOpened{..}|Event::Pins{..}|Event::PinChanged{..}|Event::MessageAction{..}=>{},
                Event::DmOpenedTracked{ticket,result}=>{
                    if self.pending_dm.as_ref()!=Some(&ticket)
                        ||!ticket.matches_scope(&self.state.user.id,ticket.epoch)
                        ||self.history_scope.as_ref()!=Some(&(ticket.account.clone(),ticket.epoch))
                        ||!self.state.locally_authenticated||self.state.permissions_suspended{continue;}
                    self.pending_dm=None;self.chat_controls.opening_dm=false;
                    if self.state.social.relationships.get(&ticket.recipient).is_some_and(|r|r.kind==2){
                        self.status="Esta pessoa está bloqueada. A conversa não foi aberta.".into();continue;
                    }
                    {
                        match result{
                            Ok(channel)=>{
                                let id=channel.id.clone();
                                if self.state.upsert_dm(channel){self.choose_channel(ctx,id);}
                                else{self.status="A conversa não pôde ser retida: limite local de canais atingido.".into();}
                            }
                            Err(error)=>self.status=error.into(),
                        }
                    }
                }
                Event::PinsTracked{ticket,generation,result}=>{
                    if !self.pending_pins.as_ref().is_some_and(|p|p.matches(&ticket,generation,&PinsIntent::Fetch))
                        ||!self.matches_live_rest_ticket(&ticket){continue;}
                    self.pending_pins=None;
                    let result=if self.state.channel_permissions(&ticket.channel).actions.read_pins.is_allowed(){result}
                        else{Err("A leitura desta conversa não está mais disponível.")};
                    self.state.pins.finish(&ticket.channel,generation,result);
                },
                Event::PinChangedTracked{ticket,message,pinned,generation,result}=>{
                    if !self.pending_pins.as_ref().is_some_and(|p|p.matches(&ticket,generation,&PinsIntent::Change{message:message.clone(),pinned}))
                        ||!self.matches_live_rest_ticket(&ticket){continue;}
                    self.pending_pins=None;
                    let channel=ticket.channel;
                    let result=if self.state.channel_permissions(&channel).actions.view.is_allowed(){result}
                        else{Err("A conversa mudou. Confira a fixação antes de tentar novamente.")};
                    if self.state.pins.channel==channel&&self.state.pins.generation==generation {
                        self.state.pins.loading=false;
                        match result{
                            Ok(())=>{
                                for m in &mut self.state.messages{if m.id==message&&m.channel_id==channel{m.pinned=pinned;}}
                                if !pinned{self.state.pins.page.items.retain(|p|p.message.id!=message);}
                                self.state.pins.mark_stale();
                                self.status=if pinned{"Mensagem fixada."}else{"Mensagem desafixada."}.into();
                            }
                            Err(error)=>self.state.pins.error=Some(error),
                        }
                    }
                }
                Event::History { channel, messages } => {
                    // Legacy consumer only; UI fetches have a scoped ticket.
                    if self.history_ticket.is_none()&&self.deferred_fetch_channel.is_none() {
                        let _=self.state.apply_history(&channel,messages);
                    }
                }
                Event::HistoryScope{account,epoch}=>{
                    let previous_media_scope=self.history_scope.clone();
                    self.history_scope=account.filter(|id|id==&self.state.user.id&&epoch!=0&&self.state.locally_authenticated&&!self.state.permissions_suspended)
                        .map(|id|(id,epoch));
                    if previous_media_scope!=self.history_scope {
                        self.revoke_native_video();
                        self.state.screen_share.reset_transport();
                        self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                        self.chat_controls.watch_request=self.chat_controls.watch_request.wrapping_add(1).max(1);
                        self.chat_controls.share=Default::default();
                    }
                    match self.forward_scope(){
                        Some(scope)=>{
                            if self.forward_review.as_ref().is_some_and(|review|!review.matches_scope(&scope)){self.forward_review=None;}
                            if self.forward_pending.as_ref().is_some_and(|pending|pending.ticket.account!=scope.account||pending.ticket.epoch!=scope.epoch){self.forward_pending=None;}
                        },
                        None=>{self.forward_review=None;self.forward_pending=None;},
                    }
                    let wrong_scope=|account:&String,epoch:u64|self.history_scope.as_ref()!=Some(&(account.clone(),epoch));
                    if self.pending_dm.as_ref().is_some_and(|t|wrong_scope(&t.account,t.epoch))
                        ||self.pending_pins.as_ref().is_some_and(|p|wrong_scope(&p.ticket.account,p.ticket.epoch))
                        ||self.pending_message_action.as_ref().is_some_and(|p|wrong_scope(&p.ticket.account,p.ticket.epoch)){
                        invalidate_social_requests(&mut self.pending_dm,&mut self.pending_pins,
                            &mut self.pending_message_action,&mut self.state,&mut self.chat_controls);
                    }
                    if self.pending_send.as_ref().is_some_and(|p|
                        self.history_scope.as_ref()!=Some(&(p.ticket.account.clone(),p.ticket.epoch))){
                        // The worker invalidated this session. Keep the draft
                        // available for an explicit retry after reconnect.
                        self.pending_send=None;
                    }
                    if self.upload_ticket.as_ref().is_some_and(|ticket|
                        self.history_scope.as_ref()!=Some(&(ticket.account.clone(),ticket.epoch))){
                        self.upload_ticket=None;self.upload_pending_channel=None;
                    }
                    if self.history_ticket.as_ref().is_some_and(|ticket|
                        self.history_scope.as_ref()!=Some(&(ticket.account.clone(),ticket.epoch))){
                        self.history_ticket=None;self.history_loading=false;
                    }
                    self.history_request=None;self.history_error=None;
                    self.chat_controls.history_ready=self.history_scope.is_some();
                    if self.chat_controls.channel_admin.as_ref().is_some_and(|d|
                        d.setting.epoch.is_some_and(|scope|self.history_scope.as_ref()
                            .is_none_or(|(account,epoch)|account!=&d.account||*epoch!=scope))){
                        self.chat_controls.channel_admin=None;
                    }
                    self.chat_controls.history_busy=false;self.chat_controls.history_end=false;
                    self.request_member_list(ctx,(self.chat_controls.members_visible.max(100).min(500)) as u16);
                    if let Some(channel)=self.deferred_fetch_channel.take(){
                        if self.state.selected_channel==channel&&self.history_scope.is_some(){
                            self.start_recent_history(ctx);
                        }else{
                            self.history_loading=false;
                            self.status="A sessão mudou ou ainda não está pronta. Reabra a conversa.".into();
                        }
                    }
                }
                Event::FetchTracked{ticket,result}=>{
                    if self.history_ticket.as_ref()!=Some(&ticket)||!self.matches_live_rest_ticket(&ticket){continue;}
                    self.history_ticket=None;
                    self.history_loading=false;
                    match result {
                        Ok(messages)=>{
                            if self.state.apply_history(&ticket.channel,messages){
                                self.chat_controls.motion_fetch_success_revision=
                                    self.chat_controls.motion_fetch_success_revision.wrapping_add(1);
                                self.history_error=None;
                                self.status.clear();
                            }
                            else{
                                self.history_error=Some("O histórico recebido não corresponde à conversa atual.");
                                self.status="O histórico recebido não corresponde à conversa atual.".into();
                            }
                        },
                        Err(error)=>{
                            self.history_error=Some(error);
                            self.status=error.into();
                        },
                    }
                }
                Event::SendTracked{ticket,result}=>{
                    if !self.pending_send.as_ref().is_some_and(|p|p.ticket==ticket)
                        ||!self.matches_live_rest_ticket(&ticket){continue;}
                    let pending=self.pending_send.take().expect("matched ticket");
                    match result{
                        Ok(message) if message.channel_id==ticket.channel
                            &&message.author.id==ticket.account
                            &&message.content==pending.content=>{
                            if !self.state.messages.iter().any(|m|m.id==message.id){
                                self.state.push_message(message);
                            }
                            if self.composer==pending.content
                                &&self.chat_controls.reply_to.is_none()
                                &&self.chat_controls.edit_message.is_none()
                                &&self.composer_drafts.acknowledge_plain_if_generation(&ticket.channel,&pending.content,pending.draft_generation){
                                self.composer.clear();
                            }
                            self.status.clear();
                        },
                        Ok(_)=>self.status="Resposta de envio inesperada. Confira a conversa antes de tentar novamente.".into(),
                        Err(error)=>self.status=error.into(),
                    }
                }
                Event::ForwardTracked{ticket,result}=>{
                    let current=self.forward_scope().filter(|scope|scope.account==ticket.account&&scope.epoch==ticket.epoch);
                    if current.is_none()||self.forward_pending.as_ref().is_none_or(|p|p.ticket!=ticket){continue;}
                    let mut pending=self.forward_pending.take().unwrap();
                    match pending.review.finish(&ticket,&current.unwrap(),result.map_err(|_|())){
                        forward_review::Finish::Accepted(receipt)=>{
                            if self.state.selected_channel==ticket.channel&&self.state.channel_permissions(&ticket.channel).actions.view.is_allowed(){
                                self.state.push_message(receipt.message);
                            }
                            self.chat_controls.resume_composer=true;
                            self.status="Mensagem encaminhada. Confira a conversa de destino.".into();
                        },
                        forward_review::Finish::Uncertain=>{self.forward_review=Some(pending.review);self.status="Encaminhamento não confirmado. Confira o destino antes de tentar novamente.".into();},
                        forward_review::Finish::Ignored=>{},
                    }
                },
                Event::UploadTracked{ticket,result}=>{
                    if self.upload_ticket.as_ref()!=Some(&ticket)||!self.matches_live_rest_ticket(&ticket){continue;}
                    self.upload_ticket=None;self.upload_pending_channel=None;
                    match result{
                        Ok(message) if message.channel_id==ticket.channel&&message.author.id==ticket.account=>{
                            if !self.state.messages.iter().any(|m|m.id==message.id){self.state.push_message(message);}
                            self.status.clear();
                        },
                        Ok(_)=>self.status="Resposta de anexo inesperada. Confira a conversa antes de tentar novamente.".into(),
                        Err(error)=>self.status=error.into(),
                    }
                }
                Event::UploadCaption{account,epoch,request,channel,result}=>{
                    let current=self.caption_ticket.as_ref().is_some_and(|p|
                        p.account==account&&p.epoch==epoch&&p.request==request&&p.channel==channel)
                        &&self.history_scope.as_ref()==Some(&(account.clone(),epoch))
                        &&self.state.locally_authenticated&&self.state.user.id==account;
                    if !current {continue;}
                    let ticket=self.caption_ticket.take().expect("current ticket");
                    self.upload_pending_channel=None;
                    match result{
                        Ok(message) if message.channel_id==channel&&message.author.id==account
                            &&message.content==ticket.review.caption
                            &&ticket.review.reply.as_ref().is_none_or(|target|target.accepts(&message))=>{
                            // ACK is correlated with the reviewed caption and reply.
                            // Keep newer text/target/edit created during the POST.
                            let reviewed_reply=ticket.review.reply.as_ref()
                                .map(|target|(target.channel.clone(),target.message.clone()));
                            if self.state.selected_channel==channel
                                &&self.composer==ticket.review.caption
                                &&self.chat_controls.reply_to==reviewed_reply
                                &&self.chat_controls.edit_message.is_none()
                                &&self.composer_drafts.generation(&channel)==ticket.draft_generation {
                                self.composer.clear();
                                self.chat_controls.reply_to=None;
                                self.composer_drafts.clear_channel(&channel);
                                self.chat_controls.resume_composer=true;
                            }
                            if self.state.selected_channel==channel
                                &&self.state.channel_permissions(&channel).actions.view.is_allowed()
                                &&!self.state.messages.iter().any(|m|m.id==message.id){
                                self.state.push_message(message);
                            }
                            self.status="Anexo enviado; confira a mensagem na conversa.".into();
                        }
                        Ok(_)|Err(_)=>{
                            let mut review=ticket.review;
                            review.error=Some("Envio não confirmado. A mensagem pode ter sido enviada. Feche esta revisão e confira a conversa antes de tentar novamente.");
                            self.attachment_review=Some(review);
                            self.status="Envio não confirmado. Confira a conversa antes de tentar novamente.".into();
                        },
                    }
                }
                Event::InvitePreview{account,epoch,request,result}=>{
                    if self.history_scope.as_ref()!=Some(&(account.clone(),epoch))
                        ||self.state.user.id!=account||!self.state.locally_authenticated||self.state.permissions_suspended{continue;}
                    if let Some(dialog)=self.chat_controls.invite_dialog.as_mut(){dialog.receive_preview(request,result);}
                }
                Event::HistoryPage{account,epoch,request,channel,before,result}=>{
                    let matching=self.history_request.as_ref().is_some_and(|p|
                        p.account==account&&p.epoch==epoch&&p.request==request&&p.channel==channel&&p.before==before);
                    if !matching||self.history_scope.as_ref()!=Some(&(account.clone(),epoch))
                        ||self.state.user.id!=account||self.state.selected_channel!=channel
                        ||!self.state.locally_authenticated{continue;}
                    let pending_page=self.history_request.take().expect("correlated history request");
                    self.chat_controls.history_busy=false;
                    use discord_native_egui::worker::HistoryPageFailure as F;
                    let access=self.state.channel_permissions(&channel).actions.read_pins;
                    if !access.is_allowed(){
                        self.history_error=Some("Sem confirmação de leitura; histórico não carregado.");
                        if access==discord_native_egui::permissions::Decision::Denied{
                            self.history_cursor=None;
                            self.state.messages.clear();self.state.timeline_revision=self.state.timeline_revision.wrapping_add(1);
                        }
                    }else if !before.is_empty() && self.state.messages.front()
                        .map(|m|m.id.as_str())!=Some(pending_page.window_front.as_str()) {
                        self.history_cursor=None;
                        self.history_error=Some("Janela de histórico mudou durante a busca. Recarregue a página anterior.");
                    }else{
                        match result{
                            Ok(messages)=>{
                                if before.is_empty() {
                                    self.history_cursor=None;
                                    if self.state.replace_recent_history(&channel,messages) {
                                        self.history_error=None;self.chat_controls.history_end=false;self.status.clear();
                                    }else{self.history_error=Some("Página de mensagens recentes inválida.");}
                                }else if messages.is_empty(){
                                    self.chat_controls.history_end=true;self.history_error=None;self.status.clear();
                                }else{
                                    let next_before=messages.first().map(|m|m.id.clone()).unwrap_or_default();
                                    let current_front=self.state.messages.front().map(|m|m.id.as_str());
                                    if current_front==Some(pending_page.window_front.as_str())
                                        && self.state.apply_older_history_cursor(
                                            &channel,&pending_page.window_front,&before,messages) {
                                        self.history_cursor=Some(HistoryCursor{
                                            account,epoch,channel:channel.clone(),
                                            window_front:self.state.messages.front().map(|m|m.id.clone()).unwrap_or_default(),
                                            before:next_before,
                                        });
                                        self.history_error=None;self.status.clear();
                                    }else{
                                        self.history_error=Some("Página de histórico inválida. Confira o canal antes de tentar novamente.");
                                    }
                                }
                            }
                            Err(F::Malformed)=>self.history_error=Some("Página de histórico inválida. Confira o canal antes de tentar novamente."),
                            Err(F::Forbidden|F::NotFound)=>{
                                self.history_cursor=None;
                                self.chat_controls.history_end=true;self.state.messages.clear();
                                self.state.timeline_revision=self.state.timeline_revision.wrapping_add(1);
                                self.history_error=Some("Acesso ao histórico revogado ou canal indisponível.");
                            }
                            Err(F::RateLimited)=>self.history_error=Some("Limite de requisições. Tente mais tarde."),
                            Err(F::SessionChanged)=>self.history_error=Some("Sessão alterada. Abra novamente a conversa."),
                            Err(F::Network)=>self.history_error=Some("Não foi possível carregar mensagens anteriores."),
                        }
                    }
                    if let Some(error)=self.history_error{self.status=error.into();}
                }
                Event::MessageActionTracked{ticket,result}=>{
                    use discord_native_egui::message_actions::{MessageAction as A,MessageActionResult as R};
                    if !self.pending_message_action.as_ref().is_some_and(|p|p.ticket==ticket)
                        ||!self.matches_live_rest_ticket(&ticket){continue;}
                    let pending=self.pending_message_action.take().unwrap();
                    let channel=ticket.channel;
                    if !self.state.channel_permissions(&channel).actions.view.is_allowed(){
                        self.chat_controls.message_error=Some("A conversa mudou. Confira a ação antes de tentar novamente.");continue;
                    }
                    match result {
                        Err(error)=>self.chat_controls.message_error=Some(error),
                        Ok(result)=>{
                            let current=self.state.messages.iter().chain(self.state.pins.page.items.iter().map(|p|&p.message)).find(|m|m.channel_id==channel&&m.id==pending.action.message_id());
                            let accepted=match (&pending.action,result) {
                                (A::Reply{..},R::Message(message))=>{
                                    // A newer Gateway copy can already include an edit.
                                    if !self.state.messages.iter().any(|m|m.channel_id==channel&&m.id==message.id){self.state.push_message(message);}
                                    true
                                }
                                (A::Edit{..},R::Message(message))=>{
                                    if current.is_some_and(|m|m.interaction.revision==pending.revision||m.content==message.content){
                                        // Preserve reactions/pin metadata that may have changed
                                        // while the HTTP edit was in flight.
                                        let patch=discord_native_egui::protocol::MessageUpdate{id:message.id,channel_id:message.channel_id,content:Some(message.content),edited_timestamp:message.interaction.edited_timestamp,author:None,timestamp:None,attachments:None,embeds:None,pinned:None,reactions:None};
                                        self.state.apply_gateway(discord_native_egui::protocol::GatewayEvent::MessageUpdate(patch));
                                    }
                                    true
                                }
                                (A::Delete{message},R::Deleted)=>{
                                    self.state.apply_gateway(discord_native_egui::protocol::GatewayEvent::MessageDelete(discord_native_egui::protocol::MessageDeleted{id:message.clone(),channel_id:channel.clone()}));true
                                }
                                (A::React{message,emoji,add},R::Reacted)=>{
                                    if current.is_some_and(|m|m.interaction.reaction_revision==pending.reaction_revision){self.state.confirm_own_reaction(&channel,message,emoji,*add);}
                                    true
                                }
                                _=>false,
                            };
                            if accepted{
                                if pending.draft_generation.is_none_or(|expected|
                                    self.composer_drafts.generation(&channel)==Some(expected)) {
                                    self.finish_message_action(&channel,&pending.action);
                                }else{
                                    // The operation succeeded, but an intervening edit
                                    // restored identical text in a *new* draft.
                                    self.chat_controls.message_error=None;
                                    self.status.clear();
                                }
                            }else{self.chat_controls.message_error=Some("Não foi possível confirmar a alteração. Tente novamente.");}
                        }
                    }
                }
                Event::Message(message) => {
                    // Caption uploads have their own account/epoch/request ticket.
                    // A message arriving in that channel is not its completion.
                    // Legacy Message events may update the timeline, but no
                    // longer acknowledge the UI's tracked Send.
                    self.state.push_message(message);
                }
                Event::VoiceWaitingEndpoint => {
                    self.status="Aguardando a alocação do servidor de voz…".into();
                }
                Event::VoiceFailed(failure) => {
                    self.revoke_native_video();
                    self.voice_clock.clear();
                    self.voice_join_pending=false;
                    self.status = failure.ui_message();
                    self.voice_failure = Some(failure);
                    self.voice_phase = discord_native_egui::voice::AudioSessionPhase::Failed;
                    self.audio_running = false;
                }
                Event::Failure(message) => {
                    // Untagged failures from canceled work cannot override a
                    // cancellation that is still awaiting worker confirmation.
                    if self.login_cancel_pending { continue; }
                    // This event has no request ID. In particular, failure of a
                    // background history fetch must not acknowledge a Send, and
                    // an unrelated REST failure must not retire an upload ticket.
                    match ui_feedback::untagged_failure_target(message) {
                        ui_feedback::UntaggedFailureTarget::Auth=>{
                            self.qr=None;self.auth_pending=false;
                        },
                        ui_feedback::UntaggedFailureTarget::Voice=>self.voice_join_pending=false,
                        ui_feedback::UntaggedFailureTarget::Unrelated=>{},
                    }
                    self.status = message.into();
                }
                Event::Watch { account, epoch, request, channel, result } => {
                    // Correlated reply only. Never grants video: `Ok` has no
                    // producer until a verified `AuthenticatedVideo` path
                    // exists, and `voice_participants` is display-only.
                    let correlated=self.history_scope.as_ref().is_some_and(|(scope_account,scope_epoch)|
                        scope_account==&account&&*scope_epoch==epoch)
                        &&account==self.state.user.id
                        &&request==self.chat_controls.watch_request
                        &&self.state.screen_share.channel==channel
                        &&self.state.voice.as_ref().is_some_and(|v|v.channel_id.as_deref()==Some(channel.as_str()));
                    if correlated {
                        if result.is_err() {
                            discord_native_egui::worker::native_media_checkpoint(
                                discord_native_egui::worker::NativeMediaCheckpoint::ActorFailure);
                            self.revoke_native_video();
                        }
                        self.state.screen_share.watch=match result {
                            Ok(()) => discord_native_egui::state::WatchPhase::Blocked{
                                reason:"Transmissão indisponível: nenhum quadro verificado chegou." },
                            Err(reason) => discord_native_egui::state::WatchPhase::Blocked{ reason },
                        };
                    }
                }
                Event::Share { account, epoch, request, channel, result } => {
                    let correlated=self.history_scope.as_ref().is_some_and(|(scope_account,scope_epoch)|
                        scope_account==&account&&*scope_epoch==epoch)
                        && account==self.state.user.id
                        && request==self.next_share_request
                        && self.state.screen_share.channel==channel
                        && self.state.voice.as_ref().is_some_and(|v|v.channel_id.as_deref()==Some(channel.as_str()))
                        && !self.state.permissions_suspended;
                    if correlated {
                        if result.is_err() {
                            discord_native_egui::worker::native_media_checkpoint(
                                discord_native_egui::worker::NativeMediaCheckpoint::ActorFailure);
                        }
                        // A successful admission reply alone still cannot prove
                        // capture or outgoing authenticated frames. Never turn a
                        // control-plane acknowledgement into the AO VIVO badge.
                        let reason=result.err().unwrap_or("Nenhum quadro de vídeo autenticado foi transmitido.");
                        self.state.screen_share.broadcast=discord_native_egui::state::BroadcastPhase::Blocked{reason};
                        self.chat_controls.share.phase=chat_ui::SharePhase::Idle;
                        self.chat_controls.share.error=Some(reason);
                        self.status=reason.into();
                    }
                }
                Event::NativeIdentity { account, epoch, request, channel, result } => {
                    let correlated=self.history_scope.as_ref().is_some_and(|(id,current)|
                        *current==epoch && id==&account)
                        &&self.state.user.id==account
                        &&self.state.voice.as_ref().is_some_and(|v|
                            v.channel_id.as_deref()==Some(channel.as_str()))
                        &&!self.demo&&!self.state.permissions_suspended;
                    if correlated && self.native_identity_intent.as_ref().is_some_and(|(id,current,attempt,voice)|
                        id==&account && *current==epoch && *attempt==request && voice==&channel) {
                        match result {
                            Ok(discord_native_egui::worker::NativeIdentityEvent::ConsentUrl(url)) => {
                                self.native_identity_flow=Some((account,epoch,request,channel,url));
                                self.status="Autorize sua identidade Native no navegador e confirme aqui.".into();
                            },
                            Ok(discord_native_egui::worker::NativeIdentityEvent::Bound) => {
                                self.native_identity_flow=None;
                                self.native_identity_intent=None;
                                self.status="Identidade Native autenticada para esta sessão de voz.".into();
                            },
                            Err(reason)=>{
                                self.status=reason.into();
                                // A 401 from /identity/claim means the browser
                                // has not completed its independent OAuth
                                // callback *yet*. Retain the pending media
                                // intent: an explicit retry can still finish
                                // this exact signed flow. Neither block the
                                // control nor falsely claim a live stream.
                                let awaiting_browser = reason ==
                                    discord_native_egui::worker::NATIVE_OAUTH_NOT_COMPLETE_MESSAGE;
                                if !awaiting_browser {
                                    self.native_identity_flow=None;
                                    self.native_identity_intent=None;
                                }
                                if self.state.screen_share.channel==channel {
                                    if matches!(self.state.screen_share.broadcast,
                                        discord_native_egui::state::BroadcastPhase::Requested)
                                        && !awaiting_browser {
                                        self.state.screen_share.broadcast=
                                            discord_native_egui::state::BroadcastPhase::Blocked{reason};
                                        self.chat_controls.share.phase=chat_ui::SharePhase::Idle;
                                        self.chat_controls.share.error=Some(reason);
                                    }
                                    if matches!(self.state.screen_share.watch,
                                        discord_native_egui::state::WatchPhase::Joining)
                                        && !awaiting_browser {
                                        self.revoke_native_video();
                                        self.state.screen_share.watch=
                                            discord_native_egui::state::WatchPhase::Blocked{reason};
                                    }
                                }
                            },
                        }
                    }
                }
                Event::NativeIdentityInvalidated { account, epoch, channel } => {
                    let matching=self.history_scope.as_ref().is_some_and(|(id,current)|
                        id==&account && *current==epoch)
                        &&self.state.user.id==account;
                    if matching {
                        discord_native_egui::worker::native_media_checkpoint(
                            discord_native_egui::worker::NativeMediaCheckpoint::IdentityInvalidated);
                        self.native_identity_flow=None;
                        self.native_identity_intent=None;
                        if self.state.screen_share.channel==channel {
                            self.revoke_native_video();
                            self.state.screen_share.reset_transport();
                            self.chat_controls.watch_request=self.chat_controls.watch_request.wrapping_add(1).max(1);
                            self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                            self.chat_controls.share=Default::default();
                        }
                        self.status="A sessão de voz ou suas chaves mudaram; autorize novamente a identidade Native.".into();
                    }
                }
                Event::Voice { samples, peak } => {
                    self.status = format!(
                        "Pacote de voz local decodificado: {samples} amostras; amplitude {peak}."
                    )
                }
                Event::Audio(running) => self.audio_running = running,
            }
        }
        // A worker can lose UDP or miss a remote Stop even while the same
        // authenticated voice call remains open. Never display the last GPU
        // texture forever as if new E2EE frames were arriving.
        if matches!(self.state.screen_share.watch,
                discord_native_egui::state::WatchPhase::Watching)
            && self.native_last_video_at.is_some_and(|last|
                last.elapsed() >= NATIVE_VIDEO_STALE_AFTER)
        {
            let _=self.history_scope.clone().is_some_and(|(account,epoch)|
                self.submit(ctx,discord_native_egui::worker::Command::StopNativeMedia {
                    account,epoch,request:self.chat_controls.watch_request,
                    channel:self.state.screen_share.channel.clone(),
                }));
            self.revoke_native_video();
            self.chat_controls.watch_request=
                self.chat_controls.watch_request.wrapping_add(1).max(1);
            self.state.screen_share.watch=
                discord_native_egui::state::WatchPhase::Blocked {
                    reason:"Transmissão interrompida: não chegaram quadros autenticados recentes.",
                };
        }
        if self
            .worker
            .as_ref()
            .is_some_and(|worker| !worker.events.is_empty())
        {
            ctx.request_repaint();
        }
        if let Some(worker) = self.worker.as_ref() {
            self.voice_activity = *worker.voice_activity.borrow();
            let phase = *worker.voice_phase.borrow();
            if phase!=self.voice_phase&&!matches!(phase,discord_native_egui::voice::AudioSessionPhase::Idle){self.voice_join_pending=false;}
            if phase != self.voice_phase {
                if matches!(phase,discord_native_egui::voice::AudioSessionPhase::Stopped|discord_native_egui::voice::AudioSessionPhase::Failed){
                    self.revoke_native_video();
                    self.voice_clock.clear();
                    self.state.screen_share.reset_transport();
                    self.native_identity_flow=None;
                    self.native_identity_intent=None;
                    self.chat_controls.watch_request=self.chat_controls.watch_request.wrapping_add(1).max(1);
                    self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                    self.chat_controls.share=Default::default();
                }
                self.voice_phase = phase;
                self.audio_running = matches!(phase, discord_native_egui::voice::AudioSessionPhase::Active | discord_native_egui::voice::AudioSessionPhase::AwaitingKeys { devices_open:true, .. });
                if let Some(message) = discord_native_egui::presentation::voice_status_update(
                    &self.state,
                    self.auth_pending,
                    &self.status,
                    phase,
                ) {
                    self.status = message.into();
                }
            }
        }
        self.screenshot_events(ctx);
        if let Some(start) = self.ready {
            if self.options.benchmark && !self.done && start.elapsed() >= Duration::from_secs(30) {
                self.done = true;
                println!("NATIVE_DONE={}", self.marker(ctx));
                self.quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.frame_count += 1;
        self.avatar_cache.set_window_hidden(self.hidden);
        let ctx = ui.ctx().clone();
        if let Some(deadline) = self.startup_reclaim_at {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.startup_reclaim_at = None;
                render_quality::reclaim_startup_scratch();
            } else {
                ctx.request_repaint_after(remaining);
            }
        }
        if self.demo {
            self.local_preferences.set_session_only(self.chat_controls.reduce_motion);
        }
        if self.local_preferences.poll() {
            self.chat_controls.reduce_motion = self.local_preferences.preferences.reduce_motion;
            let target = self.local_preferences.preferences.ui_zoom_percent as f32 / 100.;
            if (ctx.zoom_factor() - target).abs() > f32::EPSILON {
                ctx.set_zoom_factor(target);
            }
        }
        if self.local_preferences.saving() {
            ctx.request_repaint_after(Duration::from_millis(90));
        }
        self.poll_audio(&ctx);
        if self.options.preview_chat.as_deref()==Some("audio-icons"){
            icon_ui::gallery(ui);
        }else if self.options.test_audio_devices {
            self.diagnostic_screen(ui);
        } else if discord_native_egui::presentation::authenticated_view(self.demo, &self.state) {
            self.chat_screen(ui);
        } else if self.options.local_server.is_some() {
            chat_ui::clear_motion(&ctx);
            self.login_screen(ui);
        } else {
            chat_ui::clear_motion(&ctx);
            self.live_login(ui);
        }
        if let Some((account,epoch,request,channel,url))=self.native_identity_flow.clone() {
            let valid=self.history_scope.as_ref().is_some_and(|(a,e)|a==&account&&*e==epoch)
                &&self.state.voice.as_ref().is_some_and(|v|
                    v.channel_id.as_deref()==Some(channel.as_str()))
                &&self.native_identity_intent.as_ref().is_some_and(|(a,e,r,c)|
                    a==&account && *e==epoch && *r==request && c==&channel)
                &&self.state.locally_authenticated&&!self.state.permissions_suspended;
            if !valid {
                self.native_identity_flow=None;
                self.native_identity_intent=None;
            } else {
                let mut open=!ctx.input(|input|input.key_pressed(egui::Key::Escape));
                egui::Window::new("Vincular identidade Native").collapsible(false)
                    .anchor(egui::Align2::CENTER_CENTER,[0.,0.])
                    .resizable(false).open(&mut open).show(&ctx,|ui|{
                        ui.set_max_width(380.);
                        ui.label("Confirme sua conta no navegador para vincular esta sessão de voz à chave Native.");
                        // `eframe` uses no default features here: its optional
                        // `links` backend is unavailable in the offline build.
                        // A hyperlink can look active while doing nothing.
                        // Use the explicit OS opener only after a human click,
                        // and keep a clipboard alternative in every state.
                        if ui.button("Abrir autorização do Discord no navegador").clicked() {
                            let mut handoff=false;
                            self.status=match native_oauth_browser::open(&url) {
                                Ok(()) => {
                                    handoff=true;
                                    "Confirme no navegador. O vínculo Native será verificado automaticamente.".into()
                                },
                                Err(_) if native_oauth_browser::trusted_discord_oauth_url(&url) => {
                                    ui.ctx().copy_text(url.clone());
                                    handoff=true;
                                    "Link copiado: cole no navegador. O vínculo será verificado automaticamente.".into()
                                },
                                Err(_) => "Endereço OAuth inválido. Cancele e solicite uma nova autorização.".into(),
                            };
                            if handoff {
                                self.submit(&ctx,discord_native_egui::worker::Command::EnableNativeOAuthAutoClaim {
                                    account:account.clone(),epoch,request,channel:channel.clone(),
                                });
                            }
                        }
                        if ui.small_button("Copiar link de autorização").clicked() {
                            if native_oauth_browser::trusted_discord_oauth_url(&url) {
                                ui.ctx().copy_text(url.clone());
                                self.status="Link copiado. Cole no navegador da conta correta; o vínculo será verificado automaticamente.".into();
                                self.submit(&ctx,discord_native_egui::worker::Command::EnableNativeOAuthAutoClaim {
                                    account:account.clone(),epoch,request,channel:channel.clone(),
                                });
                            } else {
                                self.status="Endereço OAuth inválido. Cancele e solicite uma nova autorização.".into();
                            }
                        }
                        ui.small("Após autorizar no Discord, aguarde. A verificação é automática; o botão abaixo é apenas uma alternativa.");
                        ui.add_space(8.);
                        if ui.button("Já autorizei — verificar vínculo").clicked() {
                            if self.submit(&ctx,discord_native_egui::worker::Command::CompleteNativeIdentity {
                                account:account.clone(),epoch,request,channel:channel.clone()
                            }) {
                                self.status="Verificando a autorização Native…".into();
                            }
                        }
                        ui.add_space(6.);
                        ui.small("Fechar ou pressionar Esc cancela esta tentativa de transmissão.");
                    });
                if !open {
                    self.native_identity_flow=None;
                    self.native_identity_intent=None;
                    let queued=self.submit(&ctx,discord_native_egui::worker::Command::RevokeNativeIdentity {
                        account,epoch,request,channel:channel.clone(),
                    });
                    // The X and Escape are cancellation, not merely hiding
                    // the modal. Retire the exact pending request
                    // synchronously, even if the worker command queue is full.
                    if self.state.screen_share.channel==channel {
                        if self.chat_controls.share.request==request
                            && matches!(self.state.screen_share.broadcast,
                                discord_native_egui::state::BroadcastPhase::Requested) {
                            self.state.screen_share.broadcast=
                                discord_native_egui::state::BroadcastPhase::Idle;
                            self.chat_controls.share.phase=chat_ui::SharePhase::Idle;
                            self.chat_controls.share.error=None;
                            self.next_share_request=self.next_share_request.wrapping_add(1).max(1);
                        }
                        if self.chat_controls.watch_request==request
                            && matches!(self.state.screen_share.watch,
                                discord_native_egui::state::WatchPhase::Joining) {
                            self.revoke_native_video();
                            self.state.screen_share.watch=
                                discord_native_egui::state::WatchPhase::Unavailable;
                            self.chat_controls.watch_request=
                                self.chat_controls.watch_request.wrapping_add(1).max(1);
                        }
                    }
                    self.status=if queued {
                        "Autorização cancelada; nenhuma transmissão foi iniciada.".into()
                    } else {
                        "Tentativa cancelada na interface; a confirmação remota ainda está pendente.".into()
                    };
                }
            }
        }
        if self.show_settings {
            let mut audio_action=None;
            let mut open = self.show_settings;
            let mut command = None;
            let mut settings_tab = self.settings_tab;
            let name = chat_ui::user_name(&self.state.user).to_owned();
            let avatar=self.avatar_cache.user(&ctx,&self.state.user,self.options.live&&!self.demo&&self.state.locally_authenticated);
            modal_ui::settings(&ctx, &mut open, &mut settings_tab, &name, avatar.as_ref().map(|t|t.id()),(self.options.preview_chat.as_deref()==Some("audio-processing")).then_some(420.), |ui, tab| {
                if tab == modal_ui::SettingsTab::Account {
                    let eligible=self.state.locally_authenticated&&!self.demo;
                    let pending=self.auth_pending||(self.pending_send.is_some()||self.forward_pending.is_some())||self.pending_message_action.is_some()||self.upload_pending_channel.is_some()||self.chat_controls.opening_dm||self.file_picker.is_some();
                    if account_ui::show(ui,&self.state.user,avatar.as_ref().map(|t|t.id()),self.demo,eligible,pending)==Some(account_ui::Action::LogoutRequested)&&eligible&&!pending{
                        command=Some(discord_native_egui::worker::Command::Logout);
                    }
                } else if tab == modal_ui::SettingsTab::Appearance {
                    modal_ui::settings_page_title(ui,"Aparência",
                        "Personalize como o DiscoFast aparece neste dispositivo.");
                    modal_ui::settings_section(ui,"TEMA");
                    modal_ui::settings_card(ui,|ui|{
                        ui.columns(3,|columns|{
                            modal_ui::theme_option(&mut columns[0],"Escuro",true,true);
                            modal_ui::theme_option(&mut columns[1],"Claro",false,false);
                            modal_ui::theme_option(&mut columns[2],"Sistema",false,false);
                        });
                        ui.add_space(16.);
                        ui.add(egui::Label::new(modal_ui::text(
                            "O tema escuro é o único tema empacotado nesta compilação. Os demais cartões permanecem visíveis, mas desativados.",
                            13.,false).color(modal_ui::MUTED)).wrap());
                    });
                    modal_ui::settings_section(ui,"DENSIDADE");
                    modal_ui::settings_card(ui,|ui|{
                        modal_ui::settings_switch(ui,"Mensagens compactas",
                            "Reduz o espaço entre mensagens. A densidade medida será aplicada quando a preferência existir.",
                            &mut false,false);
                        ui.separator();
                        modal_ui::settings_switch(ui,"Mostrar avatar nas mensagens agrupadas",
                            "A visualização atual agrupa mensagens consecutivas sem repetir o avatar.",
                            &mut true,false);
                    });
                    modal_ui::settings_note(ui,
                        "Somente o tema escuro e a escala da interface são apresentados com os tokens medidos. Nenhuma preferência não persistida é gravada.");
                } else if tab == modal_ui::SettingsTab::Accessibility {
                    modal_ui::settings_page_title(ui,"Acessibilidade",
                        "Ajuste movimento, escala e leitura para sua necessidade.");
                    modal_ui::settings_section(ui,"MOVIMENTO");
                    modal_ui::settings_card(ui,|ui|{
                        if modal_ui::settings_switch(ui,"Reduzir movimento",
                            "Remove transições de hover e seleção, sem afetar interações.",
                            &mut self.chat_controls.reduce_motion,true){
                            if self.demo {
                                self.local_preferences.set_session_only(self.chat_controls.reduce_motion);
                            } else {
                                self.local_preferences.set_reduce_motion(self.chat_controls.reduce_motion);
                            }
                        }
                    });
                    modal_ui::settings_section(ui,"ESCALA DA INTERFACE");
                    modal_ui::settings_card(ui,|ui|{
                        ui.label(modal_ui::text("Escala da interface",16.,false).color(modal_ui::TEXT));
                        ui.add_space(4.);
                        ui.label(modal_ui::text("Aumenta ou reduz toda a interface sem alterar o layout lógico.",
                            14.,false).color(modal_ui::MUTED));
                        ui.add_space(10.);
                        let mut zoom = self.local_preferences.preferences.ui_zoom_percent;
                        egui::ComboBox::from_id_salt("settings-ui-zoom")
                            .selected_text(format!("{zoom}%"))
                            .width(240.)
                            .show_ui(ui, |ui| {
                                for value in local_preferences::UI_ZOOM_OPTIONS {
                                    ui.selectable_value(&mut zoom, value, format!("{value}%"));
                                }
                            });
                        if zoom != self.local_preferences.preferences.ui_zoom_percent {
                            self.local_preferences.set_ui_zoom_percent(zoom);
                            ctx.set_zoom_factor(zoom as f32 / 100.);
                            ui.ctx().request_repaint();
                        }
                        if let Some(error)=self.local_preferences.error {
                            ui.add(egui::Label::new(modal_ui::text(error,12.,false).color(modal_ui::ERROR)).wrap());
                        }
                    });
                    modal_ui::settings_section(ui,"CONTRASTE E COR");
                    modal_ui::settings_card(ui,|ui|{
                        modal_ui::settings_switch(ui,"Alto contraste",
                            "Aumenta a separação entre superfícies e texto. Ainda não empacotado nesta compilação.",
                            &mut false,false);
                        ui.separator();
                        modal_ui::settings_switch(ui,"Reduzir saturação de cores",
                            "Aplicaria um filtro de dessaturação aos avatares e cargos.",
                            &mut false,false);
                        ui.separator();
                        modal_ui::settings_switch(ui,"Sempre mostrar links sublinhados",
                            "A preferência de sublinhado ainda não é persistida por este cliente.",
                            &mut false,false);
                    });
                    modal_ui::settings_note(ui,
                        "Apenas “Reduzir movimento” e a escala da interface são persistidos localmente. Os demais controles são uma prévia visual desativada.");
                } else if tab == modal_ui::SettingsTab::Notifications {
                    modal_ui::settings_page_title(ui,"Notificações",
                        "Escolha como e quando este cliente deve chamar sua atenção.");
                    modal_ui::settings_section(ui,"NOTIFICAÇÕES DO SISTEMA");
                    modal_ui::settings_card(ui,|ui|{
                        modal_ui::settings_switch(ui,"Ativar notificações",
                            "Exige uma sessão autenticada e integração com o sistema operacional.",
                            &mut false,false);
                        ui.separator();
                        modal_ui::settings_switch(ui,"Notificações de mensagens diretas",
                            "Prévia da preferência medida. Nenhum alerta real será disparado nesta tela.",
                            &mut false,false);
                        ui.separator();
                        modal_ui::settings_switch(ui,"Notificações de menções",
                            "Prévia da preferência medida. Nenhum alerta real será disparado nesta tela.",
                            &mut false,false);
                    });
                    modal_ui::settings_section(ui,"SOM");
                    modal_ui::settings_card(ui,|ui|{
                        modal_ui::settings_switch(ui,"Sons de notificação",
                            "O cliente ainda não reproduz sons de alerta fora de uma chamada.",
                            &mut false,false);
                        ui.separator();
                        modal_ui::settings_switch(ui,"Sons de mensagem enviada",
                            "Prévia visual; não altera o envio de mensagens.",
                            &mut false,false);
                    });
                    modal_ui::settings_note(ui,
                        "As preferências de notificação ainda não são persistidas por este cliente. Nada nesta página é gravado ou enviado.");
                } else {
                    audio_action=modal_ui::voice(ui,&mut self.chat_controls.audio_preview,self.audio_control.telemetry().input_open);
                    ui.add_space(24.);
                    egui::CollapsingHeader::new(modal_ui::text("Detalhes do áudio",14.,false).color(modal_ui::MUTED)).default_open(false).show(ui,|ui| {
                    let voice_busy=self.voice_busy();
                    if self.options.live {
                        let mut send_mic=!self.chat_controls.audio_preview.settings.muted;
                        if ui.checkbox(&mut send_mic,"Enviar áudio do microfone").changed(){self.chat_controls.audio_preview.settings.muted=!send_mic;}
                        ui.label("Os ajustes são aplicados à chamada atual.");
                        if voice_busy && ui.button("Desconectar voz e liberar dispositivos").clicked(){self.voice_clock.clear();self.voice_join_pending=false;command=Some(discord_native_egui::worker::Command::VoiceStop);}
                    }
                    if let Some(endpoint) = self.options.local_voice.as_ref() {
                        if ui
                            .add_enabled(
                                !voice_busy,
                                egui::Button::new("Testar pacote de voz no servidor local"),
                            )
                            .clicked()
                        {
                            command = Some(discord_native_egui::worker::Command::VoiceProbe(
                                endpoint.clone(),
                            ));
                        }
                        if ui
                            .add_enabled(
                                !voice_busy,
                                egui::Button::new("Conectar voz local e abrir saída de áudio"),
                            )
                            .clicked()
                        {
                            command = Some(discord_native_egui::worker::Command::VoiceStart {
                                endpoint: endpoint.clone(),
                                capture: self.capture_audio,
                                output: true,
                            });
                        }
                        if voice_busy
                            && ui
                                .button("Desconectar voz e liberar dispositivos")
                                .clicked()
                        {
                            command = Some(discord_native_egui::worker::Command::VoiceStop);
                        }
                    }
                    ui.separator();
                    if self.options.live {
                        ui.label("O áudio desta sessão é gerenciado pelo canal de voz. Para um diagnóstico isolado, use --test-audio-devices.");
                    } else {
                    let hardware_allowed=!self.demo&&(self.options.local_server.is_some()||self.options.local_voice.is_some());
                    if !hardware_allowed{ui.label("Áudio físico desativado neste modo. Use uma sessão de teste local explícita.");}
                    ui.label("Dispositivo nativo de áudio · ativação explícita");
                    ui.add_enabled(hardware_allowed,egui::Checkbox::new(&mut self.capture_audio,"Incluir captura de microfone no teste local"));
                    if ui
                        .add_enabled(
                            hardware_allowed && !self.audio_running && !voice_busy,
                            egui::Button::new("Abrir dispositivo de áudio"),
                        )
                        .clicked()
                    {
                        command = Some(discord_native_egui::worker::Command::AudioStart {
                            capture: self.capture_audio,
                            output: true,
                        });
                    }
                    if self.audio_running
                        && !voice_busy
                        && ui.button("Parar e liberar dispositivos").clicked()
                    {
                        command = Some(discord_native_egui::worker::Command::AudioStop);
                    }
                    }
                    if !self.status.is_empty() {
                        ui.label(&self.status);
                    }
                    });
                }
            });
            if let Some(action)=audio_action{self.audio_action(&ctx,action);}
            self.settings_tab = settings_tab;
            self.show_settings = open;
            if let Some(command) = command {
                let logout=matches!(&command,discord_native_egui::worker::Command::Logout);
                if self.submit(&ctx,command)&&logout{self.auth_pending=true;}
            }
        }
        if !self.show_settings {
            modal_ui::clear_settings_motion(&ctx);
        }
        if !self.show_settings || self.settings_tab != modal_ui::SettingsTab::Account {
            account_ui::clear_motion(&ctx);
        }
        self.sync_audio(&ctx);
        self.poll_file_picker(&ctx);
        if self.frame_count < 4 {
            ctx.request_repaint();
        }
        if self.options.benchmark
            && self.ready.is_none()
            && self.frame_count >= 4
            && !matches!(self.bootstrap, Bootstrap::Pending)
        {
            // Match the web baselines' one-second stabilization period. Keep
            // startup font/texture work in startup metrics rather than idle CPU.
            let settled = self.visual_ready.get_or_insert_with(Instant::now);
            let remaining = Duration::from_secs(1).saturating_sub(settled.elapsed());
            if !remaining.is_zero() {
                ctx.request_repaint_after(remaining);
                return;
            }
            if matches!(self.bootstrap, Bootstrap::Failed) {
                eprintln!("PUBLIC_BOOTSTRAP_FAILED");
                self.quit = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                self.ready = Some(Instant::now());
                println!("NATIVE_READY={}", self.marker(&ctx));
                ctx.request_repaint_after(Duration::from_secs(30));
            }
        }
        if self.options.benchmark && !self.done {
            if let Some(start) = self.ready {
                ctx.request_repaint_after(Duration::from_secs(30).saturating_sub(start.elapsed()));
            }
        }
        if self.options.screenshot.is_some() && self.frame_count >= 3 && !self.screenshot_requested
        {
            // Native popups fade in; capture a settled frame, never an in-flight
            // animation. Screenshot modes cannot grant live/device permissions.
            let settled = self.visual_ready.get_or_insert_with(Instant::now);
            let remaining = Duration::from_millis(self.options.preview_entry_ms.unwrap_or(300) as u64)
                .saturating_sub(settled.elapsed());
            if remaining.is_zero() {
                self.screenshot_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::UserData::default()));
            } else {
                ctx.request_repaint_after(remaining);
            }
        }
    }
}

fn member_directory_fixture(state:&mut AppState) {
    use discord_native_egui::protocol::GatewayEvent as E;
    let guild=serde_json::from_str(r#"{"id":"10","name":"Comunidade de demonstração","owner_id":"1","roles":[{"id":"10","name":"@everyone","permissions":"0"},{"id":"20","name":"Equipe de criação","permissions":"0","colors":{"primary_color":10181046},"position":8},{"id":"21","name":"Colaboradores","permissions":"0","color":5793266,"position":3}],"channels":[{"id":"100","type":0,"name":"conversa-da-comunidade","permission_overwrites":[]}],"members":[{"user":{"id":"1","username":"Isaque"},"roles":[],"communication_disabled_until":null},{"user":{"id":"2","username":"marina_demo","global_name":"Marina"},"nick":"Marina da comunidade","roles":["20","21"]},{"user":{"id":"3","username":"lucas_demo","global_name":"Lucas"},"nick":"Lucas","roles":["21"]},{"user":{"id":"4","username":"sofia_demo","global_name":"Sofia"},"roles":[]},{"user":{"id":"5","username":"leo_demo","global_name":"Leonardo"},"roles":[]}],"presences":[{"user":{"id":"2"},"status":"online","activities":[{"name":"Montando um projeto"}]},{"user":{"id":"3"},"status":"dnd"},{"user":{"id":"4"},"status":"idle"},{"user":{"id":"5"},"status":"offline"}]}"#).expect("synthetic member fixture");
    state.apply_gateway(E::GuildCreate(guild));state.select_channel("100".into());state.load_demo_page(10_000-MESSAGE_LIMIT);
}

fn main() -> eframe::Result {
    let options = Options::parse().unwrap_or_else(|error| {
        eprintln!("{error}");
        std::process::exit(2)
    });
    if options.native_media_demo {
        return native_media_demo::run();
    }
    let window_size = options.benchmark_size.or(options.preview_size).unwrap_or([1100., 760.]);
    let preview = options.preview_login.is_some() || options.preview_chat.is_some();
    let native = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_app_id("discord-native-research")
            .with_icon(eframe::icon_data::from_png_bytes(
                include_bytes!("../assets/branding/discofast-icon-64.png"))
                .expect("original DiscoFast application icon"))
            .with_inner_size(window_size)
            .with_min_inner_size(if options.preview_login.is_some() { [360., 400.] } else { [780., 400.] }),
        renderer: eframe::Renderer::Glow,
        multisampling: 0,
        depth_buffer: 0,
        stencil_buffer: 0,
        ..Default::default()
    };
    eframe::run_native(
        if preview {
            "DiscoFast — prévia offline"
        } else {
            "DiscoFast"
        },
        native,
        Box::new(move |cc| Ok(Box::new(NativeApp::new(cc, options)))),
    )
}

#[cfg(test)]
mod mode_tests {
    use super::Options;
    fn parse(args: &[&str]) -> Result<Options, String> {
        Options::from_args(args.iter().map(|s| s.to_string()))
    }
    #[test]
    fn native_media_lab_is_explicit_and_never_combines_with_login_or_captures() {
        let mode = parse(&["--native-media-demo"]).expect("explicit local lab");
        assert!(mode.native_media_demo);
        assert!(!mode.live && !mode.demo && !mode.test_audio_devices);
        assert!(mode.local_server.is_none() && mode.local_voice.is_none());
        for forbidden in ["--live", "--demo", "--test-audio-devices", "--benchmark", "--tray", "--protocol-load"] {
            assert!(parse(&["--native-media-demo", forbidden]).is_err());
        }
        assert!(parse(&["--native-media-demo", "--preview-chat", "voice"]).is_err());
        assert!(parse(&["--native-media-demo", "--preview-login", "idle"]).is_err());
        assert!(parse(&["--native-media-demo", "--screenshot", "/tmp/test.png"]).is_err());
    }
    #[test]
    fn visual_preview_cannot_grant_live_or_device_permissions() {
        for state in ["idle", "qr", "captcha", "error", "accounts", "account-busy", "account-error", "email", "email-busy", "email-error", "mfa", "mfa-error"] {
            let options = parse(&["--preview-login", state]).unwrap();
            assert!(!options.live && !options.test_audio_devices && options.local_server.is_none());
            assert!(
                discord_native_egui::net_policy::ManualLivePermit::from_ui_action(
                    options.live,
                    true
                )
                .is_err()
            );
            for other in ["--live", "--test-audio-devices", "--demo", "--benchmark"] {
                assert!(parse(&["--preview-login", state, other]).is_err());
            }
            assert!(
                parse(&[
                    "--preview-login",
                    state,
                    "--local-server",
                    "http://127.0.0.1:4000"
                ])
                .is_err()
            );
        }
        assert!(parse(&["--preview-size", "520x760"]).is_err());
        assert!(parse(&["--preview-login", "idle", "--preview-size", "520x760"]).is_ok());
    }
    #[test]
    fn direct_preview_has_only_known_two_person_conversation_data() {
        let mut state=discord_native_egui::state::AppState::demo();state.select_channel("400".into());super::demo_direct_conversation(&mut state);
        assert_eq!(state.members.len(),2);
        assert!(state.messages.iter().all(|m|state.members.iter().any(|u|u.id==m.author.id)&&m.channel_id==state.selected_channel));
    }
    #[test]
    fn chat_previews_are_offline_and_only_allow_desktop_geometry() {
        for state in ["native-video", "native-video-fullscreen", "guild", "dm", "empty", "search", "loading", "message", "error", "friends", "friends-quiet", "server-reference", "server-menu", "entry-motion", "dm-reference", "voice", "voice-error", "audio-settings", "audio-processing", "audio-devices", "audio-error", "audio-icons", "account-settings", "appearance-settings", "accessibility-settings", "notifications-settings", "profile", "composer-menu", "composer-emoji", "composer-multiline", "image-preview", "shortcuts", "reply", "edit-message", "delete-message", "reactions", "message-actions", "invite", "invite-preview", "invite-preview-error", "attachment-review", "attachment-reply-review", "attachment-reply-error", "forward-review", "forward-error", "forward-message"] {
            let o=parse(&["--preview-chat",state]).unwrap();
            assert!(!o.live&&!o.test_audio_devices&&o.local_server.is_none());
            for other in ["--live","--demo","--benchmark","--test-audio-devices"] {
                assert!(parse(&["--preview-chat",state,other]).is_err());
            }
            assert!(parse(&["--preview-chat",state,"--preview-size","780x560"]).is_ok());
            assert!(parse(&["--preview-chat",state,"--preview-size","520x760"]).is_err());
        }
        assert!(parse(&["--preview-chat","dm","--preview-login","idle"]).is_err());
    }

    #[test]
    fn zoom_preview_is_bounded_and_never_enables_profile_or_network() {
        for zoom in ["90", "100", "110", "125"] {
            let mode = parse(&["--preview-chat", "friends", "--preview-zoom", zoom]).unwrap();
            assert_eq!(mode.preview_zoom, Some(zoom.parse().unwrap()));
            assert!(!mode.allow_local_preferences());
            assert!(!mode.live && !mode.test_audio_devices);
        }
        for bad in ["0", "89", "99", "105", "126", "400", "NaN"] {
            assert!(parse(&["--preview-chat", "friends", "--preview-zoom", bad]).is_err());
        }
        assert!(parse(&["--preview-zoom", "125"]).is_err());
        assert!(parse(&["--preview-chat", "friends", "--preview-zoom", "125", "--live"]).is_err());
        assert!(parse(&["--preview-chat", "friends", "--preview-zoom", "125", "--benchmark"]).is_err());
        assert!(parse(&["--preview-chat", "friends", "--preview-zoom", "125", "--demo"]).is_err());
    }

    #[test]
    fn synthetic_entry_frames_require_explicit_offline_capture() {
        assert!(parse(&["--preview-chat","entry-motion","--preview-entry-ms","200"]).is_err());
        assert!(parse(&["--preview-chat","friends","--preview-entry-ms","200","--screenshot","/tmp/offline.png"]).is_err());
        for ms in ["60","260","640","1020","1400"] {
            let opt=parse(&["--preview-chat","entry-motion","--preview-entry-ms",ms,"--screenshot","/tmp/offline.png"]).unwrap();
            assert!(!opt.live&&!opt.demo&&opt.local_server.is_none());
            assert_eq!(opt.preview_entry_ms.unwrap().to_string(),ms);
        }
        assert!(parse(&["--preview-chat","entry-motion","--preview-entry-ms","2","--screenshot","/tmp/offline.png"]).is_err());
        assert!(parse(&["--preview-chat","entry-motion","--preview-entry-ms","200","--screenshot","/tmp/offline.png","--live"]).is_err());
    }
    #[test]
    fn automation_cannot_enable_live_authentication_or_audio_devices() {
        for args in [
            vec!["--live", "--benchmark"],
            vec!["--live", "--screenshot", "/tmp/unused.png"],
            vec!["--live", "--demo"],
            vec!["--live", "--local-server", "http://127.0.0.1:4000"],
            vec!["--test-audio-devices", "--benchmark"],
            vec!["--test-audio-devices", "--demo"],
            vec!["--test-audio-devices", "--screenshot", "/tmp/unused.png"],
            vec!["--live", "--test-audio-devices"],
        ] {
            assert!(parse(&args).is_err());
        }
        assert!(parse(&["--public-bootstrap"]).is_err());
        assert!(parse(&["--demo", "--benchmark"]).is_ok());
        assert!(parse(&[]).is_ok());
    }
    #[test]
    fn compact_benchmark_geometry_is_offline_and_requires_benchmark_mode() {
        let compact=parse(&["--benchmark", "--demo", "--benchmark-size", "780x400"]).unwrap();
        assert_eq!(compact.benchmark_size,Some([780.,400.]));
        assert!(!compact.live && compact.screenshot.is_none() && compact.preview_chat.is_none());
        for bad in [
            vec!["--benchmark-size","780x400"],
            vec!["--benchmark","--benchmark-size","777x400"],
            vec!["--benchmark","--benchmark-size","780x399"],
            vec!["--benchmark","--benchmark-size","not-a-size"],
            vec!["--benchmark","--benchmark-size","780x400","--live"],
            vec!["--benchmark","--benchmark-size","780x400","--preview-size","780x400"],
        ] { assert!(parse(&bad).is_err(),"{bad:?}"); }
    }
}

/// Pick only a received, selectable text channel when opening a guild.
/// Voice-only, unavailable and unknown channels are represented by None.
fn guild_landing_channel(state:&AppState,index:usize,same_guild:bool)->Option<String> {
    let guild=state.guilds.get(index)?;
    if guild.unavailable{return None;}
    guild.channels.iter()
        .find(|channel|matches!(channel.kind,0|5)&&state.channel_is_selectable(&channel.id))
        .map(|channel|channel.id.clone())
        .or_else(|| {
            if same_guild && guild.channels.iter().any(|c|c.id==state.selected_channel)
                && state.channel_is_selectable(&state.selected_channel){
                Some(state.selected_channel.clone())
            } else {None}
        })
}

#[cfg(test)]
mod guild_navigation_tests {
    use super::*;
    #[test]
    fn denied_or_unusable_first_channel_falls_back_and_voice_only_has_no_fetch_target() {
        let mut state=AppState::demo();
        // Mismatched guild scope makes the first received channel unusable.
        let guild=&mut state.guilds[0];
        guild.channels[0].guild_id=Some("different".into());
        assert_eq!(guild_landing_channel(&state,0,false).as_deref(),Some("101"));
        state.guilds[0].channels.retain(|c|matches!(c.kind,2|4));
        assert_eq!(guild_landing_channel(&state,0,false),None);
        state.guilds[0].unavailable=true;
        assert_eq!(guild_landing_channel(&state,0,false),None);
    }
}

#[cfg(test)]
mod local_preferences_mode_tests {
    use super::*;

    #[test]
    fn only_manual_live_can_access_presentation_profile() {
        let mut opts=Options {live:true,..Options::default()};
        assert!(opts.allow_local_preferences());

        opts.demo=true;
        assert!(!opts.allow_local_preferences());
        opts.demo=false;
        opts.preview_chat=Some("account-settings".into());
        assert!(!opts.allow_local_preferences());
        opts.preview_chat=None;
        opts.preview_login=Some("idle".into());
        assert!(!opts.allow_local_preferences());
        opts.preview_login=None;
        opts.screenshot=Some("synthetic-preview.png".into());
        assert!(!opts.allow_local_preferences());
        opts.screenshot=None;
        opts.benchmark=true;
        assert!(!opts.allow_local_preferences());
        opts.benchmark=false;
        opts.local_server=Some("http://127.0.0.1:1".into());
        assert!(!opts.allow_local_preferences());
        opts.local_server=None;
        opts.local_voice=Some("127.0.0.1:1".into());
        assert!(!opts.allow_local_preferences());
        opts.local_voice=None;
        opts.native_media_demo=true;
        assert!(!opts.allow_local_preferences());
        opts.native_media_demo=false;
        opts.test_audio_devices=true;
        assert!(!opts.allow_local_preferences());
        opts.test_audio_devices=false;
        opts.live=false;
        assert!(!opts.allow_local_preferences());
    }
}

#[cfg(test)]
mod attachment_review_tests {
    use super::*;
    #[test]
    fn attachment_review_demo_and_enter_never_send_or_consume_caption() {
        let ctx=egui::Context::default();
        let mut fonts=egui::FontDefinitions::default();
        login_ui::install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        let mut review=AttachmentReview{account:"1".into(),epoch:1,channel:"100".into(),paths:vec!["synthetic.png".into()],sizes:vec![100],caption:"caption kept".into(),reply:None,reply_preview:None,error:None};
        for demo in [true,false] {
            let mut decision=None;
            let _=run_test_ui(&ctx,egui::RawInput{screen_rect:Some(egui::Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(780.,400.))),events:vec![egui::Event::Key{key:egui::Key::Enter,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}],..Default::default()},|_|{
                decision=attachment_review_ui(&ctx,&mut review,demo);
            });
            assert_ne!(decision,Some(true),"a manual button click is required");
            assert_eq!(review.caption,"caption kept");
        }
    }
}

#[cfg(test)]
mod social_ticket_tests {
    use super::*;
    use discord_native_egui::worker::{DmTicket,RestTicket};
    #[test]
    fn pin_completions_need_the_exact_session_request_generation_and_operation(){
        let ticket=RestTicket{account:"1".into(),epoch:2,request:3,channel:"100".into()};
        let intent=PinsIntent::Change{message:"200".into(),pinned:true};
        let pending=PendingPins{ticket:ticket.clone(),generation:4,intent:intent.clone()};
        assert!(pending.matches(&ticket,4,&intent));
        for different in [RestTicket{account:"2".into(),..ticket.clone()},RestTicket{epoch:3,..ticket.clone()},
            RestTicket{request:4,..ticket.clone()},RestTicket{channel:"101".into(),..ticket.clone()}]{
            assert!(!pending.matches(&different,4,&intent));
        }
        assert!(!pending.matches(&ticket,5,&intent));
        for other in [PinsIntent::Fetch,PinsIntent::Change{message:"201".into(),pinned:true},
            PinsIntent::Change{message:"200".into(),pinned:false}]{assert!(!pending.matches(&ticket,4,&other));}
    }
    #[test]
    fn session_invalidation_releases_social_waits_and_preserves_the_action_draft(){
        let ticket=RestTicket{account:"1".into(),epoch:2,request:3,channel:"100".into()};
        let mut dm=Some(DmTicket{account:"1".into(),epoch:2,request:4,recipient:"2".into()});
        let mut pins=Some(PendingPins{ticket:ticket.clone(),generation:5,intent:PinsIntent::Fetch});
        let mut action=Some(PendingMessageAction{ticket,revision:0,reaction_revision:0,draft_generation:None,
            action:discord_native_egui::message_actions::MessageAction::Reply{message:"200".into(),content:"kept draft".into()}});
        let mut controls=chat_ui::Controls::default();controls.opening_dm=true;
        controls.reply_to=Some(("100".into(),"200".into()));
        let mut state=AppState::default();state.pins.start("100".into());
        invalidate_social_requests(&mut dm,&mut pins,&mut action,&mut state,&mut controls);
        assert!(dm.is_none()&&pins.is_none()&&action.is_none());
        assert!(!controls.opening_dm&&!state.pins.loading);
        assert_eq!(controls.reply_to,Some(("100".into(),"200".into())));
        assert!(controls.message_error.unwrap().contains("Confira"));
        invalidate_social_requests(&mut dm,&mut pins,&mut action,&mut state,&mut controls);
        assert!(!controls.opening_dm&&!state.pins.loading);
    }
}

#[cfg(test)]
mod forwarding_preview_tests {
    use super::*;
    #[test]
    fn forward_previews_append_after_full_retained_history_without_bypassing_cap(){
        for mode in ["forward-review","forward-error","forward-message"]{
            let mut state=AppState::demo();assert_eq!(state.messages.len(),MESSAGE_LIMIT);
            let review=forward_preview_fixture(&mut state,mode);
            assert_eq!(state.messages.len(),MESSAGE_LIMIT,"preview preserves admission cap");
            if mode=="forward-message"{
                assert!(review.is_none());
                let last=state.messages.back().unwrap();
                assert!(last.interaction.message_reference.as_ref().is_some_and(|r|r.kind==1));
                assert_eq!(last.interaction.message_snapshots.len(),1);
            }else{
                let review=review.unwrap();
                assert_eq!(state.messages.back().unwrap().id,review.target().message);
                assert!(review.target().valid_for(&state.selected_channel));
            }
        }
    }
}

#[cfg(test)]
mod login_cancel_tests {
    use super::*;
    use discord_native_egui::worker::Event;

    #[test]
    fn late_authentication_events_cannot_replace_pending_cancellation() {
        assert!(stale_during_login_cancel(&Event::MfaReady {
            methods: discord_native_egui::password_auth::Methods {
                totp: true,
                backup: true,
            },
            rejected: false,
        }));
        assert!(stale_during_login_cancel(&Event::QrFingerprint(
            "synthetic-fingerprint".into(),
        )));
        assert!(stale_during_login_cancel(&Event::CaptchaReady));
        assert!(!stale_during_login_cancel(&Event::MemoryClosed));
        assert!(!stale_during_login_cancel(&Event::AuthCleared));
        assert!(!stale_during_login_cancel(&Event::LoggedOut));
    }
}
