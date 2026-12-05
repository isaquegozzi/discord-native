//! Independently authored native Discord-style shell. Presentation only.
//! All network/device actions remain with the existing guarded application.
use crate::avatar_cache::AvatarCache;
use crate::message_search;
use discord_native_egui::rich_content::{self, Block as RichBlock, Inline as RichInline};
#[path = "invite_dialog.rs"]
mod invite_dialog;
#[path = "chat_motion.rs"]
mod chat_motion;
pub use invite_dialog::Dialog as InviteDialog;
use discord_native_egui::{
    message_actions::{Emoji, MessageAction, ReplyPreview, REACTION_LIMIT},
    model::{Channel, Message, User},
    state::{AppState, COMPOSER_LIMIT},
    voice::AudioSessionPhase,
};
use egui::emath::GuiRounding;
use egui::{Align, Color32, FontFamily, FontId, Pos2, Rect, RichText, Sense, Stroke, Vec2};

const BASE: Color32 = crate::modal_ui::SHELL_BASE;
const SIDE: Color32 = crate::modal_ui::SHELL_BASE;
const MAIN: Color32 = crate::modal_ui::SHELL_MAIN;
const INPUT: Color32 = crate::modal_ui::SHELL_FIELD;
const SELECTED: Color32 = crate::modal_ui::SHELL_SELECTED;
const BORDER: Color32 = crate::modal_ui::SHELL_BORDER;
const CHANNEL_MUTED:Color32=Color32::from_rgb(129,130,138);
const DIVIDER: Color32 = crate::modal_ui::SHELL_DIVIDER;
const TEXT: Color32 = crate::modal_ui::TEXT;
const BODY: Color32 = Color32::from_rgb(219, 222, 225);
const MUTED: Color32 = crate::modal_ui::MUTED;
const ACCENT: Color32 = crate::modal_ui::BRAND_ACCENT;
const GREEN: Color32 = crate::modal_ui::SUCCESS;
const DANGER: Color32 = crate::modal_ui::DANGER_TEXT;
const BOTTOM_INSET:f32=4.;
/// The measured composer leaves 8pt below its 58pt field while the user dock
/// keeps its own 4pt inset.
const COMPOSER_BOTTOM_INSET:f32=8.;
// Keep the existing logical rail/sidebar widths: at 90% preview zoom
// their physical divider stays within a few pixels of the Discord capture.
// Only the 32px rendered server icons and tighter spacing needed adjustment.
const SERVER_RAIL_WIDTH:f32=72.;
const DEFAULT_SIDEBAR_WIDTH:f32=303.;
const GUILD_TILE_SIZE:f32=36.;
const GUILD_ROW_HEIGHT:f32=44.;
const MIN_CONVERSATION_WIDTH:f32=280.;
/// Honor the persisted width on roomy screens while preserving enough width
/// for reading and for the composer at increased UI zoom. Zoom changes the
/// logical viewport; it must not rewrite the user's preferred sidebar width.
fn visible_sidebar_width(preferred:f32, viewport_width:f32)->f32 {
    let requested=if preferred.is_finite() && preferred>=210. {
        preferred.clamp(210.,360.)
    } else {
        DEFAULT_SIDEBAR_WIDTH
    };
    let maximum=(viewport_width-SERVER_RAIL_WIDTH-MIN_CONVERSATION_WIDTH).max(210.);
    requested.min(maximum)
}
/// A banner never consumes the last usable rows of a compact channel list.
/// The asset remains conditional on received guild metadata and cache readiness.
fn sidebar_banner_height(available_below_header:f32)->f32 {
    // The channel list begins with create/edit controls and headings. Keeping
    // merely 50pt of ScrollArea made the first actual channel invisible in
    // compact voice layouts. Reserve enough for those controls + one row.
    const CHANNEL_NAV_RESERVE:f32=170.;
    if available_below_header>=86.+10.+CHANNEL_NAV_RESERVE {86.}
    else if available_below_header>=56.+10.+CHANNEL_NAV_RESERVE {56.}
    else {0.}
}
/// Align actions with the last editable line while long drafts grow upwards.
/// One-line drafts retain the same control centers as the initial design.
fn composer_action_top(input_top:f32,input_height:f32)->f32 {
    // A 30pt action has its center at +15pt. The input surface is 58pt
    // high for a one-line draft, so +14 centers both add and send at +29.
    // As the draft grows, actions follow its bottom line.
    input_top+14.+(input_height-30.).max(0.)
}
/// Vertically center a single editable line (including its placeholder)
/// inside the composer, and retain balanced padding for multiline text.
/// Returning the top of the *unframed* egui TextEdit avoids introducing
/// extra frame padding that changes IME, selection and hit testing.
fn composer_text_top(input_top:f32,input_height:f32,line_height:f32)->f32 {
    if input_height<=30. {
        input_top + ((input_height+28.-line_height)*0.5).max(12.)
    } else {
        input_top+14.
    }
}
/// Text measurement and TextEdit must use the same horizontal extent.
fn composer_text_width(body_width:f32,tools_width:f32)->f32 {
    (body_width-16.-50.-tools_width).max(24.)
}
/// A single physical pixel at each fractional display scale, centered on its
/// physical pixel. The same stroke is shared by the header, columns and dock.
fn shell_divider_segment(from:Pos2,to:Pos2,ppp:f32)->[Pos2;2] {
    // A 90% UI zoom on a 1x monitor legitimately yields ppp < 1.
    // Clamping that scale to one loses the single-physical-pixel invariant.
    let ppp=ppp.max(0.25);
    let center=|coordinate:f32| ((coordinate*ppp).round()+0.5)/ppp;
    let align=|coordinate:f32| (coordinate*ppp).round()/ppp;
    if (from.y-to.y).abs()<=f32::EPSILON {
        [egui::pos2(align(from.x),center(from.y)),egui::pos2(align(to.x),center(to.y))]
    } else {
        [egui::pos2(center(from.x),align(from.y)),egui::pos2(center(to.x),align(to.y))]
    }
}
fn shell_divider(ui:&egui::Ui,from:Pos2,to:Pos2) {
    let ppp=ui.ctx().pixels_per_point().max(0.25);
    ui.painter().line_segment(shell_divider_segment(from,to,ppp),Stroke::new(1./ppp,DIVIDER));
}
/// Normalized crop rectangle for image-cover, preserving aspect ratio.
fn banner_cover_uv(image:Vec2,area:Vec2)->Rect {
    if image.x<=0.||image.y<=0.||area.x<=0.||area.y<=0.{return Rect::from_min_max(Pos2::ZERO,egui::pos2(1.,1.));}
    let image_ratio=image.x/image.y;
    let area_ratio=area.x/area.y;
    if image_ratio>area_ratio {
        let fraction=area_ratio/image_ratio;
        Rect::from_min_max(egui::pos2((1.-fraction)*0.5,0.),egui::pos2((1.+fraction)*0.5,1.))
    } else {
        let fraction=image_ratio/area_ratio;
        Rect::from_min_max(egui::pos2(0.,(1.-fraction)*0.5),egui::pos2(1.,(1.+fraction)*0.5))
    }
}
const COMMON_EMOJIS:[(&str,&str);24]=[
    ("😀","Sorriso"),("😂","Rindo"),("😊","Feliz"),("😍","Adorei"),
    ("🤔","Pensando"),("😮","Surpresa"),("😢","Triste"),("😎","Legal"),
    ("👍","Gostei"),("👎","Não gostei"),("👏","Aplausos"),("🙌","Comemoração"),
    ("❤️","Coração"),("🔥","Fogo"),("🎉","Festa"),("✅","Concluído"),
    ("👀","Olhando"),("🙏","Obrigado"),("💯","Cem"),("🚀","Foguete"),
    ("💜","Coração roxo"),("💪","Força"),("✨","Brilho"),("🤝","Acordo"),
];

#[derive(Clone, PartialEq)]
pub struct EditDraft {
    pub channel: String,
    pub message: String,
    pub content: String,
}
#[derive(Clone)]
pub(crate) struct MessageMenu {
    pub channel: String,
    pub message: String,
    pub anchor: Rect,
}

#[derive(Clone, Default)]
pub(crate) struct ChannelSettingDraft {
    pub chosen:Option<discord_native_egui::channel_settings::Setting>,
    pub confirmed:bool,
    pub epoch:Option<u64>,
}
#[derive(Clone)]
pub(crate) struct ChannelAdminDraft {
    pub account:String, pub guild:String, pub channel:Option<String>, pub kind:u8,
    pub name:String, pub original:String, pub parent:Option<String>, pub confirmed:bool,
    pub pending:Option<u64>, pub error:Option<&'static str>, pub accepted:bool,
    pub setting:ChannelSettingDraft,
}
impl ChannelAdminDraft {
    pub fn complete(&mut self,account:&str,request:u64,operation:&discord_native_egui::channel_admin::Operation,result:Result<(),&'static str>)->bool {
        if self.account!=account||self.setting.epoch.is_some()||self.pending!=Some(request)||&self.operation()!=operation{return false;}
        self.pending=None;self.confirmed=false;
        match result {Ok(())=>{self.accepted=true;self.error=None;},Err(error)=>self.error=Some(error)}
        true
    }
    pub fn setting_operation(&self)->Option<discord_native_egui::channel_settings::Edit>{
        Some(discord_native_egui::channel_settings::Edit{
            guild:self.guild.clone(),channel:self.channel.clone()?,kind:self.kind,
            setting:self.setting.chosen.clone()?,
        })
    }
    pub fn complete_setting(&mut self,account:&str,epoch:u64,request:u64,
        edit:&discord_native_egui::channel_settings::Edit,result:Result<(),&'static str>)->bool {
        if self.account!=account||self.setting.epoch!=Some(epoch)||self.pending!=Some(request)
            ||self.setting_operation().as_ref()!=Some(edit){return false;}
        self.pending=None;self.setting.epoch=None;self.setting.confirmed=false;
        match result{Ok(())=>{self.accepted=true;self.error=None;},Err(e)=>self.error=Some(e)}
        true
    }
    pub fn operation(&self)->discord_native_egui::channel_admin::Operation {
        use discord_native_egui::channel_admin::Operation;
        if let Some(channel)=&self.channel {Operation::Rename{guild:self.guild.clone(),channel:channel.clone(),kind:self.kind,name:self.name.clone()}}
        else {Operation::Create{guild:self.guild.clone(),kind:self.kind,name:self.name.clone(),parent:self.parent.clone()}}
    }
}

#[derive(Default)]
pub struct Controls {
    pub(crate) spoilers:rich_content::RevealLedger,
    pub(crate) channel_admin:Option<ChannelAdminDraft>,
    pub(crate) admin_request:u64,
    /// Visão geral, Permissões, Convites, Integrações (UI de edição).
    pub(crate) admin_settings_tab:u8,
    pub channel_search: String,
    pub message_search: String,
    pub message_search_open: bool,
    pub message_search_author: String,
    pub message_search_attachment: bool,
    pub search_results: message_search::Search,
    /// Active correlated REST epoch, assigned by App before each frame.
    pub search_epoch: Option<u64>,
    pub(crate) resume_composer: bool,
    pub(crate) composer_emoji:Option<Rect>,
    pub(crate) composer_cursor:Option<(usize,usize)>,
    pub(crate) composer_scope:Option<(String,String)>,
    /// IME composition belongs to the focused composer and its channel only.
    pub(crate) composer_ime_active:bool,
    pub show_members: bool,
    /// User-controlled local presentation preference; no background timer.
    pub reduce_motion: bool,
    /// Synthetic offline preview only: does not modify authentication.
    pub(crate) entry_motion_preview: bool,
    pub members_visible: usize,
    pub members_load_requested: bool,
    pub members_scope: String,
    pub collapsed: std::collections::HashSet<String>,
    pub open_message: Option<String>,
    /// Channel, message and attachment IDs only; no signed CDN URL is copied
    /// into long-lived UI controls.
    pub image_preview: Option<(String, String, String)>,
    pub friends_view: bool,
    pub friend_tab: u8,
    pub invite_dialog: Option<invite_dialog::Dialog>,
    pub reference_fixture: bool,
    pub preview_voice: bool,
    /// The expanded room is presentation-only; it does not join/leave voice.
    /// The stored channel is checked against the active voice session before
    /// showing participant data.
    pub voice_stage_channel: Option<String>,
    pub voice_stage_expanded: bool,
    pub preview_speech: bool,
    pub voice_elapsed:Option<std::time::Duration>,
    pub profile_open: bool,
    pub guild_profile:Option<(String,String)>,
    pub members_open:bool,
    pub shortcuts_open: bool,
    pub show_profile: bool,
    pub sidebar_width: f32,
    /// Local, presentation-only server menu anchor. It never stores an action
    /// or executes a server mutation.
    pub(crate) guild_menu:Option<Rect>,
    pub friend_query: String,
    pub add_friend_name: String,
    pub history_layout: HistoryLayout,
    pub history_ready:bool,
    pub history_busy:bool,
    /// Increased only for a correlated, applied FetchTracked success.
    /// This is presentation evidence, never a REST admission token.
    pub(crate) motion_fetch_success_revision:u64,
    pub history_end:bool,
    pub pins_open: bool,
    pub pins_anchor: Option<Rect>,
    pub quick_menu: Option<crate::modal_ui::OpenMenu>,
    pub audio_preview: crate::modal_ui::AudioPreview,
    pub opening_dm: bool,
    pub pin_action: Option<(String, bool)>,
    pub reply_to: Option<(String, String)>,
    pub edit_message: Option<EditDraft>,
    pub delete_message: Option<(String, String)>,
    pub reaction_picker: Option<(String, String)>,
    pub message_error: Option<&'static str>,
    pub message_action: Option<MessageAction>,
    pub forward_message:Option<String>,
    pub(crate) message_menu: Option<MessageMenu>,
    pub(crate) reaction_anchor: Option<Rect>,
    pub(crate) edit_focus: Option<(String, String)>,
    pub(crate) edit_scroll_to: Option<(String, String)>,
    /// Correlates a watch admission reply with the click that requested it.
    /// No stream handle, key or payload is stored here.
    pub(crate) watch_request: u64,
    /// Presentation only; authentication remains owned by the media actor.
    pub(crate) native_video_active: bool,
    pub(crate) native_video_height: f32,
    /// Local screen-share intent, mirrored from correlated worker events.
    /// Display only: it never authorizes a viewer and never shows a live
    /// badge for somebody else's stream.
    pub(crate) share: ShareControls,
}
#[derive(Debug, PartialEq)]
pub enum Action {
    InvitePreview{request:u64,code:discord_native_egui::invite_model::InviteCode},
    ChannelAdmin(discord_native_egui::channel_admin::Operation),
    ChannelSetting(discord_native_egui::channel_settings::Edit),
    Home,
    Guild(usize),
    Channel(String),
    Voice(String, String),
    Send,
    Settings,
    VoiceSettings,
    Audio(crate::modal_ui::AudioAction),
    Attach,
    LeaveVoice,
    History,
    RecentHistory,
    OpenDm(String),
    Pins(Option<String>),
    SetPin(String, bool),
    Message(MessageAction),
    /// Opens the destination review for a message explicitly selected by the user.
    Forward(String),
    /// Viewer intent for a voice channel. Resolved by the worker; the UI never
    /// authorizes and never decodes. Carries only the channel id.
    Watch(String),
    /// Publisher intent for the signed-in account's own voice channel. The UI
    /// only expresses intent: the worker must open the system screen-consent
    /// flow, and a correlated event reports the real outcome. Carries only
    /// the channel id, never a handle, source or device name.
    ShareScreen(String),
    /// Stop the signed-in account's own local screen share. Carries the
    /// channel the share was started for so the reply can be correlated.
    StopShare(String),
}
pub struct View<'a> {
    pub state: &'a AppState,
    pub dm: bool,
    pub demo: bool,
    pub live: bool,
    pub pending: bool,
    /// A parent-owned modal (settings, forwarding, attachment review) takes
    /// priority over the chat's global shortcuts and composer Enter.
    pub parent_modal_open: bool,
    pub loading: bool,
    /// Scoped, correlated history-page failure. None while a request is in flight.
    pub history_error: Option<&'static str>,
    pub voice_phase: AudioSessionPhase,
    pub speech: discord_native_egui::voice_activity::SpeechActivity,
    pub voice_failure: Option<discord_native_egui::voice_session::VoiceFailure>,
    pub composer: &'a mut String,
    pub status: &'a str,
    pub controls: &'a mut Controls,
    pub images: &'a mut AvatarCache,
    pub capture_audio: bool,
}
pub struct Output {
    pub action: Option<Action>,
    pub rail: Rect,
    pub sidebar: Rect,
    pub timeline: Rect,
    pub composer: Rect,
    pub native_video: Option<Rect>,
}

/// Local screen-share phase for the signed-in account.
///
/// Mirrored from correlated worker events only. It describes this machine's
/// own capture session and never authorizes a viewer, so it can never produce
/// the "AO VIVO" badge used for somebody else's stream.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SharePhase {
    /// Nothing requested and nothing running.
    #[default]
    Idle,
    /// A correlated request is with the worker or the system screen picker.
    AwaitingConsent,
    /// A correlated event confirmed an active local publisher.
    Capturing,
}

/// Local screen-share state carried by `Controls`.
///
/// `request` is the correlation id for the worker's command/event pair;
/// `error` holds a static, non-identifying denial. Neither field authorizes a
/// viewer and neither one is readable from the voice roster.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShareControls {
    pub request: u64,
    pub phase: SharePhase,
    pub error: Option<&'static str>,
}

/// Why "Transmitir Tela" cannot act right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareBlock {
    /// The control may act.
    None,
    Demo,
    Disconnected,
    Suspended,
    Busy,
    NoVoiceChannel,
    VoiceFailed,
    ConsentPending,
    /// A correlated denial from the worker, carried verbatim.
    Denied(&'static str),
}

impl ShareBlock {
    /// Empty only for `None`. Never names a person, token or device, so it is
    /// safe as visible text, as a tooltip and as an accessible label.
    pub fn reason(self) -> &'static str {
        match self {
            ShareBlock::None => "",
            ShareBlock::Demo => "Demonstração local: nenhuma conta ou canal de voz autenticado.",
            ShareBlock::Disconnected => "Aguardando a sessão autenticada antes de transmitir.",
            ShareBlock::Suspended => "Permissões suspensas nesta reconexão. Reconecte para transmitir.",
            ShareBlock::Busy => "Aguarde a operação em andamento.",
            ShareBlock::NoVoiceChannel => "Entre em um canal de voz para transmitir a sua tela.",
            ShareBlock::VoiceFailed => "A sessão de voz falhou. Desconecte e tente novamente.",
            ShareBlock::ConsentPending => "Preparando a transmissão ou aguardando a escolha da tela no sistema.",
            ShareBlock::Denied(reason) => reason,
        }
    }
}

/// Inputs for the screen-share gate.
///
/// `AppState::voice_participants` is deliberately absent from these facts: a
/// populated roster can never enable sharing or watching.
#[derive(Clone, Copy, Debug, Default)]
pub struct ShareFacts {
    pub demo: bool,
    pub live: bool,
    pub authenticated: bool,
    pub suspended: bool,
    pub pending: bool,
    pub in_voice: bool,
    pub voice_failed: bool,
    pub phase: SharePhase,
    /// Last correlated worker denial, shown until the next intent.
    pub denied: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareControl {
    pub block: ShareBlock,
    pub phase: SharePhase,
}

impl ShareControl {
    pub fn enabled(&self) -> bool {
        self.block == ShareBlock::None
    }
    /// `Some(true)` stops the running local share, `Some(false)` starts one.
    /// `None` means the control must not emit any command at all.
    pub fn intent(&self) -> Option<bool> {
        self.enabled().then_some(self.active())
    }
    pub fn active(&self) -> bool {
        matches!(self.phase, SharePhase::Capturing | SharePhase::AwaitingConsent)
    }
    pub fn label(&self) -> &'static str {
        if self.phase == SharePhase::AwaitingConsent {
            "Cancelar transmissão"
        } else if self.active() {
            "Parar de transmitir"
        } else {
            "Transmitir Tela"
        }
    }
    /// One line shown under the voice bar and reused as the disabled reason.
    /// Always populated: a blocked control must still explain itself.
    pub fn caption(&self) -> &'static str {
        match self.phase {
            SharePhase::Capturing => "Sua tela está sendo capturada nesta sessão.",
            SharePhase::AwaitingConsent => "Preparando: conclua a autorização Native no navegador, aguarde um espectador ou escolha a tela no seletor. Clique para cancelar.",
            SharePhase::Idle => match self.block {
                ShareBlock::None => "Quando a conexão de mídia estiver pronta, escolha a tela no seletor do sistema.",
                other => other.reason(),
            },
        }
    }
}
/// A concise, continuously visible label for the 270pt voice dock.
/// Detailed reasons stay in ShareControl::caption and on the button's
/// disabled tooltip. This never promotes waiting/chooser to a live stream.
fn share_status_label(share:ShareControl)->&'static str {
    if share.phase==SharePhase::AwaitingConsent
        && matches!(share.block,ShareBlock::None|ShareBlock::ConsentPending) {
        return "Preparando transmissão…";
    }
    if share.phase==SharePhase::Capturing && share.enabled() {
        return "Capturando sua tela";
    }
    match share.block {
        ShareBlock::None => "Escolha uma tela para transmitir",
        ShareBlock::Demo => "Prévia sem transmissão",
        ShareBlock::Disconnected => "Aguardando sessão autenticada",
        ShareBlock::Suspended => "Permissões suspensas",
        ShareBlock::Busy => "Operação em andamento",
        ShareBlock::NoVoiceChannel => "Entre em um canal de voz",
        ShareBlock::VoiceFailed => "Erro na chamada de voz",
        ShareBlock::ConsentPending => "Escolha uma tela no sistema",
        ShareBlock::Denied(_) => "Falha na transmissão (veja o motivo)",
    }
}

/// Single gate shared by every "Transmitir Tela" control, so the voice bar
/// and the account's own participant row can never disagree.
pub fn share_control(facts: &ShareFacts) -> ShareControl {
    let block = if facts.demo {
        ShareBlock::Demo
    } else if !(facts.live && facts.authenticated) {
        ShareBlock::Disconnected
    } else if facts.suspended {
        ShareBlock::Suspended
    } else if matches!(facts.phase,SharePhase::Capturing | SharePhase::AwaitingConsent) {
        // Stopping a running share stays reachable while anything else is
        // pending or while the voice channel disappeared; chooser cancellation
        // must remain reachable before any pixel has been captured.
        ShareBlock::None
    } else if facts.pending {
        ShareBlock::Busy
    } else if !facts.in_voice {
        ShareBlock::NoVoiceChannel
    } else if facts.voice_failed {
        ShareBlock::VoiceFailed
    } else if let Some(reason) = facts.denied {
        ShareBlock::Denied(reason)
    } else {
        // The legacy voice.rs::LIVE_VOICE_SUPPORTED flag describes the OLD
        // voice-audio transport, not the separate Native media actor. Let the
        // user request Native OAuth/DAVE enrollment; the Worker and its Core
        // relay still reject unverified identity, membership, room and tracks
        // before any capture, signalling admission or media is permitted.
        ShareBlock::None
    };
    ShareControl { block, phase: facts.phase }
}

/// What a voice channel row may offer for watching. Derived from the
/// correlated `ScreenShare` facts only, never from the roster.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchAvailability {
    /// Nothing verified for this channel: render nothing clickable.
    Hidden,
    /// An explicit lookup intent, NOT evidence that a stream exists.
    /// The Worker requires Native OAuth/DAVE and a signed announcement after
    /// this click before it may send a targeted WatchRequest.
    Discover,
    /// A previously blocked attempt can be retried after consent/network
    /// conditions change; the failure is not silently presented as Live.
    Retry { reason: &'static str },
    /// Visible and not clickable; `reason` explains why, on hover.
    Status { label: &'static str, reason: &'static str },
    /// A verified announcement in this channel: emit `Action::Watch`.
    Request,
}

#[derive(Clone, Copy, Debug)]
pub struct WatchFacts<'a> {
    pub demo: bool,
    pub live: bool,
    pub authenticated: bool,
    pub suspended: bool,
    pub pending: bool,
    /// Channel this row represents.
    pub channel: &'a str,
    /// The account's own voice channel, when connected.
    pub voice_channel: Option<&'a str>,
    /// Correlated screen-share facts for this account.
    pub share: &'a discord_native_egui::state::ScreenShare,
}

/// A verified `StreamAnnounce` is the only thing that offers watching, and it
/// only offers it for the channel it belongs to.
pub fn watch_control(facts: &WatchFacts<'_>) -> WatchAvailability {
    use discord_native_egui::state::WatchPhase;
    if facts.channel.is_empty() {
        return WatchAvailability::Hidden;
    }
    let may_discover= !facts.demo && facts.live && facts.authenticated
        && !facts.suspended && !facts.pending
        && facts.voice_channel==Some(facts.channel);
    if facts.share.channel != facts.channel {
        return if may_discover {WatchAvailability::Discover}
            else {WatchAvailability::Hidden};
    }
    match facts.share.watch {
        WatchPhase::Unavailable => if may_discover {
            WatchAvailability::Discover
        } else {WatchAvailability::Hidden},
        WatchPhase::Joining => WatchAvailability::Status {
            label: discord_native_egui::presentation::watch_label(&WatchPhase::Joining),
            reason: "Aguardando a resposta verificada do serviço de mídia.",
        },
        WatchPhase::Blocked { reason } => if may_discover {
            WatchAvailability::Retry {reason}
        } else {
            WatchAvailability::Status {label:"Transmissão indisponível",reason}
        },
        WatchPhase::Watching => WatchAvailability::Status {
            label: discord_native_egui::presentation::watch_label(&WatchPhase::Watching),
            reason: "Quadros verificados recebidos nesta sessão.",
        },
        WatchPhase::Announced { .. } => {
            if facts.demo {
                WatchAvailability::Hidden
            } else if !(facts.live && facts.authenticated) {
                WatchAvailability::Status {
                    label: "Assistir",
                    reason: "Aguardando a sessão autenticada.",
                }
            } else if facts.suspended {
                WatchAvailability::Status {
                    label: "Assistir",
                    reason: "Permissões suspensas nesta reconexão.",
                }
            } else if facts.voice_channel != Some(facts.channel) {
                WatchAvailability::Status {
                    label: "Assistir",
                    reason: "Entre neste canal de voz antes de assistir.",
                }
            } else if facts.pending {
                WatchAvailability::Status {
                    label: "Assistir",
                    reason: "Aguarde a operação em andamento.",
                }
            } else {
                WatchAvailability::Request
            }
        }
    }
}

fn share_facts(view: &View<'_>) -> ShareFacts {
    ShareFacts {
        demo: view.demo,
        live: view.live,
        authenticated: view.state.locally_authenticated,
        suspended: view.state.permissions_suspended,
        pending: view.pending,
        in_voice: view
            .state
            .voice
            .as_ref()
            .and_then(|voice| voice.channel_id.as_deref())
            .is_some_and(|id| !id.is_empty()),
        voice_failed: view.voice_failure.is_some(),
        phase: view.controls.share.phase,
        denied: view.controls.share.error,
    }
}

/// The only place the live badge is painted, and only for the channel the
/// facts belong to. A demonstration never claims a live stream, and a phase
/// without a verified media path is not one either.
fn share_badge_line(
    ui: &mut egui::Ui,
    demo: bool,
    share: &discord_native_egui::state::ScreenShare,
    channel: &str,
) -> bool {
    if demo || channel.is_empty() || share.channel != channel || !share.is_proven_live() {
        return false;
    }
    ui.horizontal(|ui| {
        ui.add_space(24.);
        ui.add(
            egui::Label::new(text(
                discord_native_egui::presentation::broadcast_badge(demo, share),
                12.,
                "regular",
                MUTED,
            ))
            .truncate(),
        );
    });
    true
}

fn speech_active(view: &View<'_>, channel: &str, user: &User) -> bool {
    if user.id==view.state.user.id && (
        !view.capture_audio||view.controls.audio_preview.settings.muted||view.controls.audio_preview.settings.deafened
        ||view.state.voice.as_ref().is_some_and(|v|v.channel_id.as_deref()==Some(channel)&&(v.mute||v.deaf||v.self_mute==Some(true)||v.self_deaf==Some(true)||v.suppress==Some(true)))
    ) {return false;}
    let local_self = matches!(
        view.voice_phase,
        AudioSessionPhase::AwaitingKeys {
            stage: discord_native_egui::voice::DaveWait::Alone,
            devices_open: true,
            ..
        }
    ) && user.id == view.state.user.id
        && !view.controls.audio_preview.settings.muted
        && !view.controls.audio_preview.settings.deafened;
    (matches!(view.voice_phase, AudioSessionPhase::Active)
        || local_self
        || (view.demo && view.controls.preview_speech))
        && view.speech.speaking(channel, &user.id)
}
fn speech_ring(ui: &egui::Ui, rect: Rect, active: bool) {
    if active {
        ui.painter().circle_stroke(
            rect.center(),
            rect.width() * 0.5 + 1.,
            Stroke::new(2., GREEN),
        );
    }
}

/// Reserve the trailing status cells before laying out the name, so long
/// nicknames never push the microphone/headphones beyond the sidebar.
///
/// `share` is `Some` only for the signed-in account's own row: the local
/// capture phase is a fact about this machine, so it must never decorate
/// somebody else's participant row and never implies that their screen is
/// being received.
fn voice_participant_row(
    ui: &mut egui::Ui,
    out: &mut Output,
    view: &mut View<'_>,
    channel: &str,
    user: &User,
    muted: bool,
    deafened: bool,
    suppressed: bool,
    reason: &str,
    share: Option<ShareControl>,
) {
    let own = user.id == view.state.user.id;
    let deafened = deafened || (own && view.controls.audio_preview.settings.deafened);
    let muted = muted || deafened || (own && view.controls.audio_preview.settings.muted);
    let speaking =
        !muted && !suppressed && (!own || view.capture_audio) && speech_active(view, channel, user);
    ui.horizontal(|ui| {
        ui.add_space(24.);
        let (row, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.), Sense::hover());
        let avatar = Rect::from_min_size(row.min, Vec2::splat(22.));
        user_avatar(ui, view, user, avatar);
        speech_ring(ui, avatar, speaking);
        let slots = usize::from(muted || suppressed)
            + usize::from(deafened)
            + usize::from(share.is_some());
        let name_rect = Rect::from_min_max(
            avatar.right_top() + Vec2::new(7., 0.),
            egui::pos2(
                (row.right() - slots as f32 * 19. - 4.).max(avatar.right() + 8.),
                row.bottom(),
            ),
        );
        child_ui(ui, ("voice-name", &user.id), name_rect, |ui| {
            ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                ui.add(egui::Label::new(text(user_name(user), 12., "regular", MUTED)).truncate());
            });
        });
        let mut right = row.right() - 3.;
        for (show, glyph) in [
            (deafened, Glyph::Headphones),
            (muted || suppressed, Glyph::Mic),
        ] {
            if !show {
                continue;
            }
            let rect =
                Rect::from_center_size(egui::pos2(right - 7., row.center().y), Vec2::splat(14.));
            crate::icon_ui::paint(ui.painter(), rect, glyph, MUTED);
            let slash = [
                rect.left_top() + Vec2::new(1., 1.),
                rect.right_bottom() - Vec2::new(1., 1.),
            ];
            ui.painter().line_segment(slash, Stroke::new(3.5, SIDE));
            ui.painter().line_segment(slash, Stroke::new(1.5, MUTED));
            right -= 19.;
        }
        if let Some(control) = share {
            // Same gate as the voice bar, so both controls agree at all times.
            right -= 3.;
            let slot =
                Rect::from_center_size(egui::pos2(right - 7., row.center().y), Vec2::splat(16.));
            let share_id = format!("voice-share:{}", user.id);
            if gated_icon(
                ui,
                slot,
                Glyph::Screen,
                &share_id,
                control.label(),
                control.enabled(),
                control.caption(),
            )
            .clicked()
            {
                if let Some(stop) = control.intent() {
                    out.action = Some(if stop {
                        Action::StopShare(channel.to_owned())
                    } else {
                        Action::ShareScreen(channel.to_owned())
                    });
                }
            }
        }
        let mut description = user_name(user).to_owned();
        if speaking {
            description.push_str(" · falando");
        }
        if muted {
            description.push_str(" · microfone silenciado");
        }
        if deafened {
            description.push_str(" · ensurdecido");
        }
        if suppressed {
            description.push_str(" · fala não permitida");
        }
        // The share reason also reaches keyboard and screen-reader users
        // through the row, not only through the icon's own tooltip.
        if let Some(control) = share {
            description.push_str("\n");
            description.push_str(control.caption());
        }
        if !reason.is_empty() {
            description.push_str("\n");
            description.push_str(reason);
        }
        response
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Label, true, &description));
        response.on_hover_text(description);
    });
    ui.add_space(5.);
}
fn font(size: f32, weight: &str) -> FontId {
    FontId::new(size, FontFamily::Name(format!("login-{weight}").into()))
}
fn text(s: impl Into<String>, size: f32, weight: &str, color: Color32) -> RichText {
    RichText::new(s)
        .font(font(size, weight))
        .line_height(Some(match size {
            s if s >= 24. => s * 1.25,
            s if s >= 16. => s * 1.375,
            _ => size + 4.,
        }))
        .color(color)
}
pub fn user_name(user: &User) -> &str {
    user.global_name
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&user.username)
}
pub fn channel_name(channel: &Channel) -> String {
    if !channel.name.trim().is_empty() {
        return channel.name.clone();
    }
    let names: Vec<_> = channel
        .recipients
        .iter()
        .map(user_name)
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() {
        "Conversa".into()
    } else {
        names.join(", ")
    }
}
#[derive(Clone, Copy)]
pub(crate) enum Glyph {
    Hash,
    Lock,
    Speaker,
    Search,
    Members,
    Plus,
    Chevron,
    ChevronUp,
    Settings,
    Mic,
    Headphones,
    Send,
    Pin,
    Inbox,
    Message,
    Bell,
    Close,
    Friends,
    Nitro,
    Shop,
    Trophy,
    Dots,
    Help,
    Video,
    Screen,
    ScreenStop,
    Watch,
    Sparkles,
    Smile,
    Gift,
    File,
    UserPlus,
    Poll,
    Music,
}
pub(crate) fn paint_icon(p: &egui::Painter, r: Rect, g: Glyph, color: Color32) {
    crate::icon_ui::paint(p, r, g, color);
}

fn icon_button(
    ui: &mut egui::Ui,
    g: Glyph,
    label: &str,
    enabled: bool,
    selected: bool,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        let (r, response) = ui.allocate_exact_size(Vec2::splat(32.), Sense::click());
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
        });
        let hover=motion_hover(ui,&response,"icon-soft-hover",0.14);
        if selected || hover>0. {
            ui.painter().rect_filled(r, 6, INPUT.gamma_multiply(if selected{1.}else{hover}));
        }
        paint_icon(
            ui.painter(),
            r.shrink(6.),
            g,
            if enabled {
                if selected {
                    TEXT
                } else {
                    MUTED.lerp_to_gamma(TEXT,hover)
                }
            } else {
                Color32::from_gray(118)
            },
        );
        if response.has_focus() {
            ui.painter()
                .rect_stroke(r, 6, Stroke::new(2., ACCENT), egui::StrokeKind::Inside);
        }
        response.on_hover_text(label)
    })
    .inner
}
fn shell_button(ui: &mut egui::Ui, label: &str, enabled: bool, primary: bool) -> egui::Response {
    crate::modal_ui::compact_action(ui,label,enabled,if primary {
        crate::modal_ui::ActionKind::Primary
    } else {
        crate::modal_ui::ActionKind::Secondary
    })
}

/// Bounded, interaction-driven motion only. Inactive/offscreen widgets stop
/// requesting frames; reduced motion renders the target state immediately.
fn motion_hover(ui:&egui::Ui,response:&egui::Response,tag:&'static str,duration:f32)->f32 {
    if !ui.is_rect_visible(response.rect) {return 0.;}
    if ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false) {
        return if response.hovered()||response.has_focus(){1.}else{0.};
    }
    ui.ctx().animate_bool_with_time(response.id.with(tag),response.hovered()||response.has_focus(),duration)
}
fn overlay_header(ui: &mut egui::Ui, label: &str, glyph: Glyph) -> bool {
    let (header, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 56.), Sense::hover());
    paint_icon(
        ui.painter(),
        Rect::from_min_size(header.min + Vec2::new(20., 18.), Vec2::splat(20.)),
        glyph,
        TEXT,
    );
    fitted(
        ui,
        label,
        Rect::from_min_max(
            header.min + Vec2::new(52., 0.),
            header.max - Vec2::new(54., 0.),
        ),
        16.,
        "semibold",
        TEXT,
    );
    ui.painter().line_segment(
        [header.left_bottom(), header.right_bottom()],
        Stroke::new(1., BORDER),
    );
    at_icon(
        ui,
        Rect::from_min_size(header.right_top() + Vec2::new(-44., 12.), Vec2::splat(32.)),
        Glyph::Close,
        "Fechar",
        true,
    )
}
fn avatar(ui: &egui::Ui, center: Pos2, size: f32, name: &str) {
    let hash = name
        .bytes()
        .fold(0u32, |n, b| n.wrapping_mul(31).wrapping_add(b as u32));
    let colors = [
        ACCENT,
        Color32::from_rgb(79, 117, 100),
        Color32::from_rgb(125, 95, 151),
        Color32::from_rgb(157, 104, 82),
        Color32::from_rgb(65, 123, 144),
        Color32::from_rgb(154, 88, 118),
        Color32::from_rgb(117, 116, 69),
    ];
    ui.painter()
        .circle_filled(center, size / 2., colors[hash as usize % colors.len()]);
    ui.painter().text(
        center,
        egui::Align2::CENTER_CENTER,
        name.chars()
            .next()
            .unwrap_or('?')
            .to_uppercase()
            .to_string(),
        font(size * 0.43, "medium"),
        TEXT,
    );
}
fn divider(ui: &egui::Ui, y: f32) {
    // Only called by context menus with genuinely distinct action groups.
    shell_divider(ui,egui::pos2(ui.max_rect().left(),y),egui::pos2(ui.max_rect().right(),y));
}
fn row(
    ui: &mut egui::Ui,
    label: &str,
    glyph: Option<Glyph>,
    selected: bool,
    height: f32,
) -> egui::Response {
    let (r, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            label,
        )
    });
    let hover=motion_hover(ui,&response,"channel-hover",0.15);
    let label_color=if selected{TEXT}else{MUTED.lerp_to_gamma(TEXT,hover)};
    if selected || hover>0. {
        ui.painter()
            .rect_filled(r, 6, if selected { SELECTED } else { SIDE.lerp_to_gamma(INPUT,hover) });
    }
    if response.has_focus() {
        ui.painter()
            .rect_stroke(r, 6, Stroke::new(2., ACCENT), egui::StrokeKind::Inside);
    }
    let left = if let Some(g) = glyph {
        paint_icon(
            ui.painter(),
            Rect::from_center_size(egui::pos2(r.left() + 18., r.center().y), Vec2::splat(20.)),
            g,
            label_color,
        );
        r.left() + 36.
    } else {
        r.left() + 12.
    };
    let mut job = egui::text::LayoutJob::simple(
        label.into(),
        font(16., if selected { "medium" } else { "regular" }),
        label_color,
        (r.right() - left - 8.).max(10.),
    );
    job.wrap.max_rows = 1;
    job.wrap.overflow_character = Some('…');
    let galley = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        egui::pos2(left, r.center().y - galley.size().y / 2.)
            .round_to_pixels(ui.ctx().pixels_per_point()),
        galley,
        TEXT,
    );
    response.on_hover_text(label)
}
fn search(ui: &mut egui::Ui, value: &mut String, hint: &str, width: f32) -> (Rect, egui::Response) {
    search_field(ui, value, hint, width, None)
}
fn search_field(
    ui: &mut egui::Ui,
    value: &mut String,
    hint: &str,
    width: f32,
    id: Option<egui::Id>,
) -> (Rect, egui::Response) {
    let height = if ui.available_height() <= 32. {
        28.
    } else {
        36.
    };
    let right_icon = hint.ends_with("...");
    // Reserve the outer bounds first. TextEdit's custom frame sizing must not
    // enlarge the field beyond the header's clip or overlap the search icon.
    let (r, _) = ui.allocate_exact_size(Vec2::new(width, height), Sense::hover());
    ui.painter().rect_filled(r, 6, MAIN);
    let inner = Rect::from_min_max(
        r.min + Vec2::new(if right_icon { 9. } else { 32. }, 3.),
        r.max - Vec2::new(if right_icon { 28. } else { 9. }, 3.),
    );
    let response = ui.put(
        inner,
        egui::TextEdit::singleline(value)
            .id(id.unwrap_or_else(|| ui.make_persistent_id(hint)))
            .font(font(14., "regular"))
            .char_limit(128)
            .hint_text(hint)
            .desired_width(inner.width())
            .min_size(Vec2::ZERO)
            .vertical_align(Align::Center)
            .frame(egui::Frame::new()),
    );
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::TextEdit, ui.is_enabled(), hint)
    });
    ui.painter().rect_stroke(
        r.shrink(0.5),
        6,
        Stroke::new(
            1.,
            if response.has_focus() {
                ACCENT
            } else {
                Color32::from_rgb(48, 48, 53)
            },
        ),
        egui::StrokeKind::Inside,
    );
    paint_icon(
        ui.painter(),
        Rect::from_center_size(
            egui::pos2(
                if right_icon {
                    r.right() - 14.
                } else {
                    r.left() + 16.
                },
                r.center().y,
            ),
            Vec2::splat(15.),
        ),
        Glyph::Search,
        MUTED,
    );
    (r, response)
}

fn section(ui: &mut egui::Ui, label: &str) {
    ui.add_space(18.);
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::splat(12.), Sense::hover());
        paint_icon(ui.painter(), r, Glyph::Chevron, MUTED);
        ui.label(text(label, 12., "semibold", MUTED));
    });
    ui.add_space(6.);
}

#[derive(Clone, Debug)]
struct HistoryAnchor {
    message: String,
    /// Viewport top relative to this row's top (may be negative for a fallback).
    offset: f32,
}
#[derive(Default)]
pub struct HistoryLayout {
    key: (String, u64, i32),
    heights: Vec<f32>,
    offsets: Vec<f32>,
    // One entry per retained message: IDs and fingerprints only, never text/media copies.
    rows: Vec<(String, u64)>,
    editing: Option<(String, String)>,
    pins_generation: u64,
    anchor: Option<HistoryAnchor>,
    following_bottom: bool,
}
impl HistoryLayout {
    fn remember_anchor(&mut self, offset:f32, viewport_height:f32) {
        let total=self.offsets.last().copied().unwrap_or(0.);
        self.following_bottom=offset+viewport_height>=total-2.;
        self.anchor=if self.following_bottom {None}else{
            let row=self.offsets.partition_point(|top|*top<=offset).saturating_sub(1);
            self.rows.get(row).map(|(id,_)|HistoryAnchor{
                message:id.clone(),offset:offset-self.offsets[row],
            })
        };
    }
    /// Preserve a retained neighbor's screen position if the anchored row vanished.
    fn retained_anchor(&self, contains:impl Fn(&str)->bool)->Option<HistoryAnchor> {
        if self.following_bottom{return None;}
        let anchor=self.anchor.as_ref()?;
        if contains(&anchor.message){return Some(anchor.clone());}
        let index=self.rows.iter().position(|(id,_)|id==&anchor.message)?;
        let viewport_top=self.offsets.get(index)?+anchor.offset;
        let (row,(id,_))=self.rows.iter().enumerate().skip(index+1)
            .find(|(_, (id,_))|contains(id))
            .or_else(||self.rows.iter().enumerate().take(index).rev().find(|(_, (id,_))|contains(id)))?;
        Some(HistoryAnchor{message:id.clone(),offset:viewport_top-self.offsets.get(row)?})
    }
    fn offset_for_anchor(&self, anchor:&HistoryAnchor)->Option<f32> {
        let row=self.rows.iter().position(|(id,_)|id==&anchor.message)?;
        Some((self.offsets.get(row)?+anchor.offset).max(0.))
    }
}
fn child_ui<R>(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash + std::fmt::Debug,
    rect: Rect,
    f: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    // These children occupy absolute overlay/header rectangles. A scope_builder
    // advances the parent's flow cursor even for a painted icon, corrupting row
    // measurements and moving later content when hover controls appear.
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(rect)
            .layout(egui::Layout::top_down(Align::Min)),
    );
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    child.spacing_mut().item_spacing = Vec2::new(6., 0.);
    f(&mut child)
}
fn at_icon(ui: &mut egui::Ui, rect: Rect, g: Glyph, label: &str, enabled: bool) -> bool {
    at_icon_id(ui, rect, g, label, label, enabled)
}
fn at_icon_id(
    ui: &mut egui::Ui,
    rect: Rect,
    g: Glyph,
    id: &str,
    label: &str,
    enabled: bool,
) -> bool {
    gated_icon(ui, rect, g, id, label, enabled, "").clicked()
}

/// Icon control that can explain itself while it is disabled.
///
/// egui does not deliver hover to a widget inside `add_enabled_ui(false)`, so
/// an unavailable control described only with `on_hover_text` stays silent for
/// pointer, keyboard and screen-reader users alike. The reason is attached
/// with `on_disabled_hover_text` instead, and callers show the same sentence
/// as visible text. A disabled control never reports a click.
fn gated_icon(
    ui: &mut egui::Ui,
    rect: Rect,
    g: Glyph,
    id: &str,
    label: &str,
    enabled: bool,
    reason: &str,
) -> egui::Response {
    // Toggle labels change on release; pointer/focus identity must survive that frame.
    child_ui(ui, id, rect, |ui| {
        let response = ui
            .add_enabled_ui(enabled, |ui| {
                let response = ui.interact(rect, ui.id().with(id), Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
                });
                let hover=motion_hover(ui,&response,"icon-hover",0.12);
                if hover>0. {
                    ui.painter().rect_filled(rect, 4, SIDE.lerp_to_gamma(SELECTED,hover));
                }
                paint_icon(
                    ui.painter(),
                    Rect::from_center_size(rect.center(), Vec2::splat(18.)),
                    g,
                    if enabled {
                        if response.hovered() || response.has_focus() { TEXT } else { MUTED }
                    } else {
                        Color32::from_gray(118)
                    },
                );
                if response.has_focus() {
                    ui.painter().rect_stroke(
                        rect,
                        4,
                        Stroke::new(2., ACCENT),
                        egui::StrokeKind::Inside,
                    );
                }
                response
            })
            .inner;
        if enabled {
            response.on_hover_text(label)
        } else if reason.is_empty() {
            response
        } else {
            response.on_disabled_hover_text(reason)
        }
    })
}
fn texture_circle(ui: &egui::Ui, rect: Rect, texture: &egui::TextureHandle) {
    ui.painter()
        .add(egui::Shape::mesh(crate::render_quality::circle_mesh(
            texture.id(),
            rect,
            ui.ctx().pixels_per_point(),
        )));
}

fn user_avatar(ui: &egui::Ui, view: &mut View<'_>, user: &User, rect: Rect) {
    if !ui.is_rect_visible(rect) {
        return;
    }
    let image = if rect.width() * ui.ctx().pixels_per_point() > 128. {
        view.images.user_large(
            ui.ctx(),
            user,
            view.live && !view.demo && view.state.locally_authenticated,
        )
    } else {
        view.images.user(
            ui.ctx(),
            user,
            view.live && !view.demo && view.state.locally_authenticated,
        )
    };
    if let Some(t) = image {
        texture_circle(ui, rect, &t)
    } else {
        avatar(ui, rect.center(), rect.width(), user_name(user));
    }
}
fn fitted(ui: &egui::Ui, label: &str, rect: Rect, size: f32, weight: &str, color: Color32) {
    let mut job =
        egui::text::LayoutJob::simple(label.into(), font(size, weight), color, rect.width());
    job.wrap.max_rows = 1;
    job.wrap.overflow_character = Some('…');
    let g = ui.fonts_mut(|f| f.layout_job(job));
    ui.painter().galley(
        egui::pos2(rect.left(), rect.center().y - g.size().y / 2.)
            .round_to_pixels(ui.ctx().pixels_per_point()),
        g,
        color,
    );
}
fn compact_row(
    ui: &mut egui::Ui,
    label: &str,
    glyph: Glyph,
    selected: bool,
    enabled: bool,
    height: f32,
) -> egui::Response {
    compact_row_reserved(ui,label,glyph,selected,enabled,height,0.,None)
}
fn compact_row_reserved(
    ui:&mut egui::Ui,label:&str,glyph:Glyph,selected:bool,enabled:bool,height:f32,reserved:f32,
    marker_id:Option<egui::Id>,
) -> egui::Response {
    compact_row_styled(ui,label,glyph,selected,enabled,height,reserved,marker_id,15.,MUTED)
}
/// Channel rows use the measured 14pt/500 channel label and the quieter
/// #81828a idle ink from the reference. Selected rows keep the brighter shell
/// text token.
fn channel_row_reserved(
    ui:&mut egui::Ui,label:&str,glyph:Glyph,selected:bool,enabled:bool,height:f32,reserved:f32,
    marker_id:Option<egui::Id>,
) -> egui::Response {
    compact_row_styled(ui,label,glyph,selected,enabled,height,reserved,marker_id,14.,CHANNEL_MUTED)
}
fn category_row(ui:&mut egui::Ui,label:&str,closed:bool)->egui::Response {
    let (r,response)=ui.allocate_exact_size(
        Vec2::new(ui.available_width(),31.),Sense::click());
    if response.hovered(){ui.painter().rect_filled(r,6,Color32::from_rgba_unmultiplied(151,151,159,18));}
    // A category is a small navigation group label, not a normal channel
    // item. The chevron sits to its left as on the received reference.
    let caret=Rect::from_center_size(
        egui::pos2(r.left()+9.,r.center().y),Vec2::splat(11.));
    paint_icon(ui.painter(),caret,
        if closed {Glyph::Chevron}else{Glyph::ChevronUp},CHANNEL_MUTED);
    fitted(ui,label,Rect::from_min_max(
        egui::pos2(r.left()+21.,r.top()),r.right_bottom()-Vec2::new(8.,0.)),
        12.,"medium",CHANNEL_MUTED);
    response.widget_info(||egui::WidgetInfo::selected(
        egui::WidgetType::SelectableLabel,true,!closed,label));
    response
}
fn compact_row_styled(
    ui:&mut egui::Ui,label:&str,glyph:Glyph,selected:bool,enabled:bool,height:f32,reserved:f32,
    marker_id:Option<egui::Id>,size:f32,idle_color:Color32,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        let (r, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::click());
        let hover=motion_hover(ui,&response,"sidebar-row-hover",0.16);
        let marker = if marker_id.is_some(){f32::from(selected)}else{0.};
        if selected || hover>0. {
            ui.painter().rect_filled(
                r,
                6,
                if selected {
                    SELECTED
                } else {
                    SIDE.lerp_to_gamma(SELECTED,hover)
                },
            );
        }
        if marker>0. {
            ui.painter().rect_filled(
                Rect::from_center_size(r.left_center()+Vec2::new(2.0,0.0),Vec2::new(3.0,24.0*marker)),
                2.0,
                ACCENT.gamma_multiply(marker),
            );
        }
        paint_icon(
            ui.painter(),
            Rect::from_center_size(egui::pos2(r.left() + 18., r.center().y), Vec2::splat(20.)),
            glyph,
            if selected { TEXT } else { idle_color },
        );
        fitted(
            ui,
            label,
            Rect::from_min_max(
                egui::pos2(r.left() + 36., r.top()),
                r.right_bottom() - Vec2::new(8.+reserved, 0.),
            ),
            size,
            if selected { "medium" } else { "regular" },
            if selected { TEXT } else { idle_color },
        );
        if response.has_focus() {
            ui.painter()
                .rect_stroke(r, 5, Stroke::new(2., ACCENT), egui::StrokeKind::Inside);
        }
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::SelectableLabel,
                ui.is_enabled(),
                selected,
                label,
            )
        });
        response
    })
    .inner
}
fn reading_badge(ui:&egui::Ui,row:Rect,count:u64,partial:bool) {
    if count==0 {return;}
    paint_count_badge(ui,egui::pos2(row.right()-17.,row.center().y),count,partial);
}
fn paint_count_badge(ui:&egui::Ui,center:Pos2,count:u64,partial:bool) {
    if count==0{return;}
    let label=if count>999 {"999+".to_owned()}else{format!("{count}{}",if partial{"+"}else{""})};
    let width=(label.len() as f32*6.+8.).max(16.);
    let r=Rect::from_center_size(center,Vec2::new(width,16.));
    ui.painter().rect_stroke(r.expand(1.5),10,Stroke::new(3.,BASE),egui::StrokeKind::Outside);
    ui.painter().rect_filled(r,8,Color32::from_rgb(218,55,69));
    ui.painter().text(r.center(),egui::Align2::CENTER_CENTER,label,font(10.,"semibold"),Color32::WHITE);
}
fn reading_description(reading:discord_native_egui::read_state::Received,latest:Option<&str>)->String {
    let mentions=match reading.mentions {Some(n)=>format!("Menções recebidas: {n}."),None=>"Contagem de menções não recebida.".into()};
    let activity=if reading.activity_after(latest){" Há atividade após a leitura recebida."}else{""};
    format!("{mentions}{activity} Abrir a conversa não marca como lida. Preferências de alerta não sincronizadas.")
}
fn guild_rail(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect, out: &mut Output) {
    ui.painter().rect_filled(rect, 0, BASE);
    child_ui(ui, "guild-rail", rect, |ui| {
        ui.spacing_mut().item_spacing.y = 4.;
        let (id, row) = ui.allocate_space(Vec2::new(rect.width(), GUILD_TILE_SIZE));
        let r = Rect::from_center_size(row.center(), Vec2::splat(GUILD_TILE_SIZE));
        let response = ui.interact(r, id, Sense::click());
        ui.painter()
            .rect_filled(r, 11, if view.dm { ACCENT } else { INPUT });
        egui::Image::new(egui::include_image!("../assets/branding/discofast-mark.svg"))
            .paint_at(ui, r.shrink(1.));
        response.widget_info(|| {
            egui::WidgetInfo::selected(
                egui::WidgetType::SelectableLabel,
                true,
                view.dm,
                "DiscoFast — Início, amigos e mensagens diretas",
            )
        });
        if response.has_focus() {
            ui.painter()
                .rect_stroke(r, 11, Stroke::new(2., TEXT), egui::StrokeKind::Inside);
        }
        if response.clicked() {
            out.action = Some(Action::Home);
        }
        let home_hover=if view.controls.reduce_motion{f32::from(response.hovered()||response.has_focus())}
            else{ui.ctx().animate_bool_with_time_and_easing(response.id.with("home-rail-hover"),
                response.hovered()||response.has_focus(),0.20,chat_motion::discord_css_ease_out)};
        let home_motion=chat_motion::rail_hover_frame(view.dm,home_hover);
        if home_motion.marker_opacity>0.001 {
            ui.painter().rect_filled(
                Rect::from_center_size(
                    egui::pos2(rect.left() - 4.*(1.-home_hover), r.center().y),
                    Vec2::new(8.,home_motion.marker_height),
                ),
                2,
                TEXT.gamma_multiply(home_motion.marker_opacity),
            );
        }
        let unread_dms:u64=view.state.private_channels.iter().map(|c|view.state.channel_reading(c).mentions.unwrap_or(0) as u64).sum();
        if unread_dms>0{paint_count_badge(ui,r.right_bottom()-Vec2::new(6.,5.),unread_dms,false);}
        response.on_hover_text("Início");
        let (separator, _) = ui.allocate_exact_size(Vec2::new(rect.width(), 2.), Sense::hover());
        ui.painter().line_segment(
            [
                separator.center() - Vec2::new(12., 0.),
                separator.center() + Vec2::new(12., 0.),
            ],
            Stroke::new(1., BORDER),
        );
        // Reserve a fixed slot for the invite entry outside the virtualized guild list.
        let h = (ui.available_height() - 58.).max(8.);
        egui::ScrollArea::vertical()
            .id_salt("dense-guilds")
            .max_height(h)
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysHidden)
        .show_rows(ui, GUILD_ROW_HEIGHT, view.state.guilds.len(), |ui, range| {
                ui.spacing_mut().item_spacing.y=0.;
                for index in range {
                    let guild=&view.state.guilds[index];
                    let (_id, row) = ui.allocate_space(Vec2::new(rect.width(), GUILD_ROW_HEIGHT));
                    let r = Rect::from_center_size(row.center(), Vec2::splat(GUILD_TILE_SIZE));
                    // Fixed per-guild identity survives reorder and virtual
                    // scrolling; the badge and the entire row can be clicked.
                    let response = ui.interact(row, ui.id().with(("guild-row",&guild.id)), Sense::click());

                    let selected = !view.dm && view.state.selected_guild == index;
                    let hovered=response.hovered()||response.has_focus();
                    // REA/CDP authenticated Discord: marker height, opacity,
                    // transform 200ms ease-out; icon scale 150ms and color 100ms.
                    let (hover,tile_hover,color_hover)=if view.controls.reduce_motion{
                        let target=f32::from(hovered);(target,target,target)
                    }else{
                        let ease=chat_motion::discord_css_ease_out;
                        (ui.ctx().animate_bool_with_time_and_easing(response.id.with("guild-marker-hover"),hovered,0.20,ease),
                         ui.ctx().animate_bool_with_time_and_easing(response.id.with("guild-tile-hover"),hovered,0.15,ease),
                         ui.ctx().animate_bool_with_time_and_easing(response.id.with("guild-color-hover"),hovered,0.10,ease))
                    };
                    let hover_motion=chat_motion::rail_hover_frame(selected,hover);
                    let tile_radius=chat_motion::rail_hover_frame(selected,tile_hover).tile_radius;
                    ui.painter().rect_filled(
                        r,
                        tile_radius,
                        if selected {
                            ACCENT
                        } else {
                            INPUT.lerp_to_gamma(Color32::from_rgb(63,64,73),color_hover)
                        },
                    );
                    if let Some(t) = if ui.is_rect_visible(r) {
                        view.images.guild(
                            ui.ctx(),
                            guild,
                            view.live && !view.demo && view.state.locally_authenticated,
                        )
                    } else {
                        None
                    } {
                        ui.painter().add(
                            egui::epaint::RectShape::filled(r, tile_radius, Color32::WHITE).with_texture(
                                t.id(),
                                Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.)),
                            ),
                        );
                    } else if ui.is_rect_visible(r)
                        && view.demo
                        && view.controls.reference_fixture
                        && index % 4 != 2
                    {
                        let user = User {
                            id: guild
                                .id
                                .parse::<u64>()
                                .unwrap_or(1)
                                .saturating_mul(1 << 22)
                                .to_string(),
                            username: guild.name.clone(),
                            ..Default::default()
                        };
                        if let Some(t) = view.images.user(ui.ctx(), &user, false) {
                            // Keep every server image within the same 40-point
                            // rounded tile, including the offline sample icons.
                            ui.painter().add(egui::epaint::RectShape::filled(r,tile_radius,Color32::WHITE).with_texture(
                                t.id(),Rect::from_min_max(Pos2::ZERO,egui::pos2(1.,1.))
                            ));
                        }
                    } else {
                        ui.painter().text(
                            r.center(),
                            egui::Align2::CENTER_CENTER,
                            guild
                                .name
                                .split_whitespace()
                                .filter_map(|w| w.chars().next())
                                .take(3)
                                .collect::<String>(),
                            font(14., "medium"),
                            TEXT,
                        );
                    }
                    // Selection has immediate feedback; no click pulse/halo.
                    if hover_motion.marker_opacity>0.001 {
                        ui.painter().rect_filled(
                            Rect::from_center_size(
                                egui::pos2(rect.left() - 4. * (1.-hover), r.center().y),
                                Vec2::new(8., hover_motion.marker_height),
                            ),
                            2,
                            TEXT.gamma_multiply(hover_motion.marker_opacity),
                        );
                    }
                    if response.has_focus() {
                        ui.painter().rect_stroke(
                            r,
                            9,
                            Stroke::new(2., TEXT),
                            egui::StrokeKind::Inside,
                        );
                    }
                    let observed_voice=view.state.voice_participants.iter().any(|p|p.guild_id.as_deref()==Some(guild.id.as_str()))
                        ||view.state.voice.as_ref().is_some_and(|v|v.guild_id.as_deref()==Some(guild.id.as_str())&&v.channel_id.is_some());
                    if observed_voice {
                        let badge=Rect::from_center_size(r.right_top()+Vec2::new(-4.,8.),Vec2::splat(16.));
                        ui.painter().circle_filled(badge.center(),9.,BASE);
                        paint_icon(ui.painter(),badge.shrink(2.),Glyph::Speaker,TEXT);
                    }
                    let received_mentions:u64=guild.channels.iter().map(|c|view.state.channel_reading(c).mentions.unwrap_or(0) as u64).sum();
                    let observed_activity=guild.channels.iter().any(|c|view.state.channel_reading(c).activity_after(c.last_message_id.as_deref()));
                    if received_mentions>0 {
                        paint_count_badge(ui,r.right_bottom()-Vec2::new(6.,5.),received_mentions,false);
                    }
                    if (observed_activity||received_mentions>0) && !selected {
                        ui.painter().circle_filled(egui::pos2(rect.left()+3.,r.center().y),3.,TEXT);
                    }
                    let reading_hint=format!("{} · menções recebidas nos canais acessíveis conhecidos: {} (cobertura parcial). Preferências de alerta não sincronizadas.{}",guild.name,received_mentions,if observed_voice{" Participantes de voz observados."}else{""});
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::SelectableLabel,
                            true,
                            selected,
                            &reading_hint,
                        )
                    });
                    if response.clicked() {
                        out.action = Some(Action::Guild(index));
                    }
                    if response.secondary_clicked(){
                        view.controls.guild_menu=Some(r);
                    }
                    response.on_hover_text(reading_hint);
                }
            });
        ui.add_space(4.);
        ui.vertical_centered(|ui| {
            let button = ui.add_sized(
                [GUILD_TILE_SIZE, GUILD_TILE_SIZE],
                egui::Button::new("").fill(INPUT).corner_radius(12),
            );
            paint_icon(ui.painter(),Rect::from_center_size(button.rect.center(),Vec2::splat(24.)),Glyph::Plus,GREEN);
            button.widget_info(|| egui::WidgetInfo::labeled(
                egui::WidgetType::Button, true, "Adicionar servidor por convite",
            ));
            if button.on_hover_text("Adicionar servidor por convite").clicked() {
                // Local draft only: no invite GET, join, credential or account command.
                view.controls.invite_dialog = Some(invite_dialog::Dialog::new());
            }
        });
    });
}
fn guild_menu_activation(ui:&egui::Ui,response:&egui::Response)->bool{
    response.has_focus()&&ui.input_mut(|input|{
        input.consume_key(egui::Modifiers::NONE,egui::Key::Space)
            || input.consume_key(egui::Modifiers::NONE,egui::Key::Enter)
    })
}
fn guild_menu_item(ui:&mut egui::Ui,label:&str,enabled:bool,danger:bool)->(egui::Response,bool) {
    let (rect,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),34.),Sense::click());
    let focus=response.has_focus();
    if response.hovered()||focus {
        ui.painter().rect_filled(rect,4,Color32::from_rgba_unmultiplied(151,151,159,26));
    }
    if focus{ui.painter().rect_stroke(rect,4,Stroke::new(1.5,ACCENT),egui::StrokeKind::Inside);}
    fitted(ui,label,Rect::from_min_max(
        rect.min+Vec2::new(8.,0.),rect.max-Vec2::new(8.,0.)),
        14.,"medium",
        if danger{DANGER}else if enabled{Color32::from_rgb(171,172,178)}else{Color32::from_rgb(105,106,113)});
    response.widget_info(||egui::WidgetInfo::labeled(
        egui::WidgetType::Button,enabled,label));
    if enabled&&response.clicked(){response.request_focus();}
    let activated=enabled&&(response.clicked()||guild_menu_activation(ui,&response));
    let response=if !enabled{response.on_hover_text("Ainda indisponível neste cliente.")}else{response};
    (response,activated)
}
fn guild_menu_ui(ui:&mut egui::Ui,view:&mut View<'_>){
    let Some(anchor)=view.controls.guild_menu else{return;};
    if view.parent_modal_open{view.controls.guild_menu=None;return;}
    if ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Escape)){
        view.controls.guild_menu=None;return;
    }
    let screen=ui.ctx().content_rect();
    let width=219.;
    // The measured menu starts 36pt below the server pill, leaving the
    // sidebar header visually separate from its first row.
    let pos=egui::pos2(
        (anchor.left()-44.).clamp(screen.left()+8.,(screen.right()-width-8.).max(screen.left()+8.)),
        anchor.bottom()+36.);
    let mut close=false;
    // A click anywhere outside the menu dismisses it before any later overlay
    // is drawn. The scrim itself never stores pointer state.
    egui::Area::new(egui::Id::new("guild-menu-scrim"))
        .order(egui::Order::Foreground).fixed_pos(screen.min)
        .show(ui.ctx(),|ui|{
            // Clickable but deliberately outside the Tab order; the menu items
            // themselves own keyboard focus.
            let response=ui.allocate_exact_size(screen.size(),Sense::CLICK).1;
            if response.clicked(){close=true;}
        });
    let area=egui::Area::new(egui::Id::new("guild-menu"))
        .order(egui::Order::Foreground).fixed_pos(pos)
        // Areas start with a 600x400 sizing rect; the scroll area would clip
        // the last row on its first frame without this measured hint.
        .default_size(Vec2::new(width+18.,460.))
        .show(ui.ctx(),|ui|{
            egui::Frame::new().fill(Color32::from_rgb(40,40,45))
                .stroke(Stroke::new(1.,BORDER)).corner_radius(8)
                .shadow(egui::epaint::Shadow{offset:[0,12],blur:24,spread:0,color:Color32::from_black_alpha(61)})
                .inner_margin(egui::Margin::symmetric(8,8))
                .show(ui,|ui|{
                    ui.set_width(width-16.);
                    // Keep every item reachable in the supported 780x400
                    // window, where the measured menu is taller than the
                    // viewport below its anchor.
                    egui::ScrollArea::vertical().id_salt("guild-menu-scroll")
                        .max_height((screen.bottom()-pos.y-8.).max(120.))
                        .show(ui,|ui|{
                    ui.set_width(width-16.);
                    let guild=view.state.guilds.get(view.state.selected_guild);
                    let can_manage=guild.is_some_and(|g|view.state.guild_manage_channels(&g.id).is_allowed());
                    let editable=guild.and_then(|g|g.channels.iter()
                        .find(|c|c.id==view.state.selected_channel&&matches!(c.kind,0|2|4|5)
                            &&view.state.channel_permissions(&c.id).actions.manage_channels.is_allowed())
                        .or_else(||g.channels.iter().find(|c|matches!(c.kind,0|2|4|5)
                            &&view.state.channel_permissions(&c.id).actions.manage_channels.is_allowed())));
                    if guild_menu_item(ui,"Convidar pessoas",!view.pending,false).1{
                        view.controls.invite_dialog=Some(invite_dialog::Dialog::new());
                        close=true;
                    }
                    ui.add_space(4.);
                    ui.painter().line_segment(
                        [ui.cursor().left_top()+Vec2::new(4.,0.),ui.cursor().right_top()-Vec2::new(4.,0.)],
                        Stroke::new(1.,BORDER));
                    ui.add_space(4.);
                    guild_menu_item(ui,"Configurações do servidor",false,false);
                    if guild_menu_item(ui,"Criar canal",can_manage&&!view.pending,false).1{
                        if let Some(guild)=guild{
                            view.controls.admin_settings_tab=0;
                            view.controls.channel_admin=Some(ChannelAdminDraft{account:view.state.user.id.clone(),guild:guild.id.clone(),channel:None,kind:0,name:String::new(),original:String::new(),parent:None,confirmed:false,pending:None,error:None,accepted:false,setting:ChannelSettingDraft::default()});
                        }
                        close=true;
                    }
                    if guild_menu_item(ui,"Editar canal",editable.is_some()&&!view.pending,false).1{
                        if let Some(channel)=editable{
                            view.controls.admin_settings_tab=0;
                            view.controls.channel_admin=Some(ChannelAdminDraft{account:view.state.user.id.clone(),guild:channel.guild_id.clone().unwrap_or_default(),channel:Some(channel.id.clone()),kind:channel.kind,name:channel.name.clone(),original:channel.name.clone(),parent:channel.parent_id.clone(),confirmed:false,pending:None,error:None,accepted:false,setting:ChannelSettingDraft::default()});
                        }
                        close=true;
                    }
                    guild_menu_item(ui,"Criar categoria",false,false);
                    guild_menu_item(ui,"Criar evento",false,false);
                    guild_menu_item(ui,"Novo emoji",false,false);
                    ui.add_space(4.);
                    ui.painter().line_segment(
                        [ui.cursor().left_top()+Vec2::new(4.,0.),ui.cursor().right_top()-Vec2::new(4.,0.)],
                        Stroke::new(1.,BORDER));
                    ui.add_space(4.);
                    guild_menu_item(ui,"Notificações",false,false);
                    guild_menu_item(ui,"Privacidade",false,false);
                    ui.add_space(4.);
                    ui.painter().line_segment(
                        [ui.cursor().left_top()+Vec2::new(4.,0.),ui.cursor().right_top()-Vec2::new(4.,0.)],
                        Stroke::new(1.,BORDER));
                    ui.add_space(4.);
                    guild_menu_item(ui,"Deixar o servidor",false,true);
                    });
                });
        });
    let _=area;
    if close{view.controls.guild_menu=None;}
}
fn user_dock(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect, voice: bool, out: &mut Output) {
    // Only this dock: brighter glyphs, and matching red for muted switch and chevron.
    const DOCK_ICON: Color32 = Color32::from_rgb(221, 223, 228);
    const DOCK_MUTED_ICON: Color32 = Color32::from_rgb(218, 62, 68);
    // Independent dock-only SVGs. Keep the rest of the app's icon cache and
    // all existing input/voice/settings actions unchanged.
    fn dock_glyph(ui: &egui::Ui, rect: Rect, glyph: Glyph, color: Color32, crossed: bool) {
        let asset: Option<(&'static str, &'static [u8])> = match (glyph, crossed) {
            (Glyph::Mic, false) => Some(("bytes://dock-microphone.svg",
                include_bytes!("../assets/ui/dock-microphone.svg"))),
            (Glyph::Mic, true) => Some(("bytes://dock-microphone-muted.svg",
                include_bytes!("../assets/ui/dock-microphone-muted.svg"))),
            (Glyph::Headphones, false) => Some(("bytes://dock-headphones.svg",
                include_bytes!("../assets/ui/dock-headphones.svg"))),
            (Glyph::Headphones, true) => Some(("bytes://dock-headphones-deafened.svg",
                include_bytes!("../assets/ui/dock-headphones-deafened.svg"))),
            (Glyph::Settings, _) => Some(("bytes://dock-settings.svg",
                include_bytes!("../assets/ui/dock-settings.svg"))),
            _ => None,
        };
        if let Some((uri, svg)) = asset {
            let painter = ui.painter();
            let rect = rect.round_to_pixels(ui.ctx().pixels_per_point());
            let image = egui::Image::new((uri, svg)).maintain_aspect_ratio(false);
            if let Ok(egui::load::TexturePoll::Ready { texture }) =
                image.load_for_size(ui.ctx(), rect.size())
            {
                let mut mesh = egui::Mesh::with_texture(texture.id);
                mesh.add_rect_with_uv(rect, Rect::from_min_max(
                    egui::Pos2::ZERO, egui::pos2(1., 1.),
                ), color);
                painter.add(egui::Shape::mesh(mesh));
            }
        } else {
            paint_icon(ui.painter(), rect, glyph, color);
        }
    }
    // Measured REA user-dock controls. Keep the identity of the interactable
    // widgets stable as the labels and mute state change on pointer release.
    fn dock_control(
        ui: &mut egui::Ui, rect: Rect, glyph: Glyph, id: &'static str, label: &str,
        enabled: bool, icon_size: f32, ink: Color32, crossed: bool,
    ) -> bool {
        child_ui(ui, id, rect, |ui| {
            let response = ui.add_enabled_ui(enabled, |ui| {
                let response = ui.interact(rect, ui.id().with(id), Sense::click());
                response.widget_info(|| egui::WidgetInfo::labeled(
                    egui::WidgetType::Button, ui.is_enabled(), label,
                ));
                response
            }).inner;
            // Keep click/focus gating, but draw the dock icon outside egui's
            // disabled-ui opacity scope. Discord keeps mic, headphones and
            // settings equally bright even before voice is ready.
            let hover = motion_hover(ui, &response, "dock-hover", 0.2);
            if hover > 0. {
                ui.painter().rect_filled(
                    rect, 4.,
                    Color32::from_rgba_unmultiplied(255, 255, 255, (22. * hover) as u8),
                );
            }
            dock_glyph(
                ui,
                Rect::from_center_size(rect.center(), Vec2::splat(icon_size)),
                glyph,
                ink,
                crossed,
            );
            if response.has_focus() {
                ui.painter().rect_stroke(
                    rect, 4., Stroke::new(2., ACCENT), egui::StrokeKind::Inside,
                );
            }
            response.on_hover_text(label).clicked()
        })
    }
    fn voice_glyph(ui: &egui::Ui, rect: Rect, glyph: u8, tint: Color32) {
        let (uri, bytes): (&'static str, &'static [u8]) = match glyph {
            0 => ("bytes://voice-dock-connected.svg", include_bytes!("../assets/ui/voice-dock-connected.svg")),
            1 => ("bytes://voice-dock-levels.svg", include_bytes!("../assets/ui/voice-dock-levels.svg")),
            2 => ("bytes://voice-dock-hangup.svg", include_bytes!("../assets/ui/voice-dock-hangup.svg")),
            3 => ("bytes://voice-dock-camera.svg", include_bytes!("../assets/ui/voice-dock-camera.svg")),
            4 => ("bytes://voice-dock-screen.svg", include_bytes!("../assets/ui/voice-dock-screen.svg")),
            5 => ("bytes://voice-dock-activities.svg", include_bytes!("../assets/ui/voice-dock-activities.svg")),
            _ => ("bytes://voice-dock-soundboard.svg", include_bytes!("../assets/ui/voice-dock-soundboard.svg")),
        };
        let rect = rect.round_to_pixels(ui.ctx().pixels_per_point());
        let image = egui::Image::new((uri, bytes)).maintain_aspect_ratio(false);
        if let Ok(egui::load::TexturePoll::Ready { texture }) =
            image.load_for_size(ui.ctx(), rect.size())
        {
            let mut mesh = egui::Mesh::with_texture(texture.id);
            mesh.add_rect_with_uv(
                rect, Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.)), tint,
            );
            ui.painter().add(egui::Shape::mesh(mesh));
        }
    }
    let dock = Rect::from_min_max(
        egui::pos2(rect.left() + 8., rect.top()),
        egui::pos2(rect.right() - 8., rect.bottom() - 8.),
    );
    // Discord REA: 359 x 58 CSS px, 8px corners, 1.1px subtle edge.
    ui.painter().rect_filled(dock, 8., Color32::from_rgb(32, 32, 36));
    ui.painter().rect_stroke(
        dock, 8., Stroke::new(1.1, Color32::from_rgba_unmultiplied(151, 151, 159, 10)),
        egui::StrokeKind::Inside,
    );
    if voice {
        let voice_color = if view.voice_failure.is_some() {
            Color32::from_rgb(255, 135, 145)
        } else {
            GREEN
        };
        // The connected-call dock keeps the same 359px width and bottom
        // identity row, but has its own 32px connection badge and voice tools.
        let top = Rect::from_min_max(
            dock.min + Vec2::new(12., 8.),
            egui::pos2(dock.right() - 12., dock.top() + 88.),
        );
        let connected_badge = Rect::from_min_size(
            egui::pos2(dock.left() + 12., dock.top() + 12.),
            Vec2::splat(32.),
        );
        ui.painter().rect_filled(
            connected_badge, 8.,
            Color32::from_rgba_unmultiplied(39, 188, 122, 18),
        );
        voice_glyph(ui, connected_badge.shrink(6.), 0, voice_color);
        fitted(
            ui,
            if view.voice_failure.is_some() {
                "Voz · falha na conexão"
            } else {
                crate::ui_feedback::voice_label(view.demo, view.voice_phase)
            },
            Rect::from_min_size(
                egui::pos2(dock.left() + 52., dock.top() + 11.),
                Vec2::new(192., 20.),
            ),
            14.,
            "medium",
            voice_color,
        );
        let room_name = view.state.voice.as_ref()
            .and_then(|voice| voice.channel_id.as_deref())
            .and_then(|id| view.state.private_channels.iter()
                .chain(view.state.guilds.iter().flat_map(|guild| &guild.channels))
                .find(|channel| channel.id == id))
            .map(channel_name);
        let room_caption = if view.demo {
            "Chat de voz / ..."
        } else {
            room_name.as_deref().unwrap_or("Chat de voz / ...")
        };
        let share = share_control(&share_facts(view));
        // When transmission is blocked, use the secondary line for the
        // actionable explanation rather than hiding it behind a disabled icon.
        let detail = if share.phase == SharePhase::Capturing
            || (!share.enabled() && !view.demo) {
            share_status_label(share)
        } else {
            room_caption
        };
        fitted(
            ui,
            detail,
            Rect::from_min_size(
                egui::pos2(dock.left() + 52., dock.top() + 30.),
                Vec2::new(204., 17.),
            ),
            12.,
            "regular",
            MUTED,
        );
        let levels = Rect::from_min_size(
            egui::pos2(dock.right() - 83., dock.top() + 17.), Vec2::splat(26.),
        );
        voice_glyph(ui, levels.shrink(4.), 1, DOCK_ICON);
        ui.interact(levels, ui.id().with("voice-levels-indicator"), Sense::hover())
            .on_hover_text("Indicador de voz — sem controles adicionais nesta versão");
        let hangup = Rect::from_min_size(
            egui::pos2(dock.right() - 40., dock.top() + 17.), Vec2::splat(26.),
        );
        let leave = ui.interact(hangup, ui.id().with("voice-disconnect"), Sense::click())
            .on_hover_text("Desconectar voz");
        voice_glyph(ui, hangup.shrink(4.), 2, DOCK_ICON);
        if leave.has_focus() {
            ui.painter().rect_stroke(hangup, 5., Stroke::new(2., ACCENT), egui::StrokeKind::Inside);
        }
        if leave.clicked() {
            out.action = Some(Action::LeaveVoice);
        }
        if view.voice_failure.is_some() {
            child_ui(
                ui,
                "voice-failure-detail",
                Rect::from_min_max(top.min + Vec2::new(2., 40.), top.max - Vec2::new(2., 0.)),
                |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("voice-failure-scroll")
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(text(
                                    crate::ui_feedback::voice_error(),
                                    12.,
                                    "regular",
                                    Color32::from_rgb(255, 135, 145),
                                ))
                                .wrap()
                                .selectable(true),
                            );
                        });
                },
            );
        } else {
            // Four equally spaced controls in the native voice dock. Only
            // share screen is enabled by the verified Core media gate.
            let width = (dock.width() - 48.) / 4.;
            for i in 0..4 {
                let r = Rect::from_min_size(
                    egui::pos2(dock.left() + 12. + i as f32 * (width + 8.),
                               dock.top() + 52.),
                    Vec2::new(width, 30.),
                );
                ui.painter().rect_filled(r, 8., Color32::from_rgb(47, 48, 54));
                if i == 1 {
                    if share.active() && share.enabled() {
                        // Honest local marker: it is this machine's own
                        // capture session, never a viewer-side live badge.
                        ui.painter()
                            .rect_stroke(r, 7, Stroke::new(1.5, GREEN), egui::StrokeKind::Inside);
                        // Restrict the colored active marker to the locally
                        // confirmed capturing phase; waiting is never "live".
                        ui.painter().circle_filled(r.right_top()+Vec2::new(-6.,6.),2.5,GREEN);
                    }
                    // Paint outside disabled-ui so the screenshot matches the
                    // other 3 controls. Pointer clicks are still Core-gated.
                    let response = child_ui(ui, "voice-dock-share", r, |ui| {
                        ui.add_enabled_ui(share.enabled(), |ui| {
                            let response = ui.interact(r, ui.id().with("share"), Sense::click());
                            response.widget_info(|| egui::WidgetInfo::labeled(
                                egui::WidgetType::Button, ui.is_enabled(), share.label(),
                            ));
                            response
                        }).inner
                    });
                    if share.active() {
                        paint_icon(ui.painter(),
                            Rect::from_center_size(r.center(), Vec2::splat(21.)),
                            Glyph::ScreenStop, DOCK_ICON);
                    } else {
                        voice_glyph(ui, Rect::from_center_size(r.center(), Vec2::splat(22.)),
                            4, DOCK_ICON);
                    }
                    let response = if share.enabled() {
                        response.on_hover_text(share.label())
                    } else {
                        response.on_disabled_hover_text(share.caption())
                    };
                    if response.clicked() {
                        if let Some(stop) = share.intent() {
                            if let Some(channel) =
                                view.state.voice.as_ref().and_then(|v| v.channel_id.clone())
                            {
                                out.action = Some(if stop {
                                    Action::StopShare(channel)
                                } else {
                                    Action::ShareScreen(channel)
                                });
                            }
                        }
                    }
                } else {
                    let reason = match i {
                        0 => "Câmera ainda não verificada nesta sessão Native.",
                        2 => "Atividades indisponíveis nesta sessão.",
                        _ => "Painel de sons indisponível nesta sessão.",
                    };
                    voice_glyph(ui, Rect::from_center_size(r.center(), Vec2::splat(22.)),
                        match i { 0 => 3, 2 => 5, _ => 6 },
                        Color32::from_rgb(190, 192, 197));
                    ui.interact(r, ui.id().with(("voice-media-inert", i)), Sense::hover())
                        .on_hover_text(reason);
                }
            }
            // One always-visible line: a blocked share must be readable
            // without hover, and it must not push the dock out of 780x400.
            let caption = share.caption();
            let caption_rect = Rect::from_min_size(
                top.min + Vec2::new(2., 71.),
                Vec2::new((top.width() - 4.).max(1.), 14.),
            );
            child_ui(ui, "voice-share-reason", caption_rect, |ui| {
                fitted(ui, share_status_label(share), caption_rect, 11., "regular",
                    if share.active() && share.enabled(){GREEN}
                    else if share.phase==SharePhase::AwaitingConsent {Color32::from_rgb(232,192,110)}
                    else if matches!(share.block,ShareBlock::Denied(_)){DANGER}
                    else if share.enabled(){BODY}else{MUTED});
                ui.interact(
                    caption_rect,
                    ui.id().with("voice-share-reason-hover"),
                    Sense::hover(),
                )
                .on_hover_text(caption);
            });
        }
        ui.painter().line_segment(
            [
                egui::pos2(dock.left() + 12., dock.top() + 91.),
                egui::pos2(dock.right() - 12., dock.top() + 91.),
            ],
            Stroke::new(1., BORDER),
        );
    }
    // The self row remains anchored to the bottom even while a voice panel
    // expands above it; centering inside the entire dock would move it upward.
    let avatar_top = dock.bottom() - 45.;
    let avatar_rect = Rect::from_min_size(
        egui::pos2(dock.left() + 12., avatar_top), Vec2::splat(32.),
    );
    let user = &view.state.user;
    user_avatar(ui, view, user, avatar_rect);
    if let Some(channel) = view
        .state
        .voice
        .as_ref()
        .and_then(|v| v.channel_id.as_deref())
    {
        speech_ring(
            ui,
            avatar_rect,
            view.capture_audio && speech_active(view, channel, user),
        );
    }
    presence_dot(ui,avatar_rect,
        if view.demo {discord_native_egui::social::Status::Online}else{view.state.display_status(None,&user.id)});
    fitted(
        ui,
        user_name(user),
        Rect::from_min_size(
            egui::pos2(dock.left() + 52., avatar_top - 1.),
            Vec2::new((dock.width() - 223.).max(28.), 18.),
        ),
        16.,
        "medium",
        TEXT,
    );
    fitted(
        ui,
        if view.demo {
            if voice {
                "Simulação de voz"
            } else {
                "Disponível · demo"
            }
        } else {
            if voice {
                "Em voz"
            } else {
                view.state.display_status(None,&user.id).label()
            }
        },
        Rect::from_min_size(
            egui::pos2(dock.left() + 52., avatar_top + 19.),
            Vec2::new((dock.width() - 223.).max(28.), 13.),
        ),
        12.,
        "medium",
        MUTED,
    );
    let button_top = avatar_top;
    let mic = Rect::from_min_size(
        egui::pos2(dock.right() - 159., button_top), Vec2::new(49., 32.),
    );
    let input_open = view
        .controls
        .quick_menu
        .is_some_and(|m| m.kind == crate::modal_ui::Menu::Input);
    let output_open = view
        .controls
        .quick_menu
        .is_some_and(|m| m.kind == crate::modal_ui::Menu::Output);
    let audio = &mut view.controls.audio_preview;
    // The specifically selected Friends reference depicts a muted microphone.
    // This branch affects only the synthetic REA fixture's appearance; it
    // never changes audio settings, device state or saved preferences.
    let fixture_muted = view.demo && view.controls.reference_fixture && view.controls.friends_view;
    let muted = audio.settings.muted || audio.settings.deafened || fixture_muted;
    if muted {
        let red = Color32::from_rgba_unmultiplied(210, 45, 57, 31);
        // The switch and its dropdown share one continuous rounded surface.
        ui.painter().rect_filled(mic, 8., red);
    }
    let mic_button = Rect::from_min_size(mic.min, Vec2::splat(32.));
    if dock_control(
        ui,
        mic_button,
        Glyph::Mic,
        "dock-mic-toggle",
        if audio.settings.muted || audio.settings.deafened {
            "Ativar microfone"
        } else {
            "Silenciar microfone"
        },
        audio.enabled,
        20.,
        if muted { DOCK_MUTED_ICON } else { DOCK_ICON },
        muted,
    ) {
        audio.settings.muted = !audio.settings.muted;
        if !audio.settings.muted {
            audio.settings.deafened = false;
        }
    }
    let mic_arrow = Rect::from_min_size(mic.min + Vec2::new(33., 0.), Vec2::new(16., 32.));
    if dock_control(
        ui,
        mic_arrow,
        if input_open {
            Glyph::ChevronUp
        } else {
            Glyph::Chevron
        },
        "dock-mic-options",
        "Opções do microfone",
        true,
        16.,
        if muted { DOCK_MUTED_ICON } else { DOCK_ICON },
        false,
    ) {
        view.controls.quick_menu = if input_open {
            None
        } else {
            Some(crate::modal_ui::OpenMenu {
                kind: crate::modal_ui::Menu::Input,
                anchor: mic,
                sub: 0,
            })
        };
    }
    let headphones = Rect::from_min_size(
        egui::pos2(dock.right() - 102., button_top),
        Vec2::new(49., 32.),
    );
    let audio = &mut view.controls.audio_preview;
    let headphones_button = Rect::from_min_size(headphones.min, Vec2::splat(32.));
    if audio.settings.deafened {
        let red = Color32::from_rgba_unmultiplied(210, 45, 57, 31);
        ui.painter().rect_filled(headphones, 8., red);
    }
    if dock_control(
        ui,
        headphones_button,
        Glyph::Headphones,
        "dock-headphones-toggle",
        if audio.settings.deafened {
            "Ativar áudio"
        } else {
            "Ensurdecer"
        },
        audio.enabled,
        20.,
        if audio.settings.deafened { DOCK_MUTED_ICON } else { DOCK_ICON },
        audio.settings.deafened,
    ) {
        audio.settings.deafened = !audio.settings.deafened;
    }
    if dock_control(
        ui,
        Rect::from_min_size(headphones.min + Vec2::new(33., 0.), Vec2::new(16., 32.)),
        if output_open {
            Glyph::ChevronUp
        } else {
            Glyph::Chevron
        },
        "dock-output-options",
        "Opções de saída de áudio",
        true,
        16.,
        if audio.settings.deafened { DOCK_MUTED_ICON } else { DOCK_ICON },
        false,
    ) {
        view.controls.quick_menu = if output_open {
            None
        } else {
            Some(crate::modal_ui::OpenMenu {
                kind: crate::modal_ui::Menu::Output,
                anchor: headphones,
                sub: 0,
            })
        };
    }
    if dock_control(
        ui,
        Rect::from_min_size(
            egui::pos2(dock.right() - 45., button_top),
            Vec2::splat(32.),
        ),
        Glyph::Settings,
        "dock-settings",
        "Configurações",
        true,
        20.,
        DOCK_ICON,
        false,
    ) {
        out.action = Some(Action::Settings);
    }
}
fn sidebar(
    ui: &mut egui::Ui,
    view: &mut View<'_>,
    rect: Rect,
    content_bottom: f32,
    out: &mut Output,
) {
    ui.painter().rect_filled(rect, 0, SIDE);
    let head = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 45.));
    // A received guild banner occupies the *back* of the switcher, too.
    // Do not render an invented image for guilds with no banner metadata.
    let banner_height=sidebar_banner_height((content_bottom-head.bottom()).max(0.));
    let banner=if view.dm || banner_height==0. {None} else {
        view.state.guilds.get(view.state.selected_guild).and_then(|g|{
            if view.demo&&view.controls.reference_fixture&&g.banner.is_some() {
                Some(view.images.demo_banner(ui.ctx()))
            } else {
                view.images.guild_banner(ui.ctx(),g,view.live&&!view.demo&&view.state.locally_authenticated)
            }
        })
    };
    let banner_bottom=if let Some(texture)=banner.as_ref() {
        let area=Rect::from_min_size(
            head.min,Vec2::new(rect.width(),head.height()+banner_height.min(74.)));
        let uv=banner_cover_uv(texture.size_vec2(),area.size());
        ui.painter().image(texture.id(),area,uv,Color32::WHITE);
        ui.painter().rect_filled(Rect::from_min_max(
            area.min,egui::pos2(area.right(),head.bottom())),
            0,Color32::from_black_alpha(65));
        area.bottom()
    }else{head.bottom()};
    child_ui(
        ui,
        "sidebar-header",
        head.shrink2(Vec2::new(8., 5.5)),
        |ui| {
            if view.dm {
                let (r, response) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 32.), Sense::click());
                ui.painter()
                    .rect_filled(r, 8, Color32::from_rgb(44, 45, 50));
                // Search is distinguished by the selected surface. No border
                // is visible around this navigation entry in the reference.
                ui.painter().text(
                    r.center(),
                    egui::Align2::CENTER_CENTER,
                    "Encontre ou comece uma conversa",
                    font(14., "medium"),
                    TEXT,
                );
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::Button,
                        !view.pending && !view.controls.opening_dm,
                        "Encontrar ou começar uma conversa",
                    )
                });
                if response.has_focus() {
                    ui.painter().rect_stroke(
                        r,
                        7,
                        Stroke::new(2., ACCENT),
                        egui::StrokeKind::Inside,
                    );
                }
                if response.clicked() {
                    if !view.pending && !view.controls.opening_dm {
                        view.controls.friend_query.clear();
                        ui.memory_mut(|m| m.request_focus(egui::Id::new("friends-search")));
                        out.action = Some(Action::Home);
                    }
                }
            } else {
                // Measured server switcher: a 32pt rounded pill spanning the
                // header with an overlaid 32pt settings target on the right.
                let (pill, response)=ui.allocate_exact_size(
                    Vec2::new(ui.available_width(),32.),Sense::click());
                if banner.is_none() {
                    ui.painter().rect_filled(pill,12,Color32::from_rgb(44,45,50));
                    // The server switcher has a distinct fill; a second edge
                    // around it overstates the boundary under the header.
                }
                let name=view.state.guilds.get(view.state.selected_guild)
                    .map(|g|g.name.as_str()).unwrap_or("Servidor");
                fitted(ui,name,Rect::from_min_max(
                    pill.min+Vec2::new(8.,0.),pill.max-Vec2::new(40.,0.)),
                    16.,"semibold",TEXT);
                paint_icon(ui.painter(),Rect::from_center_size(
                    egui::pos2(pill.right()-24.,pill.center().y),Vec2::splat(16.)),Glyph::Chevron,TEXT);
                response.widget_info(||egui::WidgetInfo::labeled(
                    egui::WidgetType::Button,true,"Menu do servidor"));
                if response.on_hover_text("Menu do servidor").clicked(){
                    view.controls.guild_menu=Some(pill);
                }
            }
        },
    );
    if banner.is_none(){shell_divider(ui,head.left_bottom(),head.right_bottom());}
    let list = Rect::from_min_max(
        egui::pos2(rect.left() + 8., banner_bottom),
        egui::pos2(rect.right() - 8., content_bottom),
    );
    child_ui(ui, "sidebar-list", list, |ui| {
        egui::ScrollArea::vertical()
            .id_salt(("compact-channel-list", view.dm, view.state.selected_guild))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if view.dm {
                    if compact_row(
                        ui,
                        "Amigos",
                        Glyph::Friends,
                        view.controls.friends_view,
                        true,
                        40.,
                    )
                    .clicked()
                    {
                        out.action = Some(Action::Home);
                    }
                    // Only navigation backed by an existing client action.
                    // Nitro, Loja and Missões are not implemented; do not
                    // fabricate menu entries to fill the reference screenshot.
                    // Friends is the only local Home navigation row here.
                    // The original reference separates the *full* navigation
                    // section below more entries; ours has no such entries,
                    // so a line immediately after Friends is artificial.
                    ui.add_space(23.);
                    ui.label(text("Mensagens diretas", 12., "medium", MUTED));
                    // The trailing plus is part of the DM navigation header;
                    // it leads to the existing local friend search, never
                    // invents a private conversation or issues a REST call.
                    let plus=Rect::from_center_size(
                        egui::pos2(rect.right()-18.,ui.cursor().top()-9.),Vec2::splat(19.));
                    paint_icon(ui.painter(),plus.shrink(2.),Glyph::Plus,MUTED);
                    if ui.interact(plus,ui.id().with("dm-list-new"),Sense::click())
                        .on_hover_text("Procurar pessoa para conversar").clicked() {
                        view.controls.friend_query.clear();
                        out.action=Some(Action::Home);
                    }
                    ui.add_space(7.);
                    for channel in &view.state.private_channels {
                        let name = channel_name(channel);
                        let reading=view.state.channel_reading(channel);
                        let mentions=reading.mentions.unwrap_or(0) as u64;
                        let reading_hint=reading_description(reading,channel.last_message_id.as_deref());
                        if !view.controls.friend_query.is_empty()
                            && !name
                                .to_lowercase()
                                .contains(&view.controls.friend_query.to_lowercase())
                        {
                            continue;
                        }
                        let (r, _) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 40.),
                            Sense::hover(),
                        );
                        let response = ui.interact(
                            r,
                            egui::Id::new(("dm-row", channel.id.as_str())),
                            Sense::click(),
                        );
                        let selected = !view.controls.friends_view
                            && channel.id == view.state.selected_channel;
                        let hover=motion_hover(ui,&response,"dm-hover",0.15);
                        if selected || hover>0. {
                            ui.painter().rect_filled(r, 6, if selected{SELECTED}else{SIDE.lerp_to_gamma(SELECTED,hover)});
                        }
                        if let Some(user) = channel.recipients.first() {
                            user_avatar(
                                ui,
                                view,
                                user,
                                Rect::from_center_size(
                                    egui::pos2(r.left() + 20., r.center().y),
                                    Vec2::splat(30.),
                                ),
                            );
                        }
                        if channel.kind == 1 {
                            if let Some(user) = channel.recipients.first() {
                                presence_dot(
                                    ui,
                                    Rect::from_center_size(
                                        egui::pos2(r.left() + 20., r.center().y),
                                        Vec2::splat(30.),
                                    ),
                                    view.state.display_status(None,&user.id),
                                );
                            }
                        }
                        let detail=channel.recipients.first().and_then(|user|{
                            view.state.social.presences.get(&user.id).and_then(|p|p.activity())
                                .or_else(||{
                                    let status=view.state.display_status(None,&user.id);
                                    (status!=discord_native_egui::social::Status::Unknown)
                                        .then_some(status.label())
                                })
                        });
                        fitted(
                            ui,
                            &name,
                            Rect::from_min_max(
                                r.min + Vec2::new(46., if detail.is_some(){3.}else{0.}),
                                r.right_bottom() - Vec2::new(if mentions>0{44.}else{8.}, if detail.is_some(){16.}else{0.}),
                            ),
                            14.,
                            if selected { "medium" } else { "regular" },
                            if selected { TEXT } else { MUTED },
                        );
                        if let Some(detail)=detail {
                            fitted(ui,detail,Rect::from_min_max(
                                r.min+Vec2::new(46.,22.),
                                r.right_bottom()-Vec2::new(if mentions>0{44.}else{8.},2.),
                            ),10.,"regular",MUTED);
                        }
                        reading_badge(ui,r,mentions,false);
                        if mentions==0 && reading.activity_after(channel.last_message_id.as_deref()) {
                            ui.painter().circle_filled(egui::pos2(r.left()+3.,r.center().y),3.,TEXT);
                        }
                        if response.has_focus() {
                            ui.painter().rect_stroke(
                                r,
                                6,
                                Stroke::new(2., ACCENT),
                                egui::StrokeKind::Inside,
                            );
                        }
                        response.widget_info(|| {
                            egui::WidgetInfo::selected(
                                egui::WidgetType::SelectableLabel,
                                true,
                                selected,
                                format!("{name}. {reading_hint}"),
                            )
                        });
                        if response.clicked() {
                            out.action = Some(Action::Channel(channel.id.clone()));
                        }
                        response.on_hover_text(reading_hint);
                    }
                } else {
                    // Channel administration lives in the server menu, matching
                    // the measured channel list, which begins with categories.
                    let channels = view
                        .state
                        .guilds
                        .get(view.state.selected_guild)
                        .map(|g| g.channels.as_slice())
                        .unwrap_or(&[]);
                    let mut categories: Vec<_> = channels.iter().filter(|c| c.kind == 4).collect();
                    categories.sort_by_key(|c| c.position);
                    let ids: std::collections::HashSet<_> =
                        categories.iter().map(|c| c.id.as_str()).collect();
                    let mut groups: std::collections::HashMap<Option<&str>, Vec<&Channel>> =
                        std::collections::HashMap::new();
                    for c in channels
                        .iter()
                        .filter(|c| matches!(c.kind, 0 | 2 | 5 | 13 | 15))
                    {
                        groups
                            .entry(c.parent_id.as_deref().filter(|id| ids.contains(id)))
                            .or_default()
                            .push(c);
                    }
                    for category in std::iter::once(None).chain(categories.into_iter().map(Some)) {
                        let mut children = groups
                            .remove(&category.map(|c| c.id.as_str()))
                            .unwrap_or_default();
                        children.sort_by_key(|c| c.position);
                        if children.is_empty() {
                            continue;
                        }
                        let label = category.map(|c| c.name.as_str()).unwrap_or("CANAIS");
                        let id = category.map(|c| c.id.as_str()).unwrap_or("root");
                        let closed = view.controls.collapsed.contains(id);
                        let response = category_row(ui, label, closed);
                        if response.clicked() {
                            if closed {
                                view.controls.collapsed.remove(id);
                            } else {
                                view.controls.collapsed.insert(id.into());
                            }
                        }
                        if closed {
                            continue;
                        }
                        for c in children {
                            let voice = matches!(c.kind, 2 | 13);
                            let self_in_channel = voice && view.state.voice.as_ref().is_some_and(|v|
                                v.channel_id.as_deref() == Some(c.id.as_str())
                                    && v.guild_id == c.guild_id
                            );
                            let access=view.state.channel_permissions(&c.id);
                            let permitted=if voice{access.actions.connect}else{access.actions.view};
                            let locked=access.everyone_view_restricted()==discord_native_egui::permissions::Decision::Allowed;
                            let reading=view.state.channel_reading(c);
                            let mentions=reading.mentions.unwrap_or(0) as u64;
                            let response = channel_row_reserved(
                                ui,
                                &channel_name(c),
                                if locked {Glyph::Lock} else if voice { Glyph::Speaker } else { Glyph::Hash },
                                !voice && c.id == view.state.selected_channel,
                                c.kind != 15 && if voice{permitted.is_allowed() || self_in_channel}else{permitted!=discord_native_egui::permissions::Decision::Denied},
                                32.,
                                if mentions>0{36.}else{0.},
                                Some(egui::Id::new(("sidebar-channel-marker",c.id.as_str()))),
                            );
                            if !voice {
                                reading_badge(ui,response.rect,mentions,false);
                                if mentions==0 && reading.activity_after(c.last_message_id.as_deref()) {
                                    ui.painter().circle_filled(egui::pos2(response.rect.left()+3.,response.rect.center().y),3.,TEXT);
                                }
                            }
                            let response=if !voice && permitted.is_allowed() {
                                let hint=reading_description(reading,c.last_message_id.as_deref());
                                response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel,true,c.id==view.state.selected_channel,format!("{}. {hint}",channel_name(c))));
                                response.on_hover_text(hint)
                            }else{response};
                            let response=if self_in_channel {response.on_hover_text("Abrir a visualização da chamada atual")}
                                else if permitted==discord_native_egui::permissions::Decision::Denied {response.on_disabled_hover_text("Você não tem acesso a este canal.")}
                                else if permitted==discord_native_egui::permissions::Decision::Unknown {response.on_hover_text("Permissões ainda não recebidas para este canal.")}
                                else if locked {response.on_hover_text("Canal restrito por cargo ou membro.")}
                                else {response};
                            if response.clicked() {
                                if self_in_channel {
                                    // Clicking the joined room again expands it;
                                    // never submit a duplicate VoiceStart.
                                    view.controls.voice_stage_channel = Some(c.id.clone());
                                } else if voice {
                                    view.controls.voice_stage_channel = None;
                                    out.action = c.guild_id.as_ref()
                                        .map(|g| Action::Voice(g.clone(), c.id.clone()));
                                } else {
                                    view.controls.voice_stage_channel = None;
                                    out.action = Some(Action::Channel(c.id.clone()));
                                }
                            }
                            if voice {
                                // Only the account's own row carries the local
                                // share control; every other participant is
                                // display data and never authorizes anything.
                                let local_share = share_control(&ShareFacts {
                                    in_voice: self_in_channel,
                                    ..share_facts(view)
                                });
                                let mut shown_self = false;
                                for participant in
                                    view.state.voice_participants.iter().filter(|p| {
                                        p.channel_id == c.id && p.guild_id == c.guild_id
                                    })
                                {
                                    let own = participant.user.id == view.state.user.id;
                                    shown_self |= own;
                                    let reason=if participant.deaf||participant.mute {"Estado aplicado pelo servidor"} else if participant.self_mute.is_none()&&participant.self_deaf.is_none(){"Estado local de áudio não recebido"}else{""};
                                    let mut user=participant.user.clone();
                                    if let Some(nick)=&participant.nick {user.global_name=Some(nick.clone());}
                                    voice_participant_row(ui,out,view,&c.id,&user,participant.muted(),participant.deafened(),participant.suppress==Some(true),reason,own.then_some(local_share));
                                }
                                // Offline fixtures and a bounded/truncated roster
                                // can still have a known self-state to show once.
                                if !shown_self && self_in_channel {
                                    let own=view.state.user.clone();
                                    let voice=view.state.voice.as_ref().unwrap();
                                    voice_participant_row(ui,out,view,&c.id,&own,voice.mute||voice.self_mute==Some(true),voice.deaf||voice.self_deaf==Some(true),voice.suppress==Some(true),"",Some(local_share));
                                }
                                // Screen-share status for this channel, built
                                // from correlated facts only. The roster rows
                                // above are display data and never authorize,
                                // and the badge stays the single live source.
                                let share = &view.state.screen_share;
                                let availability = watch_control(&WatchFacts {
                                    demo: view.demo,
                                    live: view.live,
                                    authenticated: view.state.locally_authenticated,
                                    suspended: view.state.permissions_suspended,
                                    pending: view.pending,
                                    channel: &c.id,
                                    voice_channel: view
                                        .state
                                        .voice
                                        .as_ref()
                                        .and_then(|v| v.channel_id.as_deref()),
                                    share,
                                });
                                if share_badge_line(ui, view.demo, share, &c.id) {
                                    ui.add_space(3.);
                                }
                                match availability {
                                    WatchAvailability::Discover | WatchAvailability::Retry{..} => {
                                        let retry=matches!(availability,WatchAvailability::Retry{..});
                                        ui.horizontal(|ui| {
                                            ui.add_space(24.);
                                            let (icon_rect,_) = ui.allocate_exact_size(Vec2::splat(16.),Sense::hover());
                                            paint_icon(ui.painter(),icon_rect,Glyph::Watch,TEXT);
                                            let label=if retry {"Tentar novamente"} else {"Procurar transmissão"};
                                            let response=shell_button(ui,label,!view.pending,false);
                                            let reason=match availability {
                                                WatchAvailability::Retry{reason}=>reason,
                                                _=>"A descoberta exige uma sessão de voz autenticada e anúncio assinado.",
                                            };
                                            if response.on_hover_text(reason).clicked() {
                                                out.action=Some(Action::Watch(c.id.clone()));
                                            }
                                        });
                                        if let WatchAvailability::Retry{reason}=availability {
                                            ui.horizontal(|ui|{
                                                ui.add_space(24.);
                                                ui.add(egui::Label::new(
                                                    egui::RichText::new(reason).size(10.)
                                                        .color(DANGER)).wrap());
                                            });
                                        }
                                    }
                                    WatchAvailability::Request => {
                                        ui.horizontal(|ui| {
                                            ui.add_space(24.);
                                            let (icon_rect,_) = ui.allocate_exact_size(Vec2::splat(16.),Sense::hover());
                                            paint_icon(ui.painter(),icon_rect,Glyph::Watch,TEXT);
                                            if shell_button(ui, "Assistir", !view.pending, false)
                                                .clicked()
                                            {
                                                out.action = Some(Action::Watch(c.id.clone()));
                                            }
                                        });
                                    }
                                    WatchAvailability::Status { label, reason } => {
                                        // This state comes exclusively from the
                                        // correlated viewer phase, never a
                                        // presence row or an unverified frame.
                                        let watching=matches!(share.watch,
                                            discord_native_egui::state::WatchPhase::Watching)
                                            && view.live && !view.demo
                                            && view.state.locally_authenticated
                                            && !view.state.permissions_suspended;
                                        let tint=if watching {GREEN} else {MUTED};
                                        ui.horizontal(|ui| {
                                            ui.add_space(24.);
                                            let (icon_rect,_) = ui.allocate_exact_size(Vec2::splat(16.),Sense::hover());
                                            if watching {
                                                ui.painter().rect_filled(icon_rect.expand(3.),5,SELECTED);
                                            }
                                            paint_icon(ui.painter(),icon_rect,Glyph::Watch,tint);
                                            ui.add(
                                                egui::Label::new(text(label, 12.,
                                                    if watching {"medium"}else{"regular"}, tint))
                                                    .truncate(),
                                            )
                                            .on_hover_text(reason);
                                        });
                                    }
                                    WatchAvailability::Hidden => {}
                                }
                            }
                        }
                        ui.add_space(9.);
                    }
                }
            });
    });
}
// Public statuses are data. Unknown is deliberately distinct from Offline.
fn presence_dot(ui: &egui::Ui, avatar: Rect, status: discord_native_egui::social::Status) {
    use discord_native_egui::social::Status;
    let center = avatar.right_bottom() - Vec2::splat(3.);
    ui.painter().circle_filled(center, 6., MAIN);
    match status {
        Status::Online => {
            ui.painter().circle_filled(center, 4., GREEN);
        }
        Status::Idle => {
            ui.painter()
                .circle_filled(center, 4., Color32::from_rgb(240, 178, 50));
            ui.painter()
                .circle_filled(center - Vec2::splat(2.), 3., MAIN);
        }
        Status::Dnd => {
            ui.painter()
                .circle_filled(center, 4., Color32::from_rgb(242, 63, 67));
            ui.painter().line_segment(
                [center - Vec2::new(2., 0.), center + Vec2::new(2., 0.)],
                Stroke::new(1.5, MAIN),
            );
        }
        Status::Offline | Status::Invisible => {
            ui.painter()
                .circle_stroke(center, 3., Stroke::new(2., MUTED));
        }
        Status::Unknown => {
            ui.painter()
                .circle_stroke(center, 2., Stroke::new(1., MUTED));
        }
    }
}
fn open_dm(view: &View<'_>, id: &str) -> Option<Action> {
    if view.pending || view.controls.opening_dm {
        return None;
    }
    if let Some(channel) = view.state.private_channels.iter().find(|c| {
        c.kind == 1
            && (c.recipient_ids.iter().any(|uid| uid == id)
                || c.recipients.iter().any(|u| u.id == id))
    }) {
        Some(Action::Channel(channel.id.clone()))
    } else if !view.demo {
        Some(Action::OpenDm(id.into()))
    } else {
        None
    }
}
fn friend_row(
    ui: &mut egui::Ui,
    view: &mut View<'_>,
    user: Option<&User>,
    id: &str,
    name: &str,
    detail: &str,
    status: discord_native_egui::social::Status,
    can_dm: bool,
    out: &mut Output,
) {
    let enabled = can_dm && !view.pending && !view.controls.opening_dm;
    let (r, response) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), 60.),
        if enabled {
            Sense::click()
        } else {
            Sense::hover()
        },
    );
    // The thin separator belongs to every received friend row, including a
    // single Online result; hovering only changes its own surface.
    shell_divider(ui,r.left_top(),r.right_top());
    let hover=motion_hover(ui,&response,"friend-hover",0.18);
    if hover > 0. {
        ui.painter().rect_filled(
            r,8,MAIN.lerp_to_gamma(Color32::from_rgb(44,45,50),hover));
    }
    let a = Rect::from_min_size(r.min + Vec2::new(10., 14.), Vec2::splat(32.));
    if let Some(user) = user {
        user_avatar(ui, view, user, a);
    } else {
        avatar(ui, a.center(), 32., name);
    }
    presence_dot(ui, a, status);
    fitted(
        ui,
        name,
        Rect::from_min_max(r.min + Vec2::new(54., 10.), r.max - Vec2::new(50., 30.)),
        16.,
        "medium",
        TEXT,
    );
    fitted(
        ui,
        detail,
        Rect::from_min_max(r.min + Vec2::new(54., 33.), r.max - Vec2::new(50., 9.)),
        14.,
        "regular",
        MUTED,
    );
    if enabled {
        let button =
            Rect::from_center_size(egui::pos2(r.right() - 23., r.center().y), Vec2::splat(32.));
        ui.painter().circle_filled(button.center(), 16., BASE);
        paint_icon(ui.painter(), button.shrink(7.), Glyph::Message, MUTED);
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                true,
                format!("Abrir conversa com {name} · {detail}"),
            )
        });
        if response.has_focus() {
            ui.painter()
                .rect_stroke(r, 7, Stroke::new(2., ACCENT), egui::StrokeKind::Inside);
        }
        if response
            .on_hover_text(format!("Abrir conversa com {name}"))
            .clicked()
        {
            out.action = open_dm(view, id);
        }
    }
}
fn friends(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect, out: &mut Output) {
    let right_width = if rect.width() >= 1000. {
        420.
    } else if rect.width() >= 820. {
        300.
    } else {
        0.
    };
    let main = Rect::from_min_max(
        rect.min,
        egui::pos2(rect.right() - right_width, rect.bottom()),
    );
    let right = Rect::from_min_max(egui::pos2(main.right(), rect.top()), rect.max);
    let compact = rect.width() < 600.;
    let head_h = 45.;
    let head = Rect::from_min_size(rect.min, Vec2::new(rect.width(), head_h));
    shell_divider(ui,head.left_bottom(),head.right_bottom());
    child_ui(ui, "friends-tabs", head.shrink2(Vec2::new(16., 6.)), |ui| {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing = Vec2::new(12., 4.);
            let (r, _) = ui.allocate_exact_size(Vec2::new(18., 29.), Sense::hover());
            paint_icon(
                ui.painter(),
                Rect::from_center_size(r.center(), Vec2::splat(18.)),
                Glyph::Friends,
                MUTED,
            );
            ui.label(text("Amigos", 14., "semibold", TEXT));
            // The real Friends tabs use a quiet gap after their heading,
            // rather than a tall vertical bar.
            ui.add_space(8.);
            // Reference: Disponível, Todos and Adicionar amigo are all visible
            // in roomy Home layouts. Pending/blocked remain in the overflow.
            let mut tabs = vec![(0, "Disponível"), (1, "Todos")];
            if !compact {
                tabs.push((2, "Adicionar amigo"));
            }
            for (tab, label) in tabs {
                let selected = view.controls.friend_tab == tab;
                let r = ui.add(
                    egui::Button::new(text(
                        label,
                        14.,
                        "medium",
                        if selected || tab == 2 { TEXT } else { MUTED },
                    ))
                    .fill(if tab == 2 {
                        ACCENT
                    } else if selected {
                        SELECTED
                    } else {
                        Color32::TRANSPARENT
                    })
                    .stroke(Stroke::NONE)
                    .min_size(Vec2::new(0., 28.))
                    .corner_radius(5),
                );
                r.widget_info(|| {
                    egui::WidgetInfo::selected(
                        egui::WidgetType::SelectableLabel,
                        true,
                        selected,
                        label,
                    )
                });
                if r.clicked() {
                    view.controls.friend_tab = tab;
                }
            }
            {
                let (more, _) = egui::containers::menu::MenuButton::from_button(
                    egui::Button::new("")
                        .min_size(Vec2::splat(28.))
                        .fill(if matches!(view.controls.friend_tab, 0 | 3 | 4) {
                            SELECTED
                        } else {
                            Color32::TRANSPARENT
                        })
                        .stroke(Stroke::NONE)
                        .corner_radius(5),
                )
                .ui(ui, |ui| {
                    let mut extra = vec![(3, "Solicitações pendentes"), (4, "Contas bloqueadas")];
                    if compact {
                        extra.insert(0,(0,"Disponível"));
                        extra.insert(0, (2, "Adicionar amigo"));
                    }
                    for (tab, label) in extra {
                        if ui
                            .selectable_label(view.controls.friend_tab == tab, label)
                            .clicked()
                        {
                            view.controls.friend_tab = tab;
                            ui.close();
                        }
                    }
                });
                paint_icon(
                    ui.painter(),
                    Rect::from_center_size(more.rect.center(), Vec2::splat(18.)),
                    Glyph::Dots,
                    MUTED,
                );
                more.widget_info(|| {
                    egui::WidgetInfo::labeled(
                        egui::WidgetType::Button,
                        true,
                        "Solicitações e contas bloqueadas",
                    )
                });
                more.on_hover_text("Solicitações e contas bloqueadas");
            }
        });
    });
    // No mock blocked/ignored-account banner: this Native client does not
    // implement the Discord query depicted by that server-side notice.
    child_ui(
        ui,
        "friends-results",
        Rect::from_min_max(
            main.min + Vec2::new(24.,head_h+46.),
            main.max - Vec2::new(20., 12.),
        ),
        |ui| {
            if view.controls.friend_tab == 2 {
                ui.label(text("Adicionar amigo", 16., "semibold", TEXT));
                ui.add_space(10.);
                ui.add(
                    egui::Label::new(text(
                        "O envio de solicitações ainda não está disponível neste cliente.",
                        14.,
                        "regular",
                        MUTED,
                    ))
                    .wrap(),
                );
                ui.add_space(16.);
                ui.add_enabled_ui(false, |ui| {
                    search(
                        ui,
                        &mut view.controls.add_friend_name,
                        "Nome de usuário",
                        ui.available_width(),
                    );
                });
                ui.add_space(12.);
                ui.add_enabled(false, egui::Button::new("Enviar solicitação de amizade"));
                return;
            }
            // With an authoritative empty Available list, keep the center as
            // quiet as Discord's Home. An unavailable list still explains its
            // uncertainty below, and other tabs retain search/count/filtering.
            let quiet_empty=view.controls.friend_tab==0&&view.controls.friend_query.is_empty()
                &&view.state.social.relationships_received
                &&view.state.social.relationships.values().all(|r|
                    r.kind!=1||!view.state.social.presence(&r.id).available());
            if quiet_empty {
                ui.painter().text(main.center()+Vec2::new(0.,head_h*0.5),
                    egui::Align2::CENTER_CENTER,
                    "Nenhum amigo disponível no momento. Volte mais tarde!",
                    font(13.,"regular"),MUTED);
                return;
            }
            search_field(
                ui,
                &mut view.controls.friend_query,
                "Buscar",
                ui.available_width(),
                Some(egui::Id::new("friends-search")),
            );
            ui.add_space(20.);
            let tab = view.controls.friend_tab;
            let query = view.controls.friend_query.to_lowercase();
            let social = &view.state.social;
            let mut people: Vec<_> = social
                .relationships
                .values()
                .filter(|r| match tab {
                    0 => r.kind == 1 && social.presence(&r.id).available(),
                    1 => r.kind == 1,
                    3 => matches!(r.kind, 3 | 4),
                    4 => r.kind == 2,
                    _ => false,
                })
                .filter(|r| {
                    query.is_empty()
                        || r.id.to_lowercase().contains(&query)
                        || r.nickname
                            .as_deref()
                            .unwrap_or("")
                            .to_lowercase()
                            .contains(&query)
                        || social.user(&r.id).is_some_and(|u| {
                            user_name(u).to_lowercase().contains(&query)
                                || u.username.to_lowercase().contains(&query)
                        })
                })
                .collect();
            people.sort_unstable_by(|a, b| {
                let an = a
                    .nickname
                    .as_deref()
                    .or_else(|| social.user(&a.id).map(user_name))
                    .unwrap_or("");
                let bn = b
                    .nickname
                    .as_deref()
                    .or_else(|| social.user(&b.id).map(user_name))
                    .unwrap_or("");
                an.is_empty()
                    .cmp(&bn.is_empty())
                    .then_with(|| an.cmp(bn))
                    .then_with(|| a.id.cmp(&b.id))
            });
            let demo_user = if view.demo && !social.relationships_received && matches!(tab, 0 | 1) {
                view.state
                    .private_channels
                    .first()
                    .and_then(|c| c.recipients.first())
                    .filter(|u| query.is_empty() || user_name(u).to_lowercase().contains(&query))
            } else {
                None
            };
            let count = people.len() + usize::from(demo_user.is_some());
            let heading = match tab {
                0 => "Disponível",
                1 => "Todos os amigos",
                3 => "Solicitações",
                4 => "Bloqueados",
                _ => "Amigos",
            };
            ui.label(text(
                if social.relationships_received || view.demo {
                    format!(
                        "{heading} — {count}{}",
                        if view.demo { " · demonstração" } else { "" }
                    )
                } else {
                    heading.into()
                },
                12.,
                "semibold",
                MUTED,
            ));
            ui.add_space(12.);
            if !view.demo && !social.relationships_received {
                ui.add_space(24.);
                ui.add(
                    egui::Label::new(text(
                        "Sua lista de amigos está indisponível.",
                        14.,
                        "regular",
                        MUTED,
                    ))
                    .wrap(),
                );
                ui.add_space(8.);
                ui.add(
                    egui::Label::new(text(
                        "Você pode abrir suas conversas pela barra lateral.",
                        13.,
                        "regular",
                        MUTED,
                    ))
                    .wrap(),
                );
                return;
            }
            if social.omitted > 0 {
                ui.add(
                    egui::Label::new(text(
                        "Esta lista mostra os contatos carregados nesta sessão.",
                        12.,
                        "regular",
                        MUTED,
                    ))
                    .wrap(),
                );
                ui.add_space(8.);
            }
            if count == 0 {
                ui.add_space((ui.available_height() * 0.3).max(32.));
                let (icon, _) =
                    ui.allocate_exact_size(Vec2::new(ui.available_width(), 48.), Sense::hover());
                paint_icon(
                    ui.painter(),
                    Rect::from_center_size(icon.center(), Vec2::splat(40.)),
                    if query.is_empty() {
                        Glyph::Friends
                    } else {
                        Glyph::Search
                    },
                    MUTED,
                );
                ui.add_space(16.);
                ui.label(text(
                    if view.demo {
                        "Nada para exibir na demonstração."
                    } else if !query.is_empty() {
                        "Nenhum resultado."
                    } else if tab == 0 {
                        "Nenhum amigo disponível."
                    } else if tab == 3 {
                        "Nenhuma solicitação pendente."
                    } else if tab == 4 {
                        "Nenhuma conta bloqueada."
                    } else {
                        "Nenhum amigo nesta lista."
                    },
                    16.,
                    "semibold",
                    TEXT,
                ));
                if tab == 0 {
                    ui.add_space(8.);
                    ui.add(
                        egui::Label::new(text(
                            "Veja Todos para incluir contatos sem presença recebida.",
                            13.,
                            "regular",
                            MUTED,
                        ))
                        .wrap(),
                    );
                }
            }
            if view.controls.opening_dm {
                ui.label(text("Abrindo conversa…", 12., "regular", MUTED));
                ui.add_space(8.);
            }
            egui::ScrollArea::vertical()
                .id_salt(("real-friends", tab))
                .auto_shrink([false, false])
                .show_rows(ui, 60., count, |ui, range| {
                    for index in range {
                        if let Some(r) = people.get(index) {
                            let user = social.user(&r.id);
                            let name = r
                                .nickname
                                .as_deref()
                                .or_else(|| user.map(user_name))
                                .unwrap_or("Nome indisponível");
                            let status = social.presence(&r.id);
                            let detail = match r.kind {
                                2 => "Bloqueado",
                                3 => "Solicitação recebida",
                                4 => "Solicitação enviada",
                                _ => social
                                    .presences
                                    .get(&r.id)
                                    .and_then(|p| p.activity())
                                    .unwrap_or(
                                        if status == discord_native_egui::social::Status::Unknown {
                                            "Status indisponível"
                                        } else {
                                            status.label()
                                        },
                                    ),
                            };
                            ui.push_id(("friend", &r.id), |ui| {
                                friend_row(
                                    ui,
                                    view,
                                    user,
                                    &r.id,
                                    name,
                                    detail,
                                    status,
                                    r.kind == 1,
                                    out,
                                )
                            });
                        } else if let Some(user) = demo_user {
                            friend_row(
                                ui,
                                view,
                                Some(user),
                                &user.id,
                                user_name(user),
                                "Disponível · demonstração",
                                discord_native_egui::social::Status::Online,
                                true,
                                out,
                            );
                        }
                    }
                });
        },
    );
    if right_width > 0. {
        ui.painter().rect_filled(
            Rect::from_min_max(right.min+Vec2::new(0.,head_h),right.max),
            0.,Color32::from_rgb(32,32,36));
        shell_divider(ui,egui::pos2(right.left(),head.bottom()),right.left_bottom());
        child_ui(
            ui,
            "activity",
            Rect::from_min_max(
                right.min + Vec2::new(16., head_h + 16.),
                right.max - Vec2::splat(16.),
            ),
            |ui| {
                ui.label(text("Ativo agora", 16., "semibold", TEXT));
                ui.add_space(8.);
                egui::ScrollArea::vertical().id_salt("friend-activities").show(ui,|ui| {
                // Never synthesize another user's presence: only received
                // online contacts with an activity may populate these cards.
                let active:Vec<_>=view.state.social.relationships.values()
                    .filter(|r|r.kind==1 && view.state.social.presence(&r.id).available())
                    .filter_map(|r| {
                        let activity=view.state.social.presences.get(&r.id)
                            .and_then(|p|p.activity())?.to_owned();
                        let user=view.state.social.user(&r.id).cloned();
                        let name=user.as_ref().map(user_name).unwrap_or("Contato").to_owned();
                        Some((user,name,activity))
                    }).take(12).collect();
                for (index,(user,name,activity)) in active.iter().enumerate() {
                    let (card,_) = ui.allocate_exact_size(
                        Vec2::new((right.width()-32.).max(1.),124.),Sense::hover());
                    ui.painter().rect_filled(card,12.,Color32::from_rgb(41,41,45));
                    let icon=Rect::from_min_size(card.min+Vec2::new(12.,11.),Vec2::splat(34.));
                    if let Some(user)=user {
                        user_avatar(ui,view,user,icon);
                        presence_dot(ui,icon,
                            discord_native_egui::social::Status::Online);
                    }else{avatar(ui,icon.center(),34.,name);}
                    fitted(ui,name,
                        Rect::from_min_size(card.min+Vec2::new(56.,9.),
                            Vec2::new(card.width()-70.,23.)),
                        14.,"semibold",TEXT);
                    fitted(ui,activity,
                        Rect::from_min_size(card.min+Vec2::new(56.,31.),
                            Vec2::new(card.width()-70.,22.)),
                        12.,"regular",MUTED);
                    let detail=Rect::from_min_max(
                        card.min+Vec2::new(0.,65.),card.max);
                    ui.painter().rect_filled(detail,8.,Color32::from_rgb(32,32,36));
                    paint_icon(ui.painter(),Rect::from_min_size(
                        detail.min+Vec2::new(12.,13.),Vec2::splat(24.)),
                        Glyph::Music,Color32::from_rgb(176,178,185));
                    fitted(ui,activity,
                        Rect::from_min_size(detail.min+Vec2::new(46.,11.),
                            Vec2::new(detail.width()-58.,20.)),
                        13.,"medium",BODY);
                    fitted(ui,"Atividade recebida",
                        Rect::from_min_size(detail.min+Vec2::new(46.,29.),
                            Vec2::new(detail.width()-58.,18.)),
                        11.,"regular",MUTED);
                    ui.add_space(if index+1==active.len(){0.}else{12.});
                }
                if active.is_empty() {
                    egui::Frame::new().fill(Color32::from_rgb(41,41,45)).corner_radius(8).inner_margin(12).show(ui,|ui|{
                        ui.set_width((right.width()-56.).max(1.));
                        ui.vertical_centered(|ui|{
                            ui.label(text("Por enquanto, está quieto…",13.,"semibold",TEXT));
                            ui.add_space(4.);
                            ui.add(egui::Label::new(text(if view.demo {
                                "Prévia offline: nenhuma atividade real foi carregada."
                            }else{
                                "As atividades dos amigos aparecerão aqui quando forem recebidas."
                            },12.,"regular",MUTED)).wrap());
                        });
                    });
                }
            });
            },
        );
    }
}
fn readable_role_color(rgb:u32)->Color32 {
    let mut c=Color32::from_rgb((rgb>>16) as u8,(rgb>>8) as u8,rgb as u8);
    fn luminance(c:Color32)->f32 {
        let lin=|x:u8|{let n=x as f32/255.;if n<=0.04045{n/12.92}else{((n+0.055)/1.055).powf(2.4)}};
        0.2126*lin(c.r())+0.7152*lin(c.g())+0.0722*lin(c.b())
    }
    for _ in 0..32 {
        if (luminance(c)+0.05)/(luminance(SELECTED)+0.05)>=4.5 {break;}
        let lift=|x:u8|x.saturating_add(8);
        c=Color32::from_rgb(lift(c.r()),lift(c.g()),lift(c.b()));
    }
    c
}
fn member_name_color(state:&AppState,guild:&str,user:&str)->Color32 {
    state.member_color(guild,user).map_or(TEXT,readable_role_color)
}
fn selected_member_guild(view:&View<'_>)->Option<String> {
    if view.dm{return None;}
    view.state.guilds.get(view.state.selected_guild)
        .filter(|g|!g.unavailable).map(|g|g.id.clone())
}
fn guild_members(ui:&mut egui::Ui,view:&mut View<'_>) {
    let Some(guild)=selected_member_guild(view) else{return;};
    if view.controls.members_scope!=guild {
        view.controls.members_scope=guild.clone();
        view.controls.members_visible=64;
    }
    let received_list=view.state.member_list.received&&view.state.member_list.guild==guild;
    let mut ids=if received_list {view.state.member_list.ids()}else{
        view.state.directory.entries.keys().filter(|(g,_)|g==&guild).map(|(_,u)|u.as_str()).collect::<Vec<_>>()
    };
    ids.sort_unstable();ids.dedup();
    ids.sort_by_cached_key(|id| {
        let rank=match view.state.display_status(Some(&guild),id){discord_native_egui::social::Status::Online=>0,discord_native_egui::social::Status::Idle=>1,discord_native_egui::social::Status::Dnd=>2,discord_native_egui::social::Status::Offline|discord_native_egui::social::Status::Invisible=>3,_=>4};
        let name=view.state.social.user(id).map(|u|view.state.member_name(&guild,u)).unwrap_or("Nome indisponível");
        (rank,name.to_lowercase(),(*id).to_owned())
    });
    let coverage=view.state.guild_member_coverage(&guild).unwrap_or_default();
    let discarded=coverage.omitted_source.saturating_add(coverage.omitted_per_guild).saturating_add(coverage.omitted_global);
    ui.label(text(format!("Membros — {}",ids.len()),12.,"semibold",MUTED));
    ui.add_space(4.);
    // Discord-like compact member column. Show caveats only when the
    // received list is incomplete; never invent absent member records.
    if view.state.permissions_suspended || (!received_list && ids.is_empty()) || discarded>0 {
        ui.add(egui::Label::new(text(if view.state.permissions_suspended{
            "Conexão interrompida — dados anteriores."
        }else if discarded>0 {
            "Lista parcial de membros recebidos."
        }else{"Aguardando lista de membros…"},11.,"regular",MUTED)).wrap());
        ui.add_space(8.);
    }
    if discarded>0 {
        ui.label(text(format!("{discarded} registros omitidos neste servidor."),11.,"regular",MUTED));
    }
    ui.add_space(4.);
    let limit=view.controls.members_visible.max(64).min(ids.len());
    let mut list=Vec::<(Option<&str>,Option<&str>)>::new();
    let mut previous=None;
    for id in ids.iter().take(limit) {
        let status=view.state.display_status(Some(&guild),id);
        let group=match status {
            discord_native_egui::social::Status::Online|discord_native_egui::social::Status::Idle|discord_native_egui::social::Status::Dnd=>"Disponível",
            discord_native_egui::social::Status::Offline|discord_native_egui::social::Status::Invisible=>"Offline",
            _=>"Presença não recebida",
        };
        if previous!=Some(group) {
            list.push((Some(group),None));
            previous=Some(group);
        }
        list.push((None,Some(*id)));
    }
    if ids.is_empty(){ui.add(egui::Label::new(text("Nenhum membro deste servidor foi recebido ainda.",13.,"regular",MUTED)).wrap());}
    egui::ScrollArea::vertical().id_salt(("received-members",&guild)).auto_shrink([false,false]).show_rows(ui,44.,list.len(),|ui,range| {
        ui.spacing_mut().item_spacing.y=0.;
        for index in range {
            if let Some(group)=list[index].0 {
                let count=list.iter().filter(|(header,id)|header.is_none()&&id.is_some_and(|u|{
                    let s=view.state.display_status(Some(&guild),u);
                    match group {
                        "Disponível"=>matches!(s,discord_native_egui::social::Status::Online|discord_native_egui::social::Status::Idle|discord_native_egui::social::Status::Dnd),
                        "Offline"=>matches!(s,discord_native_egui::social::Status::Offline|discord_native_egui::social::Status::Invisible),
                        _=>s==discord_native_egui::social::Status::Unknown,
                    }
                })).count();
                let (header,_)=ui.allocate_exact_size(Vec2::new(ui.available_width(),44.),Sense::hover());
                ui.painter().text(egui::pos2(header.left()+4.,header.center().y),egui::Align2::LEFT_CENTER,
                    format!("{group} — {count}"),font(11.,"semibold"),MUTED);
                continue;
            }
            let Some(id)=list[index].1 else{continue;};
            let user=view.state.social.user(id).or_else(||view.state.member_list.user(id)).cloned().unwrap_or_else(||User{id:id.to_owned(),..Default::default()});
            let name=view.state.member_name(&guild,&user);
            let status=view.state.display_status(Some(&guild),id);
            ui.push_id(("member-row",&guild,id),|ui| {
            let (r,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),44.),Sense::click());
            response.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::Button,true,format!("Ver perfil de {name}, {}",status.label())));
            let hover=motion_hover(ui,&response,"member-hover",0.16);
            if hover>0.{ui.painter().rect_filled(r,6,MAIN.lerp_to_gamma(SELECTED,hover));}
            let avatar=Rect::from_min_size(r.min+Vec2::new(4.,6.),Vec2::splat(32.));
            user_avatar(ui,view,&user,avatar);presence_dot(ui,avatar,status);
            // Unknown presence is already described by its group heading.
            // Repeating the same warning beneath every received member name
            // made the roster difficult to scan. Preserve the exact state in
            // WidgetInfo and the neutral status dot without inventing online.
            let unknown=status==discord_native_egui::social::Status::Unknown;
            let name_y=if unknown {10.} else {2.};
            let name_bottom=if unknown {34.} else {23.};
            fitted(ui,name,Rect::from_min_max(r.min+Vec2::new(44.,name_y),
                egui::pos2(r.right()-4.,r.top()+name_bottom)),14.,"medium",
                if matches!(status,discord_native_egui::social::Status::Offline|discord_native_egui::social::Status::Invisible){MUTED}else{member_name_color(view.state,&guild,id)});
            if !unknown {
                fitted(ui,status.label(),Rect::from_min_max(r.min+Vec2::new(44.,22.),
                    r.max-Vec2::new(4.,1.)),11.,"regular",MUTED);
            }
            if response.has_focus(){
                ui.painter().rect_stroke(r,6,Stroke::new(2.,ACCENT),egui::StrokeKind::Inside);
            }
            if response.clicked(){view.controls.guild_profile=Some((guild.clone(),id.to_owned()));view.controls.profile_open=true;view.controls.members_open=false;}
            });
        }
    });
    if limit<ids.len() || (!view.demo&&view.controls.members_visible<discord_native_egui::member_list::MAX_PAGE as usize
        &&(!received_list||!view.state.member_list.complete())) {
        ui.add_space(7.);
        if shell_button(ui,"Carregar mais membros",!view.state.permissions_suspended,false).clicked(){
            view.controls.members_visible=view.controls.members_visible.max(64).saturating_add(100).min(discord_native_egui::member_list::MAX_PAGE as usize);
            view.controls.members_load_requested=true;
            ui.ctx().request_repaint();
        }
    }else if received_list&&!view.state.member_list.complete() {
        ui.label(text("Mostrando até 500 entradas do canal. A lista deste servidor é parcial.",11.,"regular",MUTED));
    }
}
fn members_overlay(ui:&mut egui::Ui,view:&mut View<'_>) {
    let modal=egui::Modal::new(egui::Id::new("received-members-modal")).frame(egui::Frame::new()
        .fill(crate::modal_ui::DIALOG).inner_margin(16).corner_radius(crate::modal_ui::DIALOG_RADIUS)).show(ui.ctx(),|ui| {
        crate::modal_ui::dialog_controls(ui);
        ui.set_width(340_f32.min(ui.ctx().content_rect().width()-64.));
        ui.set_max_height((ui.ctx().content_rect().height()-96.).max(80.));
        ui.horizontal(|ui|{ui.label(text("Membros",18.,"semibold",TEXT));if shell_button(ui,"Fechar",true,false).clicked(){view.controls.members_open=false;}});
        ui.add_space(12.);guild_members(ui,view);
    });
    if modal.should_close(){view.controls.members_open=false;}
}
fn profile_identity(ui: &mut egui::Ui, view: &mut View<'_>, user: &User, width: f32, full: bool, guild:Option<&str>) {
    let start = ui.cursor().min;
    let banner = Rect::from_min_size(start, Vec2::new(width, if full { 108. } else { 96. }));
    ui.painter().rect_filled(
        banner,
        egui::CornerRadius {
            nw: 12,
            ne: 12,
            sw: 0,
            se: 0,
        },
        Color32::from_rgb(51, 56, 75),
    );
    // Decorative fallback only. No user banner is inferred from an avatar or
    // guild metadata, and this header is never presented as uploaded artwork.
    let banner_painter=ui.painter().with_clip_rect(banner);
    banner_painter.circle_filled(start+Vec2::new(width-68.,41.),34.,Color32::from_rgb(58,65,88));
    banner_painter.circle_filled(start+Vec2::new(width-20.,74.),14.,Color32::from_rgb(63,71,99));
    ui.painter().rect_filled(
        Rect::from_min_max(egui::pos2(start.x,banner.bottom()-3.),banner.right_bottom()),
        0,
        Color32::from_rgb(86,97,150),
    );
    ui.allocate_rect(banner, Sense::hover());
    let picture = Rect::from_min_size(
        start + Vec2::new(20., if full { 66. } else { 54. }),
        Vec2::splat(80.),
    );
    ui.painter().circle_filled(picture.center(), 46., MAIN);
    user_avatar(ui, view, user, picture);
    presence_dot(ui,picture,guild.map_or_else(||view.state.display_status(None,&user.id),|g|view.state.display_status(Some(g),&user.id)));
    ui.add_space(52.);
    egui::Frame::new().inner_margin(20).show(ui, |ui| {
        ui.set_width((width - 40.).max(1.));
        ui.add(egui::Label::new(text(guild.map_or_else(||user_name(user),|g|view.state.member_name(g,user)),24.,"semibold",guild.map_or(TEXT,|g|member_name_color(view.state,g,&user.id)))).wrap());
        ui.add_space(2.);
        ui.add(
            egui::Label::new(text(&user.username, 14., "regular", BODY))
                .wrap()
                .selectable(true),
        );
        if let Some(guild)=guild {
            ui.add_space(8.);
            ui.label(text(view.state.social.guild_presence(guild,&user.id).label(),12.,"regular",MUTED));
            if let Some(p)=view.state.social.guild_presences.get(&(guild.to_owned(),user.id.clone())).and_then(|p|p.activity()) {
                ui.add(egui::Label::new(text(p,14.,"regular",BODY)).wrap());
            }
            ui.add_space(16.);ui.label(text("Cargos no servidor",12.,"semibold",TEXT));
            let member=view.state.directory.get(guild,&user.id);
            if let (Some(member),Some(g))=(member,view.state.guilds.iter().find(|g|g.id==guild)) {
                let mut roles=g.access.roles.display.iter().filter(|r|member.roles.contains(r.id)&&r.id.to_string()!=guild).collect::<Vec<_>>();
                roles.sort_by_key(|r|(std::cmp::Reverse(r.position),r.id));
                ui.horizontal_wrapped(|ui| {for role in roles.iter() {
                    egui::Frame::new().stroke(Stroke::new(1.,BORDER)).corner_radius(4).inner_margin(egui::Margin::symmetric(7,4)).show(ui,|ui| {
                        // Keep each chip's height intrinsic. A nested horizontal
                        // inherits the scroll area's available height and can
                        // push the rest of the profile beyond the viewport.
                        ui.add(egui::Label::new(text(if role.name.is_empty(){"Cargo sem nome"}else{&role.name},12.,"medium",if role.color==0{TEXT}else{readable_role_color(role.color)})).wrap());
                    });
                }});
                let partial=member.roles.coverage()!=discord_native_egui::permissions::Coverage::Complete || member.roles.ids().iter().any(|id|!g.access.roles.display.iter().any(|r|&r.id==id));
                if partial {ui.label(text("Cargos recebidos parcialmente",12.,"regular",MUTED));}
                else if roles.is_empty(){ui.label(text("Sem cargos adicionais",12.,"regular",MUTED));}
            }
            ui.add_space(12.);
            ui.add(egui::Label::new(text(format!("ID: {}",user.id),12.,"regular",MUTED)).wrap().selectable(true));
        }
        ui.add_space(16.);
        ui.painter().line_segment(
            [
                ui.cursor().min,
                ui.cursor().min + Vec2::new(ui.available_width(), 0.),
            ],
            Stroke::new(1., BORDER),
        );
        ui.add_space(16.);
        ui.label(text("Sobre o perfil", 12., "semibold", TEXT));
        ui.add_space(8.);
        ui.add(
            egui::Label::new(text(
                if view.demo {
                    "Perfil fictício para conferir o layout."
                } else {
                    "Informações públicas recebidas nesta conversa."
                },
                14.,
                "regular",
                MUTED,
            ))
            .wrap(),
        );
        if full {
            ui.add_space(20.);
            ui.add(
                egui::Label::new(text(
                    "Mais informações de perfil ainda não estão disponíveis.",
                    14.,
                    "regular",
                    MUTED,
                ))
                .wrap(),
            );
        }
    });
}
fn profile(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect) {
    let Some(user) = view
        .state
        .private_channels
        .iter()
        .find(|c| c.id == view.state.selected_channel)
        .and_then(|c| c.recipients.first())
    else {
        return;
    };
    // The DM profile rail in the reference uses its own #222327 panel,
    // rather than reusing the nearly-black server navigation background.
    ui.painter().rect_filled(rect, 0, Color32::from_rgb(34,35,39));
    let card = rect.shrink2(Vec2::new(8., 7.));
    child_ui(ui, "dm-profile", card, |ui| {
        egui::ScrollArea::vertical()
            .id_salt("dm-profile-scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                egui::Frame::new()
                    .fill(Color32::from_rgb(34,35,39))
                    .corner_radius(12)
                    .show(ui, |ui| {
                        profile_identity(ui, view, user, card.width(), false,None);
                        egui::Frame::new()
                            .inner_margin(egui::Margin::symmetric(16, 16))
                            .show(ui, |ui| {
                                if ui
                                    .add_sized(
                                        Vec2::new(ui.available_width(), 36.),
                                        egui::Button::new(text(
                                            "Ver perfil completo",
                                            14.,
                                            "medium",
                                            TEXT,
                                        ))
                                        .fill(SELECTED)
                                        .stroke(Stroke::NONE)
                                        .corner_radius(8),
                                    )
                                    .clicked()
                                {
                                    view.controls.guild_profile=None;view.controls.profile_open = true;
                                }
                            });
                    });
            });
    });
}
fn profile_overlay(ui: &mut egui::Ui, view: &mut View<'_>) {
    let scope=view.controls.guild_profile.clone();
    let guild=scope.as_ref().map(|(g,_)|g.as_str());
    let user=if let Some((g,u))=&scope {
        if !view.state.guilds.iter().any(|guild|&guild.id==g&&!guild.unavailable&&guild.channels.iter().any(|c|c.id==view.state.selected_channel)) || view.state.directory.get(g,u).is_none() {
            view.controls.profile_open=false;view.controls.guild_profile=None;return;
        }
        Some(view.state.social.user(u).cloned().unwrap_or_else(||User{id:u.clone(),..Default::default()}))
    } else {
        view.state.private_channels.iter().find(|c|c.id==view.state.selected_channel).and_then(|c|c.recipients.first()).cloned()
    };
    let Some(user)=user else{view.controls.profile_open=false;return;};
    let width = 420_f32.min((ui.ctx().content_rect().width() - 32.).max(1.));
    let mut close = false;
    let profile_id=egui::Id::new("chat-recipient-profile");
    let max_height=(ui.ctx().content_rect().height()-88.).max(80.);
    let modal = egui::Modal::new(profile_id)
        .area(egui::Modal::default_area(profile_id).default_size(Vec2::new(width,max_height)))
        .backdrop_color(Color32::from_black_alpha(184))
        .frame(egui::Frame::new().fill(crate::modal_ui::DIALOG).corner_radius(crate::modal_ui::DIALOG_RADIUS))
        .show(ui.ctx(), |ui| {
            crate::modal_ui::dialog_controls(ui);
            ui.set_width(width);
            egui::ScrollArea::vertical()
                .id_salt("profile-modal-scroll")
                .max_height(max_height)
                .show(ui, |ui| {
                    let top = ui.cursor().min;
                    profile_identity(ui, view, &user, width, true,guild);
                    close = at_icon(
                        ui,
                        Rect::from_min_size(top + Vec2::new(width - 44., 12.), Vec2::splat(32.)),
                        Glyph::Close,
                        "Fechar perfil",
                        true,
                    );
                });
        });
    if close || modal.should_close() {
        view.controls.profile_open = false;
        view.controls.guild_profile=None;
    }
}
fn rich_job(value: &str, size: f32, color: Color32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    for (i, part) in value.split("**").enumerate() {
        for word in part.split_inclusive(' ') {
            let link = word.starts_with("https://") || word.contains("](https://");
            job.append(
                word,
                0.,
                egui::TextFormat {
                    font_id: font(size, if i % 2 == 1 { "semibold" } else { "regular" }),
                    color: if link {
                        Color32::from_rgb(77, 158, 255)
                    } else {
                        color
                    },
                    line_height: Some((size * 1.375).max(18.)),
                    ..Default::default()
                },
            );
        }
    }
    job
}
fn safe_embed_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|parsed|
        parsed.scheme()=="https" && parsed.host_str().is_some()
        && parsed.username().is_empty() && parsed.password().is_none())
}
fn retained_content_allowed(suspended:bool, demo:bool, authenticated:bool, history_ready:bool, view:bool, read:bool)->bool {
    !suspended && (demo || (authenticated && history_ready && view && read))
}
fn message_content_revision(message:&Message)->u64 {
    use std::hash::{Hash,Hasher};
    let mut hash=std::collections::hash_map::DefaultHasher::new();
    message.interaction.revision.hash(&mut hash);
    message.content.hash(&mut hash);
    message.interaction.edited_timestamp.hash(&mut hash);
    message.interaction.forward_kind.hash(&mut hash);
    message.interaction.message_reference.as_ref().map(|reference|reference.kind).hash(&mut hash);
    for attachment in &message.attachments {(&attachment.id,&attachment.filename,&attachment.url).hash(&mut hash);}
    for snapshot in &message.interaction.message_snapshots {
        snapshot.message.kind.hash(&mut hash);
        snapshot.message.flags.hash(&mut hash);
        snapshot.message.edited_timestamp.hash(&mut hash);
        snapshot.message.content.hash(&mut hash);
        for attachment in &snapshot.message.attachments {(&attachment.id,&attachment.filename,&attachment.url).hash(&mut hash);}
    }
    hash.finish()
}
fn unresolved_mention(token:&str)->String {
    if matches!(token,"everyone"|"here") { format!("@{token}") }
    else { format!("<@{token}>") }
}
fn mention_display(view:&View<'_>,message:&Message,token:&str)->String {
    if matches!(token,"everyone"|"here"){return format!("@{token}");}
    if let Some(role_id)=token.strip_prefix('&') {
        if !message.interaction.mention_roles.iter().any(|id|id==role_id){return unresolved_mention(token);}
        return view.state.guilds.iter()
            .find(|guild|guild.channels.iter().any(|channel|channel.id==message.channel_id))
            .and_then(|guild|guild.access.roles.display.iter().find(|role|role.id.to_string()==role_id))
            .filter(|role|!role.name.is_empty())
            .map_or_else(||unresolved_mention(token),|role|format!("@{}",&role.name));
    }
    let id=token.trim_start_matches('!');
    message.interaction.mention_users.iter().find(|user|user.id==id)
        .and_then(|user|user.global_name.as_deref().filter(|name|!name.is_empty())
            .or_else(||(!user.username.is_empty()).then_some(user.username.as_str())))
        .map_or_else(||unresolved_mention(token),|name|format!("@{name}"))
}
fn rich_inline_ui(ui:&mut egui::Ui,view:&mut View<'_>,message:&Message,
    revision:u64,origin:&str,spans:&[RichInline<'_>],size:f32) {
    ui.horizontal_wrapped(|ui|{
        ui.spacing_mut().item_spacing.x=0.;
        for span in spans {
            match span {
                RichInline::Text(value)=>{
                    ui.add(egui::Label::new(text(rich_content::mask_spoilers(value),size,"regular",BODY)).wrap().selectable(true));
                }
                RichInline::Bold(value)=>{
                    ui.add(egui::Label::new(text(rich_content::mask_spoilers(value),size,"semibold",TEXT)).wrap().selectable(true));
                }
                RichInline::Code(value)=>{
                    ui.add(egui::Label::new(egui::RichText::new(rich_content::mask_spoilers(value)).font(FontId::monospace(size-1.)).background_color(INPUT).color(TEXT)).wrap().selectable(true));
                }
                RichInline::Link{label,url}=>{
                    // Only direct UI clicks open verified http(s) URLs. No link
                    // preview, DNS request or remote action during rendering.
                    let response=ui.add(egui::Label::new(text(rich_content::mask_spoilers(label),size,"regular",Color32::from_rgb(77,158,255))).sense(Sense::click()).wrap())
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(rich_content::mask_spoilers(url));
                    if response.clicked() && rich_content::safe_url(url) {
                        ui.ctx().open_url(egui::OpenUrl::new_tab(*url));
                    }
                }
                RichInline::Spoiler{ordinal,content}=>{
                    let key=format!("{origin}:span:{ordinal}");
                    if view.controls.spoilers.revealed(&message.id,revision,&key) {
                        ui.add(egui::Label::new(text(*content,size,"regular",BODY)).wrap().selectable(true));
                    }else if ui.add(egui::Button::new(text("Spoiler · revelar",size-2.,"medium",TEXT))
                        .fill(SELECTED).corner_radius(4)).on_hover_text("Revelar conteúdo oculto").clicked(){
                        view.controls.spoilers.reveal(&message.id,revision,&key);
                        ui.ctx().request_repaint();
                    }
                }
                RichInline::Mention(token)=>{
                    let received=(origin=="body" && matches!(*token,"everyone"|"here") && message.interaction.mention_everyone)
                        || (origin=="body" && message.interaction.mention_users.iter().any(|u|u.id==token.trim_start_matches('!')))
                        || (origin=="body" && token.strip_prefix('&').is_some_and(|id|message.interaction.mention_roles.iter().any(|r|r==id)));
                    let color=if received {Color32::from_rgb(186,179,255)}else{BODY};
                    let label=if origin=="body" {mention_display(view,message,token)}
                        else{unresolved_mention(token)};
                    ui.add(egui::Label::new(text(rich_content::mask_spoilers(&label),size,if received{"medium"}else{"regular"},color)).wrap().selectable(true));
                }
            }
        }
    });
}
fn rich_message_text_ui(ui:&mut egui::Ui,view:&mut View<'_>,message:&Message,
    content:&str,origin:&str,size:f32) {
    view.controls.spoilers.scope(&view.state.user.id,&view.state.selected_channel,view.controls.search_epoch);
    let revision=message_content_revision(message);
    for block in rich_content::parse(content) {
        match block {
            RichBlock::Text(spans)=>rich_inline_ui(ui,view,message,revision,origin,&spans,size),
            RichBlock::Quote(spans)=>{
                egui::Frame::new().fill(INPUT).corner_radius(4).inner_margin(egui::Margin::symmetric(8,4))
                    .show(ui,|ui|rich_inline_ui(ui,view,message,revision,origin,&spans,size));
            }
            RichBlock::Code(code)=>{
                egui::Frame::new().fill(INPUT).corner_radius(5).inner_margin(egui::Margin::symmetric(9,7)).show(ui,|ui|{
                    egui::ScrollArea::horizontal().max_width(ui.available_width().max(1.)).show(ui,|ui|{
                        ui.add(egui::Label::new(egui::RichText::new(code).font(FontId::monospace((size-1.).max(10.))).color(BODY)).selectable(true));
                    });
                });
            }
            RichBlock::Truncated=>{ui.label(text("Prévia de texto limitada para segurança.",11.,"regular",MUTED));}
        }
    }
}
fn embed_ui(ui: &mut egui::Ui, embed: &discord_native_egui::message_visual::Embed) {
    let text_value = embed
        .description
        .as_deref()
        .or(embed.title.as_deref())
        .unwrap_or("");
    let wanted = (text_value.chars().count() as f32 * 6.5 + 28.)
        .clamp(240., 520.)
        .min(ui.available_width());
    let r = egui::Frame::new()
        .fill(Color32::from_rgb(36, 36, 41))
        .stroke(Stroke::new(1., Color32::from_rgb(48, 48, 55)))
        .corner_radius(6)
        .inner_margin(egui::Margin::symmetric(12, 9))
        .show(ui, |ui| {
            ui.set_width((wanted - 24.).max(80.));
            ui.spacing_mut().item_spacing.y = 4.;
            if let Some(title) = &embed.title {
                // Linked headings are actionable only for explicitly supplied
                // HTTPS URLs. Untrusted embed metadata never opens on hover.
                let display_title=rich_content::mask_spoilers(title);
                let safe_link = embed.url.as_ref().filter(|value|safe_embed_url(value));
                let heading=ui.add(egui::Label::new(text(
                    &display_title,
                    13.,
                    "semibold",
                    if safe_link.is_some() { Color32::from_rgb(125, 183, 255) } else { TEXT },
                )).wrap().sense(if safe_link.is_some(){Sense::click()}else{Sense::hover()}));
                if let Some(link)=safe_link{
                    let heading=heading.on_hover_cursor(egui::CursorIcon::PointingHand).on_hover_text(link);
                    heading.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::Link,true,format!("Abrir link do embed: {display_title}")));
                    if heading.clicked(){ui.ctx().open_url(egui::OpenUrl::new_tab(link));}
                    if heading.has_focus(){ui.painter().rect_stroke(heading.rect,3,Stroke::new(2.,ACCENT),egui::StrokeKind::Outside);}
                }
            }
            if let Some(description) = &embed.description {
                ui.add(
                    egui::Label::new(rich_job(&rich_content::mask_spoilers(description), 13., BODY))
                        .wrap()
                        .selectable(true),
                );
            }
            let mut i = 0;
            while i < embed.fields.len() {
                if embed.fields[i].inline && wanted >= 360. {
                    let mut end = i + 1;
                    while end < embed.fields.len() && embed.fields[end].inline && end - i < 2 {
                        end += 1;
                    }
                    ui.columns(end - i, |cols| {
                        for (j, field) in embed.fields[i..end].iter().enumerate() {
                            cols[j].label(text(rich_content::mask_spoilers(&field.name), 12., "semibold", TEXT));
                            cols[j].add(
                                egui::Label::new(rich_job(&rich_content::mask_spoilers(&field.value), 13., BODY))
                                    .wrap()
                                    .selectable(true),
                            );
                        }
                    });
                    i = end;
                } else {
                    let field = &embed.fields[i];
                    ui.label(text(rich_content::mask_spoilers(&field.name), 12., "semibold", TEXT));
                    ui.add(
                        egui::Label::new(rich_job(&rich_content::mask_spoilers(&field.value), 13., BODY))
                            .wrap()
                            .selectable(true),
                    );
                    i += 1;
                }
            }
            if embed.truncated {
                ui.label(text(
                    "Exibindo uma prévia deste conteúdo.",
                    11.,
                    "regular",
                    MUTED,
                ));
            }
        })
        .response
        .rect;
    let color = embed
        .color
        .map(|c| Color32::from_rgb((c >> 16) as u8, (c >> 8) as u8, c as u8))
        .unwrap_or(Color32::from_rgb(88, 101, 242));
    ui.painter().rect_filled(
        Rect::from_min_size(r.min, Vec2::new(3., r.height())),
        2,
        color,
    );
}
fn proportional_image_size(source: Vec2, bounds: Vec2) -> Vec2 {
    if !source.x.is_finite()
        || !source.y.is_finite()
        || source.x <= 0.
        || source.y <= 0.
        || !bounds.x.is_finite()
        || !bounds.y.is_finite()
        || bounds.x <= 0.
        || bounds.y <= 0.
    {
        return Vec2::new(1., 1.);
    }
    // Never crop, never distort, and don't scale tiny icons infinitely.
    let scale = (bounds.x / source.x).min(bounds.y / source.y).min(2.);
    source * scale
}
fn attachment_size_text(bytes: u64) -> String {
    if bytes < 1024 {format!("{bytes} B")}
    else if bytes < 1024*1024 {format!("{:.1} KB",bytes as f64/1024.)}
    else {format!("{:.1} MB",bytes as f64/(1024.*1024.))}
}

fn attachment_ui(
    ui: &mut egui::Ui,
    view: &mut View<'_>,
    message_id: &str,
    attachments: &[discord_native_egui::model::Attachment],
) {
    view.controls.spoilers.scope(&view.state.user.id,&view.state.selected_channel,view.controls.search_epoch);
    let revision=retained_message(view.state,&view.state.selected_channel,message_id)
        .map(message_content_revision).unwrap_or(0);
    let mut images = Vec::new();
    for a in attachments {
        // Discord spoiler attachments are named SPOILER_*. Block cache lookup
        // as well as the preview/open action until a deliberate reveal.
        if a.filename.starts_with("SPOILER_") {
            let key=format!("attachment:{}",a.id);
            if !view.controls.spoilers.revealed(message_id,revision,&key) {
                if ui.add(egui::Button::new(text("Mídia oculta · revelar",13.,"medium",TEXT))
                    .fill(SELECTED).corner_radius(5))
                    .on_hover_text("Revelar anexo protegido").clicked() {
                    view.controls.spoilers.reveal(message_id,revision,&key);
                    ui.ctx().request_repaint();
                }
                ui.add_space(5.);
                continue;
            }
        }
        let lower = a.filename.to_lowercase();
        if lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".jpeg")
            || lower.ends_with(".webp")
        {
            images.push(a);
            continue;
        }
        let (r, response) = ui.allocate_exact_size(
            Vec2::new(392f32.min(ui.available_width()), 67.),
            Sense::click(),
        );
        let hover=motion_hover(ui,&response,"attachment-hover",0.12);
        ui.painter().rect_filled(r, 8, INPUT.lerp_to_gamma(SELECTED,hover*0.65));
        ui.painter().rect_stroke(
            r,
            8,
            Stroke::new(1., Color32::from_rgb(48, 49, 53)),
            egui::StrokeKind::Inside,
        );
        let icon = Rect::from_min_size(r.min + Vec2::new(12., 14.), Vec2::new(37., 39.));
        ui.painter()
            .rect_filled(icon, 6, Color32::from_rgb(53, 50, 73));
        paint_icon(
            ui.painter(),
            Rect::from_center_size(icon.center(), Vec2::splat(23.)),
            Glyph::File,
            Color32::from_rgb(190, 184, 255),
        );
        fitted(
            ui,
            &a.filename,
            Rect::from_min_max(
                r.min + Vec2::new(51., 14.),
                r.right_bottom() - Vec2::new(12., 26.),
            ),
            14.,
            "regular",
            Color32::from_rgb(77, 158, 255),
        );
        fitted(
            ui,
            &attachment_size_text(a.size),
            Rect::from_min_max(r.min + Vec2::new(51., 36.), r.max - Vec2::new(12., 10.)),
            11.,
            "regular",
            MUTED,
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(
                egui::WidgetType::Button,
                true,
                format!("Arquivo {}", a.filename),
            )
        });
        if response.has_focus(){ui.painter().rect_stroke(r,8,Stroke::new(2.,ACCENT),egui::StrokeKind::Inside);}
        if response.clicked() && !view.demo {
            open_attachment(ui, &a.url);
        }
        ui.add_space(8.);
    }
    let columns = if images.len() > 1 { 2 } else { 1 };
    let available = ui.available_width().max(1.);
    let width = if columns == 1 {
        460f32.min(available)
    } else {
        500f32.min(available)
    };
    let cell_width = (width - if columns == 2 { 4. } else { 0. }) / columns as f32;
    for pair in images.chunks(columns) {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = 4.;
            for a in pair {
                let texture = view.images.attachment(
                    ui.ctx(),
                    &a.url,
                    view.live && !view.demo && view.state.locally_authenticated,
                );
                let image_size = texture
                    .as_ref()
                    .map_or(Vec2::new(cell_width, 156.), |texture| {
                        proportional_image_size(
                            texture.size_vec2(),
                            Vec2::new(cell_width, if columns == 1 { 300. } else { 230. }),
                        )
                    });
                let (r, response) = ui.allocate_exact_size(image_size, Sense::click());
                let response = response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text("Clique para ampliar a imagem");
                if view.demo && a.url.starts_with("demo://") {
                    ui.painter()
                        .rect_filled(r, 4, Color32::from_rgb(247, 247, 248));
                    let stripe = Rect::from_min_size(
                        r.min + Vec2::new(10., 0.),
                        Vec2::new(r.width() - 20., 18.),
                    );
                    ui.painter().rect_filled(
                        stripe,
                        3,
                        if a.filename.ends_with("1.png") || a.filename.ends_with("3.png") {
                            Color32::from_rgb(55, 114, 217)
                        } else {
                            Color32::from_rgb(41, 171, 132)
                        },
                    );
                    ui.painter().text(
                        r.min + Vec2::new(12., 29.),
                        egui::Align2::LEFT_TOP,
                        "Quadro de demonstração",
                        font(12., "semibold"),
                        Color32::from_rgb(35, 35, 40),
                    );
                    for i in 0..3 {
                        let card = Rect::from_min_size(
                            r.min + Vec2::new(10., 55. + i as f32 * 30.),
                            Vec2::new(r.width() - 20., 24.),
                        );
                        ui.painter()
                            .rect_filled(card, 3, Color32::from_rgb(232, 232, 236));
                        ui.painter().text(
                            card.min + Vec2::new(8., 5.),
                            egui::Align2::LEFT_TOP,
                            format!("Ideia {}", i + 1),
                            font(11., "regular"),
                            Color32::from_rgb(75, 75, 85),
                        );
                    }
                } else if let Some(texture) = texture {
                    ui.painter().image(
                        texture.id(),
                        r,
                        Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.)),
                        Color32::WHITE,
                    );
                } else {
                    ui.painter().rect_filled(r, 4, INPUT);
                    fitted(ui, &a.filename, r.shrink(14.), 13., "regular", MUTED);
                }
                if response.hovered() {
                    ui.painter().rect_stroke(r,4,Stroke::new(1.5,TEXT),egui::StrokeKind::Inside);
                }
                if response.has_focus() {
                    ui.painter().rect_stroke(r,4,Stroke::new(2.,ACCENT),egui::StrokeKind::Inside);
                }
                if response.clicked()
                    && (!view.demo
                        || (view.controls.reference_fixture
                            && !view.live
                            && a.url.starts_with("demo://image/")))
                {
                    view.images.dismiss_attachment_preview();
                    view.controls.image_preview = Some((
                        view.state.selected_channel.clone(),
                        message_id.to_owned(),
                        a.id.clone(),
                    ));
                }
            }
        });
        ui.add_space(4.);
    }
}

fn preview_attachment<'a>(
    state: &'a AppState,
    channel: &str,
    message_id: &str,
    attachment_id: &str,
) -> Option<&'a discord_native_egui::model::Attachment> {
    if channel != state.selected_channel {
        return None;
    }
    state
        .messages
        .iter()
        .find(|m| m.id == message_id)
        .or_else(|| {
            state
                .pins
                .page
                .items
                .iter()
                .filter(|_| state.pins.channel == state.selected_channel)
                .map(|p| &p.message)
                .find(|m| m.id == message_id)
        })
        .and_then(|m| {
            m.attachments.iter().find(|a|a.id==attachment_id).or_else(||{
                m.interaction.message_reference.as_ref().filter(|r|r.kind==1).and_then(|_|{
                    m.interaction.message_snapshots.iter().flat_map(|s|s.message.attachments.iter())
                        .find(|a|a.id==attachment_id)
                })
            })
        })
}

fn image_preview_ui(ui: &mut egui::Ui, view: &mut View<'_>) {
    let Some((channel, message_id, attachment_id)) = view.controls.image_preview.clone() else {
        return;
    };
    let permissions=view.state.channel_permissions(&channel).actions;
    let available=retained_content_allowed(view.state.permissions_suspended,view.demo,view.state.locally_authenticated,
        view.controls.history_ready,permissions.view.is_allowed(),permissions.read_pins.is_allowed());
    if !available {
        view.images.dismiss_attachment_preview();
        view.controls.image_preview=None;
        return;
    }
    view.controls.spoilers.scope(&view.state.user.id,&view.state.selected_channel,view.controls.search_epoch);
    if let Some(message)=retained_message(view.state,&channel,&message_id) {
        let file=preview_attachment(view.state,&channel,&message_id,&attachment_id);
        if file.is_some_and(|a|a.filename.starts_with("SPOILER_")
            && !view.controls.spoilers.revealed(&message_id,message_content_revision(message),
                &format!("attachment:{}",attachment_id))) {
            view.images.dismiss_attachment_preview();
            view.controls.image_preview=None;
            return;
        }
    }
    let live = view.live && !view.demo && view.state.locally_authenticated;
    let fixture = view.demo && view.controls.reference_fixture && !view.live;
    let attachment = (live || fixture)
        .then(|| preview_attachment(view.state, &channel, &message_id, &attachment_id))
        .flatten()
        .filter(|a| !fixture || a.url.starts_with("demo://image/"));
    let Some(attachment) = attachment else {
        view.images.dismiss_attachment_preview();
        view.controls.image_preview = None;
        return;
    };
    let mut close = false;
    let response = egui::Modal::new(egui::Id::new("chat-image-preview"))
        .backdrop_color(Color32::from_black_alpha(235))
        .frame(
            egui::Frame::new()
                .fill(Color32::TRANSPARENT)
                .inner_margin(8),
        )
        .show(ui.ctx(), |ui| {
            let screen = ui.ctx().content_rect();
            let width = (screen.width() - 96.).max(180.).min(920.);
            let height = (screen.height() - 145.).max(96.).min(740.);
            ui.set_max_width(width);
            let (header, _) = ui.allocate_exact_size(Vec2::new(width, 40.), Sense::hover());
            fitted(
                ui,
                &attachment.filename,
                Rect::from_min_max(header.min, header.max - Vec2::new(48., 0.)),
                14.,
                "medium",
                TEXT,
            );
            close = at_icon(
                ui,
                Rect::from_min_size(header.right_top() - Vec2::new(32., 0.), Vec2::splat(32.)),
                Glyph::Close,
                "Fechar imagem",
                true,
            );
            ui.add_space(10.);
            if fixture {
                // Pure native QA fixture. No avatar/image-cache lookup, URL fetch,
                // preview texture or authenticated path is exercised by this frame.
                let size = proportional_image_size(Vec2::new(800., 500.), Vec2::new(width, height));
                let (frame, _) = ui.allocate_exact_size(Vec2::new(width, size.y), Sense::hover());
                let picture = Rect::from_center_size(frame.center(), size);
                ui.painter().rect_filled(picture, 8, INPUT);
                paint_icon(
                    ui.painter(),
                    Rect::from_center_size(picture.center() - Vec2::new(0., 30.), Vec2::splat(40.)),
                    Glyph::File,
                    MUTED,
                );
                ui.painter().text(
                    picture.center() + Vec2::new(0., 18.),
                    egui::Align2::CENTER_CENTER,
                    "Prévia offline · imagem de demonstração",
                    font(14., "medium"),
                    BODY,
                );
                ui.add_space(12.);
            } else {
                let texture = view
                    .images
                    .attachment_preview(ui.ctx(), &attachment.url, live)
                    .or_else(|| view.images.attachment(ui.ctx(), &attachment.url, live));
                if let Some(texture) = texture {
                    let size =
                        proportional_image_size(texture.size_vec2(), Vec2::new(width, height));
                    ui.horizontal(|ui| {
                        ui.add_space(((width - size.x) / 2.).max(0.));
                        ui.add(egui::Image::new((texture.id(), size)));
                    });
                } else {
                    ui.allocate_ui(Vec2::new(width, height.min(180.)), |ui| {
                        ui.centered_and_justified(|ui| {
                            ui.label(text("Carregando prévia da imagem…", 14., "regular", MUTED));
                        });
                    });
                }
            }
            if shell_button(ui, "Abrir original no navegador", !fixture, false).clicked() {
                open_attachment(ui, &attachment.url);
            }
        });
    if close || response.should_close() {
        view.controls.image_preview = None;
        view.images.dismiss_attachment_preview();
    }
}
fn open_attachment(ui: &egui::Ui, value: &str) {
    if let Ok(u) = url::Url::parse(value) {
        if u.scheme() == "https"
            && matches!(
                u.host_str(),
                Some("cdn.discordapp.com" | "media.discordapp.net")
            )
            && u.path().starts_with("/attachments/")
        {
            ui.ctx().open_url(egui::OpenUrl::new_tab(value));
        }
    }
}
fn date_text(timestamp: &str) -> String {
    let months = [
        "janeiro",
        "fevereiro",
        "março",
        "abril",
        "maio",
        "junho",
        "julho",
        "agosto",
        "setembro",
        "outubro",
        "novembro",
        "dezembro",
    ];
    let month = timestamp
        .get(5..7)
        .and_then(|s| s.parse::<usize>().ok())
        .and_then(|m| months.get(m.wrapping_sub(1)))
        .copied()
        .unwrap_or("");
    format!(
        "{} de {} de {}",
        timestamp.get(8..10).unwrap_or(""),
        month,
        timestamp.get(..4).unwrap_or("")
    )
}
// These lookups always pair a channel with the ID. A pin or a reply preview
// must never make an ID in a different conversation actionable.
fn retained_message<'a>(state: &'a AppState, channel: &str, id: &str) -> Option<&'a Message> {
    if channel == state.selected_channel && state.deleted_message_ids.iter().any(|item| item == id)
    {
        return None;
    }
    state
        .messages
        .iter()
        .find(|m| m.channel_id == channel && m.id == id)
        .or_else(|| {
            state
                .pins
                .page
                .items
                .iter()
                .filter(|_| state.pins.channel == channel)
                .map(|pin| &pin.message)
                .find(|m| m.channel_id == channel && m.id == id)
        })
}
fn message_deleted(state: &AppState, channel: &str, id: &str) -> bool {
    channel == state.selected_channel && state.deleted_message_ids.iter().any(|item| item == id)
}
enum ReplySource<'a> {
    Loaded(&'a Message),
    Preview(&'a ReplyPreview),
    Deleted,
    Unavailable,
}
fn reply_source<'a>(state: &'a AppState, message: &'a Message) -> Option<ReplySource<'a>> {
    let meta = &message.interaction;
    // A snapshot is forwarded content, never an independently authenticated
    // reply target. Reject even a malformed kind=0 reference with snapshots.
    if !meta.message_snapshots.is_empty()
        || meta.message_reference.as_ref().is_some_and(|r|r.kind==1){return None;}
    if meta.message_reference.is_none() && meta.referenced_message.is_none() {
        return None;
    }
    if meta.message_reference.as_ref().is_some_and(|r| r.kind != 0) {
        return Some(ReplySource::Unavailable);
    }
    let channel = meta
        .message_reference
        .as_ref()
        .and_then(|r| r.channel_id.as_deref())
        .unwrap_or(&message.channel_id);
    if channel != message.channel_id {
        return Some(ReplySource::Unavailable);
    }
    let id = meta
        .message_reference
        .as_ref()
        .and_then(|r| r.message_id.as_deref());
    if id.is_none() {
        return Some(ReplySource::Unavailable);
    }
    if matches!(meta.referenced_message, Some(None))
        || id.is_some_and(|id| message_deleted(state, channel, id))
    {
        return Some(ReplySource::Deleted);
    }
    if let Some(message) = id.and_then(|id| retained_message(state, channel, id)) {
        return Some(ReplySource::Loaded(message));
    }
    if let Some(Some(preview)) = &meta.referenced_message {
        if channel == message.channel_id && id == Some(preview.id.as_str()) {
            return Some(ReplySource::Preview(preview));
        }
    }
    Some(ReplySource::Unavailable)
}
fn message_snippet(message: &Message) -> &str {
    if !message.content.is_empty() {
        &message.content
    } else if !message.attachments.is_empty() {
        "Anexo"
    } else if !message.embeds.is_empty() {
        "Conteúdo incorporado"
    } else {
        "Mensagem sem texto"
    }
}
fn reply_preview_ui(ui: &mut egui::Ui, view: &mut View<'_>, message: &Message) {
    let Some(source) = reply_source(view.state, message) else {
        return;
    };
    let (row, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 23.), Sense::hover());
    // A short branch belongs to the reply relationship, not to a decorative icon.
    ui.painter().line_segment(
        [
            row.left_bottom() - Vec2::new(12., 2.),
            row.left_top() + Vec2::new(-12., 11.),
        ],
        Stroke::new(1.5, MUTED),
    );
    ui.painter().line_segment(
        [
            row.left_top() + Vec2::new(-12., 11.),
            row.left_top() + Vec2::new(-3., 11.),
        ],
        Stroke::new(1.5, MUTED),
    );
    let (author, content, loaded) = match source {
        ReplySource::Loaded(m) => (Some(&m.author), message_snippet(m), Some(m.id.as_str())),
        ReplySource::Preview(p) => (
            Some(&p.author),
            if p.content.is_empty() {
                "Mensagem sem prévia de texto"
            } else {
                p.content.as_str()
            },
            None,
        ),
        ReplySource::Deleted => (None, "Mensagem original excluída", None),
        ReplySource::Unavailable => (None, "Mensagem original não disponível", None),
    };
    let mut left = row.left();
    if let Some(author) = author {
        let picture =
            Rect::from_center_size(egui::pos2(left + 8., row.center().y), Vec2::splat(16.));
        user_avatar(ui, view, author, picture);
        left += 22.;
        let name = user_name(author);
        let name_width = ui
            .painter()
            .layout_no_wrap(name.into(), font(13., "medium"), MUTED)
            .size()
            .x
            .min(row.width() * 0.36);
        fitted(
            ui,
            name,
            Rect::from_min_size(
                egui::pos2(left, row.top()),
                Vec2::new(name_width, row.height()),
            ),
            13.,
            "medium",
            MUTED,
        );
        left += name_width + 8.;
    }
    let safe_content=rich_content::mask_spoilers(content);
    fitted(
        ui,
        &safe_content,
        Rect::from_min_max(egui::pos2(left, row.top()), row.max),
        13.,
        "regular",
        MUTED,
    );
    if let Some(id) = loaded {
        let response = ui.interact(
            row,
            ui.id()
                .with(("reply-preview", &message.channel_id, &message.id)),
            Sense::click(),
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Ler mensagem original")
        });
        if response.on_hover_text("Ler mensagem original").clicked() {
            view.controls.open_message = Some(id.into());
        }
    }
}
#[derive(Clone, Copy)]
enum MessageTool {
    Edit,
    Reply,
    React,
    More,
    Copy,
    Link,
    Read,
    Pin,
    Delete,
}
fn paint_message_tool(p: &egui::Painter, rect: Rect, tool: MessageTool, color: Color32) {
    // Reuse the authored vector set; the three missing semantic marks are
    // small native paths, independently drawn on the same 24-point grid.
    let glyph = match tool {
        MessageTool::React => Some(Glyph::Smile),
        MessageTool::More => Some(Glyph::Dots),
        MessageTool::Copy => Some(Glyph::File),
        MessageTool::Read => Some(Glyph::Message),
        MessageTool::Pin => Some(Glyph::Pin),
        _ => None,
    };
    if let Some(glyph) = glyph {
        paint_icon(p, rect, glyph, color);
        return;
    }
    let point =
        |x: f32, y: f32| rect.min + Vec2::new(x * rect.width() / 24., y * rect.height() / 24.);
    let stroke = Stroke::new(1.8 * rect.width() / 24., color);
    match tool {
        MessageTool::Edit => {
            p.add(egui::Shape::convex_polygon(
                vec![
                    point(4., 16.),
                    point(15., 5.),
                    point(19., 9.),
                    point(8., 20.),
                    point(3., 21.),
                ],
                color,
                Stroke::NONE,
            ));
            p.line_segment(
                [point(17., 3.), point(21., 7.)],
                Stroke::new(3. * rect.width() / 24., color),
            );
        }
        MessageTool::Reply => {
            p.add(egui::Shape::line(
                vec![point(9., 5.), point(3., 11.), point(9., 17.)],
                stroke,
            ));
            p.add(egui::Shape::line(
                vec![
                    point(4., 11.),
                    point(13., 11.),
                    point(17., 12.),
                    point(20., 15.),
                    point(21., 20.),
                ],
                stroke,
            ));
        }
        MessageTool::Delete => {
            p.line_segment([point(4., 6.), point(20., 6.)], stroke);
            p.line_segment([point(9., 3.), point(15., 3.)], stroke);
            p.add(egui::Shape::line(
                vec![
                    point(6., 7.),
                    point(7., 21.),
                    point(17., 21.),
                    point(18., 7.),
                ],
                stroke,
            ));
            p.line_segment([point(10., 10.), point(10., 17.)], stroke);
            p.line_segment([point(14., 10.), point(14., 17.)], stroke);
        }
        MessageTool::Link => {
            p.add(egui::Shape::line(
                vec![
                    point(9., 8.),
                    point(13., 4.),
                    point(17., 3.),
                    point(21., 7.),
                    point(20., 11.),
                    point(16., 15.),
                ],
                stroke,
            ));
            p.add(egui::Shape::line(
                vec![
                    point(8., 9.),
                    point(4., 13.),
                    point(3., 17.),
                    point(7., 21.),
                    point(11., 20.),
                    point(15., 16.),
                ],
                stroke,
            ));
            p.line_segment([point(8., 16.), point(16., 8.)], stroke);
        }
        _ => {}
    }
}
fn message_tool_button(
    ui: &mut egui::Ui,
    rect: Rect,
    tool: MessageTool,
    id: impl std::hash::Hash + std::fmt::Debug,
    label: &str,
    enabled: bool,
) -> egui::Response {
    child_ui(ui, id, rect, |ui| {
        ui.add_enabled_ui(enabled, |ui| {
            let response = ui.interact(rect, ui.id().with(label), Sense::click());
            if response.hovered() {
                ui.painter().rect_filled(rect, 5, SELECTED);
            }
            paint_message_tool(
                ui.painter(),
                Rect::from_center_size(rect.center(), Vec2::splat(19.)),
                tool,
                if !enabled {
                    Color32::from_gray(95)
                } else if response.hovered() {
                    TEXT
                } else {
                    MUTED
                },
            );
            if response.has_focus() {
                ui.painter().rect_stroke(
                    rect,
                    5,
                    Stroke::new(2., ACCENT),
                    egui::StrokeKind::Inside,
                );
            }
            response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
            });
            response.on_hover_text(label)
        })
        .inner
    })
}
fn can_message_action(view: &View<'_>) -> bool {
    !view.pending && view.controls.message_action.is_none()
}
fn begin_reply(ui: &egui::Ui, view: &mut View<'_>, message: &Message) {
    if !can_message_action(view) || message.channel_id != view.state.selected_channel {
        return;
    }
    view.controls.reply_to = Some((message.channel_id.clone(), message.id.clone()));
    view.controls.message_error = None;
    view.controls.message_menu = None;
    view.controls.reaction_picker = None;
    view.controls.edit_message = None;
    view.controls.edit_focus = None;
    view.controls.edit_scroll_to = None;
    view.controls.pins_open = false;
    view.controls.open_message = None;
    ui.memory_mut(|m| m.request_focus(egui::Id::new("chat-composer")));
}
fn begin_edit(ui: &egui::Ui, view: &mut View<'_>, message: &Message) {
    if !can_message_action(view)
        || message.author.id != view.state.user.id
        || message.content.is_empty()
        || message.channel_id != view.state.selected_channel
    {
        return;
    }
    let target = (message.channel_id.clone(), message.id.clone());
    view.controls.edit_message = Some(EditDraft {
        channel: target.0.clone(),
        message: target.1.clone(),
        content: message.content.clone(),
    });
    view.controls.edit_focus = Some(target.clone());
    if view
        .state
        .messages
        .iter()
        .any(|m| m.channel_id == target.0 && m.id == target.1)
    {
        view.controls.edit_scroll_to = Some(target);
        view.controls.open_message = None;
    } else {
        view.controls.open_message = Some(message.id.clone());
    }
    view.controls.message_menu = None;
    view.controls.reaction_picker = None;
    view.controls.message_error = None;
    view.controls.pins_open = false;
    ui.ctx().request_repaint();
}
fn cancel_edit(ui: &egui::Ui, view: &mut View<'_>) {
    if view.pending {
        return;
    }
    view.controls.edit_message = None;
    view.controls.edit_focus = None;
    view.controls.edit_scroll_to = None;
    view.controls.message_error = None;
    ui.memory_mut(|m| m.request_focus(egui::Id::new("chat-composer")));
}
fn open_reactions(view: &mut View<'_>, message: &Message, anchor: Rect) {
    if !can_message_action(view) || message.channel_id != view.state.selected_channel {
        return;
    }
    view.controls.reaction_picker = Some((message.channel_id.clone(), message.id.clone()));
    view.controls.reaction_anchor = Some(anchor);
    view.controls.message_menu = None;
    view.controls.message_error = None;
    view.controls.open_message = None;
}
fn message_link(state: &AppState, message: &Message) -> Option<String> {
    let valid = |s: &str| !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_digit());
    if !valid(&message.id) || !valid(&message.channel_id) {
        return None;
    }
    let guild = if state
        .private_channels
        .iter()
        .any(|c| c.id == message.channel_id)
    {
        "@me"
    } else {
        state
            .guilds
            .iter()
            .find(|g| g.channels.iter().any(|c| c.id == message.channel_id))?
            .id
            .as_str()
    };
    if guild != "@me" && !valid(guild) {
        return None;
    }
    Some(format!(
        "https://discord.com/channels/{guild}/{}/{}",
        message.channel_id, message.id
    ))
}
fn message_menu_row(
    ui: &mut egui::Ui,
    tool: MessageTool,
    label: &str,
    enabled: bool,
    danger: bool,
) -> egui::Response {
    ui.add_enabled_ui(enabled, |ui| {
        let (rect, response) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 34.), Sense::click());
        let color = if !enabled {
            Color32::from_gray(100)
        } else if danger {
            DANGER
        } else {
            BODY
        };
        let hover=motion_hover(ui,&response,"message-action-hover",0.14);
        if hover>0. {
            ui.painter().rect_filled(
                rect,
                4,
                if danger {
                    MAIN.lerp_to_gamma(Color32::from_rgb(80, 37, 45),hover)
                } else {
                    MAIN.lerp_to_gamma(SELECTED,hover)
                },
            );
        }
        paint_message_tool(
            ui.painter(),
            Rect::from_min_size(rect.min + Vec2::new(9., 8.), Vec2::splat(18.)),
            tool,
            color,
        );
        fitted(
            ui,
            label,
            Rect::from_min_max(rect.min + Vec2::new(36., 0.), rect.max - Vec2::new(8., 0.)),
            14.,
            "regular",
            color,
        );
        response.widget_info(|| {
            egui::WidgetInfo::labeled(egui::WidgetType::Button, ui.is_enabled(), label)
        });
        if response.has_focus() {
            ui.painter()
                .rect_stroke(rect, 4, Stroke::new(2., ACCENT), egui::StrokeKind::Inside);
        }
        response
    })
    .inner
}
fn can_forward_message(view:&View<'_>,message:&Message)->bool{
    let access=view.state.channel_permissions(&message.channel_id).actions;
    can_message_action(view)&&message.interaction.forwardable()
        &&(view.demo||(access.view.is_allowed()&&access.read_pins.is_allowed()))
}
fn message_menu_contents(ui: &mut egui::Ui, view: &mut View<'_>, message: &Message) -> bool {
    ui.set_width(224.);
    ui.spacing_mut().item_spacing.y = 2.;
    let ready = can_message_action(view);
    let own = message.author.id == view.state.user.id;
    if own
        && !message.content.is_empty()
        && message_menu_row(ui, MessageTool::Edit, "Editar mensagem", ready, false).clicked()
    {
        begin_edit(ui, view, message);
        return true;
    }
    if message_menu_row(ui, MessageTool::Reply, "Responder", ready, false).clicked() {
        begin_reply(ui, view, message);
        return true;
    }
    if shell_button(ui,"Encaminhar",can_forward_message(view,message),false)
        .on_hover_text("Escolher uma conversa de destino e revisar antes de encaminhar").clicked(){
        view.controls.forward_message=Some(message.id.clone());return true;
    }
    let reaction = message_menu_row(ui, MessageTool::React, "Adicionar reação", ready, false);
    if reaction.clicked() {
        open_reactions(view, message, reaction.rect);
        return true;
    }
    ui.add_space(5.);
    divider(ui, ui.cursor().top());
    ui.add_space(6.);
    if message_menu_row(
        ui,
        MessageTool::Pin,
        if message.pinned {
            "Desafixar mensagem"
        } else {
            "Fixar mensagem"
        },
        ready && !view.state.pins.loading && view.state.channel_permissions(&message.channel_id).actions.pin_messages.is_allowed(),
        false,
    )
    .clicked()
    {
        view.controls.pin_action = Some((message.id.clone(), !message.pinned));
        return true;
    }
    if message_menu_row(ui, MessageTool::Read, "Ler mensagem completa", true, false).clicked() {
        view.controls.open_message = Some(message.id.clone());
        return true;
    }
    if message_menu_row(
        ui,
        MessageTool::Copy,
        "Copiar texto",
        !message.content.is_empty(),
        false,
    )
    .clicked()
    {
        ui.ctx().copy_text(message.content.clone());
        return true;
    }
    let link = message_link(view.state, message);
    if message_menu_row(
        ui,
        MessageTool::Link,
        "Copiar link da mensagem",
        link.is_some(),
        false,
    )
    .clicked()
    {
        if let Some(link) = link {
            ui.ctx().copy_text(link);
        }
        return true;
    }
    if own {
        ui.add_space(5.);
        divider(ui, ui.cursor().top());
        ui.add_space(6.);
        if message_menu_row(ui, MessageTool::Delete, "Excluir mensagem", ready, true).clicked() {
            view.controls.delete_message = Some((message.channel_id.clone(), message.id.clone()));
            view.controls.message_error = None;
            view.controls.reaction_picker = None;
            view.controls.open_message = None;
            view.controls.pins_open = false;
            return true;
        }
    }
    false
}
fn message_hover_bar(ui: &mut egui::Ui, view: &mut View<'_>, message: &Message, rect: Rect) {
    let own = message.author.id == view.state.user.id && !message.content.is_empty();
    let width = if own { 128. } else { 96. };
    let bar = Rect::from_min_size(
        egui::pos2(
            rect.right() - width - 2.,
            (rect.top() - 12.).max(ui.clip_rect().top() + 1.),
        ),
        Vec2::new(width, 32.),
    );
    let menu_open = view
        .controls
        .message_menu
        .as_ref()
        .is_some_and(|m| m.channel == message.channel_id && m.message == message.id);
    if !(ui.rect_contains_pointer(rect) || ui.rect_contains_pointer(bar) || menu_open) {
        return;
    }
    if view.controls.open_message.is_some()
        || view.controls.profile_open
        || view.controls.channel_admin.is_some()
        || view.controls.members_open
        || view.controls.delete_message.is_some()
        || view
            .controls
            .edit_message
            .as_ref()
            .is_some_and(|d| d.channel == message.channel_id && d.message == message.id)
    {
        return;
    }
    ui.painter()
        .rect_filled(bar, 7, Color32::from_rgb(36, 36, 41));
    let mut x = bar.left();
    if own {
        if message_tool_button(
            ui,
            Rect::from_min_size(egui::pos2(x, bar.top()), Vec2::splat(32.)),
            MessageTool::Edit,
            ("message-edit-tool", &message.id),
            "Editar mensagem",
            can_message_action(view),
        )
        .clicked()
        {
            begin_edit(ui, view, message);
        }
        x += 32.;
    }
    if message_tool_button(
        ui,
        Rect::from_min_size(egui::pos2(x, bar.top()), Vec2::splat(32.)),
        MessageTool::Reply,
        ("message-reply-tool", &message.id),
        "Responder",
        can_message_action(view),
    )
    .clicked()
    {
        begin_reply(ui, view, message);
    }
    x += 32.;
    let react = Rect::from_min_size(egui::pos2(x, bar.top()), Vec2::splat(32.));
    if message_tool_button(
        ui,
        react,
        MessageTool::React,
        ("message-react-tool", &message.id),
        "Adicionar reação",
        can_message_action(view),
    )
    .clicked()
    {
        open_reactions(view, message, react);
    }
    x += 32.;
    let more = Rect::from_min_size(egui::pos2(x, bar.top()), Vec2::splat(32.));
    if message_tool_button(
        ui,
        more,
        MessageTool::More,
        ("message-more-tool", &message.id),
        "Mais ações da mensagem",
        true,
    )
    .clicked()
    {
        view.controls.message_menu = if menu_open {
            None
        } else {
            Some(MessageMenu {
                channel: message.channel_id.clone(),
                message: message.id.clone(),
                anchor: more,
            })
        };
        view.controls.reaction_picker = None;
    }
}
fn message_menu_ui(ui: &mut egui::Ui, view: &mut View<'_>) {
    let Some(menu) = view.controls.message_menu.clone() else {
        return;
    };
    let Some(message) = retained_message(view.state, &menu.channel, &menu.message)
        .filter(|_| menu.channel == view.state.selected_channel)
    else {
        view.controls.message_menu = None;
        return;
    };
    let bounds = ui.ctx().content_rect().shrink(8.);
    let width = 240_f32.min(bounds.width());
    let height = if message.author.id == view.state.user.id {
        320.
    } else {
        228.
    };
    let body_height=(bounds.height()-16.).max(1.).min(height);
    let outer_height=body_height+16.;
    let pos = egui::pos2(
        (menu.anchor.right() - width)
            .clamp(bounds.left(), (bounds.right() - width).max(bounds.left())),
        (menu.anchor.bottom() + 5.).min((bounds.bottom() - outer_height).max(bounds.top())),
    );
    let mut close = false;
    let area = egui::Area::new(egui::Id::new("message-actions-menu"))
        .order(egui::Order::Foreground)
        .fixed_pos(pos)
        .movable(false)
        .show(ui.ctx(), |ui| {
            egui::Frame::new()
                .fill(Color32::from_rgb(36, 36, 41))
                .corner_radius(8)
                .inner_margin(8)
                .shadow(egui::epaint::Shadow {
                    offset: [0, 8],
                    blur: 20,
                    spread: 0,
                    color: Color32::from_black_alpha(80),
                })
                .show(ui, |ui| {
                    ui.set_max_width((width - 16.).max(1.));
                    egui::ScrollArea::vertical()
                        .id_salt("message-menu-scroll")
                        .max_height(body_height)
                        .show(ui, |ui| {
                            close = message_menu_contents(ui, view, message);
                        });
                });
        });
    let outside = ui.input(|i| {
        i.pointer.any_click()
            && i.pointer
                .interact_pos()
                .is_some_and(|p| !area.response.rect.contains(p) && !menu.anchor.contains(p))
    });
    if close || outside {
        view.controls.message_menu = None;
    }
}
fn reaction_chips(ui: &mut egui::Ui, view: &mut View<'_>, message: &Message) {
    if message.interaction.reactions.is_empty() {
        return;
    }
    ui.add_space(4.);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = Vec2::new(5., 4.);
        for (index, reaction) in message
            .interaction
            .reactions
            .iter()
            .take(REACTION_LIMIT)
            .enumerate()
        {
            if reaction.count == 0 {
                continue;
            }
            let label = if reaction.emoji.id.is_some() {
                let name: String = reaction.emoji.label().chars().take(14).collect();
                format!(
                    ":{name}{}:",
                    if reaction.emoji.label().chars().count() > 14 {
                        "…"
                    } else {
                        ""
                    }
                )
            } else {
                reaction.emoji.label().into()
            };
            let mut job = egui::text::LayoutJob::default();
            job.append(
                &label,
                0.,
                egui::TextFormat {
                    // Colour emoji is bitmap-backed and minified in small
                    // reaction chips. A slightly larger physical footprint
                    // keeps the outline legible without new textures/tasks.
                    font_id: font(17., "regular"),
                    color: TEXT,
                    ..Default::default()
                },
            );
            job.append(
                &format!(" {}", reaction.count),
                0.,
                egui::TextFormat {
                    font_id: font(13., "medium"),
                    color: if reaction.me {
                        Color32::from_rgb(182, 190, 255)
                    } else {
                        MUTED
                    },
                    ..Default::default()
                },
            );
            let valid = reaction.emoji.route_token().is_some();
            let button = ui
                .push_id(("reaction-chip", &message.id, index), |ui| {
                    ui.add_enabled(
                        can_message_action(view) && valid,
                        egui::Button::new(job)
                            .fill(if reaction.me {
                                Color32::from_rgb(42, 43, 65)
                            } else {
                                INPUT
                            })
                            .stroke(if reaction.me {
                                Stroke::new(1., ACCENT)
                            } else {
                                Stroke::new(1., BORDER)
                            })
                            .corner_radius(8)
                            .truncate()
                            .min_size(Vec2::new(0., 28.)),
                    )
                })
                .inner;
            button.widget_info(|| {
                egui::WidgetInfo::selected(
                    egui::WidgetType::Button,
                    valid && !view.pending,
                    reaction.me,
                    format!(
                        "{} · {} reações{}",
                        reaction.emoji.label(),
                        reaction.count,
                        if reaction.me { " · sua reação" } else { "" }
                    ),
                )
            });
            if button
                .on_hover_text(format!(
                    "{} · {} · {}",
                    reaction.emoji.label(),
                    reaction.count,
                    if !valid {
                        "Esta reação não pode ser alterada."
                    } else if reaction.me {
                        "Remover sua reação"
                    } else {
                        "Adicionar sua reação"
                    }
                ))
                .clicked()
            {
                view.controls.message_error = None;
                view.controls.message_action = Some(MessageAction::React {
                    message: message.id.clone(),
                    emoji: reaction.emoji.clone(),
                    add: !reaction.me,
                });
            }
        }
        let add = icon_button(
            ui,
            Glyph::Smile,
            "Adicionar reação",
            can_message_action(view),
            false,
        );
        if add.clicked() {
            open_reactions(view, message, add.rect);
        }
    });
}
fn reaction_picker_ui(ui: &mut egui::Ui, view: &mut View<'_>) {
    let Some((channel, id)) = view.controls.reaction_picker.clone() else {
        return;
    };
    let Some(message) = retained_message(view.state, &channel, &id)
        .filter(|_| channel == view.state.selected_channel)
    else {
        view.controls.reaction_picker = None;
        return;
    };
    let bounds = ui.ctx().content_rect().shrink(8.);
    let width = 296_f32.min(bounds.width());
    let anchor = view
        .controls
        .reaction_anchor
        .unwrap_or(Rect::from_min_size(bounds.center(), Vec2::ZERO));
    let picker_height = if view.controls.message_error.is_some() {
        380_f32
    } else {
        320_f32
    }
    .min(bounds.height());
    let pos = egui::pos2(
        (anchor.right() - width).clamp(bounds.left(), (bounds.right() - width).max(bounds.left())),
        (anchor.bottom() + 6.).min((bounds.bottom() - picker_height).max(bounds.top())),
    );
    let mut close = false;
    let area = egui::Area::new(egui::Id::new("message-reaction-picker"))
        .order(egui::Order::Foreground)
        .fixed_pos(pos)
        .movable(false)
        .show(ui.ctx(), |ui| {
            egui::Frame::new()
                .fill(Color32::from_rgb(36, 36, 41))
                .corner_radius(10)
                .inner_margin(12)
                .shadow(egui::epaint::Shadow {
                    offset: [0, 8],
                    blur: 20,
                    spread: 0,
                    color: Color32::from_black_alpha(80),
                })
                .show(ui, |ui| {
                    ui.set_width((width - 24.).max(1.));
                    let (header, _) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 32.), Sense::hover());
                    fitted(
                        ui,
                        "Adicionar reação",
                        Rect::from_min_max(header.min, header.max - Vec2::new(32., 0.)),
                        16.,
                        "semibold",
                        TEXT,
                    );
                    close = at_icon(
                        ui,
                        Rect::from_min_size(
                            header.right_top() - Vec2::new(28., 0.),
                            Vec2::splat(28.),
                        ),
                        Glyph::Close,
                        "Fechar reações",
                        true,
                    );
                    ui.add_space(8.);
                    if let Some(error) = view.controls.message_error {
                        ui.add(egui::Label::new(text(error, 13., "regular", DANGER)).wrap());
                        ui.add_space(8.);
                    }
                    let mut choices: Vec<(Emoji, &str)> = message
                        .interaction
                        .reactions
                        .iter()
                        .take(REACTION_LIMIT)
                        .filter(|r| r.emoji.route_token().is_some())
                        .map(|r| (r.emoji.clone(), "Reação desta mensagem"))
                        .collect();
                    for (emoji, label) in COMMON_EMOJIS {
                        let emoji = Emoji::unicode(emoji);
                        if !choices.iter().any(|(e, _)| e.same(&emoji)) {
                            choices.push((emoji, label));
                        }
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("reaction-choice-scroll")
                        .max_height((bounds.height() - 128.).clamp(48., 240.))
                        .show(ui, |ui| {
                            let columns =
                                ((ui.available_width() / 42.).floor() as usize).clamp(1, 6);
                            egui::Grid::new("reaction-choices")
                                .spacing(Vec2::splat(4.))
                                .show(ui, |ui| {
                                    for (index, (emoji, label)) in choices.iter().enumerate() {
                                        let me = message
                                            .interaction
                                            .reactions
                                            .iter()
                                            .any(|r| r.me && r.emoji.same(emoji));
                                        let caption = if emoji.id.is_some() {
                                            format!(":{}:", emoji.label())
                                        } else {
                                            emoji.label().into()
                                        };
                                        let response = ui
                                            .push_id(index, |ui| {
                                                ui.add_enabled_ui(can_message_action(view), |ui| {
                                                    ui.add_sized(
                                                        Vec2::splat(38.),
                                                        egui::Button::new("")
                                                        .fill(if me {
                                                            SELECTED
                                                        } else {
                                                            Color32::TRANSPARENT
                                                        })
                                                        .stroke(Stroke::NONE)
                                                        .corner_radius(6),
                                                    )
                                                })
                                                .inner
                                            })
                                            .inner;
                                        let ink=response.rect.shrink(4.);
                                        if emoji.id.is_some(){
                                            fitted(ui,&caption,ink,12.,"regular",TEXT);
                                        }else{
                                            // Preserve the complete Unicode sequence until
                                            // the emoji plugin sees it. Text truncation could
                                            // turn a heart + variation selector into an ellipsis.
                                            let mut galley=ui.painter().layout_no_wrap(caption.clone(),font(24.,"regular"),TEXT);
                                            if galley.size().x>ink.width(){
                                                galley=ui.painter().layout_no_wrap(caption.clone(),font((24.*ink.width()/galley.size().x).max(8.),"regular"),TEXT);
                                            }
                                            ui.painter().with_clip_rect(ink).galley(ink.center()-galley.size()*0.5,galley,TEXT);
                                        }
                                        response.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::Button,!view.pending,format!("Reagir com {}",emoji.label())));
                                        if response
                                            .on_hover_text(format!(
                                                "{} · {}{}",
                                                label,
                                                emoji.label(),
                                                if me { " · remover sua reação" } else { "" }
                                            ))
                                            .clicked()
                                        {
                                            view.controls.message_action =
                                                Some(MessageAction::React {
                                                    message: id.clone(),
                                                    emoji: emoji.clone(),
                                                    add: !me,
                                                });
                                            view.controls.message_error = None;
                                        }
                                        if (index + 1) % columns == 0 {
                                            ui.end_row();
                                        }
                                    }
                                });
                        });
                });
        });
    let outside = ui.input(|i| {
        i.pointer.any_click()
            && i.pointer
                .interact_pos()
                .is_some_and(|p| !area.response.rect.contains(p) && !anchor.contains(p))
    });
    if close || outside {
        view.controls.reaction_picker = None;
        view.controls.reaction_anchor = None;
    }
}
fn inline_editor(ui: &mut egui::Ui, view: &mut View<'_>, message: &Message) {
    if message.author.id != view.state.user.id {
        return;
    }
    let target = (message.channel_id.clone(), message.id.clone());
    if !view
        .controls
        .edit_message
        .as_ref()
        .is_some_and(|d| d.channel == target.0 && d.message == target.1)
    {
        return;
    }
    let editing_id = egui::Id::new(("message-inline-edit", target.0.as_str(), target.1.as_str()));
    if view.controls.edit_focus.as_ref() == Some(&target) {
        ui.memory_mut(|m| m.request_focus(editing_id));
        view.controls.edit_focus = None;
    }
    let had_focus = ui.memory(|m| m.has_focus(editing_id));
    let draft = view.controls.edit_message.as_mut().unwrap();
    let response = egui::Frame::new()
        .fill(INPUT)
        .corner_radius(8)
        .inner_margin(10)
        .show(ui, |ui| {
            egui::ScrollArea::vertical()
                .id_salt(("edit-draft-scroll", &target))
                .max_height(170.)
                .show(ui, |ui| {
                    ui.add_enabled(
                        !view.pending,
                        egui::TextEdit::multiline(&mut draft.content)
                            .id(editing_id)
                            .font(font(16., "regular"))
                            .char_limit(COMPOSER_LIMIT)
                            .desired_rows(2)
                            .desired_width(ui.available_width())
                            .frame(egui::Frame::new())
                            .return_key(egui::KeyboardShortcut::new(
                                egui::Modifiers::SHIFT,
                                egui::Key::Enter,
                            )),
                    )
                })
                .inner
        })
        .inner;
    if response.changed() {
        view.controls.message_error = None;
    }
    let content = view
        .controls
        .edit_message
        .as_ref()
        .unwrap()
        .content
        .as_str();
    let valid = !content.trim().is_empty() && content.chars().count() <= COMPOSER_LIMIT;
    let changed = content != message.content;
    let escape =
        (had_focus || response.has_focus() || ui.memory(|m| m.had_focus_last_frame(editing_id)))
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    let enter = (had_focus || response.has_focus())
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Enter));
    let mut save = enter && valid && changed && can_message_action(view);
    let mut cancel = escape && !view.pending;
    ui.add_space(6.);
    if let Some(error) = view.controls.message_error {
        ui.add(egui::Label::new(text(error, 13., "regular", DANGER)).wrap());
        ui.add_space(6.);
    }
    ui.horizontal_wrapped(|ui| {
        ui.add(
            egui::Label::new(text(
                "Esc para cancelar · Enter para salvar",
                12.,
                "regular",
                MUTED,
            ))
            .wrap(),
        );
        cancel |= shell_button(ui, "Cancelar", !view.pending, false).clicked();
        save |= shell_button(
            ui,
            if view.pending {
                "Salvando…"
            } else {
                "Salvar"
            },
            can_message_action(view) && valid && changed,
            true,
        )
        .clicked();
    });
    if cancel {
        cancel_edit(ui, view);
    } else if save {
        view.controls.message_error = None;
        view.controls.message_action = Some(MessageAction::Edit {
            message: message.id.clone(),
            content: view.controls.edit_message.as_ref().unwrap().content.clone(),
        });
    }
}
fn delete_message_ui(ui: &mut egui::Ui, view: &mut View<'_>) {
    let Some((channel, id)) = view.controls.delete_message.clone() else {
        return;
    };
    let message = retained_message(view.state, &channel, &id)
        .filter(|m| m.author.id == view.state.user.id && channel == view.state.selected_channel);
    let screen = ui.ctx().content_rect();
    let width = 440_f32.min((screen.width() - 32.).max(1.));
    // Header and footer are outside this scroll area, including at 780×400.
    let body_height = (screen.height() - 200.).clamp(48., 380.);
    let mut cancel = false;
    let modal=egui::Modal::new(egui::Id::new("confirm-delete-message"))
        .backdrop_color(Color32::from_black_alpha(184))
        .frame(egui::Frame::new().fill(crate::modal_ui::DIALOG).corner_radius(crate::modal_ui::DIALOG_RADIUS))
        .show(ui.ctx(),|ui| {
            crate::modal_ui::dialog_controls(ui);
            ui.set_width(width);
            cancel=overlay_header(ui,"Excluir mensagem",Glyph::Message);
            egui::Frame::new().inner_margin(egui::Margin{left:20,right:20,top:16,bottom:8}).show(ui,|ui| {
                egui::ScrollArea::vertical().id_salt("delete-message-body").max_height(body_height).show(ui,|ui| {
                    ui.add(egui::Label::new(text("Tem certeza de que deseja excluir esta mensagem? Esta ação não pode ser desfeita.",16.,"regular",BODY)).wrap());
                    ui.add_space(16.);
                    if let Some(message)=message {
                        egui::Frame::new().fill(INPUT).corner_radius(8).inner_margin(12).show(ui,|ui| {
                            ui.add(egui::Label::new(text(user_name(&message.author),14.,"semibold",TEXT)).wrap());
                            ui.add_space(4.);
                            let mut preview=rich_job(&rich_content::mask_spoilers(message_snippet(message)),14.,BODY);
                            preview.wrap.max_rows=6;preview.wrap.overflow_character=Some('…');
                            ui.add(egui::Label::new(preview).wrap().selectable(true));
                        });
                    }else {
                        ui.add(egui::Label::new(text("Esta mensagem não está mais disponível para exclusão.",14.,"regular",MUTED)).wrap());
                    }
                    if let Some(error)=view.controls.message_error {
                        ui.add_space(12.);ui.add(egui::Label::new(text(error,14.,"regular",DANGER)).wrap());
                    }
                });
            });
            egui::Frame::new().inner_margin(egui::Margin::symmetric(20,16)).show(ui,|ui| {
                ui.with_layout(egui::Layout::right_to_left(Align::Center),|ui| {
                    if crate::modal_ui::action(ui,if view.pending{"Excluindo…"}else{"Excluir"},
                        message.is_some()&&can_message_action(view),crate::modal_ui::ActionKind::Danger,92.).clicked(){
                        view.controls.message_error=None;
                        view.controls.message_action=Some(MessageAction::Delete{message:id.clone()});
                    }
                    cancel|=shell_button(ui,"Cancelar",!view.pending,false).clicked();
                });
            });
        });
    if !view.pending && (cancel || modal.should_close()) {
        view.controls.delete_message = None;
        view.controls.message_error = None;
    }
}
fn message_grouped(state: &AppState, index: usize) -> bool {
    let Some(message) = state.messages.get(index) else {
        return false;
    };
    let Some(previous) = index.checked_sub(1).and_then(|i| state.messages.get(i)) else {
        return false;
    };
    if message.author.id != previous.author.id
        || message.pinned
        || message.interaction.message_reference.is_some()
        || message.interaction.referenced_message.is_some()
        || previous.pinned
        || message.timestamp.get(..10) != previous.timestamp.get(..10)
    {
        return false;
    }
    let minute = |value: &str| -> Option<u32> {
        let hour = value.get(11..13)?.parse::<u32>().ok()?;
        let minute = value.get(14..16)?.parse::<u32>().ok()?;
        (hour < 24 && minute < 60).then_some(hour * 60 + minute)
    };
    match (minute(&previous.timestamp), minute(&message.timestamp)) {
        (Some(a), Some(b)) => b >= a && b - a < 7,
        _ => false,
    }
}
fn message_content_ui(ui: &mut egui::Ui, view:&mut View<'_>, message: &Message) {
    if message.content.is_empty() {
        if message.interaction.edited_timestamp.is_some() {
            ui.label(text("(editado)", 11., "regular", MUTED));
        }
        return;
    }
    rich_message_text_ui(ui,view,message,&message.content,"body",16.);
    if let Some(at) = &message.interaction.edited_timestamp {
        ui.label(text("(editado)",11.,"regular",MUTED)).on_hover_text(format!(
            "Editada em {} às {}",
            date_text(at),
            at.get(11..16).unwrap_or("")
        ));
    }
}
fn forwarded_content_ui(ui:&mut egui::Ui,view:&mut View<'_>,message:&Message){
    if !message.interaction.message_reference.as_ref().is_some_and(|reference|reference.kind==1){return;}
    egui::Frame::new().fill(INPUT).corner_radius(8).inner_margin(10).show(ui,|ui|{
        ui.label(text("Encaminhada",12.,"medium",MUTED));
        if let Some(snapshot)=message.interaction.message_snapshots.first(){
            let content=&snapshot.message;
            if !content.content.is_empty(){rich_message_text_ui(ui,view,message,&content.content,"forward",16.);}
            for embed in &content.embeds{embed_ui(ui,embed);}
            attachment_ui(ui,view,&message.id,&content.attachments);
            if content.content.is_empty()&&content.attachments.is_empty()&&content.embeds.is_empty(){
                ui.label(text("Conteúdo não disponível nesta prévia.",13.,"regular",MUTED));
            }
            ui.label(text("Conteúdo preservado no momento do encaminhamento.",11.,"regular",MUTED));
        }else{ui.label(text("Conteúdo encaminhado não recebido.",13.,"regular",MUTED));}
    });
}
fn message_ui(ui: &mut egui::Ui, view: &mut View<'_>, index: usize) -> Rect {
    let msg = &view.state.messages[index];
    let grouped = message_grouped(view.state, index);
    let show_date =
        index > 0 && view.state.messages[index - 1].timestamp.get(..10) != msg.timestamp.get(..10);
    if show_date {
        ui.add_space(12.);
        let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 22.), Sense::hover());
        ui.painter().line_segment(
            [
                egui::pos2(r.left(), r.center().y),
                egui::pos2(r.right(), r.center().y),
            ],
            Stroke::new(1., BORDER),
        );
        let g = ui
            .painter()
            .layout_no_wrap(date_text(&msg.timestamp), font(12., "medium"), MUTED);
        let plate = Rect::from_center_size(r.center(), g.size() + Vec2::new(16., 2.));
        ui.painter().rect_filled(plate, 0, MAIN);
        ui.painter().galley(
            (plate.min + Vec2::new(8., 1.)).round_to_pixels(ui.ctx().pixels_per_point()),
            g,
            MUTED,
        );
        ui.add_space(12.);
    }
    ui.add_space(if grouped { 0. } else { 10. });
    let top = ui.cursor().min;
    if !grouped {
        user_avatar(
            ui,
            view,
            &msg.author,
            Rect::from_min_size(top + Vec2::new(0., 2.), Vec2::splat(40.)),
        );
    } else if ui.rect_contains_pointer(Rect::from_min_size(
        top,
        Vec2::new(ui.available_width(), 24.),
    )) {
        fitted(
            ui,
            msg.timestamp.get(11..16).unwrap_or(""),
            Rect::from_min_size(top, Vec2::new(40., 22.)),
            12.,
            "medium",
            MUTED,
        );
    }
    let body = ui.horizontal_top(|ui| {
        ui.add_space(56.);
        ui.vertical(|ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 2.;
            reply_preview_ui(ui, view, msg);
            if !grouped {
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.;
                    let guild=selected_member_guild(view);
                    let name=guild.as_ref().map_or_else(||user_name(&msg.author),|g|view.state.member_name(g,&msg.author));
                    let color=guild.as_ref().map_or(TEXT,|g|member_name_color(view.state,g,&msg.author.id));
                    let author=ui.add(egui::Label::new(text(name,16.,"medium",color)).sense(Sense::click()));
                    if author.clicked(){if let Some(g)=guild {if view.state.directory.get(&g,&msg.author.id).is_some(){view.controls.guild_profile=Some((g,msg.author.id.clone()));view.controls.profile_open=true;}}}
                    if msg.author.bot {
                        egui::Frame::new()
                            .fill(ACCENT)
                            .corner_radius(3)
                            .inner_margin(egui::Margin::symmetric(4, 0))
                            .show(ui, |ui| {
                                ui.label(text("APP", 10., "semibold", Color32::WHITE));
                            });
                    }
                    ui.label(text(
                        format!(
                            "{}, {}",
                            msg.timestamp.get(..10).unwrap_or(""),
                            msg.timestamp.get(11..16).unwrap_or("")
                        ),
                        12.,
                        "medium",
                        MUTED,
                    ));
                });
            }
            if msg.pinned {
                ui.horizontal(|ui| {
                    let (r, _) = ui.allocate_exact_size(Vec2::splat(12.), Sense::hover());
                    paint_icon(ui.painter(), r, Glyph::Pin, MUTED);
                    ui.label(text("Mensagem fixada", 12., "regular", MUTED));
                });
            }
            if view
                .controls
                .edit_message
                .as_ref()
                .is_some_and(|d| d.channel == msg.channel_id && d.message == msg.id)
                && view.controls.open_message.as_deref() != Some(msg.id.as_str())
            {
                inline_editor(ui, view, msg);
            } else {
                message_content_ui(ui, view, msg);
            }
            for embed in &msg.embeds {
                embed_ui(ui, embed);
                ui.add_space(3.);
            }
            forwarded_content_ui(ui,view,msg);
            attachment_ui(ui, view, &msg.id, &msg.attachments);
            reaction_chips(ui, view, msg);
        });
    });
    ui.add_space(4.);
    body.response.rect
}
fn message_layout_fingerprint(state: &AppState, index: usize, grouped: bool) -> u64 {
    use std::hash::{Hash, Hasher};
    let m = &state.messages[index];
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    grouped.hash(&mut hash);
    (index > 0 && state.messages[index - 1].timestamp.get(..10) != m.timestamp.get(..10))
        .hash(&mut hash);
    m.author.id.hash(&mut hash);
    user_name(&m.author).hash(&mut hash);
    if let Some(g)=state.guilds.iter().find(|g|g.channels.iter().any(|c|c.id==m.channel_id)) {state.member_name(&g.id,&m.author).hash(&mut hash);}
    m.author.bot.hash(&mut hash);
    m.timestamp.hash(&mut hash);
    m.content.hash(&mut hash);
    for mentioned in &m.interaction.mention_users {
        (&mentioned.id,&mentioned.username,&mentioned.global_name).hash(&mut hash);
    }
    m.interaction.mention_roles.hash(&mut hash);
    m.interaction.mention_everyone.hash(&mut hash);
    for snapshot in &m.interaction.message_snapshots{
        let s=&snapshot.message;s.kind.hash(&mut hash);s.content.hash(&mut hash);
        for a in &s.attachments{(&a.id,&a.filename,a.size,&a.url).hash(&mut hash);}
        for e in &s.embeds{e.title.hash(&mut hash);e.description.hash(&mut hash);e.url.hash(&mut hash);
            for f in &e.fields{(&f.name,&f.value,f.inline).hash(&mut hash);}}
    }
    m.pinned.hash(&mut hash);
    m.interaction.edited_timestamp.hash(&mut hash);
    if let Some(reference) = &m.interaction.message_reference {
        (reference.kind, &reference.message_id, &reference.channel_id).hash(&mut hash);
    }
    match reply_source(state, m) {
        Some(ReplySource::Loaded(original)) => {
            1_u8.hash(&mut hash);
            user_name(&original.author).hash(&mut hash);
            message_snippet(original).hash(&mut hash);
        }
        Some(ReplySource::Preview(preview)) => {
            2_u8.hash(&mut hash);
            user_name(&preview.author).hash(&mut hash);
            preview.content.hash(&mut hash);
        }
        Some(ReplySource::Deleted) => 3_u8.hash(&mut hash),
        Some(ReplySource::Unavailable) => 4_u8.hash(&mut hash),
        None => 0_u8.hash(&mut hash),
    }
    for reaction in m.interaction.reactions.iter().take(REACTION_LIMIT) {
        (
            &reaction.emoji.id,
            &reaction.emoji.name,
            reaction.count,
            reaction.me,
        )
            .hash(&mut hash);
    }
    for a in &m.attachments {
        (a.id.as_str(), a.filename.as_str(), a.size).hash(&mut hash);
    }
    for e in &m.embeds {
        e.title.hash(&mut hash);
        e.description.hash(&mut hash);
        e.url.is_some().hash(&mut hash);
        e.truncated.hash(&mut hash);
        for f in &e.fields {
            (f.name.as_str(), f.value.as_str(), f.inline).hash(&mut hash);
        }
    }
    hash.finish()
}
fn timeline(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect, out:&mut Output) {
    let motion = chat_motion::current(ui);
    child_ui(
        ui,
        "conversation-timeline",
        rect.shrink2(Vec2::new(16., 8.)),
        |ui| {
            // Retained rows exist across reconnects and permission changes.
            // Gate the entire timeline before showing *any* body or attachment,
            // whether or not search is open.
            let search_active=view.controls.message_search_open
                ||message_search::active(&view.controls.message_search,
                    &view.controls.message_search_author,view.controls.message_search_attachment);
            let permissions=view.state.channel_permissions(&view.state.selected_channel).actions;
            if !retained_content_allowed(view.state.permissions_suspended,view.demo, view.state.locally_authenticated,
                view.controls.history_ready, permissions.view.is_allowed(),
                permissions.read_pins.is_allowed())
                || (search_active && !view.demo && view.controls.search_epoch.is_none()) {
                view.controls.spoilers.clear();
                view.controls.image_preview=None;
                ui.label(text("Mensagens ocultas: visualização ou leitura do histórico sem confirmação.",13.,"regular",MUTED));
                return;
            }
            let can_read_history=!view.demo&&view.state.locally_authenticated
                &&view.controls.history_ready
                &&view.state.channel_permissions(&view.state.selected_channel).actions.read_pins.is_allowed();
            // Keep a failed page visible beside the timeline it belongs to.
            // The status bar can change for unrelated voice or message events.
            // Retrying is always an explicit action and uses the current scope.
            if let Some(error)=view.history_error {
                ui.horizontal_wrapped(|ui| {
                    ui.label(text(error,13.,"medium",DANGER));
                    let retry=can_read_history && !view.controls.history_busy
                        && !view.loading && !view.pending
                        && (view.state.history_detached ||
                            (!view.controls.history_end));
                    if retry && ui.button("Tentar novamente").clicked() {
                        out.action=Some(if view.state.history_detached || view.state.messages.is_empty() {
                            Action::RecentHistory
                        } else { Action::History });
                    }
                });
                ui.add_space(8.);
            } else if view.loading && !view.state.messages.is_empty() {
                // An applied FetchTracked reply ends this state; avoid a
                // perpetual spinner or any made-up percentage of completion.
                crate::modal_ui::pending_label(ui,"Carregando mensagens desta conversa…");
                ui.add_space(5.);
            }
            if can_read_history&&view.state.history_detached {
                if view.state.history_recent_activity {
                    ui.small("Nova atividade nesta conversa");
                }
                if ui.add_enabled(!view.controls.history_busy&&!view.loading&&!view.pending,
                    egui::Button::new("Voltar às mensagens recentes")).clicked(){
                    out.action=Some(Action::RecentHistory);
                }
                ui.add_space(5.);
            }
            let can_page=can_read_history&&!view.controls.history_end&&!view.state.messages.is_empty();
            if can_page {
                if ui.add_enabled(!view.controls.history_busy&&!view.loading,
                    egui::Button::new(if view.controls.history_busy{"Carregando anteriores…"}else{"Carregar mensagens anteriores"})).clicked(){
                    out.action=Some(Action::History);
                }
                ui.add_space(5.);
            }
            // Search has its own bounded results; keep the neighboring rows
            // visible when jumping to a match in the retained timeline.
            let indices: Vec<_> = (0..view.state.messages.len()).collect();
            if indices.is_empty() {
                view.controls.history_layout.anchor=None;
                view.controls.history_layout.following_bottom=true;
                let available = ui.available_rect_before_wrap();
                let empty = Rect::from_min_max(
                    available.min + Vec2::new(16., 24.),
                    available.max - Vec2::new(16., 24.),
                );
                child_ui(ui, "timeline-empty", empty, |ui| {
                    ui.add_space((empty.height() * 0.42 - 70.).max(16.));
                    let (icon, _) = ui
                        .allocate_exact_size(Vec2::new(ui.available_width(), 56.), Sense::hover());
                    paint_icon(
                        ui.painter(),
                        Rect::from_center_size(icon.center(), Vec2::splat(42.)),
                        if view.dm {
                            Glyph::Message
                        } else {
                            Glyph::Hash
                        },
                        MUTED,
                    );
                    ui.add_space(16.);
                    ui.vertical_centered(|ui| {
                        ui.label(text(
                            if view.loading {
                                "Carregando mensagens…"
                            } else if view.state.selected_channel.is_empty() {
                                "Escolha uma conversa"
                            } else {
                                "Esta conversa começa aqui."
                            },
                            24.,
                            "semibold",
                            TEXT,
                        ));
                        ui.add_space(8.);
                        ui.add(
                            egui::Label::new(text(
                                if view.loading {
                                    "As mensagens aparecerão aqui assim que forem carregadas."
                                } else if view.state.selected_channel.is_empty() {
                                    "Selecione um canal ou uma mensagem direta na lista ao lado."
                                } else {
                                    "Envie a primeira mensagem para começar."
                                },
                                14.,
                                "regular",
                                MUTED,
                            ))
                            .wrap(),
                        );
                    });
                });
                return;
            }
            let width = ui.available_width();
            let reveal_generation=view.controls.spoilers.generation().wrapping_mul(0x9e3779b97f4a7c15);
            let key = (
                view.state.selected_channel.clone(),
                view.state.timeline_revision ^ reveal_generation,
                width as i32,
            );
            let editing = view
                .controls
                .edit_message
                .as_ref()
                .filter(|d| d.channel == view.state.selected_channel)
                .map(|d| (d.channel.clone(), d.message.clone()));
            let mut restored_offset=None;
            if view.controls.history_layout.key != key
                || view.controls.history_layout.heights.len() != indices.len()
                || view.controls.history_layout.editing != editing
                || view.controls.history_layout.pins_generation != view.state.pins.generation
            {
                let layout = &mut view.controls.history_layout;
                // A gateway update must not replace already-measured rows with
                // estimates and move the visible conversation for several frames.
                let keep = layout.key.0 == key.0 && layout.key.2 == key.2;
                let anchor=if keep {
                    layout.retained_anchor(|id|indices.iter().any(|&i|view.state.messages[i].id==id))
                }else{
                    layout.anchor=None;
                    None
                };
                let old: std::collections::HashMap<_, _> = if keep {
                    std::mem::take(&mut layout.rows)
                        .into_iter()
                        .zip(std::mem::take(&mut layout.heights))
                        .collect()
                } else {
                    std::collections::HashMap::new()
                };
                layout.key = key;
                layout.editing = editing.clone();
                layout.pins_generation = view.state.pins.generation;
                layout.rows.clear();
                layout.heights = indices
                    .iter()
                    .map(|&i| {
                        let m = &view.state.messages[i];
                        let grouped = message_grouped(view.state, i);
                        let row = (
                            m.id.clone(),
                            message_layout_fingerprint(view.state, i, grouped) ^ reveal_generation
                                ^ if editing.as_ref().is_some_and(|(_, id)| id == &m.id) {
                                    u64::MAX
                                } else {
                                    0
                                },
                        );
                        let measured = old.get(&row).copied();
                        layout.rows.push(row);
                        measured.unwrap_or_else(|| {
                            let lines = m
                                .content
                                .lines()
                                .map(|line| {
                                    ((line.chars().count() as f32 * 7.5 / (width - 56.).max(90.))
                                        .ceil())
                                    .max(1.)
                                })
                                .sum::<f32>();
                            let embed = m
                                .embeds
                                .iter()
                                .map(|e| {
                                    48. + e
                                        .description
                                        .as_ref()
                                        .map_or(0., |d| (d.len() as f32 / 65.).ceil() * 20.)
                                        + e.fields.len() as f32 * 30.
                                })
                                .sum::<f32>();
                            let files = m.attachments.len() as f32 * 75.;
                            (if grouped { 6. } else { 38. })
                                + lines * 22.
                                + embed
                                + files
                                + if m.interaction.message_reference.is_some() {
                                    26.
                                } else {
                                    0.
                                }
                                + if m.interaction.reactions.is_empty() {
                                    0.
                                } else {
                                    36.
                                }
                        })
                    })
                    .collect();
                reindex(layout);
                restored_offset=anchor.as_ref().and_then(|anchor|layout.offset_for_anchor(anchor));
            }
            let total = view
                .controls
                .history_layout
                .offsets
                .last()
                .copied()
                .unwrap_or(0.);
            let mut above_viewport_delta = 0.;
            let mut following_bottom = false;
            let edit_scroll = view
                .controls
                .edit_scroll_to
                .take()
                .and_then(|(channel, id)| {
                    if channel != view.state.selected_channel {
                        return None;
                    }
                    indices
                        .iter()
                        .position(|&i| view.state.messages[i].id == id)
                        .and_then(|row| view.controls.history_layout.offsets.get(row))
                        .copied()
                });
            let search_scope=view.controls.search_epoch.map(|epoch|(view.state.user.id.as_str(),epoch));
            let search_allowed=permissions.view.is_allowed()&&permissions.read_pins.is_allowed()
                && (view.demo || (view.state.locally_authenticated&&view.controls.history_ready));
            let search_scroll = if edit_scroll.is_none() {
                view.controls.search_results.take_jump(view.state,search_scope,search_allowed)
                    .and_then(|id| indices.iter().position(|&i| view.state.messages[i].id == id))
                    .and_then(|row| view.controls.history_layout.offsets.get(row).copied())
            } else {None};
            let mut scroll_area = egui::ScrollArea::vertical()
                .id_salt(("variable-history", &view.state.selected_channel))
                .auto_shrink([false, false])
                // An explicit offset must first leave egui's sticky-end state;
                // otherwise the same frame immediately overrides the anchor.
                .stick_to_bottom(edit_scroll.is_none()&&search_scroll.is_none()&&restored_offset.is_none());
            if let Some(offset) = edit_scroll {
                scroll_area = scroll_area.vertical_scroll_offset((offset - 12.).max(0.));
            } else if let Some(offset) = search_scroll {
                // Leave some preceding and following rows visible for context.
                scroll_area=scroll_area.vertical_scroll_offset((offset-rect.height()*0.32).max(0.));
            } else if let Some(offset)=restored_offset {
                // Immediate geometry correction, independent of motion preferences.
                scroll_area=scroll_area.vertical_scroll_offset(offset);
            }
            let scroll = scroll_area.show_viewport(ui, |ui, viewport| {
                let offsets = &view.controls.history_layout.offsets;
                let start = offsets
                    .partition_point(|p| *p < viewport.top())
                    .saturating_sub(2)
                    .min(indices.len());
                let end =
                    (offsets.partition_point(|p| *p < viewport.bottom()) + 2).min(indices.len());
                let first_visible = offsets
                    .partition_point(|p| *p <= viewport.top())
                    .saturating_sub(1);
                following_bottom = viewport.bottom() >= total - 2.;
                let top = offsets[start];
                ui.set_min_height(total);
                ui.add_space(top);
                let mut changed = false;
                for row in start..end {
                    let i = indices[row];
                    let background = ui.painter().add(egui::Shape::Noop);
                    let response = ui.scope_builder(
                        egui::UiBuilder::new()
                            .id_salt((&view.state.selected_channel, &view.state.messages[i].id))
                            .layout(egui::Layout::top_down(Align::Min)),
                        |ui| {
                            ui.spacing_mut().item_spacing.y = 0.;
                            message_ui(ui, view, i)
                        },
                    );
                    let hovered = ui.rect_contains_pointer(response.inner)
                        || view.controls.message_menu.as_ref().is_some_and(|m| {
                            m.channel == view.state.selected_channel
                                && m.message == view.state.messages[i].id
                        });
                    if hovered {
                        ui.painter().set(
                            background,
                            egui::Shape::rect_filled(
                                response.inner.expand2(Vec2::new(16., 1.)),
                                0,
                                SELECTED,
                            ),
                        );
                    }
                    if let Some(shape) = chat_motion::fresh_row(
                        ui, response.inner, &motion, &view.state.messages[i].id, hovered
                    ) {
                        ui.painter().set(background, shape);
                    }
                    if view.controls.search_results.selected()==Some(view.state.messages[i].id.as_str()) {
                        ui.painter().set(background,egui::Shape::rect_filled(
                            response.inner.expand2(Vec2::new(16.,1.)),0,SELECTED));
                    }
                    let message = &view.state.messages[i];
                    message_hover_bar(ui, view, message, response.inner);
                    response.response.context_menu(|ui| {
                        if message_menu_contents(ui, view, message) {
                            ui.close();
                        }
                    });
                    let h = response.response.rect.height();
                    if (view.controls.history_layout.heights[row] - h).abs() > 1. {
                        if row < first_visible {
                            above_viewport_delta += h - view.controls.history_layout.heights[row];
                        }
                        view.controls.history_layout.heights[row] = h;
                        changed = true;
                    }
                }
                if changed {
                    reindex(&mut view.controls.history_layout);
                    ui.ctx().request_repaint();
                }
            });
            // Images can resolve after a row has scrolled just out of view.
            // Keep that geometry change above the reader, while normal end
            // stickiness continues to follow new content only at the bottom.
            let mut scroll_state=scroll.state;
            if !following_bottom
                && above_viewport_delta.abs() > 1.
                && !ui.input(|i| i.pointer.any_down())
            {
                let max = (view
                    .controls
                    .history_layout
                    .offsets
                    .last()
                    .copied()
                    .unwrap_or(0.)
                    - scroll.inner_rect.height())
                .max(0.);
                scroll_state.offset.y = (scroll_state.offset.y + above_viewport_delta).clamp(0., max);
                scroll_state.store(ui.ctx(), scroll.id);
                ui.ctx().request_repaint();
            }
            view.controls.history_layout.remember_anchor(scroll_state.offset.y,scroll.inner_rect.height());
        },
    );
    chat_motion::loading(ui, rect, &motion);
}
fn reindex(layout: &mut HistoryLayout) {
    layout.offsets.clear();
    layout.offsets.push(0.);
    for h in &layout.heights {
        layout
            .offsets
            .push(layout.offsets.last().copied().unwrap_or(0.) + h.max(1.));
    }
}
fn close_message_search(ui: &mut egui::Ui, controls: &mut Controls, restore_focus: bool) {
    controls.message_search.clear();
    controls.message_search_author.clear();
    controls.message_search_attachment=false;
    controls.message_search_open=false;
    controls.search_results.clear();
    controls.resume_composer=false;
    if restore_focus {
        ui.memory_mut(|m|m.request_focus(egui::Id::new("chat-composer")));
    }
}

/// All controls work with pointer, Tab, F3/Shift+F3, Enter and Escape.
/// Only current received messages are inspected; the UI does not request a
/// server search or conflate authors with the full server roster.
fn message_search_panel(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect) {
    child_ui(ui,"local-message-search-results",rect.shrink2(Vec2::new(10.,4.)),|ui|{
        ui.set_width(ui.max_rect().width());
        let mut close=false;
        ui.horizontal(|ui| {
            ui.label(text("Autor recebido",12.,"regular",MUTED));
            let width=(ui.available_width()-146.).clamp(64.,142.);
            ui.add(egui::TextEdit::singleline(&mut view.controls.message_search_author)
                .id(egui::Id::new("chat-search-author"))
                .desired_width(width).char_limit(message_search::AUTHOR_LIMIT)
                .hint_text("Nome ou ID"))
                .on_hover_text("Filtra pelo remetente recebido, inclusive quem encaminhou; não representa o roster completo.");
            ui.checkbox(&mut view.controls.message_search_attachment,"Anexo")
                .on_hover_text("Inclui arquivos da mensagem ou do snapshot encaminhado recebido.");
            if ui.small_button("Fechar").clicked(){close=true;}
        });
        if close {
            let restore=!view.pending&&!view.state.selected_channel.is_empty();
            close_message_search(ui,view.controls,restore);
            return;
        }
        let query=message_search::limited(&view.controls.message_search,message_search::TEXT_LIMIT);
        if query!=view.controls.message_search {view.controls.message_search=query;}
        let author=message_search::limited(&view.controls.message_search_author,message_search::AUTHOR_LIMIT);
        if author!=view.controls.message_search_author{view.controls.message_search_author=author;}
        let decisions=view.state.channel_permissions(&view.state.selected_channel).actions;
        let allowed=decisions.view.is_allowed()&&decisions.read_pins.is_allowed()
            && (view.demo || (view.state.locally_authenticated && view.controls.history_ready));
        let scope=view.controls.search_epoch.map(|epoch|(view.state.user.id.as_str(),epoch));
        view.controls.search_results.refresh(view.state,scope,allowed,
            &view.controls.message_search,&view.controls.message_search_author,
            view.controls.message_search_attachment);
        let active=message_search::active(&view.controls.message_search,
            &view.controls.message_search_author,view.controls.message_search_attachment);
        ui.horizontal(|ui|{
            if !allowed || scope.is_none() {
                ui.label(text("Busca bloqueada: visualização/histórico sem confirmação.",12.,"regular",DANGER));
            } else {
                let page_note=if view.state.history_detached {"• janela antiga"}
                    else if view.controls.history_end {"• fim local"} else {"• outras páginas"};
                let compact=ui.available_width()<560.;
                let concise=if view.state.history_detached {"• janela antiga"}
                    else if view.controls.history_end {"• fim local"} else {"• +páginas"};
                let note=if compact {concise}else{page_note};
                ui.label(text(format!("{}/{} retidas • parcial {note}",
                    view.controls.search_results.len(),view.state.messages.len()),12.,"regular",MUTED))
                    .on_hover_text("Somente mensagens carregadas/retidas nesta conversa. Outras páginas ou mensagens descartadas podem conter resultados.");
                if active {
                    if ui.small_button("Anterior").on_hover_text("Resultado anterior (Shift+F3)").clicked(){
                        view.controls.search_results.step(-1);
                    }
                    if ui.small_button("Próximo").on_hover_text("Próximo resultado (F3)").clicked(){
                        view.controls.search_results.step(1);
                    }
                    if ui.add_enabled(view.controls.search_results.selected().is_some(),
                        egui::Button::new("Ir")).on_hover_text("Ir à mensagem (Enter)").clicked(){
                        view.controls.search_results.activate();
                    }
                }
            }
        });
        if !allowed || scope.is_none() {return;}
        if !active {
            ui.label(text("Busque texto, autor, id:123 ou anexo nesta janela recebida.",12.,"regular",MUTED));
        } else if view.controls.search_results.removed {
            ui.label(text("Resultado removido da janela. Use Anterior/Próximo para selecionar outro.",12.,"regular",DANGER));
        } else if let Some(id)=view.controls.search_results.selected() {
            if let Some(m)=view.state.messages.iter().find(|m|&m.id==id&&m.channel_id==view.state.selected_channel){
                let position=view.controls.search_results.position().unwrap_or(0)+1;
                let forwarded=if m.interaction.message_reference.as_ref().is_some_and(|reference|reference.kind==1) || !m.interaction.message_snapshots.is_empty() {
                    " • Encaminhada (origem não informada)"
                }else{""};
                let date:String=m.timestamp.chars().take(10).collect();
                let heading=format!("{position}/{} • {} • {}{forwarded}",view.controls.search_results.len(),
                    user_name(&m.author),if date.is_empty(){"Data indisponível"}else{&date});
                ui.add(egui::Label::new(text(heading,12.,"semibold",TEXT)).truncate())
                    .on_hover_text("Autor exibido é o remetente recebido, não o autor original de um encaminhamento.");
                ui.add(egui::Label::new(text(message_search::summary_text(m,&view.controls.message_search),12.,"regular",MUTED)).truncate());
            }
        } else {
            ui.label(text("Nenhuma correspondência na janela retida. Outras páginas não foram pesquisadas.",12.,"regular",MUTED));
        }
    });
}
fn composer_reply_ui(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect) {
    let Some((channel, id)) = view
        .controls
        .reply_to
        .clone()
        .filter(|(c, _)| c == &view.state.selected_channel)
    else {
        return;
    };
    let source = retained_message(view.state, &channel, &id);
    let label = source
        .map(|m| format!("Respondendo a {}", user_name(&m.author)))
        .unwrap_or_else(|| "Respondendo à mensagem".into());
    let snippet =
        source
            .map(message_snippet)
            .unwrap_or(if message_deleted(view.state, &channel, &id) {
                "A mensagem original foi excluída. Cancele a resposta para continuar."
            } else {
                "A mensagem original não está carregada nesta conversa."
            });
    paint_message_tool(
        ui.painter(),
        Rect::from_min_size(rect.min + Vec2::new(13., 12.), Vec2::splat(20.)),
        MessageTool::Reply,
        MUTED,
    );
    fitted(
        ui,
        &label,
        Rect::from_min_max(
            rect.min + Vec2::new(42., 3.),
            rect.max - Vec2::new(43., 20.),
        ),
        13.,
        "medium",
        BODY,
    );
    let safe_snippet=rich_content::mask_spoilers(snippet);
    fitted(
        ui,
        &safe_snippet,
        Rect::from_min_max(
            rect.min + Vec2::new(42., 22.),
            rect.max - Vec2::new(43., 3.),
        ),
        12.,
        "regular",
        MUTED,
    );
    if at_icon(
        ui,
        Rect::from_min_size(rect.right_top() + Vec2::new(-36., 6.), Vec2::splat(28.)),
        Glyph::Close,
        "Cancelar resposta",
        !view.pending,
    ) {
        view.controls.reply_to = None;
        view.controls.message_error = None;
        ui.memory_mut(|m| m.request_focus(egui::Id::new("chat-composer")));
    }
    ui.painter().line_segment(
        [
            rect.left_bottom() + Vec2::new(12., 0.),
            rect.right_bottom() - Vec2::new(12., 0.),
        ],
        Stroke::new(1., BORDER),
    );
}
fn conversation(ui: &mut egui::Ui, view: &mut View<'_>, rect: Rect, out: &mut Output) {
    let selected = view
        .state
        .private_channels
        .iter()
        .chain(view.state.guilds.iter().flat_map(|g| &g.channels))
        .find(|c| c.id == view.state.selected_channel);
    let name = selected
        .map(channel_name)
        .unwrap_or_else(|| "Selecione um canal".into());
    let profile_width = if view.dm && view.controls.show_profile && rect.width() >= 1000. {
        310.
    } else if !view.dm && view.controls.show_members && rect.width() >= 680. {
        232.
    } else {
        0.
    };
    let head = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 45.));
    shell_divider(ui,head.left_bottom(),head.right_bottom());
    if view.dm {
        if let Some(user) = selected.and_then(|c| c.recipients.first()) {
            user_avatar(
                ui,
                view,
                user,
                Rect::from_min_size(head.min + Vec2::new(14., 13.), Vec2::splat(19.)),
            );
        }
    } else {
        paint_icon(
            ui.painter(),
            Rect::from_min_size(head.min + Vec2::new(14., 13.), Vec2::splat(19.)),
            Glyph::Hash,
            MUTED,
        );
    }
    let search_visible = head.width() > 700.
        || view.controls.message_search_open
        || message_search::active(&view.controls.message_search,
            &view.controls.message_search_author,view.controls.message_search_attachment);
    let search_width = 220_f32.min((head.width() - 170.).max(120.));
    let mut x = head.right() - 32.;
    if search_visible {
        let search_r = Rect::from_min_size(
            egui::pos2(head.right() - search_width - 11., head.top() + 8.),
            Vec2::new(search_width, 28.),
        );
        child_ui(ui, "message-search", search_r, |ui| {
            search_field(
                ui,
                &mut view.controls.message_search,
                "Buscar ...",
                ui.available_width(),
                Some(egui::Id::new("chat-message-search")),
            )
            .1
            .on_hover_text(
                "Buscar nas mensagens carregadas (Ctrl+F). Esc limpa e volta ao rascunho.",
            );
        });
        x = head.right() - search_width - 38.;
    } else {
        if at_icon(
            ui,
            Rect::from_min_size(egui::pos2(x, head.top() + 7.), Vec2::new(28., 30.)),
            Glyph::Search,
            "Buscar nesta conversa (Ctrl+F)",
            true,
        ) {
            view.controls.message_search_open = true;
            ui.memory_mut(|m| m.request_focus(egui::Id::new("chat-message-search")));
        }
        x -= 37.;
    }
    if x >= head.left() + 110. {
        let pin_rect = Rect::from_min_size(egui::pos2(x, head.top() + 7.), Vec2::new(28., 30.));
        view.controls.pins_anchor = Some(pin_rect);
        if view.controls.pins_open {
            ui.painter().rect_filled(pin_rect, 5, SELECTED);
        }
        if at_icon(
            ui,
            pin_rect,
            Glyph::Pin,
            "Mensagens fixadas",
            view.state.channel_permissions(&view.state.selected_channel).actions.read_pins.is_allowed(),
        ) {
            view.controls.pins_open = !view.controls.pins_open;
            if view.controls.pins_open {
                out.action = Some(Action::Pins(None));
            }
        }
        x -= 37.;
    }
    for (g, label) in [
        (
            Glyph::Members,
            if view.dm {
                "Mostrar perfil"
            } else {
                "Mostrar participantes"
            },
        ),
    ] {
        if x < head.left() + 220. {
            break;
        }
        let r = Rect::from_min_size(egui::pos2(x, head.top() + 7.), Vec2::new(28., 30.));
        if at_icon(ui, r, g, label, true) {
            if view.dm {
                if rect.width() < 1000. {
                    view.controls.guild_profile=None;view.controls.profile_open = true;
                } else {
                    view.controls.show_profile = !view.controls.show_profile;
                }
            } else {
                if rect.width()<680.{view.controls.members_open=true;}else{view.controls.show_members = !view.controls.show_members;}
            }
        }
        x -= 37.;
    }
    // Measure title space after reserving every visible control. Compact
    // headers otherwise let a long channel name paint beneath pin/member icons.
    fitted(
        ui,
        &name,
        Rect::from_min_max(
            head.min + Vec2::new(42., 0.),
            egui::pos2((x + 29.).max(head.left() + 58.), head.bottom()),
        ),
        16.,
        "semibold",
        TEXT,
    );
    let body = Rect::from_min_max(
        egui::pos2(rect.left(), head.bottom()),
        egui::pos2(rect.right() - profile_width, rect.bottom()),
    );
    if profile_width > 0. {
        let r = Rect::from_min_max(egui::pos2(body.right(), head.bottom()), rect.max);
        if view.dm {
            profile(ui, view, r);
        } else {
            ui.painter().rect_filled(r,0.,Color32::from_rgb(32,32,36));
            child_ui(ui,"guild-members",r.shrink2(Vec2::new(12.,10.)),|ui|{guild_members(ui,view);});
        }
        // Keep the member/profile region distinct from the reading surface
        // at every DPR, using the same physical-pixel divider as the shell.
        shell_divider(ui,egui::pos2(body.right(),head.bottom()),
            egui::pos2(body.right(),rect.bottom()));
    }
    let action_error = view.controls.message_error.filter(|error| {
        view.controls.edit_message.is_none()
            && view.controls.delete_message.is_none()
            && view.controls.reaction_picker.is_none()
            && *error != view.status
    });
    let status_h = if view.status.is_empty() && action_error.is_none() {
        0.
    } else {
        48.
    };
    let reply_h = if view
        .controls
        .reply_to
        .as_ref()
        .is_some_and(|(channel, _)| channel == &view.state.selected_channel)
    {
        44.
    } else {
        0.
    };
    let reply_deleted = view
        .controls
        .reply_to
        .as_ref()
        .is_some_and(|(channel, id)| message_deleted(view.state, channel, id));
    let access=view.state.channel_permissions(&view.state.selected_channel).actions;
    let can_send = !view.parent_modal_open && view.controls.channel_admin.is_none() && !view.pending && !view.state.selected_channel.is_empty() && !reply_deleted && access.send.is_allowed();
    let can_attach=!view.parent_modal_open && view.controls.channel_admin.is_none()
        && !view.pending && reply_h==0. && access.attach.is_allowed();
    let tools=if body.width()-16.>=700. {116.}else{78.};
    let text_width=composer_text_width(body.width(),tools);
    let editor_font=font(16.,"regular");
    let input_h=ui.painter().layout(view.composer.clone(),editor_font.clone(),BODY,text_width).size().y.clamp(30.,110.);
    let line_h=ui.fonts_mut(|f|f.row_height(&editor_font));
    let composer = Rect::from_min_max(
        egui::pos2(body.left() + 8., body.bottom() - COMPOSER_BOTTOM_INSET - input_h - 28. - status_h - reply_h),
        egui::pos2(body.right() - 8., body.bottom() - COMPOSER_BOTTOM_INSET),
    );
    out.composer = composer;
    ui.painter().rect_filled(composer, 8, INPUT);
    ui.painter().rect_stroke(
        composer,
        8,
        // REA / Discord Web, 2026-10-21: ~4% neutral-light border over
        // #222327, composited to RGB(39,40,44). Keep the existing 1pt stroke.
        Stroke::new(1., Color32::from_rgb(39, 40, 44)),
        egui::StrokeKind::Inside,
    );
    if reply_h > 0. {
        composer_reply_ui(
            ui,
            view,
            Rect::from_min_size(composer.min, Vec2::new(composer.width(), reply_h)),
        );
    }
    let input_top = composer.top() + reply_h;
    let text_top=composer_text_top(input_top,input_h,line_h);
    let action_top=composer_action_top(input_top,input_h);
    let add = Rect::from_min_size(
        egui::pos2(composer.left() + 8., action_top - 1.),
        Vec2::new(30., 32.),
    );
    if at_icon(
        ui,
        add,
        Glyph::Plus,
        if reply_h > 0. {
            "Anexos em respostas ainda indisponíveis"
        } else {
            "Adicionar anexo e mais opções"
        },
        can_attach,
    ) {
        let is_open = view
            .controls
            .quick_menu
            .is_some_and(|m| m.kind == crate::modal_ui::Menu::Composer);
        view.controls.quick_menu = if is_open {
            None
        } else {
            Some(crate::modal_ui::OpenMenu {
                kind: crate::modal_ui::Menu::Composer,
                anchor: add,
                sub: 0,
            })
        };
    }
    child_ui(
        ui,
        "composer-input",
        Rect::from_min_max(
            egui::pos2(composer.left() + 50., text_top),
            egui::pos2(composer.right() - tools, text_top + input_h),
        ),
        |ui| {
            let composer_id = egui::Id::new("chat-composer");
            if !can_send {ui.memory_mut(|m|m.surrender_focus(composer_id));}
            if view.controls.resume_composer && !view.pending && !view.parent_modal_open {
                // A pending send disables TextEdit and surrenders its focus. Restore
                // it on completion only if the user has not focused another control.
                if ui.memory(|m| m.focused().is_none() || m.has_focus(composer_id)) {
                    ui.memory_mut(|m| m.request_focus(composer_id));
                }
                view.controls.resume_composer = false;
            }
            let focused=ui.memory(|m|m.has_focus(composer_id));
            if !focused {view.controls.composer_ime_active=false;}
            let submit=!view.parent_modal_open&&can_send&&view.controls.composer_emoji.is_none()&&focused
                &&ui.input_mut(|i|consume_send_enter(i,&mut view.controls.composer_ime_active));
            let response = ui
                .add_enabled_ui(can_send, |ui| {
                    egui::ScrollArea::vertical().id_salt("composer-lines").max_height(input_h).auto_shrink([false,false]).show(ui,|ui|{
                    let output=egui::TextEdit::multiline(view.composer)
                            .id(composer_id)
                            .font(editor_font.clone())
                            .desired_width(text_width)
                            .desired_rows(1)
                            .return_key(egui::KeyboardShortcut::new(egui::Modifiers::SHIFT,egui::Key::Enter))
                            .char_limit(COMPOSER_LIMIT)
                            .frame(egui::Frame::new())
                            .hint_text(if access.send==discord_native_egui::permissions::Decision::Denied {
                                "Envio não permitido neste canal".to_owned()
                            }else if access.send==discord_native_egui::permissions::Decision::Unknown {
                                "Permissões ainda não recebidas".to_owned()
                            }else if view.dm {
                                format!("Conversar com {name}")
                            } else {
                                format!("Conversar em #{name}")
                            }).show(ui);
                    if let Some(range)=output.cursor_range {view.controls.composer_cursor=Some((range.primary.index.into(),range.secondary.index.into()));}
                    output.response
                    }).inner
                })
                .inner;
            if submit {
                if !view.composer.trim().is_empty() {
                    out.action = Some(Action::Send);
                    view.controls.resume_composer = true;
                }
                response.request_focus();
            }
        },
    );
    let r = Rect::from_min_size(
        egui::pos2(composer.right() - 40., action_top),
        Vec2::splat(30.),
    );
    if !view.composer.trim().is_empty() {
        if at_icon(
            ui,
            r,
            Glyph::Send,
            if reply_h > 0. {
                "Enviar resposta"
            } else {
                "Enviar mensagem"
            },
            can_send,
        ) {
            out.action = Some(Action::Send);
        }
    }
    let emoji_button=r.translate(Vec2::new(-35.,0.));
    if at_icon(ui,emoji_button,Glyph::Smile,"Inserir emoji",can_send) {
        view.controls.composer_emoji=if view.controls.composer_emoji.is_some(){None}else{Some(emoji_button)};
    }
    if tools>100.&&at_icon(ui,r.translate(Vec2::new(-70.,0.)),Glyph::File,"Enviar uma foto ou arquivo",can_attach){out.action=Some(Action::Attach);}
    if !view.status.is_empty() || action_error.is_some() {
        child_ui(
            ui,
            "wrapped-session-status",
            Rect::from_min_max(
                egui::pos2(composer.left() + 12., input_top + input_h + 24.),
                composer.max - Vec2::new(12., 4.),
            ),
            |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("message-feedback-scroll")
                    .show(ui, |ui| {
                        if let Some(error) = action_error {
                            ui.add(
                                egui::Label::new(text(error, 13., "regular", DANGER))
                                    .wrap()
                                    .selectable(true),
                            );
                        }
                        if !view.status.is_empty() {
                            ui.add(
                                egui::Label::new(text(view.status, 12., "regular", MUTED))
                                    .wrap()
                                    .selectable(true),
                            );
                        }
                    });
            },
        );
    }
    let search_open=view.controls.message_search_open
        ||message_search::active(&view.controls.message_search,
            &view.controls.message_search_author,view.controls.message_search_attachment);
    // Reserve room for the virtualized reader even with a multiline draft,
    // active reply and session-status banner on a 780x400 viewport.
    let available_reader=(composer.top()-8.-body.top()).max(0.);
    let search_height=if search_open {(available_reader-48.).clamp(0.,112.)} else {0.};
    if search_open {
        let panel=Rect::from_min_size(body.min,Vec2::new(body.width(),search_height));
        ui.painter().rect_filled(panel,0,MAIN);
        ui.painter().line_segment([panel.left_bottom(),panel.right_bottom()],Stroke::new(1.,BORDER));
        message_search_panel(ui,view,panel);
    } else {
        view.controls.search_results.clear();
    }
    let timeline_rect = Rect::from_min_max(
        egui::pos2(body.left(),body.top()+search_height),
        egui::pos2(body.right(), composer.top() - 8.));
    out.timeline = timeline_rect;
    timeline(ui, view, timeline_rect, out);
}
fn shortcuts_overlay(ui: &mut egui::Ui, view: &mut View<'_>) {
    let width = 440_f32.min((ui.ctx().content_rect().width() - 32.).max(1.));
    let mut close = false;
    let modal=egui::Modal::new(egui::Id::new("chat-shortcuts"))
        .backdrop_color(Color32::from_black_alpha(184))
        .frame(egui::Frame::new().fill(crate::modal_ui::DIALOG).corner_radius(crate::modal_ui::DIALOG_RADIUS))
        .show(ui.ctx(),|ui| {
            crate::modal_ui::dialog_controls(ui);
            ui.set_width(width);
            close=overlay_header(ui,"Atalhos de teclado",Glyph::Help);
            egui::Frame::new().inner_margin(20).show(ui,|ui| {
                for (action,key) in [("Buscar nesta tela","Ctrl + F"),("Mover entre os controles","Tab"),("Enviar mensagem","Enter"),("Fechar busca ou diálogo","Esc")] {
                    let (row,_) = ui.allocate_exact_size(Vec2::new(ui.available_width(),42.),Sense::hover());
                    fitted(ui,action,Rect::from_min_max(row.min,row.max-Vec2::new(88.,0.)),14.,"regular",BODY);
                    let cap=Rect::from_center_size(row.right_center()-Vec2::new(38.,0.),Vec2::new(76.,26.));
                    ui.painter().rect_filled(cap,5,INPUT);
                    ui.painter().text(cap.center(),egui::Align2::CENTER_CENTER,key,font(13.,"medium"),TEXT);
                }
                ui.add_space(16.);
                ui.add(egui::Label::new(text("Clique com o botão direito em uma mensagem para copiar o texto, ler ou fixar.",14.,"regular",MUTED)).wrap());
            });
        });
    if close || modal.should_close() {
        view.controls.shortcuts_open = false;
    }
}

/// Enter can confirm a candidate while an input method is composing. Preserve
/// IME events for TextEdit and suppress send in the frame of a commit too.
fn consume_send_enter(input:&mut egui::InputState,ime_active:&mut bool)->bool {
    let was_composing=*ime_active;
    let mut saw_ime=false;
    for event in &input.events {
        if let egui::Event::Ime(ime)=event {
            saw_ime=true;
            // A canceled composition may emit empty Preedit without Commit.
            *ime_active=matches!(ime,egui::ImeEvent::Preedit{text,..} if !text.is_empty());
        }
    }
    if was_composing||saw_ime||*ime_active{return false;}
    let mut pressed=false;
    input.events.retain(|event|{
        let send=matches!(event,egui::Event::Key{key:egui::Key::Enter,pressed:true,modifiers,..}
            if *modifiers==egui::Modifiers::NONE);
        pressed|=send;!send
    });
    pressed
}

fn insert_composer_text(text:&mut String,selection:Option<(usize,usize)>,value:&str)->Option<usize> {
    let count=text.chars().count();
    let (a,b)=selection.unwrap_or((count,count));
    let start=a.min(b).min(count);let end=a.max(b).min(count);
    let inserted=value.chars().count();
    if count-(end-start)+inserted>COMPOSER_LIMIT{return None;}
    let byte=|index|text.char_indices().nth(index).map_or(text.len(),|(byte,_)|byte);
    text.replace_range(byte(start)..byte(end),value);Some(start+inserted)
}

fn composer_emoji_ui(ui:&mut egui::Ui,view:&mut View<'_>) {
    let Some(anchor)=view.controls.composer_emoji else{return;};
    if view.pending||view.state.selected_channel.is_empty(){view.controls.composer_emoji=None;return;}
    let bounds=ui.ctx().content_rect();let width=280_f32.min(bounds.width()-24.);
    let pos=egui::pos2((anchor.right()-width).clamp(bounds.left()+8.,(bounds.right()-width-8.).max(bounds.left()+8.)),(anchor.top()-238.).max(bounds.top()+36.));
    let mut close=false;
    let area=egui::Area::new(egui::Id::new("composer-emoji-picker")).order(egui::Order::Foreground).fixed_pos(pos).show(ui.ctx(),|ui|{
        egui::Frame::new().fill(SIDE).stroke(Stroke::new(1.,BORDER)).corner_radius(8).inner_margin(12).show(ui,|ui|{
            ui.set_width(width-24.);
            let (header,_)=ui.allocate_exact_size(Vec2::new(ui.available_width(),28.),Sense::hover());
            fitted(ui,"Emojis comuns",header.shrink2(Vec2::new(0.,4.)),16.,"semibold",TEXT);
            close=at_icon(ui,Rect::from_min_size(header.right_top()-Vec2::new(24.,0.),Vec2::splat(24.)),Glyph::Close,"Fechar emojis",true);
            ui.add_space(6.);
            egui::Grid::new("composer-emoji-choices").spacing(Vec2::splat(4.)).show(ui,|ui|{
                for (index,(emoji,label)) in COMMON_EMOJIS.iter().enumerate() {
                    let response=ui.push_id(index,|ui|ui.add_sized(Vec2::splat(38.),egui::Button::new("").fill(Color32::TRANSPARENT).stroke(Stroke::NONE).corner_radius(6))).inner;
                    let ink=response.rect.shrink(4.);
                    let mut galley=ui.painter().layout_no_wrap((*emoji).into(),font(24.,"regular"),TEXT);
                    if galley.size().x>ink.width(){galley=ui.painter().layout_no_wrap((*emoji).into(),font((24.*ink.width()/galley.size().x).max(8.),"regular"),TEXT);}
                    ui.painter().with_clip_rect(ink).galley(ink.center()-galley.size()*0.5,galley,TEXT);
                    response.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::Button,true,format!("Inserir {label}")));
                    if response.on_hover_text(*label).clicked() {
                        if let Some(cursor)=insert_composer_text(view.composer,view.controls.composer_cursor,emoji) {
                            view.controls.composer_cursor=Some((cursor,cursor));
                            let mut state=egui::TextEdit::load_state(ui.ctx(),egui::Id::new("chat-composer")).unwrap_or_default();
                            state.cursor.set_char_range(Some(egui::text::CCursorRange::one(egui::text::CCursor::new(cursor))));
                            state.store(ui.ctx(),egui::Id::new("chat-composer"));
                            ui.memory_mut(|m|m.request_focus(egui::Id::new("chat-composer")));
                            view.controls.message_error=None;close=true;
                        }else{view.controls.message_error=Some("O emoji excede o limite de 2.000 caracteres da mensagem.");}
                    }
                    if (index+1)%6==0{ui.end_row();}
                }
            });
        });
    });
    let outside=ui.input(|i|i.pointer.any_pressed()&&i.pointer.interact_pos().is_some_and(|p|!area.response.rect.contains(p)&&!anchor.contains(p)));
    if close||outside{
        view.controls.composer_emoji=None;
        // Deliberately closing this composer-owned picker returns to typing;
        // an outside pointer click is free to choose its own focus target.
        if close {ui.memory_mut(|m|m.request_focus(egui::Id::new("chat-composer")));}
    }
}
fn message_reader(ui: &mut egui::Ui, view: &mut View<'_>) {
    let Some(id) = view.controls.open_message.clone() else {
        return;
    };
    let width = 640_f32.min((ui.ctx().content_rect().width() - 32.).max(1.));
    let height = (ui.ctx().content_rect().height() - 216.).max(80.);
    let mut close = false;
    let modal = egui::Modal::new(egui::Id::new("chat-message-reader"))
        .backdrop_color(Color32::from_black_alpha(184))
        .frame(egui::Frame::new().fill(crate::modal_ui::DIALOG).corner_radius(crate::modal_ui::DIALOG_RADIUS))
        .show(ui.ctx(), |ui| {
            crate::modal_ui::dialog_controls(ui);
            ui.set_width(width);
            close = overlay_header(ui, "Mensagem completa", Glyph::Message);
            egui::Frame::new().inner_margin(20).show(ui, |ui| {
                let permissions=view.state.channel_permissions(&view.state.selected_channel).actions;
                let allowed=retained_content_allowed(view.state.permissions_suspended,view.demo,view.state.locally_authenticated,
                    view.controls.history_ready,permissions.view.is_allowed(),permissions.read_pins.is_allowed());
                if let Some(msg)=allowed.then(||retained_message(view.state,&view.state.selected_channel,&id)).flatten() {
                    egui::ScrollArea::vertical()
                        .id_salt(("reader-scroll", &id))
                        .max_height(height)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let (picture, _) =
                                    ui.allocate_exact_size(Vec2::splat(40.), Sense::hover());
                                user_avatar(ui, view, &msg.author, picture);
                                ui.vertical(|ui| {
                                    ui.add(
                                        egui::Label::new(text(
                                            user_name(&msg.author),
                                            16.,
                                            "semibold",
                                            TEXT,
                                        ))
                                        .wrap(),
                                    );
                                    ui.label(text(
                                        format!(
                                            "{} · {}",
                                            date_text(&msg.timestamp),
                                            msg.timestamp.get(11..16).unwrap_or("")
                                        ),
                                        12.,
                                        "regular",
                                        MUTED,
                                    ));
                                });
                            });
                            ui.add_space(16.);
                            reply_preview_ui(ui,view,msg);
                            if view.controls.edit_message.as_ref().is_some_and(|d|d.channel==msg.channel_id&&d.message==msg.id){inline_editor(ui,view,msg);}
                            else{message_content_ui(ui,view,msg);}
                            for embed in &msg.embeds {
                                embed_ui(ui, embed);
                            }
                            forwarded_content_ui(ui,view,msg);
            attachment_ui(ui, view, &msg.id, &msg.attachments);
                            reaction_chips(ui,view,msg);
                        });
                    ui.add_space(16.);
                    let pinned = msg.pinned
                        || (view.state.pins.channel == view.state.selected_channel
                            && !view.state.pins.stale
                            && view
                                .state
                                .pins
                                .page
                                .items
                                .iter()
                                .any(|p| p.message.id == msg.id));
                    ui.horizontal_wrapped(|ui| {
                        if shell_button(
                            ui,
                            if pinned {
                                "Desafixar mensagem"
                            } else {
                                "Fixar mensagem"
                            },
                            !view.state.pins.loading && view.state.channel_permissions(&msg.channel_id).actions.pin_messages.is_allowed(),
                            false,
                        )
                        .clicked()
                        {
                            view.controls.pin_action = Some((msg.id.clone(), !pinned));
                        }
                        if shell_button(ui,"Responder",can_message_action(view),false).clicked(){begin_reply(ui,view,msg);close=true;}
                        if shell_button(ui,"Encaminhar",can_forward_message(view,msg),false).clicked(){view.controls.forward_message=Some(msg.id.clone());close=true;}
                        let (more,_)=egui::containers::menu::MenuButton::from_button(egui::Button::new(text("Mais ações",14.,"medium",TEXT)).fill(SELECTED).stroke(Stroke::NONE).corner_radius(8).min_size(Vec2::new(0.,32.))).ui(ui,|ui|{
                            if message_menu_contents(ui,view,msg){ui.close();}
                        });
                        more.on_hover_text("Editar, reagir, copiar ou excluir esta mensagem");
                        if shell_button(ui, "Concluir", true, true).clicked() {
                            close = true;
                        }
                    });
                } else {
                    ui.add(
                        egui::Label::new(text(
                            "Esta mensagem não está mais disponível nesta conversa.",
                            16.,
                            "regular",
                            MUTED,
                        ))
                        .wrap(),
                    );
                    ui.add_space(16.);
                    if view.controls.edit_message.as_ref().is_some_and(|d|d.channel==view.state.selected_channel&&d.message==id){
                        ui.add(egui::Label::new(text("Seu rascunho de edição foi preservado, mas a mensagem não pode mais ser alterada.",14.,"regular",MUTED)).wrap());
                        if shell_button(ui,"Cancelar edição",!view.pending,false).clicked(){cancel_edit(ui,view);close=true;}
                    }
                    if shell_button(ui, "Fechar", true, false).clicked() {
                        close = true;
                    }
                }
            });
        });
    if close || modal.should_close() {
        view.controls.open_message = None;
    }
}
fn pins_panel(ui: &mut egui::Ui, view: &mut View<'_>, out: &mut Output) {
    let mut open = true;
    let pins = &view.state.pins;
    let current = pins.channel == view.state.selected_channel;
    let bounds = ui.ctx().content_rect().shrink(8.);
    let width = 420_f32.min(bounds.width());
    let anchor = view.controls.pins_anchor.unwrap_or(Rect::from_min_size(
        bounds.right_top() + Vec2::new(-32., 48.),
        Vec2::splat(24.),
    ));
    let desired_height = if pins.page.items.is_empty() {
        387_f32
    } else {
        500_f32
    };
    let height = desired_height.min((bounds.bottom() - anchor.bottom() - 8.).max(120.));
    let pos = egui::pos2(
        (anchor.right() - width).clamp(bounds.left(), (bounds.right() - width).max(bounds.left())),
        (anchor.bottom() + 8.).min(bounds.bottom() - height),
    );
    let response=egui::Area::new(egui::Id::new("channel-pins"))
        .order(egui::Order::Foreground).fixed_pos(pos).movable(false)
        .show(ui.ctx(),|ui| {
        egui::Frame::new().fill(crate::modal_ui::SURFACE).corner_radius(12)
            .shadow(egui::epaint::Shadow{offset:[0,12],blur:24,spread:0,color:Color32::from_black_alpha(61)})
            .show(ui,|ui| {
            ui.set_width(width);
            ui.set_height(height);
            let header=Rect::from_min_size(ui.cursor().min,Vec2::new(width,57.));
            paint_icon(ui.painter(),Rect::from_min_size(header.min+Vec2::new(16.,16.),Vec2::splat(24.)),Glyph::Pin,TEXT);
            ui.painter().text(header.min+Vec2::new(48.,28.),egui::Align2::LEFT_CENTER,"Mensagens fixadas",font(16.,"semibold"),Color32::WHITE);
            if at_icon(ui,Rect::from_min_size(header.right_top()+Vec2::new(-40.,12.),Vec2::splat(32.)),Glyph::Close,"Fechar mensagens fixadas",true){open=false;}
            ui.painter().line_segment([header.left_bottom(),header.right_bottom()],Stroke::new(1.,BORDER));
            ui.allocate_rect(header,Sense::hover());
            egui::Frame::new().inner_margin(16).show(ui,|ui| {
            if !current||pins.stale||pins.error.is_some()||pins.loading {
            ui.horizontal_wrapped(|ui| {
                if shell_button(ui,"Atualizar",!pins.loading,false).clicked(){out.action=Some(Action::Pins(None));}
                if pins.loading {ui.label(text("Carregando…",12.,"regular",MUTED));}
                if pins.stale&&current {ui.label(text("Lista alterada · atualize para conferir",12.,"regular",MUTED));}
            });ui.add_space(12.);
            }
            if let Some(error)=pins.error.filter(|_|current) {
                ui.add(egui::Label::new(text(error,13.,"regular",Color32::from_rgb(255,135,145))).wrap().selectable(true));
                ui.add_space(8.);
            }
            if !current {ui.label(text("Atualize para consultar os fixados desta conversa.",14.,"regular",MUTED));return;}
            let permissions=view.state.channel_permissions(&view.state.selected_channel).actions;
            if !retained_content_allowed(view.state.permissions_suspended,view.demo,view.state.locally_authenticated,view.controls.history_ready,
                permissions.view.is_allowed(),permissions.read_pins.is_allowed()) {
                view.controls.spoilers.clear();
                ui.label(text("Mensagens ocultas: leitura do canal sem confirmação.",13.,"regular",MUTED));
                return;
            }
            if pins.page.items.is_empty()&&!pins.loading&&pins.error.is_none()&&!pins.stale {
                ui.add_space(20.);
                let (art,_)=ui.allocate_exact_size(Vec2::new(ui.available_width(),100.),Sense::hover());
                ui.painter().circle_filled(art.center(),44.,crate::modal_ui::BODY);
                paint_icon(ui.painter(),Rect::from_center_size(art.center(),Vec2::splat(40.)),Glyph::Pin,MUTED);
                ui.vertical_centered(|ui| {
                    ui.label(text("Nenhuma mensagem fixada.",16.,"semibold",TEXT));
                    ui.add_space(8.);
                    ui.add(egui::Label::new(text("Guarde as mensagens importantes aqui.\nUse o menu de uma mensagem para fixá-la.",13.,"regular",MUTED)).wrap());
                });
            }
            if current&&(pins.stale||pins.error.is_some())&&!pins.page.items.is_empty() {
                ui.label(text("Mostrando a última lista recebida. Atualize para conferir as alterações.",12.,"regular",MUTED));ui.add_space(8.);
            }
            if current&&pins.stale&&pins.page.items.is_empty()&&!pins.loading {
                ui.add(egui::Label::new(text("A lista mudou. Atualize para conferir os fixados.",14.,"regular",MUTED)).wrap());
            }
            let footer=if pins.page.has_more {36.}else{0.};
            egui::ScrollArea::vertical().id_salt(("pins",&pins.channel))
                .max_height((ui.available_height()-footer).max(60.)).show(ui,|ui| {
                for pin in &pins.page.items {
                    let msg=&pin.message;
                    ui.push_id(&msg.id,|ui| {
                        egui::Frame::new().inner_margin(egui::Margin::symmetric(0,12)).show(ui,|ui| {
                            ui.horizontal(|ui| {
                                let (r,_)=ui.allocate_exact_size(Vec2::splat(28.),Sense::hover());
                                user_avatar(ui,view,&msg.author,r);
                                ui.vertical(|ui| {
                                    ui.add(egui::Label::new(text(user_name(&msg.author),16.,"semibold",TEXT)).truncate());
                                    ui.label(text(date_text(&msg.timestamp),11.,"regular",MUTED));
                                });
                            });ui.add_space(8.);
                            reply_preview_ui(ui,view,msg);
                            let mut preview=rich_job(&rich_content::mask_spoilers(&msg.content),14.,BODY);
                            preview.wrap.max_rows=4;preview.wrap.overflow_character=Some('…');
                            ui.add(egui::Label::new(preview).wrap());
                            reaction_chips(ui,view,msg);
                            if !msg.attachments.is_empty()||!msg.embeds.is_empty(){ui.label(text("Inclui mídia ou conteúdo incorporado",12.,"regular",MUTED));}
                            ui.add_space(8.);
                            ui.horizontal_wrapped(|ui| {
                                if shell_button(ui,"Ler mensagem completa",true,false).clicked(){view.controls.open_message=Some(msg.id.clone());}
                                if shell_button(ui,"Desafixar",!pins.loading&&view.state.channel_permissions(&msg.channel_id).actions.pin_messages.is_allowed(),false).clicked(){view.controls.pin_action=Some((msg.id.clone(),false));}
                            });
                        });
                        ui.painter().line_segment([ui.cursor().min,ui.cursor().min+Vec2::new(ui.available_width(),0.)],Stroke::new(1.,BORDER));
                    });
                }
            });
                if pins.page.has_more {
                    if let Some(last)=pins.page.items.last() {
                        if shell_button(ui,"Mais antigas",!pins.loading,false).clicked(){out.action=Some(Action::Pins(Some(last.pinned_at.clone())));}
                    }
                }

            });
        });
    });
    let outside = ui.input(|i| {
        i.pointer.any_click()
            && i.pointer
                .interact_pos()
                .is_some_and(|p| !response.response.rect.contains(p) && !anchor.contains(p))
    });
    let escape = ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
    if !open || outside || escape {
        view.controls.pins_open = false;
    }
}
/// Discord-style framed name field with a type prefix and a real keyboard
/// focusable TextEdit. The frame remains visible regardless of theme defaults.
fn admin_name_input(ui:&mut egui::Ui,draft:&mut ChannelAdminDraft,pending:bool) {
    let frame=egui::Frame::new().fill(crate::modal_ui::FIELD).corner_radius(crate::modal_ui::CONTROL_RADIUS)
        .stroke(Stroke::new(1.,crate::modal_ui::STROKE))
        .inner_margin(egui::Margin::symmetric(10,5)).show(ui,|ui|{
            ui.horizontal(|ui|{
                ui.spacing_mut().item_spacing.x=8.;
                let (icon_rect,_)=ui.allocate_exact_size(Vec2::splat(18.),Sense::hover());
                paint_icon(ui.painter(),icon_rect,if draft.kind==2{Glyph::Speaker}else{Glyph::Hash},MUTED);
                ui.add_enabled(!pending&&!draft.accepted,egui::TextEdit::singleline(&mut draft.name)
                    .char_limit(100).desired_width((ui.available_width()-4.).max(36.))
                    .frame(egui::Frame::NONE).min_size(Vec2::new(0.,25.))
                    .hint_text(if draft.kind==4{"nova-categoria"}else{"novo-canal"})
                    .id_salt(("channel-admin-name",&draft.channel))).has_focus()
            }).inner
        });
    if ui.is_rect_visible(frame.response.rect){
        let reduce=ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
        let t=if reduce{f32::from(frame.inner)}else{ui.ctx().animate_bool_with_time(
            ui.id().with(("channel-admin-focus",&draft.channel)),frame.inner,0.13)};
        if t>0. {
            ui.painter().rect_stroke(frame.response.rect,crate::modal_ui::CONTROL_RADIUS,
                Stroke::new(1.5,ACCENT.gamma_multiply(t)),egui::StrokeKind::Inside);
        }
    }
}
fn channel_admin_ui(ui:&mut egui::Ui,view:&mut View<'_>,out:&mut Output) {
    let Some(mut draft)=view.controls.channel_admin.take() else{return;};
    if draft.account!=view.state.user.id {return;}
    let editing=draft.channel.is_some();
    if draft.channel.as_ref().is_some_and(|id|!view.state.guilds.iter().any(|g|
        g.id==draft.guild&&!g.unavailable&&g.channels.iter().any(|c|
            &c.id==id&&c.kind==draft.kind&&c.guild_id.as_deref()==Some(draft.guild.as_str())))) {return;}
    let screen=ui.ctx().content_rect();
    // Creation is a compact dialog. Editing is the Discord-style settings
    // surface with a left navigation column and scrollable overview.
    let width=if editing {(screen.width()-24.).max(220.)}
        else {396_f32.min((screen.width()-56.).max(220.))};
    let id=egui::Id::new(("channel-admin",&draft.account,&draft.guild,&draft.channel));
    let mut close=false;
    let pending=draft.pending.is_some();
    // A pending mutation must keep its confirmation/status visible. Navigating
    // into unsupported tabs would otherwise hide both outcome and recovery.
    if pending{view.controls.admin_settings_tab=0;}
    let guild=view.state.guilds.iter().find(|g|g.id==draft.guild);
    let guild_name=guild.map(|g|g.name.as_str()).unwrap_or("Servidor indisponível");
    let dialog_height=if editing{(screen.height()-24.).max(120.)}
        else{530_f32.min((screen.height()-56.).max(120.))};
    let modal=egui::Modal::new(id)
        .area(egui::Modal::default_area(id).default_size(Vec2::new(width,dialog_height)))
        .frame(crate::modal_ui::dialog_frame(editing))
        .show(ui.ctx(),|ui| {
            crate::modal_ui::dialog_controls(ui);
            ui.set_width(width);
            ui.spacing_mut().item_spacing.y=6.;
            ui.spacing_mut().interact_size.y=34.;
            if editing {
                let side=if width<650.{120.}else{174.};
                let gap=if width<650.{8.}else{24.};
                let content_width=(width-side-gap-28.).max(140.).min(560.);
                let left_margin=((width-side-gap-content_width-28.)/2.).max(0.);
                ui.horizontal_top(|ui| {
                    ui.add_space(left_margin);
                    ui.vertical(|ui| {
                        ui.set_width(side);
                        ui.add_space(22.);
                        ui.label(text(guild_name,12.,"semibold",MUTED));
                        ui.label(text(&draft.original,12.,"regular",BODY));
                        ui.add_space(14.);
                        for (index,label) in ["Visão geral","Permissões","Convites","Integrações"].iter().enumerate() {
                            let selected=view.controls.admin_settings_tab==index as u8;
                            let item=ui.add_enabled_ui(!pending,|ui|crate::modal_ui::side_tab(ui,label,selected,side-4.)).inner;
                            if item.clicked(){view.controls.admin_settings_tab=index as u8;}
                        }
                        ui.separator();
                        ui.add_enabled(false,egui::Button::new(text("Excluir canal",14.,"medium",DANGER)).frame(false))
                            .on_disabled_hover_text("Exclusão de canal ainda não disponível.");
                    });
                    ui.add_space(gap);
                    ui.vertical(|ui| {
                        ui.set_width(content_width);
                        ui.horizontal(|ui| {
                            ui.label(text(["Visão geral","Permissões","Convites","Integrações"][view.controls.admin_settings_tab.min(3) as usize],18.,"semibold",TEXT));
                            ui.with_layout(egui::Layout::right_to_left(Align::Center),|ui| {
                                if icon_button(ui,Glyph::Close,"Fechar (Esc)",!pending,false).clicked(){close=true;}
                            });
                        });
                        ui.separator();
                        if view.controls.admin_settings_tab!=0 {
                            ui.add_space(20.);
                            ui.label(text("Esta seção ainda não está disponível neste cliente.",14.,"regular",MUTED));
                            ui.label(text("As opções não serão alteradas sem suporte e confirmação do servidor.",13.,"regular",MUTED));
                        } else {
                            // Keep field selectors reachable in a compact
                            // window; reserve extra footer space only when an
                            // error or receipt needs an additional status row.
                            let reserved=if draft.error.is_some(){270.}
                                else if pending||draft.accepted{235.}else{210.};
                            egui::ScrollArea::vertical().id_salt(("channel-settings-scroll",&draft.channel))
                                .max_height((screen.height()-reserved).max(100.)).show(ui,|ui| {
                                ui.set_width(content_width-8.);
                                let before=draft.name.clone();
                                ui.add_space(18.);
                                ui.label(text("Nome do canal",13.,"semibold",BODY));
                                let lock_name=pending||draft.setting.chosen.is_some()||draft.kind==5;
                                admin_name_input(ui,&mut draft,lock_name);
                                if draft.name!=before{draft.confirmed=false;draft.setting=ChannelSettingDraft::default();draft.error=None;}
                                channel_setting_controls(ui,&mut draft,guild,view.demo,pending);
                                if matches!(draft.kind,0|5) {
                                    ui.add_space(18.);
                                    ui.label(text("As demais opções de conteúdo continuam indisponíveis.",12.,"regular",MUTED));
                                    ui.add_space(12.);
                                    ui.label(text("Visibilidade do conteúdo",13.,"semibold",BODY));
                                    for (title,desc) in [
                                        ("Padrão","O conteúdo do canal fica visível normalmente."),
                                        ("Canal de spoiler","Esconde o conteúdo até a pessoa escolher visualizar."),
                                        ("Canal com restrição de idade","Exige confirmação de idade na plataforma.")
                                    ] {
                                        ui.add_enabled(false,egui::RadioButton::new(title=="Padrão",text(title,13.,"regular",BODY)));
                                        ui.label(text(desc,11.,"regular",MUTED));
                                        ui.add_space(9.);
                                    }
                                } else {
                                    ui.add_space(18.);
                                    ui.label(text(if draft.kind==2{"Configurações de voz"}else{"Configurações da categoria"},13.,"semibold",BODY));
                                    ui.label(text("Opções não listadas ainda dependem do cliente oficial.",12.,"regular",MUTED));
                                }
                                ui.add_space(6.);
                                ui.label(text("Uma alteração por envio. Permissões, categoria e outras opções não são alteradas.",12.,"regular",MUTED));
                            });
                        }
                        if view.controls.admin_settings_tab==0 {
                            admin_confirmation(ui,view,&mut draft,true,&mut close,out);
                        }
                    });
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(text("Criar canal",20.,"semibold",TEXT));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center),|ui| {
                        if icon_button(ui,Glyph::Close,"Fechar",!pending,false).clicked(){close=true;}
                    });
                });
                ui.label(crate::modal_ui::text(format!("em {guild_name}"),13.,false).color(crate::modal_ui::TEXT_SECONDARY));
                ui.add_space(12.);
                let compact=screen.height()<560.;
                let max_body=(screen.height()-if compact{320.}else{240.}).max(72.);
                egui::ScrollArea::vertical().id_salt("channel-admin-create-body").max_height(max_body).show(ui,|ui| {
                    ui.set_width(width-4.);
                    let before=(draft.kind,draft.name.clone(),draft.parent.clone());
                    ui.add_enabled_ui(!pending&&!draft.accepted,|ui| {
                        ui.label(text("Tipo de canal",13.,"semibold",BODY));
                        for (kind,glyph,label,description) in [
                            (0,Glyph::Hash,"Texto","Envie mensagens, imagens, GIFs, emojis, opiniões e piadas"),
                            (2,Glyph::Speaker,"Voz","Passe tempo com a turma com voz e áudio"),
                            (15,Glyph::Message,"Fórum","Crie um espaço para discussões organizadas")
                        ] {
                            let selected=draft.kind==kind;
                            let card=egui::Frame::new()
                                .fill(if selected{crate::modal_ui::SURFACE}else{crate::modal_ui::DIALOG})
                                .corner_radius(8)
                                .stroke(Stroke::new(1.,crate::modal_ui::STROKE))
                                .inner_margin(egui::Margin::symmetric(10,7)).show(ui,|ui|{
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    if ui.add_enabled(kind!=15,egui::RadioButton::new(selected,""))
                                        .on_disabled_hover_text("Fóruns ainda não podem ser criados por este cliente.")
                                        .clicked(){draft.kind=kind;}
                                    let (r,_)=ui.allocate_exact_size(Vec2::splat(19.),Sense::hover());
                                    paint_icon(ui.painter(),r,glyph,if kind==15{MUTED}else{BODY});
                                    ui.vertical(|ui| {
                                        let response=ui.add_enabled(kind!=15,egui::Label::new(text(label,14.,"medium",BODY)).sense(Sense::click()));
                                        if response.clicked(){draft.kind=kind;}
                                        ui.add(egui::Label::new(text(description,11.,"regular",MUTED)).wrap());
                                    });
                                });
                            });
                            // The visible card is the click target too. Child
                            // radio/text clicks set the same idempotent choice.
                            let enabled=kind!=15&&ui.is_enabled();
                            let card_click=ui.interact(card.response.rect,
                                ui.id().with(("channel-kind-card",&draft.guild,kind)),
                                if enabled{Sense::click()}else{Sense::hover()});
                            card_click.widget_info(||egui::WidgetInfo::labeled(
                                egui::WidgetType::Button,enabled,label));
                            let keyboard=card_click.has_focus()&&ui.input(|i|
                                i.key_pressed(egui::Key::Enter)||i.key_pressed(egui::Key::Space));
                            if enabled&&(card_click.clicked()||keyboard){draft.kind=kind;}
                            if ui.is_rect_visible(card.response.rect){
                                let t=f32::from(selected);
                                if t>0. {
                                    ui.painter().rect_stroke(card.response.rect,8,
                                        Stroke::new(1.5,ACCENT.gamma_multiply(t)),egui::StrokeKind::Inside);
                                }
                                if card_click.has_focus(){
                                    ui.painter().rect_stroke(card.response.rect,8,
                                        Stroke::new(1.5,Color32::from_rgb(166,181,255)),
                                        egui::StrokeKind::Inside);
                                }
                            }
                            ui.add_space(5.);
                        }
                        if !compact {
                            ui.add_space(6.);
                            ui.label(text("Nome do canal",13.,"semibold",BODY));
                            admin_name_input(ui,&mut draft,pending);
                        }
                        ui.add_space(5.);
                        egui::CollapsingHeader::new(text("Opções avançadas",12.,"medium",MUTED))
                            .default_open(false).show(ui,|ui|{
                            if ui.radio_value(&mut draft.kind,4,"Criar categoria").clicked(){draft.parent=None;}
                            if draft.kind==4{draft.parent=None;}
                            if draft.kind!=4 {
                                let categories=guild.map(|g|g.channels.as_slice()).unwrap_or(&[]);
                                let selected=draft.parent.as_ref().and_then(|id|categories.iter().find(|c|&c.id==id))
                                    .map(|c|c.name.as_str()).unwrap_or("Sem categoria");
                                ui.label(text("Categoria",12.,"semibold",BODY));
                                egui::ComboBox::from_id_salt("channel-admin-parent").selected_text(selected)
                                    .width(ui.available_width()).show_ui(ui,|ui| {
                                        ui.selectable_value(&mut draft.parent,None,"Sem categoria");
                                        for c in categories.iter().filter(|c|c.kind==4){
                                            ui.selectable_value(&mut draft.parent,Some(c.id.clone()),&c.name);
                                        }
                                    });
                            }
                        });
                        ui.add_space(9.);
                        ui.horizontal(|ui| {
                            ui.label(text("🔒 Canal privado",13.,"medium",BODY));
                            ui.with_layout(egui::Layout::right_to_left(Align::Center),|ui|{
                                let mut private=false;
                                ui.add_enabled(false,egui::Checkbox::new(&mut private,""))
                                    .on_disabled_hover_text("A criação de canal privado ainda não tem configuração segura de permissões.");
                            });
                        });
                        ui.add(egui::Label::new(text("Somente membros e cargos selecionados poderão visualizar. Configuração de permissões ainda indisponível.",11.,"regular",MUTED)).wrap());
                    });
                    if before!=(draft.kind,draft.name.clone(),draft.parent.clone()){
                        draft.confirmed=false;draft.error=None;
                    }
                });
                if compact {
                    ui.add_space(6.);
                    ui.label(text("Nome do canal",13.,"semibold",BODY));
                    admin_name_input(ui,&mut draft,pending);
                }
                admin_confirmation(ui,view,&mut draft,false,&mut close,out);
            }
        });
    if pending||(!close&&!modal.should_close()) {view.controls.channel_admin=Some(draft);}
}

fn channel_setting_controls(ui:&mut egui::Ui,draft:&mut ChannelAdminDraft,
    guild:Option<&discord_native_egui::model::Guild>,demo:bool,pending:bool){
    use discord_native_egui::channel_settings::Setting;
    let scroll_key=ui.id().with(("channel-setting-field-visibility",&draft.account,&draft.channel));
    let current=guild.and_then(|g|g.channels.iter().find(|c|Some(&c.id)==draft.channel.as_ref()));
    let editing=!pending&&!draft.accepted;
    let kind=draft.kind;
    ui.add_space(12.);
    ui.label(text("Configurações do canal",14.,"semibold",BODY));
    ui.label(text("Escolha um campo. Apenas um campo será alterado por confirmação.",11.,"regular",MUTED));
    ui.horizontal_wrapped(|ui|{
        let mut choose=|title:&str,setting:Setting|{
            let active=draft.setting.chosen.as_ref()
                .is_some_and(|value|std::mem::discriminant(value)==std::mem::discriminant(&setting));
            if crate::modal_ui::action(ui,title,editing,if active{
                crate::modal_ui::ActionKind::Primary
            }else{crate::modal_ui::ActionKind::Secondary},0.).clicked()&&!active{
                draft.setting=ChannelSettingDraft{chosen:Some(setting),..Default::default()};
                draft.confirmed=false;draft.error=None;
            }
        };
        if matches!(kind,0|5){
            choose("Editar tópico",Setting::Topic(current.and_then(|c|c.topic.clone())));
        }
        if matches!(kind,0|2){
            choose("Modo lento",Setting::Slowmode(current.and_then(|c|c.rate_limit_per_user).unwrap_or(0)));
        }
        if kind==2{
            let observed=current.and_then(|c|c.bitrate);
            if observed.is_none_or(|b|(8000..=96000).contains(&b)){
                choose("Bitrate",Setting::Bitrate(observed.unwrap_or(64000)));
            }
            choose("Limite de usuários",Setting::UserLimit(current.and_then(|c|c.user_limit).unwrap_or(0).min(99)));
            if observed.is_some_and(|b|!(8000..=96000).contains(&b)){
                ui.label("Bitrate atual fora do limite local. Edite pelo cliente oficial.");
            }
        }
    });
    if let Some(selected)=draft.setting.chosen.as_mut(){
        let selected_type=match selected{
            Setting::Topic(_)=>1u8,Setting::Slowmode(_)=>2,Setting::Bitrate(_)=>3,Setting::UserLimit(_)=>4,
        };
        let first_selected_frame=ui.ctx().data_mut(|data|{
            let previous=data.get_temp::<u8>(scroll_key).unwrap_or(0);
            data.insert_temp(scroll_key,selected_type);
            previous!=selected_type
        });
        let unknown=current.is_some_and(|c|match selected{
            Setting::Topic(_)=>c.topic.is_none(),
            Setting::Slowmode(_)=>c.rate_limit_per_user.is_none(),
            Setting::Bitrate(_)=>c.bitrate.is_none(),
            Setting::UserLimit(_)=>c.user_limit.is_none(),
        });
        if unknown{ui.label("Valor atual não informado. Confira o campo antes de confirmar.");}
        let fields=ui.add_enabled_ui(editing,|ui|{
            match selected {
                Setting::Topic(topic)=>{
                    ui.label("Tópico (até 1024 caracteres; vazio remove o tópico)");
                    let mut value=topic.clone().unwrap_or_default();
                    if ui.add(egui::TextEdit::multiline(&mut value).desired_rows(3)
                        .char_limit(1024).desired_width(f32::INFINITY)).changed(){
                        *topic=if value.is_empty(){None}else{Some(value)};
                        draft.setting.confirmed=false;draft.error=None;
                    }
                },
                Setting::Slowmode(value)=>{
                    ui.label("Intervalo entre mensagens (segundos; 0 desativa)");
                    if ui.add(egui::DragValue::new(value).range(0..=21600)).changed(){draft.setting.confirmed=false;draft.error=None;}
                },
                Setting::Bitrate(value)=>{
                    ui.label("Bitrate de áudio (8.000–96.000 bits/s)");
                    if ui.add(egui::DragValue::new(value).range(8000..=96000).speed(1000)).changed(){draft.setting.confirmed=false;draft.error=None;}
                },
                Setting::UserLimit(value)=>{
                    ui.label("Limite de participantes (0 = sem limite; máximo 99)");
                    if ui.add(egui::DragValue::new(value).range(0..=99)).changed(){draft.setting.confirmed=false;draft.error=None;}
                },
            }
        });
        // The editor lives inside a bounded scroll body on 780×400 windows.
        // Scroll into view once when its type changes, leaving subsequent
        // manual scrolling entirely under the user's control.
        if first_selected_frame{
            ui.scroll_to_rect(fields.response.rect,Some(Align::BOTTOM));
        }
        if current.is_none(){ui.label("Canal indisponível: salvar será bloqueado.");}
        else if demo{ui.small("A demonstração permite editar os campos sem enviar pedidos.");}
    }else{
        ui.ctx().data_mut(|data|data.insert_temp(scroll_key,0u8));
    }
}

fn admin_confirmation(ui:&mut egui::Ui,view:&View<'_>,draft:&mut ChannelAdminDraft,editing:bool,close:&mut bool,out:&mut Output) {
    let pending=draft.pending.is_some();
    if editing && let Some(setting)=draft.setting_operation(){
        let decision=setting.decision(view.state);
        let pending=draft.pending.is_some();
        ui.add_space(8.);
        if !decision.is_allowed(){
            ui.label(text(if !setting.validate(){"Valor inválido para este tipo de canal."}
                else if decision==discord_native_egui::permissions::Decision::Denied
                {"Você não possui a permissão Gerenciar canais."}
                else{"Permissões e dados do canal ainda não recebidos."},12.,"regular",MUTED));
        }
        if view.demo{ui.label("Prévia offline. Nenhuma configuração será enviada.");}
        if draft.accepted{ui.label("Pedido aceito. Aguardando atualização recebida do servidor.");}
        else{ui.add_enabled(!pending,egui::Checkbox::new(&mut draft.setting.confirmed,"Confirmo esta configuração para este servidor."));}
        if let Some(error)=draft.error{ui.label(text(error,12.,"regular",DANGER));}
        let enabled=setting.validate()&&decision.is_allowed()&&draft.setting.confirmed
            &&!pending&&!draft.accepted&&!view.demo&&!view.pending;
        ui.horizontal(|ui|{
            if crate::modal_ui::action(ui,if pending{"Enviando…"}else{"Salvar configuração"},enabled,crate::modal_ui::ActionKind::Primary,0.).clicked(){
                draft.error=None;out.action=Some(Action::ChannelSetting(setting));
            }
            if crate::modal_ui::action(ui,"Voltar ao nome",!pending,crate::modal_ui::ActionKind::Secondary,0.).clicked(){
                draft.setting=ChannelSettingDraft::default();draft.error=None;
            }
            if crate::modal_ui::action(ui,if draft.accepted{"Fechar"}else{"Cancelar"},!pending,crate::modal_ui::ActionKind::Secondary,0.).clicked(){*close=true;}
        });
        return;
    }
    let operation=draft.operation();
    let decision=operation.decision(view.state);
    if !decision.is_allowed() {
        ui.add_space(6.);
        ui.add(egui::Label::new(text(if !operation.validate(){
            "Preencha um nome de 1 a 100 caracteres, sem espaços nas pontas."
        }else if decision==discord_native_egui::permissions::Decision::Denied{
            "Você não possui a permissão Gerenciar canais."
        }else{"As permissões do servidor ainda não foram recebidas."},12.,"regular",MUTED)).wrap());
    }
    if view.demo {ui.label(text("Prévia offline: não altera servidores.",12.,"regular",MUTED));}
    if draft.accepted {
        ui.label(text("Pedido aceito. Aguardando os eventos do servidor.",13.,"medium",BODY));
    } else {
        ui.add_space(9.);
        ui.add_enabled(!pending,egui::Checkbox::new(&mut draft.confirmed,if editing{
            "Confirmo a alteração do nome neste servidor."
        } else {
            "Confirmo a criação do canal neste servidor."
        }));
    }
    if let Some(error)=draft.error{ui.label(text(error,12.,"regular",DANGER));}
    ui.add_space(12.);
    ui.horizontal(|ui| {
        let enabled=operation.validate()&&(!editing||draft.name!=draft.original)
            &&decision.is_allowed()&&draft.confirmed&&!pending&&!draft.accepted&&!view.demo&&!view.pending;
        if !editing {
            let available=ui.available_width();
            if crate::modal_ui::action(ui,"Cancelar",!pending,crate::modal_ui::ActionKind::Secondary,available*0.47).clicked(){*close=true;}
            if crate::modal_ui::action(ui,if pending{"Enviando…"}else{"Criar canal"},enabled,crate::modal_ui::ActionKind::Primary,available*0.47).clicked(){
                draft.error=None;out.action=Some(Action::ChannelAdmin(operation));
            }
        } else {
            if crate::modal_ui::action(ui,if pending{"Enviando…"}else{"Salvar nome"},enabled,crate::modal_ui::ActionKind::Primary,0.).clicked(){draft.error=None;out.action=Some(Action::ChannelAdmin(operation));}
            if crate::modal_ui::action(ui,if draft.accepted{"Fechar"}else{"Cancelar"},!pending,crate::modal_ui::ActionKind::Secondary,0.).clicked(){*close=true;}
        }
    });
}

/// Reserve a player above the conversation, always retaining space for chat.
fn native_video_regions(content: Rect, preferred: f32) -> (Rect, Rect) {
    let maximum=(content.height()-164.).max(0.);
    let desired=if preferred.is_finite() && preferred>0. {preferred} else {content.height()*0.45};
    let height=desired.clamp(110_f32.min(maximum),maximum);
    let player=Rect::from_min_size(content.min,egui::vec2(content.width(),height));
    let chat=Rect::from_min_max(egui::pos2(content.left(),(player.bottom()+4.).min(content.bottom())),content.max);
    (player,chat)
}

/// Expanded voice-room presentation. It never produces network traffic from
/// participant tiles; voice state and capture authority remain in Core.
fn voice_stage(ui: &mut egui::Ui, view: &mut View<'_>, area: Rect, channel: &str, out: &mut Output) {
    const INK: Color32 = Color32::from_rgb(230, 231, 234);
    let bg = Color32::from_rgb(0, 0, 0);
    ui.painter().rect_filled(area, 0., bg);
    let room = view.state.private_channels.iter()
        .chain(view.state.guilds.iter().flat_map(|g| &g.channels))
        .find(|c| c.id == channel)
        .map(channel_name).unwrap_or_else(|| "Chat de voz".into());
    let top = Rect::from_min_size(area.min + Vec2::new(12., 8.), Vec2::new(300., 30.));
    paint_icon(ui.painter(), Rect::from_min_size(top.min, Vec2::splat(20.)), Glyph::Speaker,
        Color32::from_rgb(164, 166, 175));
    fitted(ui, &room, Rect::from_min_size(top.min + Vec2::new(26., 0.), Vec2::new(255., 28.)),
        14., "medium", INK);

    let mut participants: Vec<(User, bool)> = view.state.voice_participants.iter()
        .filter(|p| p.channel_id == channel
            && p.guild_id == view.state.voice.as_ref().and_then(|v| v.guild_id.clone()))
        .map(|p| {
            let mut user = p.user.clone();
            if let Some(nick) = &p.nick { user.global_name = Some(nick.clone()); }
            (user, p.muted() || p.deafened())
        })
        .take(16).collect();
    if !participants.iter().any(|(u, _)| u.id == view.state.user.id) {
        let own_muted = view.controls.audio_preview.settings.muted
            || view.controls.audio_preview.settings.deafened;
        participants.insert(0, (view.state.user.clone(), own_muted));
    }
    if view.demo && view.controls.reference_fixture {
        // In the synthetic fixture the same known participant data drives the
        // tiles; do not invent a camera feed or a remote stream.
        participants.truncate(2);
    }
    let count = participants.len().max(1);
    let columns = if count == 1 { 1 } else if count <= 4 { 2 } else { 3 };
    let rows = count.div_ceil(columns);
    let gap = 7.;
    let max_width = (area.width() - 24.).max(140.)
        .min(if view.controls.voice_stage_expanded { 2100. } else { 1430. });
    let available_height = (area.height() - 175.).max(120.);
    let card_width = ((max_width - (columns - 1) as f32 * gap) / columns as f32)
        .min(((available_height / rows as f32 - gap) * 16. / 9.).max(110.));
    let card_height = card_width * 9. / 16.;
    let grid_width = columns as f32 * card_width + (columns - 1) as f32 * gap;
    let grid_height = rows as f32 * card_height + (rows - 1) as f32 * gap;
    let grid_top = (area.center().y - grid_height * 0.5 - 46.)
        .max(area.top() + 45.);
    // Discord aligns its room tiles to the content edge rather than
    // centering their fixed max-width inside ultra-wide monitors.
    let grid_left = area.left() + 8.;
    for (index, (person, muted)) in participants.iter().enumerate() {
        let x = grid_left + (index % columns) as f32 * (card_width + gap);
        let y = grid_top + (index / columns) as f32 * (card_height + gap);
        let card = Rect::from_min_size(egui::pos2(x, y), Vec2::new(card_width, card_height));
        let palette = [
            Color32::from_rgb(180, 139, 89), Color32::from_rgb(101, 26, 28),
            Color32::from_rgb(73, 86, 115), Color32::from_rgb(68, 114, 98),
        ];
        ui.painter().rect_filled(card, 6., palette[index % palette.len()]);
        let avatar_size = (card_height * 0.18).clamp(32., 70.);
        let avatar = Rect::from_center_size(card.center(), Vec2::splat(avatar_size));
        user_avatar(ui, view, person, avatar);
        speech_ring(ui, avatar, !*muted
            && speech_active(view, channel, person));
        let label_width = (user_name(person).chars().count() as f32 * 7. + if *muted { 39. } else { 16. })
            .clamp(65., (card_width - 18.).max(65.));
        let plate = Rect::from_min_size(card.left_bottom() + Vec2::new(10., -37.),
            Vec2::new(label_width, 27.));
        ui.painter().rect_filled(plate, 6., Color32::from_black_alpha(165));
        if *muted {
            let r = Rect::from_center_size(plate.min + Vec2::new(14., 13.), Vec2::splat(15.));
            paint_icon(ui.painter(), r, Glyph::Mic, INK);
            ui.painter().line_segment(
                [r.left_bottom(), r.right_top()],
                Stroke::new(2., Color32::from_rgb(199, 78, 82)));
        }
        let text_left = if *muted { 26. } else { 8. };
        fitted(ui, user_name(person), Rect::from_min_size(
            plate.min + Vec2::new(text_left, 1.), Vec2::new(label_width - text_left - 5., 24.)),
            12., "medium", INK);
    }

    // Compact bottom toolbar: real microphone/share/disconnect, explanatory
    // hover-only affordances for not-yet-verified video/activities/soundboard.
    let button_y = (area.bottom() - 58.).max(grid_top + grid_height + 10.);
    let toolbar_width = 300.;
    let left = grid_left + grid_width * 0.5 - toolbar_width * 0.5;
    let mic = Rect::from_min_size(egui::pos2(left, button_y), Vec2::new(58., 40.));
    let disabled_voice = !view.controls.audio_preview.enabled;
    let muted = view.controls.audio_preview.settings.muted
        || view.controls.audio_preview.settings.deafened;
    ui.painter().rect_filled(mic, 10., Color32::from_rgb(29, 29, 34));
    if muted {
        ui.painter().rect_filled(Rect::from_min_size(mic.min, Vec2::new(40., 40.)),
            9., Color32::from_rgba_unmultiplied(210, 45, 57, 35));
    }
    let mic_icon = Rect::from_center_size(mic.min + Vec2::new(20., 20.), Vec2::splat(20.));
    paint_icon(ui.painter(), mic_icon, Glyph::Mic,
        if muted { Color32::from_rgb(218, 62, 68) } else { INK });
    if muted {
        ui.painter().line_segment([mic_icon.left_bottom(), mic_icon.right_top()],
            Stroke::new(2., Color32::from_rgb(218, 62, 68)));
    }
    paint_icon(ui.painter(), Rect::from_center_size(
        mic.min + Vec2::new(49., 20.), Vec2::splat(13.)),
        Glyph::Chevron, if muted { Color32::from_rgb(218, 62, 68) } else { INK });
    let mic_response = ui.add_enabled_ui(!disabled_voice, |ui| {
        ui.interact(Rect::from_min_size(mic.min, Vec2::new(40., 40.)),
            ui.id().with("voice-stage-mic"), Sense::click())
    }).inner;
    if mic_response.clicked() {
        view.controls.audio_preview.settings.muted = !view.controls.audio_preview.settings.muted;
        if !view.controls.audio_preview.settings.muted {
            view.controls.audio_preview.settings.deafened = false;
        }
    }
    ui.interact(Rect::from_min_size(mic.min + Vec2::new(40., 0.), Vec2::new(18., 40.)),
        ui.id().with("voice-stage-audio-options"), Sense::hover())
        .on_hover_text("Use a seta do microfone no dock para escolher o dispositivo");

    let share = Rect::from_min_size(egui::pos2(left + 64., button_y), Vec2::new(40., 40.));
    ui.painter().rect_filled(share, 9., Color32::from_rgb(29, 29, 34));
    paint_icon(ui.painter(), share.shrink(10.),
        if view.controls.share.phase == SharePhase::Capturing { Glyph::ScreenStop }
        else { Glyph::Screen }, INK);
    let share_control = share_control(&share_facts(view));
    let share_resp = ui.add_enabled_ui(share_control.enabled(), |ui| {
        ui.interact(share, ui.id().with("voice-stage-share"), Sense::click())
    }).inner;
    let share_resp = if share_control.enabled() {
        share_resp.on_hover_text(share_control.label())
    } else {
        share_resp.on_disabled_hover_text(share_control.caption())
    };
    if share_resp.clicked() {
        if let Some(stop) = share_control.intent() {
            out.action = Some(if stop { Action::StopShare(channel.to_owned()) }
                else { Action::ShareScreen(channel.to_owned()) });
        }
    }
    let cluster = Rect::from_min_size(egui::pos2(left + 112., button_y), Vec2::new(112., 40.));
    ui.painter().rect_filled(cluster, 9., Color32::from_rgb(29, 29, 34));
    for (index, g, text) in [
        (0, Glyph::Sparkles, "Atividades indisponíveis"),
        (1, Glyph::Music, "Efeitos de som indisponíveis"),
        (2, Glyph::Dots, "Mais opções indisponíveis"),
    ] {
        let hit = Rect::from_min_size(
            cluster.min + Vec2::new(4. + index as f32 * 36., 3.), Vec2::new(35., 34.));
        paint_icon(ui.painter(), hit.shrink(8.), g, INK);
        ui.interact(hit, ui.id().with(("voice-stage-inert", index)), Sense::hover())
            .on_hover_text(text);
    }
    let leave = Rect::from_min_size(egui::pos2(left + 235., button_y), Vec2::new(56., 40.));
    ui.painter().rect_filled(leave, 10., Color32::from_rgb(212, 39, 54));
    let phone = egui::Image::new((
        "bytes://voice-dock-hangup.svg",
        include_bytes!("../assets/ui/voice-dock-hangup.svg").as_slice(),
    ));
    if let Ok(egui::load::TexturePoll::Ready { texture }) =
        phone.load_for_size(ui.ctx(), Vec2::splat(21.))
    {
        let mut mesh = egui::Mesh::with_texture(texture.id);
        mesh.add_rect_with_uv(Rect::from_center_size(leave.center(), Vec2::splat(21.)),
            Rect::from_min_max(Pos2::ZERO, egui::pos2(1., 1.)), Color32::WHITE);
        ui.painter().add(egui::Shape::mesh(mesh));
    }
    if ui.interact(leave, ui.id().with("voice-stage-disconnect"), Sense::click())
        .on_hover_text("Desconectar voz").clicked() {
        view.controls.voice_stage_channel = None;
        out.action = Some(Action::LeaveVoice);
    }
    let expand = Rect::from_min_size(
        egui::pos2(grid_left + grid_width - 74., area.bottom() - 50.), Vec2::splat(30.));
    let expanded_color = if view.controls.voice_stage_expanded { GREEN } else { INK };
    for (start, end) in [
        (egui::pos2(5., 12.), egui::pos2(5., 5.)),
        (egui::pos2(5., 5.), egui::pos2(12., 5.)),
        (egui::pos2(18., 12.), egui::pos2(18., 19.)),
        (egui::pos2(18., 19.), egui::pos2(11., 19.)),
    ] {
        ui.painter().line_segment(
            [expand.min + start.to_vec2(), expand.min + end.to_vec2()],
            Stroke::new(1.8, expanded_color));
    }
    if ui.interact(expand, ui.id().with("voice-stage-expand"), Sense::click())
        .on_hover_text("Ampliar ou ajustar a visualização").clicked() {
        view.controls.voice_stage_expanded = !view.controls.voice_stage_expanded;
    }
    let exit = Rect::from_min_size(
        egui::pos2(grid_left + grid_width - 36., area.bottom() - 50.), Vec2::splat(30.));
    paint_icon(ui.painter(), exit.shrink(6.), Glyph::Screen, INK);
    if ui.interact(exit, ui.id().with("voice-stage-close"), Sense::click())
        .on_hover_text("Voltar à conversa").clicked() {
        view.controls.voice_stage_channel = None;
    }
}

pub fn draw(ui: &mut egui::Ui, view: &mut View<'_>) -> Output {
    ui.ctx().data_mut(|d|d.insert_temp(egui::Id::new("chat-reduce-motion"),view.controls.reduce_motion));
    // Sample one bounded visual scene per frame. The signed-in view is only
    // mounted by the parent after authenticated state; demo never claims READY.
    // Only the recent tail can receive a transient highlight. Avoid cloning
    // or scanning the full retained timeline on every interaction frame.
    let recent_start = view.state.messages.len().saturating_sub(8);
    let message_ids: Vec<_> = view.state.messages.iter().skip(recent_start)
        .map(|m|m.id.as_str()).collect();
    let guild_id = if view.dm { "" } else {
        view.state.guilds.get(view.state.selected_guild).map_or("",|g|g.id.as_str())
    };
    let motion = chat_motion::update(ui,chat_motion::Facts{
        account:&view.state.user.id,
        guild:guild_id,
        channel:&view.state.selected_channel,
        direct:view.dm,
        home:view.dm&&view.controls.friends_view,
        authenticated:(!view.demo&&view.state.locally_authenticated&&!view.state.permissions_suspended)
            ||view.controls.entry_motion_preview,
        fetch_success_revision:view.controls.motion_fetch_success_revision,
        loading:view.loading,
        paging:view.controls.history_busy,
        detached:view.state.history_detached,
        following_bottom:view.controls.history_layout.following_bottom,
        searching:message_search::active(&view.controls.message_search,
            &view.controls.message_search_author,view.controls.message_search_attachment),
        message_ids:&message_ids,
        reduce_motion:view.controls.reduce_motion,
    });
    let scope=(view.state.user.id.clone(),view.state.selected_channel.clone());
    if view.controls.composer_scope.as_ref()!=Some(&scope){
        view.controls.composer_scope=Some(scope);view.controls.composer_cursor=None;view.controls.composer_emoji=None;
        view.controls.composer_ime_active=false;
        // A shared TextEdit ID must not carry undo/selection from one channel
        // into another, even when both happen to have identical draft text.
        egui::text_edit::TextEditState::default().store(ui.ctx(),egui::Id::new("chat-composer"));
    }
    let screen = ui.max_rect();
    crate::modal_ui::shell_controls(ui);
    ui.painter().rect_filled(screen, 0, MAIN);
    let title_height = 32.;
    let title = Rect::from_min_size(screen.min, Vec2::new(screen.width(), title_height));
    ui.painter().rect_filled(title, 0, BASE);
    let home = view.dm && view.controls.friends_view;
    if !view.parent_modal_open && !view.pending
        && view.controls.edit_message.is_none()
        && view.controls.history_layout.editing.is_some()
        && ui.memory(|m| m.focused().is_none())
    {
        ui.memory_mut(|m| m.request_focus(egui::Id::new("chat-composer")));
    }

    if !view.parent_modal_open && view.controls.composer_emoji.is_some()&&ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Escape)) {
        view.controls.composer_emoji=None;
        ui.memory_mut(|m|m.request_focus(egui::Id::new("chat-composer")));
    } else if !view.parent_modal_open && view.controls.reaction_picker.is_some()
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
    {
        view.controls.reaction_picker = None;
        view.controls.reaction_anchor = None;
    } else if !view.parent_modal_open && view.controls.message_menu.is_some()
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
    {
        view.controls.message_menu = None;
    } else if !view.parent_modal_open && view.controls.delete_message.is_none()
        && view.controls.image_preview.is_none()
        && view.controls.open_message.is_none()
        && !view.controls.profile_open
        && view.controls.channel_admin.is_none()
        && view.controls.invite_dialog.is_none()
        && !view.controls.members_open
        && !view.controls.shortcuts_open
    {
        if view.controls.quick_menu.is_none() && view.controls.edit_message.is_some()
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            cancel_edit(ui, view);
        } else if view.controls.quick_menu.is_none() && view.controls.reply_to.is_some()
            && !view.pending
            && ui.memory(|m| {
                m.has_focus(egui::Id::new("chat-composer"))
                    || m.had_focus_last_frame(egui::Id::new("chat-composer"))
            })
            && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            view.controls.reply_to = None;
            view.controls.message_error = None;
            ui.memory_mut(|m| m.request_focus(egui::Id::new("chat-composer")));
        }
    }
    if view.controls.edit_message.as_ref().is_some_and(|d| {
        d.channel == view.state.selected_channel
            && retained_message(view.state, &d.channel, &d.message).is_none()
    }) && view.controls.open_message.is_none()
    {
        view.controls.open_message = view
            .controls
            .edit_message
            .as_ref()
            .map(|d| d.message.clone());
    }

    // Let modal_ui::menu consume Escape and restore its original focus;
    // do not close it here before it can run that cleanup.
    let search_id = egui::Id::new("chat-message-search");
    if !view.parent_modal_open && home
        && view.controls.quick_menu.is_none()
        && !view.controls.shortcuts_open
        && view.controls.delete_message.is_none()
        && view.controls.reaction_picker.is_none()
        && view.controls.message_menu.is_none()
        && !view.controls.profile_open
        && view.controls.channel_admin.is_none()
        && view.controls.invite_dialog.is_none()
        && !view.controls.members_open
        && view.controls.open_message.is_none()
        && view.controls.image_preview.is_none()
    {
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
            ui.memory_mut(|m| m.request_focus(egui::Id::new("friends-search")));
        }
        if ui.memory(|m| {
            m.has_focus(egui::Id::new("friends-search"))
                || m.had_focus_last_frame(egui::Id::new("friends-search"))
        }) && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            view.controls.friend_query.clear();
        }
    }
    if !view.parent_modal_open && !home
        && view.controls.quick_menu.is_none()
        && !view.controls.shortcuts_open
        && view.controls.delete_message.is_none()
        && view.controls.reaction_picker.is_none()
        && view.controls.message_menu.is_none()
        && !view.controls.profile_open
        && view.controls.channel_admin.is_none()
        && view.controls.invite_dialog.is_none()
        && !view.controls.members_open
        && view.controls.open_message.is_none()
        && view.controls.image_preview.is_none()
    {
        if ui.input_mut(|i| i.consume_key(egui::Modifiers::CTRL, egui::Key::F)) {
            view.controls.message_search_open = true;
            ui.memory_mut(|m| m.request_focus(search_id));
        }
        // egui handles Escape before draw and has already surrendered focus.
        if ui.memory(|m| {
            m.has_focus(search_id) || m.has_focus(egui::Id::new("chat-search-author"))
                || (m.focused().is_none() && m.had_focus_last_frame(search_id))
                || ((view.controls.message_search_open
                    || message_search::active(&view.controls.message_search,
                        &view.controls.message_search_author,view.controls.message_search_attachment))
                    && !m.has_focus(egui::Id::new("chat-composer")))
        }) && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
        {
            let restore=!view.pending&&!view.state.selected_channel.is_empty();
            close_message_search(ui,view.controls,restore);
        }
        if view.controls.message_search_open
            || message_search::active(&view.controls.message_search,
                &view.controls.message_search_author,view.controls.message_search_attachment)
        {
            if ui.input_mut(|i|i.consume_key(egui::Modifiers::SHIFT,egui::Key::F3)){
                view.controls.search_results.step(-1);
            } else if ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::F3)){
                view.controls.search_results.step(1);
            }
            if ui.memory(|m|m.has_focus(search_id)||m.has_focus(egui::Id::new("chat-search-author")))
                && ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Enter)){
                view.controls.search_results.activate();
            }
        }
    }
    let heading = if home {
        "Amigos"
    } else if view.dm {
        "Mensagens diretas"
    } else {
        view.state
            .guilds
            .get(view.state.selected_guild)
            .map(|g| g.name.as_str())
            .unwrap_or("Discord")
    };
    ui.painter().text(
        title.center(),
        egui::Align2::CENTER_CENTER,
        heading,
        font(12., "medium"),
        TEXT,
    );
    ui.painter().text(
        title.min + Vec2::new(8., 5.),
        egui::Align2::LEFT_TOP,
        if view.demo {
            "Prévia offline"
        } else {
            "DiscoFast"
        },
        font(10., "regular"),
        MUTED,
    );
    if at_icon(
        ui,
        Rect::from_min_size(
            egui::pos2(title.right() - 30., title.top()),
            Vec2::new(28., 28.),
        ),
        Glyph::Help,
        "Atalhos de teclado",
        !view.parent_modal_open,
    ) {
        view.controls.shortcuts_open = true;
    }
    // Voice state belongs in its dock. An unsupported-video banner must not
    // displace every channel and timeline whenever the user joins audio.
    let notice_h = 0.;
    let room_open = view.controls.voice_stage_channel.as_deref().is_some_and(|channel|
        view.state.voice.as_ref().and_then(|v| v.channel_id.as_deref()) == Some(channel));
    let sidebar_width = if room_open {
        visible_sidebar_width(view.controls.sidebar_width,screen.width()).min(240.)
    } else {
        visible_sidebar_width(view.controls.sidebar_width,screen.width())
    };
    let boundary = SERVER_RAIL_WIDTH + sidebar_width;
    let voice = view.voice_failure.is_some()
        || (view.demo && view.controls.preview_voice)
        || matches!(
            view.voice_phase,
            AudioSessionPhase::Active
                | AudioSessionPhase::Negotiating
                | AudioSessionPhase::AwaitingKeys { .. }
        );
    let dock_h = if voice { 154. } else { 66. };
    let dock_top = screen.bottom() - dock_h;
    let rail = Rect::from_min_max(
        egui::pos2(screen.left(), title.bottom()),
        egui::pos2(screen.left() + SERVER_RAIL_WIDTH, dock_top),
    );
    let side = Rect::from_min_max(
        egui::pos2(screen.left() + SERVER_RAIL_WIDTH, title.bottom() + notice_h),
        egui::pos2(screen.left() + boundary, screen.bottom()),
    );
    let mut content = Rect::from_min_max(
        egui::pos2(side.right(), title.bottom() + notice_h),
        screen.max,
    );
    let mut out = Output {
        action: None,
        rail,
        sidebar: side,
        timeline: Rect::ZERO,
        composer: Rect::ZERO,
        native_video: None,
    };
    guild_rail(ui, view, rail, &mut out);
    sidebar(ui, view, side, dock_top - 8., &mut out);
    user_dock(
        ui,
        view,
        Rect::from_min_max(
            egui::pos2(0., dock_top),
            egui::pos2(side.right(), screen.bottom()),
        ),
        voice,
        &mut out,
    );
    let resize_rect = Rect::from_min_max(
        egui::pos2(side.right() - 2., side.top()),
        egui::pos2(side.right() + 2., dock_top),
    );
    let resize = ui
        .interact(resize_rect, egui::Id::new("nav-resize"), Sense::drag())
        .on_hover_cursor(egui::CursorIcon::ResizeHorizontal);
    if resize.dragged() {
        if let Some(pointer) = resize.interact_pointer_pos() {
            // A drag must stop at the *visible* maximum, otherwise at zoom
            // 125% it would keep changing a hidden preferred width while the
            // divider appears frozen under the pointer.
            let maximum=visible_sidebar_width(360.,screen.width());
            view.controls.sidebar_width=(pointer.x-SERVER_RAIL_WIDTH).clamp(210.,maximum);
        }
    }
    if view.controls.native_video_active {
        let original=content;
        let (player,chat)=native_video_regions(original,view.controls.native_video_height);
        let splitter=Rect::from_min_max(egui::pos2(player.left(),player.bottom()),
            egui::pos2(player.right(),chat.top()));
        let response=ui.interact(splitter,egui::Id::new("native-video-resize"),Sense::drag())
            .on_hover_cursor(egui::CursorIcon::ResizeVertical);
        if response.dragged() {
            if let Some(pointer)=response.interact_pointer_pos() {
                view.controls.native_video_height=native_video_regions(original,pointer.y-original.top()).0.height();
            }
        }
        ui.painter().rect_filled(splitter,0.,Color32::from_rgb(45,46,52));
        out.native_video=Some(player);
        content=chat;
    }
    let stage_channel = view.controls.voice_stage_channel.as_deref()
        .filter(|channel| view.state.voice.as_ref()
            .and_then(|v| v.channel_id.as_deref()) == Some(*channel))
        .or_else(|| {
            (view.demo && view.controls.voice_stage_channel.is_some()
                && view.controls.preview_voice)
                .then(|| view.controls.voice_stage_channel.as_deref()).flatten()
        })
        .map(str::to_owned);
    if let Some(channel) = stage_channel.filter(|_| !view.controls.native_video_active) {
        out.timeline = content;
        voice_stage(ui, view, content, &channel, &mut out);
    } else if home {
        out.timeline = content;
        friends(ui, view, content, &mut out);
    } else {
        conversation(ui, view, content, &mut out);
    }
    // Paint shell boundaries after panels so their 1-physical-pixel edges
    // remain visible over identical dark surfaces and the footer background.
    shell_divider(ui,egui::pos2(screen.left(),title.bottom()),egui::pos2(screen.right(),title.bottom()));
    shell_divider(ui,egui::pos2(rail.right(),rail.top()),egui::pos2(rail.right(),dock_top));
    shell_divider(ui,egui::pos2(side.right(),side.top()),egui::pos2(side.right(),screen.bottom()));
    // The dock is already a separate rounded, subtly outlined surface
    // (user_dock). A full-width rule across rail + sidebar at its top is a
    // duplicate border absent from the Discord reference.
    chat_motion::navigation(ui,screen,content,&motion);
    if !view.parent_modal_open{guild_menu_ui(ui,view);}
    // Parent modals are rendered after the chat by NativeApp. Keep all chat
    // popups suspended beneath them so their Area handlers cannot consume
    // Escape, move focus or trigger an action behind a confirmation dialog.
    if !view.parent_modal_open {
    if view.controls.pins_open && !home {
        pins_panel(ui, view, &mut out);
    }
    if view.controls.shortcuts_open {
        shortcuts_overlay(ui, view);
    }
    if view.controls.open_message.is_some() {
        message_reader(ui, view);
    }
    if view.controls.members_open {
        members_overlay(ui,view);
    }
    if view.controls.profile_open {
        profile_overlay(ui, view);
    }
    match crate::modal_ui::menu(
        ui.ctx(),
        &mut view.controls.quick_menu,
        &mut view.controls.audio_preview,
    ) {
        crate::modal_ui::MenuAction::Voice => out.action = Some(Action::VoiceSettings),
        crate::modal_ui::MenuAction::Upload => out.action = Some(Action::Attach),
        crate::modal_ui::MenuAction::Audio(action) => out.action = Some(Action::Audio(action)),
        crate::modal_ui::MenuAction::None => {}
    }
    if let Some((id, pinned)) = view.controls.pin_action.take() {
        if view.state.channel_permissions(&view.state.selected_channel).actions.pin_messages.is_allowed(){
            view.controls.pins_open = true;
            out.action = Some(Action::SetPin(id, pinned));
        }
    }
    if !home {
        message_menu_ui(ui, view);
        reaction_picker_ui(ui, view);
        composer_emoji_ui(ui,view);
    }
    if view.controls.delete_message.is_some() {
        delete_message_ui(ui, view);
    }
    if view.controls.channel_admin.is_some() { channel_admin_ui(ui,view,&mut out); }
    if let Some(dialog) = view.controls.invite_dialog.as_mut() {
        match invite_dialog::show(ui.ctx(), dialog,!view.demo&&view.controls.history_ready&&view.state.locally_authenticated&&!view.state.permissions_suspended) {
            Some(invite_dialog::Outcome::Close) => view.controls.invite_dialog = None,
            Some(invite_dialog::Outcome::Preview{request,code})=>out.action=Some(Action::InvitePreview{request,code}),
            Some(invite_dialog::Outcome::OpenExternal(url)) => {
                view.controls.invite_dialog = None;
                // Browser navigation is a direct, explicitly consented UI action.
                // Any joining, authentication or verification stays on the official site.
                ui.ctx().open_url(egui::OpenUrl::new_tab(url));
            }
            None => {}
        }
    }
    if let Some(message)=view.controls.forward_message.take(){
        if !view.pending{out.action=Some(Action::Forward(message));}
    }
    if let Some(action) = view.controls.message_action.take() {
        if !view.pending {
            out.action = Some(Action::Message(action));
        }
    }
    image_preview_ui(ui, view);
    }
    if (view.pending || view.controls.opening_dm)
        && matches!(
            out.action,
            Some(Action::Home | Action::Channel(_) | Action::OpenDm(_))
        )
    {
        out.action = None;
    }
    out
}

/// Called when the authenticated shell is unmounted. A subsequent genuine
/// READY, even for the same user ID, starts a new finite entry sequence.
pub(crate) fn clear_motion(ctx: &egui::Context) {
    chat_motion::clear(ctx);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_player_reserves_chat_and_composer_when_resized() {
        for size in [egui::vec2(780.,400.),egui::vec2(1100.,760.),egui::vec2(1920.,1080.)] {
            for preferred in [0.,110.,5000.,f32::NAN] {
                let mut h=KeyboardHarness::new(size.x);h.size=size;
                h.controls.native_video_active=true;h.controls.native_video_height=preferred;
                h.frame(vec![],false);
                let output=h.frame(vec![],false);
                let player=output.native_video.expect("reserved player");
                assert!(player.height()>=110.);
                assert!(player.right()<=size.x&&player.left()>=output.sidebar.right());
                assert!(player.bottom()<=output.timeline.top());
                assert!(player.bottom()<=output.composer.top());
                assert!(output.composer.bottom()<=size.y+1.);
                h.controls.native_video_active=false;
                assert!(h.frame(vec![],false).native_video.is_none());
            }
        }
    }
    #[test]
    fn forwarded_unverified_mentions_have_literal_fallbacks() {
        assert_eq!(unresolved_mention("123"),"<@123>");
        assert_eq!(unresolved_mention("!123"),"<@!123>");
        assert_eq!(unresolved_mention("&55"),"<@&55>");
        assert_eq!(unresolved_mention("everyone"),"@everyone");
    }
    #[test]
    fn retained_rows_must_hide_when_access_is_unknown_even_without_search() {
        assert!(!retained_content_allowed(false,false,true,true,false,true));
        assert!(!retained_content_allowed(false,false,true,true,true,false));
        assert!(!retained_content_allowed(false,false,true,false,true,true));
        assert!(!retained_content_allowed(false,false,false,true,true,true));
        assert!(retained_content_allowed(false,false,true,true,true,true));
        assert!(retained_content_allowed(false,true,false,false,false,false));
        assert!(!retained_content_allowed(true,true,false,false,false,false));
        assert!(!retained_content_allowed(true,false,true,true,true,true));
    }
    fn admin_harness(width:f32)->KeyboardHarness {
        let mut h=KeyboardHarness::new(width);crate::member_directory_fixture(&mut h.state);
        h.network=true;
        h.state.guilds[0].access.owner_id=h.state.user.id.parse().ok();
        h.controls.channel_admin=Some(ChannelAdminDraft{account:h.state.user.id.clone(),guild:"10".into(),channel:None,kind:0,name:"novo-canal".into(),original:String::new(),parent:None,confirmed:false,pending:None,error:None,accepted:false,setting:ChannelSettingDraft::default()});
        h.frame(vec![],false);h.frame(vec![],false);h
    }
    fn click_admin(h:&mut KeyboardHarness,label:&str)->Option<Action> {
        let pos=h.labels.iter().rev().find(|(s,_)|s==label).unwrap_or_else(||panic!("missing admin label {label}")).1+Vec2::new(4.,5.);
        h.frame(vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}],false);
        h.frame(vec![egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}],false).action
    }
    fn settings_harness(width:f32,height:f32)->KeyboardHarness {
        let mut h=admin_harness(width);h.size.y=height;
        let channel=h.state.guilds[0].channels.iter().find(|c|c.kind==0).unwrap().clone();
        let draft=h.controls.channel_admin.as_mut().unwrap();
        draft.channel=Some(channel.id);draft.kind=0;draft.name=channel.name.clone();draft.original=channel.name;
        h.frame(vec![],false);h.frame(vec![],false);h
    }
    #[test]
    fn channel_setting_clicks_require_confirmation_and_permission_and_block_enter() {
        use discord_native_egui::channel_settings::Setting;
        let mut h=settings_harness(780.,560.);h.composer="Unsent composer".into();
        assert!(click_admin(&mut h,"Modo lento").is_none());h.frame(vec![],false);
        assert!(matches!(h.controls.channel_admin.as_ref().unwrap().setting.chosen,Some(Setting::Slowmode(0))));
        assert!(click_admin(&mut h,"Salvar configuração").is_none());
        assert!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action.is_none());
        assert_eq!(h.composer,"Unsent composer");
        click_admin(&mut h,"Confirmo esta configuração para este servidor.");
        assert!(matches!(click_admin(&mut h,"Salvar configuração"),Some(Action::ChannelSetting(_))));
        h.state.permissions_suspended=true;h.frame(vec![],false);
        assert!(click_admin(&mut h,"Salvar configuração").is_none());
    }
    #[test]
    fn channel_setting_receipt_checks_account_epoch_request_and_edit_without_changing_cache() {
        use discord_native_egui::channel_settings::Setting;
        let mut h=settings_harness(1100.,760.);let before=h.state.guilds[0].channels.clone();
        let draft=h.controls.channel_admin.as_mut().unwrap();
        draft.setting.chosen=Some(Setting::Slowmode(10));draft.setting.epoch=Some(8);draft.pending=Some(3);draft.setting.confirmed=true;
        let edit=draft.setting_operation().unwrap();
        assert!(!draft.complete_setting("other",8,3,&edit,Ok(())));
        assert!(!draft.complete_setting(&h.state.user.id,7,3,&edit,Ok(())));
        assert!(!draft.complete_setting(&h.state.user.id,8,2,&edit,Ok(())));
        let mut other=edit.clone();other.setting=Setting::Slowmode(20);
        assert!(!draft.complete_setting(&h.state.user.id,8,3,&other,Ok(())));
        assert!(draft.complete_setting(&h.state.user.id,8,3,&edit,Err("Synthetic failure")));
        assert!(!draft.setting.confirmed);assert!(!draft.accepted);assert!(draft.setting.epoch.is_none());
        assert_eq!(h.state.guilds[0].channels,before);
    }
    #[test]
    fn channel_setting_footer_remains_visible_on_short_viewport() {
        let mut h=settings_harness(780.,400.);click_admin(&mut h,"Modo lento");
        h.frame(vec![],false);h.frame(vec![],false);
        for label in ["Confirmo esta configuração para este servidor.","Salvar configuração","Voltar ao nome","Cancelar"] {
            let pos=h.labels.iter().rev().find(|(s,_)|s==label).unwrap_or_else(||panic!("missing setting label {label}")).1;
            assert!(pos.y>=0.&&pos.y+18.<h.size.y,"setting footer outside viewport: {label} {pos:?}");
        }
    }

    #[test]
    fn channel_admin_requires_confirmation_and_blocks_composer_shortcuts() {
        let mut h=admin_harness(780.);h.composer="Mensagem sem envio".into();
        assert!(click_admin(&mut h,"Criar canal").is_none());
        assert!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action.is_none());
        assert_eq!(h.composer,"Mensagem sem envio");
        click_admin(&mut h,"Confirmo a criação do canal neste servidor.");
        assert!(h.controls.channel_admin.as_ref().unwrap().confirmed);
        let op=h.controls.channel_admin.as_ref().unwrap().operation();assert_eq!(op.decision(&h.state),discord_native_egui::permissions::Decision::Allowed);
        let positions:Vec<_>=h.labels.iter().filter(|(s,_)|s=="Criar canal").cloned().collect();
        let result=click_admin(&mut h,"Criar canal");assert!(matches!(result,Some(Action::ChannelAdmin(_))),"result {result:?}, labels {positions:?}");
        h.state.permissions_suspended=true;h.frame(vec![],false);assert!(click_admin(&mut h,"Criar canal").is_none());
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);assert!(h.controls.channel_admin.is_none());
    }
    #[test]
    fn channel_admin_ignores_stale_account_request_or_operation_and_never_changes_list() {
        let mut h=admin_harness(1100.);let before=h.state.guilds[0].channels.clone();
        let draft=h.controls.channel_admin.as_mut().unwrap();draft.pending=Some(7);let op=draft.operation();
        assert!(!draft.complete("999",7,&op,Ok(())));assert!(!draft.complete(&h.state.user.id,6,&op,Ok(())));
        let mut other=op.clone();if let discord_native_egui::channel_admin::Operation::Create{name,..}=&mut other{*name="different".into();}
        assert!(!draft.complete(&h.state.user.id,7,&other,Ok(())));
        assert!(draft.complete(&h.state.user.id,7,&op,Err("Falha sintética")));assert!(!draft.accepted);assert_eq!(draft.error,Some("Falha sintética"));
        draft.pending=Some(8);assert!(draft.complete(&h.state.user.id,8,&op,Ok(())));assert!(draft.accepted);
        assert_eq!(h.state.guilds[0].channels,before);
    }
    #[test]
    fn channel_admin_short_window_keeps_action_footer_inside_viewport() {
        let mut h=admin_harness(780.);h.size.y=400.;h.frame(vec![],false);h.frame(vec![],false);
        for label in ["Criar canal","Cancelar","Confirmo a criação do canal neste servidor."] {
            let pos=h.labels.iter().rev().find(|(s,_)|s==label).unwrap().1;
            assert!(pos.y>=0.&&pos.y+20.<h.size.y,"footer outside short window: {label} {pos:?}");
        }
        h.controls.channel_admin.as_mut().unwrap().error=Some("Confira a lista antes de tentar novamente.");
        h.frame(vec![],false);h.frame(vec![],false);
        let pos=h.labels.iter().find(|(s,_)|s=="Confira a lista antes de tentar novamente.").unwrap().1;
        assert!(pos.y>=0.&&pos.y+20.<h.size.y);
    }
    #[test]
    fn channel_admin_edit_has_reachable_name_and_footer_on_short_window() {
        let mut h=admin_harness(780.);
        h.size.y=400.;
        let draft=h.controls.channel_admin.as_mut().unwrap();
        draft.channel=Some("100".into());
        draft.kind=0;
        draft.name="atualizado".into();
        draft.original="geral".into();
        h.frame(vec![],false);h.frame(vec![],false);
        for label in ["Visão geral","Nome do canal","Salvar nome","Cancelar"] {
            let pos=h.labels.iter().find(|(s,_)|s==label)
                .unwrap_or_else(||panic!("missing edit label {label}")).1;
            assert!(pos.y>=0.&&pos.y+18.<h.size.y,"edit field outside viewport: {label} {pos:?}");
        }
    }
    #[test]
    fn channel_admin_pending_and_demo_do_not_submit_and_identity_change_closes_form() {
        let mut h=admin_harness(780.);h.controls.channel_admin.as_mut().unwrap().pending=Some(1);
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);assert!(h.controls.channel_admin.is_some());
        h.controls.channel_admin.as_mut().unwrap().pending=None;h.controls.channel_admin.as_mut().unwrap().confirmed=true;
        h.network=false;h.frame(vec![],false);assert!(click_admin(&mut h,"Criar canal").is_none());
        h.state.user.id="999".into();h.frame(vec![],false);assert!(h.controls.channel_admin.is_none());
    }
    #[test]
    fn unread_badge_and_all_received_status_groups_are_visible_in_the_shell() {
        let mut h=KeyboardHarness::new(1100.);
        crate::member_directory_fixture(&mut h.state);
        h.state.user.id="1".into();
        h.state.social.own_status=discord_native_egui::social::Status::Online;
        h.state.reading.reset("1",serde_json::from_str(r#"{"entries":[{"id":"100","last_message_id":"200","mention_count":187}]}"#).unwrap());
        h.controls.show_members=true;
        h.frame(vec![],false);let output=h.frame(vec![],false);
        let badge=h.labels.iter().find(|(label,pos)|label=="187"&&pos.x<output.rail.right()).expect("server badge must be visible");
        assert!(badge.1.x>output.rail.right()-32.,"badge must stay anchored at the icon's right edge");
        assert!(h.labels.iter().any(|(label,_)|label=="Disponível — 4"));
        assert!(h.labels.iter().any(|(label,_)|label=="Offline — 1"));
        for status in ["Ausente","Não perturbar","Offline"] {
            assert!(h.labels.iter().any(|(label,_)|label==status),"missing received status {status}");
        }
    }
    #[test]
    fn received_members_open_scoped_profile_and_close_on_removal() {
        let mut h=KeyboardHarness::new(1100.);crate::member_directory_fixture(&mut h.state);
        h.controls.show_members=true;h.frame(vec![],false);h.frame(vec![],false);
        assert!(h.labels.iter().any(|(s,_)|s=="Membros — 5"));
        let pos=h.labels.iter().find(|(s,p)|s=="Marina da comunidade"&&p.x>850.).expect("member row").1+Vec2::new(3.,4.);
        h.click(pos);assert_eq!(h.controls.guild_profile,Some(("10".into(),"2".into())));assert!(h.controls.profile_open);
        for _ in 0..4 {h.frame(vec![],false);}
        assert!(h.labels.iter().any(|(s,_)|s=="Cargos no servidor"));assert!(h.labels.iter().any(|(s,_)|s=="Equipe de criação"));
        assert!(h.labels.iter().any(|(s,p)|s=="ID: 2"&&p.y<700.),"profile metadata must fit the desktop viewport");
        assert!(h.labels.iter().any(|(s,_)|s=="Sobre o perfil"));
        h.state.apply_gateway(discord_native_egui::protocol::GatewayEvent::GuildMemberRemoved{guild:"10".into(),user:"2".into()});h.frame(vec![],false);assert!(!h.controls.profile_open);
    }
    #[test]
    fn unknown_presence_remains_accessible_without_repeating_subtitle_in_every_row() {
        let mut h=KeyboardHarness::new(1100.);
        crate::member_directory_fixture(&mut h.state);
        h.controls.show_members=true;
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert!(h.labels.iter().any(|(label,_)|label.starts_with("Presença não recebida —")),
            "unknown presence must remain visible as a group heading");
        assert!(!h.labels.iter().any(|(label,_)|label=="Presença não recebida"),
            "the same unknown status must not repeat below each name");
    }
    #[test]
    fn compact_members_modal_blocks_composer_and_supports_escape() {
        let mut h=KeyboardHarness::new(780.);crate::member_directory_fixture(&mut h.state);
        h.controls.members_open=true;h.composer="Synthetic unsent text".into();h.frame(vec![],false);h.frame(vec![],false);
        assert!(h.labels.iter().any(|(s,_)|s=="Membros — 5"));
        assert!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action.is_none());assert_eq!(h.composer,"Synthetic unsent text");
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);assert!(!h.controls.members_open);
    }
    #[test]
    fn role_colors_remain_readable_on_the_conversation_background() {
        fn lum(c:Color32)->f32 {let lin=|x:u8|{let n=x as f32/255.;if n<=0.04045{n/12.92}else{((n+0.055)/1.055).powf(2.4)}};0.2126*lin(c.r())+0.7152*lin(c.g())+0.0722*lin(c.b())}
        for rgb in [0,0x000010,0xFF0000,0x0000FF,0x101010,0xAACCFF,0xFFFFFF] {for background in [MAIN,SELECTED] {assert!((lum(readable_role_color(rgb))+0.05)/(lum(background)+0.05)>=4.5);}}
    }
    fn message_action_harness(mode:&str)->KeyboardHarness {
        let mut h=KeyboardHarness::new(1100.);
        crate::message_actions_fixture(&mut h.state,&mut h.controls,mode);
        h.composer="Synthetic unsent draft".into();
        h.frame(vec![],false);h.frame(vec![],false);h
    }
    fn click_action_label(h:&mut KeyboardHarness,label:&str,pending:bool)->Option<Action> {
        let pos=h.labels.iter().find(|(text,_)|text==label).unwrap_or_else(||panic!("missing synthetic UI label: {label}")).1+Vec2::new(4.,5.);
        h.frame(vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE}],pending);
        h.frame(vec![egui::Event::PointerButton{pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE}],pending).action
    }
    #[test]
    fn forwarding_menu_uses_explicit_source_type_and_preserves_composer(){
        let mut h=message_action_harness("message-actions");
        assert!(click_action_label(&mut h,"Encaminhar",false).is_none());
        assert_eq!(h.composer,"Synthetic unsent draft");
        h.state.messages.iter_mut().find(|m|m.id=="201").unwrap().interaction.forward_kind=Some(19);
        h.frame(vec![],false);h.frame(vec![],false);
        assert_eq!(click_action_label(&mut h,"Encaminhar",false),Some(Action::Forward("201".into())));
        assert_eq!(h.composer,"Synthetic unsent draft");
    }
    #[test]
    fn forwarded_snapshot_controls_row_identity_and_attachment_lookup(){
        let mut h=message_action_harness("message-actions");
        let message:Message=serde_json::from_value(serde_json::json!({"id":"2901","channel_id":"100","type":0,"author":{"id":"1","username":"Fixture"},"content":"",
            "message_reference":{"type":1,"channel_id":"100","message_id":"200"},
            "message_snapshots":[{"message":{"type":0,"content":"Original snapshot","timestamp":"2026-10-18T00:00:00Z","attachments":[{"id":"900","filename":"fixture.png","size":3,"url":"https://cdn.discordapp.com/attachments/100/900/fixture.png"}]}}]})).unwrap();
        assert!(h.state.push_message(message));let index=h.state.messages.iter().position(|m|m.id=="2901").unwrap();
        let before=message_layout_fingerprint(&h.state,index,false);
        h.state.messages[index].interaction.message_snapshots[0].message.content="Changed rendering fixture".into();
        assert_ne!(before,message_layout_fingerprint(&h.state,index,false));
        assert_eq!(preview_attachment(&h.state,"100","2901","900").unwrap().filename,"fixture.png");
        assert!(preview_attachment(&h.state,"400","2901","900").is_none());
        h.state.messages[index].interaction.message_reference.as_mut().unwrap().kind=0;
        assert!(preview_attachment(&h.state,"100","2901","900").is_none(),"non-forward snapshots cannot become previews");
        assert!(reply_source(&h.state,&h.state.messages[index]).is_none());
    }
    #[test]
    fn message_actions_menu_replies_without_losing_the_composer_or_exposing_foreign_edits() {
        let mut h=message_action_harness("message-actions");
        assert!(h.labels.iter().any(|(s,_)|s=="Editar mensagem"));
        assert!(h.labels.iter().any(|(s,_)|s=="Excluir mensagem"));
        assert!(click_action_label(&mut h,"Responder",false).is_none());
        assert_eq!(h.controls.reply_to,Some(("100".into(),"201".into())));
        assert_eq!(h.composer,"Synthetic unsent draft");
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
        assert!(h.controls.reply_to.is_none());
        assert_eq!(h.composer,"Synthetic unsent draft");
        h.controls.message_menu=Some(MessageMenu{channel:"100".into(),message:"200".into(),anchor:Rect::from_min_size(Pos2::new(900.,400.),Vec2::splat(28.))});
        h.frame(vec![],false);h.frame(vec![],false);
        assert!(!h.labels.iter().any(|(s,_)|s=="Editar mensagem"||s=="Excluir mensagem"));
    }
    #[test]
    fn message_actions_inline_edit_uses_its_draft_and_survives_a_failed_save() {
        let mut h=message_action_harness("message-actions");
        click_action_label(&mut h,"Editar mensagem",false);
        h.controls.edit_message.as_mut().unwrap().content="Synthetic revised text".into();
        h.frame(vec![],false);
        let action=h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action;
        assert_eq!(action,Some(Action::Message(MessageAction::Edit{message:"201".into(),content:"Synthetic revised text".into()})));
        h.controls.message_error=Some("Não foi possível salvar. Tente novamente.");
        h.frame(vec![],false);
        assert_eq!(h.controls.edit_message.as_ref().unwrap().content,"Synthetic revised text");
        assert_eq!(h.composer,"Synthetic unsent draft");
        assert!(h.labels.iter().any(|(s,_)|s.contains("Não foi possível salvar")));
        assert!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],true).action.is_none());
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
        assert!(h.controls.edit_message.is_none());
    }
    #[test]
    fn message_actions_delete_requires_its_confirmation_and_waits_for_result() {
        let mut h=message_action_harness("delete-message");h.size=Vec2::new(780.,400.);
        h.frame(vec![],false);h.frame(vec![],false);
        let action=click_action_label(&mut h,"Excluir",false);
        assert_eq!(action,Some(Action::Message(MessageAction::Delete{message:"201".into()})));
        assert!(h.controls.delete_message.is_some());
        assert!(h.state.messages.iter().any(|m|m.id=="201"));
        h.controls.message_error=Some("Você não tem permissão para esta ação.");h.frame(vec![],true);
        assert!(click_action_label(&mut h,"Excluindo…",true).is_none());
        h.frame(vec![],false);
        assert!(click_action_label(&mut h,"Cancelar",false).is_none());
        assert!(h.controls.delete_message.is_none());
        assert_eq!(h.composer,"Synthetic unsent draft");
    }
    #[test]
    fn message_actions_reaction_chip_toggles_own_reaction_without_an_optimistic_count() {
        let mut h=message_action_harness("reply");
        let action=click_action_label(&mut h,"👍 3",false);
        assert_eq!(action,Some(Action::Message(MessageAction::React{message:"201".into(),emoji:Emoji::unicode("👍"),add:false})));
        assert_eq!(h.state.messages.back().unwrap().interaction.reactions[0].count,3);
        h.frame(vec![],true);
        assert!(click_action_label(&mut h,"👍 3",true).is_none());
    }

    #[test]
    fn solo_local_ring_is_self_only_and_requires_open_unmuted_capture_state() {
        let state = AppState::demo();
        let channel = "103";
        let own = state.user.clone();
        let other = User {
            id: "2002".into(),
            username: "Synthetic".into(),
            ..Default::default()
        };
        let ctx = egui::Context::default();
        let mut images = AvatarCache::default();
        let mut controls = Controls::default();
        controls.audio_preview.settings.muted = false;
        let mut composer = String::new();
        let phase = AudioSessionPhase::AwaitingKeys {
            stage: discord_native_egui::voice::DaveWait::Alone,
            devices_open: true,
            progress: Default::default(),
        };
        let speech = discord_native_egui::voice_activity::SpeechActivity::offline_preview(
            103,
            &[own.id.parse().unwrap(), 2002],
        );
        let mut view = View {
            state: &state,
            dm: false,
            demo: false,
            live: false,
            pending: false,
            parent_modal_open: false,
            loading: false,
            history_error: None,
            voice_phase: phase,
            speech,
            voice_failure: None,
            composer: &mut composer,
            status: "",
            controls: &mut controls,
            images: &mut images,
            capture_audio: true,
        };
        assert!(speech_active(&view, channel, &own));
        assert!(!speech_active(&view, channel, &other));
        view.controls.audio_preview.settings.muted = true;
        assert!(!speech_active(&view, channel, &own));
        view.voice_phase=AudioSessionPhase::Active;
        assert!(!speech_active(&view, channel, &own));
        view.controls.audio_preview.settings.muted = false;
        view.voice_phase = AudioSessionPhase::AwaitingKeys {
            stage: discord_native_egui::voice::DaveWait::WelcomeRecovery,
            devices_open: false,
            progress: Default::default(),
        };
        assert!(!speech_active(&view, channel, &own));
        drop(view);
        drop(ctx);
    }
    #[test]
    fn overlay_icons_do_not_move_the_parent_flow_cursor() {
        let ctx = egui::Context::default();
        let _ = crate::run_test_ui(&ctx,egui::RawInput::default(), |ui| {
            let (header, _) = ui.allocate_exact_size(Vec2::new(300., 56.), Sense::hover());
            let before = ui.cursor().min;
            child_ui(
                ui,
                "absolute-close",
                Rect::from_min_size(header.min + Vec2::new(240., 12.), Vec2::splat(32.)),
                |ui| {
                    ui.allocate_exact_size(Vec2::splat(32.), Sense::click());
                },
            );
            assert_eq!(
                ui.cursor().min,
                before,
                "fixed controls must not move subsequent content"
            );
        });
    }
    #[test]
    fn message_grouping_requires_same_identity_day_and_valid_recent_time() {
        let mut state = AppState::demo();
        let mut first = state.messages.front().unwrap().clone();
        first.timestamp = "2026-10-16T12:00:00Z".into();
        first.pinned = false;
        let mut second = first.clone();
        second.id = "second-grouped-message".into();
        second.timestamp = "2026-10-16T12:06:00Z".into();
        state.messages = std::collections::VecDeque::from([first, second]);
        assert!(message_grouped(&state, 1));
        state.messages[1].timestamp = "2026-10-16T12:07:00Z".into();
        assert!(!message_grouped(&state, 1));
        state.messages[1].timestamp = "2026-10-17T12:01:00Z".into();
        assert!(!message_grouped(&state, 1));
        state.messages[1].timestamp = "invalid".into();
        assert!(!message_grouped(&state, 1));
        state.messages[1].timestamp = "2026-10-16T12:01:00Z".into();
        state.messages[1].author.id = "another-author".into();
        assert!(!message_grouped(&state, 1));
    }
    #[test]
    fn message_layout_fingerprint_tracks_content_and_grouping_without_retaining_text() {
        let mut state = AppState::demo();
        let before = message_layout_fingerprint(&state, 0, false);
        assert_ne!(before, message_layout_fingerprint(&state, 0, true));
        state.messages[0].content.push_str("More synthetic text");
        assert_ne!(before, message_layout_fingerprint(&state, 0, false));
    }
    #[test]
    fn image_cards_and_preview_preserve_original_proportions() {
        let limits = Vec2::new(450., 300.);
        for intrinsic in [
            Vec2::new(256., 128.),
            Vec2::new(128., 256.),
            Vec2::new(256., 256.),
            Vec2::new(768., 90.),
        ] {
            let fitted = proportional_image_size(intrinsic, limits);
            assert!(fitted.x <= limits.x && fitted.y <= limits.y);
            assert!(fitted.x > 0. && fitted.y > 0.);
            assert!(((fitted.x / fitted.y) - (intrinsic.x / intrinsic.y)).abs() < 0.0001);
        }
        assert_eq!(proportional_image_size(Vec2::ZERO, limits), Vec2::splat(1.));
        assert_eq!(
            proportional_image_size(Vec2::new(f32::NAN, 5.), limits),
            Vec2::splat(1.)
        );
    }

    #[test]
    fn image_preview_lookup_cannot_cross_channels_or_use_wrong_attachment() {
        let mut state = AppState::demo();
        state.select_channel("400".into());
        let msg = discord_native_egui::model::Message {
            interaction: Default::default(),
            id: "900".into(),
            channel_id: "400".into(),
            attachments: vec![discord_native_egui::model::Attachment {
                id: "901".into(),
                filename: "synthetic.png".into(),
                size: 300,
                url: "demo://image/900".into(),
            }],
            ..Default::default()
        };
        assert!(state.push_message(msg));
        assert_eq!(
            preview_attachment(&state, "400", "900", "901")
                .unwrap()
                .filename,
            "synthetic.png"
        );
        assert!(preview_attachment(&state, "401", "900", "901").is_none());
        assert!(preview_attachment(&state, "400", "900", "902").is_none());
        state.select_channel("100".into());
        assert!(preview_attachment(&state, "400", "900", "901").is_none());
    }

    struct KeyboardHarness {
        ctx: egui::Context,
        state: AppState,
        controls: Controls,
        images: AvatarCache,
        composer: String,
        size: Vec2,
        dm: bool,
        network:bool,
        parent_modal_open:bool,
        labels: Vec<(String, Pos2)>,
        voice_phase: AudioSessionPhase,
    }
    #[test]
    fn voice_roster_long_names_and_statuses_keep_fixed_row_height() {
        for width in [780.,1100.] {
            let mut h=KeyboardHarness::new(width);
            for (id,name) in [("81","Roster A com nome muito comprido para testar a reserva dos ícones"),("82","Roster B"),("83","Roster C")] {
                h.state.apply_gateway(discord_native_egui::protocol::GatewayEvent::VoiceStateUpdate(discord_native_egui::model::VoiceState{
                    guild_id:Some("10".into()),channel_id:Some("103".into()),user_id:id.into(),
                    self_mute:Some(true),self_deaf:Some(true),
                    member:Some(discord_native_egui::model::VoiceMember{user:Some(User{id:id.into(),username:name.into(),..Default::default()}),..Default::default()}),..Default::default()
                }));
            }
            h.frame(vec![],false);let output=h.frame(vec![],false);
            let rows:Vec<_>=h.labels.iter().filter(|(s,_)|s.starts_with("Roster ")).collect();
            assert_eq!(rows.len(),3);
            for pair in rows.windows(2) {let gap=pair[1].1.y-pair[0].1.y;assert!((26.9..27.1).contains(&gap),"voice row gap: {gap}");}
            assert!(rows.iter().all(|(_,p)|p.x>output.sidebar.left()+40.&&p.x<output.sidebar.right()-45.));
        }
    }
    impl KeyboardHarness {
        fn new(width: f32) -> Self {
            let ctx = egui::Context::default();
            let mut fonts = egui::FontDefinitions::default();
            crate::login_ui::install_fonts(&mut fonts);
            ctx.set_fonts(fonts);
            Self {
                ctx,
                state: AppState::demo(),
                controls: Controls::default(),
                images: AvatarCache::default(),
                composer: String::new(),
                size: Vec2::new(width, 760.),
                dm: false,
                network:false,
                parent_modal_open:false,
                labels: vec![],
                voice_phase: AudioSessionPhase::Idle,
            }
        }
        fn frame(&mut self, events: Vec<egui::Event>, pending: bool) -> Output {
            let mut out = None;
            let painted = crate::run_test_ui(&self.ctx,
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
                    events,
                    ..Default::default()
                },
                |ui| {
                    out = Some(draw(
                        ui,
                        &mut View {
                            state: &self.state,
                            dm: self.dm,
                            demo: !self.network,
                            live: self.network,
                            pending,
                            parent_modal_open: self.parent_modal_open,
                            loading: false,
                            history_error: None,
                            voice_phase: self.voice_phase,
                            speech: Default::default(),
                            voice_failure: None,
                            composer: &mut self.composer,
                            status: "",
                            controls: &mut self.controls,
                            images: &mut self.images,
                            capture_audio: false,
                        },
                    ));
                },
            );
            self.labels.clear();
            fn collect(shape: &egui::Shape, labels: &mut Vec<(String, Pos2)>) {
                match shape {
                    egui::Shape::Text(t) => labels.push((t.galley.job.text.clone(), t.pos)),
                    egui::Shape::Vec(shapes) => {
                        for s in shapes {
                            collect(s, labels);
                        }
                    }
                    _ => {}
                }
            }
            for clipped in &painted.shapes {
                collect(&clipped.shape, &mut self.labels);
            }
            out.unwrap()
        }
        fn click(&mut self, pos: Pos2) {
            self.frame(
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
                false,
            );
            self.frame(
                vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                false,
            );
        }
    }
    fn key(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        }
    }
    fn press_at(h:&mut KeyboardHarness,pos:Pos2)->Option<Action> {
        h.frame(vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{
            pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE
        }],false);
        h.frame(vec![egui::Event::PointerButton{
            pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE
        }],false).action
    }
    fn click_label(h:&mut KeyboardHarness,label:&str)->Option<Action> {
        let pos=h.labels.iter().rev().find(|(s,_)|s==label)
            .unwrap_or_else(||panic!("missing label {label}")).1+Vec2::new(4.,5.);
        press_at(h,pos)
    }
    fn share_facts_fixture()->ShareFacts {
        ShareFacts{demo:false,live:true,authenticated:true,suspended:false,pending:false,
            in_voice:true,voice_failed:false,phase:SharePhase::Idle,denied:None}
    }
    #[test]
    fn share_control_blocks_with_a_readable_reason_and_never_invents_a_transmission() {
        let base=share_facts_fixture();
        // A click requests Native admission; a mere UI control never grants
        // capture or stream authority. The legacy voice flag is intentionally
        // false and must not suppress the independent Native media pathway.
        assert!(!discord_native_egui::voice::LIVE_VOICE_SUPPORTED,
            "legacy voice audio still has no verified live implementation");
        assert_eq!(share_control(&base).block,ShareBlock::None);
        assert_eq!(share_control(&base).intent(),Some(false));
        assert!(share_control(&base).caption().contains("conexão de mídia"));
        for (facts,block) in [
            (ShareFacts{demo:true,..base},ShareBlock::Demo),
            (ShareFacts{live:false,..base},ShareBlock::Disconnected),
            (ShareFacts{authenticated:false,..base},ShareBlock::Disconnected),
            (ShareFacts{suspended:true,..base},ShareBlock::Suspended),
            (ShareFacts{pending:true,..base},ShareBlock::Busy),
            (ShareFacts{in_voice:false,..base},ShareBlock::NoVoiceChannel),
            (ShareFacts{voice_failed:true,..base},ShareBlock::VoiceFailed),
        ] {
            let control=share_control(&facts);
            assert_eq!(control.block,block,"facts {facts:?}");
            assert!(!control.enabled(),"a blocked control must not act: {facts:?}");
            assert!(control.intent().is_none(),"a blocked control must not emit a command");
            assert!(!control.caption().is_empty(),"a blocked control must still explain itself");
            assert!(!control.caption().contains("AO VIVO"),"never advertise an unproven stream");
        }
        // A correlated worker denial is shown verbatim instead of a generic one.
        let denial="Seleção de tela cancelada. Nada foi capturado.";
        let refused=share_control(&ShareFacts{denied:Some(denial),..base});
        assert_eq!(refused.block,ShareBlock::Denied(denial));
        assert_eq!(refused.caption(),denial);
        assert!(!refused.enabled()&&refused.intent().is_none());
    }
    #[test]
    fn share_control_keeps_stopping_reachable_while_the_local_share_runs() {
        let base=share_facts_fixture();
        let running=ShareFacts{phase:SharePhase::Capturing,..base};
        let control=share_control(&running);
        assert!(control.enabled());
        assert!(control.active());
        assert_eq!(control.intent(),Some(true));
        assert_eq!(control.label(),"Parar de transmitir");
        // A running share is never trapped behind another pending operation or
        // a voice channel that already disappeared.
        for busy in [ShareFacts{pending:true,..running},ShareFacts{in_voice:false,..running},
                     ShareFacts{voice_failed:true,..running}] {
            assert!(share_control(&busy).enabled(),"stopping must stay reachable: {busy:?}");
            assert_eq!(share_control(&busy).intent(),Some(true));
        }
        assert_eq!(share_control(&running).caption(),"Sua tela está sendo capturada nesta sessão.");
        let waiting=ShareFacts{phase:SharePhase::AwaitingConsent,..base};
        let cancel=share_control(&waiting);
        assert!(cancel.enabled());
        assert_eq!(cancel.intent(),Some(true));
        assert_eq!(cancel.label(),"Cancelar transmissão");
        assert!(cancel.caption().contains("cancelar"));
        assert!(cancel.caption().contains("espectador"),
            "an unpaired publisher must not claim the system chooser is already open");
    }
    #[test]
    fn watch_control_requires_a_verified_announcement_in_the_same_channel() {
        use discord_native_egui::state::{ScreenShare,WatchPhase};
        let mut share=ScreenShare::default();
        fn of<'a>(share:&'a ScreenShare,voice:Option<&'static str>,demo:bool,pending:bool)->WatchFacts<'a> {
            WatchFacts{demo,live:true,authenticated:true,suspended:false,pending,
                channel:"103",voice_channel:voice,share}
        }
        assert_eq!(watch_control(&of(&share,Some("103"),false,false)),WatchAvailability::Discover,
            "search is explicit but does not claim a stream was announced");
        share.channel="201".into();
        share.watch=WatchPhase::Announced{stream_id:[9;16]};
        assert_eq!(watch_control(&of(&share,Some("103"),false,false)),WatchAvailability::Discover,
            "a different channel's announcement cannot unlock Assistir");
        share.channel="103".into();
        assert_eq!(watch_control(&of(&share,Some("103"),false,false)),WatchAvailability::Request);
        assert_eq!(watch_control(&of(&share,Some("201"),false,false)),WatchAvailability::Status{
            label:"Assistir",reason:"Entre neste canal de voz antes de assistir."});
        assert_eq!(watch_control(&of(&share,Some("103"),false,true)),WatchAvailability::Status{
            label:"Assistir",reason:"Aguarde a operação em andamento."});
        assert_eq!(watch_control(&of(&share,Some("103"),true,false)),WatchAvailability::Hidden,
            "a demonstration never offers to watch");
        share.watch=WatchPhase::Blocked{reason:"Transmissão indisponível: nenhum quadro verificado chegou."};
        assert_eq!(watch_control(&of(&share,Some("103"),false,false)),WatchAvailability::Retry{
            reason:"Transmissão indisponível: nenhum quadro verificado chegou."});
        assert_eq!(watch_control(&of(&share,Some("103"),false,true)),WatchAvailability::Status{
            label:"Transmissão indisponível",
            reason:"Transmissão indisponível: nenhum quadro verificado chegou."});
    }
    #[test]
    fn voice_dock_native_share_intent_is_clickable_but_never_claims_live_inside_780x400() {
        let mut h=KeyboardHarness::new(780.);
        h.size.y=400.;h.network=true;h.state.locally_authenticated=true;
        h.voice_phase=AudioSessionPhase::Active;
        h.frame(vec![],false);
        let out=h.frame(vec![],false);
        // Normal connected calls use the secondary line for the voice room
        // rather than a permanent extra share caption. The actual share
        // command and its explanatory tooltip remain Core-gated.
        assert_eq!(share_status_label(share_control(&share_facts_fixture())),
            "Escolha uma tela para transmitir");
        assert!(share_control(&share_facts_fixture()).enabled());
        assert!(h.labels.iter().all(|(s,_)|s!="AO VIVO"),"never claim an unproven stream");
        // With a locally authenticated voice channel, the dock emits ONLY a
        // user request. Real Native binding / DAVE / ticket / Portal gates
        // live exclusively in the Worker and Core media owner.
        let cell=share_cell_center(&out,h.size.y);
        assert_eq!(press_at(&mut h,cell),Some(Action::ShareScreen("103".into())));
        assert!(h.labels.iter().all(|(s,_)|s!="AO VIVO"));
        // A correlated local publisher turns the same control into "stop".
        h.controls.share.phase=SharePhase::Capturing;
        h.frame(vec![],false);
        let out=h.frame(vec![],false);
        assert!(h.labels.iter().any(|(s,_)|s=="Capturando sua tela"));
        assert_eq!(share_control(&ShareFacts{phase:SharePhase::Capturing,
            ..share_facts_fixture()}).caption(),"Sua tela está sendo capturada nesta sessão.");
        assert!(h.labels.iter().all(|(s,_)|s!="AO VIVO"));
        let cell=share_cell_center(&out,h.size.y);
        assert_eq!(press_at(&mut h,cell),Some(Action::StopShare("103".into())));
    }
    /// Center of the dock's screen-share cell, derived from the reported layout
    /// so the test also pins the 780x400 geometry it claims to cover.
    fn share_cell_center(out:&Output,height:f32)->Pos2 {
        // The voice dock spans the rail plus the sidebar, so it starts at x=0.
        let dock_width=out.sidebar.right()-16.;
        let cell=(dock_width-48.)/4.;
        egui::pos2(8.+12.+cell+8.+cell/2.,height-154.+52.+15.)
    }
    #[test]
    fn voice_dock_disconnect_remains_clickable_after_visual_alignment() {
        let mut h=KeyboardHarness::new(780.);
        h.size.y=400.;
        h.network=true;
        h.state.locally_authenticated=true;
        h.voice_phase=AudioSessionPhase::Active;
        let out=h.frame(vec![],false);
        let leave=egui::pos2(out.sidebar.right()-8.-40.+13.,400.-154.+17.+13.);
        assert_eq!(press_at(&mut h,leave),Some(Action::LeaveVoice));
    }
    #[test]
    fn clicking_already_joined_voice_channel_opens_stage_without_rejoining() {
        let mut h=KeyboardHarness::new(1100.);
        h.network=true;
        h.state.locally_authenticated=true;
        h.voice_phase=AudioSessionPhase::Active;
        h.state.voice=Some(discord_native_egui::model::VoiceState {
            user_id:h.state.user.id.clone(),
            channel_id:Some("103".into()),
            guild_id:Some("10".into()),
            ..Default::default()
        });
        h.frame(vec![],false);
        h.frame(vec![],false);
        // The already joined room is a navigation event, not VoiceJoin.
        // The room name also appears later in the dock; use its *first*
        // occurrence, the sidebar channel row, rather than the footer caption.
        let room_row = h.labels.iter()
            .find(|(label, _)|label=="Sala de conversa")
            .expect("voice room must be in sidebar").1;
        assert_eq!(press_at(&mut h, room_row + Vec2::new(4., 5.)),None);
        assert_eq!(h.controls.voice_stage_channel.as_deref(),Some("103"));
        h.frame(vec![],false);
        assert!(h.labels.iter().any(|(s,_)|s=="Sala de conversa"));
        // Closing only the expanded view must never disconnect.
        let exit=egui::pos2(1063.,760.-50.+15.);
        assert_eq!(press_at(&mut h,exit),None);
        assert!(h.controls.voice_stage_channel.is_none());
    }
    #[test]
    fn voice_channel_offers_watch_only_for_a_verified_announcement() {
        use discord_native_egui::state::WatchPhase;
        let mut h=KeyboardHarness::new(780.);
        h.network=true;h.state.locally_authenticated=true;
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert!(h.labels.iter().all(|(s,_)|s!="Assistir"),"no announcement, no watch button");
        assert!(h.labels.iter().all(|(s,_)|s!="AO VIVO"));
        h.state.screen_share.channel="103".into();
        h.state.screen_share.watch=WatchPhase::Announced{stream_id:[3;16]};
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert_eq!(click_label(&mut h,"Assistir"),Some(Action::Watch("103".into())));
        // The same announcement in another channel never travels.
        h.state.screen_share.channel="201".into();
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert!(h.labels.iter().all(|(s,_)|s!="Assistir"),"a foreign announcement must not offer watching");
        // A proven live stream is badged on its own channel only.
        h.state.screen_share.broadcast=discord_native_egui::state::BroadcastPhase::Live;
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert!(h.labels.iter().all(|(s,_)|s!="AO VIVO"),"the badge belongs to another channel");
        h.state.screen_share.channel="103".into();
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert!(h.labels.iter().any(|(s,_)|s=="AO VIVO"),
            "a proven live stream must be badged on its own channel");
    }
    #[test]
    fn profile_control_opens_a_dialog_when_the_dm_has_no_room_for_a_side_panel() {
        let mut h = KeyboardHarness::new(1100.);
        h.dm = true;
        h.state.select_channel("400".into());
        h.frame(vec![], false);
        h.frame(vec![], false);
        h.click(egui::pos2(819., 52.));
        assert!(
            h.controls.profile_open,
            "the visible profile control must work at the standard window size"
        );
    }
    fn history_test_context()->egui::Context {
        let ctx=egui::Context::default();
        let mut fonts=egui::FontDefinitions::default();
        crate::login_ui::install_fonts(&mut fonts);ctx.set_fonts(fonts);
        ctx
    }
    fn history_test_state(count:usize)->AppState {
        let mut state=AppState::default();
        state.user=User{id:"1".into(),username:"fixture".into(),..Default::default()};
        state.private_channels.push(Channel{id:"100".into(),kind:1,..Default::default()});
        state.locally_authenticated=true;state.select_channel("100".into());
        for id in 100..100+count as u64 {state.push_message(history_test_message(id));}
        state
    }
    fn history_test_message(id:u64)->Message {
        Message{id:id.to_string(),channel_id:"100".into(),
            author:User{id:"42".into(),username:"fixture".into(),..Default::default()},
            content:"Synthetic history row".into(),timestamp:"2026-10-16T12:00:00Z".into(),..Default::default()}
    }
    // Exercise the actual virtualized timeline as an authenticated loopback view:
    // demo=false, live=false, no account, network or devices.
    fn history_test_frame(ctx:&egui::Context,state:&AppState,controls:&mut Controls,events:Vec<egui::Event>)->(Option<Action>,Vec<(String,Pos2)>) {
        history_test_feedback(ctx,state,controls,events,None,false)
    }
    fn history_test_feedback(ctx:&egui::Context,state:&AppState,controls:&mut Controls,events:Vec<egui::Event>,history_error:Option<&'static str>,loading:bool)->(Option<Action>,Vec<(String,Pos2)>) {
        let rect=Rect::from_min_size(Pos2::ZERO,Vec2::new(640.,340.));
        let mut out=Output{action:None,rail:Rect::NOTHING,sidebar:Rect::NOTHING,timeline:rect,composer:Rect::NOTHING,native_video:None};
        let mut images=AvatarCache::default();let mut composer=String::new();
        let painted=crate::run_test_ui(ctx,egui::RawInput{
            screen_rect:Some(rect),events,..Default::default()
        },|ui|timeline(ui,&mut View{
            state,dm:true,demo:false,live:false,pending:false,parent_modal_open:false,loading,history_error,
            voice_phase:AudioSessionPhase::Idle,speech:Default::default(),voice_failure:None,
            composer:&mut composer,status:"",controls,images:&mut images,capture_audio:false,
        },rect,&mut out));
        fn collect(shape:&egui::Shape,labels:&mut Vec<(String,Pos2)>) {
            match shape {
                egui::Shape::Text(text)=>labels.push((text.galley.job.text.clone(),text.pos)),
                egui::Shape::Vec(shapes)=>for shape in shapes {collect(shape,labels);},
                _=>{},
            }
        }
        let mut labels=Vec::new();
        for clipped in &painted.shapes {collect(&clipped.shape,&mut labels);}
        (out.action,labels)
    }
    fn history_test_click(ctx:&egui::Context,state:&AppState,controls:&mut Controls,label:&str)->Option<Action> {
        let (_,labels)=history_test_frame(ctx,state,controls,vec![]);
        let pos=labels.iter().find(|(s,_)|s==label).unwrap().1+Vec2::new(4.,5.);
        history_test_frame(ctx,state,controls,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{
            pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE
        }]);
        history_test_frame(ctx,state,controls,vec![egui::Event::PointerButton{
            pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE
        }]).0
    }
    fn history_retry(ctx:&egui::Context,state:&AppState,controls:&mut Controls)->Option<Action> {
        let error=Some("Não foi possível carregar mensagens anteriores.");
        let (_,labels)=history_test_feedback(ctx,state,controls,vec![],error,false);
        let Some((_,pos))=labels.iter().find(|(s,_)|s=="Tentar novamente") else {return None};
        let pos=*pos+Vec2::new(4.,5.);
        history_test_feedback(ctx,state,controls,vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton{
            pos,button:egui::PointerButton::Primary,pressed:true,modifiers:egui::Modifiers::NONE
        }],error,false);
        history_test_feedback(ctx,state,controls,vec![egui::Event::PointerButton{
            pos,button:egui::PointerButton::Primary,pressed:false,modifiers:egui::Modifiers::NONE
        }],error,false).0
    }
    #[test]
    fn history_page_failure_stays_visible_and_retry_is_explicit_and_scoped() {
        let ctx=history_test_context();
        let mut state=history_test_state(80);
        let mut controls=Controls{history_ready:true,..Default::default()};
        history_test_frame(&ctx,&state,&mut controls,vec![]);
        let (_,labels)=history_test_feedback(&ctx,&state,&mut controls,vec![],
            Some("Não foi possível carregar mensagens anteriores."),false);
        assert!(labels.iter().any(|(label,_)|label=="Não foi possível carregar mensagens anteriores."));
        assert_eq!(history_retry(&ctx,&state,&mut controls),Some(Action::History));
        state.messages.clear();
        assert_eq!(history_retry(&ctx,&state,&mut controls),Some(Action::RecentHistory),
            "failed initial FetchTracked on empty timeline retries current recent history");
        state=history_test_state(80);
        state.history_detached=true;
        assert_eq!(history_retry(&ctx,&state,&mut controls),Some(Action::RecentHistory));
        controls.history_busy=true;
        assert_eq!(history_retry(&ctx,&state,&mut controls),None);
        controls.history_busy=false;
        controls.history_ready=false;
        assert_eq!(history_retry(&ctx,&state,&mut controls),None);
        controls.history_ready=true;
        state.history_detached=false;
        controls.history_end=true;
        assert_eq!(history_retry(&ctx,&state,&mut controls),None);
    }
    #[test]
    fn partial_history_loading_has_truthful_static_feedback() {
        let ctx=history_test_context();
        let state=history_test_state(4);
        let mut controls=Controls{history_ready:true,..Default::default()};
        let (_,labels)=history_test_feedback(&ctx,&state,&mut controls,vec![],None,true);
        assert!(labels.iter().any(|(label,_)|label=="Carregando mensagens desta conversa…"));
        let (_,settled)=history_test_feedback(&ctx,&state,&mut controls,vec![],None,false);
        assert!(!settled.iter().any(|(label,_)|label=="Carregando mensagens desta conversa…"));
    }
    #[test]
    fn loopback_history_buttons_report_detached_activity_and_respect_scope() {
        let ctx=history_test_context();
        let mut state=history_test_state(80);
        let mut controls=Controls{history_ready:true,..Default::default()};
        history_test_frame(&ctx,&state,&mut controls,vec![]);
        let (_,labels)=history_test_frame(&ctx,&state,&mut controls,vec![]);
        assert!(labels.iter().any(|(s,_)|s=="Carregar mensagens anteriores"));
        assert_eq!(history_test_click(&ctx,&state,&mut controls,"Carregar mensagens anteriores"),Some(Action::History));
        state.history_detached=true;state.history_recent_activity=true;
        let (_,labels)=history_test_frame(&ctx,&state,&mut controls,vec![]);
        assert!(labels.iter().any(|(s,_)|s=="Nova atividade nesta conversa"));
        assert_eq!(history_test_click(&ctx,&state,&mut controls,"Voltar às mensagens recentes"),Some(Action::RecentHistory));
        controls.history_busy=true;
        assert!(history_test_click(&ctx,&state,&mut controls,"Voltar às mensagens recentes").is_none());
        controls.history_busy=false;
        controls.history_ready=false;
        let (_,labels)=history_test_frame(&ctx,&state,&mut controls,vec![]);
        assert!(!labels.iter().any(|(s,_)|s=="Voltar às mensagens recentes"||s=="Carregar mensagens anteriores"));
    }
    #[test]
    fn prepend_restores_visible_message_and_pixel_offset_below_the_bottom() {
        for count in [100,discord_native_egui::state::MESSAGE_LIMIT] {
            let ctx=history_test_context();
            let mut state=history_test_state(count);
            let mut controls=Controls{history_ready:true,reduce_motion:true,..Default::default()};
            for _ in 0..4 {history_test_frame(&ctx,&state,&mut controls,vec![]);}
            controls.edit_scroll_to=Some(("100".into(),"120".into()));
            for _ in 0..4 {history_test_frame(&ctx,&state,&mut controls,vec![]);}
            let anchor=controls.history_layout.anchor.clone().expect("reader must be outside bottom");
            assert!(state.apply_older_history("100","100",(50..100).map(history_test_message).collect()));
            for _ in 0..3 {
                history_test_frame(&ctx,&state,&mut controls,vec![]);
                let after=controls.history_layout.anchor.as_ref().unwrap();
                assert_eq!(after.message,anchor.message);
                assert!((after.offset-anchor.offset).abs()<=1.,"anchor drift: {} -> {}",anchor.offset,after.offset);
            }
            assert_eq!(state.history_detached,count==discord_native_egui::state::MESSAGE_LIMIT);
        }
    }
    #[test]
    fn anchor_uses_retained_neighbor_and_never_overrides_bottom_following() {
        let mut layout=HistoryLayout::default();
        layout.rows=(100..110).map(|id|(id.to_string(),0)).collect();
        layout.heights=vec![40.;10];reindex(&mut layout);
        layout.remember_anchor(87.,80.);
        assert_eq!(layout.anchor.as_ref().unwrap().message,"102");
        let anchor=layout.retained_anchor(|id|id!="102").unwrap();
        assert_eq!(anchor.message,"103");
        assert_eq!(anchor.offset,-33.);
        layout.rows.remove(2);layout.heights.remove(2);reindex(&mut layout);
        assert_eq!(layout.offset_for_anchor(&anchor),Some(47.));
        layout.remember_anchor(280.,80.);
        assert!(layout.following_bottom);
        assert!(layout.retained_anchor(|_|true).is_none());
    }
    #[test]
    fn gateway_append_preserves_measured_history_but_content_edit_invalidates_it() {
        let mut h = KeyboardHarness::new(1100.);
        let template = h.state.messages.front().unwrap().clone();
        h.state.messages.clear();
        for i in 0..80 {
            let mut message = template.clone();
            message.id = format!("history-cache-{i}");
            message.timestamp = "2026-10-16T12:00:00Z".into();
            message.content = "Synthetic retained history".into();
            h.state.messages.push_back(message);
        }
        for _ in 0..3 {
            h.frame(vec![], false);
        }
        // This offscreen measured row must survive an unrelated append. Resetting
        // it to a text estimate would displace a reader already midway through.
        h.controls.history_layout.heights[0] = 777.;
        reindex(&mut h.controls.history_layout);
        let mut next = template;
        next.id = "history-cache-appended".into();
        next.timestamp = "2026-10-16T12:01:00Z".into();
        h.state.messages.push_back(next);
        h.state.timeline_revision += 1;
        h.frame(vec![], false);
        assert_eq!(h.controls.history_layout.heights[0], 777.);
        h.state.messages[0].content = "Changed synthetic body".into();
        h.state.timeline_revision += 1;
        h.frame(vec![], false);
        assert_ne!(h.controls.history_layout.heights[0], 777.);
    }
    #[test]
    fn dock_audio_buttons_share_settings_respect_gating_and_forward_refresh() {
        let mut h = KeyboardHarness::new(1100.);
        h.controls.audio_preview.enabled = true;
        h.frame(vec![], false);
        // Dock geometry is independent of voice state: its user row stays at the bottom.
        let mic = Pos2::new(226., 731.);
        let headphones = Pos2::new(281., 731.);
        h.controls.audio_preview.settings.deafened = true;
        h.click(mic);
        assert!(!h.controls.audio_preview.settings.muted);
        assert!(!h.controls.audio_preview.settings.deafened);
        h.click(headphones);
        assert!(h.controls.audio_preview.settings.deafened);
        assert!(!h.controls.audio_preview.settings.muted);
        h.click(headphones);
        assert!(!h.controls.audio_preview.settings.deafened);
        assert!(!h.controls.audio_preview.settings.muted);
        // No settling frame: changing the tooltip must not replace the hit target.
        for _ in 0..3 {
            h.click(headphones);
            assert!(h.controls.audio_preview.settings.deafened);
            h.click(headphones);
            assert!(!h.controls.audio_preview.settings.deafened);
            assert!(!h.controls.audio_preview.settings.muted);
        }
        h.click(mic);
        assert!(h.controls.audio_preview.settings.muted);
        h.controls.audio_preview.enabled = false;
        let before = h.controls.audio_preview.settings.clone();
        h.click(mic);
        h.click(headphones);
        assert_eq!(h.controls.audio_preview.settings, before);
        h.click(Pos2::new(250., 731.)); // arrow stays usable while editing is disabled
        for _ in 0..2 {
            h.frame(vec![], false);
        }
        assert!(h
            .controls
            .quick_menu
            .is_some_and(|m| m.kind == crate::modal_ui::Menu::Input));
        let (_, pos) = h
            .labels
            .iter()
            .find(|(s, _)| s == "Dispositivo de entrada")
            .unwrap();
        let pos = *pos + Vec2::new(5., 5.);
        h.frame(
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            false,
        );
        let out = h.frame(
            vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }],
            false,
        );
        assert_eq!(
            out.action,
            Some(Action::Audio(crate::modal_ui::AudioAction::RefreshDevices))
        );
    }
    #[test]
    fn dm_keyboard_focus_follows_identity_when_new_activity_reorders_rows() {
        let mut h = KeyboardHarness::new(1100.);
        h.dm = true;
        h.controls.friends_view = false;
        h.state.select_channel("400".into());
        h.state.private_channels.push(Channel {
            id: "401".into(),
            kind: 1,
            recipients: vec![User {
                id: "3".into(),
                username: "Second synthetic DM".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        h.frame(vec![], false);
        let focused = egui::Id::new(("dm-row", "400"));
        h.ctx.memory_mut(|m| m.request_focus(focused));
        h.frame(vec![], false);
        assert_eq!(h.ctx.memory(|m| m.focused()), Some(focused));
        h.state.private_channels.reverse();
        h.frame(vec![egui::Event::PointerMoved(Pos2::ZERO)], false);
        assert_eq!(h.ctx.memory(|m| m.focused()), Some(focused));
        assert_eq!(
            h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false)
                .action,
            Some(Action::Channel("400".into()))
        );
    }
    #[test]
    fn home_search_and_received_friend_open_existing_dm_with_busy_guard() {
        let mut h = KeyboardHarness::new(960.);
        h.dm = true;
        h.controls.friends_view = true;
        h.controls.friend_tab = 1;
        let peer = h
            .state
            .private_channels
            .first()
            .unwrap()
            .recipients
            .first()
            .unwrap()
            .clone();
        h.state.social = Default::default();
        h.state.social.relationships_received = true;
        h.state
            .social
            .upsert_relationship(discord_native_egui::social::Relationship {
                id: peer.id.clone(),
                kind: 1,
                user: Some(peer.clone()),
                nickname: Some("Contato sintético único".into()),
            });
        h.frame(vec![], false);
        h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], false);
        h.frame(vec![egui::Event::Text("Contato sintético".into())], false);
        assert_eq!(h.controls.friend_query, "Contato sintético");
        h.frame(vec![], false);
        let (_, pos) = h
            .labels
            .iter()
            .find(|(s, p)| s == "Contato sintético único" && p.x > 336.)
            .unwrap();
        let pos = *pos + Vec2::new(3., 3.);
        h.frame(
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            false,
        );
        let action = h
            .frame(
                vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }],
                false,
            )
            .action;
        assert_eq!(
            action,
            Some(Action::Channel(h.state.private_channels[0].id.clone()))
        );
        assert!(open_dm(
            &View {
                state: &h.state,
                dm: true,
                demo: true,
                live: false,
                pending: true,
                parent_modal_open: false,
                loading: false,
                history_error: None,
                voice_phase: AudioSessionPhase::Idle,
                speech: Default::default(),
                voice_failure: None,
                composer: &mut h.composer,
                status: "",
                controls: &mut h.controls,
                images: &mut h.images,
                capture_audio: false
            },
            &peer.id
        )
        .is_none());
        h.controls.opening_dm = true;
        h.frame(
            vec![
                egui::Event::PointerMoved(Pos2::new(32., 48.)),
                egui::Event::PointerButton {
                    pos: Pos2::new(32., 48.),
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            false,
        );
        assert_eq!(
            h.frame(
                vec![egui::Event::PointerButton {
                    pos: Pos2::new(32., 48.),
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE
                }],
                false
            )
            .action,
            None
        );
    }
    #[test]
    fn friend_without_user_metadata_remains_visible_and_unknown_is_not_offline() {
        let mut h = KeyboardHarness::new(960.);
        h.dm = true;
        h.controls.friends_view = true;
        h.controls.friend_tab = 1;
        h.state.social = Default::default();
        h.state.social.relationships_received = true;
        h.state
            .social
            .upsert_relationship(discord_native_egui::social::Relationship {
                id: "123456789".into(),
                kind: 1,
                user: None,
                nickname: None,
            });
        h.frame(vec![], false);
        assert!(h.labels.iter().any(|(s, _)| s == "Nome indisponível"));
        assert!(h.labels.iter().any(|(s, _)| s == "Status indisponível"));
        assert!(!h.labels.iter().any(|(s, _)| s == "Offline"));
    }
    #[test]
    fn pins_reader_renders_message_outside_history_and_error_without_fabricated_empty() {
        let mut h = KeyboardHarness::new(960.);
        let mut message = h.state.messages.front().unwrap().clone();
        message.id = "synthetic-pin-outside-history".into();
        message.content = "Conteúdo sintético fora do histórico".into();
        message.pinned = true;
        h.state.messages.clear();
        h.state.pins.channel = h.state.selected_channel.clone();
        h.state
            .pins
            .page
            .items
            .push(discord_native_egui::social::PinItem {
                pinned_at: "2026-10-15T00:00:00Z".into(),
                message: message.clone(),
            });
        h.controls.pins_open = true;
        h.controls.open_message = Some(message.id);
        for _ in 0..3 {
            h.frame(vec![], false);
        }
        assert!(h
            .labels
            .iter()
            .any(|(s, _)| s.contains("Conteúdo sintético fora do histórico")));
        assert!(h.labels.iter().any(|(s, _)| s == "Desafixar mensagem"));
        h.controls.open_message = None;
        h.state.pins.page.items.clear();
        h.state.pins.error = Some("Sem permissão para consultar fixados.");
        for _ in 0..2 {
            h.frame(vec![], false);
        }
        assert!(h
            .labels
            .iter()
            .any(|(s, _)| s == "Sem permissão para consultar fixados."));
        assert!(!h
            .labels
            .iter()
            .any(|(s, _)| s == "Nenhuma mensagem fixada."));
        h.state.pins.error = None;
        h.state.pins.stale = true;
        h.frame(vec![], false);
        assert!(h
            .labels
            .iter()
            .any(|(s, _)| s == "A lista mudou. Atualize para conferir os fixados."));
        assert!(!h
            .labels
            .iter()
            .any(|(s, _)| s == "Nenhuma mensagem fixada."));
    }
    #[test]
    fn composer_enter_keeps_typing_and_pending_restores_without_stealing_search() {
        let mut h = KeyboardHarness::new(1100.);
        let out = h.frame(vec![], false);
        h.click(out.composer.min + Vec2::new(90., 25.));
        h.frame(vec![egui::Event::Text("primeira".into())], false);
        assert_eq!(h.composer, "primeira");
        assert_eq!(
            h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false)
                .action,
            Some(Action::Send)
        );
        h.composer.clear(); // local successful send
        h.frame(vec![egui::Event::Text("segunda".into())], false);
        assert_eq!(
            h.composer, "segunda",
            "Enter must leave the composer ready for typing"
        );
        assert_eq!(
            h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false)
                .action,
            Some(Action::Send)
        );
        assert_eq!(
            h.frame(
                vec![
                    key(egui::Key::Enter, egui::Modifiers::NONE),
                    egui::Event::Text("blocked".into())
                ],
                true
            )
            .action,
            None
        );
        assert_eq!(h.composer, "segunda");
        h.composer.clear();
        h.frame(vec![], false); // async send completed
        h.frame(vec![egui::Event::Text("terceira".into())], false);
        assert_eq!(h.composer, "terceira");
        h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false);
        h.frame(vec![], true);
        h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], true);
        h.frame(vec![egui::Event::Text("consulta".into())], false);
        assert_eq!(
            h.controls.message_search, "consulta",
            "async completion must not steal search focus"
        );
    }
    #[test]
    fn composer_ime_candidate_enter_never_sends_before_commit() {
        for width in [780.,1100.] {
            let mut h=KeyboardHarness::new(width);
            let out=h.frame(vec![],false);
            h.click(out.composer.min+Vec2::new(90.,25.));
            h.frame(vec![egui::Event::Text("rascunho ".into())],false);
            let pending=h.frame(vec![
                egui::Event::Ime(egui::ImeEvent::Preedit {text:"候補".into(),active_range_chars:None}),
                key(egui::Key::Enter,egui::Modifiers::NONE),
            ],false);
            assert_eq!(pending.action,None,"Enter confirmed IME candidate at width {width}");
            let committed=h.frame(vec![
                egui::Event::Ime(egui::ImeEvent::Commit("候補".into())),
                key(egui::Key::Enter,egui::Modifiers::NONE),
            ],false);
            assert_eq!(committed.action,None,"IME commit frame must never send");
            assert!(!h.controls.composer_ime_active);
            assert_eq!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action,
                Some(Action::Send),"normal Enter works again after IME closes");
            h.frame(vec![egui::Event::Ime(egui::ImeEvent::Preedit {text:"".into(),active_range_chars:None})],false);
            assert!(!h.controls.composer_ime_active,"empty preedit cancels composition");
            assert_eq!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action,
                Some(Action::Send),"normal Enter works after IME cancellation");
        }
    }
    #[test]
    fn parent_modal_keeps_background_search_and_composer_shortcuts_untouched() {
        let mut h=KeyboardHarness::new(780.);
        h.composer="rascunho em segundo plano".into();
        h.controls.message_search_open=true;
        h.controls.message_search="consulta".into();
        h.frame(vec![],false);
        h.frame(vec![key(egui::Key::F,egui::Modifiers::CTRL)],false);
        h.controls.quick_menu=Some(crate::modal_ui::OpenMenu {
            kind:crate::modal_ui::Menu::Composer,
            anchor:Rect::from_min_size(Pos2::new(300.,300.),Vec2::splat(30.)),
            sub:0,
        });
        h.parent_modal_open=true;
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
        assert!(h.controls.message_search_open);
        assert_eq!(h.controls.message_search,"consulta");
        assert!(h.controls.quick_menu.is_some(),"Esc belongs to parent modal, not underlying dock menu");
        assert_eq!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action,None);
        h.parent_modal_open=false;
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
        assert!(h.controls.quick_menu.is_none(),"Esc closes exposed chat menu first");
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
        assert!(!h.controls.message_search_open);
        assert!(h.controls.message_search.is_empty());
        assert_eq!(h.composer,"rascunho em segundo plano");
        let mut h=KeyboardHarness::new(1100.);
        let rect=h.frame(vec![],false).composer;
        h.click(rect.min+Vec2::new(90.,25.));
        h.frame(vec![egui::Event::Text("rascunho".into())],false);
        assert_eq!(h.composer,"rascunho");
        h.parent_modal_open=true;
        h.controls.resume_composer=true; // correlated send completes under settings
        h.frame(vec![egui::Event::Text("texto recebido sob modal".into())],false);
        assert_eq!(h.composer,"rascunho","parent modal must preserve the unfocused draft");
        assert!(h.controls.resume_composer,"defer focus restoration until parent dialog closes");
        h.parent_modal_open=false;
        h.frame(vec![],false);
        assert!(!h.controls.resume_composer,"deferred focus restoration is consumed on return");
    }
    #[test]
    fn parent_modal_disables_background_attachment_and_shortcut_buttons() {
        // Parent dialogs are rendered *after* the shell by NativeApp. Even
        // if pointer events are routed to the shell on the transition frame,
        // buttons underneath a modal must not open a new menu or attachment.
        for width in [780., 1100.] {
            let mut h = KeyboardHarness::new(width);
            // A genuinely enabled attachment path makes the negative check
            // meaningful; Unknown permissions would disable it regardless.
            h.state.guilds[0].access.owner_id = h.state.user.id.parse().ok();
            assert!(h.state.channel_permissions(&h.state.selected_channel).actions.attach.is_allowed());
            h.parent_modal_open = true;
            let out = h.frame(vec![], false);
            let attach_button = out.composer.min + Vec2::new(23., 25.);
            h.click(attach_button);
            assert!(h.controls.quick_menu.is_none(),
                "background composer menu opened under parent modal at {width}");
            h.click(Pos2::new(width - 16., 14.));
            assert!(!h.controls.shortcuts_open,
                "background keyboard shortcuts opened under parent modal at {width}");
            h.parent_modal_open = false;
            h.frame(vec![], false);
            h.click(attach_button);
            assert!(h.controls.quick_menu.is_some(),
                "attachment menu must remain usable after parent modal closes at {width}");
        }
    }
    #[test]
    fn composer_shift_enter_adds_newline_and_plain_enter_sends_without_newline() {
        let mut h=KeyboardHarness::new(1100.);
        let out=h.frame(vec![],false);h.click(out.composer.min+Vec2::new(90.,25.));
        h.frame(vec![egui::Event::Text("Linha A".into())],false);
        let out=h.frame(vec![key(egui::Key::Enter,egui::Modifiers::SHIFT)],false);
        assert_eq!(out.action,None);assert_eq!(h.composer,"Linha A\n");
        h.frame(vec![egui::Event::Text("Linha B".into())],false);
        assert_eq!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action,Some(Action::Send));
        assert_eq!(h.composer,"Linha A\nLinha B");
    }
    #[test]
    fn inserting_emoji_uses_unicode_selection_and_rejects_length_without_losing_text() {
        let mut text="A🦀B".to_owned();
        assert_eq!(insert_composer_text(&mut text,Some((2,1)),"❤️"),Some(3));
        assert_eq!(text,"A❤️B");
        let mut text="a".repeat(COMPOSER_LIMIT);
        assert!(insert_composer_text(&mut text,None,"😀").is_none());assert_eq!(text.len(),COMPOSER_LIMIT);
        assert!(insert_composer_text(&mut text,Some((0,1)),"😀").is_some());assert_eq!(text.chars().count(),COMPOSER_LIMIT);
    }
    #[test]
    fn channel_switch_resets_composer_undo_even_when_two_drafts_have_equal_text() {
        let mut h=KeyboardHarness::new(1100.);let out=h.frame(vec![],false);
        h.click(out.composer.min+Vec2::new(90.,25.));
        h.frame(vec![egui::Event::Text("Synthetic A".into())],false);
        h.state.select_channel("101".into());h.composer="Draft B".into();h.frame(vec![],false);
        h.ctx.memory_mut(|m|m.request_focus(egui::Id::new("chat-composer")));
        h.frame(vec![key(egui::Key::Z,egui::Modifiers::CTRL)],false);
        assert_eq!(h.composer,"Draft B");
    }
    #[test]
    fn composer_picker_inserts_into_text_without_sending_or_adding_a_reaction() {
        let mut h=KeyboardHarness::new(1100.);let out=h.frame(vec![],false);
        h.click(egui::pos2(out.composer.right()-60.,out.composer.top()+25.));
        h.frame(vec![],false);assert!(h.controls.composer_emoji.is_some());
        let (_,pos)=h.labels.iter().find(|(s,_)|s=="😀").unwrap();let pos=*pos+Vec2::splat(6.);
        h.click(pos);assert_eq!(h.composer,"😀");assert!(h.controls.composer_emoji.is_none());
        assert!(h.controls.message_action.is_none());assert!(h.controls.reaction_picker.is_none());
    }
    #[test]
    fn search_enter_never_sends_recent_composer_and_resize_keeps_filter_editable() {
        let mut h = KeyboardHarness::new(1100.);
        let out = h.frame(vec![], false);
        h.click(out.composer.min + Vec2::new(90., 25.));
        assert_eq!(
            h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false)
                .action,
            None
        );
        h.frame(vec![egui::Event::Text("rascunho".into())], false);
        assert_eq!(h.composer, "rascunho");
        h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], false);
        assert_eq!(
            h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false)
                .action,
            None
        );
        h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], false);
        h.frame(vec![egui::Event::Text("sem resultado".into())], false);
        h.size.x = 780.;
        h.frame(vec![], false);
        h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], false);
        assert!(h
            .ctx
            .memory(|m| m.has_focus(egui::Id::new("chat-message-search"))));
        h.frame(vec![key(egui::Key::Escape, egui::Modifiers::NONE)], false);
        assert!(h.controls.message_search.is_empty());
        assert_eq!(h.composer, "rascunho");
    }
    #[test]
    fn message_search_shortcut_works_compact_and_escape_returns_to_draft() {
        for width in [780., 1100.] {
            let mut h = KeyboardHarness::new(width);
            h.composer = "rascunho preservado".into();
            h.frame(vec![], false);
            if width == 780. {
                h.click(Pos2::new(width - 18., 44.));
                h.frame(vec![], false);
                h.frame(vec![egui::Event::Text("lupa".into())], false);
                assert_eq!(
                    h.controls.message_search, "lupa",
                    "compact search icon must focus the field"
                );
                h.frame(vec![key(egui::Key::Escape, egui::Modifiers::NONE)], false);
            }
            h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], false);
            h.frame(vec![egui::Event::Text("projetos".into())], false);
            assert_eq!(h.controls.message_search, "projetos", "width={width}");
            assert_eq!(
                h.frame(vec![key(egui::Key::Enter, egui::Modifiers::NONE)], false)
                    .action,
                None
            );
            h.frame(vec![key(egui::Key::F, egui::Modifiers::CTRL)], false);
            h.frame(vec![key(egui::Key::Escape, egui::Modifiers::NONE)], false);
            assert!(h.controls.message_search.is_empty());
            h.frame(vec![egui::Event::Text("!".into())], false);
            assert!(h.composer.contains('!'));
            assert!(h.composer.contains("rascunho preservado"));
            let before = h.composer.clone();
            h.frame(vec![key(egui::Key::Tab, egui::Modifiers::NONE)], false);
            h.frame(vec![egui::Event::Text("not-in-composer".into())], false);
            assert_eq!(h.composer, before, "Tab must still leave the composer");
        }
    }
    #[test]
    fn search_text_stays_inside_header_and_friends_field() {
        for height in [28., 36.] {
            for hint in ["Buscar", "Buscar ..."] {
                for initial in [
                    "",
                    "consulta longa repetida para testar a rolagem horizontal do campo",
                ] {
                    let ctx = egui::Context::default();
                    let mut fonts = egui::FontDefinitions::default();
                    crate::login_ui::install_fonts(&mut fonts);
                    ctx.set_fonts(fonts);
                    let mut value = initial.to_string();
                    let _ = crate::run_test_ui(&ctx,egui::RawInput::default(), |ui| {
                        let bounds =
                            Rect::from_min_size(Pos2::new(10., 10.), Vec2::new(220., height));
                        child_ui(ui, "search-regression", bounds, |ui| {
                            let (outer, response) = search(ui, &mut value, hint, 220.);
                            assert!(
                                bounds.contains_rect(outer),
                                "field outside header: {outer:?}"
                            );
                            assert!(
                                outer.contains_rect(response.rect),
                                "text outside field: {:?}",
                                response.rect
                            );
                            if hint.ends_with("...") {
                                assert!(response.rect.right() <= outer.right() - 27.);
                            } else {
                                assert!(response.rect.left() >= outer.left() + 31.);
                            }
                        });
                    });
                }
            }
        }
    }
    #[test]
    fn local_message_search_keyboard_and_compact_jump_keep_draft() {
        for (width,height) in [(1100.,760.),(780.,400.)] {
            let mut h=KeyboardHarness::new(width);
            h.size.y=height;
            h.controls.search_epoch=Some(1); // explicit offline fixture scope
            h.controls.message_search_open=true;
            h.controls.message_search="histórico".into();
            h.composer="rascunho original".into();
            let rect=h.frame(vec![],false).timeline;
            assert!(rect.height()>48.,"no retained context at {width}x{height}: {rect:?}");
            assert!(h.controls.search_results.len()>1);
            let first=h.controls.search_results.selected().unwrap().to_owned();
            h.frame(vec![key(egui::Key::F,egui::Modifiers::CTRL)],false);
            h.frame(vec![key(egui::Key::F3,egui::Modifiers::NONE)],false);
            assert_ne!(h.controls.search_results.selected(),Some(first.as_str()));
            h.frame(vec![key(egui::Key::F3,egui::Modifiers::SHIFT)],false);
            assert_eq!(h.controls.search_results.selected(),Some(first.as_str()));
            assert_eq!(h.frame(vec![key(egui::Key::Enter,egui::Modifiers::NONE)],false).action,None);
            assert_eq!(h.composer,"rascunho original");
            h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
            assert!(!h.controls.message_search_open);
            assert!(h.controls.message_search.is_empty());
            assert_eq!(h.composer,"rascunho original");
        }
    }
    #[test]
    fn local_search_hides_results_and_timeline_after_revocation() {
        let mut h=KeyboardHarness::new(780.);
        h.size.y=400.;h.controls.search_epoch=Some(1);
        h.controls.message_search="histórico".into();
        h.frame(vec![],false);
        assert!(h.controls.search_results.len()>0);
        h.state.permissions_suspended=true;
        h.frame(vec![],false);
        assert_eq!(h.controls.search_results.len(),0);
        assert!(h.labels.iter().any(|(label,_)|label.contains("Busca bloqueada")));
        assert!(h.labels.iter().any(|(label,_)|label.contains("Mensagens ocultas")));
    }
    #[test]
    fn long_unicode_search_and_sender_are_clamped_at_both_viewports() {
        for (width,height) in [(1100.,760.),(780.,400.)] {
            let mut h=KeyboardHarness::new(width);
            h.size.y=height;h.controls.search_epoch=Some(1);
            h.controls.message_search_open=true;
            h.controls.message_search="É".repeat(400);
            h.controls.message_search_author="Nome muito longo 🌿".repeat(70);
            let rect=h.frame(vec![],false).timeline;
            assert!(rect.height()>48.);
            assert_eq!(h.controls.message_search.chars().count(),message_search::TEXT_LIMIT);
            assert_eq!(h.controls.message_search_author.chars().count(),message_search::AUTHOR_LIMIT);
            assert_eq!(h.controls.search_results.len(),0);
        }
    }
    #[test]
    fn search_jump_reveals_retained_row_in_virtualized_reader() {
        let mut state=AppState::demo();
        state.locally_authenticated=true;
        state.messages.clear();
        for id in 100..=611 {
            let mut item=history_test_message(id);
            item.content=if id==120 {"Alvo exclusivo de busca local".into()}
                else {format!("Contexto sintético número {id}")};
            state.messages.push_back(item);
        }
        state.timeline_revision+=1;
        let mut controls=Controls::default();
        controls.history_ready=true;
        controls.search_epoch=Some(1);
        controls.message_search="Alvo exclusivo".into();
        controls.search_results.refresh(&state,Some((state.user.id.as_str(),1)),true,
            &controls.message_search,"",false);
        assert_eq!(controls.search_results.selected(),Some("120"));
        controls.search_results.activate();
        let ctx=egui::Context::default();
        let mut fonts=egui::FontDefinitions::default();
        crate::login_ui::install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        let (_,labels)=history_test_frame(&ctx,&state,&mut controls,vec![]);
        assert!(labels.iter().any(|(s,_)|s.contains("Alvo exclusivo de busca local")),
            "ID selected by search must be visible after a virtualized jump");
        assert!(labels.iter().any(|(s,_)|s.contains("Contexto sintético número 119"))
            ||labels.iter().any(|(s,_)|s.contains("Contexto sintético número 121")),
            "retain a neighboring message for context");
    }
    #[test]
    fn dm_names_prefer_received_display_name() {
        let c = Channel {
            kind: 1,
            recipients: vec![User {
                username: "example".into(),
                global_name: Some("Pessoa".into()),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(channel_name(&c), "Pessoa");
    }
    #[test]
    fn guild_menu_is_presentation_only_and_never_mutates_server_state(){
        let mut h=KeyboardHarness::new(1100.);
        let before=h.state.guilds.clone();
        h.frame(vec![],false);
        h.controls.guild_menu=Some(Rect::from_min_size(Pos2::new(80.,40.),Vec2::new(287.,32.)));
        h.frame(vec![],false);
        h.frame(vec![],false);
        assert!(h.controls.guild_menu.is_some(),
            "an open menu remains available for accessible keyboard use");
        assert!(h.controls.channel_admin.is_none());
        assert!(h.controls.invite_dialog.is_none());
        assert_eq!(h.state.guilds,before,"opening the menu never changes server data");
        // Escape closes the menu without carrying out any server action.
        h.frame(vec![key(egui::Key::Escape,egui::Modifiers::NONE)],false);
        assert!(h.controls.guild_menu.is_none());
        assert_eq!(h.state.guilds,before);
    }

    #[test]
    fn reference_shell_uses_measured_rail_sidebar_header_and_composer_surfaces(){
        let mut h=KeyboardHarness::new(1100.);
        let out=h.frame(vec![],false);
        assert_eq!(out.rail.left(),0.);
        assert_eq!(out.rail.width(),72.);
        assert_eq!(out.rail.top(),32.);
        assert_eq!(out.sidebar.left(),72.);
        assert_eq!(out.sidebar.width(),303.);
        assert_eq!(out.timeline.left(),375.);
        assert_eq!(out.timeline.top(),77.,"32pt title + 45pt channel header");
        assert!((out.composer.height()-58.).abs()<0.01,
            "one-line composer field is 58pt high: {:?}",out.composer);
        assert!((out.composer.left()-383.).abs()<0.01);
        assert!((out.composer.right()-1092.).abs()<0.01);
    }

    #[test]
    fn references_define_fixed_left_boundary_and_bounded_main_regions() {
        for size in [
            Vec2::new(780., 400.),
            Vec2::new(780., 560.),
            Vec2::new(1100., 760.),
            Vec2::new(1045., 839.),
            Vec2::new(1041., 845.),
            Vec2::new(941., 509.),
            Vec2::new(1892., 952.),
        ] {
            for (dm, friends) in [(false, false), (true, false), (true, true)] {
                let ctx = egui::Context::default();
                let mut fonts = egui::FontDefinitions::default();
                crate::login_ui::install_fonts(&mut fonts);
                ctx.set_fonts(fonts);
                let state = AppState::demo();
                let mut controls = Controls {
                    friends_view: friends,
                    ..Default::default()
                };
                let mut images = AvatarCache::default();
                let mut composer = String::new();
                let mut out = None;
                let _ = crate::run_test_ui(&ctx,
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                        ..Default::default()
                    },
                    |ui| {
                        out = Some(draw(
                            ui,
                            &mut View {
                                state: &state,
                                dm,
                                demo: true,
                                live: false,
                                pending: false,
                                parent_modal_open: false,
                                loading: false,
                                history_error: None,
                                voice_phase: AudioSessionPhase::Idle,
                                speech: Default::default(),
                                voice_failure: None,
                                composer: &mut composer,
                                status: "",
                                controls: &mut controls,
                                images: &mut images,
                                capture_audio: false,
                            },
                        ))
                    },
                );
                let o = out.unwrap();
                assert_eq!(o.rail.width(), SERVER_RAIL_WIDTH);
                assert_eq!(o.sidebar.right(), SERVER_RAIL_WIDTH+DEFAULT_SIDEBAR_WIDTH);
                if !friends {
                    assert!(
                        o.composer.left() >= SERVER_RAIL_WIDTH+DEFAULT_SIDEBAR_WIDTH
                            && o.composer.right() <= size.x
                            && o.composer.top() >= 70.
                            && o.composer.bottom() <= size.y
                    );
                    assert!((size.y-o.composer.bottom()-COMPOSER_BOTTOM_INSET).abs()<0.01);
                }
                assert!(o.timeline.right() <= size.x);
            }
        }
    }

    #[test]
    fn search_heading_distinguishes_normal_type_metadata_from_forward_reference() {
        for forwarded in [false,true] {
            let mut h=KeyboardHarness::new(1100.);
            let mut message=h.state.messages.back().unwrap().clone();
            message.id="990200".into();
            message.content="needle".into();
            message.interaction.forward_kind=Some(0); // Normal message type, not a forward flag.
            message.interaction.message_reference=None;
            message.interaction.message_snapshots.clear();
            if forwarded {
                message.content.clear();
                message.interaction.message_reference=Some(serde_json::from_value(
                    serde_json::json!({"type":1,"channel_id":"100","message_id":"990100"})).unwrap());
                message.interaction.message_snapshots.push(serde_json::from_value(
                    serde_json::json!({"message":{"type":0,"content":"needle","timestamp":"2026-10-18T00:00:00Z"}})).unwrap());
            }
            h.state.messages.clear();
            assert!(h.state.push_message(message));
            h.controls.search_epoch=Some(1);
            h.controls.message_search="needle".into();
            h.frame(vec![],false);h.frame(vec![],false);
            let heading=&h.labels.iter().find(|(label,_)|label.starts_with("1/1 •")).unwrap().0;
            assert_eq!(heading.contains("Encaminhada"),forwarded,"{heading}");
        }
    }
    #[test]
    fn author_and_attachment_search_suppress_arrival_motion_like_text_search() {
        for filter in 0..3 {
            let mut h=KeyboardHarness::new(1100.);
            h.frame(vec![],false);
            if filter==0 {h.controls.message_search_author="Marina".into();}
            if filter==1 {h.controls.message_search_attachment=true;}
            h.controls.history_layout.following_bottom=true;
            let mut message=h.state.messages.back().unwrap().clone();
            message.id="990100".into();
            assert!(h.state.push_message(message));
            h.frame(vec![],false);
            let frame=h.ctx.data(|data|data.get_temp::<chat_motion::MotionFrame>(
                egui::Id::new("chat-motion-frame-v1"))).unwrap();
            if filter<2 {assert!(frame.fresh.is_empty(),"active filter {filter}");}
            else {assert!(!frame.fresh.is_empty(),"unfiltered new rows still animate");}
        }
    }
    #[test]
    fn motion_does_not_change_chat_hit_regions_in_780x400_or_1100x760() {
        for (width, height) in [(780., 400.), (1100., 760.)] {
            let mut harness = KeyboardHarness::new(width);
            harness.size.y = height;
            harness.network = true; // Authenticated-looking synthetic state only.
            harness.state.locally_authenticated = true;
            let initial = harness.frame(vec![], false);
            assert_eq!(initial.rail.width(), SERVER_RAIL_WIDTH);
            assert!(initial.timeline.width() > 0. && initial.timeline.height() > 0.);
            assert!(initial.composer.left() >= initial.sidebar.right());
            assert!(initial.composer.right() <= width);
            assert!(initial.composer.bottom() <= height);
            harness.controls.reduce_motion = true;
            let still = harness.frame(vec![], false);
            assert_eq!(initial.rail, still.rail);
            assert_eq!(initial.sidebar, still.sidebar);
            assert_eq!(initial.timeline, still.timeline);
            assert_eq!(initial.composer, still.composer);
            // No synthetic action can be dispatched just by the animation.
            assert!(still.action.is_none());
        }
    }

    #[test]
    fn shell_dividers_are_one_physical_pixel_at_fractional_dpr() {
        for dpr in [0.9,1.,1.1,1.25,1.5,2.] {
            let top=shell_divider_segment(Pos2::new(0.,26.),Pos2::new(1045.,26.),dpr);
            let vertical=shell_divider_segment(Pos2::new(336.,26.),Pos2::new(336.,839.),dpr);
            // Each axis-aligned stroke spans one pixel in the physical raster.
            for p in top {
                assert!(((p.y*dpr).fract()-0.5).abs()<0.0001,"horizontal dpr={dpr} {p:?}");
                assert!(((p.x*dpr).round()-p.x*dpr).abs()<0.0001);
            }
            for p in vertical {
                assert!(((p.x*dpr).fract()-0.5).abs()<0.0001,"vertical dpr={dpr} {p:?}");
                assert!(((p.y*dpr).round()-p.y*dpr).abs()<0.0001);
            }
        }
    }
    #[test]
    fn multiline_composer_geometry_matches_text_edit_and_bottom_actions() {
        // These are the actual rect widths on the 780 and 1100 layouts.
        for width in [444.,764.,1136.] {
            for tools in [78.,116.] {
                let measured=composer_text_width(width,tools);
                let composer_width=width-16.;
                let editor_right=composer_width-tools;
                let editor_left=50.;
                assert!((measured-(editor_right-editor_left).max(24.)).abs()<0.01);
            }
        }
        for input_height in [30.,52.,84.,110.] {
            let input_top=100.;
            let top=composer_action_top(input_top,input_height);
            assert!(top>=input_top+10.);
            assert!(top+30.<=input_top+input_height+16.);
            // Both rows have the same optical center at a single-line draft;
            // a multiline draft anchors tools at the last editable line.
            assert!((top-(input_top+14.+input_height-30.)).abs()<0.01);
        }
        let line_height=19.;
        assert!((composer_text_top(100.,30.,line_height)-119.5).abs()<0.01);
        assert_eq!(composer_text_top(100.,84.,line_height),114.);
        assert!((composer_action_top(100.,30.)+15.-129.).abs()<0.01);
    }
    #[test]
    fn single_line_placeholder_is_centered_in_actual_composer_surface() {
        for (width,height) in [(780.,400.),(1100.,760.)] {
            let mut h=KeyboardHarness::new(width);
            h.size.y=height;
            let output=h.frame(vec![],false);
            let placeholder=h.labels.iter()
                .find(|(label,_)|label.starts_with("Conversar em #"))
                .unwrap_or_else(||panic!("composer placeholder absent: {:?}",h.labels));
            let text_height=h.ctx.fonts_mut(|fonts|fonts.row_height(&font(16.,"regular")));
            let text_center=placeholder.1.y+text_height*0.5;
            assert!((text_center-output.composer.center().y).abs()<=4.,
                "placeholder misaligned: text center {text_center}, composer center {}, viewport {width}x{height}",
                output.composer.center().y);
        }
    }
    #[test]
    fn enlarged_ui_zoom_keeps_wide_custom_sidebar_from_crushing_composer() {
        // A 780x400 physical viewport with egui zoom 125% yields an
        // effective 624x320pt logical shell. Keep the persisted user width,
        // but adapt its displayed width to the actual available space.
        for (width,height) in [(624.,320.),(709.,364.),(780.,400.),(880.,608.)] {
            let mut h=KeyboardHarness::new(width);
            h.size.y=height;
            h.controls.sidebar_width=360.;
            h.composer="Mensagem sintética para conferir quebra de linha\n".repeat(9);
            h.controls.preview_voice=true;
            let out=h.frame(vec![],false);
            assert!(out.timeline.width()>=280.,
                "chat collapsed to {}pt at logical viewport {}pt",
                out.timeline.width(),width);
            assert!(out.composer.width()>=264.);
            assert!(out.composer.top()>=out.timeline.top());
            assert!((out.composer.bottom()-(height-COMPOSER_BOTTOM_INSET)).abs()<0.1);
            assert_eq!(h.controls.sidebar_width,360.,
                "temporary zoom must not overwrite the user's sidebar preference");
        }
        assert_eq!(visible_sidebar_width(360.,624.),272.);
        assert_eq!(visible_sidebar_width(360.,1100.),360.);
        assert_eq!(visible_sidebar_width(276.,624.),272.);
        assert_eq!(visible_sidebar_width(f32::NAN,780.),303.);
        // Zoomed compact 780x400 with voice dock leaves 88pt below the
        // header, so the optional banner must disappear rather than
        // displacing the remaining channel rows.
        assert_eq!(sidebar_banner_height(320.-154.-8.-26.-44.),0.);
    }
    #[test]
    fn compact_guild_banner_reserves_scrolling_channel_rows() {
        for available in [0.,42.,80.,105.,115.,116.,159.,168.,195.,196.,235.,236.,250.,265.,266.,350.] {
            let height=sidebar_banner_height(available);
            assert!([0.,56.,86.].contains(&height));
            if height>0. {
                assert!(available-height-10.>=170.,
                    "channel list clipped by banner at available={available}");
            }
        }
        assert_eq!(sidebar_banner_height(168.),0.);
        assert_eq!(sidebar_banner_height(200.),0.);
        assert_eq!(sidebar_banner_height(250.),56.);
        assert_eq!(sidebar_banner_height(266.),86.);
        assert_eq!(sidebar_banner_height(88.),0.);
    }
    #[test]
    fn dock_share_labels_distinguish_capture_chooser_and_denial() {
        let base=ShareControl{block:ShareBlock::None,phase:SharePhase::Idle};
        assert_eq!(share_status_label(base),"Escolha uma tela para transmitir");
        assert_eq!(share_status_label(ShareControl{phase:SharePhase::AwaitingConsent,..base}),
            "Preparando transmissão…");
        assert_eq!(share_status_label(ShareControl{phase:SharePhase::Capturing,..base}),
            "Capturando sua tela");
        assert_eq!(share_status_label(ShareControl{block:ShareBlock::Denied("denied"),..base}),
            "Falha na transmissão (veja o motivo)");
        assert_eq!(share_status_label(ShareControl{block:ShareBlock::Demo,..base}),
            "Prévia sem transmissão");
        assert_eq!(share_status_label(ShareControl{
            block:ShareBlock::Suspended,phase:SharePhase::Capturing
        }),"Permissões suspensas");
    }
    #[test]
    fn long_draft_with_voice_dock_preserves_compact_timeline_and_baseline() {
        for (width,height) in [(780.,400.),(1100.,760.)] {
            let mut h=KeyboardHarness::new(width);
            h.size.y=height;
            h.controls.preview_voice=true;
            h.composer="Linha sintética de texto para medir o compositor\n".repeat(12);
            let result=h.frame(vec![],false);
            assert!(result.composer.height()>100., "multiline not accounted for");
            assert!(result.composer.top()>70., "composer covered header: {:?}",result.composer);
            assert!(result.timeline.height()>32., "no reading space: {:?}",result.timeline);
            assert!((result.composer.bottom()-(height-COMPOSER_BOTTOM_INSET)).abs()<0.01);
            assert!(result.composer.left()>=result.sidebar.right());
        }
    }

    #[test]
    fn settings_and_account_motion_render_in_compact_offline_egui() {
        let ctx = egui::Context::default();
        let mut fonts = egui::FontDefinitions::default();
        crate::login_ui::install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        let user = User {
            id: "fixture-account".into(),
            username: "Fixture".into(),
            ..Default::default()
        };
        let mut open = true;
        let mut tab = crate::modal_ui::SettingsTab::Account;
        let result = crate::run_test_ui(
            &ctx,
            egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, Vec2::new(780., 400.))),
                ..Default::default()
            },
            |ui| {
                ui.ctx().data_mut(|data|data.insert_temp(
                    egui::Id::new("chat-reduce-motion"), true));
                crate::modal_ui::settings(ui.ctx(), &mut open, &mut tab,
                    "Fixture", None, None, |ui, _tab| {
                        let action = crate::account_ui::show(ui, &user, None, true, false, false);
                        assert!(action.is_none());
                    });
            },
        );
        assert!(open);
        assert!(!result.shapes.is_empty());
    }

    #[test]
    fn banner_cover_preserves_center_and_keeps_uv_inside_source() {
        for (source,dest) in [
            (Vec2::new(960.,540.),Vec2::new(276.,92.)),
            (Vec2::new(540.,960.),Vec2::new(276.,92.)),
            (Vec2::new(256.,144.),Vec2::new(276.,92.)),
            (Vec2::splat(64.),Vec2::new(276.,92.)),
        ] {
            let uv=banner_cover_uv(source,dest);
            assert!(uv.min.x>=0.&&uv.min.y>=0.&&uv.max.x<=1.&&uv.max.y<=1.);
            assert!((uv.center().x-0.5).abs()<0.0001 && (uv.center().y-0.5).abs()<0.0001);
            let crop=Vec2::new(source.x*uv.width(),source.y*uv.height());
            assert!((crop.x/crop.y - dest.x/dest.y).abs()<0.001);
        }
    }
}
    #[test]
    fn embed_url_and_attachment_size_are_explicit_in_the_ui() {
        assert!(safe_embed_url("https://example.org/page"));
        for invalid in ["http://example.org","javascript:alert(1)","https://name:secret@example.org","https://name@example.org","//example.org"] {
            assert!(!safe_embed_url(invalid),"unsafe embed URL: {invalid}");
        }
        assert_eq!(attachment_size_text(0),"0 B");
        assert_eq!(attachment_size_text(1023),"1023 B");
        assert_eq!(attachment_size_text(1024),"1.0 KB");
        assert_eq!(attachment_size_text(1024*1024),"1.0 MB");
    }
