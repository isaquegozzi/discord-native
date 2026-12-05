//! Independent egui implementation of the user's four overlay references.
//! Manual audio settings and scalar telemetry; device/session work belongs to the parent.
#[path = "overlay_motion.rs"]
mod overlay_motion;
use egui::{Align, Color32, FontFamily, FontId, Rect, RichText, Sense, Stroke, Vec2};
use crate::chat_ui::{Glyph, paint_icon};
use discord_native_egui::audio_control::{DeviceCatalog, DeviceInfo, InputProfile, NoiseSuppression, Telemetry};

pub const PANEL: Color32 = Color32::from_rgb(26, 26, 30);
pub const BODY: Color32 = Color32::from_rgb(32, 32, 36);
pub const SURFACE: Color32 = Color32::from_rgb(38, 38, 43);
pub const MUTED: Color32 = Color32::from_rgb(151, 151, 159);
/// Shared, semantic native design tokens. Keep modal and control geometry here
/// so new overlays do not silently drift away from the settings surface.
pub const DIALOG: Color32 = Color32::from_rgb(31, 31, 35);
pub const SHELL_BASE: Color32 = Color32::from_rgb(18, 18, 20);
pub const SHELL_MAIN: Color32 = Color32::from_rgb(26, 26, 30);
pub const SHELL_FIELD: Color32 = Color32::from_rgb(34, 35, 39);
pub const SHELL_SELECTED: Color32 = Color32::from_rgb(44, 45, 50);
/// Quiet 1-physical-pixel strokes and shell separators, distinct from selected
/// row fills so a selected row can use the measured #2c2d32 surface.
pub const SHELL_BORDER: Color32 = Color32::from_rgb(41, 41, 45);
/// Structural boundaries only (shell headers, column edges and panels).
/// Neighboring controls should be separated by spacing/surface changes.
pub const SHELL_DIVIDER: Color32 = Color32::from_rgb(41, 41, 45);
pub const BRAND_ACCENT: Color32 = Color32::from_rgb(88, 101, 242);
pub const SUCCESS: Color32 = Color32::from_rgb(67, 181, 129);
pub const DANGER_TEXT: Color32 = Color32::from_rgb(255, 128, 139);
pub const FIELD: Color32 = Color32::from_rgb(22, 23, 27);
pub const STROKE: Color32 = Color32::from_rgb(58, 60, 67);
pub const TEXT: Color32 = Color32::from_rgb(251, 251, 251);
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(185, 187, 194);
pub const ERROR: Color32 = Color32::from_rgb(255, 151, 162);
pub const SPACING: f32 = 8.;
pub const ACTION_HEIGHT: f32 = 36.;
pub const CONTROL_RADIUS: u8 = 8;
pub const DIALOG_RADIUS: u8 = 12;
pub const DIALOG_PADDING: i8 = 18;
const WHITE: Color32 = Color32::from_rgb(242, 243, 245);
const SECONDARY:Color32=Color32::from_rgb(171,172,178);
const BRAND: Color32 = BRAND_ACCENT;
const LINE: Color32 = Color32::from_rgb(52, 52, 58);

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ActionKind { Primary, Secondary, Quiet, Danger }

pub fn dialog_frame(editing:bool)->egui::Frame{
    egui::Frame::new()
        .fill(if editing{PANEL}else{DIALOG})
        .corner_radius(if editing{0}else{DIALOG_RADIUS})
        .inner_margin(if editing{12}else{DIALOG_PADDING})
}

/// A consistent control skin, used by invite, channel management and settings.
/// The temporary UI scope keeps overrides out of the surrounding chat shell.
pub fn dialog_controls(ui:&mut egui::Ui){
    // TextEdit, Checkbox, RadioButton and DragValue consult TextStyle rather
    // than the RichText wrappers used for headings. Match their fonts too.
    let styles=&mut ui.style_mut().text_styles;
    styles.insert(egui::TextStyle::Body,font(14.,false));
    styles.insert(egui::TextStyle::Button,FontId::new(14.,FontFamily::Name("login-medium".into())));
    styles.insert(egui::TextStyle::Small,font(12.,false));
    styles.insert(egui::TextStyle::Heading,font(20.,true));
    ui.visuals_mut().override_text_color=Some(TEXT);
    ui.visuals_mut().selection.bg_fill=BRAND.gamma_multiply(0.45);
    ui.visuals_mut().selection.stroke=Stroke::new(1.,TEXT);
    let widgets=&mut ui.visuals_mut().widgets;
    widgets.inactive.bg_fill=FIELD;widgets.inactive.weak_bg_fill=FIELD;
    widgets.hovered.bg_fill=Color32::from_rgb(44,45,52);
    widgets.hovered.weak_bg_fill=widgets.hovered.bg_fill;
    widgets.active.bg_fill=Color32::from_rgb(52,53,62);
    for visuals in [&mut widgets.noninteractive,&mut widgets.inactive,&mut widgets.hovered,&mut widgets.active]{
        visuals.corner_radius=CONTROL_RADIUS.into();
        visuals.bg_stroke=Stroke::new(1.,STROKE);
    }
    widgets.active.bg_stroke=Stroke::new(1.5,BRAND);
    ui.spacing_mut().interact_size.y=ACTION_HEIGHT;
}

/// Shell controls retain the quieter background required by dense message
/// rows; modal controls use `dialog_controls` for stronger field boundaries.
pub fn shell_controls(ui:&mut egui::Ui){
    ui.visuals_mut().selection.bg_fill=BRAND_ACCENT.gamma_multiply(0.45);
    ui.visuals_mut().selection.stroke=Stroke::new(1.,TEXT);
    ui.visuals_mut().widgets.noninteractive.fg_stroke.color=MUTED;
    let widgets=&mut ui.visuals_mut().widgets;
    widgets.inactive.bg_fill=SHELL_FIELD;
    widgets.inactive.weak_bg_fill=SHELL_FIELD;
    widgets.inactive.bg_stroke=Stroke::NONE;
    widgets.hovered.bg_fill=SHELL_SELECTED;
    widgets.hovered.weak_bg_fill=SHELL_SELECTED;
    widgets.hovered.bg_stroke=Stroke::NONE;
    widgets.active.bg_fill=SHELL_SELECTED;
    widgets.active.bg_stroke=Stroke::NONE;
}

pub fn label(ui:&mut egui::Ui,value:&str){
    ui.label(medium(value,13.).color(TEXT_SECONDARY));
}

#[derive(Clone, Copy)]
struct PendingIndicatorClock {
    began: f64,
    last_frame: u64,
}

/// Tiny painter-only busy indicator with a finite 0.55-second movement budget.
/// A pending request that lasts longer shows a static indicator, without
/// keeping the application redrawing or inventing progress.
pub fn pending_label(ui:&mut egui::Ui,message:&str){
    ui.horizontal(|ui|{
        let (rect,_)=ui.allocate_exact_size(Vec2::splat(16.),Sense::hover());
        if ui.is_rect_visible(rect){
            let reduce=ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
            let now=ui.input(|i|i.time);
            let frame=ui.ctx().cumulative_frame_nr();
            let clock=ui.id().with("pending-label-motion");
            let began=ui.ctx().data_mut(|data|{
                let previous=data.get_temp::<PendingIndicatorClock>(clock);
                let began=previous.filter(|p|frame.saturating_sub(p.last_frame)<=1)
                    .map_or(now,|p|p.began);
                data.insert_temp(clock,PendingIndicatorClock{began,last_frame:frame});
                began
            });
            let elapsed=(now-began).max(0.);
            let animating=!reduce&&elapsed<0.55;
            // Exactly one revolution; on the final frame the static spokes
            // match the stopped position without a visual jump.
            let phase=if animating{(elapsed/0.55) as f32*std::f32::consts::TAU}else{0.};
            for n in 0..8 {
                let angle=std::f32::consts::TAU*n as f32/8.+phase;
                let direction=Vec2::new(angle.cos(),angle.sin());
                let start=rect.center()+direction*4.;
                let end=rect.center()+direction*7.;
                let alpha=if reduce{135}else{55+n*25};
                ui.painter().line_segment([start,end],
                    Stroke::new(1.8,Color32::from_white_alpha(alpha)));
            }
            if animating{ui.ctx().request_repaint_after(std::time::Duration::from_millis(16));}
        }
        ui.label(text(message,13.,false).color(TEXT_SECONDARY));
    });
}

pub fn action(ui:&mut egui::Ui,label:&str,enabled:bool,kind:ActionKind,width:f32)->egui::Response{
    action_height(ui,label,enabled,kind,width,ACTION_HEIGHT)
}

pub fn compact_action(ui:&mut egui::Ui,label:&str,enabled:bool,kind:ActionKind)->egui::Response{
    action_height(ui,label,enabled,kind,0.,32.)
}

fn action_height(ui:&mut egui::Ui,label:&str,enabled:bool,kind:ActionKind,width:f32,height:f32)->egui::Response{
    ui.scope(|ui|{
        ui.spacing_mut().button_padding=Vec2::new(14.,0.);
        let (idle,hover,active)=match kind{
            ActionKind::Primary=>(BRAND,Color32::from_rgb(71,82,196),Color32::from_rgb(60,69,165)),
            ActionKind::Secondary=>(Color32::from_rgb(48,49,56),Color32::from_rgb(61,63,72),Color32::from_rgb(72,74,83)),
            ActionKind::Quiet=>(DIALOG,Color32::from_rgb(47,48,55),Color32::from_rgb(58,59,68)),
            ActionKind::Danger=>(Color32::from_rgb(181,57,65),Color32::from_rgb(205,66,76),Color32::from_rgb(157,51,62)),
        };
        let v=&mut ui.visuals_mut().widgets;
        for (visual,fill) in [(&mut v.inactive,idle),(&mut v.hovered,hover),(&mut v.active,active)]{
            visual.bg_fill=fill;visual.weak_bg_fill=fill;visual.bg_stroke=Stroke::NONE;
            visual.corner_radius=CONTROL_RADIUS.into();
        }
        v.noninteractive.bg_fill=idle.gamma_multiply(0.45);
        v.noninteractive.weak_bg_fill=v.noninteractive.bg_fill;
        v.noninteractive.bg_stroke=Stroke::NONE;
        v.noninteractive.corner_radius=CONTROL_RADIUS.into();
        let response=ui.add_enabled(enabled,egui::Button::new(medium(label,14.).color(TEXT))
            .min_size(Vec2::new(width.max(0.),height))
            .corner_radius(CONTROL_RADIUS).stroke(Stroke::NONE));
        let reduce=ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
        if enabled&&ui.is_rect_visible(response.rect){
            let focus=response.hovered()||response.has_focus();
            let t=if reduce{f32::from(focus)}else{ui.ctx().animate_bool_with_time(response.id.with("ds-action-focus"),focus,0.14)};
            if t>0. {
                let color=if response.has_focus(){Color32::from_rgb(166,181,255)}
                    else{Color32::from_white_alpha(54)};
                ui.painter().rect_stroke(response.rect,CONTROL_RADIUS,
                    Stroke::new(if response.has_focus(){1.5}else{1.},color.gamma_multiply(t)),
                    egui::StrokeKind::Inside);
            }
        }
        response
    }).inner
}

pub fn side_tab(ui:&mut egui::Ui,label:&str,selected:bool,width:f32)->egui::Response{
    ui.scope(|ui|{
        let widgets=&mut ui.visuals_mut().widgets;
        widgets.inactive.bg_fill=if selected{Color32::from_rgb(49,50,58)}else{Color32::TRANSPARENT};
        widgets.inactive.weak_bg_fill=widgets.inactive.bg_fill;
        widgets.hovered.bg_fill=Color32::from_rgb(47,48,55);
        widgets.hovered.weak_bg_fill=widgets.hovered.bg_fill;
        let response=ui.add_sized([width,36.],egui::Button::new(medium(label,14.)
            .color(if selected{TEXT}else{TEXT_SECONDARY})).corner_radius(CONTROL_RADIUS).stroke(Stroke::NONE));
        if ui.is_rect_visible(response.rect){
            let reduce=ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
            let t=if reduce{f32::from(selected)}else{ui.ctx().animate_bool_with_time(response.id.with("ds-selected-tab"),selected,0.18)};
            if t>0.{
                ui.painter().rect_filled(egui::Rect::from_center_size(
                    response.rect.left_center()+Vec2::new(2.,0.),Vec2::new(2.,20.*t)),1,BRAND.gamma_multiply(t));
            }
            if response.has_focus(){
                ui.painter().rect_stroke(response.rect,CONTROL_RADIUS,
                    Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);
            }
        }
        response
    }).inner
}

pub fn text(value: impl Into<String>, size: f32, bold: bool) -> RichText {
    RichText::new(value).font(font(size, bold)).line_height(Some(if size>=24.{30.}else if size>=16.{20.}else if size>=14.{18.}else{16.}))
}
fn font(size: f32, bold: bool) -> FontId {
    FontId::new(size, FontFamily::Name(if bold { "login-semibold" } else { "login-regular" }.into()))
}
fn medium(value:impl Into<String>,size:f32)->RichText{
    text(value,size,false).font(FontId::new(size,FontFamily::Name("login-medium".into())))
}

fn label_at(ui: &egui::Ui, pos: egui::Pos2, value: &str, size: f32, color: Color32) {
    ui.painter().text(pos, egui::Align2::LEFT_CENTER, value, font(size, false), color);
}
fn medium_label_at(ui:&egui::Ui,pos:egui::Pos2,value:&str,size:f32,color:Color32){
    ui.painter().text(pos,egui::Align2::LEFT_CENTER,value,
        FontId::new(size,FontFamily::Name("login-medium".into())),color);
}
/// Painter-only controls still need the same Space/Enter activation as native
/// egui widgets. Only the focused control consumes the key.
fn keyboard_activation(ui:&egui::Ui,response:&egui::Response)->bool{
    response.has_focus()&&ui.input_mut(|input|{
        input.consume_key(egui::Modifiers::NONE,egui::Key::Space)
            || input.consume_key(egui::Modifiers::NONE,egui::Key::Enter)
    })
}
fn rule(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.), Sense::hover());
    ui.painter().line_segment([r.left_center(), r.right_center()], Stroke::new(1., SHELL_DIVIDER));
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SettingsTab {
    Account,
    Appearance,
    Accessibility,
    Notifications,
    #[default]
    Voice,
}
pub fn settings_tab_title(tab:SettingsTab)->&'static str{
    match tab {
        SettingsTab::Account=>"Minha conta",
        SettingsTab::Appearance=>"Aparência",
        SettingsTab::Accessibility=>"Acessibilidade",
        SettingsTab::Notifications=>"Notificações",
        SettingsTab::Voice=>"Voz e vídeo",
    }
}

#[derive(Clone,Copy)]
struct SettingsFocus { opener:Option<egui::Id>, last_frame:u64 }

pub(crate) fn clear_settings_motion(ctx: &egui::Context) {
    overlay_motion::clear(ctx,egui::Id::new("settings-window-open"));
    overlay_motion::clear(ctx,egui::Id::new("settings-tab-change"));
}

#[derive(Default)]
pub struct AudioPreview {
    pub settings: discord_native_egui::audio_control::Settings,
    pub devices: DeviceCatalog,
    pub telemetry: Telemetry,
    pub enabled: bool,
    pub voice_active: bool,
    pub loading_devices: bool,
    pub error: Option<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioAction { RefreshDevices, StartMicTest, StopMicTest }

pub fn slider(ui:&mut egui::Ui,id:&str,value:&mut f32,max:f32,sensitivity:bool)->egui::Response{
    let mut edit=*value;
    let response=ui.scope_builder(egui::UiBuilder::new().id(ui.id().with(id)),|ui|{
        ui.spacing_mut().slider_width=ui.available_width();ui.spacing_mut().interact_size.y=24.;
        let visuals=ui.visuals_mut();visuals.selection.bg_fill=Color32::TRANSPARENT;
        visuals.widgets.noninteractive.bg_fill=Color32::TRANSPARENT;
        for v in [&mut visuals.widgets.inactive,&mut visuals.widgets.hovered,&mut visuals.widgets.active]{
            v.bg_fill=Color32::TRANSPARENT;v.weak_bg_fill=Color32::TRANSPARENT;v.bg_stroke=Stroke::NONE;v.fg_stroke=Stroke::NONE;v.expansion=0.;
        }
        ui.add(egui::Slider::new(&mut edit,0. ..=max).step_by(0.01).show_value(false).clamping(egui::SliderClamping::Edits).handle_shape(egui::style::HandleShape::Circle))
    }).inner;
    if response.changed()&&response.enabled(){*value=edit;}
    let radius=response.rect.height()/2.5;let track=response.rect.shrink2(Vec2::new(radius,0.));let x=egui::lerp(track.x_range(),(*value/max).clamp(0.,1.));let y=track.center().y;
    let enabled=response.enabled();
    let rail=if sensitivity{Color32::from_rgb(61,158,96)}else{Color32::from_rgb(71,72,81)};
    ui.painter().line_segment([egui::pos2(track.left(),y),egui::pos2(track.right(),y)],Stroke::new(4.,rail));
    ui.painter().line_segment([egui::pos2(track.left(),y),egui::pos2(x,y)],Stroke::new(4.,if sensitivity{Color32::from_rgb(250,189,58)}else{BRAND}));
    ui.painter().circle_filled(egui::pos2(x,y+1.),8.5,Color32::from_black_alpha(45));
    ui.painter().circle_filled(egui::pos2(x,y),8.,if enabled{Color32::WHITE}else{Color32::from_gray(135)});
    if response.has_focus(){ui.painter().circle_stroke(egui::pos2(x,y),11.,Stroke::new(1.5,Color32::from_rgb(163,181,255)));}
    let name=if sensitivity{"Sensibilidade de entrada"}else if max>1.{"Volume de saída"}else{"Volume de entrada"};
    response.widget_info(||egui::WidgetInfo::slider(enabled,f64::from(*value),name));
    response.on_hover_text(if sensitivity{format!("{:.0} dBFS",*value*100.-100.)}else{format!("{:.0}%",*value*100.)})
}

pub fn button(ui:&mut egui::Ui,label:&str,enabled:bool,primary:bool,small:bool)->egui::Response{
    let kind=if primary{ActionKind::Primary}else{ActionKind::Secondary};
    if small{compact_action(ui,label,enabled,kind)}
    else{action_height(ui,label,enabled,kind,0.,40.)}
}
fn control_visuals(ui:&mut egui::Ui){
    ui.visuals_mut().override_text_color=Some(WHITE);
    ui.visuals_mut().selection.bg_fill=Color32::from_rgb(66,73,143);
    ui.style_mut().text_styles.insert(egui::TextStyle::Button,font(14.,false));
    ui.style_mut().text_styles.insert(egui::TextStyle::Body,font(14.,false));
    let widgets=&mut ui.visuals_mut().widgets;
    for v in [&mut widgets.inactive,&mut widgets.hovered,&mut widgets.active]{
        v.corner_radius=6.into();
    }
}
fn choice(ui:&mut egui::Ui,id:egui::Id,label:&str,selected:bool,enabled:bool)->egui::Response{
    let (rect,_)=ui.allocate_exact_size(Vec2::new(ui.available_width(),36.),Sense::hover());
    let response=ui.interact(rect,id,if enabled{Sense::click()}else{Sense::hover()});
    if selected||response.hovered(){ui.painter().rect_filled(rect,6,if selected{Color32::from_rgb(57,58,66)}else{Color32::from_rgb(48,49,56)});}
    if response.has_focus(){ui.painter().rect_stroke(rect,6,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);}
    let label_rect=Rect::from_min_max(rect.min+Vec2::new(12.,0.),rect.max-Vec2::new(36.,0.));
    ui.painter().with_clip_rect(label_rect).text(label_rect.left_center(),egui::Align2::LEFT_CENTER,label,font(14.,false),if enabled{WHITE}else{MUTED});
    if selected{
        let points=[rect.right_center()+Vec2::new(-22.,0.),rect.right_center()+Vec2::new(-18.,4.),rect.right_center()+Vec2::new(-11.,-4.)];
        ui.painter().add(egui::Shape::line(points.to_vec(),Stroke::new(2.,WHITE)));
    }
    response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel,enabled,selected,label));
    response.on_hover_text(label)
}

fn nav_row(ui: &mut egui::Ui, title: &str, icon: Glyph, selected: bool, available: bool) -> bool {
    let (r, response) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 36.), if available{Sense::click()}else{Sense::hover()});
    if selected || (available && response.hovered()) { ui.painter().rect_filled(r, 8, if selected { SHELL_SELECTED } else { Color32::from_rgb(37, 38, 43) }); }
    if response.has_focus(){ui.painter().rect_stroke(r,8,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);}
    response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel,available,selected,title));
    let color = if !available{Color32::from_rgb(105,106,113)}else if selected{WHITE}else{MUTED};
    paint_icon(ui.painter(), Rect::from_center_size(r.left_center()+Vec2::new(17.,0.),Vec2::splat(20.)), icon, color);
    label_at(ui, r.left_center()+Vec2::new(40.,0.),title,14.,color);
    if !available { response.on_hover_text("Ainda indisponível neste cliente."); false } else { response.clicked() }
}
fn group(ui: &mut egui::Ui, name: &str) {
    ui.add_space(12.); rule(ui); ui.add_space(16.);
    ui.label(text(name,12.,false).color(MUTED)); ui.add_space(6.);
}

/// Shared presentation for the measured settings pages. These controls own no
/// backend state: callers pass only preferences that actually persist.
pub fn settings_page_title(ui:&mut egui::Ui,title:&str,description:&str){
    ui.label(medium(title,24.).line_height(Some(32.)).color(TEXT));
    ui.add_space(8.);
    ui.add(egui::Label::new(text(description,14.,false).color(TEXT_SECONDARY)).wrap());
    ui.add_space(28.);
}
pub fn settings_section(ui:&mut egui::Ui,title:&str){
    ui.add_space(18.);
    ui.label(text(title,12.,true).color(MUTED));
    ui.add_space(8.);
}
pub fn settings_card<R>(ui:&mut egui::Ui,add:impl FnOnce(&mut egui::Ui)->R)->R{
    // A settings section already has a distinct BODY fill and its heading;
    // outlining every card adds distracting nested rectangles.
    egui::Frame::new().fill(BODY)
        .corner_radius(8).inner_margin(24).show(ui,|ui|{
            ui.set_width(ui.available_width());
            add(ui)
        }).inner
}
pub fn settings_note(ui:&mut egui::Ui,message:&str){
    ui.add_space(14.);
    egui::Frame::new().fill(Color32::from_rgba_unmultiplied(151,151,159,14))
        .corner_radius(8).inner_margin(egui::Margin::symmetric(14,10)).show(ui,|ui|{
            ui.add(egui::Label::new(text(message,13.,false).color(MUTED)).wrap());
        });
}
/// 48x24 switch with a full-row hit target and an explicit semantic state.
pub fn settings_switch(ui:&mut egui::Ui,label:&str,description:&str,value:&mut bool,enabled:bool)->bool{
    let (rect,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),64.),
        if enabled{Sense::click()}else{Sense::hover()});
    if enabled&&response.hovered(){ui.painter().rect_filled(rect.shrink2(Vec2::new(-8.,2.)),6,Color32::from_white_alpha(8));}
    fitted_settings(ui,label,Rect::from_min_max(rect.min,rect.max-Vec2::new(72.,36.)),16.,if enabled{TEXT}else{MUTED});
    wrapped_settings(ui,description,Rect::from_min_max(
        rect.min+Vec2::new(0.,26.),rect.max-Vec2::new(72.,0.)),14.,MUTED);
    let track=Rect::from_center_size(egui::pos2(rect.right()-24.,rect.top()+20.),Vec2::new(48.,24.));
    ui.painter().rect_filled(track,12,if *value{BRAND}else if enabled{Color32::from_rgb(71,72,81)}else{Color32::from_rgb(54,55,62)});
    let knob_x=if *value{track.right()-12.}else{track.left()+12.};
    ui.painter().circle_filled(egui::pos2(knob_x,track.center().y),8.,if enabled{Color32::WHITE}else{Color32::from_gray(145)});
    if response.has_focus(){ui.painter().rect_stroke(rect,6,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);}
    response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::Checkbox,enabled,*value,label));
    if response.clicked(){response.request_focus();}
    let clicked=enabled&&(response.clicked()||keyboard_activation(ui,&response));
    let _=if enabled{response.on_hover_text(label)}else{response.on_hover_text("Ainda indisponível neste cliente.")};
    if clicked{*value=!*value;true}else{false}
}
fn wrapped_settings(ui:&egui::Ui,label:&str,rect:Rect,size:f32,color:Color32){
    let mut job=egui::text::LayoutJob::simple(label.to_owned(),font(size,false),color,rect.width().max(1.));
    job.wrap.max_rows=2;job.wrap.overflow_character=Some('…');
    let galley=ui.fonts_mut(|f|f.layout_job(job));
    ui.painter().galley(rect.left_top(),galley,color);
}
fn fitted_settings(ui:&egui::Ui,label:&str,rect:Rect,size:f32,color:Color32){
    let mut job=egui::text::LayoutJob::simple(label.to_owned(),font(size,false),color,rect.width().max(1.));
    job.wrap.max_rows=1;job.wrap.overflow_character=Some('…');
    let galley=ui.fonts_mut(|f|f.layout_job(job));
    ui.painter().galley(egui::pos2(rect.left(),rect.center().y-galley.size().y/2.),galley,color);
}
/// A measured theme preview tile. Only the active dark theme is selectable;
/// the others stay visibly present but disabled and honest.
pub fn theme_option(ui:&mut egui::Ui,label:&str,selected:bool,enabled:bool)->egui::Response{
    let (rect,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),108.),
        if enabled{Sense::click()}else{Sense::hover()});
    let light=label=="Claro";
    let hover=response.hovered()&&enabled;
    ui.painter().rect_filled(rect,8,if selected{Color32::from_rgb(32,32,36)}else{Color32::from_rgb(26,26,30)});
    ui.painter().rect_stroke(rect,8,Stroke::new(if selected{2.}else{1.},if selected{BRAND}else{LINE}),egui::StrokeKind::Inside);
    if hover{ui.painter().rect_stroke(rect,8,Stroke::new(1.,Color32::from_white_alpha(28)),egui::StrokeKind::Inside);}
    let preview=Rect::from_min_max(rect.min+Vec2::new(12.,12.),rect.max-Vec2::new(12.,40.));
    ui.painter().rect_filled(preview,6,if light{Color32::from_rgb(245,245,247)}else{Color32::from_rgb(18,18,20)});
    ui.painter().rect_filled(Rect::from_min_size(preview.min+Vec2::new(8.,8.),Vec2::new(34.,preview.height()-16.)),
        4,if light{Color32::from_rgb(222,222,227)}else{Color32::from_rgb(44,45,50)});
    ui.painter().rect_filled(Rect::from_min_size(preview.min+Vec2::new(48.,10.),Vec2::new(70.,5.)),2,
        if light{Color32::from_rgb(170,170,176)}else{Color32::from_rgb(120,121,129)});
    fitted_settings(ui,label,Rect::from_min_max(
        egui::pos2(rect.left()+12.,rect.bottom()-36.),egui::pos2(rect.right()-12.,rect.bottom()-14.)),
        14.,if enabled{TEXT}else{MUTED});
    if selected{
        fitted_settings(ui,"Tema atual",Rect::from_min_max(
            egui::pos2(rect.right()-82.,rect.bottom()-36.),egui::pos2(rect.right()-12.,rect.bottom()-14.)),
            12.,MUTED);
    }
    if response.has_focus(){ui.painter().rect_stroke(rect,8,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);}
    response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel,enabled,selected,label));
    if enabled{response.on_hover_text(label)}else{response.on_hover_text("Somente o tema escuro está disponível nesta prévia.")}
}

pub fn settings(
    ctx: &egui::Context, open: &mut bool, tab: &mut SettingsTab, name: &str,
    avatar: Option<egui::TextureId>, initial_scroll:Option<f32>, content: impl FnOnce(&mut egui::Ui, SettingsTab),
) {
    let focus_key=egui::Id::new("settings-return-focus");
    let frame_nr=ctx.cumulative_frame_nr();
    let previous=ctx.data(|data|data.get_temp::<SettingsFocus>(focus_key))
        .filter(|f|frame_nr.saturating_sub(f.last_frame)<=1);
    let first_open=previous.is_none();
    let opener=previous.map_or_else(||ctx.memory(|m|m.focused()),|f|f.opener);
    ctx.data_mut(|data|data.insert_temp(focus_key,SettingsFocus{opener,last_frame:frame_nr}));
    let ime_key=egui::Id::new("settings-search-ime-active");
    let was_composing=!first_open&&ctx.data(|d|d.get_temp::<bool>(ime_key).unwrap_or(false));
    let (block_ime_escape,composing)=ctx.input(|input|{
        let mut active=was_composing;
        let mut saw_ime=false;
        for event in &input.events {
            if let egui::Event::Ime(ime)=event {
                saw_ime=true;
                active=matches!(ime,egui::ImeEvent::Preedit{text,..} if !text.is_empty());
            }
        }
        (was_composing||saw_ime||active,active)
    });
    ctx.data_mut(|d|d.insert_temp(ime_key,composing));
    let container = ctx.content_rect();
    let floating = container.width() > 1080.;
    let inset = if !floating { 0. } else if container.width() > 1600. { 72. } else { 40. };
    let size = Vec2::new((container.width()-inset*2.).min(1400.), (container.height()-inset*2.).max(240.));
    let reduce=ctx.data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
    let opening=overlay_motion::progress(ctx,egui::Id::new("settings-window-open"),0,
        overlay_motion::SETTINGS_SECONDS,reduce);
    let scale=if reduce {1.0}else{overlay_motion::settings_scale(opening)};
    let center=container.center().to_vec2();
    let visual=egui::emath::TSTransform::from_translation(center)
        * egui::emath::TSTransform::from_scaling(scale)
        * egui::emath::TSTransform::from_translation(-center);
    let frame = egui::Frame::new().fill(PANEL).corner_radius(if floating {12} else {0})
        .stroke(if floating {Stroke::new(1.,LINE)} else {Stroke::NONE});
    let response = egui::Modal::new(egui::Id::new("user-settings-modal"))
        .backdrop_color(Color32::from_black_alpha(184)).frame(egui::Frame::NONE).show(ctx, |ui| {
        ui.with_visual_transform(visual,|ui| {
        frame.show(ui,|ui| {
            dialog_controls(ui);
            ui.spacing_mut().item_spacing=Vec2::ZERO;
            let (rect,_)=ui.allocate_exact_size(size,Sense::hover());
            let sidebar_width=if size.x<620. {180.} else {253.};
            let body=Rect::from_min_max(rect.min+Vec2::new(sidebar_width,0.),rect.max);
            ui.painter().rect_filled(body,if floating {12} else {0},BODY);
            // Square the body's left edge; only the outer right corners are rounded.
            ui.painter().rect_filled(Rect::from_min_size(body.min,Vec2::new(16.,body.height())),0,BODY);
            let nav_rect=Rect::from_min_max(rect.min+Vec2::new(16.,16.),egui::pos2(body.left()-16.,rect.bottom()-12.));
            let mut nav=ui.new_child(egui::UiBuilder::new().id_salt("settings-nav").max_rect(nav_rect)
                .layout(egui::Layout::top_down(Align::Min)));
            nav.set_clip_rect(nav_rect);
            let (profile,profile_response)=nav.allocate_exact_size(Vec2::new(nav.available_width(),64.),Sense::click());
            profile_response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel,true,*tab==SettingsTab::Account,"Minha conta"));
            if first_open {
                // Tab navigation starts inside the modal; retain the previously
                // focused opener in SettingsFocus so closing can restore it.
                ctx.memory_mut(|m|m.request_focus(profile_response.id));
            }
            if profile_response.has_focus(){nav.painter().rect_stroke(profile,8,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);}
            let image_rect=Rect::from_min_size(profile.min+Vec2::new(8.,8.),Vec2::splat(48.));
            if let Some(texture)=avatar {
                nav.painter().add(egui::Shape::mesh(crate::render_quality::circle_mesh(texture,image_rect,ctx.pixels_per_point())));
            } else {nav.painter().circle_filled(image_rect.center(),24.,BRAND);}
            label_at(&nav,profile.min+Vec2::new(68.,23.),name,14.,WHITE);
            label_at(&nav,profile.min+Vec2::new(68.,44.),"Minha conta",12.,MUTED);
            if profile_response.on_hover_text("Minha conta").clicked(){*tab=SettingsTab::Account;}
            nav.add_space(8.);
            let query_id=egui::Id::new("settings-nav-query");
            let mut query=ctx.data_mut(|d|d.get_temp::<String>(query_id).unwrap_or_default());
            let (search,_)=nav.allocate_exact_size(Vec2::new(nav.available_width(),40.),Sense::hover());
            nav.painter().rect_filled(search,8,Color32::from_rgb(22,22,25));
            nav.painter().rect_stroke(search,8,Stroke::new(1.,LINE),egui::StrokeKind::Inside);
            paint_icon(nav.painter(),Rect::from_min_size(search.min+Vec2::new(10.,12.),Vec2::splat(16.)),Glyph::Search,WHITE);
            let query_response=nav.put(Rect::from_min_max(search.min+Vec2::new(36.,9.),search.max-Vec2::new(8.,7.)),
                egui::TextEdit::singleline(&mut query).id(query_id).hint_text("Buscar").font(font(14.,false)).frame(egui::Frame::NONE).char_limit(64));
            query_response.widget_info(||egui::WidgetInfo::labeled(
                egui::WidgetType::TextEdit,true,"Buscar configurações",
            ));
            ctx.data_mut(|d|d.insert_temp(query_id,query.clone()));
            let query=query.trim().to_lowercase();
            let matches=|name:&str|query.is_empty()||name.to_lowercase().contains(&query);
            nav.add_space(12.);
            egui::ScrollArea::vertical().id_salt("settings-navigation").max_height(nav.available_height()).show(&mut nav,|ui|{
                if matches("Minha conta") && nav_row(ui,"Minha conta",Glyph::Members,*tab==SettingsTab::Account,true){*tab=SettingsTab::Account;}
                if matches("Notificações") && nav_row(ui,"Notificações",Glyph::Bell,*tab==SettingsTab::Notifications,true){*tab=SettingsTab::Notifications;}
                if ["Voz e vídeo","Aparência","Acessibilidade","Sistema","Idioma e Horário"].iter().any(|name|matches(name)){group(ui,"Experiência");}
                if matches("Voz e vídeo") && nav_row(ui,"Voz e vídeo",Glyph::Mic,*tab==SettingsTab::Voice,true){*tab=SettingsTab::Voice;}
                if *tab==SettingsTab::Voice && query.is_empty() {
                    let (sub,_)=ui.allocate_exact_size(Vec2::new(ui.available_width(),180.),Sense::hover());
                    let x=sub.left()+18.;
                    ui.painter().line_segment([egui::pos2(x,sub.top()+6.),egui::pos2(x,sub.bottom()-6.)],Stroke::new(2.,LINE));
                    ui.painter().line_segment([egui::pos2(x,sub.top()+6.),egui::pos2(x,sub.top()+26.)],Stroke::new(2.,WHITE));
                    for (i,title) in ["Voz","Transmissão","Sons","Painel de efeitos sonoros","Avançado"].into_iter().enumerate(){
                        label_at(ui,sub.min+Vec2::new(36.,16.+i as f32*36.),title,14.,if i==0{WHITE}else{MUTED});
                    }
                }
                if matches("Aparência") && nav_row(ui,"Aparência",Glyph::Smile,*tab==SettingsTab::Appearance,true){*tab=SettingsTab::Appearance;}
                if matches("Acessibilidade") && nav_row(ui,"Acessibilidade",Glyph::Friends,*tab==SettingsTab::Accessibility,true){*tab=SettingsTab::Accessibility;}
                for (title,icon) in [("Sistema",Glyph::Screen),("Idioma e Horário",Glyph::Message)] {
                    if matches(title){nav_row(ui,title,icon,false,false);}
                }
                if ["Privacidade nas atividades","Apps conectados"].iter().any(|name|matches(name)){group(ui,"Jogos e apps");}
                if matches("Privacidade nas atividades"){nav_row(ui,"Privacidade nas atividades",Glyph::Members,false,false);}
                if matches("Apps conectados"){nav_row(ui,"Apps conectados",Glyph::Sparkles,false,false);}
            });
            let header=Rect::from_min_size(body.min,Vec2::new(body.width(),49.));
            medium_label_at(ui,header.left_center()+Vec2::new(16.,0.),settings_tab_title(*tab),16.,WHITE);

            ui.painter().line_segment([header.left_bottom(),header.right_bottom()],Stroke::new(1.,SHELL_DIVIDER));
            let close=Rect::from_center_size(header.right_center()-Vec2::new(24.,0.),Vec2::splat(28.));
            let close_response=ui.interact(close,ui.id().with("close-settings"),Sense::click());
            close_response.widget_info(||egui::WidgetInfo::labeled(
                egui::WidgetType::Button,true,"Fechar configurações",
            ));
            let hovered=close_response.hovered()||close_response.has_focus();
            let reduce=ctx.data(|data|data.get_temp::<bool>(
                egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
            let intensity=if reduce{f32::from(hovered)}else{
                ctx.animate_bool_with_time(close_response.id.with("settings-close-hover"),hovered,0.22)
            };
            if intensity>0.{ui.painter().rect_filled(close,6,Color32::from_white_alpha((45.*intensity) as u8));}
            if close_response.has_focus(){
                ui.painter().rect_stroke(close,6,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);
            }
            paint_icon(ui.painter(),close.shrink(6.),Glyph::Close,MUTED);
            if close_response.on_hover_text("Fechar (Esc)").clicked(){*open=false;}
            let viewport=Rect::from_min_max(body.min+Vec2::new(0.,49.),body.max);
            let mut body_ui=ui.new_child(egui::UiBuilder::new().id_salt("settings-body").max_rect(viewport)
                .layout(egui::Layout::top_down(Align::Min)));
            body_ui.set_clip_rect(viewport);
            body_ui.style_mut().spacing.scroll=egui::style::ScrollStyle::solid();
            let mut scroll=egui::ScrollArea::vertical().id_salt(("settings-scroll",*tab as u8)).auto_shrink([false,false]).max_height(viewport.height());
            if let Some(offset)=initial_scroll{scroll=scroll.vertical_scroll_offset(offset);}
            scroll.show(&mut body_ui,|ui|{
                    let width=696_f32.min((ui.available_width()-64.).max(100.));
                    let left=((ui.available_width()-width)*0.5).max(16.);
                    ui.horizontal_top(|ui|{
                        ui.add_space(left);
                        ui.allocate_ui_with_layout(Vec2::new(width,0.),egui::Layout::top_down(Align::Min),|ui|{
                            ui.set_width(width);ui.spacing_mut().item_spacing=Vec2::new(12.,12.);
                            ui.add_space(64.);content(ui,*tab);ui.add_space(40.);
                        });
                    });
                });
            let tab_progress=overlay_motion::progress(ctx,egui::Id::new("settings-tab-change"),*tab as u8,
                overlay_motion::TAB_SECONDS,reduce);
            overlay_motion::veil(ui.painter(),viewport,BODY,tab_progress,0.75);
            overlay_motion::veil(ui.painter(),rect,PANEL,opening,0.94);
        });
        });
        });
    // An Escape used to dismiss an input-method candidate must not dismiss
    // the surrounding settings dialog (including on its commit frame).
    if response.should_close()&&!block_ime_escape{*open=false;}
    if !*open {
        ctx.data_mut(|data|data.remove::<SettingsFocus>(focus_key));
        ctx.data_mut(|data|data.remove::<bool>(ime_key));
        if let Some(id)=opener{ctx.memory_mut(|m|m.request_focus(id));}
    }
}

fn device_name(selected:&Option<String>,entries:&[DeviceInfo])->String{
    match selected{
        None=>"Default".into(),
        Some(id)=>discord_native_egui::audio_control::device_choices(entries,Some(id)).primary.into_iter().find(|d|&d.id==id).map(|d|d.name)
            .unwrap_or_else(||if entries.is_empty(){"Dispositivo selecionado".into()}else{"Dispositivo não encontrado".into()}),
    }
}

fn profile_name(profile: InputProfile) -> &'static str {
    match profile { InputProfile::Isolation => "Isolamento de Voz", InputProfile::Studio => "Estúdio", InputProfile::Custom => "Personalizado" }
}

fn audio_errors(ui:&mut egui::Ui,audio:&AudioPreview){
    let backend=audio.telemetry.error.map(|e|e.message());
    for error in [backend,audio.error.filter(|message|Some(*message)!=backend)].into_iter().flatten(){
        egui::Frame::new().fill(Color32::from_rgb(48,32,37)).corner_radius(8).inner_margin(12).show(ui,|ui|{
            ui.horizontal_top(|ui|{
                let(rect,_)=ui.allocate_exact_size(Vec2::splat(18.),Sense::hover());
                paint_icon(ui.painter(),rect,Glyph::Help,Color32::from_rgb(255,153,166));
                ui.add(egui::Label::new(text(error,14.,false).color(Color32::from_rgb(255,188,196))).wrap());
            });
        });
    }
}
fn refresh_devices(ui:&mut egui::Ui,audio:&AudioPreview)->Option<AudioAction>{
    if button(ui,if audio.loading_devices{"Atualizando…"}else{"Atualizar dispositivos"},!audio.loading_devices,false,true).clicked(){Some(AudioAction::RefreshDevices)}else{None}
}
fn device_entries(ui:&mut egui::Ui,selected:&mut Option<String>,entries:&[DeviceInfo],enabled:bool,focus_first:bool)->bool{
    let mut picked=false;let choices=discord_native_egui::audio_control::device_choices(entries,selected.as_deref());
    let default=choice(ui,ui.id().with("audio-default"),"Default",selected.is_none(),enabled);
    if focus_first&&enabled{ui.memory_mut(|m|m.request_focus(default.id));}
    if default.clicked(){*selected=None;picked=true;}
    for entry in &choices.primary{
        if choice(ui,ui.id().with(("audio-device",&entry.id)),&entry.name,selected.as_deref()==Some(entry.id.as_str()),enabled).clicked(){*selected=Some(entry.id.clone());picked=true;}
    }
    if !choices.advanced.is_empty(){
        ui.add_space(4.);
        egui::CollapsingHeader::new(text(format!("Outros dispositivos ({})",choices.advanced.len()),12.,false).color(SECONDARY))
            .id_salt("audio-advanced-devices").show(ui,|ui|{
                for entry in &choices.advanced{
                    if choice(ui,ui.id().with(("audio-device",&entry.id)),&entry.name,selected.as_deref()==Some(entry.id.as_str()),enabled).clicked(){*selected=Some(entry.id.clone());picked=true;}
                }
            });
    }
    picked
}

fn device(ui: &mut egui::Ui, title: &str, icon: Glyph, input: bool, audio: &mut AudioPreview) -> Option<AudioAction> {
    ui.label(medium(title,16.).color(Color32::from_rgb(251,251,251)));
    let (r,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),40.),Sense::click());
    ui.painter().rect_filled(r,8,Color32::from_rgb(27,27,31));
    ui.painter().rect_stroke(r,8,Stroke::new(1.,if response.has_focus(){BRAND}else{Color32::from_rgb(55,55,60)}),egui::StrokeKind::Inside);
    paint_icon(ui.painter(),Rect::from_center_size(r.left_center()+Vec2::new(22.,0.),Vec2::splat(20.)),icon,WHITE);
    let (selected,entries) = if input {(&audio.settings.input_device,&audio.devices.inputs)} else {(&audio.settings.output_device,&audio.devices.outputs)};
    let name=device_name(selected,entries);
    // Clip long device names before the chevron without changing row geometry.
    ui.painter().with_clip_rect(r.shrink2(Vec2::new(38.,0.))).text(r.left_center()+Vec2::new(42.,0.),egui::Align2::LEFT_CENTER,&name,FontId::new(16.,FontFamily::Name("login-medium".into())),WHITE);
    paint_icon(ui.painter(),Rect::from_center_size(r.right_center()-Vec2::new(18.,0.),Vec2::splat(14.)),Glyph::Chevron,WHITE);
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::ComboBox,ui.is_enabled(),format!("{title}: {name}")));
    let popup=egui::Popup::menu(&response).width(r.width()).frame(popup_frame());
    // A click/open can request one refresh. An empty or failed result never polls.
    let mut action=if response.clicked() && !popup.is_open() && entries.is_empty() && !audio.loading_devices {
        Some(AudioAction::RefreshDevices)
    } else {None};
    popup.show(|ui| {
        control_visuals(ui);
        let (selected,entries)=if input {(&mut audio.settings.input_device,&audio.devices.inputs)} else {(&mut audio.settings.output_device,&audio.devices.outputs)};
        egui::ScrollArea::vertical().max_height(264.).show(ui,|ui| {
            if device_entries(ui,selected,entries,audio.enabled,false) { ui.close(); }
        });
        ui.add_space(8.);
        if let Some(refresh)=refresh_devices(ui,audio) { action=Some(refresh); }
        if audio.devices.omitted>0 {ui.label(text(format!("{} dispositivos omitidos",audio.devices.omitted),11.,false).color(MUTED));}
        audio_errors(ui,audio);
        popup_content_reveal(ui,response.id.with("device-popup-open"));
    });
    action
}
fn microphone_test(ui: &mut egui::Ui, audio: &AudioPreview) -> Option<AudioAction> {
    let running=audio.telemetry.test_running;
    let allowed=running || (audio.enabled && !audio.voice_active);
    let response=button(ui,if running{"Parar teste"}else{"Teste do microfone"},allowed,true,false)
        .on_hover_text("Ouça seu microfone neste dispositivo, sem gravar. O teste para em até 60 segundos.");
    let clicked=response.clicked();
    if !running && audio.voice_active {response.on_disabled_hover_text("Saia do canal de voz para fazer o teste local");}
    if clicked {Some(if running {AudioAction::StopMicTest}else{AudioAction::StartMicTest})} else {None}
}
fn meter_levels(telemetry: &Telemetry) -> (f32,f32,bool) {
    if !telemetry.input_open { return (0.,0.,false); }
    let level=|v:f32| if v.is_finite() {v.clamp(0.,1.)} else {0.};
    (level(telemetry.rms),level(telemetry.peak),telemetry.gate_open)
}
fn meter(ui: &mut egui::Ui, telemetry: &Telemetry) {
    let (r,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),28.),Sense::hover());
    let (rms,peak,gate)=meter_levels(telemetry);
    let bars=(r.width()/7.).floor().max(0.) as usize;
    for i in 0..bars {
        let lit=(i as f32+0.5)/(bars.max(1) as f32)<=rms;
        ui.painter().rect_filled(Rect::from_min_size(r.min+Vec2::new(i as f32*7.,2.),Vec2::new(4.,24.)),2,
            if lit {if gate {Color32::from_rgb(59,165,92)}else{Color32::from_rgb(250,189,58)}} else {Color32::from_rgb(66,66,75)});
    }
    if peak>0. {
        let x=r.left()+peak*(r.width()-2.).max(0.);
        ui.painter().line_segment([egui::pos2(x,r.top()+2.),egui::pos2(x,r.bottom()-2.)],Stroke::new(2.,if telemetry.clipping {Color32::from_rgb(226,64,78)}else{WHITE}));
    }
    response.on_hover_text(format!("RMS: {:.1}% · Pico: {:.1}% · {}",rms*100.,peak*100.,if gate {"Gate aberto"} else {"Gate fechado"}));
}
pub fn voice(ui: &mut egui::Ui, audio: &mut AudioPreview, _devices_open: bool) -> Option<AudioAction> {
    let mut action=None;
    control_visuals(ui);
    // Sizes/spacing measured from the visible official Voice settings (16 Oct).
    // Keep native egui coordinates; browser zoom is recorded separately.
    ui.spacing_mut().item_spacing=Vec2::new(16.,8.);
    ui.label(text("Voz",24.,false).color(Color32::from_rgb(251,251,251)));ui.add_space(21.);
    ui.columns(2,|columns|{
        for (column,title,icon,input) in [(0,"Microfone",Glyph::Mic,true),(1,"Alto-falante",Glyph::Headphones,false)] {
            if let Some(a)=device(&mut columns[column],title,icon,input,audio) {action=Some(a);}
        }
        for c in columns.iter_mut(){c.add_space(16.);}
        columns[0].label(medium("Volume do Microfone",16.).color(Color32::from_rgb(251,251,251)));
        columns[0].add_enabled_ui(audio.enabled,|ui|{slider(ui,"input-volume",&mut audio.settings.input,1.,false);});
        columns[1].label(medium("Volume do Alto-falante",16.).color(Color32::from_rgb(251,251,251)));
        columns[1].add_enabled_ui(audio.enabled,|ui|{slider(ui,"output-volume",&mut audio.settings.output,2.,false);});
    });
    ui.add_space(20.);
    audio_errors(ui,audio);
    ui.horizontal(|ui|{
        if let Some(a)=microphone_test(ui,audio) {action=Some(a);}
        meter(ui,&audio.telemetry);
    });
    ui.add_space(32.);
    ui.add(egui::Label::new(text("Ouça seu microfone neste dispositivo, sem gravar. O teste para em até 60 segundos.",12.,false).color(MUTED)).wrap());
    ui.add_space(38.);rule(ui);ui.add_space(42.);
    ui.label(medium("Perfil de entrada",16.).color(Color32::from_rgb(251,251,251)));
    ui.add_space(7.);
    ui.add_enabled_ui(audio.enabled,|ui|{
        for (profile,description) in [
            (InputProfile::Isolation,"Destaque sua voz e reduza o ruído ao redor."),
            (InputProfile::Studio,"Microfone aberto, sem supressão de ruído."),
            (InputProfile::Custom,"Escolha como seu microfone capta e trata o som."),
        ] {
            let selected=audio.settings.profile==profile;
            let (r,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),42.),Sense::click());
            let center=r.min+Vec2::new(10.,10.);
            ui.painter().circle_stroke(center,10.,Stroke::new(1.,if selected{BRAND}else{MUTED}));
            if selected{ui.painter().circle_filled(center,10.,BRAND);ui.painter().circle_filled(center,3.5,Color32::WHITE);}
            label_at(ui,r.min+Vec2::new(32.,10.),profile_name(profile),16.,WHITE);
            label_at(ui,r.min+Vec2::new(32.,33.),description,14.,SECONDARY);
            if response.has_focus(){ui.painter().rect_stroke(r,4,Stroke::new(1.,BRAND),egui::StrokeKind::Inside);}
            response.widget_info(||egui::WidgetInfo::selected(egui::WidgetType::RadioButton,ui.is_enabled(),selected,profile_name(profile)));
            if response.clicked(){audio.settings.set_profile(profile);}
            ui.add_space(8.);
        }
    });
    ui.add_space(12.);
    ui.scope(|ui|{
        ui.spacing_mut().item_spacing.y=4.;
        ui.label(medium("Sensibilidade de entrada",16.).color(Color32::from_rgb(251,251,251)));
        ui.add(egui::Label::new(text("Ajuste o nível de som necessário para transmitir sua voz.",14.,false).color(SECONDARY)).wrap());
    });
    ui.add_enabled_ui(audio.enabled,|ui|{
        let response=slider(ui,"sensitivity",&mut audio.settings.sensitivity,1.,true);
        if response.changed() && response.enabled(){audio.settings.set_profile(InputProfile::Custom);}
    });
    // Selected, muted and unopened are normal states. Only actual backend
    // failures produce an error; no missing-device warning is fabricated.
    ui.add_space(12.);
    ui.horizontal_top(|ui|{
        ui.vertical(|ui|{
            ui.set_width((ui.available_width()-214.).max(160.));
            ui.label(medium("Supressão de ruído",16.).color(Color32::from_rgb(251,251,251)));
            ui.label(text("Reduz o ruído de fundo do seu microfone.",14.,false).color(SECONDARY));
        });
        ui.add_enabled_ui(audio.enabled,|ui|{
            let before=audio.settings.suppression;
            let (rect,_)=ui.allocate_exact_size(Vec2::new(196.,40.),Sense::hover());
            let response=ui.interact(rect,ui.id().with("noise-suppression"),if ui.is_enabled(){Sense::click()}else{Sense::hover()});
            ui.painter().rect_filled(rect,8,Color32::from_rgb(26,26,30));
            ui.painter().rect_stroke(rect,8,Stroke::new(1.,if response.has_focus(){BRAND}else{LINE}),egui::StrokeKind::Inside);
            label_at(ui,rect.left_center()+Vec2::new(12.,0.),match before{NoiseSuppression::Off=>"Desativada",NoiseSuppression::Speex=>"SpeexDSP"},16.,WHITE);
            paint_icon(ui.painter(),Rect::from_center_size(rect.right_center()-Vec2::new(18.,0.),Vec2::splat(16.)),Glyph::Chevron,WHITE);
            egui::Popup::menu(&response).width(196.).frame(popup_frame()).show(|ui|{
                control_visuals(ui);
                if choice(ui,ui.id().with("noise-off"),"Desativada",before==NoiseSuppression::Off,true).clicked(){audio.settings.suppression=NoiseSuppression::Off;ui.close();}
                if choice(ui,ui.id().with("noise-speex"),"SpeexDSP",before==NoiseSuppression::Speex,true).clicked(){audio.settings.suppression=NoiseSuppression::Speex;ui.close();}
                popup_content_reveal(ui,response.id.with("suppression-popup-open"));
            });
            if before!=audio.settings.suppression{audio.settings.set_profile(InputProfile::Custom);}
        });
    });
    action
}

#[derive(Clone, Copy, PartialEq)]
pub enum Menu { Composer, Input, Output }
#[derive(Clone, Copy)]
pub struct OpenMenu { pub kind: Menu, pub anchor: Rect, pub sub: u8 }
#[derive(Clone,Copy)]
struct MenuFocus { opener:Option<egui::Id>, last_frame:u64 }
#[derive(Default, Debug, PartialEq, Eq)]
pub enum MenuAction { #[default] None, Voice, Upload, Audio(AudioAction) }

fn menu_item(ui: &mut egui::Ui, title: &str, subtitle: Option<&str>, icon: Option<Glyph>, available: bool) -> egui::Response {
    let (r,response)=ui.allocate_exact_size(Vec2::new(ui.available_width(),if subtitle.is_some(){52.}else{36.}),if available{Sense::click()}else{Sense::hover()});
    response.widget_info(||egui::WidgetInfo::labeled(egui::WidgetType::Button,available,title));
    if available&&ui.is_rect_visible(r){
        let hovered=response.hovered()||response.has_focus();
        let reduce=ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
        let t=if reduce {f32::from(hovered)} else {
            ui.ctx().animate_bool_with_time_and_easing(response.id.with("popup-row-hover"),hovered,0.10,
                overlay_motion::css_ease_out)
        };
        if t>0.0 {ui.painter().rect_filled(r,4,Color32::from_rgb(55,55,63).gamma_multiply(t));}
    }
    if response.has_focus(){ui.painter().rect_stroke(r,4,Stroke::new(1.5,BRAND),egui::StrokeKind::Inside);}
    let x=if let Some(icon)=icon{
        paint_icon(ui.painter(),Rect::from_center_size(r.left_center()+Vec2::new(16.,0.),Vec2::splat(20.)),icon,if available{MUTED}else{Color32::from_rgb(105,106,113)});36.
    }else{8.};
    label_at(ui,r.min+Vec2::new(x,if subtitle.is_some(){16.}else{18.}),title,14.,if available{WHITE}else{Color32::from_rgb(105,106,113)});
    if let Some(sub)=subtitle{
        ui.painter().with_clip_rect(Rect::from_min_max(r.min,r.max-Vec2::new(30.,0.)))
            .text(r.min+Vec2::new(x,37.),egui::Align2::LEFT_CENTER,sub,font(12.,false),MUTED);
        let c=r.right_center()-Vec2::new(15.,0.);
        ui.painter().add(egui::Shape::line(vec![c+Vec2::new(-2.,-5.),c+Vec2::new(3.,0.),c+Vec2::new(-2.,5.)],Stroke::new(1.5,MUTED)));
    }
    if available {response} else {response.on_hover_text("Ainda indisponível neste cliente.")}
}
fn popup_frame() -> egui::Frame {
    egui::Frame::new().fill(SURFACE).corner_radius(8).inner_margin(8)
        .stroke(Stroke::new(1.,Color32::from_rgb(56,56,63)))
        .shadow(egui::epaint::Shadow{offset:[0,8],blur:20,spread:0,color:Color32::from_black_alpha(45)})
}
/// Also cover egui-managed popups in settings: the device and suppression
/// selectors use built-in focus/close semantics and keep their hit regions.
fn popup_content_reveal(ui:&egui::Ui,id:egui::Id){
    let reduce=ui.ctx().data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
    let progress=overlay_motion::progress(ui.ctx(),id,0,overlay_motion::POPUP_SECONDS,reduce);
    overlay_motion::veil(ui.painter(),ui.min_rect(),SURFACE,progress,0.94);
}
pub fn menu(ctx:&egui::Context, state:&mut Option<OpenMenu>, audio:&mut AudioPreview)->MenuAction {
    let Some(mut menu)=*state else{return MenuAction::None;};
    let previous_sub=menu.sub;
    let focus_key=egui::Id::new("dock-context-menu-focus");
    let frame_nr=ctx.cumulative_frame_nr();
    let previous=ctx.data(|data|data.get_temp::<MenuFocus>(focus_key))
        .filter(|f|frame_nr.saturating_sub(f.last_frame)<=1);
    let first_open=previous.is_none();
    let opener=previous.map_or_else(||ctx.memory(|m|m.focused()),|f|f.opener);
    ctx.data_mut(|data|data.insert_temp(focus_key,MenuFocus{opener,last_frame:frame_nr}));
    let mut action=MenuAction::None;
    let reduce=ctx.data(|d|d.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))).unwrap_or(false);
    let mut first_item=None;
    let bounds=ctx.content_rect().shrink(8.);
    let width=220.;
    let height=match menu.kind{Menu::Composer=>160.,Menu::Input=>250.,Menu::Output=>198.};
    let pos=egui::pos2(menu.anchor.left().clamp(bounds.left(),(bounds.right()-width).max(bounds.left())),
        (menu.anchor.top()-height-6.).max(bounds.top()));
    let available_height=(bounds.bottom()-pos.y-8.).max(64.);
    let response=egui::Area::new(egui::Id::new("dock-context-menu")).order(egui::Order::Foreground)
        .fixed_pos(pos).movable(false).show(ctx,|ui|{
            popup_frame().show(ui,|ui|{
                ui.set_width(width-16.);
                // Error cards and long device names can exceed the nominal
                // popup height. Keep every action reachable in 780x400.
                egui::ScrollArea::vertical().id_salt("dock-menu-scroll")
                    .max_height((available_height-16.).max(48.))
                    .auto_shrink([false,false]).show(ui,|ui|{
                ui.set_min_height((height-16.).min((available_height-16.).max(48.)));
                control_visuals(ui);ui.spacing_mut().item_spacing=Vec2::ZERO;
                if menu.kind==Menu::Composer{
                    let upload=menu_item(ui,"Enviar um arquivo",None,Some(Glyph::File),true);
                    first_item=Some(upload.id);
                    if upload.clicked(){action=MenuAction::Upload;}
                    menu_item(ui,"Criar tópico",None,Some(Glyph::Hash),false);
                    menu_item(ui,"Criar enquete",None,Some(Glyph::Poll),false);
                    menu_item(ui,"Use apps",None,Some(Glyph::Sparkles),false);
                }else{
                    let input=menu.kind==Menu::Input;
                    let (selected,entries)=if input {(&audio.settings.input_device,&audio.devices.inputs)} else {(&audio.settings.output_device,&audio.devices.outputs)};
                    let device=menu_item(ui,if input{"Dispositivo de entrada"}else{"Dispositivo de saída"},Some(&device_name(selected,entries)),None,true);
                    first_item=Some(device.id);
                    if device.clicked(){
                        menu.sub=if menu.sub==1{0}else{1};
                        if menu.sub==1 && entries.is_empty() && !audio.loading_devices {action=MenuAction::Audio(AudioAction::RefreshDevices);}
                    }
                    if input&&menu_item(ui,"Perfil de entrada",Some(profile_name(audio.settings.profile)),None,true).clicked(){menu.sub=if menu.sub==2{0}else{2};}
                    ui.add_space(8.);rule(ui);ui.add_space(12.);
                    ui.horizontal(|ui|{ui.add_space(8.);ui.label(text(if input{"Volume de entrada"}else{"Volume de saída"},13.,false));});
                    ui.add_space(4.);
                    ui.add_enabled_ui(audio.enabled,|ui|{
                        if input{slider(ui,"quick-input",&mut audio.settings.input,1.,false);}else{slider(ui,"quick-output",&mut audio.settings.output,2.,false);}
                    });
                    ui.add_space(8.);rule(ui);ui.add_space(8.);
                    if menu_item(ui,"Configurações de voz",None,Some(Glyph::Settings),true).clicked(){action=MenuAction::Voice;}
                    audio_errors(ui,audio);
                }
                });
            });
        });
    let menu_progress=overlay_motion::progress(ctx,egui::Id::new("dock-popup-open"),menu.kind as u8,
        overlay_motion::POPUP_SECONDS,reduce);
    overlay_motion::veil(&ctx.layer_painter(response.response.layer_id),response.response.rect,
        SURFACE,menu_progress,0.94);
    if first_open {if let Some(id)=first_item{ctx.memory_mut(|m|m.request_focus(id));}}
    let focus_sub=previous_sub==0&&menu.sub!=0;
    let mut sub_rect=None;
    if menu.sub!=0&&menu.kind!=Menu::Composer{
        let width=220.;
        let left=if response.response.rect.right()+width+4.<bounds.right(){response.response.rect.right()+4.}else{response.response.rect.left()-width-4.};
        let sub=egui::Area::new(egui::Id::new("audio-menu-submenu")).order(egui::Order::Foreground)
            .fixed_pos(egui::pos2(left.max(bounds.left()),pos.y+if menu.sub==2{52.}else{0.})).show(ctx,|ui|{
                popup_frame().show(ui,|ui|{
                    ui.set_width(204.);ui.spacing_mut().item_spacing=Vec2::ZERO;
                    if menu.sub==1 {
                        let (selected,entries)=if menu.kind==Menu::Input {(&mut audio.settings.input_device,&audio.devices.inputs)} else {(&mut audio.settings.output_device,&audio.devices.outputs)};
                        let picked=egui::ScrollArea::vertical().max_height(200.).show(ui,|ui| {
                            device_entries(ui,selected,entries,audio.enabled,focus_sub)
                        }).inner;
                        if picked {menu.sub=0;}
                        if let Some(a)=refresh_devices(ui,audio) {action=MenuAction::Audio(a);}
                        if audio.devices.omitted>0 {ui.label(text(format!("{} dispositivos omitidos",audio.devices.omitted),11.,false).color(MUTED));}
                    } else {
                        ui.add_enabled_ui(audio.enabled,|ui|{
                            for profile in [InputProfile::Isolation,InputProfile::Studio,InputProfile::Custom] {
                                let response=choice(ui,ui.id().with(("quick-profile",profile as u8)),profile_name(profile),audio.settings.profile==profile,true);
                                if focus_sub && profile==InputProfile::Isolation {
                                    ui.memory_mut(|m|m.request_focus(response.id));
                                }
                                if response.clicked() {
                                    audio.settings.set_profile(profile);menu.sub=0;
                                }
                            }
                        });
                    }
                });
            });
        if menu.sub != 0 {
            let sub_progress=overlay_motion::progress(ctx,egui::Id::new("audio-submenu-open"),menu.sub,
                overlay_motion::POPUP_SECONDS,reduce);
            overlay_motion::veil(&ctx.layer_painter(sub.response.layer_id),sub.response.rect,
                SURFACE,sub_progress,0.94);
        }
        sub_rect=Some(sub.response.rect);
    }
    let outside=ctx.input(|i|i.pointer.any_click()&&i.pointer.interact_pos().is_some_and(|p|
        !response.response.rect.contains(p)&&!menu.anchor.contains(p)&&!sub_rect.is_some_and(|r|r.contains(p))));
    let escape=ctx.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Escape));
    // Escape in a nested device/profile picker closes only that submenu first.
    // A second Escape exits the parent menu and returns to its invoker.
    let close_sub=escape&&menu.sub!=0;
    if close_sub {
        menu.sub=0;
        if let Some(id)=first_item{ctx.memory_mut(|m|m.request_focus(id));}
    }
    if menu.sub == 0 {
        // A submenu can close while its parent stays open (Esc or device
        // choice). Retire its clock immediately so an instant reopen begins
        // at frame zero instead of inheriting the previous transition.
        overlay_motion::clear(ctx,egui::Id::new("audio-submenu-open"));
    }
    // Refresh is an asynchronous request; keep the device list visible while the parent fills it.
    let closing=outside||(escape&&!close_sub)||matches!(action,MenuAction::Voice|MenuAction::Upload);
    *state=if closing{None}else{Some(menu)};
    if closing {
        overlay_motion::clear(ctx,egui::Id::new("dock-popup-open"));
        overlay_motion::clear(ctx,egui::Id::new("audio-submenu-open"));
        ctx.data_mut(|data|data.remove::<MenuFocus>(focus_key));
        if escape {if let Some(id)=opener{ctx.memory_mut(|m|m.request_focus(id));}}
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_modal_claims_keyboard_focus_and_returns_it_after_escape() {
        let ctx=context();
        let opener=egui::Id::new("synthetic-settings-invoker");
        let mut open=true;
        let mut tab=SettingsTab::Voice;
        ctx.memory_mut(|m|m.request_focus(opener));
        let frame=|events,open:&mut bool,tab:&mut SettingsTab|{
            crate::run_test_ui(&ctx,egui::RawInput{
                screen_rect:Some(Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(780.,400.))),
                events,
                ..Default::default()
            },|ui|{
                settings(ui.ctx(),open,tab,"Conta sintética",None,None,|ui,_tab|{
                    ui.label("Configurações offline");
                });
            });
        };
        frame(vec![],&mut open,&mut tab);
        assert!(open);
        let inside=ctx.memory(|m|m.focused());
        assert!(inside.is_some() && inside!=Some(opener),
            "opening settings should focus an enabled modal control");
        frame(vec![key(egui::Key::Escape)],&mut open,&mut tab);
        assert!(!open,"Escape closes only the active settings modal");
        assert_eq!(ctx.memory(|m|m.focused()),Some(opener),
            "closing settings returns focus to the initiating control");
    }
    #[test]
    fn settings_esc_during_ime_does_not_close_the_modal() {
        let ctx=context();
        let mut open=true;
        let mut tab=SettingsTab::Account;
        let frame=|events,open:&mut bool,tab:&mut SettingsTab|{
            crate::run_test_ui(&ctx,egui::RawInput{
                screen_rect:Some(Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(780.,400.))),
                events,..Default::default()
            },|ui|{
                settings(ui.ctx(),open,tab,"Conta sintética",None,None,|ui,_|{
                    ui.label("Acessibilidade");
                });
            });
        };
        let esc=key(egui::Key::Escape);
        let release=egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:false,
            repeat:false,modifiers:egui::Modifiers::NONE,
        };
        frame(vec![],&mut open,&mut tab);
        frame(vec![egui::Event::Ime(egui::ImeEvent::Preedit{
            text:"候補".into(),active_range_chars:None,
        }),esc.clone()],&mut open,&mut tab);
        assert!(open);
        frame(vec![release.clone()],&mut open,&mut tab);
        frame(vec![egui::Event::Ime(egui::ImeEvent::Commit("候補".into())),
            esc.clone()],&mut open,&mut tab);
        assert!(open,"the candidate commit is not a request to close settings");
        frame(vec![release],&mut open,&mut tab);
        frame(vec![esc],&mut open,&mut tab);
        assert!(!open,"a later deliberate Escape dismisses settings");
    }
    #[test]
    fn painted_settings_switch_activates_from_the_keyboard() {
        let ctx=context();
        let mut value=false;
        let rect=std::cell::Cell::new(Rect::ZERO);
        let mut draw=|events,value:&mut bool|{
            crate::run_test_ui(&ctx,input(events),|ui|{
                ui.set_width(320.);
                rect.set(Rect::from_min_size(ui.cursor().left_top(),Vec2::new(320.,64.)));
                settings_switch(ui,"Alternar teste","Descrição sintética",value,true);
            });
        };
        draw(vec![],&mut value);
        let center=rect.get().center();
        draw(pointer(center,true),&mut value);
        draw(pointer(center,false),&mut value);
        assert!(value,"a pointer click still toggles the switch");
        draw(vec![key(egui::Key::Space)],&mut value);
        assert!(!value,"Space toggles a focused painted switch");
        draw(vec![key(egui::Key::Enter)],&mut value);
        assert!(value,"Enter toggles a focused painted switch");
    }

    #[test]
    fn measured_settings_pages_have_titles_and_navigation_labels() {
        for (tab,title) in [
            (SettingsTab::Account,"Minha conta"),
            (SettingsTab::Appearance,"Aparência"),
            (SettingsTab::Accessibility,"Acessibilidade"),
            (SettingsTab::Notifications,"Notificações"),
            (SettingsTab::Voice,"Voz e vídeo"),
        ] {
            assert_eq!(settings_tab_title(tab),title);
        }
        let ctx=context();
        ctx.enable_accesskit();
        let mut open=true;
        let mut tab=SettingsTab::Appearance;
        let painted=crate::run_test_ui(&ctx,egui::RawInput{
            screen_rect:Some(Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(1400.,1000.))),
            ..Default::default()
        },|ui|{
            settings(ui.ctx(),&mut open,&mut tab,"Conta sintética",None,None,|ui,t|{
                ui.label(settings_tab_title(t));
            });
        });
        let update=painted.platform_output.accesskit_update
            .expect("egui must emit an accessibility update when enabled");
        for label in ["Aparência","Acessibilidade","Notificações","Voz e vídeo"] {
            assert!(update.nodes.iter().any(|(_,node)|node.label()==Some(label)),
                "the settings navigation needs an accessible {label} target");
        }
    }

    #[test]
    fn settings_close_control_has_a_semantic_label_for_accessibility() {
        let ctx=context();
        ctx.enable_accesskit();
        let mut open=true;
        let mut tab=SettingsTab::Account;
        let painted=crate::run_test_ui(&ctx,egui::RawInput{
            screen_rect:Some(Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(780.,400.))),
            ..Default::default()
        },|ui|{
            settings(ui.ctx(),&mut open,&mut tab,"Conta sintética",None,None,|ui,_|{
                ui.label("Configurações offline");
            });
        });
        let update=painted.platform_output.accesskit_update
            .expect("egui must emit an accessibility update when enabled");
        assert!(update.nodes.iter().any(|(_,node)|node.label()==Some("Fechar configurações")),
            "the icon-only close button needs an explicit accessible name");
        assert!(update.nodes.iter().any(|(_,node)|node.label()==Some("Buscar configurações")),
            "the settings filter must have a useful accessible name");
    }

    #[test]
    fn actual_pending_label_animates_briefly_then_stops_requesting_repaints() {
        use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
        let ctx=context();
        let counter=Arc::new(AtomicUsize::new(0));
        let called=Arc::clone(&counter);
        ctx.set_request_repaint_callback(move |_|{called.fetch_add(1,Ordering::SeqCst);});
        let draw=|time:f64,reduced:bool|{
            ctx.data_mut(|d|d.insert_temp(egui::Id::new("chat-reduce-motion"),reduced));
            crate::run_test_ui(&ctx,egui::RawInput {
                time:Some(time),
                screen_rect:Some(Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(780.,400.))),
                ..Default::default()
            },|ui|{pending_label(ui,"Carregando mensagens desta conversa…");});
        };
        for t in [0.,0.12,0.28] {draw(t,false);}
        let during=counter.load(Ordering::SeqCst);
        draw(0.70,false);
        let settled=counter.load(Ordering::SeqCst);
        draw(1.0,false);
        draw(1.3,false);
        assert_eq!(counter.load(Ordering::SeqCst),settled,"pending after 550ms stays static");
        assert!(settled>=during);
        draw(1.5,true);
        let reduced=counter.load(Ordering::SeqCst);
        draw(1.7,true);
        assert_eq!(counter.load(Ordering::SeqCst),reduced,"reduced motion never animates pending");
    }

    fn context() -> egui::Context {
        let ctx=egui::Context::default();
        let mut fonts=egui::FontDefinitions::default();
        crate::login_ui::install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        ctx
    }
    fn input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {screen_rect:Some(Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(960.,1100.))),events,..Default::default()}
    }
    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {key,physical_key:None,pressed:true,repeat:false,modifiers:egui::Modifiers::NONE}
    }
    fn pointer(pos:egui::Pos2,pressed:bool) -> Vec<egui::Event> {
        vec![egui::Event::PointerMoved(pos),egui::Event::PointerButton {pos,button:egui::PointerButton::Primary,pressed,modifiers:egui::Modifiers::NONE}]
    }
    fn slider_frame(ctx:&egui::Context,value:&mut f32,max:f32,enabled:bool,events:Vec<egui::Event>)->egui::Response {
        let mut response=None;
        let _=crate::run_test_ui(&ctx,input(events),|ui| {
            ui.set_width(360.);
            ui.add_enabled_ui(enabled,|ui| {response=Some(slider(ui,"test-slider",value,max,false));});
        });
        response.unwrap()
    }
    #[test]
    fn audio_sliders_support_keyboard_bounds_and_do_not_mutate_when_disabled() {
        for max in [1.,2.] {
            let ctx=context();
            let mut value=max-0.01;
            let r=slider_frame(&ctx,&mut value,max,true,vec![]);
            ctx.memory_mut(|m|m.request_focus(r.id));
            slider_frame(&ctx,&mut value,max,true,vec![key(egui::Key::ArrowRight)]);
            assert!((value-max).abs()<0.0001);
            slider_frame(&ctx,&mut value,max,true,vec![key(egui::Key::ArrowRight)]);
            assert_eq!(value,max);
            slider_frame(&ctx,&mut value,max,true,vec![key(egui::Key::ArrowLeft)]);
            assert!(value<max);
            // A stale out-of-range snapshot must not be clamped by a disabled widget.
            value=max+0.5;
            let r=slider_frame(&ctx,&mut value,max,false,vec![key(egui::Key::ArrowLeft)]);
            slider_frame(&ctx,&mut value,max,false,pointer(r.rect.center(),true));
            slider_frame(&ctx,&mut value,max,false,pointer(r.rect.center(),false));
            assert_eq!(value,max+0.5);
        }
    }

    struct Harness {
        ctx:egui::Context,
        audio:AudioPreview,
        menu:Option<OpenMenu>,
        labels:Vec<(String,Rect)>,
    }
    impl Harness {
        fn new()->Self {Self {ctx:context(),audio:AudioPreview {enabled:true,..Default::default()},menu:None,labels:vec![]}}
        fn frame(&mut self,events:Vec<egui::Event>)->MenuAction {
            let mut action=MenuAction::None;
            let painted=crate::run_test_ui(&self.ctx,input(events),|ui| {
                ui.set_width(696.);
                action=if self.menu.is_some() {menu(ui.ctx(),&mut self.menu,&mut self.audio)}
                    else {voice(ui,&mut self.audio,false).map_or(MenuAction::None,MenuAction::Audio)};
            });
            self.labels.clear();
            fn collect(shape:&egui::Shape,labels:&mut Vec<(String,Rect)>) {
                match shape {
                    egui::Shape::Text(t)=>labels.push((t.galley.job.text.clone(),Rect::from_min_size(t.pos,t.galley.size()))),
                    egui::Shape::Vec(shapes)=>for shape in shapes {collect(shape,labels);},
                    _=>{},
                }
            }
            for clipped in &painted.shapes {collect(&clipped.shape,&mut self.labels);}
            action
        }
        fn point(&self,label:&str)->egui::Pos2 {self.labels.iter().find(|(s,_)|s==label).unwrap_or_else(||panic!("Missing label: {label}")).1.center()}
        fn click(&mut self,label:&str)->MenuAction {
            let pos=self.point(label);
            self.frame(pointer(pos,true));
            self.frame(pointer(pos,false))
        }
        fn open_menu(&mut self) {
            self.menu=Some(OpenMenu {kind:Menu::Input,anchor:Rect::from_min_size(egui::pos2(500.,800.),Vec2::splat(30.)),sub:0});
            self.frame(vec![]);self.frame(vec![]);
        }
    }
    #[test]
    fn device_refresh_is_explicit_and_selection_uses_ids_and_shared_profiles() {
        let mut h=Harness::new();
        h.open_menu();
        assert_eq!(h.click("Dispositivo de entrada"),MenuAction::Audio(AudioAction::RefreshDevices));
        assert!(h.menu.is_some());
        for _ in 0..3 {assert_eq!(h.frame(vec![]),MenuAction::None);}
        h.audio.devices.inputs=vec![DeviceInfo {id:"first".into(),name:"Microfone duplicado".into()},DeviceInfo {id:"second".into(),name:"Microfone duplicado".into()}];
        h.frame(vec![]);h.frame(vec![]);
        let positions:Vec<_>=h.labels.iter().filter(|(s,_)|s.starts_with("Microfone duplicado")).map(|(_,r)|r.center()).collect();
        assert_eq!(positions.len(),2);
        h.frame(pointer(positions[1],true));h.frame(pointer(positions[1],false));
        assert_eq!(h.audio.settings.input_device.as_deref(),Some("second"));
        h.frame(vec![]);h.click("Dispositivo de entrada");h.frame(vec![]);
        h.click("Default");
        assert_eq!(h.audio.settings.input_device,None);
        h.click("Perfil de entrada");h.frame(vec![]);h.click("Estúdio");
        assert_eq!(h.audio.settings.profile,InputProfile::Studio);
        assert_eq!(h.audio.settings.suppression,NoiseSuppression::Off);
        assert_eq!(h.audio.settings.sensitivity,0.);
        h.menu=None;h.frame(vec![]);h.click("Isolamento de Voz");
        assert_eq!(h.audio.settings.profile,InputProfile::Isolation);
        assert_eq!(h.audio.settings.suppression,NoiseSuppression::Speex);
        assert_eq!(h.audio.settings.sensitivity,0.45);
        h.audio.enabled=false;
        let before=h.audio.settings.clone();
        h.frame(vec![]);h.click("Estúdio");
        assert_eq!(h.audio.settings,before);
    }
    #[test]
    fn selected_closed_microphone_is_not_reported_as_an_error_and_duplicate_errors_are_one(){
        let mut h=Harness::new();h.audio.settings.input_device=Some("synthetic-remembered-id".into());
        assert_eq!(device_name(&h.audio.settings.input_device,&[]),"Dispositivo selecionado");
        h.frame(vec![]);h.frame(vec![]);
        assert!(!h.labels.iter().any(|(s,_)|s.contains("Nenhum dispositivo de entrada")||s.contains("⚠")));
        let error=discord_native_egui::audio_control::AudioError::Stream;
        h.audio.error=Some(error.message());h.audio.telemetry.error=Some(error);
        h.frame(vec![]);
        assert_eq!(h.labels.iter().filter(|(s,_)|s==error.message()).count(),1);
    }
    #[test]
    fn mic_test_requires_manual_start_blocks_voice_and_inactive_meter_is_zero() {
        let mut h=Harness::new();
        assert!(h.audio.settings.muted);
        assert_eq!(meter_levels(&Telemetry {rms:0.8,peak:1.,gate_open:true,..Default::default()}),(0.,0.,false));
        assert_eq!(meter_levels(&Telemetry {rms:0.25,peak:0.75,gate_open:true,input_open:true,..Default::default()}),(0.25,0.75,true));
        h.frame(vec![]);
        assert_eq!(h.click("Teste do microfone"),MenuAction::Audio(AudioAction::StartMicTest));
        h.audio.voice_active=true;h.frame(vec![]);
        assert_eq!(h.click("Teste do microfone"),MenuAction::None);
        h.audio.voice_active=false;h.audio.enabled=false;h.frame(vec![]);
        assert_eq!(h.click("Teste do microfone"),MenuAction::None);
        h.audio.telemetry.test_running=true;h.frame(vec![]);
        assert_eq!(h.click("Parar teste"),MenuAction::Audio(AudioAction::StopMicTest));
        h.audio.error=Some("Falha sintética de enumeração");
        h.audio.telemetry.error=Some(discord_native_egui::audio_control::AudioError::Stream);
        h.frame(vec![]);
        assert!(h.labels.iter().any(|(s,_)|s=="Falha sintética de enumeração"));
        assert!(h.labels.iter().any(|(s,_)|s==discord_native_egui::audio_control::AudioError::Stream.message()));
    }
    #[test]
    fn compact_audio_menu_with_distinct_errors_stays_within_viewport() {
        let ctx=context();
        let screen=Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(780.,400.));
        let mut audio=AudioPreview {enabled:true,error:Some("Falha sintética adicional de dispositivo."),..Default::default()};
        audio.telemetry.error=Some(discord_native_egui::audio_control::AudioError::Stream);
        let mut open=Some(OpenMenu{kind:Menu::Input,
            anchor:Rect::from_min_size(egui::pos2(280.,350.),Vec2::splat(28.)),sub:0});
        crate::run_test_ui(&ctx,egui::RawInput {
            screen_rect:Some(screen),..Default::default()
        },|ui|{assert_eq!(menu(ui.ctx(),&mut open,&mut audio),MenuAction::None);});
        let popup=ctx.memory(|m|m.area_rect(egui::Id::new("dock-context-menu")))
            .expect("dock menu is an actual foreground area");
        assert!(popup.height()>100.&&popup.width()>180.,"real audio popup dimensions: {popup:?}");
        assert!(screen.contains_rect(popup),"popup with error cards overflowed: {popup:?}");
        assert!(open.is_some(),"synthetic errors never dismiss a menu or claim success");
    }
    #[test]
    fn keyboard_opened_dock_menu_focuses_an_action_and_closes_on_escape() {
        let mut h=Harness::new();
        h.open_menu();
        assert!(h.ctx.memory(|m|m.focused()).is_some(),"first enabled menu action takes keyboard focus");
        h.frame(vec![key(egui::Key::Escape)]);
        assert!(h.menu.is_none());
    }
    #[test]
    fn keyboard_escape_closes_audio_submenu_before_parent_and_restores_focus() {
        let mut h=Harness::new();
        h.open_menu();
        let parent_focus=h.ctx.memory(|m|m.focused()).expect("menu focused");
        h.click("Perfil de entrada");
        assert_eq!(h.menu.unwrap().sub,2);
        let selected=h.ctx.memory(|m|m.focused());
        assert!(selected.is_some() && selected!=Some(parent_focus),
            "nested profile choice should obtain keyboard focus");
        h.frame(vec![key(egui::Key::Escape)]);
        assert_eq!(h.menu.unwrap().sub,0,"first Escape returns to the parent");
        assert_eq!(h.ctx.memory(|m|m.focused()),Some(parent_focus));
        // Reopen immediately while the parent is still visible: the nested
        // menu must remain selectable and keyboard-accessible after its
        // previous fade clock was discarded.
        h.click("Perfil de entrada");
        assert_eq!(h.menu.unwrap().sub,2);
        assert!(h.ctx.memory(|m|m.focused()).is_some());
        h.frame(vec![egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:false,
            repeat:false,modifiers:egui::Modifiers::NONE,
        }]);
        h.frame(vec![key(egui::Key::Escape)]);
        assert_eq!(h.menu.unwrap().sub,0,"Escape closes the reopened submenu");
        h.frame(vec![egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:false,
            repeat:false,modifiers:egui::Modifiers::NONE,
        }]);
        h.frame(vec![key(egui::Key::Escape)]);
        assert!(h.menu.is_none(),"another Escape closes the parent menu");
    }
}
