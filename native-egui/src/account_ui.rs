//! Independently authored account settings body; presentation and intent only.
//!
//! The caller owns session eligibility, pending work and the guarded Logout command.
//! No account fetches, credentials, persistence or edits originate in this module.
use crate::chat_ui::{Glyph, paint_icon};
use crate::modal_ui;
use discord_native_egui::model::User;
use egui::{Align, Color32, FontFamily, FontId, Rect, Sense, Stroke, Vec2};

#[path = "account_motion.rs"]
mod account_motion;

/// A relevant new opening of Minha conta gets a new entrance. The parent
/// clears the scene while the account tab is not displayed.
pub(crate) fn clear_motion(ctx: &egui::Context) {
    account_motion::clear(ctx);
}

// Account settings use the same semantic palette and geometry as the other
// settings screens. This banner is a neutral decoration, not received artwork.
const CARD: Color32 = modal_ui::PANEL;
const BANNER: Color32 = modal_ui::SURFACE;
const TEXT: Color32 = modal_ui::TEXT;
const SECONDARY: Color32 = modal_ui::TEXT_SECONDARY;
const LINE: Color32 = modal_ui::STROKE;
const DANGER: Color32 = modal_ui::DANGER_TEXT;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    LogoutRequested,
}

/// Render inside the existing settings body's width and scroll area.
///
/// `logout_eligible` must come from the parent's session/mode guard; the renderer
/// cannot infer an authenticated session from a User or an avatar. `pending`
/// covers any operation that must complete before logout is accepted. The caller
/// must recheck both guards before submitting the returned intent.
pub fn show(
    ui: &mut egui::Ui,
    user: &User,
    avatar: Option<egui::TextureId>,
    demo: bool,
    logout_eligible: bool,
    pending: bool,
) -> Option<Action> {
    ui.push_id("account-body", |ui| {
        // The user rejected the extra animation caused by clicking Minha
        // conta. Its identity page now opens fully settled; the only authored
        // account entry sequence belongs to the post-READY shell.
        let entry = account_motion::scene(ui, &user.id, true);
        ui.spacing_mut().item_spacing = Vec2::new(modal_ui::SPACING * 1.5, 0.);
        ui.label(modal_ui::text("Minha conta", 24., true).color(TEXT));
        ui.add_space(modal_ui::SPACING * 3.);

        egui::Frame::new()
            .fill(CARD)
            .corner_radius(modal_ui::DIALOG_RADIUS)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                identity(ui, user, avatar, demo, entry);
                // One account surface, with readable metadata rather than inert
                // inputs or profile-edit buttons the client cannot implement.
                egui::Frame::new().inner_margin(24).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    metadata(ui, "Nome de exibição", user.global_name.as_deref());
                    ui.add_space(20.);
                    metadata(ui, "Nome de usuário", Some(&user.username));
                });
            });

        ui.add_space(modal_ui::SPACING * 4.);
        separator(ui);
        ui.add_space(modal_ui::SPACING * 3.);
        ui.label(modal_ui::text("Sessão", 20., true).color(TEXT));
        ui.add_space(modal_ui::SPACING);
        let explanation = if demo {
            "Você está na demonstração local. Não há uma sessão de conta para encerrar."
        } else if !logout_eligible {
            "O controle de sessão fica disponível ao entrar na sua conta."
        } else {
            "Sair encerra esta sessão e remove a conta salva deste dispositivo. Você precisará entrar novamente."
        };
        ui.add(egui::Label::new(modal_ui::text(explanation, 14., false).color(SECONDARY)).wrap());
        ui.add_space(modal_ui::SPACING * 2.);

        let enabled = logout_eligible && !demo && !pending;
        let response = logout_button(ui, enabled);
        if pending && !demo && logout_eligible {
            ui.add_space(modal_ui::SPACING);
            ui.add(egui::Label::new(modal_ui::text(
                "Aguarde a operação em andamento antes de sair.", 14., false,
            ).color(SECONDARY)).wrap());
        }
        if enabled && response.clicked() {
            Some(Action::LogoutRequested)
        } else {
            None
        }
    }).inner
}

fn identity(ui: &mut egui::Ui, user: &User, avatar: Option<egui::TextureId>, demo: bool, entry: account_motion::SceneFrame) {
    let compact = ui.available_width() < 340.;
    let (rect, _) = ui.allocate_exact_size(
        Vec2::new(ui.available_width(), if compact { 214. } else { 172. }),
        Sense::hover(),
    );
    // Neutral fallback decoration, never presented as a received profile banner.
    let banner = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 88.));
    ui.painter().rect_filled(banner, modal_ui::DIALOG_RADIUS, BANNER);
    ui.painter().rect_filled(
        Rect::from_min_size(
            banner.left_bottom() - Vec2::new(0., 12.),
            Vec2::new(banner.width(), 12.),
        ),
        0,
        BANNER,
    );
    account_motion::identity_accent(ui, rect, entry);
    let inset = 24_f32.min((rect.width() * 0.1).max(8.));
    let portrait = Rect::from_min_size(rect.min + Vec2::new(inset, 52.), Vec2::splat(80.));
    ui.painter().circle_filled(portrait.center(), 46., CARD);
    if let Some(texture) = avatar {
        ui.painter()
            .add(egui::Shape::mesh(crate::render_quality::circle_mesh(
                texture,
                portrait,
                ui.ctx().pixels_per_point(),
            )));
    } else {
        ui.painter().circle_filled(portrait.center(), 40., BANNER);
        paint_icon(
            ui.painter(),
            Rect::from_center_size(portrait.center(), Vec2::splat(34.)),
            Glyph::Friends,
            SECONDARY,
        );
    }

    let text_origin = rect.min
        + if compact {
            Vec2::new(inset, 148.)
        } else {
            Vec2::new(124., 104.)
        };
    let text_rect = Rect::from_min_max(text_origin, rect.right_bottom() - Vec2::new(inset, 8.));
    let mut name_ui = ui.new_child(
        egui::UiBuilder::new()
            .id_salt("account-identity")
            .max_rect(text_rect)
            .layout(egui::Layout::top_down(Align::Min)),
    );
    name_ui.set_clip_rect(text_rect.intersect(ui.clip_rect()));
    name_ui.spacing_mut().item_spacing = Vec2::new(0., 4.);
    let display = user
        .global_name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .or_else(|| (!user.username.trim().is_empty()).then_some(user.username.as_str()));
    let name = display.unwrap_or("Conta indisponível");
    name_ui
        .add(egui::Label::new(modal_ui::text(name, 24., true).color(TEXT)).truncate())
        .on_hover_text(name);
    let caption = if demo {
        "Conta de demonstração local"
    } else {
        "Seu perfil"
    };
    name_ui
        .add(egui::Label::new(modal_ui::text(caption, 14., false).color(SECONDARY)).truncate())
        .on_hover_text(caption);
}

fn metadata(ui: &mut egui::Ui, label: &str, value: Option<&str>) {
    ui.label(modal_ui::text(label, 14., true).color(SECONDARY));
    ui.add_space(6.);
    let value = value.filter(|value| !value.trim().is_empty());
    // The model bounds these strings; no secondary identity cache or logging.
    ui.add(
        egui::Label::new(
            modal_ui::text(value.unwrap_or("Não informado"), 16., false)
                .color(if value.is_some() { TEXT } else { SECONDARY }),
        )
        .selectable(true)
        .wrap(),
    );
}

fn separator(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.), Sense::hover());
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1., LINE),
    );
}

fn logout_button(ui: &mut egui::Ui, enabled: bool) -> egui::Response {
    let response = ui
        .scope(|ui| {
            ui.spacing_mut().button_padding = Vec2::new(16., 0.);
            let widgets = &mut ui.visuals_mut().widgets;
            for visual in [&mut widgets.inactive, &mut widgets.noninteractive] {
                visual.bg_fill = Color32::TRANSPARENT;
                visual.weak_bg_fill = Color32::TRANSPARENT;
                visual.bg_stroke = Stroke::new(1., DANGER);
                visual.corner_radius = modal_ui::CONTROL_RADIUS.into();
            }
            for visual in [&mut widgets.hovered, &mut widgets.active] {
                visual.bg_fill = DANGER.gamma_multiply(0.23);
                visual.weak_bg_fill = visual.bg_fill;
                visual.bg_stroke = Stroke::new(1., DANGER);
                visual.corner_radius = modal_ui::CONTROL_RADIUS.into();
            }
            ui.add_enabled(
                enabled,
                egui::Button::new(
                    modal_ui::text("Sair da conta", 14., false)
                        .font(FontId::new(14., FontFamily::Name("login-medium".into())))
                        .color(if enabled { DANGER } else { SECONDARY }),
                )
                .min_size(Vec2::new(0., modal_ui::ACTION_HEIGHT.max(40.))),
            )
        })
        .inner;
    // The account's longer interaction rhythm has finite repaint and a direct
    // target state when the user asks for reduced motion.
    if enabled && ui.is_rect_visible(response.rect) {
        let reduce_motion = ui.ctx().data(|data| {
            data.get_temp::<bool>(egui::Id::new("chat-reduce-motion"))
        }).unwrap_or(false);
        let active = response.hovered() || response.has_focus();
        let progress = if reduce_motion {
            f32::from(active)
        } else {
            ui.ctx().animate_bool_with_time(response.id.with("account-logout-hover"), active, 0.23)
        };
        if progress > 0. {
            ui.painter().rect_stroke(
                response.rect,
                modal_ui::CONTROL_RADIUS,
                Stroke::new(1., DANGER.gamma_multiply(progress)),
                egui::StrokeKind::Inside,
            );
            let bar = Rect::from_min_size(
                response.rect.left_bottom() + Vec2::new(12.0, -3.0),
                Vec2::new((response.rect.width() - 24.0).max(0.0) * progress, 2.0),
            );
            ui.painter().rect_filled(bar, 1.0, DANGER.gamma_multiply(0.65));
        }
        if response.is_pointer_button_down_on() {
            ui.painter().rect_stroke(
                response.rect.shrink(2.0),
                modal_ui::CONTROL_RADIUS,
                Stroke::new(2.0, DANGER),
                egui::StrokeKind::Inside,
            );
        }
    }
    if response.has_focus() {
        ui.painter().rect_stroke(
            response.rect.expand(3.),
            modal_ui::CONTROL_RADIUS.saturating_add(2),
            Stroke::new(2., modal_ui::BRAND_ACCENT),
            egui::StrokeKind::Outside,
        );
    }
    response.on_hover_text(if enabled {
        "Encerrar sessão e remover a conta salva deste dispositivo"
    } else {
        "Indisponível nesta sessão ou durante uma operação pendente"
    })
}
