//! Native login composition, independently implemented from a public visual reference.
//! Only presentation/actions: never creates a connection, session or credentials.
use egui::{Color32, FontFamily, FontId, Pos2, Rect, RichText, Stroke, Vec2};
use std::time::Duration;

const CARD: Color32 = Color32::from_rgb(36, 36, 41);
const FIELD: Color32 = Color32::from_rgb(28, 28, 33);
const BORDER: Color32 = Color32::from_rgb(57, 57, 66);
const TEXT: Color32 = Color32::from_rgb(251, 251, 251);
const MUTED: Color32 = Color32::from_rgb(150, 151, 158);
const LINK: Color32 = Color32::from_rgb(121, 141, 249);
const ACCENT: Color32 = Color32::from_rgb(88, 101, 242);

/// Purely presentational and bounded; the login actions below stay available
/// from the very first frame. The caller provides its existing preference.
const BRAND_INTRO_SECONDS: f64 = 0.58;
fn discofast_brand(ui: &mut egui::Ui, screen: Rect) {
    let ctx = ui.ctx();
    let reduce_motion = ctx.data(|d| d.get_temp::<bool>(egui::Id::new("discofast-reduce-motion")))
        .unwrap_or(false);
    let now = ctx.input(|i| i.time);
    let start_id = egui::Id::new("discofast-login-intro-start");
    let start = ctx.data_mut(|d| {
        let start = d.get_temp::<f64>(start_id).unwrap_or(now);
        d.insert_temp(start_id, start);
        start
    });
    let progress = if reduce_motion { 1. } else {
        ((now - start) / BRAND_INTRO_SECONDS).clamp(0., 1.) as f32
    };
    let eased = 1. - (1. - progress).powi(3);
    if !reduce_motion && progress < 1. {
        ctx.request_repaint_after(Duration::from_millis(33));
    }
    let offset = if screen.width() < 650. { 24. } else { 48. };
    // Keep the compact proportions of the existing login wordmark. All text
    // is rendered with the already bundled gg sans SemiBold family.
    let center = screen.min + Vec2::new(offset + 15. + (eased - 1.) * 6., offset + 12.);
    let icon = Rect::from_center_size(center, Vec2::splat(30. * (0.94 + 0.06 * eased)));
    let alpha = (0.45 + 0.55 * eased).clamp(0., 1.);
    egui::Image::new(egui::include_image!("../assets/branding/discofast-mark.svg"))
        .tint(Color32::WHITE.gamma_multiply(alpha))
        .paint_at(ui, icon);
    ui.painter().text(
        screen.min + Vec2::new(offset + 36., offset + 12.),
        egui::Align2::LEFT_CENTER,
        "DiscoFast",
        FontId::new(20., family("login-semibold")),
        Color32::from_rgb(246, 244, 255).gamma_multiply(alpha),
    );
    // The pulse disperses as the logo settles. No busy-loop or UI hit region.
    if !reduce_motion && progress < 1. {
        let a = (1. - eased) * 0.7;
        let ring = 17. + eased * 10.;
        ui.painter().circle_stroke(center, ring,
            Stroke::new(1.5, Color32::from_rgb(166, 146, 255).gamma_multiply(a)));
        for direction in [Vec2::new(1.,0.),Vec2::new(0.,-1.),Vec2::new(-1.,0.)] {
            let p=center+direction*(ring+6.);
            ui.painter().circle_filled(p,2.,Color32::from_rgb(206,192,255).gamma_multiply(a));
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Generate,
    Restore,
    Forget,
    Captcha,
    Cancel,
    Demo,
    AddAccount,
    ChooseAccount,
    Email,
    PasswordSubmit,
    MfaSubmit,
    BackQr,
}
pub struct View<'a> {
    pub live: bool,
    pub preview: bool,
    pub busy: bool,
    pub reveal_qr: bool,
    pub captcha: bool,
    pub qr: Option<&'a qrcode::QrCode>,
    pub status: &'a str,
    pub chooser: bool,
    pub can_choose: bool,
    pub saved: Option<&'a discord_native_egui::saved_account::SavedAccount>,
    pub avatar: Option<&'a egui::TextureHandle>,
    pub credentials: Option<&'a mut crate::credential_ui::Form>,
}
pub struct Output {
    pub action: Option<Action>,
    pub card: Rect,
    pub qr: Rect,
    pub stacked: bool,
}
fn family(name: &str) -> FontFamily {
    FontFamily::Name(name.into())
}
fn text(s: impl Into<String>, size: f32, weight: &str, color: Color32) -> RichText {
    RichText::new(s)
        .font(FontId::new(size, family(weight)))
        .color(color)
        .line_height(Some(if size == 24. {
            30.
        } else if size == 14. {
            18.
        } else {
            20.
        }))
}
pub fn install_fonts(fonts: &mut egui::FontDefinitions) {
    for (name, bytes) in [
        (
            "login-regular",
            include_bytes!("../assets/login/gg-sans-regular.ttf").as_slice(),
        ),
        (
            "login-medium",
            include_bytes!("../assets/login/gg-sans-medium.ttf").as_slice(),
        ),
        (
            "login-semibold",
            include_bytes!("../assets/login/gg-sans-semibold.ttf").as_slice(),
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), egui::FontData::from_static(bytes).into());
        let mut fallbacks = vec![name.to_owned()];
        fallbacks.extend(
            fonts
                .families
                .get(&FontFamily::Proportional)
                .cloned()
                .unwrap_or_default(),
        );
        fonts.families.insert(family(name), fallbacks);
    }
}
fn button(ui: &mut egui::Ui, label: &str, enabled: bool, primary: bool) -> bool {
    ui.scope(|ui| {
        let visuals = &mut ui.style_mut().visuals.widgets;
        let inactive = if primary { ACCENT } else { FIELD };
        let hover = if primary {
            Color32::from_rgb(71, 82, 196)
        } else {
            Color32::from_rgb(48, 48, 58)
        };
        let active = if primary {
            Color32::from_rgb(60, 69, 165)
        } else {
            Color32::from_rgb(42, 42, 51)
        };
        visuals.noninteractive.bg_fill = inactive;
        visuals.noninteractive.weak_bg_fill = inactive;
        visuals.noninteractive.bg_stroke = if primary {
            Stroke::NONE
        } else {
            Stroke::new(1., BORDER)
        };
        visuals.inactive.bg_fill = inactive;
        visuals.inactive.weak_bg_fill = inactive;
        visuals.inactive.bg_stroke = if primary {
            Stroke::NONE
        } else {
            Stroke::new(1., BORDER)
        };
        visuals.hovered.bg_fill = hover;
        visuals.hovered.weak_bg_fill = hover;
        visuals.hovered.bg_stroke = if primary {
            Stroke::NONE
        } else {
            Stroke::new(1., LINK)
        };
        visuals.active.bg_fill = active;
        visuals.active.weak_bg_fill = active;
        visuals.active.bg_stroke = Stroke::new(1.5, LINK);
        let caption = text(label, 16., "login-regular", TEXT);
        let button = if primary {
            egui::Button::new((egui::Atom::grow(), caption, egui::Atom::grow()))
        } else {
            egui::Button::new(caption)
        };
        ui.add_enabled(
            enabled,
            button
                .min_size(Vec2::new(ui.available_width(), 40.))
                .corner_radius(8),
        )
        .clicked()
    })
    .inner
}

fn link(ui: &mut egui::Ui, label: &str, enabled: bool) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(text(label, 14., "login-regular", LINK))
            .frame(false)
            .min_size(Vec2::new(0., 18.)),
    )
    .clicked()
}
const QR_SIDE: f32 = 192.;
fn qr(ui: &mut egui::Ui, view: &View<'_>) -> Rect {
    let side = if view.captcha { 72. } else { QR_SIDE };
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(side), egui::Sense::hover());
    if let Some(qr) = view.qr {
        ui.painter().rect_filled(rect, 8, Color32::WHITE);
        let n = qr.width();
        let scale = QR_SIDE / (n + 8) as f32;
        let ppp = ui.ctx().pixels_per_point();
        let round = |p: Pos2| Pos2::new((p.x * ppp).round() / ppp, (p.y * ppp).round() / ppp);
        for y in 0..n {
            for x in 0..n {
                if qr[(x, y)] == qrcode::Color::Dark {
                    let from =
                        round(rect.min + Vec2::new((x + 4) as f32 * scale, (y + 4) as f32 * scale));
                    let to =
                        round(rect.min + Vec2::new((x + 5) as f32 * scale, (y + 5) as f32 * scale));
                    ui.painter()
                        .rect_filled(Rect::from_min_max(from, to), 0, Color32::BLACK);
                }
            }
        }
    } else {
        // A truthful loading/error surface, never a fabricated QR.
        ui.painter().rect_filled(rect, 12, FIELD);
        if view.busy && !view.captcha {
            // An outstanding network request has no known percentage or ETA.
            // Keep the marker static, including after a prolonged wait, so
            // the login view does not schedule perpetual animation repaints.
            let center = rect.center();
            for offset in [-13., 0., 13.] {
                ui.painter().circle_filled(
                    center + Vec2::new(offset, 0.),
                    3.5,
                    LINK,
                );
            }
        } else {
            let center = rect.center();
            ui.painter()
                .circle_stroke(center, 23., Stroke::new(2., MUTED));
            ui.painter().text(
                center,
                egui::Align2::CENTER_CENTER,
                if view.captcha { "!" } else { "·" },
                FontId::new(28., family("login-medium")),
                TEXT,
            );
        }
    }
    rect
}
fn qr_card(ui: &mut egui::Ui, view: &mut View<'_>) -> Output {
    let screen = ui.max_rect();
    let width = 436_f32.min(screen.width() - 32.);
    let padding = if width < 370. { 20. } else { 28. };
    let top = screen.top() + ((screen.height() - 482.) / 2.).max(84.);
    let mut output = Output {
        action: None,
        card: Rect::NOTHING,
        qr: Rect::NOTHING,
        stacked: true,
    };
    ui.scope_builder(
        egui::UiBuilder::new()
            .layout(egui::Layout::top_down(egui::Align::Min))
            .max_rect(Rect::from_min_max(
                egui::pos2(screen.left(), top),
                egui::pos2(screen.right(), screen.bottom() - 12.),
            )),
        |ui| {
            egui::ScrollArea::vertical()
                .id_salt("auth-layout-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(((ui.available_width() - width) / 2.).max(0.));
                        let card = egui::Frame::new()
                            .fill(CARD)
                            .corner_radius(8)
                            .inner_margin(padding)
                            .shadow(egui::epaint::Shadow {
                                offset: [0, 2],
                                blur: 10,
                                spread: 0,
                                color: Color32::from_black_alpha(51),
                            })
                            .show(ui, |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(width - padding * 2.);
                                    ui.set_max_width(width - padding * 2.);
                                    ui.spacing_mut().item_spacing = Vec2::ZERO;
                                    if view.preview {
                                        ui.style_mut().visuals.disabled_alpha = 1.;
                                    }
                                    ui.vertical_centered(|ui| {
                                        let retry = !view.busy
                                            && view.qr.is_none()
                                            && !view.captcha
                                            && !view.status.is_empty();
                                        ui.label(text(
                                            if view.captcha {
                                                "Confirme que é você"
                                            } else {
                                                "Bem-vindo ao DiscoFast"
                                            },
                                            24.,
                                            "login-semibold",
                                            TEXT,
                                        ));
                                        ui.add_space(8.);
                                        ui.add(egui::Label::new(text(if view.captcha{
                                "Conclua a verificação para continuar sua entrada."
                            }else{
                                "Escaneie com o Discord no celular e confirme sua entrada."
                            },16.,"login-regular",Color32::from_rgb(190,191,199))).wrap());
                                        ui.add_space(24.);
                                        output.qr = qr(ui, view);
                                        if view.reveal_qr {
                                            ui.scroll_to_rect(output.qr, Some(egui::Align::Center));
                                        }
                                        ui.add_space(16.);
                                        let support = if view.captcha {
                                            "Uma verificação adicional é necessária."
                                        } else if view.qr.is_some() {
                                            "Confirme a entrada no celular."
                                        } else if view.busy && view.status=="Cancelando entrada…" {
                                            "Cancelando entrada…"
                                        } else if view.busy && view.status.starts_with("Conectando")
                                        {
                                            "Conectando sua conta…"
                                        } else if view.busy {
                                            "Preparando seu código…"
                                        } else if retry && view.status == "Entrada cancelada." {
                                            "Entrada cancelada."
                                        } else if retry {
                                            "Não foi possível concluir a entrada."
                                        } else {
                                            "Entre pelo celular ou explore a demonstração."
                                        };
                                        ui.add(
                                            egui::Label::new(text(
                                                support,
                                                14.,
                                                "login-regular",
                                                if retry {
                                                    Color32::from_rgb(255, 182, 188)
                                                } else {
                                                    MUTED
                                                },
                                            ))
                                            .wrap(),
                                        );
                                        if view.captcha || retry {
                                            ui.add_space(18.);
                                            let (label, action) = if view.captcha {
                                                ("Continuar verificação", Action::Captcha)
                                            } else {
                                                ("Tentar novamente", Action::Generate)
                                            };
                                            if button(ui, label, view.live, true) {
                                                output.action = Some(action);
                                            }
                                            if retry && view.status != "Entrada cancelada." {
                                                ui.add_space(8.);
                                                egui::CollapsingHeader::new(text(
                                                    "Detalhes",
                                                    12.,
                                                    "login-regular",
                                                    MUTED,
                                                ))
                                                .show(ui, |ui| {
                                                    ui.add(
                                                        egui::Label::new(text(
                                                            view.status,
                                                            12.,
                                                            "login-regular",
                                                            MUTED,
                                                        ))
                                                        .wrap()
                                                        .selectable(true),
                                                    );
                                                });
                                            }
                                        }
                                        ui.add_space(22.);
                                        let (line, _) = ui.allocate_exact_size(
                                            Vec2::new(ui.available_width(), 1.),
                                            egui::Sense::hover(),
                                        );
                                        ui.painter().line_segment(
                                            [line.left_center(), line.right_center()],
                                            Stroke::new(1., BORDER),
                                        );
                                        ui.add_space(14.);
                                        if !view.captcha && view.credentials.is_none() {
                                            // Switching from an active QR is a
                                            // user cancellation: main enqueues
                                            // LoginCancel before opening e-mail.
                                            if link(ui, "Entrar com e-mail e senha",
                                                view.live && view.status != "Cancelando entrada…") {
                                                output.action = Some(Action::Email);
                                            }
                                            ui.add_space(10.);
                                        }
                                        if view.saved.is_some() && view.can_choose {
                                            if link(ui, "Voltar às contas", view.live && !view.busy) {
                                                output.action = Some(Action::ChooseAccount);
                                            }
                                        } else if view.can_choose && !view.captcha {
                                            ui.horizontal(|ui| {
                                                let label_width = ui
                                                    .painter()
                                                    .layout_no_wrap(
                                                        "Já entrou neste dispositivo?".into(),
                                                        FontId::new(14., family("login-regular")),
                                                        MUTED,
                                                    )
                                                    .size()
                                                    .x;
                                                ui.add_space(
                                                    ((ui.available_width() - label_width - 54.)
                                                        / 2.)
                                                        .max(0.),
                                                );
                                                ui.label(text(
                                                    "Já entrou neste dispositivo?",
                                                    14.,
                                                    "login-regular",
                                                    MUTED,
                                                ));
                                                ui.add_space(5.);
                                                if link(ui, "Entrar", view.live && !view.busy) {
                                                    output.action = Some(Action::Restore);
                                                }
                                            });
                                        }
                                        if (view.live || view.preview)
                                            && (view.busy || view.captcha)
                                        {
                                            ui.add_space(10.);
                                            if link(ui, "Cancelar entrada", view.live && view.status!="Cancelando entrada…") {
                                                output.action = Some(Action::Cancel);
                                            }
                                        }
                                        if !view.live && !view.preview {
                                            if link(ui, "Explorar demonstração", true) {
                                                output.action = Some(Action::Demo);
                                            }
                                        }
                                        ui.add_space(14.);
                                        ui.add(
                                        egui::Label::new(text(
                                            if view.saved.is_some() {
                                                "Entrar com outra conta substitui a sessão salva."
                                            } else {
                                                "Você continuará conectado neste dispositivo."
                                            },
                                            12.,
                                            "login-regular",
                                            MUTED,
                                        ))
                                        .wrap(),
                                    );
                                    });
                                });
                            });
                        output.card = card.response.rect;
                    });
                    ui.add_space(16.);
                    ui.vertical_centered(|ui| {
                        ui.label(text(
                            if view.preview {
                                "Prévia visual offline · nenhum login é realizado"
                            } else if view.live {
                                "Cliente nativo independente"
                            } else {
                                "Cliente nativo independente · sem conexão"
                            },
                            12.,
                            "login-regular",
                            Color32::from_rgb(225, 226, 245),
                        ));
                    });
                });
        },
    );
    if view.live && !view.preview && (view.busy || view.captcha)
        && view.status!="Cancelando entrada…"
        && ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Escape))
    {
        output.action=Some(Action::Cancel);
    }
    output
}

fn chooser(ui: &mut egui::Ui, view: &mut View<'_>) -> Output {
    let screen = ui.max_rect();
    let width = 436_f32.min(screen.width() - 32.);
    let top = ((screen.height() - 228.) / 2.).max(88.) + screen.top();
    let mut output = Output {
        action: None,
        card: Rect::NOTHING,
        qr: Rect::NOTHING,
        stacked: false,
    };
    ui.scope_builder(
        egui::UiBuilder::new().max_rect(Rect::from_min_max(
            egui::pos2(screen.left(), top),
            egui::pos2(screen.right(), screen.bottom() - 16.),
        )),
        |ui| {
            egui::ScrollArea::vertical()
                .id_salt("account-chooser-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(((ui.available_width() - width) / 2.).max(0.));
                        let card = egui::Frame::new()
                            .fill(CARD)
                            .corner_radius(8)
                            .inner_margin(16)
                            .shadow(egui::epaint::Shadow {
                                offset: [0, 2],
                                blur: 10,
                                spread: 0,
                                color: Color32::from_black_alpha(51),
                            })
                            .show(ui, |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                                    ui.set_width(width - 32.);
                                    ui.set_max_width(width - 32.);
                                    ui.spacing_mut().item_spacing = Vec2::ZERO;
                                    if view.preview {
                                        ui.style_mut().visuals.disabled_alpha = 1.;
                                    }
                                    ui.add_space(4.);
                                    ui.vertical_centered(|ui| {
                                        ui.label(text(
                                            "Escolha uma conta",
                                            22.,
                                            "login-semibold",
                                            TEXT,
                                        ));
                                        ui.add_space(8.);
                                        ui.label(text(
                                            "Selecione uma conta para entrar ou adicione uma nova.",
                                            14.,
                                            "login-regular",
                                            Color32::from_rgb(200, 201, 207),
                                        ));
                                    });
                                    ui.add_space(28.);
                                    let (row, _) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), 58.),
                                        egui::Sense::hover(),
                                    );
                                    ui.painter()
                                        .rect_filled(row, 7, Color32::from_rgb(49, 49, 56));
                                    let avatar = Rect::from_min_size(
                                        row.min + Vec2::new(14., 11.),
                                        Vec2::splat(36.),
                                    );
                                    if let Some(texture) = view.avatar {
                                        egui::Image::new((texture.id(), Vec2::splat(36.)))
                                            .corner_radius(18)
                                            .paint_at(ui, avatar);
                                    } else {
                                        ui.painter().circle_filled(avatar.center(), 18., ACCENT);
                                        ui.painter().text(
                                            avatar.center(),
                                            egui::Align2::CENTER_CENTER,
                                            "C",
                                            FontId::new(16., family("login-semibold")),
                                            TEXT,
                                        );
                                    }
                                    let enabled = view.live && !view.busy;
                                    let enter = Rect::from_min_size(
                                        egui::pos2(row.right() - 149., row.top() + 11.),
                                        Vec2::new(90., 36.),
                                    );
                                    let menu = Rect::from_min_size(
                                        egui::pos2(row.right() - 49., row.top() + 13.),
                                        Vec2::new(34., 32.),
                                    );
                                    let label = Rect::from_min_max(
                                        row.min + Vec2::new(58., 9.),
                                        egui::pos2(enter.left() - 8., row.bottom() - 6.),
                                    );
                                    ui.scope_builder(
                                        egui::UiBuilder::new().max_rect(label),
                                        |ui| {
                                            ui.add(
                                                egui::Label::new(text(
                                                    view.saved
                                                        .map_or("Conta neste dispositivo", |p| {
                                                            p.name()
                                                        }),
                                                    14.,
                                                    "login-semibold",
                                                    TEXT,
                                                ))
                                                .truncate(),
                                            );
                                            ui.add(
                                                egui::Label::new(text(
                                                    if view.busy && view.status=="Cancelando entrada…" {
                                                        "Cancelando…"
                                                    } else if view.busy {
                                                        "Entrando…"
                                                    } else if view.saved.is_some() {
                                                        "Sessão salva"
                                                    } else {
                                                        "Usar sessão salva"
                                                    },
                                                    12.,
                                                    "login-regular",
                                                    Color32::from_rgb(193, 194, 202),
                                                ))
                                                .truncate(),
                                            );
                                        },
                                    );
                                    let response = ui.interact(
                                        Rect::from_min_max(
                                            row.min,
                                            egui::pos2(enter.left() - 5., row.bottom()),
                                        ),
                                        ui.id().with("saved-account-row"),
                                        if enabled {
                                            egui::Sense::click()
                                        } else {
                                            egui::Sense::hover()
                                        },
                                    );
                                    response.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::WidgetType::Button,
                                            enabled,
                                            "Entrar com a conta salva",
                                        )
                                    });
                                    if response.has_focus() {
                                        ui.painter().rect_stroke(
                                            row,
                                            7,
                                            Stroke::new(2., LINK),
                                            egui::StrokeKind::Inside,
                                        );
                                    }
                                    if response.clicked() {
                                        output.action = Some(Action::Restore);
                                    }
                                    ui.scope_builder(
                                        egui::UiBuilder::new().max_rect(enter),
                                        |ui| {
                                            if ui
                                                .add_enabled(
                                                    enabled,
                                                    egui::Button::new(text(
                                                        if view.busy && view.status=="Cancelando entrada…" {
                                                            "Cancelando…"
                                                        } else if view.busy {
                                                            "Entrando…"
                                                        } else {
                                                            "Entrar"
                                                        },
                                                        14.,
                                                        "login-medium",
                                                        TEXT,
                                                    ))
                                                    .fill(Color32::from_rgb(65, 65, 74))
                                                    .corner_radius(6)
                                                    .min_size(enter.size()),
                                                )
                                                .clicked()
                                            {
                                                output.action = Some(Action::Restore);
                                            }
                                        },
                                    );
                                    let dots = ui.interact(
                                        menu,
                                        ui.id().with("saved-account-menu"),
                                        if enabled {
                                            egui::Sense::click()
                                        } else {
                                            egui::Sense::hover()
                                        },
                                    );
                                    dots.widget_info(|| {
                                        egui::WidgetInfo::labeled(
                                            egui::WidgetType::Button,
                                            enabled,
                                            "Opções da conta salva",
                                        )
                                    });
                                    for dx in [-5., 0., 5.] {
                                        ui.painter().circle_filled(
                                            menu.center() + Vec2::new(dx, 0.),
                                            1.5,
                                            MUTED,
                                        );
                                    }
                                    if dots.has_focus() {
                                        ui.painter().rect_stroke(
                                            menu,
                                            4,
                                            Stroke::new(1.5, LINK),
                                            egui::StrokeKind::Inside,
                                        );
                                    }
                                    egui::Popup::menu(&dots).show(|ui| {
                                        if ui
                                            .add_enabled(
                                                enabled,
                                                egui::Button::new(
                                                    "Remover conta deste dispositivo",
                                                ),
                                            )
                                            .clicked()
                                        {
                                            output.action = Some(Action::Forget);
                                            ui.close();
                                        }
                                    });
                                    ui.add_space(28.);
                                    ui.vertical_centered(|ui| {
                                        if ui
                                            .add_enabled(
                                                view.live && !view.busy,
                                                egui::Button::new(text(
                                                    "Adicionar uma conta",
                                                    13.,
                                                    "login-medium",
                                                    TEXT,
                                                ))
                                                .frame(false)
                                                .min_size(Vec2::new(180., 32.)),
                                            )
                                            .clicked()
                                        {
                                            output.action = Some(Action::AddAccount);
                                        }
                                    if view.busy && link(ui, "Cancelar entrada", view.live && view.status!="Cancelando entrada…") {
                                            output.action = Some(Action::Cancel);
                                        }
                                    });
                                    if !view.status.is_empty() {
                                        ui.add_space(12.);
                                        ui.add(
                                            egui::Label::new(text(
                                                view.status,
                                                14.,
                                                "login-regular",
                                                Color32::from_rgb(220, 222, 245),
                                            ))
                                            .wrap()
                                            .selectable(true),
                                        );
                                    }
                                    ui.add_space(4.);
                                });
                            });
                        output.card = card.response.rect;
                    });
                    ui.add_space(16.);
                    ui.vertical_centered(|ui| {
                        ui.label(text(
                            if view.preview {
                                "Prévia offline · conta de exemplo"
                            } else {
                                "Cliente nativo independente"
                            },
                            12.,
                            "login-regular",
                            Color32::from_rgb(225, 226, 245),
                        ));
                    });
                });
        },
    );
    if view.live && !view.preview && view.busy
        && view.status != "Cancelando entrada…"
        && ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape))
    {
        output.action = Some(Action::Cancel);
    }
    output
}
pub fn draw(ui: &mut egui::Ui, view: &mut View<'_>) -> Output {
    let screen = ui.max_rect();
    // Preserve the login wallpaper the user explicitly chose from the
    // previous iteration. Keep the native SVG loader, no browser renderer.
    let source_aspect = 1440. / 900.;
    let aspect = screen.width() / screen.height();
    let uv = if aspect < source_aspect {
        Rect::from_min_max(Pos2::ZERO, egui::pos2(aspect / source_aspect, 1.))
    } else {
        Rect::from_min_max(Pos2::ZERO, egui::pos2(1., source_aspect / aspect))
    };
    egui::Image::new(egui::include_image!("../assets/login/background.svg"))
        .uv(uv)
        .paint_at(ui, screen);
    let logo_offset = if screen.width() < 650. { 24. } else { 48. };
    discofast_brand(ui,screen);
    if view.preview {
        let badge = Rect::from_min_size(
            egui::pos2(
                screen.right() - logo_offset - 126.,
                screen.top() + logo_offset,
            ),
            Vec2::new(126., 24.),
        );
        ui.painter()
            .rect_filled(badge, 4, Color32::from_rgba_unmultiplied(25, 22, 52, 235));
        ui.painter().text(
            badge.center(),
            egui::Align2::CENTER_CENTER,
            "Prévia offline",
            FontId::new(12., family("login-medium")),
            TEXT,
        );
    }
    if view.chooser {
        return chooser(ui, view);
    }
    if !view.captcha {
        if let Some(form) = view.credentials.as_deref_mut() {
            let out = crate::credential_ui::draw(
                ui,
                form,
                view.live,
                view.preview,
                view.busy,
                view.status,
                view.saved.is_some(),
            );
            return Output {
                card: out.card,
                qr: Rect::NOTHING,
                stacked: true,
                action: out.action.map(|a| match a {
                    crate::credential_ui::Action::Submit => Action::PasswordSubmit,
                    crate::credential_ui::Action::Code => Action::MfaSubmit,
                    crate::credential_ui::Action::BackQr => Action::BackQr,
                    crate::credential_ui::Action::BackAccounts => Action::ChooseAccount,
                    crate::credential_ui::Action::Cancel => Action::Cancel,
                }),
            };
        }
    }
    qr_card(ui, view)
}

#[cfg(test)]
mod tests {
    use super::*;
    struct AccountHarness {
        ctx: egui::Context,
        profile: discord_native_egui::saved_account::SavedAccount,
        labels: Vec<(String, Pos2)>,
        size: Vec2,
        busy: bool,
        live: bool,
    }
    impl AccountHarness {
        fn new() -> Self {
            let ctx = egui::Context::default();
            let mut fonts = egui::FontDefinitions::default();
            install_fonts(&mut fonts);
            ctx.set_fonts(fonts);
            Self {
                ctx,
                profile: discord_native_egui::saved_account::SavedAccount::from_user(
                    &discord_native_egui::model::User {
                        id: "200".into(),
                        username: "Conta sintética".into(),
                        ..Default::default()
                    },
                )
                .unwrap(),
                labels: vec![],
                size: Vec2::new(623., 780.),
                busy: false,
                live: true,
            }
        }
        fn frame(&mut self, events: Vec<egui::Event>) -> Output {
            let mut output = None;
            let painted = crate::run_test_ui(&self.ctx,
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
                    events,
                    ..Default::default()
                },
                |ui| {
                    output = Some(draw(
                        ui,
                        &mut View {
                            live: self.live,
                            preview: !self.live,
                            busy: self.busy,
                            reveal_qr: false,
                            captcha: false,
                            qr: None,
                            status: "",
                            chooser: true,
                            can_choose: true,
                            saved: Some(&self.profile),
                            avatar: None,
                            credentials: None,
                        },
                    ));
                },
            );
            self.labels.clear();
            fn collect(shape: &egui::Shape, out: &mut Vec<(String, Pos2)>) {
                match shape {
                    egui::Shape::Text(t) => out.push((t.galley.job.text.clone(), t.pos)),
                    egui::Shape::Vec(shapes) => {
                        for s in shapes {
                            collect(s, out)
                        }
                    }
                    _ => {}
                }
            }
            for shape in &painted.shapes {
                collect(&shape.shape, &mut self.labels);
            }
            output.unwrap()
        }
        fn click(&mut self, label: &str) -> Output {
            let p = self.labels.iter().find(|(s, _)| s == label).unwrap().1 + Vec2::new(4., 6.);
            self.frame(vec![
                egui::Event::PointerMoved(p),
                egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            self.frame(vec![egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }])
        }
    }
    #[test]
    fn saved_account_one_click_emits_restore_without_qr_or_a_second_confirmation() {
        let mut h = AccountHarness::new();
        let first = h.frame(vec![]);
        assert_eq!(first.action, None);
        assert!(!first.qr.is_finite());
        assert!(h.labels.iter().any(|(s, _)| s == "Escolha uma conta"));
        assert!(!h
            .labels
            .iter()
            .any(|(s, _)| s.contains("Restaurar") || s == "Gerar QR de login"));
        assert_eq!(h.click("Entrar").action, Some(Action::Restore));
        h.busy = true;
        h.frame(vec![]);
        assert_eq!(h.click("Entrando…").action, None);
        assert_eq!(h.click("Cancelar entrada").action, Some(Action::Cancel));
        h.busy = false;
        h.frame(vec![]);
        assert_eq!(
            h.click("Adicionar uma conta").action,
            Some(Action::AddAccount)
        );
    }
    #[test]
    fn saved_account_preview_and_compact_layout_do_not_activate_live_actions() {
        let mut h = AccountHarness::new();
        h.live = false;
        for size in [
            Vec2::new(1100., 760.),
            Vec2::new(623., 780.),
            Vec2::new(360., 400.),
        ] {
            h.size = size;
            h.frame(vec![]);
            let out = h.frame(vec![]);
            assert!(
                out.card.left() >= 0. && out.card.right() <= size.x - 8.,
                "size={size:?}, card={:?}",
                out.card
            );
            assert_eq!(h.click("Entrar").action, None);
        }
    }
    #[test]
    fn saved_account_escape_cancels_only_a_pending_restore() {
        let mut h = AccountHarness::new();
        h.size = Vec2::new(780., 400.);
        let escape = |pressed| egui::Event::Key {
            key: egui::Key::Escape, physical_key: None, pressed,
            repeat: false, modifiers: egui::Modifiers::NONE,
        };
        h.frame(vec![]);
        assert_eq!(h.frame(vec![escape(true)]).action, None,
            "idle chooser must keep the user on the account screen");
        h.frame(vec![escape(false)]);
        h.busy = true;
        assert_eq!(h.frame(vec![escape(true)]).action, Some(Action::Cancel),
            "Escape should cancel a real pending restore");
    }
    #[test]
    fn saved_account_keyboard_tab_and_shift_tab_traverse_controls() {
        let mut h = AccountHarness::new();
        h.size = Vec2::new(780., 400.);
        let tab = |pressed, modifiers| egui::Event::Key {
            key: egui::Key::Tab,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers,
        };
        h.frame(vec![]);
        h.frame(vec![tab(true, egui::Modifiers::NONE)]);
        let first = h.ctx.memory(|m| m.focused()).expect("Tab should enter the login card");
        h.frame(vec![tab(false, egui::Modifiers::NONE)]);
        h.frame(vec![tab(true, egui::Modifiers::NONE)]);
        let second = h.ctx.memory(|m| m.focused()).expect("second Tab should retain a control");
        assert_ne!(first, second, "Tab must traverse separate saved-account controls");
        h.frame(vec![tab(false, egui::Modifiers::NONE)]);
        h.frame(vec![
            egui::Event::ModifiersChanged(egui::Modifiers::SHIFT),
            tab(true, egui::Modifiers::SHIFT),
        ]);
        // egui 0.36 defers Previous focus via id_next_frame so that gained_focus
        // is reported correctly. Assert after the following UI frame.
        h.frame(vec![tab(false, egui::Modifiers::SHIFT)]);
        let reverse = h.ctx.memory(|m| m.focused()).expect("Shift+Tab should retain keyboard focus");
        assert_eq!(reverse, first,
            "Shift+Tab returns to the previous saved-account control");
        h.busy = true;
        h.frame(vec![
            egui::Event::ModifiersChanged(egui::Modifiers::NONE),
            tab(false, egui::Modifiers::NONE),
        ]);
        assert_eq!(h.frame(vec![egui::Event::Key {
            key: egui::Key::Enter, physical_key: None, pressed: true,
            repeat: false, modifiers: egui::Modifiers::NONE,
        }]).action, None, "a busy account never starts a second restore");
    }
    #[test]
    fn pending_qr_indicator_stays_static_after_a_long_wait() {
        use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};
        let ctx=egui::Context::default();
        let mut fonts=egui::FontDefinitions::default();
        install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        let repaints=Arc::new(AtomicUsize::new(0));
        let observed=Arc::clone(&repaints);
        ctx.set_request_repaint_callback(move |_|{observed.fetch_add(1,Ordering::SeqCst);});
        let draw=|time:f64,reduced:bool|{
            ctx.data_mut(|d|d.insert_temp(egui::Id::new("chat-reduce-motion"),reduced));
            crate::run_test_ui(&ctx,egui::RawInput{
                time:Some(time),
                screen_rect:Some(Rect::from_min_size(Pos2::ZERO,Vec2::new(780.,400.))),
                ..Default::default()
            },|ui|{
                qr(ui,&View{
                    live:false,preview:true,busy:true,reveal_qr:false,captcha:false,
                    qr:None,status:"Preparando seu código…",chooser:false,can_choose:false,
                    saved:None,avatar:None,credentials:None,
                });
            });
        };
        draw(0.,false);
        draw(0.8,false);
        let settled=repaints.load(Ordering::SeqCst);
        draw(3.,false);
        draw(6.,false);
        assert_eq!(repaints.load(Ordering::SeqCst),settled,
            "a pending login request must not schedule indefinite animation");
        draw(6.5,true);
        let reduced=repaints.load(Ordering::SeqCst);
        draw(7.5,true);
        assert_eq!(repaints.load(Ordering::SeqCst),reduced,
            "reduce motion leaves the pending QR indicator static");
    }
    #[test]
    fn qr_escape_only_requests_real_pending_login_cancellation() {
        let ctx=egui::Context::default();
        let mut fonts=egui::FontDefinitions::default();
        install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        let escape=egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:true,
            repeat:false,modifiers:egui::Modifiers::NONE,
        };
        let render=|busy:bool,status:&str,events|{
            let mut result=None;
            crate::run_test_ui(&ctx,egui::RawInput{
                screen_rect:Some(Rect::from_min_size(Pos2::ZERO,Vec2::new(780.,400.))),
                events,..Default::default()
            },|ui|{
                result=Some(draw(ui,&mut View{
                    live:true,preview:false,busy,reveal_qr:false,captcha:false,
                    qr:None,status,chooser:false,can_choose:false,saved:None,
                    avatar:None,credentials:None,
                }));
            });
            result.unwrap().action
        };
        assert_eq!(render(true,"Preparando seu código…",vec![escape.clone()]),Some(Action::Cancel));
        render(true,"Cancelando entrada…",vec![egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:false,
            repeat:false,modifiers:egui::Modifiers::NONE,
        }]);
        assert_eq!(render(true,"Cancelando entrada…",vec![escape.clone()]),None);
        render(false,"Entrada cancelada.",vec![egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:false,
            repeat:false,modifiers:egui::Modifiers::NONE,
        }]);
        assert_eq!(render(false,"Entrada cancelada.",vec![escape]),None);
    }
    #[test]
    fn qr_layout_has_no_generation_or_persistence_controls_and_keeps_real_code_inside_card() {
        for size in [
            Vec2::new(1100., 760.),
            Vec2::new(780., 560.),
            Vec2::new(780., 400.),
            Vec2::new(360., 400.),
        ] {
            let ctx = egui::Context::default();
            let mut fonts = egui::FontDefinitions::default();
            install_fonts(&mut fonts);
            ctx.set_fonts(fonts);
            let code = qrcode::QrCode::new("SYNTHETIC-OFFLINE-NO-ACCOUNT").unwrap();
            let mut output = None;
            let frame = crate::run_test_ui(&ctx,
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| {
                    output = Some(draw(
                        ui,
                        &mut View {
                            live: false,
                            preview: true,
                            busy: true,
                            reveal_qr: false,
                            captcha: false,
                            qr: Some(&code),
                            status: "",
                            chooser: false,
                            can_choose: false,
                            saved: None,
                            avatar: None,
                            credentials: None,
                        },
                    ));
                },
            );
            let out = output.unwrap();
            assert!(
                out.card.left() >= 0. && out.card.right() <= size.x - 8.,
                "{size:?} {:?}",
                out.card
            );
            assert!(
                (out.card.width() - 436_f32.min(size.x - 32.)).abs() < 1.,
                "fixed card width: {:?}",
                out.card
            );
            assert!(
                (out.qr.center().x - out.card.center().x).abs() < 1.,
                "QR must be centered"
            );
            assert_eq!(out.qr.width(), QR_SIDE);
            assert!(out.card.contains_rect(out.qr));
            assert_eq!(out.action, None);
            let all_text = format!("{:?}", frame.shapes);
            for obsolete in [
                "Guardar sessão",
                "Manter sua sessão",
                "Gerar QR",
                "Restaurar",
            ] {
                assert!(!all_text.contains(obsolete), "obsolete control: {obsolete}");
            }
        }
    }
    #[test]
    fn live_qr_exposes_email_alternative_and_keeps_loading_caption_below_tile() {
        let h = AccountHarness::new();
        let mut labels = Vec::new();
        let mut output = None;
        fn collect(s: &egui::Shape, out: &mut Vec<(String, Pos2)>) {
            match s {
                egui::Shape::Text(t) => out.push((t.galley.job.text.clone(), t.pos)),
                egui::Shape::Vec(v) => {
                    for s in v {
                        collect(s, out)
                    }
                }
                _ => {}
            }
        }
        let mut paint = |events: Vec<egui::Event>| {
            let frame = crate::run_test_ui(&h.ctx,
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(Pos2::ZERO, h.size)),
                    events,
                    ..Default::default()
                },
                |ui| {
                    output = Some(draw(
                        ui,
                        &mut View {
                            live: true,
                            preview: false,
                            busy: true,
                            reveal_qr: false,
                            captcha: false,
                            qr: None,
                            status: "",
                            chooser: false,
                            can_choose: false,
                            saved: None,
                            avatar: None,
                            credentials: None,
                        },
                    ));
                },
            );
            labels.clear();
            for s in &frame.shapes {
                collect(&s.shape, &mut labels);
            }
            (output.take().unwrap(), labels.clone())
        };
        paint(vec![]);
        let (out, labels) = paint(vec![]);
        let support = labels
            .iter()
            .find(|(s, _)| s == "Preparando seu código…")
            .unwrap();
        assert!(support.1.y >= out.qr.bottom() + 15.);
        let p = labels
            .iter()
            .find(|(s, _)| s == "Entrar com e-mail e senha")
            .unwrap()
            .1
            + Vec2::new(4., 6.);
        paint(vec![
            egui::Event::PointerMoved(p),
            egui::Event::PointerButton {
                pos: p,
                button: egui::PointerButton::Primary,
                pressed: true,
                modifiers: egui::Modifiers::NONE,
            },
        ]);
        let (clicked, _) = paint(vec![egui::Event::PointerButton {
            pos: p,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: egui::Modifiers::NONE,
        }]);
        assert_eq!(clicked.action, Some(Action::Email));
    }
    #[test]
    fn verification_and_retry_only_offer_the_action_needed_for_that_state() {
        for (captcha, busy, status, expected, absent) in [
            (
                true,
                true,
                "Verificação pendente",
                "Continuar verificação",
                "Tentar novamente",
            ),
            (
                false,
                false,
                "Não foi possível conectar.",
                "Tentar novamente",
                "Continuar verificação",
            ),
            (
                false,
                true,
                "Preparando seu código…",
                "Preparando seu código…",
                "Tentar novamente",
            ),
        ] {
            let h = AccountHarness::new();
            let paint = |events: Vec<egui::Event>| {
                let mut output = None;
                let frame = crate::run_test_ui(&h.ctx,
                    egui::RawInput {
                        screen_rect: Some(Rect::from_min_size(Pos2::ZERO, h.size)),
                        events,
                        ..Default::default()
                    },
                    |ui| {
                        output = Some(draw(
                            ui,
                            &mut View {
                                live: true,
                                preview: false,
                                busy,
                                reveal_qr: false,
                                captcha,
                                qr: None,
                                status,
                                chooser: false,
                                can_choose: false,
                                saved: None,
                                avatar: None,
                                credentials: None,
                            },
                        ));
                    },
                );
                let labels: Vec<_> = frame
                    .shapes
                    .iter()
                    .filter_map(|s| {
                        if let egui::Shape::Text(t) = &s.shape {
                            Some((t.galley.job.text.clone(), t.pos))
                        } else {
                            None
                        }
                    })
                    .collect();
                (output.unwrap(), labels)
            };
            let (out, _) = paint(vec![]);
            assert_eq!(out.action, None);
            let (_, labels) = paint(vec![]);
            assert!(labels.iter().any(|(s, _)| s == expected));
            assert!(!labels.iter().any(|(s, _)| s == absent));
            if !busy || captcha {
                let p = labels.iter().find(|(s, _)| s == expected).unwrap().1 + Vec2::new(4., 6.);
                paint(vec![
                    egui::Event::PointerMoved(p),
                    egui::Event::PointerButton {
                        pos: p,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                ]);
                let (clicked, _) = paint(vec![egui::Event::PointerButton {
                    pos: p,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE,
                }]);
                assert_eq!(
                    clicked.action,
                    Some(if captcha {
                        Action::Captcha
                    } else {
                        Action::Generate
                    })
                );
            }
        }
    }
}
