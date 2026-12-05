//! Credential form presentation only. The caller owns authentication and persistence.
//! Owned inputs are zeroizing; undo snapshots are discarded every frame.
//! Actions contain no secrets. Text rendering necessarily has transient copies.
use egui::{Color32, FontFamily, FontId, Rect, RichText, Stroke, Vec2};
use zeroize::{Zeroize, Zeroizing};

const CARD: Color32 = Color32::from_rgb(36, 36, 41);
const FIELD: Color32 = Color32::from_rgb(28, 28, 33);
const BORDER: Color32 = Color32::from_rgb(57, 57, 66);
const TEXT: Color32 = Color32::from_rgb(251, 251, 251);
const MUTED: Color32 = Color32::from_rgb(150, 151, 158);
const LINK: Color32 = Color32::from_rgb(121, 141, 249);
const ACCENT: Color32 = Color32::from_rgb(88, 101, 242);
const ERROR: Color32 = Color32::from_rgb(255, 182, 188);
const LOGIN_LIMIT: usize = 254;
const PASSWORD_LIMIT: usize = 1024;
const CODE_LIMIT: usize = 64;

#[derive(Default)]
pub struct Form {
    pub login: Zeroizing<String>,
    pub password: Zeroizing<String>,
    pub code: Zeroizing<String>,
    pub mfa: Option<Methods>,
    pub backup: bool,
}

#[derive(Copy, Clone)]
pub struct Methods {
    pub totp: bool,
    pub backup: bool,
}

impl Form {
    pub fn challenge(&mut self, methods: Methods, rejected: bool) {
        self.backup = if rejected {
            methods.backup && (self.backup || !methods.totp)
        } else {
            !methods.totp
        };
        self.mfa = Some(methods);
        self.code.zeroize();
    }
    pub fn clear_secrets(&mut self) {
        self.password.zeroize();
        self.code.zeroize();
        self.mfa = None;
        self.backup = false;
    }

    pub fn clear(&mut self) {
        self.clear_secrets();
        self.login.zeroize();
    }
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Action {
    Submit,
    Code,
    BackQr,
    BackAccounts,
    Cancel,
}

pub struct Output {
    pub action: Option<Action>,
    pub card: Rect,
}

fn text(value: &str, size: f32, weight: &str, color: Color32) -> RichText {
    RichText::new(value)
        .font(FontId::new(size, FontFamily::Name(weight.into())))
        .color(color)
        .line_height(Some(if size == 24. { 30. } else { 20. }))
}

fn label(ui: &mut egui::Ui, value: &str, color: Color32) {
    ui.add(egui::Label::new(text(value, 14., "login-regular", color)).wrap());
}

fn primary(ui: &mut egui::Ui, caption: &str, enabled: bool) -> bool {
    ui.scope(|ui| {
        let widgets = &mut ui.style_mut().visuals.widgets;
        for visual in [&mut widgets.noninteractive, &mut widgets.inactive] {
            visual.bg_fill = ACCENT;
            visual.weak_bg_fill = ACCENT;
            visual.bg_stroke = Stroke::NONE;
        }
        widgets.hovered.bg_fill = Color32::from_rgb(71, 82, 196);
        widgets.hovered.weak_bg_fill = widgets.hovered.bg_fill;
        widgets.hovered.bg_stroke = Stroke::new(1., LINK);
        widgets.active.bg_fill = Color32::from_rgb(60, 69, 165);
        widgets.active.weak_bg_fill = widgets.active.bg_fill;
        ui.add_enabled(
            enabled,
            egui::Button::new((
                egui::Atom::grow(),
                text(caption, 16., "login-medium", TEXT),
                egui::Atom::grow(),
            ))
            .corner_radius(8)
            .min_size(Vec2::new(ui.available_width(), 42.)),
        )
        .clicked()
    })
    .inner
}

fn link(ui: &mut egui::Ui, caption: &str, enabled: bool) -> bool {
    ui.add_enabled(
        enabled,
        egui::Button::new(text(caption, 14., "login-regular", LINK))
            .frame(false)
            .min_size(Vec2::new(0., 28.)),
    )
    .clicked()
}

fn field(
    ui: &mut egui::Ui,
    id: egui::Id,
    caption: &str,
    value: &mut String,
    masked: bool,
    limit: usize,
    enabled: bool,
) {
    let heading = ui.label(text(caption, 14., "login-medium", TEXT));
    ui.add_space(6.);
    if !enabled {
        ui.memory_mut(|m| m.surrender_focus(id));
    }
    let response = ui
        .add_enabled_ui(enabled, |ui| {
            let mut output = egui::TextEdit::singleline(value)
                .id(id)
                .password(masked)
                .interactive(enabled)
                .char_limit(limit)
                .font(FontId::new(16., FontFamily::Name("login-regular".into())))
                .text_color(TEXT)
                .background_color(FIELD)
                .margin(Vec2::new(12., 10.))
                .min_size(Vec2::new(ui.available_width(), 42.))
                .desired_width(ui.available_width())
                .show(ui);
            // TextEdit retains plaintext undo snapshots even for password fields.
            // Discard each frame so clearing cannot resurrect former input.
            output.state.clear_undoer();
            output.state.store(ui.ctx(), output.response.id);
            output.response.response
        })
        .inner;
    response.labelled_by(heading.id);
}

fn within(value: &str, limit: usize) -> bool {
    value.chars().take(limit + 1).count() <= limit
}

fn validation(form: &Form) -> Option<&'static str> {
    if let Some(methods) = form.mfa {
        if !methods.totp && !methods.backup {
            return Some("Nenhum método disponível. Cancele para tentar entrar novamente.");
        }
        let code = form.code.trim();
        if code.is_empty() {
            return Some("Digite o código para continuar.");
        }
        if code.len() > CODE_LIMIT || code.chars().any(char::is_control) {
            return Some("O código é muito longo ou contém caracteres inválidos.");
        }
        if !form.backup && (code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit())) {
            return Some("Digite os seis números do seu autenticador.");
        }
    } else {
        if form.login.trim().is_empty() || form.password.is_empty() {
            return Some("Preencha o e-mail e a senha para continuar.");
        }
        if !within(&form.login, LOGIN_LIMIT) || form.login.chars().any(char::is_control) {
            return Some("Use um e-mail com até 254 caracteres, sem quebras de linha.");
        }
        if !within(&form.password, PASSWORD_LIMIT) {
            return Some("A senha deve ter no máximo 1024 caracteres.");
        }
    }
    None
}

/// A candidate confirmation is not a login submission. Preserve IME events for
/// TextEdit and also suppress Enter on the commit frame, even if the candidate
/// itself was just committed and preedit is no longer active.
fn consume_form_enter(input: &mut egui::InputState, composing: &mut bool) -> bool {
    let was_composing = *composing;
    let mut saw_ime = false;
    for event in &input.events {
        if let egui::Event::Ime(ime) = event {
            saw_ime = true;
            *composing = matches!(ime, egui::ImeEvent::Preedit { text, .. } if !text.is_empty());
        }
    }
    if was_composing || saw_ime || *composing {
        return false;
    }
    let fresh = input.events.iter().any(|event| matches!(
        event,
        egui::Event::Key {
            key: egui::Key::Enter,
            pressed: true,
            repeat: false,
            modifiers,
            ..
        } if *modifiers == egui::Modifiers::NONE
    ));
    input.consume_key(egui::Modifiers::NONE, egui::Key::Enter) && fresh
}

/// Draw only the card, inside the backdrop and wordmark already painted by the caller.
/// `status` is treated as opaque: raw server diagnostics can contain secrets, so this
/// surface displays a fixed friendly error instead of echoing or caching them.
pub fn draw(
    ui: &mut egui::Ui,
    form: &mut Form,
    live: bool,
    preview: bool,
    busy: bool,
    status: &str,
    can_choose: bool,
) -> Output {
    let mut output = Output {
        action: None,
        card: Rect::NOTHING,
    };
    let screen = ui.max_rect();
    let width = 436_f32.min((screen.width() - 32.).max(1.));
    let padding = if width < 370. { 20. } else { 28. };
    let content_width = (width - padding * 2.).max(1.);
    let enabled = live && !preview && !busy;
    let login_id = ui.id().with("credential-email");
    let password_id = ui.id().with("credential-password");
    let code_id = ui.id().with("credential-code");
    let attempted_id = ui.id().with(("credential-attempted", form.mfa.is_some()));
    let height_id = ui
        .id()
        .with(("credential-height", form.mfa.is_some(), can_choose));
    let mut attempted = ui
        .ctx()
        .data_mut(|d| d.get_temp::<bool>(attempted_id).unwrap_or(false));

    if let Some(methods) = form.mfa {
        let backup = methods.backup && (!methods.totp || form.backup);
        if backup != form.backup {
            form.code.zeroize();
            form.backup = backup;
            attempted = false;
        }
    }

    // Buttons can receive keyboard focus too: suppress held-key activation for
    // every control, including a primary button focused after a pointer click.
    ui.input_mut(|i| {
        i.events.retain(|event| {
            !matches!(
                event,
                egui::Event::Key {
                    key: egui::Key::Enter | egui::Key::Space,
                    pressed: true,
                    repeat: true,
                    ..
                }
            )
        })
    });

    // Consume Enter before TextEdit sees it, preserving focus. Ignore auto-repeat;
    // only the active form's fields can submit, never an unrelated focused widget.
    let field_focused = ui.memory(|m| {
        if form.mfa.is_some() {
            m.has_focus(code_id)
        } else {
            m.has_focus(login_id) || m.has_focus(password_id)
        }
    });
    let ime_id = ui.id().with("credential-ime-composing");
    let mut composing = ui.ctx().data(|d| d.get_temp::<bool>(ime_id).unwrap_or(false));
    // Track Preedit/Commit even before the editor obtains focus. A stale
    // composition must not leak from an account switch to a different form.
    let was_composing = composing;
    let ime_event_this_frame = ui.input(|i|i.events.iter().any(|event|matches!(event,egui::Event::Ime(_))));
    let enter = if field_focused && enabled {
        ui.input_mut(|i| consume_form_enter(i, &mut composing))
    } else {
        // The editor can transiently lose keyboard focus as the platform IME
        // confirms a candidate. Keep tracking the composition until the IME
        // reports its end; a subsequent Escape must not navigate away.
        if ime_event_this_frame {
            ui.input(|i| {
                for event in &i.events {
                    if let egui::Event::Ime(ime) = event {
                        composing = matches!(ime, egui::ImeEvent::Preedit { text, .. } if !text.is_empty());
                    }
                }
            });
        } else if !enabled {
            composing = false;
        }
        false
    };
    let ime_key_active = was_composing || ime_event_this_frame || composing;
    if ime_key_active {
        // Let the input method consume its candidate confirmation/dismissal,
        // while keeping TextEdit from interpreting that key as a submit or
        // unfocus event. The Ime(Preedit/Commit) event itself remains intact.
        ui.input_mut(|i| i.events.retain(|event| !matches!(event,
            egui::Event::Key { key: egui::Key::Enter | egui::Key::Escape, pressed: true, .. }
        )));
    }
    ui.ctx().data_mut(|d| d.insert_temp(ime_id, composing));
    // Escape first dismisses a composing IME candidate. Only a separate Esc
    // with no active composition navigates away from the form.
    let escape = !ime_key_active
        && ui.input_mut(|i|i.consume_key(egui::Modifiers::NONE,egui::Key::Escape));
    if enabled && enter {
        attempted = true;
    }

    let previous_height = ui
        .ctx()
        .data_mut(|d| d.get_temp::<f32>(height_id).unwrap_or(452.));
    let top = screen.top() + ((screen.height() - previous_height) / 2.).max(84.);
    let viewport = Rect::from_min_max(
        egui::pos2(screen.left(), top.min(screen.bottom() - 1.)),
        egui::pos2(screen.right(), (screen.bottom() - 12.).max(top + 1.)),
    );
    let mut clicked_submit = false;
    let mut switched = false;
    ui.scope_builder(
        egui::UiBuilder::new()
            .max_rect(viewport)
            .layout(egui::Layout::top_down(egui::Align::Min)),
        |ui| {
            egui::ScrollArea::vertical()
                .id_salt("credential-scroll")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(((ui.available_width() - width) / 2.).max(0.));
                        let card = egui::Frame::new()
                            .fill(CARD)
                            .corner_radius(8)
                            .inner_margin(padding)
                            .shadow(egui::epaint::Shadow {
                                offset: [0, 2], blur: 10, spread: 0,
                                color: Color32::from_black_alpha(51),
                            })
                            .show(ui, |ui| {
                                ui.with_layout(egui::Layout::top_down(egui::Align::Min),|ui|{
                                ui.set_width(content_width);
                                ui.set_max_width(content_width);
                                ui.spacing_mut().item_spacing = Vec2::ZERO;
                                ui.style_mut().visuals.override_text_color = Some(TEXT);
                                ui.style_mut().visuals.widgets.inactive.bg_stroke = Stroke::new(1., BORDER);
                                ui.style_mut().visuals.widgets.hovered.bg_stroke = Stroke::new(1., LINK);
                                ui.style_mut().visuals.selection.bg_fill = ACCENT;
                                if preview {
                                    ui.style_mut().visuals.disabled_alpha = 1.;
                                }
                                ui.vertical_centered(|ui| {
                                    ui.add(egui::Label::new(text(
                                        if form.mfa.is_some() { "Verifique sua conta" } else { "Boas-vindas de volta!" },
                                        24., "login-semibold", TEXT,
                                    )).wrap());
                                    ui.add_space(8.);
                                    label(ui, if form.mfa.is_some() {
                                        "Confirme sua identidade para continuar."
                                    } else {
                                        "Entre com seu e-mail e senha."
                                    }, MUTED);
                                });
                                ui.add_space(24.);
                                if form.mfa.is_some() {
                                    field(ui, code_id,
                                        if form.backup { "Código de recuperação" } else { "Código do autenticador" },
                                        &mut form.code, true, CODE_LIMIT, enabled);
                                } else {
                                    field(ui, login_id, "E-mail", &mut form.login, false, LOGIN_LIMIT, enabled);
                                    ui.add_space(16.);
                                    field(ui, password_id, "Senha", &mut form.password, true, PASSWORD_LIMIT, enabled);
                                }
                                // Only booleans and geometry are cached; never copy input into UI state.
                                let invalid = validation(form);
                                let message = if !busy && attempted && invalid.is_some() {
                                    invalid
                                } else if !busy && form.mfa.is_some_and(|m| !m.totp && !m.backup) {
                                    invalid
                                } else if !busy && status=="Entrada cancelada." {
                                    Some("Entrada cancelada. Você pode tentar novamente.")
                                } else if !busy && !status.trim().is_empty() {
                                    Some(if status.starts_with("E-mail ou senha não conferem."){ "E-mail ou senha não conferem. Verifique e tente novamente." }else if status.starts_with("Código inválido."){ "Código inválido. Confira e tente novamente." }else if status.starts_with("Muitas tentativas."){ "Muitas tentativas. Aguarde antes de tentar novamente." }else if status.starts_with("A tentativa expirou."){ "A tentativa expirou. Entre novamente para continuar." }else if status.starts_with("Esta conta exige outro método"){"Entre pelo QR para usar o método de verificação desta conta."}else if status.starts_with("É necessária uma confirmação"){"Confirme sua conta no aplicativo oficial ou entre por QR."}else{"Não foi possível concluir a entrada. Confira os dados e tente novamente."})
                                } else { None };
                                if let Some(message) = message {
                                    ui.add_space(10.);
                                    label(ui, message, if status=="Entrada cancelada." {MUTED}else{ERROR});
                                }
                                ui.add_space(20.);
                                clicked_submit = primary(ui,
                                    if busy && status=="Cancelando entrada…" { "Cancelando…" }
                                    else if busy { "Entrando…" } else if form.mfa.is_some() { "Confirmar" } else { "Entrar" },
                                    enabled && invalid.is_none());
                                if let Some(methods) = form.mfa {
                                    if methods.totp && methods.backup {
                                        ui.add_space(8.);
                                        if link(ui, if form.backup { "Usar autenticador" } else { "Usar código de recuperação" }, enabled) {
                                            form.code.zeroize();
                                            form.backup = !form.backup;
                                            attempted = false;
                                            switched = true;
                                            ui.memory_mut(|m| m.request_focus(code_id));
                                        }
                                    }
                                }
                                ui.add_space(12.);
                                ui.vertical_centered(|ui| {
                                    label(ui, "Sua sessão será salva automaticamente neste dispositivo.", MUTED);
                                    ui.add_space(12.);
                                    if link(ui, "Entrar com código QR", enabled) {
                                        output.action = Some(Action::BackQr);
                                    }
                                    if can_choose && link(ui, "Voltar às contas", enabled) {
                                        output.action = Some(Action::BackAccounts);
                                    }
                                    if (busy || form.mfa.is_some())
                                        && link(ui, "Cancelar entrada", live && !preview
                                            && status!="Cancelando entrada…") {
                                        output.action = Some(Action::Cancel);
                                    }
                                });
                                });
                            });
                        output.card = card.response.rect;
                    });
                });
        },
    );
    if live && !preview && escape && output.action.is_none() {
        output.action=if busy {
            (status!="Cancelando entrada…").then_some(Action::Cancel)
        } else {
            Some(Action::BackQr)
        };
    }
    if enabled && !switched && output.action.is_none() && (clicked_submit || enter) {
        attempted = true;
        if validation(form).is_none() {
            output.action = Some(if form.mfa.is_some() {
                Action::Code
            } else {
                Action::Submit
            });
            attempted = false;
        }
    }
    if output.action.is_some() {
        attempted = false;
    }
    // Defense in depth: no live action escapes preview/offline presentation.
    if !live || preview {
        output.action = None;
    }
    if (previous_height - output.card.height()).abs() > 0.5 {
        ui.ctx().request_repaint();
    }
    ui.ctx().data_mut(|d| {
        d.insert_temp(attempted_id, attempted);
        d.insert_temp(height_id, output.card.height());
    });
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Harness {
        ctx: egui::Context,
        form: Form,
        size: Vec2,
        live: bool,
        preview: bool,
        busy: bool,
        can_choose: bool,
        status: &'static str,
        labels: Vec<(String, egui::Pos2)>,
        ids: [egui::Id; 3],
    }

    impl Harness {
        fn new() -> Self {
            let ctx = egui::Context::default();
            let mut fonts = egui::FontDefinitions::default();
            let fallback = fonts.families[&FontFamily::Proportional].clone();
            for name in ["login-regular", "login-medium", "login-semibold"] {
                fonts
                    .families
                    .insert(FontFamily::Name(name.into()), fallback.clone());
            }
            ctx.set_fonts(fonts);
            Self {
                ctx,
                form: Form::default(),
                size: Vec2::new(1000., 800.),
                live: true,
                preview: false,
                busy: false,
                can_choose: false,
                status: "",
                labels: Vec::new(),
                ids: [egui::Id::NULL; 3],
            }
        }

        fn fill(&mut self) {
            // Synthetic data only; never an account or a session.
            self.form.login.push_str("offline@example.invalid");
            self.form.password.push_str("synthetic-only");
        }

        fn frame(&mut self, events: Vec<egui::Event>) -> Output {
            let mut output = None;
            let frame = crate::run_test_ui(&self.ctx,
                egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, self.size)),
                    events,
                    ..Default::default()
                },
                |ui| {
                    self.ids = [
                        ui.id().with("credential-email"),
                        ui.id().with("credential-password"),
                        ui.id().with("credential-code"),
                    ];
                    output = Some(draw(
                        ui,
                        &mut self.form,
                        self.live,
                        self.preview,
                        self.busy,
                        self.status,
                        self.can_choose,
                    ));
                },
            );
            self.labels = frame
                .shapes
                .iter()
                .filter_map(|shape| {
                    if let egui::Shape::Text(t) = &shape.shape {
                        Some((t.galley.job.text.clone(), t.pos))
                    } else {
                        None
                    }
                })
                .collect();
            output.unwrap()
        }

        fn click(&mut self, caption: &str) -> Output {
            let pos = self
                .labels
                .iter()
                .find(|(s, _)| s == caption)
                .unwrap_or_else(|| panic!("missing control: {caption}"))
                .1
                + Vec2::new(4., 6.);
            self.frame(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ]);
            self.frame(vec![egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed: false,
                modifiers: egui::Modifiers::NONE,
            }])
        }

        fn enter(&mut self, field: usize, repeat: bool) -> Output {
            self.ctx.memory_mut(|m| m.request_focus(self.ids[field]));
            self.frame(vec![egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat,
                modifiers: egui::Modifiers::NONE,
            }])
        }
    }

    #[test]
    fn manual_click_and_enter_emit_once_without_automatic_retry() {
        let mut h = Harness::new();
        h.fill();
        h.frame(vec![]);
        h.frame(vec![]);
        assert_eq!(h.click("Entrar").action, Some(Action::Submit));
        assert_eq!(h.frame(vec![]).action, None);
        for field in [0, 1] {
            assert_eq!(h.enter(field, false).action, Some(Action::Submit));
            assert_eq!(h.enter(field, true).action, None);
            assert_eq!(h.frame(vec![]).action, None);
            h.frame(vec![egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: false,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }]);
        }
        h.ctx.memory_mut(|m| m.surrender_focus(h.ids[1]));
        assert_eq!(
            h.frame(vec![egui::Event::Key {
                key: egui::Key::Enter,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }])
            .action,
            None
        );
    }
    #[test]
    fn ime_candidate_confirmation_never_submits_credentials_or_mfa() {
        for mfa in [false, true] {
            let mut h = Harness::new();
            h.fill();
            if mfa {
                h.form.challenge(Methods { totp: true, backup: false }, false);
                h.form.code.push_str("123456");
            }
            h.frame(vec![]);
            h.frame(vec![]);
            let focus = if mfa { 2 } else { 0 };
            h.ctx.memory_mut(|memory| memory.request_focus(h.ids[focus]));
            let key = egui::Event::Key {
                key: egui::Key::Enter, physical_key: None, pressed: true,
                repeat: false, modifiers: egui::Modifiers::NONE,
            };
            assert_eq!(
                h.frame(vec![
                    egui::Event::Ime(egui::ImeEvent::Preedit {
                        text: "候補".into(), active_range_chars: None,
                    }),
                    key.clone(),
                ]).action,
                None,
            );
            assert_eq!(
                h.frame(vec![
                    egui::Event::Ime(egui::ImeEvent::Commit("候補".into())),
                    key.clone(),
                ]).action,
                None,
            );
            h.frame(vec![egui::Event::Key {
                key:egui::Key::Enter, physical_key:None,pressed:false,
                repeat:false,modifiers:egui::Modifiers::NONE,
            }]);
            if mfa {
                // TextEdit legitimately inserts the committed IME text; restore
                // a valid synthetic OTP to verify the next explicit Enter.
                h.form.code.zeroize();
                h.form.code.push_str("123456");
            }
            // The next deliberate Enter resumes normal submission.
            assert_eq!(
                h.frame(vec![key]).action,
                Some(if mfa { Action::Code } else { Action::Submit }),
            );
        }
    }
    #[test]
    fn escape_respects_ime_candidates_busy_cancellation_and_navigation() {
        let mut h=Harness::new();
        h.frame(vec![]);
        let escape=egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:true,
            repeat:false,modifiers:egui::Modifiers::NONE,
        };
        let release=egui::Event::Key{
            key:egui::Key::Escape,physical_key:None,pressed:false,
            repeat:false,modifiers:egui::Modifiers::NONE,
        };
        assert_eq!(h.frame(vec![escape.clone()]).action,Some(Action::BackQr));
        h.frame(vec![release.clone()]);
        h.busy=true;
        assert_eq!(h.frame(vec![escape.clone()]).action,Some(Action::Cancel));
        h.frame(vec![release.clone()]);
        h.status="Cancelando entrada…";
        assert_eq!(h.frame(vec![escape.clone()]).action,None);
        h.frame(vec![release.clone()]);
        h.status="";
        h.busy=false;
        h.ctx.memory_mut(|m|m.request_focus(h.ids[0]));
        assert_eq!(h.frame(vec![egui::Event::Ime(egui::ImeEvent::Preedit{
            text:"候補".into(),active_range_chars:None,
        })]).action,None);
        assert_eq!(h.frame(vec![escape.clone()]).action,None,
            "Escape must first cancel the active input-method candidate");
        h.frame(vec![release.clone()]);
        assert_eq!(h.frame(vec![egui::Event::Ime(egui::ImeEvent::Preedit{
            text:String::new(),active_range_chars:None,
        }),escape.clone()]).action,None);
        h.frame(vec![release]);
        assert_eq!(h.frame(vec![escape]).action,Some(Action::BackQr));
    }

    #[test]
    fn empty_and_oversized_fields_cannot_submit() {
        let mut h = Harness::new();
        h.frame(vec![]);
        assert_eq!(h.enter(0, false).action, None);
        h.frame(vec![]);
        assert!(h.labels.iter().any(|(s, _)| s.starts_with("Preencha")));
        h.fill();
        h.form.password.push_str(&"x".repeat(PASSWORD_LIMIT));
        assert_eq!(h.enter(1, false).action, None);
        assert!(validation(&h.form).is_some());
        h.form.password.zeroize();
        h.form.password.push_str("synthetic-only");
        h.form.login.push_str(&"x".repeat(LOGIN_LIMIT));
        assert_eq!(h.enter(0, false).action, None);
    }

    #[test]
    fn busy_preview_and_offline_guard_actions_and_busy_guards_edits() {
        for (live, preview, busy) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
        ] {
            let mut h = Harness::new();
            h.fill();
            h.live = live;
            h.preview = preview;
            h.busy = busy;
            h.can_choose = true;
            h.frame(vec![]);
            h.frame(vec![]);
            assert_eq!(
                h.click(if busy { "Entrando…" } else { "Entrar" }).action,
                None
            );
            assert_eq!(h.enter(1, false).action, None);
            assert_eq!(h.click("Entrar com código QR").action, None);
            assert_eq!(h.click("Voltar às contas").action, None);
            if busy {
                h.ctx.memory_mut(|m| m.request_focus(h.ids[1]));
                h.frame(vec![egui::Event::Text("must-not-be-inserted".into())]);
                assert!(h.form.password.as_str() == "synthetic-only");
                assert_eq!(h.click("Cancelar entrada").action, Some(Action::Cancel));
            }
        }
        let mut h = Harness::new();
        h.preview = true;
        h.busy = true;
        h.frame(vec![]);
        h.frame(vec![]);
        assert_eq!(h.click("Cancelar entrada").action, None);
    }

    #[test]
    fn mfa_respects_methods_clears_code_on_switch_and_emits_secretless_action() {
        for methods in [
            Methods {
                totp: true,
                backup: false,
            },
            Methods {
                totp: false,
                backup: true,
            },
        ] {
            let mut h = Harness::new();
            h.form.mfa = Some(methods);
            h.frame(vec![]);
            assert_eq!(h.form.backup, methods.backup);
            assert!(validation(&h.form).is_some());
            h.form.code.push_str(&"x".repeat(CODE_LIMIT + 1));
            assert!(validation(&h.form).is_some());
            h.form.code.zeroize();
            if methods.totp {
                h.form.code.push_str("12345");
                assert!(validation(&h.form).is_some());
                h.form.code.zeroize();
            }
            assert!(!h
                .labels
                .iter()
                .any(|(s, _)| s == "Usar autenticador" || s == "Usar código de recuperação"));
            h.form.code.push_str(if methods.totp {
                "123456"
            } else {
                "test-recovery"
            });
            assert_eq!(h.enter(2, false).action, Some(Action::Code));
            assert!(!h.form.code.is_empty()); // Caller moves the code; UI does not consume it.
            assert_eq!(h.frame(vec![]).action, None);
        }
        let mut h = Harness::new();
        h.form.mfa = Some(Methods {
            totp: true,
            backup: true,
        });
        h.form.code.push_str("123456");
        h.frame(vec![]);
        h.frame(vec![]);
        assert_eq!(h.click("Usar código de recuperação").action, None);
        assert!(h.form.backup && h.form.code.is_empty());
        h.form.challenge(
            Methods {
                totp: true,
                backup: true,
            },
            true,
        );
        assert!(
            h.form.backup,
            "a rejected backup code must keep the chosen method"
        );
        h.frame(vec![]);
        assert!(h.labels.iter().any(|(s, _)| s == "Código de recuperação"));
        h.form.code.push_str("offline-backup");
        h.frame(vec![]);
        assert_eq!(h.click("Confirmar").action, Some(Action::Code));
        assert_eq!(h.click("Usar autenticador").action, None);
        assert!(!h.form.backup && h.form.code.is_empty());
        h.form.mfa = Some(Methods {
            totp: false,
            backup: false,
        });
        h.form.code.push_str("123456");
        assert_eq!(h.enter(2, false).action, None);
    }

    #[test]
    fn mfa_preview_never_emits_code_or_cancel_and_keeps_inputs_unchanged() {
        let mut h = Harness::new();
        h.preview = true;
        h.form.mfa = Some(Methods {
            totp: true,
            backup: true,
        });
        h.form.code.push_str("123456");
        h.frame(vec![]);
        h.frame(vec![]);
        assert_eq!(h.click("Confirmar").action, None);
        assert_eq!(h.enter(2, false).action, None);
        assert_eq!(h.click("Usar código de recuperação").action, None);
        assert_eq!(h.click("Cancelar entrada").action, None);
        assert!(!h.form.backup);
        assert!(h.form.code.as_str() == "123456");
    }

    #[test]
    fn clearing_zeroizes_fields_and_navigation_requires_known_accounts() {
        let mut h = Harness::new();
        h.fill();
        h.form.code.push_str("123456");
        h.form.mfa = Some(Methods {
            totp: true,
            backup: true,
        });
        h.form.backup = true;
        h.form.clear_secrets();
        assert!(h.form.password.is_empty() && h.form.code.is_empty());
        assert!(h.form.mfa.is_none() && !h.form.backup);
        assert!(!h.form.login.is_empty());
        h.form.clear();
        assert!(h.form.login.is_empty());
        h.frame(vec![]);
        h.frame(vec![]);
        assert!(!h.labels.iter().any(|(s, _)| s == "Voltar às contas"));
        assert_eq!(h.click("Entrar com código QR").action, Some(Action::BackQr));
        h.can_choose = true;
        h.frame(vec![]);
        h.frame(vec![]);
        assert_eq!(
            h.click("Voltar às contas").action,
            Some(Action::BackAccounts)
        );
    }

    #[test]
    fn compact_card_fits_width_and_scroll_reaches_the_last_control() {
        let mut h = Harness::new();
        h.fill();
        h.can_choose = true;
        for size in [Vec2::new(1000., 800.), Vec2::new(360., 400.)] {
            h.size = size;
            h.frame(vec![]);
            let out = h.frame(vec![]);
            assert!(out.card.left() >= 0. && out.card.right() <= size.x);
            assert!((out.card.width() - 436_f32.min(size.x - 32.)).abs() <= 1.);
            if size.y == 400. {
                assert!(out.card.bottom() > size.y);
                let original_top = out.card.top();
                let scrolled = h.frame(vec![
                    egui::Event::PointerMoved(egui::pos2(size.x / 2., 260.)),
                    egui::Event::MouseWheel {
                        unit: egui::MouseWheelUnit::Point,
                        phase: egui::TouchPhase::Move,
                        delta: Vec2::new(0., -1000.),
                        modifiers: egui::Modifiers::NONE,
                    },
                ]);
                let settled = h.frame(vec![]);
                assert!(scrolled.card.top() < original_top || settled.card.top() < original_top);
                // Scroll animation may span frames; stop after a bounded settling pass.
                for _ in 0..20 {
                    h.frame(vec![]);
                }
                let (_, pos) = h
                    .labels
                    .iter()
                    .find(|(s, _)| s == "Voltar às contas")
                    .unwrap();
                assert!(pos.y > 84. && pos.y < size.y - 20.);
                assert_eq!(
                    h.click("Voltar às contas").action,
                    Some(Action::BackAccounts)
                );
            }
        }
    }

    #[test]
    fn backend_status_is_never_echoed_and_secrets_are_masked() {
        let mut h = Harness::new();
        h.fill();
        h.status = "SYNTHETIC-SENSITIVE-DIAGNOSTIC";
        h.frame(vec![]);
        assert!(!h
            .labels
            .iter()
            .any(|(s, _)| s.contains(h.status) || s.contains("synthetic-only")));
        assert!(h
            .labels
            .iter()
            .any(|(s, _)| s.starts_with("Não foi possível concluir")));
    }
    #[test]
    fn text_edit_does_not_keep_plaintext_undo_history_after_clearing() {
        let mut h = Harness::new();
        h.fill();
        h.frame(vec![]);
        h.frame(vec![]);
        for id in [h.ids[0], h.ids[1]] {
            let state = egui::text_edit::TextEditState::load(&h.ctx, id).unwrap();
            assert!(!state.undoer().has_undo(&(
                egui::text::CCursorRange::one(egui::text::CCursor::new(0)),
                String::new()
            )));
        }
        h.form.clear();
        h.frame(vec![]);
        h.ctx.memory_mut(|m| m.request_focus(h.ids[1]));
        h.frame(vec![egui::Event::Key {
            key: egui::Key::Z,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers {
                ctrl: true,
                command: true,
                ..Default::default()
            },
        }]);
        assert!(h.form.password.is_empty());
    }
}
