//! Standalone native-egui modal mounted from the guild rail's `+` button.
//! Parsing, optional explicit public preview, and external browser handoff. This module
//! neither joins a server nor calls any authenticated endpoint.
use discord_native_egui::invite_model as invites;
use crate::modal_ui as ds;

use egui::{self, Color32, Vec2};
use invites::{Error, InviteFlow, Phase, Session, MAX_INPUT_BYTES};

const INPUT_ID: &str = "guild-invite-input";
const CONSENT_LABEL: &str = "Quero abrir este convite no Discord oficial.";
const PREVIEW_LABEL: &str = "Consultar prévia";
static NEXT_PREVIEW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
const OPEN_LABEL: &str = "Abrir convite no navegador";
const WARNING: &str = "Confira o servidor antes de entrar. A entrada e as verificações continuam no Discord oficial.";

// The reducer is local to this modal. The controller additionally fences all
// public responses by worker account/epoch plus this globally unique ticket.
// Public transport has no access to the authenticated REST client.
const EXTERNAL_ONLY: Session = Session {
    account: 0,
    epoch: 0,
};

pub struct Dialog {
    input: String,
    flow: InviteFlow,
    validation: Option<&'static str>,
    focus_on_open: bool,
    preview_ticket: Option<(u64,u64)>,
    preview_deadline:Option<std::time::Instant>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Close,
    OpenExternal(String),
    Preview{request:u64,code:invites::InviteCode},
}

impl Dialog {
    pub fn new() -> Self {
        Self {
            input: String::new(),
            flow: InviteFlow::new(EXTERNAL_ONLY),
            validation: None,
            focus_on_open: true,
            preview_ticket: None,
            preview_deadline:None,
        }
    }

    /// The replacement text always invalidates previous consent, even when
    /// the replacement is malformed. A verified server identity is never
    /// inferred from parsing the input.
    pub fn change_input(&mut self, input: &str) {
        // Validate the original replacement, never an accidentally valid prefix.
        self.preview_ticket=None;self.preview_deadline=None;
        self.validation = self.flow.set_input(input).err().map(error_message);
        let mut end = input.len().min(MAX_INPUT_BYTES);
        while !input.is_char_boundary(end) {
            end -= 1;
        }
        self.input = input[..end].to_owned();
    }

    pub fn valid(&self) -> bool {
        matches!(self.flow.phase(), Phase::Parsed(_) | Phase::Review(_))
    }

    pub fn consent(&self) -> bool {
        self.flow.consent()
    }

    pub fn set_consent(&mut self, checked: bool) {
        let _ = self.flow.set_consent(checked);
    }

    pub fn confirmed_external(&mut self) -> Option<Outcome> {
        let result=if matches!(self.flow.phase(),Phase::Review(_)) {
            self.flow.confirm_open_in_browser(EXTERNAL_ONLY)
        }else{self.flow.confirm_external_unverified(EXTERNAL_ONLY)};
        result.ok().map(Outcome::OpenExternal)
    }

    pub fn begin_preview(&mut self) -> Option<Outcome> {
        let global=NEXT_PREVIEW.try_update(std::sync::atomic::Ordering::Relaxed,
            std::sync::atomic::Ordering::Relaxed,|v|v.checked_add(1)).ok()?;
        let (_,internal,code)=self.flow.request_preview().ok()?;
        self.preview_ticket=Some((global,internal));
        self.preview_deadline=Some(std::time::Instant::now()+std::time::Duration::from_secs(8));
        Some(Outcome::Preview{request:global,code})
    }
    /// Supplies a ticket to the explicit synthetic CLI preview; no transport.
    pub fn preview_fixture_request(&mut self)->Option<u64> {
        match self.begin_preview(){Some(Outcome::Preview{request,..})=>Some(request),_=>None}
    }
    pub fn awaiting_preview(&self, request:u64)->bool {
        self.preview_ticket.is_some_and(|(global,_)|global==request)
    }
    pub fn receive_preview(&mut self,request:u64,result:Result<invites::Preview,invites::PreviewError>)->bool {
        let Some((global,internal))=self.preview_ticket else{return false;};
        if global!=request{return false;}
        self.preview_ticket=None;self.preview_deadline=None;
        let _=self.flow.receive_preview(EXTERNAL_ONLY,internal,result);
        true
    }

    fn expire_preview(&mut self,now:std::time::Instant) {
        if self.preview_deadline.is_some_and(|deadline|now>=deadline) {
            if let Some((request,_))=self.preview_ticket {
                self.receive_preview(request,Err(invites::PreviewError::Network));
            }
        }
    }
    fn validated_url(&self) -> Option<String> {
        match self.flow.phase() {
            Phase::Parsed(code) => Some(code.browser_url()),
            Phase::Review(preview) => Some(preview.code.browser_url()),
            _ => None,
        }
    }
}

impl Default for Dialog {
    fn default() -> Self {
        Self::new()
    }
}

fn preview_error(reason:invites::PreviewError)->&'static str {
    use invites::PreviewError::*;
    match reason {
        InvalidOrExpired=>"Convite inválido ou expirado. Confira o código recebido.",
        NotPermitted=>"Consulta não autorizada. Aguarde a conexão ou confira o convite no site oficial.",
        RateLimited=>"Muitas consultas. Aguarde antes de consultar novamente.",
        VerificationRequired=>"Verificação necessária. Continue manualmente no Discord oficial.",
        Network=>"Não foi possível consultar. Confira a conexão e tente novamente.",
        Unsupported=>"A resposta não identifica um convite de servidor válido. Confira o código.",
    }
}

fn error_message(err: Error) -> &'static str {
    match err {
        Error::Empty => "Cole um código ou link de convite para continuar.",
        Error::TooLong => "O texto excede o limite permitido.",
        Error::UntrustedHost | Error::UnsupportedScheme => {
            "Use um link HTTPS oficial de discord.gg ou discord.com/invite."
        }
        Error::BadFormat | Error::InvalidCode => {
            "Código ou endereço inválido. Confira o convite recebido."
        }
        _ => "Convite não validado. Confira o código e tente novamente.",
    }
}

/// This method is presentation-only. The caller must invoke
/// `ctx.open_url(egui::OpenUrl::new_tab(url))` solely in direct response to
/// `Outcome::OpenExternal`. The URL is canonicalized by `InviteFlow`.
pub fn show(ctx: &egui::Context, dialog: &mut Dialog, can_preview:bool) -> Option<Outcome> {
    let mut outcome = None;
    dialog.expire_preview(std::time::Instant::now());
    if let Some(deadline)=dialog.preview_deadline {
        ctx.request_repaint_after(deadline.saturating_duration_since(std::time::Instant::now()));
    }
    let screen = ctx.content_rect();
    // Explicit Area size also bounds the initial egui sizing pass. The 68pt
    // allowance includes 36pt of frame padding and 16pt of viewport inset.
    let size = Vec2::new(
        430_f32.min((screen.width() - 68.).max(1.)),
        460_f32.min((screen.height() - 68.).max(1.)),
    );
    let id = egui::Id::new("guild-invite-external-only");
    let modal = egui::Modal::new(id)
        .area(egui::Modal::default_area(id).default_size(size))
        .frame(ds::dialog_frame(false))
        .show(ctx, |ui| {
            ds::dialog_controls(ui);
            ui.spacing_mut().item_spacing.y = 4.;
            let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
            // Two 32pt actions, their gap and a separator have their own fixed
            // space. Child UIs do not advance or enlarge the enclosing modal.
            let footer_top = rect.bottom() - 92.;
            let body_rect = egui::Rect::from_min_max(rect.min, egui::pos2(rect.right(), footer_top - 8.));
            let mut body = ui.new_child(egui::UiBuilder::new()
                .id_salt("invite-body")
                .max_rect(body_rect)
                .layout(egui::Layout::top_down(egui::Align::Min)));
            body.set_clip_rect(body_rect.intersect(ui.clip_rect()));
            body.label(ds::text("Entrar em um servidor",20.,true).color(ds::TEXT));
            body.label(ds::text("Cole um link de convite ou digite seu código.",14.,false).color(ds::TEXT_SECONDARY));
            let label = body.label(ds::text("Link ou código do convite",13.,true).color(ds::TEXT_SECONDARY));
            let mut edit = egui::TextEdit::singleline(&mut dialog.input)
                .id(egui::Id::new(INPUT_ID))
                .hint_text("https://discord.gg/...")
                .desired_width(f32::INFINITY)
                .min_size(Vec2::new(0., ds::ACTION_HEIGHT))
                // One extra character is an overflow sentinel. A huge paste
                // must fail validation instead of approving a truncated URL.
                .char_limit(MAX_INPUT_BYTES + 1)
                .show(&mut body);
            if dialog.focus_on_open {
                // A new modal must not resurrect a previous invitation via Undo.
                edit.state.clear_undoer();
                edit.state.store(ctx, edit.response.id);
                if !body.is_sizing_pass() {
                    edit.response.request_focus();
                    dialog.focus_on_open = false;
                }
            }
            if edit.response.changed() {
                let replacement = dialog.input.clone();
                dialog.change_input(&replacement);
            }
            edit.response.response.labelled_by(label.id);
            if let Some(message) = dialog.validation {
                body.colored_label(ds::ERROR, message);
            }
            body.add(egui::Label::new(ds::text(WARNING,13.,false).color(ds::TEXT_SECONDARY)).wrap());
            let mut consent = dialog.consent();
            if body.add_enabled(dialog.valid(), egui::Checkbox::new(&mut consent, CONSENT_LABEL)).changed() {
                dialog.set_consent(consent);
            }
            // All essential disclosure and approval stay above this scroll.
            // Very short views may omit these supplementary details entirely.
            let detail_height = body.available_height();
            if detail_height >= 24. {
                egui::ScrollArea::vertical()
                    .id_salt("invite-dialog-scroll")
                    .max_height(detail_height)
                    .auto_shrink([false, false])
                    .show(&mut body, |ui| {
                        match dialog.flow.phase() {
                            Phase::PreviewPending{..}=>{ds::pending_label(ui,"Consultando o convite…");},
                            Phase::Review(preview)=>{
                                ui.label(ds::text(&preview.guild_name,14.,true).color(ds::TEXT));
                                if let Some(n)=preview.approximate_members{ui.label(ds::text(format!("Aproximadamente {n} membros"),13.,false).color(ds::TEXT_SECONDARY));}
                                ui.label(ds::text("Prévia pública; confirme os detalhes no site oficial.",12.,false).color(ds::TEXT_SECONDARY));
                            },
                            Phase::Failed{reason,..}=>{
                                let reason=*reason;ui.label(preview_error(reason));
                                if matches!(reason,invites::PreviewError::Network|invites::PreviewError::RateLimited|invites::PreviewError::NotPermitted)
                                    &&ds::action(ui,"Continuar sem prévia",true,ds::ActionKind::Quiet,0.).clicked(){
                                    let input=dialog.input.clone();dialog.change_input(&input);
                                }
                            },
                            _=>{},
                        }
                        if let Some(url) = dialog.validated_url() {
                            ui.label(ds::text("Endereço formatado localmente",12.,true).color(ds::TEXT_SECONDARY));
                            ui.add(egui::Label::new(url).selectable(true).wrap());
                            ui.add(egui::Label::new("O código ainda pode não corresponder ao servidor esperado. O Discord oficial exibirá os detalhes e eventuais verificações.").wrap());
                        } else if dialog.validation.is_none() {
                            ui.add(egui::Label::new("Aguardando um convite válido. Nenhuma consulta de servidor foi realizada.").wrap());
                        }
                    });
            }
            let footer_rect = egui::Rect::from_min_max(egui::pos2(rect.left(), footer_top), rect.max);
            let mut footer = ui.new_child(egui::UiBuilder::new()
                .id_salt("invite-footer")
                .max_rect(footer_rect)
                .layout(egui::Layout::top_down(egui::Align::Min)));
            footer.set_clip_rect(footer_rect.intersect(ui.clip_rect()));
            footer.add(egui::Separator::default().spacing(4.));
            footer.horizontal(|ui| {
                if ds::action(ui,"Cancelar",true,ds::ActionKind::Secondary,105.).clicked(){outcome=Some(Outcome::Close);}
                let available=can_preview&&matches!(dialog.flow.phase(),Phase::Parsed(_)|Phase::Failed{..});
                let remaining=ui.available_width();
                if ds::action(ui,PREVIEW_LABEL,available,ds::ActionKind::Secondary,remaining)
                    .on_hover_text(if can_preview{"Consulta pública por clique, sem entrar no servidor."}else{"Prévia disponível na sessão conectada. A demonstração não faz consultas."})
                    .clicked(){outcome=dialog.begin_preview();}
            });
            if ds::action(&mut footer,OPEN_LABEL,dialog.valid()&&dialog.consent(),
                ds::ActionKind::Primary,size.x)
                .clicked() {
                outcome = dialog.confirmed_external();
            }
        });
    if outcome.is_some() {
        outcome
    } else if modal.should_close() {
        Some(Outcome::Close)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{Event, Modifiers, Pos2, Rect};

    struct Harness {
        ctx: egui::Context,
        dialog: Dialog,
        size: Vec2,
        time: f64,
        labels: Vec<(String, Rect, Rect)>,
        panels: Vec<Rect>,
    }

    impl Harness {
        fn new(size: Vec2) -> Self {
            let ctx = egui::Context::default();
            let mut fonts = egui::FontDefinitions::default();
            crate::login_ui::install_fonts(&mut fonts);
            ctx.set_fonts(fonts);
            Self { ctx, dialog: Dialog::new(), size, time: 0., labels: Vec::new(), panels: Vec::new() }
        }

        fn frame(&mut self, events: Vec<Event>) -> Option<Outcome> {
            let mut outcome = None;
            // Advance synthetic time past the Area fade, without sleeping.
            self.time += 0.2;
            let output = crate::run_test_ui(&self.ctx, egui::RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, self.size)),
                time: Some(self.time),
                events,
                ..Default::default()
            }, |ui| {
                outcome = show(ui.ctx(), &mut self.dialog, true);
            });
            // Even confirmation returns an intent only: this renderer never
            // asks the platform to open a browser, including in these tests.
            assert!(!output.platform_output.commands.iter()
                .any(|command| matches!(command, egui::OutputCommand::OpenUrl(_))));
            self.labels.clear();
            self.panels.clear();
            fn collect(shape: &egui::Shape, clip: Rect, out: &mut Vec<(String, Rect, Rect)>, panels: &mut Vec<Rect>) {
                match shape {
                    egui::Shape::Text(text) => out.push((
                        text.galley.job.text.clone(),
                        Rect::from_min_size(text.pos, text.galley.size()),
                        clip,
                    )),
                    egui::Shape::Rect(panel) if panel.fill == ds::DIALOG => {
                        panels.push(panel.rect);
                    }
                    egui::Shape::Vec(shapes) => {
                        for shape in shapes { collect(shape, clip, out, panels); }
                    }
                    _ => {}
                }
            }
            for shape in &output.shapes {
                collect(&shape.shape, shape.clip_rect, &mut self.labels, &mut self.panels);
            }
            outcome
        }

        fn settle(&mut self) {
            for _ in 0..3 { assert_eq!(self.frame(Vec::new()), None); }
        }

        fn label(&self, text: &str) -> (Rect, Rect) {
            self.labels.iter().find(|(label, _, _)| label == text)
                .map(|(_, rect, clip)| (*rect, *clip))
                .unwrap_or_else(|| panic!("missing label {text:?}"))
        }

        fn click(&mut self, text: &str) -> Option<Outcome> {
            let pos = self.label(text).0.left_top() + Vec2::new(4., 6.);
            assert_eq!(self.frame(vec![Event::PointerMoved(pos), Event::PointerButton {
                pos, button: egui::PointerButton::Primary, pressed: true,
                modifiers: Modifiers::NONE,
            }]), None);
            self.frame(vec![Event::PointerButton {
                pos, button: egui::PointerButton::Primary, pressed: false,
                modifiers: Modifiers::NONE,
            }])
        }

        fn assert_essential_visible(&self) {
            let viewport = Rect::from_min_size(Pos2::ZERO, self.size);
            assert!(!self.panels.is_empty(), "missing modal frame");
            for panel in &self.panels {
                assert!(viewport.contains_rect(*panel), "modal exceeds viewport: {panel:?}");
                assert!(panel.height() <= self.size.y - 31.);
            }
            for text in ["Entrar em um servidor", "Link ou código do convite",
                WARNING, CONSENT_LABEL, "Cancelar", OPEN_LABEL] {
                let (rect, clip) = self.label(text);
                assert!(viewport.contains_rect(rect), "outside viewport: {text}: {rect:?}");
                assert!(clip.expand(1.).contains_rect(rect), "clipped: {text}: {rect:?}, clip {clip:?}");
            }
            let (warning, _) = self.label(WARNING);
            let (consent, _) = self.label(CONSENT_LABEL);
            let (cancel, _) = self.label("Cancelar");
            let (open, _) = self.label(OPEN_LABEL);
            assert!(warning.bottom() <= consent.top());
            assert!(consent.bottom() < cancel.top());
            assert!(cancel.bottom() < open.top());
            let input = self.ctx.read_response(egui::Id::new(INPUT_ID)).unwrap();
            assert!(viewport.contains_rect(input.rect));
            assert!(input.rect.bottom() < warning.top());
        }
    }

    fn key(key: egui::Key, modifiers: Modifiers) -> Event {
        Event::Key { key, physical_key: None, pressed: true, repeat: false, modifiers }
    }

    fn response(code:&str)->invites::Preview {
        invites::Preview{code:invites::parse_invite(code).unwrap(),guild_id:99,guild_name:"Servidor sintético".into(),approximate_members:Some(0),guild_invite:true}
    }

    #[test]
    fn preview_requires_click_and_replies_cannot_cross_edits_or_dialog_instances() {
        let mut h=Harness::new(Vec2::new(780.,400.));
        h.dialog.change_input("Ab_12");h.settle();
        assert_eq!(h.dialog.preview_ticket,None);
        h.dialog.set_consent(true);
        let Some(Outcome::Preview{request,code})=h.click(PREVIEW_LABEL) else{panic!("expected preview intent");};
        assert_eq!(code.as_str(),"Ab_12");assert!(!h.dialog.consent());assert!(!h.dialog.valid());
        assert_eq!(h.click(PREVIEW_LABEL),None);
        h.dialog.change_input("Cd_34");
        assert!(!h.dialog.receive_preview(request,Ok(response("Ab_12"))));
        let Some(Outcome::Preview{request:next,..})=h.dialog.begin_preview()else{panic!()};
        assert_ne!(next,request);
        assert!(h.dialog.receive_preview(next,Ok(response("Cd_34"))));
        assert!(h.dialog.valid());assert!(!h.dialog.consent());h.settle();
        h.label("Servidor sintético");h.label("Aproximadamente 0 membros");h.assert_essential_visible();
        h.dialog.set_consent(true);
        assert_eq!(h.dialog.confirmed_external(),Some(Outcome::OpenExternal("https://discord.com/invite/Cd_34".into())));
        h.dialog=Dialog::new();h.dialog.change_input("Cd_34");
        let Some(Outcome::Preview{request:fresh,..})=h.dialog.begin_preview()else{panic!()};
        assert_ne!(next,fresh);assert!(!h.dialog.receive_preview(next,Ok(response("Cd_34"))));
    }

    #[test]
    fn lost_worker_reply_expires_and_late_result_cannot_reapprove_the_invite() {
        let mut dialog=Dialog::new();dialog.change_input("Ab_12");
        let Some(Outcome::Preview{request,..})=dialog.begin_preview()else{panic!()};
        dialog.expire_preview(dialog.preview_deadline.unwrap());
        assert!(matches!(dialog.flow.phase(),Phase::Failed{reason:invites::PreviewError::Network,..}));
        assert!(!dialog.receive_preview(request,Ok(response("Ab_12"))));
        assert!(!dialog.consent());assert!(dialog.begin_preview().is_some());
    }

    #[test]
    fn preview_failure_and_wrong_guild_response_revoke_consent_without_opening() {
        for result in [Err(invites::PreviewError::RateLimited),Ok(response("Other"))] {
            let mut dialog=Dialog::new();dialog.change_input("Ab_12");dialog.set_consent(true);
            let Some(Outcome::Preview{request,..})=dialog.begin_preview()else{panic!()};
            assert!(dialog.receive_preview(request,result));assert!(!dialog.valid());
            dialog.set_consent(true);assert!(!dialog.consent());assert_eq!(dialog.confirmed_external(),None);
        }
    }

    #[test]
    fn api_replacements_revoke_approval_even_for_invalid_or_equivalent_codes() {
        for replacement in ["Ab_12", "https://discord.gg/Ab_12", "", "http://discord.gg/Ab_12", "é😃"] {
            let mut dialog = Dialog::new();
            dialog.change_input("Ab_12");
            dialog.set_consent(true);
            dialog.change_input(replacement);
            assert!(!dialog.consent());
            assert_eq!(dialog.confirmed_external(), None);
            assert_eq!(dialog.valid(), invites::parse_invite(replacement).is_ok());
            if !dialog.valid() {
                dialog.set_consent(true);
                assert!(!dialog.consent());
                assert!(dialog.validation.is_some());
            }
        }
    }

    #[test]
    fn oversized_replacements_cannot_approve_a_valid_truncated_prefix() {
        let prefix = "https://discord.gg/Ab_12?ignored=";
        for replacement in [
            format!("{prefix}{}", "x".repeat(MAX_INPUT_BYTES)),
            format!("{prefix}{}", "😃".repeat(MAX_INPUT_BYTES)),
            format!("{prefix}{}é", "x".repeat(MAX_INPUT_BYTES - prefix.len() - 1)),
        ] {
            let mut dialog = Dialog::new();
            dialog.change_input("Ab_12");
            dialog.set_consent(true);
            dialog.change_input(&replacement);
            assert!(dialog.input.len() <= MAX_INPUT_BYTES);
            assert_eq!(dialog.validation, Some(error_message(Error::TooLong)));
            assert!(!dialog.valid());
            assert!(!dialog.consent());
            dialog.set_consent(true);
            assert_eq!(dialog.confirmed_external(), None);
        }
    }

    #[test]
    fn first_open_focuses_a_labeled_field_without_stealing_focus_each_frame() {
        let mut h = Harness::new(Vec2::new(780., 400.));
        h.settle();
        assert_eq!(h.ctx.memory(|m| m.focused()), Some(egui::Id::new(INPUT_ID)));
        h.label("Link ou código do convite");
        h.frame(vec![Event::Paste("Ab_12".into())]);
        assert!(h.dialog.valid());
        assert_eq!(h.click(CONSENT_LABEL), None);
        assert!(h.dialog.consent());
        assert_ne!(h.ctx.memory(|m| m.focused()), Some(egui::Id::new(INPUT_ID)));
        let focus = h.ctx.memory(|m| m.focused());
        h.frame(Vec::new());
        assert_eq!(h.ctx.memory(|m| m.focused()), focus);
    }

    #[test]
    fn keyboard_can_reach_and_toggle_consent_without_opening_a_browser() {
        let mut h = Harness::new(Vec2::new(780., 400.));
        h.dialog.change_input("Ab_12");
        h.settle();
        assert_eq!(h.frame(vec![key(egui::Key::Tab, Modifiers::NONE)]), None);
        assert_ne!(h.ctx.memory(|m| m.focused()), Some(egui::Id::new(INPUT_ID)));
        assert_eq!(h.frame(vec![key(egui::Key::Space, Modifiers::NONE)]), None);
        assert!(h.dialog.consent());
        h.frame(vec![Event::Key {
            key: egui::Key::Space, physical_key: None, pressed: false,
            repeat: false, modifiers: Modifiers::NONE,
        }]);
        assert_eq!(h.frame(vec![key(egui::Key::Space, Modifiers::NONE)]), None);
        assert!(!h.dialog.consent());
    }

    #[test]
    fn editing_an_approved_invite_via_textedit_clears_approval_before_actions() {
        let mut h = Harness::new(Vec2::new(1100., 760.));
        h.dialog.change_input("Ab_12");
        h.settle();
        h.dialog.set_consent(true);
        // Invalid edit goes through TextEdit's changed response, rather than
        // directly exercising the already tested public replacement method.
        assert_eq!(h.frame(vec![Event::Text("!".into())]), None);
        assert!(!h.dialog.valid());
        assert!(!h.dialog.consent());
        h.settle();
        assert_eq!(h.click(OPEN_LABEL), None);
        assert_eq!(h.dialog.confirmed_external(), None);
    }

    #[test]
    fn paste_overflow_sentinel_prevents_textedit_from_accepting_a_url_prefix() {
        let mut h = Harness::new(Vec2::new(780., 400.));
        h.settle();
        let raw = format!("https://discord.gg/Ab_12?ignored={}", "x".repeat(4000));
        assert_eq!(h.frame(vec![Event::Paste(raw)]), None);
        assert!(h.dialog.input.len() <= MAX_INPUT_BYTES);
        assert_eq!(h.dialog.validation, Some(error_message(Error::TooLong)));
        assert!(!h.dialog.valid());
        h.settle();
        h.assert_essential_visible();
        assert_eq!(h.click(OPEN_LABEL), None);
    }

    #[test]
    fn footer_and_consent_stay_visible_for_empty_valid_and_error_states() {
        for size in [Vec2::new(780., 400.), Vec2::new(1100., 760.)] {
            for input in [None, Some("Ab_12".to_owned()), Some("a".repeat(64)),
                Some("http://discord.gg/Ab_12".to_owned()), Some("😃".repeat(400))] {
                let mut h = Harness::new(size);
                if let Some(input) = input { h.dialog.change_input(&input); }
                h.settle();
                h.assert_essential_visible();
                if let Some(message) = h.dialog.validation {
                    let (rect, clip) = h.label(message);
                    assert!(clip.expand(1.).contains_rect(rect));
                }
                assert_eq!(h.click(OPEN_LABEL), None);
            }
        }
    }

    #[test]
    fn resizing_an_approved_dialog_keeps_footer_reachable_and_confirmation_single_use() {
        let mut h = Harness::new(Vec2::new(1100., 760.));
        h.dialog.change_input(&"A".repeat(64));
        h.settle();
        assert_eq!(h.click(OPEN_LABEL), None);
        assert_eq!(h.click(CONSENT_LABEL), None);
        assert!(h.dialog.consent());
        h.size = Vec2::new(780., 400.);
        h.settle();
        h.assert_essential_visible();
        assert_eq!(h.click(OPEN_LABEL), Some(Outcome::OpenExternal(
            format!("https://discord.com/invite/{}", "A".repeat(64))
        )));
        assert!(!h.dialog.consent());
        assert_eq!(h.dialog.confirmed_external(), None);
        assert!(!h.dialog.valid());
    }

    #[test]
    fn cancel_escape_and_reopen_discard_consent_and_undo_history() {
        let mut h = Harness::new(Vec2::new(780., 400.));
        h.settle();
        h.frame(vec![Event::Paste("Ab_12".into())]);
        h.click(CONSENT_LABEL);
        assert_eq!(h.click("Cancelar"), Some(Outcome::Close));
        h.dialog = Dialog::new();
        h.settle();
        assert!(h.dialog.input.is_empty());
        assert!(!h.dialog.consent());
        h.frame(vec![key(egui::Key::Z, Modifiers::COMMAND)]);
        assert!(h.dialog.input.is_empty(), "previous invite resurfaced through Undo");
        assert!(!h.dialog.valid());
        assert_eq!(h.frame(vec![key(egui::Key::Escape, Modifiers::NONE)]), Some(Outcome::Close));
    }
}
