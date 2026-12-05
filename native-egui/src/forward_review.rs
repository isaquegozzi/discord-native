//! Candidate for the binary crate; not linked until the next agreed integration.
//! No I/O. The caller supplies received metadata and current permission decisions.
use crate::modal_ui;
use discord_native_egui::{
    message_actions::{ForwardReceipt, ForwardTarget, forwardable_kind},
    permissions::{Decision, Id},
    worker::RestTicket,
};

pub const DESTINATION_LIMIT: usize = 128;
#[derive(Clone, PartialEq, Eq)]
pub struct Scope {
    pub account: String,
    pub epoch: u64,
}
impl Scope {
    fn valid(&self) -> bool {
        self.epoch != 0 && self.account.parse::<Id>().is_ok()
    }
}
/// None means not observed, including an incomplete update without prior state.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    pub kind: Option<u8>,
    pub bound_entity: Option<bool>,
    pub has_attachments: Option<bool>,
}
impl Shape {
    fn supported(self) -> bool {
        self.kind.is_some_and(forwardable_kind)
            && self.bound_entity == Some(false)
            && self.has_attachments.is_some()
    }
}
pub struct Observation<'a> {
    pub target: &'a ForwardTarget,
    pub revision: u64,
    pub shape: Shape,
    pub view: Decision,
    pub read_history: Decision,
}
pub struct Destination {
    pub channel: String,
    pub label: String,
    pub view: Decision,
    pub send: Decision,
    pub attach: Decision,
}
impl Destination {
    fn allowed(&self, _with_file: bool) -> bool {
        // The source is fetched again after this review. It may acquire an
        // attachment before the server processes the forward; require the
        // attachment grant even for text-only reviews until a conditional
        // server mutation can guarantee the reviewed source snapshot.
        self.view.is_allowed() && self.send.is_allowed() && self.attach.is_allowed()
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Problem {
    Scope,
    Source,
    Permission,
    Destination,
    Busy,
    InvalidInput,
    Uncertain,
    NotQueued,
}
impl Problem {
    pub fn message(self) -> &'static str {
        match self {
            Self::Scope => "A conexão ou a conta mudou. Feche e confira a conversa.",
            Self::Source => {
                "A mensagem mudou ou não pode ser encaminhada. Feche e confira a origem."
            }
            Self::Permission => "As permissões atuais não permitem este encaminhamento.",
            Self::Destination => "Escolha uma conversa disponível para receber a mensagem.",
            Self::Busy => "Aguarde a confirmação do encaminhamento.",
            Self::InvalidInput => {
                "Não foi possível preparar esta revisão. Feche e confira a conversa."
            }
            Self::NotQueued => {
                "Não foi possível solicitar o envio. Confira o destino e tente novamente."
            }
            Self::Uncertain => {
                "Envio não confirmado. Feche e confira a conversa de destino antes de tentar novamente."
            }
        }
    }
}
pub struct Dispatch {
    pub ticket: RestTicket,
    pub target: ForwardTarget,
    pub revision: u64,
    pub shape: Shape,
}
pub enum Action {
    Cancel,
    Send(Dispatch),
}
pub enum Finish {
    Ignored,
    Accepted(ForwardReceipt),
    Uncertain,
}
#[derive(PartialEq, Eq)]
enum Phase {
    Review,
    Pending(RestTicket),
    Uncertain,
    Complete,
}

pub struct Review {
    scope: Scope,
    target: ForwardTarget,
    revision: u64,
    shape: Shape,
    summary: String,
    destinations: Vec<Destination>,
    partial: bool,
    selected: Option<String>,
    query: String,
    focus_query: bool,
    phase: Phase,
    error: Option<Problem>,
}
impl std::fmt::Debug for Review {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ForwardReview { .. }")
    }
}
impl std::fmt::Debug for Dispatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ForwardDispatch { .. }")
    }
}
impl Review {
    pub fn new(scope: Scope, source: &Observation<'_>, summary: &str) -> Result<Self, Problem> {
        if !scope.valid() || !source.target.valid_for(&source.target.channel) {
            return Err(Problem::Scope);
        }
        if !source.shape.supported() {
            return Err(Problem::Source);
        }
        if !source.view.is_allowed() || !source.read_history.is_allowed() {
            return Err(Problem::Permission);
        }
        Ok(Self {
            scope,
            target: source.target.clone(),
            revision: source.revision,
            shape: source.shape,
            summary: summary
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect(),
            destinations: Vec::new(),
            partial: true,
            selected: None,
            query: String::new(),
            focus_query: true,
            phase: Phase::Review,
            error: None,
        })
    }
    pub fn matches_scope(&self, scope: &Scope) -> bool {
        scope.valid() && scope == &self.scope
    }
    pub fn target(&self) -> &ForwardTarget {
        &self.target
    }
    pub fn query(&self) -> &str {
        &self.query
    }
    /// Called with destinations from THIS account's current received state.
    /// The bound is not evidence that all conversations were received.
    pub fn destinations(&mut self, items: Vec<Destination>, partial: bool) -> Result<(), Problem> {
        if !matches!(self.phase, Phase::Review | Phase::Uncertain) {
            return Err(Problem::Busy);
        }
        if items.len() > DESTINATION_LIMIT
            || items.iter().any(|d| {
                d.channel.parse::<Id>().is_err()
                    || d.label.is_empty()
                    || d.label.len() > 512
                    || d.label.chars().any(char::is_control)
            })
        {
            return Err(Problem::InvalidInput);
        }
        let mut ids = std::collections::BTreeSet::new();
        if items.iter().any(|d| !ids.insert(d.channel.as_str())) {
            return Err(Problem::InvalidInput);
        }
        if self
            .selected
            .as_ref()
            .is_some_and(|id| !items.iter().any(|d| &d.channel == id))
        {
            self.selected = None;
        }
        drop(ids);
        self.destinations = items;
        self.partial = partial;
        Ok(())
    }
    pub fn select(&mut self, channel: &str) -> Result<(), Problem> {
        if self.phase != Phase::Review {
            return Err(Problem::Busy);
        }
        let item = self
            .destinations
            .iter()
            .find(|d| d.channel == channel)
            .ok_or(Problem::Destination)?;
        if !item.allowed(self.shape.has_attachments == Some(true)) {
            return Err(Problem::Permission);
        }
        self.selected = Some(channel.into());
        self.error = None;
        Ok(())
    }
    fn authorize(
        &self,
        current: &Scope,
        source: &Observation<'_>,
        destination_now: Option<&Destination>,
    ) -> Result<&Destination, Problem> {
        if self.phase != Phase::Review {
            return Err(Problem::Busy);
        }
        if !current.valid() || current != &self.scope {
            return Err(Problem::Scope);
        }
        if source.target != &self.target
            || source.revision != self.revision
            || source.shape != self.shape
            || !source.shape.supported()
        {
            return Err(Problem::Source);
        }
        if !source.view.is_allowed() || !source.read_history.is_allowed() {
            return Err(Problem::Permission);
        }
        let selected = self.selected.as_ref().ok_or(Problem::Destination)?;
        let fresh = destination_now.ok_or(Problem::Destination)?;
        if &fresh.channel != selected {
            return Err(Problem::Destination);
        }
        if !fresh.allowed(self.shape.has_attachments == Some(true)) {
            return Err(Problem::Permission);
        }
        let item = self
            .destinations
            .iter()
            .find(|d| &d.channel == selected)
            .ok_or(Problem::Destination)?;
        if !item.allowed(self.shape.has_attachments == Some(true)) {
            return Err(Problem::Permission);
        }
        Ok(item)
    }
    pub fn confirm(
        &mut self,
        current: &Scope,
        source: &Observation<'_>,
        destination_now: Option<&Destination>,
        request: u64,
    ) -> Result<Dispatch, Problem> {
        if request == 0 {
            return Err(Problem::InvalidInput);
        }
        let destination = self
            .authorize(current, source, destination_now)?
            .channel
            .clone();
        let ticket = RestTicket {
            account: self.scope.account.clone(),
            epoch: self.scope.epoch,
            request,
            channel: destination,
        };
        self.phase = Phase::Pending(ticket.clone());
        self.error = None;
        Ok(Dispatch {
            ticket,
            target: self.target.clone(),
            revision: self.revision,
            shape: self.shape,
        })
    }
    /// Only use when submit returned false: the command never entered the worker.
    pub fn not_queued(&mut self, ticket: &RestTicket) -> bool {
        if self.phase != Phase::Pending(ticket.clone()) {
            return false;
        }
        self.phase = Phase::Review;
        self.error = Some(Problem::NotQueued);
        true
    }
    pub fn finish(
        &mut self,
        ticket: &RestTicket,
        current: &Scope,
        result: Result<ForwardReceipt, ()>,
    ) -> Finish {
        if current != &self.scope
            || !current.valid()
            || self.phase != Phase::Pending(ticket.clone())
        {
            return Finish::Ignored;
        }
        match result {
            Ok(receipt)
                if receipt.message.channel_id == ticket.channel
                    && receipt.message.author.id == ticket.account
                    && receipt.message.id.parse::<Id>().is_ok()
                    && self.target.accepts(&receipt.message)
                    && receipt.message.content.is_empty()
                    && receipt.message.attachments.is_empty()
                    && forwardable_kind(receipt.snapshot.kind)
                    && !receipt.snapshot.timestamp.is_empty() =>
            {
                self.phase = Phase::Complete;
                Finish::Accepted(receipt)
            }
            _ => {
                self.phase = Phase::Uncertain;
                self.error = Some(Problem::Uncertain);
                Finish::Uncertain
            }
        }
    }
    /// Display only; the caller executes a returned Send after its own permission
    /// adapter, and retains the complete ForwardReceipt for snapshot rendering.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        current: &Scope,
        source: &Observation<'_>,
        next_request: u64,
        demo: bool,
        resolve_destination: impl Fn(&str) -> Option<Destination>,
    ) -> Option<Action> {
        if current != &self.scope {
            return Some(Action::Cancel);
        }
        let screen = ctx.content_rect();
        let width = (screen.width() - 48.).clamp(220., 460.);
        let id = egui::Id::new("forward-message-review");
        let mut action = None;
        let modal = egui::Modal::new(id)
            .frame(modal_ui::dialog_frame(false))
            .show(ctx, |ui| {
                ui.set_width(width);
                modal_ui::dialog_controls(ui);
                ui.heading("Encaminhar mensagem");
                ui.add_space(8.);
                // Keep recovery instructions outside the scrolled destination list.
                let status_height = if self.error.is_some() { 76. } else { 0. }
                    + if matches!(self.phase, Phase::Pending(_)) {
                        44.
                    } else {
                        0.
                    };
                egui::ScrollArea::vertical()
                    .id_salt("forward-review-body")
                    .max_height((screen.height() - 148. - status_height).max(60.))
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(&self.summary).wrap());
                        ui.label("Escolha a conversa de destino");
                        let editable = self.phase == Phase::Review;
                        let filter_edit = ui.add_enabled(
                            editable,
                            egui::TextEdit::singleline(&mut self.query)
                                .id_salt("forward-filter")
                                .char_limit(128)
                                .hint_text("Buscar nesta lista")
                                .desired_width(f32::INFINITY),
                        );
                        if self.focus_query && editable {
                            filter_edit.request_focus();
                            self.focus_query = false;
                        }
                        let filter = self.query.to_lowercase();
                        let mut picked = None;
                        let mut matches = 0;
                        egui::ScrollArea::vertical()
                            .id_salt("forward-destinations")
                            .max_height((screen.height() - 290.).clamp(60., 210.))
                            .show(ui, |ui| {
                                for entry in &self.destinations {
                                    if !entry.label.to_lowercase().contains(&filter) {
                                        continue;
                                    }
                                    matches += 1;
                                    let enabled = editable
                                        && entry.allowed(self.shape.has_attachments == Some(true));
                                    if ui
                                        .add_enabled(
                                            enabled,
                                            egui::Button::new(&entry.label).wrap().selected(
                                                self.selected.as_deref()
                                                    == Some(entry.channel.as_str()),
                                            ),
                                        )
                                        .clicked()
                                    {
                                        picked = Some(entry.channel.clone());
                                    }
                                }
                                if matches == 0 {
                                    ui.label("Nenhuma conversa encontrada nesta lista.");
                                }
                            });
                        if let Some(channel) = picked {
                            let _ = self.select(&channel);
                        }
                        if self.partial {
                            ui.small("Lista parcial de conversas recebidas.");
                        }
                        ui.small(if demo {
                            "Prévia offline. Nenhuma mensagem será enviada."
                        } else {
                            "O encaminhamento preserva a mensagem no momento do envio."
                        });
                        ui.add_space(8.);
                    });
                if let Some(problem) = self.error {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(problem.message()).color(modal_ui::ERROR),
                        )
                        .wrap(),
                    );
                }
                if matches!(self.phase, Phase::Pending(_)) {
                    ui.label("Aguardando confirmação…");
                    ui.small("Fechar não cancela um envio já solicitado.");
                }
                let destination_now = self.selected.as_deref().and_then(&resolve_destination);
                let allowed = !demo
                    && next_request != 0
                    && self
                        .authorize(current, source, destination_now.as_ref())
                        .is_ok();
                ui.horizontal(|ui| {
                    if modal_ui::action(ui, "Fechar", true, modal_ui::ActionKind::Secondary, 96.)
                        .clicked()
                    {
                        action = Some(Action::Cancel);
                    }
                    if modal_ui::action(
                        ui,
                        "Encaminhar",
                        allowed,
                        modal_ui::ActionKind::Primary,
                        120.,
                    )
                    .clicked()
                    {
                        match self.confirm(current, source, destination_now.as_ref(), next_request)
                        {
                            Ok(request) => action = Some(Action::Send(request)),
                            Err(problem) => self.error = Some(problem),
                        }
                    }
                });
            });
        if action.is_none() && modal.should_close() {
            action = Some(Action::Cancel);
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn scope() -> Scope {
        Scope {
            account: "1".into(),
            epoch: 8,
        }
    }
    fn target() -> ForwardTarget {
        ForwardTarget {
            channel: "100".into(),
            message: "200".into(),
        }
    }
    fn shape() -> Shape {
        Shape {
            kind: Some(0),
            bound_entity: Some(false),
            has_attachments: Some(false),
        }
    }
    fn observation(target: &ForwardTarget) -> Observation<'_> {
        Observation {
            target,
            revision: 1,
            shape: shape(),
            view: Decision::Allowed,
            read_history: Decision::Allowed,
        }
    }
    fn destination() -> Destination {
        Destination {
            channel: "101".into(),
            label: "Projetos".into(),
            view: Decision::Allowed,
            send: Decision::Allowed,
            attach: Decision::Allowed,
        }
    }
    fn review(source: &Observation<'_>) -> Review {
        let mut r = Review::new(scope(), source, "Origem de demonstração").unwrap();
        r.destinations(vec![destination()], false).unwrap();
        r.select("101").unwrap();
        r
    }
    fn receipt() -> ForwardReceipt {
        ForwardReceipt{
            message:serde_json::from_value(json!({"id":"300","channel_id":"101","author":{"id":"1","username":"Fixture"},"content":"",
                "message_reference":{"type":1,"channel_id":"100","message_id":"200"}})).unwrap(),
            snapshot:serde_json::from_value(json!({"type":0,"content":"server snapshot","timestamp":"2026-10-17T20:00:00Z"})).unwrap(),
        }
    }
    #[test]
    fn confirmation_is_single_and_completion_requires_exact_ticket_and_scope() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        let request = r
            .confirm(&scope(), &source, Some(&destination()), 9)
            .unwrap();
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 10),
            Err(Problem::Busy)
        ));
        for bad in [
            RestTicket {
                account: "2".into(),
                ..request.ticket.clone()
            },
            RestTicket {
                epoch: 9,
                ..request.ticket.clone()
            },
            RestTicket {
                request: 10,
                ..request.ticket.clone()
            },
            RestTicket {
                channel: "102".into(),
                ..request.ticket.clone()
            },
        ] {
            assert!(matches!(
                r.finish(&bad, &scope(), Ok(receipt())),
                Finish::Ignored
            ));
        }
        assert!(matches!(
            r.finish(
                &request.ticket,
                &Scope {
                    account: "1".into(),
                    epoch: 9
                },
                Ok(receipt())
            ),
            Finish::Ignored
        ));
        assert!(matches!(
            r.finish(&request.ticket, &scope(), Ok(receipt())),
            Finish::Accepted(_)
        ));
        assert!(matches!(
            r.finish(&request.ticket, &scope(), Ok(receipt())),
            Finish::Ignored
        ));
    }
    #[test]
    fn current_source_revision_shape_and_read_access_are_required() {
        let target = target();
        let mut source = observation(&target);
        let mut r = review(&source);
        source.revision = 2;
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Source)
        ));
        source.revision = 1;
        source.shape.kind = None;
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Source)
        ));
        source.shape = shape();
        source.read_history = Decision::Unknown;
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Permission)
        ));
        source.read_history = Decision::Denied;
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Permission)
        ));
        source.read_history = Decision::Allowed;
        assert!(matches!(
            r.confirm(
                &Scope {
                    account: "2".into(),
                    epoch: 8
                },
                &source,
                Some(&destination()),
                1
            ),
            Err(Problem::Scope)
        ));
        assert!(matches!(
            r.confirm(
                &Scope {
                    account: "1".into(),
                    epoch: 0
                },
                &source,
                Some(&destination()),
                1
            ),
            Err(Problem::Scope)
        ));
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 0),
            Err(Problem::InvalidInput)
        ));
    }
    #[test]
    fn unknown_bound_or_unsupported_shapes_never_begin_review() {
        let target = target();
        let mut source = observation(&target);
        for invalid in [
            Shape {
                kind: None,
                ..shape()
            },
            Shape {
                kind: Some(3),
                ..shape()
            },
            Shape {
                bound_entity: None,
                ..shape()
            },
            Shape {
                bound_entity: Some(true),
                ..shape()
            },
            Shape {
                has_attachments: None,
                ..shape()
            },
        ] {
            source.shape = invalid;
            assert!(matches!(
                Review::new(scope(), &source, "fixture"),
                Err(Problem::Source)
            ));
        }
    }
    #[test]
    fn destination_revocation_and_attachment_gate_are_revalidated() {
        let target = target();
        let mut source = observation(&target);
        source.shape.has_attachments = Some(true);
        let mut r = review(&source);
        let mut dest = destination();
        dest.attach = Decision::Unknown;
        r.destinations(vec![dest], false).unwrap();
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Permission)
        ));
        let mut dest = destination();
        dest.send = Decision::Denied;
        r.destinations(vec![dest], false).unwrap();
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Permission)
        ));
        r.destinations(Vec::new(), true).unwrap();
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&destination()), 1),
            Err(Problem::Destination)
        ));
    }
    #[test]
    fn even_text_only_forward_requires_attachment_permission_across_fresh_source_get() {
        let target = target();
        let mut source = observation(&target);
        let mut candidate = destination();
        candidate.attach = Decision::Denied;
        let mut review = Review::new(scope(), &source, "text-only").unwrap();
        review.destinations(vec![candidate], false).unwrap();
        assert_eq!(review.select("101"), Err(Problem::Permission));
        let mut candidate=destination();candidate.attach=Decision::Allowed;
        review.destinations(vec![candidate],false).unwrap();
        review.select("101").unwrap();
        let mut fresh = destination();
        fresh.attach = Decision::Unknown;
        assert!(matches!(review.confirm(&scope(), &source, Some(&fresh), 23), Err(Problem::Permission)));
        fresh.attach=Decision::Allowed;
        let dispatch = review.confirm(&scope(), &source, Some(&fresh), 23).unwrap();
        assert_eq!(dispatch.ticket.channel, "101");

        source.shape.has_attachments = Some(true);
        let mut with_file = Review::new(scope(), &source, "with file").unwrap();
        let mut candidate = destination();
        candidate.attach = Decision::Unknown;
        with_file.destinations(vec![candidate], true).unwrap();
        assert_eq!(with_file.select("101"), Err(Problem::Permission));
    }
    #[test]
    fn stale_destination_list_does_not_grant_current_permissions() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        let mut fresh = destination();
        fresh.send = Decision::Denied;
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&fresh), 1),
            Err(Problem::Permission)
        ));
        fresh.send = Decision::Unknown;
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&fresh), 1),
            Err(Problem::Permission)
        ));
        fresh = destination();
        fresh.channel = "102".into();
        assert!(matches!(
            r.confirm(&scope(), &source, Some(&fresh), 1),
            Err(Problem::Destination)
        ));
        assert!(matches!(
            r.confirm(&scope(), &source, None, 1),
            Err(Problem::Destination)
        ));
    }

    #[test]
    fn uncertain_receipts_cannot_be_replayed_and_text_is_never_used_as_a_forward() {
        let target = target();
        let source = observation(&target);
        for wrong in 0..5 {
            let mut r = review(&source);
            let request = r
                .confirm(&scope(), &source, Some(&destination()), 1)
                .unwrap();
            let mut result = receipt();
            match wrong {
                0 => result.message.content = "silent copy".into(),
                1 => {
                    result
                        .message
                        .interaction
                        .message_reference
                        .as_mut()
                        .unwrap()
                        .kind = 0
                }
                2 => result.message.channel_id = "102".into(),
                3 => result.message.author.id = "2".into(),
                _ => result.snapshot.timestamp.clear(),
            }
            assert!(matches!(
                r.finish(&request.ticket, &scope(), Ok(result)),
                Finish::Uncertain
            ));
            assert!(matches!(
                r.confirm(&scope(), &source, Some(&destination()), 2),
                Err(Problem::Busy)
            ));
            assert!(!r.not_queued(&request.ticket));
        }
        let mut r = review(&source);
        let request = r
            .confirm(&scope(), &source, Some(&destination()), 1)
            .unwrap();
        assert!(matches!(
            r.finish(&request.ticket, &scope(), Err(())),
            Finish::Uncertain
        ));
        assert!(r.selected.as_deref() == Some("101"));
    }
    #[test]
    fn admission_failure_allows_only_explicit_new_confirmation() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        let request = r
            .confirm(&scope(), &source, Some(&destination()), 1)
            .unwrap();
        assert!(r.not_queued(&request.ticket));
        let next = r
            .confirm(&scope(), &source, Some(&destination()), 2)
            .unwrap();
        assert_eq!(next.ticket.request, 2);
        assert!(matches!(
            r.finish(&request.ticket, &scope(), Ok(receipt())),
            Finish::Ignored
        ));
    }
    #[test]
    fn lists_are_bounded_deduplicated_and_debug_does_not_disclose_summary() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        assert!(matches!(
            r.destinations(vec![destination(), destination()], false),
            Err(Problem::InvalidInput)
        ));
        let too_many = (0..=DESTINATION_LIMIT)
            .map(|i| Destination {
                channel: (1000 + i).to_string(),
                ..destination()
            })
            .collect();
        assert!(matches!(
            r.destinations(too_many, true),
            Err(Problem::InvalidInput)
        ));
        let long = Destination {
            label: "x".repeat(513),
            ..destination()
        };
        assert!(matches!(
            r.destinations(vec![long], false),
            Err(Problem::InvalidInput)
        ));
        assert!(!format!("{r:?}").contains("demonstração"));
    }
    fn ui_context() -> egui::Context {
        let ctx = egui::Context::default();
        let mut fonts = egui::FontDefinitions::default();
        crate::login_ui::install_fonts(&mut fonts);
        ctx.set_fonts(fonts);
        ctx
    }
    fn ui_frame(
        ctx: &egui::Context,
        r: &mut Review,
        source: &Observation<'_>,
        events: Vec<egui::Event>,
        time: f64,
    ) -> (Option<Action>, egui::FullOutput) {
        let mut action = None;
        let output = crate::run_test_ui(
            ctx,
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(780., 400.),
                )),
                time: Some(time),
                events,
                ..Default::default()
            },
            |_| {
                action = r.show(ctx, &scope(), source, 44, false, |id| {
                    (id == "101").then(destination)
                });
            },
        );
        (action, output)
    }
    fn button_position(output: &egui::FullOutput, label: &str) -> egui::Pos2 {
        fn find(shape: &egui::epaint::Shape, label: &str) -> Option<egui::Pos2> {
            match shape {
                egui::epaint::Shape::Text(text) if text.galley.job.text == label => {
                    Some(text.pos + text.galley.size() / 2.)
                }
                egui::epaint::Shape::Vec(shapes) => shapes.iter().find_map(|s| find(s, label)),
                _ => None,
            }
        }
        output
            .shapes
            .iter()
            .find_map(|s| find(&s.shape, label))
            .expect("button label visible in compact fixture")
    }
    #[test]
    fn compact_review_supports_query_keyboard_and_only_one_explicit_confirmation() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        let ctx = ui_context();
        for i in 0..3 {
            assert!(
                ui_frame(&ctx, &mut r, &source, vec![], i as f64 / 60.)
                    .0
                    .is_none()
            );
        }
        assert!(
            ui_frame(
                &ctx,
                &mut r,
                &source,
                vec![egui::Event::Text("Proj".into())],
                0.1
            )
            .0
            .is_none()
        );
        assert_eq!(r.query(), "Proj");
        let enter = egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        assert!(
            ui_frame(&ctx, &mut r, &source, vec![enter], 0.2)
                .0
                .is_none(),
            "typing/filter Enter must not send"
        );
        let (_, output) = ui_frame(&ctx, &mut r, &source, vec![], 0.3);
        let pos = button_position(&output, "Encaminhar");
        assert!(pos.y < 400. && pos.y > 0.);
        let pointer = |pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        ui_frame(
            &ctx,
            &mut r,
            &source,
            vec![egui::Event::PointerMoved(pos), pointer(true)],
            0.4,
        );
        let action = ui_frame(&ctx, &mut r, &source, vec![pointer(false)], 0.5).0;
        assert!(
            matches!(action,Some(Action::Send(Dispatch{ticket,..}))if ticket.request==44&&ticket.channel=="101")
        );
        let (_, output) = ui_frame(&ctx, &mut r, &source, vec![], 0.6);
        let pos = button_position(&output, "Encaminhar");
        ui_frame(
            &ctx,
            &mut r,
            &source,
            vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: true,
                    modifiers: egui::Modifiers::NONE,
                },
            ],
            0.7,
        );
        assert!(!matches!(
            ui_frame(
                &ctx,
                &mut r,
                &source,
                vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: egui::Modifiers::NONE
                }],
                0.8
            )
            .0,
            Some(Action::Send(_))
        ));
    }
    #[test]
    fn compact_uncertain_recovery_text_and_close_remain_inside_visible_clip() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        r.destinations(
            (0..20)
                .map(|i| Destination {
                    channel: (101 + i).to_string(),
                    ..destination()
                })
                .collect(),
            true,
        )
        .unwrap();
        let ticket = r
            .confirm(&scope(), &source, Some(&destination()), 7)
            .unwrap()
            .ticket;
        assert!(matches!(
            r.finish(&ticket, &scope(), Err(())),
            Finish::Uncertain
        ));
        let ctx = ui_context();
        let mut output = None;
        for i in 0..4 {
            output = Some(ui_frame(&ctx, &mut r, &source, vec![], i as f64 / 60.).1);
        }
        let output = output.unwrap();
        let mut found = false;
        for clipped in &output.shapes {
            if let egui::epaint::Shape::Text(text) = &clipped.shape {
                if text.galley.job.text == Problem::Uncertain.message() {
                    let bounds = egui::Rect::from_min_size(text.pos, text.galley.size());
                    assert!(clipped.clip_rect.contains_rect(bounds));
                    assert!(
                        egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(780., 400.))
                            .contains_rect(bounds)
                    );
                    found = true;
                }
            }
        }
        assert!(
            found,
            "recovery instructions must be painted outside the scroll body"
        );
        assert!(button_position(&output, "Fechar").y < 400.);
    }
    #[test]
    fn escape_closes_review_without_creating_dispatch() {
        let target = target();
        let source = observation(&target);
        let mut r = review(&source);
        let ctx = ui_context();
        ui_frame(&ctx, &mut r, &source, vec![], 0.);
        let event = egui::Event::Key {
            key: egui::Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        };
        assert!(matches!(
            ui_frame(&ctx, &mut r, &source, vec![event], 0.1).0,
            Some(Action::Cancel)
        ));
        assert!(matches!(r.phase, Phase::Review));
    }
}
