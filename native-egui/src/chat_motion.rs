//! Presentation-only motion for the authenticated shell and synthetic preview.
//! One bounded scene per viewport, keyed by account/conversation identity.
//! This file never moves hit targets, updates message data, or starts timers.

use egui::{Rect, Ui, Vec2};

const READY_DURATION: f64 = 0.92;
const NAV_DURATION: f64 = 0.29;
const CONTENT_DURATION: f64 = 0.32;
const MESSAGE_DURATION: f64 = 0.35;
const LOADING_MOTION_BUDGET: f64 = 0.50;
const FRAME_INTERVAL: std::time::Duration = std::time::Duration::from_millis(16);
const MAX_FRESH_ROWS: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Scope {
    account: String,
    guild: String,
    channel: String,
    direct: bool,
    home: bool,
}

#[derive(Clone, Debug)]
struct Clock {
    since: f64,
}

impl Clock {
    fn new(now: f64) -> Self { Self { since: now } }
    fn sample(&self, now: f64, duration: f64) -> f32 {
        ((now - self.since).max(0.0) / duration).clamp(0.0, 1.0) as f32
    }
}

#[derive(Clone, Debug, Default)]
struct MotionMachine {
    scope: Option<Scope>,
    ready: Option<Clock>,
    navigation: Option<Clock>,
    content: Option<Clock>,
    message: Option<Clock>,
    loading: Option<Clock>,
    loading_baseline: Option<Option<String>>,
    loading_revision: u64,
    was_loading: bool,
    was_authenticated: bool,
    last_tail: Option<String>,
    fresh: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct MotionFrame {
    pub(super) ready: Option<f32>,
    pub(super) navigation: Option<f32>,
    pub(super) content: Option<f32>,
    pub(super) loading: Option<f32>,
    pub(super) fresh_alpha: f32,
    pub(super) fresh: Vec<String>,
}

pub(super) struct Facts<'a> {
    pub(super) account: &'a str,
    pub(super) guild: &'a str,
    pub(super) channel: &'a str,
    pub(super) direct: bool,
    pub(super) home: bool,
    pub(super) authenticated: bool,
    pub(super) fetch_success_revision: u64,
    pub(super) loading: bool,
    pub(super) paging: bool,
    pub(super) detached: bool,
    pub(super) following_bottom: bool,
    pub(super) searching: bool,
    pub(super) message_ids: &'a [&'a str],
    pub(super) reduce_motion: bool,
}

impl MotionMachine {
    fn advance(&mut self, now: f64, facts: Facts<'_>) -> MotionFrame {
        let scope = Scope {
            account: facts.account.to_owned(),
            guild: facts.guild.to_owned(),
            channel: facts.channel.to_owned(),
            direct: facts.direct,
            home: facts.home,
        };
        let is_first = self.scope.is_none();
        let account_changed = self.scope.as_ref().is_some_and(|old| old.account != scope.account);
        let scope_changed = self.scope.as_ref() != Some(&scope);
        let last = facts.message_ids.last().copied().map(str::to_owned);

        if scope_changed {
            // Account, guild or channel switches cancel all old visual work.
            self.scope = Some(scope);
            self.navigation = (!is_first).then(|| Clock::new(now));
            self.content = None;
            self.message = None;
            self.loading = None;
            self.loading_baseline = None;
            self.was_loading = false;
            self.fresh.clear();
        }
        // READY is based on becoming eligible, not just first mounting the
        // widget. A suspended connection cancels its old entrance, and
        // resuming a genuine authenticated shell starts a new finite one.
        if !facts.authenticated {
            self.ready = None;
        } else if !self.was_authenticated || account_changed {
            self.ready = Some(Clock::new(now));
        }
        self.was_authenticated = facts.authenticated;

        let pending = facts.loading && !facts.paging;
        let completed_loading = !pending && self.was_loading;
        if pending && !self.was_loading {
            self.loading = Some(Clock::new(now));
            self.loading_baseline = Some(last.clone());
            self.loading_revision = facts.fetch_success_revision;
        } else if completed_loading {
            // Only a correlated, applied FetchTracked success is sufficient.
            // A Gateway append during a failed REST fetch is not a page result.
            let changed = self.loading_baseline.take().is_some_and(|before| before != last);
            let applied = facts.fetch_success_revision != self.loading_revision;
            self.content = (applied && changed && !facts.channel.is_empty()
                && !facts.message_ids.is_empty())
                .then(|| Clock::new(now));
            self.loading = None;
        }
        self.was_loading = pending;

        if !scope_changed && !facts.channel.is_empty() {
            if let (Some(old), Some(tail)) = (&self.last_tail, &last) {
                // Only a newer snowflake from the visible recent tail counts.
                // Old/replayed messages, history pagination and scroll anchoring
                // cannot animate the retained 512-row timeline.
                let newer = old.parse::<u128>().ok().zip(tail.parse::<u128>().ok())
                    .is_some_and(|(a, b)| b > a);
                if newer && !completed_loading && !facts.paging &&
                    !facts.loading && !facts.detached
                    && facts.following_bottom && !facts.searching
                {
                    let previous_id = old.parse::<u128>().unwrap_or_default();
                    self.fresh = facts.message_ids.iter().rev()
                        .filter(|id| id.parse::<u128>().ok().is_some_and(|n| n > previous_id))
                        .take(MAX_FRESH_ROWS).map(|id| (*id).to_owned()).collect();
                    self.message = (!self.fresh.is_empty()).then(|| Clock::new(now));
                }
            }
        }
        self.last_tail = last;

        if facts.reduce_motion {
            self.ready = None;
            self.navigation = None;
            self.content = None;
            self.message = None;
            self.loading = None;
            self.fresh.clear();
            return MotionFrame::default();
        }
        fn sample(clock: &mut Option<Clock>, now: f64, duration: f64) -> Option<f32> {
            let t = clock.as_ref()?.sample(now, duration);
            if t >= 1.0 { *clock = None; None } else { Some(t) }
        }
        let ready = sample(&mut self.ready, now, READY_DURATION);
        let navigation = sample(&mut self.navigation, now, NAV_DURATION);
        let content = sample(&mut self.content, now, CONTENT_DURATION);
        let loading = sample(&mut self.loading, now, LOADING_MOTION_BUDGET);
        let message = sample(&mut self.message, now, MESSAGE_DURATION);
        if message.is_none() { self.fresh.clear(); }
        MotionFrame {
            ready, navigation, content, loading,
            fresh_alpha: message.map_or(0.0, |t| (1.0 - t).powi(2)),
            fresh: self.fresh.clone(),
        }
    }
}

pub(super) fn update(ui: &Ui, facts: Facts<'_>) -> MotionFrame {
    let now = ui.input(|i| i.time);
    let id = egui::Id::new("chat-motion-scene-v1");
    ui.ctx().data_mut(|data| {
        let mut machine = data.get_temp::<MotionMachine>(id).unwrap_or_default();
        let frame = machine.advance(now, facts);
        data.insert_temp(id, machine);
        data.insert_temp(egui::Id::new("chat-motion-frame-v1"), frame.clone());
        frame
    })
}

pub(super) fn current(ui: &Ui) -> MotionFrame {
    ui.ctx().data(|data| data.get_temp::<MotionFrame>(
        egui::Id::new("chat-motion-frame-v1")).unwrap_or_default())
}

pub(super) fn clear(ctx: &egui::Context) {
    ctx.data_mut(|data| {
        data.remove::<MotionMachine>(egui::Id::new("chat-motion-scene-v1"));
        data.remove::<MotionFrame>(egui::Id::new("chat-motion-frame-v1"));
    });
}

fn ease_out(t: f32) -> f32 { 1.0 - (1.0 - t).powi(3) }

/// CSS `ease-out` is cubic-bezier(0, 0, .58, 1). Measured from the
/// authenticated Discord Web server rail on 2026-10-21. Invert x(t) rather
/// than approximating this curve with the unrelated smoothstep easing.
pub(super) fn discord_css_ease_out(progress: f32) -> f32 {
    let progress = progress.clamp(0.0, 1.0);
    let mut lo = 0.0_f32;
    let mut hi = 1.0_f32;
    for _ in 0..14 {
        let t = (lo + hi) * 0.5;
        let x = 3.0 * (1.0 - t) * t * t * 0.58 + t * t * t;
        if x < progress { lo = t; } else { hi = t; }
    }
    let t = (lo + hi) * 0.5;
    3.0 * (1.0 - t) * t * t + t * t * t
}

/// Paint-only transition for existing server/home rail entries. The hit target
/// and selection take effect immediately; the indicator keeps its exit frames
/// after the pointer leaves, rather than disappearing abruptly.
#[derive(Debug, Clone, Copy)]
pub(super) struct RailHoverFrame {
    pub(super) tile_radius: f32,
    pub(super) marker_height: f32,
    pub(super) marker_opacity: f32,
}

pub(super) fn rail_hover_frame(selected: bool, hover_progress: f32) -> RailHoverFrame {
    if selected {
        return RailHoverFrame {
            tile_radius: 10.0,
            // REA selected home rail pill: 8px CSS wide, 40px high.
            marker_height: 40.0,
            marker_opacity: 1.0,
        };
    }
    // Caller supplies the eased progress, with a separate measured duration
    // per transition. Reversals retain egui's interrupted value.
    let eased = hover_progress.clamp(0.0, 1.0);
    RailHoverFrame {
        tile_radius: 12.0 - 2.0 * eased,
        // REA idle: 8px height; hover stop: 20px (visual approximation
        // until an activated Discord hover is captured).
        marker_height: 8.0 + 12.0 * eased,
        marker_opacity: eased,
    }
}

fn tick(ui: &Ui, rect: Rect) {
    if ui.is_rect_visible(rect) { ui.ctx().request_repaint_after(FRAME_INTERVAL); }
}

/// One prominent but finite post-READY reveal. It draws over the finished
/// interface: hit rectangles, IME, caret and focus stay at their final positions.
/// Each region uncovers with a stagger, with no offscreen texture or blur cost.
fn reveal(t:f32,delay:f32,span:f32)->f32 {
    ease_out(((t-delay)/span).clamp(0.,1.))
}

fn entrance_regions(screen:Rect,content:Rect,t:f32)->[(Rect,f32);3] {
    let rail=Rect::from_min_max(screen.min,egui::pos2((screen.left()+60.).min(content.left()),screen.bottom()));
    let sidebar=Rect::from_min_max(egui::pos2(rail.right(),screen.top()),egui::pos2(content.left(),screen.bottom()));
    [(rail,reveal(t,0.,0.56)),(sidebar,reveal(t,0.11,0.65)),(Rect::from_min_max(egui::pos2(content.left(),screen.top()),screen.max),reveal(t,0.23,0.75))]
}

/// Draw over the main shell. Regions uncover from top-left with depth and a
/// soft fade instead of the old almost-invisible two-pixel animation.
pub(super) fn navigation(ui: &Ui, screen: Rect, content: Rect, frame: &MotionFrame) {
    if let Some(t) = frame.ready {
        for (rect,progress) in entrance_regions(screen,content,t) {
            if rect.width()<=0. {continue;}
            // The veil has a clearly visible opening edge. A fading scrim
            // briefly separates the freshly revealed region from the rest.
            let hidden=(rect.width()*(1.-progress)).max(0.);
            if hidden>0. {
                ui.painter().rect_filled(Rect::from_min_size(
                    egui::pos2(rect.right()-hidden,rect.top()),Vec2::new(hidden,rect.height())),
                    0.,super::BASE);
            }
            let fade=(1.-progress).powi(2);
            if fade>0.01 {
                ui.painter().rect_filled(rect,0.,super::BASE.gamma_multiply(fade*0.35));
            }
            if progress>0. && progress<1. {
                let x=rect.right()-hidden;
                let line=Rect::from_min_size(egui::pos2(x-1.5,rect.top()),Vec2::new(3.,rect.height()));
                ui.painter().rect_filled(line,1.,super::ACCENT.gamma_multiply((progress*(1.-progress)*3.).min(0.65)));
            }
        }
        tick(ui, screen);
    }
    // Selection/clicks snap directly to the destination. They no longer
    // trigger the disliked accent sweep along the content header.
    if let Some(t) = frame.content {
        let p = ease_out(t);
        let line = Rect::from_min_size(
            content.left_top() + Vec2::new(12.0, 9.0),
            Vec2::new((content.width() - 24.0).max(0.0) * p, 2.0),
        );
        ui.painter().rect_filled(line, 1.0, super::ACCENT.gamma_multiply(1.0 - p));
        tick(ui, content);
    }
}

/// Only a real pending page is animated, with a fixed half-second budget.
/// Long requests retain their static loading text with no animation frames.
pub(super) fn loading(ui: &Ui, rect: Rect, frame: &MotionFrame) {
    if let Some(t) = frame.loading {
        let p = ease_out(t);
        let width = (rect.width() * 0.32).clamp(30.0, 150.0);
        let bar = Rect::from_min_size(
            rect.left_top() + Vec2::new(12.0, 2.0),
            Vec2::new(width * p, 2.0),
        );
        ui.painter().rect_filled(bar, 1.0,
            super::ACCENT.gamma_multiply(1.0 - t));
        tick(ui, rect);
    }
}

pub(super) fn fresh_row(ui: &Ui, rect: Rect, frame: &MotionFrame, id: &str, hovered: bool) -> Option<egui::Shape> {
    if !ui.is_rect_visible(rect) || hovered || frame.fresh_alpha <= 0.0 ||
        !frame.fresh.iter().any(|new| new == id) { return None; }
    let background = egui::Shape::rect_filled(
        rect.expand2(Vec2::new(8.0, 0.0)), 4,
        super::ACCENT.gamma_multiply(frame.fresh_alpha * 0.15),
    );
    let line = Rect::from_min_size(rect.min, Vec2::new(2.0, rect.height().min(44.0)));
    ui.painter().rect_filled(line, 1.0, super::ACCENT.gamma_multiply(frame.fresh_alpha));
    tick(ui, rect);
    Some(background)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rail_hover_indicator_reverses_continuously_and_selection_is_immediate() {
        let idle = rail_hover_frame(false, 0.0);
        let middle = rail_hover_frame(false, 0.5);
        let hovered = rail_hover_frame(false, 1.0);
        assert_eq!(idle.marker_opacity, 0.0);
        assert_eq!(hovered.marker_opacity, 1.0);
        assert!(idle.marker_height < middle.marker_height && middle.marker_height < hovered.marker_height);
        assert!(idle.tile_radius > middle.tile_radius && middle.tile_radius > hovered.tile_radius);
        assert_eq!(rail_hover_frame(false, 0.5).marker_opacity, middle.marker_opacity);
        let selected = rail_hover_frame(true, 0.0);
        assert_eq!(selected.marker_height, 40.0);
        assert_eq!(selected.marker_opacity, 1.0);
        assert_eq!(selected.tile_radius, 10.0);
    }

    #[test]
    fn observed_css_ease_out_has_exact_endpoints_and_decelerates() {
        assert!(discord_css_ease_out(0.0) < 0.0001);
        assert!((discord_css_ease_out(1.0) - 1.0).abs() < 0.0001);
        let quarter = discord_css_ease_out(0.25);
        let half = discord_css_ease_out(0.5);
        let three_quarters = discord_css_ease_out(0.75);
        assert!(0.25 < quarter && quarter < half && half < three_quarters);
        assert!(three_quarters < 1.0);
        assert!(half - quarter > three_quarters - half);
    }
    fn facts<'a>(ids: &'a [&'a str]) -> Facts<'a> {
        Facts { account: "a", guild: "g", channel: "c", direct: false, home: false,
            authenticated: true, fetch_success_revision: 0,
            loading: false, paging: false, detached: false,
            following_bottom: true, searching: false, message_ids: ids, reduce_motion: false }
    }

    #[test]
    fn ready_and_navigation_end_without_idle_activity() {
        let mut machine = MotionMachine::default();
        let first = machine.advance(0.0, facts(&["100"]));
        assert!(first.ready.is_some());
        assert!(first.navigation.is_none());
        let idle = machine.advance(1.1, facts(&["100"]));
        assert!(idle.ready.is_none() && idle.navigation.is_none());
        let mut next = facts(&["200"]);
        next.channel = "next";
        assert!(machine.advance(0.7, next).navigation.is_some());
        let mut settled = facts(&["200"]);
        settled.channel = "next";
        assert!(machine.advance(1.1, settled).navigation.is_none());
    }

    #[test]
    fn rapid_channel_switches_retarget_to_last_selection_without_queueing() {
        let mut machine = MotionMachine::default();
        machine.advance(1.0, facts(&["100"]));
        let mut second = facts(&["200"]);
        second.channel = "other";
        assert_eq!(machine.advance(1.1, second).navigation, Some(0.0));
        let mut third = facts(&["300"]);
        third.channel = "final";
        assert_eq!(machine.advance(1.2, third).navigation, Some(0.0));
        let mut latest = facts(&["300"]);
        latest.channel = "final";
        let mid = machine.advance(1.34, latest);
        assert!(mid.navigation.is_some_and(|t| t > 0.0 && t < 1.0));
        let mut end = facts(&["300"]);
        end.channel = "final";
        assert!(machine.advance(1.60, end).navigation.is_none());
        assert_eq!(machine.scope.as_ref().map(|s|s.channel.as_str()),Some("final"));
        assert!(machine.fresh.is_empty());
    }

    #[test]
    fn detached_or_searched_timeline_never_highlights_replayed_rows() {
        let mut machine = MotionMachine::default();
        machine.advance(0.0, facts(&["100"]));
        let mut detached = facts(&["100","101"]);
        detached.detached = true;
        assert!(machine.advance(0.1,detached).fresh.is_empty());
        let mut searched = facts(&["100","101","102"]);
        searched.searching = true;
        assert!(machine.advance(0.2,searched).fresh.is_empty());
        assert!(machine.advance(0.3,facts(&["100","101","102"])).fresh.is_empty());
    }

    #[test]
    fn only_newer_visible_tail_animates_and_paging_or_replay_never_does() {
        let mut machine = MotionMachine::default();
        machine.advance(0.0, facts(&["100", "200"]));
        assert!(machine.advance(0.5, facts(&["100", "200"])).fresh.is_empty());
        let mut paging = facts(&["90", "100", "200"]);
        paging.paging = true;
        assert!(machine.advance(0.6, paging).fresh.is_empty());
        let fresh = machine.advance(0.7, facts(&["90", "100", "200", "201", "202"]));
        assert_eq!(fresh.fresh.len(), 2);
        assert!(fresh.fresh.contains(&"201".to_owned()));
        assert!(machine.advance(1.1, facts(&["90", "100", "200", "201", "202"])).fresh.is_empty());
        assert!(machine.advance(1.2, facts(&["90", "100", "200", "201", "202"])).fresh.is_empty());
    }

    #[test]
    fn account_change_cancels_old_rows_and_redraws_only_a_real_ready_entry() {
        let mut machine = MotionMachine::default();
        machine.advance(0.0, facts(&["100"]));
        machine.advance(0.5, facts(&["100", "101"]));
        let mut changed = facts(&["1"]);
        changed.account = "other";
        let result = machine.advance(0.6, changed);
        assert!(result.fresh.is_empty());
        assert!(result.ready.is_some());
        let mut reduced = facts(&["1"]);
        reduced.account = "other";
        reduced.reduce_motion = true;
        let final_state = machine.advance(0.61, reduced);
        assert!(final_state.ready.is_none() && final_state.navigation.is_none());
        let mut resumed = facts(&["1"]);
        resumed.account = "other";
        assert!(machine.advance(0.62, resumed).ready.is_none());
    }

    #[test]
    fn loading_is_finite_and_enters_only_when_real_pending_ends() {
        let mut machine = MotionMachine::default();
        let mut input = facts(&[]);
        input.loading = true;
        assert!(machine.advance(0.0, input).loading.is_some());
        let mut input = facts(&[]);
        input.loading = true;
        assert!(machine.advance(1.0, input).loading.is_none());
        let mut completed = facts(&["42"]);
        completed.fetch_success_revision = 1;
        let done = machine.advance(1.1, completed);
        assert!(done.content.is_some());
        let mut settled = facts(&["42"]);
        settled.fetch_success_revision = 1;
        assert!(machine.advance(1.5, settled).content.is_none());
    }

    #[test]
    fn interrupted_authentication_restarts_only_when_authentication_recovers() {
        let mut machine=MotionMachine::default();
        let mut suspended=facts(&["100"]);
        suspended.authenticated=false;
        assert!(machine.advance(0.0,suspended).ready.is_none());
        assert!(machine.advance(0.2,facts(&["100"])).ready.is_some());
        let mut lost=facts(&["100"]);
        lost.authenticated=false;
        assert!(machine.advance(0.3,lost).ready.is_none());
        assert!(machine.advance(0.4,facts(&["100"])).ready.is_some());
        assert!(machine.advance(1.4,facts(&["100"])).ready.is_none());
    }

    #[test]
    fn gateway_append_during_failed_fetch_is_not_page_arrival() {
        let mut machine=MotionMachine::default();
        machine.advance(0.,facts(&["100"]));
        let mut pending=facts(&["100"]);
        pending.loading=true;
        machine.advance(0.1,pending);
        let failed=machine.advance(0.2,facts(&["100","101"]));
        assert!(failed.content.is_none());
        assert!(failed.fresh.is_empty());
    }

    #[test]
    fn failed_fetch_does_not_animate_existing_page_as_new_content() {
        let mut machine=MotionMachine::default();
        machine.advance(0.,facts(&["100"]));
        let mut pending=facts(&["100"]);
        pending.loading=true;
        machine.advance(0.4,pending);
        let done=machine.advance(0.7,facts(&["100"]));
        assert!(done.content.is_none());
        assert!(done.fresh.is_empty());
    }

    #[test]
    fn synthetic_egui_frames_settle_without_any_more_motion_wakeups() {
        use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};

        for (width, height) in [(1100.0, 760.0), (780.0, 400.0)] {
            let ctx = egui::Context::default();
            let mut fonts = egui::FontDefinitions::default();
            crate::login_ui::install_fonts(&mut fonts);
            ctx.set_fonts(fonts);
            let wakeups = Arc::new(AtomicUsize::new(0));
            let called = Arc::clone(&wakeups);
            ctx.set_request_repaint_callback(move |_info| {
                // Count zero-delay repaints too: an infinite immediate
                // request_repaint() must not slip past the finite 16ms check.
                called.fetch_add(1, Ordering::SeqCst);
            });
            let rect = Rect::from_min_size(egui::Pos2::ZERO, Vec2::new(width, height));
            let draw = |time: f64, reduced: bool| {
                let mut output = ctx.run_ui(
                    egui::RawInput {
                        screen_rect: Some(rect),
                        time: Some(time),
                        ..Default::default()
                    },
                    |ui| {
                        ui.painter().rect_filled(rect, 0.0, egui::Color32::from_gray(24));
                        let mut input = facts(&["100"]);
                        input.reduce_motion = reduced;
                        let frame = update(ui, input);
                        navigation(ui, rect, rect, &frame);
                    },
                );
                assert!(!output.shapes.is_empty(), "synthetic scene must render");
                // This headless frame has no renderer to consume font-atlas
                // uploads. Explicitly discard them once the scene is checked.
                output.textures_delta.clear();
            };
            for t in [0., 0.08, 0.18, 0.30] {
                draw(t, false);
            }
            let during = wakeups.load(Ordering::SeqCst);
            draw(1.05, false);
            let settled = wakeups.load(Ordering::SeqCst);
            draw(1.50, false);
            draw(2.30, false);
            assert_eq!(wakeups.load(Ordering::SeqCst), settled,
                "idle shell must not request additional redraws");
            assert!(settled >= during);
            clear(&ctx);
            draw(2.40, true);
            let reduced = wakeups.load(Ordering::SeqCst);
            draw(2.50, true);
            assert_eq!(wakeups.load(Ordering::SeqCst), reduced,
                "reduced motion must never queue a motion repaint");
        }
    }

    #[test]
    fn ready_reveal_is_staggered_visible_and_finite_without_moving_hit_regions() {
        let screen=Rect::from_min_size(egui::Pos2::ZERO,Vec2::new(1100.,760.));
        let content=Rect::from_min_max(egui::pos2(375.,32.),screen.max);
        let first=entrance_regions(screen,content,0.);
        assert!(first.iter().all(|(_,p)|*p==0.));
        let midway=entrance_regions(screen,content,0.35);
        assert!(midway[0].1>midway[1].1&&midway[1].1>midway[2].1);
        assert!(midway[0].1>0.5&&midway[2].1<0.5);
        let done=entrance_regions(screen,content,1.);
        assert!(done.iter().all(|(_,p)|*p==1.));
        assert_eq!(done[2].0,Rect::from_min_max(egui::pos2(375.,0.),screen.max));
    }

    #[test]
    fn ready_is_not_replayed_by_regular_navigation_or_non_authenticated_mount() {
        let mut m=MotionMachine::default();
        let mut waiting=facts(&[]);waiting.authenticated=false;
        assert!(m.advance(0.,waiting).ready.is_none());
        assert_eq!(m.advance(1.,facts(&[])).ready,Some(0.));
        assert!(m.advance(2.,facts(&[])).ready.is_none());
        let mut selected=facts(&[]);selected.channel="new";
        assert!(m.advance(2.1,selected).ready.is_none());
        let mut changed=facts(&[]);changed.account="other";
        assert_eq!(m.advance(2.2,changed).ready,Some(0.));
    }
}
