//! Finite, scene-scoped motion for the account settings body.
//!
//! This module owns only presentation timing. No session operations, timers,
//! background tasks, identity caches or persistent preferences are created.

use egui::{Color32, Rect, Stroke, Ui, Vec2};

const ENTRANCE_SECONDS: f64 = 0.38;
const FRAME_INTERVAL: std::time::Duration = std::time::Duration::from_millis(16);

#[derive(Clone, Debug)]
struct SceneClock {
    account_id: String,
    began_at: f64,
    settled: bool,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct SceneFrame {
    pub(super) reveal: f32,
    pub(super) active: bool,
}

impl SceneClock {
    fn new(account_id: &str, at: f64) -> Self {
        Self {
            account_id: account_id.to_owned(),
            began_at: at,
            settled: false,
        }
    }

    fn sample(&mut self, at: f64, reduce_motion: bool) -> SceneFrame {
        if self.settled || reduce_motion {
            self.settled = true;
            return SceneFrame { reveal: 1.0, active: false };
        }
        // A paused/minimized viewport is not an animation backlog: the next
        // visible frame samples current time and lands on its final state.
        let elapsed = (at - self.began_at).max(0.0);
        let normalized = (elapsed / ENTRANCE_SECONDS).clamp(0.0, 1.0) as f32;
        if normalized >= 1.0 {
            self.settled = true;
            return SceneFrame { reveal: 1.0, active: false };
        }
        SceneFrame {
            reveal: 1.0 - (1.0 - normalized).powi(3),
            active: true,
        }
    }
}

/// At most one retained state for the currently displayed account; a scope
/// change replaces it. The scene does not restart on unrelated gateway events.
pub(super) fn scene(ui: &Ui, account_id: &str, reduce_motion: bool) -> SceneFrame {
    let now = ui.input(|input| input.time);
    let id = egui::Id::new("account-motion-scene");
    ui.ctx().data_mut(|data| {
        let mut clock = data
            .get_temp::<SceneClock>(id)
            .filter(|clock| clock.account_id == account_id)
            .unwrap_or_else(|| SceneClock::new(account_id, now));
        let frame = clock.sample(now, reduce_motion);
        data.insert_temp(id, clock);
        frame
    })
}

pub(super) fn clear(ctx: &egui::Context) {
    ctx.data_mut(|data| data.remove::<SceneClock>(egui::Id::new("account-motion-scene")));
}

/// Render the accent in the *existing* identity rectangle. No widget or text
/// is translated: selection, copy, hit targets and scrolling stay stable.
pub(super) fn identity_accent(ui: &Ui, rect: Rect, frame: SceneFrame) {
    if !ui.is_rect_visible(rect) {
        return;
    }

    let banner = Rect::from_min_size(rect.min, Vec2::new(rect.width(), 88.0));
    let p = frame.reveal;
    let inset = 24_f32.min((rect.width() * 0.1).max(8.0));
    // Keep the banner rail to the right of the overlaid portrait.
    let rail_x = banner.left() + inset + 104.0;
    let rail_room = (banner.right() - rail_x - inset).max(0.0);
    let reveal_width = (rect.width() * 0.26).min(rail_room).min(120.0) * p;
    // Indigo threads across the banner and resolves to a short identity rail.
    // Its size changes inside the painted area; the account content never moves.
    if reveal_width > 0.0 {
        let rail = Rect::from_min_size(
            egui::pos2(rail_x, banner.bottom() - 3.0),
            Vec2::new(reveal_width, 3.0),
        );
        ui.painter().rect_filled(rail, 1.0, super::modal_ui::BRAND_ACCENT);
    }

    // An opening halo fades away over the same finite entrance, leaving a
    // stable low-contrast portrait outline. This works with real and fallback
    // avatars without changing identity artwork or allocating textures.
    let center = rect.min + Vec2::new(inset + 40.0, 92.0);
    let pulse = if frame.active { (1.0 - p).powi(2) } else { 0.0 };
    if pulse > 0.001 {
        ui.painter().circle_stroke(
            center,
            46.0 + 11.0 * (1.0 - p),
            Stroke::new(2.0, super::modal_ui::BRAND_ACCENT.gamma_multiply(pulse * 0.72)),
        );
    }
    ui.painter().line_segment(
        [egui::pos2(rail_x, banner.bottom() - 1.0),
         egui::pos2(rail_x + reveal_width, banner.bottom() - 1.0)],
        Stroke::new(1.0, Color32::WHITE.gamma_multiply(0.1 * p)),
    );

    if frame.active {
        // No perpetual idle ticker; no repaint for offscreen widgets. When the
        // viewport becomes visible after suspension, elapsed time completes it.
        ui.ctx().request_repaint_after(FRAME_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entrance_is_finite_and_does_not_restart_after_settling() {
        let mut clock = SceneClock::new("account-a", 12.0);
        let start = clock.sample(12.0, false);
        assert!(start.active);
        assert_eq!(start.reveal, 0.0);
        let middle = clock.sample(12.19, false);
        assert!(middle.active);
        assert!(middle.reveal > 0.0 && middle.reveal < 1.0);
        let end = clock.sample(12.39, false);
        assert_eq!(end.reveal, 1.0);
        assert!(!end.active);
        assert!(!clock.sample(1000.0, false).active);
    }

    #[test]
    fn reduce_motion_finishes_immediately_and_cannot_resume_a_hidden_animation() {
        let mut clock = SceneClock::new("account-a", 0.0);
        assert!(clock.sample(0.1, false).active);
        let disabled = clock.sample(0.11, true);
        assert!(!disabled.active);
        assert_eq!(disabled.reveal, 1.0);
        assert!(!clock.sample(0.12, false).active);
    }

    #[test]
    fn new_scope_has_an_independent_entry_and_suspended_clock_finishes() {
        let mut first = SceneClock::new("account-a", 0.0);
        assert!(!first.sample(200.0, false).active);
        let mut next = SceneClock::new("account-b", 200.0);
        assert_eq!(next.account_id, "account-b");
        assert!(next.sample(200.0, false).active);
        assert!(!next.sample(201.0, false).active);
    }
}
