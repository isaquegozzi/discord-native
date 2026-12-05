//! Finite, painter-only transition clocks for existing modal and popup layers.
//! No content, event, focus state, or widget geometry is retained here.
use egui::{Color32, Context, Id, Painter, Rect};

#[derive(Clone, Copy, Debug)]
struct Clock { began: f64, last_frame: u64, state: u8 }

pub(super) const POPUP_SECONDS: f32 = 0.14;
// Captured directly from an authenticated Discord modal opening/closing:
// 300ms ease for the settle and sub-150ms entrance/exit keyframes. We animate
// only the modal shapes, leaving native input geometry at its final position.
pub(super) const SETTINGS_SECONDS: f32 = 0.30;
pub(super) const TAB_SECONDS: f32 = 0.16;

/// The authenticated Discord settings dialog visibly scales from roughly
/// 0.93 through a tiny >1.0 overshoot before resting at exactly 1.0.
pub(super) fn settings_scale(progress: f32) -> f32 {
    let p=progress.clamp(0.0,1.0);
    if p<0.85 {0.92+0.082*(p/0.85)}
    else {1.002-0.002*((p-0.85)/0.15)}
}

/// Same mathematical CSS ease-out definition used by the observed rail hover;
/// popup duration itself is provisional until a live menu can be inspected.
pub(super) fn css_ease_out(progress: f32) -> f32 {
    let progress = progress.clamp(0.0,1.0);
    let (mut low,mut high)=(0.0_f32,1.0_f32);
    for _ in 0..14 {
        let t=(low+high)*0.5;
        let x=3.0*(1.0-t)*t*t*0.58+t*t*t;
        if x<progress {low=t;} else {high=t;}
    }
    let t=(low+high)*0.5;
    3.0*(1.0-t)*t*t+t*t*t
}

/// A new popup, or a different submenu/page, starts its own short transition.
/// Missing frames retire the clock so reopening never inherits the last frame.
pub(super) fn progress(ctx: &Context, id: Id, state: u8, duration: f32, reduce: bool) -> f32 {
    let now = ctx.input(|i| i.time);
    let frame = ctx.cumulative_frame_nr();
    let elapsed = ctx.data_mut(|data| {
        let previous = data.get_temp::<Clock>(id);
        let began = previous.filter(|p| p.state == state && frame.saturating_sub(p.last_frame) <= 1)
            .map_or(now, |p| p.began);
        data.insert_temp(id, Clock { began, last_frame: frame, state });
        (now - began).max(0.0) as f32
    });
    if reduce { return 1.0; }
    let t = (elapsed / duration.max(0.001)).clamp(0.0, 1.0);
    if t < 1.0 { ctx.request_repaint_after(std::time::Duration::from_millis(16)); }
    // No expensive textures or page-scale rerenders, and the actual inputs
    // remain at their final position from the very first frame.
    1.0 - (1.0 - t).powi(3)
}

/// The content is painted at final geometry; a fleeting opaque veil fades
/// off of it. This cannot cover another layer or intercept input.
pub(super) fn veil(painter: &Painter, rect: Rect, background: Color32, progress: f32, max: f32) {
    let alpha = ((1.0 - progress.clamp(0.0, 1.0)) * max).clamp(0.0, 1.0);
    if alpha > 1.0 / 255.0 && rect.is_positive() {
        painter.rect_filled(rect, 0, background.gamma_multiply(alpha));
    }
}

pub(super) fn clear(ctx: &Context, id: Id) {
    ctx.data_mut(|d| d.remove::<Clock>(id));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_clock_finishes_and_reopens_without_idle_repaints() {
        let ctx = Context::default();
        let id = Id::new("overlay-clock-test");
        ctx.begin_pass(egui::RawInput { time: Some(1.0), ..Default::default() });
        assert_eq!(progress(&ctx, id, 0, 0.14, false), 0.0);
        let _ = ctx.end_pass();
        ctx.begin_pass(egui::RawInput { time: Some(1.3), ..Default::default() });
        assert_eq!(progress(&ctx, id, 0, 0.14, false), 1.0);
        let _ = ctx.end_pass();
        ctx.begin_pass(egui::RawInput { time: Some(1.4), ..Default::default() });
        assert_eq!(progress(&ctx, id, 1, 0.14, false), 0.0);
        let _ = ctx.end_pass();
        clear(&ctx, id);
        ctx.begin_pass(egui::RawInput { time: Some(1.5), ..Default::default() });
        assert_eq!(progress(&ctx, id, 1, 0.14, false), 0.0);
        let _ = ctx.end_pass();
    }

    #[test]
    fn reduced_motion_skips_fade_and_does_not_restart_when_toggled() {
        let ctx = Context::default();
        let id = Id::new("reduced-overlay-clock-test");
        ctx.begin_pass(egui::RawInput { time: Some(4.0), ..Default::default() });
        assert_eq!(progress(&ctx, id, 0, 0.22, true), 1.0);
        let _ = ctx.end_pass();
        ctx.begin_pass(egui::RawInput { time: Some(4.30), ..Default::default() });
        assert_eq!(progress(&ctx, id, 0, 0.22, false), 1.0);
        let _ = ctx.end_pass();
    }

    #[test]
    fn settings_scale_overshoots_slightly_then_lands_at_its_real_size() {
        assert!((settings_scale(0.0)-0.92).abs()<0.0001);
        assert!((settings_scale(0.85)-1.002).abs()<0.0001);
        assert_eq!(settings_scale(1.0),1.0);
        assert_eq!(settings_scale(2.0),1.0);
    }
}
