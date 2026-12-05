//! Independently drawn24pt UI icons; native SVG raster cache, no browser.
use crate::chat_ui::Glyph;
use egui::emath::GuiRounding as _;
use egui::{Color32, Rect};
fn asset(g: Glyph) -> (&'static str, &'static [u8]) {
    match g {
        Glyph::Mic => (
            "bytes://native-ui-mic.svg",
            include_bytes!("../assets/ui/mic.svg"),
        ),
        Glyph::Headphones => (
            "bytes://native-ui-headphones.svg",
            include_bytes!("../assets/ui/headphones.svg"),
        ),
        Glyph::Speaker => (
            "bytes://native-ui-speaker.svg",
            include_bytes!("../assets/ui/speaker.svg"),
        ),
        Glyph::Settings => (
            "bytes://native-ui-settings.svg",
            include_bytes!("../assets/ui/settings.svg"),
        ),
        Glyph::Bell => (
            "bytes://native-ui-bell.svg",
            include_bytes!("../assets/ui/bell.svg"),
        ),
        Glyph::Search => (
            "bytes://native-ui-search.svg",
            include_bytes!("../assets/ui/search.svg"),
        ),
        Glyph::Lock => ("bytes://native-ui-lock.svg",include_bytes!("../assets/ui/lock.svg")),
        Glyph::Hash => (
            "bytes://native-ui-hash.svg",
            include_bytes!("../assets/ui/hash.svg"),
        ),
        Glyph::Plus => (
            "bytes://native-ui-plus.svg",
            include_bytes!("../assets/ui/plus.svg"),
        ),
        Glyph::Chevron => (
            "bytes://native-ui-chevron.svg",
            include_bytes!("../assets/ui/chevron.svg"),
        ),
        Glyph::ChevronUp => (
            "bytes://native-ui-chevronup.svg",
            include_bytes!("../assets/ui/chevronup.svg"),
        ),
        Glyph::Close => (
            "bytes://native-ui-close.svg",
            include_bytes!("../assets/ui/close.svg"),
        ),
        Glyph::Members => (
            "bytes://native-ui-members.svg",
            include_bytes!("../assets/ui/members.svg"),
        ),
        Glyph::Friends => (
            "bytes://native-ui-friends.svg",
            include_bytes!("../assets/ui/friends.svg"),
        ),
        Glyph::Message => (
            "bytes://native-ui-message.svg",
            include_bytes!("../assets/ui/message.svg"),
        ),
        Glyph::Inbox => (
            "bytes://native-ui-inbox.svg",
            include_bytes!("../assets/ui/inbox.svg"),
        ),
        Glyph::Pin => (
            "bytes://native-ui-pin.svg",
            include_bytes!("../assets/ui/pin.svg"),
        ),
        Glyph::Send => (
            "bytes://native-ui-send.svg",
            include_bytes!("../assets/ui/send.svg"),
        ),
        Glyph::Video => (
            "bytes://native-ui-video.svg",
            include_bytes!("../assets/ui/video.svg"),
        ),
        Glyph::Screen => (
            "bytes://native-ui-screen.svg",
            include_bytes!("../assets/ui/screen.svg"),
        ),
        Glyph::ScreenStop => (
            "bytes://native-ui-screen-stop.svg",
            include_bytes!("../assets/ui/screen-stop.svg"),
        ),
        Glyph::Watch => (
            "bytes://native-ui-watch.svg",
            include_bytes!("../assets/ui/watch.svg"),
        ),
        Glyph::Gift => (
            "bytes://native-ui-gift.svg",
            include_bytes!("../assets/ui/gift.svg"),
        ),
        Glyph::Shop => (
            "bytes://native-ui-shop.svg",
            include_bytes!("../assets/ui/shop.svg"),
        ),
        Glyph::File => (
            "bytes://native-ui-file.svg",
            include_bytes!("../assets/ui/file.svg"),
        ),
        Glyph::Trophy => (
            "bytes://native-ui-trophy.svg",
            include_bytes!("../assets/ui/trophy.svg"),
        ),
        Glyph::Nitro => (
            "bytes://native-ui-nitro.svg",
            include_bytes!("../assets/ui/nitro.svg"),
        ),
        Glyph::Sparkles => (
            "bytes://native-ui-sparkles.svg",
            include_bytes!("../assets/ui/sparkles.svg"),
        ),
        Glyph::Smile => (
            "bytes://native-ui-smile.svg",
            include_bytes!("../assets/ui/smile.svg"),
        ),
        Glyph::Dots => (
            "bytes://native-ui-dots.svg",
            include_bytes!("../assets/ui/dots.svg"),
        ),
        Glyph::Help => (
            "bytes://native-ui-help.svg",
            include_bytes!("../assets/ui/help.svg"),
        ),
        Glyph::UserPlus => (
            "bytes://native-ui-userplus.svg",
            include_bytes!("../assets/ui/userplus.svg"),
        ),
        Glyph::Poll => (
            "bytes://native-ui-poll.svg",
            include_bytes!("../assets/ui/poll.svg"),
        ),
        Glyph::Music => (
            "bytes://native-ui-music.svg",
            include_bytes!("../assets/ui/music.svg"),
        ),
    }
}
pub fn paint(p: &egui::Painter, rect: Rect, g: Glyph, color: Color32) {
    if !p.is_visible() || !p.clip_rect().intersects(rect) {
        return;
    }
    // Match egui::Image::paint_at: rasterize and paint the same physical-pixel
    // rectangle, so a fractional layout/DPR does not resample the SVG a second time.
    let rect = rect.round_to_pixels(p.ctx().pixels_per_point());
    let image = egui::Image::new(asset(g)).maintain_aspect_ratio(false);
    if let Ok(egui::load::TexturePoll::Ready { texture }) =
        image.load_for_size(p.ctx(), rect.size())
    {
        let mut mesh = egui::Mesh::with_texture(texture.id);
        mesh.add_rect_with_uv(
            rect,
            Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1., 1.)),
            color,
        );
        p.add(egui::Shape::mesh(mesh));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_authored_icons_load_natively_at_both_scales() {
        let ctx = egui::Context::default();
        egui_extras::install_image_loaders(&ctx);
        for scale in [1., 1.25, 1.5, 2.] {
            ctx.set_pixels_per_point(scale);
            for glyph in [
                Glyph::Mic,
                Glyph::Headphones,
                Glyph::Speaker,
                Glyph::Settings,
                Glyph::Bell,
                Glyph::Search,
                Glyph::Hash,
                Glyph::Lock,
                Glyph::Plus,
                Glyph::Chevron,
                Glyph::ChevronUp,
                Glyph::Close,
                Glyph::Members,
                Glyph::Friends,
                Glyph::Message,
                Glyph::Inbox,
                Glyph::Pin,
                Glyph::Send,
                Glyph::Video,
                Glyph::Screen,
                Glyph::ScreenStop,
                Glyph::Watch,
                Glyph::Gift,
                Glyph::Shop,
                Glyph::File,
                Glyph::Trophy,
                Glyph::Nitro,
                Glyph::Sparkles,
                Glyph::Smile,
                Glyph::Dots,
                Glyph::Help,
                Glyph::UserPlus,
                Glyph::Poll,
                Glyph::Music,
            ] {
                let source = asset(glyph);
                assert!(!source.1.is_empty());
                let image = egui::Image::new(source);
                assert!(matches!(
                    image.load_for_size(&ctx, egui::vec2(24., 24.)),
                    Ok(egui::load::TexturePoll::Ready { .. })
                ));
            }
        }
    }
}

/// Synthetic offline review surface; never shown in an authenticated session.
pub fn gallery(ui: &mut egui::Ui) {
    ui.painter()
        .rect_filled(ui.max_rect(), 0, Color32::from_rgb(26, 26, 30));
    ui.add_space(24.);
    ui.heading("Prévia offline · ícones vetoriais");
    ui.add_space(24.);
    egui::Grid::new("icon-review-grid")
        .num_columns(6)
        .spacing(egui::vec2(28., 24.))
        .show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Hash,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Hash");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Speaker,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Speaker");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Search,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Search");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Members,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Members");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Plus,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Plus");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Chevron,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Chevron");
            });
            ui.end_row();
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::ChevronUp,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("ChevronUp");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Settings,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Settings");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Mic,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Mic");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Headphones,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Headphones");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Send,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Send");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Pin,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Pin");
            });
            ui.end_row();
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Inbox,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Inbox");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Message,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Message");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Bell,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Bell");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Close,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Close");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Friends,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Friends");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Nitro,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Nitro");
            });
            ui.end_row();
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Shop,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Shop");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Trophy,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Trophy");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Dots,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Dots");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Help,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Help");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Video,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Video");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Screen,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Screen");
            });
            ui.end_row();
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Sparkles,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Sparkles");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Smile,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Smile");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Gift,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Gift");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::File,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("File");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::UserPlus,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("UserPlus");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Poll,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Poll");
            });
            ui.end_row();
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(
                    ui.painter(),
                    rect,
                    Glyph::Music,
                    Color32::from_rgb(210, 211, 216),
                );
                ui.add_space(8.);
                ui.label("Music");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(ui.painter(), rect, Glyph::ScreenStop, Color32::from_rgb(210, 211, 216));
                ui.add_space(8.);
                ui.label("Parar tela");
            });
            ui.vertical_centered(|ui| {
                ui.set_width(124.);
                let (rect, _) =
                    ui.allocate_exact_size(egui::Vec2::splat(24.), egui::Sense::hover());
                paint(ui.painter(), rect, Glyph::Watch, Color32::from_rgb(210, 211, 216));
                ui.add_space(8.);
                ui.label("Assistir");
            });
        });
}
