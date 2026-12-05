//! UI rasterization policy. Physical monitor scaling stays under winit/egui.
use egui::{Color32, FontDefinitions, Pos2, Rect, TextureId, Vec2};
/// Return allocator pages left free by SVG/font/texture startup work to Linux.
/// Once per application startup, after initial rendering, in every mode. This
/// does not drop live textures, lower DPR or periodically interrupt idle UI.
/// Other allocators/platforms keep their usual reclamation policy.
pub fn reclaim_startup_scratch() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: glibc malloc_trim is thread-safe and takes no pointers or ownership.
    unsafe { libc::malloc_trim(0); }
}

pub fn install_fallbacks(fonts: &mut FontDefinitions) {
    for (name, bytes) in [
        (
            "ui-symbols",
            include_bytes!("../assets/fonts/ui-symbols.ttf").as_slice(),
        ),
        (
            "ui-punctuation",
            include_bytes!("../assets/fonts/ui-punctuation.otf").as_slice(),
        ),
    ] {
        fonts
            .font_data
            .insert(name.into(), egui::FontData::from_static(bytes).into());
    }
    for family in fonts.families.values_mut() {
        for name in ["ui-symbols", "ui-punctuation"] {
            if !family.iter().any(|n| n == name) {
                family.push(name.into());
            }
        }
    }
}
/// One physical pixel of alpha coverage around the textured edge, at any DPR.
pub fn circle_mesh(texture: TextureId, rect: Rect, ppp: f32) -> egui::Mesh {
    let mut mesh = egui::Mesh::with_texture(texture);
    let radius = rect.width() / 2.;
    let feather = 0.5 / ppp.max(0.5);
    let steps = 64u32;
    mesh.vertices.push(egui::epaint::Vertex {
        pos: rect.center(),
        uv: egui::pos2(0.5, 0.5),
        color: Color32::WHITE,
    });
    for i in 0..steps {
        let a = i as f32 * std::f32::consts::TAU / steps as f32;
        let unit = Vec2::angled(a);
        for (r, color) in [
            (radius - feather, Color32::WHITE),
            (radius + feather, Color32::TRANSPARENT),
        ] {
            let uv = Pos2::new(
                (0.5 + unit.x * r / rect.width()).clamp(0., 1.),
                (0.5 + unit.y * r / rect.height()).clamp(0., 1.),
            );
            mesh.vertices.push(egui::epaint::Vertex {
                pos: rect.center() + unit * r,
                uv,
                color,
            });
        }
    }
    for i in 0..steps {
        let a = 1 + 2 * i;
        let b = 1 + 2 * ((i + 1) % steps);
        mesh.indices
            .extend_from_slice(&[0, a, b, a, a + 1, b, b, a + 1, b + 1]);
    }
    mesh
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn named_gg_families_have_channel_symbol_fallbacks() {
        let ctx = egui::Context::default();
        let mut fonts = FontDefinitions::default();
        crate::login_ui::install_fonts(&mut fonts);
        install_fallbacks(&mut fonts);
        fastframe_text::TextRendering::platform_default().apply_to(&mut fonts);
        ctx.set_fonts(fonts);
        let _ = crate::run_test_ui(&ctx,egui::RawInput::default(), |ui| {
            let id = egui::FontId::new(14., egui::FontFamily::Name("login-regular".into()));
            for c in ['｜', '─', '╭', '→', 'Δ'] {
                assert!(
                    ui.fonts_mut(|f| f.has_glyph(&id, c)),
                    "Missing UI glyph {c}"
                );
            }
        });
    }
    #[test]
    fn avatar_fringe_is_one_physical_pixel_at_each_density() {
        for ppp in [1., 1.5, 2.] {
            let rect = Rect::from_min_size(Pos2::ZERO, Vec2::splat(36.));
            let m = circle_mesh(TextureId::default(), rect, ppp);
            let inner = (m.vertices[1].pos - rect.center()).length();
            let outer = (m.vertices[2].pos - rect.center()).length();
            assert!(((outer - inner) * ppp - 1.).abs() < 0.001);
            assert_eq!(m.vertices[1].color.a(), 255);
            assert_eq!(m.vertices[2].color.a(), 0);
            assert!(m.is_valid());
        }
    }
}
