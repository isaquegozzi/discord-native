//! Independently authored backend policy. Winit frame callbacks pace Wayland;
//! waiting for presentation inside swap would starve compositor ping handling.
pub(super) const fn wait_for_vsync(requested: bool, wayland: bool) -> bool {
    requested && !wayland
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hidden_wayland_never_waits_for_presentation_and_other_backends_keep_their_setting() {
        assert!(!wait_for_vsync(true, true));
        assert!(!wait_for_vsync(false, true));
        assert!(wait_for_vsync(true, false));
        assert!(!wait_for_vsync(false, false));
    }
}
