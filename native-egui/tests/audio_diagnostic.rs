// Include the sidecar without requiring another contributor to edit lib.rs.
// Tests in the module use only a mock backend; no test invokes Diagnostic::start.
pub use discord_native_egui::voice;
#[path = "../src/audio_diagnostic.rs"]
#[allow(dead_code)] // Hardware entry points are type-checked, never invoked by tests.
mod audio_diagnostic;
