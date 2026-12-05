//! Explicit human-consented Linux screen capture adapters.
//!
//! Nothing here runs on application startup. The ScreenCast portal owns the
//! source chooser and can refuse or revoke access at any time. No arbitrary
//! /dev/video or desktop framebuffer probing is performed.

#[cfg(target_os = "linux")]
pub mod portal;
#[cfg(target_os = "linux")]
pub mod gst_pipewire;
#[cfg(target_os = "linux")]
pub mod worker;
