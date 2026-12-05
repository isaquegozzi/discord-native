//! Offline-only GTK launch probe using exactly the production launcher source.
//! No account connection or human challenge; the helper loads a literal fixture.
use discord_native_egui::{captcha_protocol, remote_auth};
#[path = "../src/captcha.rs"]
mod captcha;
#[tokio::main]
async fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let expect_display_error = args.as_slice() == ["--expect-display-error"];
    if !args.is_empty() && !expect_display_error {
        std::process::exit(2);
    }
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("discord-captcha-helper");
    let challenge = captcha::Challenge::parse(&serde_json::json!({"captcha_service":"hcaptcha","captcha_sitekey":"synthetic-sitekey","captcha_rqdata":"synthetic-rqdata"})).unwrap();
    let launcher = captcha::Launcher::loopback_fixture(path);
    match tokio::time::timeout(
        std::time::Duration::from_secs(20),
        launcher.solve(&challenge),
    )
    .await
    {
        Ok(Err(remote_auth::AuthError::CaptchaHelperFailure(
            captcha_protocol::HelperFailure::Display,
        ))) if expect_display_error => {
            println!("CAPTCHA_LAUNCHER_DISPLAY_ERROR_OK");
        }
        Ok(Ok(proof)) if !expect_display_error && proof.as_str() == "synthetic-offline-proof" => {
            println!("CAPTCHA_LAUNCHER_OFFLINE_OK")
        }
        Ok(Err(error)) => {
            eprintln!("CAPTCHA_LAUNCHER_OFFLINE_FAILED: {error}");
            std::process::exit(2);
        }
        _ => {
            eprintln!("CAPTCHA_LAUNCHER_OFFLINE_FAILED: timeout_or_invalid_fixture");
            std::process::exit(2);
        }
    }
}
