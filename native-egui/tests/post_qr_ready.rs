//! Synthetic READY resources only; no credentials, official servers or hardware.
use discord_native_egui::{
    presentation,
    protocol::{GatewayEvent, MAX_CHANNELS, parse_live_ready},
    state::AppState,
};

#[path = "support/post_qr.rs"]
mod fixture;
use fixture::large_ready;
#[test]
fn large_ready_with_null_resources_and_nested_properties_opens_authenticated_view() {
    let frame = large_ready("ws://127.0.0.1:12345/gateway");
    assert!(frame.len() > 8 * 1024 * 1024);
    // Drop the generator tree before parsing; real transport tests send the exact frame.
    let value: serde_json::Value = serde_json::from_str(&frame).unwrap();
    let ready = parse_live_ready(&value["d"].to_string()).unwrap();
    assert_eq!(ready.guilds.len(), 80);
    assert_eq!(ready.guilds[0].name, "Synthetic guild 0");
    assert_eq!(ready.guilds[0].channels.len(), 2);
    assert_eq!(
        ready.guilds[0].channels[0].guild_id.as_deref(),
        Some("100000000000000000")
    );
    assert_eq!(ready.guilds[0].channels[0].position, 0);
    assert!(ready.guilds[0].channels[1].parent_id.is_none());
    assert_eq!(ready.private_channels.len(), 2);
    assert_eq!(ready.private_channels[0].name, "Peer display");
    let mut state = AppState::default();
    assert!(!presentation::authenticated_view(false, &state));
    state.apply_gateway(GatewayEvent::Ready(ready));
    assert!(presentation::authenticated_view(false, &state));
    assert!(state.retained_channel_count() <= MAX_CHANNELS);
    assert!(
        !serde_json::to_string(&state.guilds)
            .unwrap()
            .contains("unknown_navigation_payload")
    );
}

#[test]
fn resource_fallback_cannot_hide_bad_session_identity_or_malformed_json() {
    for data in [
        r#"{"v":10,"guilds":[],"session_id":"s","resume_gateway_url":"ws://127.0.0.1/"}"#,
        r#"{"v":10,"user":{"id":"1","username":"fixture"},"session_id":null,"resume_gateway_url":"ws://127.0.0.1/"}"#,
        r#"{"v":10,"user":{"id":"1","username":"fixture"},"session_id":"s","resume_gateway_url":"ws://127.0.0.1/""#,
    ] {
        assert!(parse_live_ready(data).is_err());
    }
}

#[test]
fn nested_properties_are_not_overwritten_by_later_null_navigation_fields() {
    let data = r#"{"v":10,"user":{"id":"1","username":"fixture"},"session_id":"s","resume_gateway_url":"ws://127.0.0.1/","guilds":[{"properties":{"name":"nested","channels":[{"id":"2","type":0}]},"id":"3","name":null,"channels":null}]}"#;
    let ready = parse_live_ready(data).unwrap();
    assert_eq!(ready.guilds[0].name, "nested");
    assert_eq!(ready.guilds[0].channels.len(), 1);
    assert_eq!(ready.guilds[0].channels[0].guild_id.as_deref(), Some("3"));
}
