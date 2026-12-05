//! Candidate integration tests. Run after the shared source writer releases.
use discord_native_egui::{
    message_actions::MessageSnapshot,
    model::{Channel, Message},
    protocol::GatewayEvent,
    state::AppState,
};
use serde_json::{Value, json};
fn wire() -> Value {
    json!({"id":"200","channel_id":"100","type":0,"author":{"id":"1","username":"Fixture"},"content":"source","attachments":[]})
}
fn forwarded() -> Message {
    let mut value = wire();
    value["id"] = json!("300");
    value["content"] = json!("");
    value["message_reference"] = json!({"type":1,"channel_id":"100","message_id":"200"});
    value["message_snapshots"] = json!([{"message":{"type":0,"content":"original snapshot","timestamp":"2026-10-18T00:00:00Z"}}]);
    serde_json::from_value(value).unwrap()
}
fn state() -> AppState {
    let mut state = AppState::default();
    state.user.id = "1".into();
    state.locally_authenticated = true;
    state.permissions_suspended = false;
    state.private_channels.push(Channel {
        id: "100".into(),
        kind: 1,
        ..Default::default()
    });
    state.select_channel("100".into());
    state
}
#[test]
fn eligibility_needs_explicit_type_and_rejects_bound_entities() {
    for kind in [0, 19, 20, 23] {
        let mut v = wire();
        v["type"] = json!(kind);
        let m: Message = serde_json::from_value(v).unwrap();
        assert!(m.interaction.forwardable());
    }
    for kind in [1, 3, 6, 46, 255] {
        let mut v = wire();
        v["type"] = json!(kind);
        let m: Message = serde_json::from_value(v).unwrap();
        assert!(!m.interaction.forwardable());
    }
    let mut missing = wire();
    missing.as_object_mut().unwrap().remove("type");
    let m: Message = serde_json::from_value(missing).unwrap();
    assert!(!m.interaction.forwardable());
    for key in ["poll", "call", "activity"] {
        let mut v = wire();
        v[key] = json!({});
        let m: Message = serde_json::from_value(v).unwrap();
        assert!(!m.interaction.forwardable());
        let mut v = wire();
        v[key] = Value::Null;
        let m: Message = serde_json::from_value(v).unwrap();
        assert!(m.interaction.forwardable());
    }
}
#[test]
fn snapshots_round_trip_without_fabricating_author_and_reject_multiple_or_large_inputs() {
    let message = forwarded();
    let value = serde_json::to_value(&message).unwrap();
    assert_eq!(
        value["message_snapshots"][0]["message"]["content"],
        "original snapshot"
    );
    assert!(
        value["message_snapshots"][0]["message"]
            .get("author")
            .is_none()
    );
    let again: Message = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(message, again);
    assert!(message.interaction.retained_bytes() >= "original snapshot".len());
    let mut bad = value.clone();
    let repeated = bad["message_snapshots"][0].clone();
    bad["message_snapshots"]
        .as_array_mut()
        .unwrap()
        .push(repeated);
    assert!(serde_json::from_value::<Message>(bad).is_err());
    let mut bad = value;
    bad["message_snapshots"][0]["message"]["content"] = json!("x".repeat(16_385));
    assert!(serde_json::from_value::<Message>(bad).is_err());
}
#[test]
fn source_edits_disable_forward_until_complete_refresh_and_do_not_mutate_snapshot() {
    let mut state = state();
    let original: Message = serde_json::from_value(wire()).unwrap();
    assert!(state.push_message(original));
    assert!(state.push_message(forwarded()));
    let update = serde_json::from_value(
        json!({"id":"200","channel_id":"100","content":"edited after forward"}),
    )
    .unwrap();
    state.apply_gateway(GatewayEvent::MessageUpdate(update));
    let original = state.messages.iter().find(|m| m.id == "200").unwrap();
    assert!(!original.interaction.forwardable());
    let forward = state.messages.iter().find(|m| m.id == "300").unwrap();
    assert_eq!(
        forward.interaction.message_snapshots[0].message.content,
        "original snapshot"
    );
}
#[test]
fn programmatic_snapshot_data_also_obeys_admission_caps() {
    let mut state = state();
    let mut invalid = forwarded();
    let extra = invalid.interaction.message_snapshots[0].clone();
    invalid.interaction.message_snapshots.push(extra);
    assert!(!state.push_message(invalid));
    let mut invalid = forwarded();
    invalid.interaction.message_snapshots[0].message.content = "x".repeat(16_385);
    assert!(!state.push_message(invalid));
    let mut invalid = forwarded();
    let mut attachment: discord_native_egui::model::Attachment = serde_json::from_value(
        json!({"id":"900","filename":"fixture.bin","size":1,"url":"https://cdn.discordapp.com/a"}),
    )
    .unwrap();
    attachment.url = "x".repeat(49 * 1024);
    invalid.interaction.message_snapshots[0]
        .message
        .attachments
        .push(attachment);
    assert!(!state.push_message(invalid));
    assert!(state.messages.is_empty());
}
#[test]
fn snapshot_debug_redacts_contents() {
    let message = forwarded();
    let snapshot: MessageSnapshot = message.interaction.message_snapshots[0].clone();
    assert!(!format!("{snapshot:?}").contains("original snapshot"));
}
