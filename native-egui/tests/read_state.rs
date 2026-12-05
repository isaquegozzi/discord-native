//! Synthetic receive-only fixtures; no credentials, account or devices.
use discord_native_egui::{protocol::{GatewayEvent as E, parse_live_ready}, read_state::{Ack, ENTRY_LIMIT, ReadState, Received, Snapshot}, state::AppState};
use serde_json::{Value, json};

fn snapshot(v:Value)->Snapshot {serde_json::from_str(&v.to_string()).unwrap()}
fn ready(account:&str,reading:Value)->AppState {
    let raw=json!({"v":10,"user":{"id":account,"username":"Synthetic self"},"session_id":"synthetic-session","resume_gateway_url":"wss://gateway.discord.gg/",
        "private_channels":[{"id":"100","type":1,"last_message_id":"300"}],
        "read_state":reading});
    let mut state=AppState::default();state.apply_gateway(E::Ready(parse_live_ready(&raw.to_string()).unwrap()));state
}
fn ack(v:Value)->Ack {serde_json::from_str(&v.to_string()).unwrap()}
fn observed(s:&AppState)->Received{s.channel_reading(&s.private_channels[0])}

#[test]
fn ready_positive_zero_and_missing_are_different_and_navigation_never_acks() {
    let mut s=ready("1",json!({"partial":false,"entries":[{"id":"100","mention_count":3,"last_message_id":"200"}]}));
    assert_eq!(observed(&s),Received{cursor:Some(200),mentions:Some(3)});
    assert!(observed(&s).activity_after(Some("300")));
    s.select_channel("100".into());assert_eq!(observed(&s).mentions,Some(3));
    s.apply_gateway(E::ReadAck(ack(json!({"channel_id":"100","message_id":"300","mention_count":0}))));
    assert_eq!(observed(&s),Received{cursor:Some(300),mentions:Some(0)});
    s.apply_gateway(E::ReadAck(ack(json!({"channel_id":"100","message_id":"300"}))));
    assert_eq!(observed(&s).mentions,None);
    assert!(!observed(&s).activity_after(Some("300")));
}

#[test]
fn absent_malformed_and_nonchannel_metadata_do_not_fabricate_zero_or_break_ready() {
    for reading in [Value::Null,json!(12),json!({"entries":null}),json!({"entries":[{"id":"100","read_state_type":1,"badge_count":88,"last_acked_id":"200"}]}),json!({"entries":[{"id":"100","read_state_type":null,"mention_count":9}]})] {
        let s=ready("1",reading);assert!(s.locally_authenticated);assert_eq!(observed(&s),Received::default());
    }
    let s=ready("1",json!({"entries":[{"id":"100","mention_count":-1,"last_message_id":123}]}));
    assert_eq!(observed(&s),Received::default());
    let s=ready("1",json!({"entries":[{"id":"100","mention_count":0,"last_message_id":"0"}]}));
    assert_eq!(observed(&s),Received{cursor:None,mentions:Some(0)});
}

#[test]
fn duplicate_channels_and_truncated_arrays_fail_closed_without_selecting_a_winner() {
    let s=ready("1",json!({"entries":[{"id":"100","mention_count":8},{"id":"100","mention_count":0},{"id":"100","mention_count":4}]}));
    assert_eq!(observed(&s),Received::default());assert!(s.reading.partial);
    let entries=(1..=ENTRY_LIMIT+1).map(|id|json!({"id":id.to_string(),"mention_count":7})).collect::<Vec<_>>();
    let s=ready("1",json!({"entries":entries}));assert!(s.reading.is_empty());assert!(s.reading.partial);
}

#[test]
fn fresh_ready_same_or_different_account_never_merges_old_partial_data() {
    let mut r=ReadState::default();r.reset("1",snapshot(json!({"partial":false,"entries":[{"id":"100","mention_count":8}]})));
    assert_eq!(r.get("1","100").mentions,Some(8));assert_eq!(r.get("2","100"),Received::default());
    r.reset("1",snapshot(json!({"partial":true,"entries":[]})));assert_eq!(r.get("1","100"),Received::default());
    r.reset("2",snapshot(json!({"entries":[{"id":"100","mention_count":1}]})));
    r.ack("1",ack(json!({"channel_id":"100","mention_count":99})));assert_eq!(r.get("2","100").mentions,Some(1));
}

#[test]
fn reconnect_resume_and_replay_cannot_restore_pre_disconnect_observations() {
    let mut s=ready("1",json!({"entries":[{"id":"100","mention_count":2}]}));
    s.apply_gateway(E::Reconnecting);assert_eq!(observed(&s),Received::default());
    s.apply_gateway(E::ReadAck(ack(json!({"channel_id":"100","mention_count":4}))));
    s.apply_gateway(E::Resumed);assert_eq!(observed(&s),Received::default());
    s.apply_gateway(E::ReadAck(ack(json!({"channel_id":"100","message_id":"250","mention_count":0}))));
    assert_eq!(observed(&s).mentions,Some(0));assert!(observed(&s).activity_after(Some("300")));
}

#[test]
fn received_manual_cursor_may_move_back_and_duplicate_ack_is_idempotent() {
    let mut s=ready("1",json!({"entries":[{"id":"100","last_message_id":"300","mention_count":0}]}));
    let a=ack(json!({"channel_id":"100","message_id":"200","mention_count":2,"manual":true,"version":1}));
    s.apply_gateway(E::ReadAck(a.clone()));s.apply_gateway(E::ReadAck(a));
    assert_eq!(observed(&s),Received{cursor:Some(200),mentions:Some(2)});
    assert_eq!(s.reading.len(),1);
}

#[test]
fn delete_and_invalidated_metadata_discard_received_state() {
    let mut s=ready("1",json!({"entries":[{"id":"100","mention_count":4}]}));
    s.apply_gateway(E::ReadInvalidated);assert_eq!(observed(&s),Received::default());
    s.apply_gateway(E::ReadAck(ack(json!({"channel_id":"100","mention_count":4}))));
    s.apply_gateway(E::ChannelDelete(discord_native_egui::protocol::ResourceId{id:"100".into()}));
    assert_eq!(s.reading.get("1","100"),Received::default());
    s.apply_gateway(E::ReadAck(ack(json!({"channel_id":"100","mention_count":9}))));
    assert_eq!(s.reading.get("1","100"),Received::default());
}

#[test]
fn revoked_channel_stays_fenced_until_new_ready_even_after_resume() {
    let mut r=ReadState::default();
    let original=json!({"entries":[{"id":"100","mention_count":3}]});
    r.reset("1",snapshot(original.clone()));
    assert_eq!(r.get("1","100").mentions,Some(3));
    r.remove("100");
    r.ack("1",ack(json!({"channel_id":"100","mention_count":8})));
    r.reconnect();r.resumed();
    r.ack("1",ack(json!({"channel_id":"100","mention_count":9})));
    assert_eq!(r.get("1","100"),Received::default());
    r.reset("1",snapshot(original));
    assert_eq!(r.get("1","100").mentions,Some(3));
}

#[test]
fn malformed_ack_sanitizes_fields_and_invalid_identity_never_admits_state() {
    let mut r=ReadState::default();r.reset("0",snapshot(json!({"entries":[{"id":"100","mention_count":4}]})));assert!(r.is_empty());
    r.reset("1",snapshot(json!({"entries":[]})));
    for i in 1..=ENTRY_LIMIT+10 {r.ack("1",ack(json!({"channel_id":i.to_string(),"mention_count":2})));}
    assert_eq!(r.len(),ENTRY_LIMIT);
    r.ack("1",ack(json!({"channel_id":"1","mention_count":"bad","message_id":null})));assert_eq!(r.get("1","1"),Received::default());
    r.ack("1",ack(json!({"channel_id":"not-an-id","mention_count":5})));assert!(r.is_empty());
}
