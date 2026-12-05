//! Pure schema coverage: no account token, live permit or external network.
use discord_native_egui::{
    model::Guild,
    protocol::{MAX_CHANNELS, MAX_GUILDS, Ready},
};
use serde_json::{Value, json};

fn ready(guild_count: usize, channels_each: usize, dm_count: usize) -> Value {
    json!({"v":10,"user":{"id":"1","username":"fixture","avatar":"hash"},
        "session_id":"fixture-session","resume_gateway_url":"ws://127.0.0.1:9000/gateway",
        "guilds":(0..guild_count).map(|i|json!({"id":(100+i).to_string(),"name":format!("guild-{i}"),
            "channels":(0..channels_each).map(|j|json!({"id":(1000+i*channels_each+j).to_string(),"type":0,"name":"general"})).collect::<Vec<_>>(),
            "unknown":{"nested":[{"secret":"must-not-survive"}]}})).collect::<Vec<_>>(),
        "private_channels":(0..dm_count).map(|i|json!({"id":(9000+i).to_string(),"type":1,"name":null,
            "recipients":[{"id":"2","username":"peer","global_name":"Peer","avatar":null}]})).collect::<Vec<_>>(),
        "unknown_account_metadata":{"deep":[{"credential":"must-not-survive"}]}})
}

#[test]
fn sixty_full_guilds_dm_recipients_and_unknown_fields() {
    let parsed: Ready =
        serde_json::from_slice(&serde_json::to_vec(&ready(60, 4, 1)).unwrap()).unwrap();
    assert_eq!(parsed.guilds.len(), 60);
    assert_eq!(
        parsed
            .guilds
            .iter()
            .map(|g| g.channels.len())
            .sum::<usize>(),
        240
    );
    assert_eq!(
        parsed.guilds[0].channels[0].guild_id.as_deref(),
        Some("100")
    );
    assert_eq!(parsed.private_channels[0].name, "");
    assert_eq!(
        parsed.private_channels[0].recipients[0]
            .global_name
            .as_deref(),
        Some("Peer")
    );
    let serialized = serde_json::to_string(&parsed).unwrap();
    assert!(!serialized.contains("must-not-survive"));
    assert!(!serialized.contains("unknown_account_metadata"));
}

#[test]
fn unavailable_partial_guilds_and_missing_optional_fields() {
    let guild: Guild =
        serde_json::from_str(r#"{"id":"2","unavailable":true,"extra":{"members":[]}}"#).unwrap();
    assert!(guild.unavailable);
    assert!(guild.name.is_empty());
    assert!(guild.channels.is_empty());
    let parsed: Ready = serde_json::from_value(json!({"v":10,"user":{"id":"1","username":"fixture"},
        "guilds":[{"id":"2","unavailable":true}],"session_id":"s","resume_gateway_url":"ws://127.0.0.1:9000/"})).unwrap();
    assert!(parsed.private_channels.is_empty());
    assert!(parsed.user.avatar.is_none());
}

#[test]
fn aggregate_channel_and_guild_limits_truncate_with_numeric_counts() {
    let within: Ready = serde_json::from_value(ready(MAX_GUILDS, 40, 0)).unwrap();
    assert_eq!(within.omitted_guilds, 0);
    assert_eq!(within.omitted_channels, 0);
    let over: Ready = serde_json::from_value(ready(MAX_GUILDS + 1, 40, 1)).unwrap();
    assert_eq!(over.guilds.len(), MAX_GUILDS);
    assert_eq!(
        over.guilds.iter().map(|g| g.channels.len()).sum::<usize>(),
        MAX_CHANNELS
    );
    assert_eq!(over.omitted_guilds, 1);
    assert_eq!(over.omitted_channels, 41);
    assert!(over.private_channels.is_empty());
    let dms: Ready = serde_json::from_value(ready(0, 0, MAX_CHANNELS + 1)).unwrap();
    assert_eq!(dms.private_channels.len(), MAX_CHANNELS);
    assert_eq!(dms.omitted_channels, 1);
    // Budgets work when DMs precede guilds in the JSON stream too.
    let stream = format!(
        r#"{{"private_channels":{},"guilds":{},"v":10,"user":{{"id":"1","username":"fixture"}},"session_id":"s","resume_gateway_url":"ws://127.0.0.1:9000/"}}"#,
        ready(0, 0, 1)["private_channels"],
        ready(MAX_GUILDS, 40, 0)["guilds"]
    );
    let dms_first: Ready = serde_json::from_str(&stream).unwrap();
    assert_eq!(dms_first.private_channels.len(), 1);
    assert_eq!(dms_first.omitted_channels, 1);
    assert_eq!(dms_first.guilds.last().unwrap().omitted_channels, 1);
    // This was rejected at Stage 4's strict 256-channel cap.
    let expanded: Ready = serde_json::from_value(ready(64, 4, 1)).unwrap();
    assert_eq!(expanded.omitted_channels, 0);
}

#[test]
fn duplicate_fields_cannot_bypass_shared_budget() {
    let duplicate = r#"{"v":10,"user":{"id":"1","username":"fixture"},"guilds":[],"guilds":[],"session_id":"s","resume_gateway_url":"ws://127.0.0.1:9000/"}"#;
    assert!(serde_json::from_str::<Ready>(duplicate).is_err());
}
