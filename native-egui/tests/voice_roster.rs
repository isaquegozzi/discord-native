//! Synthetic voice display regressions. No account, device, or external host.
use discord_native_egui::{
    model::{Guild, User, VoiceState},
    protocol::GatewayEvent as Event,
    roster,
    state::{AppState, VOICE_PARTICIPANT_LIMIT},
};
use serde_json::{Value, json};

fn state() -> AppState {
    let mut state = AppState::default();
    state.user = User {
        id: "1".into(),
        username: "Synthetic self".into(),
        ..Default::default()
    };
    let guild:Guild=serde_json::from_value(json!({"id":"10","name":"Synthetic guild","channels":[{"id":"103","type":2},{"id":"104","type":2},{"id":"100","type":0}]})).unwrap();
    state.apply_gateway(Event::GuildCreate(guild));
    state
}
fn voice(id: &str, channel: Option<&str>) -> VoiceState {
    serde_json::from_value(json!({"guild_id":"10","user_id":id,"channel_id":channel,"session_id":"synthetic-display-session","mute":false,"deaf":false})).unwrap()
}
fn supplement(data: Value) -> Event {
    Event::RosterSupplement(serde_json::from_str(&data.to_string()).unwrap())
}
fn member(data: Value) -> Event {
    Event::GuildMembers(roster::member_update(&data.to_string()).unwrap())
}

#[test]
fn names_arriving_after_voice_hydrate_without_losing_guild_nickname_or_flags() {
    let mut state = state();
    let mut v = voice("2", Some("103"));
    v.self_mute = Some(true);
    v.member = Some(serde_json::from_value(json!({"nick":"Synthetic nickname"})).unwrap());
    state.apply_gateway(Event::VoiceStateUpdate(v));
    assert!(
        state.voice_participants[0]
            .user
            .username
            .contains("indisponível")
    );
    state.apply_gateway(Event::SocialSnapshot(
        discord_native_egui::social::Snapshot {
            users: vec![User {
                id: "2".into(),
                username: "Synthetic peer".into(),
                global_name: Some("Global display".into()),
                ..Default::default()
            }],
            ..Default::default()
        },
    ));
    let p = &state.voice_participants[0];
    assert_eq!(p.user.username, "Synthetic peer");
    assert_eq!(p.nick.as_deref(), Some("Synthetic nickname"));
    assert_eq!(p.user.global_name.as_deref(), Some("Global display"));
    assert!(p.muted());
    state.select_channel("100".into());
    state.apply_gateway(member(
        json!({"guild_id":"10","user":{"id":"2","username":"Renamed synthetic peer"},"nick":null}),
    ));
    assert_eq!(
        state.voice_participants[0].user.username,
        "Renamed synthetic peer"
    );
    assert!(state.voice_participants[0].nick.is_none());
    assert!(state.voice_participants[0].muted());
}

#[test]
fn snapshot_has_both_participants_and_self_mute_deafen_are_distinct_from_server_flags() {
    let mut state = state();
    state.apply_gateway(supplement(json!({"users":[{"id":"2","username":"Synthetic A"},{"id":"3","username":"Synthetic B"}],"guilds":[{"id":"10","voice_states":[{"user_id":"2","channel_id":"103","mute":false,"deaf":false,"self_mute":true,"self_deaf":false,"session_id":"synthetic-not-a-pairing-key"},{"user_id":"3","channel_id":"103","mute":false,"deaf":false,"self_mute":false,"self_deaf":true}]}]})));
    assert_eq!(state.voice_participants.len(), 2);
    let a = &state.voice_participants[0];
    let b = &state.voice_participants[1];
    assert!(a.muted() && !a.deafened() && !a.mute && !a.deaf);
    assert!(b.muted() && b.deafened() && !b.deaf);
    assert_eq!(b.user.username, "Synthetic B");
    assert!(state.voice.is_none());
    let parsed:roster::Supplement=serde_json::from_str(&json!({"guilds":[{"id":"10","voice_states":[{"user_id":"2","channel_id":"103","session_id":"synthetic-secret"}]}]}).to_string()).unwrap();
    assert!(
        parsed.guilds.items[0].voice_states.items[0]
            .0
            .session_id
            .is_empty()
    );
    assert_eq!(
        parsed.guilds.items[0].voice_states.items[0].0.self_mute,
        None
    );
}

#[test]
fn late_supplement_cannot_resurrect_a_leave_or_undo_a_move_and_new_flags() {
    let mut state = state();
    state.apply_gateway(Event::VoiceStateUpdate(voice("2", None)));
    let mut moved = voice("3", Some("104"));
    moved.self_mute = Some(true);
    state.apply_gateway(Event::VoiceStateUpdate(moved));
    state.apply_gateway(supplement(json!({"guilds":[{"id":"10","voice_states":[{"user_id":"2","channel_id":"103"},{"user_id":"3","channel_id":"103","self_mute":false},{"user_id":"4","channel_id":"103"}]}]})));
    assert!(!state.voice_participants.iter().any(|p| p.user.id == "2"));
    let moved = state
        .voice_participants
        .iter()
        .find(|p| p.user.id == "3")
        .unwrap();
    assert_eq!(moved.channel_id, "104");
    assert!(moved.muted());
    assert!(state.voice_participants.iter().any(|p| p.user.id == "4"));
}

#[test]
fn mismatched_members_and_unknown_or_text_channels_do_not_invent_identity_or_membership() {
    let mut state = state();
    let mut v = voice("2", Some("103"));
    v.member = Some(
        serde_json::from_value(
            json!({"user":{"id":"3","username":"Wrong identity"},"nick":"Wrong nickname"}),
        )
        .unwrap(),
    );
    state.apply_gateway(Event::VoiceStateUpdate(v));
    assert_ne!(state.voice_participants[0].user.username, "Wrong identity");
    assert!(state.voice_participants[0].nick.is_none());
    state.apply_gateway(supplement(json!({"guilds":[{"id":"10","voice_states":[{"user_id":"3","channel_id":"100"},{"user_id":"4","channel_id":"unknown"}]},{"id":"99","voice_states":[{"user_id":"5","channel_id":"103"}]}]})));
    assert_eq!(state.voice_participants.len(), 1);
    state.apply_gateway(member(json!({"guild_id":"20","user":{"id":"2","username":"Wrong guild"},"nick":"Wrong guild nickname"})));
    assert!(state.voice_participants[0].nick.is_none());
}

#[test]
fn guild_members_hydrate_snapshot_without_becoming_a_persistent_guild_member_directory() {
    let mut state = state();
    let guild:Guild=serde_json::from_value(json!({"id":"10","name":"Synthetic guild","channels":[{"id":"103","type":2}],"voice_states":[{"user_id":"2","channel_id":"103"},{"user_id":"3","channel_id":"103"}],"members":[{"user":{"id":"2","username":"Synthetic A"},"nick":"Guild A"},{"user":{"id":"3","username":"Synthetic B"}}]})).unwrap();
    state.apply_gateway(Event::GuildCreate(guild));
    assert_eq!(state.voice_participants.len(), 2);
    assert_eq!(state.voice_participants[0].user.username, "Synthetic A");
    assert_eq!(state.voice_participants[0].nick.as_deref(), Some("Guild A"));
    assert!(state.guilds[0].members.is_empty());
    assert!(state.members.is_empty());
    state.apply_gateway(member(
        json!({"guild_id":"10","user_id":"2","nick":"Updated nickname"}),
    ));
    assert_eq!(
        state.voice_participants[0].nick.as_deref(),
        Some("Updated nickname")
    );
    let empty: Guild = serde_json::from_value(json!({"id":"10","voice_states":[]})).unwrap();
    state.apply_gateway(Event::GuildCreate(empty));
    assert!(state.voice_participants.is_empty());
}

#[test]
fn retention_reports_partial_and_keeps_fence_bounded_in_a_long_session() {
    let mut state = state();
    for i in 1..VOICE_PARTICIPANT_LIMIT + 20 {
        state.apply_gateway(Event::VoiceStateUpdate(voice(
            &format!("{}", i + 10),
            Some("103"),
        )));
    }
    assert_eq!(state.voice_participants.len(), VOICE_PARTICIPANT_LIMIT);
    assert_eq!(state.voice_roster_updates.len(), VOICE_PARTICIPANT_LIMIT);
    assert!(state.voice_supplement_blocked && state.voice_roster_incomplete);
    assert!(state.omission_warning().unwrap().contains("voz parcial"));
    state.apply_gateway(supplement(
        json!({"guilds":[{"id":"10","voice_states":[{"user_id":"99999","channel_id":"103"}]}]}),
    ));
    assert!(
        !state
            .voice_participants
            .iter()
            .any(|p| p.user.id == "99999")
    );
    state.apply_gateway(Event::Reconnecting);
    assert!(state.voice_participants.is_empty() && state.voice.is_none());
}

#[tokio::test]
async fn gateway_delivers_supplement_members_flags_and_bad_optional_metadata_without_pairing() {
    use discord_native_egui::{gateway::GatewayClient, rest::AuthSession};
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::{accept_async, tungstenite::Message as Ws};
    tokio::time::timeout(Duration::from_secs(5),async{
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url=format!("ws://{}/gateway",listener.local_addr().unwrap());let peer_url=url.clone();
        let server=tokio::spawn(async move{
            let (tcp,_)=listener.accept().await.unwrap();let mut ws=accept_async(tcp).await.unwrap();
            ws.send(Ws::Text(json!({"op":10,"d":{"heartbeat_interval":1000}}).to_string().into())).await.unwrap();
            while let Some(Ok(Ws::Text(text)))=ws.next().await {
                let data:Value=serde_json::from_str(&text).unwrap();
                if data["op"]==2 {break;}
                if data["op"]==1 {ws.send(Ws::Text(json!({"op":11,"d":data["d"]}).to_string().into())).await.unwrap();}
            }
            let dispatches=[
                ("READY",json!({"v":10,"user":{"id":"1","username":"Synthetic self"},"session_id":"synthetic-ready","resume_gateway_url":peer_url,"guilds":[{"id":"10","name":"Synthetic guild","channels":[{"id":"103","type":2},{"id":"100","type":0}]}],"private_channels":[]})),
                ("READY_SUPPLEMENTAL",json!({"guilds":[{"id":"10","voice_states":[{"user_id":"2","channel_id":"103","self_mute":true,"self_deaf":false},{"user_id":"3","channel_id":"103","self_mute":false,"self_deaf":true}]}]})),
                ("GUILD_MEMBER_UPDATE",json!({"guild_id":"10","user":{"id":"2","username":"Synthetic A"},"nick":"Guild nickname"})),
                ("GUILD_MEMBERS_CHUNK",json!({"guild_id":"10","members":[{"user":{"id":"3","username":"Synthetic B"}},null,{"user":{"id":"bad","username":null}}]})),
                ("GUILD_MEMBER_UPDATE",json!({"guild_id":[],"user":7})),
                ("MESSAGE_CREATE",json!({"id":"900","channel_id":"100","author":{"id":"2","username":"Synthetic A"},"content":"Synthetic message","timestamp":"2026-10-16T00:00:00Z"})),
            ];
            for (index,(name,data)) in dispatches.into_iter().enumerate(){ws.send(Ws::Text(json!({"op":0,"t":name,"s":index+1,"d":data}).to_string().into())).await.unwrap();}
            while let Some(Ok(frame))=ws.next().await {match frame {
                Ws::Text(text)=>{let data:Value=serde_json::from_str(&text).unwrap();if data["op"]==1{ws.send(Ws::Text(json!({"op":11,"d":data["d"]}).to_string().into())).await.unwrap();}},
                Ws::Close(_)=>break,_=>{}
            }}
        });
        let mut handle=GatewayClient::connect_from_url(&url,AuthSession::new("synthetic-roster-token").unwrap(),0).await.unwrap();
        let mut state=AppState::default();let mut partial=0;
        loop {
            let event=handle.next_event().await.unwrap();assert!(!matches!(event,Event::Reconnecting));
            let done=matches!(&event,Event::MessageCreate(m)if m.id=="900");
            if matches!(event,Event::SocialPartial){partial+=1;}
            state.apply_gateway(event);if done {break;}
        }
        assert_eq!(state.voice_participants.len(),2);assert_eq!(partial,1);
        assert!(state.voice_participants[0].muted());assert!(state.voice_participants[1].deafened());
        assert_eq!(state.voice_participants[0].nick.as_deref(),Some("Guild nickname"));
        assert_eq!(state.voice_participants[1].user.username,"Synthetic B");
        assert!(state.voice.is_none());assert!(state.voice_roster_incomplete);
        handle.shutdown().await.unwrap();server.await.unwrap();
    }).await.unwrap();
}
