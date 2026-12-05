//! Synthetic protocol/display cases only. No account, device, or live traffic.
use discord_native_egui::{
    member_list::{MemberList, Subscription, Update, subscription_payload},
    protocol::{self, GatewayEvent as E},
    read_state::Received,
    social::{self, Status},
    state::AppState,
};
use serde_json::{Value, json};

fn ready(mut extra: Value) -> AppState {
    let mut wire = json!({"v":10,"user":{"id":"1","username":"Self"},"session_id":"synthetic-local",
        "resume_gateway_url":"wss://gateway.discord.gg/","guilds":[{"id":"10","owner_id":"1","channels":[{"id":"100","type":0}]}],
        "private_channels":[{"id":"200","type":1,"last_message_id":"300"}]});
    wire.as_object_mut()
        .unwrap()
        .append(extra.as_object_mut().unwrap());
    let mut state = AppState::default();
    state.apply_gateway(E::Ready(
        protocol::parse_live_ready(&wire.to_string()).unwrap(),
    ));
    state
}
fn update(ops: Value) -> Update {
    serde_json::from_str(
        &json!({"guild_id":"10","id":"everyone","member_count":2,"online_count":1,
        "groups":[{"id":"online","count":1},{"id":"offline","count":1}],"ops":ops})
        .to_string(),
    )
    .unwrap()
}
fn member(id: &str, status: Option<&str>) -> Value {
    let mut row = json!({"member":{"user":{"id":id,"username":format!("User {id}")},"roles":[]}});
    if let Some(status) = status {
        row["member"]["presence"] = json!({"user":{"id":id},"status":status});
    }
    row
}
fn full() -> Update {
    update(json!([{"op":"SYNC","range":[0,99],"items":[
    {"group":{"id":"online","count":1}},member("2",Some("idle")),
    {"group":{"id":"offline","count":1}},member("3",None)]}]))
}

#[test]
fn unversioned_read_states_populate_real_counts_and_unread_markers() {
    let state =
        ready(json!({"read_state":[{"id":"200","last_message_id":"250","mention_count":187}]}));
    assert_eq!(
        state.channel_reading(&state.private_channels[0]),
        Received {
            cursor: Some(250),
            mentions: Some(187)
        }
    );
    assert!(
        state
            .channel_reading(&state.private_channels[0])
            .activity_after(Some("300"))
    );
    assert!(!state.reading.partial);
}
#[test]
fn own_status_comes_from_received_sessions_and_resets_on_disconnect() {
    for (wire, expected) in [
        ("online", Status::Online),
        ("idle", Status::Idle),
        ("dnd", Status::Dnd),
        ("offline", Status::Offline),
        ("invisible", Status::Invisible),
    ] {
        let mut s = ready(
            json!({"sessions":[{"session_id":"another","status":"online"},{"session_id":"all","status":wire}]}),
        );
        assert_eq!(s.display_status(None, "1"), expected);
        s.apply_gateway(E::Reconnecting);
        assert_eq!(s.display_status(None, "1"), Status::Unknown);
    }
    assert_eq!(ready(json!({})).display_status(None, "1"), Status::Unknown);
}
#[test]
fn incomplete_and_ambiguous_session_lists_never_invent_online() {
    let sessions: social::List<social::SessionPresence, 16> = serde_json::from_str(
        r#"[{"session_id":"a","status":"online"},{"session_id":"b","status":"dnd"}]"#,
    )
    .unwrap();
    assert_eq!(social::session_status(&sessions, None), Status::Unknown);
    assert_eq!(social::session_status(&sessions, Some("b")), Status::Dnd);
    let sessions: social::List<social::SessionPresence, 16> =
        serde_json::from_str(r#"[{"session_id":"all","status":"online"},false]"#).unwrap();
    assert_eq!(social::session_status(&sessions, None), Status::Unknown);
}
#[test]
fn explicit_complete_friend_snapshot_distinguishes_offline_from_unreceived() {
    let relationships =
        json!([{"id":"2","type":1,"user":{"id":"2","username":"Friend"}},{"id":"3","type":1}]);
    let s =
        ready(json!({"relationships":relationships,"presences":[{"user_id":"2","status":"dnd"}]}));
    assert_eq!(s.social.presence("2"), Status::Dnd);
    assert_eq!(s.social.presence("3"), Status::Offline);
    assert_eq!(s.social.presence("4"), Status::Unknown);
    let s = ready(json!({"relationships":[{"id":"3","type":1}]}));
    assert_eq!(s.social.presence("3"), Status::Unknown);
    let s = ready(json!({"relationships":[{"id":"3","type":1}],"presences":[false]}));
    assert_eq!(s.social.presence("3"), Status::Unknown);
    let s = ready(json!({"relationships":[{"id":"3","type":1}],"presences":[{"status":"online"}]}));
    assert_eq!(s.social.presence("3"), Status::Unknown);
}
#[test]
fn positional_startup_presences_and_members_are_hydrated_without_cross_guild_leak() {
    let s = ready(
        json!({"merged_presences":{"guilds":[[{"user_id":"2","status":"online"}]]},
        "merged_members":[[{"user":{"id":"2","username":"Hydrated"},"roles":[]}]]}),
    );
    assert_eq!(s.social.guild_presence("10", "2"), Status::Online);
    assert_eq!(s.social.presence("2"), Status::Unknown);
    assert_eq!(s.social.guild_presence("11", "2"), Status::Unknown);
    assert_eq!(s.social.user("2").unwrap().username, "Hydrated");
    assert!(s.directory.get("10", "2").is_some());
}
#[test]
fn malformed_positional_slot_keeps_later_guild_identity() {
    let s = ready(
        json!({"guilds":[{"id":"10"},{"id":"11"}],"merged_presences":{"guilds":[false,[{"user_id":"2","status":"dnd"}]]}}),
    );
    assert_eq!(s.social.guild_presence("10", "2"), Status::Unknown);
    assert_eq!(s.social.guild_presence("11", "2"), Status::Dnd);
}
#[test]
fn member_list_includes_explicit_offline_group_and_all_small_guild_members() {
    let mut list = MemberList::default();
    list.apply(full());
    assert!(list.complete());
    assert_eq!(list.ids(), vec!["2", "3"]);
    let statuses = list
        .members()
        .map(|(_, p)| p.unwrap().status)
        .collect::<Vec<_>>();
    assert_eq!(statuses, vec![Status::Idle, Status::Offline]);
}
#[test]
fn malformed_member_slot_does_not_shift_offline_boundary() {
    let mut list = MemberList::default();
    list.apply(update(
        json!([{"op":"SYNC","range":[0,99],"items":[{"group":{"id":"online","count":1}},false,
        {"group":{"id":"offline","count":1}},member("3",None)]}]),
    ));
    assert!(!list.complete());
    assert_eq!(list.ids(), vec!["3"]);
    assert_eq!(
        list.members().next().unwrap().1.unwrap().status,
        Status::Offline
    );
}
#[test]
fn invalid_group_coverage_never_turns_missing_presence_into_offline() {
    let mut data = full();
    data.groups.items[1].count = 5;
    let mut list = MemberList::default();
    list.apply(data);
    assert!(!list.complete());
    assert!(list.members().nth(1).unwrap().1.is_none());
}
#[test]
fn ordered_insert_update_delete_and_invalidate_keep_sparse_rows_correct() {
    let mut list = MemberList::default();
    list.apply(full());
    list.apply(update(
        json!([{"op":"UPDATE","index":1,"item":member("2",Some("dnd"))}]),
    ));
    assert_eq!(
        list.members().next().unwrap().1.unwrap().status,
        Status::Dnd
    );
    list.apply(update(json!([{"op":"DELETE","index":1},{"op":"INSERT","index":1,"item":member("4",Some("online"))}])));
    assert_eq!(list.ids(), vec!["4", "3"]);
    assert!(list.complete());
    list.apply(update(json!([{"op":"INVALIDATE","range":[2,3]}])));
    assert_eq!(list.ids(), vec!["4"]);
    assert!(!list.complete());
    list.apply(update(json!([{"op":"FUTURE_OPERATION"}])));
    assert!(list.ids().is_empty());
}
#[test]
fn display_member_list_never_grants_permissions_or_voice_membership() {
    let mut s = ready(json!({}));
    s.select_channel("100".into());
    let permissions = s.guilds[0].access.member.clone();
    s.apply_gateway(E::MemberList(full()));
    assert_eq!(s.member_list.ids(), vec!["2", "3"]);
    assert_eq!(s.social.guild_presence("10", "3"), Status::Offline);
    assert_eq!(s.guilds[0].access.member, permissions);
    assert!(s.voice_participants.is_empty());
    assert!(s.voice.is_none());
    let mut unavailable = ready(json!({}));
    unavailable.select_channel("100".into());
    unavailable.apply_gateway(E::MemberList(full()));
    unavailable.apply_gateway(E::GuildCreate(discord_native_egui::model::Guild {
        id: "10".into(),
        unavailable: true,
        ..Default::default()
    }));
    assert!(!unavailable.member_list.received);
    s.select_channel("200".into());
    assert!(!s.member_list.received);
    s.apply_gateway(E::MemberList(full()));
    assert!(!s.member_list.received);
}
#[test]
fn subscription_changes_replace_previous_viewport_and_never_request_unbounded_members() {
    let first = Subscription {
        guild: "10".into(),
        channel: "100".into(),
        limit: 100,
    };
    let next = Subscription {
        guild: "11".into(),
        channel: "101".into(),
        limit: 500,
    };
    assert!(first.valid());
    assert!(next.valid());
    let payload = subscription_payload(Some(&first), Some(&next));
    assert_eq!(payload["subscriptions"]["10"]["channels"], json!({}));
    assert_eq!(
        payload["subscriptions"]["11"]["channels"]["101"],
        json!([[0, 499]])
    );
    assert!(payload.to_string().find("query").is_none());
    assert!(
        !Subscription {
            limit: 0,
            ..first.clone()
        }
        .valid()
    );
    assert!(
        !Subscription {
            limit: 501,
            ..first.clone()
        }
        .valid()
    );
    assert_eq!(
        subscription_payload(Some(&first), None)["subscriptions"]["10"]["channels"],
        json!({})
    );
}
#[test]
fn live_dm_count_advances_once_and_acks_remain_authoritative() {
    let mut s =
        ready(json!({"read_state":[{"id":"200","last_message_id":"250","mention_count":3}]}));
    let notice = || {
        serde_json::from_str(
            &json!({"id":"301","channel_id":"200","author":{"id":"2"}}).to_string(),
        )
        .unwrap()
    };
    s.apply_gateway(E::MessageNotice(notice()));
    s.apply_gateway(E::MessageNotice(notice()));
    assert_eq!(s.channel_reading(&s.private_channels[0]).mentions, Some(4));
    s.apply_gateway(E::ReadAck(
        serde_json::from_str(r#"{"channel_id":"200","message_id":"301","mention_count":0}"#)
            .unwrap(),
    ));
    assert_eq!(s.channel_reading(&s.private_channels[0]).mentions, Some(0));
    assert!(
        !s.channel_reading(&s.private_channels[0])
            .activity_after(Some("301"))
    );
}
#[test]
fn own_messages_and_unreceived_counts_do_not_fabricate_a_badge() {
    let mut s =
        ready(json!({"read_state":[{"id":"200","last_message_id":"250","mention_count":3}]}));
    s.apply_gateway(E::MessageNotice(
        serde_json::from_str(r#"{"id":"301","channel_id":"200","author":{"id":"1"}}"#).unwrap(),
    ));
    assert_eq!(s.channel_reading(&s.private_channels[0]).mentions, Some(3));
    let mut s = ready(json!({}));
    s.apply_gateway(E::MessageNotice(
        serde_json::from_str(r#"{"id":"301","channel_id":"200","author":{"id":"2"}}"#).unwrap(),
    ));
    assert_eq!(s.channel_reading(&s.private_channels[0]).mentions, None);
}

#[test]
fn focused_list_keeps_current_status_when_global_presence_cache_is_full() {
    let mut s = ready(json!({}));
    s.select_channel("100".into());
    for n in 0..social::SOCIAL_LIMIT {
        s.social.upsert_presence(social::Presence {
            user_id: Some((1000 + n).to_string()),
            status: Status::Online,
            ..Default::default()
        });
    }
    s.apply_gateway(E::MemberList(full()));
    assert_eq!(s.display_status(Some("10"), "2"), Status::Idle);
    assert_eq!(s.display_status(Some("10"), "3"), Status::Offline);
    s.apply_gateway(E::Presence(social::Presence {
        guild_id: Some("10".into()),
        user_id: Some("3".into()),
        status: Status::Dnd,
        ..Default::default()
    }));
    assert_eq!(s.display_status(Some("10"), "3"), Status::Dnd);
    assert!(s.social.presences.len() + s.social.guild_presences.len() <= social::SOCIAL_LIMIT);
    s.apply_gateway(E::SocialSnapshot(social::Snapshot {
        presence_reset: true,
        ..Default::default()
    }));
    assert_eq!(s.display_status(Some("10"), "3"), Status::Unknown);
}
#[test]
fn live_guild_counts_use_direct_role_and_everyone_metadata_and_ignore_plain_text() {
    let mut s = ready(
        json!({"guilds":[{"id":"10","owner_id":"1","channels":[{"id":"100","type":0,"last_message_id":"300"}],
        "members":[{"user":{"id":"1","username":"Self"},"roles":["20"]}]}],
        "read_state":[{"id":"100","last_message_id":"250","mention_count":2}]}),
    );
    for (id, extra) in [
        ("301", json!({"mentions":[{"id":"1"}]})),
        ("302", json!({"mention_roles":["20"]})),
        ("303", json!({"mention_everyone":true})),
        ("304", json!({"content":"@Self @everyone"})),
    ] {
        let mut notice = json!({"id":id,"channel_id":"100","author":{"id":"2"}});
        notice
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        s.apply_gateway(E::MessageNotice(
            serde_json::from_str(&notice.to_string()).unwrap(),
        ));
    }
    assert_eq!(
        s.channel_reading(&s.guilds[0].channels[0]).mentions,
        Some(5)
    );
}
#[test]
fn huge_role_identifiers_and_duplicate_member_rows_are_not_retained() {
    let wire = json!({"id":"301","channel_id":"100","author":{"id":"2"},"mention_roles":["x".repeat(65536)]});
    let notice: discord_native_egui::read_state::Notice =
        serde_json::from_str(&wire.to_string()).unwrap();
    assert!(notice.mention_roles.items.is_empty());
    assert_eq!(notice.mention_roles.omitted, 1);
    let mut list = MemberList::default();
    list.apply(update(json!([{"op":"SYNC","range":[0,99],"items":[
        {"group":{"id":"online","count":1}},member("2",Some("online")),
        {"group":{"id":"offline","count":1}},member("2",None)]}])));
    assert!(!list.complete());
    assert!(list.ids().is_empty());
}

#[tokio::test]
async fn loopback_gateway_subscribes_decodes_members_and_preserves_voice_commands() {
    use discord_native_egui::{gateway::GatewayClient, rest::AuthSession};
    use futures_util::{SinkExt, StreamExt};
    use std::time::Duration;
    use tokio_tungstenite::{accept_async, tungstenite::Message as Ws};
    tokio::time::timeout(Duration::from_secs(8),async {
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url=format!("ws://{}/gateway",listener.local_addr().unwrap());let server_url=url.clone();
        let server=tokio::spawn(async move {
            let (tcp,_)=listener.accept().await.unwrap();let mut ws=accept_async(tcp).await.unwrap();
            ws.send(Ws::Text(json!({"op":10,"d":{"heartbeat_interval":1000}}).to_string().into())).await.unwrap();
            let mut phase=0;
            while let Some(Ok(frame))=ws.next().await {
                let Ws::Text(text)=frame else{if matches!(frame,Ws::Close(_)){break;}continue;};
                let wire:Value=serde_json::from_str(&text).unwrap();
                match wire["op"].as_u64().unwrap() {
                    1=>ws.send(Ws::Text(json!({"op":11,"d":wire["d"]}).to_string().into())).await.unwrap(),
                    2=>{
                        assert_eq!(phase,0);phase=1;
                        ws.send(Ws::Text(json!({"op":0,"t":"READY","s":1,"d":{
                            "v":10,"user":{"id":"1","username":"Self"},"session_id":"synthetic-loopback",
                            "resume_gateway_url":server_url,"guilds":[{"id":"10","owner_id":"1","channels":[{"id":"100","type":0}]}],
                            "sessions":[{"session_id":"all","status":"online"}]}}).to_string().into())).await.unwrap();
                    },
                    37 if phase==1=>{
                        assert_eq!(wire["d"]["subscriptions"]["10"]["channels"]["100"],json!([[0,99]]));phase=2;
                        ws.send(Ws::Text(json!({"op":0,"t":"GUILD_MEMBER_LIST_UPDATE","s":2,"d":{
                            "guild_id":"10","id":"everyone","member_count":2,"online_count":1,
                            "groups":[{"id":"online","count":1},{"id":"offline","count":1}],
                            "ops":[{"op":"SYNC","range":[0,99],"items":[{"group":{"id":"online","count":1}},member("2",Some("online")),
                                {"group":{"id":"offline","count":1}},member("3",None)]}]}}).to_string().into())).await.unwrap();
                    },
                    4=>{assert_eq!(phase,2);assert_eq!(wire["d"]["channel_id"],"100");phase=3;},
                    37=>{assert_eq!(phase,3);assert_eq!(wire["d"]["subscriptions"]["10"]["channels"],json!({}));phase=4;},
                    other=>panic!("unexpected loopback opcode {other}"),
                }
            }
            assert_eq!(phase,4);
        });
        let mut handle=GatewayClient::connect_from_url(&url,AuthSession::new("synthetic-members-token").unwrap(),0).await.unwrap();
        let mut state=AppState::default();
        loop {let event=handle.next_event().await.unwrap();let is_ready=matches!(event,E::Ready(_));state.apply_gateway(event);if is_ready{break;}}
        state.select_channel("100".into());
        assert_eq!(state.display_status(None,"1"),Status::Online);
        handle.member_list(Some(Subscription{guild:"10".into(),channel:"100".into(),limit:100})).await.unwrap();
        loop {let event=handle.next_event().await.unwrap();let list=matches!(event,E::MemberList(_));state.apply_gateway(event);if list{break;}}
        assert!(state.member_list.complete());assert_eq!(state.social.guild_presence("10","3"),Status::Offline);
        handle.update_voice_state("10".into(),Some("100".into()),false,false).await.unwrap();
        handle.member_list(None).await.unwrap();handle.shutdown().await.unwrap();server.await.unwrap();
    }).await.unwrap();
}
