//! Pure synthetic display integration; no account or device.
use discord_native_egui::{
    model::Guild,
    permissions as p,
    protocol::GatewayEvent as E,
    roster,
    social::{Presence, Status},
    state::AppState,
};
use serde_json::{Value, json};
fn state() -> AppState {
    let mut s = AppState::default();
    s.user.id = "1".into();
    for id in ["10", "11"] {
        let g:Guild=serde_json::from_str(&json!({"id":id,"channels":[{"id":format!("{id}0"),"type":0}],"roles":[{"id":id,"permissions":"0"},{"id":"20","name":"High","color":0xAA3366,"position":9,"permissions":"0"},{"id":"21","name":"Low","color":0x3366AA,"position":2,"permissions":"0"}],"members":[{"user":{"id":"2","username":"Synthetic"},"nick":format!("Nick {id}"),"roles":["20","21"]}]}).to_string()).unwrap();
        s.apply_gateway(E::GuildCreate(g));
    }
    s
}
fn update(v: Value) -> E {
    E::GuildMembers(roster::member_update(&v.to_string()).unwrap())
}
fn snapshot(v: Value) -> E {
    E::GuildMembers(serde_json::from_str(&v.to_string()).unwrap())
}
fn presence(v: Value) -> E {
    E::Presence(serde_json::from_value::<Presence>(v).unwrap())
}
#[test]
fn scoped_members_nick_color_and_author_directory_are_separate() {
    let s = state();
    let u = s.social.user("2").unwrap();
    assert_eq!(s.member_name("10", u), "Nick 10");
    assert_eq!(s.member_name("11", u), "Nick 11");
    assert_eq!(u.username, "Synthetic");
    assert_eq!(s.member_color("10", "2"), Some(0xAA3366));
    assert!(s.members.is_empty());
    assert!(s.guilds.iter().all(|g| g.members.is_empty()));
}
#[test]
fn omitted_nick_preserves_null_clears_and_roles_do_not_retain_old_color() {
    let mut s = state();
    s.apply_gateway(update(
        json!({"guild_id":"10","user_id":"2","roles":["21"]}),
    ));
    assert_eq!(s.member_name("10", s.social.user("2").unwrap()), "Nick 10");
    assert_eq!(s.member_color("10", "2"), Some(0x3366AA));
    s.apply_gateway(update(
        json!({"guild_id":"10","user_id":"2","nick":null,"roles":[]}),
    ));
    assert_eq!(
        s.member_name("10", s.social.user("2").unwrap()),
        "Synthetic"
    );
    assert_eq!(s.member_color("10", "2"), None);
}
#[test]
fn snapshot_cannot_overwrite_incremental_or_resurrect_removed_member() {
    let mut s = state();
    s.apply_gateway(update(json!({"guild_id":"10","user":{"id":"2","username":"New synthetic"},"nick":"New nick","roles":[]})));
    s.apply_gateway(snapshot(json!({"guild_id":"10","members":[{"user":{"id":"2","username":"Old synthetic"},"nick":"Old nick","roles":["20"]}]})));
    assert_eq!(s.member_name("10", s.social.user("2").unwrap()), "New nick");
    assert_eq!(s.social.user("2").unwrap().username, "New synthetic");
    s.apply_gateway(E::GuildMemberRemoved {
        guild: "10".into(),
        user: "2".into(),
    });
    s.apply_gateway(snapshot(
        json!({"guild_id":"10","members":[{"user_id":"2","roles":["20"]}]}),
    ));
    assert!(s.directory.get("10", "2").is_none());
    assert!(s.directory.get("11", "2").is_some());
}
#[test]
fn guild_presence_never_leaks_into_friends_or_another_guild() {
    let mut s = state();
    s.apply_gateway(presence(
        json!({"guild_id":"10","user":{"id":"2"},"status":"dnd"}),
    ));
    assert_eq!(s.social.guild_presence("10", "2"), Status::Dnd);
    assert_eq!(s.social.guild_presence("11", "2"), Status::Unknown);
    assert_eq!(s.social.presence("2"), Status::Unknown);
    s.apply_gateway(presence(json!({"user":{"id":"2"},"status":"online"})));
    assert_eq!(s.social.presence("2"), Status::Online);
    assert_eq!(s.social.guild_presence("10", "2"), Status::Dnd);
    s.apply_gateway(E::Reconnecting);
    assert_eq!(s.social.guild_presence("10", "2"), Status::Unknown);
    assert_eq!(s.social.presence("2"), Status::Unknown);
}
#[test]
fn passive_snapshot_presence_cannot_undo_incremental_status() {
    let mut s = state();
    s.apply_gateway(presence(
        json!({"guild_id":"10","user":{"id":"2"},"status":"idle"}),
    ));
    s.apply_gateway(snapshot(json!({"guild_id":"10","members":[],"presences":[{"user":{"id":"2"},"status":"online"},{"guild_id":"11","user":{"id":"3"},"status":"online"}]})));
    assert_eq!(s.social.guild_presence("10", "2"), Status::Idle);
    assert_eq!(s.social.guild_presence("10", "3"), Status::Unknown);
}
#[test]
fn duplicate_and_conflicting_members_are_not_chosen_by_order() {
    let mut s = state();
    s.apply_gateway(snapshot(json!({"guild_id":"10","members":[{"user_id":"2","nick":"A","roles":["20"]},{"user_id":"2","nick":"B","roles":["21"]},{"user":{"id":"3","username":"Synthetic"},"user_id":"4","roles":[]}]})));
    assert!(s.directory.get("10", "2").is_none());
    assert!(s.directory.get("10", "3").is_none());
    assert!(s.directory.get("10", "4").is_none());
}
#[test]
fn role_update_delete_and_unresolved_ids_neutralize_color() {
    let mut s = state();
    let update=serde_json::from_str(&json!({"guild_id":"10","role":{"id":"20","name":"Changed","permissions":"0","colors":{"primary_color":0x55CC99},"position":10}}).to_string()).unwrap();
    s.apply_gateway(E::RoleUpdate(update));
    assert_eq!(s.member_color("10", "2"), Some(0x55CC99));
    s.apply_gateway(E::RoleDelete(
        serde_json::from_value(json!({"guild_id":"10","role_id":"20"})).unwrap(),
    ));
    assert_eq!(s.member_color("10", "2"), None);
    s.apply_gateway(update_member_partial());
    assert_eq!(s.member_color("10", "2"), None);
}
fn update_member_partial() -> E {
    update(json!({"guild_id":"10","user_id":"2","roles":["21",null]}))
}
#[test]
fn unavailable_guild_purges_directory_presence_and_cannot_receive_more() {
    let mut s = state();
    s.apply_gateway(presence(
        json!({"guild_id":"10","user":{"id":"2"},"status":"online"}),
    ));
    s.apply_gateway(E::GuildCreate(Guild {
        id: "10".into(),
        unavailable: true,
        ..Default::default()
    }));
    assert!(s.directory.get("10", "2").is_none());
    assert_eq!(s.social.guild_presence("10", "2"), Status::Unknown);
    s.apply_gateway(update(json!({"guild_id":"10","user_id":"2","roles":[]})));
    assert!(s.directory.get("10", "2").is_none());
}
#[test]
fn role_display_is_independent_of_permission_bits_and_duplicate_catalog_is_erased() {
    let g:Guild=serde_json::from_str(r#"{"id":"10","roles":[{"id":"20","name":"Visual","colors":{"primary_color":1193046},"position":5,"permissions":"invalid"}]}"#).unwrap();
    assert_eq!(g.access.roles.display[0].color, 0x123456);
    assert_eq!(g.access.roles.catalog.entries()[0].permissions, None);
    let bad: Guild = serde_json::from_str(
        r#"{"id":"10","roles":[{"id":"20","name":"A"},{"id":"20","name":"B"}]}"#,
    )
    .unwrap();
    assert!(bad.access.roles.display.is_empty());
    assert!(bad.access.roles.catalog.is_empty());
}
#[test]
fn malformed_scope_is_not_global_presence() {
    for scope in [json!(null), json!([]), json!(42)] {
        assert!(
            serde_json::from_value::<Presence>(
                json!({"guild_id":scope,"user":{"id":"2"},"status":"online"})
            )
            .is_err()
        );
    }
}
#[test]
fn ready_parser_and_retained_display_have_aggregate_caps() {
    let members = (1..=256)
        .map(|i| json!({"user_id":i.to_string(),"roles":[]}))
        .collect::<Vec<_>>();
    let guilds = (10..30)
        .map(|i| json!({"id":i.to_string(),"members":members}))
        .collect::<Vec<_>>();
    let ready:discord_native_egui::protocol::Ready=serde_json::from_str(&json!({"v":10,"user":{"id":"1","username":"Synthetic"},"session_id":"synthetic","resume_gateway_url":"ws://127.0.0.1:12345","guilds":guilds}).to_string()).unwrap();
    // Parsing still holds bounded full batches long enough to find our own
    // membership proof; the lighter display admission runs in AppState.
    assert_eq!(ready.guilds.iter().map(|g|g.members.len()).sum::<usize>(),20*256);
    let mut s = AppState::default();
    s.apply_gateway(E::Ready(ready));
    assert_eq!(s.directory.entries.len(), 20 * discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
    assert!(s.directory.omitted > 0);
    assert_eq!(s.guild_member_coverage("10").unwrap().omitted_source,256-discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
    assert_eq!(s.guild_member_coverage("29").unwrap().omitted_source,256-discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
    assert_eq!(s.guild_member_coverage("10").unwrap().omitted_global,0);
    assert!(
        s.directory
            .entries
            .values()
            .all(|m| m.roles.coverage() == p::Coverage::Complete)
    );
}

#[test]
fn ready_members_are_fairly_admitted_even_when_many_guilds_arrive() {
    let members=(1..=80).map(|i|json!({"user_id":i.to_string()})).collect::<Vec<_>>();
    let guilds=(100..250).map(|i|json!({"id":i.to_string(),"members":members})).collect::<Vec<_>>();
    let ready:discord_native_egui::protocol::Ready=serde_json::from_str(&json!({"v":10,"user":{"id":"1","username":"Synthetic"},"session_id":"synthetic","resume_gateway_url":"ws://127.0.0.1:12345","guilds":guilds}).to_string()).unwrap();
    let mut s=AppState::default();s.apply_gateway(E::Ready(ready));
    for i in 100..250 {
        let scope=s.guild_member_coverage(&i.to_string()).unwrap();
        assert_eq!(scope.retained,discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
        assert_eq!(scope.omitted_source,80-discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
        assert_eq!(scope.omitted_global,0);
    }
    assert_eq!(s.directory.entries.len(),150*discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
    assert!(s.directory.entries.len()<=discord_native_egui::member_directory::MAX_MEMBERS);
}

#[test]
fn passive_chunks_expand_only_their_guild_until_local_cap() {
    use discord_native_egui::member_directory::MAX_MEMBERS_PER_GUILD;
    let mut s=state();
    assert!(s.focus_guild_members("11"));
    assert!(!s.focus_guild_members("unavailable"));
    let batch=(1000..1256).map(|i|json!({"user_id":i.to_string(),"roles":[]})).collect::<Vec<_>>();
    s.apply_gateway(snapshot(json!({"guild_id":"11","members":batch})));
    let batch=(1256..1511).map(|i|json!({"user_id":i.to_string(),"roles":[]})).collect::<Vec<_>>();
    s.apply_gateway(snapshot(json!({"guild_id":"11","members":batch})));
    assert_eq!(s.guild_member_coverage("11").unwrap().retained,MAX_MEMBERS_PER_GUILD);
    assert_eq!(s.guild_member_coverage("10").unwrap().retained,1);
    s.apply_gateway(update(json!({"guild_id":"11","user_id":"99999","roles":[]})));
    let view=s.guild_member_coverage("11").unwrap();
    assert_eq!(view.omitted_per_guild,1);
    assert_eq!(view.omitted_global,0);
    assert!(!view.can_accept_more);
    assert!(s.directory.get("11","99999").is_none());
}

#[test]
fn parse_per_guild_quota_also_covers_nested_properties() {
    let members=(1..=100).map(|i|json!({"user_id":i.to_string()})).collect::<Vec<_>>();
    let g:Guild=serde_json::from_str(&json!({"id":"10","members":members,"properties":{"members":members}}).to_string()).unwrap();
    assert_eq!(g.members.len(),100);
    assert_eq!(g.omitted_members,0);
    let reverse:Guild=serde_json::from_str(&json!({"id":"10","properties":{"members":members},"members":members}).to_string()).unwrap();
    assert_eq!(reverse.members.len(),100);
    // First array wins, so alias duplicates never spend another display budget.
    assert_eq!(reverse.omitted_members,0);
}

#[test]
fn ready_fair_display_quota_preserves_self_permission_proof_outside_first_rows() {
    let members=(2..=100).map(|i|json!({"user_id":i.to_string(),"roles":[]}))
        .chain(std::iter::once(json!({"user_id":"1","roles":[]})))
        .collect::<Vec<_>>();
    let ready:discord_native_egui::protocol::Ready=serde_json::from_str(&json!({"v":10,"user":{"id":"1","username":"Synthetic"},"session_id":"synthetic","resume_gateway_url":"ws://127.0.0.1:12345","guilds":[{"id":"10","members":members}]}).to_string()).unwrap();
    let mut s=AppState::default();s.apply_gateway(E::Ready(ready));
    assert!(s.guilds[0].access.member.as_ref().is_some_and(|m|m.confirmed));
    assert_eq!(s.guild_member_coverage("10").unwrap().retained,discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
    assert_eq!(s.guild_member_coverage("10").unwrap().omitted_source,100-discord_native_egui::member_directory::READY_MEMBERS_PER_GUILD);
}

#[test]
fn voice_member_with_nonempty_roles_keeps_identity_but_cannot_authorize() {
    let mut s = state();
    let v:discord_native_egui::model::VoiceState=serde_json::from_value(json!({"guild_id":"10","user_id":"7","channel_id":"103","member":{"user":{"id":"7","username":"Synthetic voice"},"nick":"Voice nickname","roles":["20"],"communication_disabled_until":null}})).unwrap();
    assert!(v.member.as_ref().unwrap().roles.0.ids().is_empty());
    assert_eq!(
        v.member.as_ref().unwrap().roles.0.coverage(),
        p::Coverage::Partial
    );
    s.apply_gateway(E::VoiceStateUpdate(v));
    assert_eq!(
        s.member_name("10", s.social.user("7").unwrap()),
        "Voice nickname"
    );
    assert_eq!(s.member_color("10", "7"), None);
}
#[test]
fn duplicate_snapshot_does_not_remove_a_newer_incremental_member() {
    let mut s = state();
    s.apply_gateway(update(
        json!({"guild_id":"10","user_id":"2","nick":"New","roles":[]}),
    ));
    s.apply_gateway(snapshot(json!({"guild_id":"10","members":[{"user_id":"2","nick":"Old A"},{"user_id":"2","nick":"Old B"}]})));
    assert_eq!(s.member_name("10", s.social.user("2").unwrap()), "New");
}

#[test]
fn voice_seed_does_not_fence_later_member_role_hydration() {
    let mut s = state();
    let voice=serde_json::from_value(json!({"guild_id":"10","user_id":"7","channel_id":"103","member":{"user":{"id":"7","username":"Synthetic voice"},"nick":"Voice seed","roles":["20"]}})).unwrap();
    s.apply_gateway(E::VoiceStateUpdate(voice));
    assert_eq!(s.member_color("10", "7"), None);
    s.apply_gateway(snapshot(json!({"guild_id":"10","members":[{"user":{"id":"7","username":"Synthetic voice"},"nick":"Member record","roles":["20"]}]})));
    assert_eq!(s.member_color("10", "7"), Some(0xAA3366));
    assert_eq!(
        s.member_name("10", s.social.user("7").unwrap()),
        "Member record"
    );
}
