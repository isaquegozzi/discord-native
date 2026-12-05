//! Synthetic metadata only; no network, credentials, device, or account access.
use discord_native_egui::{
    access,
    model::{Guild, User},
    permissions::{self as p, Decision::*},
    protocol::{self, GatewayEvent as E},
    state::AppState,
    worker::Command,
};
use serde_json::{Value, json};
fn payload() -> Value {
    json!({"id":"10","owner_id":"99","roles":[{"id":"10","permissions":"117760"},{"id":"20","permissions":"8"}],"members":[{"user":{"id":"1","username":"Synthetic self"},"roles":[],"communication_disabled_until":null}],"channels":[{"id":"100","type":0,"permission_overwrites":[]},{"id":"101","type":2,"permission_overwrites":[]}]})
}
fn state_from(guild: Value) -> AppState {
    let mut s = AppState {
        user: User {
            id: "1".into(),
            username: "Synthetic self".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    s.apply_gateway(E::GuildCreate(serde_json::from_value(guild).unwrap()));
    s
}
fn update(s: &mut AppState, value: Value) {
    s.apply_gateway(E::ChannelUpsert(serde_json::from_value(value).unwrap()));
}
fn self_update(s: &mut AppState, roles: Value, timeout: Value) {
    let data=json!({"guild_id":"10","user":{"id":"1","username":"Synthetic self"},"roles":roles,"communication_disabled_until":timeout}).to_string();
    s.apply_gateway(E::GuildMembers(
        discord_native_egui::roster::member_update(&data).unwrap(),
    ));
}
#[test]
fn complete_inputs_enable_send_attach_and_history() {
    let s = state_from(payload());
    let a = s.channel_permissions_at("100", 0).actions;
    assert_eq!(a.send, Allowed);
    assert_eq!(a.attach, Allowed);
    assert_eq!(a.read_pins, Allowed);
    assert_eq!(a.pin_messages, Denied);
    assert_eq!(a.manage_channels, Denied);
}
#[test]
fn absent_overwrites_are_unknown_not_empty() {
    let mut v = payload();
    v["channels"][0]
        .as_object_mut()
        .unwrap()
        .remove("permission_overwrites");
    let s = state_from(v);
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Unknown);
}
#[test]
fn wrong_overwrite_wire_name_does_not_authorize() {
    let mut v = payload();
    v["channels"][0]
        .as_object_mut()
        .unwrap()
        .remove("permission_overwrites");
    v["channels"][0]["overwrites"] = json!([]);
    let s = state_from(v);
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Unknown);
}
#[test]
fn numeric_bits_do_not_become_authority() {
    let mut v = payload();
    v["roles"][0]["permissions"] = json!(117760);
    let s = state_from(v);
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Unknown);
}
#[test]
fn timeout_missing_null_active_and_expired_are_distinct() {
    let mut v = payload();
    v["members"][0]
        .as_object_mut()
        .unwrap()
        .remove("communication_disabled_until");
    let mut s = state_from(v);
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Unknown);
    self_update(&mut s, json!([]), Value::Null);
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Allowed);
    self_update(&mut s, json!([]), json!("1970-01-01T00:00:01.123456Z"));
    assert_eq!(s.channel_permissions_at("100", 1122).actions.send, Denied);
    assert_eq!(s.channel_permissions_at("100", 1123).actions.send, Allowed);
    self_update(&mut s, json!([]), json!("invalid"));
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Unknown);
}
#[test]
fn role_membership_and_owner_updates_recompute_bypass() {
    let mut s = state_from(payload());
    self_update(&mut s, json!(["20"]), Value::Null);
    assert_eq!(s.channel_permissions_at("100", 0).bypass, Allowed);
    s.apply_gateway(E::RoleDelete(
        serde_json::from_value(json!({"guild_id":"10","role_id":"20"})).unwrap(),
    ));
    assert_eq!(s.channel_permissions_at("100", 0).bypass, Unknown);
    s.apply_gateway(E::GuildAccessUpdate(
        serde_json::from_value(json!({"id":"10","owner_id":"1"})).unwrap(),
    ));
    assert_eq!(s.channel_permissions_at("100", 0).bypass, Allowed);
}
#[test]
fn permission_revocation_clears_selection_history_and_pins() {
    let mut s = state_from(payload());
    s.select_channel("100".into());
    s.pins.start("100".into());
    let generation = s.timeline_revision;
    update(
        &mut s,
        json!({"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"1024"}]}),
    );
    assert_eq!(s.channel_permissions_at("100", 0).actions.view, Denied);
    assert!(s.selected_channel.is_empty());
    assert!(s.messages.is_empty());
    assert!(s.pins.channel.is_empty());
    assert!(s.timeline_revision > generation);
}
#[test]
fn everyone_lock_and_own_access_are_independent() {
    let mut v = payload();
    v["roles"][0]["permissions"] = json!("0");
    v["members"][0]["roles"] = json!(["20"]);
    v["channels"][0]["permission_overwrites"] =
        json!([{"id":"10","type":0,"allow":"0","deny":"1024"}]);
    let s = state_from(v);
    let a = s.channel_permissions_at("100", 0);
    assert_eq!(a.actions.view, Allowed);
    assert_eq!(a.everyone_view_restricted(), Allowed);
}
#[test]
fn obfuscated_payload_never_draws_real_policy_lock_or_allows_send() {
    let mut v = payload();
    v["owner_id"] = json!("1");
    v["channels"][0]["flags"] = json!(1 << 17);
    v["channels"][0]["permission_overwrites"] =
        json!([{"id":"10","type":0,"deny":"1024","allow":"0"}]);
    let s = state_from(v);
    let a = s.channel_permissions_at("100", 0);
    assert_eq!(a.actions.send, Unknown);
    assert_eq!(a.everyone_view_restricted(), Unknown);
}
#[test]
fn invalid_flags_and_missing_channel_type_are_unknown() {
    for invalid in [json!(null), json!("0"), json!(-1), json!({"bad":[]})] {
        let mut v = payload();
        v["channels"][0]["flags"] = invalid;
        assert_eq!(
            state_from(v).channel_permissions_at("100", 0).actions.send,
            Unknown
        );
    }
    let mut v = payload();
    v["channels"][0].as_object_mut().unwrap().remove("type");
    assert_eq!(
        state_from(v).channel_permissions_at("100", 0).actions.send,
        Unknown
    );
}
#[test]
fn missing_or_duplicate_overwrite_target_does_not_authorize() {
    for overwrites in [
        json!([{"id":"10","allow":"1024","deny":"0"}]),
        json!([{"id":"10","type":2,"allow":"1024","deny":"0"}]),
        json!([{"id":"10","type":0,"allow":"0","deny":"0"},{"id":"10","type":0,"allow":"0","deny":"1024"}]),
    ] {
        let mut v = payload();
        v["channels"][0]["permission_overwrites"] = overwrites;
        assert_eq!(
            state_from(v).channel_permissions_at("100", 0).actions.send,
            Unknown
        );
    }
}
#[test]
fn duplicate_self_or_conflicting_identity_is_unknown() {
    for members in [
        json!([{"user":{"id":"1","username":"Synthetic"},"roles":[],"communication_disabled_until":null},{"user_id":"1","roles":[],"communication_disabled_until":null}]),
        json!([{"user":{"id":"1","username":"Synthetic"},"user_id":"2","roles":[],"communication_disabled_until":null}]),
    ] {
        let mut v = payload();
        v["members"] = members;
        assert_eq!(
            state_from(v).channel_permissions_at("100", 0).actions.send,
            Unknown
        );
    }
}
#[test]
fn unavailable_remove_and_reconnect_disable_mutations() {
    let mut s = state_from(payload());
    assert_eq!(s.channel_permissions("100").actions.send, Allowed);
    s.apply_gateway(E::Reconnecting);
    assert_eq!(s.channel_permissions("100").actions.send, Unknown);
    s.apply_gateway(E::Resumed);
    assert_eq!(s.channel_permissions("100").actions.send, Allowed);
    s.apply_gateway(E::GuildMemberRemoved {
        guild: "10".into(),
        user: "1".into(),
    });
    assert_eq!(s.channel_permissions("100").actions.send, Unknown);
    assert!(s.selected_channel.is_empty());
}
#[test]
fn invalidation_removes_previous_positive_overwrite_proofs() {
    let mut s = state_from(payload());
    update(
        &mut s,
        json!({"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"1","type":1,"allow":"117760","deny":"0"}]}),
    );
    assert_eq!(s.channel_permissions("100").actions.send, Allowed);
    s.apply_gateway(E::AccessInvalidated(Some("10".into())));
    assert_eq!(s.channel_permissions("100").actions.send, Unknown);
}
#[test]
fn role_update_applies_new_bits_without_reloading_navigation() {
    let mut s = state_from(payload());
    s.apply_gateway(E::RoleUpdate(
        serde_json::from_value(json!({"guild_id":"10","role":{"id":"10","permissions":"1024"}}))
            .unwrap(),
    ));
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Denied);
    assert_eq!(s.guilds[0].channels.len(), 2);
}
#[test]
fn command_boundary_checks_each_action_and_voice_scope() {
    let s = state_from(payload());
    assert_eq!(
        access::command_decision(
            &s,
            &Command::Send {
                channel: "100".into(),
                content: "Synthetic".into()
            }
        ),
        Allowed
    );
    assert_eq!(
        access::command_decision(
            &s,
            &Command::SetPin {
                channel: "100".into(),
                message: "5".into(),
                pinned: true,
                generation: 1
            }
        ),
        Denied
    );
    assert_eq!(
        access::command_decision(
            &s,
            &Command::VoiceJoin {
                guild: "20".into(),
                channel: "101".into(),
                capture: false,
                output: false
            }
        ),
        Unknown
    );
    assert_eq!(
        access::command_decision(
            &s,
            &Command::Send {
                channel: "999".into(),
                content: "Synthetic".into()
            }
        ),
        Unknown
    );
}
#[test]
fn dms_use_received_dm_context_without_guild_arithmetic() {
    let mut s = AppState::default();
    s.upsert_dm(serde_json::from_value(json!({"id":"400","type":1})).unwrap());
    assert_eq!(s.channel_permissions("400").actions.send, Allowed);
    assert_eq!(s.channel_permissions("400").actions.connect, Unknown);
    assert_eq!(
        s.channel_permissions("400").actions.manage_channels,
        Unknown
    );
}
#[test]
fn role_and_membership_lists_are_capped_and_partial() {
    let roles = (1..=600)
        .map(|id| json!({"id":id.to_string(),"permissions":"0"}))
        .collect::<Vec<_>>();
    let members = (1..=600)
        .map(|id| json!(id.to_string()))
        .collect::<Vec<_>>();
    let mut v = payload();
    v["roles"] = json!(roles);
    v["members"][0]["roles"] = json!(members);
    let s = state_from(v);
    assert_eq!(s.guilds[0].access.roles.catalog.len(), 0);
    assert_eq!(
        s.guilds[0]
            .access
            .member
            .as_ref()
            .unwrap()
            .roles
            .ids()
            .len(),
        p::MAX_MEMBER_ROLES
    );
    assert_eq!(
        s.guilds[0].access.member.as_ref().unwrap().roles.coverage(),
        p::Coverage::Partial
    );
}
fn ready(guilds: Vec<Value>) -> String {
    json!({"v":10,"user":{"id":"1","username":"Synthetic self"},"session_id":"synthetic","resume_gateway_url":"wss://gateway.discord.gg","guilds":guilds,"private_channels":[]}).to_string()
}
#[test]
fn ready_parser_has_aggregate_role_and_overwrite_budgets() {
    let rules = (1..=1024)
        .map(|id| json!({"id":(id+50000).to_string(),"type":1,"allow":"0","deny":"0"}))
        .collect::<Vec<_>>();
    let roles = (1..=512)
        .map(|id| json!({"id":id.to_string(),"permissions":"0"}))
        .collect::<Vec<_>>();
    let guilds=(0..40).map(|n|json!({"id":(n+1000).to_string(),"roles":roles,"channels":[{"id":(n+2000).to_string(),"type":0,"permission_overwrites":rules}]})).collect();
    let r = protocol::parse_live_ready(&ready(guilds)).unwrap();
    let roles = r
        .guilds
        .iter()
        .map(|g| g.access.roles.catalog.len())
        .sum::<usize>();
    let rules = r
        .guilds
        .iter()
        .flat_map(|g| &g.channels)
        .map(|c| c.permission_overwrites.0.entries().len())
        .sum::<usize>();
    assert_eq!(roles, access::ROLE_BUDGET);
    assert_eq!(rules, access::OVERWRITE_BUDGET);
    assert_eq!(
        r.guilds[39].channels[0].permission_overwrites.0.coverage(),
        p::Coverage::Partial
    );
}
#[test]
fn live_ready_properties_preserve_owner_and_roles() {
    let data = ready(vec![
        json!({"id":"10","properties":{"owner_id":"99","roles":[{"id":"10","permissions":"117760"}]},"members":[{"user":{"id":"1","username":"Synthetic"},"roles":[],"communication_disabled_until":null}],"channels":[{"id":"100","type":0,"permission_overwrites":[]}]}),
    ]);
    let mut s = AppState::default();
    s.apply_gateway(E::Ready(protocol::parse_live_ready(&data).unwrap()));
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Allowed);
}
#[test]
fn state_admission_caps_incremental_and_programmatic_rules() {
    let mut s = AppState {
        user: User {
            id: "1".into(),
            username: "Synthetic".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    for n in 0..40 {
        let rules = (0..1024)
            .map(|id| p::Overwrite {
                target: p::Target::Member(p::Id::new(id + 1000).unwrap()),
                allow: Some(p::PermissionBits::NONE),
                deny: Some(p::PermissionBits::NONE),
            })
            .collect::<Vec<_>>();
        let c = discord_native_egui::model::Channel {
            id: (n + 100).to_string(),
            guild_id: Some((n + 10).to_string()),
            kind: 0,
            permission_overwrites: access::Rules(
                p::Overwrites::new(p::Coverage::Complete, rules).unwrap(),
            ),
            ..Default::default()
        };
        s.apply_gateway(E::GuildCreate(Guild {
            id: (n + 10).to_string(),
            channels: vec![c],
            ..Default::default()
        }));
    }
    assert_eq!(
        s.guilds
            .iter()
            .flat_map(|g| &g.channels)
            .map(|c| c.permission_overwrites.0.entries().len())
            .sum::<usize>(),
        access::OVERWRITE_BUDGET
    );
    assert_eq!(
        s.guilds[39].channels[0].permission_overwrites.0.coverage(),
        p::Coverage::Partial
    );
}

#[test]
fn unreceived_self_identity_cannot_inherit_everyone_authority() {
    let mut v = payload();
    v["members"] = json!([]);
    let s = state_from(v);
    let access = s.channel_permissions_at("100", 0);
    assert_eq!(access.actions.view, Unknown);
    assert_eq!(access.actions.read_pins, Unknown);
    assert_eq!(access.actions.send, Unknown);
    assert_eq!(access.everyone_view, Allowed);
}
#[test]
fn omitted_member_entries_invalidate_previous_self_context() {
    let mut s = state_from(payload());
    let data = json!({"guild_id":"10","members":[null]}).to_string();
    s.apply_gateway(E::GuildMembers(serde_json::from_str(&data).unwrap()));
    assert_eq!(s.channel_permissions_at("100", 0).actions.view, Unknown);
}
#[test]
fn confirmed_member_or_owner_is_required_despite_everyone_grants() {
    let mut v = payload();
    v["members"] = json!([{"user_id":"1","roles":[],"communication_disabled_until":null},{"user_id":"1","roles":[],"communication_disabled_until":null}]);
    let mut s = state_from(v);
    assert_eq!(s.channel_permissions_at("100", 0).actions.view, Unknown);
    s.apply_gateway(E::GuildAccessUpdate(
        serde_json::from_value(json!({"id":"10","owner_id":"1"})).unwrap(),
    ));
    assert_eq!(s.channel_permissions_at("100", 0).actions.send, Allowed);
}

#[test]
fn voice_display_does_not_retain_authorization_payloads() {
    let voice:discord_native_egui::model::VoiceState=serde_json::from_value(json!({"user_id":"1","channel_id":"101","member":{"user_id":"1","roles":["20"],"communication_disabled_until":null}})).unwrap();
    let member = voice.member.unwrap();
    assert!(member.roles.0.ids().is_empty());
    assert_eq!(
        member.communication_disabled_until,
        access::Deadline::Unknown
    );
}
#[test]
fn member_batches_have_an_aggregate_role_id_budget() {
    let roles = (1..=512).map(|id| id.to_string()).collect::<Vec<_>>();
    let members=(1..=30).map(|id|json!({"user_id":id.to_string(),"roles":roles,"communication_disabled_until":null})).collect::<Vec<_>>();
    let batch: discord_native_egui::roster::GuildMembers =
        serde_json::from_value(json!({"guild_id":"10","members":members})).unwrap();
    assert_eq!(
        batch
            .members
            .items
            .iter()
            .map(|m| m.roles.0.ids().len())
            .sum::<usize>(),
        access::MEMBER_ROLE_BUDGET
    );
    assert_eq!(
        batch.members.items[29].roles.0.coverage(),
        p::Coverage::Partial
    );
}

#[test]
fn caption_and_paging_commands_recheck_account_and_current_permissions() {
    let mut s=state_from(payload());
    let page=|account:&str|Command::HistoryPage{account:account.into(),epoch:1,request:1,channel:"100".into(),before:"200".into(),limit:50};
    let upload=|account:&str|Command::UploadCaption{account:account.into(),epoch:1,request:1,channel:"100".into(),path:"synthetic-selected.png".into(),content:"synthetic".into()};
    assert_eq!(access::command_decision(&s,&page("1")),Allowed);
    assert_eq!(access::command_decision(&s,&upload("1")),Allowed);
    assert_eq!(access::command_decision(&s,&page("2")),Unknown);
    assert_eq!(access::command_decision(&s,&upload("2")),Unknown);
    update(&mut s,json!({"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"2048"}]}));
    assert_eq!(access::command_decision(&s,&upload("1")),Denied);
    assert_eq!(access::command_decision(&s,&page("1")),Allowed);
    s.apply_gateway(E::Reconnecting);
    assert_eq!(access::command_decision(&s,&upload("1")),Unknown);
    assert_eq!(access::command_decision(&s,&page("1")),Unknown);
}

#[test]
fn tracked_social_and_existing_rest_share_the_central_permission_gate(){
    use discord_native_egui::worker::{RestTicket,DmTicket};
    use discord_native_egui::message_actions::MessageAction;
    let mut s=state_from(payload());s.locally_authenticated=true;
    let ticket=|account:&str|RestTicket{account:account.into(),epoch:1,request:5,channel:"100".into()};
    let commands=|account:&str|vec![
        Command::FetchTracked{ticket:ticket(account)},Command::FetchPinsTracked{ticket:ticket(account),before:None,generation:4},
        Command::SendTracked{ticket:ticket(account),content:"fixture".into()},
        Command::UploadTracked{ticket:ticket(account),path:"not-read.png".into(),content:String::new()},
        Command::MessageActionTracked{ticket:ticket(account),author:"1".into(),action:MessageAction::Reply{message:"200".into(),content:"fixture".into()}},
    ];
    for c in commands("1"){assert_eq!(access::command_decision(&s,&c),Allowed);}
    for c in commands("2"){assert_eq!(access::command_decision(&s,&c),Unknown);}
    let dm=Command::OpenDmTracked{ticket:DmTicket{account:"1".into(),epoch:1,request:6,recipient:"2".into()}};
    assert_eq!(access::command_decision(&s,&dm),Allowed);
    update(&mut s,json!({"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"2048"}]}));
    let denied=commands("1");
    assert_eq!(access::command_decision(&s,&denied[0]),Allowed);
    for c in &denied[2..]{assert_eq!(access::command_decision(&s,c),Denied);}
    s.apply_gateway(E::Reconnecting);
    for c in commands("1"){assert_eq!(access::command_decision(&s,&c),Unknown);}
    assert_eq!(access::command_decision(&s,&dm),Unknown);
}

#[test]
fn reply_attachment_checks_current_read_send_attach_permissions_and_source_scope(){
    use discord_native_egui::message_actions::ReplyAttachmentTarget;
    let mut s=state_from(payload());
    let upload=|account:&str,target_channel:&str|Command::UploadReplyCaption{account:account.into(),epoch:1,request:1,
        channel:"100".into(),path:"synthetic-selected.png".into(),content:"caption".into(),
        target:ReplyAttachmentTarget{channel:target_channel.into(),message:"200".into()}};
    assert_eq!(access::command_decision(&s,&upload("1","100")),Allowed);
    assert_eq!(access::command_decision(&s,&upload("2","100")),Unknown);
    assert_eq!(access::command_decision(&s,&upload("1","101")),Unknown);
    // READ_MESSAGE_HISTORY may be revoked independently from send/attach.
    update(&mut s,json!({"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"65536"}]}));
    assert_eq!(access::command_decision(&s,&upload("1","100")),Denied);
    s.apply_gateway(E::Reconnecting);
    assert_eq!(access::command_decision(&s,&upload("1","100")),Unknown);
}

#[test]
fn forwarding_requires_complete_source_current_revision_and_both_permission_scopes(){
    use discord_native_egui::{message_actions::ForwardTarget,worker::RestTicket};
    let mut s=state_from(payload());s.locally_authenticated=true;
    let message=serde_json::from_value(json!({"id":"200","channel_id":"100","type":0,"author":{"id":"1","username":"Fixture"},"content":"Synthetic source"})).unwrap();
    assert!(s.push_message(message));
    let revision=s.messages.iter().find(|m|m.id=="200").unwrap().interaction.revision;
    let ticket=RestTicket{account:"1".into(),epoch:1,request:1,channel:"100".into()};
    let command=|ticket:RestTicket,revision|Command::ForwardTracked{ticket,target:ForwardTarget{channel:"100".into(),message:"200".into()},revision};
    assert_eq!(access::command_decision(&s,&command(ticket.clone(),revision)),Allowed);
    assert_eq!(access::command_decision(&s,&command(ticket.clone(),revision+1)),Unknown);
    assert_eq!(access::command_decision(&s,&command(RestTicket{account:"2".into(),..ticket.clone()},revision)),Unknown);
    assert_eq!(access::command_decision(&s,&command(RestTicket{channel:"9999".into(),..ticket.clone()},revision)),Unknown);
    s.messages.iter_mut().find(|m|m.id=="200").unwrap().interaction.poll=true;
    assert_eq!(access::command_decision(&s,&command(ticket.clone(),revision)),Unknown);
    s.messages.iter_mut().find(|m|m.id=="200").unwrap().interaction.poll=false;
    update(&mut s,json!({"id":"100","guild_id":"10","type":0,"permission_overwrites":[{"id":"10","type":0,"allow":"0","deny":"32768"}]}));
    assert_eq!(access::command_decision(&s,&command(ticket.clone(),revision)),Denied);
    s.apply_gateway(E::Reconnecting);
    assert_eq!(access::command_decision(&s,&command(ticket,revision)),Unknown);
}
