//! Independent synthetic metadata only: no account, sockets, devices or builds.
use discord_native_egui::{
    model::{Channel, Guild, Message, User, VoiceState},
    protocol::{GatewayEvent as Event, MAX_CHANNELS, MAX_GUILDS, Ready, ResourceId},
    social::{PinItem, PinPage},
    state::AppState,
};
use serde_json::{Value, json};

fn channel(data: Value) -> Channel {
    serde_json::from_value(data).unwrap()
}

fn guild(data: Value) -> Guild {
    serde_json::from_value(data).unwrap()
}

fn fixture() -> AppState {
    let mut state = AppState {
        user: User {
            id: "1".into(),
            username: "Synthetic self".into(),
            ..Default::default()
        },
        ..Default::default()
    };
    state.apply_gateway(Event::GuildCreate(guild(json!({
        "id":"10","name":"Synthetic first guild","channels":[
            {"id":"40","type":4,"name":"First category","position":0},
            {"id":"41","type":4,"name":"Second category","position":1},
            {"id":"100","type":0,"name":"First text","parent_id":"40","position":2},
            {"id":"101","type":5,"name":"Announcements"},
            {"id":"103","type":2,"name":"Synthetic voice","parent_id":"40"},
            {"id":"104","type":13,"name":"Synthetic stage"}
        ]
    }))));
    state.apply_gateway(Event::GuildCreate(guild(json!({
        "id":"20","name":"Synthetic second guild","channels":[
            {"id":"50","type":4,"name":"Other category"},
            {"id":"200","type":0,"name":"Other text","parent_id":"50"}
        ]
    }))));
    assert!(state.upsert_dm(channel(json!({"id":"400","type":1}))));
    state.select_channel("100".into());
    state
}

fn message(id: &str, channel: &str) -> Message {
    Message {
        id: id.into(),
        channel_id: channel.into(),
        author: User {
            id: "2".into(),
            username: "Synthetic peer".into(),
            ..Default::default()
        },
        content: "Independent synthetic content".into(),
        timestamp: "2026-10-16T12:00:00Z".into(),
        ..Default::default()
    }
}

fn pin_page(channel: &str) -> PinPage {
    PinPage {
        items: vec![PinItem {
            pinned_at: "2026-10-16T12:01:00Z".into(),
            message: message("900", channel),
        }],
        has_more: false,
    }
}

fn populate_selection(state: &mut AppState) -> u64 {
    let selected = state.selected_channel.clone();
    state.apply_gateway(Event::MessageCreate(message("900", &selected)));
    let generation = state.pins.start(selected.clone());
    state
        .pins
        .finish(&selected, generation, Ok(pin_page(&selected)));
    generation
}

fn upsert(state: &mut AppState, data: Value) {
    state.apply_gateway(Event::ChannelUpsert(channel(data)));
}

fn delete(state: &mut AppState, id: &str) {
    state.apply_gateway(Event::ChannelDelete(ResourceId { id: id.into() }));
}

#[test]
fn create_and_update_route_to_the_identified_guild_without_duplicates() {
    let mut state = fixture();
    let count = state.retained_channel_count();
    for name in ["Created synthetic text", "Renamed synthetic text"] {
        upsert(
            &mut state,
            json!({
                "id":"201","guild_id":"20","type":0,"name":name,
                "parent_id":"50","position":-3
            }),
        );
    }
    assert_eq!(state.retained_channel_count(), count + 1);
    assert!(!state.guilds[0].channels.iter().any(|c| c.id == "201"));
    let created = state.guilds[1]
        .channels
        .iter()
        .find(|c| c.id == "201")
        .unwrap();
    assert_eq!(created.name, "Renamed synthetic text");
    assert_eq!(created.position, -3);
    assert_eq!(created.parent_id.as_deref(), Some("50"));
    assert_eq!(created.guild_id.as_deref(), Some("20"));
    assert_eq!(state.selected_channel, "100");
    assert_eq!(state.selected_guild, 0);
    state.select_channel("201".into());
    assert_eq!(state.selected_guild, 1);
    assert_eq!(state.selected_channel_name(), "Renamed synthetic text");
}

#[test]
fn missing_guild_is_inferred_only_for_an_already_retained_channel() {
    let mut state = fixture();
    upsert(
        &mut state,
        json!({"id":"200","type":5,"name":"Known identity"}),
    );
    assert_eq!(state.guilds[1].channels[1].guild_id.as_deref(), Some("20"));
    assert_eq!(state.guilds[1].channels[1].name, "Known identity");
    let count = state.retained_channel_count();
    upsert(&mut state, json!({"id":"999","type":0}));
    upsert(
        &mut state,
        json!({"id":"999","guild_id":"unknown","type":0}),
    );
    assert_eq!(state.retained_channel_count(), count);
    assert_eq!(state.guilds.len(), 2);
    assert_eq!(state.omitted_channels, 2);
    assert!(state.omission_warning().is_some());
}

#[test]
fn conflicting_guild_dm_and_parent_identities_do_not_retarget_a_channel() {
    let mut state = fixture();
    let guilds = state.guilds.clone();
    let dms = state.private_channels.clone();
    for data in [
        json!({"id":"100","guild_id":"20","type":0}),
        json!({"id":"400","guild_id":"10","type":0}),
        json!({"id":"100","type":1}),
        json!({"id":"400","guild_id":"10","type":1}),
        json!({"id":"100","guild_id":"10","type":0,"parent_id":"50"}),
        json!({"id":"100","guild_id":"10","type":0,"parent_id":"100"}),
        json!({"id":"100","guild_id":"10","type":0,"parent_id":"101"}),
        json!({"id":"100","guild_id":"10","type":0,"parent_id":"400"}),
    ] {
        upsert(&mut state, data);
    }
    assert_eq!(state.guilds, guilds);
    assert_eq!(state.private_channels, dms);
    assert_eq!(state.selected_channel, "100");
}

#[test]
fn rename_reorder_and_parent_moves_preserve_history_pins_and_message_actions() {
    let mut state = fixture();
    let generation = populate_selection(&mut state);
    state.messages[0].interaction.revision = 37;
    let timeline = state.messages.clone();
    let members = state.members.clone();
    for parent in [json!("41"), Value::Null, json!("40")] {
        upsert(
            &mut state,
            json!({
                "id":"100","guild_id":"10","type":0,"name":"Renamed selected text",
                "parent_id":parent,"position":-10
            }),
        );
        assert_eq!(state.messages, timeline);
        assert_eq!(state.members, members);
        assert_eq!(state.pins.generation, generation);
        assert_eq!(state.pins.page.items.len(), 1);
        assert_eq!(state.selected_channel, "100");
    }
    upsert(
        &mut state,
        json!({"id":"40","guild_id":"10","type":4,"name":"Renamed category","position":8}),
    );
    let category = state.guilds[0]
        .channels
        .iter()
        .find(|c| c.id == "40")
        .unwrap();
    assert_eq!(category.name, "Renamed category");
    assert_eq!(category.position, 8);
    assert_eq!(state.selected_channel_name(), "Renamed selected text");
    assert_eq!(state.messages, timeline);
}

#[test]
fn a_parent_arriving_later_is_retained_without_inventing_a_category() {
    let mut state = fixture();
    upsert(
        &mut state,
        json!({"id":"201","guild_id":"20","type":0,"parent_id":"51"}),
    );
    assert!(!state.guilds[1].channels.iter().any(|c| c.id == "51"));
    upsert(
        &mut state,
        json!({"id":"51","guild_id":"20","type":4,"name":"Late category"}),
    );
    assert_eq!(
        state.guilds[1]
            .channels
            .iter()
            .find(|c| c.id == "201")
            .unwrap()
            .parent_id
            .as_deref(),
        Some("51")
    );
}

#[test]
fn category_delete_and_category_type_change_detach_children_without_deleting_them() {
    for remove in [true, false] {
        let mut state = fixture();
        let generation = populate_selection(&mut state);
        let timeline = state.messages.clone();
        let other_guild = state.guilds[1].clone();
        if remove {
            delete(&mut state, "40");
        } else {
            upsert(&mut state, json!({"id":"40","guild_id":"10","type":15}));
        }
        for id in ["100", "103"] {
            let child = state.guilds[0]
                .channels
                .iter()
                .find(|c| c.id == id)
                .unwrap();
            assert!(child.parent_id.is_none());
        }
        assert_eq!(state.guilds[1], other_guild);
        assert_eq!(state.selected_channel, "100");
        assert_eq!(state.messages, timeline);
        assert_eq!(state.pins.generation, generation);
    }
}

#[test]
fn deleting_selection_clears_content_and_fences_delayed_history_and_pins() {
    let mut state = fixture();
    populate_selection(&mut state);
    state.deleted_message_ids.push_back("899".into());
    let pending_pin = state.pins.start("100".into());
    let revision = state.timeline_revision;
    delete(&mut state, "100");
    assert!(state.selected_channel.is_empty());
    assert!(state.messages.is_empty() && state.members.is_empty());
    assert!(state.deleted_message_ids.is_empty());
    assert!(state.pins.channel.is_empty() && state.pins.page.items.is_empty());
    assert!(!state.pins.loading);
    assert!(state.timeline_revision > revision);
    state.pins.finish("100", pending_pin, Ok(pin_page("100")));
    assert!(state.pins.page.items.is_empty());
    assert!(!state.apply_history("100", vec![message("900", "100")]));
    state.apply_gateway(Event::MessageCreate(message("901", "100")));
    state.select_channel("100".into());
    assert!(state.selected_channel.is_empty() && state.messages.is_empty());
    state.select_channel("200".into());
    assert_eq!(state.selected_guild, 1);
    assert!(!state.apply_history("100", vec![message("900", "100")]));
    assert!(state.apply_history("200", vec![message("902", "200")]));
}

#[test]
fn deleting_unselected_or_unknown_channels_preserves_current_content_and_pins() {
    let mut state = fixture();
    let generation = populate_selection(&mut state);
    let timeline = state.messages.clone();
    for id in ["200", "200", "unknown"] {
        delete(&mut state, id);
        assert_eq!(state.selected_channel, "100");
        assert_eq!(state.messages, timeline);
        assert_eq!(state.pins.generation, generation);
        assert_eq!(state.pins.page.items.len(), 1);
    }
    assert!(!state.guilds[1].channels.iter().any(|c| c.id == "200"));
    assert_eq!(state.omitted_channels, 0);
}

#[test]
fn dm_updates_and_deletion_keep_their_existing_channel_isolation() {
    let mut state = fixture();
    state.select_channel("400".into());
    populate_selection(&mut state);
    upsert(
        &mut state,
        json!({"id":"400","type":3,"name":"Synthetic group DM"}),
    );
    assert_eq!(state.selected_channel, "400");
    assert_eq!(state.messages.len(), 1);
    let guilds = state.guilds.clone();
    let generation = state.pins.start("400".into());
    delete(&mut state, "400");
    assert!(state.private_channels.is_empty());
    assert_eq!(state.guilds, guilds);
    assert!(state.selected_channel.is_empty() && state.messages.is_empty());
    state.pins.finish("400", generation, Ok(pin_page("400")));
    assert!(state.pins.page.items.is_empty());
    assert!(!state.apply_history("400", vec![message("900", "400")]));
}

#[test]
fn non_text_types_do_not_become_selectable_or_accept_old_text_history() {
    for kind in [2, 4, 13, 15, 255] {
        let mut state = fixture();
        populate_selection(&mut state);
        upsert(&mut state, json!({"id":"100","guild_id":"10","type":kind}));
        assert!(state.selected_channel.is_empty());
        assert!(state.messages.is_empty() && state.members.is_empty());
        assert!(state.pins.page.items.is_empty());
        state.select_channel("100".into());
        assert!(state.selected_channel.is_empty());
        assert!(!state.apply_history("100", vec![message("900", "100")]));
        assert_eq!(
            state.guilds[0]
                .channels
                .iter()
                .find(|c| c.id == "100")
                .unwrap()
                .kind,
            kind
        );
    }
    let mut state = fixture();
    populate_selection(&mut state);
    upsert(&mut state, json!({"id":"100","guild_id":"10","type":5}));
    assert_eq!(state.selected_channel, "100");
    assert_eq!(state.messages.len(), 1);
}

#[test]
fn voice_metadata_survives_rename_and_move_and_is_removed_only_for_its_channel() {
    let mut state = fixture();
    for (user, destination) in [("1", "103"), ("2", "103"), ("3", "104")] {
        let voice: VoiceState = serde_json::from_value(json!({
            "guild_id":"10","user_id":user,"channel_id":destination,
            "self_mute":true,"self_deaf":false,"suppress":true,
            "member":{"user":{"id":user,"username":"Synthetic voice peer"},"nick":"Guild nickname"}
        }))
        .unwrap();
        state.apply_gateway(Event::VoiceStateUpdate(voice));
    }
    upsert(
        &mut state,
        json!({"id":"103","guild_id":"10","type":2,"name":"Renamed voice","parent_id":"41"}),
    );
    assert_eq!(state.voice_participants.len(), 3);
    assert_eq!(
        state.voice.as_ref().unwrap().channel_id.as_deref(),
        Some("103")
    );
    for participant in &state.voice_participants {
        assert_eq!(participant.nick.as_deref(), Some("Guild nickname"));
        assert_eq!(participant.self_mute, Some(true));
        assert_eq!(participant.self_deaf, Some(false));
        assert_eq!(participant.suppress, Some(true));
    }
    delete(&mut state, "103");
    assert!(state.voice.is_none());
    assert_eq!(state.voice_participants.len(), 1);
    assert_eq!(state.voice_participants[0].channel_id, "104");
    assert_eq!(state.selected_channel, "100");
    upsert(&mut state, json!({"id":"104","guild_id":"10","type":0}));
    assert!(state.voice_participants.is_empty());
}

#[test]
fn unavailable_guilds_and_unknown_targets_are_not_enabled_by_channel_events() {
    let mut state = fixture();
    state.apply_gateway(Event::GuildCreate(guild(
        json!({"id":"30","unavailable":true}),
    )));
    upsert(&mut state, json!({"id":"300","guild_id":"30","type":0}));
    assert!(state.guilds[2].channels.is_empty());
    state.select_channel("300".into());
    state.select_channel("999".into());
    assert_eq!(state.selected_channel, "100");
    assert_eq!(state.omitted_channels, 1);
}

#[test]
fn ready_reordering_keeps_selection_by_channel_and_guild_ids() {
    let mut state = fixture();
    state.select_channel("200".into());
    populate_selection(&mut state);
    let timeline = state.messages.clone();
    let ready = Ready {
        user: state.user.clone(),
        guilds: vec![state.guilds[1].clone(), state.guilds[0].clone()],
        private_channels: state.private_channels.clone(),
        ..Default::default()
    };
    state.apply_gateway(Event::Ready(ready));
    assert_eq!(state.selected_channel, "200");
    assert_eq!(state.selected_guild, 0);
    assert_eq!(state.messages, timeline);
    state.select_channel("400".into());
    let ready = Ready {
        user: state.user.clone(),
        guilds: vec![state.guilds[1].clone(), state.guilds[0].clone()],
        private_channels: state.private_channels.clone(),
        ..Default::default()
    };
    state.apply_gateway(Event::Ready(ready));
    assert_eq!(state.selected_channel, "400");
    assert_eq!(state.guilds[state.selected_guild].id, "20");
}

#[test]
fn a_different_ready_user_does_not_inherit_history_for_a_shared_channel_id() {
    let mut state = fixture();
    populate_selection(&mut state);
    let generation = state.pins.start("100".into());
    state.apply_gateway(Event::Ready(Ready {
        user: User {
            id: "9".into(),
            username: "Another synthetic self".into(),
            ..Default::default()
        },
        guilds: state.guilds.clone(),
        ..Default::default()
    }));
    assert_eq!(state.selected_channel, "100");
    assert!(state.messages.is_empty() && state.members.is_empty());
    state.pins.finish("100", generation, Ok(pin_page("100")));
    assert!(state.pins.page.items.is_empty());
}

#[test]
fn guild_replacement_clears_a_removed_selection_without_selecting_another_target() {
    let mut state = fixture();
    let generation = populate_selection(&mut state);
    state.apply_gateway(Event::GuildCreate(guild(json!({
        "id":"10","channels":[{"id":"101","type":5}]
    }))));
    assert!(state.selected_channel.is_empty());
    assert!(state.messages.is_empty() && state.members.is_empty());
    assert_ne!(state.pins.generation, generation);
    assert!(!state.apply_history("100", vec![message("900", "100")]));
    state.select_channel("101".into());
    assert_eq!(state.selected_channel, "101");
}

#[test]
fn unavailable_guild_invalidates_selection_even_if_it_repeats_the_old_channel() {
    for keep_channels in [true, false] {
        let mut state = fixture();
        populate_selection(&mut state);
        let generation = state.pins.start("100".into());
        let channels = if keep_channels {
            state.guilds[0].channels.clone()
        } else {
            vec![]
        };
        state.apply_gateway(Event::GuildCreate(guild(json!({
            "id":"10","unavailable":true,"channels":channels
        }))));
        assert!(state.selected_channel.is_empty());
        assert!(state.messages.is_empty() && state.members.is_empty());
        state.pins.finish("100", generation, Ok(pin_page("100")));
        assert!(state.pins.page.items.is_empty());
        assert!(!state.apply_history("100", vec![message("900", "100")]));
        state.select_channel("100".into());
        assert!(state.selected_channel.is_empty());
    }
}

fn voice_data(user: &str, destination: Option<&str>) -> Value {
    json!({"user_id":user,"channel_id":destination,"self_mute":false})
}

fn voice_guild(state: &AppState, voices: Value) -> Guild {
    guild(json!({"id":"10","channels":state.guilds[0].channels,"voice_states":voices}))
}

#[test]
fn guild_and_supplement_snapshots_cannot_undo_incremental_leave_move_flags_or_nickname() {
    for guild_first in [true, false] {
        let mut state = fixture();
        state.apply_gateway(Event::GuildCreate(voice_guild(
            &state,
            json!([
                voice_data("2", Some("103")),
                voice_data("3", Some("103")),
                voice_data("4", Some("103"))
            ]),
        )));
        for user in ["1", "3"] {
            state.apply_gateway(Event::VoiceStateUpdate(
                serde_json::from_value(json!({
                    "guild_id":"10","user_id":user,"channel_id":"104","self_mute":true,
                    "member":{"nick":"Current synthetic nickname"}
                }))
                .unwrap(),
            ));
        }
        state.apply_gateway(Event::VoiceStateUpdate(
            serde_json::from_value(json!({
                "guild_id":"10","user_id":"2","channel_id":null
            }))
            .unwrap(),
        ));
        let old = json!([
            voice_data("1", Some("103")),
            voice_data("2", Some("103")),
            voice_data("3", Some("103")),
            voice_data("4", Some("103")),
            voice_data("5", Some("103"))
        ]);
        let mut snapshot = voice_guild(&state, old.clone());
        snapshot.members = vec![
            serde_json::from_value(json!({
                "user_id":"3","nick":"Old synthetic nickname"
            }))
            .unwrap(),
        ];
        let supplement: discord_native_egui::roster::Supplement = serde_json::from_value(json!({
            "guilds":[{"id":"10","voice_states":old}]
        }))
        .unwrap();
        if guild_first {
            state.apply_gateway(Event::GuildCreate(snapshot));
            state.apply_gateway(Event::RosterSupplement(supplement));
        } else {
            state.apply_gateway(Event::RosterSupplement(supplement));
            state.apply_gateway(Event::GuildCreate(snapshot));
        }
        assert!(!state.voice_participants.iter().any(|p| p.user.id == "2"));
        for user in ["1", "3"] {
            let peer = state
                .voice_participants
                .iter()
                .find(|p| p.user.id == user)
                .unwrap();
            assert_eq!(peer.channel_id, "104");
            assert_eq!(peer.self_mute, Some(true));
            assert_eq!(peer.nick.as_deref(), Some("Current synthetic nickname"));
        }
        assert_eq!(
            state.voice.as_ref().unwrap().channel_id.as_deref(),
            Some("104")
        );
        assert_eq!(state.voice_participants.len(), 4);
        state.apply_gateway(Event::GuildCreate(voice_guild(&state, json!([]))));
        assert_eq!(
            state.voice_participants.len(),
            2,
            "complete empty snapshots only clear unfenced peers"
        );
        assert!(state.voice.is_some());
    }
}

#[test]
fn partial_and_unknown_guild_voice_metadata_do_not_remove_unlisted_peers() {
    let mut state = fixture();
    state.apply_gateway(Event::GuildCreate(voice_guild(
        &state,
        json!([voice_data("2", Some("103")), voice_data("3", Some("104"))]),
    )));
    state.apply_gateway(Event::GuildCreate(voice_guild(
        &state,
        json!([voice_data("2", Some("103")), null]),
    )));
    assert_eq!(state.voice_participants.len(), 2);
    assert!(state.voice_roster_incomplete);
    for unknown in [Value::Null, json!({"unexpected":"shape"})] {
        state.apply_gateway(Event::GuildCreate(voice_guild(&state, unknown)));
        assert_eq!(state.voice_participants.len(), 2);
    }
    state.apply_gateway(Event::GuildCreate(guild(json!({
        "id":"10","channels":state.guilds[0].channels
    }))));
    assert_eq!(state.voice_participants.len(), 2);
    let truncated: Vec<_> = (100..165)
        .map(|id| voice_data(&id.to_string(), Some("103")))
        .collect();
    state.apply_gateway(Event::GuildCreate(voice_guild(&state, json!(truncated))));
    assert!(state.voice_participants.iter().any(|p| p.user.id == "3"));
    assert_eq!(state.voice_participants.len(), 66);
    assert!(state.omission_warning().unwrap().contains("voz parcial"));
    state.apply_gateway(Event::GuildCreate(voice_guild(&state, json!([]))));
    assert!(state.voice_participants.is_empty());
}

#[test]
fn snapshot_capacity_preserves_incremental_peers_and_fence_overflow_blocks_both_sources() {
    use discord_native_egui::state::VOICE_PARTICIPANT_LIMIT;
    let mut state = fixture();
    for id in 1000..1000 + VOICE_PARTICIPANT_LIMIT {
        state.apply_gateway(Event::VoiceStateUpdate(
            serde_json::from_value(json!({
                "guild_id":"10","user_id":id.to_string(),"channel_id":"103"
            }))
            .unwrap(),
        ));
    }
    state.apply_gateway(Event::GuildCreate(voice_guild(
        &state,
        json!([voice_data("999", Some("103"))]),
    )));
    let supplement: discord_native_egui::roster::Supplement = serde_json::from_value(json!({
        "guilds":[{"id":"10","voice_states":[voice_data("999",Some("103"))]}]
    }))
    .unwrap();
    state.apply_gateway(Event::RosterSupplement(supplement.clone()));
    assert_eq!(state.voice_participants.len(), VOICE_PARTICIPANT_LIMIT);
    assert!(!state.voice_participants.iter().any(|p| p.user.id == "999"));
    state.apply_gateway(Event::VoiceStateUpdate(
        serde_json::from_value(json!({
            "guild_id":"10","user_id":"999","channel_id":null
        }))
        .unwrap(),
    ));
    assert!(state.voice_supplement_blocked && state.voice_roster_incomplete);
    state.apply_gateway(Event::GuildCreate(voice_guild(
        &state,
        json!([voice_data("999", Some("103"))]),
    )));
    state.apply_gateway(Event::RosterSupplement(supplement));
    assert_eq!(state.voice_roster_updates.len(), VOICE_PARTICIPANT_LIMIT);
    assert!(!state.voice_participants.iter().any(|p| p.user.id == "999"));
    assert_eq!(state.voice_participants.len(), VOICE_PARTICIPANT_LIMIT);
    state.apply_gateway(Event::Ready(Ready {
        user: state.user.clone(),
        guilds: vec![voice_guild(&state, json!([voice_data("999", Some("103"))]))],
        ..Default::default()
    }));
    assert!(!state.voice_supplement_blocked);
    assert!(state.voice_roster_updates.is_empty());
    assert_eq!(state.voice_participants.len(), 1);
    assert_eq!(state.voice_participants[0].user.id, "999");
}

#[test]
fn ready_selects_the_actual_guild_of_the_first_supported_text_channel() {
    let mut state = AppState::default();
    let ready = Ready {
        user: User {
            id: "1".into(),
            username: "Synthetic self".into(),
            ..Default::default()
        },
        guilds: vec![
            guild(json!({"id":"10","channels":[{"id":"150","type":15}]})),
            guild(json!({"id":"20","channels":[{"id":"200","type":5}]})),
        ],
        ..Default::default()
    };
    state.apply_gateway(Event::Ready(ready));
    assert_eq!(state.selected_channel, "200");
    assert_eq!(state.selected_guild, 1);
}

#[test]
fn history_rejects_empty_deleted_or_mixed_channel_responses_atomically() {
    let mut state = fixture();
    assert!(!state.apply_history("100", vec![message("900", "100"), message("901", "200")]));
    assert!(state.messages.is_empty() && state.members.is_empty());
    delete(&mut state, "100");
    assert!(!state.apply_history("", vec![message("900", "")]));
    assert!(!state.push_message(message("900", "")));
    state.apply_gateway(Event::MessageCreate(message("901", "")));
    assert!(state.messages.is_empty() && state.members.is_empty());
}

#[test]
fn older_metadata_does_not_roll_back_last_message_activity() {
    let mut state = fixture();
    for incoming in [Some("900"), None, Some("800")] {
        upsert(
            &mut state,
            json!({"id":"100","guild_id":"10","type":0,"last_message_id":incoming}),
        );
        upsert(
            &mut state,
            json!({"id":"400","type":1,"last_message_id":incoming}),
        );
        assert_eq!(
            state.guilds[0]
                .channels
                .iter()
                .find(|c| c.id == "100")
                .unwrap()
                .last_message_id
                .as_deref(),
            Some("900")
        );
        assert_eq!(
            state.private_channels[0].last_message_id.as_deref(),
            Some("900")
        );
    }
}

#[test]
fn channel_and_guild_caps_apply_to_creates_but_allow_updates_and_reuse_after_delete() {
    let mut state = AppState::default();
    let mut guilds: Vec<Guild> = (0..MAX_GUILDS)
        .map(|i| Guild {
            id: (10 + i).to_string(),
            ..Default::default()
        })
        .collect();
    guilds[0].channels = (0..MAX_CHANNELS - 1)
        .map(|i| Channel {
            id: (100_000 + i).to_string(),
            kind: 0,
            ..Default::default()
        })
        .collect();
    state.apply_gateway(Event::Ready(Ready {
        user: User {
            id: "1".into(),
            username: "Synthetic self".into(),
            ..Default::default()
        },
        guilds,
        private_channels: vec![channel(json!({"id":"400","type":1}))],
        ..Default::default()
    }));
    assert_eq!(state.retained_channel_count(), MAX_CHANNELS);
    upsert(&mut state, json!({"id":"900000","guild_id":"10","type":4}));
    assert_eq!(state.retained_channel_count(), MAX_CHANNELS);
    assert_eq!(state.omitted_channels, 1);
    assert_eq!(state.guilds[0].omitted_channels, 1);
    upsert(
        &mut state,
        json!({"id":"100000","guild_id":"10","type":0,"name":"Update at capacity"}),
    );
    assert_eq!(state.selected_channel_name(), "Update at capacity");
    assert_eq!(state.omitted_channels, 1);
    delete(&mut state, "100001");
    upsert(&mut state, json!({"id":"900000","guild_id":"10","type":4}));
    assert_eq!(state.retained_channel_count(), MAX_CHANNELS);
    state.apply_gateway(Event::GuildCreate(guild(json!({"id":"9999"}))));
    assert_eq!(state.guilds.len(), MAX_GUILDS);
    assert_eq!(state.omitted_guilds, 1);
    assert!(state.omission_warning().is_some());
}

#[test]
fn manually_constructed_channel_updates_keep_ids_and_utf8_names_bounded() {
    let mut state = fixture();
    let count = state.retained_channel_count();
    for invalid in [
        Channel {
            id: "x".repeat(65),
            guild_id: Some("10".into()),
            ..Default::default()
        },
        Channel {
            id: "999".into(),
            guild_id: Some("x".repeat(65)),
            ..Default::default()
        },
        Channel {
            id: "999".into(),
            guild_id: Some("10".into()),
            parent_id: Some("x".repeat(65)),
            ..Default::default()
        },
    ] {
        state.apply_gateway(Event::ChannelUpsert(invalid));
    }
    assert_eq!(state.retained_channel_count(), count);
    state.apply_gateway(Event::ChannelUpsert(Channel {
        id: "100".into(),
        guild_id: Some("10".into()),
        name: "界".repeat(1000),
        ..Default::default()
    }));
    let name = state.selected_channel_name();
    assert!(name.len() <= discord_native_egui::model::MAX_NAME_BYTES);
    assert!(name.chars().all(|c| c == '界'));
    assert_eq!(state.retained_channel_count(), count);
}
