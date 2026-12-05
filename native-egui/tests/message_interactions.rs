//! Independent synthetic message fixtures; no account or message traffic.
use discord_native_egui::{message_actions::{Emoji,MessageMeta,MessageReference,ReplyPreview},model::{Message,User},protocol::{GatewayEvent,MessageDeleted,MessageReaction,MessageUpdate,ReactionsCleared},state::AppState};
use serde_json::json;

fn state()->AppState {
    let mut state=AppState{user:User{id:"1".into(),username:"Synthetic self".into(),..Default::default()},..Default::default()};
    state.select_channel("100".into());
    state.push_message(Message{id:"200".into(),channel_id:"100".into(),author:state.user.clone(),content:"Synthetic original".into(),..Default::default()});
    state
}
fn reaction(user:&str)->MessageReaction {
    MessageReaction{user_id:user.into(),message_id:"200".into(),channel_id:"100".into(),emoji:Emoji::unicode("👍"),kind:0,burst:false}
}
#[test]
fn own_http_ack_and_gateway_reaction_are_idempotent_in_both_orders() {
    for gateway_first in [false,true] {
        let mut state=state();
        if gateway_first {state.apply_gateway(GatewayEvent::ReactionAdd(reaction("1")));}
        state.confirm_own_reaction("100","200",&Emoji::unicode("👍"),true);
        if !gateway_first {state.apply_gateway(GatewayEvent::ReactionAdd(reaction("1")));}
        assert_eq!(state.messages[0].interaction.reactions[0].count,1);
        assert!(state.messages[0].interaction.reactions[0].me);
        state.apply_gateway(GatewayEvent::ReactionAdd(reaction("2")));
        assert_eq!(state.messages[0].interaction.reactions[0].count,2);
        if gateway_first {state.apply_gateway(GatewayEvent::ReactionRemove(reaction("1")));}
        state.confirm_own_reaction("100","200",&Emoji::unicode("👍"),false);
        if !gateway_first {state.apply_gateway(GatewayEvent::ReactionRemove(reaction("1")));}
        assert_eq!(state.messages[0].interaction.reactions[0].count,1);
        assert!(!state.messages[0].interaction.reactions[0].me);
    }
}
#[test]
fn burst_is_counted_but_never_impersonates_a_normal_self_reaction() {
    let mut state=state();let mut burst=reaction("1");burst.kind=1;burst.burst=true;
    state.apply_gateway(GatewayEvent::ReactionAdd(burst));
    assert_eq!(state.messages[0].interaction.reactions[0].count,1);
    assert!(!state.messages[0].interaction.reactions[0].me);
    state.confirm_own_reaction("100","200",&Emoji::unicode("👍"),true);
    assert_eq!(state.messages[0].interaction.reactions[0].count,2);
}
#[test]
fn reaction_resets_and_other_channels_do_not_leave_stale_chips() {
    let mut state=state();state.apply_gateway(GatewayEvent::ReactionAdd(reaction("2")));
    let revision=state.messages[0].interaction.reaction_revision;
    let mut other=reaction("3");other.channel_id="101".into();state.apply_gateway(GatewayEvent::ReactionAdd(other));
    assert_eq!(state.messages[0].interaction.reactions[0].count,1);
    assert_eq!(state.messages[0].interaction.reaction_revision,revision);
    state.apply_gateway(GatewayEvent::ReactionsCleared(ReactionsCleared{channel_id:"100".into(),message_id:"200".into(),emoji:Some(Emoji::unicode("👍"))}));
    assert!(state.messages[0].interaction.reactions.is_empty());
    assert_ne!(state.messages[0].interaction.reaction_revision,revision);
}
#[test]
fn editing_preserves_attachments_and_reactions_while_history_is_in_flight() {
    let mut state=state();state.confirm_own_reaction("100","200",&Emoji::unicode("👍"),true);
    let old=state.messages[0].clone();
    let generation=state.pins.start("100".into());
    state.pins.finish("100",generation,Ok(discord_native_egui::social::PinPage{items:vec![discord_native_egui::social::PinItem{pinned_at:"2026-10-16T12:00:00Z".into(),message:old.clone()}],has_more:false}));
    let revision=old.interaction.revision;
    let patch:MessageUpdate=serde_json::from_value(json!({"id":"200","channel_id":"100","content":"Synthetic edit","edited_timestamp":"2026-10-16T15:00:00Z"})).unwrap();
    state.apply_gateway(GatewayEvent::MessageUpdate(patch));
    assert_ne!(state.messages[0].interaction.revision,revision);
    assert_eq!(state.messages[0].interaction.reactions[0].count,1);
    state.apply_history("100",vec![old]);
    assert_eq!(state.messages[0].content,"Synthetic edit");
    assert!(state.messages[0].interaction.edited_timestamp.is_some());
    assert_eq!(state.pins.page.items[0].message.content,"Synthetic edit");
    assert_eq!(state.pins.page.items[0].message.interaction.reactions[0].count,1);
}
#[test]
fn deleting_a_reply_target_removes_its_preview_and_cannot_be_resurrected() {
    let mut state=state();let original=state.messages[0].clone();
    state.push_message(Message{id:"201".into(),channel_id:"100".into(),author:state.user.clone(),content:"Synthetic reply".into(),interaction:MessageMeta{
        message_reference:Some(MessageReference{message_id:Some("200".into()),channel_id:Some("100".into()),..Default::default()}),
        referenced_message:Some(Some(ReplyPreview{id:"200".into(),author:state.user.clone(),content:"Synthetic original".into()})),..Default::default()
    },..Default::default()});
    state.apply_gateway(GatewayEvent::MessageDelete(MessageDeleted{id:"200".into(),channel_id:"100".into()}));
    assert_eq!(state.messages.len(),1);
    assert!(matches!(state.messages[0].interaction.referenced_message,Some(None)));
    state.apply_history("100",vec![original]);
    assert_eq!(state.messages.len(),1);
}
#[test]
fn reply_metadata_discards_nested_messages_and_bounds_content_and_reactions() {
    let mut input=json!({"id":"200","channel_id":"100","author":{"id":"1","username":"Synthetic"},"content":"Synthetic reply",
        "message_reference":{"message_id":"199","channel_id":"100"},"referenced_message":{"id":"199","author":{"id":"2","username":"Peer"},"content":"é".repeat(800),"referenced_message":{"arbitrary":"ignored"}},
        "reactions":[{"emoji":{"name":"👍","id":null},"count":3,"me":true}]});
    let parsed:Message=serde_json::from_value(input.clone()).unwrap();
    assert_eq!(parsed.interaction.referenced_message.unwrap().unwrap().content.chars().count(),300);
    assert_eq!(parsed.interaction.reactions[0].count,3);
    input["reactions"]=json!([{"emoji":{"name":"x".repeat(129)},"count":1}]);
    assert!(serde_json::from_value::<Message>(input.clone()).is_err());
    input["reactions"]=json!([]);input["referenced_message"]=serde_json::Value::Null;
    assert!(matches!(serde_json::from_value::<Message>(input).unwrap().interaction.referenced_message,Some(None)));
}
