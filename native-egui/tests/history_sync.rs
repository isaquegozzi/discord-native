//! All message identities, dates and content below are independent synthetic
//! fixtures. Do not retain account screenshots, traffic or message content.
use discord_native_egui::{
    model::Message,
    protocol::{self,GatewayEvent},
    rest::{AuthSession,RestClient},
    state::AppState,
};
use serde_json::json;

fn message(id:&str,channel:&str,year:u32)->Message{
    serde_json::from_value(json!({"id":id,"channel_id":channel,
        "author":{"id":"2","username":"Synthetic history peer"},
        "content":format!("Independent synthetic message {id}"),
        "timestamp":format!("{year}-06-15T12:00:00Z")})).unwrap()
}

#[tokio::test]
async fn newest_first_http_page_places_recent_year_at_bottom_of_timeline(){
    use axum::{Router,Json,extract::Query,routing::get};
    async fn history(Query(query):Query<std::collections::HashMap<String,String>>)->Json<Vec<Message>>{
        assert_eq!(query.len(),1);
        assert_eq!(query.get("limit").map(String::as_str),Some("50"));
        // Public GET contract: newest first. The UI reads chronologically and
        // sticks to the bottom; it must finish on the recent synthetic year.
        Json(vec![message("200","400",2026),message("100","400",2025)])
    }
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address=listener.local_addr().unwrap();
    let (stop_tx,stop_rx)=tokio::sync::oneshot::channel::<()>();
    let server=tokio::spawn(async move{axum::serve(listener,Router::new().route("/channels/400/messages",get(history))).with_graceful_shutdown(async{let _=stop_rx.await;}).await.unwrap();});
    let rest=RestClient::new(&format!("http://{address}/")).unwrap().with_session(AuthSession::new("synthetic-history-token").unwrap());
    let page=rest.fetch_messages("400").await.unwrap();
    let mut state=AppState::default();state.select_channel("400".into());
    for item in &page {state.push_message(item.clone());}
    assert_eq!(state.messages.back().unwrap().timestamp.get(..4),Some("2026"),
        "newest-first HTTP order must not make the anchored bottom show an old year");
    assert_eq!(page.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["100","200"]);
    stop_tx.send(()).unwrap();server.await.unwrap();
}

#[test]
fn ready_and_incoming_messages_keep_dm_list_in_recent_activity_order(){
    let ready=protocol::parse_live_ready(&json!({"v":10,"user":{"id":"1","username":"Synthetic self"},
        "guilds":[],"session_id":"synthetic-history-session","resume_gateway_url":"ws://127.0.0.1:9/gateway",
        "private_channels":[
            {"id":"400","type":1,"last_message_id":"100","recipients":[{"id":"2","username":"First synthetic peer"}]},
            {"id":"401","type":1,"last_message_id":"300","recipients":[{"id":"3","username":"Second synthetic peer"}]}]
    }).to_string()).unwrap();
    let mut state=AppState::default();state.apply_gateway(GatewayEvent::Ready(ready));
    assert_eq!(state.private_channels[0].id,"401","READY array order is not the recency index");
    state.select_channel("401".into());
    state.apply_gateway(GatewayEvent::MessageCreate(message("400","400",2026)));
    assert_eq!(state.private_channels[0].id,"400","a fresh message promotes an unselected known DM");
    assert!(state.messages.is_empty(),"do not cache other conversations' content to order the DM list");
    state.apply_gateway(GatewayEvent::MessageCreate(message("50","401",2025)));
    assert_eq!(state.private_channels[0].id,"400","an old delayed message must not outrank fresh activity");
}

#[test]
fn late_history_snapshot_preserves_new_live_messages_edits_and_channel_isolation(){
    let mut state=AppState::default();state.select_channel("400".into());
    let mut updated=message("200","400",2026);updated.content="Synthetic update already received".into();
    state.push_message(updated.clone());state.push_message(message("300","400",2026));
    assert!(state.apply_history("400",vec![message("100","400",2025),message("200","400",2026)]));
    assert_eq!(state.messages.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["100","200","300"]);
    assert_eq!(state.messages[1].content,updated.content);
    assert!(!state.apply_history("401",vec![message("999","401",2026)]));
    assert_eq!(state.messages.back().unwrap().id,"300");
    state.apply_gateway(GatewayEvent::MessageCreate(message("150","400",2025)));
    assert_eq!(state.messages.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["100","150","200","300"]);
}

#[test]
fn history_retention_keeps_newest_messages_when_an_old_event_arrives_late(){
    let mut state=AppState::default();state.select_channel("400".into());
    for id in 1000..1512 {assert!(state.push_message(message(&id.to_string(),"400",2026)));}
    assert!(!state.push_message(message("1","400",2025)));
    assert_eq!(state.messages.len(),512);
    assert!(state.messages.capacity()<=512,"a full cache must not double its slot allocation for one incoming event");
    assert_eq!(state.messages.front().unwrap().id,"1000");
    assert_eq!(state.messages.back().unwrap().id,"1511");
}

#[test]
fn deleted_message_cannot_reappear_from_delayed_history_snapshot(){
    let mut state=AppState::default();state.select_channel("400".into());
    state.push_message(message("100","400",2026));
    state.apply_gateway(GatewayEvent::MessageDelete(protocol::MessageDeleted{
        id:"100".into(),channel_id:"400".into(),
    }));
    assert!(state.messages.is_empty());
    // HTTP was already in flight before the delete event reached the UI.
    assert!(state.apply_history("400",vec![message("100","400",2026),message("200","400",2026)]));
    assert_eq!(state.messages.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["200"]);
    // A late Gateway create for the same deleted ID must not undo the deletion.
    state.apply_gateway(GatewayEvent::MessageCreate(message("100","400",2026)));
    assert_eq!(state.messages.len(),1);
    // Selection-local deletion history must not hide an unrelated later selection.
    state.select_channel("401".into());
    state.select_channel("400".into());
    assert!(state.apply_history("400",vec![message("100","400",2026)]));
    assert_eq!(state.messages.front().unwrap().id,"100");
}
