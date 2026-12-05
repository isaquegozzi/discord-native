//! Synthetic metadata and literal loopback only. Never starts a live account,
//! physical device, relationship action, or unsolicited outgoing message.
use discord_native_egui::{
    model::Message,
    protocol::{self, GatewayEvent},
    rest::{AuthSession, RestClient, RestError},
    social::{self, PinItem, PinPage, Pins, Presence, PresenceUser, Status},
    state::AppState,
};
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn ready(url: &str) -> Value {
    json!({
        "v":10,"user":{"id":"1","username":"Synthetic self"},
        "session_id":"synthetic-social-session","resume_gateway_url":url,
        "guilds":[],"private_channels":[{"id":"400","type":1,"recipient_ids":["2"]}],
        "users":[{"id":"2","username":"Synthetic peer","global_name":"Peer display"}],
        "relationships":[{"id":"2","type":1}]
    })
}
fn message(id: &str, channel: &str) -> Message {
    serde_json::from_value(json!({
        "id":id,"channel_id":channel,"author":{"id":"2","username":"Synthetic peer"},
        "content":"Synthetic pin content","timestamp":"2026-10-15T13:00:00Z"
    }))
    .unwrap()
}
fn page(channel: &str) -> PinPage {
    PinPage {
        items: vec![PinItem {
            pinned_at: "2026-10-15T13:01:00Z".into(),
            message: message("500", channel),
        }],
        has_more: false,
    }
}

#[test]
fn ready_resolves_relationship_and_dm_references_without_inventing_presence() {
    let mut data = ready("ws://127.0.0.1:12345/gateway");
    data["private_channels"][0]["recipients"] = json!([{"id":"2"}]);
    let parsed = protocol::parse_live_ready(&data.to_string()).unwrap();
    let mut state = AppState::default();
    state.apply_gateway(GatewayEvent::Ready(parsed));
    assert!(state.social.relationships_received);
    assert_eq!(state.social.relationships.len(), 1);
    assert_eq!(
        state.private_channels[0].recipients[0]
            .global_name
            .as_deref(),
        Some("Peer display")
    );
    assert_eq!(state.social.presence("2"), Status::Unknown);
    let presence:Presence=serde_json::from_value(json!({"user":{"id":"2"},"status":"idle","activities":[{"name":"Synthetic activity","type":0}]})).unwrap();
    state.apply_gateway(GatewayEvent::Presence(presence));
    assert_eq!(state.social.presence("2"), Status::Idle);
    assert_eq!(
        state.social.presences["2"].activity(),
        Some("Synthetic activity")
    );
    state.apply_gateway(GatewayEvent::Reconnecting);
    assert_eq!(state.social.presence("2"), Status::Unknown);
    assert_eq!(state.social.relationships.len(), 1);
    state.apply_gateway(GatewayEvent::RelationshipRemove(protocol::ResourceId {
        id: "2".into(),
    }));
    assert!(state.social.relationships.is_empty());
}

#[test]
fn optional_ready_metadata_is_streamed_capped_and_distinguishes_missing_from_empty() {
    let mut data = ready("ws://127.0.0.1:12345/gateway");
    data["relationships"] = json!({"unexpected":"not a list"});
    data["users"] = json!([{"id":"9","unknown":[0,0,0]},{"id":"2","username":"Synthetic peer","unknown":"discard me"}]);
    let parsed = protocol::parse_live_ready(&data.to_string()).unwrap();
    assert!(parsed.social.relationships.is_none());
    assert_eq!(parsed.social.users.len(), 1);
    assert_eq!(parsed.social.omitted, 2);
    // This also checks RawValue admission when serde is driven from Value.
    let parsed: protocol::Ready = serde_json::from_value(data.clone()).unwrap();
    assert!(parsed.social.relationships.is_none());
    data["relationships"] = Value::Array(
        (0..social::SOCIAL_LIMIT + 17)
            .map(|i| json!({"id":(i+100).to_string(),"type":1}))
            .collect(),
    );
    data["merged_presences"] = json!({"friends":[{"user_id":"2","status":"dnd","activities":[{"name":"Custom Status","state":"Synthetic status","type":4}]}]});
    let parsed = protocol::parse_live_ready(&data.to_string()).unwrap();
    assert_eq!(
        parsed.social.relationships.as_ref().unwrap().len(),
        social::SOCIAL_LIMIT
    );
    assert_eq!(parsed.social.omitted, 18);
    assert_eq!(
        parsed.social.presences[0].activity(),
        Some("Synthetic status")
    );
    data["relationships"] = json!([]);
    assert!(
        protocol::parse_live_ready(&data.to_string())
            .unwrap()
            .social
            .relationships
            .unwrap()
            .is_empty()
    );
}

#[test]
fn social_updates_replace_in_place_reject_mismatched_ids_and_keep_bounded_state() {
    let mut social = social::SocialState::default();
    for name in ["First synthetic name", "Updated synthetic name"] {
        social.upsert_relationship(
            serde_json::from_value(json!({"id":"2","type":1,"user":{"id":"2","username":name}}))
                .unwrap(),
        );
    }
    assert_eq!(social.relationships.len(), 1);
    assert_eq!(social.user("2").unwrap().username, "Updated synthetic name");
    social.upsert_relationship(
        serde_json::from_value(
            json!({"id":"2","type":2,"user":{"id":"3","username":"Wrong identity"}}),
        )
        .unwrap(),
    );
    assert_eq!(social.relationships["2"].kind, 1);
    for i in 0..social::SOCIAL_LIMIT + 19 {
        social.upsert_presence(Presence {
            user: Some(PresenceUser {
                id: (i + 100).to_string(),
            }),
            status: Status::Online,
            ..Default::default()
        });
    }
    assert_eq!(social.presences.len(), social::SOCIAL_LIMIT);
    social.upsert_presence(Presence {
        user_id: Some("2".into()),
        status: Status::Dnd,
        ..Default::default()
    });
    assert_eq!(
        social.presence("2"),
        Status::Dnd,
        "a known friend displaces unrelated presence metadata at the cap"
    );
    assert_eq!(social.presences.len(), social::SOCIAL_LIMIT);
    social.upsert_presence(Presence {
        user: Some(PresenceUser { id: "2".into() }),
        user_id: Some("3".into()),
        status: Status::Offline,
        ..Default::default()
    });
    assert_eq!(social.presence("2"), Status::Dnd);
    social.apply_snapshot(Default::default(), true);
    assert!(!social.relationships_received);
    assert!(
        social.users.is_empty() && social.presences.is_empty() && social.relationships.is_empty()
    );
}

#[test]
fn pins_ignore_old_channel_replies_and_preserve_concurrent_change_notice() {
    let mut pins = Pins::default();
    let old = pins.start("400".into());
    pins.clear();
    let current = pins.start("401".into());
    pins.finish("400", old, Ok(page("400")));
    assert!(pins.loading && pins.page.items.is_empty());
    pins.mark_stale();
    pins.finish("401", current, Ok(page("401")));
    assert!(!pins.loading && pins.stale);
    assert_eq!(pins.page.items[0].message.channel_id, "401");
    let mut state = AppState::default();
    state.selected_channel = "401".into();
    state.pins = pins;
    state.apply_gateway(GatewayEvent::MessageDelete(protocol::MessageDeleted {
        id: "500".into(),
        channel_id: "401".into(),
    }));
    assert!(state.pins.page.items.is_empty());
    state.select_channel("402".into());
    state.pins.finish("401", current, Ok(page("401")));
    assert!(state.pins.page.items.is_empty() && state.pins.channel.is_empty());
}

#[test]
fn demo_rejects_every_new_network_command() {
    use discord_native_egui::{presentation, worker::Command};
    for command in [
        Command::OpenDm("2".into()),
        Command::FetchPins {
            channel: "400".into(),
            before: None,
            generation: 1,
        },
        Command::SetPin {
            channel: "400".into(),
            message: "500".into(),
            pinned: true,
            generation: 1,
        },
    ] {
        assert!(!presentation::command_allowed(true, false, &command));
    }
    assert!(!AppState::default().social.relationships_received);
    assert!(AppState::demo().social.relationships_received);
}

#[test]
fn explicit_offline_workload_retains_full_social_caps_without_authentication() {
    let mut state = AppState::demo();
    let before = state.messages.clone();
    social::load_offline_fixture(&mut state).unwrap();
    assert_eq!(state.social.relationships.len(), social::SOCIAL_LIMIT);
    assert_eq!(state.social.presences.len(), social::SOCIAL_LIMIT);
    assert_eq!(state.pins.page.items.len(), social::PIN_LIMIT);
    assert_eq!(state.messages, before);
    assert!(!state.locally_authenticated);
    state.locally_authenticated = true;
    assert!(social::load_offline_fixture(&mut state).is_err());
}

#[tokio::test]
async fn explicit_dm_and_pin_http_actions_validate_bindings_empty_ack_and_no_retry() {
    use axum::{
        Json, Router,
        extract::{Path, Query, State},
        http::StatusCode,
        response::{IntoResponse, Response},
        routing::{get, post, put},
    };
    #[derive(Clone)]
    struct Fixture {
        calls: Arc<AtomicUsize>,
    }
    async fn dm(State(state): State<Fixture>, Json(body): Json<Value>) -> Response {
        state.calls.fetch_add(1, Ordering::SeqCst);
        let id = body["recipient_id"].as_str().unwrap();
        if id == "4" {
            return Json(json!({"id":"400","type":1,"recipients":null,"recipient_ids":["4"]}))
                .into_response();
        }

        Json(json!({"id":"400","type":1,"recipients":[{"id":if id=="3"{"9"}else{id},"username":"Synthetic peer"}]})).into_response()
    }
    async fn pins(
        State(state): State<Fixture>,
        Path(channel): Path<String>,
        Query(query): Query<std::collections::HashMap<String, String>>,
    ) -> Response {
        state.calls.fetch_add(1, Ordering::SeqCst);
        assert_eq!(query.get("limit").map(String::as_str), Some("50"));
        if channel == "429" {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        if channel == "401" {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"captcha_key":["synthetic"]})),
            )
                .into_response();
        }
        if let Some(before) = query.get("before") {
            assert_eq!(before, "2026-10-15T13:00:00+00:00");
        }
        let count = if channel == "51" { 51 } else { 1 };
        let items:Vec<Value>=(0..count).map(|i|json!({"pinned_at":"2026-10-15T13:01:00Z","message":message(&(500+i).to_string(),if channel=="499"{"9"}else{&channel})})).collect();
        Json(json!({"items":items,"has_more":false})).into_response()
    }
    async fn mutate(
        State(state): State<Fixture>,
        Path((channel, _message)): Path<(String, String)>,
    ) -> StatusCode {
        state.calls.fetch_add(1, Ordering::SeqCst);
        if channel == "403" {
            StatusCode::FORBIDDEN
        } else {
            StatusCode::NO_CONTENT
        }
    }
    let fixture = Fixture {
        calls: Arc::new(AtomicUsize::new(0)),
    };
    let app = Router::new()
        .route("/users/@me/channels", post(dm))
        .route("/channels/{channel}/messages/pins", get(pins))
        .route(
            "/channels/{channel}/messages/pins/{message}",
            put(mutate).delete(mutate),
        )
        .with_state(fixture.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stop_rx.await;
            })
            .await
            .unwrap();
    });
    let client = RestClient::new(&format!("http://{address}/"))
        .unwrap()
        .with_session(AuthSession::new("synthetic-social-fixture-token").unwrap());
    assert_eq!(client.open_dm("2").await.unwrap().id, "400");
    assert_eq!(client.open_dm("4").await.unwrap().recipient_ids, vec!["4"]);
    assert!(matches!(
        client.open_dm("3").await,
        Err(RestError::InvalidResponse)
    ));
    let before = fixture.calls.load(Ordering::SeqCst);
    assert!(matches!(
        client.open_dm("2/../../auth").await,
        Err(RestError::InvalidInput)
    ));
    assert_eq!(fixture.calls.load(Ordering::SeqCst), before);
    let page = client
        .fetch_pins("400", Some("2026-10-15T13:00:00+00:00"))
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert!(page.items[0].message.pinned);
    client.set_pin("400", "500", true).await.unwrap();
    client.set_pin("400", "500", false).await.unwrap();
    assert!(matches!(
        client.set_pin("403", "500", true).await,
        Err(RestError::Status(403))
    ));
    let before = fixture.calls.load(Ordering::SeqCst);
    assert!(matches!(
        client.fetch_pins("429", None).await,
        Err(RestError::Status(429))
    ));
    assert_eq!(fixture.calls.load(Ordering::SeqCst), before + 1);
    assert!(matches!(
        client.fetch_pins("401", None).await,
        Err(RestError::AuthenticationChallenge)
    ));
    assert!(matches!(
        client.fetch_pins("499", None).await,
        Err(RestError::InvalidResponse)
    ));
    assert!(matches!(
        client.fetch_pins("51", None).await,
        Err(RestError::InvalidResponse)
    ));
    stop_tx.send(()).unwrap();
    server.await.unwrap();
}

#[tokio::test]
async fn gateway_social_dispatches_survive_bad_optional_metadata_and_deliver_fresh_messages() {
    use discord_native_egui::gateway::GatewayClient;
    use futures_util::{SinkExt, StreamExt};
    use tokio_tungstenite::{accept_async, tungstenite::Message as Ws};
    tokio::time::timeout(Duration::from_secs(4),async{
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url=format!("ws://{}/gateway",listener.local_addr().unwrap());let server_url=url.clone();
        let beats=Arc::new(AtomicUsize::new(0));let peer_beats=beats.clone();
        let server=tokio::spawn(async move{
            let (tcp,_)=listener.accept().await.unwrap();let mut ws=accept_async(tcp).await.unwrap();
            ws.send(Ws::Text(json!({"op":10,"d":{"heartbeat_interval":200}}).to_string().into())).await.unwrap();
            loop{let msg=ws.next().await.unwrap().unwrap();if let Ws::Text(text)=msg{let data:Value=serde_json::from_str(&text).unwrap();if data["op"]==2{break;}if data["op"]==1{peer_beats.fetch_add(1,Ordering::SeqCst);ws.send(Ws::Text(json!({"op":11,"d":data["d"]}).to_string().into())).await.unwrap();}}}
            let dispatches=vec![
                ("READY",ready(&server_url)),
                ("READY_SUPPLEMENTAL",json!({"merged_presences":{"friends":[{"user_id":"2","status":"online"}]}})),
                ("RELATIONSHIP_ADD",json!({"id":"3","type":3,"user":{"id":"3","username":"Synthetic request"}})),
                ("PRESENCE_UPDATE",json!({"user":{"id":"2"},"status":"dnd"})),
                ("PRESENCE_UPDATE",json!({"user":7,"status":[]})),
                ("CHANNEL_CREATE",json!({"id":"401","type":1,"recipient_ids":["2"],"recipients":null,"position":null})),
                ("CHANNEL_PINS_UPDATE",json!({"channel_id":"400"})),
                ("MESSAGE_CREATE",serde_json::to_value(message("501","400")).unwrap()),
            ];
            let mut sequence=0;
            for (name,data) in dispatches {
                if name=="MESSAGE_CREATE" {
                    for index in 0..512 {
                        sequence+=1;
                        ws.send(Ws::Text(json!({"op":0,"t":"PRESENCE_UPDATE","s":sequence,"d":{"user_id":"2","status":if index==511{"offline"}else{"online"}}}).to_string().into())).await.unwrap();
                    }
                }
                sequence+=1;
                ws.send(Ws::Text(json!({"op":0,"t":name,"s":sequence,"d":data}).to_string().into())).await.unwrap();
            }
            while let Some(Ok(frame))=ws.next().await{match frame{Ws::Text(text)=>{let data:Value=serde_json::from_str(&text).unwrap();if data["op"]==1{peer_beats.fetch_add(1,Ordering::SeqCst);ws.send(Ws::Text(json!({"op":11,"d":data["d"]}).to_string().into())).await.unwrap();}},Ws::Close(_)=>break,_=>{}}}
        });
        let mut handle=GatewayClient::connect_from_url(&url,AuthSession::new("synthetic-social-fixture-token").unwrap(),0).await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
        let mut state=AppState::default();let mut partial=0;let mut seen_message=false;
        loop{
            let event=handle.next_event().await.expect("Gateway stopped before fresh message");
            if matches!(event,GatewayEvent::SocialPartial){partial+=1;}
            if let GatewayEvent::SocialSnapshot(snapshot)=&event{partial+=snapshot.omitted;}
            assert!(!matches!(event,GatewayEvent::Reconnecting));
            let done=matches!(&event,GatewayEvent::MessageCreate(m)if m.id=="501");
            seen_message|=done;state.apply_gateway(event);if seen_message&&state.social.presence("2")==Status::Offline{break;}
        }
        assert_eq!(partial,1);assert_eq!(state.social.presence("2"),Status::Offline);
        assert_eq!(state.social.relationships["3"].kind,3);
        assert_eq!(state.private_channels.len(),2);assert_eq!(state.messages.back().unwrap().id,"501");
        assert!(beats.load(Ordering::SeqCst)>0,"heartbeat must progress while the consumer is stalled");
        handle.shutdown().await.unwrap();server.await.unwrap();
    }).await.unwrap();
}
