//! Offline synthetic regression cases. To be run by principal after integration.
use discord_native_egui::{
    channel_settings::{Edit,Setting},
    permissions::Decision,
    protocol::GatewayEvent,
    state::AppState,
    worker::Command,
};
use serde_json::{json,Value};
use discord_native_egui::rest::{AuthSession, RestClient, RestError};
use std::sync::{Arc,atomic::{AtomicUsize,Ordering}};

fn edit(kind:u8,setting:Setting)->Edit{
    Edit{guild:"10".into(),channel:"100".into(),kind,setting}
}
fn state(bits:&str,kind:u8)->AppState{
    let mut s=AppState::default();s.user.id="1".into();
    let data=json!({"id":"10","name":"Offline","owner_id":"99",
        "roles":[{"id":"10","permissions":bits}],
        "members":[{"user":{"id":"1","username":"Offline"},"roles":[],"communication_disabled_until":null}],
        "channels":[{"id":"100","type":kind,"permission_overwrites":[],"topic":"Assunto",
            "rate_limit_per_user":60,"bitrate":64000,"user_limit":12}]});
    s.apply_gateway(GatewayEvent::GuildCreate(serde_json::from_value(data).unwrap()));
    s
}

#[test]
fn json_has_exactly_one_documented_field(){
    for (setting,key,value) in [
        (Setting::Topic(Some("Olá".into())),"topic",json!("Olá")),
        (Setting::Topic(None),"topic",Value::Null),
        (Setting::Slowmode(21600),"rate_limit_per_user",json!(21600)),
    ]{
        let e=edit(0,setting);
        let payload=e.payload().unwrap();
        assert_eq!(payload.as_object().unwrap().len(),1);
        assert_eq!(payload.get(key),Some(&value));
    }
    assert_eq!(edit(2,Setting::Bitrate(96000)).payload().unwrap(),json!({"bitrate":96000}));
    assert_eq!(edit(2,Setting::UserLimit(0)).payload().unwrap(),json!({"user_limit":0}));
}

#[test]
fn only_supported_kind_setting_combinations_pass(){
    assert!(edit(5,Setting::Topic(Some("Anúncios".into()))).validate());
    assert!(!edit(5,Setting::Slowmode(1)).validate());
    assert!(edit(2,Setting::Slowmode(1)).validate());
    for kind in [1,3,4,10,13,15,16,255]{
        assert!(!edit(kind,Setting::Bitrate(64000)).validate());
        assert!(!edit(kind,Setting::UserLimit(1)).validate());
    }
    assert!(!edit(0,Setting::UserLimit(1)).validate());
}

#[test]
fn bounded_values_are_checked_before_http(){
    for bad in [Setting::Bitrate(7999),Setting::Bitrate(96001),Setting::UserLimit(100)]{
        assert!(!edit(2,bad).validate());
    }
    for bad in [Setting::Topic(Some("a".repeat(1025))),Setting::Topic(Some("x\0x".into()))]{
        assert!(!edit(0,bad).validate());
    }
    assert!(!edit(0,Setting::Slowmode(21601)).validate());
    let mut wrong=edit(0,Setting::Slowmode(0));wrong.channel="../../99".into();
    assert!(!wrong.validate());
}

#[test]
fn unknown_denied_reconnecting_and_kind_change_fail_closed(){
    let e=edit(0,Setting::Topic(None));
    assert_eq!(e.decision(&AppState::default()),Decision::Unknown);
    let mut allowed=state("1040",0);
    assert_eq!(e.decision(&allowed),Decision::Allowed);
    assert_eq!(e.decision(&state("1024",0)),Decision::Denied);
    assert_eq!(e.decision(&state("1040",2)),Decision::Unknown);
    allowed.apply_gateway(GatewayEvent::Reconnecting);
    assert_eq!(e.decision(&allowed),Decision::Unknown);
}

#[test]
fn response_needs_exact_target_kind_and_field_value(){
    let s=state("1040",2);
    let e=edit(2,Setting::UserLimit(12));
    let c=s.guilds[0].channels[0].clone();
    assert!(e.accepts(&c));
    let mut wrong=c.clone();wrong.user_limit=None;
    assert!(!e.accepts(&wrong));
    wrong=c.clone();wrong.user_limit=Some(13);
    assert!(!e.accepts(&wrong));
    wrong=c.clone();wrong.guild_id=Some("999".into());
    assert!(!e.accepts(&wrong));
    wrong=c;wrong.kind=13;
    assert!(!e.accepts(&wrong));
}

#[test]
fn app_command_gate_requires_own_account(){
    let s=state("1040",0);
    let e=edit(0,Setting::Slowmode(0));
    let own=Command::ChannelSetting{account:"1".into(),epoch:7,request:3,edit:e.clone()};
    let other=Command::ChannelSetting{account:"99".into(),epoch:7,request:3,edit:e};
    assert_eq!(discord_native_egui::access::command_decision(&s,&own),Decision::Allowed);
    assert_eq!(discord_native_egui::access::command_decision(&s,&other),Decision::Unknown);
}

#[tokio::test]
async fn loopback_patch_is_single_field_and_response_is_scoped(){
    use axum::{Json,Router,extract::{Path,State},routing::patch};
    use axum::response::IntoResponse;
    #[derive(Clone)]
    struct Fixture(Arc<AtomicUsize>);
    async fn handler(Path(id):Path<String>,State(state):State<Fixture>,
        headers:axum::http::HeaderMap,Json(data):Json<Value>)->axum::response::Response{
        state.0.fetch_add(1,Ordering::SeqCst);
        if id!="100"||headers.get("authorization").and_then(|h|h.to_str().ok())!=Some("fixture-token"){
            return axum::http::StatusCode::FORBIDDEN.into_response();
        }
        if data.as_object().is_none_or(|v|v.len()!=1){
            return axum::http::StatusCode::BAD_REQUEST.into_response();
        }
        if data.get("topic")==Some(&json!("wrong-guild")){
            return Json(json!({"id":"100","guild_id":"99","type":0,"topic":"wrong-guild"})).into_response();
        }
        if data.get("topic")==Some(&json!("missing-field")){
            return Json(json!({"id":"100","guild_id":"10","type":0})).into_response();
        }
        if data.get("topic")==Some(&json!("a".repeat(1024))){
            return Json(json!({"id":"100","guild_id":"10","type":0,"topic":"a".repeat(1025)})).into_response();
        }
        if data.get("topic")==Some(&json!("limited")){
            return axum::http::StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        if data.get("topic")==Some(&Value::Null)&&state.0.load(Ordering::SeqCst)==6{
            return Json(json!({"id":"100","guild_id":"10","type":0,"topic":false})).into_response();
        }
        let mut response=json!({"id":"100","guild_id":"10","type":0});
        response.as_object_mut().unwrap().extend(data.as_object().unwrap().clone());
        Json(response).into_response()
    }
    let count=Arc::new(AtomicUsize::new(0));
    let app=Router::new().route("/channels/{id}",patch(handler)).with_state(Fixture(count.clone()));
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr=listener.local_addr().unwrap();
    let server=tokio::spawn(async move{axum::serve(listener,app).await.unwrap()});
    let client=RestClient::new(&format!("http://{addr}/")).unwrap()
        .with_session(AuthSession::new("fixture-token").unwrap());
    assert_eq!(client.channel_setting(&edit(0,Setting::Slowmode(5))).await.unwrap().rate_limit_per_user,Some(5));
    assert_eq!(client.channel_setting(&edit(0,Setting::Topic(Some("Olá".into())))).await.unwrap().topic.as_deref(),Some("Olá"));
    for bad in [Setting::Topic(Some("wrong-guild".into())),
        Setting::Topic(Some("missing-field".into())),Setting::Topic(Some("a".repeat(1024))),Setting::Topic(None)]{
        assert!(matches!(client.channel_setting(&edit(0,bad)).await,Err(RestError::InvalidResponse)));
    }
    assert!(matches!(client.channel_setting(&edit(0,Setting::Topic(Some("limited".into())))).await,
        Err(RestError::Status(429))));
    assert_eq!(client.channel_setting(&edit(0,Setting::Topic(None))).await.unwrap().topic,None);
    let sent=count.load(Ordering::SeqCst);
    assert_eq!(sent,8,"one HTTP call per explicit attempted edit, including rate limit");
    assert!(matches!(client.channel_setting(&edit(2,Setting::Bitrate(7000))).await,Err(RestError::InvalidInput)));
    assert_eq!(count.load(Ordering::SeqCst),sent,"invalid inputs must not send HTTP");
    server.abort();
}
