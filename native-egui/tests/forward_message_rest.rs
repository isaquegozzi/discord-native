//! Only local HTTP: a forward references the server snapshot, never copies text.
use axum::{Json,Router,extract::State,http::StatusCode,routing::{get,post}};
use discord_native_egui::{message_actions::ForwardTarget,model::User,rest::{AuthSession,RestClient,RestError}};
use serde_json::{Value,json};
use std::sync::{Arc,Mutex};
#[derive(Clone)]
struct Replies{source:Value,receipt:Value,status:StatusCode,source_status:StatusCode,seen:Arc<Mutex<Vec<Value>>>}
struct Fixture{client:RestClient,seen:Arc<Mutex<Vec<Value>>>,task:tokio::task::JoinHandle<()>}
impl Drop for Fixture{fn drop(&mut self){self.task.abort();}}
impl Fixture{
    async fn start(source:Value,receipt:Value,status:StatusCode)->Self{
        Self::with_source_status(source,receipt,status,StatusCode::OK).await
    }
    async fn with_source_status(source:Value,receipt:Value,status:StatusCode,source_status:StatusCode)->Self{
        async fn read_source(State(state):State<Replies>)->(StatusCode,Json<Value>){
            state.seen.lock().unwrap().push(json!({"method":"GET"}));(state.source_status,Json(state.source))
        }
        async fn send(State(state):State<Replies>,Json(payload):Json<Value>)->(StatusCode,Json<Value>){
            state.seen.lock().unwrap().push(payload);(state.status,Json(state.receipt))
        }
        let seen=Arc::new(Mutex::new(Vec::new()));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address=listener.local_addr().unwrap();
        let router=Router::new().route("/channels/100/messages/200",get(read_source))
            .route("/channels/101/messages",post(send)).with_state(Replies{source,receipt,status,source_status,seen:seen.clone()});
        let task=tokio::spawn(async move{axum::serve(listener,router).await.unwrap()});
        let mut session=AuthSession::new("fixture-forward-token").unwrap();
        session.user=Some(User{id:"1".into(),username:"Fixture".into(),..Default::default()});
        let client=RestClient::new(&format!("http://{address}/")).unwrap().with_session(session);
        Self{client,seen,task}
    }
}
fn target()->ForwardTarget{ForwardTarget{channel:"100".into(),message:"200".into()}}
fn source()->Value{json!({"id":"200","channel_id":"100","type":0,"content":"source may change before snapshot","attachments":[]})}
fn receipt()->Value{json!({"id":"300","channel_id":"101","author":{"id":"1","username":"Fixture"},"content":"",
    "message_reference":{"type":1,"channel_id":"100","message_id":"200"},
    "message_snapshots":[{"message":{"type":0,"content":"immutable server snapshot","timestamp":"2026-10-17T20:00:00Z","attachments":[],"embeds":[]}}]})}
#[tokio::test]
async fn forward_reads_source_then_posts_reference_and_retains_authorless_snapshot(){
    for kind in [0,19,20,23]{
        let mut original=source();original["type"]=json!(kind);
        let mut response=receipt();response["message_snapshots"][0]["message"]["type"]=json!(kind);
        let fixture=Fixture::start(original,response,StatusCode::OK).await;
        let result=fixture.client.forward_message("101",&target()).await.unwrap();
        assert_eq!(result.message.id,"300");
        assert_eq!(result.snapshot.content,"immutable server snapshot");
        let seen=fixture.seen.lock().unwrap();assert_eq!(seen.len(),2);
        assert_eq!(seen[1],json!({"message_reference":{"type":1,"channel_id":"100","message_id":"200"},"allowed_mentions":{"parse":[]}}));
        assert!(!format!("{result:?}").contains("snapshot"),"debug must not disclose source text");
    }
}
#[tokio::test]
async fn forward_rejects_unknown_or_bound_source_before_mutation(){
    let mut cases=Vec::new();
    for (key,value) in [("type",json!(3)),("type",json!(46)),("poll",json!({})),("call",json!({})),("activity",json!({})),("channel_id",json!("102")),("id",json!("201"))]{
        let mut bad=source();bad[key]=value;cases.push(bad);
    }
    let mut missing=source();missing.as_object_mut().unwrap().remove("type");cases.push(missing);
    for original in cases{
        let fixture=Fixture::start(original,receipt(),StatusCode::OK).await;
        assert!(matches!(fixture.client.forward_message("101",&target()).await,Err(RestError::InvalidResponse)));
        assert_eq!(fixture.seen.lock().unwrap().len(),1,"source refusal must not POST");
    }
    let fixture=Fixture::start(source(),receipt(),StatusCode::OK).await;
    assert!(matches!(fixture.client.forward_message("../101",&target()).await,Err(RestError::InvalidInput)));
    assert!(fixture.seen.lock().unwrap().is_empty());
}
#[tokio::test]
async fn forward_rejects_mismatched_or_unbounded_receipts_without_replaying_post(){
    let mut cases=Vec::new();
    for (path,value) in [("/id",json!("200")),("/author/id",json!("2")),("/channel_id",json!("102")),
        ("/content",json!("silent text copy")),("/message_reference/type",json!(0)),
        ("/message_reference/channel_id",json!("102")),("/message_reference/message_id",json!("201")),
        ("/message_snapshots/0/message/type",json!(3)),("/message_snapshots/0/message/type",json!(19)),("/message_snapshots/0/message/timestamp",json!("")),
        ("/message_snapshots/0/message/content",json!("x".repeat(100_000))),
        ("/message_snapshots",json!([]))]{
        let mut bad=receipt();*bad.pointer_mut(path).unwrap()=value;cases.push(bad);
    }
    let mut extra=receipt();let duplicate=extra["message_snapshots"][0].clone();extra["message_snapshots"].as_array_mut().unwrap().push(duplicate);cases.push(extra);
    let mut missing=receipt();missing.as_object_mut().unwrap().remove("message_snapshots");cases.push(missing);
    for response in cases{
        let fixture=Fixture::start(source(),response,StatusCode::OK).await;
        assert!(matches!(fixture.client.forward_message("101",&target()).await,Err(RestError::InvalidResponse)));
        assert_eq!(fixture.seen.lock().unwrap().len(),2);
    }
    for status in [StatusCode::FORBIDDEN,StatusCode::NOT_FOUND,StatusCode::TOO_MANY_REQUESTS,StatusCode::INTERNAL_SERVER_ERROR]{
        let fixture=Fixture::start(source(),json!({"message":"synthetic failure"}),status).await;
        assert!(matches!(fixture.client.forward_message("101",&target()).await,Err(RestError::Status(code))if code==status.as_u16()));
        assert_eq!(fixture.seen.lock().unwrap().len(),2,"one GET plus exactly one POST");
    }
}

#[tokio::test]
async fn unreadable_or_unavailable_source_never_posts_and_missing_session_is_local(){
    for status in [StatusCode::FORBIDDEN,StatusCode::NOT_FOUND,StatusCode::TOO_MANY_REQUESTS,StatusCode::INTERNAL_SERVER_ERROR]{
        let fixture=Fixture::with_source_status(source(),receipt(),StatusCode::OK,status).await;
        assert!(matches!(fixture.client.forward_message("101",&target()).await,Err(RestError::Status(code))if code==status.as_u16()));
        assert_eq!(fixture.seen.lock().unwrap().len(),1,"source failure must not POST");
    }
    let client=RestClient::new("http://127.0.0.1:9/").unwrap();
    assert!(matches!(client.forward_message("101",&target()).await,Err(RestError::MissingSession)));
}

#[tokio::test]
async fn reviewed_forward_rejects_fresh_source_drift_before_mutation() {
    use discord_native_egui::rest::ForwardExpectation;
    let expected=ForwardExpectation{kind:0,content:"source may change before snapshot".into(),
        edited_timestamp:None,attachments:vec![]};
    let fixture=Fixture::start(source(),receipt(),StatusCode::OK).await;
    assert!(fixture.client.forward_message_checked("101",&target(),Some(&expected)).await.is_ok());
    assert_eq!(fixture.seen.lock().unwrap().len(),2);
    let mut cases=Vec::new();
    let mut edited=source();edited["content"]=json!("other edit");cases.push(edited);
    let mut attachment=source();attachment["attachments"]=json!([{"id":"5","filename":"secret.png","size":10}]);cases.push(attachment);
    let mut kind=source();kind["type"]=json!(19);cases.push(kind);
    let mut stamp=source();stamp["edited_timestamp"]=json!("2026-10-19T00:00:00Z");cases.push(stamp);
    let mut missing=source();missing.as_object_mut().unwrap().remove("content");cases.push(missing);
    let mut missing_attachments=source();missing_attachments.as_object_mut().unwrap().remove("attachments");cases.push(missing_attachments);
    for remote in cases {
        let fixture=Fixture::start(remote,receipt(),StatusCode::OK).await;
        assert!(matches!(fixture.client.forward_message_checked("101",&target(),Some(&expected)).await,Err(RestError::InvalidResponse)));
        assert_eq!(fixture.seen.lock().unwrap().len(),1,"source drift must stop before POST");
    }
}
