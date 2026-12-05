//! Reply+file+caption through real multipart HTTP on loopback only.
use axum::{Router,Json,body::Bytes,extract::State,http::{HeaderMap,StatusCode},routing::post};
use discord_native_egui::{message_actions::ReplyAttachmentTarget,model::User,rest::{AuthSession,RestClient,RestError}};
use serde_json::{json,Value};
use std::sync::{Arc,Mutex};
#[derive(Clone)]
struct Reply { status:StatusCode,body:Value,seen:Arc<Mutex<Vec<(Value,Vec<u8>)>>> }
struct Fixture { client:RestClient,seen:Arc<Mutex<Vec<(Value,Vec<u8>)>>>,task:tokio::task::JoinHandle<()> }
impl Drop for Fixture{fn drop(&mut self){self.task.abort();}}
fn index(bytes:&[u8],needle:&[u8])->usize{bytes.windows(needle.len()).position(|v|v==needle).expect("synthetic multipart field")}
fn field(body:&[u8],name:&str,boundary:&str)->Vec<u8>{
    let start=index(body,format!("name=\"{name}\"").as_bytes());
    let value=start+index(&body[start..],b"\r\n\r\n")+4;
    let end=value+index(&body[value..],format!("\r\n--{boundary}").as_bytes());
    body[value..end].to_vec()
}
impl Fixture{
    async fn start(status:StatusCode,body:Value)->Self{
        async fn handler(State(reply):State<Reply>,headers:HeaderMap,body:Bytes)->(StatusCode,Json<Value>){
            assert_eq!(headers.get("authorization").unwrap(),"fixture-reply-token");
            let content_type=headers.get("content-type").unwrap().to_str().unwrap();
            let boundary=content_type.strip_prefix("multipart/form-data; boundary=").unwrap();
            let payload:Value=serde_json::from_slice(&field(&body,"payload_json",boundary)).unwrap();
            let selected=field(&body,"files[0]",boundary);
            reply.seen.lock().unwrap().push((payload,selected));
            (reply.status,Json(reply.body))
        }
        let seen=Arc::new(Mutex::new(Vec::new()));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();let address=listener.local_addr().unwrap();
        let app=Router::new().route("/channels/100/messages",post(handler)).with_state(Reply{status,body,seen:seen.clone()});
        let task=tokio::spawn(async move{axum::serve(listener,app).await.unwrap()});
        let mut session=AuthSession::new("fixture-reply-token").unwrap();session.user=Some(User{id:"1".into(),username:"Fixture".into(),..Default::default()});
        let client=RestClient::new(&format!("http://{address}/")).unwrap().with_session(session);
        Self{client,seen,task}
    }
}
fn target()->ReplyAttachmentTarget{ReplyAttachmentTarget{channel:"100".into(),message:"200".into()}}
fn receipt(caption:&str)->Value{json!({"id":"300","channel_id":"100","type":19,"author":{"id":"1","username":"Fixture"},
    "content":caption,"timestamp":"2026-10-17T12:00:00Z","attachments":[{"id":"501","filename":"fixture.bin","size":3,"url":"https://cdn.discordapp.com/attachments/100/501/fixture.bin"}],
    "message_reference":{"type":0,"channel_id":"100","message_id":"200"}})}
#[tokio::test]
async fn reply_caption_and_file_use_one_reviewed_multipart_without_mentions(){
    for caption in ["Caption @everyone <@2>",""]{
        let fixture=Fixture::start(StatusCode::OK,receipt(caption)).await;
        let message=fixture.client.upload_reply("100","fixture.bin",vec![0,255,3],caption,&target()).await.unwrap();
        assert_eq!(message.id,"300");assert_eq!(message.content,caption);
        let seen=fixture.seen.lock().unwrap();assert_eq!(seen.len(),1);
        let (payload,bytes)=&seen[0];assert_eq!(bytes,&vec![0,255,3]);
        assert_eq!(payload["attachments"],json!([{"id":0,"filename":"fixture.bin"}]));
        assert_eq!(payload["message_reference"],json!({"type":0,"channel_id":"100","message_id":"200","fail_if_not_exists":true}));
        assert_eq!(payload["allowed_mentions"],json!({"parse":[],"replied_user":false}));
        if caption.is_empty(){assert!(payload.get("content").is_none());}else{assert_eq!(payload["content"],caption);}
    }
}
#[tokio::test]
async fn reply_receipt_must_bind_reference_author_file_content_and_message_type(){
    let base=receipt("caption");let mut cases=Vec::new();
    for (path,value) in [
        ("/type",json!(0)),("/message_reference/type",json!(1)),
        ("/message_reference/channel_id",json!("101")),("/message_reference/message_id",json!("201")),
        ("/author/id",json!("2")),("/content",json!("changed")),("/channel_id",json!("101")),
        ("/id",json!("200")),("/attachments/0/filename",json!("different.bin")),("/attachments/0/size",json!(4)),
    ]{
        let mut bad=base.clone();*bad.pointer_mut(path).unwrap()=value;cases.push(bad);
    }
    let mut missing=base.clone();missing.as_object_mut().unwrap().remove("message_reference");cases.push(missing);
    let mut missing_type=base.clone();missing_type.as_object_mut().unwrap().remove("type");cases.push(missing_type);
    let mut wrong_preview=base.clone();wrong_preview["referenced_message"]=json!({"id":"201","author":{"id":"2","username":"Fixture"},"content":"old"});cases.push(wrong_preview);
    for response in cases{
        let fixture=Fixture::start(StatusCode::OK,response).await;
        assert!(matches!(fixture.client.upload_reply("100","fixture.bin",vec![0,255,3],"caption",&target()).await,Err(RestError::InvalidResponse)));
        assert_eq!(fixture.seen.lock().unwrap().len(),1,"no automatic retry of uncertain POST");
    }
    // A nullable/missing fetched preview and omitted reference channel do not
    // contradict the same-channel target identified by its exact message ID.
    let mut partial=base;partial["referenced_message"]=Value::Null;
    partial["message_reference"].as_object_mut().unwrap().remove("channel_id");
    let fixture=Fixture::start(StatusCode::OK,partial).await;
    assert!(fixture.client.upload_reply("100","fixture.bin",vec![0,255,3],"caption",&target()).await.is_ok());
}
#[tokio::test]
async fn invalid_input_is_local_and_http_failure_never_replays_reply(){
    let fixture=Fixture::start(StatusCode::OK,receipt("caption")).await;
    for bad in [ReplyAttachmentTarget{channel:"101".into(),message:"200".into()},ReplyAttachmentTarget{channel:"100".into(),message:"0".into()},
        ReplyAttachmentTarget{channel:"100".into(),message:"../200".into()}]{
        assert!(matches!(fixture.client.upload_reply("100","fixture.bin",vec![0,255,3],"caption",&bad).await,Err(RestError::InvalidInput)));
    }
    assert!(matches!(fixture.client.upload_reply("100","fixture.bin",vec![0,255,3],&"x".repeat(2001),&target()).await,Err(RestError::InvalidInput)));
    assert!(fixture.seen.lock().unwrap().is_empty());
    for status in [StatusCode::FORBIDDEN,StatusCode::NOT_FOUND,StatusCode::TOO_MANY_REQUESTS,StatusCode::INTERNAL_SERVER_ERROR]{
        let fixture=Fixture::start(status,json!({"message":"synthetic failure"})).await;
        assert!(matches!(fixture.client.upload_reply("100","fixture.bin",vec![0,255,3],"caption",&target()).await,Err(RestError::Status(code))if code==status.as_u16()));
        assert_eq!(fixture.seen.lock().unwrap().len(),1);
    }
}
