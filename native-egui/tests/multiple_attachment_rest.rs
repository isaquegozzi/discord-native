//! Explicit bounded multi-attachment upload, exercised only on loopback.
use axum::{body::Bytes, extract::State, http::{HeaderMap, StatusCode}, routing::post, Json, Router};
use discord_native_egui::{
    message_actions::ReplyAttachmentTarget,
    model::User,
    rest::{AuthSession, RestClient, RestError, MAX_UPLOAD_BYTES, MAX_UPLOAD_FILES, MAX_UPLOAD_TOTAL_BYTES},
};
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
struct Response { body:Value, seen:Arc<Mutex<Vec<(Value,Vec<Vec<u8>>)>>>, files:usize }
struct Fixture { client:RestClient, seen:Arc<Mutex<Vec<(Value,Vec<Vec<u8>>)>>>, task:tokio::task::JoinHandle<()> }
impl Drop for Fixture {fn drop(&mut self){self.task.abort();}}
fn field(body:&[u8],name:&str,boundary:&str)->Vec<u8>{
    let marker=format!("name=\"{name}\"");
    let start=body.windows(marker.len()).position(|p|p==marker.as_bytes()).unwrap();
    let value=start+body[start..].windows(4).position(|p|p==b"\r\n\r\n").unwrap()+4;
    let terminator=format!("\r\n--{boundary}");
    let end=value+body[value..].windows(terminator.len()).position(|p|p==terminator.as_bytes()).unwrap();
    body[value..end].to_vec()
}
impl Fixture {
    async fn new(body:Value,files:usize)->Self {
        async fn endpoint(State(response):State<Response>,headers:HeaderMap,body:Bytes)->(StatusCode,Json<Value>){
            assert_eq!(headers.get("authorization").unwrap(),"batch-fixture-token");
            let content_type=headers.get("content-type").unwrap().to_str().unwrap();
            let boundary=content_type.strip_prefix("multipart/form-data; boundary=").unwrap();
            let payload:Value=serde_json::from_slice(&field(&body,"payload_json",boundary)).unwrap();
            let uploaded=(0..response.files).map(|i|field(&body,&format!("files[{i}]"),boundary)).collect();
            response.seen.lock().unwrap().push((payload,uploaded));
            (StatusCode::OK,Json(response.body))
        }
        let seen=Arc::new(Mutex::new(Vec::new()));
        let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address=listener.local_addr().unwrap();
        let router=Router::new().route("/channels/100/messages",post(endpoint))
            .with_state(Response{body,seen:seen.clone(),files});
        let task=tokio::spawn(async move {axum::serve(listener,router).await.unwrap()});
        let mut auth=AuthSession::new("batch-fixture-token").unwrap();
        auth.user=Some(User{id:"1".into(),username:"Fixture".into(),..Default::default()});
        let client=RestClient::new(&format!("http://{address}/")).unwrap().with_session(auth);
        Self{client,seen,task}
    }
}
fn files()->Vec<(String,Vec<u8>)>{vec![("a-ação.txt".into(),vec![0,255,3]),("b.bin".into(),vec![2,9])]}
fn receipt()->Value{json!({"id":"300","channel_id":"100","type":19,"author":{"id":"1","username":"Fixture"},"content":"Legenda @everyone",
    "attachments":[{"id":"505","filename":"b.bin","size":2},{"id":"501","filename":"a-ação.txt","size":3}],
    "message_reference":{"type":0,"channel_id":"100","message_id":"200"}})}
fn target()->ReplyAttachmentTarget{ReplyAttachmentTarget{channel:"100".into(),message:"200".into()}}

#[tokio::test]
async fn one_post_contains_every_file_and_explicit_reply_without_pinging(){
    let f=Fixture::new(receipt(),2).await;
    let result=f.client.upload_many_with_reference("100",files(),"Legenda @everyone",Some(&target())).await.unwrap();
    assert_eq!(result.attachments.len(),2);
    let requests=f.seen.lock().unwrap();assert_eq!(requests.len(),1);
    let (payload,bytes)=&requests[0];
    assert_eq!(bytes,&vec![vec![0,255,3],vec![2,9]]);
    assert_eq!(payload["attachments"],json!([{"id":0,"filename":"a-ação.txt"},{"id":1,"filename":"b.bin"}]));
    assert_eq!(payload["content"],"Legenda @everyone");
    assert_eq!(payload["allowed_mentions"],json!({"parse":[],"replied_user":false}));
    assert_eq!(payload["message_reference"]["message_id"],"200");
}

#[tokio::test]
async fn batch_validation_refuses_oversize_bad_names_and_scope_before_any_http(){
    let f=Fixture::new(receipt(),2).await;
    for wrong in [vec![],vec![("bad/filename".into(),vec![1])],
        vec![("x".into(),vec![]);MAX_UPLOAD_FILES+1],
        vec![("huge".into(),vec![0;MAX_UPLOAD_BYTES+1])],
        vec![("one".into(),vec![0;MAX_UPLOAD_BYTES]),("two".into(),vec![0;MAX_UPLOAD_BYTES]),("three".into(),vec![1])]] {
        assert!(matches!(f.client.upload_many_with_reference("100",wrong,"",None).await,Err(RestError::InvalidInput)));
    }
    assert_eq!(MAX_UPLOAD_TOTAL_BYTES,2*MAX_UPLOAD_BYTES);
    assert!(matches!(f.client.upload_many_with_reference("100",files(),"hello",Some(&ReplyAttachmentTarget{channel:"101".into(),message:"200".into()})).await,Err(RestError::InvalidInput)));
    assert!(f.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mismatched_receipt_is_uncertain_and_never_resends(){
    for pointer in ["/attachments/0/id","/attachments/0/size","/attachments/1/filename","/content"] {
        let mut response=receipt();*response.pointer_mut(pointer).unwrap()=json!("forged");
        let f=Fixture::new(response,2).await;
        assert!(matches!(f.client.upload_many_with_reference("100",files(),"Legenda @everyone",Some(&target())).await,Err(RestError::InvalidResponse)));
        assert_eq!(f.seen.lock().unwrap().len(),1);
    }
}
