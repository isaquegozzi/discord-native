//! Synthetic HTTP-only page contracts. No account, profile, or hardware.
use axum::{Json,Router,extract::{Path,Query,State},http::{HeaderMap,StatusCode},response::{IntoResponse,Response},routing::get};
use discord_native_egui::{net_policy::NetworkPolicy,rest::{AuthSession,RestClient,RestError}};
use serde_json::json;
use std::{collections::HashMap,sync::{Arc,atomic::{AtomicUsize,Ordering}}};

async fn page(State(count):State<Arc<AtomicUsize>>,Path(channel):Path<String>,Query(query):Query<HashMap<String,String>>,headers:HeaderMap)->Response {
    count.fetch_add(1,Ordering::SeqCst);
    assert_eq!(headers.get("authorization").unwrap(),"synthetic-page-session");
    assert_eq!(query.get("limit").map(String::as_str),Some("50"));
    if channel=="429"{return (StatusCode::TOO_MANY_REQUESTS,Json(json!({"retry_after":1}))).into_response();}
    let ids=match query.get("before").map(String::as_str){Some("200")=>vec!["199","198"],Some("198")=>vec![],Some("197")=>vec!["197"],None=>vec!["300","299"],_=>panic!("unexpected cursor")};
    let messages=ids.into_iter().map(|id|json!({"id":id,"channel_id":if channel=="101"{"999"}else{channel.as_str()},"author":{"id":"1","username":"fixture"},"content":"synthetic page"})).collect::<Vec<_>>();
    Json(messages).into_response()
}

#[tokio::test]
async fn history_pages_use_before_preserve_order_and_do_not_retry_rate_limits() {
    let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address=listener.local_addr().unwrap();let count=Arc::new(AtomicUsize::new(0));
    let app=Router::new().route("/api/v10/channels/{channel}/messages",get(page)).with_state(count.clone());
    let server=tokio::spawn(async move{axum::serve(listener,app).await.unwrap()});
    let client=RestClient::with_policy(NetworkPolicy::loopback(&format!("http://{address}/api/v10/")).unwrap()).unwrap()
        .with_session(AuthSession::with_token("synthetic-page-session").unwrap());
    let rows=client.fetch_messages_before("100",Some("200"),50).await.unwrap();
    assert_eq!(rows.iter().map(|m|m.id.as_str()).collect::<Vec<_>>(),["198","199"]);
    assert!(client.fetch_messages_before("100",Some("198"),50).await.unwrap().is_empty());
    assert_eq!(client.fetch_messages_before("100",None,50).await.unwrap()[1].id,"300");
    assert!(matches!(client.fetch_messages_before("101",Some("200"),50).await,Err(RestError::InvalidResponse)));
    assert!(matches!(client.fetch_messages_before("100",Some("197"),50).await,Err(RestError::InvalidResponse)));
    assert!(matches!(client.fetch_messages_before("429",Some("200"),50).await,Err(RestError::Status(429))));
    assert_eq!(count.load(Ordering::SeqCst),6,"one request for each explicit operation");
    assert!(client.fetch_messages_before("100",Some("0"),50).await.is_err());
    assert_eq!(count.load(Ordering::SeqCst),6,"invalid input never requests HTTP");
    server.abort();
}
