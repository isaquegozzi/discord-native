//! Loopback response-context tests. All tokens/data are synthetic.
//! A parseable success body that does not describe the request must fail
//! closed rather than being returned as a valid message.
use axum::{
    Json, Router,
    body::Bytes,
    extract::Path,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use discord_native_egui::rest::{RestClient, RestError};
use serde_json::{Value, json};
use tokio::net::TcpListener;

const TOKEN: &str = "synthetic-local-token";

struct Fixture {
    base: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = Router::new()
            .route("/api/v10/auth/login", post(login))
            .route("/api/v10/channels/{id}/messages", post(send_message));
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        Self {
            base: format!("http://{address}/api/v10"),
            task,
        }
    }
}

fn authenticated(headers: &HeaderMap) -> bool {
    headers.get("authorization").and_then(|h| h.to_str().ok()) == Some(TOKEN)
}

fn reply(id: &str, channel: &str, author: &str, content: &str) -> Value {
    json!({"id":id,"channel_id":channel,
        "author":{"id":author,"username":"local"},
        "content":content,"timestamp":"2026-10-13T00:00:00Z"})
}

async fn login() -> Response {
    Json(json!({"token":TOKEN,"user":{"id":"1","username":"local"}})).into_response()
}

async fn send_message(
    Path(id): Path<String>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    if !authenticated(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let multipart = headers
        .get("content-type")
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("multipart/form-data; boundary="));
    let content = if multipart {
        String::new()
    } else {
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(body) => body["content"].as_str().unwrap_or_default().to_owned(),
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        }
    };
    // The requested channel is echoed only for "10"; the rest are malformed.
    let mut body = match id.as_str() {
        "10" => reply("20", "10", "1", &content),
        "11" => reply("20", "999", "1", &content), // channel_id mismatch
        "12" => reply("synthetic-not-an-id", "12", "1", &content), // bad message id
        "13" => reply("20", "13", "synthetic-not-an-id", &content), // bad author id
        "15"|"16"|"17" => reply("20", &id, "1", &content),
        "14" => reply("20", "14", "2", &content),  // author is another account
        _ => return StatusCode::UNAUTHORIZED.into_response(),
    };
    if multipart {
        // A successful upload response normally contains the uploaded file.
        // Keep this fixture structurally faithful while varying request context.
        body["attachments"] = json!([{"id":"30","filename":"selected.txt","size":9}]);
        if id=="15"{body["attachments"][0]["filename"]=json!("wrong.txt");}
        if id=="16"{body["attachments"][0]["size"]=json!(99);}
        if id=="17"{body["attachments"][0]["id"]=json!("0");}
    }
    Json(body).into_response()
}

/// A session whose `user` is populated, so the author identity check applies.
async fn rest_with_session(fixture: &Fixture) -> RestClient {
    let mut rest = RestClient::new(&fixture.base).unwrap();
    let session = rest.login("fixture", "local-password").await.unwrap();
    rest.set_session(session);
    rest
}

#[tokio::test]
async fn send_message_rejects_malformed_response_context() {
    let fixture = Fixture::start().await;
    let rest = rest_with_session(&fixture).await;
    let sent = rest.send_message("10", "bounded").await.unwrap();
    assert_eq!(sent.channel_id, "10");
    assert_eq!(sent.author.id, "1");
    for channel in ["11", "12", "13", "14"] {
        assert!(
            matches!(
                rest.send_message(channel, "bounded").await,
                Err(RestError::InvalidResponse)
            ),
            "channel {channel} should fail closed"
        );
    }
}

#[tokio::test]
async fn upload_rejects_malformed_response_context() {
    let fixture = Fixture::start().await;
    let rest = rest_with_session(&fixture).await;
    let uploaded = rest
        .upload("10", "selected.txt", b"synthetic".to_vec())
        .await
        .unwrap();
    assert_eq!(uploaded.channel_id, "10");
    assert_eq!(uploaded.author.id, "1");
    for channel in ["11", "12", "13", "14", "15", "16", "17"] {
        assert!(
            matches!(
                rest.upload(channel, "selected.txt", b"synthetic".to_vec())
                    .await,
                Err(RestError::InvalidResponse)
            ),
            "channel {channel} should fail closed"
        );
    }
}
