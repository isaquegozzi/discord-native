//! Explicit message mutations against loopback only. All identities, text,
//! credentials and attachment URLs are synthetic; no public service is used.
use axum::{
    body::Bytes,
    extract::{OriginalUri, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use discord_native_egui::{
    message_actions::Emoji,
    rest::{AuthSession, RestClient, RestError},
};
use serde_json::{json, Value};
use std::{collections::VecDeque, sync::{Arc, Mutex}};
use tokio::{net::TcpListener, task::JoinHandle};

const TOKEN: &str = "synthetic-message-actions-token";
const TEXT: &str = "Synthetic message action";

#[derive(Clone)]
struct Observed {
    method: Method,
    path: String,
    query: Option<String>,
    body: Option<Value>,
}

enum Reply {
    Json(StatusCode, Value),
    Empty(StatusCode),
}

#[derive(Clone)]
struct FixtureState {
    observed: Arc<Mutex<Vec<Observed>>>,
    replies: Arc<Mutex<VecDeque<Reply>>>,
}

struct Fixture {
    base: String,
    state: FixtureState,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) { self.task.abort(); }
}

impl Fixture {
    async fn start(replies: Vec<Reply>) -> Self {
        async fn handle(
            State(state): State<FixtureState>,
            method: Method,
            OriginalUri(uri): OriginalUri,
            headers: HeaderMap,
            bytes: Bytes,
        ) -> Response {
            // Check authentication without retaining headers in the request log.
            assert_eq!(headers.get("authorization").unwrap().to_str().unwrap(), TOKEN);
            let body = if bytes.is_empty() {
                assert!(headers.get("content-type").is_none());
                None
            } else {
                assert_eq!(headers.get("content-type").unwrap(), "application/json");
                Some(serde_json::from_slice(&bytes).unwrap())
            };
            state.observed.lock().unwrap().push(Observed {
                method, path: uri.path().into(), query: uri.query().map(str::to_owned), body,
            });
            let reply = state.replies.lock().unwrap().pop_front();
            match reply {
                Some(Reply::Json(status, body)) => (status, Json(body)).into_response(),
                Some(Reply::Empty(status)) => status.into_response(),
                None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let state = FixtureState {
            observed: Arc::new(Mutex::new(Vec::new())),
            replies: Arc::new(Mutex::new(replies.into())),
        };
        let router = Router::new().fallback(handle).with_state(state.clone());
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap(); });
        Self { base: format!("http://{address}/api/v10/"), state, task }
    }

    fn client(&self) -> RestClient {
        RestClient::new(&self.base).unwrap()
            .with_session(AuthSession::new(TOKEN).unwrap())
    }

    fn observed(&self) -> Vec<Observed> { self.state.observed.lock().unwrap().clone() }
}

fn message(id: &str, channel: &str, content: &str) -> Value {
    json!({
        "id": id, "channel_id": channel, "content": content,
        "author": { "id": "1", "username": "Synthetic author" },
        "timestamp": "2026-10-16T12:00:00Z",
        "attachments": [{
            "id": "30", "filename": "synthetic.txt", "size": 12,
            "url": "https://never-fetched.invalid/synthetic.txt",
        }],
    })
}

fn reply(content: &str) -> Value {
    let mut value = message("21", "10", content);
    value["message_reference"] = json!({ "type": 0, "message_id": "20", "channel_id": "10" });
    value
}

#[derive(Clone, Copy)]
enum Action { Reply, Edit, Delete, AddReaction, RemoveReaction }
const ACTIONS: [Action; 5] = [Action::Reply, Action::Edit, Action::Delete, Action::AddReaction, Action::RemoveReaction];

async fn perform(client: &RestClient, action: Action, channel: &str, target: &str) -> Result<(), RestError> {
    match action {
        Action::Reply => client.reply_message(channel, target, TEXT).await.map(|_| ()),
        Action::Edit => client.edit_message(channel, target, TEXT).await.map(|_| ()),
        Action::Delete => client.delete_message(channel, target).await,
        Action::AddReaction | Action::RemoveReaction => client.set_reaction(
            channel, target, &Emoji::unicode("👍"), matches!(action, Action::AddReaction),
        ).await,
    }
}

#[tokio::test]
async fn reply_posts_an_explicit_reference_without_mentions_or_fallback() {
    let text = "  Resposta sintética: @everyone <@1> \"olá\"\n🦀  ";
    let fixture = Fixture::start(vec![Reply::Json(StatusCode::OK, reply(text))]).await;
    let received = fixture.client().reply_message("10", "20", text).await.unwrap();
    assert_eq!(received.channel_id, "10");
    assert_eq!(received.id, "21");
    assert_eq!(received.content, text);
    let reference = received.interaction.message_reference.unwrap();
    assert_eq!(reference.message_id.as_deref(), Some("20"));
    assert_eq!(reference.channel_id.as_deref(), Some("10"));
    let observed = fixture.observed();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].method, Method::POST);
    assert_eq!(observed[0].path, "/api/v10/channels/10/messages");
    assert!(observed[0].query.is_none());
    assert_eq!(observed[0].body, Some(json!({
        "content": text,
        "message_reference": { "message_id": "20", "channel_id": "10", "fail_if_not_exists": true, "type": 0 },
        "allowed_mentions": { "parse": [], "replied_user": false },
    })));
}

#[tokio::test]
async fn edit_accepts_two_thousand_unicode_characters_and_omits_attachments() {
    let text = "🦀".repeat(2000);
    let mut edited = message("20", "10", &text);
    edited["edited_timestamp"] = json!("2026-10-16T12:01:00Z");
    let fixture = Fixture::start(vec![Reply::Json(StatusCode::OK, edited)]).await;
    let received = fixture.client().edit_message("10", "20", &text).await.unwrap();
    assert_eq!(received.content, text);
    assert_eq!(received.attachments.len(), 1);
    assert_eq!(received.attachments[0].id, "30");
    assert_eq!(received.interaction.edited_timestamp.as_deref(), Some("2026-10-16T12:01:00Z"));
    let observed = fixture.observed();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].method, Method::PATCH);
    assert_eq!(observed[0].path, "/api/v10/channels/10/messages/20");
    assert!(observed[0].query.is_none());
    // Exact body proves attachments, embeds and flags were not sent/reset.
    assert_eq!(observed[0].body, Some(json!({ "content": text, "allowed_mentions": { "parse": [] } })));
}

#[tokio::test]
async fn delete_and_own_reactions_accept_empty_204_with_one_encoded_emoji_segment() {
    let fixture = Fixture::start((0..5).map(|_| Reply::Empty(StatusCode::NO_CONTENT)).collect()).await;
    let client = fixture.client();
    client.delete_message("10", "20").await.unwrap();
    let unicode = Emoji::unicode("👍🏽");
    let custom = Emoji { id: Some("70".into()), name: Some("synthetic_wave".into()), animated: true };
    for emoji in [&unicode, &custom] {
        client.set_reaction("10", "20", emoji, true).await.unwrap();
        client.set_reaction("10", "20", emoji, false).await.unwrap();
    }
    let observed = fixture.observed();
    assert_eq!(observed.len(), 5);
    assert_eq!(observed[0].method, Method::DELETE);
    assert_eq!(observed[0].path, "/api/v10/channels/10/messages/20");
    for (index, encoded) in [(1, "%F0%9F%91%8D%F0%9F%8F%BD"), (3, "synthetic_wave%3A70")] {
        let expected = format!("/api/v10/channels/10/messages/20/reactions/{encoded}/@me");
        assert_eq!(observed[index].method, Method::PUT);
        assert_eq!(observed[index + 1].method, Method::DELETE);
        assert_eq!(observed[index].path, expected);
        assert_eq!(observed[index + 1].path, expected);
    }
    assert!(observed.iter().all(|request| request.body.is_none() && request.query.is_none()));
}

#[tokio::test]
async fn bad_targets_and_empty_oversized_text_fail_before_http() {
    let fixture = Fixture::start(Vec::new()).await;
    let client = fixture.client();
    for id in ["", "20/../auth", "20?limit=1", "20#fragment", "%32%30", "２０", "123456789012345678901"] {
        for action in ACTIONS {
            assert!(matches!(perform(&client, action, id, "20").await, Err(RestError::InvalidInput)));
            assert!(matches!(perform(&client, action, "10", id).await, Err(RestError::InvalidInput)));
        }
    }
    for text in [String::new(), " \n\t\u{2003}".into(), "🦀".repeat(2001), "a".repeat(16_385)] {
        assert!(matches!(client.reply_message("10", "20", &text).await, Err(RestError::InvalidInput)));
        assert!(matches!(client.edit_message("10", "20", &text).await, Err(RestError::InvalidInput)));
    }
    assert!(fixture.observed().is_empty());
}

#[tokio::test]
async fn malformed_emoji_never_reaches_http_even_with_a_session() {
    let fixture = Fixture::start(Vec::new()).await;
    let client = fixture.client();
    let mut invalid = vec![Emoji::default()];
    for name in ["", "wave", "🙂/../auth", "🙂?x=1", "🙂#x", "🙂%2F", "🙂\\x", "🙂\n", "🙂 x"] {
        invalid.push(Emoji::unicode(name));
    }
    invalid.push(Emoji::unicode(&"🦀".repeat(33)));
    invalid.push(Emoji { id: Some("7/8".into()), name: Some("wave".into()), animated: false });
    invalid.push(Emoji { id: Some("70".into()), name: Some("wave:80".into()), animated: false });
    for emoji in invalid {
        for add in [true, false] {
            assert!(matches!(client.set_reaction("10", "20", &emoji, add).await, Err(RestError::InvalidInput)));
        }
    }
    assert!(fixture.observed().is_empty());
}

#[tokio::test]
async fn missing_session_never_sends_a_mutation() {
    let fixture = Fixture::start(Vec::new()).await;
    let client = RestClient::new(&fixture.base).unwrap();
    for action in ACTIONS {
        assert!(matches!(perform(&client, action, "10", "20").await, Err(RestError::MissingSession)));
    }
    assert!(fixture.observed().is_empty());
}

#[tokio::test]
async fn forbidden_and_rate_limited_actions_are_reported_without_retry() {
    for status in [StatusCode::FORBIDDEN, StatusCode::TOO_MANY_REQUESTS] {
        for action in ACTIONS {
            let fixture = Fixture::start(vec![Reply::Json(status, if status == StatusCode::TOO_MANY_REQUESTS {
                json!({ "retry_after": 0.001, "global": false })
            } else { json!({ "code": 50013 }) })]).await;
            assert!(matches!(perform(&fixture.client(), action, "10", "20").await,
                Err(RestError::Status(code)) if code == status.as_u16()));
            assert_eq!(fixture.observed().len(), 1);
        }
    }
}

#[tokio::test]
async fn authentication_challenges_fail_closed_without_retry_or_payload_disclosure() {
    for challenge in [
        json!({ "captcha_key": ["synthetic-sensitive-challenge"] }),
        json!({ "captcha_sitekey": "synthetic-sensitive-challenge" }),
        json!({ "mfa": true }),
    ] {
        for action in ACTIONS {
            let fixture = Fixture::start(vec![Reply::Json(StatusCode::BAD_REQUEST, challenge.clone())]).await;
            let error = perform(&fixture.client(), action, "10", "20").await.unwrap_err();
            assert!(matches!(&error, RestError::AuthenticationChallenge));
            assert!(!error.to_string().contains("synthetic-sensitive-challenge"));
            assert_eq!(fixture.observed().len(), 1);
        }
    }
}

#[tokio::test]
async fn reply_rejects_other_channels_references_content_and_invalid_created_ids() {
    let mut invalid = Vec::new();
    let mut value = reply(TEXT); value["channel_id"] = json!("11"); invalid.push(value);
    let mut value = reply(TEXT); value.as_object_mut().unwrap().remove("message_reference"); invalid.push(value);
    let mut value = reply(TEXT); value["message_reference"]["message_id"] = json!("99"); invalid.push(value);
    let mut value = reply(TEXT); value["message_reference"]["channel_id"] = json!("11"); invalid.push(value);
    let mut value = reply(TEXT); value["message_reference"]["type"] = json!(1); invalid.push(value);
    let mut value = reply(TEXT); value["referenced_message"] = message("99", "10", "Synthetic different target"); invalid.push(value);
    let mut value = reply(TEXT); value["content"] = json!("Synthetic different content"); invalid.push(value);
    let mut value = reply(TEXT); value["id"] = json!("20"); invalid.push(value);
    let mut value = reply(TEXT); value["id"] = json!("not-a-snowflake"); invalid.push(value);
    for response in invalid {
        let fixture = Fixture::start(vec![Reply::Json(StatusCode::OK, response)]).await;
        assert!(matches!(fixture.client().reply_message("10", "20", TEXT).await, Err(RestError::InvalidResponse)));
        assert_eq!(fixture.observed().len(), 1);
    }
}

#[tokio::test]
async fn edit_rejects_other_message_channel_or_content_and_bounded_reply_metadata_is_optional() {
    for field in ["id", "channel_id", "content"] {
        let mut response = message("20", "10", TEXT);
        response[field] = json!(if field == "content" { "Synthetic different content" } else { "99" });
        let fixture = Fixture::start(vec![Reply::Json(StatusCode::OK, response)]).await;
        assert!(matches!(fixture.client().edit_message("10", "20", TEXT).await, Err(RestError::InvalidResponse)));
        assert_eq!(fixture.observed().len(), 1);
    }
    // Optional preview may be absent, populated, or null (deleted in a race),
    // while the explicit message_reference must still match the requested target.
    for preview in [None, Some(Value::Null), Some(message("20", "10", "Synthetic original"))] {
        let mut response = reply(TEXT);
        if let Some(preview) = preview { response["referenced_message"] = preview; }
        else { response["message_reference"].as_object_mut().unwrap().remove("channel_id"); }
        let fixture = Fixture::start(vec![Reply::Json(StatusCode::OK, response)]).await;
        fixture.client().reply_message("10", "20", TEXT).await.unwrap();
        assert_eq!(fixture.observed().len(), 1);
    }
}
